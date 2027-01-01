//! Files, read-only systemd material and exact runtime bindings.
#![allow(clippy::unwrap_used)]
use super::*;
use std::{fs, process::Command};

const ACCESS: &str = "CIPHERFS_SOURCE_ACCESS_CANARY";
const KEY: &str = "CIPHERFS_SOURCE_KEY_CANARY";
const TOKEN: &str = "CIPHERFS_SOURCE_TOKEN_CANARY";
fn record(key: &str, expiry: Option<u64>) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"access_key_secret":ACCESS,"secret_key_secret":key,"session_token_secret":TOKEN,"expires_at_epoch_s":expiry})).unwrap()
}
fn request(prefix: &str) -> CredentialRequest {
    CredentialRequest::new(
        None,
        cipherfs::core::storage::StoreLocation::S3 {
            bucket: "source-test".into(),
            region: "test".into(),
            endpoint: None,
            prefix: Some(prefix.into()),
        },
    )
    .unwrap()
}
fn write(path: &Path, value: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn referenced_file_credentials_rotate_without_environment_fallback_and_close_revokes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("s3");
    write(&path, &record(KEY, None));
    let mut registry = SecretSourceRegistry::default();
    registry
        .insert(
            "files".into(),
            Arc::new(FileSecretSource::new(directory.path()).unwrap()),
        )
        .unwrap();
    let provider = Arc::new(ReferencedCredentialProvider::new(Arc::new(registry)));
    provider
        .bind(
            request("original"),
            CredentialReference {
                source: "files".into(),
                name: "s3".into(),
            },
        )
        .unwrap();
    let context = crate::sync::CredentialContext::new(provider);
    let credentials = context.resolve(&request("original")).unwrap();
    assert_eq!(credentials.access_key_secret(), ACCESS);
    assert_eq!(credentials.secret_key_secret(), KEY);
    assert_eq!(credentials.session_token_secret(), Some(TOKEN));
    drop(credentials);
    write(&path, &record("ROTATED_SOURCE_KEY_CANARY", None));
    assert_eq!(
        context
            .resolve(&request("original"))
            .unwrap()
            .secret_key_secret(),
        "ROTATED_SOURCE_KEY_CANARY"
    );
    assert!(matches!(
        context.resolve(&request("other")),
        Err(CredentialError::Missing)
    ));
    write(&path, &record(KEY, Some(1)));
    assert!(matches!(
        context.resolve(&request("original")),
        Err(CredentialError::Expired)
    ));
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        context.resolve(&request("original")),
        Err(CredentialError::Missing)
    ));
    write(&path, &record(KEY, None));
    context.close();
    assert!(matches!(
        context.resolve(&request("original")),
        Err(CredentialError::Cancelled)
    ));
}

#[cfg(unix)]
#[test]
fn file_sources_reject_permissions_links_traversal_and_oversized_input() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("s3");
    write(&path, &record(KEY, None));
    let source = FileSecretSource::new(directory.path()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        source.read_secret("s3").unwrap().as_slice(),
        record(KEY, None)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        source.read_secret("s3"),
        Err(SecretSourceError::Invalid)
    ));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&path, directory.path().join("link")).unwrap();
    assert!(source.read_secret("link").is_err());
    fs::hard_link(&path, directory.path().join("hard")).unwrap();
    assert!(matches!(
        source.read_secret("s3"),
        Err(SecretSourceError::Invalid)
    ));
    fs::remove_file(directory.path().join("hard")).unwrap();
    for name in ["../s3", "/s3", ".", "..", "x\\s3", "x:s3"] {
        assert!(matches!(
            source.read_secret(name),
            Err(SecretSourceError::Invalid)
        ));
    }
    write(&path, &vec![b'x'; MAX_SOURCE_SECRET_SIZE_BYTES + 1]);
    assert!(matches!(
        source.read_secret("s3"),
        Err(SecretSourceError::Invalid)
    ));
    for value in [
        b"{}".as_slice(),
        b"{\"access_key_secret\":\"secret\"}".as_slice(),
    ] {
        write(&path, value);
        assert!(matches!(
            s3_record(&source.read_secret("s3").unwrap()),
            Err(CredentialError::Invalid)
        ));
    }
}

#[cfg(unix)]
#[test]
fn a_substituted_fifo_is_rejected_without_waiting_for_a_writer() {
    use std::{os::unix::fs::PermissionsExt, sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let source = FileSecretSource::new(directory.path()).unwrap();
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(source.read_secret("fifo").is_err()).unwrap();
    });
    let rejected = receive.recv_timeout(Duration::from_secs(2));
    // Release even a regressed blocking reader before reporting the failure.
    let _release = fs::OpenOptions::new().read(true).write(true).open(&path);
    worker.join().unwrap();
    assert_eq!(rejected, Ok(true));
}

#[cfg(unix)]
#[test]
fn systemd_uses_its_explicit_read_only_directory_without_fallback() {
    use std::os::unix::fs::PermissionsExt;
    const FIXTURE: &str = "CIPHERFS_SYSTEMD_SOURCE_FIXTURE_PATH";
    if let Some(directory) = std::env::var_os(FIXTURE) {
        let bytes = SystemdSecretSource.read_secret("s3").unwrap();
        assert_eq!(s3_record(&bytes).unwrap().secret_key_secret(), KEY);
        assert!(matches!(
            SystemdSecretSource.read_secret("missing"),
            Err(SecretSourceError::Missing)
        ));
        assert_eq!(std::env::var_os("CREDENTIALS_DIRECTORY"), Some(directory));
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("s3");
    write(&path, &record(KEY, None));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let output=Command::new(std::env::current_exe().unwrap()).args(["sync::credential_sources::tests::systemd_uses_its_explicit_read_only_directory_without_fallback","--exact","--nocapture"])
        .env(FIXTURE,directory.path()).env("CREDENTIALS_DIRECTORY",directory.path()).env_remove("AWS_ACCESS_KEY_ID").env_remove("AWS_SECRET_ACCESS_KEY").env_remove("AWS_SESSION_TOKEN").output().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(KEY));
}

#[test]
fn public_references_reject_ambiguous_source_and_name_components() {
    for (source, name) in [
        ("", "s3"),
        ("../../provider", "s3"),
        ("files", "../s3"),
        ("files", ""),
        ("files", "s3\nsecret"),
    ] {
        assert!(
            CredentialReference {
                source: source.into(),
                name: name.into()
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        CredentialReference {
            source: "files-1".into(),
            name: "personal_s3.json".into()
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn source_configuration_rejects_unknown_fields_missing_dependencies_cycles_and_excessive_depth() {
    assert!(
        serde_json::from_value::<SecretSourceConfig>(
            serde_json::json!({"kind":"files","directory_path":"/tmp","secret_key_secret":KEY})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<SecretSourceConfig>(serde_json::json!({"kind":"unknown"}))
            .is_err()
    );
    let remote = |source: &str| SecretSourceConfig::Https {
        endpoint_url: "https://example.invalid/secrets".into(),
        bearer_token_ref: CredentialReference {
            source: source.into(),
            name: "token".into(),
        },
        certificate_path: None,
    };
    let mut definitions = BTreeMap::from([("remote".into(), remote("missing"))]);
    assert!(SecretSourceRegistry::from_config(&definitions, &[]).is_err());
    definitions.insert("missing".into(), remote("remote"));
    assert!(SecretSourceRegistry::from_config(&definitions, &[]).is_err());
    // Sorted construction may cache every shorter suffix before reaching the
    // longest chain. The depth limit still applies to that complete chain.
    let mut definitions = BTreeMap::from([("source0".into(), SecretSourceConfig::Environment)]);
    for index in 1..=8 {
        definitions.insert(
            format!("source{index}"),
            remote(&format!("source{}", index - 1)),
        );
    }
    assert!(SecretSourceRegistry::from_config(&definitions, &[]).is_err());
    definitions.remove("source8");
    assert!(SecretSourceRegistry::from_config(&definitions, &[]).is_ok());
    let definitions = (0..65)
        .map(|index| (format!("s{index}"), SecretSourceConfig::Environment))
        .collect();
    assert!(SecretSourceRegistry::from_config(&definitions, &[]).is_err());
}

#[test]
fn configured_bindings_reject_duplicates_unknown_sources_and_non_s3_locations() {
    let sources = Arc::new(
        SecretSourceRegistry::from_config(
            &BTreeMap::from([("environment".into(), SecretSourceConfig::Environment)]),
            &[],
        )
        .unwrap(),
    );
    let binding = CredentialBindingConfig {
        store_id: None,
        location: request("configured").location,
        credential_ref: CredentialReference {
            source: "environment".into(),
            name: "EXPLICIT_S3_RECORD_SECRET".into(),
        },
    };
    assert!(
        ReferencedCredentialProvider::from_bindings(
            sources.clone(),
            std::slice::from_ref(&binding)
        )
        .is_ok()
    );
    assert!(
        ReferencedCredentialProvider::from_bindings(
            sources.clone(),
            &[binding.clone(), binding.clone()]
        )
        .is_err()
    );
    let mut unknown = binding.clone();
    unknown.credential_ref.source = "absent".into();
    assert!(ReferencedCredentialProvider::from_bindings(sources.clone(), &[unknown]).is_err());
    let mut directory = binding;
    directory.location = cipherfs::core::storage::StoreLocation::Directory {
        cloud_folder: false,
        path: PathBuf::from("/tmp"),
    };
    assert!(ReferencedCredentialProvider::from_bindings(sources, &[directory]).is_err());
}

#[cfg(unix)]
#[test]
fn configured_files_are_external_to_vaults_even_after_directory_replacement() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let vault = root.path().join("vault");
    let directory = root.path().join("credentials");
    fs::create_dir(&vault).unwrap();
    fs::create_dir(&directory).unwrap();
    write(&directory.join("s3"), &record(KEY, None));
    write(
        &vault.join("s3"),
        &record("VAULT_COPY_MUST_NOT_BE_READ", None),
    );
    let config = |path: &Path| {
        BTreeMap::from([(
            "files".into(),
            SecretSourceConfig::Files {
                directory_path: path.to_owned(),
            },
        )])
    };
    assert!(
        SecretSourceRegistry::from_config(&config(&vault), std::slice::from_ref(&vault)).is_err()
    );
    let alias = root.path().join("alias");
    symlink(&vault, &alias).unwrap();
    assert!(
        SecretSourceRegistry::from_config(&config(&alias), std::slice::from_ref(&vault)).is_err()
    );
    let sources =
        SecretSourceRegistry::from_config(&config(&directory), std::slice::from_ref(&vault))
            .unwrap();
    let reference = CredentialReference {
        source: "files".into(),
        name: "s3".into(),
    };
    assert_eq!(
        sources.resolve(&reference).unwrap().as_slice(),
        record(KEY, None)
    );
    fs::rename(&directory, root.path().join("old-credentials")).unwrap();
    symlink(&vault, &directory).unwrap();
    assert!(matches!(
        sources.resolve(&reference),
        Err(SecretSourceError::Invalid)
    ));
    assert!(
        !fs::read(root.path().join("old-credentials/s3"))
            .unwrap()
            .is_empty()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Requires a private Secret Service; exercised by test-linux.py keyring"]
fn private_secret_service_round_trip_rotation_and_locked_rejection() {
    const LEVEL: &str = "CIPHERFS_KEYRING_CANARY_LEVEL";
    if let Ok(level) = std::env::var(LEVEL) {
        tracing_subscriber::fmt()
            .with_env_filter(level)
            .with_ansi(false)
            .init();
        let source = Arc::new(
            KeyringSecretSource::new(format!("cipherfs-test-{}", std::process::id())).unwrap(),
        );
        assert!(matches!(
            source.read_secret("missing"),
            Err(SecretSourceError::Missing)
        ));
        source
            .set_secret("s3", Zeroizing::new(record(KEY, None)))
            .unwrap();
        let mut sources = SecretSourceRegistry::default();
        sources.insert("keyring".into(), source.clone()).unwrap();
        let provider = ReferencedCredentialProvider::new(Arc::new(sources));
        provider
            .bind(
                request("keyring"),
                CredentialReference {
                    source: "keyring".into(),
                    name: "s3".into(),
                },
            )
            .unwrap();
        assert_eq!(
            provider
                .s3_credentials(&request("keyring"))
                .unwrap()
                .secret_key_secret(),
            KEY
        );
        source
            .set_secret(
                "s3",
                Zeroizing::new(record("ROTATED_KEYRING_KEY_CANARY", None)),
            )
            .unwrap();
        assert_eq!(
            provider
                .s3_credentials(&request("keyring"))
                .unwrap()
                .secret_key_secret(),
            "ROTATED_KEYRING_KEY_CANARY"
        );
        let service =
            secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
                .unwrap();
        let collection = service.get_default_collection().unwrap();
        collection.lock().unwrap();
        assert!(collection.is_locked().unwrap());
        assert!(matches!(
            source.read_secret("s3"),
            Err(SecretSourceError::Unavailable)
        ));
        assert!(matches!(
            source.set_secret("s3", Zeroizing::new(record(KEY, None))),
            Err(SecretSourceError::Unavailable)
        ));
        assert!(collection.is_locked().unwrap());
        return;
    }
    for level in ["trace", "debug", "info", "warn", "error"] {
        let directory = tempfile::tempdir().unwrap();
        let data_path = directory.path().join("data");
        let runtime_path = directory.path().join("runtime");
        let password_path = directory.path().join("password");
        fs::create_dir(&data_path).unwrap();
        fs::create_dir(&runtime_path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o700)).unwrap();
        write(&password_path, b"cipherfs-private-keyring-fixture");
        // Each level gets a new daemon and private login collection. The
        // password travels through stdin; the final lock cannot affect a
        // subsequent level or any pre-existing OS keyring session.
        let output = Command::new("dbus-run-session")
            .args(["--", "sh", "-c", "set -eu; gnome-keyring-daemon --unlock --components=secrets < \"$CIPHERFS_KEYRING_FIXTURE_PASSWORD_PATH\"; exec \"$@\"", "cipherfs-keyring-fixture"])
            .arg(std::env::current_exe().unwrap())
            .args(["sync::credential_sources::tests::private_secret_service_round_trip_rotation_and_locked_rejection", "--ignored", "--exact", "--nocapture"])
            .env(LEVEL, level).env("XDG_DATA_HOME", data_path).env("XDG_RUNTIME_DIR", runtime_path)
            .env("CIPHERFS_KEYRING_FIXTURE_PASSWORD_PATH", password_path)
            .env_remove("DBUS_SESSION_BUS_ADDRESS").output().unwrap();
        let mut logs = output.stdout;
        logs.extend(output.stderr);
        for secret in [ACCESS, KEY, TOKEN, "ROTATED_KEYRING_KEY_CANARY"] {
            assert!(
                !logs
                    .windows(secret.len())
                    .any(|bytes| bytes == secret.as_bytes()),
                "Secret entered keyring logs at {level}"
            );
        }
        assert!(
            output.status.success(),
            "Secret Service contract failed at {level}: {}",
            String::from_utf8_lossy(&logs)
        );
    }
}

struct TlsSourceFixture {
    child: std::process::Child,
    directory: tempfile::TempDir,
    endpoint_url: String,
    certificate_pem: Vec<u8>,
}
impl TlsSourceFixture {
    fn new() -> Self {
        use std::io::BufRead;
        let directory = tempfile::tempdir().unwrap();
        write(&directory.path().join("fixture.json"),serde_json::json!({"token_secret":TOKEN,"records":{"profile":base64_record(&record(KEY,None))}}).to_string().as_bytes());
        // The fixture needs Python and the openssl tool; the project's test
        // driver selects Python with CIPHERFS_TEST_PYTHON.
        let python = std::env::var_os("CIPHERFS_TEST_PYTHON").unwrap_or_else(|| "python3".into());
        let mut child = Command::new(python)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/sync/support/secret_source_fixture.py"
            ))
            .arg(directory.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        let endpoint_url = value["endpoint_url"].as_str().unwrap().to_owned();
        let certificate_pem = fs::read(value["certificate_path"].as_str().unwrap()).unwrap();
        Self {
            child,
            directory,
            endpoint_url,
            certificate_pem,
        }
    }
}
impl Drop for TlsSourceFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn base64_record(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn https_sources_require_trust_authentication_bounds_and_no_redirects_without_logging_secrets() {
    const LEVEL: &str = "CIPHERFS_SOURCE_CANARY_LEVEL";
    if let Ok(level) = std::env::var(LEVEL) {
        tracing_subscriber::fmt()
            .with_env_filter(level)
            .with_ansi(false)
            .init();
        let fixture = TlsSourceFixture::new();
        let token_path = fixture.directory.path().join("token");
        write(&token_path, TOKEN.as_bytes());
        let tokens: Arc<dyn SecretSource> =
            Arc::new(FileSecretSource::new(fixture.directory.path()).unwrap());
        for endpoint in [
            "http://127.0.0.1/",
            "https://user:password@example.invalid/",
            "https://example.invalid/?token_secret=value",
            "https://example.invalid/#fragment",
        ] {
            assert!(
                HttpsSecretSource::new(endpoint, tokens.clone(), "token".into(), None).is_err()
            );
        }
        let untrusted =
            HttpsSecretSource::new(&fixture.endpoint_url, tokens.clone(), "token".into(), None)
                .unwrap();
        assert!(matches!(
            untrusted.read_secret("profile"),
            Err(SecretSourceError::Unavailable)
        ));
        let source = Arc::new(
            HttpsSecretSource::new(
                &fixture.endpoint_url,
                tokens,
                "token".into(),
                Some(fixture.certificate_pem.clone()),
            )
            .unwrap(),
        );
        assert_eq!(
            source.read_secret("profile").unwrap().as_slice(),
            record(KEY, None)
        );
        let ca_path = fixture.directory.path().join("public-ca.pem");
        fs::write(&ca_path, &fixture.certificate_pem).unwrap();
        let definitions = BTreeMap::from([
            (
                "files".into(),
                SecretSourceConfig::Files {
                    directory_path: fixture.directory.path().to_owned(),
                },
            ),
            (
                "remote".into(),
                SecretSourceConfig::Https {
                    endpoint_url: fixture.endpoint_url.clone(),
                    bearer_token_ref: CredentialReference {
                        source: "files".into(),
                        name: "token".into(),
                    },
                    certificate_path: Some(ca_path),
                },
            ),
        ]);
        let configured = SecretSourceRegistry::from_config(&definitions, &[]).unwrap();
        assert_eq!(
            configured
                .resolve(&CredentialReference {
                    source: "remote".into(),
                    name: "profile".into()
                })
                .unwrap()
                .as_slice(),
            record(KEY, None)
        );
        assert!(matches!(
            source.read_secret("redirect"),
            Err(SecretSourceError::Unavailable)
        ));
        assert!(matches!(
            source.read_secret("missing"),
            Err(SecretSourceError::Missing)
        ));
        assert!(matches!(
            source.read_secret("oversized"),
            Err(SecretSourceError::Invalid)
        ));
        write(&token_path, b"REVOKED_SOURCE_TOKEN_CANARY");
        assert!(matches!(
            source.read_secret("profile"),
            Err(SecretSourceError::Unavailable)
        ));
        write(&token_path, TOKEN.as_bytes());
        // The synchronous source also remains callable from a Tokio caller.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                assert!(source.read_secret("profile").is_ok());
            });
        let requests = fs::read_to_string(fixture.directory.path().join("requests.jsonl")).unwrap();
        assert!(!requests.contains("/secrets/trap"));
        assert!(!requests.contains(TOKEN));
        assert!(!requests.contains(KEY));
        return;
    }
    for level in ["trace", "debug", "info", "warn", "error"] {
        let output=Command::new(std::env::current_exe().unwrap()).args(["sync::credential_sources::tests::https_sources_require_trust_authentication_bounds_and_no_redirects_without_logging_secrets","--exact","--nocapture"]).env(LEVEL,level).env_remove("SSLKEYLOGFILE").output().unwrap();
        let mut logs = output.stdout;
        logs.extend(output.stderr);
        for secret in [ACCESS, KEY, TOKEN, "REVOKED_SOURCE_TOKEN_CANARY"] {
            assert!(
                !logs
                    .windows(secret.len())
                    .any(|bytes| bytes == secret.as_bytes()),
                "Secret entered provider logs at {level}"
            );
        }
        assert!(
            output.status.success(),
            "HTTPS contract failed at {level}: {}",
            String::from_utf8_lossy(&logs)
        );
    }
}
