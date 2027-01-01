//! Local-only admission and Core-equivalent command behavior.

use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    vault: Vault,
    state: AppState,
    // Close every database and owner handle before removing the temporary tree.
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "synthetic-local-test-password")?;
        let state = AppState {
            vault_path: path,
            vault: Arc::new(Mutex::new(Some(vault.clone()))),
            jwt_secret: agent_first_data::secret::SecretString::new(
                "synthetic-local-tests-session-signing-material",
            ),
            auth_session: Arc::new(Mutex::new(Some("local-test-session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            sync_state: Default::default(),
        };
        let _ = crate::serve::create_router(state.clone());
        Ok(Self { vault, state, root })
    }

    async fn call(
        &self,
        value: Value,
        local: bool,
        session: &str,
    ) -> TestResult<(StatusCode, Value)> {
        let router = register_routes(Router::<AppState>::new())
            .route_layer(axum::middleware::from_fn_with_state(
                self.state.clone(),
                |axum::extract::State(state): axum::extract::State<AppState>,
                 request: axum::extract::Request,
                 next: axum::middleware::Next| async move {
                    let session = request
                        .extensions()
                        .get::<SessionId>()
                        .cloned()
                        .ok_or_else(|| AppError::Unauthorized("Local session required".into()))?;
                    crate::serve::credentials::admitted(&state, session, request, next).await
                },
            ))
            .with_state(self.state.clone());
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/local/command")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&value)?))?;
        if local {
            // Only this in-crate fixture and the private listener can construct the marker.
            request.extensions_mut().insert(AuthenticatedLocal);
        }
        request.extensions_mut().insert(SessionId(session.into()));
        let response = router.oneshot(request).await?;
        let status = response.status();
        let body = to_bytes(response.into_body(), 8 * 1024 * 1024).await?;
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        Ok((status, value))
    }

    async fn local(&self, value: Value) -> TestResult<Value> {
        let (status, reply) = self.call(value, true, "local-test-session").await?;
        assert_eq!(status, StatusCode::OK);
        Ok(reply)
    }
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn local_reclaimer_commands_set_preview_clear_and_refuse_writer() -> TestResult {
    let fixture = Fixture::new()?;
    let id = cipherfs::core::StoreId([31; 16]);
    fixture
        .vault
        .add_store(cipherfs::core::storage::StoreConfig::new(
            id,
            cipherfs::core::storage::StoreLocation::Directory {
                path: fixture.root.path().join("unused-store"),
                cloud_folder: false,
            },
        ))?;
    let base = json!({"op":"store_set_credentials", "id":id, "role":"reclaimer", "credential_source":null, "credential_name":null, "clear":false});
    fixture.local(base.clone()).await?;
    assert_eq!(
        fixture.vault.store_reclaimer(&id)?,
        Some(cipherfs::core::vault::StoreReclaimer::SameAccess)
    );
    let preview = fixture
        .local(json!({"op":"store_reclaim", "id":id, "apply":false}))
        .await?;
    assert_eq!(preview["report"]["gc"]["deleted_packs"], 0);
    assert!(!fixture.root.path().join("unused-store").exists());
    let mut clear = base.clone();
    clear["clear"] = json!(true);
    fixture.local(clear).await?;
    assert_eq!(fixture.vault.store_reclaimer(&id)?, None);
    let (status, _) = fixture
        .call(
            json!({"op":"store_reclaim", "id":id, "apply":true}),
            true,
            "local-test-session",
        )
        .await?;
    assert_ne!(status, StatusCode::OK);
    let mut writer = base;
    writer["role"] = json!("writer");
    let (status, reply) = fixture.call(writer, true, "local-test-session").await?;
    assert_ne!(status, StatusCode::OK);
    assert!(reply.to_string().contains("store add"));
    Ok(())
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn reclaimer_status_reports_access_kind_without_reference_material() -> TestResult {
    use cipherfs::core::{
        storage::{CredentialReference, StoreConfig, StoreLocation},
        vault::StoreReclaimer,
    };
    let fixture = Fixture::new()?;
    let directory_id = StoreId([32; 16]);
    let s3_id = StoreId([33; 16]);
    fixture.vault.add_store(StoreConfig::new(
        directory_id,
        StoreLocation::Directory {
            path: fixture.root.path().join("unused-store"),
            cloud_folder: false,
        },
    ))?;
    fixture.vault.add_store(StoreConfig::new(
        s3_id,
        StoreLocation::S3 {
            bucket: "fixture-bucket".into(),
            region: "test".into(),
            endpoint: None,
            prefix: None,
        },
    ))?;
    fixture
        .vault
        .set_store_reclaimer(&directory_id, Some(StoreReclaimer::SameAccess))?;
    fixture.vault.set_store_reclaimer(
        &s3_id,
        Some(StoreReclaimer::Credential(CredentialReference {
            source: "sensitive-source-marker".into(),
            name: "sensitive-name-marker".into(),
        })),
    )?;
    let show = fixture
        .local(json!({"op":"store_show", "id":directory_id}))
        .await?;
    assert_eq!(show["reclaimer_access"], "same_access");
    let info = super::super::vault::info(State(fixture.state.clone()))
        .await?
        .0;
    let rows = info["store_reclaimers"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["store"] == json!(directory_id) && row["access"] == "same_access")
    );
    assert!(
        rows.iter()
            .any(|row| row["store"] == json!(s3_id) && row["access"] == "credential")
    );
    assert!(!info.to_string().contains("sensitive-source-marker"));
    assert!(!info.to_string().contains("sensitive-name-marker"));
    fixture.vault.set_store_reclaimer(&directory_id, None)?;
    let show = fixture
        .local(json!({"op":"store_show", "id":directory_id}))
        .await?;
    assert!(show["reclaimer_access"].is_null());
    Ok(())
}

#[tokio::test]
async fn local_commands_reject_tcp_admission_and_revoked_sessions_before_mutation() -> TestResult {
    let fixture = Fixture::new()?;
    let original = fixture.vault.local_content_policy()?;
    let (status, _) = fixture
        .call(
            json!({"op":"pin_add","path":"private"}),
            false,
            "local-test-session",
        )
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture
        .call(
            json!({"op":"pin_add","path":"private"}),
            true,
            "other-session",
        )
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    *fixture.state.auth_session.lock().await = None;
    let (status, _) = fixture
        .call(
            json!({"op":"pin_add","path":"private"}),
            true,
            "local-test-session",
        )
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(fixture.vault.local_content_policy()?, original);
    Ok(())
}

#[tokio::test]
async fn closed_command_schema_rejects_arbitrary_processes_and_unknown_fields() -> TestResult {
    let fixture = Fixture::new()?;
    for request in [
        json!({"op":"execute","command":"touch","arguments":["unexpected"]}),
        json!({"op":"init_info","command":"unexpected"}),
        json!({"op":"read_configuration","command":"unexpected"}),
        json!({"op":"stores_list","command":"unexpected"}),
        json!({"op":"recovery_rotate","command":"unexpected"}),
        json!({"op":"store_remove","id":"invalid-identity"}),
    ] {
        let (status, _) = fixture.call(request, true, "local-test-session").await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(!fixture.root.path().join("unexpected").exists());
    assert!(fixture.vault.stores()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn metadata_and_empty_directory_commands_preserve_core_namespace_rules() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.vault.create_directory("empty")?;
    fixture
        .vault
        .write_file("nested/child/file", b"synthetic content")?;
    let response = fixture
        .local(json!({"op":"entries","path":"/nested/"}))
        .await?;
    assert_eq!(
        response["entries"],
        serde_json::to_value(fixture.vault.list_entries_in_subtree("/nested/")?)?
    );
    let response = fixture
        .local(json!({"op":"files","prefix":"nested/"}))
        .await?;
    assert_eq!(
        response["files"],
        serde_json::to_value(fixture.vault.list_files_with_prefix("nested/")?)?
    );
    let before = fixture.vault.local_frontier()?;
    let (status, _) = fixture
        .call(
            json!({"op":"remove_directory","path":"nested"}),
            true,
            "local-test-session",
        )
        .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(fixture.vault.local_frontier()?, before);
    assert_eq!(
        fixture.vault.read_file("nested/child/file")?,
        b"synthetic content"
    );
    let response = fixture
        .local(json!({"op":"remove_directory","path":"empty"}))
        .await?;
    assert_eq!(response["removed"], true);
    assert!(matches!(
        fixture.vault.get_entry_info("empty"),
        Err(cipherfs::core::Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn trash_and_pin_commands_delegate_to_shared_identity_and_policy() -> TestResult {
    let fixture = Fixture::new()?;
    fixture
        .vault
        .write_file("deleted/file", b"recover this synthetic body")?;
    fixture.vault.delete_file("deleted/file")?;
    let expected = fixture.vault.list_trash("deleted")?;
    let response = fixture
        .local(json!({"op":"trash_list","prefix":"deleted"}))
        .await?;
    assert_eq!(
        response["entries"].as_array().map(Vec::len),
        Some(expected.len())
    );
    assert_eq!(response["entries"][0]["path"], expected[0].path);
    assert_eq!(response["entries"][0]["file_count"], expected[0].file_count);
    assert_eq!(response["entries"][0]["size_bytes"], expected[0].size_bytes);
    let response = fixture
        .local(json!({"op":"trash_restore","prefix":"deleted"}))
        .await?;
    assert_eq!(response["restored_count"], 1);
    assert_eq!(response["skipped_occupied_count"], 0);
    assert_eq!(
        fixture.vault.read_file("deleted/file")?,
        b"recover this synthetic body"
    );
    let frontier = fixture.vault.local_frontier()?;
    let response = fixture
        .local(json!({"op":"pin_add","path":"/deleted/"}))
        .await?;
    assert_eq!(response["pinned_directories"], json!(["deleted"]));
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    let response = fixture
        .local(json!({"op":"pin_remove","path":"/deleted/"}))
        .await?;
    assert_eq!(response["removed"], true);
    let response = fixture
        .local(json!({"op":"pin_remove","path":"deleted"}))
        .await?;
    assert_eq!(response["removed"], false);
    assert!(
        fixture
            .vault
            .local_content_policy()?
            .pinned_directories
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn integrity_commands_authenticate_file_bodies_in_both_cli_modes() -> TestResult {
    let fixture = Fixture::new()?;
    fixture
        .vault
        .write_file("small", b"synthetic checked body")?;
    fixture
        .vault
        .set_write_options(cipherfs::core::VaultWriteOptions {
            chunking: cipherfs::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: 256 * 1024,
            },
            ..Default::default()
        })?;
    fixture.vault.set_role(cipherfs::core::Role::Partial)?;
    fixture.vault.write_file("large", &vec![0x62; 256 * 1024])?;
    for deep in [false, true] {
        let response = fixture.local(json!({"op":"check","deep":deep})).await?;
        assert_eq!(response["checked_files_count"], 2);
        assert_eq!(response["errors"], json!([]));
    }
    // Damage only the authenticated range of the selected body.
    use std::io::{Read, Seek, SeekFrom, Write};
    let hash = fixture.vault.content_units("large")?[0];
    let pack = fixture
        .vault
        .flush_remote_pack(true)?
        .ok_or("missing fixture pack")?;
    let (_, offset, _) = pack
        .locator
        .unit_ranges()
        .find(|(unit, _, _)| *unit == hash)
        .ok_or("large fixture has no located unit")?;
    let offset = &offset;
    let path = fixture
        .state
        .vault_path
        .join("staging")
        .join(format!("{:016x}.pack", pack.prepared.pack_id.slot()));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    file.seek(SeekFrom::Start(*offset))?;
    let mut first = [0u8];
    file.read_exact(&mut first)?;
    file.seek(SeekFrom::Start(*offset))?;
    file.write_all(&[first[0] ^ 1])?;
    file.sync_all()?;
    for deep in [false, true] {
        let response = fixture.local(json!({"op":"check","deep":deep})).await?;
        assert_eq!(response["checked_files_count"], 2);
        assert_eq!(response["errors"].as_array().map(Vec::len), Some(1));
        assert_eq!(response["errors"][0]["path"], "large");
        assert!(response["errors"][0]["code"].as_str().is_some());
    }
    Ok(())
}

#[tokio::test]
async fn public_init_info_and_recovery_rotation_preserve_authenticated_core_state() -> TestResult {
    let fixture = Fixture::new()?;
    let response = fixture.local(json!({"op":"init_info"})).await?;
    assert_eq!(
        response["init_info"],
        serde_json::to_value(fixture.vault.init_info()?)?
    );
    assert!(response.get("recovery_key_secret").is_none());
    let before = fixture.vault.current_epoch()?;
    let response = fixture.local(json!({"op":"recovery_rotate"})).await?;
    let text = response["recovery_key_secret"]
        .as_str()
        .ok_or("rotation did not return a recovery secret")?;
    // No secret value is included in an assertion's diagnostic formatting.
    assert!(cipherfs::core::RecoveryKey::parse(text).is_ok());
    assert_ne!(fixture.vault.current_epoch()?, before);
    assert_eq!(
        response["init_info"],
        serde_json::to_value(fixture.vault.init_info()?)?
    );
    assert!(fixture.vault.has_recovery_key()?);
    Ok(())
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn store_commands_preserve_vault_separation_and_real_sync() -> TestResult {
    let fixture = Fixture::new()?;
    fixture
        .vault
        .write_file("published/file", b"synthetic store body")?;
    fixture.vault.flush_pending_records()?;
    let store_directory = fixture.root.path().join("store");
    std::fs::create_dir(&store_directory)?;
    let location = json!({"kind":"directory","path":store_directory});
    let response = fixture
        .local(json!({"op":"store_add","location":location.clone()}))
        .await?;
    let id: StoreId = serde_json::from_value(response["id"].clone())?;
    assert_eq!(fixture.vault.stores()?.len(), 1);
    assert_eq!(
        response["init_info"],
        serde_json::to_value(fixture.vault.init_info()?)?
    );
    let response = fixture.local(json!({"op":"stores_list"})).await?;
    assert_eq!(
        response["stores"],
        serde_json::to_value(fixture.vault.stores()?)?
    );
    let response = fixture
        .local(json!({"op":"sync_store","location":location}))
        .await?;
    assert!(
        response["report"]["uploaded_segments_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    let configured = fixture.vault.stores()?;
    let store = cipherfs::sync::open_store_for_vault(&fixture.vault, &configured[0].location)?;
    // Directory stores append small exchanges to a tail until the size boundary.
    let tails = store.list_index_tails()?;
    let device = fixture.vault.device_id()?;
    assert!(
        tails
            .iter()
            .any(|tail| tail.device == device && tail.size_bytes > 0)
    );
    let before = fixture.vault.stores()?;
    let (status, _) = fixture
        .call(
            json!({
                "op":"store_add", "location":{"kind":"directory","path":fixture.state.vault_path}
            }),
            true,
            "local-test-session",
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fixture.vault.stores()?, before);
    let response = fixture.local(json!({"op":"store_remove","id":id})).await?;
    assert_eq!(response["removed"], true);
    assert!(fixture.vault.stores()?.is_empty());
    assert_eq!(store.list_index_tails()?, tails);
    Ok(())
}

#[cfg(not(feature = "sync"))]
#[tokio::test]
async fn store_mutations_without_backend_support_are_explicit_and_leave_state_unchanged()
-> TestResult {
    let fixture = Fixture::new()?;
    let before = fixture.vault.stores()?;
    let directory = fixture.root.path().join("store");
    std::fs::create_dir(&directory)?;
    for op in ["store_add", "sync_store"] {
        let (status, reply) = fixture
            .call(
                json!({
                    "op":op, "location":{"kind":"directory","path":directory}
                }),
                true,
                "local-test-session",
            )
            .await?;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(reply["error"]["code"], "UNSUPPORTED");
        assert_eq!(fixture.vault.stores()?, before);
    }
    Ok(())
}

#[tokio::test]
async fn relative_export_targets_fail_before_touching_the_owner_filesystem() -> TestResult {
    let fixture = Fixture::new()?;
    let before = fixture.vault.local_frontier()?;
    let (status, _) = fixture.call(json!({
        "op":"export", "target_directory":"relative-target", "include_history":false, "include_conflicts":false
    }), true, "local-test-session").await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fixture.vault.local_frontier()?, before);
    assert!(!fixture.root.path().join("relative-target").exists());
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
#[tokio::test]
async fn unsupported_native_export_never_reports_publication_success() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.vault.write_file("file", b"synthetic body")?;
    let target = fixture.root.path().canonicalize()?.join("export");
    let (status, reply) = fixture.call(json!({
        "op":"export", "target_directory":target, "include_history":false, "include_conflicts":false
    }), true, "local-test-session").await?;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(reply["error"]["code"], "UNSUPPORTED");
    assert!(!target.exists());
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
#[tokio::test]
async fn local_export_uses_core_pinned_history_and_exclusive_publication() -> TestResult {
    let fixture = Fixture::new()?;
    fixture
        .vault
        .write_file("nested/file", b"older synthetic body")?;
    let old = fixture.vault.head("nested/file")?;
    fixture
        .vault
        .write_file("nested/file", b"new synthetic body")?;
    let target = fixture.root.path().canonicalize()?.join("export");
    let request = json!({"op":"export","target_directory":target,"include_history":true,"include_conflicts":false});
    let response = fixture.local(request.clone()).await?;
    assert_eq!(response["files_count"], 2);
    assert_eq!(response["missing_content"], json!([]));
    assert_eq!(
        std::fs::read(target.join("nested/file"))?,
        b"new synthetic body"
    );
    let history = fixture.vault.file_history("nested/file")?;
    let old_info = history
        .iter()
        .find(|info| info.version == old.version)
        .ok_or("old version not in history")?;
    let old_path = format!(
        ".cipherfs-history/nested/file/{}-{}-{}",
        old_info.time_ms, old_info.origin_device, old_info.version
    );
    assert_eq!(
        std::fs::read(target.join(old_path))?,
        b"older synthetic body"
    );
    let (status, _) = fixture.call(request, true, "local-test-session").await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        std::fs::read(target.join("nested/file"))?,
        b"new synthetic body"
    );
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
#[tokio::test]
async fn export_reports_offline_missing_content_instead_of_inventing_completed_files() -> TestResult
{
    let fixture = Fixture::new()?;
    fixture
        .vault
        .set_write_options(cipherfs::core::VaultWriteOptions {
            chunking: cipherfs::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: 256 * 1024,
            },
            ..Default::default()
        })?;
    fixture.vault.set_role(cipherfs::core::Role::Partial)?;
    fixture
        .vault
        .write_file("missing", &vec![0x63; 256 * 1024])?;
    let missing = fixture
        .vault
        .flush_remote_pack(true)?
        .ok_or("missing fixture pack")?;
    fixture
        .vault
        .write_file("available", b"synthetic available body")?;
    std::fs::remove_file(
        fixture
            .state
            .vault_path
            .join("staging")
            .join(format!("{:016x}.pack", missing.prepared.pack_id.slot())),
    )?;
    let target = fixture.root.path().canonicalize()?.join("export-missing");
    let (status, reply) = fixture
        .call(
            json!({
                "op":"export", "target_directory":target, "include_history":false, "include_conflicts":false
            }),
            true,
            "local-test-session",
        )
        .await?;
    // An incomplete export is an error, not a success with a missing list.
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reply["error"]["code"], "export_incomplete");
    assert_eq!(reply["error"]["files_count"], 1);
    assert_eq!(reply["error"]["missing_count"], 1);
    assert_eq!(
        std::fs::read(target.join("available"))?,
        b"synthetic available body"
    );
    assert!(!target.join("missing").exists());
    Ok(())
}
