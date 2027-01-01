//! Three real entry points publish large objects, then a peer reads store bytes.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../sync/support/configured_store.rs"]
mod configured_store;
use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cipherfs::core::{LogicalArtifactLimits, Vault, vault::PendingDevice};
use cipherfs::serve::{
    AppState,
    api::sync::InternalSyncState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use cipherfs::sync::{DirectoryObjectStore, ObjectStore, ObjectStoreLimits, VaultSyncEngine};
use configured_store::configure_test_store;
use futures_core::Stream;
use http_body_util::BodyExt;
use std::{
    io::{self, Read, Write},
    path::Path,
    pin::Pin,
    process::{Command, Stdio},
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::Mutex;
use tower::ServiceExt;

#[path = "../support/index_tails.rs"]
mod index_tails;

const SIZE_BYTES: u64 = 100 * 1024 * 1024;
const PASSWORD: &str = "adaptive-object-fixture-password";

struct PatternBody(u64);
impl Stream for PatternBody {
    type Item = Result<Bytes, io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let size = self.0.min(64 * 1024) as usize;
        self.0 -= size as u64;
        Poll::Ready((size != 0).then(|| Ok(Bytes::from(vec![0x93; size]))))
    }
}

struct Verify {
    byte: u8,
    size_bytes: u64,
}
impl Write for Verify {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(bytes.iter().all(|&byte| byte == self.byte));
        self.size_bytes += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn verify_file(path: &Path, byte: u8) {
    let mut output = Verify {
        byte,
        size_bytes: 0,
    };
    io::copy(&mut std::fs::File::open(path).unwrap(), &mut output).unwrap();
    assert_eq!(output.size_bytes, SIZE_BYTES);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundred_mib_objects_via_rust_cli_and_http_reach_a_second_device() {
    let temp = tempfile::tempdir().unwrap();
    let root = std::env::var_os("CIPHERFS_ADAPTIVE_OBJECT_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temp.path().join("fixture"));
    std::fs::create_dir(&root).unwrap();
    // Export deliberately rejects symlink ancestors, including macOS /var aliases.
    let root = root.canonicalize().unwrap();
    let a_path = root.join("a");
    let (a, recovery) = Vault::create_with_recovery_key(&a_path, PASSWORD).unwrap();
    let pending = PendingDevice::new("second-device")
        .unwrap()
        .with_role(cipherfs::core::Role::Full);
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.join("b"),
            PASSWORD,
            &bundle,
            LogicalArtifactLimits::default(),
        )
        .unwrap();
    a.close().unwrap();
    let source = root.join("source");
    io::copy(
        &mut io::repeat(0x92).take(SIZE_BYTES),
        &mut std::fs::File::create(&source).unwrap(),
    )
    .unwrap();
    let keys: [&[u8]; 3] = [b"rust\0/../raw", b"cli\0/../raw", b"http\0/../raw"];
    let output = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args([
            "object",
            "put",
            "--vault",
            a_path.to_str().unwrap(),
            "--key-base64",
            &STANDARD.encode(keys[1]),
            "--source",
            source.to_str().unwrap(),
        ])
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .env("TOKIO_WORKER_THREADS", "2")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let downloaded = root.join("cli-read");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args([
            "object",
            "get",
            "--vault",
            a_path.to_str().unwrap(),
            "--key-base64",
            &STANDARD.encode(keys[1]),
        ])
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .env("TOKIO_WORKER_THREADS", "2")
        .stdout(Stdio::from(std::fs::File::create(&downloaded).unwrap()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    verify_file(&downloaded, 0x92);
    std::fs::remove_file(downloaded).unwrap();
    std::fs::remove_file(source).unwrap();
    let a = Vault::open(&a_path, PASSWORD).unwrap();
    a.put_object_from_reader_with_size_hint(
        keys[0],
        io::repeat(0x91).take(SIZE_BYTES),
        Some(SIZE_BYTES),
    )
    .unwrap();
    let secret = "adaptive-http-fixture-secret-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "adaptive-session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let state = AppState {
        vault_path: a_path,
        vault: Arc::new(Mutex::new(Some(a.clone()))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("adaptive-session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    };
    let app = create_router(state);
    let uri = format!(
        "/api/v1/objects/{}",
        STANDARD
            .encode(keys[2])
            .replace('/', "%2F")
            .replace('+', "%2B")
            .replace('=', "%3D")
    );
    let request = |method: &str, body: Body| {
        Request::builder()
            .method(method)
            .uri(&uri)
            .header("authorization", format!("Bearer {token}"))
            .body(body)
            .unwrap()
    };
    let mut upload = request("PUT", Body::from_stream(PatternBody(SIZE_BYTES)));
    upload
        .headers_mut()
        .insert("content-length", SIZE_BYTES.to_string().parse().unwrap());
    let response = app.clone().oneshot(upload).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let head = app
        .clone()
        .oneshot(request("HEAD", Body::empty()))
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], SIZE_BYTES.to_string());
    let response = app
        .clone()
        .oneshot(request("GET", Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut verified = Verify {
        byte: 0x93,
        size_bytes: 0,
    };
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame.unwrap().into_data() {
            verified.write_all(&bytes).unwrap();
        }
    }
    assert_eq!(verified.size_bytes, SIZE_BYTES);
    let mut request = request("GET", Body::empty());
    request
        .headers_mut()
        .insert("range", "bytes=52428800-53477375".parse().unwrap());
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(bytes.len(), 1024 * 1024);
    assert!(bytes.iter().all(|&byte| byte == 0x93));
    drop(app);
    std::fs::create_dir(root.join("backend")).unwrap();
    let store = Arc::new(
        DirectoryObjectStore::open(root.join("backend"), ObjectStoreLimits::default()).unwrap(),
    );
    // A store added after the writes receives every pack the writer holds.
    configure_test_store(&a, store.as_ref(), false).unwrap();
    VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    cipherfs::sync::register_store_content_source(&b, store.clone()).unwrap();
    b.fetch_missing_content().unwrap();
    for vault in [&a, &b] {
        for (index, key) in keys.iter().enumerate() {
            let mut verified = Verify {
                byte: 0x91 + index as u8,
                size_bytes: 0,
            };
            assert_eq!(
                vault.get_object_to_writer(key, &mut verified).unwrap(),
                SIZE_BYTES
            );
            assert_eq!(verified.size_bytes, SIZE_BYTES);
            assert_eq!(vault.head_object(key).unwrap().size_bytes, SIZE_BYTES);
        }
        assert_eq!(vault.list_objects().unwrap().len(), 3);
        assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
    }
    let exported = a
        .export_plaintext(root.join("plaintext"), Default::default())
        .unwrap();
    assert_eq!(exported.files, 3);
    assert!(exported.missing_content.is_empty());
    std::fs::write(
        root.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )
    .unwrap();
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info", "version": 1,
            "trust_anchor": a.init_info().unwrap().trust_anchor, "stores": a.init_info().unwrap().stores,
        }))
        .unwrap(),
    )
    .unwrap();
    let snapshot = root.join("store");
    std::fs::create_dir(&snapshot).unwrap();
    std::fs::write(
        snapshot.join("cipherfs-store.json"),
        store.read_descriptor().unwrap().unwrap(),
    )
    .unwrap();
    let mut after = None;
    loop {
        let page = store.list("", after.as_deref(), 1000).unwrap();
        for entry in page.entries {
            let name = cipherfs::sync::ObjectName::parse(&entry.name).unwrap();
            let output = snapshot.join(name.to_string());
            std::fs::create_dir_all(output.parent().unwrap()).unwrap();
            assert!(
                store
                    .get_to_writer(&name, &mut std::fs::File::create(output).unwrap())
                    .unwrap()
            );
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    index_tails::copy_open_index_tails(store.as_ref(), &snapshot).unwrap();
    a.close().unwrap();
    b.close().unwrap();
    println!(
        "objects_count=3 size_bytes={SIZE_BYTES} entry_points=rust,cli,http peer_bytewise=true"
    );
}
