//! Real HTTP S3 clients, authorization and encrypted staging regressions.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use cipherfs::sync::credential_sources::{SecretSource, SourceResult};
use s3::{Bucket, Region, creds::Credentials};
use zeroize::Zeroizing;
const ACCESS: &str = "gateway-test-application";
const SECRET: &str = "gateway-fixture-secret-not-a-real-account";

/// `length` deterministic pseudo-random bytes, different for each `seed`.
/// They do not compress, so a test that counts stored bytes keeps its
/// lengths while the writer compresses whatever it can.
fn noise(seed: u64, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    blake3::Hasher::new()
        .update(&seed.to_le_bytes())
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_s3_puts_share_normal_sized_packs() {
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    let vault = fixture.state.vault.lock().await.clone().unwrap();
    let volume = fixture._temp.path().join("volume");
    std::fs::create_dir(&volume).unwrap();
    tokio::task::spawn_blocking(move || {
        vault
            .configure_full_storage(std::slice::from_ref(&volume), 1)
            .unwrap();
        let target = cipherfs::sync::PACK_TARGET_BYTES;
        let object_count = 10_000u64;
        let unit_bytes = 46_000 + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES);
        let units_per_pack = target.div_ceil(unit_bytes);
        for index in 0..object_count {
            let data = noise(index, 46_000);
            let response = bucket.put_object(&format!("small/{index}"), &data).unwrap();
            assert_eq!(response.status_code(), 200);
            if (index + 1) % 100 == 0 {
                vault.flush_remote_pack(false).unwrap();
                assert!(vault.staged_bytes().unwrap() < 3 * target);
            }
        }
        let expected_tail_bytes = (object_count % units_per_pack) * unit_bytes;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while vault.staged_bytes().unwrap() > expected_tail_bytes
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(vault.staged_bytes().unwrap(), expected_tail_bytes);
        let mut directories = vec![volume.join("p")];
        let mut packs = Vec::new();
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    directories.push(entry.path());
                } else {
                    packs.push(entry.metadata().unwrap().len());
                }
            }
        }
        assert_eq!(packs.len() as u64, object_count / units_per_pack);
        assert!(
            packs
                .iter()
                .all(|&bytes| bytes == units_per_pack * unit_bytes)
        );
    })
    .await
    .unwrap();
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_puts_wait_for_staging_and_can_retry_after_slow_down() {
    const BODY_BYTES: usize = 46_000;
    let unit_bytes =
        BODY_BYTES as u64 + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES);
    let fixture = Fixture::new().await;
    let vault = fixture.state.vault.lock().await.clone().unwrap();
    vault.set_test_staging_capacity(0).unwrap();

    let mut writers = tokio::task::JoinSet::new();
    for index in 0..4u8 {
        let bucket = fixture.bucket();
        writers.spawn_blocking(move || {
            let path = format!("pressure/{index}");
            let url = bucket.presign_put(&path, 60, None, None).unwrap();
            let data = noise(u64::from(index), BODY_BYTES);
            let client = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(12))
                .build()
                .unwrap();
            let start = std::time::Instant::now();
            let response = client.put(&url).body(data.clone()).send().unwrap();
            let status = response.status();
            let body = response.text().unwrap();
            (path, url, data, start.elapsed(), status, body)
        });
    }
    let mut retry = Vec::new();
    while let Some(result) = writers.join_next().await {
        let (path, url, data, elapsed, status, body) = result.unwrap();
        assert_eq!(status, 503, "{body}");
        assert!(body.contains("<Code>SlowDown</Code>"), "{body}");
        assert!(elapsed >= std::time::Duration::from_secs(1));
        retry.push((path, url, data));
    }
    assert_eq!(vault.staged_bytes().unwrap(), 0);

    // Restore admission one object at a time while the retried requests wait.
    let mut writers = tokio::task::JoinSet::new();
    for (path, url, data) in retry {
        writers.spawn_blocking(move || {
            let response = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(12))
                .build()
                .unwrap()
                .put(url)
                .body(data.clone())
                .send()
                .unwrap();
            (path, data, response.status())
        });
    }
    for count in 1..=4 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        vault.set_test_staging_capacity(count * unit_bytes).unwrap();
        let (path, data, status) = writers.join_next().await.unwrap().unwrap();
        assert_eq!(status, 200);
        assert_eq!(vault.read_file(&path).unwrap(), data);
    }
    assert_eq!(vault.staged_bytes().unwrap(), 4 * unit_bytes);
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit bounded audit throughput measurement; run with --nocapture"]
async fn audit_range_throughput_measurement() {
    use cipherfs::core::audit::{AuditEntryPoint, AuditMode};
    for mode in [AuditMode::Off, AuditMode::BestEffort, AuditMode::Required] {
        let fixture = Fixture::new().await;
        let core = fixture.state.vault.lock().await.clone().unwrap();
        let mut config = core.audit_config().unwrap();
        config.mode_overrides.insert(AuditEntryPoint::S3, mode);
        core.set_audit_config(config.clone()).unwrap();
        let bucket = fixture.bucket();
        let elapsed = tokio::task::spawn_blocking(move || {
            bucket
                .put_object("measurement", &vec![0x61; 1024 * 1024])
                .unwrap();
            let mut durations = Vec::new();
            let start = std::time::Instant::now();
            for n in 0..128_u64 {
                let offset = (n % 16) * 65536;
                let request_start = std::time::Instant::now();
                let response = bucket
                    .get_object_range("measurement", offset, Some(offset + 65535))
                    .unwrap();
                assert_eq!(response.status_code(), 206);
                assert_eq!(response.as_slice(), &[0x61; 65536]);
                durations.push(request_start.elapsed().as_secs_f64() * 1000.0);
            }
            let elapsed = start.elapsed();
            durations.sort_by(f64::total_cmp);
            (elapsed, durations[64], durations[121])
        })
        .await
        .unwrap();
        core.flush_audit().unwrap();
        let status = core.audit_status().unwrap();
        assert_eq!(status.lost_events_count, 0);
        assert!(status.queued_length_bytes <= config.queue_max_bytes);
        assert!(
            status.spool_length_bytes + status.outbox_length_bytes + status.reserved_length_bytes
                <= config.spool_max_bytes
        );
        let close_start = std::time::Instant::now();
        fixture.close().await;
        println!(
            "{}",
            serde_json::json!({"entry":"s3", "mode":mode, "requests_count":128, "output_bytes":128*65536, "elapsed_ms":elapsed.0.as_secs_f64()*1000.0, "throughput_bytes_per_second":(128.0*65536.0)/elapsed.0.as_secs_f64(), "p50_ms":elapsed.1, "p95_ms":elapsed.2, "spool_length_bytes":status.spool_length_bytes, "lost_events_count":status.lost_events_count, "shutdown_ms":close_start.elapsed().as_secs_f64()*1000.0})
        );
    }
}
struct TestSource;
impl SecretSource for TestSource {
    fn read_secret(&self, _: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(SECRET.as_bytes().to_vec()))
    }
}
struct Fixture {
    gateway: Gateway,
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    state: AppState,
    _temp: tempfile::TempDir,
}
impl Fixture {
    async fn new() -> Self {
        Self::with_read_only(false).await
    }
    async fn with_read_only(read_only: bool) -> Self {
        Self::with_scope(read_only, "").await
    }
    async fn with_scope(read_only: bool, prefix: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let create = path.clone();
        tokio::task::spawn_blocking(move || {
            Vault::create(create, "password").unwrap().close().unwrap()
        })
        .await
        .unwrap();
        let state = AppState::new(path);
        crate::serve::login_owner(
            &state,
            agent_first_data::secret::SecretString::new("password"),
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut source = SecretSourceRegistry::default();
        source
            .insert("fixture".into(), Arc::new(TestSource))
            .unwrap();
        let source = Arc::new(source);
        let config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "allowed_hosts":[address.to_string()], "buckets":{"test-bucket":{"vault":"vault","prefix":prefix}},
            "applications":[{"application_id":"test","read_only":read_only,"access_key_id":ACCESS,"credential_ref":{"source":"fixture","name":"key"},"buckets":["test-bucket"]}]
        })).unwrap();
        let gateway = Gateway::new(&config, &[("vault".into(), state.clone())], source);
        let router = gateway.router(&config).unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            gateway,
            address,
            task,
            state,
            _temp: temp,
        }
    }
    fn bucket(&self) -> Box<Bucket> {
        client(self.address, SECRET)
    }
    async fn close(self) {
        self.task.abort();
        let _ = self.task.await;
        crate::serve::logout_owner(&self.state).await.unwrap();
    }
}
fn client(address: std::net::SocketAddr, secret: &str) -> Box<Bucket> {
    Bucket::new(
        "test-bucket",
        Region::Custom {
            region: "us-east-1".into(),
            endpoint: format!("http://{address}"),
        },
        Credentials::new(Some(ACCESS), Some(secret), None, None, None).unwrap(),
    )
    .unwrap()
    .with_path_style()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_object_reuses_units_and_store_packs_for_a_large_object() {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStore, VaultSyncEngine};

    let fixture = Fixture::with_scope(false, "shared").await;
    let vault = fixture.state.vault.lock().await.clone().unwrap();
    let bucket = fixture.bucket();
    let store_path = fixture._temp.path().join("copy-store");
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir(&store_path).unwrap();
        let store = DirectoryObjectStore::open(&store_path, Default::default()).unwrap();
        let sync = || {
            crate::sync::engine::configure_any_test_store(&vault, &store, false)
                .expect("configure store");
            VaultSyncEngine::new(&vault, &store)
                .with_publication_barrier(true)
                .synchronize()
                .unwrap()
        };
        let packs = || {
            let page = store.list("p/", None, 1000).unwrap();
            assert!(page.next_after.is_none());
            page.entries
                .into_iter()
                .map(|entry| (entry.name, entry.size_bytes))
                .collect::<BTreeMap<_, _>>()
        };
        let body = vec![0x5a; 64 * 1024 * 1024];
        assert_eq!(
            bucket
                .put_object("from/large", &body)
                .unwrap()
                .status_code(),
            200
        );
        assert_eq!(sync().waiting_for_content_segments, 0);
        let original = vault.head("shared/from/large").unwrap();
        let units = vault.content_units("shared/from/large").unwrap();
        let before = packs();
        assert!(!units.is_empty());
        assert!(!before.is_empty());

        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            http::HeaderValue::from_static("forbidden-bucket/from/large"),
        );
        let url = bucket
            .presign_put("denied", 60, Some(headers.clone()), None)
            .unwrap();
        let denied = reqwest::blocking::Client::new()
            .put(url)
            .headers(headers)
            .send()
            .unwrap();
        assert_eq!(denied.status(), http::StatusCode::FORBIDDEN);
        assert!(!vault.exists("shared/denied").unwrap());

        assert_eq!(
            bucket
                .copy_object_internal("from/large", "to/large")
                .unwrap(),
            200
        );
        let copied = vault.head("shared/to/large").unwrap();
        assert_ne!(copied.file, original.file);
        assert_eq!(vault.content_units("shared/to/large").unwrap(), units);
        assert_eq!(sync().uploaded_packs, 0);
        assert_eq!(packs(), before);

        assert_eq!(
            bucket.delete_object("from/large").unwrap().status_code(),
            204
        );
        assert_eq!(sync().uploaded_packs, 0);
        assert_eq!(packs(), before);
        assert_eq!(bucket.get_object("to/large").unwrap().as_slice(), body);
    })
    .await
    .unwrap();
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generic_client_upload_download_range_list_multipart_and_presign() {
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        let put = bucket.put_object("folder/file", b"0123456789").unwrap();
        assert_eq!(put.status_code(), 200);
        let first_version = put.headers()["x-amz-version-id"].clone();
        let first_etag = put.headers()["etag"].clone();
        let get = bucket.get_object("folder/file").unwrap();
        assert_eq!(get.as_slice(), b"0123456789");
        assert_eq!(get.headers()["etag"], first_etag);
        let range = bucket.get_object_range("folder/file", 2, Some(5)).unwrap();
        assert_eq!(range.status_code(), 206);
        assert_eq!(range.as_slice(), b"2345");
        let (head, status) = bucket.head_object("folder/file").unwrap();
        assert_eq!(status, 200);
        assert_eq!(head.content_length, Some(10));
        let list = bucket.list("folder/".into(), Some("/".into())).unwrap();
        assert_eq!(list[0].contents[0].key, "folder/file");
        let unicode_key = "caf\u{e9}/file space.txt";
        let typed = bucket
            .put_object_with_content_type(
                unicode_key,
                b"typed content",
                "Text/Plain; charset=utf-8",
            )
            .unwrap();
        assert_eq!(typed.status_code(), 200);
        let typed = bucket.get_object(unicode_key).unwrap();
        assert_eq!(typed.as_slice(), b"typed content");
        assert_eq!(typed.headers()["content-type"], "text/plain");
        assert_eq!(
            bucket.list("caf\u{e9}/".into(), None).unwrap()[0].contents[0].key,
            unicode_key
        );
        assert_eq!(
            bucket
                .put_object("cafe\u{301}/file space.txt", b"alias")
                .unwrap()
                .status_code(),
            400
        );

        let url = bucket.presign_get("folder/file", 60, None).unwrap();
        assert_eq!(
            reqwest::blocking::get(&url)
                .unwrap()
                .bytes()
                .unwrap()
                .as_ref(),
            b"0123456789"
        );
        let upload_url = bucket.presign_put("presigned", 60, None, None).unwrap();
        let uploaded = reqwest::blocking::Client::new()
            .put(upload_url)
            .body("presigned body")
            .send()
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        assert_eq!(
            bucket.get_object("presigned").unwrap().as_slice(),
            b"presigned body"
        );
        bucket.put_object("folder/file", b"replacement").unwrap();
        let old = bucket
            .presign_get(
                "folder/file",
                60,
                Some(std::collections::HashMap::from([(
                    "versionId".into(),
                    first_version.clone(),
                )])),
            )
            .unwrap();
        let old = reqwest::blocking::get(old).unwrap();
        assert_eq!(old.status(), 200);
        assert_eq!(old.bytes().unwrap().as_ref(), b"0123456789");
        let history = bucket
            .presign_get(
                "",
                60,
                Some(std::collections::HashMap::from([(
                    "versions".into(),
                    "".into(),
                )])),
            )
            .unwrap();
        let history = reqwest::blocking::get(history).unwrap().text().unwrap();
        assert!(history.contains(&first_version), "{history}");
        let multipart = bucket
            .initiate_multipart_upload("multipart", "application/octet-stream")
            .unwrap();
        let first = vec![0x61; 5 * 1024 * 1024];
        let p1 = bucket
            .put_multipart_chunk(
                &first,
                "multipart",
                1,
                &multipart.upload_id,
                "application/octet-stream",
            )
            .unwrap();
        let p2 = bucket
            .put_multipart_chunk(
                b"tail",
                "multipart",
                2,
                &multipart.upload_id,
                "application/octet-stream",
            )
            .unwrap();
        assert_eq!(bucket.get_object("multipart").unwrap().status_code(), 404);
        bucket
            .complete_multipart_upload("multipart", &multipart.upload_id, vec![p1, p2])
            .unwrap();
        let body = bucket.get_object("multipart").unwrap();
        assert_eq!(body.as_slice().len(), first.len() + 4);
        assert_eq!(&body.as_slice()[first.len()..], b"tail");
        let aborted = bucket
            .initiate_multipart_upload("aborted", "application/octet-stream")
            .unwrap();
        bucket.abort_upload("aborted", &aborted.upload_id).unwrap();
        bucket.delete_object("folder/file").unwrap();
        assert_eq!(bucket.get_object("folder/file").unwrap().status_code(), 404);
    })
    .await
    .unwrap();
    assert!(fixture.gateway.uploads.lock().await.is_empty());
    fixture.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_signature_host_anonymous_and_sealed_requests_are_denied() {
    let fixture = Fixture::new().await;
    let good = fixture.bucket();
    let bad = client(fixture.address, "incorrect-fixture-secret");
    let address = fixture.address;
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            bad.put_object("rejected", b"bad").unwrap().status_code(),
            403
        );
        let expired = good.presign_get("anything", 1, None).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert_eq!(reqwest::blocking::get(expired).unwrap().status(), 403);
        let url = good.presign_get("anything", 60, None).unwrap();
        let http = reqwest::blocking::Client::new();
        assert_eq!(
            http.get(&url)
                .header("host", "forged.invalid")
                .send()
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            http.get(format!("http://{address}/test-bucket/anything"))
                .send()
                .unwrap()
                .status(),
            403
        );
    })
    .await
    .unwrap();
    let _ = crate::serve::seal_owner(fixture.state.clone())
        .await
        .unwrap();
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            bucket.put_object("sealed", b"bad").unwrap().status_code(),
            503
        );
    })
    .await
    .unwrap();
    fixture.close().await;
}
#[tokio::test]
async fn encrypted_spools_roundtrip_reject_tampering_and_release_budget() {
    use std::io::Read;
    let budget = spool::Budget::new(1024 * 1024);
    let bytes = vec![0x42; 130000];
    let p = spool::Spool::receive(
        s3s::dto::StreamingBlob::from(axum::body::Bytes::from(bytes.clone())),
        Some(bytes.len() as i64),
        budget.clone(),
    )
    .await
    .unwrap();
    let mut decoded = Vec::new();
    p.reader().unwrap().read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, bytes);
    // Spool module tests exercise its private on-disk representation separately.
    drop(p);
    assert!(
        spool::Spool::receive(
            s3s::dto::StreamingBlob::from(axum::body::Bytes::from(vec![0; 1024 * 1024])),
            None,
            budget.clone()
        )
        .await
        .is_err()
    );
    assert!(
        spool::Spool::receive(
            s3s::dto::StreamingBlob::from(axum::body::Bytes::from_static(b"small")),
            None,
            budget
        )
        .await
        .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checksums_pagination_permissions_and_local_only_files() {
    let fixture = Fixture::new().await;
    fixture
        .gateway
        .run("test-bucket", |v| {
            v.set_local_only_patterns(&["private/**".into()])
                .map_err(core_error)
        })
        .await
        .unwrap();
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        let http = reqwest::blocking::Client::new();
        let bad_md5 = bucket.presign_put("bad-digest", 60, None, None).unwrap();
        let rejected = http
            .put(bad_md5)
            .header("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")
            .body("content")
            .send()
            .unwrap();
        assert_eq!(rejected.status(), 400);
        assert!(rejected.text().unwrap().contains("BadDigest"));
        assert_eq!(bucket.get_object("bad-digest").unwrap().status_code(), 404);
        bucket.put_object("private/file", b"local content").unwrap();
        assert_eq!(
            bucket.get_object("private/file").unwrap().as_slice(),
            b"local content"
        );
        for name in ["a/1", "a/2", "b", "c"] {
            bucket.put_object(name, b"body").unwrap();
        }
        let page = bucket
            .list_page("".into(), Some("/".into()), None, None, Some(2))
            .unwrap()
            .0;
        assert_eq!(page.common_prefixes.unwrap()[0].prefix, "a/");
        assert!(page.is_truncated);
        let page2 = bucket
            .list_page(
                "".into(),
                Some("/".into()),
                page.next_continuation_token,
                None,
                Some(2),
            )
            .unwrap()
            .0;
        assert!(!page2.contents.iter().any(|o| o.key == "b"));
        let wrong_region = bucket
            .presign_get("b", 60, None)
            .unwrap()
            .replace("us-east-1", "eu-west-1");
        assert!(!http.get(wrong_region).send().unwrap().status().is_success());
    })
    .await
    .unwrap();
    fixture
        .gateway
        .run("test-bucket", |v| {
            assert!(v.head("private/file").unwrap().local_only);
            Ok(())
        })
        .await
        .unwrap();
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealing_cancels_an_incomplete_body_without_publishing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    let url = tokio::task::spawn_blocking(move || {
        bucket.presign_put("incomplete", 60, None, None).unwrap()
    })
    .await
    .unwrap();
    let uri: http::Uri = url.parse().unwrap();
    let mut stream = tokio::net::TcpStream::connect(fixture.address)
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 200000\r\n\r\n",
                uri.path_and_query().unwrap(),
                fixture.address
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&vec![0x37; 100000]).await.unwrap();
    // Wait for authoritative admission, rather than a timing-only sleep.
    let state = fixture.state.clone();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if !state.uploads.is_idle() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::serve::seal_owner(fixture.state.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    // Sealing may already have closed the connection; Windows reports that
    // reset here instead of on the read below.
    let _ = stream.shutdown().await;
    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut response),
    )
    .await;
    crate::serve::login_owner(
        &fixture.state,
        agent_first_data::secret::SecretString::new("password"),
    )
    .await
    .unwrap();
    fixture
        .gateway
        .run("test-bucket", |v| {
            assert!(v.head("incomplete").is_err());
            Ok(())
        })
        .await
        .unwrap();
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_only_application_cannot_write_or_access_another_bucket() {
    let fixture = Fixture::with_read_only(true).await;
    fixture
        .gateway
        .run("test-bucket", |v| {
            v.write_file("existing", b"readable").map_err(core_error)
        })
        .await
        .unwrap();
    let bucket = fixture.bucket();
    let other = Bucket::new(
        "forbidden-bucket",
        bucket.region(),
        bucket.credentials().unwrap(),
    )
    .unwrap()
    .with_path_style();
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            bucket.get_object("existing").unwrap().as_slice(),
            b"readable"
        );
        assert_eq!(
            bucket.put_object("denied", b"write").unwrap().status_code(),
            403
        );
        assert_eq!(bucket.delete_object("existing").unwrap().status_code(), 403);
        assert_eq!(other.get_object("existing").unwrap().status_code(), 403);
    })
    .await
    .unwrap();
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealing_drains_idle_multipart_keys_and_a_backpressured_download() {
    use s3s::{S3, S3Request, dto::GetObjectInput};
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    let upload_id = tokio::task::spawn_blocking(move || {
        bucket
            .put_object("large", &vec![0x45; 2 * 1024 * 1024])
            .unwrap();
        let upload = bucket
            .initiate_multipart_upload("unfinished", "application/octet-stream")
            .unwrap();
        bucket
            .put_multipart_chunk(
                b"part",
                "unfinished",
                1,
                &upload.upload_id,
                "application/octet-stream",
            )
            .unwrap();
        upload.upload_id
    })
    .await
    .unwrap();
    assert!(
        fixture
            .gateway
            .uploads
            .lock()
            .await
            .contains_key(&upload_id)
    );
    let response = S3::get_object(
        &fixture.gateway,
        S3Request {
            input: GetObjectInput {
                bucket: "test-bucket".into(),
                key: "large".into(),
                ..Default::default()
            },
            method: http::Method::GET,
            uri: "/test-bucket/large".parse().unwrap(),
            headers: Default::default(),
            extensions: Default::default(),
            credentials: None,
            region: None,
            service: None,
            trailing_headers: None,
        },
    )
    .await
    .unwrap();
    // Keep the body alive without polling it: the bounded producer fills its queue.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::serve::seal_owner(fixture.state.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(fixture.gateway.uploads.lock().await.is_empty());
    assert!(fixture.state.uploads.is_idle());
    drop(response);
    fixture.close().await;
}

#[test]
fn configuration_rejects_public_http_unknown_vaults_and_inline_secrets() {
    // Vault paths must be absolute; "/tmp" is not on Windows.
    let vault_path = std::env::temp_dir().join("test-vault");
    let base = serde_json::json!({
        "vaults":[{"name":"vault","vault_path":vault_path}],
        "secret_sources":{"fixture":{"kind":"environment"}},
        "s3_gateway":{"listen_address":"127.0.0.1:9000","allowed_hosts":["localhost:9000"],"buckets":{"test-bucket":{"vault":"vault"}},
        "applications":[{"application_id":"test","access_key_id":ACCESS,"credential_ref":{"source":"fixture","name":"S3_KEY"},"buckets":["test-bucket"]}]}
    });
    let config: crate::serve::daemon::ServeConfig = serde_json::from_value(base.clone()).unwrap();
    config.validate().unwrap();
    for (path, value) in [
        (
            "/s3_gateway/listen_address",
            serde_json::json!("0.0.0.0:9000"),
        ),
        (
            "/s3_gateway/buckets/test-bucket/vault",
            serde_json::json!("missing"),
        ),
        (
            "/s3_gateway/allowed_hosts",
            serde_json::json!(["*.example.com"]),
        ),
        (
            "/s3_gateway/applications/0/credential_ref/source",
            serde_json::json!("missing"),
        ),
    ] {
        let mut invalid = base.clone();
        *invalid.pointer_mut(path).unwrap() = value;
        let parsed: crate::serve::daemon::ServeConfig = serde_json::from_value(invalid).unwrap();
        assert!(parsed.validate().is_err());
    }
    let mut inline = base;
    inline["s3_gateway"]["applications"][0]["secret_key"] = serde_json::json!(SECRET);
    assert!(serde_json::from_value::<crate::serve::daemon::ServeConfig>(inline).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_daemon_uses_fresh_file_credentials_and_drains_its_s3_listener() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault");
    let create = path.clone();
    tokio::task::spawn_blocking(move || {
        Vault::create(create, "password").unwrap().close().unwrap()
    })
    .await
    .unwrap();
    let secrets = temp.path().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    let secret_file = secrets.join("application");
    std::fs::write(&secret_file, SECRET).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserve.local_addr().unwrap();
    drop(reserve);
    let config: crate::serve::daemon::ServeConfig = serde_json::from_value(serde_json::json!({
        "vaults":[{"name":"vault","vault_path":path}],
        "secret_sources":{"fixture":{"kind":"files","directory_path":secrets}},
        "s3_gateway":{"listen_address":address.to_string(),"allowed_hosts":[address.to_string()],"buckets":{"test-bucket":{"vault":"vault"}},
        "applications":[{"application_id":"test","access_key_id":ACCESS,"credential_ref":{"source":"fixture","name":"application"},"buckets":["test-bucket"]}]}
    })).unwrap();
    let daemon = crate::serve::daemon::Daemon::start(config, Default::default())
        .await
        .unwrap();
    assert_eq!(daemon.s3_listener_address().unwrap(), Some(address));
    let state = daemon.states().next().unwrap().clone();
    crate::serve::login_owner(
        &state,
        agent_first_data::secret::SecretString::new("password"),
    )
    .await
    .unwrap();
    let (stop, signal) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(daemon.run(async {
        let _ = signal.await;
    }));
    let before = client(address, SECRET);
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            before
                .put_object("from-daemon", b"body")
                .unwrap()
                .status_code(),
            200
        )
    })
    .await
    .unwrap();
    let rotated = "rotated-gateway-fixture-secret";
    std::fs::write(secret_file, rotated).unwrap();
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            client(address, SECRET)
                .get_object("from-daemon")
                .unwrap()
                .status_code(),
            403
        );
        assert_eq!(
            client(address, rotated)
                .get_object("from-daemon")
                .unwrap()
                .as_slice(),
            b"body"
        );
    })
    .await
    .unwrap();
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_trace_does_not_log_keys_queries_or_credentials() {
    use tower::ServiceExt;
    #[derive(Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    let canary = "private-gateway-log-canary";
    let url = tokio::task::spawn_blocking(move || bucket.presign_get(canary, 60, None).unwrap())
        .await
        .unwrap();
    let uri: http::Uri = url.parse().unwrap();
    let config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "allowed_hosts":[fixture.address.to_string()],"buckets":{"test-bucket":{"vault":"vault"}},
        "applications":[{"application_id":"test","access_key_id":ACCESS,"credential_ref":{"source":"fixture","name":"key"},"buckets":["test-bucket"]}]
    })).unwrap();
    let router = fixture.gateway.router(&config).unwrap();
    let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = Capture(logs.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || capture.clone())
        .finish();
    let request = http::Request::builder()
        .uri(uri.path_and_query().unwrap().as_str())
        .header("host", fixture.address.to_string())
        .body(Body::empty())
        .unwrap();
    let response = router
        .oneshot(request)
        .with_subscriber(subscriber)
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let log = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    for private in [
        canary,
        SECRET,
        ACCESS,
        "X-Amz-Signature",
        "X-Amz-Credential",
    ] {
        assert!(!log.contains(private), "{log}");
    }
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefix_buckets_isolate_history() {
    let fixture = Fixture::with_scope(false, "scope").await;
    let outside = fixture
        .gateway
        .run("test-bucket", |v| {
            v.write_file("outside", b"outside").map_err(core_error)?;
            Ok(v.head("outside").map_err(core_error)?.version.to_string())
        })
        .await
        .unwrap();
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        let result = bucket.put_object("file", b"hello").unwrap();
        assert_eq!(result.status_code(), 200);
        let expected = result.headers()["etag"].clone();
        assert_eq!(
            bucket.get_object("file").unwrap().headers()["etag"],
            expected
        );
        let list = bucket.list("".into(), None).unwrap();
        assert_eq!(list[0].contents.len(), 1);
        assert_eq!(list[0].contents[0].key, "file");
        let old = result.headers()["x-amz-version-id"].clone();
        bucket.put_object("file", b"new").unwrap();
        let historical = bucket
            .presign_get(
                "file",
                60,
                Some(std::collections::HashMap::from([("versionId".into(), old)])),
            )
            .unwrap();
        let response = reqwest::blocking::get(historical).unwrap();
        assert_eq!(response.headers()["etag"], expected);
        let denied = bucket
            .presign_get(
                "file",
                60,
                Some(std::collections::HashMap::from([(
                    "versionId".into(),
                    outside.clone(),
                )])),
            )
            .unwrap();
        assert_eq!(reqwest::blocking::get(denied).unwrap().status(), 404);
        for marker in [outside, VersionId([0xed; 32]).to_string()] {
            let url = bucket
                .presign_get(
                    "",
                    60,
                    Some(std::collections::HashMap::from([
                        ("versions".into(), "".into()),
                        ("key-marker".into(), "file".into()),
                        ("version-id-marker".into(), marker),
                    ])),
                )
                .unwrap();
            assert_eq!(reqwest::blocking::get(url).unwrap().status(), 400);
        }
        let joined = bucket
            .initiate_multipart_upload("joined", "application/octet-stream")
            .unwrap();
        let part = bucket
            .put_multipart_chunk(
                b"hello",
                "joined",
                1,
                &joined.upload_id,
                "application/octet-stream",
            )
            .unwrap();
        bucket
            .complete_multipart_upload("joined", &joined.upload_id, vec![part])
            .unwrap();
        let versions = bucket
            .presign_get(
                "",
                60,
                Some(std::collections::HashMap::from([(
                    "versions".into(),
                    "".into(),
                )])),
            )
            .unwrap();
        let versions = reqwest::blocking::get(versions).unwrap().text().unwrap();
        assert!(versions.contains("<Key>file</Key>"));
        assert!(!versions.contains("outside"));
        assert!(!versions.contains("scope/"));
    })
    .await
    .unwrap();
    fixture
        .gateway
        .run("test-bucket", |v| {
            assert_eq!(v.read_file("scope/file").unwrap(), b"new");
            assert!(v.head("file").is_err());
            Ok(())
        })
        .await
        .unwrap();
    fixture.close().await;
}

fn exchange_heads(left: &Vault, right: &Vault) {
    left.add_content_source(right.cached_ciphertext_source().unwrap())
        .unwrap();
    right
        .add_content_source(left.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut changed = false;
        for (from, to) in [(left, right), (right, left)] {
            let frontier = to
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|s| (s.device, s.seq))
                .collect::<Vec<_>>();
            for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
                changed |=
                    to.import_segment(&bytes).unwrap() == cipherfs::core::ImportOutcome::Imported;
            }
        }
        if !changed {
            return;
        }
    }
    panic!("Conflicting devices did not converge");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_heads_are_listed_and_read_at_the_effective_key_after_a_move() {
    let fixture = Fixture::new().await;
    let peer_root = tempfile::tempdir().unwrap();
    let path = peer_root.path().join("peer");
    let (peer, heads) = fixture
        .gateway
        .run("test-bucket", move |v| {
            v.write_file("initial", b"base").unwrap();
            let pending = cipherfs::core::vault::PendingDevice::new("peer").unwrap();
            let bundle = v.enroll_device(&pending.request().unwrap()).unwrap();
            let peer = pending
                .complete(
                    path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
                .unwrap();
            exchange_heads(v, &peer);
            v.move_file("initial", "effective").unwrap();
            let moved = v.head("effective").unwrap().version;
            peer.write_file("initial", b"edited").unwrap();
            let edited = peer.head("initial").unwrap().version;
            exchange_heads(v, &peer);
            assert_eq!(v.head("effective").unwrap().heads.len(), 2);
            Ok((
                peer,
                vec![
                    (moved.to_string(), b"base".to_vec()),
                    (edited.to_string(), b"edited".to_vec()),
                ],
            ))
        })
        .await
        .unwrap();
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        let list_url = bucket
            .presign_get(
                "",
                60,
                Some(std::collections::HashMap::from([
                    ("versions".into(), "".into()),
                    ("prefix".into(), "effective".into()),
                ])),
            )
            .unwrap();
        let list = reqwest::blocking::get(list_url).unwrap().text().unwrap();
        for (version, expected) in heads {
            assert!(list.contains(&version), "{list}");
            let url = bucket
                .presign_get(
                    "effective",
                    60,
                    Some(std::collections::HashMap::from([(
                        "versionId".into(),
                        version,
                    )])),
                )
                .unwrap();
            let response = reqwest::blocking::get(url).unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.bytes().unwrap().as_ref(), expected);
        }
    })
    .await
    .unwrap();
    fixture.close().await;
    drop(peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_audit_uses_verified_s3_identity_plaintext_boundaries_and_unknown_denials() {
    use cipherfs::core::audit::{
        AuditEventKind as K, AuditIdentityAssurance as A, AuditIdentitySource as S,
        AuditOperation as O, AuditOperationLayer as L, AuditResult as R,
    };
    let fixture = Fixture::new().await;
    let bucket = fixture.bucket();
    let bad = client(fixture.address, "wrong-signature-secret");
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            bucket
                .put_object("PRIVATE_S3_PATH_CANARY", b"PRIVATE_S3_BODY_CANARY")
                .unwrap()
                .status_code(),
            200
        );
        let range = bucket
            .get_object_range("PRIVATE_S3_PATH_CANARY", 2, Some(6))
            .unwrap();
        assert_eq!(range.as_slice(), b"IVATE");
        assert_eq!(
            bad.get_object("PRIVATE_S3_PATH_CANARY")
                .unwrap()
                .status_code(),
            403
        );
    })
    .await
    .unwrap();
    let core = fixture.state.vault.lock().await.as_ref().unwrap().clone();
    let events = tokio::task::spawn_blocking(move || {
        core.local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, bytes)| core.decode_audit_segment(&bytes).unwrap().events)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let read = events
        .iter()
        .find(|e| {
            e.operation == O::Read
                && e.operation_layer == L::Frontend
                && e.event_kind == K::OperationProgress
                && e.output_bytes == Some(5)
        })
        .unwrap();
    assert_eq!(read.actor.application_id.as_deref(), Some("test"));
    assert_eq!(read.actor.identity_source, S::SigV4);
    assert_eq!(read.actor.identity_assurance, A::Authenticated);
    let read_start = events
        .iter()
        .find(|e| e.operation_id == read.operation_id && e.event_kind == K::OperationStarted)
        .unwrap();
    let read_finish = events
        .iter()
        .find(|e| e.operation_id == read.operation_id && e.event_kind == K::OperationFinished)
        .unwrap();
    assert_eq!(read_start.operation_layer, L::Frontend);
    assert_eq!(read_finish.operation_layer, L::Frontend);
    assert!(read.file_id.is_some() && read.version_id.is_some());
    assert_eq!(read_finish.file_id, read.file_id);
    assert_eq!(read_finish.version_id, read.version_id);
    assert!(
        !events
            .iter()
            .any(|e| e.operation == O::Read && e.operation_layer == L::Core)
    );
    let write = events
        .iter()
        .find(|e| {
            e.operation == O::Write
                && e.operation_layer == L::Frontend
                && e.event_kind == K::OperationFinished
        })
        .unwrap();
    assert_eq!(write.input_bytes, Some(22));
    assert!(write.file_id.is_some());
    assert!(write.version_id.is_some());
    assert_eq!(read.file_id, write.file_id);
    assert_eq!(read.version_id, write.version_id);
    let committed = events
        .iter()
        .find(|e| e.operation_id == write.operation_id && e.event_kind == K::OperationCommitted)
        .unwrap();
    assert_eq!(committed.operation_layer, L::Frontend);
    assert_eq!(committed.file_id, write.file_id);
    assert_eq!(committed.version_id, write.version_id);
    let denied = events
        .iter()
        .find(|e| e.result == R::Denied && e.actor.identity_source == S::Unknown)
        .unwrap();
    assert_eq!(denied.actor.identity_assurance, A::Unknown);
    assert_eq!(denied.actor.application_id, None);
    assert_eq!(denied.actor.credential_ref, None);
    assert_eq!(denied.file_id, None);
    let encoded = serde_json::to_string(&events).unwrap();
    for private in [
        "CANARY",
        SECRET,
        ACCESS,
        "X-Amz-Signature",
        "wrong-signature-secret",
    ] {
        assert!(!encoded.contains(private));
    }
    fixture.close().await;
}

// MinIO always requests encoding-type=url, including for plain ASCII keys.
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn url_encoded_listings_preserve_raw_pagination_and_scope() {
    let fixture = Fixture::with_scope(false, "tenant").await;
    let bucket = fixture.bucket();
    tokio::task::spawn_blocking(move || {
        use std::collections::HashMap;
        let http = reqwest::blocking::Client::new();
        let first = "folder/a +%:雪";
        for name in [first, "folder/b", "folder/c/deep"] {
            assert_eq!(bucket.put_object(name, b"body").unwrap().status_code(), 200);
        }
        let request = |queries: &[(&str, &str)]| {
            let queries = queries
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<HashMap<_, _>>();
            http.get(bucket.presign_get("", 60, Some(queries)).unwrap())
                .send()
                .unwrap()
        };
        let response = request(&[
            ("list-type", "2"),
            ("encoding-type", "url"),
            ("prefix", "folder/"),
            ("start-after", "folder/0"),
            ("max-keys", "1"),
        ]);
        assert_eq!(response.status(), 200);
        let xml = response.text().unwrap();
        assert!(xml.contains("<EncodingType>url</EncodingType>"), "{xml}");
        assert!(
            xml.contains("<Key>folder%2Fa%20%2B%25%3A%E9%9B%AA</Key>"),
            "{xml}"
        );
        assert!(xml.contains("<Prefix>folder%2F</Prefix>"), "{xml}");
        assert!(xml.contains("<StartAfter>folder%2F0</StartAfter>"), "{xml}");
        // V2 tokens remain opaque transport values, not percent-encoded names.
        assert!(
            xml.contains(&format!(
                "<NextContinuationToken>{first}</NextContinuationToken>"
            )),
            "{xml}"
        );
        let response = request(&[
            ("list-type", "2"),
            ("encoding-type", "url"),
            ("prefix", "folder/"),
            ("continuation-token", first),
            ("max-keys", "1"),
        ]);
        assert_eq!(response.status(), 200);
        assert!(response.text().unwrap().contains("<Key>folder%2Fb</Key>"));
        let response = request(&[
            ("list-type", "2"),
            ("encoding-type", "url"),
            ("prefix", "folder/"),
            ("delimiter", "/"),
        ]);
        let xml = response.text().unwrap();
        assert!(xml.contains("<Delimiter>%2F</Delimiter>"), "{xml}");
        assert!(
            xml.contains("<CommonPrefixes><Prefix>folder%2Fc%2F</Prefix></CommonPrefixes>"),
            "{xml}"
        );
        let response = request(&[
            ("encoding-type", "url"),
            ("prefix", "folder/"),
            ("marker", "folder/0"),
            ("max-keys", "1"),
        ]);
        assert_eq!(response.status(), 200);
        let xml = response.text().unwrap();
        assert!(xml.contains("<EncodingType>url</EncodingType>"), "{xml}");
        assert!(xml.contains("<Marker>folder%2F0</Marker>"), "{xml}");
        assert!(
            xml.contains("<NextMarker>folder%2Fa%20%2B%25%3A%E9%9B%AA</NextMarker>"),
            "{xml}"
        );
        let response = request(&[("list-type", "2"), ("prefix", "folder/")]);
        assert_eq!(response.status(), 200);
        let xml = response.text().unwrap();
        assert!(xml.contains(&format!("<Key>{first}</Key>")), "{xml}");
        assert!(!xml.contains("<EncodingType>"));
        for list_type in ["", "2"] {
            let response = if list_type.is_empty() {
                request(&[("encoding-type", "gzip")])
            } else {
                request(&[("list-type", list_type), ("encoding-type", "gzip")])
            };
            assert_eq!(response.status(), 400);
            assert!(response.text().unwrap().contains("InvalidArgument"));
        }
    })
    .await
    .unwrap();
    fixture.close().await;
}

#[test]
fn late_flat_listing_scans_the_namespace_once() {
    const CHILD: &str = "CIPHERFS_S3_LATE_LIST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "serve::s3_gateway::tests::late_flat_listing_scans_the_namespace_once",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    // Isolate process-wide work counters from the other HTTP test workers.
    const COUNT: usize = 2050;
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "public-list-fixture").unwrap();
    for index in 0..COUNT {
        vault
            .write_file(&format!("items/{index:04}"), b"body")
            .unwrap();
    }
    let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
    let result = objects::list(
        &vault,
        s3s::dto::ListObjectsV2Input {
            bucket: "test-bucket".into(),
            prefix: Some("items/".into()),
            start_after: Some("items/2047".into()),
            max_keys: Some(1000),
            ..Default::default()
        },
        "",
    )
    .unwrap();
    let work = measurement.finish();
    assert_eq!(
        result
            .contents
            .unwrap()
            .iter()
            .map(|row| row.key.as_deref().unwrap())
            .collect::<Vec<_>>(),
        vec!["items/2048", "items/2049"]
    );
    assert!(
        work.metadata_scan_row_read_count < (COUNT * 2) as u64,
        "Late listing rescanned earlier Core pages: {work:?}"
    );
    let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
    let first = objects::list(
        &vault,
        s3s::dto::ListObjectsV2Input {
            bucket: "test-bucket".into(),
            prefix: Some("items/".into()),
            max_keys: Some(2),
            ..Default::default()
        },
        "",
    )
    .unwrap();
    let first_work = measurement.finish();
    assert_eq!(first.contents.unwrap().len(), 2);
    assert!(
        first_work.metadata_scan_row_read_count < (COUNT * 2) as u64,
        "First listing materialized metadata outside its page: {first_work:?}"
    );
    vault.close().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_put_waits_for_only_its_business_commit() {
    const NAME: &str = "serve::s3_gateway::tests::default_put_waits_for_only_its_business_commit";
    if std::env::var("CIPHERFS_S3_PUT_WORK_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_S3_PUT_WORK_CHILD", NAME)
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fixture = Fixture::new().await;
    let core = fixture.state.vault.lock().await.clone().unwrap();
    let config = core.audit_config().unwrap();
    assert!(
        !config
            .mode_overrides
            .contains_key(&cipherfs::core::audit::AuditEntryPoint::S3)
    );
    assert_eq!(
        config.mode(cipherfs::core::audit::AuditEntryPoint::S3),
        cipherfs::core::audit::AuditMode::BestEffort
    );
    core.flush_audit().unwrap();
    let bucket = fixture.bucket();
    let work = tokio::task::spawn_blocking(move || {
        let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
        assert_eq!(
            bucket
                .put_object("measured", b"body")
                .unwrap()
                .status_code(),
            200
        );
        measurement.finish()
    })
    .await
    .unwrap();
    println!("default_put: {work:?}");
    assert_eq!(work.metadata_commit_count, 1);
    assert_eq!(work.audit_commit_count, 0);
    assert_eq!(work.pack_fsync_count, 1);
    core.flush_audit().unwrap();
    assert_eq!(core.audit_status().unwrap().lost_events_count, 0);
    let events = core
        .pending_audit_objects(128)
        .unwrap()
        .into_iter()
        .flat_map(|(_, bytes)| core.decode_audit_segment(&bytes).unwrap().events)
        .filter(|event| event.operation == cipherfs::core::audit::AuditOperation::Write)
        .collect::<Vec<_>>();
    assert_eq!(
        events
            .iter()
            .filter(
                |event| event.event_kind == cipherfs::core::audit::AuditEventKind::OperationStarted
            )
            .count(),
        1
    );
    assert!(
        events
            .iter()
            .all(|event| event.operation_layer
                == cipherfs::core::audit::AuditOperationLayer::Frontend)
    );
    let committed = events
        .iter()
        .find(|event| event.event_kind == cipherfs::core::audit::AuditEventKind::OperationCommitted)
        .unwrap();
    let finished = events
        .iter()
        .find(|event| event.event_kind == cipherfs::core::audit::AuditEventKind::OperationFinished)
        .unwrap();
    assert_eq!(committed.operation_id, finished.operation_id);
    assert_eq!(committed.file_id, finished.file_id);
    assert_eq!(committed.version_id, finished.version_id);
    fixture.close().await;
}

/// Content compression T5, load B: one input file of the object-size run.
/// Every 4 KiB block repeats its own 400 B fragment (about 1/10), so no two
/// blocks of any file match. `examples/core/object_size_inputs.rs` writes
/// the same bytes to disk for the CLI and mount entries.
fn object_size_input(file: u64) -> Vec<u8> {
    const FILE_BYTES: usize = 5 * 1024 * 1024;
    const BLOCK_BYTES: usize = 4096;
    const FRAGMENT_BYTES: usize = 400;
    let mut body = vec![0; FILE_BYTES];
    for (block, chunk) in body.chunks_mut(BLOCK_BYTES).enumerate() {
        let mut hasher = blake3::Hasher::new_derive_key("cipherfs t5 object size v1");
        hasher.update(&file.to_le_bytes());
        hasher.update(&(block as u64).to_le_bytes());
        hasher.finalize_xof().fill(&mut chunk[..FRAGMENT_BYTES]);
        let mut position = FRAGMENT_BYTES;
        while position < BLOCK_BYTES {
            let take = FRAGMENT_BYTES.min(BLOCK_BYTES - position);
            chunk.copy_within(..take, position);
            position += take;
        }
    }
    body
}

/// T5 load B through the S3 front door: 100 different 5 MiB files into an
/// empty vault, one synchronization to a directory store at the end of the
/// batch, then every data pack listed and every file read back. Run with
/// `--ignored --nocapture object_size`; it prints one JSON line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "T5 measurement; run with --ignored --nocapture"]
async fn object_size_s3_front_door() {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStore, VaultSyncEngine};

    let fixture = Fixture::new().await;
    let vault = fixture.state.vault.lock().await.clone().unwrap();
    let bucket = fixture.bucket();
    let store_path = fixture._temp.path().join("object-size-store");
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir(&store_path).unwrap();
        let store = DirectoryObjectStore::open(&store_path, Default::default()).unwrap();
        let mut digests = Vec::new();
        for file in 0..100u64 {
            let body = object_size_input(file);
            digests.push(blake3::hash(&body));
            let response = bucket
                .put_object(&format!("inputs/{file:03}"), &body)
                .unwrap();
            assert_eq!(response.status_code(), 200);
        }
        crate::sync::engine::configure_any_test_store(&vault, &store, false).unwrap();
        let report = VaultSyncEngine::new(&vault, &store)
            .with_publication_barrier(true)
            .synchronize()
            .unwrap();
        assert_eq!(report.waiting_for_content_segments, 0);
        let mut packs = Vec::new();
        let mut after = None;
        loop {
            let page = store.list("p/", after.as_deref(), 1000).unwrap();
            packs.extend(page.entries.iter().map(|entry| entry.size_bytes));
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        for (file, digest) in digests.iter().enumerate() {
            let read = bucket.get_object(&format!("inputs/{file:03}")).unwrap();
            assert_eq!(blake3::hash(read.as_slice()), *digest);
        }
        packs.sort_unstable();
        println!(
            "{}",
            serde_json::json!({
                "event": "object_size",
                "entry": "s3",
                "files_count": 100,
                "plain_bytes": 100 * 5 * 1024 * 1024,
                "packs_count": packs.len(),
                "packs_total_bytes": packs.iter().sum::<u64>(),
                "packs_below_4_mib_count": packs.iter().filter(|&&size| size < 4 * 1024 * 1024).count(),
                "pack_sizes_bytes": packs,
                "read_back_matches": true,
            })
        );
    })
    .await
    .unwrap();
    fixture.close().await;
}
