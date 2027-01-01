//! Vault synchronization through rust-s3 and a loopback S3 service with no
//! conditional writes: index and content travel only through the bucket.
#![cfg(feature = "s3")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use cipherfs::core::Vault;
use cipherfs::sync::{
    MAX_OBJECT_SIZE_BYTES, ObjectStoreLimits, S3Config, S3ObjectStore, VaultSyncEngine,
    register_store_content_source,
};
use configured_store::configure_test_store;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Default)]
struct ServiceState {
    objects: BTreeMap<String, Vec<u8>>,
    truncate_next_segment_get: bool,
    conditional_headers_seen: usize,
    puts: usize,
    pack_puts: usize,
    range_gets: usize,
    pack_gate: Option<Arc<PackGate>>,
    pack_chunk_delay: Option<Duration>,
    upload_delay: Option<Duration>,
}

#[derive(Default)]
struct PackGate {
    phase: Mutex<(usize, bool)>,
    changed: Condvar,
    after_header: bool,
}

impl PackGate {
    fn wait_request(&self) {
        self.wait_requests(1);
    }

    fn wait_requests(&self, count: usize) {
        let phase = self.phase.lock().unwrap();
        let (phase, _) = self
            .changed
            .wait_timeout_while(phase, Duration::from_secs(5), |phase| phase.0 < count)
            .unwrap();
        assert!(phase.0 >= count, "pack request was not received");
    }

    fn hold(&self) {
        let mut phase = self.phase.lock().unwrap();
        phase.0 += 1;
        self.changed.notify_all();
        drop(self.changed.wait_while(phase, |phase| !phase.1).unwrap());
    }

    fn release(&self) {
        self.phase.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

fn pack_response(
    stream: &mut TcpStream,
    header: &str,
    body: &[u8],
    gate: Option<Arc<PackGate>>,
    delay: Option<Duration>,
) {
    let _ = stream.write_all(header.as_bytes());
    if let Some(gate) = gate.filter(|gate| gate.after_header) {
        gate.hold();
    }
    for part in body.chunks(body.len().div_ceil(8).max(1)) {
        if stream.write_all(part).is_err() {
            return;
        }
        if let Some(delay) = delay {
            thread::sleep(delay);
        }
    }
}

struct S3Service {
    state: Arc<Mutex<ServiceState>>,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
    config: S3Config,
}

impl S3Service {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(ServiceState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let server_state = Arc::clone(&state);
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let mut workers = Vec::new();
            while !server_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(3)))
                            .unwrap();
                        let state = Arc::clone(&server_state);
                        workers.push(thread::spawn(move || serve(&mut stream, &state)));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("loopback accept failed: {error}"),
                }
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            state,
            stop,
            server: Some(server),
            config: S3Config {
                bucket: "test-bucket".to_owned(),
                access_key: "fixture-key".to_owned(),
                secret_key: "fixture-secret".to_owned(),
                endpoint: Some(format!("http://{address}")),
                prefix: Some("vault".to_owned()),
                use_tls: false,
                ..Default::default()
            },
        }
    }

    fn store(&self) -> S3ObjectStore {
        S3ObjectStore::new(&self.config, ObjectStoreLimits::default()).unwrap()
    }
}

impl Drop for S3Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.server.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

fn respond(stream: &mut TcpStream, status_code: u16, body: &[u8], declared: usize) {
    let mut response = format!(
        "HTTP/1.1 {status_code} fixture\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    response.extend_from_slice(body);
    let _ = stream.write_all(&response);
}

fn serve(stream: &mut TcpStream, service_state: &Mutex<ServiceState>) {
    let mut request = Vec::new();
    let mut buffer = [0; 8192];
    let header_end = loop {
        let count = stream.read(&mut buffer).unwrap();
        // Cancelling an outgoing request may close an accepted connection
        // before it sends any HTTP bytes. No request reached the service.
        if count == 0 && request.is_empty() {
            return;
        }
        assert_ne!(
            count,
            0,
            "request ended before its headers ({} bytes received)",
            request.len()
        );
        request.extend_from_slice(&buffer[..count]);
        if let Some(offset) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break offset + 4;
        }
    };
    let header = std::str::from_utf8(&request[..header_end]).unwrap();
    let headers: BTreeMap<_, _> = header
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let size_bytes: usize = headers
        .get("content-length")
        .map(|value| value.parse().unwrap())
        .unwrap_or(0);
    assert!(size_bytes as u64 <= MAX_OBJECT_SIZE_BYTES);
    let mut first_line = header.lines().next().unwrap().split_whitespace();
    let method = first_line.next().unwrap().to_owned();
    let target = first_line.next().unwrap().to_owned();
    if method == "PUT" && target.contains("/vault/p/") {
        if let Some(delay) = service_state.lock().unwrap().upload_delay {
            thread::sleep(delay);
        }
    }
    while request.len() < header_end + size_bytes {
        let count = stream.read(&mut buffer).unwrap();
        assert_ne!(count, 0, "request body was truncated");
        request.extend_from_slice(&buffer[..count]);
    }
    let url = reqwest::Url::parse(&format!("http://fixture{target}")).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    let key = url.path().strip_prefix("/test-bucket/").unwrap().to_owned();
    let mut state = service_state.lock().unwrap();
    if headers.contains_key("if-match") || headers.contains_key("if-none-match") {
        state.conditional_headers_seen += 1;
    }
    if method == "GET" && query.get("list-type").is_some_and(|value| value == "2") {
        let prefix = query.get("prefix").unwrap();
        let start_after = query.get("start-after");
        let max_keys: usize = query.get("max-keys").unwrap().parse().unwrap();
        let entries: Vec<_> = state
            .objects
            .iter()
            .filter(|(key, _)| {
                key.starts_with(prefix) && start_after.is_none_or(|after| *key > after)
            })
            .take(max_keys + 1)
            .collect();
        let truncated = entries.len() > max_keys;
        let contents: String = entries
            .into_iter()
            .take(max_keys)
            .map(|(key, body)| format!(
                "<Contents><Key>{key}</Key><LastModified>2026-10-04T00:00:00Z</LastModified><Size>{}</Size></Contents>",
                body.len()
            ))
            .collect();
        let body = format!(
            "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>test-bucket</Name><Prefix>{prefix}</Prefix><IsTruncated>{truncated}</IsTruncated>{contents}</ListBucketResult>"
        );
        respond(stream, 200, body.as_bytes(), body.len());
        return;
    }
    assert!(key.starts_with("vault/"));
    if method == "GET" && key.starts_with("vault/p/") {
        if let Some(gate) = state.pack_gate.clone().filter(|gate| !gate.after_header) {
            drop(state);
            gate.hold();
            state = service_state.lock().unwrap();
        }
    }
    match method.as_str() {
        "PUT" => {
            state.puts += 1;
            if key.starts_with("vault/p/") {
                state.pack_puts += 1;
            }
            state.objects.insert(key, request[header_end..].to_vec());
            respond(stream, 200, b"", 0);
        }
        "GET" => {
            let Some(body) = state.objects.get(&key).cloned() else {
                respond(stream, 404, b"", 0);
                return;
            };
            if key.starts_with("vault/i/") && state.truncate_next_segment_get {
                // A complete HTTP response carrying an incomplete object, as an
                // eventually consistent provider might return.
                state.truncate_next_segment_get = false;
                let half = &body[..body.len() / 2];
                respond(stream, 200, half, half.len());
                return;
            }
            if let Some(range) = headers.get("range") {
                let (start, end) = range
                    .strip_prefix("bytes=")
                    .and_then(|range| range.split_once('-'))
                    .unwrap();
                let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
                state.range_gets += 1;
                if end >= body.len() {
                    respond(stream, 416, b"", 0);
                    return;
                }
                let part = &body[start..=end];
                let header = format!(
                    "HTTP/1.1 206 fixture\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{}\r\nConnection: close\r\n\r\n",
                    part.len(),
                    body.len()
                );
                let gate = state.pack_gate.clone();
                let delay = state.pack_chunk_delay;
                drop(state);
                pack_response(stream, &header, part, gate, delay);
                return;
            }
            if key.starts_with("vault/p/") {
                let header = format!(
                    "HTTP/1.1 200 fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let gate = state.pack_gate.clone();
                let delay = state.pack_chunk_delay;
                drop(state);
                pack_response(stream, &header, &body, gate, delay);
                return;
            }
            respond(stream, 200, &body, body.len());
        }
        "DELETE" => {
            state.objects.remove(&key);
            respond(stream, 204, b"", 0);
        }
        _ => panic!("unexpected HTTP method"),
    }
}

#[test]
fn loopback_service_accepts_an_empty_cancelled_connection_but_rejects_partial_headers() {
    for prefix in [b"".as_slice(), b"GET /test-bucket/vault/p/"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.write_all(prefix).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let state = Mutex::new(ServiceState::default());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            serve(&mut server, &state);
        }));
        assert_eq!(outcome.is_ok(), prefix.is_empty());
        let state = state.lock().unwrap();
        assert!(state.objects.is_empty());
        assert_eq!(state.puts, 0);
        assert_eq!(state.range_gets, 0);
    }
}

#[test]
fn unresponsive_s3_content_read_fails_promptly_and_recovers() {
    let service = S3Service::start();
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = Arc::new(
        pending
            .complete(
                root.path().join("b"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    b.set_role(cipherfs::core::index::Role::Partial).unwrap();
    let store = Arc::new(service.store());
    configure_test_store(&a, store.as_ref(), false).unwrap();
    let body = vec![91; 100_000];
    a.write_file("remote", &body).unwrap();
    VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert_eq!(b.cached_content_bytes().unwrap(), 0);
    let gate = Arc::new(PackGate::default());
    service.state.lock().unwrap().pack_gate = Some(gate.clone());
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let reader = b.clone();
    let worker = thread::spawn(move || result_tx.send(reader.read_file("remote")).unwrap());
    gate.wait_request();
    let started = std::time::Instant::now();
    let result = result_rx.recv_timeout(Duration::from_secs(2));
    let elapsed = started.elapsed();
    if matches!(result, Ok(Err(cipherfs::core::Error::ContentUnavailable))) {
        use cipherfs::sync::{Fetch, ObjectName, ObjectStore};
        assert_eq!(
            b.cached_content_bytes().unwrap(),
            0,
            "buffered failure cached a partial unit"
        );
        let pack = {
            let state = service.state.lock().unwrap();
            let key = state
                .objects
                .keys()
                .find(|key| key.starts_with("vault/p/"))
                .unwrap();
            ObjectName::parse(key.strip_prefix("vault/").unwrap()).unwrap()
        };
        let probe_store = store.clone();
        let probe = thread::spawn(move || probe_store.get(&pack));
        gate.wait_requests(2);
        let started = std::time::Instant::now();
        let foreground = b.read_file("remote");
        let foreground_elapsed = started.elapsed();
        gate.release();
        let probe_result = probe.join().unwrap().unwrap();
        assert!(matches!(
            foreground,
            Err(cipherfs::core::Error::ContentUnavailable)
        ));
        assert!(
            foreground_elapsed < Duration::from_millis(100),
            "foreground waited for the gated retry"
        );
        assert!(matches!(probe_result, Fetch::Found(_)));
    }
    gate.release();
    worker.join().unwrap();
    service.state.lock().unwrap().pack_gate = None;
    assert!(
        matches!(result, Ok(Err(cipherfs::core::Error::ContentUnavailable))),
        "unresponsive S3 read must fail within 2s without a successful prefix; elapsed={elapsed:?}"
    );
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert_eq!(b.read_file("remote").unwrap(), body);
}

#[test]
fn progressing_s3_body_and_upload_outlast_first_response_deadline() {
    use cipherfs::sync::{Fetch, ObjectName, ObjectStore};
    let service = S3Service::start();
    let store = service.store();
    let bytes = vec![79; 512 * 1024];
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &bytes).unwrap();
    service.state.lock().unwrap().upload_delay = Some(Duration::from_millis(1200));
    let started = std::time::Instant::now();
    store.put(&name, &mut std::io::Cursor::new(&bytes)).unwrap();
    assert!(started.elapsed() > Duration::from_secs(1));
    service.state.lock().unwrap().pack_chunk_delay = Some(Duration::from_millis(180));
    for range in [false, true] {
        let started = std::time::Instant::now();
        let fetched = if range {
            store.get_range(&name, 0, bytes.len() as u64)
        } else {
            store.get(&name)
        }
        .unwrap();
        assert_eq!(fetched, Fetch::Found(bytes.clone()));
        assert!(
            started.elapsed() > Duration::from_secs(1),
            "fixture did not exceed the short deadline"
        );
    }
}

#[test]
fn s3_body_without_progress_is_unavailable_and_keeps_source_recoverable() {
    use cipherfs::sync::{Fetch, ObjectName, ObjectStore};
    let service = S3Service::start();
    let store = Arc::new(service.store());
    let bytes = vec![81; 100_000];
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &bytes).unwrap();
    store.put(&name, &mut std::io::Cursor::new(&bytes)).unwrap();
    let gate = Arc::new(PackGate {
        after_header: true,
        ..Default::default()
    });
    service.state.lock().unwrap().pack_gate = Some(gate.clone());
    let reader = store.clone();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let worker =
        thread::spawn(move || result_tx.send(reader.get_range(&name, 0, 100_000)).unwrap());
    gate.wait_request();
    let started = std::time::Instant::now();
    let result = result_rx.recv_timeout(Duration::from_secs(2));
    let elapsed = started.elapsed();
    gate.release();
    worker.join().unwrap();
    assert!(
        matches!(
            result,
            Ok(Err(cipherfs::sync::ObjectStoreError::Transport(_)))
        ),
        "idle body did not fail: {elapsed:?}"
    );
    assert!(!store.content_available());
    service.state.lock().unwrap().pack_gate = None;
    assert_eq!(
        store.get_range(&name, 0, 100_000).unwrap(),
        Fetch::Found(bytes)
    );
    assert!(store.content_available());
}

#[tokio::test(flavor = "current_thread")]
async fn s3_sync_api_inside_current_thread_runtime_remains_cancellable() {
    use cipherfs::sync::{Fetch, ObjectName, ObjectStore};
    let service = S3Service::start();
    let store = service.store();
    let bytes = vec![82; 100_000];
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &bytes).unwrap();
    store.put(&name, &mut std::io::Cursor::new(&bytes)).unwrap();
    assert_eq!(store.get(&name).unwrap(), Fetch::Found(bytes));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_shutdown_cancels_s3_content_and_releases_vault_before_returning() {
    use cipherfs::sync::{BackgroundSync, BackgroundSyncOptions, StoreTarget};
    let service = S3Service::start();
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b_path = root.path().join("b");
    let b = Arc::new(
        pending
            .complete(
                &b_path,
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    b.set_role(cipherfs::core::index::Role::Partial).unwrap();
    let store = Arc::new(service.store());
    configure_test_store(&a, store.as_ref(), false).unwrap();
    a.write_file("pinned/remote", &vec![83; 100_000]).unwrap();
    VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    let mut policy = b.local_content_policy().unwrap();
    policy.pinned_directories = vec!["pinned".into()];
    b.set_local_content_policy(&policy).unwrap();
    let gate = Arc::new(PackGate::default());
    service.state.lock().unwrap().pack_gate = Some(gate.clone());
    let background = BackgroundSync::start(
        b.clone(),
        BackgroundSyncOptions {
            stores: vec![StoreTarget {
                creation_layout: None,
                name: "loopback".into(),
                store,
            }],
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    gate.wait_request();
    drop(b);
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(2), background.shutdown()).await;
    let elapsed = started.elapsed();
    // Release fixture workers before any failing assertion or service Drop.
    gate.release();
    if result.is_err() {
        background.shutdown().await.unwrap();
    }
    assert!(
        matches!(result, Ok(Ok(()))),
        "shutdown waited for the stalled source: {elapsed:?}"
    );
    Vault::open(&b_path, "password").expect("shutdown retained an owned worker Vault");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_s3_transport_survives_other_background_shutdown_and_reenable() {
    use cipherfs::sync::{
        BackgroundSync, BackgroundSyncOptions, Fetch, ObjectName, ObjectStore, StoreTarget,
    };
    let service = S3Service::start();
    let root = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(root.path().join("a"), "password").unwrap());
    let pending = cipherfs::core::vault::PendingDevice::new("second owner").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = Arc::new(
        pending
            .complete(
                root.path().join("b"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    let store = Arc::new(service.store());
    // The store belongs to this vault before the test places an object directly.
    store
        .create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(
                a.vault_id().unwrap(),
                Default::default(),
            )
            .to_bytes(),
        )
        .unwrap();
    let bytes = b"caller-owned reusable S3 transport";
    let pack = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, bytes).unwrap();
    store.put(&pack, &mut std::io::Cursor::new(bytes)).unwrap();
    let options = BackgroundSyncOptions {
        stores: vec![StoreTarget {
            creation_layout: None,
            name: "shared".into(),
            store: store.clone(),
        }],
        #[cfg(feature = "iroh-p2p")]
        relay: cipherfs::sync::RelayConfig::no_relay(),
        poll_interval: Duration::from_secs(3600),
        ..Default::default()
    };
    let first = BackgroundSync::start(
        a.clone(),
        options.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let second = BackgroundSync::start(
        b,
        options.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while first.store_status()[0].successful_sync_count == 0
            || second.store_status()[0].successful_sync_count == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.shutdown().await.unwrap();
    let previous = second.store_status()[0].successful_sync_count;
    second.notify_change();
    let still_shared = tokio::time::timeout(Duration::from_secs(3), async {
        while second.store_status()[0].successful_sync_count <= previous {
            tokio::task::yield_now().await;
        }
    })
    .await;
    second.shutdown().await.unwrap();
    assert!(
        still_shared.is_ok(),
        "one background shutdown cancelled another owner of the same Arc<S3ObjectStore>"
    );
    let restarted =
        BackgroundSync::start(a, options, cipherfs::core::LogicalArtifactLimits::default())
            .await
            .unwrap();
    let resumed = tokio::time::timeout(Duration::from_secs(3), async {
        while restarted.store_status()[0].successful_sync_count == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    restarted.shutdown().await.unwrap();
    assert!(
        resumed.is_ok(),
        "same S3 options could not be enabled again after shutdown"
    );
    assert_eq!(store.get(&pack).unwrap(), Fetch::Found(bytes.to_vec()));
}

#[test]
fn devices_sync_through_s3_with_plain_puts_and_retry_incomplete_objects() {
    let service = S3Service::start();
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    // The devices never connect: content comes only from the bucket.
    let store = Arc::new(service.store());
    configure_test_store(&a, store.as_ref(), false).unwrap();
    configure_test_store(&b, store.as_ref(), false).unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    register_store_content_source(&a, store.clone()).unwrap();
    let large: Vec<u8> = (0..12 * 1024 * 1024u32)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for size in [0usize, 4096, 300_000] {
        a.write_file(&format!("data/{size}"), &vec![size as u8; size])
            .unwrap();
    }
    a.write_file("data/large", &large).unwrap();
    assert!(a.content_units("data/large").unwrap().len() > 1);
    let report = VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert!(report.uploaded_packs >= 1);
    assert_eq!(report.waiting_for_content_segments, 0);
    service.state.lock().unwrap().truncate_next_segment_get = true;
    let first = VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert!(first.pending_segments > 0);
    let second = VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert_eq!(second.pending_segments, 0);
    for size in [0usize, 4096, 300_000] {
        assert_eq!(
            b.read_file(&format!("data/{size}")).unwrap(),
            vec![size as u8; size]
        );
    }
    assert_eq!(
        b.read_range("data/large", 5_000_000, 1000).unwrap(),
        &large[5_000_000..5_001_000]
    );
    assert_eq!(b.read_file("data/large").unwrap(), large);
    assert!(service.state.lock().unwrap().range_gets > 0);
    b.write_file("back", b"from b").unwrap();
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert_eq!(a.read_file("back").unwrap(), b"from b");
    // Reading moved a's content position; let both devices publish theirs.
    for vault in [&a, &b, &a, &b] {
        VaultSyncEngine::new(vault, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()
            .unwrap();
    }
    // A quiet round re-puts nothing, packs included.
    let puts = service.state.lock().unwrap().puts;
    VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    VaultSyncEngine::new(&b, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    let state = service.state.lock().unwrap();
    assert_eq!(state.puts, puts);
    assert!(state.pack_puts >= 2);
    assert_eq!(state.conditional_headers_seen, 0);
    assert!(state.objects.keys().all(|key| !key.contains("head")));
}
