//! Real store ciphertext is fetched into CAS while tracking peak live heap.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use cipherfs::core::crypto::{Cipher, XChaCha20Cipher};
use cipherfs::core::storage::{ContentAddressedStorage, UnitLocation};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreLimits,
    ObjectStoreResult, PutResult, StoreContentSource, UnitLocator,
};
use std::{
    alloc::System,
    collections::BTreeMap,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
struct HeapCounter;
impl AllocationTracker for HeapCounter {
    fn allocated(&self, _: usize, _: usize, size_bytes: usize, _: AllocationGroupId) {
        let live_bytes = LIVE_BYTES.fetch_add(size_bytes, Ordering::SeqCst) + size_bytes;
        PEAK_BYTES.fetch_max(live_bytes, Ordering::SeqCst);
    }
    fn deallocated(
        &self,
        _: usize,
        _: usize,
        size_bytes: usize,
        _: AllocationGroupId,
        _: AllocationGroupId,
    ) {
        LIVE_BYTES.fetch_sub(size_bytes, Ordering::SeqCst);
    }
}
struct Locations(BTreeMap<[u8; 32], UnitLocation>);
impl UnitLocator for Locations {
    fn locate(&self, hash: &[u8; 32]) -> cipherfs::core::Result<Vec<UnitLocation>> {
        Ok(self.0.get(hash).copied().into_iter().collect())
    }
    fn verify(
        &self,
        unit: &[u8; 32],
        _: cipherfs::core::index::UnitEncryption,
        ciphertext: &[u8],
    ) -> bool {
        blake3::hash(ciphertext).as_bytes() == unit
    }
}
struct NoRanges(DirectoryObjectStore);
impl ObjectStore for NoRanges {
    fn limits(&self) -> ObjectStoreLimits {
        self.0.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.0.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.0.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn std::io::Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.0.get_to_writer(name, output)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.0.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.0.delete(name)
    }
}
#[test]
fn real_ciphertext_range_and_whole_pack_fetches_stay_within_budget_plus_one_unit() {
    AllocationRegistry::set_global_tracker(HeapCounter).unwrap();
    // 96 MiB crosses six packs; no plaintext or ciphertext is kept by the fixture.
    const UNIT_SIZE_BYTES: usize = 1024 * 1024;
    const BATCH_BYTES: usize = 8 * 1024 * 1024;
    let cases = vec![
        ("range", BATCH_BYTES),
        ("whole-pack", BATCH_BYTES),
        ("oversized-range", UNIT_SIZE_BYTES / 2),
        ("oversized-whole-pack", UNIT_SIZE_BYTES / 2),
    ];
    #[cfg(feature = "s3")]
    let cases = cases
        .into_iter()
        .chain(std::iter::once(("s3-ignores-range", BATCH_BYTES)));
    for (mode, batch_bytes) in cases {
        let supports_range = mode.contains("range");
        let root = tempfile::tempdir().unwrap();
        let directory =
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let mut locations = BTreeMap::new();
        let mut units = Vec::new();
        for pack_index in 0..6 {
            let mut pack = Vec::new();
            let mut members = Vec::new();
            for unit_index in 0..16 {
                let mut bytes = vec![0; UNIT_SIZE_BYTES - 16];
                let seed = pack_index * 16 + unit_index;
                for (offset, byte) in bytes.iter_mut().enumerate() {
                    *byte = (offset as u8).wrapping_add(seed as u8);
                }
                let (_, bytes) = XChaCha20Cipher::new().encrypt(&bytes, &[0x83; 32]).unwrap();
                let hash = *blake3::hash(&bytes).as_bytes();
                members.push((hash, pack.len() as u64));
                units.push((hash, UNIT_SIZE_BYTES as u64));
                pack.extend(bytes);
            }
            let name =
                ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &pack).unwrap();
            directory.put(&name, &mut pack.as_slice()).unwrap();
            for (hash, offset_bytes) in members {
                locations.insert(
                    hash,
                    UnitLocation {
                        pack: name,
                        offset_bytes,
                        length_bytes: UNIT_SIZE_BYTES as u64,
                        encryption: cipherfs::core::index::UnitEncryption {
                            scheme: cipherfs::core::index::ContentScheme::CURRENT,
                            epoch: cipherfs::core::index::KeyEpoch([0; 32]),
                            subtree: cipherfs::core::index::SubtreeId::ROOT,
                        },
                    },
                );
            }
        }
        let cas = ContentAddressedStorage::create(root.path().join("cas")).unwrap();
        #[cfg(feature = "s3")]
        let mut server = None;
        let store: Arc<dyn ObjectStore> = if mode == "s3-ignores-range" {
            #[cfg(feature = "s3")]
            {
                let (store, worker) = ignoring_range_server(
                    root.path(),
                    units.len() / (batch_bytes / UNIT_SIZE_BYTES),
                );
                server = Some(worker);
                store
            }
            #[cfg(not(feature = "s3"))]
            unreachable!()
        } else if supports_range {
            Arc::new(directory)
        } else {
            Arc::new(NoRanges(directory))
        };
        cas.set_content_source(Some(Arc::new(StoreContentSource::new(
            store,
            Arc::new(Locations(locations)),
            "memory-fixture".into(),
        ))))
        .unwrap();
        // Retain the file's metadata before tracking. The assertion also counts
        // transient request/index bookkeeping, making it stricter than a body-only bound.
        cas.retain_logical_chunks(&units.iter().map(|(hash, _)| *hash).collect::<Vec<_>>())
            .unwrap();
        let bound_bytes = batch_bytes + UNIT_SIZE_BYTES;
        let baseline_bytes = LIVE_BYTES.load(Ordering::SeqCst);
        PEAK_BYTES.store(baseline_bytes, Ordering::SeqCst);
        AllocationRegistry::enable_tracking();
        for batch in units.chunks((batch_bytes / UNIT_SIZE_BYTES).max(1)) {
            cas.prefetch_chunks(batch).unwrap();
        }
        let peak_bytes = PEAK_BYTES
            .load(Ordering::SeqCst)
            .saturating_sub(baseline_bytes);
        AllocationRegistry::disable_tracking();
        eprintln!(
            "content_fetch_heap mode={mode} total_bytes={} peak_bytes={peak_bytes} bound_bytes={bound_bytes}",
            units.len() * UNIT_SIZE_BYTES
        );
        assert!(
            peak_bytes <= bound_bytes,
            "live heap {peak_bytes} exceeds budget plus one unit {bound_bytes}"
        );
        #[cfg(feature = "s3")]
        if let Some(server) = server {
            server.join().unwrap();
        }
        for (hash, len) in &units {
            let bytes = cas.get_cached_chunk(hash).unwrap().unwrap();
            assert_eq!(bytes.len() as u64, *len);
            assert_eq!(blake3::hash(&bytes).as_bytes(), hash);
        }
    }
}

#[cfg(feature = "s3")]
fn ignoring_range_server(
    root: &std::path::Path,
    request_count: usize,
) -> (Arc<dyn ObjectStore>, std::thread::JoinHandle<()>) {
    use std::{
        io::Write,
        net::TcpListener,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let root = root.to_path_buf();
    let descriptor = cipherfs::core::format::StoreDescriptor::new(
        cipherfs::core::index::VaultId::random(),
        Default::default(),
    )
    .to_bytes();
    std::fs::write(
        root.join(cipherfs::core::format::STORE_DESCRIPTOR_NAME),
        &descriptor,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..=request_count {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("expected range request did not arrive: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let count = socket.read(&mut buffer).unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
                assert!(request.len() < 8192);
            }
            let request = std::str::from_utf8(&request).unwrap();
            let path = request
                .split_whitespace()
                .nth(1)
                .unwrap()
                .strip_prefix("/test-bucket/vault/")
                .unwrap();
            if path == cipherfs::core::format::STORE_DESCRIPTOR_NAME {
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    descriptor.len()
                )
                .unwrap();
                socket.write_all(&descriptor).unwrap();
                continue;
            }
            let range_header = request
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("range:"));
            assert!(
                range_header
                    .is_some_and(|line| line.to_ascii_lowercase().contains("range: bytes=")),
                "expected a byte-range request; request line {:?}; header names {:?}; range header {:?}",
                request.lines().next(),
                request
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
                    .collect::<Vec<_>>(),
                range_header
            );
            let mut file = std::fs::File::open(root.join(path)).unwrap();
            let length_bytes = file.metadata().unwrap().len();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {length_bytes}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            // Serve from disk, so the fixture itself cannot hide a whole-pack allocation.
            std::io::copy(&mut file, &mut socket).unwrap();
        }
    });
    let store = cipherfs::sync::S3ObjectStore::new(
        &cipherfs::sync::S3Config {
            bucket: "test-bucket".into(),
            access_key: "fixture-key".into(),
            secret_key: "fixture-secret".into(),
            endpoint: Some(format!("http://{address}")),
            prefix: Some("vault".into()),
            use_tls: false,
            ..Default::default()
        },
        ObjectStoreLimits::default(),
    )
    .unwrap();
    (Arc::new(store), server)
}
