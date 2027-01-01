//! Standalone deterministic large-file Directory-store rehearsal.
#![allow(clippy::print_stdout)]

use cipherfs::core::{Clock, Role, Vault, vault::PendingDevice};
use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine, register_store_content_source};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    alloc::System,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const LARGE_BYTES: u64 = 100_000_000_000;
const CLOCK_START_MS: u64 = 1_800_000_000_000;
const MAX_SYNC_ROUNDS: usize = 16_384;

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

struct HeapCounter;

impl AllocationTracker for HeapCounter {
    fn allocated(&self, _: usize, _: usize, wrapped_size: usize, _: AllocationGroupId) {
        let live = LIVE_HEAP_BYTES.fetch_add(wrapped_size, Ordering::Relaxed) + wrapped_size;
        PEAK_HEAP_BYTES.fetch_max(live, Ordering::Relaxed);
    }

    fn deallocated(
        &self,
        _: usize,
        _: usize,
        wrapped_size: usize,
        _: AllocationGroupId,
        _: AllocationGroupId,
    ) {
        LIVE_HEAP_BYTES.fetch_sub(wrapped_size, Ordering::Relaxed);
    }
}

struct FixtureClock(AtomicU64);

impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct CounterStream {
    seed: String,
    remaining: u64,
    counter: u64,
    block: [u8; 32],
    offset: usize,
    digest: Sha256,
}

impl CounterStream {
    fn new(file: usize, bytes: u64) -> Self {
        Self {
            seed: format!("cipherfs-scale-v1:{file}:0"),
            remaining: bytes,
            counter: 0,
            block: [0; 32],
            offset: 32,
            digest: Sha256::new(),
        }
    }
}

impl Read for CounterStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.remaining as usize);
        let mut written = 0;
        while written < count {
            if self.offset == self.block.len() {
                let mut hash = Sha256::new();
                hash.update(self.seed.as_bytes());
                hash.update(self.counter.to_be_bytes());
                self.block = hash.finalize().into();
                self.offset = 0;
                self.counter += 1;
            }
            let take = (count - written).min(self.block.len() - self.offset);
            output[written..written + take]
                .copy_from_slice(&self.block[self.offset..self.offset + take]);
            written += take;
            self.offset += take;
        }
        self.remaining -= count as u64;
        self.digest.update(&output[..count]);
        Ok(count)
    }
}

#[derive(Default)]
struct DigestSink(Sha256);

impl Write for DigestSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn verify(vault: &Vault, path: &str, bytes: u64, digest: &[u8]) -> Result<()> {
    let mut sink = DigestSink::default();
    let count = vault.read_to_writer(path, &mut sink)?;
    if count != bytes || &sink.0.finalize()[..] != digest {
        return Err(format!("Full body readback differs for {path}").into());
    }
    Ok(())
}

fn phase(name: &str, started: Instant) {
    println!(
        "{}",
        json!({
            "kind": "progress",
            "progress": {"phase": name, "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0},
            "trace": {}
        })
    );
}

fn run(root: &Path, large_bytes: u64) -> Result<()> {
    fs::create_dir(root)?;
    let source_path = root.join("source");
    let target_path = root.join("target");
    let source_volume = root.join("source-volume");
    let target_volume = root.join("target-volume");
    let store_path = root.join("store");
    fs::create_dir(&source_volume)?;
    fs::create_dir(&target_volume)?;
    fs::create_dir(&store_path)?;
    let password = zeroize::Zeroizing::new(hex::encode(rand::random::<[u8; 32]>()));
    let clock = Arc::new(FixtureClock(AtomicU64::new(CLOCK_START_MS)));
    let source = Vault::create_with_clock(&source_path, &password, clock.clone())?;
    source.set_role(Role::Full)?;
    source.configure_full_storage(&[source_volume], 1)?;
    let pending = PendingDevice::new("C2 Full Directory target")?.with_role(Role::Full);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let target = pending.complete(&target_path, &password, &enrollment, Default::default())?;
    target.set_clock(clock.clone())?;
    target.configure_full_storage(&[target_volume], 1)?;

    let workload = [
        ("large.bin", large_bytes),
        ("small/a.bin", 65_536),
        ("small/b.bin", 65_536),
    ];
    let mut manifest = Vec::new();
    let mut source = source;
    let whole = Instant::now();
    for (index, &(path, bytes)) in workload.iter().enumerate() {
        clock
            .0
            .store(CLOCK_START_MS + index as u64 + 1, Ordering::Relaxed);
        let started = Instant::now();
        let mut input = CounterStream::new(index, bytes);
        source.write_from_reader_with_size_hint(path, &mut input, Some(bytes))?;
        let digest = input.digest.finalize();
        let info = source.head(path)?;
        if info.size != bytes {
            return Err(format!("Source file length differs for {path}").into());
        }
        manifest.push((info, digest));
        if index == 0 {
            phase("source_import", started);
            let started = Instant::now();
            source.close()?;
            source = Vault::open(&source_path, &password)?;
            source.set_clock(clock.clone())?;
            verify(&source, path, bytes, &digest)?;
            phase("source_reopen_readback", started);
        }
    }
    let store = Arc::new(DirectoryObjectStore::open(&store_path, Default::default())?);
    let start = Instant::now();
    source.flush_pending_records()?;
    let publisher = VaultSyncEngine::new(&source, store.as_ref());
    let mut published = false;
    for _ in 0..MAX_SYNC_ROUNDS {
        let report = publisher.synchronize()?;
        if source.unpublished_count()? == 0 && report.waiting_for_content_segments == 0 {
            published = true;
            break;
        }
    }
    if !published {
        return Err("Source store publication did not converge".into());
    }
    let frontier = source.local_frontier()?;
    phase("store_publication", start);
    drop(publisher);
    source.close()?;

    let start = Instant::now();
    let follower = VaultSyncEngine::new(&target, store.as_ref());
    let mut converged = false;
    for _ in 0..MAX_SYNC_ROUNDS {
        let report = follower.synchronize()?;
        let seen = target.local_frontier()?;
        if frontier.iter().all(|position| seen.contains(position))
            && report.waiting_for_content_segments == 0
        {
            converged = true;
            break;
        }
    }
    if !converged {
        return Err("Full target did not converge through the store".into());
    }
    phase("target_index", start);
    drop(follower);
    let start = Instant::now();
    register_store_content_source(&target, store)?;
    let fetched = target.fetch_missing_content()?;
    if !fetched.is_complete() {
        return Err(format!("Target still has {} missing units", fetched.missing_units).into());
    }
    phase("target_bodies", start);
    println!(
        "{}",
        json!({
            "kind": "progress",
            "progress": {"ciphertext_fetched_bytes": fetched.fetched_bytes, "missing_units_count": fetched.missing_units},
            "trace": {}
        })
    );
    target.close()?;

    let start = Instant::now();
    let target = Vault::open(&target_path, &password)?;
    for (expected, digest) in &manifest {
        let actual = target.head(&expected.path)?;
        if (
            actual.file,
            actual.version,
            actual.size,
            actual.mtime_ns,
            actual.heads,
        ) != (
            expected.file,
            expected.version,
            expected.size,
            expected.mtime_ns,
            expected.heads.clone(),
        ) {
            return Err(format!("Target metadata differs for {}", expected.path).into());
        }
        verify(&target, &expected.path, expected.size, digest)?;
        println!(
            "{}",
            json!({
                "kind": "progress",
                "progress": {"path": expected.path, "body_bytes": expected.size, "sha256": hex::encode(digest)},
                "trace": {}
            })
        );
    }
    let range_bytes = large_bytes.min(65_536);
    for offset in [(large_bytes - range_bytes) / 2, large_bytes - range_bytes] {
        let mut input = CounterStream::new(0, range_bytes + offset % 32);
        input.counter = offset / 32;
        let mut expected = Vec::new();
        input.read_to_end(&mut expected)?;
        let mut exact = Vec::new();
        let count = target.read_range_to_writer("large.bin", offset, range_bytes, &mut exact)?;
        if count != range_bytes || exact != expected[(offset % 32) as usize..] {
            return Err(format!("Target range differs at offset {offset}").into());
        }
    }
    target.close()?;
    phase("target_reopen_readback", start);
    phase("whole_run", whole);
    println!(
        "{}",
        json!({
            "kind": "progress",
            "progress": {"peak_heap_bytes": PEAK_HEAP_BYTES.load(Ordering::Relaxed)},
            "trace": {}
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(args.next().ok_or("Expected a new rehearsal directory")?);
    let bytes = args
        .next()
        .map(|value| value.to_string_lossy().parse())
        .transpose()?
        .unwrap_or(LARGE_BYTES);
    if bytes == 0 || args.next().is_some() {
        return Err("Expected a new rehearsal directory and optional positive body size".into());
    }
    AllocationRegistry::set_global_tracker(HeapCounter)
        .map_err(|_| "Could not install the heap tracker")?;
    AllocationRegistry::enable_tracking();
    run(&root, bytes)
}
