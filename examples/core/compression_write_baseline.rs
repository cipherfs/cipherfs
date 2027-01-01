//! Single-stream write baseline for content compression (task T0/T5, load A).
//!
//! Writes one file from a deterministic generated source into a fresh local
//! vault with no store and no background upload, timing from the first byte
//! fed to `write_from_reader` until the commit returns. Reopen and read-back
//! verification is timed separately. The same driver runs before and after
//! compression, so the two results share inputs, seeds and timing bounds.
//!
//! Usage: core_compression_write_baseline <compressible|random> <bytes> <work-dir> [writers]
//! Seed: `cipherfs-compression-baseline-v1:<kind>`; every 4 KiB block differs.
//! With `writers` above 1 (T5), that many threads each write `bytes / writers`
//! into their own file of the same vault at the same time; writer `n` uses the
//! seed suffix `:<n>` so no two files share a block.
//!
//! Memory: the Rust allocator counter sees only Rust allocations, so the
//! sampler also reads `RssAnon` (resident anonymous memory: every heap and
//! anonymous mapping, native libzstd allocations included). Samples run every
//! 50 ms during the write and the read-back; `VmHWM` gives the exact RSS
//! high-water mark.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use cipherfs::core::Vault;
use sha2::{Digest, Sha256};
use std::{
    alloc::System,
    io::{self, Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static SAMPLED_RSS_BYTES: AtomicU64 = AtomicU64::new(0);
static SAMPLED_ANON_BYTES: AtomicU64 = AtomicU64::new(0);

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

const BLOCK_BYTES: usize = 4096;
// Compressible blocks repeat one 400 B pseudo-random fragment, about 1/10.
const FRAGMENT_BYTES: usize = 400;

/// Deterministic generated body: each 4 KiB block depends on the seed and its index.
struct Generated {
    seed: String,
    compressible: bool,
    remaining: u64,
    index: u64,
    block: Vec<u8>,
    offset: usize,
    digest: Sha256,
}

impl Generated {
    fn new(kind: &str, bytes: u64, writer: usize) -> Self {
        let mut seed = format!("cipherfs-compression-baseline-v1:{kind}");
        if writer > 0 {
            seed.push_str(&format!(":{writer}"));
        }
        Self {
            seed,
            compressible: kind == "compressible",
            remaining: bytes,
            index: 0,
            block: vec![0; BLOCK_BYTES],
            offset: BLOCK_BYTES,
            digest: Sha256::new(),
        }
    }

    fn fill(&mut self) {
        let random_bytes = if self.compressible {
            FRAGMENT_BYTES
        } else {
            BLOCK_BYTES
        };
        let mut written = 0;
        let mut counter = 0u64;
        while written < random_bytes {
            let word = Sha256::new()
                .chain_update(self.seed.as_bytes())
                .chain_update(self.index.to_le_bytes())
                .chain_update(counter.to_le_bytes())
                .finalize();
            let take = word.len().min(random_bytes - written);
            self.block[written..written + take].copy_from_slice(&word[..take]);
            written += take;
            counter += 1;
        }
        let mut position = random_bytes;
        while position < BLOCK_BYTES {
            let take = random_bytes.min(BLOCK_BYTES - position);
            self.block.copy_within(..take, position);
            position += take;
        }
        self.index += 1;
        self.offset = 0;
    }
}

impl Read for Generated {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        if self.offset == BLOCK_BYTES {
            self.fill();
        }
        let count = output
            .len()
            .min(BLOCK_BYTES - self.offset)
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        output[..count].copy_from_slice(&self.block[self.offset..self.offset + count]);
        self.digest.update(&output[..count]);
        self.offset += count;
        self.remaining -= count as u64;
        Ok(count)
    }
}

struct DigestWriter(Sha256, u64);

impl Write for DigestWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.update(data);
        self.1 += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn cpu_seconds() -> f64 {
    // utime and stime of /proc/self/stat, in Linux USER_HZ ticks (100 per second).
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            let fields: Vec<&str> = stat.rsplit_once(") ")?.1.split(' ').collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some((utime + stime) as f64 / 100.0)
        })
        .unwrap_or(0.0)
}

fn status_bytes(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix(field)?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
        })
        .map_or(0, |kib| kib * 1024)
}

fn sample_memory(done: &AtomicBool) {
    while !done.load(Ordering::Relaxed) {
        SAMPLED_RSS_BYTES.fetch_max(status_bytes("VmRSS:"), Ordering::Relaxed);
        SAMPLED_ANON_BYTES.fetch_max(status_bytes("RssAnon:"), Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn reset_peaks() {
    PEAK_HEAP_BYTES.store(LIVE_HEAP_BYTES.load(Ordering::Relaxed), Ordering::Relaxed);
    SAMPLED_RSS_BYTES.store(0, Ordering::Relaxed);
    SAMPLED_ANON_BYTES.store(0, Ordering::Relaxed);
}

fn stored_bytes(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => stored_bytes(&entry.path()),
            Ok(_) => entry.metadata().map_or(0, |meta| meta.len()),
            Err(_) => 0,
        })
        .sum()
}

fn run(kind: &str, bytes: u64, work: &Path, writers: usize) -> Result<()> {
    if kind != "compressible" && kind != "random" {
        return Err("kind must be compressible or random".into());
    }
    if writers == 0 || bytes % writers as u64 != 0 {
        return Err("writers must be positive and divide bytes".into());
    }
    let share = bytes / writers as u64;
    let name = |writer: usize| {
        if writers == 1 {
            "baseline.bin".to_string()
        } else {
            format!("baseline-{writer}.bin")
        }
    };
    std::fs::create_dir_all(work)?;
    let root = tempfile::tempdir_in(work)?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "baseline-password")?;
    let before_bytes = stored_bytes(&vault_path);
    reset_peaks();
    let done = AtomicBool::new(false);
    let (write_elapsed, write_cpu, source_digests) = std::thread::scope(|scope| {
        scope.spawn(|| sample_memory(&done));
        let cpu = cpu_seconds();
        let started = Instant::now();
        let handles: Vec<_> = (0..writers)
            .map(|writer| {
                let vault = &vault;
                let path = name(writer);
                scope.spawn(move || -> std::result::Result<String, String> {
                    let seed_writer = if writers == 1 { 0 } else { writer + 1 };
                    let mut source = Generated::new(kind, share, seed_writer);
                    vault
                        .write_from_reader(&path, &mut source)
                        .map_err(|error| error.to_string())?;
                    Ok(hex::encode(source.digest.finalize()))
                })
            })
            .collect();
        let digests: std::result::Result<Vec<String>, String> = handles
            .into_iter()
            .map(|handle| handle.join().map_err(|_| "writer panicked".to_string())?)
            .collect();
        let elapsed = started.elapsed();
        let cpu = cpu_seconds() - cpu;
        done.store(true, Ordering::Relaxed);
        digests.map(|digests| (elapsed, cpu, digests))
    })?;
    let write_heap_peak = PEAK_HEAP_BYTES.load(Ordering::Relaxed);
    let write_rss_hwm = status_bytes("VmHWM:");
    let write_rss_sampled = SAMPLED_RSS_BYTES.load(Ordering::Relaxed);
    let write_malloc_peak = SAMPLED_ANON_BYTES.load(Ordering::Relaxed);
    let after_bytes = stored_bytes(&vault_path);
    drop(vault);
    reset_peaks();
    let done = AtomicBool::new(false);
    let (verify_elapsed, read_digests) = std::thread::scope(|scope| -> Result<_> {
        scope.spawn(|| sample_memory(&done));
        let started = Instant::now();
        let result = (|| -> Result<Vec<(String, u64)>> {
            let vault = Vault::open(&vault_path, "baseline-password")?;
            (0..writers)
                .map(|writer| {
                    let mut sink = DigestWriter(Sha256::new(), 0);
                    vault.read_to_writer(&name(writer), &mut sink)?;
                    Ok((hex::encode(sink.0.finalize()), sink.1))
                })
                .collect()
        })();
        let elapsed = started.elapsed();
        done.store(true, Ordering::Relaxed);
        Ok((elapsed, result?))
    })?;
    for (source, (read, length)) in source_digests.iter().zip(&read_digests) {
        if read != source || *length != share {
            return Err("read-back digest differs from the source".into());
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "kind": kind,
            "seed": format!("cipherfs-compression-baseline-v1:{kind}"),
            "writers_count": writers,
            "plain_bytes": bytes,
            "source_sha256": if writers == 1 { serde_json::json!(source_digests[0]) } else { serde_json::json!(source_digests) },
            "write_elapsed_ms": write_elapsed.as_millis() as u64,
            "write_rate_mb_per_s": bytes as f64 / write_elapsed.as_secs_f64() / 1e6,
            "write_cpu_ms": (write_cpu * 1000.0) as u64,
            "write_rss_hwm_bytes": write_rss_hwm,
            "write_rss_sampled_peak_bytes": write_rss_sampled,
            "write_heap_peak_bytes": write_heap_peak,
            "write_rss_anon_sampled_peak_bytes": write_malloc_peak,
            "vault_stored_delta_bytes": after_bytes.saturating_sub(before_bytes),
            "reopen_verify_elapsed_ms": verify_elapsed.as_millis() as u64,
            "read_rss_hwm_bytes": status_bytes("VmHWM:"),
            "read_rss_sampled_peak_bytes": SAMPLED_RSS_BYTES.load(Ordering::Relaxed),
            "read_heap_peak_bytes": PEAK_HEAP_BYTES.load(Ordering::Relaxed),
            "read_rss_anon_sampled_peak_bytes": SAMPLED_ANON_BYTES.load(Ordering::Relaxed),
            "read_back_matches": true,
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().collect();
    let (kind, bytes, work, writers) = match arguments.as_slice() {
        [_, kind, bytes, work] => (kind, bytes, work, 1),
        [_, kind, bytes, work, writers] => (kind, bytes, work, writers.parse()?),
        _ => {
            return Err("usage: core_compression_write_baseline <compressible|random> <bytes> <work-dir> [writers]".into());
        }
    };
    AllocationRegistry::set_global_tracker(HeapCounter)
        .map_err(|_| "Could not install the heap tracker")?;
    AllocationRegistry::enable_tracking();
    run(kind, bytes.parse()?, Path::new(work), writers)
}
