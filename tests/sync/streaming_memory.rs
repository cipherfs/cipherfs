//! Measure actual peak live allocations while streaming an incompressible 512 MiB object.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cipherfs::core::chunking::ChunkingConfig;
use cipherfs::sync::SyncedVault;
use rand::{Rng, SeedableRng};
use std::{
    alloc::System,
    io,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
// The allocator forwards realloc through allocation/copy/deallocation, so its
// hooks count both live blocks during growth. No sampling or cumulative sum.
static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

struct HeapCounter;

impl AllocationTracker for HeapCounter {
    fn allocated(&self, _: usize, _: usize, wrapped_size: usize, _: AllocationGroupId) {
        let live_bytes = LIVE_HEAP_BYTES.fetch_add(wrapped_size, Ordering::SeqCst) + wrapped_size;
        PEAK_LIVE_HEAP_BYTES.fetch_max(live_bytes, Ordering::SeqCst);
    }

    fn deallocated(
        &self,
        _: usize,
        _: usize,
        wrapped_size: usize,
        _: AllocationGroupId,
        _: AllocationGroupId,
    ) {
        LIVE_HEAP_BYTES.fetch_sub(wrapped_size, Ordering::SeqCst);
    }
}

struct SyntheticReader<'a> {
    remaining_bytes: u64,
    rng: rand::rngs::StdRng,
    digest: &'a mut blake3::Hasher,
}

impl AsyncRead for SyntheticReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let length = output.remaining().min(self.remaining_bytes as usize);
        let bytes = &mut output.initialize_unfilled()[..length];
        self.rng.fill_bytes(bytes);
        self.digest.update(bytes);
        self.remaining_bytes -= length as u64;
        output.advance(length);
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct DigestWriter {
    written_bytes: u64,
    digest: blake3::Hasher,
}

impl AsyncWrite for DigestWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.digest.update(bytes);
        self.written_bytes += bytes.len() as u64;
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_512_mib_stays_below_fastcdc_max_plus_16_mib() {
    const FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;
    let directory = tempfile::tempdir().unwrap();
    // Password hashing, database initialization and runtime startup happen before
    // tracking starts. The allocator counts all later async and blocking threads.
    let vault = SyncedVault::create(directory.path().join("vault"), "password")
        .await
        .unwrap();
    let mut source_digest = blake3::Hasher::new();
    let reader = SyntheticReader {
        remaining_bytes: FILE_SIZE_BYTES,
        rng: rand::rngs::StdRng::from_seed([0x53; 32]),
        digest: &mut source_digest,
    };
    let mut destination = DigestWriter::default();
    AllocationRegistry::set_global_tracker(HeapCounter).unwrap();
    AllocationRegistry::enable_tracking();
    vault
        .put_from_reader("large", reader, cipherfs::core::ContentType::Detect)
        .await
        .unwrap();
    let count = vault
        .get_to_writer("large", &mut destination)
        .await
        .unwrap();
    let peak_live_heap_bytes = PEAK_LIVE_HEAP_BYTES.load(Ordering::SeqCst);
    AllocationRegistry::disable_tracking();
    let bound_bytes = ChunkingConfig::default().max_size + 16 * 1024 * 1024;
    eprintln!(
        "streaming_heap file_size_bytes={FILE_SIZE_BYTES} peak_live_heap_bytes={peak_live_heap_bytes} bound_bytes={bound_bytes}"
    );
    assert_eq!(count, FILE_SIZE_BYTES);
    assert_eq!(destination.written_bytes, FILE_SIZE_BYTES);
    assert_eq!(destination.digest.finalize(), source_digest.finalize());
    assert!(
        peak_live_heap_bytes < bound_bytes,
        "Peak live heap {peak_live_heap_bytes} must be below {bound_bytes} bytes"
    );
    assert_eq!(vault.head("large").await.unwrap().size, FILE_SIZE_BYTES);
    vault.close().await.unwrap();
}
