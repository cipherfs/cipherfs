//! Measure list page allocations independently of vault initialization/write costs.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::Vault;
use std::{
    alloc::System,
    sync::atomic::{AtomicUsize, Ordering},
};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

struct HeapCounter;
impl AllocationTracker for HeapCounter {
    fn allocated(&self, _: usize, _: usize, size_bytes: usize, _: AllocationGroupId) {
        let live_bytes = LIVE_HEAP_BYTES.fetch_add(size_bytes, Ordering::SeqCst) + size_bytes;
        PEAK_LIVE_HEAP_BYTES.fetch_max(live_bytes, Ordering::SeqCst);
    }
    fn deallocated(
        &self,
        _: usize,
        _: usize,
        size_bytes: usize,
        _: AllocationGroupId,
        _: AllocationGroupId,
    ) {
        LIVE_HEAP_BYTES.fetch_sub(size_bytes, Ordering::SeqCst);
    }
}

fn peak<T>(operation: impl FnOnce() -> T) -> usize {
    let baseline_bytes = LIVE_HEAP_BYTES.load(Ordering::SeqCst);
    PEAK_LIVE_HEAP_BYTES.store(baseline_bytes, Ordering::SeqCst);
    let result = operation();
    let peak_bytes = PEAK_LIVE_HEAP_BYTES.load(Ordering::SeqCst) - baseline_bytes;
    drop(result);
    peak_bytes
}

#[test]
fn encrypted_namespace_scans_do_not_allocate_the_full_result_for_a_two_entry_page() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("v"), "password").unwrap();
    for index in 0..384 {
        let key = format!("docs/{index:04}-{}", "x".repeat(160));
        vault.write_file(&key, b"body").unwrap();
    }
    // Drain fixture publication before the process-wide allocation measurement.
    vault.flush_pending_records().unwrap();
    assert_eq!(vault.pending_record_count().unwrap(), 0);
    // Warm database/table access and exclude write/signing/index setup.
    drop(vault.list("docs").unwrap());
    drop(vault.list_file_entries("docs/").unwrap());
    drop(vault.list_page("docs", 2, None).unwrap());
    drop(vault.list_file_entries_page("docs/", 2, None).unwrap());
    #[cfg(feature = "work-metrics")]
    let measured_work = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
    AllocationRegistry::set_global_tracker(HeapCounter).unwrap();
    AllocationRegistry::enable_tracking();
    let directory_page_peak_bytes = peak(|| vault.list_page("docs", 2, None).unwrap());
    let prefix_page_peak_bytes = peak(|| vault.list_file_entries_page("docs/", 2, None).unwrap());
    let directory_vec_peak_bytes = peak(|| vault.list("docs").unwrap());
    let prefix_vec_peak_bytes = peak(|| vault.list_file_entries("docs/").unwrap());
    AllocationRegistry::disable_tracking();
    #[cfg(feature = "work-metrics")]
    assert_eq!(measured_work.finish().non_audit_redb_commit_count(), 0);
    eprintln!(
        "page_heap entries=384 limit=2 directory_page_peak_bytes={directory_page_peak_bytes} prefix_page_peak_bytes={prefix_page_peak_bytes} directory_vec_peak_bytes={directory_vec_peak_bytes} prefix_vec_peak_bytes={prefix_vec_peak_bytes}"
    );
    assert!(directory_page_peak_bytes * 4 < directory_vec_peak_bytes);
    assert!(prefix_page_peak_bytes * 4 < prefix_vec_peak_bytes);
}
