//! Opt-in process-lifetime logical work counters and isolated measurements.
//!
//! Counters cover every thread in this process, not filesystem page I/O or other
//! processes. A process-wide measurement must finish after its owned workers
//! have joined, and only one may run at a time. A thread measurement counts
//! only work recorded on the calling thread, so measurements on other threads
//! cannot disturb it. No keys, paths or plaintext are kept. Without
//! `work-metrics`, recording compiles to an empty inline function.

#[cfg(feature = "work-metrics")]
pub mod checkpoint;

#[cfg(feature = "work-metrics")]
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};

macro_rules! counters {
    ($( $(#[$doc:meta])* $field:ident => $variant:ident ),+ $(,)?) => {
        /// Logical work observed during one isolated process-wide scope.
        #[cfg(feature = "work-metrics")]
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
        pub struct WorkCounters {
            $( $(#[$doc])* pub $field: u64, )+
        }

        #[derive(Clone, Copy)]
        pub(in crate::core) enum Counter { $( $(#[$doc])* $variant, )+ }

        #[cfg(feature = "work-metrics")]
        const COUNTER_COUNT: usize = [$( stringify!($variant), )+].len();

        #[cfg(feature = "work-metrics")]
        /// Current process-wide counters, including an active measurement.
        pub fn snapshot() -> WorkCounters {
            WorkCounters {
                $( $field: VALUES[Counter::$variant as usize].load(Ordering::Relaxed), )+
            }
        }

        #[cfg(feature = "work-metrics")]
        fn thread_snapshot() -> WorkCounters {
            THREAD_VALUES.with(|values| WorkCounters {
                $( $field: values[Counter::$variant as usize].get(), )+
            })
        }

        #[cfg(feature = "work-metrics")]
        impl WorkCounters {
            /// Work recorded after `start`, for counters that only grow.
            fn since(self, start: WorkCounters) -> WorkCounters {
                WorkCounters {
                    $( $field: self.$field.wrapping_sub(start.$field), )+
                }
            }
        }
    };
}

counters! {
    /// Successful anchor compacted index puts, including uncommitted transactions.
    anchor_compacted_puts => AnchorCompacted,
    /// Successful anchor page membership puts, including uncommitted transactions.
    anchor_page_puts => AnchorPage,
    /// Successful index segment seals caused by size.
    segment_seal_size => SegmentSealSize,
    /// Successful index segment seals caused by wait.
    segment_seal_wait => SegmentSealWait,
    /// Successful index segment seals caused by write quiet.
    segment_seal_idle => SegmentSealIdle,
    /// Successful index segment seals caused by the oldest record's maximum age.
    segment_seal_max_age => SegmentSealMaxAge,
    /// Successful index segment seals caused by shutdown.
    segment_seal_shutdown => SegmentSealShutdown,
    /// Successful index segment seals caused by round.
    segment_seal_round => SegmentSealRound,
    /// Successful index segment seals caused by commit.
    segment_seal_commit => SegmentSealCommit,
    /// Successful audit_segment seals caused by size.
    audit_segment_seal_size => AuditSegmentSealSize,
    /// Successful audit_segment seals caused by wait.
    audit_segment_seal_wait => AuditSegmentSealWait,
    /// Successful audit_segment seals caused by write quiet.
    audit_segment_seal_idle => AuditSegmentSealIdle,
    /// Successful audit_segment seals caused by the oldest event's maximum age.
    audit_segment_seal_max_age => AuditSegmentSealMaxAge,
    /// Successful audit_segment seals caused by shutdown.
    audit_segment_seal_shutdown => AuditSegmentSealShutdown,
    /// Successful audit_segment seals caused by round.
    audit_segment_seal_round => AuditSegmentSealRound,
    /// Successful audit_segment seals caused by commit.
    audit_segment_seal_commit => AuditSegmentSealCommit,
    /// Anonymous integrity-check scratch database writers, separate from the vault.
    fsck_scratch_write_transaction_count => FsckScratchWriteTransaction,
    /// Successful scratch commits; no vault table is changed by these commits.
    fsck_scratch_commit_count => FsckScratchCommit,
    /// Anonymous integrity-check scratch database read snapshots.
    fsck_scratch_read_transaction_count => FsckScratchReadTransaction,
    /// Point lookups in the integrity-check disk aggregation.
    fsck_scratch_point_lookup_count => FsckScratchPointLookup,
    /// Completed metadata key/boundary point lookups, including misses.
    metadata_point_lookup_count => MetadataPointLookup,
    /// Metadata rows returned by point lookups.
    metadata_point_row_read_count => MetadataPointRow,
    /// Metadata cursor rows, including a limit lookahead when present.
    metadata_scan_row_read_count => MetadataScanRow,
    /// Attempts to decrypt a sealed metadata row.
    metadata_decrypted_row_count => MetadataDecrypt,
    /// Public local metadata certificates checked with a keyed authentication tag.
    metadata_mac_verification_count => MetadataMacVerification,
    /// Stored metadata value bytes returned to callers, excluding keys and lookahead rows.
    metadata_value_read_bytes => MetadataValueReadBytes,
    /// Largest physical metadata value returned during the observation.
    metadata_max_value_read_bytes => MetadataMaxValueReadBytes,
    /// Sealed metadata bytes submitted to decryption, including framing and failed attempts.
    metadata_decrypted_bytes => MetadataDecryptBytes,
    /// Successfully opened metadata read transactions.
    metadata_read_transaction_count => MetadataReadTransaction,
    /// Opened primary or checkpoint-shadow metadata writes, including aborts; excludes audit.
    metadata_write_transaction_count => MetadataWriteTransaction,
    /// Successful primary or checkpoint-shadow metadata commits, excluding audit.
    metadata_commit_count => MetadataCommit,
    /// Distinct tables put or removed in successful metadata and audit commits.
    #[cfg_attr(not(feature = "work-metrics"), allow(dead_code))]
    metadata_tables_touched_count => MetadataTablesTouched,
    /// Completed CAS point lookups, including misses.
    cas_point_lookup_count => CasPointLookup,
    /// CAS rows returned by point lookups.
    cas_point_row_read_count => CasPointRow,
    /// CAS cursor rows returned by scans.
    cas_scan_row_read_count => CasScanRow,
    /// Successfully opened CAS read transactions.
    cas_read_transaction_count => CasReadTransaction,
    /// Successfully opened CAS write transactions, including later aborts.
    cas_write_transaction_count => CasWriteTransaction,
    /// Successful CAS commits.
    cas_commit_count => CasCommit,
    /// Successfully opened schema-validation read transactions.
    schema_read_transaction_count => SchemaReadTransaction,
    /// Completed schema-row point lookups.
    schema_point_lookup_count => SchemaPointLookup,
    /// Schema rows returned by point lookups.
    schema_row_read_count => SchemaRow,
    /// Native durability barriers that group commit issues after logical commits.
    redb_durability_barrier_commit_count => RedbDurabilityBarrierCommit,
    /// Wall time inside observed redb commit calls, including durability barriers.
    redb_commit_duration_ns => RedbCommitDuration,
    /// Wall time spent mirroring the recovery envelope and signed log to Full volumes.
    full_log_mirror_duration_ns => FullLogMirrorDuration,
    /// Successful ciphertext-pack fsync calls.
    pack_fsync_count => PackFsync,
    /// Successful independent ciphertext-file fsync calls.
    chunk_fsync_count => ChunkFsync,
    /// Successful parent-directory fsync calls for local content durability.
    directory_fsync_count => DirectoryFsync,
    /// Directory entries yielded by local content scans.
    directory_entry_scan_count => DirectoryEntry,
    /// Successfully opened transactions owned by the auxiliary audit writer.
    audit_write_transaction_count => AuditWriteTransaction,
    /// Successful auxiliary audit commits in the shared metadata database.
    audit_commit_count => AuditCommit,
    /// Successful ciphertext audit-spool file fsync calls.
    audit_spool_fsync_count => AuditSpoolFsync,
    /// Actual Unix audit-directory fsync calls, excluding portable no-ops.
    audit_directory_fsync_count => AuditDirectoryFsync,
}

#[cfg(feature = "work-metrics")]
static OWNER: Mutex<()> = Mutex::new(());
#[cfg(feature = "work-metrics")]
static VALUES: [AtomicU64; COUNTER_COUNT] = [const { AtomicU64::new(0) }; COUNTER_COUNT];
#[cfg(feature = "work-metrics")]
thread_local! {
    static THREAD_VALUES: [std::cell::Cell<u64>; COUNTER_COUNT] =
        const { [const { std::cell::Cell::new(0) }; COUNTER_COUNT] };
    static THREAD_MEASURING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[inline(always)]
pub(in crate::core) fn record(counter: Counter, count: u64) {
    #[cfg(feature = "work-metrics")]
    {
        VALUES[counter as usize].fetch_add(count, Ordering::Relaxed);
        THREAD_VALUES.with(|values| {
            let value = &values[counter as usize];
            value.set(value.get().wrapping_add(count));
        });
    }
    #[cfg(not(feature = "work-metrics"))]
    let _ = (counter, count);
}

#[inline]
pub(in crate::core) fn timed<T>(counter: Counter, operation: impl FnOnce() -> T) -> T {
    #[cfg(feature = "work-metrics")]
    let started = std::time::Instant::now();
    let result = operation();
    #[cfg(feature = "work-metrics")]
    record(counter, started.elapsed().as_nanos() as u64);
    #[cfg(not(feature = "work-metrics"))]
    let _ = counter;
    result
}

#[inline(always)]
pub(in crate::core) fn metadata_point(found: bool) {
    record(Counter::MetadataPointLookup, 1);
    if found {
        record(Counter::MetadataPointRow, 1);
    }
}

#[inline(always)]
pub(in crate::core) fn metadata_value(bytes: usize) {
    metadata_value_prefix(bytes, bytes);
}

#[inline(always)]
pub(in crate::core) fn metadata_value_prefix(returned_bytes: usize, physical_bytes: usize) {
    record(Counter::MetadataValueReadBytes, returned_bytes as u64);
    record_max(Counter::MetadataMaxValueReadBytes, physical_bytes as u64);
}

#[inline(always)]
fn record_max(counter: Counter, count: u64) {
    #[cfg(feature = "work-metrics")]
    {
        VALUES[counter as usize].fetch_max(count, Ordering::Relaxed);
        THREAD_VALUES.with(|values| {
            let value = &values[counter as usize];
            value.set(value.get().max(count));
        });
    }
    #[cfg(not(feature = "work-metrics"))]
    let _ = (counter, count);
}

#[inline(always)]
pub(in crate::core) fn cas_point(found: bool) {
    record(Counter::CasPointLookup, 1);
    if found {
        record(Counter::CasPointRow, 1);
    }
}

#[cfg(feature = "work-metrics")]
impl WorkCounters {
    /// Logical database rows returned by point queries and range cursors.
    pub fn rows_read_count(&self) -> u64 {
        self.metadata_point_row_read_count
            + self.metadata_scan_row_read_count
            + self.cas_point_row_read_count
            + self.cas_scan_row_read_count
            + self.schema_row_read_count
    }

    /// Main metadata and CAS commits, excluding the auxiliary audit writer.
    pub fn non_audit_redb_commit_count(&self) -> u64 {
        self.metadata_commit_count + self.cas_commit_count
    }

    /// Successful commits from all observed writers in both local databases.
    pub fn redb_commit_count(&self) -> u64 {
        self.non_audit_redb_commit_count() + self.audit_commit_count
    }
}

/// One observation: process-wide and exclusive, or limited to the calling thread.
#[cfg(feature = "work-metrics")]
pub struct WorkMeasurement {
    scope: Scope,
}

#[cfg(feature = "work-metrics")]
enum Scope {
    Process(#[allow(dead_code)] MutexGuard<'static, ()>),
    Thread {
        start: WorkCounters,
        maximum: u64,
        // A thread measurement must finish on the thread that began it.
        _not_send: std::marker::PhantomData<*const ()>,
    },
}

#[cfg(feature = "work-metrics")]
impl WorkMeasurement {
    /// Start from zero; a concurrent or reentrant observation is rejected.
    pub fn begin() -> crate::core::Result<Self> {
        let owner = OWNER.try_lock().map_err(|_| {
            crate::core::Error::Locked(
                "A work measurement is already active or its owner panicked".into(),
            )
        })?;
        for value in &VALUES {
            value.store(0, Ordering::Relaxed);
        }
        Ok(Self {
            scope: Scope::Process(owner),
        })
    }

    /// Start counting work recorded on this thread only. Parallel measurements
    /// on other threads neither add to nor reset it. Work this thread hands to
    /// other threads is not counted. A nested thread measurement is rejected.
    pub fn begin_thread() -> crate::core::Result<Self> {
        if THREAD_MEASURING.with(|active| active.replace(true)) {
            return Err(crate::core::Error::Locked(
                "A thread work measurement is already active".into(),
            ));
        }
        // The largest single value is a maximum, not a sum, so it restarts here
        // and the thread's earlier maximum is restored when the scope ends.
        let slot = Counter::MetadataMaxValueReadBytes as usize;
        let maximum = THREAD_VALUES.with(|values| values[slot].replace(0));
        Ok(Self {
            scope: Scope::Thread {
                start: thread_snapshot(),
                maximum,
                _not_send: std::marker::PhantomData,
            },
        })
    }

    /// Return the completed scope's counters; process-lifetime recording continues.
    pub fn finish(self) -> WorkCounters {
        match &self.scope {
            Scope::Process(_) => snapshot(),
            Scope::Thread { start, .. } => {
                let mut work = thread_snapshot().since(*start);
                let slot = Counter::MetadataMaxValueReadBytes as usize;
                work.metadata_max_value_read_bytes =
                    THREAD_VALUES.with(|values| values[slot].get());
                work
            }
        }
    }
}

#[cfg(feature = "work-metrics")]
impl Drop for WorkMeasurement {
    // Ends a thread scope whether it finished or was abandoned.
    fn drop(&mut self) {
        if let Scope::Thread { maximum, .. } = self.scope {
            let slot = Counter::MetadataMaxValueReadBytes as usize;
            THREAD_VALUES.with(|values| values[slot].set(values[slot].get().max(maximum)));
            THREAD_MEASURING.with(|active| active.set(false));
        }
    }
}

/// Trigger observed at a successful immutable segment boundary.
#[derive(Clone, Copy)]
pub enum SegmentSealReason {
    /// The size publication boundary.
    Size,
    /// The wait publication boundary.
    Wait,
    /// Write quiet reached the publication window.
    Idle,
    /// The oldest pending entry reached its maximum age.
    MaxAge,
    /// The shutdown publication boundary.
    Shutdown,
    /// The round publication boundary.
    Round,
    /// The commit publication boundary.
    Commit,
}

impl SegmentSealReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Wait => "wait",
            Self::Idle => "idle",
            Self::MaxAge => "max_age",
            Self::Shutdown => "shutdown",
            Self::Round => "round",
            Self::Commit => "commit",
        }
    }
}

/// Record an index or audit seal without retaining object identities.
///
/// The debug event names the reason and the source line that sealed the segment.
#[track_caller]
pub fn record_segment_seal(audit: bool, reason: SegmentSealReason) {
    let caller = std::panic::Location::caller();
    tracing::debug!(
        event_code = "segment_sealed",
        audit,
        reason = reason.as_str(),
        source_file = caller.file(),
        source_line = caller.line(),
        "Segment sealed"
    );
    if tracing::enabled!(tracing::Level::TRACE) {
        tracing::trace!(
            event_code = "segment_sealed_stack",
            stack = %std::backtrace::Backtrace::force_capture(),
            "Segment seal call stack"
        );
    }
    let counter = match (audit, reason) {
        (false, SegmentSealReason::Size) => Counter::SegmentSealSize,
        (false, SegmentSealReason::Wait) => Counter::SegmentSealWait,
        (false, SegmentSealReason::Idle) => Counter::SegmentSealIdle,
        (false, SegmentSealReason::MaxAge) => Counter::SegmentSealMaxAge,
        (false, SegmentSealReason::Shutdown) => Counter::SegmentSealShutdown,
        (false, SegmentSealReason::Round) => Counter::SegmentSealRound,
        (false, SegmentSealReason::Commit) => Counter::SegmentSealCommit,
        (true, SegmentSealReason::Size) => Counter::AuditSegmentSealSize,
        (true, SegmentSealReason::Wait) => Counter::AuditSegmentSealWait,
        (true, SegmentSealReason::Idle) => Counter::AuditSegmentSealIdle,
        (true, SegmentSealReason::MaxAge) => Counter::AuditSegmentSealMaxAge,
        (true, SegmentSealReason::Shutdown) => Counter::AuditSegmentSealShutdown,
        (true, SegmentSealReason::Round) => Counter::AuditSegmentSealRound,
        (true, SegmentSealReason::Commit) => Counter::AuditSegmentSealCommit,
    };
    record(counter, 1);
}

#[cfg(all(test, feature = "work-metrics"))]
mod tests {
    use super::*;

    #[test]
    fn thread_measurements_ignore_other_threads_and_process_resets() -> crate::core::Result<()> {
        let measurement = WorkMeasurement::begin_thread()?;
        metadata_point(true);
        metadata_value(40);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Another thread's own measurement and plain recording.
                let other = WorkMeasurement::begin_thread().unwrap();
                metadata_point(true);
                metadata_value(9_000);
                assert_eq!(other.finish().metadata_point_lookup_count, 1);
                if let Ok(process) = WorkMeasurement::begin() {
                    metadata_point(false);
                    let _ = process.finish();
                }
            });
        });
        metadata_point(false);
        let work = measurement.finish();
        assert_eq!(work.metadata_point_lookup_count, 2);
        assert_eq!(work.metadata_point_row_read_count, 1);
        assert_eq!(work.metadata_value_read_bytes, 40);
        assert_eq!(work.metadata_max_value_read_bytes, 40);
        Ok(())
    }

    #[test]
    fn nested_thread_measurement_is_rejected_and_maximum_restarts() -> crate::core::Result<()> {
        metadata_value(5_000);
        let measurement = WorkMeasurement::begin_thread()?;
        assert!(matches!(
            WorkMeasurement::begin_thread(),
            Err(crate::core::Error::Locked(_))
        ));
        metadata_value(7);
        assert_eq!(measurement.finish().metadata_max_value_read_bytes, 7);
        let again = WorkMeasurement::begin_thread()?;
        assert_eq!(again.finish(), WorkCounters::default());
        // An abandoned scope ends with its value.
        drop(WorkMeasurement::begin_thread()?);
        WorkMeasurement::begin_thread()?.finish();
        Ok(())
    }
}
