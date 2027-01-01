//! Fixed schema counters, never keys, values, paths or an index walk on poll.
use crate::core::storage::metadata_store::Table;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const COUNT: usize = Table::ALL.len() + 2;
static ROWS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
static BYTES: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
static UNTRACKED: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static THREAD_ROWS: [std::cell::Cell<u64>; COUNT] = const { [const { std::cell::Cell::new(0) }; COUNT] };
}

/// Rows this thread scanned, so a bound test is not disturbed by parallel tests.
#[cfg(test)]
pub(in crate::core) fn thread_rows(table: Table) -> u64 {
    THREAD_ROWS.with(|rows| rows.get(table as usize).map_or(0, std::cell::Cell::get))
}

pub(in crate::core) fn row(table: Table) {
    #[cfg(test)]
    THREAD_ROWS.with(|rows| {
        if let Some(cell) = rows.get(table as usize) {
            cell.set(cell.get() + 1);
        }
    });
    if let Some(count) = ROWS.get(table as usize) {
        count.fetch_add(1, Relaxed);
    } else {
        // Future optional tables must not turn diagnostics into a business panic.
        UNTRACKED.fetch_add(1, Relaxed);
    }
}
pub(in crate::core) fn value(table: Table, bytes: usize) {
    if let Some(count) = BYTES.get(table as usize) {
        count.fetch_add(bytes as u64, Relaxed);
    }
}

/// Cursor rows and values returned to a caller, excluding point lookups.
#[derive(serde::Serialize)]
pub struct MetadataTableScans {
    /// Fixed schema label, never a business key or name.
    pub table_name: &'static str,
    /// Cursor rows encountered, including bounded lookahead rows.
    pub scan_rows_count: u64,
    /// Value bytes returned by the generic cursor, excluding lookahead.
    pub scan_value_read_bytes: u64,
}

/// Process-wide fixed-schema observations; unvisited tables are omitted as zero.
#[derive(serde::Serialize)]
pub struct MetadataScanSnapshot {
    /// Always `process_metadata_cursors`; excludes point lookups and specialized scans.
    pub scope: &'static str,
    /// True: absent fixed-schema tables have zero observed rows.
    pub zero_tables_omitted: bool,
    /// Rows from a future schema slot outside this recorder's fixed array.
    pub untracked_rows_count: u64,
    /// Cumulative observations of nonzero fixed-schema tables.
    pub tables: Vec<MetadataTableScans>,
}

/// Read only bounded atomic arrays; never query the database while polling.
pub fn snapshot() -> MetadataScanSnapshot {
    let tables = Table::ALL
        .into_iter()
        .chain([Table::CheckpointMergedOriginals, Table::VolumePlacement])
        .filter_map(|table| {
            let rows = ROWS.get(table as usize)?.load(Relaxed);
            (rows != 0).then(|| MetadataTableScans {
                table_name: table.name(),
                scan_rows_count: rows,
                scan_value_read_bytes: BYTES[table as usize].load(Relaxed),
            })
        })
        .collect();
    MetadataScanSnapshot {
        scope: "process_metadata_cursors",
        zero_tables_omitted: true,
        untracked_rows_count: UNTRACKED.load(Relaxed),
        tables,
    }
}
