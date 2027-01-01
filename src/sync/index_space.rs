//! Estimate checkpoint join space before downloading archived index data.

use cipherfs::core::index::checkpoint_manifest::IndexSizeSummary;
use cipherfs::core::vault::filesystem_space;
use cipherfs::core::{Error, Result};
use std::path::Path;

// The planning model allocates 880 raw bytes for a single-version, single-unit
// object, including about 317 bytes of record body. Split the remaining 563
// bytes between record and unit rows, and apply the measured 14% page overhead.
const RECORD_OVERHEAD_BYTES: u128 = 435;
const UNIT_OVERHEAD_BYTES: u128 = 128;
// Round the isolated 100,000-object Partial join's 5.41× peak up to 5.5×.
const JOIN_PEAK_TENTHS: u128 = 55;

fn estimated_bytes(summary: IndexSizeSummary) -> (u128, u128) {
    let rows = u128::from(summary.original_record_body_length_bytes)
        + u128::from(summary.original_record_count) * RECORD_OVERHEAD_BYTES
        + u128::from(summary.unit_reference_count) * UNIT_OVERHEAD_BYTES;
    let steady = (rows * 114).div_ceil(100)
        + u128::from(summary.catalogue_and_shard_length_bytes)
        + u128::from(summary.archive_length_bytes);
    (steady, (steady * JOIN_PEAK_TENTHS).div_ceil(10))
}

pub(super) fn check_join_space(path: &Path, summary: IndexSizeSummary) -> Result<()> {
    let (steady, peak) = estimated_bytes(summary);
    let (available, _) = filesystem_space(path)?;
    let fits = peak <= u128::from(available);
    tracing::info!(
        event_code = "checkpoint_join_space",
        steady_index_estimate_bytes = %steady,
        join_peak_estimate_bytes = %peak,
        available_bytes = available,
        fits,
        "Estimated checkpoint join space"
    );
    if !fits {
        return Err(Error::BudgetExceeded(format!(
            "Estimated checkpoint join needs {peak} bytes, including an estimated {steady} byte index. \
             This device has {available} bytes available. Use a member's \
             HTTP API (/api/v1/server/file) or S3 gateway."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_join_estimate_counts_bodies_rows_and_retained_objects() {
        let summary = IndexSizeSummary {
            catalogue_and_shard_length_bytes: 1_000,
            archive_length_bytes: 100,
            original_record_body_length_bytes: 317,
            original_record_count: 1,
            unit_reference_count: 1,
        };
        assert_eq!(estimated_bytes(summary), (2_104, 11_572));
    }

    #[test]
    fn checkpoint_join_space_rejects_a_summary_beyond_device_capacity() -> Result<()> {
        let target = tempfile::tempdir()?;
        let summary = IndexSizeSummary {
            original_record_count: u64::MAX,
            ..Default::default()
        };
        assert!(matches!(
            check_join_space(target.path(), summary),
            Err(Error::BudgetExceeded(message)) if message.contains("/api/v1/server/file")
        ));
        check_join_space(target.path(), IndexSizeSummary::default())
    }
}
