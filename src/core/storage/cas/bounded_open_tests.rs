// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::work_metrics::WorkMeasurement;

#[test]
fn runtime_pin_batch_opens_one_read_transaction() -> Result<()> {
    let name =
        "core::storage::cas::bounded_open_tests::runtime_pin_batch_opens_one_read_transaction";
    if std::env::var("CIPHERFS_PIN_WORK_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_PIN_WORK_CHILD", name)
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let cas = ContentAddressedStorage::create(root.path())?;
    for count in [1u32, 128, 1024] {
        let hashes: Vec<[u8; 32]> = (0..count)
            .map(|index| {
                let mut hash = [0; 32];
                hash[..4].copy_from_slice(&index.to_be_bytes());
                hash
            })
            .collect();
        let measurement = WorkMeasurement::begin_thread()?;
        cas.pin_runtime_chunks(&hashes)?;
        let work = measurement.finish();
        assert_eq!(work.cas_read_transaction_count, 1);
        assert_eq!(work.cas_point_lookup_count, u64::from(count));
        for hash in &hashes {
            assert_eq!(cas.runtime_pin_count(hash)?, 1);
        }
        cas.unpin_runtime_chunks(&hashes)?;
    }
    Ok(())
}
