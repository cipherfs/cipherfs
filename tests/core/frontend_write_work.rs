//! Process-isolated syscall and logical work for a default frontend write.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "work-metrics")]
use cipherfs::core::{
    Vault,
    audit::{
        AuditCompletion, AuditContext, AuditCountAccuracy, AuditDeliveryState, AuditOperation,
        AuditResult,
    },
    work_metrics::WorkMeasurement,
};

#[test]
fn default_frontend_write_work() -> cipherfs::core::Result<()> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    const NAME: &str = "default_frontend_write_work";
    if std::env::var("CIPHERFS_FRONTEND_WORK_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_FRONTEND_WORK_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    fn wchar(io: &mut std::fs::File) -> cipherfs::core::Result<u64> {
        use std::io::{Read, Seek};
        io.rewind()?;
        let mut counters = String::new();
        io.read_to_string(&mut counters)?;
        counters
            .lines()
            .find_map(|line| line.strip_prefix("wchar: "))
            .and_then(|value| value.parse().ok())
            .ok_or(cipherfs::core::Error::Aborted)
    }
    // Vault creation disables process dumping, which can deny a new procfs open.
    let mut io = std::fs::File::open("/proc/self/io")?;
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.flush_audit()?;
    let completion = AuditCompletion {
        result: AuditResult::Succeeded,
        error_code: None,
        delivery_state: AuditDeliveryState::Completed,
        input_bytes: Some(40 * 1024),
        output_bytes: Some(0),
        result_count: None,
        count_accuracy: AuditCountAccuracy::ExactAtBoundary,
    };
    let context = AuditContext::authenticated_http(b"frontend-work-fixture");
    let measurement = WorkMeasurement::begin()?;
    let before = wchar(&mut io)?;
    let attempt = context.run(|| vault.begin_audit_frontend(AuditOperation::Write))?;
    attempt.context().run(|| -> cipherfs::core::Result<()> {
        let staged = vault
            .prepare_write("object")?
            .read_from_reader(std::io::Cursor::new(vec![42; 40 * 1024]))?;
        vault.commit_write_deferred(staged).map(drop)
    })?;
    let delivery = attempt.begin_delivery(completion)?;
    delivery.finish(completion)?;
    let wchar_bytes = wchar(&mut io)? - before;
    let work = measurement.finish();
    println!(
        "default_frontend: wchar_bytes={wchar_bytes} work_counters={}",
        serde_json::to_string(&work).map_err(|_| cipherfs::core::Error::Aborted)?
    );
    assert_eq!(work.metadata_commit_count, 1);
    assert_eq!(work.audit_commit_count, 0);
    assert_eq!(work.pack_fsync_count, 1);
    vault.close()?;
    Ok(())
}
