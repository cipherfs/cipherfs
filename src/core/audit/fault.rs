//! Test-only process termination at durable boundaries. Never compiled into production.
pub(in crate::core) fn stop(stage: &str) {
    if std::env::var("CIPHERFS_AUDIT_CRASH_CHILD").as_deref() == Ok("1")
        && std::env::var("CIPHERFS_AUDIT_CRASH_STAGE").as_deref() == Ok(stage)
    {
        std::process::exit(99);
    }
}
