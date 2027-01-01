//! Scope binding diagnostics to CipherFS calls and the SDK's own workers.
//! An embedding application keeps its process-wide subscriber.
use agent_first_data::{OutputFormat, tracing::AfdataLayer};
use std::sync::OnceLock;
use tracing::dispatcher::{self, Dispatch};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt};

fn dispatch() -> &'static Dispatch {
    static LOGS: OnceLock<Dispatch> = OnceLock::new();
    LOGS.get_or_init(|| {
        let layer = AfdataLayer::new(OutputFormat::Json, crate::diagnostics::log_redactor());
        Dispatch::new(
            tracing_subscriber::registry()
                .with(Targets::new().with_target("cipherfs", tracing::Level::WARN))
                .with(layer),
        )
    })
}

/// Use this at a language binding's synchronous entry point.
pub fn with_binding_logs<T>(operation: impl FnOnce() -> T) -> T {
    dispatcher::with_default(dispatch(), operation)
}

pub(super) fn start_worker() {
    thread_local! {
        static LOGS: dispatcher::DefaultGuard = dispatcher::set_default(dispatch());
    }
    LOGS.with(|_| {});
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn afdata_binding_log_is_a_redacted_protocol_event() -> Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let layer = AfdataLayer::new(OutputFormat::Json, crate::diagnostics::log_redactor())
            .with_writer(file.reopen()?);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                error_code = "sync_failed",
                error = "private-canary",
                endpoint_url = "https://user:private-canary@example.com/path",
                token_secret = "private-canary",
                duration_ms = 27_u64,
                "Synchronization stopped"
            );
        });
        let line = std::fs::read_to_string(file.path())?;
        assert!(!line.contains("private-canary"));
        let event: serde_json::Value = serde_json::from_str(&line)?;
        assert!(agent_first_data::validate_protocol_event(&event).is_ok());
        assert_eq!(event["kind"], "log");
        assert_eq!(event["log"]["error_code"], "sync_failed");
        assert_eq!(event["log"]["duration_ms"], 27);
        Ok(())
    }

    #[test]
    fn afdata_scoped_binding_logs_restore_the_host() {
        dispatcher::with_default(&Dispatch::none(), || {
            assert!(!tracing::enabled!(tracing::Level::WARN));
            with_binding_logs(|| {
                assert!(tracing::enabled!(tracing::Level::WARN));
                assert!(!tracing::enabled!(tracing::Level::INFO));
            });
            assert!(!tracing::enabled!(tracing::Level::WARN));
        });
    }

    #[test]
    fn afdata_binding_workers_have_a_subscriber() {
        let active = super::super::block(async {
            tokio::spawn(async { tracing::enabled!(tracing::Level::WARN) }).await
        });
        assert!(matches!(active, Ok(Ok(true))));
    }
}
