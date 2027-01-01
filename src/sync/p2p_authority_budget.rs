//! Fixed local budgets for authority preparation, authentication and transport.
//! The wire, peer advertisements and remote sizes cannot raise these budgets.

use super::{P2pSyncError, Result};
use std::{future::Future, time::Duration};
use tokio::time::Instant;

// Initiator: opening + export + send + remote's four preparation phases +
// receive + admit + authorize = ten 120s windows at most. The acceptor has
// only seven. This is a hard bound on the asynchronous exchange future,
// not a claim that a synchronous Core worker can be forcibly preempted.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(1200);
// Remote receive, admission, repair and export are four separate 120s phases.
pub(super) const RESPONSE_PREPARATION_TIMEOUT: Duration = Duration::from_secs(480);

pub(super) fn deadline(duration: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(duration)
        .ok_or(P2pSyncError::Network("authority deadline overflow"))
}

struct Observation {
    role: &'static str,
    stage: &'static str,
    started: std::time::Instant,
    outcome: &'static str,
}

impl Observation {
    fn new(role: &'static str, stage: &'static str) -> Self {
        Self {
            role,
            stage,
            started: std::time::Instant::now(),
            outcome: "cancelled_or_total_timeout",
        }
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::debug!(
            role = self.role,
            stage = self.stage,
            duration_ms,
            outcome = self.outcome,
            "P2P authority phase finished"
        );
        // Test failures must retain stage evidence without requiring a global
        // tracing subscriber. Only fixed labels and elapsed time are emitted.
        #[cfg(test)]
        report_test_progress(&serde_json::json!({
            "kind": "progress",
            "progress": {
                "code": "p2p_authority_phase_finished",
                "role": self.role,
                "stage": self.stage,
                "duration_ms": duration_ms,
                "outcome": self.outcome
            },
            "trace": {}
        }));
    }
}

pub(super) async fn exchange<T>(operation: impl Future<Output = Result<T>>) -> Result<T> {
    exchange_with_timeout(TOTAL_TIMEOUT, operation).await
}

async fn exchange_with_timeout<T>(
    duration: Duration,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    let deadline = deadline(duration)?;
    let mut observation = Observation::new("local", "exchange_total");
    match tokio::time::timeout_at(deadline, operation).await {
        Ok(result) => {
            observation.outcome = if result.is_ok() {
                "completed"
            } else {
                "rejected"
            };
            result
        }
        Err(_) => {
            observation.outcome = "total_timeout";
            Err(P2pSyncError::Network("authority proof timed out"))
        }
    }
}

pub(super) async fn phase<T>(
    role: &'static str,
    stage: &'static str,
    duration: Duration,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    let deadline = deadline(duration)?;
    let mut observation = Observation::new(role, stage);
    match tokio::time::timeout_at(deadline, operation).await {
        Ok(result) => {
            observation.outcome = if result.is_ok() {
                "completed"
            } else {
                "rejected"
            };
            result
        }
        Err(_) => {
            observation.outcome = "phase_timeout";
            Err(P2pSyncError::Network("authority proof timed out"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::REQUEST_TIMEOUT;
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    type TestResult = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

    #[test]
    fn unrepresentable_deadlines_fail_closed_instead_of_becoming_unbounded() {
        assert!(matches!(
            deadline(Duration::MAX),
            Err(P2pSyncError::Network("authority deadline overflow"))
        ));
    }

    #[tokio::test]
    async fn separate_completed_phases_can_outlast_one_phase_but_not_the_total() -> TestResult {
        let phase_duration = Duration::from_millis(200);
        let started = std::time::Instant::now();
        exchange_with_timeout(Duration::from_secs(3), async {
            for _ in 0..2 {
                phase("test", "local_preparation", phase_duration, async {
                    tokio::time::sleep(Duration::from_millis(125)).await;
                    Ok(())
                })
                .await?;
            }
            Ok(())
        })
        .await?;
        assert!(started.elapsed() >= phase_duration);
        assert_eq!(TOTAL_TIMEOUT, REQUEST_TIMEOUT * 10);
        assert_eq!(RESPONSE_PREPARATION_TIMEOUT, REQUEST_TIMEOUT * 4);
        Ok(())
    }

    #[tokio::test]
    async fn completed_phase_never_renews_the_total_deadline() -> TestResult {
        let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let progress = completed.clone();
        let total = exchange_with_timeout(Duration::from_millis(75), async move {
            for _ in 0..100 {
                phase("test", "progressing_phase", Duration::from_secs(1), async {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    progress.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await?;
            }
            Ok(())
        })
        .await;
        assert!(matches!(
            total,
            Err(P2pSyncError::Network("authority proof timed out"))
        ));
        assert!(completed.load(Ordering::SeqCst) < 100);
        Ok(())
    }

    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn no_progress_phase_expires_and_drops_the_partial_async_operation() -> TestResult {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        let result = phase("test", "stalled_transfer", Duration::ZERO, async move {
            let _guard = guard;
            std::future::pending::<Result<()>>().await
        })
        .await;
        assert!(matches!(
            result,
            Err(P2pSyncError::Network("authority proof timed out"))
        ));
        assert!(dropped.load(Ordering::SeqCst));
        Ok(())
    }

    struct ReleaseWorker(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseWorker {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_core_wait_stays_owned_until_actual_worker_drain() -> TestResult {
        let workers = super::super::BlockingWorkers::new();
        let (release, released) = std::sync::mpsc::channel();
        let release_guard = ReleaseWorker(Some(release));
        let (started, ready) = tokio::sync::oneshot::channel();
        let worker = workers.spawn(move || {
            let _ = started.send(());
            let _ = released.recv_timeout(Duration::from_secs(30));
        })?;
        tokio::time::timeout(Duration::from_secs(5), ready).await??;
        let result = phase(
            "test",
            "blocked_core_admission",
            Duration::ZERO,
            async move {
                worker
                    .await
                    .map_err(|_| P2pSyncError::Network("test Core worker stopped"))?;
                Ok(())
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(P2pSyncError::Network("authority proof timed out"))
        ));
        workers.close();
        assert!(workers.ensure_open().is_err());
        assert_eq!(*workers.active.borrow(), 1);
        assert!(
            tokio::time::timeout(Duration::ZERO, workers.wait_idle())
                .await
                .is_err()
        );
        drop(release_guard);
        tokio::time::timeout(Duration::from_secs(5), workers.wait_idle()).await?;
        assert_eq!(*workers.active.borrow(), 0);
        Ok(())
    }
}

/// Test builds report each phase on stderr, so a failing test keeps its stage
/// evidence without a global tracing subscriber.
#[cfg(test)]
#[allow(clippy::print_stderr)]
fn report_test_progress(event: &serde_json::Value) {
    eprintln!("{event}");
}
