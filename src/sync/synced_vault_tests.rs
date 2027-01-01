//! Real QUIC verifies cancellation and shutdown against in-flight core workers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::io;
use std::time::Duration;
use tokio::time::{sleep, timeout};

#[tokio::test]
async fn queued_page_requests_do_not_retain_the_database_or_block_close() {
    use std::{future::Future, task::Poll};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("v");
    let core = Vault::create(&path, "password").unwrap();
    core.write_file("a", b"old").unwrap();
    core.write_file("a", b"new").unwrap();
    core.write_file("b", b"body").unwrap();
    let list_after = core
        .list_file_entries_page("", 1, None)
        .unwrap()
        .continuation;
    let history_after = core.file_history_page("a", 1, None).unwrap().continuation;
    let client = SyncedVault::new(core);
    let permits = client
        .state
        .operations
        .clone()
        .acquire_many_owned(MAX_CORE_OPERATIONS)
        .await
        .unwrap();
    let mut list = Box::pin(client.list_page("", 1, list_after));
    let mut history = Box::pin(client.history_page("a", 1, history_after));
    std::future::poll_fn(|cx| {
        assert!(list.as_mut().poll(cx).is_pending());
        assert!(history.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // Both polled requests retain their continuations and await admission. No
    // core worker has been admitted, so close must release the owner immediately.
    timeout(Duration::from_secs(5), client.close())
        .await
        .unwrap()
        .unwrap();
    let reopened = Vault::open(&path, "password").unwrap();
    assert_eq!(reopened.read_file("a").unwrap(), b"new");
    assert!(matches!(list.await, Err(SyncedVaultError::Closed)));
    assert!(matches!(history.await, Err(SyncedVaultError::Closed)));
    drop(permits);
    reopened.close().unwrap();
}

struct ReleaseCommitOnDrop(Option<std::sync::mpsc::Sender<()>>);

impl ReleaseCommitOnDrop {
    fn release(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

impl Drop for ReleaseCommitOnDrop {
    fn drop(&mut self) {
        // A failed assertion must not strand spawn_blocking and hang runtime teardown.
        self.release();
    }
}

fn notification_only_options() -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: crate::sync::RelayConfig::no_relay(),
        poll_interval: Duration::from_secs(60 * 60),
        ..BackgroundSyncOptions::default()
    }
}

async fn wait_for_initial_idle_success(client: &SyncedVault) {
    timeout(Duration::from_secs(20), async {
        loop {
            let status = client.sync_status().await.unwrap();
            if status.len() == 1 && status[0].successful_sync_count > 0 && !status[0].is_syncing {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("initial real QUIC exchange did not become idle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_caller_still_notifies_peers_after_the_blocking_commit() {
    let directory = tempfile::tempdir().unwrap();
    let local = SyncedVault::create(directory.path().join("local"), "password")
        .await
        .unwrap();
    let remote = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        let bundle = local
            .enroll_device(pending.request().unwrap())
            .await
            .unwrap();
        SyncedVault::new(
            pending
                .complete(
                    directory.path().join("remote"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
                .unwrap(),
        )
    };
    // Isolate post-commit notification from the ordinary publication age.
    local
        .core_operation(true, |vault| {
            let mut options = vault.write_options()?;
            options.publisher.publish_window_ms = 0;
            vault.set_write_options(options)
        })
        .await
        .unwrap();
    local
        .enable_sync(notification_only_options())
        .await
        .unwrap();
    remote
        .enable_sync(notification_only_options())
        .await
        .unwrap();
    local
        .add_sync_peer(remote.sync_addr().await.unwrap())
        .await
        .unwrap();
    remote
        .add_sync_peer(local.sync_addr().await.unwrap())
        .await
        .unwrap();
    tokio::join!(
        wait_for_initial_idle_success(&local),
        wait_for_initial_idle_success(&remote),
    );

    let bytes = b"this commit must notify even after its caller was cancelled".to_vec();
    let expected = bytes.clone();
    let (entered_sender, entered_receiver) = tokio::sync::oneshot::channel();
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let mut gate = ReleaseCommitOnDrop(Some(release_sender));
    let writer = local.clone();
    let user_task = tokio::spawn(async move {
        writer
            .core_operation(true, move |vault| {
                let _ = entered_sender.send(());
                release_receiver
                    .recv()
                    .map_err(|_| cipherfs::core::Error::Aborted)?;
                vault.write_file("cancelled-put", &bytes)
            })
            .await
    });
    timeout(Duration::from_secs(5), entered_receiver)
        .await
        .expect("committing worker did not reach the gate")
        .expect("committing worker stopped before reaching the gate");
    user_task.abort();
    assert!(
        user_task
            .await
            .expect_err("user await was not cancelled")
            .is_cancelled()
    );
    gate.release();

    // Both initial exchanges have finished and neither node polls for an hour.
    // Index visibility and a successful on-demand read within seconds therefore
    // require the notification sent by core_operation's committing worker.
    let received = timeout(Duration::from_secs(10), async {
        loop {
            match remote.get("cancelled-put").await {
                Ok(bytes) => return Ok(bytes),
                Err(SyncedVaultError::Core(
                    cipherfs::core::Error::NotFound(_) | cipherfs::core::Error::ContentUnavailable,
                )) => sleep(Duration::from_millis(20)).await,
                Err(error) => return Err(error),
            }
        }
    })
    .await;
    let remote_info = remote.head("cancelled-put").await;
    let (local_closed, remote_closed) = tokio::join!(local.close(), remote.close());
    local_closed.unwrap();
    remote_closed.unwrap();
    assert_eq!(
        remote_info
            .expect("remote index did not contain the committed object")
            .size,
        expected.len() as u64
    );
    assert_eq!(
        received
            .expect("cancelled commit was not notified before the polling interval")
            .expect("remote content read failed"),
        expected
    );
}

struct ClockGate {
    thread_id: std::thread::ThreadId,
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[derive(Default)]
struct WriteClock(std::sync::Mutex<Option<ClockGate>>);

impl cipherfs::core::Clock for WriteClock {
    fn now_ms(&self) -> u64 {
        let gate = {
            let mut armed = self.0.lock().unwrap();
            if armed
                .as_ref()
                .is_some_and(|gate| gate.thread_id == std::thread::current().id())
            {
                armed.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            let _ = gate.entered.send(());
            let _ = gate.release.recv();
        }
        cipherfs::core::Clock::now_ms(&cipherfs::core::SystemClock)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_drains_a_peer_worker_blocked_by_a_write_before_immediate_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let local_path = directory.path().join("local");
    // The facade is the sole owner. No external core Vault clone can pin the DB.
    let clock = Arc::new(WriteClock::default());
    let local =
        SyncedVault::new(Vault::create_with_clock(&local_path, "password", clock.clone()).unwrap());
    let remote = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        let bundle = local
            .enroll_device(pending.request().unwrap())
            .await
            .unwrap();
        SyncedVault::new(
            pending
                .complete(
                    directory.path().join("remote"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
                .unwrap(),
        )
    };
    local
        .enable_sync(notification_only_options())
        .await
        .unwrap();
    remote
        .enable_sync(notification_only_options())
        .await
        .unwrap();
    let remote_address = remote.sync_addr().await.unwrap();
    let expected = b"a committed gated write survives worker drain and reopen".to_vec();
    let (entered_sender, entered_receiver) = tokio::sync::oneshot::channel();
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let mut gate = ReleaseCommitOnDrop(Some(release_sender));
    let reader = io::Cursor::new(expected.clone());
    let writer = local.clone();
    let write_task = tokio::spawn(async move {
        writer
            .core_operation(true, move |vault| {
                // Input consumption releases the core mutex. Gate the write's clock
                // callback instead, which prepare_write calls while holding it.
                // Bind the gate to this worker so background maintenance cannot take it.
                *clock.0.lock().unwrap() = Some(ClockGate {
                    thread_id: std::thread::current().id(),
                    entered: entered_sender,
                    release: release_receiver,
                });
                vault.write_from_reader("gated-put", reader)
            })
            .await
    });
    timeout(Duration::from_secs(5), entered_receiver)
        .await
        .expect("write did not enter the reader while holding the core mutex")
        .expect("write stopped before entering its reader");

    for _ in 0..3 {
        local.add_sync_peer(remote_address.clone()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let statuses = local.sync_status().await.unwrap();
                if statuses.len() == 1 && statuses[0].is_syncing {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer reconciliation did not start while the core mutex was held");
    }

    let closed_clone = local.clone();
    let closing = local.clone();
    let close_task = tokio::spawn(async move { closing.close().await });
    // list exits at the facade's Closed check without needing the gated mutex.
    timeout(Duration::from_secs(5), async {
        loop {
            if closed_clone.state.closed.load(Ordering::Acquire) {
                assert!(matches!(
                    closed_clone.list("").await,
                    Err(SyncedVaultError::Closed)
                ));
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("close did not reject new operations");
    assert!(!close_task.is_finished(), "close skipped in-flight work");
    gate.release();
    timeout(Duration::from_secs(10), write_task)
        .await
        .expect("write did not finish after gate release")
        .expect("write worker panicked")
        .unwrap();
    timeout(Duration::from_secs(10), close_task)
        .await
        .expect("close did not drain the cancelled peer's blocking worker")
        .expect("close worker panicked")
        .unwrap();

    // Retain both closed clones, with the other node still serving. There is no
    // sleep or GC retry between shutdown completion and opening the same path.
    let reopened = SyncedVault::open(&local_path, "password")
        .await
        .expect("shutdown completion retained a worker-owned database handle");
    assert!(matches!(
        local.get("gated-put").await,
        Err(SyncedVaultError::Closed)
    ));
    assert!(matches!(
        closed_clone.list("").await,
        Err(SyncedVaultError::Closed)
    ));
    assert_eq!(reopened.get("gated-put").await.unwrap(), expected);
    let (reopened_closed, remote_closed) = tokio::join!(reopened.close(), remote.close());
    reopened_closed.unwrap();
    remote_closed.unwrap();
}
