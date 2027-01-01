//! A wake-driven publisher that keeps no vault keys alive while waiting.

use super::*;
use std::sync::{Condvar, Weak};
use std::time::Duration;

#[derive(Clone)]
struct Owner {
    path: PathBuf,
    inner: Weak<Mutex<VaultInner>>,
    writes: Weak<streaming::WriteAdmission>,
    audit: Weak<crate::core::audit::manager::AuditManager>,
}

#[derive(Default)]
struct State {
    owner: Option<Owner>,
    requested: bool,
    running: bool,
    stopped: bool,
    worker: Option<std::thread::JoinHandle<()>>,
}

/// Shared only by caller handles, so the last caller drains the worker.
pub(super) struct PublisherOwner(Arc<PublisherSignal>);

impl Drop for PublisherOwner {
    fn drop(&mut self) {
        let worker = {
            let mut state = self.0.state.lock().unwrap_or_else(|p| p.into_inner());
            state.stopped = true;
            self.0.wake.notify_all();
            state.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

#[derive(Default)]
pub(super) struct PublisherSignal {
    state: Mutex<State>,
    wake: Condvar,
}

impl PublisherSignal {
    fn attach(&self, vault: &Vault) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).owner = Some(Owner {
            path: vault.path.clone(),
            inner: Arc::downgrade(&vault.inner),
            writes: Arc::downgrade(&vault.writes),
            audit: Arc::downgrade(&vault.audit),
        });
    }

    pub(super) fn request(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.stopped {
            return;
        }
        state.requested = true;
        if !state.running {
            if let Some(owner) = state.owner.clone() {
                let publisher = self.clone();
                state.running = true;
                match std::thread::Builder::new()
                    .name("cipherfs-publisher".into())
                    .spawn(move || publisher.run(owner))
                {
                    Ok(worker) => state.worker = Some(worker),
                    Err(_) => {
                        state.running = false;
                        tracing::warn!(
                            event_code = "publisher_spawn_failed",
                            "Publication remains queued"
                        );
                    }
                }
            }
        }
        self.wake.notify_one();
    }

    pub(super) fn stop(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).stopped = true;
        self.wake.notify_all();
    }

    fn wait(&self, timeout: Option<Duration>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.stopped && !state.requested {
            state = match timeout {
                Some(timeout) => {
                    self.wake
                        .wait_timeout(state, timeout)
                        .unwrap_or_else(|p| p.into_inner())
                        .0
                }
                None => self
                    .wake
                    .wait_while(state, |state| !state.stopped && !state.requested)
                    .unwrap_or_else(|p| p.into_inner()),
            };
        }
        state.requested = false;
        !state.stopped
    }

    fn run(&self, owner: Owner) {
        let mut timeout = None;
        while self.wait(timeout) {
            let (Some(inner), Some(writes), Some(audit)) = (
                owner.inner.upgrade(),
                owner.writes.upgrade(),
                owner.audit.upgrade(),
            ) else {
                break;
            };
            let vault = Vault {
                publisher_owner: None,
                path: owner.path.clone(),
                inner,
                writes,
                audit,
            };
            let handle_delay = handles::buffering::seal_idle(&vault);
            let delay = {
                let Ok(inner) = vault.inner.lock() else {
                    break;
                };
                if inner.check().is_err() {
                    None
                } else {
                    let pending = inner
                        .pending_observation
                        .map(|observation| observation.remaining(&inner.write_options.publisher));
                    let packs = inner.staged_pack_delay_ms().map(Duration::from_millis);
                    pending.into_iter().chain(packs).min()
                }
            };
            match delay {
                None => timeout = handle_delay,
                Some(delay) if !delay.is_zero() => {
                    timeout = Some(handle_delay.map_or(delay, |handle| handle.min(delay)))
                }
                Some(_) => {
                    let result = vault
                        .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                            let mut inner = vault.lock_inner()?;
                            inner.seal_due_staged_packs()?;
                            let options = inner.write_options.publisher;
                            let published = inner.publish_pending_if_due(&options)?;
                            if published != 0 {
                                inner.restore_full_storage_pending()?;
                            }
                            Ok(published)
                        })
                        .and_then(|_| {
                            let mirror = vault.lock_inner()?.full_storage_pending;
                            if mirror {
                                vault.flush_full_storage()?;
                            }
                            Ok(())
                        });
                    timeout = Some(if result.is_err() {
                        tracing::warn!(
                            event_code = "publisher_retry_pending",
                            "Publication remains queued"
                        );
                        Duration::from_secs(1)
                    } else {
                        Duration::from_millis(1)
                    });
                }
            }
        }
        self.state.lock().unwrap_or_else(|p| p.into_inner()).running = false;
    }
}

impl Vault {
    pub(super) fn attach_publisher(mut self) -> Result<Self> {
        let (signal, resume) = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
            let resume =
                inner.resume_pending_observation()? || inner.staged_pack_delay_ms().is_some();
            (inner.publisher_signal.clone(), resume)
        };
        signal.attach(&self);
        self.publisher_owner = Some(Arc::new(PublisherOwner(signal.clone())));
        if resume {
            signal.request();
        }
        Ok(self)
    }
}

impl VaultInner {
    pub(super) fn resume_pending_observation(&mut self) -> Result<bool> {
        if self.check().is_err() {
            return Ok(false);
        }
        let first_id = crate::core::storage::pending::resume_id(&self.db.read()?)?;
        self.pending_observation = first_id.map(super::pending::PendingObservation::resumed);
        Ok(first_id.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_publication_seals_without_a_polling_barrier() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let before = vault.local_frontier()?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 200;
        vault.set_write_options(options)?;
        vault.write_file("body", b"scheduled durable body")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while vault.pending_record_count()? != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "Publisher did not seal the tail"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(vault.local_frontier()?, before);
        assert_eq!(vault.read_file("body")?, b"scheduled durable body");
        assert_eq!(vault.fsck(true)?.version_count, 1);
        Ok(())
    }

    #[test]
    fn zero_window_signs_each_ordinary_write_before_returning() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        let before = vault.local_frontier()?;
        vault.write_file("first", b"first")?;
        let first = vault.local_frontier()?;
        assert_ne!(first, before);
        assert_eq!(vault.pending_record_count()?, 0);
        vault.write_file("second", b"second")?;
        assert_ne!(vault.local_frontier()?, first);
        assert_eq!(vault.pending_record_count()?, 0);
        Ok(())
    }

    #[test]
    fn last_caller_drop_drains_worker_and_releases_the_vault() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 60_000;
        vault.set_write_options(options)?;
        vault.write_file("body", b"recoverable pending body")?;
        let inner = Arc::downgrade(&vault.inner);
        let clone = vault.clone();
        drop(vault);
        assert!(inner.upgrade().is_some());
        drop(clone);
        assert!(inner.upgrade().is_none());
        let reopened = Vault::open(root.path(), "password")?;
        assert_eq!(reopened.read_file("body")?, b"recoverable pending body");
        assert_eq!(reopened.pending_record_count()?, 1);
        Ok(())
    }

    #[test]
    fn recovered_tail_resumes_publication_without_a_new_mutation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let staged = vault
            .prepare_write("recovered")?
            .read_from_reader(std::io::Cursor::new(b"recovered scheduled body"))?;
        vault.commit_write_deferred(staged)?;
        let before = vault.local_frontier()?;
        drop(vault);
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(vault.pending_record_count()?, 1);
        assert_eq!(vault.local_frontier()?, before);
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 100;
        vault.set_write_options(options)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while vault.pending_record_count()? != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "Recovered tail was not published"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(vault.local_frontier()?, before);
        assert_eq!(vault.read_file("recovered")?, b"recovered scheduled body");
        Ok(())
    }
}
