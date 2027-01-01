//! Owned seal/drain transitions and an optional activity-based idle policy.
use super::*;
use std::time::{Duration, Instant};

impl ClientState {
    async fn seal(self: &Arc<Self>, idle: Option<Duration>) -> SyncedVaultResult<bool> {
        let _lifecycle = self.lifecycle.lock().await;
        let vault = {
            let slot = self
                .vault
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?;
            if self.closed.load(Ordering::Acquire) {
                return Err(SyncedVaultError::Closed);
            }
            if self.sealed.load(Ordering::Acquire) {
                return Ok(false);
            }
            if let Some(timeout) = idle {
                if *self
                    .idle_timeout
                    .lock()
                    .map_err(|_| SyncedVaultError::WorkerStopped)?
                    != Some(timeout)
                    || *self.active_workers.borrow() != 0
                    || self
                        .last_activity
                        .lock()
                        .map_err(|_| SyncedVaultError::WorkerStopped)?
                        .elapsed()
                        < timeout
                {
                    return Ok(false);
                }
            }
            let vault = slot.clone().ok_or(SyncedVaultError::Closed)?;
            self.sealed.store(true, Ordering::Release);
            self.closing.send_replace(true);
            vault
        };
        self.credential_context()?.close();
        let background = self
            .synchronization
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?
            .take();
        let sync_result = if let Some(background) = background {
            background.cancel_pending();
            background.shutdown().await.map_err(SyncedVaultError::from)
        } else {
            Ok(())
        };
        let mut active = self.active_workers.subscribe();
        while *active.borrow_and_update() != 0 {
            active
                .changed()
                .await
                .map_err(|_| SyncedVaultError::WorkerStopped)?;
        }
        let changed = tokio::task::spawn_blocking(move || vault.seal())
            .await
            .map_err(|_| SyncedVaultError::WorkerStopped)??;
        sync_result?;
        Ok(changed)
    }
}

impl SyncedVault {
    /// Operational status remains available while key-bearing methods are denied.
    pub fn is_sealed(&self) -> SyncedVaultResult<bool> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(SyncedVaultError::Closed);
        }
        let vault = self
            .state
            .vault
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?
            .clone()
            .ok_or(SyncedVaultError::Closed)?;
        Ok(vault.is_sealed())
    }

    /// Revoke transport credentials, stop synchronization, drain admitted work and
    /// clear Core keys. The owned transition survives an abandoned caller.
    pub async fn seal(&self) -> SyncedVaultResult<bool> {
        let state = self.state.clone();
        tokio::spawn(async move { state.seal(None).await })
            .await
            .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    /// Authenticate the same owner and install a fresh provider/context. Old
    /// credential handles stay revoked; synchronization must be enabled afresh.
    pub async fn unseal_with_password(
        &self,
        password: &str,
        provider: Arc<dyn CredentialProvider>,
    ) -> SyncedVaultResult<bool> {
        let password = Zeroizing::new(password.to_owned());
        self.unseal_using(provider, move |vault| vault.unseal_with_password(&password))
            .await
    }

    /// Use an independent external-key wrap without retaining the caller's key.
    pub async fn unseal_with_unlock_key(
        &self,
        source_id: &str,
        key: &[u8; 32],
        provider: Arc<dyn CredentialProvider>,
    ) -> SyncedVaultResult<bool> {
        let source_id = source_id.to_owned();
        let key = Zeroizing::new(*key);
        self.unseal_using(provider, move |vault| {
            vault.unseal_with_unlock_key(&source_id, &key)
        })
        .await
    }

    async fn unseal_using(
        &self,
        provider: Arc<dyn CredentialProvider>,
        operation: impl FnOnce(&Vault) -> cipherfs::core::Result<bool> + Send + 'static,
    ) -> SyncedVaultResult<bool> {
        let state = self.state.clone();
        tokio::spawn(async move {
            let _lifecycle = state.lifecycle.lock().await;
            if state.closed.load(Ordering::Acquire) {
                return Err(SyncedVaultError::Closed);
            }
            let vault = state
                .vault
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?
                .clone()
                .ok_or(SyncedVaultError::Closed)?;
            let changed = tokio::task::spawn_blocking(move || operation(&vault))
                .await
                .map_err(|_| SyncedVaultError::WorkerStopped)??;
            // Authenticate even when already unsealed, without revoking valid work.
            if changed {
                let fresh = CredentialContext::new(provider);
                let old = std::mem::replace(
                    &mut *state
                        .credentials
                        .lock()
                        .map_err(|_| SyncedVaultError::WorkerStopped)?,
                    fresh,
                );
                drop(old);
                *state
                    .last_activity
                    .lock()
                    .map_err(|_| SyncedVaultError::WorkerStopped)? = Instant::now();
                state.closing.send_replace(false);
                state.sealed.store(false, Ordering::Release);
            }
            Ok(changed)
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    /// None disables idle sealing. Background polling does not count as user
    /// activity. Active operations drain before keys are removed.
    pub fn set_idle_timeout(&self, timeout: Option<Duration>) -> SyncedVaultResult<()> {
        self.state.ensure_open()?;
        if timeout.is_some_and(|value| value.is_zero()) {
            return Err(cipherfs::core::Error::InvalidConfig(
                "Idle timeout must be positive".into(),
            )
            .into());
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| SyncedVaultError::WorkerStopped)?;
        *self
            .state
            .idle_timeout
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)? = timeout;
        *self
            .state
            .last_activity
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)? = Instant::now();
        if !self.state.idle_monitor.swap(true, Ordering::AcqRel) {
            let weak = Arc::downgrade(&self.state);
            runtime.spawn(async move {
                loop {
                    let interval = {
                        let Some(state) = weak.upgrade() else {
                            return;
                        };
                        if state.closed.load(Ordering::Acquire) {
                            return;
                        }
                        let timeout = *state
                            .idle_timeout
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        timeout.map_or(Duration::from_secs(1), |timeout| {
                            (timeout / 4).clamp(Duration::from_millis(1), Duration::from_secs(1))
                        })
                    };
                    tokio::time::sleep(interval).await;
                    let Some(state) = weak.upgrade() else {
                        return;
                    };
                    let timeout = *state
                        .idle_timeout
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if let Some(timeout) = timeout {
                        if let Err(error) = state.seal(Some(timeout)).await {
                            if matches!(error, SyncedVaultError::Closed) {
                                return;
                            }
                            tracing::warn!(error_code = "idle_seal_failed", "Idle seal failed");
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_seal_preserves_owner_revokes_context_and_unseal_starts_a_fresh_generation() {
        let root = tempfile::tempdir().unwrap();
        let client = SyncedVault::create(root.path(), "password").await.unwrap();
        client
            .put("file", b"idle fixture", ContentType::Detect)
            .await
            .unwrap();
        let owner = client.core().unwrap().owner_info().unwrap();
        let old = client.credential_context().unwrap();
        let handle = client.core().unwrap().open_file_handle("file").unwrap();
        client
            .set_idle_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !client.is_sealed().unwrap() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(old.is_closed());
        assert!(matches!(
            client.get("file").await,
            Err(SyncedVaultError::Core(cipherfs::core::Error::Sealed))
        ));
        assert!(handle.info().is_err());
        assert!(Vault::open(root.path(), "password").is_err());
        assert!(
            client
                .unseal_with_password("wrong", Arc::new(EnvironmentCredentialProvider))
                .await
                .is_err()
        );
        assert!(client.is_sealed().unwrap());
        client
            .unseal_with_password("password", Arc::new(EnvironmentCredentialProvider))
            .await
            .unwrap();
        client.set_idle_timeout(None).unwrap();
        assert!(old.is_closed());
        assert!(!client.credential_context().unwrap().is_closed());
        assert!(handle.info().is_err());
        assert_eq!(client.core().unwrap().owner_info().unwrap(), owner);
        assert_eq!(client.get("file").await.unwrap(), b"idle fixture");
        client.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn user_activity_restarts_idle_deadline_and_policy_can_be_disabled() {
        let root = tempfile::tempdir().unwrap();
        let client = SyncedVault::create(root.path(), "password").await.unwrap();
        client
            .put("file", b"active fixture", ContentType::Detect)
            .await
            .unwrap();
        client
            .set_idle_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(client.get("file").await.unwrap(), b"active fixture");
        }
        client.set_idle_timeout(None).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!client.is_sealed().unwrap());
        assert!(client.set_idle_timeout(Some(Duration::ZERO)).is_err());
        client.close().await.unwrap();
    }
}
