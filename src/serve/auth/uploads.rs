//! Session-scoped cancellation and lifetime tracking for encrypted upload workers.

use crate::serve::{AppState, error::AppError};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{Notify, watch};

/// Session identity checked by middleware and rechecked at upload admission/commit.
#[derive(Clone)]
pub struct SessionId(pub String);

#[derive(Default)]
struct Registry {
    next: u64,
    entries: BTreeMap<u64, watch::Sender<bool>>,
}

/// Tracks both request forwarding and blocking workers until all staging is dropped.
#[derive(Default)]
pub struct UploadRegistry {
    registry: Mutex<Registry>,
    idle: Notify,
}

pub(in crate::serve) struct UploadPermit {
    registry: Arc<UploadRegistry>,
    id: u64,
    signal: watch::Sender<bool>,
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        self.registry
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .remove(&self.id);
        self.registry.idle.notify_waiters();
    }
}

pub(in crate::serve) struct ActiveUpload {
    permit: Arc<UploadPermit>,
    pub session: SessionId,
    cancel_on_drop: bool,
}

impl Drop for ActiveUpload {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.permit.signal.send_replace(true);
        }
    }
}

impl ActiveUpload {
    pub async fn admit(state: &AppState, session: SessionId) -> Result<Self, AppError> {
        let current = state.auth_session.lock().await;
        if current.as_deref() != Some(session.0.as_str()) {
            return Err(revoked());
        }
        let (signal, _) = watch::channel(false);
        let id = {
            let mut registry = state
                .uploads
                .registry
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            registry.next = registry
                .next
                .checked_add(1)
                .ok_or_else(|| AppError::Internal("Upload identity exhausted".into()))?;
            let id = registry.next;
            registry.entries.insert(id, signal.clone());
            id
        };
        Ok(Self {
            permit: Arc::new(UploadPermit {
                registry: state.uploads.clone(),
                id,
                signal,
            }),
            session,
            cancel_on_drop: true,
        })
    }

    pub fn signal(&self) -> watch::Receiver<bool> {
        self.permit.signal.subscribe()
    }

    pub fn worker_permit(&self) -> Arc<UploadPermit> {
        self.permit.clone()
    }

    /// A download body cancels its producer without retaining the producer's lease permit.
    pub fn handoff_download(mut self) -> (Arc<UploadPermit>, DownloadCancellation) {
        let permit = self.permit.clone();
        let cancellation = DownloadCancellation(self.permit.signal.clone());
        self.cancel_on_drop = false;
        (permit, cancellation)
    }
}

pub(in crate::serve) struct DownloadCancellation(watch::Sender<bool>);

impl DownloadCancellation {
    pub fn signal(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self(watch::channel(false).0)
    }
}

impl Drop for DownloadCancellation {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

impl UploadRegistry {
    pub(in crate::serve) fn cancel_all(&self) {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for signal in registry.entries.values() {
            signal.send_replace(true);
        }
    }

    #[cfg(all(test, feature = "s3-gateway"))]
    pub(in crate::serve) fn is_idle(&self) -> bool {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .is_empty()
    }

    pub(in crate::serve) async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .registry
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entries
                .is_empty()
            {
                return;
            }
            notified.await;
        }
    }
}

pub(in crate::serve) fn revoked() -> AppError {
    AppError::Unauthorized("Upload session expired or revoked".into())
}

pub(in crate::serve) async fn cancelled(signal: &mut watch::Receiver<bool>) {
    loop {
        if *signal.borrow_and_update() {
            return;
        }
        if signal.changed().await.is_err() {
            return;
        }
    }
}
