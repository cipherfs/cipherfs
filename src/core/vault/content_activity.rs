//! Runtime notifications for read-cache scheduling, independent of an executor.

use super::{Result, Vault};
use std::sync::{Arc, Mutex, Weak};

type Listener = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
pub(super) struct ContentActivity {
    listeners: Mutex<Vec<Listener>>,
}

impl ContentActivity {
    pub(super) fn notify(&self) {
        let listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        // Callbacks run without the listener registry lock.
        for listener in listeners {
            listener();
        }
    }
}

/// Keeps a read-cache activity listener registered until dropped.
/// It never retains the Vault or its secrets.
pub struct ContentActivitySubscription {
    activity: Weak<ContentActivity>,
    listener: Listener,
}

impl Drop for ContentActivitySubscription {
    fn drop(&mut self) {
        if let Some(activity) = self.activity.upgrade() {
            activity
                .listeners
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|listener| !Arc::ptr_eq(listener, &self.listener));
        }
    }
}

impl Vault {
    /// Schedule cache maintenance after reads, role or local-policy changes,
    /// and the last snapshot owner closes.
    /// The listener must only signal a worker: it must not perform Core I/O or
    /// retain this Vault. Notifications can coalesce, and a callback already
    /// copied by a concurrent notification can run once after unsubscription.
    pub fn subscribe_content_activity(
        &self,
        listener: impl Fn() + Send + Sync + 'static,
    ) -> Result<ContentActivitySubscription> {
        let activity = self.lock_inner()?.content_activity.clone();
        let listener: Listener = Arc::new(listener);
        activity
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(listener.clone());
        Ok(ContentActivitySubscription {
            activity: Arc::downgrade(&activity),
            listener,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn subscriptions_follow_shared_vault_reads_and_release_without_retaining_the_vault() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(root.path().join("vault"), "password").unwrap();
        // Join the background publisher so its weak-owner upgrades cannot
        // race the exact refcount assertions. Publish the fixture synchronously.
        drop(vault.publisher_owner.take());
        vault
            .lock_inner()
            .unwrap()
            .write_options
            .publisher
            .publish_window_ms = 0;
        vault.write_file("file", b"body").unwrap();
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let first_count = first.clone();
        let second_count = second.clone();
        let before = Arc::strong_count(&vault.inner);
        assert_eq!(before, 1);
        let first_subscription = vault
            .subscribe_content_activity(move || {
                first_count.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();
        let second_subscription = vault
            .subscribe_content_activity(move || {
                second_count.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();
        assert_eq!(Arc::strong_count(&vault.inner), before);
        assert_eq!(vault.clone().read_file("file").unwrap(), b"body");
        assert!(first.load(Ordering::SeqCst) > 0);
        assert_eq!(first.load(Ordering::SeqCst), second.load(Ordering::SeqCst));
        drop(first_subscription);
        let previous = first.load(Ordering::SeqCst);
        assert_eq!(vault.read_file("file").unwrap(), b"body");
        assert_eq!(first.load(Ordering::SeqCst), previous);
        assert!(second.load(Ordering::SeqCst) > previous);
        drop(second_subscription);
        let activity = Arc::downgrade(&vault.lock_inner().unwrap().content_activity);
        drop(vault);
        assert!(activity.upgrade().is_none());
    }
}
