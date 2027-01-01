//! Cooperative cancellation of long read-only metadata scans on the current thread.
//!
//! A caller that may stop waiting, such as an owner request whose client
//! disconnected, scopes its work with a shared flag. Every metadata row visit
//! on that thread then fails with [`Error::Aborted`] once the flag is set, so
//! the scan returns and releases the vault lock instead of finishing unobserved.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::error::{Error, Result};

thread_local! {
    static CURRENT: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Run `work` so that metadata scans on this thread stop once `cancelled` is set.
pub(in crate::core) fn scoped<T>(cancelled: Arc<AtomicBool>, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            CURRENT.with(|current| *current.borrow_mut() = previous);
        }
    }
    let _restore = Restore(CURRENT.with(|current| current.replace(Some(cancelled))));
    work()
}

/// Fail with [`Error::Aborted`] when this thread's scoped work was cancelled.
pub(in crate::core) fn check() -> Result<()> {
    let cancelled = CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    });
    if cancelled {
        Err(Error::Aborted)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_scoped_thread_observes_cancellation_and_scope_is_restored() {
        assert!(check().is_ok());
        let flag = Arc::new(AtomicBool::new(true));
        scoped(flag, || {
            assert!(matches!(check(), Err(Error::Aborted)));
            std::thread::spawn(|| assert!(check().is_ok()))
                .join()
                .unwrap();
        });
        assert!(check().is_ok());
    }
}
