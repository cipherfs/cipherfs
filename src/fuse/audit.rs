//! One OS callback boundary, recorded as one user-visible operation. Replies
//! carry no kernel receipt, so the completion leaves delivery unknown.
use cipherfs::core::{
    Vault,
    audit::{
        AuditAttempt, AuditCoalescer, AuditCompletion, AuditCountAccuracy, AuditDeliveryState,
        AuditErrorCode, AuditOperation, AuditResult, CapturedAuditContext,
    },
};
use std::{cell::RefCell, rc::Rc};
struct Boundary {
    attempt: Option<AuditAttempt>,
    completion: AuditCompletion,
    prepared: bool,
}
thread_local! { static BOUNDARY: RefCell<Option<Rc<RefCell<Boundary>>>> = const { RefCell::new(None) }; }
pub(in crate::fuse) struct CallbackAudit {
    boundary: Rc<RefCell<Boundary>>,
    context: CapturedAuditContext,
    previous: Option<Rc<RefCell<Boundary>>>,
}
impl CallbackAudit {
    /// With a coalescer, a best-effort success without a commit joins a bounded
    /// summary keyed by actor, operation, captured targets and `handle`.
    pub(in crate::fuse) fn begin(
        vault: Option<&Vault>,
        operation: AuditOperation,
        input_bytes: Option<u64>,
        coalesce: Option<(&AuditCoalescer, u64)>,
    ) -> Result<Self, i32> {
        let attempt = vault
            .map(|v| v.begin_audit_callback(operation, coalesce))
            .transpose()
            .map_err(|_| libc::EIO)?;
        let context = attempt
            .as_ref()
            .map_or_else(CapturedAuditContext::capture, AuditAttempt::context);
        let completion = AuditCompletion {
            result: AuditResult::Succeeded,
            error_code: None,
            delivery_state: AuditDeliveryState::Unknown,
            input_bytes,
            output_bytes: (operation == AuditOperation::Read).then_some(0),
            result_count: (operation == AuditOperation::List).then_some(0),
            count_accuracy: if input_bytes.is_some()
                || matches!(operation, AuditOperation::Read | AuditOperation::List)
            {
                AuditCountAccuracy::ExactAtBoundary
            } else {
                AuditCountAccuracy::Unknown
            },
        };
        let boundary = Rc::new(RefCell::new(Boundary {
            attempt,
            completion,
            prepared: false,
        }));
        let previous = BOUNDARY.with(|b| b.replace(Some(boundary.clone())));
        Ok(Self {
            boundary,
            context,
            previous,
        })
    }
    pub(in crate::fuse) fn context(&self) -> CapturedAuditContext {
        self.context.clone()
    }
    pub(in crate::fuse) fn finish(self) -> Result<(), i32> {
        prepare_reply()
    }
}
impl Drop for CallbackAudit {
    fn drop(&mut self) {
        let mut boundary = self.boundary.borrow_mut();
        if let Some(attempt) = boundary.attempt.take() {
            attempt.observe(&boundary.completion);
            drop(attempt);
        }
        BOUNDARY.with(|b| {
            b.replace(self.previous.take());
        });
    }
}
/// The completion precedes the actual reply; required mode makes it durable
/// first. It carries the bytes placed in the reply, never proof of receipt.
/// No Core lock is held.
pub(in crate::fuse) fn prepare_reply() -> Result<(), i32> {
    let boundary = BOUNDARY.with(|b| b.borrow().clone());
    let Some(boundary) = boundary else {
        return Ok(());
    };
    let (attempt, completion) = {
        let mut b = boundary.borrow_mut();
        if b.prepared {
            return Ok(());
        }
        b.prepared = true;
        (b.attempt.take(), b.completion)
    };
    if let Some(attempt) = attempt {
        attempt.finish_callback(completion).map_err(|_| libc::EIO)?;
    }
    Ok(())
}
fn update(work: impl FnOnce(&mut AuditCompletion)) {
    BOUNDARY.with(|b| {
        if let Some(boundary) = b.borrow().as_ref() {
            work(&mut boundary.borrow_mut().completion);
        }
    });
}
pub(in crate::fuse) fn error(errno: i32) {
    update(|c| {
        let code = match errno {
            libc::ENOENT => AuditErrorCode::NotFound,
            libc::EACCES | libc::EPERM | libc::EROFS => AuditErrorCode::Unauthorized,
            libc::EINVAL | libc::ENOTDIR | libc::EISDIR | libc::ENOTEMPTY | libc::ENOSYS => {
                AuditErrorCode::InvalidInput
            }
            libc::EEXIST => AuditErrorCode::Conflict,
            libc::EINTR => AuditErrorCode::Cancelled,
            _ => AuditErrorCode::Io,
        };
        c.result = match code {
            AuditErrorCode::Unauthorized => AuditResult::Denied,
            AuditErrorCode::Cancelled => AuditResult::Cancelled,
            _ => AuditResult::Failed,
        };
        c.error_code = Some(code);
    });
}
pub(in crate::fuse) fn output(length_bytes: u64) {
    update(|c| {
        c.output_bytes = Some(length_bytes);
        c.count_accuracy = AuditCountAccuracy::ExactAtBoundary;
    });
}
pub(in crate::fuse) fn directory_reply(full: bool) -> bool {
    if !full {
        update(|c| {
            c.result_count = Some(c.result_count.unwrap_or(0).saturating_add(1));
            c.count_accuracy = AuditCountAccuracy::ExactAtBoundary;
        });
    }
    full
}
