//! Trusted adapter identity propagation across explicit worker boundaries.
use super::{AuditActor, AuditEntryPoint, AuditIdentityAssurance, AuditIdentitySource};
use crate::core::{DeviceId, Result};
use std::cell::RefCell;
use std::marker::PhantomData;
use std::rc::Rc;

/// An adapter supplies this only after authenticating or observing the caller.
/// No token, header, URL, path or request-derived error is retained.
#[derive(Clone)]
pub struct AuditContext {
    pub(in crate::core) entry: AuditEntryPoint,
    source: AuditIdentitySource,
    assurance: AuditIdentityAssurance,
    application_id: Option<String>,
    credential_ref: Option<crate::core::storage::CredentialReference>,
    uid: Option<u32>,
    gid: Option<u32>,
    pid: Option<u32>,
}
impl std::fmt::Debug for AuditContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditContext")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}
impl AuditContext {
    /// Current trusted synchronous/poll context, defaulting to embedded Core.
    pub fn current() -> Self {
        current()
    }
    /// Trusted entry selected by the active adapter.
    pub fn entry_point(&self) -> AuditEntryPoint {
        self.entry
    }
    /// Embedded local process identity; the selected entry controls its explicit mode.
    pub fn local(entry: AuditEntryPoint) -> Self {
        Self {
            entry,
            source: AuditIdentitySource::LocalProcess,
            assurance: AuditIdentityAssurance::LocalProcess,
            application_id: None,
            credential_ref: None,
            uid: None,
            gid: None,
            pid: None,
        }
    }
    /// An owned task is never attributed to a remote device or an application read.
    pub fn background(daemon: bool) -> Self {
        Self {
            source: AuditIdentitySource::SystemTask,
            ..Self::local(if daemon {
                AuditEntryPoint::DaemonBackground
            } else {
                AuditEntryPoint::Background
            })
        }
    }
    fn authenticated_subject(
        entry: AuditEntryPoint,
        source: AuditIdentitySource,
        secret_subject: &[u8],
    ) -> Self {
        // The resulting public identity cannot authorize the session/local endpoint.
        let mut hash =
            blake3::Hasher::new_derive_key(crate::core::format::local_labels::AUDIT_PUBLIC_SUBJECT);
        hash.update(match entry {
            AuditEntryPoint::Http => b"http",
            _ => b"local",
        });
        hash.update(secret_subject);
        Self {
            source,
            assurance: AuditIdentityAssurance::Authenticated,
            application_id: Some(crate::core::crypto::encode_id_text(
                hash.finalize().as_bytes(),
            )),
            ..Self::local(entry)
        }
    }
    /// Call only after the HTTP session has passed authentication and revocation checks.
    pub fn authenticated_http(session_subject_secret: &[u8]) -> Self {
        Self::authenticated_subject(
            AuditEntryPoint::Http,
            AuditIdentitySource::HttpSession,
            session_subject_secret,
        )
    }
    /// Call only after the private owner endpoint token has been verified.
    pub fn authenticated_local(token_subject_secret: &[u8], observed_pid: Option<u32>) -> Self {
        Self {
            pid: observed_pid,
            ..Self::authenticated_subject(
                AuditEntryPoint::LocalApi,
                AuditIdentitySource::LocalEndpoint,
                token_subject_secret,
            )
        }
    }
    /// Call only with the registered identity returned by successful SigV4 verification.
    pub fn authenticated_s3(
        application_id: String,
        credential_ref: crate::core::storage::CredentialReference,
    ) -> Result<Self> {
        let context = Self {
            source: AuditIdentitySource::SigV4,
            assurance: AuditIdentityAssurance::Authenticated,
            application_id: Some(application_id),
            credential_ref: Some(credential_ref),
            ..Self::local(AuditEntryPoint::S3)
        };
        context.actor(DeviceId([0; 32])).validate()?;
        Ok(context)
    }
    /// Actual credentials from the current OS callback, including transferred handles.
    pub fn os_callback(
        daemon: bool,
        uid: impl Into<Option<u32>>,
        gid: impl Into<Option<u32>>,
        pid: Option<u32>,
    ) -> Self {
        Self {
            source: AuditIdentitySource::OsCallback,
            assurance: AuditIdentityAssurance::OsObserved,
            uid: uid.into(),
            gid: gid.into(),
            pid,
            ..Self::local(if daemon {
                AuditEntryPoint::DaemonMount
            } else {
                AuditEntryPoint::Fuse
            })
        }
    }
    /// An authentication failure has no verified application or claimed access key.
    pub fn unknown(entry: AuditEntryPoint) -> Self {
        Self {
            source: AuditIdentitySource::Unknown,
            assurance: AuditIdentityAssurance::Unknown,
            ..Self::local(entry)
        }
    }
    pub(in crate::core) fn actor(&self, device: DeviceId) -> AuditActor {
        AuditActor {
            device,
            application_id: self.application_id.clone(),
            credential_ref: self.credential_ref.clone(),
            identity_source: self.source,
            identity_assurance: self.assurance,
            uid: self.uid,
            gid: self.gid,
            pid: self.pid,
        }
    }
    /// Restore this trusted identity for each future poll, including after executor
    /// migration. No thread-local guard survives a Pending return or await.
    pub fn scope<F: std::future::Future>(&self, future: F) -> AuditFuture<F> {
        AuditFuture {
            context: self.clone(),
            future: Box::pin(future),
        }
    }
    /// Apply to synchronous work; capture explicitly when spawning a worker.
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        if matches!(
            self.entry,
            AuditEntryPoint::Background | AuditEntryPoint::DaemonBackground
        ) {
            // Captured maintenance workers can restore an explicit parent.
            return self.run_independent(work);
        }
        let _guard = ContextGuard::push(self.clone());
        work()
    }

    /// Apply this identity without inheriting an operation that may finish before the work.
    pub fn run_independent<T>(&self, work: impl FnOnce() -> T) -> T {
        let _guard = ContextGuard::push(self.clone());
        super::scope::with_callback_flag(false, || {
            super::scope::with_loss_snapshot(None, || super::scope::with_snapshot(None, work))
        })
    }
}
/// A future whose identity is installed only while the executor polls it.
pub struct AuditFuture<F: std::future::Future> {
    context: AuditContext,
    future: std::pin::Pin<Box<F>>,
}
impl<F: std::future::Future> std::future::Future for AuditFuture<F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        this.context.run(|| this.future.as_mut().poll(cx))
    }
}
thread_local! {static CONTEXTS: RefCell<Vec<AuditContext>>=const {RefCell::new(Vec::new())};}
pub(in crate::core) fn current() -> AuditContext {
    CONTEXTS
        .with(|contexts| contexts.borrow().last().cloned())
        .unwrap_or_else(|| AuditContext::local(AuditEntryPoint::Core))
}
struct ContextGuard {
    _not_send: PhantomData<Rc<()>>,
}
impl ContextGuard {
    fn push(context: AuditContext) -> Self {
        CONTEXTS.with(|c| c.borrow_mut().push(context));
        Self {
            _not_send: PhantomData,
        }
    }
}
impl Drop for ContextGuard {
    fn drop(&mut self) {
        CONTEXTS.with(|c| {
            c.borrow_mut().pop();
        });
    }
}
/// A non-secret context snapshot to move into an existing worker closure.
#[derive(Clone)]
pub struct CapturedAuditContext {
    context: AuditContext,
    span: Option<std::sync::Arc<super::scope::SpanState>>,
    callback: bool,
    lost_database: Option<usize>,
}
impl std::fmt::Debug for CapturedAuditContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CapturedAuditContext(<private>)")
    }
}
impl CapturedAuditContext {
    /// Capture on the submitting side, before an async or thread boundary.
    pub fn capture() -> Self {
        Self {
            context: current(),
            span: super::scope::captured(),
            callback: super::scope::callback(),
            lost_database: super::scope::captured_loss(),
        }
    }
    /// Restore identity and active parent span independently for every future poll.
    pub fn scope<F: std::future::Future>(&self, future: F) -> CapturedAuditFuture<F> {
        CapturedAuditFuture {
            context: self.clone(),
            future: Box::pin(future),
        }
    }
    /// Restore on the actual worker, without leaking it to unrelated jobs.
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        self.context.run(|| {
            super::scope::with_callback_flag(self.callback, || {
                super::scope::with_loss_snapshot(self.lost_database, || {
                    super::scope::with_snapshot(self.span.clone(), work)
                })
            })
        })
    }
}

/// An explicit worker/async boundary carrying identity and a revocable parent span.
pub struct CapturedAuditFuture<F: std::future::Future> {
    context: CapturedAuditContext,
    future: std::pin::Pin<Box<F>>,
}
impl<F: std::future::Future> std::future::Future for CapturedAuditFuture<F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        this.context.run(|| this.future.as_mut().poll(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_subjects_are_non_authenticating_and_context_is_scoped() {
        let secret = b"PRIVATE_SESSION_TOKEN_CANARY";
        let http = AuditContext::authenticated_http(secret);
        let local = AuditContext::authenticated_local(secret, None);
        assert_ne!(http.application_id, local.application_id);
        assert!(!format!("{http:?}").contains("CANARY"));
        assert!(
            !http
                .application_id
                .as_deref()
                .unwrap_or_default()
                .contains("CANARY")
        );
        assert_eq!(current().entry, AuditEntryPoint::Core);
        let captured = http.run(CapturedAuditContext::capture);
        assert_eq!(current().entry, AuditEntryPoint::Core);
        captured.run(|| assert_eq!(current().entry, AuditEntryPoint::Http));
        assert_eq!(current().entry, AuditEntryPoint::Core);
    }
}
