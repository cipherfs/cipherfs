//! Session admission and owner-bound runtime credentials. No persistent secrets.
use crate::serve::{
    AppError, AppState,
    auth::uploads::{ActiveUpload, SessionId, UploadPermit},
};
use cipherfs::core::audit::{AuditContext, AuditEntryPoint, CapturedAuditContext};
use std::sync::Arc;
tokio::task_local! { static AUDIT_CONTEXT: AuditContext; }
pub(in crate::serve) async fn audit_context<F: std::future::Future>(
    context: AuditContext,
    operation: F,
) -> F::Output {
    AUDIT_CONTEXT
        .scope(context.clone(), context.scope(operation))
        .await
}

#[derive(Clone)]
struct RequestScope {
    _session: SessionId,
    // A response Body never owns the base permit; blocking/owned jobs clone it.
    _permit: Option<Arc<UploadPermit>>,
    signal: Option<tokio::sync::watch::Receiver<bool>>,
    #[cfg(feature = "sync")]
    credentials: Option<Arc<SessionCredentials>>,
}
tokio::task_local! { static REQUEST_SCOPE: RequestScope; }

pub(in crate::serve) async fn admitted(
    state: &AppState,
    session: SessionId,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, AppError> {
    let path = request
        .uri()
        .path()
        .strip_prefix("/api/v1")
        .unwrap_or(request.uri().path());
    // A server write owns its exact commit result. After revocation it drains
    // its cancelled worker and may return only an error receipt, never content
    // or a successful response. Other routes retain immediate cancellation.
    let drain_error_receipt = cfg!(feature = "sync")
        && request.method() == axum::http::Method::PUT
        && path == "/server/file";
    // These issuers must wait for everybody else, never for their own permit.
    let issuer = request.method() == axum::http::Method::POST
        && matches!(
            path,
            "/auth/logout" | "/auth/change-password" | "/vault/lock" | "/seal"
        );
    // Operational diagnostics stay observable when required admissions have stopped.
    // They return counters and frontiers, never file names or content, so a
    // poller cannot grow the audit stream with them.
    let audit_exempt = issuer
        || (request.method() == axum::http::Method::GET
            && matches!(
                path,
                "/audit/status"
                    | "/vault/status"
                    | "/sync/status"
                    | "/sync/progress"
                    | "/diagnostics/performance"
            ));
    let admission = if issuer {
        None
    } else {
        Some(ActiveUpload::admit(state, session.clone()).await?)
    };
    #[cfg(feature = "sync")]
    let credentials = state.local_api.credentials.for_session(&session.0);
    #[cfg(feature = "sync")]
    if let Some(credentials) = &credentials {
        request.extensions_mut().insert(credentials.clone());
    }
    request.extensions_mut().insert(session.clone());
    let scope = RequestScope {
        _session: session,
        _permit: admission.as_ref().map(ActiveUpload::worker_permit),
        signal: admission.as_ref().map(ActiveUpload::signal),
        #[cfg(feature = "sync")]
        credentials,
    };
    let context = request
        .extensions()
        .get::<AuditContext>()
        .cloned()
        .unwrap_or_else(|| AuditContext::authenticated_http(scope._session.0.as_bytes()));
    let audit = if audit_exempt {
        None
    } else {
        audit_context(
            context.clone(),
            REQUEST_SCOPE.scope(
                scope.clone(),
                crate::serve::transport_audit::begin(state, &mut request),
            ),
        )
        .await?
    };
    let parent = audit.as_ref().map(|attempt| attempt.context());
    let run = async move {
        match parent {
            Some(parent) => parent.scope(next.run(request)).await,
            None => next.run(request).await,
        }
    };
    let operation = audit_context(context, REQUEST_SCOPE.scope(scope, run));
    tokio::pin!(operation);
    let result = if let Some(active) = &admission {
        let mut signal = active.signal();
        tokio::select! {
            biased;
            _ = crate::serve::auth::uploads::cancelled(&mut signal) => {
                if drain_error_receipt {
                    let response = operation.await;
                    if response.status().is_client_error() || response.status().is_server_error() {
                        Ok(response)
                    } else {
                        Err(AppError::Unauthorized("Session expired or revoked".into()))
                    }
                } else {
                    Err(AppError::Unauthorized("Session expired or revoked".into()))
                }
            },
            response = &mut operation => {
                // Revocation can arrive while polling the operation after the
                // cancellation branch already returned Pending in this poll.
                if *signal.borrow()
                    && !(drain_error_receipt
                        && (response.status().is_client_error()
                            || response.status().is_server_error()))
                {
                    Err(AppError::Unauthorized("Session expired or revoked".into()))
                } else {
                    Ok(response)
                }
            },
        }
    } else {
        Ok(operation.await)
    };
    // Dropping the route future does not drop worker/job copies of its permit.
    // No response Body retains the base permit.
    let result = match (audit, result) {
        (Some(audit), Ok(response)) => audit.response(response).await,
        (Some(audit), Err(error)) => {
            audit.cancelled().await?;
            Err(error)
        }
        (None, result) => result,
    };
    drop(admission);
    result
}

#[cfg(feature = "s3-gateway")]
pub(in crate::serve) fn request_signal() -> Option<tokio::sync::watch::Receiver<bool>> {
    REQUEST_SCOPE
        .try_with(|scope| scope.signal.clone())
        .ok()
        .flatten()
}

pub(in crate::serve) fn request_session() -> Option<SessionId> {
    REQUEST_SCOPE.try_with(|scope| scope._session.clone()).ok()
}

/// An old admitted setup must not keep a permit while waiting behind rotation.
pub(in crate::serve) async fn session_lifecycle(
    state: &AppState,
) -> Result<tokio::sync::MutexGuard<'_, ()>, AppError> {
    let signal = REQUEST_SCOPE
        .try_with(|scope| scope.signal.clone())
        .ok()
        .flatten();
    match signal {
        Some(mut signal) => tokio::select! {
            biased;
            _ = crate::serve::auth::uploads::cancelled(&mut signal) => Err(AppError::Unauthorized("Session expired or revoked".into())),
            guard = state.auth_lifecycle.lock() => Ok(guard),
        },
        None => Ok(state.auth_lifecycle.lock().await),
    }
}

/// Explicitly propagate admission across spawn_blocking, which has no task locals.
pub(in crate::serve) fn spawn_session_worker<F, T>(operation: F) -> tokio::task::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let scope = REQUEST_SCOPE.try_with(Clone::clone).ok();
    let audit = AUDIT_CONTEXT
        .try_with(|context| context.run(CapturedAuditContext::capture))
        .unwrap_or_else(|_| CapturedAuditContext::capture());
    tokio::task::spawn_blocking(move || {
        audit.run(|| match scope {
            Some(scope) => REQUEST_SCOPE.sync_scope(scope, operation),
            None => operation(),
        })
    })
}

/// An owned job retains the old scope even when its HTTP waiter disconnects.
pub(in crate::serve) fn spawn_session_job<F>(operation: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let scope = REQUEST_SCOPE.try_with(Clone::clone).ok();
    let audit = AUDIT_CONTEXT.try_with(Clone::clone).ok();
    let captured = CapturedAuditContext::capture();
    tokio::spawn(captured.scope(async move {
        let run = async move {
            match scope {
                Some(scope) => REQUEST_SCOPE.scope(scope, operation).await,
                None => operation.await,
            }
        };
        match audit {
            Some(context) => audit_context(context, run).await,
            None => run.await,
        }
    }))
}

#[cfg(feature = "sync")]
mod runtime {
    use super::*;
    use cipherfs::sync::{
        BackgroundSync, CredentialContext, CredentialError, CredentialProvider, ObjectStore,
        StoreTarget,
    };
    use std::sync::{Mutex, Weak};

    pub(in crate::serve) struct SessionCredentials {
        pub(in crate::serve) session_id: String,
        pub(in crate::serve) context: CredentialContext,
        pub(in crate::serve) artifact_options: cipherfs::core::LocalArtifactOptions,
        transports: Mutex<Vec<Weak<dyn ObjectStore>>>,
        backgrounds: Mutex<Vec<Weak<BackgroundSync>>>,
    }
    impl SessionCredentials {
        pub(in crate::serve) fn track(&self, store: &Arc<dyn ObjectStore>) -> Result<(), AppError> {
            let weak = Arc::downgrade(store);
            let mut entries = self
                .transports
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            entries.retain(|entry| entry.strong_count() != 0);
            if self.context.is_closed() {
                drop(entries);
                store.cancel_pending();
                return Err(credential_error(CredentialError::Cancelled));
            }
            if !entries.iter().any(|entry| entry.ptr_eq(&weak)) {
                entries.push(weak);
            }
            drop(entries);
            if self.context.is_closed() {
                store.cancel_pending();
                return Err(credential_error(CredentialError::Cancelled));
            }
            Ok(())
        }
        pub(in crate::serve) fn track_background(
            &self,
            background: &Arc<BackgroundSync>,
        ) -> Result<(), AppError> {
            let weak = Arc::downgrade(background);
            let mut entries = self
                .backgrounds
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            entries.retain(|entry| entry.strong_count() != 0);
            if self.context.is_closed() {
                drop(entries);
                background.cancel_pending();
                return Err(credential_error(CredentialError::Cancelled));
            }
            if !entries.iter().any(|entry| entry.ptr_eq(&weak)) {
                entries.push(weak);
            }
            drop(entries);
            if self.context.is_closed() {
                background.cancel_pending();
                return Err(credential_error(CredentialError::Cancelled));
            }
            Ok(())
        }
        pub(in crate::serve) fn close(&self) {
            self.context.close();
            let transports = std::mem::take(
                &mut *self
                    .transports
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
            let backgrounds = std::mem::take(
                &mut *self
                    .backgrounds
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
            // All trait calls and their drops happen outside registry mutexes.
            for store in transports.into_iter().filter_map(|entry| entry.upgrade()) {
                store.cancel_pending();
            }
            for service in backgrounds.into_iter().filter_map(|entry| entry.upgrade()) {
                service.cancel_pending();
            }
        }
        pub(in crate::serve) fn register_sources(
            &self,
            vault: &cipherfs::core::Vault,
        ) -> Result<usize, AppError> {
            let (stores, _) = cipherfs::sync::configured_stores_with_credential_context(
                vault,
                self.context.clone(),
            )?;
            for StoreTarget { store, .. } in &stores {
                self.track(store)?;
                cipherfs::sync::register_store_content_source(vault, store.clone())?;
            }
            Ok(stores.len())
        }
    }
    impl Drop for SessionCredentials {
        fn drop(&mut self) {
            self.close();
        }
    }

    struct Owner {
        application_provider: Arc<dyn CredentialProvider>,
        artifact_options: cipherfs::core::LocalArtifactOptions,
        session: Mutex<Option<Arc<SessionCredentials>>>,
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            let session = self
                .session
                .get_mut()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            if let Some(session) = session {
                session.close();
            }
        }
    }
    #[derive(Clone)]
    pub(in crate::serve) struct CredentialSessionSlot {
        owned: Option<Arc<Owner>>,
        weak: Weak<Owner>,
    }
    impl Default for CredentialSessionSlot {
        fn default() -> Self {
            Self::new(Arc::new(cipherfs::sync::EnvironmentCredentialProvider))
        }
    }
    impl CredentialSessionSlot {
        pub(in crate::serve) fn new(application_provider: Arc<dyn CredentialProvider>) -> Self {
            Self::new_with_options(application_provider, Default::default())
        }
        pub(in crate::serve) fn new_with_options(
            application_provider: Arc<dyn CredentialProvider>,
            artifact_options: cipherfs::core::LocalArtifactOptions,
        ) -> Self {
            let owned = Arc::new(Owner {
                application_provider,
                artifact_options,
                session: Mutex::new(None),
            });
            Self {
                weak: Arc::downgrade(&owned),
                owned: Some(owned),
            }
        }
        pub(in crate::serve) fn downgrade(&self) -> Self {
            Self {
                owned: None,
                weak: self.weak.clone(),
            }
        }
        fn owner(&self) -> Result<Arc<Owner>, AppError> {
            self.owned
                .clone()
                .or_else(|| self.weak.upgrade())
                .ok_or_else(|| credential_error(CredentialError::Cancelled))
        }
        pub(in crate::serve) fn for_session(
            &self,
            session_id: &str,
        ) -> Option<Arc<SessionCredentials>> {
            let owner = self.owner().ok()?;
            let session = owner
                .session
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone()?;
            (session.session_id == session_id && !session.context.is_closed()).then_some(session)
        }
        pub(in crate::serve) fn install_fresh(&self, session_id: String) -> Result<(), AppError> {
            let owner = self.owner()?;
            let next = Arc::new(SessionCredentials {
                session_id,
                context: CredentialContext::new(owner.application_provider.clone()),
                artifact_options: owner.artifact_options,
                transports: Default::default(),
                backgrounds: Default::default(),
            });
            let mut slot = owner
                .session
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if slot.is_some() {
                return Err(AppError::Conflict(
                    "Credential session is already active".into(),
                ));
            }
            *slot = Some(next);
            Ok(())
        }
        pub(in crate::serve) fn revoke(&self) {
            let Some(owner) = self.owner().ok() else {
                return;
            };
            let old = owner
                .session
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            if let Some(old) = old {
                old.close();
            }
        }
        // Only create_router calls this for explicitly injected trusted Rust state.
        // It performs no provider resolution, network access or Core method call.
        pub(in crate::serve) fn bootstrap_existing(&self, session_id: String) {
            if self.for_session(&session_id).is_some() {
                return;
            }
            let Some(owner) = self.owner().ok() else {
                return;
            };
            if owner
                .session
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_none()
            {
                let _ = self.install_fresh(session_id);
            }
        }
    }
    pub(in crate::serve) fn credentials_for_session(
        state: &AppState,
        session_id: &str,
    ) -> Result<Arc<SessionCredentials>, AppError> {
        match REQUEST_SCOPE.try_with(|scope| (scope._session.0.clone(), scope.credentials.clone()))
        {
            Ok((old_id, old)) => old
                .filter(|old| old_id == session_id && !old.context.is_closed())
                .ok_or_else(|| {
                    AppError::Unauthorized("Credential session expired or revoked".into())
                }),
            // Background resume supplies an explicit JWT UID and validates it
            // under auth_lifecycle; it never guesses or manufactures a context.
            Err(_) => state
                .local_api
                .credentials
                .for_session(session_id)
                .ok_or_else(|| {
                    AppError::Unauthorized("Credential session expired or revoked".into())
                }),
        }
    }
    pub(in crate::serve) fn request_credentials() -> Result<Arc<SessionCredentials>, AppError> {
        REQUEST_SCOPE
            .try_with(|scope| scope.credentials.clone())
            .ok()
            .flatten()
            .filter(|session| !session.context.is_closed())
            .ok_or_else(|| AppError::Unauthorized("Credential session expired or revoked".into()))
    }
    pub(in crate::serve) fn credential_error(error: CredentialError) -> AppError {
        match error {
            CredentialError::Invalid => AppError::BadRequest("Invalid credential input".into()),
            CredentialError::Cancelled => {
                AppError::Unauthorized("Credential session expired or revoked".into())
            }
            _ => AppError::BadRequest("Store credentials are temporarily unavailable".into()),
        }
    }
}
#[cfg(feature = "sync")]
pub(in crate::serve) use runtime::{
    CredentialSessionSlot, SessionCredentials, credential_error, credentials_for_session,
    request_credentials,
};

/// Give an in-process UI the same revocation and credential scope as an API request.
/// Authentication and seal/logout issuers must run outside this admission scope.
pub async fn native_session<F: std::future::Future>(
    state: &AppState,
    operation: F,
) -> Result<F::Output, AppError> {
    let session = state
        .auth_session
        .lock()
        .await
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    let session = SessionId(session);
    let active = ActiveUpload::admit(state, session.clone()).await?;
    let scope = RequestScope {
        _session: session.clone(),
        _permit: Some(active.worker_permit()),
        signal: Some(active.signal()),
        #[cfg(feature = "sync")]
        credentials: state.local_api.credentials.for_session(&session.0),
    };
    let context = AUDIT_CONTEXT
        .try_with(Clone::clone)
        .unwrap_or_else(|_| AuditContext::local(AuditEntryPoint::Desktop));
    let mut signal = active.signal();
    tokio::select! {
        biased;
        _ = crate::serve::auth::uploads::cancelled(&mut signal) => Err(AppError::Unauthorized("Session expired or revoked".into())),
        result = audit_context(context, REQUEST_SCOPE.scope(scope, operation)) => {
            // The operation can become ready in the same poll that revokes its
            // session, after select has already polled the cancellation branch.
            if *signal.borrow() {
                Err(AppError::Unauthorized("Session expired or revoked".into()))
            } else {
                Ok(result)
            }
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cancellation_tests {
    use super::*;
    use axum::{Router, body::Body, extract::State, http::Request, middleware, routing::get};
    use tower::ServiceExt;

    #[tokio::test]
    async fn native_result_cannot_win_revocation_during_its_final_poll() {
        let root = tempfile::tempdir().unwrap();
        let state = AppState::new(root.path().to_path_buf());
        *state.auth_session.lock().await = Some("cancellation-test".into());
        let result = native_session(&state, async {
            state.uploads.cancel_all();
            7u8
        })
        .await;
        assert!(matches!(result, Err(AppError::Unauthorized(_))));
        state.uploads.wait_idle().await;
    }

    #[tokio::test]
    async fn http_success_cannot_win_revocation_during_its_final_poll() {
        let root = tempfile::tempdir().unwrap();
        let state = AppState::new(root.path().to_path_buf());
        *state.auth_session.lock().await = Some("cancellation-test".into());
        let app = Router::new()
            .route(
                "/sync/status",
                get(|State(state): State<AppState>| async move {
                    state.uploads.cancel_all();
                    "success"
                }),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                |State(state): State<AppState>, request, next| async move {
                    admitted(&state, SessionId("cancellation-test".into()), request, next).await
                },
            ))
            .with_state(state.clone());
        let response = app
            .oneshot(Request::get("/sync/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        state.uploads.wait_idle().await;
    }
}
