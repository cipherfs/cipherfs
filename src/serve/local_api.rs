//! Authenticated HTTP over a private Unix socket or Windows named pipe.
//!
//! Discovery metadata is never a credential. The token stays in a private file,
//! and local requests use the ordinary router and upload/session lifecycle.

use crate::serve::{AppError, AppState, auth::uploads::SessionId, create_router};
use agent_first_data::secret::SecretString;
use axum::{body::Body, extract::Request, middleware::Next, response::Response};
use cipherfs::core::{LocalEndpoint, Vault};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tower::ServiceExt;

pub use cipherfs::client::{LocalApiError, LocalBody, LocalClient, LocalResponseBody, reader_body};

const TOKEN_SIZE_BYTES: usize = 64;
const LEASE_HEADER: &str = "x-cipherfs-owner-lease";

/// Shared listener lifetime; listener routers retain only a weak reference.
#[derive(Clone)]
pub struct LocalApiSlot {
    pub(in crate::serve) audit_daemon: bool,
    audit_observer: Arc<std::sync::Mutex<Option<cipherfs::core::vault::AuditDenialObserver>>>,
    audit_frontend: Arc<std::sync::Mutex<Option<cipherfs::core::vault::AuditFrontendObserver>>>,
    pub(in crate::serve) mounts: crate::serve::owner_mount::MountSlot,
    closing: Arc<std::sync::atomic::AtomicBool>,
    // Immutable local construction policy; listener downgrades copy values only.
    artifact_options: cipherfs::core::LocalArtifactOptions,
    // Revoke the credential owner before the listener owner field drops.
    #[cfg(feature = "sync")]
    pub(in crate::serve) credentials: crate::serve::credentials::CredentialSessionSlot,
    #[cfg(feature = "sync")]
    pub(in crate::serve) unlock: Option<Arc<crate::serve::auth::sealing::ConfiguredUnlock>>,
    owned: Option<Arc<tokio::sync::Mutex<Option<LocalApiServer>>>>,
    weak: std::sync::Weak<tokio::sync::Mutex<Option<LocalApiServer>>>,
    activity: Arc<ConnectionActivity>,
}

impl Default for LocalApiSlot {
    fn default() -> Self {
        let owned = Arc::new(tokio::sync::Mutex::new(None));
        Self {
            audit_daemon: false,
            audit_observer: Default::default(),
            audit_frontend: Default::default(),
            mounts: Default::default(),
            closing: Default::default(),
            artifact_options: Default::default(),
            #[cfg(feature = "sync")]
            credentials: Default::default(),
            #[cfg(feature = "sync")]
            unlock: None,
            weak: Arc::downgrade(&owned),
            owned: Some(owned),
            activity: Default::default(),
        }
    }
}

impl LocalApiSlot {
    pub(in crate::serve) fn observe_audit_owner(&self, vault: &Vault) {
        *self
            .audit_observer
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(vault.audit_denial_observer());
        *self
            .audit_frontend
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(vault.audit_frontend_observer());
    }
    pub(in crate::serve) fn audit_frontend(
        &self,
    ) -> Option<cipherfs::core::vault::AuditFrontendObserver> {
        self.audit_frontend
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub(in crate::serve) fn audit_observer(
        &self,
    ) -> Option<cipherfs::core::vault::AuditDenialObserver> {
        self.audit_observer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(in crate::serve) fn begin_shutdown(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(in crate::serve) fn is_closing(&self) -> bool {
        self.closing.load(std::sync::atomic::Ordering::Acquire)
    }
    /// Install before authenticating or publishing a listener.
    pub fn set_mount_service(
        &mut self,
        service: Arc<dyn crate::serve::owner_mount::OwnerMountService>,
    ) {
        self.mounts = crate::serve::owner_mount::MountSlot::new(service);
    }
    #[cfg(feature = "sync")]
    pub(in crate::serve) fn with_provider(
        provider: Arc<dyn cipherfs::sync::CredentialProvider>,
    ) -> Self {
        Self::with_provider_and_options(provider, Default::default())
    }
    pub(in crate::serve) fn with_options(options: cipherfs::core::LocalArtifactOptions) -> Self {
        #[cfg(feature = "sync")]
        {
            Self::with_provider_and_options(
                Arc::new(cipherfs::sync::EnvironmentCredentialProvider),
                options,
            )
        }
        #[cfg(not(feature = "sync"))]
        {
            Self {
                artifact_options: options,
                ..Default::default()
            }
        }
    }
    #[cfg(feature = "sync")]
    pub(in crate::serve) fn with_provider_and_options(
        provider: Arc<dyn cipherfs::sync::CredentialProvider>,
        options: cipherfs::core::LocalArtifactOptions,
    ) -> Self {
        Self {
            artifact_options: options,
            credentials: crate::serve::credentials::CredentialSessionSlot::new_with_options(
                provider, options,
            ),
            ..Default::default()
        }
    }
    pub(in crate::serve) fn artifact_options(&self) -> cipherfs::core::LocalArtifactOptions {
        self.artifact_options
    }
    pub(in crate::serve) fn upgrade(
        &self,
    ) -> Result<Arc<tokio::sync::Mutex<Option<LocalApiServer>>>, AppError> {
        self.owned
            .clone()
            .or_else(|| self.weak.upgrade())
            .ok_or_else(|| AppError::Unauthorized("Vault owner is closing".into()))
    }

    fn downgrade(&self) -> Self {
        Self {
            audit_daemon: self.audit_daemon,
            audit_observer: self.audit_observer.clone(),
            audit_frontend: self.audit_frontend.clone(),
            mounts: self.mounts.downgrade(),
            closing: self.closing.clone(),
            artifact_options: self.artifact_options,
            #[cfg(feature = "sync")]
            credentials: self.credentials.downgrade(),
            #[cfg(feature = "sync")]
            unlock: self.unlock.clone(),
            owned: None,
            weak: self.weak.clone(),
            activity: self.activity.clone(),
        }
    }

    pub async fn wait_idle(&self) {
        self.activity.wait_idle_except(None).await;
    }
}

tokio::task_local! { static CONNECTION_ID: u64; }

pub(in crate::serve) fn request_connection_id() -> Option<u64> {
    CONNECTION_ID.try_with(|id| *id).ok()
}

#[derive(Default)]
struct ConnectionRegistry {
    next: u64,
    active: std::collections::BTreeSet<u64>,
}

#[derive(Default)]
struct ConnectionActivity {
    registry: std::sync::Mutex<ConnectionRegistry>,
    idle: tokio::sync::Notify,
}

struct ConnectionGuard {
    id: u64,
    activity: Arc<ConnectionActivity>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut registry = self
            .activity
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        registry.active.remove(&self.id);
        drop(registry);
        self.activity.idle.notify_waiters();
    }
}

impl ConnectionActivity {
    fn guard(self: &Arc<Self>) -> Option<ConnectionGuard> {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        registry.next = registry.next.checked_add(1)?;
        let id = registry.next;
        registry.active.insert(id);
        Some(ConnectionGuard {
            id,
            activity: self.clone(),
        })
    }

    async fn wait_idle_except(&self, except: Option<u64>) {
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if self
                .registry
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .active
                .iter()
                .all(|id| Some(*id) == except)
            {
                return;
            }
            idle.await;
        }
    }
}

/// Track detached blocking download workers as part of their local connection's shutdown.
pub(in crate::serve) fn local_worker(state: &AppState) -> Option<impl Send + use<>> {
    request_connection_id()?;
    state.local_api.activity.guard()
}

/// Only the private listener can insert this extension.
#[derive(Clone)]
pub(in crate::serve) struct AuthenticatedLocal;

struct Credentials {
    token_secret: SecretString,
    lease_id: String,
}

/// Listener lifetime. Closing the vault aborts its connections and deletes its token.
pub struct LocalApiServer {
    task: Option<tokio::task::JoinHandle<()>>,
    closing: tokio::sync::watch::Sender<Option<Option<u64>>>,
    // Keep Core's lease alive through cleanup, even after the external slot closes.
    owner: Option<Vault>,
    activity: Arc<ConnectionActivity>,
    token_file_path: PathBuf,
    #[cfg(unix)]
    socket_path: PathBuf,
}

impl Drop for LocalApiServer {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            let _ = owner.clear_local_endpoint();
        }
        self.stop(None);
        if let Some(task) = &self.task {
            task.abort();
        }
        let _ = fs::remove_file(&self.token_file_path);
        #[cfg(unix)]
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl LocalApiServer {
    pub(in crate::serve) fn stop(&self, issuer: Option<u64>) {
        self.closing.send_replace(Some(issuer));
    }

    /// Drain listener and connection cancellation before releasing the owner lease.
    pub(in crate::serve) async fn shutdown(mut self, issuer: Option<u64>) {
        self.stop(issuer);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.activity.wait_idle_except(issuer).await;
    }
}

/// Start a transport only after Core acquired the owner lease.
pub(in crate::serve) fn start(state: &AppState, vault: &Vault) -> anyhow::Result<LocalApiServer> {
    state.local_api.observe_audit_owner(vault);
    let owner = vault.owner_info()?;
    if owner.endpoint.is_some() {
        return Err(
            AppError::Conflict("The local owner endpoint is already published".into()).into(),
        );
    }
    let directory = fs::canonicalize(&state.vault_path)?.join(".cipherfs-owner");
    let token_file_path = directory.join("local-api.token");
    // A lease has already excluded any other owner; these are its crashed predecessor's entries.
    remove_stale_entry(&token_file_path)?;
    let mut cleanup = StartupCleanup::default();
    let token_secret = SecretString::new(format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut token_file = cipherfs::core::owner::create_private_file(&token_file_path)?;
    cleanup.paths.push(token_file_path.clone());
    token_file.write_all(token_secret.expose_secret().as_bytes())?;
    token_file.sync_all()?;
    let credentials = Arc::new(Credentials {
        token_secret,
        lease_id: owner.lease_id.clone(),
    });
    let mut listener_state = state.clone();
    // The listener must not retain its own lifetime guard through router state.
    listener_state.local_api = state.local_api.downgrade();
    let router = create_router(listener_state).layer(axum::middleware::from_fn_with_state(
        credentials,
        authenticate_local,
    ));
    let (closing, mut close) = tokio::sync::watch::channel(None);
    let activity = state.local_api.activity.clone();
    #[cfg(unix)]
    let (endpoint, task, socket_path) = {
        use std::os::unix::fs::PermissionsExt;
        let socket_path = directory.join("local-api.sock");
        remove_stale_entry(&socket_path)?;
        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        cleanup.paths.push(socket_path.clone());
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        let endpoint = LocalEndpoint::UnixSocket {
            path: socket_path.clone(),
        };
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut aborts = std::collections::BTreeMap::new();
            let mut issuer = None;
            loop {
                tokio::select! {
                    _ = close.changed() => {issuer=(*close.borrow()).flatten();break;},
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let Some(guard)=activity.guard() else {break};
                        let id=guard.id;
                        let task=connections.spawn(serve_connection(stream, router.clone(),guard));
                        aborts.insert(id,task);
                    }
                    completed = connections.join_next(), if !connections.is_empty() => {if let Some(Ok(id))=completed {aborts.remove(&id);}}
                }
            }
            for (id, task) in &aborts {
                if Some(*id) != issuer {
                    task.abort();
                }
            }
            let retained = usize::from(issuer.is_some_and(|id| aborts.contains_key(&id)));
            while connections.len() > retained {
                connections.join_next().await;
            }
            // Only the issuer remains. Its activity guard tracks completion; its vault slot is already closed.
            connections.detach_all();
        });
        (endpoint, task, socket_path)
    };
    #[cfg(windows)]
    let (endpoint, task) = {
        use interprocess::os::windows::{
            named_pipe::{PipeListenerOptions, pipe_mode},
            security_descriptor::SecurityDescriptor,
        };
        let name = format!(r"\\.\pipe\cipherfs-{}", owner.lease_id);
        // A protected DACL grants access only to this Windows identity.
        let sid = cipherfs::core::owner::current_user_sid()?;
        let sddl = widestring::U16CString::from_str(format!("D:P(A;;GA;;;{sid})"))
            .map_err(|_| AppError::Internal("Invalid local identity".into()))?;
        let descriptor = SecurityDescriptor::deserialize(&sddl)?;
        let listener = PipeListenerOptions::new()
            .path(name.as_str())
            .accept_remote(false)
            .security_descriptor(Some(descriptor))
            .create_tokio_duplex::<pipe_mode::Bytes>()?;
        let endpoint = LocalEndpoint::WindowsNamedPipe { name };
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut aborts = std::collections::BTreeMap::new();
            let mut issuer = None;
            loop {
                tokio::select! {
                    _ = close.changed() => {issuer=(*close.borrow()).flatten();break;},
                    accepted = listener.accept() => {
                        let Ok(stream) = accepted else { break };
                        let Some(guard)=activity.guard() else {break};
                        let id=guard.id;
                        let task=connections.spawn(serve_connection(stream,router.clone(),guard));
                        aborts.insert(id,task);
                    }
                    completed = connections.join_next(), if !connections.is_empty() => {if let Some(Ok(id))=completed {aborts.remove(&id);}}
                }
            }
            for (id, task) in &aborts {
                if Some(*id) != issuer {
                    task.abort();
                }
            }
            let retained = usize::from(issuer.is_some_and(|id| aborts.contains_key(&id)));
            while connections.len() > retained {
                connections.join_next().await;
            }
            connections.detach_all();
        });
        (endpoint, task)
    };
    #[cfg(not(any(unix, windows)))]
    return Err(AppError::Unsupported("Local IPC is unavailable on this platform".into()).into());
    #[cfg(any(unix, windows))]
    {
        let server = LocalApiServer {
            task: Some(task),
            closing,
            owner: Some(vault.clone()),
            activity: state.local_api.activity.clone(),
            token_file_path,
            #[cfg(unix)]
            socket_path,
        };
        vault.publish_local_endpoint(endpoint, &server.token_file_path)?;
        cleanup.paths.clear();
        Ok(server)
    }
}

#[derive(Default)]
struct StartupCleanup {
    paths: Vec<PathBuf>,
}

impl Drop for StartupCleanup {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

fn remove_stale_entry(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Local IPC entry is a directory",
        )),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

async fn serve_connection<S>(stream: S, router: axum::Router, guard: ConnectionGuard) -> u64
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let id = guard.id;
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        CONNECTION_ID.scope(id, router.clone().oneshot(request.map(Body::new)))
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    drop(guard);
    id
}

async fn authenticate_local(
    axum::extract::State(credentials): axum::extract::State<Arc<Credentials>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| AppError::Unauthorized("Local authentication required".into()))?;
    if token.len() != TOKEN_SIZE_BYTES {
        return Err(AppError::Unauthorized("Invalid local credential".into()));
    }
    if !SecretString::new(token).ct_eq(&credentials.token_secret) {
        return Err(AppError::Unauthorized("Invalid local credential".into()));
    }
    let context = cipherfs::core::audit::AuditContext::authenticated_local(
        credentials.token_secret.expose_secret().as_bytes(),
        None,
    );
    request.extensions_mut().insert(context.clone());
    request.extensions_mut().insert(AuthenticatedLocal);
    request.headers_mut().remove(hyper::header::AUTHORIZATION);
    let mut response = crate::serve::credentials::audit_context(context, next.run(request)).await;
    if let Ok(value) = hyper::header::HeaderValue::from_str(&credentials.lease_id) {
        response.headers_mut().insert(LEASE_HEADER, value);
    }
    Ok(response)
}

/// Reuse the currently active session identity for encrypted upload cancellation.
pub(in crate::serve) async fn admit_local(
    state: &AppState,
    request: &mut Request,
) -> Result<(), AppError> {
    let session = state
        .auth_session
        .lock()
        .await
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    request.extensions_mut().insert(SessionId(session));
    Ok(())
}

#[cfg(test)]
#[path = "local_api_tests.rs"]
mod tests;
