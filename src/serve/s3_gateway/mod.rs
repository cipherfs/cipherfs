//! Authenticated, path-style S3 front door for configured vault owners.
mod config;
mod multipart;
mod objects;
mod spool;
#[cfg(test)]
mod tests;
use crate::serve::{AppError, AppState};
use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Response},
};
use cipherfs::core::{Vault, VersionId};
use cipherfs::sync::credential_sources::SecretSourceRegistry;
pub use config::{ApplicationConfig, BucketConfig, GatewayConfig};
use s3s::{
    S3Result,
    access::{S3Access, S3AccessContext},
    auth::{S3Auth, SecretKey},
    s3_error,
    service::S3ServiceBuilder,
};
use std::{collections::BTreeMap, sync::Arc};
use tracing::instrument::WithSubscriber;

#[derive(Clone, Default)]
struct S3AuditSlot {
    attempt: Arc<std::sync::Mutex<Option<crate::serve::transport_audit::RequestAudit>>>,
    verified: Arc<std::sync::Mutex<Option<cipherfs::core::audit::AuditContext>>>,
}
#[derive(Clone)]
struct S3AuditInput(Arc<std::sync::atomic::AtomicU64>);
tokio::task_local! { static AUDIT_INPUT: Option<S3AuditInput>; }
fn input_accepted(length_bytes: u64) {
    let _ = AUDIT_INPUT.try_with(|input| {
        if let Some(input) = input {
            let _ = input.0.try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |n| Some(n.saturating_add(length_bytes)),
            );
        }
    });
}
async fn audited_context<F: std::future::Future>(
    context: cipherfs::core::audit::AuditContext,
    parent: Option<cipherfs::core::audit::CapturedAuditContext>,
    input: Option<S3AuditInput>,
    operation: F,
) -> F::Output {
    crate::serve::credentials::audit_context(
        context,
        AUDIT_INPUT.scope(input, async move {
            match parent {
                Some(parent) => parent.scope(operation).await,
                None => operation.await,
            }
        }),
    )
    .await
}
fn audit_operation(name: &str) -> (cipherfs::core::audit::AuditOperation, bool, bool) {
    use cipherfs::core::audit::AuditOperation as O;
    match name {
        "GetObject" => (O::Read, false, true),
        "PutObject" | "UploadPart" => (O::Write, true, false),
        "CompleteMultipartUpload" => (O::Write, false, false),
        "CopyObject" => (O::Copy, false, false),
        "CreateMultipartUpload" => (O::Open, false, false),
        "DeleteObject" | "AbortMultipartUpload" => (O::Delete, false, false),
        "ListObjects" | "ListObjectsV2" | "ListObjectVersions" | "ListParts" => {
            (O::List, false, false)
        }
        _ => (O::Lookup, false, false),
    }
}
#[derive(Clone)]
pub(in crate::serve) struct Gateway {
    buckets: Arc<BTreeMap<String, BucketTarget>>,
    applications: Arc<BTreeMap<String, ApplicationConfig>>,
    sources: Arc<SecretSourceRegistry>,
    uploads: Arc<tokio::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<multipart::Upload>>>>>,
    budget: Arc<spool::Budget>,
    max_uploads_count: usize,
    region: String,
}
#[derive(Clone)]
struct BucketTarget {
    state: AppState,
    prefix: String,
}
impl Gateway {
    pub(in crate::serve) fn new(
        config: &GatewayConfig,
        states: &[(String, AppState)],
        sources: Arc<SecretSourceRegistry>,
    ) -> Self {
        Self {
            buckets: Arc::new(
                config
                    .buckets
                    .iter()
                    .filter_map(|(bucket, target)| {
                        states
                            .iter()
                            .find(|(name, _)| name == &target.vault)
                            .map(|(_, s)| {
                                (
                                    bucket.clone(),
                                    BucketTarget {
                                        state: s.clone(),
                                        prefix: if target.prefix.is_empty() {
                                            String::new()
                                        } else {
                                            format!("{}/", target.prefix)
                                        },
                                    },
                                )
                            })
                    })
                    .collect(),
            ),
            applications: Arc::new(
                config
                    .applications
                    .iter()
                    .cloned()
                    .map(|a| (a.access_key_id.clone(), a))
                    .collect(),
            ),
            sources,
            uploads: Default::default(),
            budget: spool::Budget::new(config.spool_budget_bytes),
            max_uploads_count: config.max_uploads_count,
            region: config.region.clone(),
        }
    }
    pub(in crate::serve) fn router(&self, config: &GatewayConfig) -> anyhow::Result<Router> {
        let mut builder = S3ServiceBuilder::new(self.clone());
        builder.set_auth(self.clone());
        builder.set_access(self.clone());
        let mut protocol = s3s::config::S3Config::default();
        protocol.expected_region = Some(
            config
                .region
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid S3 region"))?,
        );
        protocol.sig_v4_allowed_services = vec!["s3".into()];
        protocol.xml_max_body_size = 1024 * 1024;
        protocol.aws_chunked_stream_max_chunk_size = 1024 * 1024;
        builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
            protocol,
        ))));
        let service = builder.build();
        let hosts = config.allowed_hosts.clone();
        let targets = self.buckets.clone();
        Ok(
            Router::new().fallback(move |mut request: axum::extract::Request| {
                let service = service.clone();
                let hosts = hosts.clone();
                let targets = targets.clone();
                async move {
                    let owner = request
                        .uri()
                        .path()
                        .strip_prefix('/')
                        .and_then(|p| p.split('/').next())
                        .and_then(|name| targets.get(name))
                        .map(|target| target.state.clone());
                    let slot = S3AuditSlot::default();
                    request.extensions_mut().insert(slot.clone());
                    // Bind signatures to an operator-approved authority. Never trust forwarded headers.
                    let valid_host = request.headers().get_all(http::header::HOST).iter().count()
                        == 1
                        && request
                            .headers()
                            .get(http::header::HOST)
                            .and_then(|h| h.to_str().ok())
                            .is_some_and(|h| hosts.iter().any(|allowed| allowed == h))
                        && request.uri().authority().is_none();
                    let auth = request
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|h| h.to_str().ok());
                    let sig_v4 = auth.is_some_and(|h| h.starts_with("AWS4-HMAC-SHA256 "))
                        || (auth.is_none()
                            && request.uri().query().is_some_and(|q| {
                                q.split('&')
                                    .any(|p| p == "X-Amz-Algorithm=AWS4-HMAC-SHA256")
                            }));
                    if !valid_host || !sig_v4 {
                        return finish_request_audit(
                            slot,
                            owner,
                            xml_error(http::StatusCode::FORBIDDEN, "AccessDenied"),
                        )
                        .await;
                    }
                    let request = request.map(s3s::Body::http_body_unsync);
                    // Upstream debug events include decoded keys and signatures. Isolate its
                    // entire future from user-supplied TRACE filters at every poll.
                    let response = match service
                        .call(request)
                        .with_subscriber(tracing::subscriber::NoSubscriber::default())
                        .await
                    {
                        Ok(response) => response.map(Body::new),
                        Err(_) => {
                            xml_error(http::StatusCode::INTERNAL_SERVER_ERROR, "InternalError")
                        }
                    };
                    finish_request_audit(slot, owner, response).await
                }
            }),
        )
    }
    fn bucket(&self, name: &str) -> S3Result<AppState> {
        self.buckets
            .get(name)
            .map(|target| target.state.clone())
            .ok_or_else(|| s3_error!(NoSuchBucket))
    }
    fn prefix(&self, bucket: &str) -> S3Result<String> {
        self.buckets
            .get(bucket)
            .map(|target| target.prefix.clone())
            .ok_or_else(|| s3_error!(NoSuchBucket))
    }
    fn object_path(&self, bucket: &str, path: &str) -> S3Result<String> {
        key(path)?;
        Ok(format!("{}{path}", self.prefix(bucket)?))
    }
    async fn run<T: Send + 'static>(
        &self,
        bucket: &str,
        f: impl FnOnce(&Vault) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let state = self.bucket(bucket)?;
        let worker = state.clone();
        let expected_session = crate::serve::credentials::request_session();
        crate::serve::credentials::native_session(&state, async move {
            crate::serve::credentials::spawn_session_worker(move || {
                let slot = worker.vault.blocking_lock();
                let current = worker.auth_session.blocking_lock();
                if expected_session
                    .as_ref()
                    .is_some_and(|s| current.as_deref() != Some(s.0.as_str()))
                    || crate::serve::credentials::request_signal().is_some_and(|s| *s.borrow())
                {
                    return Err(s3_error!(ServiceUnavailable));
                }
                let vault = slot
                    .as_ref()
                    .filter(|v| v.info().unlocked)
                    .ok_or_else(|| s3_error!(ServiceUnavailable))?
                    .clone();
                drop(current);
                drop(slot);
                f(&vault)
            })
            .await
            .map_err(|_| s3_error!(InternalError))?
        })
        .await
        .map_err(app_error)?
    }
}
async fn finish_request_audit(
    slot: S3AuditSlot,
    owner: Option<AppState>,
    response: Response,
) -> Response {
    let mut attempt = slot
        .attempt
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if attempt.is_none() && response.status().is_client_error() {
        if let Some(owner) = owner {
            let context = slot
                .verified
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .unwrap_or_else(|| {
                    cipherfs::core::audit::AuditContext::unknown(
                        cipherfs::core::audit::AuditEntryPoint::S3,
                    )
                });
            // Authentication/authorization failures have no request-claimed file target.
            attempt = crate::serve::credentials::audit_context(
                context,
                crate::serve::transport_audit::begin_operation(
                    &owner,
                    cipherfs::core::audit::AuditOperation::Lookup,
                    false,
                    false,
                ),
            )
            .await
            .ok()
            .flatten();
        }
    }
    match attempt {
        Some(attempt) => match attempt.response(response).await {
            Ok(response) => response,
            Err(error) => {
                let mut response =
                    xml_error(http::StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable");
                if let AppError::AuditUnavailable(failure) = error {
                    response.headers_mut().extend(audit_headers(&failure));
                }
                response
            }
        },
        None => response,
    }
}
fn audit_headers(failure: &cipherfs::core::audit::AuditFailure) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    if let Some(receipt) = &failure.committed {
        for (name, value) in [
            (
                "x-cipherfs-committed-file-id",
                receipt.file_id.map(|v| v.to_string()),
            ),
            (
                "x-cipherfs-committed-version-id",
                receipt.version_id.map(|v| v.to_string()),
            ),
            (
                "x-cipherfs-committed-local-only",
                receipt.local_only.map(|v| v.to_string()),
            ),
        ] {
            if let Some(value) = value.and_then(|v| http::HeaderValue::from_str(&v).ok()) {
                headers.insert(name, value);
            }
        }
    }
    headers
}
fn xml_error(status: http::StatusCode, code: &str) -> Response {
    (
        status,
        [(http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code></Error>"),
    )
        .into_response()
}
fn app_error(_: AppError) -> s3s::S3Error {
    s3_error!(ServiceUnavailable, "Vault session is unavailable")
}
fn core_error(error: cipherfs::core::Error) -> s3s::S3Error {
    use cipherfs::core::Error;
    match error {
        Error::StorageFull => s3_error!(SlowDown, "Staging capacity exhausted"),
        Error::NotFound(_) => s3_error!(NoSuchKey),
        Error::VersionNotFound(_) => s3_error!(NoSuchVersion),
        Error::AuditUnavailable(failure) => {
            let mut error = s3_error!(ServiceUnavailable);
            error.set_headers(audit_headers(&failure));
            error
        }
        Error::Sealed | Error::Locked(_) | Error::Owned(_) | Error::ContentUnavailable => {
            s3_error!(ServiceUnavailable)
        }
        Error::InvalidPath(_) | Error::InvalidConfig(_) => s3_error!(InvalidArgument),
        Error::AlreadyExists(_) => s3_error!(OperationAborted),
        Error::IsDirectory | Error::NotDirectory => s3_error!(InvalidObjectState),
        _ => s3_error!(InternalError),
    }
}
fn key(value: &str) -> S3Result<()> {
    // S3 keys map exactly to NFC vault file paths; aliases would break signatures,
    // prefix filtering and version identity. Unsupported flat keys fail explicitly.
    if value.is_empty()
        || value.len() > 1024
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || value
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | ".."))
        || !unicode_normalization::is_nfc(value)
    {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(())
}
fn write_options(headers: &http::HeaderMap) -> S3Result<()> {
    for (name, value) in headers {
        let name = name.as_str();
        if matches!(
            name,
            "cache-control"
                | "content-disposition"
                | "content-language"
                | "expires"
                | "x-amz-storage-class"
                | "x-amz-expected-bucket-owner"
        ) || name.starts_with("x-amz-object-lock-")
            || name.starts_with("x-amz-server-side-encryption")
            || name.starts_with("x-amz-grant-")
            || (name == "content-encoding" && value != "aws-chunked" && value != "identity")
        {
            return Err(s3_error!(NotImplemented, "Unsupported object write option"));
        }
    }
    Ok(())
}
fn version(value: &str) -> S3Result<VersionId> {
    value.parse().map_err(|_| s3_error!(NoSuchVersion))
}
fn etag(version: VersionId) -> s3s::dto::ETag {
    s3s::dto::ETag::Strong(version.to_string())
}
fn timestamp_ns(ns: i64) -> s3s::dto::Timestamp {
    let time = if ns >= 0 {
        std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ns as u64)
    } else {
        std::time::UNIX_EPOCH - std::time::Duration::from_nanos(ns.unsigned_abs())
    };
    time.into()
}
#[async_trait::async_trait]
impl S3Auth for Gateway {
    async fn get_secret_key(&self, access: &str) -> S3Result<SecretKey> {
        let app = self
            .applications
            .get(access)
            .ok_or_else(|| s3_error!(InvalidAccessKeyId))?;
        let reference = app.credential_ref.clone();
        let sources = self.sources.clone();
        tokio::task::spawn_blocking(move || {
            let bytes = sources
                .resolve(&reference)
                .map_err(|_| s3_error!(AccessDenied))?;
            let secret = std::str::from_utf8(&bytes).map_err(|_| s3_error!(AccessDenied))?;
            if secret.len() < 16
                || secret.len() > 256
                || !secret.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(s3_error!(AccessDenied));
            }
            Ok(SecretKey::from(secret))
        })
        .await
        .map_err(|_| s3_error!(InternalError))?
    }
}
#[async_trait::async_trait]
impl S3Access for Gateway {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        let identity = cx.credentials().ok_or_else(|| s3_error!(AccessDenied))?;
        let app = self
            .applications
            .get(&identity.access_key)
            .ok_or_else(|| s3_error!(AccessDenied))?;
        let audit = cipherfs::core::audit::AuditContext::authenticated_s3(
            app.application_id.clone(),
            app.credential_ref.clone(),
        )
        .map_err(core_error)?;
        cx.extensions_mut().insert(audit.clone());
        if let Some(slot) = cx.extensions_mut().get::<S3AuditSlot>() {
            *slot.verified.lock().unwrap_or_else(|p| p.into_inner()) = Some(audit.clone());
        }
        if cx
            .s3_path()
            .get_bucket_name()
            .is_some_and(|b| !app.buckets.contains(b))
            || (app.read_only && !matches!(*cx.method(), http::Method::GET | http::Method::HEAD))
        {
            return Err(s3_error!(AccessDenied));
        }
        if let Some(path) = cx.s3_path().get_object_key() {
            key(path)?;
        }
        if let Some(bucket) = cx.s3_path().get_bucket_name() {
            if let Some(target) = self.buckets.get(bucket) {
                let (operation, input, output) = audit_operation(cx.s3_op().name());
                let attempt = crate::serve::credentials::audit_context(
                    audit,
                    crate::serve::transport_audit::begin_operation(
                        &target.state,
                        operation,
                        input,
                        output,
                    ),
                )
                .await
                .map_err(app_error)?;
                if let Some(attempt) = attempt {
                    cx.extensions_mut().insert(attempt.context());
                    if let Some(input) = attempt.input_counter() {
                        cx.extensions_mut().insert(S3AuditInput(input));
                    }
                    if let Some(slot) = cx.extensions_mut().get::<S3AuditSlot>() {
                        *slot.attempt.lock().unwrap_or_else(|p| p.into_inner()) = Some(attempt);
                    }
                }
            }
        }
        Ok(())
    }
}
