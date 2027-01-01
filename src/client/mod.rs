//! Private owner discovery and streaming requests, independent of the server.
use agent_first_data::secret::SecretString;
use axum_core::body::Body;
use cipherfs::core::{LocalEndpoint, OwnerInfo, read_owner};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::{fs, io, path::Path, time::Duration};

mod commands;
pub mod statistics;
pub use commands::{LocalCommand, LocalPeerRequest};
const TOKEN_SIZE_BYTES: usize = 64;
const LEASE_HEADER: &str = "x-cipherfs-owner-lease";

/// HTTP body used by local clients without depending on the server framework directly.
pub use axum_core::body::Body as LocalBody;
pub use hyper::body::Incoming as LocalResponseBody;

/// Build a bounded streaming request body for an upload or stdin.
pub fn reader_body<R>(reader: R) -> Body
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    Body::from_stream(ReaderStream { reader })
}

struct ReaderStream<R> {
    reader: R,
}

impl<R: tokio::io::AsyncRead + Unpin> futures_core::Stream for ReaderStream<R> {
    type Item = io::Result<bytes::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let mut buffer = [0; 64 * 1024];
        let mut read = tokio::io::ReadBuf::new(&mut buffer);
        match std::pin::Pin::new(&mut self.reader).poll_read(context, &mut read) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Some(Err(error))),
            std::task::Poll::Ready(Ok(())) if read.filled().is_empty() => {
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Ok(())) => {
                std::task::Poll::Ready(Some(Ok(bytes::Bytes::copy_from_slice(read.filled()))))
            }
        }
    }
}

/// A remote owner rejected a request with an HTTP status and a safe API message.
#[derive(Debug, thiserror::Error)]
#[error("{status}: {message}")]
pub struct LocalApiError {
    pub status: u16,
    /// Bounded machine-readable error identifier returned by the owner.
    pub code: String,
    pub message: String,
    /// Finite known-commit projection, never an arbitrary error-details object.
    pub audit_failure: Option<cipherfs::core::audit::AuditFailure>,
}

/// A client of an already open vault. Credentials deliberately have no Debug implementation.
pub struct LocalClient {
    owner: OwnerInfo,
    token_secret: SecretString,
}

impl LocalClient {
    /// Discover a live owner without treating its JSON file as authority.
    pub fn discover(vault_path: &Path) -> anyhow::Result<Option<Self>> {
        let Some(owner) = read_owner(vault_path)? else {
            return Ok(None);
        };
        let expected = fs::canonicalize(vault_path)?
            .join(".cipherfs-owner")
            .join("local-api.token");
        if owner.token_file_path.as_deref() != Some(expected.as_path()) || owner.endpoint.is_none()
        {
            anyhow::bail!("Vault is owned by another process without an available local API");
        }
        #[cfg(unix)]
        {
            match owner.endpoint.as_ref() {
                Some(LocalEndpoint::UnixSocket { path })
                    if path == &expected.with_file_name("local-api.sock") => {}
                _ => anyhow::bail!("Invalid local owner endpoint"),
            }
        }
        #[cfg(windows)]
        match owner.endpoint.as_ref() {
            Some(LocalEndpoint::WindowsNamedPipe { name })
                if name == &format!(r"\\.\pipe\cipherfs-{}", owner.lease_id) => {}
            _ => anyhow::bail!("Invalid local owner endpoint"),
        }
        let token_bytes =
            cipherfs::core::owner::read_private_file(&expected, TOKEN_SIZE_BYTES as u64)?;
        let token_secret = SecretString::new(std::str::from_utf8(&token_bytes)?);
        let token = token_secret.expose_secret();
        if token.len() != TOKEN_SIZE_BYTES || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            anyhow::bail!("Invalid local credential");
        }
        let current = read_owner(vault_path)?;
        if current.as_ref().map(|info| &info.lease_id) != Some(&owner.lease_id) {
            anyhow::bail!("Vault owner changed during local API discovery");
        }
        Ok(Some(Self {
            owner,
            token_secret,
        }))
    }

    /// Send one request; neither discovery failures nor transport failures reopen a live owner's database.
    pub async fn request(
        &self,
        method: &str,
        route: &str,
        body: Body,
        range: Option<&str>,
    ) -> anyhow::Result<hyper::Response<hyper::body::Incoming>> {
        self.request_inner(method, route, body, range, false).await
    }
    /// A bounded immutable preview may accept exactly an empty-file range response.
    pub async fn preview_request(
        &self,
        route: &str,
        range: Option<&str>,
    ) -> anyhow::Result<hyper::Response<hyper::body::Incoming>> {
        self.request_inner("GET", route, Body::empty(), range, true)
            .await
    }
    async fn request_inner(
        &self,
        method: &str,
        route: &str,
        body: Body,
        range: Option<&str>,
        allow_empty_range: bool,
    ) -> anyhow::Result<hyper::Response<hyper::body::Incoming>> {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(format!("http://localhost/api/v1{route}"))
            .header(hyper::header::HOST, "localhost")
            .header(hyper::header::CONNECTION, "close")
            .header(
                hyper::header::AUTHORIZATION,
                format!("Bearer {}", self.token_secret.expose_secret()),
            );
        if let Some(range) = range {
            request = request.header(hyper::header::RANGE, range);
        }
        request = request.header(hyper::header::CONTENT_TYPE, "application/json");
        let request = request.body(body)?;
        #[cfg(unix)]
        let response = {
            let Some(LocalEndpoint::UnixSocket { path }) = &self.owner.endpoint else {
                anyhow::bail!("Local owner endpoint does not match this platform");
            };
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::UnixStream::connect(path),
            )
            .await??;
            send_request(stream, request).await?
        };
        #[cfg(windows)]
        let response = {
            use interprocess::os::windows::named_pipe::{pipe_mode, tokio::PipeStream};
            let Some(LocalEndpoint::WindowsNamedPipe { name }) = &self.owner.endpoint else {
                anyhow::bail!("Local owner endpoint does not match this platform");
            };
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                PipeStream::<pipe_mode::Bytes, pipe_mode::Bytes>::connect_by_path(name.as_str()),
            )
            .await??;
            send_request(stream, request).await?
        };
        #[cfg(not(any(unix, windows)))]
        anyhow::bail!("Local IPC is unavailable on this platform");
        #[cfg(any(unix, windows))]
        {
            if response
                .headers()
                .get(LEASE_HEADER)
                .and_then(|value| value.to_str().ok())
                != Some(self.owner.lease_id.as_str())
            {
                anyhow::bail!("Local server did not confirm the owner lease");
            }
            if allow_empty_range
                && response.status() == hyper::StatusCode::RANGE_NOT_SATISFIABLE
                && response
                    .headers()
                    .get(hyper::header::CONTENT_RANGE)
                    .is_some_and(|value| value == "bytes */0")
            {
                return Ok(response);
            }
            if !response.status().is_success() {
                let status = response.status();
                let body = bounded_body(response.into_body(), 64 * 1024).await?;
                let event = std::str::from_utf8(&body)
                    .ok()
                    .and_then(|text| agent_first_data::decode_protocol_event(text).ok());
                let mut failure = LocalApiError {
                    status: status.as_u16(),
                    code: "owner_error".into(),
                    message: "Local API operation failed".into(),
                    audit_failure: None,
                };
                if let Some(agent_first_data::DecodedEvent::Error(error)) = event {
                    if let Some(outcome) = crate::diagnostics::OutcomeError::from_event(&error) {
                        return Err(outcome.into());
                    }
                    if error.code.len() <= 64
                        && error
                            .code
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        failure.code = error.code.to_ascii_lowercase();
                    }
                    failure.message = agent_first_data::redact_urls_in_text(&error.message);
                    if error.code == "AUDIT_UNAVAILABLE" {
                        failure.audit_failure = error
                            .fields
                            .get("details")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok());
                    }
                }
                return Err(failure.into());
            }
            Ok(response)
        }
    }

    /// Decode bounded metadata; file contents use streaming responses instead.
    pub async fn json(
        &self,
        method: &str,
        route: &str,
        value: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let body = value
            .map(|value| serde_json::to_vec(&value))
            .transpose()?
            .map_or_else(Body::empty, Body::from);
        let response = self.request(method, route, body, None).await?;
        let body = bounded_body(response.into_body(), 16 * 1024 * 1024).await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

async fn send_request<S>(
    stream: S,
    request: hyper::Request<Body>,
) -> anyhow::Result<hyper::Response<hyper::body::Incoming>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender.send_request(request).await?)
}

async fn bounded_body(
    mut body: hyper::body::Incoming,
    max_size_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut result = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if data.len() > max_size_bytes.saturating_sub(result.len()) {
                anyhow::bail!("Local API metadata exceeds its size limit");
            }
            result.extend_from_slice(&data);
        }
    }
    Ok(result)
}
