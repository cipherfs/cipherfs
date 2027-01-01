//! Authenticated file transfers with bounded buffers and atomic core publication.

mod objects;
pub use objects::{delete_object, get_object, head_object, list_objects, put_object};

use crate::serve::{
    AppState,
    auth::uploads::{ActiveUpload, DownloadCancellation, SessionId, cancelled, revoked},
    error::AppError,
};
use axum::{
    Extension, Json,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use cipherfs::core::{
    EntryKind, Vault, VersionId,
    index::{MAX_PATH_BYTES, MAX_PATH_COMPONENT_BYTES},
};
use futures_core::Stream;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    task::{Context, Poll},
};
use tokio::sync::{mpsc, oneshot, watch};

pub use super::types::{
    AttributeEntry, AttributesResponse, BatchOperationRequest, CopyRequestFrontend,
    CreateDirRequest, DeleteFileRequest, EntryPreview, FileEntry, FileInfo, MoveRequestFrontend,
    RemoveAttributeRequest, SearchRequest, SetAttributeRequest,
};

const FRAME_SIZE_BYTES: usize = 64 * 1024;
const QUEUED_FRAMES: usize = 4;
const MAX_PATH_INPUT_BYTES: usize = MAX_PATH_BYTES + 2;
const MAX_SEARCH_QUERY_BYTES: usize = 4096;
const MAX_PART_HEADER_SIZE_BYTES: usize = 8 * 1024;
const MAX_LIST_ENTRIES: usize = 10_000;
const MAX_BATCH_PATHS: usize = 128;

#[derive(Debug)]
pub enum FileApiError {
    App(AppError),
    InvalidRange(u64),
}

impl From<AppError> for FileApiError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

impl IntoResponse for FileApiError {
    fn into_response(self) -> Response {
        match self {
            Self::App(error) => error.into_response(),
            Self::InvalidRange(size_bytes) => {
                let mut response = (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    Json(
                        cipherfs::diagnostics::error(
                            "INVALID_RANGE",
                            "Choose one satisfiable byte range",
                            false,
                        )
                        .into_value(),
                    ),
                )
                    .into_response();
                if let Ok(value) = HeaderValue::from_str(&format!("bytes */{size_bytes}")) {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                response
            }
        }
    }
}

fn core_error(error: cipherfs::core::Error) -> AppError {
    match error {
        cipherfs::core::Error::StorageFull => AppError::StorageFull,
        cipherfs::core::Error::NotFound(_) => AppError::NotFound("File not found".into()),
        cipherfs::core::Error::ContentUnavailable => AppError::ContentUnavailable,
        cipherfs::core::Error::AuditUnavailable(failure) => AppError::AuditUnavailable(failure),
        cipherfs::core::Error::AlreadyExists(_) => {
            AppError::Conflict("The destination already exists".into())
        }
        cipherfs::core::Error::Locked(_) | cipherfs::core::Error::Owned(_) => {
            AppError::Unauthorized("Vault is locked".into())
        }
        cipherfs::core::Error::InvalidPath(_) => AppError::BadRequest("Invalid file path".into()),
        cipherfs::core::Error::IsDirectory => AppError::Conflict("The path is a directory".into()),
        cipherfs::core::Error::NotDirectory => {
            AppError::Conflict("An ancestor is not a directory".into())
        }
        cipherfs::core::Error::DirectoryNotEmpty => {
            AppError::Conflict("The directory is not empty".into())
        }
        cipherfs::core::Error::Unsupported(_) => {
            AppError::Unsupported("The requested vault operation is not supported".into())
        }
        error @ (cipherfs::core::Error::UnsupportedFormat { .. }
        | cipherfs::core::Error::UnsupportedContentScheme(_)) => {
            AppError::Unsupported(error.to_string())
        }
        cipherfs::core::Error::ConflictError(message) => AppError::Conflict(message),
        cipherfs::core::Error::InvalidConfig(message) => AppError::BadRequest(message),
        error @ cipherfs::core::Error::OriginalContributionTooLarge { .. } => {
            AppError::BadRequest(error.to_string())
        }
        _ => AppError::Internal("Authenticated vault operation failed".into()),
    }
}

fn attribute_entries(attributes: &[cipherfs::core::Attribute]) -> Vec<AttributeEntry> {
    attributes
        .iter()
        .map(|attribute| AttributeEntry {
            key: attribute.key.clone(),
            value_base64: attribute.value_base64(),
        })
        .collect()
}

fn unlocked(vault: &Option<Vault>) -> Result<&Vault, AppError> {
    let vault = vault
        .as_ref()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    if !vault.info().unlocked {
        return Err(AppError::Unauthorized("Vault is locked".into()));
    }
    Ok(vault)
}

async fn blocking<T: Send + 'static>(
    state: AppState,
    task: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let guard = state.vault.blocking_lock();
        task(unlocked(&guard)?)
    })
    .await
    .map_err(|_| AppError::Internal("Vault worker failed".into()))?
}

/// Validate virtual paths without changing existing identifiers or Unicode.
fn validate_path(path: &str, directory: bool) -> Result<(), AppError> {
    if path.is_empty()
        || path.len() > MAX_PATH_INPUT_BYTES
        || path
            .chars()
            .any(|value| value.is_control() || value == '\\')
    {
        return Err(AppError::BadRequest("Invalid vault path".into()));
    }
    if directory && path == "/" {
        return Ok(());
    }
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = if directory {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    };
    if path.len() > MAX_PATH_BYTES
        || path.split('/').any(|segment| {
            segment.is_empty()
                || matches!(segment, "." | "..")
                || segment.len() > MAX_PATH_COMPONENT_BYTES
        })
    {
        return Err(AppError::BadRequest("Invalid vault path segments".into()));
    }
    Ok(())
}

/// URL segments omit the leading slash; vault paths are the same either way.

fn validate_filename(filename: &str) -> Result<(), AppError> {
    if filename.contains('/') {
        return Err(AppError::BadRequest("Invalid multipart filename".into()));
    }
    validate_path(filename, false)
}

fn join_directory(directory: &str, filename: &str) -> Result<String, AppError> {
    validate_path(directory, true)?;
    validate_filename(filename)?;
    let path = format!(
        "{}/{}",
        directory.strip_suffix('/').unwrap_or(directory),
        filename
    );
    validate_path(&path, false)?;
    Ok(path)
}

/// RFC 3339 text of signed Unix epoch nanoseconds, at nanosecond precision.
fn timestamp_ns(value: i64) -> Result<String, AppError> {
    crate::timestamp::rfc3339_nanos(value)
        .map_err(|_| AppError::Internal("Invalid file timestamp".into()))
}

#[derive(Debug, Deserialize)]
pub struct ListQueryParams {
    pub path: Option<String>,
}

fn relative_path<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let directory = directory
        .strip_prefix('/')
        .unwrap_or(directory)
        .strip_suffix('/')
        .unwrap_or(directory.strip_prefix('/').unwrap_or(directory));
    if directory.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(directory)?.strip_prefix('/')
    }
}

pub async fn list_files(
    State(state): State<AppState>,
    Query(params): Query<ListQueryParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    let directory = params.path.unwrap_or_else(|| "/".into());
    validate_path(&directory, true)?;
    blocking(state, move |vault| {
        let mut entries = BTreeMap::new();
        let mut truncated = false;
        // A directory hides a file of the same name, as in the mount.
        for file in vault.list(&directory).map_err(core_error)? {
            let Some(name) = file.path.rsplit('/').next().map(str::to_owned) else {
                continue;
            };
            let path = file.path.clone();
            let is_dir = file.kind == EntryKind::Directory;
            let size = file.size_bytes;
            let modified_at = (!is_dir).then(|| timestamp_ns(file.mtime_ns)).transpose()?;
            if entries.len() >= MAX_LIST_ENTRIES && !entries.contains_key(&path) {
                truncated = true;
                continue;
            }
            let preview = cipherfs::core::attributes::preview_of(&file.attributes, file.size_bytes)
                .filter(|_| !is_dir)
                .map(|preview| EntryPreview {
                    offset_bytes: preview.offset,
                    length_bytes: preview.length,
                    content_type: preview.content_type,
                });
            entries.entry(path.clone()).or_insert(FileEntry {
                name, path, is_dir, size, conflict_count: file.conflict_count, created_at: None, modified_at,
                local_only: file.local_only,
                content_type: file.content_type,
                attributes: attribute_entries(&file.attributes),
                preview,
            });
        }
        Ok(Json(json!({"path": directory, "entries": entries.into_values().collect::<Vec<_>>(), "truncated": truncated})))
    }).await
}

#[derive(Clone, Copy)]
struct Selection {
    offset_bytes: u64,
    length_bytes: u64,
    partial: bool,
}

fn selection(headers: &HeaderMap, size_bytes: u64) -> Result<Selection, FileApiError> {
    let full = Selection {
        offset_bytes: 0,
        length_bytes: size_bytes,
        partial: false,
    };
    if headers.contains_key(header::IF_RANGE) {
        return Ok(full);
    }
    let mut ranges = headers.get_all(header::RANGE).iter();
    let Some(range) = ranges.next() else {
        return Ok(full);
    };
    if ranges.next().is_some() {
        return Err(FileApiError::InvalidRange(size_bytes));
    }
    let range = range
        .to_str()
        .ok()
        .filter(|value| value.len() <= 128)
        .and_then(|value| value.strip_prefix("bytes="))
        .and_then(|value| value.split_once('-'))
        .ok_or(FileApiError::InvalidRange(size_bytes))?;
    if size_bytes == 0 || range.0.contains(',') || range.1.contains(',') {
        return Err(FileApiError::InvalidRange(size_bytes));
    }
    let (offset_bytes, end_bytes) = if range.0.is_empty() {
        let length_bytes = range
            .1
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or(FileApiError::InvalidRange(size_bytes))?
            .min(size_bytes);
        (size_bytes - length_bytes, size_bytes - 1)
    } else {
        let start = range
            .0
            .parse::<u64>()
            .map_err(|_| FileApiError::InvalidRange(size_bytes))?;
        let end = if range.1.is_empty() {
            size_bytes - 1
        } else {
            range
                .1
                .parse::<u64>()
                .map_err(|_| FileApiError::InvalidRange(size_bytes))?
                .min(size_bytes - 1)
        };
        if start >= size_bytes || end < start {
            return Err(FileApiError::InvalidRange(size_bytes));
        }
        (start, end)
    };
    Ok(Selection {
        offset_bytes,
        length_bytes: end_bytes - offset_bytes + 1,
        partial: true,
    })
}

enum DownloadFrame {
    Data(Bytes),
    End,
    Failed,
    Unavailable,
}

fn download_completion(
    result: cipherfs::core::Result<u64>,
    range: Selection,
    queued_bytes: u64,
) -> DownloadFrame {
    use cipherfs::core::Error;
    match result {
        Ok(size_bytes) if size_bytes == range.length_bytes => return DownloadFrame::End,
        Ok(_) => {}
        Err(error) => {
            let code = match &error {
                Error::ContentUnavailable => "download_content_unavailable",
                Error::Io(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    "download_client_disconnected"
                }
                Error::Io(error) if error.kind() == io::ErrorKind::ConnectionAborted => {
                    // The body uses this signal for both client cancellation
                    // and owner revocation. It does not identify which occurred.
                    "download_cancelled"
                }
                Error::Io(_) => "download_io_failed",
                Error::Corrupted(_)
                | Error::DecryptionError(_)
                | Error::ChecksumMismatch { .. } => "download_integrity_failed",
                Error::Sealed | Error::Locked(_) | Error::Aborted => "download_session_revoked",
                Error::AuditUnavailable(_) => "download_audit_unavailable",
                _ => "download_read_failed",
            };
            let (kind, errno) = match &error {
                Error::Io(error) => (Some(error.kind()), error.raw_os_error()),
                _ => (None, None),
            };
            // Error Display/Debug can contain plaintext paths or provider text.
            // Keep only fixed categories, OS numbers and byte counters.
            tracing::warn!(
                error_code = code,
                io_error_kind = ?kind,
                os_errno = errno,
                offset_bytes = range.offset_bytes,
                requested_length_bytes = range.length_bytes,
                queued_bytes,
                "Authenticated download worker failed"
            );
            return if matches!(error, Error::ContentUnavailable) {
                DownloadFrame::Unavailable
            } else {
                DownloadFrame::Failed
            };
        }
    }
    tracing::warn!(
        error_code = "download_length_mismatch",
        offset_bytes = range.offset_bytes,
        requested_length_bytes = range.length_bytes,
        queued_bytes,
        "Authenticated download worker returned a short body"
    );
    DownloadFrame::Failed
}

struct DownloadWriter {
    sender: mpsc::Sender<DownloadFrame>,
    signal: watch::Receiver<bool>,
    queued_bytes: u64,
    #[cfg(test)]
    _keep_signal: Option<watch::Sender<bool>>,
}

impl DownloadWriter {
    fn new(sender: mpsc::Sender<DownloadFrame>, signal: watch::Receiver<bool>) -> Self {
        Self {
            sender,
            signal,
            queued_bytes: 0,
            #[cfg(test)]
            _keep_signal: None,
        }
    }

    fn send(&mut self, frame: DownloadFrame) -> io::Result<()> {
        tokio::runtime::Handle::current().block_on(async {
            tokio::select! {
                biased;
                // Session revocation is permanent; write_all retries Interrupted.
                _ = cancelled(&mut self.signal) => Err(io::Error::new(io::ErrorKind::ConnectionAborted,"HTTP download cancelled")),
                result = self.sender.send(frame) => result.map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"HTTP download disconnected")),
            }
        })
    }

    #[cfg(test)]
    fn for_test(sender: mpsc::Sender<DownloadFrame>) -> Self {
        let (keep, signal) = watch::channel(false);
        Self {
            sender,
            signal,
            queued_bytes: 0,
            _keep_signal: Some(keep),
        }
    }
}

impl Write for DownloadWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for chunk in bytes.chunks(FRAME_SIZE_BYTES) {
            self.send(DownloadFrame::Data(Bytes::copy_from_slice(chunk)))?;
            self.queued_bytes += chunk.len() as u64;
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DownloadBody {
    receiver: mpsc::Receiver<DownloadFrame>,
    first: Option<Bytes>,
    ended: bool,
    cancellation: DownloadCancellation,
}
impl HttpBody for DownloadBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if self.cancellation.is_cancelled() {
            self.receiver.close();
            self.ended = true;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "HTTP download session revoked",
            ))));
        }
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        if self.ended {
            return Poll::Ready(None);
        }
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(DownloadFrame::Data(bytes))) => {
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Some(DownloadFrame::End)) => {
                self.ended = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(DownloadFrame::Failed | DownloadFrame::Unavailable) | None) => {
                self.ended = true;
                Poll::Ready(Some(Err(io::Error::other("Authenticated download failed"))))
            }
        }
    }
}

async fn download(
    state: AppState,
    path: String,
    headers: HeaderMap,
    session: SessionId,
) -> Result<Response, FileApiError> {
    download_selected(state, path, headers, None, session).await
}

pub(super) async fn download_selected(
    state: AppState,
    path: String,
    headers: HeaderMap,
    head: Option<VersionId>,
    session: SessionId,
) -> Result<Response, FileApiError> {
    download_with_core_range(state, path, headers, head, None, session).await
}

async fn download_with_core_range(
    state: AppState,
    path: String,
    headers: HeaderMap,
    head: Option<VersionId>,
    core_range: Option<(u64, Option<u64>)>,
    session: SessionId,
) -> Result<Response, FileApiError> {
    validate_path(&path, false)?;
    download_target(
        state,
        DownloadTarget::Path(path),
        headers,
        head,
        core_range,
        session,
    )
    .await
}

enum DownloadTarget {
    Path(String),
    Object(Vec<u8>),
}

async fn download_target(
    state: AppState,
    target: DownloadTarget,
    headers: HeaderMap,
    head: Option<VersionId>,
    core_range: Option<(u64, Option<u64>)>,
    session: SessionId,
) -> Result<Response, FileApiError> {
    let active = ActiveUpload::admit(&state, session).await?;
    let (permit, cancellation) = active.handoff_download();
    let signal = cancellation.signal();
    let worker_guard = crate::serve::local_api::local_worker(&state);
    let (sender, mut receiver) = mpsc::channel(QUEUED_FRAMES);
    let (ready, metadata) = oneshot::channel();
    crate::serve::credentials::spawn_session_worker(move || {
        let _permit = permit;
        let _worker_guard = worker_guard;
        let guard = state.vault.blocking_lock();
        let vault = match unlocked(&guard) {
            Ok(vault) => vault.clone(),
            Err(error) => {
                let _ = ready.send(Err(FileApiError::from(error)));
                return;
            }
        };
        drop(guard);
        let prepared = (|| -> Result<_, AppError> {
            if let DownloadTarget::Object(key) = &target {
                let info = vault.head_object(key).map_err(core_error)?;
                return Ok((String::new(), info.version, info.size_bytes, None));
            }
            let DownloadTarget::Path(path) = target else {
                unreachable!()
            };
            let pinned = head
                .map(|version| vault.open_head_handle(&path, &version))
                .transpose()
                .map_err(core_error)?;
            let info = match &pinned {
                Some(handle) => handle.info(),
                None => vault.head(&path),
            }
            .map_err(core_error)?;
            Ok((path, info.version, info.size, pinned))
        })()
        .map_err(FileApiError::from)
        .and_then(|(path, version, size_bytes, pinned)| {
            let range = if let Some((offset_bytes, length_bytes)) = core_range {
                let length_bytes = length_bytes.unwrap_or(size_bytes.saturating_sub(offset_bytes));
                let end_bytes = offset_bytes
                    .checked_add(length_bytes)
                    .ok_or_else(|| AppError::BadRequest("Read range exceeds u64".into()))?;
                Ok(Selection {
                    offset_bytes,
                    length_bytes: end_bytes.min(size_bytes).saturating_sub(offset_bytes),
                    partial: true,
                })
            } else {
                selection(&headers, size_bytes)
            };
            range.map(|range| (path, version, size_bytes, range, pinned))
        });
        let (_path, version, size_bytes, range, pinned) = match prepared {
            Ok(value) => value,
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        };
        #[cfg(test)]
        download_tests::pause_after_metadata(&state.vault_path, &_path);
        if ready.send(Ok((size_bytes, range))).is_err() {
            return;
        }
        let mut writer = DownloadWriter::new(sender, signal);
        let result = {
            if let Some(handle) = pinned {
                handle.read_range_to_writer(range.offset_bytes, range.length_bytes, &mut writer)
            } else if range.partial {
                vault.read_version_range_to_writer(
                    &version,
                    range.offset_bytes,
                    range.length_bytes,
                    &mut writer,
                )
            } else {
                vault.read_version_to_writer(&version, &mut writer)
            }
        };
        let completion = download_completion(result, range, writer.queued_bytes);
        let _ = writer.send(completion);
    });
    let (size_bytes, range) = metadata
        .await
        .map_err(|_| AppError::Internal("Download worker failed".into()))??;
    let (first, ended) = match receiver.recv().await {
        Some(DownloadFrame::Data(bytes)) => (Some(bytes), false),
        Some(DownloadFrame::End) if range.length_bytes == 0 => (None, true),
        Some(DownloadFrame::Unavailable) => return Err(AppError::ContentUnavailable.into()),
        _ => return Err(AppError::Internal("Authenticated download failed".into()).into()),
    };
    let mut response = Response::new(Body::new(DownloadBody {
        receiver,
        first,
        ended,
        cancellation,
    }));
    *response.status_mut() = if range.partial && core_range.is_none() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response
        .headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&range.length_bytes.to_string())
            .map_err(|_| AppError::Internal("Invalid file length".into()))?,
    );
    if range.partial && core_range.is_none() {
        let end_bytes = range.offset_bytes + range.length_bytes - 1;
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!(
                "bytes {}-{end_bytes}/{}",
                range.offset_bytes, size_bytes
            ))
            .map_err(|_| AppError::Internal("Invalid range length".into()))?,
        );
    }
    Ok(response)
}

pub async fn get_file_by_query(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(params): Query<ListQueryParams>,
    headers: HeaderMap,
) -> Result<Response, FileApiError> {
    let path = params
        .path
        .ok_or_else(|| AppError::BadRequest("Missing path parameter".into()))?;
    download(state, path, headers, session).await
}

pub async fn get_head_content(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path((path, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, FileApiError> {
    let version = cipherfs::core::normalize_id_input(&id)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid head version identity".into()))?;
    download_selected(state, path, headers, Some(version), session).await
}

#[derive(Deserialize)]
pub struct HeadQuery {
    pub path: String,
    pub version: String,
}

/// Local clients select paths and versions through query fields without path-segment aliases.
pub(in crate::serve) async fn get_head_content_by_query(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    local: Option<Extension<crate::serve::local_api::AuthenticatedLocal>>,
    Query(query): Query<HeadQuery>,
    headers: HeaderMap,
) -> Result<Response, FileApiError> {
    if local.is_none() {
        return Err(
            AppError::Forbidden("Use the authenticated local owner transport".into()).into(),
        );
    }
    let version = cipherfs::core::normalize_id_input(&query.version)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid head version identity".into()))?;
    download_selected(state, query.path, headers, Some(version), session).await
}

#[derive(Deserialize)]
pub(in crate::serve) struct LocalReadQuery {
    path: String,
    #[serde(default)]
    offset_bytes: u64,
    length_bytes: Option<u64>,
}

/// Core-style ranges return empty bodies past EOF instead of HTTP's unsatisfied-range error.
pub(in crate::serve) async fn get_local_file_range(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    local: Option<Extension<crate::serve::local_api::AuthenticatedLocal>>,
    Query(query): Query<LocalReadQuery>,
    headers: HeaderMap,
) -> Result<Response, FileApiError> {
    if local.is_none() {
        return Err(
            AppError::Forbidden("Use the authenticated local owner transport".into()).into(),
        );
    }
    download_with_core_range(
        state,
        query.path,
        headers,
        None,
        Some((query.offset_bytes, query.length_bytes)),
        session,
    )
    .await
}

enum UploadFrame {
    Data(Bytes),
    End,
}
struct UploadReader {
    receiver: mpsc::Receiver<UploadFrame>,
    signal: watch::Receiver<bool>,
    runtime: tokio::runtime::Handle,
    current: Bytes,
    ended: bool,
}
impl Read for UploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if *self.signal.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Upload cancelled",
            ));
        }
        while self.current.is_empty() && !self.ended {
            let input = self.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancelled(&mut self.signal) => None,
                    input = self.receiver.recv() => input,
                }
            });
            match input {
                Some(UploadFrame::Data(bytes)) => self.current = bytes,
                Some(UploadFrame::End) => self.ended = true,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Incomplete HTTP upload",
                    ));
                }
            }
        }
        let count = output.len().min(self.current.len());
        output[..count].copy_from_slice(&self.current[..count]);
        self.current = self.current.slice(count..);
        Ok(count)
    }
}

struct PendingUpload {
    path: String,
    sender: mpsc::Sender<UploadFrame>,
    worker: tokio::task::JoinHandle<Result<cipherfs::core::WriteReceipt, AppError>>,
}

pub(super) enum UploadTarget {
    Path(String),
    Object(Vec<u8>),
    #[cfg(feature = "sync")]
    FileId(cipherfs::core::FileId),
}

/// Request header that publishes a new file or directory even when the
/// local-only rules would keep it on this device: `X-CipherFS-Publish: force`.
const PUBLISH_HEADER: &str = "x-cipherfs-publish";

fn publish_mode(headers: &HeaderMap) -> Result<cipherfs::core::Publish, AppError> {
    match headers.get(PUBLISH_HEADER).map(|value| value.to_str()) {
        None => Ok(cipherfs::core::Publish::Rules),
        Some(Ok("force")) => Ok(cipherfs::core::Publish::Force),
        Some(_) => Err(AppError::BadRequest(
            "X-CipherFS-Publish must be force".into(),
        )),
    }
}

/// The content type an upload declares: its `Content-Type` without
/// parameters. Without one the file signature decides, as for a write through
/// a mount.
pub(in crate::serve) fn declared_type(
    value: Option<&str>,
) -> Result<cipherfs::core::ContentType, AppError> {
    let Some(value) = value else {
        return Ok(cipherfs::core::ContentType::Detect);
    };
    let essence = value.split(';').next().unwrap_or_default().trim();
    let content_type = cipherfs::core::ContentType::Given(essence.to_ascii_lowercase());
    content_type
        .validate()
        .map_err(|_| AppError::BadRequest("Invalid upload Content-Type".into()))?;
    Ok(content_type)
}

async fn begin_upload(
    state: AppState,
    target: UploadTarget,
    content_type: cipherfs::core::ContentType,
    publish: cipherfs::core::Publish,
    active: &ActiveUpload,
    require_replicable: bool,
    size_hint_bytes: Option<u64>,
) -> Result<PendingUpload, AppError> {
    let (sender, receiver) = mpsc::channel(QUEUED_FRAMES);
    let (ready, resolved) = oneshot::channel();
    let permit = active.worker_permit();
    let session = active.session.clone();
    let mut signal = active.signal();
    let runtime = tokio::runtime::Handle::current();
    let worker = crate::serve::credentials::spawn_session_worker(move || {
        let _permit = permit;
        let preparation = (|| {
            let guard = state.vault.blocking_lock();
            let current = state.auth_session.blocking_lock();
            if *signal.borrow() || current.as_deref() != Some(session.0.as_str()) {
                return Err(revoked());
            }
            let vault = unlocked(&guard)?;
            let staged = match target {
                UploadTarget::Path(path) => vault.prepare_write_with(&path, content_type, publish),
                UploadTarget::Object(key) => vault.prepare_object_write(&key),
                #[cfg(feature = "sync")]
                UploadTarget::FileId(file) => {
                    if publish != cipherfs::core::Publish::Rules {
                        return Err(AppError::BadRequest(
                            "FileId writes do not change publication rules".into(),
                        ));
                    }
                    vault.prepare_write_file_id(&file, content_type)
                }
            }
            .map_err(core_error)?
            .with_size_hint_bytes(size_hint_bytes);
            if require_replicable && staged.is_local_only() {
                return Err(AppError::BadRequest(
                    "Local-only files cannot request replication confirmation".into(),
                ));
            }
            Ok((staged.path().to_owned(), staged))
        })();
        let (path, staged) = match preparation {
            Ok(value) => value,
            Err(error) => {
                let _ = ready.send(Err(error));
                return Err(revoked());
            }
        };
        if ready.send(Ok(path)).is_err() {
            return Err(revoked());
        }
        let result = staged.read_from_reader(UploadReader {
            receiver,
            current: Bytes::new(),
            ended: false,
            signal: signal.clone(),
            runtime,
        });
        if *signal.borrow_and_update() {
            return Err(revoked());
        }
        let staged = result.map_err(core_error)?;
        // Staging owns no core mutex here. Take slot, session, then core only
        // for the commit, in the same order as other authenticated mutations.
        let guard = state.vault.blocking_lock();
        let current = state.auth_session.blocking_lock();
        if *signal.borrow() || current.as_deref() != Some(session.0.as_str()) {
            return Err(revoked());
        }
        unlocked(&guard)?
            .commit_write_receipt(staged)
            .map_err(core_error)
    });
    let path = resolved
        .await
        .map_err(|_| AppError::Internal("Upload worker failed".into()))??;
    Ok(PendingUpload {
        path,
        sender,
        worker,
    })
}

impl PendingUpload {
    async fn send(&mut self, bytes: Bytes) -> Result<(), AppError> {
        for chunk in bytes.chunks(FRAME_SIZE_BYTES) {
            if self
                .sender
                .send(UploadFrame::Data(Bytes::copy_from_slice(chunk)))
                .await
                .is_err()
            {
                // The core may reject the destination before reading the body.
                // Channel closure must preserve that result, including a 409,
                // rather than replacing it with a transport-style 500.
                (&mut self.worker)
                    .await
                    .map_err(|_| AppError::Internal("Upload worker failed".into()))??;
                return Err(AppError::Internal(
                    "Upload worker stopped before HTTP EOF".into(),
                ));
            }
        }
        Ok(())
    }
    async fn cancel(self) -> Result<cipherfs::core::WriteReceipt, AppError> {
        // Never send EOF during cancellation. Join any commit already in flight
        // so a caller can report its exact identity instead of hiding it.
        drop(self.sender);
        self.worker
            .await
            .map_err(|_| AppError::Internal("Upload worker failed".into()))?
    }
    async fn finish(self) -> Result<cipherfs::core::WriteReceipt, AppError> {
        let _ = self.sender.send(UploadFrame::End).await;
        drop(self.sender);
        self.worker
            .await
            .map_err(|_| AppError::Internal("Upload worker failed".into()))?
    }
}

fn content_length(headers: &HeaderMap) -> Result<Option<u64>, AppError> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some() || headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(AppError::BadRequest("Ambiguous Content-Length".into()));
    }
    let value = length
        .to_str()
        .ok()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| AppError::BadRequest("Invalid Content-Length".into()))?;
    Ok(Some(value))
}

async fn upload_admitted(
    state: AppState,
    path: String,
    headers: HeaderMap,
    body: Body,
    active: &ActiveUpload,
) -> Result<Json<serde_json::Value>, AppError> {
    let (path, _) = upload_version_admitted(
        state,
        UploadTarget::Path(path),
        headers,
        body,
        active,
        false,
    )
    .await?;
    Ok(Json(json!({"status":"uploaded","path":path})))
}

pub(super) async fn upload_version_admitted(
    state: AppState,
    target: UploadTarget,
    headers: HeaderMap,
    mut body: Body,
    active: &ActiveUpload,
    require_replicable: bool,
) -> Result<(String, cipherfs::core::WriteReceipt), AppError> {
    match &target {
        UploadTarget::Path(path) => validate_path(path, false)?,
        UploadTarget::Object(_) => {}
        #[cfg(feature = "sync")]
        UploadTarget::FileId(_) => {}
    }
    let expected_bytes = content_length(&headers)?;
    let publish = publish_mode(&headers)?;
    let content_type = declared_type(
        headers
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str())
            .transpose()
            .map_err(|_| AppError::BadRequest("Invalid upload Content-Type".into()))?,
    )?;
    blocking(state.clone(), |_| Ok(())).await?;
    let mut upload = begin_upload(
        state,
        target,
        content_type,
        publish,
        active,
        require_replicable,
        expected_bytes,
    )
    .await?;
    let path = upload.path.clone();
    let mut received_bytes = 0u64;
    let mut signal = active.signal();
    loop {
        let frame = tokio::select! {
            biased;
            _ = cancelled(&mut signal) => return upload.cancel().await.map(|receipt| (path, receipt)),
            frame = body.frame() => frame,
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(|_| AppError::BadRequest("Incomplete HTTP upload".into()))?;
        if let Ok(bytes) = frame.into_data() {
            received_bytes = received_bytes
                .checked_add(bytes.len() as u64)
                .filter(|count| expected_bytes.is_none_or(|expected| *count <= expected))
                .ok_or_else(|| AppError::BadRequest("Upload length mismatch".into()))?;
            upload.send(bytes).await?;
        }
    }
    if expected_bytes.is_some_and(|expected| expected != received_bytes) {
        return Err(AppError::BadRequest("Upload length mismatch".into()));
    }
    let receipt = upload.finish().await?;
    Ok((path, receipt))
}

async fn upload(
    state: AppState,
    path: String,
    headers: HeaderMap,
    body: Body,
    session: SessionId,
) -> Result<Json<serde_json::Value>, AppError> {
    let active = ActiveUpload::admit(&state, session).await?;
    let mut signal = active.signal();
    tokio::select! {
        biased;
        _ = cancelled(&mut signal) => Err(revoked()),
        result = upload_admitted(state, path, headers, body, &active) => result,
    }
}

pub async fn upload_file_by_query(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(params): Query<ListQueryParams>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, AppError> {
    let path = params
        .path
        .ok_or_else(|| AppError::BadRequest("Missing path parameter".into()))?;
    upload(state, path, headers, body, session).await
}

/// Guard bytes before multer allocates a part header; file data remains unlimited.
struct MultipartGuard {
    initial: Vec<u8>,
    initial_position: usize,
    delimiter: Vec<u8>,
    delimiter_position: usize,
    headers: Vec<u8>,
    stage: u8,
    suffix: Vec<u8>,
    tail_position: usize,
}
impl MultipartGuard {
    fn new(boundary: &str) -> Self {
        Self {
            initial: format!("--{boundary}\r\n").into_bytes(),
            initial_position: 0,
            delimiter: format!("\r\n--{boundary}").into_bytes(),
            delimiter_position: 0,
            headers: Vec::new(),
            stage: 0,
            suffix: Vec::new(),
            tail_position: 0,
        }
    }
    fn feed(&mut self, bytes: &[u8]) -> io::Result<()> {
        for &byte in bytes {
            match self.stage {
                0 => {
                    if self.initial.get(self.initial_position) != Some(&byte) {
                        return Err(invalid_multipart());
                    }
                    self.initial_position += 1;
                    if self.initial_position == self.initial.len() {
                        self.stage = 1;
                    }
                }
                1 => {
                    if self.headers.len() >= MAX_PART_HEADER_SIZE_BYTES {
                        return Err(invalid_multipart());
                    }
                    self.headers.push(byte);
                    if self.headers.ends_with(b"\r\n\r\n") {
                        self.headers.clear();
                        self.stage = 2;
                    }
                }
                2 => {
                    if self.delimiter.get(self.delimiter_position) == Some(&byte) {
                        self.delimiter_position += 1;
                        if self.delimiter_position == self.delimiter.len() {
                            self.delimiter_position = 0;
                            self.suffix.clear();
                            self.stage = 3;
                        }
                    } else {
                        self.delimiter_position = usize::from(byte == b'\r');
                    }
                }
                3 => {
                    self.suffix.push(byte);
                    if self.suffix.len() == 2 {
                        match self.suffix.as_slice() {
                            b"\r\n" => self.stage = 1,
                            b"--" => self.stage = 4,
                            _ => return Err(invalid_multipart()),
                        }
                    }
                }
                4 => {
                    if b"\r\n".get(self.tail_position) != Some(&byte) {
                        return Err(invalid_multipart());
                    }
                    self.tail_position += 1;
                }
                _ => return Err(invalid_multipart()),
            }
        }
        Ok(())
    }
    fn finish(&self) -> io::Result<()> {
        if self.stage == 4 && matches!(self.tail_position, 0 | 2) {
            Ok(())
        } else {
            Err(invalid_multipart())
        }
    }
}
fn invalid_multipart() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid or incomplete multipart upload",
    )
}

struct MultipartInput {
    body: Body,
    current: Bytes,
    guard: MultipartGuard,
    received_bytes: u64,
    expected_bytes: Option<u64>,
    yielded: bool,
    ended: bool,
}
impl MultipartInput {
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        // Multer drains every ready chunk into its internal BytesMut. Yield
        // after one fixed-size frame so the parser can consume before refill.
        if self.yielded {
            self.yielded = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        loop {
            if !self.current.is_empty() {
                let count = self.current.len().min(FRAME_SIZE_BYTES);
                let bytes = self.current.split_to(count);
                self.received_bytes = match self.received_bytes.checked_add(count as u64) {
                    Some(value) if self.expected_bytes.is_none_or(|expected| value <= expected) => {
                        value
                    }
                    _ => {
                        self.ended = true;
                        return Poll::Ready(Some(Err(invalid_multipart())));
                    }
                };
                if let Err(error) = self.guard.feed(&bytes) {
                    self.ended = true;
                    return Poll::Ready(Some(Err(error)));
                }
                self.yielded = true;
                return Poll::Ready(Some(Ok(bytes)));
            }
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(bytes) = frame.into_data() {
                        self.current = bytes;
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(invalid_multipart())));
                }
                Poll::Ready(None) => {
                    self.ended = true;
                    if self
                        .expected_bytes
                        .is_some_and(|expected| expected != self.received_bytes)
                    {
                        return Poll::Ready(Some(Err(invalid_multipart())));
                    }
                    return match self.guard.finish() {
                        Ok(()) => Poll::Ready(None),
                        Err(error) => Poll::Ready(Some(Err(error))),
                    };
                }
            }
        }
    }
}
struct MultipartStream(Arc<StdMutex<MultipartInput>>);
impl Stream for MultipartStream {
    type Item = io::Result<Bytes>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.0.lock() {
            Ok(mut input) => input.poll_chunk(cx),
            Err(_) => Poll::Ready(Some(Err(invalid_multipart()))),
        }
    }
}

pub async fn upload_file_multipart(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, AppError> {
    let active = ActiveUpload::admit(&state, session).await?;
    let mut signal = active.signal();
    tokio::select! {
        biased;
        _ = cancelled(&mut signal) => Err(revoked()),
        result = upload_multipart_admitted(state, headers, body, &active) => result,
    }
}

async fn upload_multipart_admitted(
    state: AppState,
    headers: HeaderMap,
    body: Body,
    active: &ActiveUpload,
) -> Result<Json<serde_json::Value>, AppError> {
    let publish = publish_mode(&headers)?;
    blocking(state.clone(), |_| Ok(())).await?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 1024)
        .ok_or_else(|| AppError::BadRequest("Missing multipart Content-Type".into()))?;
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| AppError::BadRequest("Invalid multipart boundary".into()))?;
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary.bytes().all(|byte| (32..127).contains(&byte))
    {
        return Err(AppError::BadRequest("Invalid multipart boundary".into()));
    }
    let input = Arc::new(StdMutex::new(MultipartInput {
        body,
        current: Bytes::new(),
        guard: MultipartGuard::new(&boundary),
        received_bytes: 0,
        expected_bytes: content_length(&headers)?,
        yielded: false,
        ended: false,
    }));
    let constraints = multer::Constraints::new()
        .allowed_fields(vec!["path", "file"])
        .size_limit(multer::SizeLimit::new().for_field("path", MAX_PATH_INPUT_BYTES as u64));
    let mut multipart =
        multer::Multipart::with_constraints(MultipartStream(input.clone()), boundary, constraints);
    let mut directory = "/".to_owned();
    let mut has_path = false;
    let mut upload: Option<PendingUpload> = None;
    let mut full_path = None;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::BadRequest("Invalid or incomplete multipart upload".into()))?
    {
        match field.name() {
            Some("path") if !has_path && upload.is_none() => {
                let mut bytes = Vec::new();
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|_| AppError::BadRequest("Invalid multipart path".into()))?
                {
                    if bytes
                        .len()
                        .checked_add(chunk.len())
                        .is_none_or(|count| count > MAX_PATH_INPUT_BYTES)
                    {
                        return Err(AppError::BadRequest(
                            "Multipart path exceeds its size limit".into(),
                        ));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                directory = String::from_utf8(bytes)
                    .map_err(|_| AppError::BadRequest("Multipart path must be UTF-8".into()))?;
                validate_path(&directory, true)?;
                has_path = true;
            }
            Some("file") if upload.is_none() => {
                let filename = field
                    .file_name()
                    .ok_or_else(|| AppError::BadRequest("Multipart file has no filename".into()))?;
                let path = join_directory(&directory, filename)?;
                let content_type =
                    declared_type(field.content_type().map(|mime| mime.essence_str()))?;
                let mut pending = begin_upload(
                    state.clone(),
                    UploadTarget::Path(path.clone()),
                    content_type,
                    publish,
                    active,
                    false,
                    None,
                )
                .await?;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|_| AppError::BadRequest("Incomplete multipart file".into()))?
                {
                    pending.send(chunk).await?;
                }
                full_path = Some(path);
                upload = Some(pending);
            }
            _ => {
                return Err(AppError::BadRequest(
                    "Use one optional path field before one file field".into(),
                ));
            }
        }
    }
    drop(multipart);
    // Multer recognizes the closing delimiter before HTTP EOF. Drain the input
    // guard so trailing garbage, truncation and Content-Length cannot commit.
    loop {
        let frame = std::future::poll_fn(|cx| match input.lock() {
            Ok(mut input) => input.poll_chunk(cx),
            Err(_) => Poll::Ready(Some(Err(invalid_multipart()))),
        })
        .await;
        match frame {
            Some(Ok(_)) => {}
            Some(Err(_)) => {
                return Err(AppError::BadRequest("Invalid multipart HTTP ending".into()));
            }
            None => break,
        }
    }
    upload
        .ok_or_else(|| AppError::BadRequest("No multipart file uploaded".into()))?
        .finish()
        .await?;
    Ok(Json(json!({"status":"uploaded","path":full_path})))
}

pub async fn delete_file_by_body(
    State(state): State<AppState>,
    Json(request): Json<DeleteFileRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    delete(state, request.path).await
}
async fn delete(state: AppState, path: String) -> Result<Json<serde_json::Value>, AppError> {
    validate_path(&path, false)?;
    blocking(state, move |vault| {
        match vault.get_entry_info(&path).map_err(core_error)?.kind {
            EntryKind::File => vault.delete_file(&path),
            EntryKind::Directory => vault.remove_directory(&path),
        }
        .map_err(core_error)?;
        Ok(Json(json!({"status":"deleted","path":path})))
    })
    .await
}

pub async fn create_directory(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateDirRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let path = join_directory(&request.path, &request.name)?;
    let publish = publish_mode(&headers)?;
    blocking(state, move |vault| {
        vault
            .create_directory_with_publish(&path, publish)
            .map_err(core_error)?;
        Ok(Json(json!({"status":"created","path":path})))
    })
    .await
}

async fn relocate(
    state: AppState,
    source: String,
    destination: String,
    copy: bool,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_path(&source, false)?;
    validate_path(&destination, false)?;
    blocking(state, move |vault| {
        let kind = vault.get_entry_info(&source).map_err(core_error)?.kind;
        if kind == EntryKind::Directory && copy {
            return Err(AppError::Unsupported(
                "Directory copy is not implemented".into(),
            ));
        }
        if kind == EntryKind::Directory {
            vault.rename_directory(&source, &destination, false)
        } else if copy {
            vault.copy_file_with_overwrite(&source, &destination, false)
        } else {
            vault.move_file_with_overwrite(&source, &destination, false)
        }
        .map_err(core_error)?;
        Ok(Json(
            json!({"status":if copy {"copied"} else {"moved"},"from":source,"to":destination}),
        ))
    })
    .await
}
pub async fn move_file_frontend(
    State(state): State<AppState>,
    Json(request): Json<MoveRequestFrontend>,
) -> Result<Json<serde_json::Value>, AppError> {
    relocate(state, request.from_path, request.to_path, false).await
}
pub async fn copy_file_frontend(
    State(state): State<AppState>,
    Json(request): Json<CopyRequestFrontend>,
) -> Result<Json<serde_json::Value>, AppError> {
    relocate(state, request.from_path, request.to_path, true).await
}

pub async fn batch_operation(
    State(state): State<AppState>,
    Json(request): Json<BatchOperationRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if request.paths.is_empty() || request.paths.len() > MAX_BATCH_PATHS {
        return Err(AppError::BadRequest(
            "Choose between 1 and 128 batch paths".into(),
        ));
    }
    for path in &request.paths {
        validate_path(path, false)?;
    }
    match request.operation.as_str() {
        "delete" => {}
        "move" | "copy" if request.paths.len() == 1 => {
            validate_path(
                request
                    .destination
                    .as_deref()
                    .ok_or_else(|| AppError::BadRequest("Destination is required".into()))?,
                false,
            )?;
        }
        "move" | "copy" => {
            return Err(AppError::BadRequest(
                "Use individual atomic requests for multiple destinations".into(),
            ));
        }
        _ => return Err(AppError::BadRequest("Choose delete, move or copy".into())),
    }
    blocking(state, move |vault| {
        let mut results = Vec::with_capacity(request.paths.len());
        let mut succeeded = 0usize;
        for path in &request.paths {
            let result = match request.operation.as_str() {
                "delete" => vault.get_entry_info(path).and_then(|info| match info.kind {
                    EntryKind::File => vault.delete_file(path),
                    EntryKind::Directory => vault.remove_directory(path),
                }),
                "move" => vault.get_entry_info(path).and_then(|info| match info.kind {
                    EntryKind::File => vault.move_file_with_overwrite(path, request.destination.as_deref().unwrap_or(""), false),
                    EntryKind::Directory => vault.rename_directory(path, request.destination.as_deref().unwrap_or(""), false),
                }),
                "copy" => vault.get_entry_info(path).and_then(|info| match info.kind {
                    EntryKind::File => vault.copy_file_with_overwrite(path, request.destination.as_deref().unwrap_or(""), false),
                    EntryKind::Directory => Err(cipherfs::core::Error::Unsupported("Directory copy is not implemented".into())),
                }),
                _ => return Err(AppError::BadRequest("Invalid batch operation".into())),
            };
            match result {
                Ok(()) => {
                    succeeded += 1;
                    results.push(json!({"path":path,"status":"completed"}));
                }
                Err(error) => results.push(json!({"path":path,"error":core_error(error).to_string()})),
            }
        }
        Ok(Json(json!({"total":request.paths.len(),"succeeded":succeeded,"failed":request.paths.len()-succeeded,"results":results})))
    }).await
}

async fn file_info(state: AppState, path: String) -> Result<Json<FileInfo>, AppError> {
    validate_path(&path, false)?;
    blocking(state, move |vault| {
        let info = vault.get_file_info(&path).map_err(core_error)?;
        Ok(Json(FileInfo {
            path,
            size: info.size,
            created_at: None,
            modified_at: Some(timestamp_ns(info.mtime_ns)?),
            local_only: info.local_only,
            content_type: info.content_type,
            attributes: attribute_entries(&info.attributes),
        }))
    })
    .await
}
pub async fn get_file_info_by_query(
    State(state): State<AppState>,
    Query(params): Query<ListQueryParams>,
) -> Result<Json<FileInfo>, AppError> {
    file_info(
        state,
        params
            .path
            .ok_or_else(|| AppError::BadRequest("Missing path parameter".into()))?,
    )
    .await
}

pub async fn search_files(
    State(state): State<AppState>,
    Json(request): Json<SearchRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if request.query.len() > MAX_SEARCH_QUERY_BYTES {
        return Err(AppError::BadRequest("Search query is too long".into()));
    }
    let directory = request.path.unwrap_or_else(|| "/".into());
    validate_path(&directory, true)?;
    blocking(state, move |vault| {
        let mut results = Vec::new();
        let mut truncated = false;
        for file in vault.list_files().map_err(core_error)? {
            if relative_path(&file.path, &directory).is_some() && file.path.contains(&request.query) {
                if results.len() == MAX_LIST_ENTRIES { truncated = true; continue; }
                results.push(file.path);
            }
        }
        Ok(Json(json!({"query":request.query,"path":directory,"count":results.len(),"results":results,"truncated":truncated})))
    }).await
}

#[cfg(test)]
mod download_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::serve::api::sync::InternalSyncState;
    use std::{
        path::{Path as FsPath, PathBuf},
        sync::{Condvar, OnceLock},
    };
    use tokio::{
        sync::{Mutex, Notify},
        time::{Duration, timeout},
    };

    #[derive(Clone, Default)]
    struct LogCapture(Arc<StdMutex<Vec<u8>>>);

    impl Write for LogCapture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn download_failure_logs_keep_errno_and_progress_without_private_error_text() {
        let output = LogCapture::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let range = Selection {
                offset_bytes: 16,
                length_bytes: 1024,
                partial: true,
            };
            for error in [
                cipherfs::core::Error::Io(io::Error::other("private-file-name-and-body-canary")),
                cipherfs::core::Error::Io(io::Error::from_raw_os_error(60)),
                cipherfs::core::Error::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "private-file-name-and-body-canary",
                )),
            ] {
                assert!(matches!(
                    download_completion(Err(error), range, 128),
                    DownloadFrame::Failed
                ));
            }
            assert!(matches!(
                download_completion(Err(cipherfs::core::Error::ContentUnavailable), range, 128),
                DownloadFrame::Unavailable
            ));
        });
        let captured = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(captured.contains("download_io_failed"));
        assert!(captured.contains("os_errno=60"));
        assert!(captured.contains("queued_bytes=128"));
        assert!(captured.contains("download_content_unavailable"));
        assert!(captured.contains("download_cancelled"));
        assert!(!captured.contains("download_session_revoked"));
        assert!(!captured.contains("private-file-name-and-body-canary"));
    }

    #[tokio::test]
    async fn a_failed_download_never_turns_an_authenticated_prefix_into_successful_eof() {
        for failure in [DownloadFrame::Failed, DownloadFrame::Unavailable] {
            let (sender, receiver) = mpsc::channel(2);
            sender.send(failure).await.unwrap();
            let mut body = DownloadBody {
                receiver,
                first: Some(Bytes::from_static(b"verified prefix")),
                ended: false,
                cancellation: DownloadCancellation::for_test(),
            };
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                "verified prefix"
            );
            assert!(body.frame().await.unwrap().is_err());
            assert!(body.frame().await.is_none());
        }
    }

    type PauseKey = (PathBuf, String);
    static PAUSES: OnceLock<StdMutex<BTreeMap<PauseKey, Arc<Pause>>>> = OnceLock::new();

    struct Pause {
        entered: Notify,
        released: StdMutex<bool>,
        changed: Condvar,
    }

    struct PauseGuard {
        key: PauseKey,
        pause: Arc<Pause>,
    }

    impl PauseGuard {
        fn install(vault_path: &FsPath, path: &str) -> Self {
            let key = (vault_path.to_owned(), path.to_owned());
            let pause = Arc::new(Pause {
                entered: Notify::new(),
                released: StdMutex::new(false),
                changed: Condvar::new(),
            });
            assert!(
                PAUSES
                    .get_or_init(|| StdMutex::new(BTreeMap::new()))
                    .lock()
                    .unwrap()
                    .insert(key.clone(), pause.clone())
                    .is_none()
            );
            Self { key, pause }
        }

        async fn wait_for_metadata(&self) {
            timeout(Duration::from_secs(15), self.pause.entered.notified())
                .await
                .expect("download did not select its metadata");
        }

        fn release(&self) {
            *self.pause.released.lock().unwrap() = true;
            self.pause.changed.notify_all();
        }
    }

    impl Drop for PauseGuard {
        fn drop(&mut self) {
            self.release();
            PAUSES.get().unwrap().lock().unwrap().remove(&self.key);
        }
    }

    // Pause before the body reader can choose a version. Each fixture has its
    // own vault path, so concurrently running downloads cannot share a gate.
    pub(super) fn pause_after_metadata(vault_path: &FsPath, path: &str) {
        let pause = PAUSES.get().and_then(|pauses| {
            pauses
                .lock()
                .unwrap()
                .remove(&(vault_path.to_owned(), path.to_owned()))
        });
        if let Some(pause) = pause {
            pause.entered.notify_one();
            let released = pause.released.lock().unwrap();
            let (_released, timed_out) = pause
                .changed
                .wait_timeout_while(released, Duration::from_secs(15), |released| !*released)
                .unwrap();
            assert!(!timed_out.timed_out(), "download metadata gate timed out");
        }
    }

    struct Fixture {
        vault: Vault,
        state: AppState,
        _temp: tempfile::TempDir,
    }

    impl Fixture {
        fn new(body: &[u8]) -> Self {
            let temp = tempfile::tempdir().unwrap();
            let vault_path = temp.path().join("vault");
            let vault = Vault::create(&vault_path, "password").unwrap();
            vault.write_file("file", body).unwrap();
            let state = AppState {
                vault_path,
                vault: Arc::new(Mutex::new(Some(vault.clone()))),
                jwt_secret: agent_first_data::secret::SecretString::new(
                    "download-unit-test-secret",
                ),
                auth_session: Arc::new(Mutex::new(Some("download-fixture-session".into()))),
                auth_lifecycle: Default::default(),
                local_api: Default::default(),
                uploads: Default::default(),
                sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
            };
            Self {
                _temp: temp,
                vault,
                state,
            }
        }

        fn start(&self, range: Option<&str>) -> tokio::task::JoinHandle<Response> {
            let state = self.state.clone();
            let mut headers = HeaderMap::new();
            if let Some(range) = range {
                headers.insert(header::RANGE, HeaderValue::from_str(range).unwrap());
            }
            tokio::spawn(async move {
                download(
                    state,
                    "file".into(),
                    headers,
                    SessionId("download-fixture-session".into()),
                )
                .await
                .unwrap_or_else(IntoResponse::into_response)
            })
        }

        fn start_head(&self, range: Option<&str>) -> tokio::task::JoinHandle<Response> {
            let state = self.state.clone();
            let head = self.vault.head("file").unwrap().version;
            let mut headers = HeaderMap::new();
            if let Some(range) = range {
                headers.insert(header::RANGE, HeaderValue::from_str(range).unwrap());
            }
            tokio::spawn(async move {
                download_selected(
                    state,
                    "file".into(),
                    headers,
                    Some(head),
                    SessionId("download-fixture-session".into()),
                )
                .await
                .unwrap_or_else(IntoResponse::into_response)
            })
        }
    }

    async fn assert_body(response: Response, expected: &[u8]) {
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        let mut failure = None;
        while let Some(frame) = timeout(Duration::from_secs(15), body.frame())
            .await
            .expect("download body did not complete")
        {
            match frame {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        bytes.extend_from_slice(&data);
                    }
                }
                Err(error) => {
                    failure = Some(error.to_string());
                    break;
                }
            }
        }
        assert_eq!(bytes.len(), expected.len(), "header-selected body length");
        assert_eq!(bytes, expected, "body must use the header-selected version");
        assert!(failure.is_none(), "download stream failed: {failure:?}");
    }

    async fn overwritten_download(range: Option<&str>, original: &[u8], expected: &[u8]) {
        let fixture = Fixture::new(original);
        let gate = PauseGuard::install(&fixture.state.vault_path, "file");
        let response = fixture.start(range);
        gate.wait_for_metadata().await;
        fixture.vault.write_file("file", &vec![0x99; 4096]).unwrap();
        gate.release();
        let response = response.await.unwrap();
        assert_eq!(
            response.status(),
            if range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            }
        );
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            expected.len().to_string()
        );
        if range.is_some() {
            assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 17-43/128");
        }
        assert_body(response, expected).await;
    }

    #[tokio::test]
    async fn full_download_keeps_selected_version_during_overwrite() {
        let original: Vec<u8> = (0..128).collect();
        overwritten_download(None, &original, &original).await;
    }

    #[tokio::test]
    async fn head_downloads_keep_pinned_metadata_and_body_after_resolution_move_and_delete() {
        for original in [b"".as_slice(), &[0x31; 128]] {
            for partial in [false, true] {
                if original.is_empty() && partial {
                    continue;
                }
                let fixture = Fixture::new(original);
                let selected = fixture.vault.head("file").unwrap();
                let gate = PauseGuard::install(&fixture.state.vault_path, "file");
                let response = fixture.start_head(partial.then_some("bytes=17-43"));
                gate.wait_for_metadata().await;
                fixture
                    .vault
                    .keep_and_rename_head("file", &selected.version, "saved")
                    .unwrap();
                fixture.vault.delete_file("saved").unwrap();
                fixture.vault.write_file("file", &[0x99; 4096]).unwrap();
                gate.release();
                let response = response.await.unwrap();
                assert_eq!(
                    response.status(),
                    if partial {
                        StatusCode::PARTIAL_CONTENT
                    } else {
                        StatusCode::OK
                    }
                );
                let expected = if partial { &original[17..44] } else { original };
                assert_eq!(
                    response.headers()[header::CONTENT_LENGTH],
                    expected.len().to_string()
                );
                if partial {
                    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 17-43/128");
                }
                assert_body(response, expected).await;
            }
        }
    }

    #[tokio::test]
    async fn download_writer_is_bounded_and_stops_when_the_body_is_dropped() {
        let (sender, mut receiver) = mpsc::channel(QUEUED_FRAMES);
        let writer = tokio::task::spawn_blocking(move || {
            DownloadWriter::for_test(sender)
                .write_all(&vec![0x55; FRAME_SIZE_BYTES * (QUEUED_FRAMES + 2)])
        });
        let first = receiver.recv().await.unwrap();
        let first = match first {
            DownloadFrame::Data(bytes) => bytes,
            _ => unreachable!(),
        };
        assert_eq!(first.len(), FRAME_SIZE_BYTES);
        assert!(
            !writer.is_finished(),
            "an unconsumed bounded body must apply backpressure"
        );
        drop(Body::new(DownloadBody {
            receiver,
            first: Some(first),
            ended: false,
            cancellation: DownloadCancellation::for_test(),
        }));
        let result = timeout(Duration::from_secs(5), writer)
            .await
            .expect("disconnected download writer remained blocked")
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn cancelled_download_terminates_write_all_without_retrying()
    -> Result<(), Box<dyn std::error::Error>> {
        struct LimitedAttempts {
            writer: DownloadWriter,
            attempts: usize,
        }
        impl Write for LimitedAttempts {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.attempts += 1;
                // Bound a regressed Interrupted retry so this test can fail and exit.
                if self.attempts > 3 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Cancellation was retried",
                    ));
                }
                self.writer.write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.writer.flush()
            }
        }
        let (sender, _receiver) = mpsc::channel(QUEUED_FRAMES);
        let (cancel, signal) = watch::channel(false);
        cancel.send_replace(true);
        let worker = tokio::task::spawn_blocking(move || {
            let mut writer = LimitedAttempts {
                writer: DownloadWriter::new(sender, signal),
                attempts: 0,
            };
            let result = writer.write_all(b"public cancelled download fixture");
            (result, writer.attempts)
        });
        let (result, attempts) = timeout(Duration::from_secs(5), worker).await??;
        let error = result
            .err()
            .ok_or("Cancelled download unexpectedly wrote bytes")?;
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(attempts, 1);
        Ok(())
    }

    #[tokio::test]
    async fn range_download_keeps_selected_version_during_overwrite() {
        let original: Vec<u8> = (0..128).collect();
        overwritten_download(Some("bytes=17-43"), &original, &original[17..44]).await;
    }

    #[tokio::test]
    async fn empty_download_keeps_selected_version_during_overwrite() {
        overwritten_download(None, b"", b"").await;
    }

    #[tokio::test]
    async fn downloads_keep_selected_version_during_rename_and_delete() {
        let original: Vec<u8> = (0..128).collect();
        for delete in [false, true] {
            for partial in [false, true] {
                let fixture = Fixture::new(&original);
                let gate = PauseGuard::install(&fixture.state.vault_path, "file");
                let response = fixture.start(partial.then_some("bytes=17-43"));
                gate.wait_for_metadata().await;
                if delete {
                    fixture.vault.delete_file("file").unwrap();
                } else {
                    fixture.vault.move_file("file", "renamed").unwrap();
                }
                fixture.vault.write_file("file", &vec![0x99; 4096]).unwrap();
                gate.release();
                let response = response.await.unwrap();
                assert_eq!(
                    response.status(),
                    if partial {
                        StatusCode::PARTIAL_CONTENT
                    } else {
                        StatusCode::OK
                    }
                );
                let expected = if partial {
                    &original[17..44]
                } else {
                    &original
                };
                assert_eq!(
                    response.headers()[header::CONTENT_LENGTH],
                    expected.len().to_string()
                );
                if partial {
                    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 17-43/128");
                }
                assert_body(response, expected).await;
            }
        }
    }

    #[tokio::test]
    async fn invalid_ranges_report_selected_version_size_including_empty_files() {
        for original in [b"".as_slice(), &[0x11; 128]] {
            let fixture = Fixture::new(original);
            for range in ["bytes=128-", "bytes=9-3", "bytes=0-1,4-5"] {
                let response = fixture.start(Some(range)).await.unwrap();
                assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
                assert_eq!(
                    response.headers()[header::CONTENT_RANGE],
                    format!("bytes */{}", original.len())
                );
            }
        }
    }
}

/// Open attributes of a file or directory: `GET /files/attributes?path=`.
pub async fn get_attributes(
    State(state): State<AppState>,
    Query(params): Query<ListQueryParams>,
) -> Result<Json<AttributesResponse>, AppError> {
    let path = params
        .path
        .ok_or_else(|| AppError::BadRequest("Missing path parameter".into()))?;
    validate_path(&path, false)?;
    blocking(state, move |vault| {
        let attributes = vault.attributes(&path).map_err(core_error)?;
        Ok(Json(AttributesResponse {
            path,
            attributes: attribute_entries(&attributes),
        }))
    })
    .await
}

/// Set one attribute and publish the new version: `PUT /files/attributes`.
pub async fn set_attribute(
    State(state): State<AppState>,
    Json(request): Json<SetAttributeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_path(&request.path, false)?;
    let value =
        cipherfs::core::Attribute::decode_value(&request.value_base64).map_err(core_error)?;
    blocking(state, move |vault| {
        vault
            .set_attribute(&request.path, &request.key, &value)
            .map_err(core_error)?;
        Ok(Json(
            json!({"status":"set","path":request.path,"key":request.key}),
        ))
    })
    .await
}

/// Remove one attribute: `DELETE /files/attributes`.
pub async fn remove_attribute(
    State(state): State<AppState>,
    Json(request): Json<RemoveAttributeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_path(&request.path, false)?;
    blocking(state, move |vault| {
        let removed = vault
            .remove_attribute(&request.path, &request.key)
            .map_err(core_error)?;
        Ok(Json(
            json!({"status":"removed","path":request.path,"key":request.key,"removed":removed}),
        ))
    })
    .await
}

#[cfg(test)]
mod timestamp_contract_tests {
    #[test]
    fn timestamp_output_contract() {
        for (value, expected) in [
            (0, "1970-01-01T00:00:00+00:00"),
            (1_000_000, "1970-01-01T00:00:00.001+00:00"),
            (1_000, "1970-01-01T00:00:00.000001+00:00"),
            (-1, "1969-12-31T23:59:59.999999999+00:00"),
            (i64::MIN, "1677-09-21T00:12:43.145224192+00:00"),
            (i64::MAX, "2262-04-11T23:47:16.854775807+00:00"),
        ] {
            assert_eq!(super::timestamp_ns(value).unwrap(), expected);
        }
    }
}

#[cfg(test)]
mod storage_full_tests {
    use axum::{http::StatusCode, response::IntoResponse};

    #[test]
    fn storage_full_is_reported_as_insufficient_storage() {
        let response = super::core_error(cipherfs::core::Error::StorageFull).into_response();
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        let response =
            crate::serve::error::AppError::from(cipherfs::core::Error::StorageFull).into_response();
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    }
}
