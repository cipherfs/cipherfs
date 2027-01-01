use super::*;
use crate::serve::auth::uploads::{ActiveUpload, SessionId};
use s3s::{S3, S3Request, S3Response, dto::*};
use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

const STAGING_WAIT: Duration = Duration::from_secs(5);

struct Selection {
    version: VersionId,
    size_bytes: u64,
    mtime_ns: i64,
    content_type: String,
    local_handle: Option<cipherfs::core::vault::VaultFileHandle>,
    tag: ETag,
}
fn selected(vault: &Vault, path: &str, id: Option<&str>) -> S3Result<Selection> {
    let current = vault.head(path).ok();
    let requested = id.map(version).transpose()?;
    if let Some(id) = requested {
        if current.as_ref().is_some_and(|info| {
            info.heads
                .iter()
                .any(|head| head.version == id && !head.is_tombstone)
        }) {
            let handle = vault.open_head_handle(path, &id).map_err(core_error)?;
            let info = handle.info().map_err(core_error)?;
            let tag = etag(id);
            return Ok(Selection {
                version: id,
                size_bytes: info.size,
                mtime_ns: info.mtime_ns,
                content_type: info.content_type,
                local_handle: Some(handle),
                tag,
            });
        }
    }
    if let Some(info) = current.filter(|info| requested.is_none_or(|id| id == info.version)) {
        let handle = if info.local_only {
            Some(
                vault
                    .open_head_handle(path, &info.version)
                    .map_err(core_error)?,
            )
        } else {
            None
        };
        let tag = etag(info.version);
        return Ok(Selection {
            version: info.version,
            size_bytes: info.size,
            mtime_ns: info.mtime_ns,
            content_type: info.content_type,
            local_handle: handle,
            tag,
        });
    }
    let Some(id) = requested else {
        if let Ok(id) = vault.current_path_version(path) {
            if vault.version_info(&id).is_ok_and(|info| info.is_tombstone) {
                return Err(marker_error(id, false));
            }
        }
        return Err(s3_error!(NoSuchKey));
    };
    let info = vault.version_info(&id).map_err(core_error)?;
    if info.path != path {
        return Err(s3_error!(NoSuchVersion));
    }
    if info.is_tombstone {
        return Err(marker_error(id, true));
    }
    Ok(Selection {
        version: id,
        size_bytes: info.size_bytes,
        mtime_ns: info.mtime_ns,
        content_type: vault.version_content_type(&id).map_err(core_error)?,
        local_handle: None,
        tag: etag(id),
    })
}
fn marker_error(id: VersionId, explicit: bool) -> s3s::S3Error {
    let mut error = if explicit {
        s3_error!(MethodNotAllowed)
    } else {
        s3_error!(NoSuchKey)
    };
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-amz-delete-marker",
        http::HeaderValue::from_static("true"),
    );
    if let Ok(value) = http::HeaderValue::from_str(&id.to_string()) {
        headers.insert("x-amz-version-id", value);
    }
    error.set_headers(headers);
    error
}
struct DownloadWriter {
    sender: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, io::Error>>,
    signal: tokio::sync::watch::Receiver<bool>,
}
impl Write for DownloadWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if *self.signal.borrow() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let count = bytes.len().min(64 * 1024);
        if count == 0 {
            return Ok(0);
        }
        let mut signal = self.signal.clone();
        tokio::runtime::Handle::current().block_on(async {
            tokio::select! {
                biased;
                _ = crate::serve::auth::uploads::cancelled(&mut signal) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
                result = self.sender.send(Ok(axum::body::Bytes::copy_from_slice(&bytes[..count]))) => result.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe)),
            }
        })?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn preconditions(info: &Selection, headers: &http::HeaderMap) -> S3Result<()> {
    let current = format!("\"{}\"", info.tag.value());
    let matches = |h: &http::HeaderValue| {
        h.to_str()
            .is_ok_and(|s| s == "*" || s.split(',').any(|s| s.trim() == current))
    };
    if headers.get("if-match").is_some_and(|h| !matches(h)) {
        return Err(s3_error!(PreconditionFailed));
    }
    if headers.get("if-none-match").is_some_and(matches) {
        return Err(s3_error!(NotModified));
    }
    if headers.contains_key("if-modified-since") || headers.contains_key("if-unmodified-since") {
        return Err(s3_error!(NotImplemented));
    }
    Ok(())
}
#[async_trait::async_trait]
impl S3 for Gateway {
    async fn list_buckets(
        &self,
        req: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let app = req
                .credentials
                .as_ref()
                .and_then(|c| self.applications.get(&c.access_key))
                .ok_or_else(|| s3_error!(AccessDenied))?;
            Ok(S3Response::new(ListBucketsOutput {
                buckets: Some(
                    app.buckets
                        .iter()
                        .map(|b| Bucket {
                            name: Some(b.clone()),
                            ..Default::default()
                        })
                        .collect(),
                ),
                ..Default::default()
            }))
        })
        .await
    }
    async fn head_bucket(
        &self,
        req: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.run(&req.input.bucket, |_| Ok(())).await?;
            Ok(S3Response::new(HeadBucketOutput::default()))
        })
        .await
    }
    async fn get_bucket_location(
        &self,
        req: S3Request<GetBucketLocationInput>,
    ) -> S3Result<S3Response<GetBucketLocationOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.bucket(&req.input.bucket)?;
            Ok(S3Response::new(GetBucketLocationOutput {
                location_constraint: (self.region != "us-east-1")
                    .then(|| BucketLocationConstraint::from(self.region.clone())),
            }))
        })
        .await
    }
    async fn get_bucket_versioning(
        &self,
        req: S3Request<GetBucketVersioningInput>,
    ) -> S3Result<S3Response<GetBucketVersioningOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.bucket(&req.input.bucket)?;
            Ok(S3Response::new(GetBucketVersioningOutput {
                status: Some(BucketVersioningStatus::from_static(
                    BucketVersioningStatus::ENABLED,
                )),
                ..Default::default()
            }))
        })
        .await
    }
    async fn put_object(
        &self,
        req: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            super::write_options(&req.headers)?;
            let input = req.input;
            key(&input.key)?;
            // Do not silently promise S3 policy, metadata or conditional-write semantics.
            if input.metadata.as_ref().is_some_and(|m| !m.is_empty())
                || input.acl.is_some()
                || input.tagging.is_some()
                || input.server_side_encryption.is_some()
                || input.sse_customer_key.is_some()
                || input.if_match.is_some()
                || input.if_none_match.is_some()
                || input.write_offset_bytes.is_some()
            {
                return Err(s3_error!(NotImplemented));
            }
            let state = self.bucket(&input.bucket)?;
            let scope = state.clone();
            let budget = self.budget.clone();
            let version = crate::serve::credentials::native_session(&scope, async move {
                let spool = spool::Spool::receive(
                    input
                        .body
                        .unwrap_or_else(|| StreamingBlob::from(axum::body::Bytes::new())),
                    input.content_length,
                    budget,
                )
                .await?;
                spool.verify(&req.headers, req.trailing_headers.as_ref())?;
                self.publish(
                    &input.bucket,
                    input.key,
                    vec![Arc::new(spool)],
                    input.content_type,
                )
                .await
            })
            .await
            .map_err(app_error)??;
            Ok(S3Response::new(PutObjectOutput {
                e_tag: Some(version.tag),
                version_id: Some(version.version.to_string()),
                ..Default::default()
            }))
        })
        .await
    }
    async fn copy_object(
        &self,
        req: S3Request<CopyObjectInput>,
    ) -> S3Result<S3Response<CopyObjectOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        audited_context(audit, parent, None, async move {
            let input = req.input;
            let CopySource::Bucket {
                bucket: source_bucket,
                key: source_key,
                version_id: None,
            } = input.copy_source
            else {
                return Err(s3_error!(NotImplemented, "Unsupported copy source"));
            };
            let app = req
                .credentials
                .as_ref()
                .and_then(|credentials| self.applications.get(&credentials.access_key))
                .ok_or_else(|| s3_error!(AccessDenied))?;
            if app.read_only
                || !app.buckets.contains(source_bucket.as_ref())
                || !app.buckets.contains(&input.bucket)
            {
                return Err(s3_error!(AccessDenied));
            }
            let source_state = self.bucket(&source_bucket)?;
            let destination_state = self.bucket(&input.bucket)?;
            if !Arc::ptr_eq(&source_state.vault, &destination_state.vault) {
                return Err(s3_error!(
                    NotImplemented,
                    "Copy across vaults is unsupported"
                ));
            }
            super::write_options(&req.headers)?;
            if input.acl.is_some()
                || input.annotation_directive.is_some()
                || input.bucket_key_enabled.is_some()
                || input.checksum_algorithm.is_some()
                || input.content_encoding.is_some()
                || input.expected_source_bucket_owner.is_some()
                || input.if_match.is_some()
                || input.if_none_match.is_some()
                || input.metadata.is_some()
                || input
                    .metadata_directive
                    .as_ref()
                    .is_some_and(|v| v.as_str() != "COPY")
                || input.request_payer.is_some()
                || input.tagging.is_some()
                || input.website_redirect_location.is_some()
                || input
                    .tagging_directive
                    .as_ref()
                    .is_some_and(|v| v.as_str() != "COPY")
                || req
                    .headers
                    .keys()
                    .any(|name| name.as_str().starts_with("x-amz-copy-source-"))
            {
                return Err(s3_error!(NotImplemented, "Unsupported copy option"));
            }
            let source = self.object_path(&source_bucket, &source_key)?;
            let destination = self.object_path(&input.bucket, &input.key)?;
            if source == destination {
                return Err(s3_error!(
                    InvalidRequest,
                    "Copy source and destination are identical"
                ));
            }
            self.run(&input.bucket, move |vault| {
                let info = selected(vault, &source, None)?;
                let version = vault
                    .copy_current_file_version(&source, &destination, info.version)
                    .map_err(|error| match error {
                        cipherfs::core::Error::ConflictError(_) => s3_error!(OperationAborted),
                        error => core_error(error),
                    })?;
                let tag = etag(version);
                Ok(S3Response::new(CopyObjectOutput {
                    copy_object_result: Some(CopyObjectResult {
                        e_tag: Some(tag),
                        last_modified: Some(timestamp_ns(info.mtime_ns)),
                        ..Default::default()
                    }),
                    copy_source_version_id: Some(info.version.to_string()),
                    version_id: Some(version.to_string()),
                    ..Default::default()
                }))
            })
            .await
        })
        .await
    }
    async fn get_object(
        &self,
        req: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let state = self.bucket(&req.input.bucket)?;
            let path = self.object_path(&req.input.bucket, &req.input.key)?;
            let requested_version = req.input.version_id;
            let path_copy = path.clone();
            let info = self
                .run(&req.input.bucket, move |v| {
                    selected(v, &path_copy, requested_version.as_deref())
                })
                .await?;
            preconditions(&info, &req.headers)?;
            let range = req
                .input
                .range
                .map(|r| r.check(info.size_bytes))
                .transpose()
                .map_err(|_| s3_error!(InvalidRange))?;
            if range.is_some() && info.size_bytes == 0 {
                return Err(s3_error!(InvalidRange));
            }
            let (offset, length) = range
                .as_ref()
                .map_or((0, info.size_bytes), |r| (r.start, r.end - r.start));
            let session = state
                .auth_session
                .lock()
                .await
                .clone()
                .ok_or_else(|| s3_error!(ServiceUnavailable))?;
            let active = ActiveUpload::admit(&state, SessionId(session))
                .await
                .map_err(app_error)?;
            let (permit, cancellation) = active.handoff_download();
            let signal = cancellation.signal();
            let (sender, receiver) = tokio::sync::mpsc::channel(4);
            let version = info.version;
            let local_handle = info.local_handle;
            let scope = state.clone();
            crate::serve::credentials::native_session(&scope, async move {
                crate::serve::credentials::spawn_session_worker(move || {
                    let _permit = permit;
                    let slot = state.vault.blocking_lock();
                    let Some(vault) = slot.as_ref() else {
                        return;
                    };
                    let vault = vault.clone();
                    drop(slot);
                    let writer = DownloadWriter {
                        sender: sender.clone(),
                        signal,
                    };
                    let result = if let Some(handle) = local_handle {
                        handle.read_range_to_writer(offset, length, writer)
                    } else {
                        vault.read_version_range_to_writer(&version, offset, length, writer)
                    };
                    if !matches!(result, Ok(n) if n == length) {
                        let _ =
                            sender.try_send(Err(io::Error::other("Authenticated S3 read failed")));
                    }
                });
            })
            .await
            .map_err(app_error)?;
            let stream = futures_util::stream::unfold(
                (receiver, cancellation),
                |(mut receiver, cancellation)| async move {
                    receiver
                        .recv()
                        .await
                        .map(|data| (data, (receiver, cancellation)))
                },
            );
            let body = s3s::Body::http_body_unsync(axum::body::Body::from_stream(stream));
            let expires = req
                .input
                .response_expires
                .map(|timestamp| {
                    let mut bytes = Vec::new();
                    timestamp
                        .format(TimestampFormat::HttpDate, &mut bytes)
                        .map_err(|_| s3_error!(InvalidArgument))?;
                    String::from_utf8(bytes).map_err(|_| s3_error!(InvalidArgument))
                })
                .transpose()?;
            Ok(S3Response::new(GetObjectOutput {
                body: Some(body.into()),
                content_length: Some(length as i64),
                content_range: range
                    .map(|r| format!("bytes {}-{}/{}", r.start, r.end - 1, info.size_bytes)),
                content_type: req.input.response_content_type.or(Some(info.content_type)),
                content_disposition: req.input.response_content_disposition,
                cache_control: req.input.response_cache_control,
                content_encoding: req.input.response_content_encoding,
                content_language: req.input.response_content_language,
                expires,
                e_tag: Some(info.tag),
                version_id: Some(info.version.to_string()),
                last_modified: Some(timestamp_ns(info.mtime_ns)),
                accept_ranges: Some("bytes".into()),
                ..Default::default()
            }))
        })
        .await
    }
    async fn head_object(
        &self,
        req: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let input = req.input;
            let path = self.object_path(&input.bucket, &input.key)?;
            let info = self
                .run(&input.bucket, move |v| {
                    selected(v, &path, input.version_id.as_deref())
                })
                .await?;
            preconditions(&info, &req.headers)?;
            Ok(S3Response::new(HeadObjectOutput {
                content_length: Some(info.size_bytes as i64),
                content_type: Some(info.content_type),
                e_tag: Some(info.tag),
                version_id: Some(info.version.to_string()),
                last_modified: Some(timestamp_ns(info.mtime_ns)),
                accept_ranges: Some("bytes".into()),
                ..Default::default()
            }))
        })
        .await
    }
    async fn delete_object(
        &self,
        req: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let input = req.input;
            key(&input.key)?;
            if input.version_id.is_some() {
                return Err(s3_error!(
                    NotImplemented,
                    "Retire versions through the vault retention API"
                ));
            }
            let path = self.object_path(&input.bucket, &input.key)?;
            let version = self
                .run(&input.bucket, move |v| match v.delete_file_version(&path) {
                    Ok(version) => Ok(version),
                    Err(cipherfs::core::Error::NotFound(_)) => Ok(None),
                    Err(error) => Err(core_error(error)),
                })
                .await?;
            Ok(S3Response::new(DeleteObjectOutput {
                delete_marker: Some(version.is_some()),
                version_id: version.map(|id| id.to_string()),
                ..Default::default()
            }))
        })
        .await
    }
    async fn list_objects_v2(
        &self,
        req: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let input = req.input;
            let bucket = input.bucket.clone();
            let root = self.prefix(&bucket)?;
            let result = self.run(&bucket, move |v| list(v, input, &root)).await?;
            Ok(S3Response::new(result))
        })
        .await
    }
    async fn list_objects(
        &self,
        req: S3Request<ListObjectsInput>,
    ) -> S3Result<S3Response<ListObjectsOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let i = req.input;
            let input = ListObjectsV2Input {
                bucket: i.bucket,
                prefix: i.prefix,
                delimiter: i.delimiter,
                max_keys: i.max_keys,
                start_after: i.marker.clone(),
                encoding_type: i.encoding_type,
                ..Default::default()
            };
            let bucket = input.bucket.clone();
            let root = self.prefix(&bucket)?;
            let o = self.run(&bucket, move |v| list(v, input, &root)).await?;
            Ok(S3Response::new(ListObjectsOutput {
                name: o.name,
                prefix: o.prefix,
                delimiter: o.delimiter,
                max_keys: o.max_keys,
                marker: i
                    .marker
                    .map(|value| encode_listing_key(value, o.encoding_type.is_some())),
                next_marker: o
                    .next_continuation_token
                    .map(|value| encode_listing_key(value, o.encoding_type.is_some())),
                is_truncated: o.is_truncated,
                contents: o.contents,
                common_prefixes: o.common_prefixes,
                encoding_type: o.encoding_type,
                ..Default::default()
            }))
        })
        .await
    }
    async fn list_object_versions(
        &self,
        req: S3Request<ListObjectVersionsInput>,
    ) -> S3Result<S3Response<ListObjectVersionsOutput>> {
        let audit = req
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = req
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = req.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            let i = req.input;
            if i.delimiter.is_some() || i.encoding_type.is_some() {
                return Err(s3_error!(NotImplemented));
            }
            let limit = limit(i.max_keys)?;
            let bucket = i.bucket.clone();
            let root = self.prefix(&bucket)?;
            let out = self
                .run(&bucket, move |v| {
                    let id = i
                        .version_id_marker
                        .as_deref()
                        .map(|id| {
                            id.parse::<VersionId>()
                                .map_err(|_| s3_error!(InvalidArgument))
                        })
                        .transpose()?;
                    let prefix = format!("{}{}", root, i.prefix.as_deref().unwrap_or(""));
                    let marker = i.key_marker.as_ref().map(|key| format!("{root}{key}"));
                    let page = v
                        .list_path_versions_page(
                            &prefix,
                            marker.as_deref(),
                            id.as_ref(),
                            limit.max(1),
                        )
                        .map_err(|error| match error {
                            cipherfs::core::Error::InvalidConfig(_)
                            | cipherfs::core::Error::VersionNotFound(_) => {
                                s3_error!(InvalidArgument)
                            }
                            error => core_error(error),
                        })?;
                    let mut versions = Vec::new();
                    let mut markers = Vec::new();
                    let mut last = None;
                    for row in page.entries.into_iter().take(limit) {
                        let relative = row
                            .path
                            .strip_prefix(&root)
                            .ok_or_else(|| s3_error!(InternalError))?
                            .to_owned();
                        last = Some((relative.clone(), row.version.to_string()));
                        let latest = v.current_path_version(&row.path).ok() == Some(row.version);
                        let modified: Timestamp = (std::time::UNIX_EPOCH
                            + std::time::Duration::from_millis(row.time_ms))
                        .into();
                        if row.is_tombstone {
                            markers.push(DeleteMarkerEntry {
                                key: Some(relative.clone()),
                                version_id: Some(row.version.to_string()),
                                is_latest: Some(latest),
                                last_modified: Some(modified),
                                ..Default::default()
                            });
                        } else {
                            versions.push(ObjectVersion {
                                key: Some(relative.clone()),
                                version_id: Some(row.version.to_string()),
                                e_tag: Some(etag(row.version)),
                                size: Some(row.size_bytes as i64),
                                is_latest: Some(latest),
                                last_modified: Some(modified),
                                ..Default::default()
                            });
                        }
                    }
                    let truncated = page.has_more && limit > 0;
                    Ok(ListObjectVersionsOutput {
                        name: Some(i.bucket),
                        prefix: i.prefix,
                        key_marker: i.key_marker,
                        version_id_marker: i.version_id_marker,
                        max_keys: Some(limit as i32),
                        is_truncated: Some(truncated),
                        next_key_marker: if truncated {
                            last.as_ref().map(|p| p.0.clone())
                        } else {
                            None
                        },
                        next_version_id_marker: if truncated { last.map(|p| p.1) } else { None },
                        versions: Some(versions),
                        delete_markers: Some(markers),
                        ..Default::default()
                    })
                })
                .await?;
            Ok(S3Response::new(out))
        })
        .await
    }
    async fn create_multipart_upload(
        &self,
        r: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        let audit = r
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = r
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = r.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.create_multipart(r).await
        })
        .await
    }
    async fn upload_part(
        &self,
        r: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        let audit = r
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = r
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = r.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.receive_part(r).await
        })
        .await
    }
    async fn complete_multipart_upload(
        &self,
        r: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        let audit = r
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = r
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = r.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.complete_multipart(r).await
        })
        .await
    }
    async fn abort_multipart_upload(
        &self,
        r: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let audit = r
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = r
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = r.extensions.get::<S3AuditInput>().cloned();
        audited_context(audit, parent, input_audit, async move {
            self.abort_multipart(r).await
        })
        .await
    }
    async fn list_parts(
        &self,
        r: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        let audit = r
            .extensions
            .get::<cipherfs::core::audit::AuditContext>()
            .cloned()
            .unwrap_or_else(|| {
                cipherfs::core::audit::AuditContext::unknown(
                    cipherfs::core::audit::AuditEntryPoint::S3,
                )
            });
        let parent = r
            .extensions
            .get::<cipherfs::core::audit::CapturedAuditContext>()
            .cloned();
        let input_audit = r.extensions.get::<S3AuditInput>().cloned();
        audited_context(
            audit,
            parent,
            input_audit,
            async move { self.parts(r).await },
        )
        .await
    }
}
fn limit(value: Option<i32>) -> S3Result<usize> {
    match value.unwrap_or(1000) {
        0..=1000 => Ok(value.unwrap_or(1000) as usize),
        _ => Err(s3_error!(InvalidArgument)),
    }
}
fn encode_listing_key(value: String, encoded: bool) -> String {
    if !encoded {
        return value;
    }
    const KEY_BYTES: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    percent_encoding::utf8_percent_encode(&value, KEY_BYTES).to_string()
}

pub(super) fn list(
    vault: &Vault,
    i: ListObjectsV2Input,
    root: &str,
) -> S3Result<ListObjectsV2Output> {
    let encoded = match i.encoding_type.as_ref().map(EncodingType::as_str) {
        None => false,
        Some(EncodingType::URL) => true,
        Some(_) => return Err(s3_error!(InvalidArgument)),
    };
    let max = limit(i.max_keys)?;
    let prefix = format!("{root}{}", i.prefix.as_deref().unwrap_or(""));
    let after = i
        .continuation_token
        .as_deref()
        .or(i.start_after.as_deref())
        .unwrap_or("");
    let mut rows = BTreeMap::new();
    let mut cursor = None;
    let page_limit = if i.delimiter.as_deref().is_none_or(str::is_empty) {
        (max + 1).min(1024)
    } else {
        1024
    };
    if max > 0 {
        loop {
            let page = match cursor.as_ref() {
                Some(cursor) => vault.list_file_entries_page(&prefix, page_limit, Some(cursor)),
                None => vault.list_file_entries_page_after(
                    &prefix,
                    page_limit,
                    &format!("{root}{after}"),
                ),
            }
            .map_err(core_error)?;
            for entry in page.entries {
                if !entry.path.starts_with(&prefix) {
                    continue;
                }
                let common = i
                    .delimiter
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|d| {
                        entry.path[prefix.len()..]
                            .find(d)
                            .map(|n| entry.path[..prefix.len() + n + d.len()].to_owned())
                    });
                let path = common.clone().unwrap_or(entry.path);
                let path = path
                    .strip_prefix(root)
                    .ok_or_else(|| s3_error!(InternalError))?
                    .to_owned();
                if path.as_str() <= after {
                    continue;
                }
                if rows.len() <= max {
                    rows.insert(path, common);
                }
            }
            cursor = page.continuation;
            if rows.len() > max || cursor.is_none() {
                break;
            }
        }
    }
    let truncated = rows.len() > max;
    if truncated {
        rows.pop_last();
    }
    let next = if truncated {
        rows.last_key_value().map(|(k, _)| k.clone())
    } else {
        None
    };
    let mut contents = Vec::new();
    let mut prefixes = Vec::new();
    for (path, common) in rows {
        if common.is_some() {
            prefixes.push(CommonPrefix {
                prefix: Some(encode_listing_key(path, encoded)),
            });
        } else {
            let full_path = format!("{root}{path}");
            let info = vault.head(&full_path).map_err(core_error)?;
            contents.push(Object {
                key: Some(encode_listing_key(path, encoded)),
                size: Some(info.size as i64),
                e_tag: Some(etag(info.version)),
                last_modified: Some(timestamp_ns(info.mtime_ns)),
                ..Default::default()
            });
        }
    }
    Ok(ListObjectsV2Output {
        name: Some(i.bucket),
        prefix: i.prefix.map(|value| encode_listing_key(value, encoded)),
        delimiter: i.delimiter.map(|value| encode_listing_key(value, encoded)),
        max_keys: Some(max as i32),
        key_count: Some((contents.len() + prefixes.len()) as i32),
        is_truncated: Some(truncated),
        next_continuation_token: next,
        continuation_token: i.continuation_token,
        start_after: i
            .start_after
            .map(|value| encode_listing_key(value, encoded)),
        contents: Some(contents),
        common_prefixes: Some(prefixes),
        encoding_type: i.encoding_type,
        ..Default::default()
    })
}
impl Gateway {
    pub(super) async fn publish(
        &self,
        bucket: &str,
        path: String,
        parts: Vec<Arc<spool::Spool>>,
        content_type: Option<String>,
    ) -> S3Result<Published> {
        let path = self.object_path(bucket, &path)?;
        let state = self.bucket(bucket)?;
        let scope = state.clone();
        let expected_session = crate::serve::credentials::request_session();
        crate::serve::credentials::native_session(&scope, async move {
            crate::serve::credentials::spawn_session_worker(move || {
                let session = crate::serve::credentials::request_session()
                    .ok_or_else(|| s3_error!(ServiceUnavailable))?;
                if expected_session.as_ref().is_some_and(|s| s.0 != session.0) {
                    return Err(s3_error!(ServiceUnavailable));
                }
                let signal = crate::serve::credentials::request_signal()
                    .ok_or_else(|| s3_error!(ServiceUnavailable))?;
                let v = state
                    .vault
                    .blocking_lock()
                    .as_ref()
                    .cloned()
                    .ok_or_else(|| s3_error!(ServiceUnavailable))?;
                let content_type = crate::serve::api::files::declared_type(content_type.as_deref())
                    .map_err(|_| s3_error!(InvalidArgument))?;
                let size_hint_bytes = parts.iter().try_fold(0u64, |total, part| {
                    total
                        .checked_add(part.size_bytes)
                        .ok_or_else(|| s3_error!(EntityTooLarge))
                })?;
                let mut reader = CancelReader {
                    inner: spool::PartsReader::new(parts),
                    signal: signal.clone(),
                };
                let staged = v
                    .prepare_write_with(&path, content_type, cipherfs::core::Publish::Rules)
                    .map_err(core_error)?
                    .with_staging_deadline(Instant::now() + STAGING_WAIT)
                    .read_from_sized_reader(&mut reader, size_hint_bytes)
                    .map_err(core_error)?;
                let slot = state.vault.blocking_lock();
                let current = state.auth_session.blocking_lock();
                if *signal.borrow() || current.as_deref() != Some(session.0.as_str()) {
                    return Err(s3_error!(ServiceUnavailable));
                }
                let version = slot
                    .as_ref()
                    .ok_or_else(|| s3_error!(ServiceUnavailable))?
                    .commit_write_version(staged)
                    .map_err(core_error)?;
                Ok(Published {
                    version,
                    tag: etag(version),
                })
            })
            .await
            .map_err(|_| s3_error!(InternalError))?
        })
        .await
        .map_err(app_error)?
    }
}
struct CancelReader<R> {
    inner: R,
    signal: tokio::sync::watch::Receiver<bool>,
}
impl<R: io::Read> io::Read for CancelReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if *self.signal.borrow() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.inner.read(bytes)
    }
}

pub(super) struct Published {
    pub(super) version: VersionId,
    pub(super) tag: ETag,
}
