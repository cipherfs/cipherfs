use super::*;
use s3s::{S3Request, S3Response, dto::*};
use std::time::{Duration, Instant, SystemTime};
pub(super) struct Upload {
    application: String,
    bucket: String,
    key: String,
    session: String,
    content_type: Option<String>,
    parts: BTreeMap<i32, Arc<spool::Spool>>,
    created: Instant,
    initiated: SystemTime,
    finished: bool,
    done: tokio::sync::watch::Sender<bool>,
}
impl Upload {
    fn check(&self, app: &str, bucket: &str, path: &str, session: &str) -> S3Result<()> {
        if self.finished
            || self.created.elapsed() > Duration::from_secs(86400)
            || self.application != app
            || self.bucket != bucket
            || self.key != path
            || self.session != session
        {
            return Err(s3_error!(NoSuchUpload));
        }
        Ok(())
    }
}
fn identity<T>(r: &S3Request<T>) -> S3Result<String> {
    r.credentials
        .as_ref()
        .map(|c| c.access_key.clone())
        .ok_or_else(|| s3_error!(AccessDenied))
}
impl Gateway {
    async fn upload(&self, id: &str) -> S3Result<Arc<tokio::sync::Mutex<Upload>>> {
        self.uploads
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| s3_error!(NoSuchUpload))
    }
    async fn session(&self, bucket: &str) -> S3Result<String> {
        self.bucket(bucket)?
            .auth_session
            .lock()
            .await
            .clone()
            .ok_or_else(|| s3_error!(ServiceUnavailable))
    }
    pub(in crate::serve) async fn reap_uploads(&self) {
        let mut uploads = self.uploads.lock().await;
        uploads.retain(|_, upload| {
            upload.try_lock().map_or(true, |u| {
                !u.finished && u.created.elapsed() < Duration::from_secs(86400)
            })
        });
    }
    pub(super) async fn create_multipart(
        &self,
        req: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        let app = identity(&req)?;
        super::write_options(&req.headers)?;
        let i = req.input;
        key(&i.key)?;
        if i.metadata.as_ref().is_some_and(|m| !m.is_empty())
            || i.acl.is_some()
            || i.tagging.is_some()
            || i.server_side_encryption.is_some()
            || i.sse_customer_key.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let session = self.session(&i.bucket).await?;
        let state = self.bucket(&i.bucket)?;
        let active = crate::serve::auth::uploads::ActiveUpload::admit(
            &state,
            crate::serve::auth::uploads::SessionId(session.clone()),
        )
        .await
        .map_err(app_error)?;
        self.run(&i.bucket, |_| Ok(())).await?;
        let (done, mut completed) = tokio::sync::watch::channel(false);
        let id = uuid::Uuid::new_v4().to_string();
        self.reap_uploads().await;
        let mut uploads = self.uploads.lock().await;
        if uploads.len() >= self.max_uploads_count {
            return Err(s3_error!(SlowDown));
        }
        uploads.insert(
            id.clone(),
            Arc::new(tokio::sync::Mutex::new(Upload {
                application: app,
                bucket: i.bucket.clone(),
                key: i.key.clone(),
                session,
                content_type: i.content_type,
                parts: Default::default(),
                created: Instant::now(),
                initiated: SystemTime::now(),
                finished: false,
                done,
            })),
        );
        drop(uploads);
        let uploads = Arc::downgrade(&self.uploads);
        let upload_id = id.clone();
        let mut revoked = active.signal();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = crate::serve::auth::uploads::cancelled(&mut revoked) => {},
                _ = completed.changed() => return,
            }
            if let Some(uploads) = uploads.upgrade() {
                let removed = uploads.lock().await.remove(&upload_id);
                if let Some(upload) = removed {
                    let mut upload = upload.lock().await;
                    upload.finished = true;
                    upload.parts.clear();
                }
            }
            drop(active);
        });
        Ok(S3Response::new(CreateMultipartUploadOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            upload_id: Some(id),
            ..Default::default()
        }))
    }
    pub(super) async fn receive_part(
        &self,
        req: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        let app = identity(&req)?;
        let i = req.input;
        if !(1..=10000).contains(&i.part_number) {
            return Err(s3_error!(InvalidArgument));
        }
        let session = self.session(&i.bucket).await?;
        let upload = self.upload(&i.upload_id).await?;
        upload
            .lock()
            .await
            .check(&app, &i.bucket, &i.key, &session)?;
        let state = self.bucket(&i.bucket)?;
        let part = crate::serve::credentials::native_session(
            &state,
            spool::Spool::receive(
                i.body
                    .unwrap_or_else(|| StreamingBlob::from(axum::body::Bytes::new())),
                i.content_length,
                self.budget.clone(),
            ),
        )
        .await
        .map_err(app_error)??;
        part.verify(&req.headers, req.trailing_headers.as_ref())?;
        let tag = ETag::Strong(part.md5.clone());
        let mut upload = upload.lock().await;
        upload.check(&app, &i.bucket, &i.key, &self.session(&i.bucket).await?)?;
        upload.parts.insert(i.part_number, Arc::new(part));
        Ok(S3Response::new(UploadPartOutput {
            e_tag: Some(tag),
            ..Default::default()
        }))
    }
    pub(super) async fn complete_multipart(
        &self,
        req: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        let app = identity(&req)?;
        let i = req.input;
        if i.if_match.is_some() || i.if_none_match.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let session = self.session(&i.bucket).await?;
        let upload = self.upload(&i.upload_id).await?;
        let mut upload = upload.lock().await;
        upload.check(&app, &i.bucket, &i.key, &session)?;
        let selected = i
            .multipart_upload
            .and_then(|m| m.parts)
            .filter(|p| !p.is_empty() && p.len() <= 10000)
            .ok_or_else(|| s3_error!(InvalidPart))?;
        let mut parts = Vec::new();
        let mut previous = 0;
        for (index, requested) in selected.iter().enumerate() {
            let n = requested
                .part_number
                .ok_or_else(|| s3_error!(InvalidPart))?;
            if n <= previous {
                return Err(s3_error!(InvalidPartOrder));
            }
            previous = n;
            let part = upload.parts.get(&n).ok_or_else(|| s3_error!(InvalidPart))?;
            if requested.e_tag.as_ref().and_then(ETag::as_strong) != Some(part.md5.as_str()) {
                return Err(s3_error!(InvalidPart));
            }
            if index + 1 != selected.len() && part.size_bytes < 5 * 1024 * 1024 {
                return Err(s3_error!(EntityTooSmall));
            }
            parts.push(part.clone());
        }
        let version = self
            .publish(&i.bucket, i.key.clone(), parts, upload.content_type.clone())
            .await?;
        upload.finished = true;
        upload.done.send_replace(true);
        upload.parts.clear();
        drop(upload);
        self.uploads.lock().await.remove(&i.upload_id);
        Ok(S3Response::new(CompleteMultipartUploadOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            e_tag: Some(version.tag),
            version_id: Some(version.version.to_string()),
            ..Default::default()
        }))
    }
    pub(super) async fn abort_multipart(
        &self,
        req: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let app = identity(&req)?;
        let i = req.input;
        let session = self.session(&i.bucket).await?;
        let upload = self.upload(&i.upload_id).await?;
        let mut upload = upload.lock().await;
        upload.check(&app, &i.bucket, &i.key, &session)?;
        upload.finished = true;
        upload.done.send_replace(true);
        upload.parts.clear();
        drop(upload);
        self.uploads.lock().await.remove(&i.upload_id);
        Ok(S3Response::new(AbortMultipartUploadOutput::default()))
    }
    pub(super) async fn parts(
        &self,
        req: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        let app = identity(&req)?;
        let i = req.input;
        let session = self.session(&i.bucket).await?;
        let upload = self.upload(&i.upload_id).await?;
        let upload = upload.lock().await;
        upload.check(&app, &i.bucket, &i.key, &session)?;
        let max = i.max_parts.unwrap_or(1000);
        let after = i.part_number_marker.unwrap_or(0);
        if !(0..=1000).contains(&max) || after < 0 {
            return Err(s3_error!(InvalidArgument));
        }
        let mut parts: Vec<_> = upload
            .parts
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .take(max as usize + 1)
            .map(|(n, p)| Part {
                part_number: Some(*n),
                size: Some(p.size_bytes as i64),
                e_tag: Some(ETag::Strong(p.md5.clone())),
                last_modified: Some(upload.initiated.into()),
                ..Default::default()
            })
            .collect();
        let truncated = parts.len() > max as usize;
        if truncated {
            parts.pop();
        }
        let next = if truncated {
            parts.last().and_then(|p| p.part_number)
        } else {
            None
        };
        Ok(S3Response::new(ListPartsOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            upload_id: Some(i.upload_id),
            parts: Some(parts),
            max_parts: Some(max),
            part_number_marker: i.part_number_marker,
            next_part_number_marker: next,
            is_truncated: Some(truncated),
            ..Default::default()
        }))
    }
}
