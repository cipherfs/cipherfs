//! Request attempts retain Core business facts and transport delivery observations.
use crate::serve::{AppError, AppState};
use axum::{
    body::{Body, Bytes},
    extract::{MatchedPath, Request},
    http::{Method, StatusCode},
    response::Response,
};
use cipherfs::core::audit::{
    AuditAttempt, AuditCompletion, AuditCountAccuracy, AuditDeliveryState, AuditErrorCode,
    AuditOperation, AuditResult,
};
use http_body::{Body as HttpBody, Frame, SizeHint};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

pub(in crate::serve) struct RequestAudit {
    attempt: AuditAttempt,
    input: Option<Arc<AtomicU64>>,
    output: bool,
}
async fn admit(
    state: &AppState,
    operation: AuditOperation,
) -> Result<Option<AuditAttempt>, AppError> {
    if let Ok(slot) = state.vault.try_lock() {
        let Some(vault) = slot.as_ref() else {
            return Ok(None);
        };
        state.local_api.observe_audit_owner(vault);
    }
    let observer = match state.local_api.audit_frontend() {
        Some(observer) => observer,
        _ => {
            let slot = state.vault.lock().await;
            let Some(vault) = slot.as_ref() else {
                return Ok(None);
            };
            vault.audit_frontend_observer()
        }
    };
    // Audit admission has its own worker/database. Waiting on the outer slot
    // here would prevent an owned sync job from declaring activity and would
    // block status/conflict responses behind that job's business lock.
    crate::serve::credentials::spawn_session_worker(move || observer.begin(operation))
        .await
        .map_err(|_| AppError::Internal("Audit admission worker failed".into()))?
        .map_err(AppError::from)
}
pub(in crate::serve) fn operation(request: &Request) -> (AuditOperation, bool, bool) {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("");
    let route = route.strip_prefix("/api/v1").unwrap_or(route);
    let content = matches!(
        route,
        "/files/file"
            | "/files/{path}/versions/{id}"
            | "/local/head"
            | "/local/read"
            | "/server/file"
    );
    let read = content && request.method() == Method::GET;
    let input = content && matches!(*request.method(), Method::PUT | Method::POST);
    let operation = if read {
        AuditOperation::Read
    } else if input || route == "/files/upload" {
        AuditOperation::Write
    } else if route.starts_with("/audit/") {
        if route == "/audit/query" || route == "/audit/status" {
            AuditOperation::AuditQuery
        } else {
            AuditOperation::AuditControl
        }
    } else if route == "/files/copy" {
        AuditOperation::Copy
    } else if route == "/files/move" {
        AuditOperation::Move
    } else if request.method() == Method::DELETE {
        AuditOperation::Delete
    } else if matches!(
        route,
        "/files" | "/versions" | "/conflicts" | "/trash" | "/devices"
    ) && request.method() == Method::GET
    {
        AuditOperation::List
    } else if request.method() == Method::GET {
        AuditOperation::Lookup
    } else {
        AuditOperation::Policy
    };
    (operation, input, read)
}
pub(in crate::serve) async fn begin(
    state: &AppState,
    request: &mut Request,
) -> Result<Option<RequestAudit>, AppError> {
    let (operation, input, output) = operation(request);
    let Some(attempt) = admit(state, operation).await? else {
        // The data handler preserves its existing missing-owner authorization
        // response before consuming a body; there is no live signing authority.
        return Ok(None);
    };
    if !attempt.is_enabled() {
        return Ok(None);
    }
    let input = input.then(|| Arc::new(AtomicU64::new(0)));
    if let Some(total) = &input {
        let body = std::mem::replace(request.body_mut(), Body::empty());
        *request.body_mut() = Body::new(InputBody {
            inner: body,
            total: total.clone(),
        });
    }
    Ok(Some(RequestAudit {
        attempt,
        input,
        output,
    }))
}
#[cfg(feature = "s3-gateway")]
pub(in crate::serve) async fn begin_operation(
    state: &AppState,
    operation: AuditOperation,
    input: bool,
    output: bool,
) -> Result<Option<RequestAudit>, AppError> {
    let Some(attempt) = admit(state, operation).await? else {
        return Ok(None);
    };
    if !attempt.is_enabled() {
        return Ok(None);
    }
    Ok(Some(RequestAudit {
        attempt,
        input: input.then(|| Arc::new(AtomicU64::new(0))),
        output,
    }))
}
impl RequestAudit {
    #[cfg(feature = "s3-gateway")]
    pub(in crate::serve) fn input_counter(&self) -> Option<Arc<AtomicU64>> {
        self.input.clone()
    }
    pub(in crate::serve) fn context(&self) -> cipherfs::core::audit::CapturedAuditContext {
        self.attempt.context()
    }
    fn completion(&self, status: StatusCode) -> AuditCompletion {
        AuditCompletion {
            result: if status.as_u16() < 400 {
                AuditResult::Succeeded
            } else if matches!(status.as_u16(), 401 | 403) {
                AuditResult::Denied
            } else {
                AuditResult::Failed
            },
            error_code: match status.as_u16() {
                0..=399 => None,
                401 | 403 => Some(AuditErrorCode::Unauthorized),
                404 => Some(AuditErrorCode::NotFound),
                409 => Some(AuditErrorCode::Conflict),
                400..=499 => Some(AuditErrorCode::InvalidInput),
                _ => Some(AuditErrorCode::Unavailable),
            },
            delivery_state: AuditDeliveryState::Completed,
            input_bytes: self.input.as_ref().map(|n| n.load(Ordering::Acquire)),
            output_bytes: self.output.then_some(0),
            result_count: None,
            count_accuracy: if self.input.is_some() || self.output {
                AuditCountAccuracy::ExactAtBoundary
            } else {
                AuditCountAccuracy::Unknown
            },
        }
    }
    pub(in crate::serve) async fn response(self, response: Response) -> Result<Response, AppError> {
        let completion = self.completion(response.status());
        let count_output = self.output && response.status().is_success();
        let (parts, body) = response.into_parts();
        let delivery = crate::serve::credentials::spawn_session_worker(move || {
            self.attempt.begin_delivery(completion)
        })
        .await
        .map_err(|_| AppError::Internal("Audit header completion worker failed".into()))??;
        Ok(Response::from_parts(
            parts,
            Body::new(AuditBody {
                inner: body,
                delivery: Some(delivery),
                input: self.input,
                completion,
                count_output,
                pending: None,
                terminal_error: false,
                done: false,
            }),
        ))
    }
    pub(in crate::serve) async fn cancelled(self) -> Result<(), AppError> {
        let mut completion = self.completion(StatusCode::UNAUTHORIZED);
        completion.result = AuditResult::Cancelled;
        completion.error_code = Some(AuditErrorCode::Cancelled);
        completion.delivery_state = AuditDeliveryState::Unknown;
        crate::serve::credentials::spawn_session_worker(move || self.attempt.finish(completion))
            .await
            .map_err(|_| AppError::Internal("Audit completion worker failed".into()))??;
        Ok(())
    }
}
struct InputBody {
    inner: Body,
    total: Arc<AtomicU64>,
}
impl HttpBody for InputBody {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &result {
            if let Some(bytes) = frame.data_ref() {
                let _ = self
                    .total
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_add(bytes.len() as u64))
                    });
            }
        }
        result
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}
struct AuditBody {
    inner: Body,
    delivery: Option<cipherfs::core::audit::AuditDelivery>,
    input: Option<Arc<AtomicU64>>,
    completion: AuditCompletion,
    count_output: bool,
    pending: Option<tokio::task::JoinHandle<cipherfs::core::Result<()>>>,
    terminal_error: bool,
    done: bool,
}
impl AuditBody {
    fn counts(&mut self) {
        self.completion.input_bytes = self.input.as_ref().map(|n| n.load(Ordering::Acquire));
    }
    fn finish(&mut self) {
        self.counts();
        if let Some(delivery) = self.delivery.take() {
            let completion = self.completion;
            self.pending = Some(tokio::task::spawn_blocking(move || {
                delivery.finish(completion)
            }));
        }
    }
}
impl HttpBody for AuditBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Some(worker) = self.pending.as_mut() {
            let result = match Pin::new(worker).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            };
            self.pending = None;
            self.done = true;
            return if matches!(result, Ok(Ok(()))) && !self.terminal_error {
                Poll::Ready(None)
            } else {
                Poll::Ready(Some(Err(io::Error::other(
                    "Audited response completion failed",
                ))))
            };
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if self.count_output {
                    if let Some(bytes) = frame.data_ref() {
                        self.completion.output_bytes = Some(
                            self.completion
                                .output_bytes
                                .unwrap_or(0)
                                .saturating_add(bytes.len() as u64),
                        );
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(end) => {
                if end.is_some() {
                    self.terminal_error = true;
                    self.completion.result = AuditResult::Failed;
                    self.completion.error_code = Some(AuditErrorCode::Unavailable);
                    self.completion.delivery_state = AuditDeliveryState::Failed;
                }
                self.finish();
                self.poll_frame(cx)
            }
        }
    }
    fn size_hint(&self) -> SizeHint {
        if self.done || self.pending.is_some() {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
    fn is_end_stream(&self) -> bool {
        self.done
    }
}
impl Drop for AuditBody {
    fn drop(&mut self) {
        self.counts();
        if let Some(mut delivery) = self.delivery.take() {
            delivery.observe(self.completion);
            drop(delivery);
        }
    }
}
