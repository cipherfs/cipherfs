//! Bounded metadata pages for authenticated clients of the vault owner.
//!
//! Selection and eligibility belong to Core. Continuations add an authenticated
//! owner/session/operation binding and never hold a database or content handle.

use crate::serve::{AppError, AppState, auth::uploads::SessionId, local_api::AuthenticatedLocal};
use axum::{Extension, Json, Router, extract::State, routing::post};
use cipherfs::core::{
    ConflictContinuation, EntryContinuation, EntryInfo, HistoryContinuation, MAX_PAGE_ENTRIES,
    OnlyLocalContinuation, RetirementContinuation, RetirementState, TrashContinuation, Vault,
};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::{SystemTime, UNIX_EPOCH};

const PURPOSE: &str = "cipherfs local metadata page v1";
const MAX_CONTINUATION_SIZE_BYTES: usize = 128 * 1024;
const CONTINUATION_LIFETIME_S: u64 = 24 * 60 * 60;

/// A closed metadata query. The client echoes an opaque continuation unchanged.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalPageRequest {
    /// Direct children of a directory.
    Directory {
        directory: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// One recursive subtree, in global path/kind order.
    Entries {
        path: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// Shown files matching the literal object-key prefix.
    Files {
        prefix: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// Shared file versions, newest first.
    History {
        path: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// Collapsed deleted-file groups with complete aggregated counts.
    Trash {
        prefix: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// Retirement summaries, with complete target counts and deadlines.
    Retirements {
        limit: usize,
        continuation: Option<String>,
    },
    /// Complete conflict groups, including all deleted/losing heads.
    Conflicts {
        prefix: String,
        limit: usize,
        continuation: Option<String>,
    },
    /// Content versions that no other device or store holds.
    OnlyLocal {
        limit: usize,
        continuation: Option<String>,
    },
}

impl LocalPageRequest {
    fn limit(&self) -> usize {
        match self {
            Self::Directory { limit, .. }
            | Self::Entries { limit, .. }
            | Self::Files { limit, .. }
            | Self::History { limit, .. }
            | Self::Trash { limit, .. }
            | Self::Retirements { limit, .. }
            | Self::Conflicts { limit, .. }
            | Self::OnlyLocal { limit, .. } => *limit,
        }
    }
}

/// Retirement metadata required by the CLI, without repeating an unbounded
/// target list in every list response. Detailed proposals remain in Core.
#[derive(Serialize)]
pub struct LocalRetirementSummary {
    /// Canonical retirement identity.
    pub id: String,
    /// Complete proposed version count.
    pub target_count: usize,
    /// Complete permanently rejected version count.
    pub rejected_target_count: usize,
    /// Publishing device identity.
    pub origin_device: String,
    /// Explicit request, automatic policy, or an unknown open reason.
    pub reason: String,
    /// Pending, cancelled or effective.
    pub state: &'static str,
    /// Grace start, Unix epoch milliseconds.
    pub pending_since_epoch_ms: u64,
    /// Grace end, Unix epoch milliseconds.
    pub effect_epoch_ms: u64,
    /// Earliest local content drop, Unix epoch milliseconds.
    pub local_drop_epoch_ms: u64,
    /// Earliest remote collection, Unix epoch milliseconds.
    pub store_gc_epoch_ms: u64,
}

/// One bounded current-view response; only the next opaque cursor is retained.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LocalPageReply {
    /// Direct directory entries.
    Directory {
        entries: Vec<EntryInfo>,
        continuation: Option<String>,
    },
    /// Recursive subtree entries.
    Entries {
        entries: Vec<EntryInfo>,
        continuation: Option<String>,
    },
    /// File entries carrying size_bytes.
    Files {
        entries: Vec<EntryInfo>,
        continuation: Option<String>,
    },
    /// Existing Web history DTOs.
    History {
        entries: Vec<super::types::VersionInfo>,
        continuation: Option<String>,
    },
    /// Existing local trash DTOs.
    Trash {
        entries: Vec<super::local_commands::LocalTrashEntry>,
        continuation: Option<String>,
    },
    /// Complete retirement metadata summaries.
    Retirements {
        entries: Vec<LocalRetirementSummary>,
        continuation: Option<String>,
    },
    /// Existing Web conflict DTOs, preserving all heads.
    Conflicts {
        entries: Vec<super::types::ConflictInfo>,
        continuation: Option<String>,
    },
    /// Existing local-holder DTOs and the exact current eligible count.
    OnlyLocal {
        safe: bool,
        total_count: u64,
        entries: Vec<super::types::OnlyLocalVersion>,
        continuation: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PageKind {
    Directory,
    Entries,
    Files,
    History,
    Trash,
    Retirements,
    Conflicts,
    OnlyLocal,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims<T> {
    exp: usize,
    purpose: String,
    owner_lease_id: String,
    session_id: String,
    kind: PageKind,
    limit: usize,
    core: T,
}

struct PageContext<'a> {
    key: &'a str,
    owner_lease_id: String,
    session_id: &'a str,
    kind: PageKind,
    limit: usize,
}

impl PageContext<'_> {
    fn decode<T: DeserializeOwned>(
        &self,
        continuation: Option<String>,
    ) -> Result<Option<T>, AppError> {
        let Some(token) = continuation else {
            return Ok(None);
        };
        if token.len() > MAX_CONTINUATION_SIZE_BYTES {
            return Err(invalid_continuation());
        }
        let mut validation = Validation::default();
        validation.leeway = 0;
        let key =
            DecodingKey::from_secret(self.key.as_bytes()).map_err(|_| invalid_continuation())?;
        let claims = decode::<Claims<T>>(&token, &key, &validation)
            .map_err(|_| invalid_continuation())?
            .claims;
        if claims.purpose != PURPOSE
            || claims.owner_lease_id != self.owner_lease_id
            || claims.session_id != self.session_id
            || claims.kind != self.kind
            || claims.limit != self.limit
        {
            return Err(invalid_continuation());
        }
        Ok(Some(claims.core))
    }

    fn encode<T: Serialize>(&self, core: Option<T>) -> Result<Option<String>, AppError> {
        let Some(core) = core else { return Ok(None) };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AppError::Internal("Cannot determine continuation expiry".into()))?
            .as_secs();
        let exp = now
            .checked_add(CONTINUATION_LIFETIME_S)
            .and_then(|time| usize::try_from(time).ok())
            .ok_or_else(|| AppError::Internal("Cannot determine continuation expiry".into()))?;
        let encode_error = |_| AppError::Internal("Cannot encode metadata continuation".into());
        let key = EncodingKey::from_secret(self.key.as_bytes()).map_err(encode_error)?;
        let token = encode(
            &Header::default(),
            &Claims {
                exp,
                purpose: PURPOSE.to_owned(),
                owner_lease_id: self.owner_lease_id.clone(),
                session_id: self.session_id.to_owned(),
                kind: self.kind,
                limit: self.limit,
                core,
            },
            &key,
        )
        .map_err(encode_error)?;
        if token.len() > MAX_CONTINUATION_SIZE_BYTES {
            return Err(AppError::Internal(
                "Metadata continuation exceeds its size limit".into(),
            ));
        }
        Ok(Some(token))
    }
}

fn invalid_continuation() -> AppError {
    AppError::BadRequest("Invalid metadata continuation or scope".into())
}

/// Register inside the ordinary session-protected API group.
pub(in crate::serve) fn register_routes(router: Router<AppState>) -> Router<AppState> {
    router.route("/local/page", post(page))
}

async fn page(
    State(state): State<AppState>,
    local: Option<Extension<AuthenticatedLocal>>,
    session: Option<Extension<SessionId>>,
    Json(request): Json<LocalPageRequest>,
) -> Result<Json<LocalPageReply>, AppError> {
    if local.is_none() {
        return Err(AppError::Forbidden(
            "Use the authenticated local owner transport".into(),
        ));
    }
    let Extension(session) =
        session.ok_or_else(|| AppError::Unauthorized("Local session required".into()))?;
    if state.auth_session.lock().await.as_deref() != Some(session.0.as_str()) {
        return Err(AppError::Unauthorized("Session expired or revoked".into()));
    }
    if !(1..=MAX_PAGE_ENTRIES).contains(&request.limit()) {
        return Err(AppError::BadRequest("Invalid metadata page limit".into()));
    }
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        if state.auth_session.blocking_lock().as_deref() != Some(session.0.as_str()) {
            return Err(AppError::Unauthorized("Session expired or revoked".into()));
        }
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        execute(vault, request, state.jwt_secret.expose_secret(), &session.0).map(Json)
    })
    .await
    .map_err(|_| AppError::Internal("Local page worker failed".into()))?
}

fn execute(
    vault: &Vault,
    request: LocalPageRequest,
    key: &str,
    session_id: &str,
) -> Result<LocalPageReply, AppError> {
    let owner_lease_id = vault.owner_info()?.lease_id;
    let limit = request.limit();
    let context = |kind| PageContext {
        key,
        owner_lease_id: owner_lease_id.clone(),
        session_id,
        kind,
        limit,
    };
    match request {
        LocalPageRequest::Directory {
            directory,
            continuation,
            ..
        } => {
            let context = context(PageKind::Directory);
            let cursor: Option<EntryContinuation> = context.decode(continuation)?;
            let page = vault.list_page(&directory, limit, cursor.as_ref())?;
            Ok(LocalPageReply::Directory {
                entries: page.entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::Entries {
            path, continuation, ..
        } => {
            let context = context(PageKind::Entries);
            let cursor: Option<EntryContinuation> = context.decode(continuation)?;
            let page = vault.list_entries_in_subtree_page(&path, limit, cursor.as_ref())?;
            Ok(LocalPageReply::Entries {
                entries: page.entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::Files {
            prefix,
            continuation,
            ..
        } => {
            let context = context(PageKind::Files);
            let cursor: Option<EntryContinuation> = context.decode(continuation)?;
            let page = vault.list_file_entries_page(&prefix, limit, cursor.as_ref())?;
            Ok(LocalPageReply::Files {
                entries: page.entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::History {
            path, continuation, ..
        } => {
            let context = context(PageKind::History);
            let cursor: Option<HistoryContinuation> = context.decode(continuation)?;
            let page = vault.file_history_page(&path, limit, cursor.as_ref())?;
            let entries = page
                .entries
                .into_iter()
                .map(super::versions::version_info)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(LocalPageReply::History {
                entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::Trash {
            prefix,
            continuation,
            ..
        } => {
            let context = context(PageKind::Trash);
            let cursor: Option<TrashContinuation> = context.decode(continuation)?;
            let page = vault.list_trash_page(&prefix, limit, cursor.as_ref())?;
            let entries = page
                .entries
                .into_iter()
                .map(|entry| super::local_commands::LocalTrashEntry {
                    path: entry.path,
                    kind: entry.kind,
                    file_count: entry.file_count,
                    size_bytes: entry.size_bytes,
                    deleted_ms: entry.deleted_ms,
                })
                .collect();
            Ok(LocalPageReply::Trash {
                entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::Retirements { continuation, .. } => {
            let context = context(PageKind::Retirements);
            let cursor: Option<RetirementContinuation> = context.decode(continuation)?;
            let page = vault.retirements_page(limit, cursor.as_ref())?;
            let entries = page
                .entries
                .into_iter()
                .map(|entry| LocalRetirementSummary {
                    id: entry.id.to_string(),
                    target_count: entry.targets.len(),
                    rejected_target_count: entry.rejected_targets.len(),
                    origin_device: entry.origin_device.to_string(),
                    reason: entry.reason.as_str().into_owned(),
                    state: match entry.state {
                        RetirementState::Pending => "pending",
                        RetirementState::Cancelled => "cancelled",
                        RetirementState::Effective => "effective",
                    },
                    pending_since_epoch_ms: entry.pending_since_epoch_ms,
                    effect_epoch_ms: entry.effect_epoch_ms,
                    local_drop_epoch_ms: entry.local_drop_epoch_ms,
                    store_gc_epoch_ms: entry.store_gc_epoch_ms,
                })
                .collect();
            Ok(LocalPageReply::Retirements {
                entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::Conflicts {
            prefix,
            continuation,
            ..
        } => {
            let context = context(PageKind::Conflicts);
            let cursor: Option<ConflictContinuation> = context.decode(continuation)?;
            let page = vault.conflicts_page(&prefix, limit, cursor.as_ref())?;
            let entries = page
                .entries
                .into_iter()
                .map(super::conflicts::conflict_info)
                .collect();
            Ok(LocalPageReply::Conflicts {
                entries,
                continuation: context.encode(page.continuation)?,
            })
        }
        LocalPageRequest::OnlyLocal { continuation, .. } => {
            let context = context(PageKind::OnlyLocal);
            let cursor: Option<OnlyLocalContinuation> = context.decode(continuation)?;
            // One audited History query per page, not one Lookup per row.
            let (page, infos) = vault.only_local_versions_info_page(limit, cursor.as_ref())?;
            let safe = page.total_count == 0;
            let entries = infos
                .into_iter()
                .map(|info| super::types::OnlyLocalVersion {
                    version: info.version.to_string(),
                    path: info.path,
                    timestamp: super::devices::rfc3339(info.time_ms).unwrap_or_default(),
                    size: info.size_bytes,
                })
                .collect();
            Ok(LocalPageReply::OnlyLocal {
                safe,
                total_count: page.total_count,
                entries,
                continuation: context.encode(page.continuation)?,
            })
        }
    }
}

#[cfg(test)]
#[path = "local_pages_tests.rs"]
mod tests;
