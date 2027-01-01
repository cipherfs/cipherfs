//! Conflicts are a view of retained heads, never extra files in the namespace.

use super::*;
use crate::core::storage::namespace_index;

/// Why heads compete at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Concurrent versions of one file.
    Version,
    /// Different files at one path, or a file hidden by a directory.
    Path,
}

/// A conflicting live path, or one deleted file with concurrent heads.
/// Multiple groups may share a path after a different file is created there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    /// Canonical vault path.
    pub path: String,
    /// Version conflict or path contention.
    pub kind: ConflictKind,
    /// All heads, including deletions and heads of losing file identities.
    pub heads: Vec<HeadInfo>,
}

/// A value-only conflict cursor, preserving distinct groups at the same path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConflictContinuation {
    vault_id: VaultId,
    prefix: String,
    after_path: String,
    after_deleted_file: Option<FileId>,
}

/// A bounded page of complete live/deleted conflict groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictPage {
    /// At most the requested number of groups; all heads remain in each group.
    pub entries: Vec<ConflictInfo>,
    /// Continue the same vault and prefix in the next current view.
    pub continuation: Option<ConflictContinuation>,
}

fn visit_conflicts(
    inner: &VaultInner,
    tx: &impl TxRead,
    prefix: &str,
    mut visitor: impl FnMut(Option<FileId>, ConflictInfo) -> Result<()>,
) -> Result<()> {
    let matches_prefix = |path: &str| {
        prefix.is_empty()
            || path == prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    };
    tx.visit_paths(|_, entry| {
        if !matches_prefix(&entry.path) {
            return Ok(());
        }
        if entry.files.is_empty() {
            return Ok(());
        }
        let files = live_files_at(tx, &entry.path)?;
        let shadowed = namespace_index::dir_exists(tx, &entry.path)?;
        let path_conflict = files.len() > 1 || shadowed;
        if !path_conflict && !files.iter().any(|live| live.state.heads.len() > 1) {
            return Ok(());
        }
        visitor(
            None,
            ConflictInfo {
                path: entry.path,
                kind: if path_conflict {
                    ConflictKind::Path
                } else {
                    ConflictKind::Version
                },
                heads: inner.heads_at(tx, &files)?,
            },
        )
    })?;
    tx.visit_sealed::<crate::core::storage::metadata_store::TrashRow>(
        Table::Trash,
        &[],
        None,
        |key, row| {
            if !matches_prefix(&row.path) {
                return Ok(());
            }
            let file = FileId(crate::core::helpers::try_bytes_into(key)?);
            let state = tx
                .file_state(&file)?
                .ok_or_else(|| Error::Corrupted("Trash references a missing file".into()))?;
            if state.deleted && state.heads.len() > 1 {
                visitor(
                    Some(file),
                    ConflictInfo {
                        path: state.path,
                        kind: ConflictKind::Version,
                        heads: apply::ordered_heads(tx, &state.heads)?
                            .iter()
                            .map(|version| inner.head_info(version))
                            .collect(),
                    },
                )?;
            }
            Ok(())
        },
    )
}

/// Supersede known heads and remove other identities at this path.
/// Existing identities merge prior history; a new creation keeps empty parents.
pub(super) fn content_records(
    tx: &impl TxRead,
    file: FileId,
    path: &str,
    body: ContentBody,
    identity: crate::core::index::ObjectIdentity,
) -> Result<Vec<IndexRecord>> {
    let files = live_files_at(tx, path)?;
    content_records_with_live(tx, file, path, body, identity, files)
}

pub(super) fn content_records_with_live(
    tx: &impl TxRead,
    file: FileId,
    path: &str,
    body: ContentBody,
    identity: crate::core::index::ObjectIdentity,
    files: Vec<LiveFile>,
) -> Result<Vec<IndexRecord>> {
    let previous = tx.file_state(&file)?;
    let existing = previous.is_some();
    let mut parents = previous.map(|state| state.heads).unwrap_or_default();
    let mut records = Vec::new();
    for other in files {
        if existing {
            parents.extend(other.state.heads.iter().copied());
        }
        if other.file != file {
            records.push(IndexRecord::Version(path_version(
                tx,
                other.file,
                other.state.heads,
                path.to_owned(),
                VersionBody::FileTombstone,
            )?));
        }
    }
    let parents = super::bounded_parents(tx, parents)?;
    records.push(IndexRecord::Version(VersionRecord::new_with_identity(
        file,
        parents,
        path.to_owned(),
        VersionBody::Content(body),
        identity,
    )?));
    Ok(records)
}

impl Vault {
    /// Conflicts at or below `prefix` (`""` or `/` means the whole vault).
    /// Files hidden by a directory are path conflicts even with only one head.
    pub fn conflicts(&self, prefix: &str) -> Result<Vec<ConflictInfo>> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<Vec<ConflictInfo>> = (|| {
                let inner = self.lock_inner()?;
                let prefix = existing_directory_path(&inner, prefix)?;
                let tx = inner.db.read()?;
                let mut conflicts = Vec::new();
                visit_conflicts(&inner, &tx, &prefix, |_, conflict| {
                    conflicts.push(conflict);
                    Ok(())
                })?;
                conflicts.sort_by(|left, right| left.path.cmp(&right.path));
                Ok(conflicts)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page with the exact filtering and complete heads of conflicts.
    ///
    /// Equal-path groups remain separate: the live group precedes deleted file
    /// groups ordered by FileId. Head/contender metadata within one group has
    /// an independent growing cost; pagination never truncates those heads.
    pub fn conflicts_page(
        &self,
        prefix: &str,
        limit: usize,
        continuation: Option<&ConflictContinuation>,
    ) -> Result<ConflictPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<ConflictPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let prefix = existing_directory_path(&inner, prefix)?;
                if continuation
                    .is_some_and(|after| after.vault_id != inner.vault_id || after.prefix != prefix)
                {
                    return Err(Error::InvalidConfig(
                        "Conflict continuation scope mismatch".into(),
                    ));
                }
                let tx = inner.db.read()?;
                let mut selected = pages::Selection::new(limit);
                visit_conflicts(&inner, &tx, &prefix, |deleted_file, conflict| {
                    if continuation.is_none_or(|after| {
                        (conflict.path.as_str(), deleted_file)
                            > (after.after_path.as_str(), after.after_deleted_file)
                    }) {
                        selected.insert((conflict.path.clone(), deleted_file), conflict);
                    }
                    Ok(())
                })?;
                let (entries, after) = selected.finish();
                Ok(ConflictPage {
                    entries,
                    continuation: after.map(|(after_path, after_deleted_file)| {
                        ConflictContinuation {
                            vault_id: inner.vault_id,
                            prefix,
                            after_path,
                            after_deleted_file,
                        }
                    }),
                })
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.entries.len() as u64);
            }
            result
        })
    }

    /// Stream one currently known content head at `path`. A head's original
    /// path may differ after a concurrent move; its file's materialized path
    /// determines membership in this view.
    pub fn read_head_to_writer<W: std::io::Write>(
        &self,
        path: &str,
        version: &VersionId,
        writer: W,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            self.open_head_handle(path, version)?.read_to_writer(writer)
        })
    }

    /// Resolve heads by publishing a new version with the chosen head's body.
    /// The new version parents every known head at the path; other FileIds
    /// receive tombstones atomically. A deleted file only resolves its own
    /// heads, leaving any different live file at that path untouched.
    /// A shadowing directory stays in place;
    /// move the hidden file with `move_file_id` to make it visible in mounts.
    pub fn resolve_conflict(&self, path: &str, keep: &VersionId) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::ResolveConflict, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let (records, resolved) = {
                let tx = inner.db.read()?;
                let stored = tx.version(keep)?.ok_or_else(|| {
                    Error::ConflictError("Chosen version is not a head at this path".into())
                })?;
                let chosen = tx
                    .file_state(&stored.record.file)?
                    .filter(|state| state.path == path && state.heads.contains(keep))
                    .ok_or_else(|| {
                        Error::ConflictError("Chosen version is not a head at this path".into())
                    })?;
                let files = live_files_at(&tx, &path)?;
                if chosen.deleted && !stored.record.is_tombstone() && !files.is_empty() {
                    return Err(Error::already_exists(&path));
                }
                let parents = if chosen.deleted {
                    chosen.heads
                } else {
                    files
                        .iter()
                        .flat_map(|live| live.state.heads.iter().copied())
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect()
                };
                let record = path_version(
                    &inner.db.read()?,
                    stored.record.file,
                    parents,
                    path.clone(),
                    stored.record.body.clone(),
                )?;
                let resolved = record.id;
                let mut records = Vec::new();
                if !chosen.deleted {
                    for other in files.iter().filter(|live| live.file != stored.record.file) {
                        records.push(IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            other.file,
                            other.state.heads.clone(),
                            path.clone(),
                            VersionBody::FileTombstone,
                        )?));
                    }
                }
                records.push(IndexRecord::Version(record));
                (records, resolved)
            };
            inner.commit(records)?;
            Ok(resolved)
        })
    }

    /// Keep a chosen content head under a new name in one publication.
    /// Only this FileId's heads are superseded; other path contenders and
    /// shadowing directories remain in place.
    pub fn keep_and_rename_head(
        &self,
        path: &str,
        keep: &VersionId,
        destination_path: &str,
    ) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::ResolveConflict, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let destination_path = super::destination_path(&inner, destination_path)?;
            let record = {
                let tx = inner.db.read()?;
                let stored = tx.version(keep)?.ok_or_else(|| {
                    Error::ConflictError("Chosen version is not a head at this path".into())
                })?;
                let chosen = tx
                    .file_state(&stored.record.file)?
                    .filter(|state| state.path == path && state.heads.contains(keep))
                    .ok_or_else(|| {
                        Error::ConflictError("Chosen version is not a head at this path".into())
                    })?;
                let body =
                    stored.record.content().cloned().ok_or_else(|| {
                        Error::InvalidConfig("A deletion cannot be renamed".into())
                    })?;
                if chosen.deleted {
                    return Err(Error::ConflictError("Chosen file is deleted".into()));
                }
                if namespace_index::dir_exists(&tx, &destination_path)?
                    || !live_files_at(&tx, &destination_path)?.is_empty()
                {
                    return Err(Error::already_exists(&destination_path));
                }
                let record = path_version(
                    &inner.db.read()?,
                    stored.record.file,
                    chosen.heads,
                    destination_path,
                    VersionBody::Content(body),
                )?;
                record
            };
            let version = record.id;
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(version)
        })
    }

    /// Move a particular live file, including a losing path contender.
    /// Refuses an occupied destination and preserves content without fetching it.
    pub fn move_file_id(&self, file: &FileId, new_path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Move, || {
            let mut inner = self.lock_inner()?;
            let new_path = destination_path(&inner, new_path)?;
            let record = {
                let tx = inner.db.read()?;
                let state = tx
                    .file_state(file)?
                    .filter(|state| !state.deleted)
                    .ok_or_else(|| Error::not_found(file.to_string()))?;
                if state.path == new_path {
                    return Ok(());
                }
                if live_file(&tx, &new_path)?.is_some() {
                    return Err(Error::already_exists(&new_path));
                }
                let current = tx
                    .version(&state.current)?
                    .ok_or_else(|| Error::Corrupted("A current version is missing".into()))?;
                let body = current
                    .record
                    .content()
                    .cloned()
                    .ok_or_else(|| Error::Corrupted("A live file has no content".into()))?;
                path_version(
                    &inner.db.read()?,
                    *file,
                    state.heads,
                    new_path,
                    VersionBody::Content(body),
                )?
            };
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(())
        })
    }
}
