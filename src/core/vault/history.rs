//! History and trash: views of each file's shared version chain.

use super::*;
use crate::core::index::select_current;
use crate::core::storage::namespace_index;

/// A value-only history continuation, bound to its vault, path and FileId.
/// It holds no database handle and works after reopening the same device.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoryContinuation {
    vault_id: VaultId,
    path: String,
    file_id: FileId,
    after_time_epoch_ms: u64,
    after_version: VersionId,
}

/// A bounded page of reachable, unretired versions, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    /// At most the requested limit of versions.
    pub entries: Vec<VersionInfo>,
    /// Pass to file_history_page with the same path for the next current view.
    pub continuation: Option<HistoryContinuation>,
}

/// One version in a file's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    /// Index-key epoch that authenticated this version publication.
    pub epoch: KeyEpoch,
    /// Version identity.
    pub version: VersionId,
    /// File the version belongs to.
    pub file: FileId,
    /// Versions it supersedes.
    pub parents: Vec<VersionId>,
    /// Path attribute of this version.
    pub path: String,
    /// Publishing device.
    pub origin_device: DeviceId,
    /// That device's member name, when known.
    pub origin_name: Option<String>,
    /// Publication time, Unix epoch milliseconds.
    pub time_ms: u64,
    /// Whether this version deletes the file.
    pub is_tombstone: bool,
    /// Plaintext size; zero for a tombstone.
    pub size_bytes: u64,
    /// Modification time of the content, signed Unix epoch nanoseconds; zero
    /// for a tombstone.
    pub mtime_ns: i64,
    /// Whether this is the file's shown version.
    pub is_current: bool,
    /// Whether this version is a head (not superseded).
    pub is_head: bool,
}

/// A bounded view of all retained shared versions, including reused paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathVersionsPage {
    /// Path order, then newest publication first at each path.
    pub entries: Vec<VersionInfo>,
    /// More matching versions exist after the last returned version.
    pub has_more: bool,
}

/// A trash entry, collapsed to the first path component below the prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    /// The deleted file, or a directory containing deleted files.
    pub path: String,
    /// File for a single deleted file, directory for a collapsed group.
    pub kind: EntryKind,
    /// Deleted files represented by this entry.
    pub file_count: u64,
    /// Sum of the last content sizes of those files.
    pub size_bytes: u64,
    /// Latest deletion time, Unix epoch milliseconds.
    pub deleted_ms: u64,
}

/// A value-only trash cursor bound to the vault and collapsed prefix.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TrashContinuation {
    vault_id: VaultId,
    prefix: String,
    after_path: String,
    after_kind: EntryKind,
}

/// A bounded page of collapsed trash groups in path/kind order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashPage {
    /// At most the requested limit of aggregated groups.
    pub entries: Vec<TrashEntry>,
    /// Continue the same vault and prefix in the next current view.
    pub continuation: Option<TrashContinuation>,
}

/// Outcome of restoring deleted files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrashRestoreReport {
    /// Files restored as new versions.
    pub restored: u64,
    /// Files left in the trash because a live file now uses their path.
    pub skipped_occupied: u64,
}

/// The newest content of this FileId reachable from its deleted heads.
/// Cross-file parents preserve path-conflict history, but cannot replace the
/// body of a retained handle or a restored trash identity.
pub(in crate::core) fn last_content(
    tx: &impl TxRead,
    file: &FileId,
    heads: &[VersionId],
) -> Result<Option<StoredVersion>> {
    let mut pending = heads.to_vec();
    let mut visited = std::collections::BTreeSet::new();
    let mut contents = Vec::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(version) = tx.version(&id)? else {
            continue;
        };
        if version.record.file != *file {
            continue;
        }
        if version.record.is_tombstone() || tx.retired(&id)?.is_some() {
            pending.extend(version.record.parents.iter().copied());
        } else {
            contents.push(version);
        }
    }
    let candidates: Vec<_> = contents
        .iter()
        .map(|version| apply::candidate(tx, version))
        .collect::<Result<_>>()?;
    Ok(select_current(&candidates, &TxCausal(tx)).map(|(winner, _)| contents[winner].clone()))
}

/// Resolve a path to a file: the shown live file, else the latest deleted one.
pub(super) fn file_at(tx: &impl TxRead, path: &str) -> Result<(FileId, FileState)> {
    if let Some(live) = live_file(tx, path)? {
        // The version shown at read time, which the stored state may not name
        // once a head has expired.
        let mut state = live.state;
        state.current = live.current.record.id;
        return Ok((live.file, state));
    }
    let mut best: Option<(FileId, u64)> = None;
    tx.visit_sealed::<crate::core::storage::metadata_store::TrashRow>(
        Table::Trash,
        &[],
        None,
        |key, row| {
            let file = FileId(crate::core::helpers::try_bytes_into(key)?);
            if row.path == path && best.is_none_or(|(_, time)| row.time_ms > time) {
                best = Some((file, row.time_ms));
            }
            Ok(())
        },
    )?;
    let (file, _) = best.ok_or_else(|| Error::not_found(path))?;
    let state = tx
        .file_state(&file)?
        .ok_or_else(|| Error::Corrupted("Trash references a missing file".into()))?;
    Ok((file, state))
}

fn under(path: &str, prefix: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn visit_trash_entries(
    tx: &impl TxRead,
    prefix: &str,
    mut visitor: impl FnMut(TrashEntry) -> Result<()>,
) -> Result<()> {
    tx.visit_sealed::<crate::core::storage::metadata_store::TrashRow>(
        Table::Trash,
        &[],
        None,
        |key, row| {
            if !under(&row.path, prefix) {
                return Ok(());
            }
            let file = FileId(crate::core::helpers::try_bytes_into(key)?);
            let rest = if prefix.is_empty() {
                row.path.as_str()
            } else if row.path == prefix {
                ""
            } else {
                &row.path[prefix.len() + 1..]
            };
            let (path, kind) = match rest.split_once('/') {
                Some((first, _)) => (
                    if prefix.is_empty() {
                        first.to_owned()
                    } else {
                        format!("{prefix}/{first}")
                    },
                    EntryKind::Directory,
                ),
                None => (row.path.clone(), EntryKind::File),
            };
            let Some(state) = tx.file_state(&file)? else {
                return Ok(());
            };
            let Some(content) = last_content(tx, &file, &state.heads)? else {
                return Ok(());
            };
            let Some(body) = content.record.content() else {
                return Ok(());
            };
            visitor(TrashEntry {
                path,
                kind,
                file_count: 1,
                size_bytes: body.size,
                deleted_ms: row.time_ms,
            })
        },
    )
}

fn merge_trash_entry(entry: &mut TrashEntry, other: TrashEntry) {
    entry.file_count += other.file_count;
    entry.size_bytes += other.size_bytes;
    entry.deleted_ms = entry.deleted_ms.max(other.deleted_ms);
}

impl Vault {
    /// Page retained shared history by path, including deleted and reused
    /// paths. Current concurrent heads use their file's effective path; other
    /// versions use their original path. A marker without a version skips that whole path. Results are a live
    /// view; retired versions are omitted and marker versions must still exist.
    pub fn list_path_versions_page(
        &self,
        prefix: &str,
        after_path: Option<&str>,
        after_version: Option<&VersionId>,
        limit: usize,
    ) -> Result<PathVersionsPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            pages::validate_limit(limit)?;
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let marker = after_version
                .map(|id| -> Result<_> {
                    let row = tx
                        .version(id)?
                        .ok_or_else(|| Error::VersionNotFound(id.to_string()))?;
                    let state = tx.file_state(&row.record.file)?;
                    let path = state
                        .as_ref()
                        .filter(|s| s.heads.contains(id))
                        .map_or(row.record.path.as_str(), |s| s.path.as_str());
                    if after_path != Some(path) || tx.retired(id)?.is_some() {
                        return Err(Error::InvalidConfig("History marker mismatch".into()));
                    }
                    Ok((row.time_ms, *id))
                })
                .transpose()?;
            let mut selected = pages::Selection::new(limit);
            tx.visit_versions(|row_key, row| {
                row.validate_original()?;
                if row.record.identity.namespace_kind != crate::core::index::NamespaceKind::Path {
                    return Ok(());
                }
                if row_key != row.record.id.0 {
                    return Err(Error::Corrupted("Version table identity mismatch".into()));
                }
                let id = row.record.id;
                let state = tx.file_state(&row.record.file)?;
                let path = state
                    .as_ref()
                    .filter(|s| s.heads.contains(&id))
                    .map_or(&row.record.path, |s| &s.path);
                if !path.starts_with(prefix) || tx.retired(&id)?.is_some() {
                    return Ok(());
                }
                if let Some(after) = after_path {
                    if path.as_str() < after
                        || (path == after && marker.is_none_or(|m| (row.time_ms, id) >= m))
                    {
                        return Ok(());
                    }
                }
                if row.record.entry_kind() == crate::core::index::EntryKind::Directory
                    || state.as_ref().is_some_and(|s| s.directory)
                {
                    return Ok(());
                }
                let content = row.record.content();
                let info = VersionInfo {
                    epoch: row.epoch,
                    version: id,
                    file: row.record.file,
                    parents: row.record.parents.clone(),
                    path: path.clone(),
                    origin_device: row.device,
                    origin_name: inner.membership.name(&row.device).map(str::to_owned),
                    time_ms: row.time_ms,
                    is_tombstone: content.is_none(),
                    size_bytes: content.map_or(0, |b| b.size),
                    mtime_ns: content.map_or(0, |b| b.mtime_ns),
                    is_current: state.as_ref().is_some_and(|s| s.current == id),
                    is_head: state.as_ref().is_some_and(|s| s.heads.contains(&id)),
                };
                selected.insert(
                    (
                        path.clone(),
                        std::cmp::Reverse(row.time_ms),
                        std::cmp::Reverse(id),
                    ),
                    info,
                );
                Ok(())
            })?;
            let (entries, after) = selected.finish();
            Ok(PathVersionsPage {
                entries,
                has_more: after.is_some(),
            })
        })
    }

    /// Shown shared version at a file path, including its current delete marker.
    pub fn current_path_version(&self, path: &str) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let tx = inner.db.read()?;
            Ok(file_at(&tx, &path)?.1.current)
        })
    }

    /// Recorded content type of a retained shared version.
    pub fn version_content_type(&self, id: &VersionId) -> Result<String> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let row = tx
                .version(id)?
                .ok_or_else(|| Error::VersionNotFound(id.to_string()))?;
            crate::core::audit::scope::observe(
                Some(row.record.file),
                Some(row.record.id),
                None,
                row.record.content().map(|body| body.size),
            );
            if tx.retired(id)?.is_some() {
                return Err(Error::VersionNotFound(id.to_string()));
            }
            row.record
                .content()
                .map(|body| body.content_type.clone())
                .ok_or_else(|| Error::VersionNotFound(id.to_string()))
        })
    }

    /// Every version of the file at `path` (the shown file, or the most
    /// recently deleted one), newest first.
    pub fn file_history(&self, path: &str) -> Result<Vec<VersionInfo>> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<Vec<VersionInfo>> = (|| {
                let inner = self.lock_inner()?;
                let path = existing_path(&inner, path)?;
                let tx = inner.db.read()?;
                let (_, state) = file_at(&tx, &path)?;
                let mut pending = state.heads.clone();
                let mut visited = std::collections::BTreeSet::new();
                let mut history = Vec::new();
                while let Some(id) = pending.pop() {
                    if !visited.insert(id) {
                        continue;
                    }
                    let Some(version) = tx.version(&id)? else {
                        continue;
                    };
                    pending.extend(version.record.parents.iter().copied());
                    if tx.retired(&id)?.is_some() {
                        continue;
                    }
                    let content = version.record.content();
                    history.push(VersionInfo {
                        epoch: version.epoch,
                        version: id,
                        file: version.record.file,
                        parents: version.record.parents.clone(),
                        path: version.record.path.clone(),
                        origin_device: version.device,
                        origin_name: inner.membership.name(&version.device).map(str::to_owned),
                        time_ms: version.time_ms,
                        is_tombstone: content.is_none(),
                        size_bytes: content.map_or(0, |body| body.size),
                        mtime_ns: content.map_or(0, |body| body.mtime_ns),
                        is_current: id == state.current,
                        is_head: state.heads.contains(&id),
                    });
                }
                history.sort_by(|left, right| {
                    (right.time_ms, right.version).cmp(&(left.time_ms, left.version))
                });
                Ok(history)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page with file_history's descending (time, VersionId) order.
    /// Limit must be 1..=MAX_PAGE_ENTRIES. Parents from other FileIds remain
    /// reachable, and retired versions are traversed but excluded from results.
    /// Each call sees the current index; edits/retirement can change later pages.
    /// Path reuse by a different FileId rejects the continuation. No snapshot or
    /// content pin is held between calls. Retains limit+1 results plus one version;
    /// visited IDs, pending parents, heads and per-version metadata can still grow.
    pub fn file_history_page(
        &self,
        path: &str,
        limit: usize,
        continuation: Option<&HistoryContinuation>,
    ) -> Result<HistoryPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<HistoryPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let path = existing_path(&inner, path)?;
                if continuation
                    .is_some_and(|after| after.vault_id != inner.vault_id || after.path != path)
                {
                    return Err(Error::InvalidConfig(
                        "History continuation scope mismatch".into(),
                    ));
                }
                let tx = inner.db.read()?;
                let (file, state) = file_at(&tx, &path)?;
                if continuation.is_some_and(|after| after.file_id != file) {
                    return Err(Error::InvalidConfig(
                        "History continuation FileId changed".into(),
                    ));
                }
                let mut pending = state.heads.clone();
                let mut visited = std::collections::BTreeSet::new();
                let mut selected = pages::Selection::new(limit);
                while let Some(id) = pending.pop() {
                    if !visited.insert(id) {
                        continue;
                    }
                    let Some(version) = tx.version(&id)? else {
                        continue;
                    };
                    pending.extend(version.record.parents.iter().copied());
                    if tx.retired(&id)?.is_some()
                        || continuation.is_some_and(|after| {
                            (version.time_ms, id)
                                >= (after.after_time_epoch_ms, after.after_version)
                        })
                    {
                        continue;
                    }
                    let content = version.record.content();
                    selected.insert(
                        std::cmp::Reverse((version.time_ms, id)),
                        VersionInfo {
                            epoch: version.epoch,
                            version: id,
                            file: version.record.file,
                            parents: version.record.parents.clone(),
                            path: version.record.path.clone(),
                            origin_device: version.device,
                            origin_name: inner.membership.name(&version.device).map(str::to_owned),
                            time_ms: version.time_ms,
                            is_tombstone: content.is_none(),
                            size_bytes: content.map_or(0, |body| body.size),
                            mtime_ns: content.map_or(0, |body| body.mtime_ns),
                            is_current: id == state.current,
                            is_head: state.heads.contains(&id),
                        },
                    );
                }
                let (entries, after) = selected.finish();
                Ok(HistoryPage {
                    entries,
                    continuation: after.map(
                        |std::cmp::Reverse((after_time_epoch_ms, after_version))| {
                            HistoryContinuation {
                                vault_id: inner.vault_id,
                                path,
                                file_id: file,
                                after_time_epoch_ms,
                                after_version,
                            }
                        },
                    ),
                })
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.entries.len() as u64);
            }
            result
        })
    }

    /// Stream one historical content version without changing the file.
    pub fn read_version_to_writer<W: std::io::Write>(
        &self,
        version: &VersionId,
        mut writer: W,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            self.version_read_snapshot(version)?
                .read_to_writer(&mut writer)
        })
    }

    /// Stream a range of one historical content version, clipped at EOF.
    /// Only overlapping content units are authenticated and read.
    pub fn read_version_range_to_writer<W: std::io::Write>(
        &self,
        version: &VersionId,
        offset_bytes: u64,
        length_bytes: u64,
        mut writer: W,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            self.version_read_snapshot(version)?.read_range_to_writer(
                offset_bytes,
                length_bytes,
                &mut writer,
            )
        })
    }

    fn version_read_snapshot(&self, version: &VersionId) -> Result<handles::ReadSnapshot> {
        let mut inner = self.lock_inner()?;
        let body = {
            let tx = inner.db.read()?;
            let stored = tx
                .version(version)?
                .ok_or_else(|| Error::VersionNotFound(version.to_string()))?;
            crate::core::audit::scope::observe(
                Some(stored.record.file),
                Some(stored.record.id),
                None,
                stored.record.content().map(|b| b.size),
            );
            if tx.retired(version)?.is_some() {
                return Err(Error::VersionNotFound(version.to_string()));
            }
            stored
                .record
                .content()
                .ok_or_else(|| Error::InvalidConfig("A deletion has no content".into()))?
                .clone()
        };
        handles::capture_read_snapshot_locked(&mut inner, &self.inner, &body)
    }

    /// Restore an old content version as a new version of its file, at the
    /// file's current (or last) path. No content is re-uploaded.
    pub fn restore_version(&self, version: &VersionId) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::Restore, || {
            let mut inner = self.lock_inner()?;
            let record = {
                let tx = inner.db.read()?;
                let stored = tx
                    .version(version)?
                    .ok_or_else(|| Error::VersionNotFound(version.to_string()))?;
                if inner.db.read()?.retired(version)?.is_some() {
                    return Err(Error::VersionNotFound(version.to_string()));
                }
                let body = stored
                    .record
                    .content()
                    .ok_or_else(|| Error::InvalidConfig("A deletion cannot be restored".into()))?
                    .clone();
                let file = stored.record.file;
                let state = tx
                    .file_state(&file)?
                    .ok_or_else(|| Error::Corrupted("A version's file is missing".into()))?;
                if state.deleted
                    && live_files_at(&tx, &state.path)?
                        .iter()
                        .any(|live| live.file != file)
                {
                    return Err(Error::already_exists(&state.path));
                }
                path_version(
                    &inner.db.read()?,
                    file,
                    state.heads,
                    state.path,
                    VersionBody::Content(body),
                )?
            };
            let id = record.id;
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(id)
        })
    }

    /// Deleted files below `prefix` (`""` for all), collapsed by the first
    /// path component below it.
    pub fn list_trash(&self, prefix: &str) -> Result<Vec<TrashEntry>> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<Vec<TrashEntry>> = (|| {
                let inner = self.lock_inner()?;
                let prefix = existing_directory_path(&inner, prefix)?;
                let tx = inner.db.read()?;
                let mut groups: BTreeMap<(String, EntryKind), TrashEntry> = BTreeMap::new();
                visit_trash_entries(&tx, &prefix, |entry| {
                    let key = (entry.path.clone(), entry.kind);
                    if let Some(previous) = groups.get_mut(&key) {
                        merge_trash_entry(previous, entry);
                    } else {
                        groups.insert(key, entry);
                    }
                    Ok(())
                })?;
                Ok(groups.into_values().collect())
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page of trash groups, with the same aggregation as list_trash.
    ///
    /// Keeps at most limit+1 groups and one trash row. Finding retained content
    /// can still require traversing that file's growing version ancestry.
    pub fn list_trash_page(
        &self,
        prefix: &str,
        limit: usize,
        continuation: Option<&TrashContinuation>,
    ) -> Result<TrashPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<TrashPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let prefix = existing_directory_path(&inner, prefix)?;
                if continuation
                    .is_some_and(|after| after.vault_id != inner.vault_id || after.prefix != prefix)
                {
                    return Err(Error::InvalidConfig(
                        "Trash continuation scope mismatch".into(),
                    ));
                }
                let tx = inner.db.read()?;
                let mut selected = pages::Selection::new(limit);
                visit_trash_entries(&tx, &prefix, |entry| {
                    let key = (entry.path.clone(), entry.kind);
                    if continuation
                        .is_some_and(|after| key <= (after.after_path.clone(), after.after_kind))
                    {
                        return Ok(());
                    }
                    if let Some(previous) = selected.get_mut(&key) {
                        merge_trash_entry(previous, entry);
                    } else {
                        selected.insert(key, entry);
                    }
                    Ok(())
                })?;
                let (entries, after) = selected.finish();
                Ok(TrashPage {
                    entries,
                    continuation: after.map(|(after_path, after_kind)| TrashContinuation {
                        vault_id: inner.vault_id,
                        prefix,
                        after_path,
                        after_kind,
                    }),
                })
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.entries.len() as u64);
            }
            result
        })
    }

    /// Restore every deleted file at or below `prefix` (`""` for all) in one
    /// batch. A file whose path is now used by a live file stays deleted.
    pub fn restore_trash_prefix(&self, prefix: &str) -> Result<TrashRestoreReport> {
        self.audited(crate::core::audit::AuditOperation::Restore, || {
            let mut inner = self.lock_inner()?;
            let prefix = existing_directory_path(&inner, prefix)?;
            let mut report = TrashRestoreReport::default();
            let mut records = Vec::new();
            {
                let tx = inner.db.read()?;
                let mut claimed = std::collections::BTreeSet::new();
                let mut rows = namespace_index::trash_rows(&tx)?;
                rows.sort_by(|left, right| right.1.time_ms.cmp(&left.1.time_ms));
                for (file, row) in rows {
                    if !under(&row.path, &prefix) {
                        continue;
                    }
                    if live_file(&tx, &row.path)?.is_some() || !claimed.insert(row.path.clone()) {
                        report.skipped_occupied += 1;
                        continue;
                    }
                    let Some(state) = tx.file_state(&file)? else {
                        continue;
                    };
                    let Some(content) = last_content(&tx, &file, &state.heads)? else {
                        continue;
                    };
                    let Some(body) = content.record.content().cloned() else {
                        continue;
                    };
                    records.push(IndexRecord::Version(path_version(
                        &inner.db.read()?,
                        file,
                        state.heads,
                        row.path,
                        VersionBody::Content(body),
                    )?));
                    report.restored += 1;
                }
            }
            inner.commit(records)?;
            Ok(report)
        })
    }
}
