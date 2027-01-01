//! Directories: derived from path prefixes, or explicit synchronized entries.

use super::*;
use crate::core::storage::namespace_index;
use local_only::directory_exists;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum EntryScope {
    Directory(String),
    FilePrefix(String),
    Subtree(String),
}

/// A value-only list continuation, scoped to its vault and directory/prefix.
/// It holds no database handle and can be serialized or used after reopening.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntryContinuation {
    vault_id: VaultId,
    scope: EntryScope,
    after_path: String,
    after_kind: EntryKind,
}

/// A bounded page of namespace entries in the convenience API's order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntryPage {
    /// At most the requested limit of entries.
    pub entries: Vec<EntryInfo>,
    /// Pass this value to the same interface and scope to read the next page.
    /// None means this page reached the end of its current view.
    pub continuation: Option<EntryContinuation>,
}

fn entry_after(entry: &EntryInfo, continuation: Option<&EntryContinuation>) -> bool {
    continuation.is_none_or(|after| {
        (entry.path.as_str(), entry.kind) > (after.after_path.as_str(), after.after_kind)
    })
}

fn check_scope(
    vault_id: VaultId,
    scope: &EntryScope,
    continuation: Option<&EntryContinuation>,
) -> Result<()> {
    if continuation.is_some_and(|after| after.vault_id != vault_id || after.scope != *scope) {
        return Err(Error::InvalidConfig(
            "List continuation scope mismatch".into(),
        ));
    }
    Ok(())
}

/// A page candidate before its entry is loaded.
enum PageEntry {
    Ready(EntryInfo),
    Local(String),
    Directory(String),
    File { path: String, shadowed: bool },
}

impl PageEntry {
    /// The entry itself, read once the page is chosen. An entry that vanished
    /// since its name was selected is left out.
    fn load(self, tx: &impl TxRead) -> Result<Option<EntryInfo>> {
        Ok(match self {
            Self::Ready(entry) => Some(entry),
            Self::Local(path) => {
                local_entries::by_path(tx, &path)?.map(|entry| EntryInfo::local(&entry))
            }
            Self::Directory(path) => Some(directory_entry(tx, path)?),
            Self::File { path, shadowed } => file_entry(tx, &path, shadowed)?,
        })
    }
}

#[cfg(test)]
fn finish_page(
    selected: pages::Selection<(String, EntryKind), EntryInfo>,
    vault_id: VaultId,
    scope: EntryScope,
) -> EntryPage {
    let (entries, after) = selected.finish();
    EntryPage {
        entries,
        continuation: after.map(|(after_path, after_kind)| EntryContinuation {
            vault_id,
            scope,
            after_path,
            after_kind,
        }),
    }
}

/// The type of a listed entry.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A directory: something lives below it, or an explicit entry names it.
    Directory,
    /// A regular file.
    File,
}

// Preserve nanosecond precision in consumers with binary64 JSON numbers.
mod epoch_ns {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Metadata for files and directories, without reading content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntryInfo {
    /// Canonical vault path.
    pub path: String,
    /// Entry type. A file and a directory may share a path.
    pub kind: EntryKind,
    /// Plaintext file length; directories have zero length.
    pub size_bytes: u64,
    /// Modification time, signed Unix epoch nanoseconds; zero for directories.
    #[serde(rename = "mtime_epoch_ns", with = "epoch_ns")]
    pub mtime_ns: i64,
    /// Executable attribute of a file.
    pub executable: bool,
    /// Concurrent heads and path contenders besides the shown file; a file
    /// shadowed by a directory of the same name counts one more.
    pub conflict_count: u32,
    /// The entry exists only on this device and is never synchronized.
    #[serde(default)]
    pub local_only: bool,
    /// Lowercase `type/subtype` of a file; empty for directories.
    #[serde(default)]
    pub content_type: String,
    /// Open attributes of the shown file or explicit directory entry, sorted by key.
    #[serde(default)]
    pub attributes: Vec<Attribute>,
}

#[cfg(test)]
#[test]
fn afdata_epoch_ns_round_trip_is_exact() {
    let mut entry = EntryInfo::directory(String::new());
    for ns in [i64::MIN, -1, 0, i64::MAX] {
        entry.mtime_ns = ns;
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["mtime_epoch_ns"], ns.to_string());
        assert_eq!(serde_json::from_value::<EntryInfo>(json).unwrap(), entry);
    }
}

impl EntryInfo {
    fn directory(path: String) -> Self {
        Self {
            path,
            kind: EntryKind::Directory,
            size_bytes: 0,
            mtime_ns: 0,
            executable: false,
            conflict_count: 0,
            local_only: false,
            content_type: String::new(),
            attributes: Vec::new(),
        }
    }

    /// A local-only file or directory.
    fn local(entry: &LocalEntry) -> Self {
        match &entry.body {
            Some(body) => Self {
                path: entry.path.clone(),
                kind: EntryKind::File,
                size_bytes: body.size,
                mtime_ns: body.mtime_ns,
                executable: body.executable,
                conflict_count: 0,
                local_only: true,
                content_type: body.content_type.clone(),
                attributes: body.attributes.clone(),
            },
            None => Self {
                local_only: true,
                ..Self::directory(entry.path.clone())
            },
        }
    }
}

/// Live explicit directory entries at `path` with their states.
pub(super) fn live_dirs_at(tx: &impl TxRead, path: &str) -> Result<Vec<(FileId, FileState)>> {
    let Some(entry) = tx.path_entry(path)? else {
        return Ok(Vec::new());
    };
    entry
        .directories
        .into_iter()
        .map(|file| {
            let state = tx.file_state(&file)?.ok_or_else(|| {
                Error::Corrupted("Path index references a missing directory".into())
            })?;
            Ok((file, state))
        })
        .collect()
}

/// The body of the version an explicit directory entry currently shows.
fn directory_body(tx: &impl TxRead, state: &FileState) -> Result<DirectoryBody> {
    match tx
        .version(&state.current)?
        .map(|version| version.record.body)
    {
        Some(VersionBody::Directory(body)) => Ok(body),
        _ => Err(Error::Corrupted(
            "A directory entry shows a version of another kind".into(),
        )),
    }
}

/// The explicit directory entry shown at `path`, with its current version.
pub(super) fn shown_directory(
    tx: &impl TxRead,
    path: &str,
) -> Result<Option<(FileId, FileState, DirectoryBody)>> {
    let mut entries = Vec::new();
    for (file, state) in live_dirs_at(tx, path)? {
        let version = tx
            .version(&state.current)?
            .ok_or_else(|| Error::Corrupted("A current version is missing".into()))?;
        entries.push((file, state, version));
    }
    if entries.len() == 1 {
        let (file, state, version) = entries.remove(0);
        return match version.record.body {
            VersionBody::Directory(body) => Ok(Some((file, state, body))),
            _ => Err(Error::Corrupted(
                "A directory entry shows a version of another kind".into(),
            )),
        };
    }
    let candidates: Vec<_> = entries
        .iter()
        .map(|(_, _, version)| apply::candidate(tx, version))
        .collect::<Result<_>>()?;
    let Some((winner, _)) = crate::core::index::select_current(&candidates, &TxCausal(tx)) else {
        return Ok(None);
    };
    let (file, state, version) = entries.swap_remove(winner);
    match version.record.body {
        VersionBody::Directory(body) => Ok(Some((file, state, body))),
        _ => Err(Error::Corrupted(
            "A directory entry shows a version of another kind".into(),
        )),
    }
}

/// Tombstones for every live explicit directory entry at `path`.
fn directory_tombstones(tx: &impl TxRead, path: &str) -> Result<Vec<IndexRecord>> {
    live_dirs_at(tx, path)?
        .into_iter()
        .map(|(file, state)| {
            Ok(IndexRecord::Version(path_version(
                tx,
                file,
                state.heads,
                path.to_owned(),
                VersionBody::DirectoryTombstone,
            )?))
        })
        .collect()
}

/// `path` and every directory shown below it.
fn directory_paths(tx: &impl TxRead, path: &str) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    walk(tx, path, &mut entries)?;
    let mut paths = vec![path.to_owned()];
    paths.extend(
        entries
            .into_iter()
            .filter(|entry| entry.kind == EntryKind::Directory)
            .map(|entry| entry.path),
    );
    Ok(paths)
}

use local_only::join;

/// Whether a shared or local-only file exists at `path`.
fn file_exists(tx: &impl TxRead, path: &str) -> Result<bool> {
    Ok(live_file(tx, path)?.is_some()
        || local_entries::by_path(tx, path)?.is_some_and(|entry| !entry.is_directory()))
}

fn file_entry(tx: &impl TxRead, path: &str, shadowed: bool) -> Result<Option<EntryInfo>> {
    let files = live_files_at(tx, path)?;
    let Some(live) = files.first() else {
        return Ok(None);
    };
    let body = live.body()?;
    let conflicts = files
        .iter()
        .map(|live| live.state.heads.len())
        .sum::<usize>()
        .saturating_sub(1)
        + usize::from(shadowed);
    Ok(Some(EntryInfo {
        path: path.to_owned(),
        kind: EntryKind::File,
        size_bytes: body.size,
        mtime_ns: body.mtime_ns,
        executable: body.executable,
        conflict_count: u32::try_from(conflicts).unwrap_or(u32::MAX),
        local_only: false,
        content_type: body.content_type.clone(),
        attributes: body.attributes.clone(),
    }))
}

fn directory_entry(tx: &impl TxRead, path: String) -> Result<EntryInfo> {
    let mut entry = EntryInfo::directory(path);
    if let Some((_, _, body)) = shown_directory(tx, &entry.path)? {
        entry.attributes = body.attributes;
    }
    if let Some(shadowed) = file_entry(tx, &entry.path, true)? {
        entry.conflict_count = shadowed.conflict_count;
    }
    Ok(entry)
}

/// Audit-only ID projection from the exact same metadata snapshot. No name is retained.
pub(super) fn note_scope(tx: &impl TxRead, path: &str) -> Result<()> {
    let id = audit_scope_id(tx, path)?;
    crate::core::audit::scope::scope(id);
    Ok(())
}
fn audit_scope_id(tx: &impl TxRead, path: &str) -> Result<Option<FileId>> {
    Ok(if let Some((file, _, _)) = shown_directory(tx, path)? {
        Some(file)
    } else {
        local_entries::by_path(tx, path)?
            .filter(|e| e.is_directory())
            .map(|e| e.id)
    })
}
pub(super) fn note_move(
    tx: &impl TxRead,
    file: FileId,
    source: &str,
    destination: &str,
) -> Result<()> {
    if !crate::core::audit::scope::observes_move() {
        return Ok(());
    }
    fn parent(path: &str) -> &str {
        path.rsplit_once('/').map_or("", |(p, _)| p)
    }
    crate::core::audit::scope::move_target(
        file,
        audit_scope_id(tx, parent(source))?,
        audit_scope_id(tx, parent(destination))?,
    )
}
// Subtree parents retain their identities while their paths change. Resolve a
// destination inside the moved tree against the original transaction snapshot.
fn note_tree_move(
    tx: &impl TxRead,
    file: FileId,
    source_path: &str,
    destination_path: &str,
    source_root: &str,
    destination_root: &str,
) -> Result<()> {
    if !crate::core::audit::scope::observes_move() {
        return Ok(());
    }
    let source_parent = source_path.rsplit_once('/').map_or("", |(p, _)| p);
    let destination_parent = destination_path.rsplit_once('/').map_or("", |(p, _)| p);
    let original_parent = subtree_contains(destination_root, destination_parent).then(|| {
        format!(
            "{source_root}{}",
            &destination_parent[destination_root.len()..]
        )
    });
    crate::core::audit::scope::move_target(
        file,
        audit_scope_id(tx, source_parent)?,
        audit_scope_id(tx, original_parent.as_deref().unwrap_or(destination_parent))?,
    )
}
pub(super) fn note_parent(tx: &impl TxRead, path: &str) -> Result<()> {
    note_scope(tx, path.rsplit_once('/').map_or("", |(p, _)| p))
}
pub(super) fn note_lookup(tx: &impl TxRead, path: &str) -> Result<()> {
    if let Some((file, state, _)) = shown_directory(tx, path)? {
        crate::core::audit::scope::observe(Some(file), Some(state.current), Some(file), None);
        return Ok(());
    }
    if namespace_index::dir_exists(tx, path)? {
        crate::core::audit::scope::observe(None, None, None, None);
        return Ok(());
    }
    if let Some(entry) = local_entries::by_path(tx, path)?.filter(|e| e.is_directory()) {
        crate::core::audit::scope::observe(Some(entry.id), None, Some(entry.id), None);
        return Ok(());
    }
    if let Some(live) = super::live_file(tx, path)? {
        crate::core::audit::scope::observe(
            Some(live.file),
            Some(live.current.record.id),
            None,
            live.current.record.content().map(|b| b.size),
        );
        return Ok(());
    }
    if let Some(entry) = local_entries::by_path(tx, path)? {
        crate::core::audit::scope::observe(
            Some(entry.id),
            Some(entry.version()),
            None,
            entry.body.as_ref().map(|b| b.size),
        );
        return Ok(());
    }
    note_parent(tx, path)
}

/// Direct children of `dir` ("" is the root), shared and local-only; a
/// missing directory has none. A shared entry hides a local-only entry of the
/// same kind at its path.
fn children_of(tx: &impl TxRead, dir: &str) -> Result<Vec<EntryInfo>> {
    let mut entries = Vec::new();
    for child in namespace_index::children(tx, dir)? {
        let path = join(dir, &child.name);
        if child.below > 0 {
            entries.push(directory_entry(tx, path.clone())?);
        }
        if child.file_paths > 0 {
            if let Some(entry) = file_entry(tx, &path, child.below > 0)? {
                entries.push(entry);
            }
        }
    }
    let local = local_entries::children(tx, dir)?;
    if !local.is_empty() {
        let shared: std::collections::BTreeSet<_> = entries
            .iter()
            .map(|entry| (entry.path.clone(), entry.kind))
            .collect();
        for child in local {
            let path = join(dir, &child.name);
            let kind = if child.directory {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            if shared.contains(&(path.clone(), kind)) {
                continue;
            }
            if let Some(entry) = local_entries::by_path(tx, &path)? {
                entries.push(EntryInfo::local(&entry));
            }
        }
        entries.sort_by(|left, right| {
            (left.path.as_str(), left.kind).cmp(&(right.path.as_str(), right.kind))
        });
    }
    Ok(entries)
}

fn walk(tx: &impl TxRead, dir: &str, output: &mut Vec<EntryInfo>) -> Result<()> {
    for entry in children_of(tx, dir)? {
        let recurse = entry.kind == EntryKind::Directory;
        let path = entry.path.clone();
        output.push(entry);
        if recurse {
            walk(tx, &path, output)?;
        }
    }
    Ok(())
}

/// Paths of every file shown at or below `dir`.
pub(in crate::core) fn file_paths_below(tx: &impl TxRead, dir: &str) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    walk(tx, dir, &mut entries)?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry.kind == EntryKind::File)
        .map(|entry| entry.path)
        .collect())
}

impl Vault {
    /// Direct children of a directory (`""` or `/` is the root). Files and
    /// directories may share a name; a missing directory lists nothing.
    pub fn list(&self, prefix: &str) -> Result<Vec<EntryInfo>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<EntryInfo>> = (|| {
                let inner = self.lock_inner()?;
                let dir = existing_directory_path(&inner, prefix)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &dir)?;
                children_of(&tx, &dir)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page of direct children, ordered by name, directory before
    /// a same-name file. Limit must be 1..=MAX_PAGE_ENTRIES.
    /// Each call sees the current index: concurrent edits can omit new entries
    /// before the continuation or change entries after it. No snapshot is held
    /// between calls. Retains limit+1 results and one scanned child row; file
    /// contenders, heads and content-unit metadata have separate growing costs.
    pub fn list_page(
        &self,
        directory: &str,
        limit: usize,
        continuation: Option<&EntryContinuation>,
    ) -> Result<EntryPage> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<EntryPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let dir = existing_directory_path(&inner, directory)?;
                let scope = EntryScope::Directory(dir.clone());
                check_scope(inner.vault_id, &scope, continuation)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &dir)?;
                // Select names first; only the entries that make the page are loaded.
                let mut selected = pages::Selection::new(limit);
                // Local-only children first: a shared entry of the same kind replaces them.
                for child in local_entries::children(&tx, &dir)? {
                    let path = join(&dir, &child.name);
                    let kind = if child.directory {
                        EntryKind::Directory
                    } else {
                        EntryKind::File
                    };
                    if continuation.is_some_and(|after| {
                        (path.as_str(), kind) <= (after.after_path.as_str(), after.after_kind)
                    }) {
                        continue;
                    }
                    selected.insert((path.clone(), kind), PageEntry::Local(path));
                }
                namespace_index::visit_children(&tx, &dir, |_, child| {
                    let path = join(&dir, &child.name);
                    for kind in [EntryKind::Directory, EntryKind::File] {
                        if (kind == EntryKind::Directory && child.below == 0)
                            || (kind == EntryKind::File && child.file_paths == 0)
                            || continuation.is_some_and(|after| {
                                (path.as_str(), kind)
                                    <= (after.after_path.as_str(), after.after_kind)
                            })
                        {
                            continue;
                        }
                        let entry = match kind {
                            EntryKind::Directory => PageEntry::Directory(path.clone()),
                            EntryKind::File => PageEntry::File {
                                path: path.clone(),
                                shadowed: child.below > 0,
                            },
                        };
                        selected.insert((path.clone(), kind), entry);
                    }
                    Ok(())
                })?;
                let (chosen, after) = selected.finish();
                let mut entries = Vec::with_capacity(chosen.len());
                for entry in chosen {
                    entries.extend(entry.load(&tx)?);
                }
                Ok(EntryPage {
                    entries,
                    continuation: after.map(|(after_path, after_kind)| EntryContinuation {
                        vault_id: inner.vault_id,
                        scope,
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

    /// Every shown file whose path starts with the literal `prefix` (object
    /// store semantics), sorted by path, with conflict counts.
    pub fn list_file_entries(&self, prefix: &str) -> Result<Vec<EntryInfo>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<EntryInfo>> = (|| {
                let prefix = prefix.trim_start_matches('/');
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                note_scope(&tx, prefix.rsplit_once('/').map_or("", |(p, _)| p))?;
                let mut entries = Vec::new();
                for (_, entry) in tx.all_paths()? {
                    if !entry.path.starts_with(prefix) {
                        continue;
                    }
                    let shadowed = namespace_index::dir_exists(&tx, &entry.path)?;
                    if let Some(info) = file_entry(&tx, &entry.path, shadowed)? {
                        entries.push(info);
                    }
                }
                for entry in local_entries::all(&tx)? {
                    if !entry.is_directory() && entry.path.starts_with(prefix) {
                        entries.push(EntryInfo::local(&entry));
                    }
                }
                entries.sort_by(|left, right| left.path.cmp(&right.path));
                Ok(entries)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page of shown files matching a literal object-key prefix,
    /// sorted by path. Leading slashes are stripped, as in list_file_entries.
    /// Limit and current-view guarantees are the same as list_page. Reads
    /// only the directory the prefix names and the subtrees that can match.
    pub fn list_file_entries_page(
        &self,
        prefix: &str,
        limit: usize,
        continuation: Option<&EntryContinuation>,
    ) -> Result<EntryPage> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<EntryPage> = (|| {
                pages::validate_limit(limit)?;
                let prefix = prefix.trim_start_matches('/');
                let scope = EntryScope::FilePrefix(prefix.to_owned());
                let inner = self.lock_inner()?;
                check_scope(inner.vault_id, &scope, continuation)?;
                let tx = inner.db.read()?;
                note_scope(&tx, prefix.rsplit_once('/').map_or("", |(p, _)| p))?;
                let mut selected = pages::Selection::new(limit);
                for entry in local_entries::all(&tx)? {
                    if !entry.is_directory() && entry.path.starts_with(prefix) {
                        let info = EntryInfo::local(&entry);
                        if entry_after(&info, continuation) {
                            selected.insert(
                                (info.path.clone(), info.kind),
                                (info.path.clone(), Some(info)),
                            );
                        }
                    }
                }
                // A literal prefix names a directory and the start of names in
                // it: only that directory's matching children and what lies
                // below them can match. Names are selected before loading.
                let (directory, names) = prefix.rsplit_once('/').unwrap_or(("", prefix));
                let after = continuation.map(|after| after.after_path.as_str());
                walk_subtree(&tx, directory, names, after, &mut |path, _, file| {
                    if file && after.is_none_or(|after| path > after) {
                        selected
                            .insert((path.to_owned(), EntryKind::File), (path.to_owned(), None));
                    }
                    Ok(())
                })?;
                let (candidates, after) = selected.finish();
                let entries = candidates
                    .into_iter()
                    .map(|(path, local)| {
                        if let Some(entry) = local {
                            return Ok(entry);
                        }
                        let shadowed = namespace_index::dir_exists(&tx, &path)?;
                        file_entry(&tx, &path, shadowed)?.ok_or_else(|| {
                            Error::Corrupted("A live path index entry has no file".into())
                        })
                    })
                    .collect::<Result<_>>()?;
                Ok(EntryPage {
                    entries,
                    continuation: after.map(|(after_path, after_kind)| EntryContinuation {
                        vault_id: inner.vault_id,
                        scope,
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
    /// The scanning implementation, kept to check the walk against.
    #[cfg(test)]
    pub(crate) fn list_file_entries_page_by_scan(
        &self,
        prefix: &str,
        limit: usize,
        continuation: Option<&EntryContinuation>,
    ) -> Result<EntryPage> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<EntryPage> = (|| {
                pages::validate_limit(limit)?;
                let prefix = prefix.trim_start_matches('/');
                let scope = EntryScope::FilePrefix(prefix.to_owned());
                let inner = self.lock_inner()?;
                check_scope(inner.vault_id, &scope, continuation)?;
                let tx = inner.db.read()?;
                note_scope(&tx, prefix.rsplit_once('/').map_or("", |(p, _)| p))?;
                let mut selected = pages::Selection::new(limit);
                for entry in local_entries::all(&tx)? {
                    if !entry.is_directory() && entry.path.starts_with(prefix) {
                        let info = EntryInfo::local(&entry);
                        if entry_after(&info, continuation) {
                            selected.insert(
                                (info.path.clone(), info.kind),
                                (info.path.clone(), Some(info)),
                            );
                        }
                    }
                }
                tx.visit_paths(|_, row| {
                    if row.files.is_empty()
                        || !row.path.starts_with(prefix)
                        || continuation.is_some_and(|after| row.path <= after.after_path)
                    {
                        return Ok(());
                    }
                    // Path rows identify live files. Select their display paths
                    // before loading state and versions outside the bounded page.
                    selected.insert(
                        (row.path.clone(), EntryKind::File),
                        (row.path.clone(), None),
                    );
                    Ok(())
                })?;
                let (candidates, after) = selected.finish();
                let entries = candidates
                    .into_iter()
                    .map(|(path, local)| {
                        if let Some(entry) = local {
                            return Ok(entry);
                        }
                        let shadowed = namespace_index::dir_exists(&tx, &path)?;
                        file_entry(&tx, &path, shadowed)?.ok_or_else(|| {
                            Error::Corrupted("A live path index entry has no file".into())
                        })
                    })
                    .collect::<Result<_>>()?;
                Ok(EntryPage {
                    entries,
                    continuation: after.map(|(after_path, after_kind)| EntryContinuation {
                        vault_id: inner.vault_id,
                        scope,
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

    /// Start a bounded literal-prefix file page strictly after a display path,
    /// even when that path does not exist. Subsequent pages use the returned
    /// value continuation. The scan and current-view guarantees are unchanged.
    pub fn list_file_entries_page_after(
        &self,
        prefix: &str,
        limit: usize,
        after_path: &str,
    ) -> Result<EntryPage> {
        let continuation = {
            let inner = self.lock_inner()?;
            EntryContinuation {
                vault_id: inner.vault_id,
                scope: EntryScope::FilePrefix(prefix.trim_start_matches('/').to_owned()),
                after_path: after_path.to_owned(),
                after_kind: EntryKind::File,
            }
        };
        self.list_file_entries_page(prefix, limit, Some(&continuation))
    }

    /// Return one entry. A directory is preferred over a file of the same name.
    pub fn get_entry_info(&self, path: &str) -> Result<EntryInfo> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let inner = self.lock_inner()?;
            let path = existing_directory_path(&inner, path)?;
            let tx = inner.db.read()?;
            note_lookup(&tx, &path)?;
            if namespace_index::dir_exists(&tx, &path)? {
                return directory_entry(&tx, path);
            }
            let local = local_entries::by_path(&tx, &path)?;
            if let Some(entry) = local.as_ref().filter(|entry| entry.is_directory()) {
                return Ok(EntryInfo::local(entry));
            }
            if let Some(info) = file_entry(&tx, &path, false)? {
                return Ok(info);
            }
            local
                .map(|entry| EntryInfo::local(&entry))
                .ok_or_else(|| Error::not_found(&path))
        })
    }

    /// Every entry of the vault, depth first.
    pub fn list_entries(&self) -> Result<Vec<EntryInfo>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<EntryInfo>> = (|| {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let mut output = Vec::new();
                walk(&tx, "", &mut output)?;
                Ok(output)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// One subtree: the directory itself, then everything below it. A file
    /// path lists just that file.
    pub fn list_entries_in_subtree(&self, path: &str) -> Result<Vec<EntryInfo>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<EntryInfo>> = (|| {
                let inner = self.lock_inner()?;
                let dir = existing_directory_path(&inner, path)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &path)?;
                let mut output = Vec::new();
                if dir.is_empty() {
                    walk(&tx, "", &mut output)?;
                    return Ok(output);
                }
                if directory_exists(&tx, &dir)? {
                    output.push(if namespace_index::dir_exists(&tx, &dir)? {
                        directory_entry(&tx, dir.clone())?
                    } else {
                        EntryInfo::local(&local_entries::by_path(&tx, &dir)?.ok_or_else(|| {
                            Error::Corrupted("A local-only directory vanished while listing".into())
                        })?)
                    });
                    walk(&tx, &dir, &mut output)?;
                } else if let Some(entry) = file_entry(&tx, &dir, false)? {
                    output.push(entry);
                } else if let Some(entry) = local_entries::by_path(&tx, &dir)? {
                    output.push(EntryInfo::local(&entry));
                }
                Ok(output)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page of a subtree, ordered by path and then entry kind.
    ///
    /// A non-root directory includes itself and descendants; a regular file
    /// includes only itself. A directory shadows a same-path file at the scope
    /// root, as in list_entries_in_subtree. The page retains at most limit+1
    /// result values while visiting encrypted path rows.
    pub fn list_entries_in_subtree_page(
        &self,
        path: &str,
        limit: usize,
        continuation: Option<&EntryContinuation>,
    ) -> Result<EntryPage> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<EntryPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let directory = existing_directory_path(&inner, path)?;
                let scope = EntryScope::Subtree(directory.clone());
                check_scope(inner.vault_id, &scope, continuation)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &path)?;
                let root_is_directory = directory_exists(&tx, &directory)?;
                // Only the subtree is read; entries are loaded after selection.
                let mut chosen = pages::Selection::new(limit);
                let after = continuation.map(|after| (after.after_path.as_str(), after.after_kind));
                // Local-only entries first: a shared entry at the same path replaces them.
                for entry in local_entries::all(&tx)? {
                    let info = EntryInfo::local(&entry);
                    if subtree_contains(&directory, &info.path)
                        && !(root_is_directory
                            && !directory.is_empty()
                            && info.path == directory
                            && info.kind == EntryKind::File)
                        && after.is_none_or(|after| (info.path.as_str(), info.kind) > after)
                    {
                        chosen.insert((info.path.clone(), info.kind), PageEntry::Ready(info));
                    }
                }
                let mut consider = |path: &str, kind: EntryKind, entry: PageEntry| {
                    if after.is_none_or(|after| (path, kind) > after) {
                        chosen.insert((path.to_owned(), kind), entry);
                    }
                };
                if directory.is_empty() || namespace_index::dir_exists(&tx, &directory)? {
                    if !directory.is_empty() {
                        consider(
                            &directory,
                            EntryKind::Directory,
                            PageEntry::Directory(directory.clone()),
                        );
                    }
                    walk_subtree(
                        &tx,
                        &directory,
                        "",
                        after.map(|(path, _)| path),
                        &mut |path, below, file| {
                            if below {
                                consider(
                                    path,
                                    EntryKind::Directory,
                                    PageEntry::Directory(path.to_owned()),
                                );
                            }
                            if file {
                                consider(
                                    path,
                                    EntryKind::File,
                                    PageEntry::File {
                                        path: path.to_owned(),
                                        shadowed: below,
                                    },
                                );
                            }
                            Ok(())
                        },
                    )?;
                }
                if !directory.is_empty() && !root_is_directory {
                    // A regular file is its own subtree.
                    consider(
                        &directory,
                        EntryKind::File,
                        PageEntry::File {
                            path: directory.clone(),
                            shadowed: false,
                        },
                    );
                }
                let (picked, last) = chosen.finish();
                let mut entries = Vec::with_capacity(picked.len());
                for entry in picked {
                    entries.extend(entry.load(&tx)?);
                }
                Ok(EntryPage {
                    entries,
                    continuation: last.map(|(after_path, after_kind)| EntryContinuation {
                        vault_id: inner.vault_id,
                        scope,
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
    /// The scanning implementation, kept to check the walk against.
    #[cfg(test)]
    pub(crate) fn list_entries_in_subtree_page_by_scan(
        &self,
        path: &str,
        limit: usize,
        continuation: Option<&EntryContinuation>,
    ) -> Result<EntryPage> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<EntryPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                let directory = existing_directory_path(&inner, path)?;
                let scope = EntryScope::Subtree(directory.clone());
                check_scope(inner.vault_id, &scope, continuation)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &path)?;
                let root_is_directory = directory_exists(&tx, &directory)?;
                let mut selected = pages::Selection::new(limit);
                // Local-only entries first: a shared entry at the same path replaces them.
                for entry in local_entries::all(&tx)? {
                    let info = EntryInfo::local(&entry);
                    if subtree_contains(&directory, &info.path)
                        && !(root_is_directory
                            && !directory.is_empty()
                            && info.path == directory
                            && info.kind == EntryKind::File)
                        && continuation.is_none_or(|after| {
                            (info.path.as_str(), info.kind)
                                > (after.after_path.as_str(), after.after_kind)
                        })
                    {
                        selected.insert((info.path.clone(), info.kind), info);
                    }
                }
                {
                    let mut insert_directory = |path: &str| -> Result<()> {
                        if subtree_contains(&directory, path)
                            && continuation.is_none_or(|after| {
                                (path, EntryKind::Directory)
                                    > (after.after_path.as_str(), after.after_kind)
                            })
                        {
                            let entry = directory_entry(&tx, path.to_owned())?;
                            selected.insert((entry.path.clone(), entry.kind), entry);
                        }
                        Ok(())
                    };
                    tx.visit_paths(|_, row| {
                        for (index, _) in row.path.match_indices('/') {
                            insert_directory(&row.path[..index])?;
                        }
                        if !row.directories.is_empty() {
                            insert_directory(&row.path)?;
                        }
                        Ok(())
                    })?;
                }
                tx.visit_paths(|_, row| {
                    if !subtree_contains(&directory, &row.path)
                        || (!directory.is_empty() && row.path == directory && root_is_directory)
                        || continuation.is_some_and(|after| {
                            (row.path.as_str(), EntryKind::File)
                                <= (after.after_path.as_str(), after.after_kind)
                        })
                    {
                        return Ok(());
                    }
                    let shadowed = namespace_index::dir_exists(&tx, &row.path)?;
                    if let Some(entry) = file_entry(&tx, &row.path, shadowed)? {
                        selected.insert((entry.path.clone(), entry.kind), entry);
                    }
                    Ok(())
                })?;
                Ok(finish_page(selected, inner.vault_id, scope))
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.entries.len() as u64);
            }
            result
        })
    }

    /// Direct children of an existing directory.
    pub fn list_directory(&self, path: &str) -> Result<Vec<EntryInfo>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<EntryInfo>> = (|| {
                let inner = self.lock_inner()?;
                let dir = existing_directory_path(&inner, path)?;
                let tx = inner.db.read()?;
                note_scope(&tx, &path)?;
                if !directory_exists(&tx, &dir)? {
                    return Err(if file_exists(&tx, &dir)? {
                        Error::NotDirectory
                    } else {
                        Error::not_found(&dir)
                    });
                }
                children_of(&tx, &dir)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Create an empty directory by publishing an explicit directory entry; it
    /// exists on every device. Its parent must exist. A directory that already
    /// exists, explicitly or through files below it, is an error.
    pub fn create_directory(&self, path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::CreateDirectory, || {
            self.create_directory_with_publish(path, Publish::Rules)
        })
    }

    /// Like [`Self::create_directory`]; [`Publish::Force`] publishes a
    /// directory that the local-only rules would keep on this device.
    pub fn create_directory_with_publish(&self, path: &str, publish: Publish) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::CreateDirectory, || {
            let mut inner = self.lock_inner()?;
            let path = destination_path(&inner, path)?;
            {
                let tx = inner.db.read()?;
                if directory_exists(&tx, &path)? || file_exists(&tx, &path)? {
                    return Err(Error::already_exists(&path));
                }
                let (parent, _) = namespace_index::split_parent(&path);
                if !directory_exists(&tx, parent)? {
                    return Err(if file_exists(&tx, parent)? {
                        Error::NotDirectory
                    } else {
                        Error::not_found(parent)
                    });
                }
            }
            if inner.places_local_only(&path, true, publish)? {
                return inner.local_create_directory(&path);
            }
            let record =
                inner.new_path_record(path, VersionBody::Directory(DirectoryBody::default()))?;
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(())
        })
    }

    /// Remove an empty directory, testing and publishing atomically.
    ///
    /// Existing children cause `Error::DirectoryNotEmpty`; unlike recursive
    /// removal this never publishes tombstones for any files. Every explicit
    /// directory entry at the path is tombstoned.
    pub fn remove_empty_directory(&self, path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let (records, local) = {
                let tx = inner.db.read()?;
                if !directory_exists(&tx, &path)? {
                    return Err(if file_exists(&tx, &path)? {
                        Error::NotDirectory
                    } else {
                        Error::not_found(&path)
                    });
                }
                if !children_of(&tx, &path)?.is_empty() {
                    return Err(Error::DirectoryNotEmpty);
                }
                (
                    directory_tombstones(&tx, &path)?,
                    local_entries::by_path(&tx, &path)?
                        .filter(LocalEntry::is_directory)
                        .into_iter()
                        .collect::<Vec<_>>(),
                )
            };
            inner.commit(records)?;
            inner.local_remove(&local)?;
            Ok(())
        })
    }

    /// Remove a directory: one tombstone per file below it and per explicit
    /// directory entry at or below it, published as one batch.
    pub fn remove_directory(&self, path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let (records, local) = {
                let tx = inner.db.read()?;
                if !directory_exists(&tx, &path)? {
                    return Err(if file_exists(&tx, &path)? {
                        Error::NotDirectory
                    } else {
                        Error::not_found(&path)
                    });
                }
                let mut files = Vec::new();
                walk(&tx, &path, &mut files)?;
                let mut records = Vec::new();
                for entry in files
                    .into_iter()
                    .filter(|entry| entry.kind == EntryKind::File)
                {
                    for live in live_files_at(&tx, &entry.path)? {
                        records.push(IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            live.file,
                            live.state.heads.clone(),
                            entry.path.clone(),
                            VersionBody::FileTombstone,
                        )?));
                    }
                }
                for directory in directory_paths(&tx, &path)? {
                    records.extend(directory_tombstones(&tx, &directory)?);
                }
                (records, local_entries::subtree(&tx, &path)?)
            };
            inner.commit(records)?;
            inner.local_remove(&local)?;
            Ok(())
        })
    }

    /// Rename a directory: one path-changing version per file and explicit
    /// directory entry below it, all in one batch. `overwrite` replaces only an
    /// empty destination directory.
    pub fn rename_directory(&self, source: &str, destination: &str, overwrite: bool) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Move, || {
            let mut inner = self.lock_inner()?;
            let source = existing_path(&inner, source)?;
            let destination = super::destination_path(&inner, destination)?;
            if destination.starts_with(&format!("{source}/")) {
                return Err(Error::invalid_path(&destination));
            }
            let (records, replaced, local_moving) = {
                let tx = inner.db.read()?;
                if !directory_exists(&tx, &source)? {
                    return Err(if file_exists(&tx, &source)? {
                        Error::NotDirectory
                    } else {
                        Error::not_found(&source)
                    });
                }
                if source == destination {
                    return Ok(());
                }
                if file_exists(&tx, &destination)? {
                    return Err(if overwrite {
                        Error::NotDirectory
                    } else {
                        Error::already_exists(&destination)
                    });
                }
                let mut records = Vec::new();
                let mut replaced = Vec::new();
                if directory_exists(&tx, &destination)? {
                    if !overwrite {
                        return Err(Error::already_exists(&destination));
                    }
                    if !children_of(&tx, &destination)?.is_empty() {
                        return Err(Error::DirectoryNotEmpty);
                    }
                    records.extend(directory_tombstones(&tx, &destination)?);
                    replaced.extend(local_entries::by_path(&tx, &destination)?);
                }
                let (parent, _) = namespace_index::split_parent(&destination);
                if !directory_exists(&tx, parent)? {
                    return Err(Error::not_found(parent));
                }
                // Capture every local-only member before any shared or local
                // transaction can commit, including the finite audit budget.
                let local_moving = local_entries::subtree(&tx, &source)?;
                for entry in &local_moving {
                    let target = format!("{destination}{}", &entry.path[source.len()..]);
                    note_tree_move(&tx, entry.id, &entry.path, &target, &source, &destination)?;
                }
                let mut entries = Vec::new();
                walk(&tx, &source, &mut entries)?;
                for entry in entries
                    .into_iter()
                    .filter(|entry| entry.kind == EntryKind::File)
                {
                    let target = format!("{destination}{}", &entry.path[source.len()..]);
                    for live in live_files_at(&tx, &entry.path)? {
                        note_tree_move(
                            &tx,
                            live.file,
                            &entry.path,
                            &target,
                            &source,
                            &destination,
                        )?;
                        let body = live.body()?.clone();
                        records.push(IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            live.file,
                            live.state.heads.clone(),
                            target.clone(),
                            VersionBody::Content(body),
                        )?));
                    }
                }
                for directory in directory_paths(&tx, &source)? {
                    let target = format!("{destination}{}", &directory[source.len()..]);
                    for (file, state) in live_dirs_at(&tx, &directory)? {
                        note_tree_move(&tx, file, &directory, &target, &source, &destination)?;
                        let body = directory_body(&tx, &state)?;
                        records.push(IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            file,
                            state.heads,
                            target.clone(),
                            VersionBody::Directory(body),
                        )?));
                    }
                }
                (records, replaced, local_moving)
            };
            inner.commit(records)?;
            // Local-only entries keep their state: they move with the directory.
            inner.local_rename_subtree(&source, &destination, &replaced, local_moving)?;
            Ok(())
        })
    }
}

/// Visit the descendants of `directory` whose first name below it starts
/// with `names`, depth first: each path, whether entries lie below it and
/// whether a file lives at it. A subtree that lies wholly before `after` is
/// not read.
fn walk_subtree(
    tx: &impl TxRead,
    directory: &str,
    names: &str,
    after: Option<&str>,
    visit: &mut dyn FnMut(&str, bool, bool) -> Result<()>,
) -> Result<()> {
    let mut below = Vec::new();
    namespace_index::visit_children(tx, directory, |_, child| {
        if !child.name.starts_with(names) {
            return Ok(());
        }
        let path = super::local_only::join(directory, &child.name);
        visit(&path, child.below > 0, child.file_paths > 0)?;
        if child.below > 0 {
            below.push(path);
        }
        Ok(())
    })?;
    for path in below {
        let inside = format!("{path}/");
        if after.is_some_and(|after| inside.as_str() < after && !after.starts_with(&inside)) {
            continue;
        }
        walk_subtree(tx, &path, "", after, visit)?;
    }
    Ok(())
}

fn subtree_contains(root: &str, path: &str) -> bool {
    root.is_empty()
        || path == root
        || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

#[cfg(all(test, feature = "work-metrics"))]
mod page_work_tests {
    use crate::core::{Result, Vault};

    #[test]
    fn directory_page_loads_only_the_entries_it_returns() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let mut written = 0;
        let mut reads = Vec::new();
        for count in [2_000, 4_000] {
            while written < count {
                vault.write_file(&format!("dir/{written:05}"), b"x")?;
                written += 1;
            }
            // Measure a settled vault: rows still waiting to publish vary
            // with machine load, not with the listing.
            vault.flush_pending_records()?;
            let first = vault.list_page("dir", 10, None)?;
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let page = vault.list_page("dir", 10, first.continuation.as_ref())?;
            let work = measurement.finish();
            assert_eq!(
                page.entries.first().map(|entry| entry.path.as_str()),
                Some("dir/00010")
            );
            assert_eq!(page.entries.len(), 10);
            reads.push(work.metadata_point_row_read_count);
        }
        // Each returned file loads about ten rows; the scan itself loads none.
        assert!(reads[0] <= 10 * 16, "point rows {reads:?}");
        assert_eq!(reads[0], reads[1], "point rows {reads:?}");
        Ok(())
    }
}

#[cfg(test)]
mod walk_tests {
    use super::{EntryContinuation, EntryInfo, EntryPage};
    use crate::core::{Result, Vault};

    fn pages(
        mut page: impl FnMut(Option<&EntryContinuation>) -> Result<EntryPage>,
    ) -> Result<Vec<EntryInfo>> {
        let mut after = None;
        let mut entries = Vec::new();
        for _ in 0..10_000 {
            let next = page(after.as_ref())?;
            entries.extend(next.entries);
            after = next.continuation;
            if after.is_none() {
                return Ok(entries);
            }
        }
        panic!("pages did not end");
    }

    fn tree(vault: &Vault) -> Result<()> {
        for path in [
            "doc",
            "docs/a",
            "docs/ab",
            "docs/deep/b",
            "docs/deep/c/d",
            "docs2/a",
            "other",
            "z/y/x",
            "z/yy",
            "a b/c",
            "docs/._local",
        ] {
            vault.write_file(path, path.as_bytes())?;
        }
        vault.create_directory("empty")?;
        vault.create_directory("docs/empty")?;
        vault.create_directory("empty/inner")?;
        Ok(())
    }

    #[test]
    fn prefix_and_subtree_walks_page_exactly_like_the_scan() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        tree(&vault)?;
        for prefix in [
            "",
            "d",
            "doc",
            "docs",
            "docs/",
            "docs/a",
            "docs/d",
            "docs/deep/",
            "docs//",
            "docs/../",
            "z/y",
            "absent",
            "a b/",
        ] {
            for limit in [1, 3, 1000] {
                let walked = pages(|after| vault.list_file_entries_page(prefix, limit, after))?;
                let scanned =
                    pages(|after| vault.list_file_entries_page_by_scan(prefix, limit, after))?;
                assert_eq!(walked, scanned, "prefix {prefix:?} limit {limit}");
            }
            for start in ["", "docs/aa", "docs/deep/bz", "zz", "missing"] {
                let walked = vault.list_file_entries_page_after(prefix, 2, start)?;
                let continuation = walked.continuation.clone();
                let scanned = {
                    let inner = vault.lock_inner()?;
                    super::EntryContinuation {
                        vault_id: inner.vault_id,
                        scope: super::EntryScope::FilePrefix(prefix.to_owned()),
                        after_path: start.to_owned(),
                        after_kind: super::EntryKind::File,
                    }
                };
                let expected = vault.list_file_entries_page_by_scan(prefix, 2, Some(&scanned))?;
                assert_eq!(
                    walked.entries, expected.entries,
                    "prefix {prefix:?} after {start:?}"
                );
                assert_eq!(continuation, expected.continuation);
            }
        }
        for path in ["", "docs", "docs/deep", "empty", "doc", "z", "absent"] {
            for limit in [1, 3, 1000] {
                let walked = pages(|after| vault.list_entries_in_subtree_page(path, limit, after));
                let scanned =
                    pages(|after| vault.list_entries_in_subtree_page_by_scan(path, limit, after));
                match (walked, scanned) {
                    (Ok(walked), Ok(scanned)) => {
                        assert_eq!(walked, scanned, "subtree {path:?} limit {limit}")
                    }
                    (Err(walked), Err(scanned)) => {
                        assert_eq!(walked.to_string(), scanned.to_string())
                    }
                    (walked, scanned) => panic!("subtree {path:?}: {walked:?} vs {scanned:?}"),
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn a_prefix_page_reads_the_same_rows_whatever_lies_elsewhere() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        for index in 0..20 {
            vault.write_file(&format!("a/{index:02}"), b"x")?;
        }
        let measure = |vault: &Vault| -> Result<(u64, usize)> {
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let page = vault.list_file_entries_page("a/", 10, None)?;
            let work = measurement.finish();
            Ok((work.metadata_scan_row_read_count, page.entries.len()))
        };
        let before = measure(&vault)?;
        for index in 0..10_000 {
            vault.write_file(&format!("b/{index:05}"), b"y")?;
        }
        let after = measure(&vault)?;
        assert_eq!(before.1, 10);
        assert_eq!(before, after);
        Ok(())
    }
}
