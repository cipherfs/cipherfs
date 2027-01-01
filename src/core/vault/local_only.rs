//! Local-only entries: files and directories that stay on the device that
//! created them.
//!
//! A new entry is local-only when its parent directory is, or when it matches
//! the gitignore-syntax rules of the shared policy, this device and the
//! in-tree rule files. The decision is made once, at creation. Local-only
//! entries live in their own tables (`FORMAT.md` section 5.5), have a single
//! version, and never appear in the signed log, snapshots, upload
//! inventories, retention, history or conflict views. Their content units sit
//! in the local content store with locally maintained references.

use super::local_only_matcher::{self as matcher, Compiled, Layers};
use super::*;
use crate::core::storage::local_entries::{self as entries, LocalEntry};
use crate::core::storage::namespace_index;
use ignore::gitignore::Gitignore;

/// Largest in-tree rule file that is read; a larger file is ignored.
const MAX_RULE_FILE_BYTES: u64 = 1024 * 1024;

/// Whether a creation follows the local-only rules or bypasses them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Publish {
    /// Apply the local-only rules: a matching new entry stays on this device.
    #[default]
    Rules,
    /// Publish the new entry whatever the rules say, like `git add -f`.
    Force,
}

/// Compiled rule layers, rebuilt when their source changes.
#[derive(Default)]
pub(super) struct RuleCache {
    policy: Option<Compiled>,
    local: Option<Compiled>,
    trees: HashMap<String, TreeRules>,
}

struct TreeRules {
    /// Current version of each configured rule file name, `None` when absent.
    sources: Vec<Option<VersionId>>,
    rules: Option<Arc<Gitignore>>,
}

impl RuleCache {
    pub(super) fn forget_local(&mut self) {
        self.local = None;
    }
}

/// A file at a path, in whichever layer holds it.
pub(super) enum Located {
    Shared(LiveFile),
    Local(LocalEntry),
}

impl Located {
    pub(super) fn body(&self) -> Result<&ContentBody> {
        match self {
            Self::Shared(live) => live.body(),
            Self::Local(entry) => entry
                .body
                .as_ref()
                .ok_or_else(|| Error::Corrupted("A local-only file has no content".into())),
        }
    }
}

/// Proper ancestors of `path`, shallowest first: `a/b/c` gives `a`, `a/b`.
pub(super) fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .map(move |(index, _)| &path[..index])
}

pub(super) fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

/// Whether a local-only directory is the only directory at `path`.
fn active_local_directory(tx: &impl TxRead, path: &str) -> Result<bool> {
    Ok(
        entries::by_path(tx, path)?.is_some_and(|entry| entry.is_directory())
            && !namespace_index::dir_exists(tx, path)?,
    )
}

/// Create the missing local-only directories above `path`.
pub(super) fn ensure_local_parents(tx: &WriteTx<'_>, path: &str, now_ms: u64) -> Result<()> {
    for ancestor in ancestors(path) {
        if namespace_index::dir_exists(tx, ancestor)? {
            continue;
        }
        match entries::by_path(tx, ancestor)? {
            Some(entry) if entry.is_directory() => continue,
            Some(_) => return Err(Error::NotDirectory),
            None => {}
        }
        if live_file(tx, ancestor)?.is_some() {
            return Err(Error::NotDirectory);
        }
        entries::put(
            tx,
            &LocalEntry {
                path: ancestor.to_owned(),
                id: FileId::random(),
                body: None,
                revision: 1,
                created_ms: now_ms,
            },
        )?;
    }
    Ok(())
}

impl VaultInner {
    /// The file shown at `path`: a shared file first, then a local-only file.
    pub(super) fn locate_file(&self, path: &str) -> Result<Option<Located>> {
        let tx = self.db.read()?;
        if let Some(live) = live_file(&tx, path)? {
            crate::core::audit::scope::observe(
                Some(live.file),
                Some(live.current.record.id),
                None,
                live.current.record.content().map(|b| b.size),
            );
            return Ok(Some(Located::Shared(live)));
        }
        let entry = entries::by_path(&tx, path)?.filter(|entry| !entry.is_directory());
        if let Some(entry) = entry.as_ref() {
            crate::core::audit::scope::observe(
                Some(entry.id),
                Some(entry.version()),
                None,
                entry.body.as_ref().map(|b| b.size),
            );
        }
        if entry.is_none() {
            super::directories::note_parent(&tx, path)?;
        }
        Ok(entry.map(Located::Local))
    }

    /// Like [`Self::locate_file`], with the errors of a missing file or a directory.
    pub(super) fn locate_or_not_found(&self, path: &str) -> Result<Located> {
        match self.locate_file(path)? {
            Some(located) => Ok(located),
            None if self.directory_exists(path)? => Err(Error::IsDirectory),
            None => Err(Error::not_found(path)),
        }
    }

    /// Whether a shared or local-only directory exists at `path`.
    pub(super) fn directory_exists(&self, path: &str) -> Result<bool> {
        let tx = self.db.read()?;
        directory_exists(&tx, path)
    }

    /// Metadata of a local-only file.
    pub(super) fn local_file_info(&self, entry: &LocalEntry) -> Result<FileInfo> {
        let body = entry
            .body
            .as_ref()
            .ok_or_else(|| Error::Corrupted("A local-only file has no content".into()))?;
        crate::core::audit::scope::observe(
            Some(entry.id),
            Some(entry.version()),
            None,
            Some(body.size),
        );
        Ok(FileInfo {
            path: entry.path.clone(),
            file: entry.id,
            version: entry.version(),
            size: body.size,
            mtime_ns: body.mtime_ns,
            executable: body.executable,
            // Scheme 1 is the only content scheme; it uses XChaCha20-Poly1305.
            encryption: crate::core::crypto::EncryptionAlgorithm::XChaCha20Poly1305,
            heads: Vec::new(),
            conflict_count: 0,
            local_only: true,
            content_type: body.content_type.clone(),
            attributes: body.attributes.clone(),
        })
    }

    /// Whether a new entry at `path` is created local-only.
    pub(super) fn creates_local_only(&mut self, path: &str, is_directory: bool) -> Result<bool> {
        {
            let tx = self.db.read()?;
            for ancestor in ancestors(path) {
                if active_local_directory(&tx, ancestor)? {
                    return Ok(true);
                }
            }
        }
        self.matches_rules(path, is_directory)
    }

    /// Placement of a creation: forced publication skips every rule.
    pub(super) fn places_local_only(
        &mut self,
        path: &str,
        is_directory: bool,
        publish: Publish,
    ) -> Result<bool> {
        if publish == Publish::Force {
            return Ok(false);
        }
        self.creates_local_only(path, is_directory)
    }

    fn matches_rules(&mut self, path: &str, is_directory: bool) -> Result<bool> {
        let policy_lines = &self.membership.vault_policy.local_only_patterns;
        if self
            .rules
            .policy
            .as_ref()
            .is_none_or(|compiled| &compiled.lines != policy_lines)
        {
            self.rules.policy = Some(Compiled::new(policy_lines.clone()));
        }
        if self.rules.local.is_none() {
            self.rules.local = Some(Compiled::new(self.db.local_only_patterns()?));
        }
        let names = self.membership.vault_policy.local_only_rule_files.clone();
        let mut trees = Vec::new();
        if !names.is_empty() {
            let mut directories = vec![""];
            directories.extend(ancestors(path));
            for directory in directories {
                if let Some(rules) = self.tree_rules(directory, &names)? {
                    trees.push((directory.to_owned(), rules));
                }
            }
        }
        let (Some(policy), Some(local)) = (&self.rules.policy, &self.rules.local) else {
            return Ok(false);
        };
        let layers = Layers {
            policy: &policy.rules,
            local: &local.rules,
            trees: &trees,
        };
        Ok(layers.is_ignored(path, is_directory))
    }

    /// Rules of the rule files in one directory, rebuilt when a file's current
    /// version changed. A file that is not held locally fails the creation
    /// rather than letting a local-only entry be published unknowingly.
    fn tree_rules(&mut self, directory: &str, names: &[String]) -> Result<Option<Arc<Gitignore>>> {
        let files: Vec<Option<LiveFile>> = {
            let tx = self.db.read()?;
            names
                .iter()
                .map(|name| live_file(&tx, &join(directory, name)))
                .collect::<Result<_>>()?
        };
        let sources: Vec<Option<VersionId>> = files
            .iter()
            .map(|file| file.as_ref().map(|live| live.current.record.id))
            .collect();
        if sources.iter().all(Option::is_none) {
            self.rules.trees.remove(directory);
            return Ok(None);
        }
        if let Some(cached) = self.rules.trees.get(directory) {
            if cached.sources == sources {
                return Ok(cached.rules.clone());
            }
        }
        let mut lines = Vec::new();
        let mut readable = true;
        for live in files.iter().flatten() {
            match self.read_rule_file(live.body()?)? {
                Some(text) => lines.extend(text.lines().map(str::to_owned)),
                None => readable = false,
            }
        }
        let rules = (readable && !lines.is_empty())
            .then(|| Arc::new(matcher::compile(lines.iter().map(String::as_str))));
        self.rules.trees.insert(
            directory.to_owned(),
            TreeRules {
                sources,
                rules: rules.clone(),
            },
        );
        Ok(rules)
    }

    /// The text of a rule file; `None` when it is too large or not UTF-8.
    fn read_rule_file(&self, body: &ContentBody) -> Result<Option<String>> {
        if body.size > MAX_RULE_FILE_BYTES {
            return Ok(None);
        }
        let keys = self.unit_keys(body)?;
        let mut text = Vec::with_capacity(body.size as usize);
        for (index, unit) in body.units.iter().enumerate() {
            if !self.cas.has_cached_chunk(&unit.id)? {
                return Err(Error::ContentUnavailable);
            }
            text.extend_from_slice(&read_unit(&self.cas, body, index, &keys)?);
        }
        Ok(String::from_utf8(text).ok())
    }

    /// Create a local-only entry and its owned occurrences in one transaction.
    pub(super) fn local_create_file(
        &mut self,
        path: &str,
        body: ContentBody,
    ) -> Result<LocalEntry> {
        self.local_create_file_inner(path, body, None, &[])
    }

    pub(super) fn local_create_file_with_packs(
        &mut self,
        path: &str,
        body: ContentBody,
        file: FileId,
        packs: &super::remote_packs::WritePackBatch,
        staged_hashes: &[[u8; 32]],
    ) -> Result<LocalEntry> {
        self.local_create_file_inner(path, body, Some((file, packs)), staged_hashes)
    }

    fn local_create_file_inner(
        &mut self,
        path: &str,
        body: ContentBody,
        staging: Option<(FileId, &super::remote_packs::WritePackBatch)>,
        staged_hashes: &[[u8; 32]],
    ) -> Result<LocalEntry> {
        self.require_enrollment_anchor()?;
        let entry = LocalEntry {
            path: path.to_owned(),
            id: staging.map_or_else(|| self.new_local_file_id(path), |(file, _)| file),
            body: Some(body),
            revision: 1,
            created_ms: self.clock.now_ms(),
        };
        let tx = self.db.write()?;
        ensure_local_parents(&tx, path, entry.created_ms)?;
        if directory_exists(&tx, path)? || entries::path_exists(&tx, path)? {
            return Err(Error::already_exists(path));
        }
        entries::put(&tx, &entry)?;
        if let Some((_, packs)) = staging {
            packs.record(&tx)?;
        }
        if !staged_hashes.is_empty() {
            self.cas.publish_staged_locations(&tx, staged_hashes)?;
        }
        tx.commit()?;
        Ok(entry)
    }

    pub(super) fn new_local_file_id(&self, path: &str) -> FileId {
        super::handles::reserved_identity(self, path)
            .map(|(file, _)| file)
            .unwrap_or_else(FileId::random)
    }

    /// Entry storage owns both sides of a replacement's occurrence delta.
    pub(super) fn local_replace_body(
        &mut self,
        entry: &LocalEntry,
        body: ContentBody,
    ) -> Result<LocalEntry> {
        self.local_replace_with_publication(entry, body, &[], None, || {})
    }

    pub(super) fn local_replace_with_publication(
        &mut self,
        entry: &LocalEntry,
        body: ContentBody,
        staged_hashes: &[[u8; 32]],
        packs: Option<&super::remote_packs::WritePackBatch>,
        published: impl FnOnce(),
    ) -> Result<LocalEntry> {
        self.require_enrollment_anchor()?;
        let mut next = entry.clone();
        next.body = Some(body);
        next.revision += 1;
        let tx = self.db.write()?;
        entries::put(&tx, &next)?;
        if !staged_hashes.is_empty() {
            self.cas.publish_staged_locations(&tx, staged_hashes)?;
        }
        if let Some(packs) = packs {
            packs.record(&tx)?;
        }
        tx.commit()?;
        published();
        Ok(next)
    }

    /// Move a local-only entry, replacing `replaced` entries at the destination.
    /// The entry stays local-only whatever the rules say about the new path.
    pub(super) fn local_move(
        &mut self,
        entry: &LocalEntry,
        new_path: &str,
        replaced: &[LocalEntry],
    ) -> Result<()> {
        self.require_enrollment_anchor()?;
        let mut moved = entry.clone();
        moved.path = new_path.to_owned();
        moved.revision += 1;
        let now_ms = self.clock.now_ms();
        let tx = self.db.write()?;
        for old in replaced {
            remove_present(&tx, old)?;
        }
        entries::remove(&tx, entry)?;
        ensure_local_parents(&tx, new_path, now_ms)?;
        entries::put(&tx, &moved)?;
        tx.commit()?;
        Ok(())
    }

    /// Create an empty local-only directory; its parent exists.
    pub(super) fn local_create_directory(&mut self, path: &str) -> Result<()> {
        self.require_enrollment_anchor()?;
        let tx = self.db.write()?;
        entries::put(
            &tx,
            &LocalEntry {
                path: path.to_owned(),
                id: FileId::random(),
                body: None,
                revision: 1,
                created_ms: self.clock.now_ms(),
            },
        )?;
        tx.commit()
    }

    /// Move every local-only entry at or below `source` to `destination`,
    /// replacing `replaced` entries there.
    pub(super) fn local_rename_subtree(
        &mut self,
        source: &str,
        destination: &str,
        replaced: &[LocalEntry],
        mut moving: Vec<LocalEntry>,
    ) -> Result<()> {
        self.require_enrollment_anchor()?;
        if moving.is_empty() && replaced.is_empty() {
            return Ok(());
        }
        let now_ms = self.clock.now_ms();
        let tx = self.db.write()?;
        for old in replaced {
            remove_present(&tx, old)?;
        }
        for old in &moving {
            entries::remove(&tx, old)?;
        }
        moving.sort_by_key(|entry| entry.path.len());
        for mut entry in moving {
            entry.path = format!("{destination}{}", &entry.path[source.len()..]);
            entry.revision += 1;
            ensure_local_parents(&tx, &entry.path, now_ms)?;
            entries::put(&tx, &entry)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete entries and release the references of their content.
    pub(super) fn local_remove(&mut self, removed: &[LocalEntry]) -> Result<()> {
        self.require_enrollment_anchor()?;
        if removed.is_empty() {
            return Ok(());
        }
        let tx = self.db.write()?;
        for entry in removed {
            remove_present(&tx, entry)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Hashes of every unit that local-only files reference.
    pub(super) fn local_unit_hashes(&self) -> Result<Vec<[u8; 32]>> {
        crate::core::storage::reference_store::local_hashes(&self.db.read()?)
    }

    /// A published entry wins over a local-only entry at the same path: files
    /// are released, directories merge.
    pub(super) fn stage_shadowed_local(
        &self,
        tx: &WriteTx<'_>,
        files: &[FileId],
    ) -> Result<Vec<[u8; 32]>> {
        let released = {
            if tx.range_raw(Table::LocalPaths, &[], None, 1)?.is_empty() {
                return Ok(Vec::new());
            }
            let mut released = Vec::new();
            for file in files {
                let Some(state) = tx.file_state(file)? else {
                    continue;
                };
                if !state.deleted {
                    shadowed_by(tx, &state.path, &mut released)?;
                }
            }
            released
        };
        self.stage_remove_shadowed_local(tx, &unique(released))
    }

    /// Full sweep after the shared namespace was rebuilt wholesale.
    pub(super) fn stage_all_shadowed_local(&self, tx: &WriteTx<'_>) -> Result<Vec<[u8; 32]>> {
        let released = {
            if tx.range_raw(Table::LocalPaths, &[], None, 1)?.is_empty() {
                return Ok(Vec::new());
            }
            let mut released = Vec::new();
            for entry in entries::all(tx)? {
                shadowed_by(tx, &entry.path, &mut released)?;
            }
            released
        };
        self.stage_remove_shadowed_local(tx, &unique(released))
    }

    fn stage_remove_shadowed_local(
        &self,
        tx: &WriteTx<'_>,
        entries: &[LocalEntry],
    ) -> Result<Vec<[u8; 32]>> {
        let hashes = entries
            .iter()
            .filter_map(|entry| entry.body.as_ref())
            .flat_map(|body| body.units.iter().map(|unit| unit.id))
            .collect::<Vec<_>>();
        for entry in entries {
            remove_present(tx, entry)?;
        }
        self.cas.stage_discard_unreferenced_chunks(tx, &hashes)
    }

    pub(super) fn finish_shadowed_local(&self, hashes: &[[u8; 32]]) {
        if self.cas.finish_discarded_chunks(hashes).is_err() {
            tracing::warn!(
                error_code = "shadowed_local_cache_cleanup_failed",
                "Replaced local entries retain unowned cache data until maintenance"
            );
        }
    }
}

/// Remove an entry that is still stored; a repeated removal changes nothing,
/// so its content references are released exactly once.
fn remove_present(tx: &WriteTx<'_>, entry: &LocalEntry) -> Result<bool> {
    if entries::by_id(tx, &entry.id)?.is_none() {
        return Ok(false);
    }
    entries::remove(tx, entry)?;
    Ok(true)
}

fn unique(mut entries: Vec<LocalEntry>) -> Vec<LocalEntry> {
    entries.sort_by(|left, right| left.id.0.cmp(&right.id.0));
    entries.dedup_by(|left, right| left.id == right.id);
    entries
}

/// Collect the local-only entries that a shared entry at `path` replaces.
fn shadowed_by(tx: &impl TxRead, path: &str, released: &mut Vec<LocalEntry>) -> Result<()> {
    let shared_file = live_file(tx, path)?.is_some();
    let shared_directory = namespace_index::dir_exists(tx, path)?;
    if !shared_file && !shared_directory {
        return Ok(());
    }
    if let Some(local) = entries::by_path(tx, path)? {
        if !local.is_directory() {
            released.push(local);
        } else if shared_file {
            released.extend(entries::subtree(tx, path)?);
        }
    }
    if shared_file || shared_directory {
        for ancestor in ancestors(path) {
            if let Some(local) = entries::by_path(tx, ancestor)? {
                if !local.is_directory() {
                    released.push(local);
                }
            }
        }
    }
    Ok(())
}

/// Scalar counterpart of the final shared-namespace sweep. A shared file also
/// shadows every local descendant; shared directories merge with local ones.
pub(super) fn shadowed_local_entry(tx: &impl TxRead, entry: &LocalEntry) -> Result<bool> {
    if live_file(tx, &entry.path)?.is_some()
        || (!entry.is_directory() && namespace_index::dir_exists(tx, &entry.path)?)
    {
        return Ok(true);
    }
    for ancestor in ancestors(&entry.path) {
        if live_file(tx, ancestor)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a shared or local-only directory exists at `path`.
pub(super) fn directory_exists(tx: &impl TxRead, path: &str) -> Result<bool> {
    if namespace_index::dir_exists(tx, path)? {
        return Ok(true);
    }
    Ok(entries::by_path(tx, path)?.is_some_and(|entry| entry.is_directory()))
}

impl Vault {
    /// This device's gitignore-syntax local-only patterns, applied after the
    /// shared policy patterns and before the in-tree rule files.
    pub fn local_only_patterns(&self) -> Result<Vec<String>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let result: Result<Vec<String>> = (|| self.lock_inner()?.db.local_only_patterns())();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Replace this device's local-only patterns. They are never synchronized
    /// and affect only entries created afterwards.
    pub fn set_local_only_patterns(&self, patterns: &[String]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            crate::core::index::validate_local_only_patterns(patterns)?;
            matcher::check_patterns(patterns)?;
            let mut inner = self.lock_inner()?;
            inner.db.set_local_only_patterns(patterns)?;
            inner.rules.forget_local();
            Ok(())
        })
    }

    /// Publish the factory policy that `init` writes: no rotation, seven days
    /// notice, the factory local-only patterns and the `.cipherfs-local` rule file.
    pub fn publish_factory_policy(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.set_vault_policy(crate::core::VaultPolicy::factory())
        })
    }
}
