//! Device-local exact file pins and bounded access-heat prefetch.
use super::*;
use crate::core::wire::{decode_message, metadata_generated as pb};
use prost::Message;
use serde::{Deserialize, Serialize};

const SETTINGS_IDENTITY: &str = crate::core::format::labels::SERVER_CACHE_SETTING;
const MAX_HEAT_FILES: usize = 1024;

/// Local server cache choices; never synchronized or interpreted as permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCachePolicy {
    /// Exact file identities retained across moves, without pinning descendants.
    pub pinned_files: Vec<FileId>,
    /// At most this many recently accessed files are prefetched each round.
    pub prefetch_max_files: u32,
    /// At most this many missing ciphertext bytes are queued by heat per round.
    pub prefetch_max_bytes: u64,
    /// Reads older than this window do not contribute to heat.
    pub heat_ttl_ms: u64,
}
impl Default for ServerCachePolicy {
    fn default() -> Self {
        Self {
            pinned_files: Vec::new(),
            prefetch_max_files: 0,
            prefetch_max_bytes: 0,
            heat_ttl_ms: 3_600_000,
        }
    }
}
impl ServerCachePolicy {
    /// Enforce finite cache work and canonical sorted unique file identities.
    pub fn validate(&self) -> Result<()> {
        if self.pinned_files.len() > 4096
            || self.pinned_files.windows(2).any(|pair| pair[0] >= pair[1])
            || self.prefetch_max_files > 1024
            || self.prefetch_max_bytes > 8 * 1024 * 1024 * 1024
            || (self.prefetch_max_files == 0) != (self.prefetch_max_bytes == 0)
            || self.heat_ttl_ms == 0
            || self.heat_ttl_ms > 7 * 86_400_000
        {
            return Err(Error::InvalidConfig("Invalid server cache policy".into()));
        }
        Ok(())
    }
}
impl WireValue for ServerCachePolicy {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(pb::LocalServerCachePolicy {
            pinned_files: self
                .pinned_files
                .iter()
                .map(|file| file.0.to_vec())
                .collect(),
            prefetch_max_files: self.prefetch_max_files,
            prefetch_max_bytes: self.prefetch_max_bytes,
            heat_ttl_ms: self.heat_ttl_ms,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let record: pb::LocalServerCachePolicy = decode_message(bytes)?;
        let policy = Self {
            pinned_files: record
                .pinned_files
                .iter()
                .map(|id| crate::core::helpers::try_bytes_into(id).map(FileId))
                .collect::<Result<_>>()?,
            prefetch_max_files: record.prefetch_max_files,
            prefetch_max_bytes: record.prefetch_max_bytes,
            heat_ttl_ms: record.heat_ttl_ms,
        };
        policy
            .validate()
            .map_err(|_| Error::Corrupted("Invalid server cache policy".into()))?;
        Ok(policy)
    }
}
impl MetadataStore {
    pub(in crate::core) fn server_cache_policy(&self) -> Result<ServerCachePolicy> {
        Ok(self
            .read_local_record(SETTINGS_IDENTITY)?
            .unwrap_or_default())
    }
}
impl Vault {
    /// Read this device's exact file pins and access-heat settings.
    pub fn server_cache_policy(&self) -> Result<ServerCachePolicy> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.lock_inner()?.db.server_cache_policy()
        })
    }
    /// Replace local cache choices; existing readers remain pinned independently.
    pub fn set_server_cache_policy(&self, policy: &ServerCachePolicy) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            policy.validate()?;
            let mut inner = self.lock_inner()?;
            let previous = inner.db.server_cache_policy()?;
            for file in &policy.pinned_files {
                if previous.pinned_files.binary_search(file).is_err() {
                    inner.locate_file_id(file)?.body()?;
                }
            }
            crate::core::audit::scope::clear_targets();
            crate::core::audit::scope::results(policy.pinned_files.len() as u64);
            inner.db.write_local_record(SETTINGS_IDENTITY, policy)?;
            if policy.prefetch_max_files == 0 {
                inner.server_heat.clear();
            }
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(())
        })
    }
    /// Pin one current file by identity, following subsequent moves and writes.
    pub fn pin_file(&self, file: &FileId) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            inner.locate_file_id(file)?.body()?;
            let mut policy = inner.db.server_cache_policy()?;
            if let Err(at) = policy.pinned_files.binary_search(file) {
                policy.pinned_files.insert(at, *file);
            }
            policy.validate()?;
            inner.db.write_local_record(SETTINGS_IDENTITY, &policy)?;
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(())
        })
    }
    /// Remove an exact pin, including a stale identity of a deleted file.
    pub fn unpin_file(&self, file: &FileId) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let mut policy = inner.db.server_cache_policy()?;
            let Ok(at) = policy.pinned_files.binary_search(file) else {
                return Ok(false);
            };
            let removed = policy.pinned_files.remove(at);
            crate::core::audit::scope::observe(Some(removed), None, None, None);
            inner.db.write_local_record(SETTINGS_IDENTITY, &policy)?;
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(true)
        })
    }
}
#[derive(Clone, Copy)]
pub(super) struct Heat {
    score: u32,
    last_epoch_ms: u64,
}
impl VaultInner {
    pub(super) fn locate_file_id(&self, file: &FileId) -> Result<Located> {
        let tx = self.db.read()?;
        if let Some(entry) = local_entries::by_id(&tx, file)? {
            if entry.is_directory() {
                return Err(Error::IsDirectory);
            }
            crate::core::audit::scope::observe(
                Some(entry.id),
                Some(entry.version()),
                None,
                entry.body.as_ref().map(|body| body.size),
            );
            return Ok(Located::Local(entry));
        }
        let state = tx
            .file_state(file)?
            .filter(|state| {
                !state.deleted && state.namespace_kind == crate::core::index::NamespaceKind::Path
            })
            .ok_or_else(|| Error::NotFound("File identity".into()))?;
        if state.directory {
            return Err(Error::IsDirectory);
        }
        let current = super::shown_version(&tx, &state)?;
        crate::core::audit::scope::observe(
            Some(*file),
            Some(current.record.id),
            None,
            current.record.content().map(|body| body.size),
        );
        Ok(Located::Shared(LiveFile {
            file: *file,
            state,
            current,
        }))
    }
    pub(super) fn note_server_read(&mut self, file: FileId) -> Result<()> {
        let policy = self.db.server_cache_policy()?;
        if policy.prefetch_max_files == 0 {
            return Ok(());
        }
        let now = self.clock.now_ms();
        self.server_heat
            .retain(|_, heat| now.saturating_sub(heat.last_epoch_ms) <= policy.heat_ttl_ms);
        if !self.server_heat.contains_key(&file) && self.server_heat.len() >= MAX_HEAT_FILES {
            if let Some(coldest) = self
                .server_heat
                .iter()
                .min_by_key(|(file, heat)| (heat.score, heat.last_epoch_ms, **file))
                .map(|(file, _)| *file)
            {
                self.server_heat.remove(&coldest);
            }
        }
        let heat = self.server_heat.entry(file).or_insert(Heat {
            score: 0,
            last_epoch_ms: now,
        });
        let decay = (now.saturating_sub(heat.last_epoch_ms) / 60_000).min(31) as u32;
        heat.score = (heat.score >> decay).saturating_add(1);
        heat.last_epoch_ms = now;
        Ok(())
    }
    pub(super) fn server_hot_files(&self, policy: &ServerCachePolicy) -> Vec<FileId> {
        let now = self.clock.now_ms();
        let mut heat: Vec<_> = self
            .server_heat
            .iter()
            .filter(|(_, heat)| now.saturating_sub(heat.last_epoch_ms) <= policy.heat_ttl_ms)
            .map(|(file, heat)| {
                (
                    *file,
                    heat.score >> (now.saturating_sub(heat.last_epoch_ms) / 60_000).min(31),
                    heat.last_epoch_ms,
                )
            })
            .collect();
        heat.sort_by_key(|(file, score, last)| {
            (std::cmp::Reverse(*score), std::cmp::Reverse(*last), *file)
        });
        heat.into_iter()
            .filter(|(_, score, _)| *score != 0)
            .take(policy.prefetch_max_files as usize)
            .map(|(file, _, _)| file)
            .collect()
    }
}
