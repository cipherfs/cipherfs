//! Read-only projection of known conflict content heads.
//! Tombstones stay visible in Core/CLI/Web metadata; this directory omits
//! them because a deletion has no readable body.

use super::*;
use cipherfs::core::VersionId;

pub(super) const CONFLICT_ROOT: &str = "/.cipherfs-conflicts";

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ConflictHead {
    pub(super) path: String,
    pub(super) version: VersionId,
}

pub(super) fn is_conflict_path(path: &str) -> bool {
    path == CONFLICT_ROOT || path.starts_with("/.cipherfs-conflicts/")
}

impl EncryptedFuse {
    pub(super) fn writable_path(&self, path: &str) -> Result<(), i32> {
        if is_conflict_path(path)
            || (path == metadata_guard::MARKER_PATH && self.missing_metadata_marker()?)
        {
            Err(libc::EROFS)
        } else {
            Ok(())
        }
    }

    pub(super) fn writable_inode(&self, ino: u64) -> Result<(), i32> {
        if self.conflict_heads.contains_key(&ino) || self.marker_inodes.contains(&ino) {
            return Err(libc::EROFS);
        }
        self.inode_to_path
            .get(&ino)
            .map_or(Ok(()), |path| self.writable_path(path))
    }

    pub(super) fn conflict_entries(&self, directory: &str) -> Result<Vec<Entry>, i32> {
        let relative = directory.strip_prefix(CONFLICT_ROOT).ok_or(EINVAL)?;
        let prefix = format!("{}/", directory.trim_end_matches('/'));
        let conflicts = self.vault()?.conflicts(relative).map_err(errno)?;
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        for conflict in conflicts {
            for head in conflict.heads.into_iter().filter(|head| !head.is_tombstone) {
                let version = head.version.to_string();
                let name = format!(
                    "{}-{}-{}",
                    head.time_ms,
                    head.origin_device,
                    format_args!("b3-{}", &version[3..15])
                );
                let path = format!("{CONFLICT_ROOT}/{}/{name}", conflict.path);
                let Some(rest) = path.strip_prefix(&prefix) else {
                    continue;
                };
                let (name, head) = match rest.split_once('/') {
                    Some((name, _)) => (name, None),
                    None => (
                        rest,
                        Some(ConflictHead {
                            path: conflict.path.clone(),
                            version: head.version,
                        }),
                    ),
                };
                let entry = Entry {
                    mounted_path: format!("{prefix}{name}"),
                    stored_path: None,
                    kind: if head.is_some() {
                        EntryKind::File
                    } else {
                        EntryKind::Directory
                    },
                    head,
                };
                match entries.get(name) {
                    Some(previous) if previous.kind == EntryKind::Directory => {}
                    _ => {
                        entries.insert(name.to_owned(), entry);
                    }
                }
            }
        }
        Ok(entries.into_values().collect())
    }

    pub(super) fn conflict_entry(&self, path: &str) -> Result<Entry, i32> {
        if path == CONFLICT_ROOT {
            drop(self.vault()?);
            return Ok(Entry {
                mounted_path: path.to_owned(),
                stored_path: None,
                kind: EntryKind::Directory,
                head: None,
            });
        }
        let (parent, _) = path.rsplit_once('/').ok_or(EINVAL)?;
        self.conflict_entries(parent)?
            .into_iter()
            .find(|entry| entry.mounted_path == path)
            .ok_or(ENOENT)
    }

    pub(super) fn conflict_attr(&self, ino: u64, head: &ConflictHead) -> Result<FileAttr, i32> {
        let vault = self.vault()?;
        let heads = vault.head(&head.path).map_err(errno)?.heads;
        if !heads.iter().any(|known| known.version == head.version) {
            return Err(ENOENT);
        }
        let info = vault.version_info(&head.version).map_err(errno)?;
        let mut attr = self.attr(ino, Some((info.size_bytes, info.mtime_ns, false)));
        attr.perm = 0o400;
        self.observe_attr(attr)
    }
}
