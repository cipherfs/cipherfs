//! Device-local entries: files and directories that never enter the shared
//! index. They live in their own sealed tables, are keyed like the shared
//! namespace, and are invisible to synchronization, snapshots, retention and
//! conflicts.

use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{ContentBody, FileId};
use crate::core::wire::{WireValue, decode_message, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

/// One local-only file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct LocalEntry {
    pub(in crate::core) path: String,
    pub(in crate::core) id: FileId,
    /// The single version of a file; `None` for a directory.
    pub(in crate::core) body: Option<ContentBody>,
    /// Increases with every replacement of the content, metadata or path.
    pub(in crate::core) revision: u64,
    pub(in crate::core) created_ms: u64,
}

impl LocalEntry {
    pub(in crate::core) fn is_directory(&self) -> bool {
        self.body.is_none()
    }

    /// A stable identity of this content state, in the shape of a version id.
    pub(in crate::core) fn version(&self) -> crate::core::index::VersionId {
        let mut hasher =
            blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_ENTRY_VERSION);
        hasher.update(&self.id.0);
        hasher.update(&self.revision.to_be_bytes());
        crate::core::index::VersionId(*hasher.finalize().as_bytes())
    }
}

impl WireValue for LocalEntry {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalEntry {
            path: self.path.clone(),
            kind: if self.body.is_some() {
                pb::LocalEntryKind::File as i32
            } else {
                pb::LocalEntryKind::Directory as i32
            },
            entry_id: self.id.0.to_vec(),
            content_body: match &self.body {
                Some(body) => crate::core::wire::records::encode_content_body(body)?,
                None => Vec::new(),
            },
            revision: self.revision,
            created_epoch_ms: self.created_ms,
            units: self
                .body
                .as_ref()
                .map(|body| crate::core::index::manifest::local_units(&body.units))
                .unwrap_or_default(),
        }
        .encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalEntry = decode_message(bytes)?;
        let body = match pb::LocalEntryKind::try_from(value.kind) {
            Ok(pb::LocalEntryKind::File) => Some(crate::core::wire::records::decode_content_body(
                &value.content_body,
                &crate::core::index::manifest::local_pages(&value.units)?,
            )?),
            Ok(pb::LocalEntryKind::Directory) if value.content_body.is_empty() => None,
            _ => return Err(Error::Corrupted("Invalid local entry kind".into())),
        };
        Ok(Self {
            path: value.path,
            id: FileId(crate::core::helpers::try_bytes_into(&value.entry_id)?),
            body,
            revision: value.revision,
            created_ms: value.created_epoch_ms,
        })
    }
}

struct PathRef(FileId);

impl WireValue for PathRef {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalPathRef {
            entry_id: self.0.0.to_vec(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalPathRef = decode_message(bytes)?;
        Ok(Self(FileId(crate::core::helpers::try_bytes_into(
            &value.entry_id,
        )?)))
    }
}

/// A direct child of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct LocalChild {
    pub(in crate::core) name: String,
    pub(in crate::core) directory: bool,
}

impl WireValue for LocalChild {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalChild {
            name: self.name.clone(),
            kind: if self.directory {
                pb::LocalEntryKind::Directory as i32
            } else {
                pb::LocalEntryKind::File as i32
            },
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalChild = decode_message(bytes)?;
        match pb::LocalEntryKind::try_from(value.kind) {
            Ok(kind @ (pb::LocalEntryKind::File | pb::LocalEntryKind::Directory)) => Ok(Self {
                name: value.name,
                directory: kind == pb::LocalEntryKind::Directory,
            }),
            _ => Err(Error::Corrupted("Invalid local child kind".into())),
        }
    }
}

fn path_key(tx: &impl TxRead, path: &str) -> [u8; 32] {
    tx.crypto()
        .lookup(crate::core::format::labels::LOOKUP_PATH, path.as_bytes())
}

fn parent_key(tx: &impl TxRead, parent: &str) -> [u8; 32] {
    tx.crypto().lookup(
        crate::core::format::labels::LOOKUP_DIRECTORY,
        parent.as_bytes(),
    )
}

pub(super) fn child_key(tx: &impl TxRead, parent: &str, name: &str) -> [u8; 64] {
    let mut identity = Vec::with_capacity(parent.len() + name.len() + 1);
    identity.extend_from_slice(parent.as_bytes());
    identity.push(0);
    identity.extend_from_slice(name.as_bytes());
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&parent_key(tx, parent));
    key[32..].copy_from_slice(
        &tx.crypto()
            .lookup(crate::core::format::labels::LOOKUP_CHILD, &identity),
    );
    key
}

/// The entry with identity `id`.
pub(in crate::core) fn by_id(tx: &impl TxRead, id: &FileId) -> Result<Option<LocalEntry>> {
    tx.get_sealed(Table::LocalEntries, &id.0)
}

/// The entry at `path`.
pub(in crate::core) fn by_path(tx: &impl TxRead, path: &str) -> Result<Option<LocalEntry>> {
    let Some(PathRef(id)) = tx.get_sealed(Table::LocalPaths, &path_key(tx, path))? else {
        return Ok(None);
    };
    let entry = by_id(tx, &id)?
        .ok_or_else(|| Error::Corrupted("Local path index references a missing entry".into()))?;
    if entry.path != path {
        return Err(Error::Corrupted("Local path index mismatch".into()));
    }
    Ok(Some(entry))
}

/// Whether anything local-only is at `path`.
pub(in crate::core) fn path_exists(tx: &impl TxRead, path: &str) -> Result<bool> {
    Ok(tx
        .get_raw(Table::LocalPaths, &path_key(tx, path))?
        .is_some())
}

/// Direct children of `dir` (`""` is the root), sorted by name.
pub(in crate::core) fn children(tx: &impl TxRead, dir: &str) -> Result<Vec<LocalChild>> {
    let start = parent_key(tx, dir);
    let mut end = start.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    let mut children = Vec::new();
    tx.visit_sealed::<LocalChild>(Table::LocalChildren, &start, Some(&end), |_, child| {
        children.push(child);
        Ok(())
    })?;
    children.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(children)
}

/// Every local-only entry, unordered.
pub(in crate::core) fn all(tx: &impl TxRead) -> Result<Vec<LocalEntry>> {
    Ok(tx
        .all_sealed::<LocalEntry>(Table::LocalEntries)?
        .into_iter()
        .map(|(_, entry)| entry)
        .collect())
}

/// The entry at `path` and every entry below it, the path itself first.
pub(in crate::core) fn subtree(tx: &impl TxRead, path: &str) -> Result<Vec<LocalEntry>> {
    let mut output = Vec::new();
    if let Some(entry) = by_path(tx, path)? {
        output.push(entry);
    }
    let mut pending = vec![path.to_owned()];
    while let Some(dir) = pending.pop() {
        // A local-only descendant need not have local directory rows when its
        // ancestors are shared. Traverse both namespace projections.
        let mut directories = std::collections::BTreeSet::new();
        for child in super::namespace_index::children(tx, &dir)? {
            if child.below > 0 {
                directories.insert(child.name);
            }
        }
        for child in children(tx, &dir)? {
            let child_path = if dir.is_empty() {
                child.name.clone()
            } else {
                format!("{dir}/{}", child.name)
            };
            if let Some(entry) = by_path(tx, &child_path)? {
                if entry.is_directory() {
                    directories.insert(child.name);
                }
                output.push(entry);
            }
        }
        pending.extend(directories.into_iter().map(|name| {
            if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            }
        }));
    }
    Ok(output)
}

fn split_parent(path: &str) -> (&str, &str) {
    super::namespace_index::split_parent(path)
}

/// Store a new or changed entry and index its path and parent.
pub(in crate::core) fn put(tx: &WriteTx<'_>, entry: &LocalEntry) -> Result<()> {
    tx.audit_fact(
        Some(entry.id),
        entry.body.as_ref().map(|_| entry.version()),
        entry.body.as_ref().map(|b| b.size),
        Some(true),
        entry.body.is_some(),
    )?;
    // Validate the complete new body before changing reference ownership.
    entry.encode_wire()?;
    let previous = by_id(tx, &entry.id)?;
    super::reference_store::replace_local(
        tx,
        &entry.id,
        previous
            .as_ref()
            .and_then(|e| e.body.as_ref())
            .map_or(&[], |b| b.units.as_slice()),
        entry.body.as_ref().map_or(&[], |b| b.units.as_slice()),
    )?;
    tx.put_sealed(Table::LocalEntries, &entry.id.0, entry)?;
    tx.put_sealed(
        Table::LocalPaths,
        &path_key(tx, &entry.path),
        &PathRef(entry.id),
    )?;
    let (parent, name) = split_parent(&entry.path);
    tx.put_sealed(
        Table::LocalChildren,
        &child_key(tx, parent, name),
        &LocalChild {
            name: name.to_owned(),
            directory: entry.is_directory(),
        },
    )
}

/// Delete an entry and its index rows.
pub(in crate::core) fn remove(tx: &WriteTx<'_>, entry: &LocalEntry) -> Result<()> {
    tx.audit_fact(
        Some(entry.id),
        entry.body.as_ref().map(|_| entry.version()),
        entry.body.as_ref().map(|b| b.size),
        Some(true),
        false,
    )?;
    super::reference_store::replace_local(
        tx,
        &entry.id,
        entry.body.as_ref().map_or(&[], |b| b.units.as_slice()),
        &[],
    )?;
    tx.remove_raw(Table::LocalEntries, &entry.id.0)?;
    tx.remove_raw(Table::LocalPaths, &path_key(tx, &entry.path))?;
    let (parent, name) = split_parent(&entry.path);
    tx.remove_raw(Table::LocalChildren, &child_key(tx, parent, name))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::storage::MetadataStore;

    fn file(path: &str, id: u8) -> LocalEntry {
        LocalEntry {
            path: path.into(),
            id: FileId([id; 16]),
            body: Some(ContentBody {
                size: 0,
                mtime_ns: 7,
                executable: false,
                is_symlink: false,
                subtree: crate::core::index::SubtreeId::ROOT,
                content_type: "application/octet-stream".into(),
                attributes: Vec::new(),
                units: Vec::new(),
            }),
            revision: 1,
            created_ms: 5,
        }
    }

    #[test]
    fn rows_index_path_children_and_subtree_and_stay_sealed() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("local.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let directory = LocalEntry {
            path: "target".into(),
            id: FileId([1; 16]),
            body: None,
            revision: 1,
            created_ms: 5,
        };
        let tx = store.write().unwrap();
        put(&tx, &directory).unwrap();
        put(&tx, &file("target/a.o", 2)).unwrap();
        put(&tx, &file("other.tmp", 3)).unwrap();
        tx.commit().unwrap();
        let tx = store.read().unwrap();
        assert_eq!(by_path(&tx, "target").unwrap(), Some(directory.clone()));
        assert!(by_path(&tx, "target/b.o").unwrap().is_none());
        assert_eq!(
            children(&tx, "").unwrap(),
            vec![
                LocalChild {
                    name: "other.tmp".into(),
                    directory: false
                },
                LocalChild {
                    name: "target".into(),
                    directory: true
                }
            ]
        );
        let below: Vec<_> = subtree(&tx, "target")
            .unwrap()
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(below, ["target", "target/a.o"]);
        assert_eq!(all(&tx).unwrap().len(), 3);
        let raw = tx
            .range_raw(Table::LocalEntries, &[], None, usize::MAX)
            .unwrap();
        assert!(
            raw.iter()
                .all(|(_, value)| !value.windows(5).any(|window| window == b"other"))
        );
        drop(tx);
        let tx = store.write().unwrap();
        remove(&tx, &directory).unwrap();
        tx.commit().unwrap();
        let tx = store.read().unwrap();
        assert!(by_path(&tx, "target").unwrap().is_none());
        assert!(path_exists(&tx, "target/a.o").unwrap());
    }
}
