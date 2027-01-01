//! One namespace row per live identity, with directory counts stored once per directory.

use super::metadata_store::{ChildEntry, PathEntry, Table, TrashRow, TxRead, WriteTx};
use crate::core::index::FileId;
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) mod fsck;

pub(in crate::core) fn split_parent(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn steps(path: &str) -> Vec<(&str, &str)> {
    let mut output = Vec::new();
    let mut start = 0;
    for (index, _) in path.match_indices('/') {
        output.push((
            if start == 0 { "" } else { &path[..start - 1] },
            &path[start..index],
        ));
        start = index + 1;
    }
    output.push((
        if start == 0 { "" } else { &path[..start - 1] },
        &path[start..],
    ));
    output
}

fn parent_key(tx: &impl TxRead, parent: &str) -> [u8; 32] {
    tx.crypto().lookup(
        crate::core::format::labels::LOOKUP_DIRECTORY,
        parent.as_bytes(),
    )
}

fn child_key(tx: &impl TxRead, parent: &str, name: &str) -> [u8; 64] {
    let mut identity = Vec::with_capacity(parent.len() + name.len() + 1);
    identity.extend_from_slice(parent.as_bytes());
    identity.push(0);
    identity.extend_from_slice(name.as_bytes());
    let mut key = [0; 64];
    key[..32].copy_from_slice(&parent_key(tx, parent));
    key[32..].copy_from_slice(
        &tx.crypto()
            .lookup(crate::core::format::labels::LOOKUP_CHILD, &identity),
    );
    key
}

fn namespace_key(tx: &impl TxRead, path: &str, file: FileId) -> [u8; 80] {
    let (parent, name) = split_parent(path);
    let mut key = [0; 80];
    key[..64].copy_from_slice(&child_key(tx, parent, name));
    key[64..].copy_from_slice(&file.0);
    key
}

fn upper(prefix: &[u8], suffix_length: usize) -> Vec<u8> {
    let mut end = prefix.to_vec();
    end.resize(prefix.len() + suffix_length + 1, 0xff);
    end
}

impl WireValue for pb::LocalNamespaceEntry {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        crate::core::wire::decode_message(bytes)
    }
}

pub(in crate::core) fn path_entry(tx: &impl TxRead, path: &str) -> Result<Option<PathEntry>> {
    let (parent, name) = split_parent(path);
    let prefix = child_key(tx, parent, name);
    let mut entry = PathEntry {
        path: path.to_owned(),
        files: Vec::new(),
        directories: Vec::new(),
    };
    tx.visit_sealed::<pb::LocalNamespaceEntry>(
        Table::Namespace,
        &prefix,
        Some(&upper(&prefix, 16)),
        |key, row| {
            if key.len() != 80 || row.name != name {
                return Err(Error::Corrupted("Namespace identity mismatch".into()));
            }
            let file = FileId(crate::core::helpers::try_bytes_into(&key[64..])?);
            match pb::LocalEntryKind::try_from(row.kind) {
                Ok(pb::LocalEntryKind::File) => entry.files.push(file),
                Ok(pb::LocalEntryKind::Directory) => entry.directories.push(file),
                _ => return Err(Error::Corrupted("Invalid namespace kind".into())),
            }
            Ok(())
        },
    )?;
    Ok((!entry.files.is_empty() || !entry.directories.is_empty()).then_some(entry))
}

fn directory_path(tx: &impl TxRead, key: &[u8]) -> Result<String> {
    if key == parent_key(tx, "") {
        return Ok(String::new());
    }
    let path: String = tx
        .get_sealed(Table::DirectoryPaths, key)?
        .ok_or_else(|| Error::Corrupted("Namespace parent is missing".into()))?;
    if parent_key(tx, &path) != key {
        return Err(Error::Corrupted("Directory lookup mismatch".into()));
    }
    Ok(path)
}

pub(in crate::core) fn visit_paths(
    tx: &impl TxRead,
    mut visitor: impl FnMut(&[u8], PathEntry) -> Result<()>,
) -> Result<()> {
    let mut group: Option<([u8; 64], PathEntry)> = None;
    tx.visit_sealed::<pb::LocalNamespaceEntry>(Table::Namespace, &[], None, |key, row| {
        if key.len() != 80 {
            return Err(Error::Corrupted("Invalid namespace key".into()));
        }
        let prefix = crate::core::helpers::try_bytes_into::<64>(&key[..64])?;
        if group
            .as_ref()
            .is_some_and(|(previous, _)| *previous != prefix)
        {
            if let Some((key, value)) = group.take() {
                visitor(&key, value)?;
            }
        }
        if group.is_none() {
            let parent = directory_path(tx, &key[..32])?;
            if child_key(tx, &parent, &row.name) != prefix {
                return Err(Error::Corrupted("Namespace name lookup mismatch".into()));
            }
            let path = if parent.is_empty() {
                row.name.clone()
            } else {
                format!("{parent}/{}", row.name)
            };
            group = Some((
                prefix,
                PathEntry {
                    path,
                    files: Vec::new(),
                    directories: Vec::new(),
                },
            ));
        }
        let entry = &mut group
            .as_mut()
            .ok_or_else(|| Error::Corrupted("Namespace group missing".into()))?
            .1;
        let file = FileId(crate::core::helpers::try_bytes_into(&key[64..])?);
        match pb::LocalEntryKind::try_from(row.kind) {
            Ok(pb::LocalEntryKind::File) => entry.files.push(file),
            Ok(pb::LocalEntryKind::Directory) => entry.directories.push(file),
            _ => return Err(Error::Corrupted("Invalid namespace kind".into())),
        }
        Ok(())
    })?;
    if let Some((key, value)) = group {
        visitor(&key, value)?;
    }
    Ok(())
}

pub(in crate::core) fn all_paths(tx: &impl TxRead) -> Result<Vec<(Vec<u8>, PathEntry)>> {
    let mut paths = Vec::new();
    visit_paths(tx, |key, path| {
        paths.push((key.to_vec(), path));
        Ok(())
    })?;
    Ok(paths)
}

fn adjust_directory(tx: &WriteTx<'_>, path: &str, delta: i64, explicit: bool) -> Result<()> {
    let steps = steps(path);
    let length = steps.len();
    for (index, (parent, name)) in steps.into_iter().enumerate() {
        if !explicit && index + 1 == length {
            continue;
        }
        let key = child_key(tx, parent, name);
        let mut entry: ChildEntry = tx.get_sealed(Table::Dirs, &key)?.unwrap_or(ChildEntry {
            name: name.to_owned(),
            ..Default::default()
        });
        entry.below = if delta >= 0 {
            entry.below.checked_add(delta as u64)
        } else {
            entry.below.checked_sub(delta.unsigned_abs())
        }
        .ok_or_else(|| Error::Corrupted("Directory count overflow or underflow".into()))?;
        if entry.below == 0 {
            tx.remove_raw(Table::Dirs, &key)?;
            let full = if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            };
            tx.remove_raw(Table::DirectoryPaths, &parent_key(tx, &full))?;
        } else {
            tx.put_sealed(Table::Dirs, &key, &entry)?;
            if !parent.is_empty() {
                tx.put_sealed(
                    Table::DirectoryPaths,
                    &parent_key(tx, parent),
                    &parent.to_owned(),
                )?;
            }
        }
    }
    Ok(())
}

pub(in crate::core) fn add_live(
    tx: &WriteTx<'_>,
    path: &str,
    file: FileId,
    directory: bool,
) -> Result<()> {
    let existing = path_entry(tx, path)?;
    let list = existing.as_ref().map(|entry| {
        if directory {
            &entry.directories
        } else {
            &entry.files
        }
    });
    if list.is_some_and(|list| list.contains(&file)) {
        return Ok(());
    }
    let first = list.is_none_or(|list| list.is_empty());
    let (_, name) = split_parent(path);
    tx.put_sealed(
        Table::Namespace,
        &namespace_key(tx, path, file),
        &pb::LocalNamespaceEntry {
            name: name.to_owned(),
            kind: if directory {
                pb::LocalEntryKind::Directory as i32
            } else {
                pb::LocalEntryKind::File as i32
            },
        },
    )?;
    if first {
        adjust_directory(tx, path, 1, directory)?;
    }
    // A leaf's direct parent is needed once when streaming global namespace rows.
    let (parent, _) = split_parent(path);
    if !parent.is_empty() {
        tx.put_sealed(
            Table::DirectoryPaths,
            &parent_key(tx, parent),
            &parent.to_owned(),
        )?;
    }
    Ok(())
}

pub(in crate::core) fn remove_live(
    tx: &WriteTx<'_>,
    path: &str,
    file: FileId,
    directory: bool,
) -> Result<()> {
    let Some(existing) = path_entry(tx, path)? else {
        return Ok(());
    };
    let list = if directory {
        &existing.directories
    } else {
        &existing.files
    };
    if !list.contains(&file) {
        return Ok(());
    }
    tx.remove_raw(Table::Namespace, &namespace_key(tx, path, file))?;
    if list.len() == 1 {
        adjust_directory(tx, path, -1, directory)?;
    }
    Ok(())
}

/// Visit direct children one decoded row at a time, without collecting a directory.
pub(in crate::core) fn visit_children(
    tx: &impl TxRead,
    dir: &str,
    mut visitor: impl FnMut(&[u8], ChildEntry) -> Result<()>,
) -> Result<()> {
    let start = parent_key(tx, dir);
    let end = upper(&start, 48);
    tx.visit_sealed::<ChildEntry>(Table::Dirs, &start, Some(&end), |key, mut row| {
        let path = if dir.is_empty() {
            row.name.clone()
        } else {
            format!("{dir}/{}", row.name)
        };
        row.file_paths =
            u32::from(path_entry(tx, &path)?.is_some_and(|entry| !entry.files.is_empty()));
        visitor(key, row)
    })?;
    let mut previous: Option<[u8; 64]> = None;
    tx.visit_sealed::<pb::LocalNamespaceEntry>(Table::Namespace, &start, Some(&end), |key, row| {
        if key.len() != 80 {
            return Err(Error::Corrupted("Invalid namespace child key".into()));
        }
        let prefix = crate::core::helpers::try_bytes_into::<64>(&key[..64])?;
        if previous == Some(prefix) {
            return Ok(());
        }
        previous = Some(prefix);
        if tx.get_sealed::<ChildEntry>(Table::Dirs, &prefix)?.is_some() {
            return Ok(());
        }
        if row.kind != pb::LocalEntryKind::File as i32 {
            return Err(Error::Corrupted(
                "Explicit directory count is missing".into(),
            ));
        }
        visitor(
            &prefix,
            ChildEntry {
                name: row.name,
                file_paths: 1,
                below: 0,
            },
        )
    })
}

pub(in crate::core) fn children(tx: &impl TxRead, dir: &str) -> Result<Vec<ChildEntry>> {
    let mut entries = Vec::new();
    visit_children(tx, dir, |_, entry| {
        entries.push(entry);
        Ok(())
    })?;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

pub(in crate::core) fn child(tx: &impl TxRead, path: &str) -> Result<Option<ChildEntry>> {
    let (parent, name) = split_parent(path);
    let directory: Option<ChildEntry> = tx.get_sealed(Table::Dirs, &child_key(tx, parent, name))?;
    let file_paths = u32::from(path_entry(tx, path)?.is_some_and(|entry| !entry.files.is_empty()));
    Ok(match directory {
        Some(mut row) => {
            row.file_paths = file_paths;
            Some(row)
        }
        None if file_paths > 0 => Some(ChildEntry {
            name: name.to_owned(),
            file_paths,
            below: 0,
        }),
        None => None,
    })
}

pub(in crate::core) fn dir_exists(tx: &impl TxRead, dir: &str) -> Result<bool> {
    Ok(dir.is_empty() || child(tx, dir)?.is_some_and(|entry| entry.below > 0))
}
/// Record a deleted file in the trash view.
pub(in crate::core) fn add_trash(
    tx: &WriteTx<'_>,
    file: FileId,
    path: &str,
    time_ms: u64,
) -> Result<()> {
    tx.put_sealed(
        Table::Trash,
        &file.0,
        &TrashRow {
            path: path.to_owned(),
            time_ms,
        },
    )
}

/// Remove a file from the trash view.
pub(in crate::core) fn remove_trash(tx: &WriteTx<'_>, file: FileId) -> Result<()> {
    tx.remove_raw(Table::Trash, &file.0)
}

/// Every trashed file, unordered.
pub(in crate::core) fn trash_rows(tx: &impl TxRead) -> Result<Vec<(FileId, TrashRow)>> {
    tx.all_sealed::<TrashRow>(Table::Trash)?
        .into_iter()
        .map(|(key, row)| Ok((FileId(crate::core::helpers::try_bytes_into(&key)?), row)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_cover_every_ancestor() {
        assert_eq!(steps("a"), vec![("", "a")]);
        assert_eq!(steps("a/b/c"), vec![("", "a"), ("a", "b"), ("a/b", "c")]);
        assert_eq!(split_parent("a/b/c"), ("a/b", "c"));
        assert_eq!(split_parent("a"), ("", "a"));
    }
}
