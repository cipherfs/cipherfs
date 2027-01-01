//! Creation-root eligibility derived only from authenticated original versions.

use super::finality::retained_state::CompactedVersion;
use super::{FileId, NamespaceKind, VersionId};
use crate::core::storage::metadata_store::StoredVersion;
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Retained dependencies after authenticating the missing edges against an admitted cut.
#[derive(Default)]
pub(in crate::core) struct AnchoredHistory {
    pub(in crate::core) roots: BTreeMap<FileId, BTreeSet<VersionId>>,
    pub(in crate::core) omitted_parents: BTreeMap<VersionId, BTreeMap<VersionId, CompactedVersion>>,
}

impl AnchoredHistory {
    pub(in crate::core) fn parents<'a>(
        &'a self,
        record: &'a super::VersionRecord,
    ) -> impl Iterator<Item = &'a VersionId> {
        let omitted = self.omitted_parents.get(&record.id);
        record
            .parents
            .iter()
            .filter(move |parent| omitted.is_none_or(|ids| !ids.contains_key(*parent)))
    }
}

/// Parent-first order of valid versions. Every source must already be authenticated.
pub(in crate::core) struct Selection {
    pub(in crate::core) order: Vec<VersionId>,
    pub(in crate::core) selected: BTreeSet<VersionId>,
}

#[cfg(test)]
pub(in crate::core) fn select(
    versions: &[StoredVersion],
    eligible: impl FnMut(&StoredVersion) -> Result<bool>,
) -> Result<Selection> {
    select_with_anchored_roots(versions, &AnchoredHistory::default(), eligible)
}

/// An admitted anchor may establish the identity of its exact shown version
/// after the original creation root was compacted.
pub(in crate::core) fn select_with_anchored_roots(
    versions: &[StoredVersion],
    anchored: &AnchoredHistory,
    mut eligible: impl FnMut(&StoredVersion) -> Result<bool>,
) -> Result<Selection> {
    let mut keys: BTreeMap<FileId, &[u8]> = BTreeMap::new();
    let mut inputs: BTreeMap<VersionId, &StoredVersion> = BTreeMap::new();
    for version in versions {
        version.validate_original()?;
        let record = &version.record;
        if let Some(previous) = keys.insert(record.file, &record.identity.object_key) {
            if previous != record.identity.object_key {
                return Err(Error::Corrupted("Object identity hash collision".into()));
            }
        }
        if !eligible(version)? {
            continue;
        }
        let rank = |v: &StoredVersion| (v.time_ms, v.device, v.seq, v.ordinal);
        if inputs
            .get(&record.id)
            .is_none_or(|old| rank(version) < rank(old))
        {
            inputs.insert(record.id, version);
        }
    }
    let mut roots: BTreeMap<FileId, &StoredVersion> = BTreeMap::new();
    for version in inputs.values() {
        let record = &version.record;
        if record.parents.is_empty()
            && !record.is_tombstone()
            && roots
                .get(&record.file)
                .is_none_or(|old| (version.time_ms, record.id) < (old.time_ms, old.record.id))
        {
            roots.insert(record.file, version);
        }
    }
    for (file, entries) in &anchored.roots {
        let mut typed: Option<&StoredVersion> = None;
        for id in entries {
            let input = inputs
                .get(id)
                .filter(|input| &input.record.file == file)
                .ok_or_else(|| Error::Corrupted("Anchored identity entry is missing".into()))?;
            if typed.is_some_and(|root| {
                root.record.identity != input.record.identity
                    || root.record.entry_kind() != input.record.entry_kind()
            }) {
                return Err(Error::Corrupted(
                    "Anchored identity entries disagree on kind".into(),
                ));
            }
            typed = Some(input);
        }
        if let Some(input) = typed {
            roots.insert(*file, input);
        }
    }
    let mut compacted_roots: BTreeMap<FileId, (NamespaceKind, super::EntryKind)> = BTreeMap::new();
    for (&id, version) in &inputs {
        let record = &version.record;
        if roots.contains_key(&record.file) {
            continue;
        }
        if let Some(compacted_map) = anchored.omitted_parents.get(&id) {
            for compacted in compacted_map.values() {
                if compacted.file == record.file
                    && compacted.class.namespace_kind() == record.identity.namespace_kind
                    && compacted.class.entry_kind() == record.entry_kind()
                {
                    compacted_roots.entry(record.file).or_insert((
                        compacted.class.namespace_kind(),
                        compacted.class.entry_kind(),
                    ));
                }
            }
        }
    }
    let same_kind = |file: FileId, namespace: NamespaceKind, kind: super::EntryKind| {
        if let Some(root) = roots.get(&file) {
            root.record.identity.namespace_kind == namespace && root.record.entry_kind() == kind
        } else {
            compacted_roots.get(&file) == Some(&(namespace, kind))
        }
    };
    let mut remaining = BTreeMap::new();
    let mut children: BTreeMap<VersionId, Vec<VersionId>> = BTreeMap::new();
    let mut ready = VecDeque::new();
    for (&id, version) in &inputs {
        let record = &version.record;
        let namespace = record.identity.namespace_kind;
        let kind = record.entry_kind();
        if let Some(root) = roots.get(&record.file) {
            if root.record.identity.namespace_kind != namespace || root.record.entry_kind() != kind
            {
                continue;
            }
        } else if let Some(&(comp_ns, comp_kind)) = compacted_roots.get(&record.file) {
            if comp_ns != namespace || comp_kind != kind {
                continue;
            }
        }
        let is_anchored_root = anchored
            .roots
            .get(&record.file)
            .is_some_and(|entries| entries.contains(&id));
        if is_anchored_root && !anchored.parents(record).any(|p| inputs.contains_key(p)) {
            ready.push_back(id);
            continue;
        }
        if record.parents.is_empty() {
            if !record.is_tombstone() {
                ready.push_back(id);
            }
            continue;
        }
        let omitted = anchored.omitted_parents.get(&id);
        let mut own_parent = is_anchored_root;
        let mut valid = true;
        if let Some(compacted_map) = omitted {
            for compacted in compacted_map.values() {
                if compacted.class.namespace_kind() != namespace
                    || compacted.class.entry_kind() != kind
                    || (namespace == NamespaceKind::Object && compacted.file != record.file)
                {
                    valid = false;
                    break;
                }
                own_parent |= compacted.file == record.file;
            }
        }
        let mut unique = BTreeSet::new();
        if valid {
            for parent in anchored.parents(record) {
                let Some(parent_input) = inputs.get(parent) else {
                    if is_anchored_root {
                        continue;
                    }
                    valid = false;
                    break;
                };
                if !unique.insert(*parent) {
                    valid = false;
                    break;
                }
                let parent_record = &parent_input.record;
                own_parent |= parent_record.file == record.file;
                if parent_record.identity.namespace_kind != namespace
                    || parent_record.entry_kind() != kind
                    || !same_kind(parent_record.file, namespace, kind)
                    || (namespace == NamespaceKind::Object && parent_record.file != record.file)
                {
                    valid = false;
                    break;
                }
            }
        }
        if valid && own_parent {
            if unique.is_empty() {
                ready.push_back(id);
            } else {
                remaining.insert(id, unique.len());
                for parent in &unique {
                    children.entry(*parent).or_default().push(id);
                }
            }
        }
    }
    let mut selected = BTreeSet::new();
    let mut order = Vec::new();
    while let Some(id) = ready.pop_front() {
        if !selected.insert(id) {
            continue;
        }
        order.push(id);
        for child in children.get(&id).into_iter().flatten() {
            let count = remaining
                .get_mut(child)
                .ok_or_else(|| Error::Corrupted("Identity parent counter is missing".into()))?;
            *count -= 1;
            if *count == 0 {
                ready.push_back(*child);
            }
        }
    }
    Ok(Selection { order, selected })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{
        ContentBody, DeviceId, DirectoryBody, EntryKind, IndexRecord, KeyEpoch, ObjectIdentity,
        SubtreeId, VersionBody, VersionRecord,
    };

    fn version(
        identity: ObjectIdentity,
        file: FileId,
        time_ms: u64,
        parents: Vec<VersionId>,
        body: VersionBody,
    ) -> StoredVersion {
        let path = if identity.namespace_kind == NamespaceKind::Path {
            "path"
        } else {
            ""
        };
        let record =
            VersionRecord::new_with_identity(file, parents, path.into(), body, identity).unwrap();
        let device = DeviceId([5; 32]);
        StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                device,
            )
            .unwrap(),
            record,
            device,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch::for_key(&[0; 32]),
            time_ms,
        }
    }
    fn content(value: u8) -> VersionBody {
        VersionBody::Content(ContentBody {
            size: 0,
            mtime_ns: i64::from(value),
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: Vec::new(),
            content_type: "application/octet-stream".into(),
            attributes: Vec::new(),
        })
    }

    #[test]
    fn an_anchored_shown_version_establishes_its_file_after_root_compaction() -> Result<()> {
        let identity = ObjectIdentity::path_from_token(EntryKind::File, [7; 16]);
        let file = FileId([9; 16]);
        let shown = version(
            identity.clone(),
            file,
            10,
            vec![VersionId([3; 32])],
            content(1),
        );
        let later = version(identity, file, 11, vec![shown.record.id], content(2));
        let shown_id = shown.record.id;
        let later_id = later.record.id;
        let versions = [shown, later];
        assert!(select(&versions, |_| Ok(true))?.selected.is_empty());
        let anchored = AnchoredHistory {
            roots: BTreeMap::from([(file, BTreeSet::from([shown_id]))]),
            ..Default::default()
        };
        let selected = select_with_anchored_roots(&versions, &anchored, |_| Ok(true))?;
        assert_eq!(selected.order, [shown_id, later_id]);
        let wrong_file = AnchoredHistory {
            roots: BTreeMap::from([(FileId([4; 16]), BTreeSet::from([shown_id]))]),
            ..Default::default()
        };
        assert!(select_with_anchored_roots(&versions, &wrong_file, |_| Ok(true)).is_err());
        let tombstone = version(
            ObjectIdentity::path_from_token(EntryKind::File, [7; 16]),
            file,
            12,
            vec![later_id],
            VersionBody::FileTombstone,
        );
        let anchored = AnchoredHistory {
            roots: BTreeMap::from([(file, BTreeSet::from([tombstone.record.id]))]),
            ..Default::default()
        };
        // In Format 1, tombstones carry explicit EntryKind (FileTombstone / DirectoryTombstone),
        // so an anchored tombstone preserves its entry kind.
        let selected = select_with_anchored_roots(&[tombstone.clone()], &anchored, |_| Ok(true))?;
        assert_eq!(selected.order, [tombstone.record.id]);
        Ok(())
    }

    #[test]
    fn anchored_entries_replay_both_parents_before_the_merge() -> Result<()> {
        let identity = ObjectIdentity::path_from_token(EntryKind::File, [7; 16]);
        let file = FileId([9; 16]);
        let missing = VersionId([3; 32]);
        let left = version(identity.clone(), file, 10, vec![missing], content(1));
        let right = version(identity.clone(), file, 11, vec![missing], content(2));
        let entries = BTreeSet::from([left.record.id, right.record.id]);
        let merge = version(
            identity,
            file,
            12,
            entries.iter().copied().collect(),
            content(3),
        );
        let merge_id = merge.record.id;
        let selected = select_with_anchored_roots(
            &[merge, right, left],
            &AnchoredHistory {
                roots: BTreeMap::from([(file, entries.clone())]),
                ..Default::default()
            },
            |_| Ok(true),
        )?;
        assert_eq!(selected.order.last(), Some(&merge_id));
        assert_eq!(
            selected.order[..2].iter().copied().collect::<BTreeSet<_>>(),
            entries
        );
        Ok(())
    }

    #[test]
    fn an_anchored_mixed_parent_keeps_its_retained_dependency() -> Result<()> {
        let identity = ObjectIdentity::path_from_token(EntryKind::File, [7; 16]);
        let file = FileId([9; 16]);
        let compacted = VersionId([3; 32]);
        let retained = version(identity.clone(), file, 10, vec![compacted], content(1));
        let retained_id = retained.record.id;
        let mixed = version(identity, file, 11, vec![compacted, retained_id], content(2));
        let mixed_id = mixed.record.id;
        let mut anchored = AnchoredHistory {
            roots: BTreeMap::from([(file, BTreeSet::from([retained_id]))]),
            ..Default::default()
        };
        let versions = [mixed, retained];
        let selected = select_with_anchored_roots(&versions, &anchored, |_| Ok(true))?;
        assert_eq!(selected.order, [retained_id]);

        anchored.omitted_parents.insert(
            mixed_id,
            BTreeMap::from([(
                compacted,
                CompactedVersion {
                    id: compacted,
                    file,
                    class:
                        crate::core::index::finality::retained_state::CompactedEntryClass::PathFile,
                },
            )]),
        );
        let selected = select_with_anchored_roots(&versions, &anchored, |_| Ok(true))?;
        assert_eq!(selected.order, [retained_id, mixed_id]);
        assert_eq!(versions[0].record.parents, [compacted, retained_id]);
        Ok(())
    }

    #[test]
    fn roots_use_original_commit_rank_and_rejected_descendants_cannot_switch_kind() {
        let path = ObjectIdentity::path_from_token(EntryKind::File, [7; 16]);
        let object = ObjectIdentity::object(&path.object_key).unwrap();
        let file = FileId([4; 16]);
        let p = version(path.clone(), file, 20, vec![], content(1));
        let o = version(object.clone(), file, 10, vec![], content(2));
        let child = version(path.clone(), file, 30, vec![p.record.id], content(3));
        let switched = version(object, file, 31, vec![p.record.id], content(4));
        let mut inputs = vec![p.clone(), child.clone(), switched, o.clone()];
        let expected = BTreeSet::from([o.record.id]);
        assert_eq!(select(&inputs, |_| Ok(true)).unwrap().selected, expected);
        inputs.reverse();
        assert_eq!(select(&inputs, |_| Ok(true)).unwrap().selected, expected);
        let earlier = version(path, file, 5, vec![], content(5));
        inputs.push(earlier.clone());
        assert_eq!(
            select(&inputs, |_| Ok(true)).unwrap().selected,
            BTreeSet::from([earlier.record.id, p.record.id, child.record.id])
        );
        assert_eq!(
            select(&inputs, |v| Ok(v.time_ms != 5)).unwrap().selected,
            expected
        );
        let mut later_alias = p.clone();
        later_alias.time_ms = 40;
        let mut middle = o;
        middle.time_ms = 25;
        assert_eq!(
            select(&[later_alias, middle, p.clone()], |_| Ok(true))
                .unwrap()
                .selected,
            BTreeSet::from([p.record.id])
        );
    }

    #[test]
    fn tombstones_missing_parents_and_cross_identity_edges_cannot_create_identity() {
        let object = ObjectIdentity::object(b"key").unwrap();
        let file = FileId([4; 16]);
        let tombstone = version(object.clone(), file, 1, vec![], VersionBody::FileTombstone);
        let child = version(
            object.clone(),
            file,
            2,
            vec![tombstone.record.id],
            content(1),
        );
        let missing = version(
            object.clone(),
            file,
            3,
            vec![VersionId([0x42; 32])],
            content(2),
        );
        let root = version(object.clone(), file, 4, vec![], content(3));
        let valid = version(object, file, 5, vec![root.record.id], content(4));
        let inputs = vec![tombstone, child, missing, valid.clone(), root.clone()];
        let selected = select(&inputs, |_| Ok(true)).unwrap();
        assert_eq!(
            selected.selected,
            BTreeSet::from([root.record.id, valid.record.id])
        );
        assert_eq!(selected.order, [root.record.id, valid.record.id]);
        let other = version(
            ObjectIdentity::object(b"other").unwrap(),
            FileId([6; 16]),
            1,
            vec![],
            content(5),
        );
        let foreign_child = version(
            ObjectIdentity::object(b"key").unwrap(),
            file,
            6,
            vec![other.record.id],
            content(6),
        );
        assert!(
            !select(&[root, other, foreign_child.clone()], |_| Ok(true))
                .unwrap()
                .selected
                .contains(&foreign_child.record.id)
        );
    }

    #[test]
    fn directory_class_uses_the_same_root_rank_and_raw_key_collisions_fail_closed() {
        let dir_identity = ObjectIdentity::path_from_token(EntryKind::Directory, [7; 16]);
        let file_identity = ObjectIdentity::path_from_token(EntryKind::File, [7; 16]);
        let file = FileId([4; 16]);
        let directory = version(
            dir_identity,
            file,
            1,
            vec![],
            VersionBody::Directory(DirectoryBody::default()),
        );
        let content_root = version(file_identity.clone(), file, 2, vec![], content(1));
        let child = version(
            file_identity,
            file,
            3,
            vec![content_root.record.id],
            VersionBody::FileTombstone,
        );
        assert_eq!(
            select(&[content_root, child, directory.clone()], |_| Ok(true))
                .unwrap()
                .selected,
            BTreeSet::from([directory.record.id])
        );
        let different_key = version(
            ObjectIdentity::object(b"different raw key").unwrap(),
            file,
            4,
            vec![],
            content(4),
        );
        assert!(
            matches!(select(&[directory, different_key], |_| Ok(true)), Err(Error::Corrupted(message)) if message == "Object identity hash collision")
        );
    }

    #[test]
    fn full_file_compaction_resurrects_suffix_and_cross_file_path_merge() {
        use crate::core::index::finality::retained_state::{CompactedEntryClass, CompactedVersion};
        // Both file F (`f1` + `ft1` compacted) and file G (`g1` + `gt1` compacted)
        // have zero surviving pre-base rows in `Entries` (`anchored.roots` is empty).
        // Suffix versions `f2` (citing compacted `f1`) and `g2` (citing compacted `g1`),
        // plus cross-file PATH merge `m` citing live `f2` and `g2`, must all be selected,
        // while a kind-mismatched directory version citing compacted `PathFile` `f1` is rejected.
        let id_f = ObjectIdentity::path_from_token(EntryKind::File, [0x11; 16]);
        let id_g = ObjectIdentity::path_from_token(EntryKind::File, [0x22; 16]);
        let id_f_dir = ObjectIdentity::path_from_token(EntryKind::Directory, [0x11; 16]);
        let file_f = FileId([0x11; 16]);
        let file_g = FileId([0x22; 16]);
        let f1 = VersionId([0xA1; 32]);
        let g1 = VersionId([0xB1; 32]);

        let f2 = version(id_f.clone(), file_f, 10, vec![f1], content(10));
        let g2 = version(id_g, file_g, 11, vec![g1], content(11));
        let merge = version(
            id_f,
            file_f,
            12,
            vec![f2.record.id, g2.record.id],
            content(12),
        );
        let bad_kind = version(
            id_f_dir,
            file_f,
            13,
            vec![f1],
            VersionBody::Directory(DirectoryBody::default()),
        );

        let mut anchored = AnchoredHistory::default();
        anchored.omitted_parents.insert(
            f2.record.id,
            BTreeMap::from([(
                f1,
                CompactedVersion {
                    id: f1,
                    file: file_f,
                    class: CompactedEntryClass::PathFile,
                },
            )]),
        );
        anchored.omitted_parents.insert(
            g2.record.id,
            BTreeMap::from([(
                g1,
                CompactedVersion {
                    id: g1,
                    file: file_g,
                    class: CompactedEntryClass::PathFile,
                },
            )]),
        );
        anchored.omitted_parents.insert(
            bad_kind.record.id,
            BTreeMap::from([(
                f1,
                CompactedVersion {
                    id: f1,
                    file: file_f,
                    class: CompactedEntryClass::PathFile,
                },
            )]),
        );

        let inputs = vec![f2.clone(), g2.clone(), merge.clone(), bad_kind.clone()];
        let result = select_with_anchored_roots(&inputs, &anchored, |_| Ok(true)).unwrap();
        assert_eq!(
            result.selected,
            BTreeSet::from([f2.record.id, g2.record.id, merge.record.id])
        );
        assert!(!result.selected.contains(&bad_kind.record.id));
    }
}
