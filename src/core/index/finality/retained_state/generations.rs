//! Fenwick binary-carry schedule for inline `repeated CompactedGeneration`
//! (`PageKind = 33` for versions, `PageKind = 37` for packs).
//!
//! Unmerged predecessor generations (`end_height <= height & (height - 1)`)
//! are retained verbatim across anchor heights and `key_epoch` rotations without
//! re-encrypting or re-uploading their pages.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::core) struct Generations(BTreeMap<u64, Vec<CompactedVersion>>);

pub(in crate::core) fn permitted(height: u64, end: u64) -> bool {
    end != 0 && end <= height && height - end < (end & end.wrapping_neg())
}

/// Validate the inline Fenwick generation schedule of an `AnchorCandidate`.
pub(in crate::core) fn validate_schedule(height: u64, gens: &[CompactedGeneration]) -> Result<()> {
    if gens.len() > 64 {
        return Err(invalid("Compaction generation list exceeds 64 entries"));
    }
    let mut last_end = 0u64;
    for generation in gens {
        if !permitted(height, generation.end_height)
            || generation.end_height <= last_end
            || generation.pages.is_empty()
        {
            return Err(invalid("Invalid compaction generation schedule"));
        }
        generation.pages.validate()?;
        last_end = generation.end_height;
    }
    Ok(())
}

/// Merge sorted generations using one decoded leaf per input, one output
/// leaf, and one pending item per run. The last input is the sorted delta.
fn merge_tail<T: Copy, K: Ord + Copy>(
    runs: Vec<Vec<ObjectName>>,
    delta: &[T],
    capacity: usize,
    identity: impl Fn(T) -> K,
    mut read: impl FnMut(ObjectName) -> Result<Vec<T>>,
    mut emit: impl FnMut(&[T]) -> Result<()>,
) -> Result<()> {
    let mut inputs: Vec<_> = runs
        .into_iter()
        .map(|pages| (pages.into_iter(), Vec::new().into_iter()))
        .collect();
    let mut added = delta.iter().copied();
    let count = inputs.len();
    let mut next = |index: usize| -> Result<Option<T>> {
        let Some((pages, items)) = inputs.get_mut(index) else {
            return Ok(added.next());
        };
        if items.len() == 0
            && let Some(name) = pages.next()
        {
            let leaf = read(name)?;
            if leaf.is_empty() || (pages.len() != 0 && leaf.len() != capacity) {
                return Err(invalid("Invalid compacted generation leaf size"));
            }
            *items = leaf.into_iter();
        }
        Ok(items.next())
    };
    let mut pending = BTreeMap::new();
    for i in 0..=count {
        if let Some(item) = next(i)?
            && pending.insert(identity(item), (i, item)).is_some()
        {
            return Err(invalid("Duplicate compacted identity"));
        }
    }
    let mut output = Vec::with_capacity(capacity);
    while let Some((id, (i, item))) = pending.pop_first() {
        output.push(item);
        if output.len() == capacity {
            emit(&output)?;
            output.clear();
        }
        if let Some(item) = next(i)? {
            let key = identity(item);
            if key <= id || pending.insert(key, (i, item)).is_some() {
                return Err(invalid("Duplicate or unordered compacted identity"));
            }
        }
    }
    if !output.is_empty() {
        emit(&output)?;
    }
    Ok(())
}

impl Generations {
    pub(in crate::core) fn read_with_keys(
        vault: VaultId,
        height: u64,
        gens: &[CompactedGeneration],
        current_epoch: Option<KeyEpoch>,
        keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        validate_schedule(height, gens)?;
        let mut groups = BTreeMap::new();
        for generation in gens {
            let expected_epoch = (generation.end_height == height)
                .then_some(current_epoch)
                .flatten();
            let (_, pages) =
                walk_page_list(vault, keys, expected_epoch, &generation.pages, fetch, false)?;
            let mut entries = Vec::new();
            visit_compacted_pages_with_keys(vault, &pages, keys, expected_epoch, fetch, |entry| {
                entries.push(entry);
                Ok(())
            })?;
            if entries.len().div_ceil(COMPACTED_PAGE_MAX_IDS) as u64 != generation.pages.count {
                return Err(invalid("Noncanonical generation page count"));
            }
            groups.insert(generation.end_height, entries);
        }
        Ok(Self(groups))
    }

    pub(in crate::core) fn read(
        vault: VaultId,
        height: u64,
        gens: &[CompactedGeneration],
        epoch: KeyEpoch,
        key: &[u8; 32],
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        Self::read_with_keys(
            vault,
            height,
            gens,
            Some(epoch),
            &|found| (found == epoch).then_some(*key),
            fetch,
        )
    }

    pub(in crate::core) fn union(self) -> Result<BTreeMap<VersionId, CompactedVersion>> {
        let mut seen = BTreeMap::new();
        for entry in self.0.into_values().flatten() {
            if seen.insert(entry.id, entry).is_some() {
                return Err(invalid("Duplicate identity across compaction generations"));
            }
        }
        Ok(seen)
    }

    pub(in crate::core) fn advance(
        &mut self,
        height: u64,
        mut cumulative: BTreeMap<VersionId, CompactedVersion>,
    ) -> Result<()> {
        if height == 0 {
            return Err(invalid("Zero generation height"));
        }
        let mut merged = Vec::new();
        let start = height & (height - 1);
        for (&end, entries) in &self.0 {
            if !permitted(height - 1, end) {
                return Err(invalid("Unexpected predecessor generation"));
            }
            for entry in entries {
                if cumulative.remove(&entry.id) != Some(*entry) {
                    return Err(invalid("Lost, duplicate, or mutated compacted identity"));
                }
                if end > start {
                    merged.push(*entry);
                }
            }
        }
        self.0.retain(|&end, _| end <= start);
        merged.extend(cumulative.into_values());
        if !merged.is_empty() {
            merged.sort_unstable_by_key(|entry| entry.id);
            self.0.insert(height, merged);
        }
        Ok(())
    }

    pub(in crate::core) fn build(
        &self,
        vault: VaultId,
        epoch: KeyEpoch,
        key: &[u8; 32],
        mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
    ) -> Result<Vec<CompactedGeneration>> {
        let mut out = Vec::with_capacity(self.0.len());
        for (&end, entries) in &self.0 {
            let leaves = build_compacted_pages(vault, epoch, key, entries, &mut write)?;
            let pages = build_page_list(vault, epoch, key, leaves, &mut write)?;
            out.push(CompactedGeneration {
                end_height: end,
                pages,
            });
        }
        Ok(out)
    }

    /// Advance predecessor inline generations to `height` without re-reading or
    /// re-encrypting unmerged generations (`end_height <= height & (height - 1)`).
    /// Only tail generations (`end_height > start`) and newly compacted items are
    /// merged and sealed under `epoch` / `key`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::core) fn advance_reusing_prefix(
        vault: VaultId,
        height: u64,
        prev_gens: &[CompactedGeneration],
        newly_compacted: &[CompactedVersion],
        epoch: KeyEpoch,
        key: &[u8; 32],
        keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
        mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
    ) -> Result<Vec<CompactedGeneration>> {
        if height == 0 {
            return Err(invalid("Zero generation height"));
        }
        if height > 1 {
            validate_schedule(height - 1, prev_gens)?;
        } else if !prev_gens.is_empty() {
            return Err(invalid("Height 1 cannot have predecessor generations"));
        }
        let start = height & (height - 1);
        let mut result = Vec::new();
        let mut runs = Vec::new();
        for generation in prev_gens {
            if generation.end_height <= start {
                result.push(*generation);
            } else {
                let (_, pages) =
                    walk_page_list(vault, keys, None, &generation.pages, fetch, false)?;
                runs.push(pages);
            }
        }
        let mut leaves = Vec::new();
        merge_tail(
            runs,
            newly_compacted,
            COMPACTED_PAGE_MAX_IDS,
            |entry| entry.id,
            |name| {
                let mut entries = Vec::new();
                visit_compacted_pages_with_keys(vault, &[name], keys, None, fetch, |item| {
                    entries.push(item);
                    Ok(())
                })?;
                Ok(entries)
            },
            |items| {
                leaves.extend(build_compacted_pages(vault, epoch, key, items, &mut write)?);
                Ok(())
            },
        )?;
        if !leaves.is_empty() {
            let pages = build_page_list(vault, epoch, key, leaves, &mut write)?;
            result.push(CompactedGeneration {
                end_height: height,
                pages,
            });
        }
        Ok(result)
    }
}

/// Fenwick binary-carry schedule for inline `compacted_packs` (`PageKind = 37`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::core) struct PackGenerations(BTreeMap<u64, Vec<PackId>>);

impl PackGenerations {
    pub(in crate::core) fn read_with_keys(
        vault: VaultId,
        height: u64,
        gens: &[CompactedGeneration],
        current_epoch: Option<KeyEpoch>,
        keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        validate_schedule(height, gens)?;
        let mut groups = BTreeMap::new();
        for generation in gens {
            let expected_epoch = (generation.end_height == height)
                .then_some(current_epoch)
                .flatten();
            let (_, pages) =
                walk_page_list(vault, keys, expected_epoch, &generation.pages, fetch, false)?;
            let mut packs = Vec::new();
            visit_compacted_pack_pages_with_keys(
                vault,
                &pages,
                keys,
                expected_epoch,
                fetch,
                |pack| {
                    packs.push(pack);
                    Ok(())
                },
            )?;
            if packs.len().div_ceil(COMPACTED_PACK_PAGE_MAX_IDS) as u64 != generation.pages.count {
                return Err(invalid("Noncanonical compacted pack generation page count"));
            }
            groups.insert(generation.end_height, packs);
        }
        Ok(Self(groups))
    }

    pub(in crate::core) fn read(
        vault: VaultId,
        height: u64,
        gens: &[CompactedGeneration],
        epoch: KeyEpoch,
        key: &[u8; 32],
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        Self::read_with_keys(
            vault,
            height,
            gens,
            Some(epoch),
            &|found| (found == epoch).then_some(*key),
            fetch,
        )
    }

    pub(in crate::core) fn union(self) -> Result<BTreeSet<PackId>> {
        let mut seen = BTreeSet::new();
        for pack in self.0.into_values().flatten() {
            if !seen.insert(pack) {
                return Err(invalid(
                    "Duplicate pack identity across compaction generations",
                ));
            }
        }
        Ok(seen)
    }

    pub(in crate::core) fn advance(
        &mut self,
        height: u64,
        mut cumulative: BTreeSet<PackId>,
    ) -> Result<()> {
        if height == 0 {
            return Err(invalid("Zero generation height"));
        }
        let mut merged = Vec::new();
        let start = height & (height - 1);
        for (&end, packs) in &self.0 {
            if !permitted(height - 1, end) {
                return Err(invalid("Unexpected predecessor pack generation"));
            }
            for pack in packs {
                if !cumulative.remove(pack) {
                    return Err(invalid("Lost or duplicate compacted pack identity"));
                }
                if end > start {
                    merged.push(*pack);
                }
            }
        }
        self.0.retain(|&end, _| end <= start);
        merged.extend(cumulative);
        if !merged.is_empty() {
            merged.sort_unstable();
            self.0.insert(height, merged);
        }
        Ok(())
    }

    pub(in crate::core) fn build(
        &self,
        vault: VaultId,
        epoch: KeyEpoch,
        key: &[u8; 32],
        mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
    ) -> Result<Vec<CompactedGeneration>> {
        let mut out = Vec::with_capacity(self.0.len());
        for (&end, packs) in &self.0 {
            let leaves = build_compacted_pack_pages(vault, epoch, key, packs, &mut write)?;
            let pages = build_page_list(vault, epoch, key, leaves, &mut write)?;
            out.push(CompactedGeneration {
                end_height: end,
                pages,
            });
        }
        Ok(out)
    }

    /// Advance predecessor inline pack generations to `height` without re-reading
    /// or re-encrypting unmerged generations (`end_height <= height & (height - 1)`).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::core) fn advance_reusing_prefix(
        vault: VaultId,
        height: u64,
        prev_gens: &[CompactedGeneration],
        newly_compacted: &[PackId],
        epoch: KeyEpoch,
        key: &[u8; 32],
        keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
        mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
    ) -> Result<Vec<CompactedGeneration>> {
        if height == 0 {
            return Err(invalid("Zero generation height"));
        }
        if height > 1 {
            validate_schedule(height - 1, prev_gens)?;
        } else if !prev_gens.is_empty() {
            return Err(invalid("Height 1 cannot have predecessor pack generations"));
        }
        let start = height & (height - 1);
        let mut result = Vec::new();
        let mut runs = Vec::new();
        for generation in prev_gens {
            if generation.end_height <= start {
                result.push(*generation);
            } else {
                let (_, pages) =
                    walk_page_list(vault, keys, None, &generation.pages, fetch, false)?;
                runs.push(pages);
            }
        }
        let mut leaves = Vec::new();
        merge_tail(
            runs,
            newly_compacted,
            COMPACTED_PACK_PAGE_MAX_IDS,
            |pack| pack,
            |name| {
                let mut entries = Vec::new();
                visit_compacted_pack_pages_with_keys(vault, &[name], keys, None, fetch, |item| {
                    entries.push(item);
                    Ok(())
                })?;
                Ok(entries)
            },
            |items| {
                leaves.extend(build_compacted_pack_pages(
                    vault, epoch, key, items, &mut write,
                )?);
                Ok(())
            },
        )?;
        if !leaves.is_empty() {
            let pages = build_page_list(vault, epoch, key, leaves, &mut write)?;
            result.push(CompactedGeneration {
                end_height: height,
                pages,
            });
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64) -> CompactedVersion {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        let mut file = [0; 16];
        file[..8].copy_from_slice(&n.to_be_bytes());
        CompactedVersion {
            id: VersionId(bytes),
            file: FileId(file),
            class: CompactedEntryClass::PathFile,
        }
    }

    #[test]
    fn carry_streams_pages_and_rejects_invalid_runs() -> Result<()> {
        let a = ObjectName::checkpoint_data(&[1; 128])?;
        let b = ObjectName::checkpoint_data(&[2; 128])?;
        let c = ObjectName::checkpoint_data(&[3; 128])?;
        let emitted = std::cell::Cell::new(0);
        let mut result = Vec::new();
        merge_tail(
            vec![vec![a, b], vec![c]],
            &[2, 6],
            2,
            |n| n,
            |name| {
                Ok(if name == a {
                    vec![1, 4]
                } else if name == b {
                    assert!(emitted.get() > 0);
                    vec![7]
                } else {
                    vec![3, 5]
                })
            },
            |leaf| {
                emitted.set(emitted.get() + 1);
                result.push(leaf.to_vec());
                Ok(())
            },
        )?;
        assert_eq!(result, [vec![1, 2], vec![3, 4], vec![5, 6], vec![7]]);
        for (first, last) in [(vec![1], 3), (vec![1, 3], 2), (vec![1, 2], 4)] {
            assert!(
                merge_tail(
                    vec![vec![a, b]],
                    &[4],
                    2,
                    |n| n,
                    |name| Ok(if name == a { first.clone() } else { vec![last] }),
                    |_| Ok(())
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn generation_count_at_maximum_height() -> Result<()> {
        let vault = VaultId([1; 16]);
        let height = u64::MAX;
        let epoch = KeyEpoch([9; 32]);
        let key = [7; 32];
        for count in [63, 64, 65] {
            let mut runs = BTreeMap::new();
            for bit in 0..count.min(64) {
                runs.insert(u64::MAX << bit, vec![entry(bit)]);
            }
            if count == 65 {
                runs.insert(1, vec![entry(64)]);
            }
            let mut data = BTreeMap::new();
            let list = Generations(runs).build(vault, epoch, &key, |n, b| {
                data.insert(n, b);
                Ok(())
            })?;
            let read = Generations::read(vault, height, &list, epoch, &key, &mut |n| {
                Ok(data.get(&n).cloned())
            });
            if count == 65 {
                assert!(read.is_err());
            } else {
                assert_eq!(
                    read?.union()?,
                    (0..count)
                        .map(|i| {
                            let e = entry(i);
                            (e.id, e)
                        })
                        .collect()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn carries_remain_recoverable_across_epochs_and_interruptions() -> Result<()> {
        use prost::Message as _;
        let vault = VaultId([1; 16]);
        let mut gen_set = Generations::default();
        let mut data = BTreeMap::new();
        let mut previous: Vec<CompactedGeneration> = Vec::new();
        for h in 1..=16u64 {
            let epoch = KeyEpoch([h as u8; 32]);
            let key = [h as u8; 32];
            let expected = (0..h)
                .map(|n| {
                    let e = entry(100 - n);
                    (e.id, e)
                })
                .collect::<BTreeMap<_, _>>();
            gen_set.advance(h, expected.clone())?;
            assert_eq!(gen_set.0.len(), h.count_ones() as usize);
            let mut count = 0;
            assert!(
                gen_set
                    .build(vault, epoch, &key, |_, _| {
                        count += 1;
                        if count == 1 {
                            Err(Error::Aborted)
                        } else {
                            Ok(())
                        }
                    })
                    .is_err()
            );
            let mut written = BTreeMap::new();
            let start = h & (h - 1);
            let list = Generations::advance_reusing_prefix(
                vault,
                h,
                &previous,
                &[entry(101 - h)],
                epoch,
                &key,
                &|ep| Some(ep.0),
                &mut |name| {
                    assert!(
                        !previous
                            .iter()
                            .any(|g| g.end_height <= start && g.pages.top == Some(name))
                    );
                    Ok(data.get(&name).cloned())
                },
                |name, bytes| {
                    written.insert(name, bytes);
                    Ok(())
                },
            )?;
            assert_eq!(written.len(), 1);
            data.extend(written);
            let read = |height, gens: &[CompactedGeneration], current, key| {
                Generations::read_with_keys(
                    vault,
                    height,
                    gens,
                    Some(current),
                    &|ep| Some(if ep == current { key } else { ep.0 }),
                    &mut |name| Ok(data.get(&name).cloned()),
                )
            };
            assert!(read(h, &list, epoch, [0; 32]).is_err());
            assert_eq!(read(h, &list, epoch, key)?.union()?, expected);
            if let Some(path) = std::env::var_os("CIPHERFS_GENERATION_FIXTURE") {
                let dir = std::path::PathBuf::from(path).join(h.to_string());
                std::fs::create_dir_all(&dir)?;
                let wrapper = pb::AnchorCandidate {
                    compacted_versions: list
                        .iter()
                        .map(CompactedGeneration::to_proto)
                        .collect::<Result<_>>()?,
                    ..Default::default()
                };
                std::fs::write(dir.join("root"), wrapper.encode_to_vec())?;
                for bytes in data.values() {
                    if page_frame::peek_header(bytes)?.key_epoch == epoch {
                        std::fs::write(dir.join(blake3::hash(bytes).to_hex().as_str()), bytes)?;
                    }
                }
            }
            previous = list;
        }
        assert!(gen_set.advance(17, BTreeMap::new()).is_err());
        assert!(
            Generations(BTreeMap::from([(2, vec![entry(1)]), (3, vec![entry(1)])]))
                .union()
                .is_err()
        );
        assert_eq!(
            (0..64)
                .filter(|bit| permitted(u64::MAX, u64::MAX << bit))
                .count(),
            64
        );
        // Advancing without new retired IDs still merges any trailing carry
        // violating `height - prev_end < (prev_end & -prev_end)` (FORMAT.md §7.6).
        let mut carry_test = Generations::default();
        let e1 = entry(1);
        let one = BTreeMap::from([(e1.id, e1)]);
        carry_test.advance(1, one.clone())?;
        assert!(carry_test.0.contains_key(&1));
        carry_test.advance(2, one.clone())?;
        assert!(carry_test.0.contains_key(&2));
        assert!(!carry_test.0.contains_key(&1));
        carry_test.advance(3, one.clone())?;
        assert!(carry_test.0.contains_key(&2));
        assert!(!carry_test.0.contains_key(&3));
        Ok(())
    }
}
