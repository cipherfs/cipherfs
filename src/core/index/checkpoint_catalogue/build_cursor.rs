//! Bounded local snapshots of the current incremental directory build frontier.

use super::*;
use crate::core::wire::metadata_generated as local;

const DIRECTORY_REFERENCE_MAX_BYTES: usize = 256;
/// Hard local build-cursor budget: one leaf page, one incomplete branch per
/// format level, last leaf and protobuf framing.
pub const CATALOGUE_BUILD_CURSOR_MAX_BYTES: usize = SHARD_MAX_BYTES
    + CATALOGUE_DEPTH_MAX_COUNT as usize
        * CATALOGUE_FANOUT_MAX_COUNT
        * (DIRECTORY_REFERENCE_MAX_BYTES + 8)
    + CATALOGUE_REFERENCE_MAX_BYTES
    + 4_096;

impl<'a> CatalogueBuilder<'a> {
    /// Number of leaf shard references pushed to this builder so far.
    pub fn processed_leaf_count(&self) -> u64 {
        self.processed_leaf_count
    }

    /// Most recently pushed shard reference, if any.
    pub fn last_shard(&self) -> Option<&ShardReference> {
        self.previous.as_ref()
    }

    /// Serialize the current incremental build frontier into a bounded local cursor.
    pub fn save_cursor(&self) -> Result<Vec<u8>> {
        if self.failed {
            return Err(invalid("Failed checkpoint builder cannot be checkpointed"));
        }
        let cursor = local::LocalCheckpointCatalogueBuildCursor {
            vault_id: self.vault.0.to_vec(),
            key_epoch: self.epoch.0.to_vec(),
            page_max_bytes: self.limits.page_max_bytes as u64,
            fanout_max_count: self.limits.fanout_max_count as u32,
            depth_max_count: self.limits.depth_max_count,
            leaves: self
                .leaves
                .iter()
                .map(|entry| match entry {
                    Entry::Shard(shard) => shard.canonical_bytes(),
                    Entry::Child(_) => Err(invalid("Checkpoint build leaf contains a branch")),
                })
                .collect::<Result<_>>()?,
            levels: self
                .levels
                .iter()
                .map(|children| {
                    Ok(local::LocalCheckpointCatalogueBuildLevel {
                        children: children
                            .iter()
                            .map(|reference| {
                                let bytes = reference.canonical_bytes()?;
                                if bytes.len() > DIRECTORY_REFERENCE_MAX_BYTES {
                                    return Err(invalid(
                                        "Checkpoint directory reference exceeds local build bound",
                                    ));
                                }
                                Ok(bytes)
                            })
                            .collect::<Result<_>>()?,
                    })
                })
                .collect::<Result<_>>()?,
            previous: self
                .previous
                .as_ref()
                .map(ShardReference::canonical_bytes)
                .transpose()?,
            processed_leaf_count: self.processed_leaf_count,
        };
        let bytes = cursor.encode_to_vec();
        if bytes.len() > CATALOGUE_BUILD_CURSOR_MAX_BYTES {
            return Err(invalid("Checkpoint build cursor exceeds its bound"));
        }
        Ok(bytes)
    }

    /// Restore an incremental catalogue builder from a previously saved local build cursor.
    pub fn resume(
        vault: VaultId,
        epoch: KeyEpoch,
        key: &'a [u8; 32],
        limits: CatalogueLimits,
        cursor: &[u8],
    ) -> Result<Self> {
        if cursor.len() > CATALOGUE_BUILD_CURSOR_MAX_BYTES {
            return Err(invalid("Checkpoint build cursor exceeds its bound"));
        }
        let saved: local::LocalCheckpointCatalogueBuildCursor =
            crate::core::wire::decode_message(cursor)?;
        let mut result = Self::new(vault, epoch, key, limits)?;
        if saved.encode_to_vec() != cursor
            || saved.vault_id != vault.0
            || saved.key_epoch != epoch.0
            || saved.page_max_bytes != limits.page_max_bytes as u64
            || saved.fanout_max_count != limits.fanout_max_count as u32
            || saved.depth_max_count != limits.depth_max_count
            || saved.levels.len() > limits.depth_max_count as usize
            || saved.leaves.len() > limits.fanout_max_count
            || saved.previous.is_some() != (saved.processed_leaf_count != 0)
            || (saved.processed_leaf_count == 0
                && (!saved.leaves.is_empty() || !saved.levels.is_empty()))
            || (saved.processed_leaf_count != 0 && saved.leaves.is_empty())
        {
            return Err(invalid("Checkpoint build cursor binding or shape differs"));
        }
        result.previous = saved
            .previous
            .as_deref()
            .map(ShardReference::from_canonical_bytes)
            .transpose()?;
        result.leaves = saved
            .leaves
            .iter()
            .map(|body| Ok(Entry::Shard(ShardReference::from_canonical_bytes(body)?)))
            .collect::<Result<_>>()?;
        validate_entries(&result.leaves, 0, limits)?;
        for pair in result.leaves.windows(2) {
            if let [Entry::Shard(previous), Entry::Shard(next)] = pair {
                validate_successor(Some(previous), next)?;
            }
        }
        if !result.fits(0, &result.leaves)? {
            return Err(invalid(
                "Checkpoint build leaf exceeds its captured page budget",
            ));
        }
        if let Some(Entry::Shard(last)) = result.leaves.last() {
            if result.previous.as_ref() != Some(last) {
                return Err(invalid(
                    "Checkpoint build last shard differs from buffered leaf",
                ));
            }
        }
        let mut minimum_count = result.leaves.len() as u64;
        for (level, saved_level) in saved.levels.iter().enumerate() {
            if saved_level.children.len() > limits.fanout_max_count {
                return Err(invalid("Checkpoint build branch exceeds captured fanout"));
            }
            let children = saved_level
                .children
                .iter()
                .map(|body| {
                    if body.len() > DIRECTORY_REFERENCE_MAX_BYTES {
                        return Err(invalid(
                            "Checkpoint directory reference exceeds local build bound",
                        ));
                    }
                    let reference = CatalogueReference::from_canonical_bytes(body)?;
                    if reference.level != level as u32 || reference.is_empty() {
                        return Err(invalid("Checkpoint build child level is invalid"));
                    }
                    Ok(reference)
                })
                .collect::<Result<Vec<_>>>()?;
            if children
                .windows(2)
                .any(|pair| pair[0].last_bound() >= pair[1].first_bound())
            {
                return Err(invalid("Checkpoint build branch ranges overlap"));
            }
            let entries = children
                .iter()
                .cloned()
                .map(Entry::Child)
                .collect::<Vec<_>>();
            if !result.fits(level as u32 + 1, &entries)? {
                return Err(invalid(
                    "Checkpoint build branch exceeds its captured page budget",
                ));
            }
            minimum_count += children.len() as u64;
            result.levels.push(children);
        }
        let mut previous_last: Option<(ContributionKind, &[u8])> = None;
        for children in result.levels.iter().rev() {
            for child in children {
                let first = child
                    .first_bound()
                    .ok_or_else(|| invalid("Empty build branch child"))?;
                if previous_last.is_some_and(|last| last >= first) {
                    return Err(invalid("Checkpoint build frontier ranges overlap"));
                }
                previous_last = child.last_bound();
            }
        }
        if let Some(Entry::Shard(first)) = result.leaves.first() {
            if previous_last.is_some_and(|last| last >= first.first_bound()) {
                return Err(invalid("Checkpoint build leaf overlaps an emitted subtree"));
            }
        }
        if saved.processed_leaf_count < minimum_count {
            return Err(invalid(
                "Checkpoint build count is smaller than its frontier",
            ));
        }
        result.processed_leaf_count = saved.processed_leaf_count;
        Ok(result)
    }
}
