//! Remote content packs.
//!
//! A pack is the plain concatenation of unit ciphertexts, with no header,
//! named `p/<owner>/<slot>/b3-<hash>-<len:08x>`. Whole small versions can share a
//! pack. Larger versions and small changes use file-specific packs. A
//! `PackLocator` index record tells every device where each unit lies.

use crate::sync::object_store::ObjectName;
use cipherfs::core::index::PackLocator;

/// Size a pack is flushed at.
pub const PACK_TARGET_BYTES: u64 = 6 * 1024 * 1024;
/// Smallest regular target pack, independently of the small-unit threshold.
pub const PACK_MIN_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes accumulated in a regular pack before joining a final piece.
pub const PACK_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// One immutable slot with durable final bytes ready for upload.
#[derive(Debug, Clone)]
pub struct FinishedPack {
    /// Owner slot and complete immutable catalogue.
    pub preparation: cipherfs::core::PreparedRemotePack,
    /// Canonical owner/slot/hash/length name.
    pub name: ObjectName,
    /// Exact frozen bytes, reused across interrupted uploads.
    pub bytes: Vec<u8>,
    /// Complete first catalogue.
    pub locator: PackLocator,
}

impl FinishedPack {
    pub fn recover(
        vault: &cipherfs::core::Vault,
        preparation: cipherfs::core::PreparedRemotePack,
    ) -> cipherfs::core::Result<Self> {
        let bytes = vault.prepared_remote_pack_bytes(&preparation)?;
        Ok(Self {
            name: preparation.locator.pack,
            locator: preparation.locator.clone(),
            bytes,
            preparation,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    /// `length` deterministic pseudo-random bytes, different for each
    /// `seed`. They do not compress, so each unit keeps the stored length
    /// the case was chosen for.
    fn noise(seed: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        blake3::Hasher::new()
            .update(&seed.to_le_bytes())
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    #[test]
    fn packs_stay_within_bounds_and_locate_their_units() {
        let root = tempfile::tempdir().unwrap();
        let vault = cipherfs::core::Vault::create(root.path(), "password").unwrap();
        let mut options = vault.write_options().unwrap();
        options.remote_packs.pack_small_unit_max_bytes = PACK_MIN_BYTES;
        vault.set_write_options(options).unwrap();
        let mut packs = Vec::new();
        let sizes = [
            10,
            3 * MIB,
            4 * MIB,
            5 * MIB,
            70_000,
            2 * MIB,
            8 * MIB,
            1,
            4 * MIB + 1,
            3 * MIB,
            900_000,
            64 * 1024,
            4 * MIB,
            4 * MIB,
            4 * MIB,
            123,
        ];
        let mut units = Vec::new();
        for (index, size) in sizes.iter().enumerate() {
            let overhead = cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES as usize;
            let plaintext = noise(index as u64, size.saturating_sub(overhead).max(1));
            let (hash, data) = vault.seal_unit_for_test(&plaintext).unwrap();
            assert_eq!(data.len(), plaintext.len() + overhead);
            units.push((hash, data.clone()));
            packs.extend(vault.append_remote_pack_unit(hash, &data).unwrap());
        }
        packs.extend(vault.flush_remote_pack(true).unwrap());
        let packs = packs
            .into_iter()
            .map(|pack| FinishedPack::recover(&vault, pack).unwrap())
            .collect::<Vec<_>>();
        for pack in &packs {
            let len = pack.bytes.len() as u64;
            let largest_unit = u64::from(cipherfs::core::index::MAX_UNIT_PLAINTEXT_BYTES)
                + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES);
            assert!(len < largest_unit + PACK_MIN_BYTES, "pack of {len} bytes");
        }
        for (hash, data) in units {
            let pack = packs
                .iter()
                .find(|pack| pack.locator.unit_ranges().any(|(unit, _, _)| unit == hash))
                .unwrap();
            assert!(pack.locator.is_well_formed());
            assert_eq!(
                pack.name,
                ObjectName::pack(
                    pack.preparation.prepared.pack_id.owner(),
                    pack.preparation.prepared.pack_id.slot(),
                    &pack.bytes
                )
                .unwrap()
            );
            let (_, offset, len) = pack
                .locator
                .unit_ranges()
                .find(|(unit, _, _)| *unit == hash)
                .unwrap();
            assert_eq!(
                &pack.bytes[offset as usize..(offset + len) as usize],
                &data[..]
            );
        }
    }
}
