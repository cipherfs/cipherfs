//! Which existing ciphertext a new write may reference instead of uploading.
//!
//! A unit is named by its plaintext, so a write that produces a unit the vault
//! already holds elsewhere can reference that copy. It does so only when the
//! copy is one this device wrote or checked (C3), uses the epoch and subtree
//! new content gets now under any scheme this build opens, is not fenced,
//! reaches every store this device writes to, and lies where the file's own
//! packs go. Otherwise the write stores
//! another copy: a second copy costs space, a split file costs the file.

use super::*;
use crate::core::index::{UnitEncryption, UnitId};
use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};

/// What a write keeps in case a referenced copy is fenced before it commits.
pub(super) enum Fallback {
    /// This device holds a copy; it is pinned and re-packed if needed, under
    /// its own encryption.
    Held,
    /// This device holds no copy: the write's own ciphertext waits in
    /// temporary staging, counted against the staging budget.
    Sealed {
        encryption: UnitEncryption,
        _reservation: super::staging_space::Reservation,
    },
}

impl VaultInner {
    /// Whether a write of the subtree and epoch of `encryption` may reference
    /// an existing copy of `unit`, under any scheme this build opens; the
    /// scheme a new copy would get does not matter. `other_file` says the
    /// copy may belong to another file, whose packs may lie on other volumes.
    pub(super) fn reusable_location(
        &self,
        tx: &impl TxRead,
        unit: &UnitId,
        encryption: UnitEncryption,
        other_file: bool,
    ) -> Result<bool> {
        let stores = self.db.local_stores()?;
        if other_file && self.places_files_on_volumes(tx, &stores)? {
            return Ok(false);
        }
        // A committed write of this device still in one of its open packs:
        // written here, under this encryption, uploaded by this device.
        if self.open_remote_pack_holds_as(unit, encryption) {
            return Ok(true);
        }
        // The writer rule leaves out fenced packs; only active published
        // or locally prepared packs are locations at all.
        for location in unit_locations_in(tx, unit, LocationRule::Writer)? {
            if !same_keys_and_opened(location.encryption, encryption) {
                continue;
            }
            let Some(pack) = location.pack.pack_id() else {
                continue;
            };
            if !crate::core::storage::verified_positions::holds(
                tx,
                pack,
                location.offset_bytes,
                location.length_bytes,
            )? {
                continue;
            }
            // Each store must stay self-sufficient: a version that names a
            // pack one of this device's stores lacks leaves that store unable
            // to read the file on its own. This device uploads its own packs
            // to every store it writes to; another device's pack must already
            // be in each of them. A device with no store keeps the content of
            // what it writes itself, so another device's copy serves only
            // when this device holds it.
            let in_every_store = if stores.is_empty() {
                self.cas.has_cached_chunk(unit)?
            } else {
                stores.iter().try_fold(true, |all, store| {
                    Ok::<_, Error>(
                        all && super::remote_packs::has_store_confirmation(tx, &store.id, pack)?,
                    )
                })?
            };
            if pack.owner() == self.device_id || in_every_store {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a store or this device's full storage chooses volumes per
    /// file, so another file's pack may lie on volumes this file does not use.
    fn places_files_on_volumes(
        &self,
        tx: &impl TxRead,
        stores: &[crate::core::storage::local_policy::StoreConfig],
    ) -> Result<bool> {
        let per_file = |config: &crate::core::storage::local_policy::StoreConfig| {
            matches!(
                config.location,
                crate::core::storage::local_policy::StoreLocation::Volumes { .. }
            ) && !config.location.has_sole_write_volume()
        };
        Ok(stores.iter().any(per_file)
            || super::full_storage::configuration(tx)?
                .as_ref()
                .is_some_and(per_file))
    }
}

/// Whether a copy under `held` serves a write that seals under `wanted`:
/// the same epoch and subtree, under a scheme this build opens.
pub(super) fn same_keys_and_opened(held: UnitEncryption, wanted: UnitEncryption) -> bool {
    held.epoch == wanted.epoch && held.subtree == wanted.subtree && held.scheme.is_opened()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::SubtreeId;

    fn data() -> Vec<u8> {
        (0..100_000u32).map(|index| (index % 251) as u8).collect()
    }

    /// Where the first unit of `path` lies in a pack this device sealed.
    fn sealed_pack(vault: &Vault, path: &str) -> Result<(UnitId, crate::core::index::PackId)> {
        let id = vault.content_units(path)?[0];
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let pack = unit_locations_in(&tx, &id, LocationRule::All)?
            .into_iter()
            .find_map(|location| location.pack.pack_id())
            .ok_or(Error::Aborted)?;
        Ok((id, pack))
    }

    fn sealed(vault: &Vault, path: &str, bytes: &[u8]) -> Result<()> {
        vault.write_file(path, bytes)?;
        vault.flush_pending_records()?;
        vault.flush_remote_pack(true)?;
        Ok(())
    }

    #[test]
    fn the_same_content_at_another_path_uploads_no_new_ciphertext() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        let bytes = data();
        // A committed write still in its open pack, then a sealed pack.
        vault.write_file("open", &bytes)?;
        vault.write_file("copy-of-open", &bytes)?;
        vault.flush_pending_records()?;
        assert!(vault.flush_remote_pack(true)?.is_some());
        assert!(vault.flush_remote_pack(true)?.is_none());
        vault.write_file("copy-of-sealed", &bytes)?;
        vault.flush_pending_records()?;
        assert!(vault.flush_remote_pack(true)?.is_none());
        for path in ["copy-of-open", "copy-of-sealed"] {
            assert_eq!(vault.content_units(path)?, vault.content_units("open")?);
            assert_eq!(vault.read_file(path)?, bytes);
        }
        Ok(())
    }

    #[test]
    fn a_copy_under_either_opened_scheme_is_reused_across_files() -> Result<()> {
        use crate::core::index::ContentScheme;
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        let mut incompressible = vec![0; 100_000];
        blake3::Hasher::new()
            .update(b"reuse")
            .finalize_xof()
            .fill(&mut incompressible);
        let compressible = data();
        sealed(&vault, "plain", &incompressible)?;
        sealed(&vault, "packed", &compressible)?;
        for (path, scheme) in [("plain", ContentScheme::V1), ("packed", ContentScheme::V2)] {
            let id = vault.content_units(path)?[0];
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let locations = unit_locations_in(&tx, &id, LocationRule::All)?;
            assert!(!locations.is_empty());
            assert!(
                locations
                    .iter()
                    .all(|location| location.encryption.scheme == scheme)
            );
        }
        // Copies at other paths reference what is there: no new pack.
        vault.write_file("plain-copy", &incompressible)?;
        vault.write_file("packed-copy", &compressible)?;
        vault.flush_pending_records()?;
        assert!(vault.flush_remote_pack(true)?.is_none());
        assert_eq!(vault.read_file("plain-copy")?, incompressible);
        assert_eq!(vault.read_file("packed-copy")?, compressible);
        Ok(())
    }

    #[test]
    fn a_position_this_device_never_checked_is_not_reused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        let bytes = data();
        sealed(&vault, "first", &bytes)?;
        let (_, pack) = sealed_pack(&vault, "first")?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            crate::core::storage::verified_positions::forget_pack(&tx, pack)?;
            tx.commit()?;
        }
        vault.write_file("second", &bytes)?;
        vault.flush_pending_records()?;
        // Another copy is written: one more pack goes up.
        assert!(vault.flush_remote_pack(true)?.is_some());
        assert_eq!(vault.read_file("second")?, bytes);
        Ok(())
    }

    #[test]
    fn only_a_copy_under_the_current_encryption_and_on_this_files_volumes_is_reused() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        sealed(&vault, "first", &data())?;
        let (id, _) = sealed_pack(&vault, "first")?;
        let inner = vault.lock_inner()?;
        let current = inner
            .subtree_unit_keys(SubtreeId::ROOT)?
            .encryption(inner.current_epoch);
        let tx = inner.db.read()?;
        // The held copy compressed; a write that would seal under scheme 1
        // still takes it.
        assert!(
            unit_locations_in(&tx, &id, LocationRule::All)?
                .iter()
                .all(|location| location.encryption.scheme
                    == crate::core::index::ContentScheme::V2)
        );
        assert!(inner.reusable_location(&tx, &id, current, true)?);
        for other in [
            UnitEncryption {
                epoch: crate::core::index::KeyEpoch([9; 32]),
                ..current
            },
            UnitEncryption {
                subtree: SubtreeId([1; 16]),
                ..current
            },
        ] {
            assert!(!inner.reusable_location(&tx, &id, other, true)?);
        }
        drop(tx);
        // A store that picks volumes per file keeps other files' copies out;
        // the same file's packs go to the same volumes.
        let volumes = [root.path().join("disk-a"), root.path().join("disk-b")];
        for volume in &volumes {
            std::fs::create_dir_all(volume)?;
        }
        inner
            .db
            .set_local_stores(&[crate::core::storage::local_policy::StoreConfig::new(
                crate::core::StoreId([5; 16]),
                crate::core::storage::local_policy::StoreLocation::Volumes {
                    volumes: volumes
                        .iter()
                        .map(|path| {
                            crate::core::storage::local_policy::VolumeConfig::new(path.clone())
                        })
                        .collect(),
                    copies: 1,
                },
            )])?;
        let tx = inner.db.read()?;
        assert!(!inner.reusable_location(&tx, &id, current, true)?);
        assert!(inner.reusable_location(&tx, &id, current, false)?);
        Ok(())
    }

    #[test]
    fn a_copy_no_longer_reusable_at_commit_is_replaced_by_the_held_one() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        let bytes = data();
        sealed(&vault, "first", &bytes)?;
        let (id, pack) = sealed_pack(&vault, "first")?;
        let staged = vault
            .prepare_write("second")?
            .read_from_reader(std::io::Cursor::new(bytes.clone()))?;
        // Between staging and commit the chosen copy stops qualifying, as a
        // fence would make it.
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            crate::core::storage::verified_positions::forget_pack(&tx, pack)?;
            tx.commit()?;
        }
        vault.commit_write(staged)?;
        vault.flush_pending_records()?;
        // The held copy is packed again under its own encryption.
        assert!(vault.flush_remote_pack(true)?.is_some());
        assert_eq!(vault.content_units("second")?, vec![id]);
        assert_eq!(vault.read_file("second")?, bytes);
        Ok(())
    }
}
