//! Durable ciphertext fetched before its pack locator is available.
//!
//! One unit may have several ciphertexts, one per scheme, key epoch and
//! subtree. Each received copy is kept as
//! `staging/received-<lookup>/<scheme>-<key epoch>-<subtree>` and enters only
//! the cache range of a pack whose locator encrypts the unit the same way.
//!
//! A unit is named by its plaintext, so its identity appears only inside
//! encrypted index segments (format C6). `<lookup>` is the device-local keyed
//! lookup of the unit, which says nothing to a holder of the vault keys who
//! lacks this device's storage key. A sealed `unit` file beside the copies
//! gives the identity back to this device when it recovers its staging.

use super::{Error, Result, staging_space::StagingSpace};
use crate::core::index::{
    ContentScheme, KeyEpoch, PACKED_UNIT_OVERHEAD_BYTES, SubtreeId, UnitEncryption,
};
use crate::core::{
    crypto::{decode_id_text, encode_id_text},
    helpers::try_bytes_into,
    owner::private::PrivateDirectory,
    storage::local_crypto::LocalCrypto,
};
use std::{
    io::{ErrorKind, Read, Write},
    sync::Arc,
};

const UNIT_PREFIX: &str = "received-";
const PENDING_PREFIX: &str = ".incoming-unit-";
/// The sealed identity of the unit whose copies share a directory.
const IDENTITY_FILE: &str = "unit";
/// Table name bound into the sealed identity's AAD; its key is the lookup.
const IDENTITY_TABLE: &str = "received_units";
/// A sealed 32-byte identity: envelope framing, nonce, value and tag.
const MAX_IDENTITY_BYTES: u64 = 128;
const MAX_UNIT_BYTES: u64 =
    crate::core::index::MAX_UNIT_PLAINTEXT_BYTES as u64 + PACKED_UNIT_OVERHEAD_BYTES as u64;

fn lookup(keys: &LocalCrypto, hash: &[u8; 32]) -> [u8; 32] {
    keys.lookup(crate::core::format::labels::LOOKUP_RECEIVED_UNIT, hash)
}

/// The directory holding the received copies of one unit.
pub(in crate::core) fn name(keys: &LocalCrypto, hash: &[u8; 32]) -> String {
    format!("{UNIT_PREFIX}{}", encode_id_text(&lookup(keys, hash)))
}

/// The file name of one copy: scheme code, key epoch and subtree.
pub(in crate::core) fn copy_name(encryption: UnitEncryption) -> String {
    format!(
        "{}-{}-{}",
        encryption.scheme.code(),
        encode_id_text(&encryption.epoch.0),
        encode_id_text(&encryption.subtree.0)
    )
}

fn parse_copy_name(name: &str) -> Option<UnitEncryption> {
    let mut parts = name.split('-');
    // A device stages only copies it opens, so no other scheme names one.
    let scheme = ContentScheme::from_code(parts.next()?.parse().ok()?)
        .ok()
        .filter(|scheme| scheme.is_opened())?;
    let epoch = try_bytes_into(&decode_id_text(parts.next()?, 32).ok()?).ok()?;
    let subtree = try_bytes_into(&decode_id_text(parts.next()?, 16).ok()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    let encryption = UnitEncryption {
        scheme,
        epoch: KeyEpoch(epoch),
        subtree: SubtreeId(subtree),
    };
    // Only the canonical spelling names a copy.
    (copy_name(encryption) == name).then_some(encryption)
}

/// The lookup a canonical unit directory name carries.
fn parse_name(name: &str) -> Option<[u8; 32]> {
    let lookup = try_bytes_into(&decode_id_text(name.strip_prefix(UNIT_PREFIX)?, 32).ok()?).ok()?;
    (format!("{UNIT_PREFIX}{}", encode_id_text(&lookup)) == name).then_some(lookup)
}

fn missing_ok<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn unit_directory(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    hash: &[u8; 32],
) -> Result<Option<PrivateDirectory>> {
    missing_ok(directory.child(&name(keys, hash), false))
}

fn listed_copies(unit: &PrivateDirectory) -> Result<Vec<UnitEncryption>> {
    let mut copies = Vec::new();
    for entry in std::fs::read_dir(unit.path())? {
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::DirectoryEntry, 1);
        if let Some(encryption) = entry?.file_name().to_str().and_then(parse_copy_name) {
            copies.push(encryption);
        }
    }
    copies.sort();
    Ok(copies)
}

/// The encryptions of the received copies of a unit, in order.
pub(super) fn copies(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    hash: &[u8; 32],
) -> Result<Vec<UnitEncryption>> {
    match unit_directory(keys, directory, hash)? {
        Some(unit) => listed_copies(&unit),
        None => Ok(Vec::new()),
    }
}

/// One received copy, under exactly `encryption`.
pub(super) fn read_copy(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    hash: &[u8; 32],
    encryption: UnitEncryption,
) -> Result<Option<Vec<u8>>> {
    let Some(unit) = unit_directory(keys, directory, hash)? else {
        return Ok(None);
    };
    let Some(file) = missing_ok(unit.open_file(&copy_name(encryption), false))? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_UNIT_BYTES + 1).read_to_end(&mut bytes)?;
    // The unit was checked against its identity before it was staged, and
    // is checked again when it is opened.
    if !(u64::from(PACKED_UNIT_OVERHEAD_BYTES) + 1..=MAX_UNIT_BYTES).contains(&(bytes.len() as u64))
    {
        return Err(Error::Corrupted(
            "Received staging unit has an invalid length".into(),
        ));
    }
    Ok(Some(bytes))
}

/// The first received copy of a unit, with its encryption. Readers offer
/// every copy to their check instead.
#[cfg(test)]
pub(super) fn read(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    hash: &[u8; 32],
) -> Result<Option<(UnitEncryption, Vec<u8>)>> {
    for encryption in copies(keys, directory, hash)? {
        if let Some(bytes) = read_copy(keys, directory, hash, encryption)? {
            return Ok(Some((encryption, bytes)));
        }
    }
    Ok(None)
}

/// Whether a received copy of the unit exists, without reading it.
pub(super) fn contains(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    hash: &[u8; 32],
) -> Result<bool> {
    Ok(!copies(keys, directory, hash)?.is_empty())
}

/// The unit a directory's sealed identity names, if it is intact.
fn identity(
    keys: &LocalCrypto,
    unit: &PrivateDirectory,
    lookup_bytes: &[u8; 32],
) -> Result<Option<[u8; 32]>> {
    let Some(file) = missing_ok(unit.open_file(IDENTITY_FILE, false))? else {
        return Ok(None);
    };
    let mut sealed = Vec::new();
    file.take(MAX_IDENTITY_BYTES + 1).read_to_end(&mut sealed)?;
    if sealed.len() as u64 > MAX_IDENTITY_BYTES {
        return Ok(None);
    }
    let Ok(plain) = keys.open(IDENTITY_TABLE, lookup_bytes, &sealed) else {
        return Ok(None);
    };
    let Ok(hash) = try_bytes_into::<32>(&plain) else {
        return Ok(None);
    };
    // A copied identity of another unit names that unit's directory.
    Ok((lookup(keys, &hash) == *lookup_bytes).then_some(hash))
}

/// Seal the unit's identity into its directory before its first copy.
fn write_identity(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    unit: &PrivateDirectory,
    hash: &[u8; 32],
) -> Result<()> {
    let lookup_bytes = lookup(keys, hash);
    if identity(keys, unit, &lookup_bytes)?.is_some() {
        return Ok(());
    }
    let sealed = keys.seal(IDENTITY_TABLE, &lookup_bytes, hash)?;
    let mut pending = tempfile::Builder::new()
        .prefix(PENDING_PREFIX)
        .tempfile_in(directory.path())?;
    pending.write_all(&sealed)?;
    pending.as_file().sync_all()?;
    // A damaged identity is replaced; an intact one was checked above.
    pending
        .persist(unit.path().join(IDENTITY_FILE))
        .map_err(|error| error.error)?;
    Ok(())
}

/// Keep bytes the vault's keys opened as `hash` under exactly `encryption`.
pub(super) fn write(
    keys: &LocalCrypto,
    root: &PrivateDirectory,
    space: &Arc<StagingSpace>,
    hash: &[u8; 32],
    encryption: UnitEncryption,
    bytes: &[u8],
) -> Result<()> {
    let length = bytes.len() as u64;
    if !(u64::from(PACKED_UNIT_OVERHEAD_BYTES) + 1..=MAX_UNIT_BYTES).contains(&length) {
        return Err(Error::Corrupted(
            "Received ciphertext unit is invalid".into(),
        ));
    }
    let directory = root.child("staging", true)?;
    if read_copy(keys, &directory, hash, encryption)?.is_some() {
        return Ok(());
    }
    let _reservation = space.reserve(length, false)?;
    let mut pending = tempfile::Builder::new()
        .prefix(PENDING_PREFIX)
        .tempfile_in(directory.path())?;
    pending.write_all(bytes)?;
    pending.as_file().sync_all()?;
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::ChunkFsync, 1);
    let unit = directory.child(&name(keys, hash), true)?;
    write_identity(keys, &directory, &unit, hash)?;
    pending
        .persist_noclobber(unit.path().join(copy_name(encryption)))
        .map_err(|error| error.error)?;
    unit.sync()?;
    directory.sync()?;
    root.sync()
}

/// Remove a unit directory that holds no copy, with its identity.
fn remove_if_empty(directory: &PrivateDirectory, name: &str) -> Result<()> {
    let Some(unit) = missing_ok(directory.child(name, false))? else {
        return Ok(());
    };
    if !listed_copies(&unit)?.is_empty() {
        return Ok(());
    }
    if missing_ok(unit.remove(IDENTITY_FILE))?.is_some() {
        unit.sync()?;
    }
    let identity = unit.identity()?;
    drop(unit);
    match directory.remove_empty_child(name, identity) {
        Ok(()) => directory.sync(),
        Err(Error::Io(error))
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Remove one received copy; returns the bytes it held on disk.
pub(super) fn remove_copy(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    space: &StagingSpace,
    hash: &[u8; 32],
    encryption: UnitEncryption,
) -> Result<u64> {
    let Some(unit) = unit_directory(keys, directory, hash)? else {
        return Ok(0);
    };
    let copy = copy_name(encryption);
    let Some(file) = missing_ok(unit.open_file(&copy, false))? else {
        return Ok(0);
    };
    let allocated = crate::core::storage::durability::allocated_bytes(&unit.path().join(&copy))?;
    drop(file);
    if missing_ok(unit.remove(&copy))?.is_none() {
        return Ok(0);
    }
    unit.sync()?;
    drop(unit);
    space.transferred();
    remove_if_empty(directory, &name(keys, hash))?;
    Ok(allocated)
}

/// Remove every received copy of a unit.
pub(super) fn remove(
    keys: &LocalCrypto,
    directory: &PrivateDirectory,
    space: &StagingSpace,
    hash: &[u8; 32],
) -> Result<u64> {
    let mut removed = 0;
    for encryption in copies(keys, directory, hash)? {
        removed += remove_copy(keys, directory, space, hash, encryption)?;
    }
    Ok(removed)
}

/// Units with received copies; interrupted writes are discarded. A
/// directory whose identity does not open keeps its copies, which are still
/// found by their unit, but is not listed.
pub(super) fn recovered(keys: &LocalCrypto, directory: &PrivateDirectory) -> Result<Vec<[u8; 32]>> {
    let mut names = Vec::new();
    let mut removed = false;
    for entry in std::fs::read_dir(directory.path())? {
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::DirectoryEntry, 1);
        let name = entry?.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with(PENDING_PREFIX) {
            missing_ok(directory.remove(name))?;
            removed = true;
        } else if let Some(lookup_bytes) = parse_name(name) {
            names.push((name.to_owned(), lookup_bytes));
        }
    }
    if removed {
        directory.sync()?;
    }
    let mut held = Vec::with_capacity(names.len());
    for (name, lookup_bytes) in names {
        let Some(unit) = missing_ok(directory.child(&name, false))? else {
            continue;
        };
        let hash = identity(keys, &unit, &lookup_bytes)?;
        let empty = listed_copies(&unit)?.is_empty();
        drop(unit);
        match hash {
            _ if empty => remove_if_empty(directory, &name)?,
            Some(hash) => held.push(hash),
            None => {}
        }
    }
    held.sort_unstable();
    Ok(held)
}

#[cfg(test)]
mod tests;
