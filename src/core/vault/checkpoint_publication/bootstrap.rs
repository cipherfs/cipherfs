//! Immutable checkpoint ciphertext retained for independently verified bootstrap.
use super::*;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

fn file_name(name: ObjectName) -> Result<(String, u64)> {
    let (kind, hash, len, maximum) = match name {
        ObjectName::Checkpoint { hash, len, .. } => (
            'c',
            hash,
            len,
            crate::core::index::checkpoint_manifest::MANIFEST_MAX_BYTES,
        ),
        ObjectName::CheckpointData { hash, len } => ('k', hash, len, SHARD_MAX_BYTES),
        _ => return Err(invalid("Bootstrap cache accepts only checkpoint objects")),
    };
    if len == 0 || len > maximum as u64 {
        return Err(invalid("Bootstrap object exceeds its physical limit"));
    }
    Ok((format!("{kind}-{}-{len:016x}.c", hex::encode(hash)), len))
}

pub(in crate::core::vault) fn read(
    path: &std::path::Path,
    name: ObjectName,
) -> Result<Option<Vec<u8>>> {
    let result = (|| {
        let (file, len) = file_name(name)?;
        let scope = PrivateDirectory::vault(path)?.child("checkpoint-bootstrap", false)?;
        let mut file = scope.open_file(&file, false)?;
        if file.metadata()?.len() != len {
            return Err(invalid("Bootstrap cache length differs"));
        }
        let mut bytes = Vec::new();
        (&mut file).take(len + 1).read_to_end(&mut bytes)?;
        if !name.matches_payload(&bytes) {
            return Err(invalid("Bootstrap cache object differs"));
        }
        #[cfg(feature = "work-metrics")]
        crate::core::work_metrics::checkpoint::record(name, "cache", "-", 0, 0);
        Ok(bytes)
    })();
    match result {
        Ok(bytes) => Ok(Some(bytes)),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(in crate::core::vault) fn read_manifest(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = super::importer::registered_manifest_bytes(inner, name)? {
        return Ok(Some(bytes));
    }
    read(path, name)
}

pub(super) fn reclaim_registered_manifest(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
) -> Result<()> {
    if super::importer::registered_manifest_bytes(inner, name)?.is_none() {
        return Err(invalid("Checkpoint manifest has no durable registration"));
    }
    remove(path, name)
}

pub(super) fn remove(path: &std::path::Path, name: ObjectName) -> Result<()> {
    let (filename, _) = file_name(name)?;
    let root = PrivateDirectory::vault(path)?;
    let scope = match root.child("checkpoint-bootstrap", false) {
        Ok(scope) => scope,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return root.sync();
        }
        Err(error) => return Err(error),
    };
    match scope.open_file(&filename, false) {
        Ok(file) => {
            scope.verify_file(
                &filename,
                crate::core::owner::private::FileIdentity::of(&file)?,
            )?;
            drop(file);
            scope.remove(&filename)?;
        }
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    scope.sync()
}

/// Check for a cached file before scheduling a fetch. Consumers still
/// authenticate its payload through `read` before using it.
pub(in crate::core::vault) fn has(path: &std::path::Path, name: ObjectName) -> Result<bool> {
    let (file, len) = file_name(name)?;
    let result = (|| {
        let scope = PrivateDirectory::vault(path)?.child("checkpoint-bootstrap", false)?;
        let file = scope.open_file(&file, false)?;
        if file.metadata()?.len() != len {
            return Err(invalid("Bootstrap cache length differs"));
        }
        Ok(true)
    })();
    match result {
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        other => other,
    }
}

/// A physical cache entry conveys no source, checkpoint or finality authority.
pub(in crate::core::vault) fn retain(
    path: &std::path::Path,
    name: ObjectName,
    bytes: &[u8],
) -> Result<()> {
    let (file, _) = file_name(name)?;
    if !name.matches_payload(bytes) {
        return Err(invalid("Bootstrap cache payload differs"));
    }
    if let Some(old) = read(path, name)? {
        if old != bytes {
            return Err(invalid("Bootstrap cache conflicts with immutable bytes"));
        }
        return Ok(());
    }
    let root = PrivateDirectory::vault(path)?;
    let scope = root.child("checkpoint-bootstrap", true)?;
    root.sync()?;
    let mut nonce = [0; 16];
    crate::core::crypto::fill_random(&mut nonce)?;
    let temporary = format!("{file}-{}.tmp", hex::encode(nonce));
    let mut output = scope.create_file(&temporary)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    scope.replace(&temporary, &file)?;
    scope.sync()
}
