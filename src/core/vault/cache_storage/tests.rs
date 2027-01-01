use super::*;
use crate::core::{Role, storage::CiphertextSource};
use std::{collections::HashMap, path::Path};

struct Ranges(HashMap<[u8; 32], Vec<u8>>);

impl CiphertextSource for Ranges {
    fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(<&[u8; 32]>::try_from(hash)
            .ok()
            .and_then(|hash| self.0.get(hash))
            .cloned())
    }
}

struct CachedUnit {
    path: String,
    hash: [u8; 32],
    ciphertext: Vec<u8>,
    pack: ObjectName,
}

fn prepare_unit(vault: &Vault, root: &Path, letter: u8) -> Result<CachedUnit> {
    let path = format!("body-{letter}");
    // Incompressible, so the pack spans many cache blocks.
    let mut other = vec![0; 512 * 1024];
    blake3::Hasher::new()
        .update(&[letter])
        .finalize_xof()
        .fill(&mut other);
    vault.write_file(&format!("other-{letter}"), &other)?;
    vault.write_file(&path, &[letter; 128])?;
    let hash = vault.content_units(&path)?[0];
    let staged = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    let ciphertext = vault.get_cached_ciphertext(&hash)?.ok_or(Error::Aborted)?;
    let slot = staged.prepared.pack_id.slot();
    std::fs::remove_file(root.join("staging").join(format!("{slot:016x}.pack")))?;
    assert!(vault.get_cached_ciphertext(&hash)?.is_none());
    Ok(CachedUnit {
        path,
        hash,
        ciphertext,
        pack: staged.locator.pack,
    })
}

#[test]
fn sparse_pack_budget_uses_allocated_blocks_and_recent_reads_survive_reopen() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.set_role(Role::Partial)?;
    let first = prepare_unit(&vault, root.path(), b'a')?;
    let second = prepare_unit(&vault, root.path(), b'b')?;
    vault.set_content_source(std::sync::Arc::new(Ranges(HashMap::from([
        (first.hash, first.ciphertext.clone()),
        (second.hash, second.ciphertext.clone()),
    ]))))?;
    assert_eq!(vault.read_file(&first.path)?, vec![b'a'; 128]);
    assert_eq!(vault.read_file(&second.path)?, vec![b'b'; 128]);
    vault.close()?;

    let vault = Vault::open(root.path(), "pw")?;
    assert_eq!(vault.read_file(&first.path)?, vec![b'a'; 128]);
    vault.close()?;
    let cache = root.path().join("cache");
    let first_path = cache.join(first.pack.to_string());
    let second_path = cache.join(second.pack.to_string());
    let first_allocated = allocated_bytes(&first_path)?;
    let second_allocated = allocated_bytes(&second_path)?;
    assert!(first_allocated < std::fs::metadata(&first_path)?.len());
    assert!(second_allocated < std::fs::metadata(&second_path)?.len());

    let vault = Vault::open(root.path(), "pw")?;
    let inner = vault.lock_inner()?;
    let report = inner
        .cas
        .evict_located_cache(first_allocated + second_allocated, HashSet::new())?;
    assert_eq!(report.evicted_units, 0);
    assert_eq!(report.cached_bytes, first_allocated + second_allocated);
    let report = inner
        .cas
        .evict_located_cache(first_allocated, HashSet::new())?;
    assert_eq!(report.evicted_units, 1);
    assert_eq!(report.evicted_bytes, second_allocated);
    assert_eq!(report.cached_bytes, first_allocated);
    assert!(first_path.exists() && !second_path.exists());
    Ok(())
}

#[test]
fn cache_places_one_copy_on_two_registered_volumes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let first_volume = root.path().join("fast");
    let second_volume = root.path().join("large");
    std::fs::create_dir(&first_volume)?;
    std::fs::create_dir(&second_volume)?;
    let vault = Vault::create(&path, "pw")?;
    vault.set_role(Role::Partial)?;
    vault.configure_cache_volumes(&[first_volume.clone(), second_volume.clone()])?;
    let first = prepare_unit(&vault, &path, b'a')?;
    let second = prepare_unit(&vault, &path, b'b')?;
    vault.set_content_source(std::sync::Arc::new(Ranges(HashMap::from([
        (first.hash, first.ciphertext),
        (second.hash, second.ciphertext),
    ]))))?;
    assert_eq!(vault.read_file(&first.path)?, vec![b'a'; 128]);
    assert_eq!(vault.read_file(&second.path)?, vec![b'b'; 128]);
    vault.close()?;

    for (disk, present, absent) in [
        (&first_volume, first.pack, second.pack),
        (&second_volume, second.pack, first.pack),
    ] {
        let descriptor: Descriptor =
            serde_json::from_slice(&std::fs::read(disk.join(DESCRIPTOR_NAME))?)
                .map_err(|error| Error::Corrupted(error.to_string()))?;
        assert_eq!(descriptor.format, "cipherfs-cache");
        assert!(disk.join(present.to_string()).is_file());
        assert!(!disk.join(absent.to_string()).exists());
    }
    let vault = Vault::open(&path, "pw")?;
    assert_eq!(vault.read_file(&first.path)?, vec![b'a'; 128]);
    assert_eq!(vault.read_file(&second.path)?, vec![b'b'; 128]);
    Ok(())
}
