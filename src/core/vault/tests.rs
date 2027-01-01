// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{ImportOutcome, SegmentRef};
use std::collections::BTreeSet;
use std::io::Write;
use tempfile::TempDir;

#[cfg(feature = "sync")]
mod compacted_expiry;
#[cfg(feature = "sync")]
mod compacted_replay;
#[cfg(feature = "sync")]
mod walkthrough;

#[cfg(target_os = "linux")]
#[test]
fn vault_opens_and_reads_and_writes_with_16384_locked_epochs() -> Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    const CHILD: &str = "CIPHERFS_LOCKED_EPOCH_CAPACITY_CHILD";
    const EPOCHS: u32 = 16_384;
    const LIMIT_BYTES: u64 = 8 * 1024 * 1024;
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "core::vault::tests::vault_opens_and_reads_and_writes_with_16384_locked_epochs",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("retained_epochs=16384"),
            "Vault capacity child failed: {}\n{}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
        print!("{stdout}");
        return Ok(());
    }

    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(LIMIT_BYTES),
            maximum: Some(LIMIT_BYTES),
        },
    )
    .map_err(|error| Error::Other(error.to_string()))?;
    let locked_bytes = || -> Result<u64> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .and_then(|value| value.split_whitespace().next()?.parse::<u64>().ok())
            .map(|kibibytes| kibibytes * 1024)
            .ok_or_else(|| Error::Other("Cannot measure locked memory".into()))
    };
    let root = TempDir::new()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "pw")?;
    vault.write_file("before", b"data before reopening")?;
    vault.flush_pending_records()?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        for number in 1..EPOCHS {
            let key = Zeroizing::new(blake3::derive_key(
                "cipherfs test retained epoch capacity",
                &number.to_be_bytes(),
            ));
            tx.put_epoch_key(KeyEpoch::for_key(&key), &key)?;
        }
        tx.commit()?;
    }
    vault.close()?;
    let baseline_bytes = locked_bytes()?;
    let reopened = Vault::open(&path, "pw")?;
    let epoch_page_count = {
        let mut inner = reopened.lock_inner()?;
        assert_eq!(inner.epoch_keys.len(), EPOCHS as usize);
        assert_eq!(inner.index_keys.len(), EPOCHS as usize);
        let genesis = inner.genesis_key_epoch;
        let master = inner.epoch_keys[&genesis].snapshot();
        let master_slot = inner.epoch_keys[&genesis].as_ptr();
        let index_slot = inner.index_keys[&genesis].as_ptr();
        inner.install_epoch_key(genesis, &master)?;
        assert_eq!(inner.epoch_keys[&genesis].as_ptr(), master_slot);
        assert_eq!(inner.index_keys[&genesis].as_ptr(), index_slot);
        inner
            .epoch_keys
            .values()
            .chain(inner.index_keys.values())
            .map(crate::core::crypto::memory::PooledKey::page_address)
            .collect::<BTreeSet<_>>()
            .len()
    };
    assert_eq!(reopened.read_file("before")?, b"data before reopening");
    reopened.write_file("after", b"data written with retained keys")?;
    reopened.flush_pending_records()?;
    assert_eq!(
        reopened.read_file("after")?,
        b"data written with retained keys"
    );
    let open_bytes = locked_bytes()?;
    assert!(open_bytes <= LIMIT_BYTES);
    let epoch_pages_bytes = epoch_page_count * region::page::size();
    assert!(epoch_pages_bytes as u64 <= open_bytes);
    println!(
        "retained_epochs={EPOCHS} memlock_limit_bytes={LIMIT_BYTES} baseline_locked_bytes={baseline_bytes} vault_locked_bytes={open_bytes} epoch_page_count={epoch_page_count} epoch_pages_bytes={epoch_pages_bytes} previous_epoch_key_bytes={}",
        2 * region::page::size(),
    );
    reopened.close()?;
    Ok(())
}

#[test]
fn packed_unit_rejects_modified_nonce() -> Result<()> {
    let root = TempDir::new()?;
    let vault = vault(&root, "packed-nonce");
    let inner = vault.lock_inner()?;
    let body = inner.new_body(0, false);
    let keys = inner.unit_keys(&body)?;
    let plaintext = b"packed unit";
    let (unit, _, mut packed) = keys.seal(inner.current_epoch, plaintext.to_vec())?;
    assert_eq!(
        keys.open(&unit, packed.clone(), None)?.as_slice(),
        plaintext
    );
    packed[0] ^= 1;
    assert!(keys.open(&unit, packed, None).is_err());
    Ok(())
}

#[test]
fn a_unit_keeps_its_identity_under_every_epoch_and_opens_only_as_itself() -> Result<()> {
    let root = TempDir::new()?;
    let vault = vault(&root, "unit-identity");
    let mut inner = vault.lock_inner()?;
    let body = inner.new_body(0, false);
    let plaintext = b"ten year old photo";
    let first = inner.current_epoch;
    let keys = inner.unit_keys(&body)?;
    let (unit, _, under_first) = keys.seal(first, plaintext.to_vec())?;
    let (again, _, other_nonce) = keys.seal(first, plaintext.to_vec())?;
    // Same plaintext, same name; a fresh nonce gives other bytes.
    assert_eq!(unit, again);
    assert_ne!(under_first, other_nonce);
    let second = KeyEpoch([9; 32]);
    inner.install_epoch_key(second, &[8; 32])?;
    let keys = inner.unit_keys(&body)?;
    let (rotated, _, under_second) = keys.seal(second, plaintext.to_vec())?;
    assert_eq!(rotated, unit);
    assert_eq!(keys.encryption_of(&unit.id, &under_first)?.epoch, first);
    assert_eq!(keys.encryption_of(&unit.id, &under_second)?.epoch, second);
    for bytes in [under_first.clone(), under_second.clone()] {
        assert_eq!(keys.open(&unit, bytes.clone(), None)?.as_slice(), plaintext);
        assert_eq!(keys.open(&unit, bytes, Some(second))?.as_slice(), plaintext);
    }
    // Bytes of another unit, or with another length, are not this unit.
    let (other, _, other_bytes) = keys.seal(first, b"another photo".to_vec())?;
    assert!(keys.open(&unit, other_bytes.clone(), None).is_err());
    assert!(keys.check(&unit.id, &other_bytes).is_err());
    assert!(keys.check(&other.id, &other_bytes).is_ok());
    // A stated encryption is the only one the bytes are opened under.
    {
        use crate::core::storage::UnitVerifier;
        let at = |epoch| keys.encryption(epoch);
        assert_eq!(
            keys.verify(&unit.id, Some(at(second)), &under_second)?,
            Some(at(second))
        );
        assert!(
            keys.verify(&unit.id, Some(at(first)), &under_second)
                .is_err()
        );
        assert!(
            keys.verify(&unit.id, Some(at(second)), &under_first)
                .is_err()
        );
        assert_eq!(
            keys.verify(&unit.id, None, &under_second)?,
            Some(at(second))
        );
        let elsewhere = crate::core::index::UnitEncryption {
            subtree: crate::core::index::SubtreeId([1; 16]),
            ..at(first)
        };
        assert!(
            keys.verify(&unit.id, Some(elsewhere), &under_first)
                .is_err()
        );
    }
    let longer = UnitRef {
        id: unit.id,
        plain_len: unit.plain_len + 1,
    };
    assert!(keys.open(&longer, under_first, None).is_err());
    Ok(())
}

fn vault(dir: &TempDir, name: &str) -> Vault {
    Vault::create(dir.path().join(name), "password").unwrap()
}

fn authored_path_version(vault: &Vault, path: String, body: VersionBody) -> Result<VersionRecord> {
    vault.lock_inner()?.new_path_record(path, body)
}

fn frontier(vault: &Vault) -> Vec<(DeviceId, u64)> {
    vault.flush_pending_records().unwrap();
    vault
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|SegmentRef { device, seq, .. }| (device, seq))
        .collect()
}

/// Copy every missing segment in both directions until nothing changes, and
/// let each side fetch content from the other.
pub(in crate::core) fn exchange(left: &Vault, right: &Vault) {
    left.add_content_source(right.cached_ciphertext_source().unwrap())
        .unwrap();
    right
        .add_content_source(left.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(left, right), (right, left)] {
            for (_, bytes) in from.export_segments_since(&frontier(to)).unwrap() {
                if to.import_segment(&bytes).unwrap() == ImportOutcome::Imported {
                    progress = true;
                }
            }
        }
        if !progress {
            return;
        }
    }
}

/// Another device's copy is reused only when it is in every store this
/// device uses; with no store, only when this device holds it.
#[cfg(feature = "sync")]
#[test]
fn another_devices_copy_serves_only_when_every_store_or_this_device_holds_it()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};
    use crate::sync::{
        DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
    };
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let a = Vault::create(root.join("a"), "pw")?;
    std::fs::create_dir_all(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        &root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let pending = PendingDevice::new("other writer")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.join("b"), "pw", &bundle, Default::default())?;
    register_store_content_source(&b, store.clone())?;
    a.write_file("photo", &vec![7u8; 100_000])?;
    for _ in 0..4 {
        for vault in [&a, &b] {
            vault.flush_pending_records()?;
            vault.flush_remote_pack(true)?;
            crate::sync::engine::configure_test_store(vault, store.as_ref(), false)?;
            VaultSyncEngine::new(vault, store.as_ref()).synchronize()?;
        }
    }
    let id = a.content_units("photo")?[0];
    let inner = b.lock_inner()?;
    let current = inner
        .subtree_unit_keys(SubtreeId::ROOT)?
        .encryption(inner.current_epoch);
    let tx = inner.db.read()?;
    let location = unit_locations_in(&tx, &id, LocationRule::All)?
        .into_iter()
        .next()
        .ok_or(Error::Aborted)?;
    let pack = location.pack.pack_id().ok_or(Error::Aborted)?;
    assert_ne!(pack.owner(), inner.device_id);
    drop(tx);
    // Never checked here: not reused.
    assert!(!inner.reusable_location(&inner.db.read()?, &id, current, true)?);
    {
        let tx = inner.db.write()?;
        crate::core::storage::verified_positions::record_pack(&tx, pack)?;
        tx.commit()?;
    }
    assert!(!inner.cas.has_cached_chunk(&id)?);
    // Checked, and in the only store this device uses.
    assert!(inner.reusable_location(&inner.db.read()?, &id, current, true)?);
    // With no store, another device's copy serves only once it is held here.
    let stores = inner.db.local_stores()?;
    inner.db.set_local_stores(&[])?;
    assert!(!inner.reusable_location(&inner.db.read()?, &id, current, true)?);
    let cas = inner.cas.clone();
    inner
        .db
        .set_local_content_policy(&crate::core::storage::LocalContentPolicy {
            read_cache_max_bytes: 1,
            ..Default::default()
        })?;
    drop(inner);
    b.set_role(Role::Partial)?;
    assert_eq!(b.read_file("photo")?, vec![7u8; 100_000]);
    assert!(cas.has_cached_chunk(&id)?);
    {
        let inner = b.lock_inner()?;
        assert!(inner.reusable_location(&inner.db.read()?, &id, current, true)?);
    }
    // A copy only read here leaves with the read cache.
    b.evict_read_cache()?;
    assert!(!cas.has_cached_chunk(&id)?);
    assert_eq!(b.read_file("photo")?, vec![7u8; 100_000]);
    // A version of this device that references the held copy keeps it until
    // the version is held elsewhere: eviction protects the units of every
    // version no store or other Full device covers yet.
    b.write_file("copy", &vec![7u8; 100_000])?;
    b.flush_pending_records()?;
    assert_eq!(b.content_units("copy")?, vec![id]);
    assert!(b.flush_remote_pack(true)?.is_none());
    b.evict_read_cache()?;
    assert!(cas.has_cached_chunk(&id)?);
    b.lock_inner()?.db.set_local_stores(&stores)?;
    Ok(())
}

fn units(vault: &Vault, path: &str) -> Vec<UnitRef> {
    let inner = vault.inner.lock().unwrap();
    let live = live_file(&inner.db.read().unwrap(), path).unwrap().unwrap();
    live.body().unwrap().units.clone()
}

#[cfg(feature = "sync")]
#[test]
fn signed_store_batch_directory_move_is_atomic_for_independent_readers()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::core::index::{BatchPart, ObjectName, container};
    use crate::sync::{
        DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
    };
    use std::path::Path;
    use std::sync::Arc;

    fn copy_directory(from: &Path, to: &Path) -> Result<()> {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let target = to.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_directory(&entry.path(), &target)?;
            } else {
                std::fs::copy(entry.path(), target)?;
            }
        }
        Ok(())
    }

    let temporary = tempfile::tempdir()?;
    let fixture = std::env::var_os("CIPHERFS_BATCH_STORE_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixture"));
    std::fs::create_dir(&fixture)?;
    let fixture = fixture.canonicalize()?;
    let a = Vault::create_with_recovery_key(fixture.join("a"), "pw")?;
    let (a, recovery) = a;
    let store_path = fixture.join("complete/store");
    std::fs::create_dir_all(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);
    register_store_content_source(&a, store.clone())?;
    a.write_file("folder/old.txt", b"old tree bytes")?;
    a.flush_pending_records()?;
    for _ in 0..4 {
        a.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&a, store.as_ref(), false)?;
        VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    }
    let pending = PendingDevice::new("dependent author")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(fixture.join("b"), "pw", &bundle, Default::default())?;
    register_store_content_source(&b, store.clone())?;
    for _ in 0..4 {
        a.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&a, store.as_ref(), false)?;
        VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
        b.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&b, store.as_ref(), false)?;
        VaultSyncEngine::new(&b, store.as_ref()).synchronize()?;
    }
    let a_id = a.device_id()?;
    let own_seq = || -> Result<u64> {
        Ok(a.local_frontier()?
            .into_iter()
            .find(|reference| reference.device == a_id)
            .ok_or_else(|| Error::Corrupted("Own frontier absent".into()))?
            .seq)
    };
    a.export_plaintext(fixture.join("old-tree"), ExportOptions::default())?;
    let before = own_seq()?;
    a.rename_directory("folder", "moved", false)?;
    a.flush_pending_records()?;
    let move_seq = own_seq()?;
    a.write_file("companion.txt", b"companion bytes")?;
    a.flush_pending_records()?;
    let companion_seq = own_seq()?;
    a.write_file("final.txt", b"final bytes")?;
    a.flush_pending_records()?;
    let final_seq = own_seq()?;
    assert_eq!(
        (move_seq, companion_seq, final_seq),
        (before + 1, before + 2, before + 3)
    );
    for _ in 0..4 {
        a.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&a, store.as_ref(), false)?;
        VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    }
    for _ in 0..4 {
        b.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&b, store.as_ref(), false)?;
        VaultSyncEngine::new(&b, store.as_ref()).synchronize()?;
    }
    b.write_file("dependent.txt", b"foreign dependent bytes")?;
    for _ in 0..4 {
        b.flush_pending_records()?;
        crate::sync::engine::configure_test_store(&b, store.as_ref(), false)?;
        VaultSyncEngine::new(&b, store.as_ref()).synchronize()?;
    }
    b.export_plaintext(fixture.join("new-tree"), ExportOptions::default())?;
    let mut wires: Vec<_> = a
        .export_segments_since(&[])?
        .into_iter()
        .map(|(_, wire)| wire)
        .filter(|wire| segment::peek_header(wire).is_ok_and(|header| header.device == a_id))
        .collect();
    wires.sort_by_key(|wire| segment::peek_header(wire).unwrap().seq);
    let first = wires
        .iter()
        .position(|wire| segment::peek_header(wire).unwrap().seq == move_seq)
        .ok_or_else(|| Error::Corrupted("Move segment absent".into()))?;
    let batch_count = wires.len() - first;
    assert!(batch_count >= 3);
    let batch_last_seq = segment::peek_header(wires.last().unwrap())?.seq;
    // Recovery setup opens a new epoch after genesis, so every segment is
    // opened and sealed again with its own epoch's index key.
    fn epoch_keys(vault: &Vault) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
        let inner = vault.lock_inner()?;
        Ok(inner
            .index_keys
            .iter()
            .map(|(epoch, key)| (*epoch, key.snapshot()))
            .collect())
    }
    fn key_for(
        keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
        wire: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        keys.get(&segment::peek_header(wire)?.epoch)
            .cloned()
            .ok_or_else(|| Error::Corrupted("Segment epoch key absent".into()))
    }
    let keys = epoch_keys(&a)?;
    let (signer, identity) = {
        let inner = a.lock_inner()?;
        (
            DeviceKey::from_seed(inner.device()?.seed_bytes())?,
            crate::core::index::ObjectIdentityKey::from_master(
                &inner.epoch_keys[&inner.genesis_key_epoch],
            )?,
        )
    };
    let old_batch_hashes: Vec<_> = wires[first..]
        .iter()
        .map(|wire| segment::segment_hash(wire))
        .collect();
    for part in 0..batch_count {
        let key = key_for(&keys, &wires[first + part])?;
        let mut decoded = segment::decode_with_identity_key(&wires[first + part], &key, &identity)?;
        decoded.batch = Some(BatchPart {
            part: part as u32 + 1,
            of: batch_count as u32,
        });
        if part > 0 {
            let previous = segment::segment_hash(&wires[first + part - 1]);
            decoded.prev = Some(previous);
        }
        wires[first + part] = segment::encode(&decoded, &key, &signer)?;
    }
    let new_batch_hashes: Vec<_> = wires[first..]
        .iter()
        .map(|wire| segment::segment_hash(wire))
        .collect();
    let b_id = b.device_id()?;
    let mut b_wires: Vec<_> = b
        .export_segments_since(&[])?
        .into_iter()
        .map(|(_, wire)| wire)
        .filter(|wire| segment::peek_header(wire).is_ok_and(|header| header.device == b_id))
        .collect();
    b_wires.sort_by_key(|wire| segment::peek_header(wire).unwrap().seq);
    let b_keys = epoch_keys(&b)?;
    let b_signer = {
        let inner = b.lock_inner()?;
        DeviceKey::from_seed(inner.device()?.seed_bytes())?
    };
    let mut previous_b_hash = None;
    for wire in &mut b_wires {
        let b_key = key_for(&b_keys, wire)?;
        let mut source = segment::decode_with_identity_key(wire, &b_key, &identity)?;
        let mut changed = false;
        if let Some(previous) = previous_b_hash {
            if source.prev != Some(previous) {
                source.prev = Some(previous);
                changed = true;
            }
        }
        for reference in &mut source.causality.listed {
            if reference.device == a_id && (move_seq..=batch_last_seq).contains(&reference.seq) {
                let index = (reference.seq - move_seq) as usize;
                assert_eq!(reference.hash, old_batch_hashes[index]);
                reference.hash = new_batch_hashes[index];
                changed = true;
            } else if reference.device == b_id && reference.seq + 1 == source.seq {
                if let Some(previous) = previous_b_hash {
                    if reference.hash != previous {
                        reference.hash = previous;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            *wire = segment::encode(&source, &b_key, &b_signer)?;
        }
        previous_b_hash = Some(segment::segment_hash(wire));
    }
    std::fs::remove_dir_all(store_path.join("i"))?;
    let mut names = Vec::new();
    for wire in wires.iter().chain(&b_wires) {
        let header = segment::peek_header(wire)?;
        let container = container::encode(&[wire])?;
        let name =
            ObjectName::segment_container(header.device, header.seq, header.seq, &container)?;
        let path = store_path.join(name.to_string());
        std::fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Corrupted("Container parent absent".into()))?,
        )?;
        std::fs::write(&path, &container)?;
        names.push(path);
    }
    let recovery_objects = a.recovery_join_objects(Default::default())?;
    let native = Vault::join_with_recovery_key(
        fixture.join("native"),
        "pw",
        "batch replay",
        &a.init_info()?,
        &recovery,
        &recovery_objects,
        Default::default(),
    )?;
    register_store_content_source(&native, store.clone())?;
    for wire in &wires[..first] {
        native.import_segment(wire)?;
    }
    native.import_segment(&b_wires[0])?;
    for wire in &wires[first..wires.len() - 1] {
        native.import_segment(wire)?;
    }
    assert_eq!(native.read_file("folder/old.txt")?, b"old tree bytes");
    assert!(!native.exists("moved/old.txt")?);
    native.import_segment(wires.last().unwrap())?;
    for wire in &b_wires[1..] {
        native.import_segment(wire)?;
    }
    assert_eq!(native.read_file("moved/old.txt")?, b"old tree bytes");
    assert!(!native.exists("folder/old.txt")?);
    assert_eq!(
        native.read_file("dependent.txt")?,
        b"foreign dependent bytes"
    );
    native.close()?;
    let assert_native_old = |case: &str,
                             source: &[Vec<u8>],
                             missing: Option<u64>|
     -> std::result::Result<(), Box<dyn std::error::Error>> {
        let replay = Vault::join_with_recovery_key(
            fixture.join(format!("native-{case}")),
            "pw",
            "incomplete batch replay",
            &a.init_info()?,
            &recovery,
            &recovery_objects,
            Default::default(),
        )?;
        register_store_content_source(&replay, store.clone())?;
        for wire in &source[..first] {
            replay.import_segment(wire)?;
        }
        replay.import_segment(&b_wires[0])?;
        for wire in &source[first..] {
            if segment::peek_header(wire)?.seq == missing.unwrap_or(0) {
                continue;
            }
            let result = replay.import_segment(wire);
            if case.starts_with("missing-") {
                result?;
            }
        }
        for wire in &b_wires[1..] {
            let _ = replay.import_segment(wire);
        }
        assert_eq!(replay.read_file("folder/old.txt")?, b"old tree bytes");
        assert!(!replay.exists("moved/old.txt")?);
        assert!(!replay.exists("dependent.txt")?);
        replay.close()?;
        Ok(())
    };
    let init_info = a.init_info()?;
    std::fs::write(
        fixture.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )?;
    std::fs::write(
        fixture.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": init_info.trust_anchor, "stores": init_info.stores,
        }))?,
    )?;
    for (case, missing) in [
        ("missing-last", batch_last_seq),
        ("missing-middle", companion_seq),
    ] {
        let target = fixture.join(case).join("store");
        copy_directory(&store_path, &target)?;
        let source = &names[(missing - 1) as usize];
        std::fs::remove_file(target.join(source.strip_prefix(&store_path)?))?;
        assert_native_old(case, &wires, Some(missing))?;
    }
    for (case, mismatched_id) in [("wrong-id", true), ("ordinary-successor", false)] {
        let mut changed = wires.clone();
        let key = key_for(&keys, &changed[first + 1])?;
        let mut second = segment::decode_with_identity_key(&changed[first + 1], &key, &identity)?;
        second.batch = if mismatched_id {
            Some(BatchPart {
                part: 2,
                of: batch_count as u32 + 1,
            })
        } else {
            None
        };
        changed[first + 1] = segment::encode(&second, &key, &signer)?;
        for index in first + 2..changed.len() {
            let key = key_for(&keys, &changed[index])?;
            let mut source = segment::decode_with_identity_key(&changed[index], &key, &identity)?;
            let previous = segment::segment_hash(&changed[index - 1]);
            source.prev = Some(previous);
            changed[index] = segment::encode(&source, &key, &signer)?;
        }
        let target = fixture.join(case).join("store");
        copy_directory(&store_path, &target)?;
        std::fs::remove_dir_all(target.join("i"))?;
        for wire in changed.iter().chain(&b_wires) {
            let header = segment::peek_header(wire)?;
            let container = container::encode(&[wire])?;
            let name =
                ObjectName::segment_container(header.device, header.seq, header.seq, &container)?;
            let path = target.join(name.to_string());
            std::fs::create_dir_all(
                path.parent()
                    .ok_or_else(|| Error::Corrupted("Container parent absent".into()))?,
            )?;
            std::fs::write(path, container)?;
        }
        assert_native_old(case, &changed, None)?;
    }
    b.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn imported_unicode_spellings_keep_independent_paths() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = Vault::create(dir.path().join("unicode"), "password")?;
    let pending = PendingDevice::new("unicode observer")?;
    let enrollment = vault.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        dir.path().join("peer"),
        "password",
        &enrollment,
        Default::default(),
    )?;
    let composed = "café";
    let decomposed = "cafe\u{301}";
    vault.write_file(composed, b"first")?;
    assert_eq!(vault.read_file(decomposed)?, b"first");
    {
        let mut inner = vault.lock_inner()?;
        let body = inner.locate_or_not_found(composed)?.body()?.clone();
        let record = inner.new_path_record(decomposed.into(), VersionBody::Content(body))?;
        inner.commit(vec![IndexRecord::Version(record)])?;
    }
    assert_eq!(vault.read_file(composed)?, b"first");
    assert_eq!(vault.read_file(decomposed)?, b"first");
    assert!(
        vault
            .list_files()?
            .iter()
            .any(|entry| entry.path == decomposed)
    );
    exchange(&vault, &peer);
    assert_eq!(peer.read_file(composed)?, b"first");
    assert_eq!(peer.read_file(decomposed)?, b"first");
    let export = std::fs::canonicalize(dir.path())?.join("unicode-export");
    let export_result =
        vault.export_plaintext(&export, crate::core::vault::ExportOptions::default());
    let probe = tempfile::tempdir_in(dir.path())?;
    std::fs::write(probe.path().join(composed), b"probe")?;
    let aliases = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(probe.path().join(decomposed))
    {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => true,
        Err(error) => return Err(error.into()),
    };
    if aliases {
        assert!(
            matches!(&export_result, Err(Error::InvalidPath(_))),
            "the host aliases these names: {export_result:?}"
        );
    } else {
        let report = export_result?;
        assert_eq!(report.files, 2);
        assert_eq!(std::fs::read(export.join(composed))?, b"first");
        assert_eq!(std::fs::read(export.join(decomposed))?, b"first");
    }
    vault.write_file(decomposed, b"second")?;
    assert_eq!(vault.read_file(composed)?, b"first");
    assert_eq!(vault.read_file(decomposed)?, b"second");
    vault.move_file(decomposed, "moved")?;
    assert_eq!(vault.read_file("moved")?, b"second");
    assert_eq!(vault.read_file(composed)?, b"first");
    vault.delete_file(composed)?;
    assert!(!vault.exists(composed)?);
    assert_eq!(vault.read_file("moved")?, b"second");
    Ok(())
}

#[test]
fn create_open_wrong_password_and_close() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault");
    let vault = Vault::create(&path, "password123").unwrap();
    assert!(vault.info().unlocked);
    vault.write_file("test.txt", b"Hello, CipherFS!").unwrap();
    let device = vault.device_id().unwrap();
    vault.close().unwrap();
    assert!(matches!(
        Vault::open(&path, "wrong"),
        Err(Error::InvalidPassword)
    ));
    let vault = Vault::open(&path, "password123").unwrap();
    assert_eq!(vault.device_id().unwrap(), device);
    assert_eq!(vault.read_file("test.txt").unwrap(), b"Hello, CipherFS!");
    assert!(
        vault
            .members()
            .unwrap()
            .iter()
            .any(|member| member.device == device)
    );
    let clone = vault.clone();
    vault.close().unwrap();
    assert!(matches!(clone.read_file("test.txt"), Err(Error::Locked(_))));
    assert!(!clone.info().unlocked);
    assert!(Vault::create(&path, "password123").is_err());
}

#[test]
fn write_read_overwrite_delete_and_sizes() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    for size in [0usize, 1, 4095, 65537, 10 * 1024 * 1024 + 7] {
        let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let name = format!("file-{size}");
        vault.write_file(&name, &data).unwrap();
        assert_eq!(vault.read_file(&name).unwrap(), data);
        assert_eq!(vault.get_file_info(&name).unwrap().size, size as u64);
    }
    vault.write_file("test.txt", b"original").unwrap();
    let file = vault.get_file_info("test.txt").unwrap().file;
    vault.write_file("/test.txt", b"new data").unwrap();
    assert_eq!(vault.read_file("test.txt").unwrap(), b"new data");
    assert_eq!(vault.get_file_info("test.txt").unwrap().file, file);
    vault.delete_file("test.txt").unwrap();
    assert!(!vault.exists("test.txt").unwrap());
    assert!(matches!(
        vault.read_file("test.txt"),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        vault.delete_file("test.txt"),
        Err(Error::NotFound(_))
    ));
    for bad in ["", "a/", "a//b", "a/../b"] {
        assert!(vault.write_file(bad, b"x").is_err(), "{bad:?}");
    }
}

#[test]
fn moves_copies_and_batches_keep_file_identity() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("a.txt", b"alpha").unwrap();
    let file = vault.get_file_info("a.txt").unwrap().file;
    vault.move_file("a.txt", "dir/b.txt").unwrap();
    assert!(!vault.exists("a.txt").unwrap());
    assert_eq!(vault.get_file_info("dir/b.txt").unwrap().file, file);
    assert!(vault.list_trash("").unwrap().is_empty());
    assert!(matches!(
        vault.file_history("a.txt"),
        Err(Error::NotFound(_))
    ));
    vault.write_file("c.txt", b"gamma").unwrap();
    assert!(matches!(
        vault.move_file("c.txt", "dir/b.txt"),
        Err(Error::AlreadyExists(_))
    ));
    vault
        .move_file_with_overwrite("c.txt", "dir/b.txt", true)
        .unwrap();
    assert_eq!(vault.read_file("dir/b.txt").unwrap(), b"gamma");
    assert_eq!(vault.list_trash("dir").unwrap().len(), 1);
    vault.copy_file("dir/b.txt", "copy.txt").unwrap();
    assert_ne!(
        vault.get_file_info("copy.txt").unwrap().file,
        vault.get_file_info("dir/b.txt").unwrap().file
    );
    assert!(matches!(
        vault.copy_file_with_overwrite("dir/b.txt", "copy.txt", false),
        Err(Error::AlreadyExists(_))
    ));
    vault.write_file("x1", b"1").unwrap();
    vault.write_file("x2", b"2").unwrap();
    assert_eq!(
        vault
            .move_files_batch(&[("x1", "y1"), ("missing", "y3"), ("x2", "copy.txt")])
            .unwrap(),
        1
    );
    assert_eq!(
        vault
            .delete_files_batch(&["y1", "missing", "y1", "x2"])
            .unwrap(),
        2
    );
    assert_eq!(
        vault
            .list_files()
            .unwrap()
            .into_iter()
            .map(|file| file.path)
            .collect::<Vec<_>>(),
        ["copy.txt", "dir/b.txt"]
    );
}

#[test]
fn directories_are_derived_and_empty_directories_are_synchronized() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("a", b"file a").unwrap();
    vault.write_file("a/b", b"file a/b").unwrap();
    let root = vault.list("").unwrap();
    assert_eq!(
        root.iter()
            .map(|entry| (entry.path.as_str(), entry.kind, entry.conflict_count))
            .collect::<Vec<_>>(),
        [("a", EntryKind::Directory, 1), ("a", EntryKind::File, 1)]
    );
    assert_eq!(
        vault.get_entry_info("a").unwrap().kind,
        EntryKind::Directory
    );
    assert_eq!(vault.read_file("a").unwrap(), b"file a");
    let before = vault.local_frontier().unwrap();
    vault.create_directory("empty").unwrap();
    vault.create_directory("empty/nested").unwrap();
    vault.flush_pending_records().unwrap();
    assert_ne!(vault.local_frontier().unwrap(), before);
    assert!(matches!(
        vault.create_directory("missing/child"),
        Err(Error::NotFound(_))
    ));
    assert_eq!(vault.list("empty").unwrap().len(), 1);
    vault.rename_directory("empty", "moved", false).unwrap();
    assert!(vault.list_directory("empty").is_err());
    assert_eq!(vault.list("moved").unwrap()[0].path, "moved/nested");
    vault.remove_directory("moved").unwrap();
    assert!(vault.list_directory("moved").is_err());
    vault.write_file("tree/x", b"x").unwrap();
    vault.write_file("tree/sub/y", b"y").unwrap();
    vault.rename_directory("tree", "renamed", false).unwrap();
    assert_eq!(vault.read_file("renamed/sub/y").unwrap(), b"y");
    vault.remove_directory("renamed").unwrap();
    assert_eq!(vault.list_trash("").unwrap()[0].file_count, 2);
    assert!(!vault.exists("renamed/x").unwrap());
    // Empty directories survive reopen and reach a joined device.
    let path = dir.path().join("local-dirs");
    let other = Vault::create(&path, "password").unwrap();
    other.create_directory("kept").unwrap();
    drop(other);
    let other = Vault::open(&path, "password").unwrap();
    assert_eq!(other.list("").unwrap()[0].path, "kept");
    let joined = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&other).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("joined"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    exchange(&other, &joined);
    let shown = joined.list("").unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(
        (shown[0].path.as_str(), shown[0].kind),
        ("kept", EntryKind::Directory)
    );
}

#[test]
fn large_directory_rename_is_one_multi_segment_batch() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    let peer = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&vault).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("peer"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let records: Vec<IndexRecord> = (0..512 + 10)
        .map(|index| {
            IndexRecord::Version(
                {
                    let inner = vault.lock_inner().unwrap();
                    inner.new_path_record(
                        format!("big/{index}"),
                        VersionBody::Content(inner.new_body(1, false)),
                    )
                }
                .unwrap(),
            )
        })
        .collect();
    {
        let mut inner = vault.inner.lock().unwrap();
        let time = inner.clock.now_ms();
        let bytes =
            crate::core::vault::test_record_payload_bytes(&records, inner.device_id, time).unwrap();
        inner.write_options.publisher.segment_target_bytes = bytes * 3 / 5;
        inner.commit_with_time(records, Some(time)).unwrap();
    }
    let before = vault.local_frontier().unwrap()[0].seq;
    vault.rename_directory("big", "moved", false).unwrap();
    assert!(vault.local_frontier().unwrap()[0].seq >= before + 2);
    assert_eq!(vault.list("moved").unwrap().len(), 512 + 10);
    // A peer applies nothing until the last part arrives.
    let segments = vault.export_segments_since(&[]).unwrap();
    let (last, rest) = segments.split_last().unwrap();
    for (_, bytes) in rest {
        assert_eq!(peer.import_segment(bytes).unwrap(), ImportOutcome::Imported);
    }
    assert!(peer.list("moved").unwrap().is_empty());
    assert_eq!(peer.list("big").unwrap().len(), 512 + 10);
    peer.import_segment(&last.1).unwrap();
    assert!(peer.list("big").unwrap().is_empty());
    assert_eq!(peer.list("moved").unwrap().len(), 512 + 10);
}

#[test]
fn mtime_and_executable_are_versions_and_round_trip_through_sync() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("script.sh", b"#!/bin/sh\n").unwrap();
    // Before the epoch: the signed nanosecond encoding round-trips.
    vault.set_mtime("script.sh", -1_234_567_890_123).unwrap();
    vault.set_executable("script.sh", true).unwrap();
    let info = vault.get_file_info("script.sh").unwrap();
    assert_eq!((info.mtime_ns, info.executable), (-1_234_567_890_123, true));
    assert_eq!(vault.file_history("script.sh").unwrap().len(), 3);
    vault.write_file("script.sh", b"#!/bin/sh\necho\n").unwrap();
    assert!(vault.get_file_info("script.sh").unwrap().executable);
    vault
        .set_mtime("script.sh", 1_700_000_000_123_456_789)
        .unwrap();
    let peer = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&vault).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("peer"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    exchange(&vault, &peer);
    let info = peer.get_file_info("script.sh").unwrap();
    assert_eq!(
        (info.mtime_ns, info.executable),
        (1_700_000_000_123_456_789, true)
    );
    let entry = &peer.list("").unwrap()[0];
    assert_eq!(
        (entry.mtime_ns, entry.executable),
        (1_700_000_000_123_456_789, true)
    );
}

#[test]
fn history_restore_and_trash() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("notes/a.txt", b"one").unwrap();
    vault.write_file("notes/a.txt", b"two").unwrap();
    let history = vault.file_history("notes/a.txt").unwrap();
    assert_eq!(history.len(), 2);
    assert!(history[0].is_current && history[0].is_head);
    let first = history[1].version;
    let mut old = Vec::new();
    vault.read_version_to_writer(&first, &mut old).unwrap();
    assert_eq!(old, b"one");
    vault.restore_version(&first).unwrap();
    assert_eq!(vault.read_file("notes/a.txt").unwrap(), b"one");
    assert_eq!(vault.file_history("notes/a.txt").unwrap().len(), 3);
    vault.write_file("notes/deep/b.txt", b"b").unwrap();
    vault.write_file("notes/deep/c.txt", b"c").unwrap();
    vault.remove_directory("notes").unwrap();
    let trash = vault.list_trash("").unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(
        (trash[0].path.as_str(), trash[0].kind),
        ("notes", EntryKind::Directory)
    );
    assert_eq!(trash[0].file_count, 3);
    let inside = vault.list_trash("notes").unwrap();
    assert_eq!(
        inside
            .iter()
            .map(|entry| (entry.path.as_str(), entry.kind, entry.file_count))
            .collect::<Vec<_>>(),
        [
            ("notes/a.txt", EntryKind::File, 1),
            ("notes/deep", EntryKind::Directory, 2)
        ]
    );
    // The deleted file's history is still reachable by path.
    assert_eq!(vault.file_history("notes/a.txt").unwrap().len(), 4);
    vault
        .write_file("notes/deep/b.txt", b"new occupant")
        .unwrap();
    let report = vault.restore_trash_prefix("notes").unwrap();
    assert_eq!((report.restored, report.skipped_occupied), (2, 1));
    assert_eq!(vault.read_file("notes/a.txt").unwrap(), b"one");
    assert_eq!(
        vault.read_file("notes/deep/b.txt").unwrap(),
        b"new occupant"
    );
    assert_eq!(vault.read_file("notes/deep/c.txt").unwrap(), b"c");
    assert_eq!(vault.list_trash("").unwrap()[0].file_count, 1);
    let tombstone = vault
        .file_history("notes/a.txt")
        .unwrap()
        .into_iter()
        .find(|version| version.is_tombstone)
        .unwrap();
    assert!(vault.restore_version(&tombstone.version).is_err());
}

#[test]
fn concurrent_edits_keep_both_heads_and_a_write_resolves_them() {
    let dir = TempDir::new().unwrap();
    let a = vault(&dir, "a");
    let b = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("doc", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("doc", b"from a").unwrap();
    b.write_file("doc", b"from b").unwrap();
    exchange(&a, &b);
    let left = a.get_file_info("doc").unwrap();
    let right = b.get_file_info("doc").unwrap();
    assert_eq!(left.heads.len(), 2);
    assert_eq!(left.version, right.version);
    assert_eq!(a.read_file("doc").unwrap(), b.read_file("doc").unwrap());
    assert_eq!(a.list("").unwrap()[0].conflict_count, 1);
    let names = BTreeMap::from([
        (a.device_id().unwrap(), a.device_name().unwrap()),
        (b.device_id().unwrap(), b.device_name().unwrap()),
    ]);
    assert_eq!(
        left.heads
            .iter()
            .map(|head| head.origin_device)
            .collect::<BTreeSet<_>>(),
        names.keys().copied().collect()
    );
    for head in &left.heads {
        assert_eq!(head.origin_name.as_ref(), names.get(&head.origin_device));
    }
    b.write_file("doc", b"merged").unwrap();
    exchange(&a, &b);
    assert_eq!(a.get_file_info("doc").unwrap().heads.len(), 1);
    assert_eq!(a.read_file("doc").unwrap(), b"merged");
    // Concurrent edit and delete keeps the content.
    a.delete_file("doc").unwrap();
    b.write_file("doc", b"kept").unwrap();
    exchange(&a, &b);
    assert_eq!(a.read_file("doc").unwrap(), b"kept");
    assert_eq!(b.read_file("doc").unwrap(), b"kept");
    // Concurrent creation of one path is a path conflict; both stay readable.
    a.write_file("same", b"from a").unwrap();
    b.write_file("same", b"from b").unwrap();
    exchange(&a, &b);
    let info = a.get_file_info("same").unwrap();
    assert_eq!(info.heads.len(), 2);
    assert_ne!(info.heads[0].file, info.heads[1].file);
    assert_eq!(b.get_file_info("same").unwrap().file, info.file);
}

#[test]
fn imports_defer_reject_and_detect_corruption() {
    let dir = TempDir::new().unwrap();
    let a = vault(&dir, "a");
    let b = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("one", b"1").unwrap();
    a.flush_pending_records().unwrap();
    a.write_file("two", b"2").unwrap();
    let segments = a.export_segments_since(&[]).unwrap();
    assert_eq!(segments.len(), 4);
    // Out of chain order: deferred until its predecessor arrives.
    assert!(matches!(
        b.import_segment(&segments[3].1).unwrap(),
        ImportOutcome::Deferred { .. }
    ));
    for (_, bytes) in &segments {
        b.import_segment(bytes).unwrap();
    }
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    assert_eq!(
        b.import_segment(&segments[3].1).unwrap(),
        ImportOutcome::Duplicate
    );
    assert_eq!(b.read_file("two").unwrap(), b"2");
    // Truncation and tampering break the signature.
    let bytes = &segments[2].1;
    assert!(matches!(
        b.import_segment(&bytes[..bytes.len() - 1]),
        Err(Error::Corrupted(_))
    ));
    let mut tampered = bytes.clone();
    tampered[100] ^= 1;
    assert!(matches!(
        b.import_segment(&tampered),
        Err(Error::Corrupted(_))
    ));
    // A segment of another vault uses an unknown epoch and is never imported;
    // a forged non-member under this vault's epoch is rejected.
    let stranger = vault(&dir, "stranger");
    let foreign = stranger.export_segments_since(&[]).unwrap();
    assert!(matches!(
        b.import_segment(&foreign[0].1),
        Ok(ImportOutcome::Deferred { .. })
            | Ok(ImportOutcome::Rejected(_))
            | Err(Error::Corrupted(_))
    ));
    let forger = DeviceKey::generate().unwrap();
    let genesis = b.inner.lock().unwrap().genesis_key_epoch;
    let index_key = b.inner.lock().unwrap().index_keys[&genesis].snapshot();
    let forged = Segment {
        causality: crate::core::index::SegmentCausality {
            base: crate::core::index::SourceBase::Anchor({
                let guard = b.lock_inner().unwrap();
                guard.trust_anchor.genesis_hash
            }),
            ..Default::default()
        },
        format: crate::core::wire::LOCAL_MAX_FORMAT,
        vault_id: b.vault_id().unwrap(),
        device: forger.device_id(),
        seq: 1,
        prev: None,
        epoch: genesis,
        time_ms: 1,
        batch: None,
        records: vec![],
        record_commits: Vec::new(),
        record_bodies: vec![],
    };
    let forged = segment::encode(&forged, &index_key, &forger).unwrap();
    assert!(matches!(
        b.import_segment(&forged).unwrap(),
        ImportOutcome::Rejected(_)
    ));
    // Replaying an older chain position with different bytes is rejected.
    let replay = Segment {
        causality: crate::core::index::SegmentCausality {
            base: crate::core::index::SourceBase::Anchor({
                let guard = b.lock_inner().unwrap();
                guard.trust_anchor.genesis_hash
            }),
            ..Default::default()
        },
        format: crate::core::wire::LOCAL_MAX_FORMAT,
        vault_id: b.vault_id().unwrap(),
        device: a.device_id().unwrap(),
        seq: 2,
        prev: Some([0; 32]),
        epoch: genesis,
        time_ms: 1,
        batch: None,
        records: vec![],
        record_commits: Vec::new(),
        record_bodies: vec![],
    };
    let device = a.inner.lock().unwrap().device.take().unwrap();
    let replay = segment::encode(&replay, &index_key, &device).unwrap();
    assert!(matches!(
        b.import_segment(&replay).unwrap(),
        ImportOutcome::Rejected(_)
    ));
}

#[test]
fn concurrent_move_and_edit_follow_the_file_identity() {
    let dir = TempDir::new().unwrap();
    let a = vault(&dir, "a");
    let b = {
        let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "password",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("old/name.txt", b"v1").unwrap();
    exchange(&a, &b);
    a.move_file("old/name.txt", "new/name.txt").unwrap();
    b.write_file("old/name.txt", b"v2 edited").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.exists("old/name.txt").unwrap());
        assert!(vault.list_directory("old").is_err());
        let info = vault.get_file_info("new/name.txt").unwrap();
        assert_eq!(info.heads.len(), 2);
    }
    // The concurrent edit carries the old path as a non-shown head; a write
    // after seeing both resolves at the moved path.
    a.write_file("new/name.txt", b"v3").unwrap();
    exchange(&a, &b);
    assert_eq!(b.read_file("new/name.txt").unwrap(), b"v3");
    assert_eq!(b.get_file_info("new/name.txt").unwrap().heads.len(), 1);
}

#[test]
fn handles_share_pins_survive_unlink_and_rename_over() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("file", &vec![0x61; 65537]).unwrap();
    let first = vault.open_file_handle("file").unwrap();
    let second = vault.open_file_handle("file").unwrap();
    assert!(first.is_same_inode(&second));
    // No intervening read: unlink must keep the latest write.
    vault.write_file("file", &vec![0x62; 65537]).unwrap();
    vault.delete_file("file").unwrap();
    assert!(!first.is_linked().unwrap());
    let mut tail = Vec::new();
    first.read_range_to_writer(65520, 17, &mut tail).unwrap();
    assert_eq!(tail, vec![0x62; 17]);
    first.append(b"orphan").unwrap();
    first.flush().unwrap();
    assert_eq!(second.info().unwrap().size, 65537 + 6);
    assert!(!vault.exists("file").unwrap());
    vault.write_file("file", b"new inode").unwrap();
    let replacement = vault.open_file_handle("file").unwrap();
    assert!(!replacement.is_same_inode(&first));
    drop((first, second, replacement));
    vault.collect_closed_file_handles().unwrap();
    assert!(vault.inner.lock().unwrap().handles.entries.is_empty());

    vault.write_file("source", &vec![0x73; 4096]).unwrap();
    vault.write_file("destination", b"old").unwrap();
    let source = vault.open_file_handle("source").unwrap();
    let destination = vault.open_file_handle("destination").unwrap();
    vault
        .move_file_with_overwrite("source", "destination", true)
        .unwrap();
    let reopened = vault.open_file_handle("destination").unwrap();
    assert!(source.is_same_inode(&reopened));
    assert!(!destination.is_linked().unwrap());
    source.write_range(7, b"live change").unwrap();
    source.flush().unwrap();
    assert_eq!(
        vault.read_range("destination", 7, 11).unwrap(),
        b"live change"
    );
    destination.append(b" orphan").unwrap();
    let mut orphan = Vec::new();
    destination.read_to_writer(&mut orphan).unwrap();
    assert_eq!(orphan, b"old orphan");
    vault.close().unwrap();
    assert!(matches!(source.info(), Err(Error::Locked(_))));
}

#[test]
fn exclusive_create_and_concurrent_appends_have_no_races() {
    let dir = TempDir::new().unwrap();
    let vault = Arc::new(vault(&dir, "v"));
    let creators: Vec<_> = (0..8)
        .map(|_| {
            let vault = vault.clone();
            std::thread::spawn(move || {
                vault.open_file_handle_with_options("file", true, true, false)
            })
        })
        .collect();
    let handles: Vec<_> = creators
        .into_iter()
        .filter_map(|thread| thread.join().unwrap().ok())
        .collect();
    assert_eq!(handles.len(), 1);
    let handle = handles.into_iter().next().unwrap();
    handle.flush().unwrap();
    assert!(matches!(
        vault.open_file_handle_with_options("missing", false, false, true),
        Err(Error::NotFound(_))
    ));
    let appends: Vec<_> = (0..16u8)
        .map(|index| {
            let vault = vault.clone();
            std::thread::spawn(move || (vault.append_file("file", &[index; 16]).unwrap(), index))
        })
        .collect();
    let mut records: Vec<_> = appends
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    records.sort();
    for (index, (offset, value)) in records.into_iter().enumerate() {
        assert_eq!(offset, index as u64 * 16);
        assert_eq!(
            vault.read_range("file", offset, 16).unwrap(),
            vec![value; 16]
        );
    }
    assert_eq!(handle.info().unwrap().size, 256);
}

#[test]
fn range_patches_reuse_untouched_units_and_read_only_selected_units() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    let mut options = vault.write_options().unwrap();
    options.chunking = crate::core::chunking::ChunkingStrategy::Fixed {
        chunk_size_bytes: 4096,
    };
    vault.set_write_options(options).unwrap();
    let mut expected: Vec<u8> = (0..65536).map(|index| (index % 251) as u8).collect();
    vault.write_file("file", &expected).unwrap();
    let before = units(&vault, "file");
    vault.write_range("file", 5000, b"patch").unwrap();
    expected[5000..5005].copy_from_slice(b"patch");
    let after = units(&vault, "file");
    assert_eq!(before.len(), after.len());
    assert_ne!(before[1].id, after[1].id);
    assert_eq!(before[0].id, after[0].id);
    assert_eq!(before[2].id, after[2].id);
    assert_eq!(vault.append_file("file", b"tail").unwrap(), 65536);
    expected.extend_from_slice(b"tail");
    vault.truncate_file("file", 70000).unwrap();
    expected.resize(70000, 0);
    assert_eq!(vault.read_file("file").unwrap(), expected);
    vault.truncate_file("file", 3).unwrap();
    assert_eq!(vault.read_file("file").unwrap(), &expected[..3]);
    // A range read authenticates only intersecting units.
    vault.write_file("big", &vec![7u8; 65536]).unwrap();
    let read_before = vault.inner.lock().unwrap().cas.content_bytes_read();
    assert_eq!(vault.read_range("big", 4090, 10).unwrap(), vec![7u8; 10]);
    let read = vault.inner.lock().unwrap().cas.content_bytes_read() - read_before;
    assert!(
        read <= 2 * (4096 + u64::from(crate::core::index::PACKED_UNIT_OVERHEAD_BYTES)),
        "read {read} bytes"
    );
    // Unchanged rewrite reuses ciphertext.
    let first = units(&vault, "big");
    vault.write_file("big", &vec![7u8; 65536]).unwrap();
    assert_eq!(units(&vault, "big"), first);
}

#[test]
fn local_database_hides_paths_and_content() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v");
    let vault = Vault::create(&path, "password").unwrap();
    vault
        .write_file("private-folder/confidential-name.txt", b"secret file body")
        .unwrap();
    vault.create_directory("empty-private-dir").unwrap();
    drop(vault);
    fn contains(directory: &std::path::Path, needle: &[u8]) -> bool {
        std::fs::read_dir(directory).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                contains(&path, needle)
            } else {
                let bytes = std::fs::read(path).unwrap();
                bytes.windows(needle.len()).any(|window| window == needle)
            }
        })
    }
    for secret in [
        &b"confidential-name"[..],
        b"private-folder",
        b"secret file body",
        b"empty-private-dir",
    ] {
        assert!(!contains(&path, secret));
    }
}

#[test]
fn closing_during_a_slow_fetch_revokes_plaintext_delivery() {
    struct SlowSource {
        ciphertext: Vec<u8>,
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl crate::core::storage::CiphertextSource for SlowSource {
        fn fetch_ciphertext(&self, _hash: &[u8]) -> Result<Option<Vec<u8>>> {
            if let Some(sender) = self.entered.lock().unwrap().take() {
                sender.send(()).unwrap();
            }
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5));
            Ok(Some(self.ciphertext.clone()))
        }
    }
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("file", b"private version").unwrap();
    let hash = units(&vault, "file")[0].id;
    let ciphertext = vault.get_cached_ciphertext(&hash).unwrap().unwrap();
    vault
        .lock_inner()
        .unwrap()
        .remove_staging_pack_for_test(&hash)
        .unwrap();
    let (entered_sender, entered) = std::sync::mpsc::channel();
    let (release, release_receiver) = std::sync::mpsc::channel();
    vault
        .set_content_source(Arc::new(SlowSource {
            ciphertext,
            entered: Mutex::new(Some(entered_sender)),
            release: Mutex::new(release_receiver),
        }))
        .unwrap();
    let handle = vault.open_file_handle("file").unwrap();
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let result = handle.read_to_writer(&mut output);
        (result, output)
    });
    entered
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    // Metadata stays available while content is being fetched.
    assert_eq!(vault.get_file_info("file").unwrap().size, 15);
    vault.clone().close().unwrap();
    release.send(()).unwrap();
    let (result, output) = reader.join().unwrap();
    assert!(matches!(result, Err(Error::Locked(_))));
    assert!(output.is_empty());
    let _ = std::io::sink().flush();
}

#[test]
fn corrupted_local_content_fails_explicitly() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("file", &vec![9u8; 100_000]).unwrap();
    let hash = units(&vault, "file")[0].id;
    vault
        .lock_inner()
        .unwrap()
        .corrupt_staging_pack_for_test(&hash)
        .unwrap();
    assert!(matches!(vault.read_file("file"), Err(Error::Corrupted(_))));
}

/// A source holding several copies of one unit, offered in order.
struct CopiesSource(Vec<(crate::core::storage::StatedEncryption, Vec<u8>)>);

impl crate::core::storage::CiphertextSource for CopiesSource {
    fn fetch_ciphertext(&self, _hash: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.first().map(|(_, bytes)| bytes.clone()))
    }

    fn fetch_unit_checked(
        &self,
        _hash: &[u8; 32],
        check: &mut crate::core::storage::UnitCheck<'_>,
    ) -> Result<Option<(crate::core::storage::StatedEncryption, Vec<u8>)>> {
        let mut refused = None;
        for (stated, bytes) in &self.0 {
            match check(*stated, bytes) {
                Ok(encryption) => return Ok(Some((encryption, bytes.clone()))),
                Err(error) => refused = Some(error),
            }
        }
        refused.map_or(Ok(None), Err)
    }
}

#[test]
fn a_refused_copy_gives_way_to_the_next_candidate() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = vault(&dir, "v");
    let data = vec![9u8; 100_000];
    vault.write_file("file", &data)?;
    vault.write_file("other", b"another unit of other length")?;
    let hash = units(&vault, "file")[0].id;
    let good = vault.get_cached_ciphertext(&hash)?.ok_or(Error::Aborted)?;
    let other = units(&vault, "other")[0].id;
    let shorter = vault.get_cached_ciphertext(&other)?.ok_or(Error::Aborted)?;
    // The copy compressed: it opens only as what it states.
    let current = vault
        .lock_inner()?
        .subtree_unit_keys(SubtreeId::ROOT)?
        .encryption_of(&hash, &good)?;
    // The only held copy no longer opens.
    vault.lock_inner()?.corrupt_staging_pack_for_test(&hash)?;
    // An epoch not held, another subtree, and bytes of another unit with
    // another length all come before the copy that opens.
    let candidates = vec![
        (
            Some(crate::core::index::UnitEncryption {
                epoch: KeyEpoch([0x77; 32]),
                ..current
            }),
            good.clone(),
        ),
        (
            Some(crate::core::index::UnitEncryption {
                subtree: SubtreeId([1; 16]),
                ..current
            }),
            good.clone(),
        ),
        (None, shorter.clone()),
        (Some(current), good.clone()),
    ];
    vault.set_content_source(Arc::new(CopiesSource(candidates)))?;
    assert_eq!(vault.read_file("file")?, data);
    // The accepted copy is held now and read before any refused one.
    vault.set_content_source(Arc::new(CopiesSource(Vec::new())))?;
    assert_eq!(vault.read_range("file", 10, 20)?, vec![9u8; 20]);
    Ok(())
}

#[test]
fn a_read_fails_only_when_every_candidate_is_refused() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = vault(&dir, "v");
    vault.write_file("file", &vec![9u8; 100_000])?;
    vault.write_file("other", b"another unit")?;
    let hash = units(&vault, "file")[0].id;
    let good = vault.get_cached_ciphertext(&hash)?.ok_or(Error::Aborted)?;
    let other = vault
        .get_cached_ciphertext(&units(&vault, "other")[0].id)?
        .ok_or(Error::Aborted)?;
    vault.lock_inner()?.corrupt_staging_pack_for_test(&hash)?;
    let mut damaged = good;
    damaged[30] ^= 1;
    vault.set_content_source(Arc::new(CopiesSource(vec![(None, other), (None, damaged)])))?;
    assert!(matches!(vault.read_file("file"), Err(Error::Corrupted(_))));
    Ok(())
}

#[test]
fn a_candidate_opens_only_as_its_stated_encryption_in_the_readers_subtree() -> Result<()> {
    use crate::core::storage::UnitVerifier;
    let root = TempDir::new()?;
    let vault = vault(&root, "candidate");
    let inner = vault.lock_inner()?;
    let epoch = inner.current_epoch;
    let keys = inner.subtree_unit_keys(SubtreeId::ROOT)?;
    let (unit, current, bytes) = keys.seal(epoch, b"ten year old photo".to_vec())?;
    // Too short to compress: the unit is sealed under scheme 1.
    assert_eq!(current, keys.encryption(epoch));
    let (encryption, plaintext) = keys.open_candidate(&unit, Some(current), &bytes)?;
    assert_eq!(
        (encryption, plaintext.as_slice()),
        (current, &b"ten year old photo"[..])
    );
    // A copy that states nothing is opened under every epoch held.
    assert_eq!(keys.open_candidate(&unit, None, &bytes)?.0, current);
    // Another subtree, an epoch not held, another length: each is refused.
    let elsewhere = SubtreeId([1; 16]);
    for stated in [
        crate::core::index::UnitEncryption {
            subtree: elsewhere,
            ..current
        },
        crate::core::index::UnitEncryption {
            epoch: KeyEpoch([0x77; 32]),
            ..current
        },
    ] {
        assert!(keys.open_candidate(&unit, Some(stated), &bytes).is_err());
    }
    let longer = UnitRef {
        plain_len: unit.plain_len + 1,
        ..unit
    };
    assert!(keys.open_candidate(&longer, Some(current), &bytes).is_err());
    // A copy of another subtree is admitted for what it is by the store's
    // verifier, yet a reader of the root subtree never takes it.
    let other_keys = inner.subtree_unit_keys(elsewhere)?;
    let (other_unit, stated, other_bytes) =
        other_keys.seal(epoch, b"ten year old photo".to_vec())?;
    assert_ne!(other_unit.id, unit.id);
    assert_eq!(
        keys.verify(&other_unit.id, Some(stated), &other_bytes)?,
        Some(stated)
    );
    assert!(
        keys.open_candidate(&other_unit, Some(stated), &other_bytes)
            .is_err()
    );
    assert!(
        keys.open_candidate(&other_unit, None, &other_bytes)
            .is_err()
    );
    assert!(
        other_keys
            .open_candidate(&other_unit, Some(stated), &other_bytes)
            .is_ok()
    );
    Ok(())
}

#[test]
fn a_missing_manifest_page_leaves_the_version_unresolved_not_empty() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = vault(&dir, "v");
    vault.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    vault.write_file("file", &vec![5u8; 3 * 1024])?;
    vault.flush_pending_records()?;
    // The rename names the same content root and carries no page: the
    // store already holds it.
    vault.move_file("file", "moved")?;
    vault.flush_pending_records()?;
    let file_units = units(&vault, "moved");
    assert_eq!(file_units.len(), 3);
    let (_, rename) = vault
        .export_segments_since(&[])?
        .pop()
        .ok_or(Error::Aborted)?;
    let inner = vault.lock_inner()?;
    let key = inner
        .index_keys
        .get(&inner.current_epoch)
        .ok_or(Error::Aborted)?
        .snapshot();
    let resolved = inner.decode_index_segment(&rename, &key)?;
    assert!(
        resolved
            .records
            .iter()
            .all(|record| !matches!(record, IndexRecord::Manifest(_)))
    );
    let content = |segment: &Segment| {
        segment.records.iter().find_map(|record| match record {
            IndexRecord::Version(version) => version.content().cloned(),
            _ => None,
        })
    };
    assert_eq!(content(&resolved).ok_or(Error::Aborted)?.units, file_units);
    let manifest = crate::core::index::manifest::Manifest::build(&file_units)?;
    let tx = inner.db.write()?;
    for (digest, _) in &manifest.pages {
        tx.remove_raw(
            crate::core::storage::metadata_store::Table::ManifestPages,
            digest,
        )?;
    }
    tx.commit()?;
    // Without its page the version does not resolve: it is neither read as
    // an empty body nor counted as referencing no units.
    match inner.decode_index_segment(&rename, &key) {
        Err(Error::NotFound(_)) => {}
        Ok(segment) => panic!(
            "an unresolved version decoded with {:?} units",
            content(&segment).map(|body| body.units.len())
        ),
        Err(error) => panic!("a missing page is reported as {error}"),
    }
    Ok(())
}

/// After an admitted compaction may have deleted the segment that carried a
/// page, the next version naming it carries the page again.
#[test]
fn a_version_after_a_compaction_carries_its_pages_again() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = vault(&dir, "v");
    vault.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    vault.write_file("file", &vec![5u8; 3 * 1024])?;
    vault.flush_pending_records()?;
    let pages_in_last = |vault: &Vault| -> Result<usize> {
        let (_, bytes) = vault
            .export_segments_since(&[])?
            .pop()
            .ok_or(Error::Aborted)?;
        let inner = vault.lock_inner()?;
        let key = inner
            .index_keys
            .get(&inner.current_epoch)
            .ok_or(Error::Aborted)?
            .snapshot();
        Ok(inner
            .decode_index_segment(&bytes, &key)?
            .records
            .iter()
            .filter(|record| matches!(record, IndexRecord::Manifest(_)))
            .count())
    };
    assert_eq!(pages_in_last(&vault)?, 1);
    vault.move_file("file", "renamed")?;
    vault.flush_pending_records()?;
    // The carrying segment is live: the rename carries no page.
    assert_eq!(pages_in_last(&vault)?, 0);
    // An admitted compaction that keeps no page: the carrying segment lies
    // below the cut and may be deleted. The admission reads and writes page
    // digests alone; every page row stays as it was.
    {
        use crate::core::storage::metadata_store::{Table, TxRead as _};
        let inner = vault.lock_inner()?;
        let rows = || {
            inner
                .db
                .read()?
                .range_raw(Table::ManifestPages, &[], None, usize::MAX)
        };
        let before = rows()?;
        assert!(!before.is_empty());
        let scanned = crate::core::performance::metadata_scans::thread_rows(Table::ManifestPages);
        let tx = inner.db.write()?;
        crate::core::storage::anchor_archive::VerifiedCompaction::default()
            .install(&tx, [1; 32])?;
        tx.commit()?;
        assert_eq!(
            crate::core::performance::metadata_scans::thread_rows(Table::ManifestPages),
            scanned
        );
        assert_eq!(rows()?, before);
    }
    vault.move_file("renamed", "again")?;
    vault.flush_pending_records()?;
    assert_eq!(pages_in_last(&vault)?, 1);
    vault.move_file("again", "once more")?;
    vault.flush_pending_records()?;
    assert_eq!(pages_in_last(&vault)?, 0);
    Ok(())
}

#[test]
fn writer_places_manifest_pages_before_their_first_reference() -> Result<()> {
    let dir = TempDir::new()?;
    let vault = vault(&dir, "writer");
    let mut body = vault.lock_inner()?.new_body(1, false);
    body.units = vec![
        UnitRef {
            id: [1; 32],
            plain_len: 1024,
        },
        UnitRef {
            id: [2; 32],
            plain_len: 1024,
        },
    ];
    body.size = 2048;
    let page = crate::core::index::manifest::Manifest::build(&body.units)?
        .pages
        .remove(0)
        .1;
    let version = authored_path_version(&vault, "file".into(), VersionBody::Content(body))?;
    let inner = vault.lock_inner()?;
    let ordered = inner.add_manifest_pages(vec![
        IndexRecord::Version(version.clone()),
        IndexRecord::Manifest(page.clone()),
    ])?;
    assert!(matches!(&ordered[0], IndexRecord::Manifest(_)));
    assert!(matches!(&ordered[1], IndexRecord::Version(_)));

    let already_ordered = inner.add_manifest_pages(vec![
        IndexRecord::Manifest(page),
        IndexRecord::Version(version),
    ])?;
    assert_eq!(already_ordered.len(), 2);
    assert!(matches!(&already_ordered[0], IndexRecord::Manifest(_)));
    assert!(matches!(&already_ordered[1], IndexRecord::Version(_)));
    Ok(())
}

#[test]
fn an_authorized_concurrent_page_cannot_resolve_an_incoming_version() -> Result<()> {
    let dir = TempDir::new()?;
    let reader = vault(&dir, "reader");
    let pending = PendingDevice::new("writer")?;
    let bundle = reader.enroll_device(&pending.request()?)?;
    let writer = pending.complete(
        dir.path().join("writer"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    exchange(&reader, &writer);
    for vault in [&reader, &writer] {
        vault.set_write_options(crate::core::VaultWriteOptions {
            chunking: crate::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..crate::core::VaultWriteOptions::default()
        })?;
    }
    let data = vec![5u8; 3 * 1024];
    reader.write_file("page-carrier", &data)?;
    reader.flush_pending_records()?;
    writer.write_file("referencing-version", &data)?;
    writer.flush_pending_records()?;

    let missing = writer.export_segments_since(&frontier(&reader))?;
    assert_eq!(missing.len(), 1);
    let header = segment::peek_header(&missing[0].1)?;
    let reader_id = reader.device_id()?;
    let donor = reader
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == reader_id)
        .ok_or(Error::Aborted)?;
    let (concurrent, causal) = {
        let inner = writer.lock_inner()?;
        let key = inner.index_keys.get(&header.epoch).ok_or(Error::Aborted)?;
        let mut source = inner.decode_index_segment(&missing[0].1, key)?;
        assert!(
            source
                .records
                .iter()
                .any(|record| matches!(record, IndexRecord::Manifest(_)))
        );
        source
            .records
            .retain(|record| !matches!(record, IndexRecord::Manifest(_)));
        source.record_bodies.clear();
        source.record_commits.clear();
        source.prepare_record_bodies()?;
        let concurrent = segment::encode(&source, key, inner.device()?)?;

        let references = &mut source.causality.listed;
        references.retain(|reference| reference.device != reader_id);
        references.push(donor);
        references.sort_unstable_by_key(|reference| reference.device);
        let causal = segment::encode(&source, key, inner.device()?)?;
        (concurrent, causal)
    };
    assert!(matches!(
        reader.import_segment(&concurrent),
        Err(Error::NotFound(_))
    ));
    assert_eq!(reader.import_segment(&causal)?, ImportOutcome::Imported);
    assert_eq!(reader.read_file("referencing-version")?, data);
    Ok(())
}

/// A version this device committed before it admitted an anchor carries no
/// page; after the admission marks that page, the device re-sends it, and a
/// reader that lacks the page resolves the version through the re-sent one.
#[test]
fn a_page_re_sent_by_its_author_resolves_an_earlier_version() -> Result<()> {
    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        dir.path().join("reader"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    let data = vec![5u8; 3 * 1024];
    author.write_file("file", &data)?;
    author.flush_pending_records()?;
    for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
        reader.import_segment(&bytes)?;
    }
    let units = author.content_units("file")?;
    let page = crate::core::index::manifest::Manifest::build(
        &units
            .iter()
            .map(|id| UnitRef {
                id: *id,
                plain_len: 1024,
            })
            .collect::<Vec<_>>(),
    )?
    .pages
    .remove(0);
    // The reader starts without the page, as one that began from an anchor
    // whose checkpoint dropped it.
    {
        let inner = reader.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(
            crate::core::storage::metadata_store::Table::ManifestPages,
            &page.0,
        )?;
        tx.commit()?;
    }
    // Committed before the author admitted the anchor: no page.
    author.move_file("file", "renamed")?;
    author.flush_pending_records()?;
    let renamed = author.export_segments_since(&frontier(&reader))?;
    assert_eq!(renamed.len(), 1);
    assert!(matches!(
        reader.import_segment(&renamed[0].1),
        Err(Error::NotFound(_))
    ));
    // The admission marks the page; the author sends it again.
    {
        let mut inner = author.lock_inner()?;
        let tx = inner.db.write()?;
        crate::core::storage::anchor_archive::VerifiedCompaction::default()
            .install(&tx, [1; 32])?;
        tx.commit()?;
        inner.recarry_own_pages_after(0)?;
    }
    author.flush_pending_records()?;
    let later = author.export_segments_since(&frontier(&reader))?;
    assert_eq!(later.len(), 2);
    {
        let inner = author.lock_inner()?;
        let key = inner
            .index_keys
            .get(&inner.current_epoch)
            .ok_or(Error::Aborted)?
            .snapshot();
        let resent = inner.decode_index_segment(&later[1].1, &key)?;
        assert_eq!(resent.records.len(), 1);
        assert!(
            matches!(&resent.records[0], IndexRecord::Manifest(sent) if sent.digest()? == page.0)
        );
        assert!(crate::core::storage::manifest_pages::still_carried(
            &inner.db.read()?,
            &page.0
        )?);
    }
    // A page on a conflicting signed chain cannot resolve the earlier version.
    let (different_chain, missing_dependency, batch_first, batch_last) = {
        let inner = author.lock_inner()?;
        let key = inner
            .index_keys
            .get(&inner.current_epoch)
            .ok_or(Error::Aborted)?
            .snapshot();
        let mut carrier = inner.decode_index_segment(&later[1].1, &key)?;
        let previous = carrier.prev;
        carrier.prev = Some([0x55; 32]);
        let different_chain = segment::encode(&carrier, &key, inner.device()?)?;
        carrier.prev = previous;
        carrier.batch = Some(crate::core::index::segment::BatchPart { part: 1, of: 2 });
        let batch_first = segment::encode(&carrier, &key, inner.device()?)?;
        let mut last = carrier.clone();
        let first_position = SegmentRef {
            device: carrier.device,
            seq: carrier.seq,
            hash: segment::segment_hash(&batch_first),
        };
        last.seq += 1;
        last.prev = Some(first_position.hash);
        last.batch.as_mut().ok_or(Error::Aborted)?.part = 2;
        let batch_last = segment::encode(&last, &key, inner.device()?)?;
        carrier.batch = None;
        let absent = SegmentRef {
            device: DeviceId([0x55; 32]),
            seq: 1,
            hash: [0x67; 32],
        };
        carrier.causality.listed.push(absent);
        carrier
            .causality
            .listed
            .sort_unstable_by_key(|reference| reference.device);
        let missing_dependency = segment::encode(&carrier, &key, inner.device()?)?;
        (different_chain, missing_dependency, batch_first, batch_last)
    };
    assert!(matches!(
        reader.import_segment_with_later(&later[0].1, &[different_chain]),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        reader.import_segment_with_later(&later[0].1, &[missing_dependency]),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        reader.import_segment_with_later(&later[0].1, std::slice::from_ref(&batch_first)),
        Err(Error::NotFound(_))
    ));
    // Only a later segment of the same author may supply the page.
    assert!(
        reader
            .import_segment_with_later(&later[0].1, &[later[0].1.clone()])
            .is_err()
    );
    assert_eq!(
        reader.import_segment_with_later(&later[0].1, &[batch_first, batch_last])?,
        ImportOutcome::Imported
    );
    // Offered pages resolve the version without applying the alternate
    // carrier. The next normal import can still take the author's real log.
    assert_eq!(reader.import_segment(&later[1].1)?, ImportOutcome::Imported);
    assert_eq!(reader.content_units("renamed")?, units);
    reader.add_content_source(author.cached_ciphertext_source()?)?;
    assert_eq!(reader.read_file("renamed")?, data);
    Ok(())
}

/// A rebuild or a pairing bundle holds its originals at once: a version whose
/// page is missing waits while the set lacks a later page from its author,
/// and resolves through the re-sent page once the set holds it.
#[test]
fn a_set_of_originals_waits_for_and_takes_a_re_sent_page() -> Result<()> {
    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        dir.path().join("reader"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    author.write_file("file", &vec![4u8; 3 * 1024])?;
    author.flush_pending_records()?;
    for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
        reader.import_segment(&bytes)?;
    }
    let units = author.content_units("file")?;
    let digest = crate::core::index::manifest::Manifest::build(
        &units
            .iter()
            .map(|id| UnitRef {
                id: *id,
                plain_len: 1024,
            })
            .collect::<Vec<_>>(),
    )?
    .pages[0]
        .0;
    {
        let inner = reader.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(
            crate::core::storage::metadata_store::Table::ManifestPages,
            &digest,
        )?;
        tx.commit()?;
    }
    author.move_file("file", "renamed")?;
    author.flush_pending_records()?;
    let renamed = author.export_segments_since(&frontier(&reader))?;
    assert_eq!(renamed.len(), 1);
    // No later original of the author: the version waits, reported as a
    // deferral with no missing position rather than an error.
    let alone = vec![renamed[0].1.clone()];
    assert_eq!(
        reader.import_segment_from_set(&renamed[0].1, &alone)?,
        ImportOutcome::Deferred {
            missing: Vec::new()
        }
    );
    {
        let mut inner = author.lock_inner()?;
        let tx = inner.db.write()?;
        crate::core::storage::anchor_archive::VerifiedCompaction::default()
            .install(&tx, [1; 32])?;
        tx.commit()?;
        inner.recarry_own_pages_after(0)?;
    }
    author.flush_pending_records()?;
    let later = author.export_segments_since(&frontier(&reader))?;
    assert_eq!(later.len(), 2);
    // The set in any order, the re-sent page after the version.
    let set = vec![later[1].1.clone(), later[0].1.clone()];
    assert_eq!(
        reader.import_segment_from_set(&later[0].1, &set)?,
        ImportOutcome::Imported
    );
    assert_eq!(
        reader.import_segment_from_set(&later[1].1, &set)?,
        ImportOutcome::Imported
    );
    assert_eq!(reader.content_units("renamed")?, units);
    Ok(())
}

#[cfg(feature = "sync")]
struct AnchoredReader {
    author: Vault,
    reader: Vault,
    store: Arc<crate::sync::DirectoryObjectStore>,
    temporary: TempDir,
    recovery: RecoveryKey,
    maintenance: crate::sync::StoreMaintenanceOptions,
}

#[cfg(feature = "sync")]
fn anchored_reader() -> std::result::Result<AnchoredReader, Box<dyn std::error::Error>> {
    use crate::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    std::fs::create_dir_all(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        &root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let (author, recovery) = Vault::create_with_recovery_key(root.join("author"), "pw")?;
    crate::sync::engine::configure_test_store(&author, store.as_ref(), false)?;
    author.write_file("at-checkpoint", b"checkpoint body")?;
    author.flush_pending_records()?;
    struct AnchorClock(u64);
    impl Clock for AnchorClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    author.set_clock(Arc::new(AnchorClock(now.as_millis() as u64 + 7_200_000)))?;
    let maintenance = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let engine =
        VaultSyncEngine::new(&author, store.as_ref()).with_maintenance_options(maintenance);
    for _ in 0..32 {
        engine.synchronize()?;
        if author.finality_head()?.is_some() {
            break;
        }
    }
    let anchor = author.finality_head()?.ok_or("missing store anchor")?;
    engine.synchronize()?;
    let reader = crate::sync::join_with_recovery_key_with_credential_context_and_maintenance(
        root.join("reader"),
        "pw",
        "reader",
        &author.init_info()?,
        &recovery,
        crate::sync::CredentialContext::new(Arc::new(crate::sync::MemoryCredentialProvider::new())),
        Default::default(),
        maintenance,
    )?;
    assert_eq!(reader.finality_head()?.as_ref(), Some(&anchor));
    assert_eq!(reader.read_file("at-checkpoint")?, b"checkpoint body");
    Ok(AnchoredReader {
        author,
        reader,
        store,
        temporary,
        recovery,
        maintenance,
    })
}

/// The 1,024-byte-unit page digests of a file's units.
fn page_digests(units: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
    Ok(crate::core::index::manifest::Manifest::build(
        &units
            .iter()
            .map(|id| UnitRef {
                id: *id,
                plain_len: 1024,
            })
            .collect::<Vec<_>>(),
    )?
    .pages
    .into_iter()
    .map(|(digest, _)| digest)
    .collect())
}

/// Drop pages from a reader, as one that began from an anchor whose
/// checkpoint dropped them.
fn forget_pages(reader: &Vault, digests: &[[u8; 32]]) -> Result<()> {
    let inner = reader.lock_inner()?;
    let tx = inner.db.write()?;
    for digest in digests {
        tx.remove_raw(Table::ManifestPages, digest)?;
    }
    tx.commit()
}

/// The admission of an anchor that may remove every carrier: the author's
/// own path marks the pages and sends those its later versions need.
fn admit_compaction(author: &Vault) -> Result<()> {
    let mut inner = author.lock_inner()?;
    let tx = inner.db.write()?;
    crate::core::storage::manifest_pages::mark_compacted_except(&tx, &Default::default())?;
    tx.commit()?;
    inner.send_due_pages()
}

fn manifest_pages_in(author: &Vault, bytes: &[u8]) -> Result<Vec<[u8; 32]>> {
    let inner = author.lock_inner()?;
    let header = segment::peek_header(bytes)?;
    let key = inner
        .index_keys
        .get(&header.epoch)
        .ok_or(Error::Aborted)?
        .snapshot();
    inner
        .decode_index_segment(bytes, &key)?
        .records
        .iter()
        .filter_map(|record| match record {
            IndexRecord::Manifest(page) => Some(page.digest()),
            _ => None,
        })
        .collect()
}

/// A re-send at any distance resolves the earlier version: 64 positions are
/// what one scan pass reads, and the next pass resumes where it stopped,
/// even after the reader restarts. Each position is read once; only the
/// waiting segment is read again by every pass.
#[cfg(feature = "sync")]
#[test]
fn anchored_page_resend_distance() -> std::result::Result<(), Box<dyn std::error::Error>> {
    for distance in [63usize, 64, 65, 130] {
        let AnchoredReader {
            author,
            reader,
            store: _store,
            temporary,
            ..
        } = anchored_reader()?;
        author.set_write_options(crate::core::VaultWriteOptions {
            chunking: crate::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..Default::default()
        })?;
        author.write_file("file", &[5; 3072])?;
        author.flush_pending_records()?;
        for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
            reader.import_segment(&bytes)?;
        }
        let units = reader.content_units("file")?;
        forget_pages(&reader, &page_digests(&units)?)?;
        let cut = frontier(&reader);
        author.move_file("file", "offline")?;
        author.flush_pending_records()?;
        for i in 1..distance {
            author.write_file(&format!("other-{i}"), b"single")?;
            author.flush_pending_records()?;
        }
        admit_compaction(&author)?;
        author.flush_pending_records()?;
        let chain: Vec<_> = author
            .export_segments_since(&cut)?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(chain.len(), distance + 1);
        assert_eq!(
            manifest_pages_in(&author, &chain[distance])?,
            page_digests(&units)?
        );
        assert!(matches!(
            reader.import_segment(&chain[0]),
            Err(Error::NotFound(_))
        ));
        let origin = segment::peek_header(&chain[0])?.seq;
        let path = temporary.path().canonicalize()?.join("reader");
        let mut reader = reader;
        let mut passes = 0u64;
        let mut offered_bytes = 0u64;
        let mut waiting_bytes = 0u64;
        let outcome = loop {
            let start = reader.resend_scan_start(&chain[0])?;
            let pass: Vec<_> = chain[(start - origin) as usize..]
                .iter()
                .take(PAGE_RESEND_SCAN_SEGMENTS_COUNT)
                .cloned()
                .collect();
            offered_bytes += pass.iter().map(|bytes| bytes.len() as u64).sum::<u64>();
            waiting_bytes += chain[0].len() as u64;
            passes += 1;
            match reader.import_segment_with_later(&chain[0], &pass) {
                Err(Error::NotFound(_)) => {
                    let progress = reader
                        .resend_scan_progress(&chain[0])?
                        .ok_or(Error::Aborted)?;
                    assert_eq!(
                        progress.scanned_segments_count,
                        passes * PAGE_RESEND_SCAN_SEGMENTS_COUNT as u64
                    );
                    assert_eq!(progress.passes_count, passes);
                    assert_eq!(progress.scanned_bytes, offered_bytes);
                    // A restart resumes at the persisted position.
                    reader.close()?;
                    reader = Vault::open(&path, "pw")?;
                    assert_eq!(reader.resend_scan_start(&chain[0])?, progress.next_seq);
                }
                other => break other?,
            }
            assert!(passes < 4);
        };
        assert_eq!(outcome, ImportOutcome::Imported);
        assert_eq!(
            passes,
            distance.div_ceil(PAGE_RESEND_SCAN_SEGMENTS_COUNT) as u64
        );
        let unique: u64 = chain[1..].iter().map(|bytes| bytes.len() as u64).sum();
        assert_eq!(offered_bytes, unique);
        eprintln!(
            "resend distance={distance} passes={passes} scanned_bytes={offered_bytes} \
             repeated_waiting_segment_bytes={}",
            waiting_bytes - chain[0].len() as u64
        );
        assert_eq!(reader.resend_scan_progress(&chain[0])?, None);
        assert_eq!(reader.content_units("offline")?, units);
        for bytes in &chain[1..] {
            assert_eq!(reader.import_segment(bytes)?, ImportOutcome::Imported);
        }
        assert!(reader.exists(&format!("other-{}", distance - 1))?);
    }
    Ok(())
}

/// Several versions naming the same pages wait in different segments; the
/// author sends each page once, and every version resolves through it.
#[test]
fn versions_sharing_pages_resolve_through_one_re_send() -> Result<()> {
    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        dir.path().join("reader"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    let shared = vec![7u8; 3 * 1024];
    let mut other = shared.clone();
    other.extend_from_slice(&[8u8; 1024]);
    author.write_file("a", &shared)?;
    author.write_file("b", &shared)?;
    author.write_file("c", &other)?;
    author.flush_pending_records()?;
    for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
        reader.import_segment(&bytes)?;
    }
    let shared_pages = page_digests(&author.content_units("a")?)?;
    let other_pages = page_digests(&author.content_units("c")?)?;
    assert_ne!(shared_pages, other_pages);
    forget_pages(&reader, &shared_pages)?;
    forget_pages(&reader, &other_pages)?;
    let cut = frontier(&reader);
    for (from, to) in [("a", "a2"), ("b", "b2"), ("c", "c2")] {
        author.move_file(from, to)?;
        author.flush_pending_records()?;
    }
    author.move_files_batch(&[("a2", "a3"), ("c2", "c3")])?;
    author.flush_pending_records()?;
    admit_compaction(&author)?;
    author.write_file("after", b"independent")?;
    author.flush_pending_records()?;
    let chain: Vec<_> = author
        .export_segments_since(&cut)?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    // Each page travels once, before the next ordinary record.
    let mut sent = Vec::new();
    for bytes in &chain {
        sent.extend(manifest_pages_in(&author, bytes)?);
    }
    let mut expected = [shared_pages.clone(), other_pages.clone()].concat();
    expected.sort_unstable();
    sent.sort_unstable();
    assert_eq!(sent, expected);
    for bytes in &chain {
        assert!(matches!(
            reader.import_segment_from_set(bytes, &chain)?,
            ImportOutcome::Imported
        ));
    }
    assert_eq!(reader.content_units("b2")?, author.content_units("b2")?);
    assert_eq!(reader.content_units("a3")?, author.content_units("a3")?);
    assert_eq!(reader.content_units("c3")?, author.content_units("c3")?);
    assert!(reader.exists("after")?);
    Ok(())
}

/// The author's re-send references a segment of another author that itself
/// follows the waiting version. Scanning further cannot break that wait;
/// the other author's original shows the reference follows the waiting
/// segment, so it does not hold the re-send back, and every segment lands.
#[test]
fn a_re_send_behind_a_dependent_of_the_waiting_version_resolves() -> Result<()> {
    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let mut devices = Vec::new();
    for name in ["peer", "reader", "reader2"] {
        let pending = PendingDevice::new(name)?;
        let bundle = author.enroll_device(&pending.request()?)?;
        devices.push(pending.complete(
            dir.path().join(name),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?);
    }
    let reader2 = devices.pop().ok_or(Error::Aborted)?;
    let reader = devices.pop().ok_or(Error::Aborted)?;
    let peer = devices.pop().ok_or(Error::Aborted)?;
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    author.write_file("file", &[9u8; 3 * 1024])?;
    author.flush_pending_records()?;
    for device in [&peer, &reader, &reader2] {
        exchange(&author, device);
    }
    exchange(&peer, &reader);
    exchange(&peer, &reader2);
    exchange(&reader, &reader2);
    let units = author.content_units("file")?;
    forget_pages(&reader, &page_digests(&units)?)?;
    forget_pages(&reader2, &page_digests(&units)?)?;
    let cut = frontier(&reader);
    author.move_file("file", "renamed")?;
    author.flush_pending_records()?;
    let waiting = author.export_segments_since(&cut)?;
    assert_eq!(waiting.len(), 1);
    let waiting = waiting[0].1.clone();
    // The peer still holds the page, takes the rename and writes after it.
    assert_eq!(peer.import_segment(&waiting)?, ImportOutcome::Imported);
    peer.write_file("peer-file", b"follows the rename")?;
    peer.flush_pending_records()?;
    let peer_position = peer
        .local_frontier()?
        .into_iter()
        .find(|tip| Some(tip.device) == peer.device_id().ok())
        .ok_or(Error::Aborted)?;
    let following: Vec<_> = peer
        .export_segments_since(&frontier(&author))?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    for bytes in &following {
        author.import_segment(bytes)?;
    }
    // The author re-sends after it applied the peer's segment.
    admit_compaction(&author)?;
    author.flush_pending_records()?;
    let resent: Vec<_> = author
        .export_segments_since(&frontier(&peer))?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(resent.len(), 1);
    assert_eq!(
        manifest_pages_in(&author, &resent[0])?,
        page_digests(&units)?
    );
    // The reader cannot take the peer's segment before the rename.
    assert!(matches!(
        reader.import_segment(&waiting),
        Err(Error::NotFound(_))
    ));
    assert!(!matches!(
        reader.import_segment(&following[0]),
        Ok(ImportOutcome::Imported)
    ));
    // Offering only the author's chain leaves a determined, named wait.
    for _ in 0..3 {
        assert!(matches!(
            reader.import_segment_with_later(&waiting, &resent),
            Err(Error::NotFound(_))
        ));
    }
    let blockers = reader.resend_scan_blockers(&waiting)?;
    assert_eq!(
        blockers
            .iter()
            .map(|blocker| (blocker.device, blocker.seq, blocker.hash))
            .collect::<Vec<_>>(),
        vec![(peer_position.device, peer_position.seq, peer_position.hash)]
    );
    // An original that does not follow the waiting segment is no proof.
    assert!(matches!(
        reader.import_segment_with_later_and_witnesses(&waiting, &resent, &[waiting.clone()]),
        Err(Error::NotFound(_))
    ));
    assert_eq!(
        reader.import_segment_with_later_and_witnesses(&waiting, &resent, &following)?,
        ImportOutcome::Imported
    );
    for bytes in following.iter().chain(&resent) {
        assert_eq!(reader.import_segment(bytes)?, ImportOutcome::Imported);
    }
    assert_eq!(reader.content_units("renamed")?, units);
    assert!(reader.exists("peer-file")?);
    // A set of originals held at once, offered in reverse order, reaches the
    // same result by itself.
    let mut set: Vec<_> = author
        .export_segments_since(&cut)?
        .into_iter()
        .chain(peer.export_segments_since(&cut)?)
        .map(|(_, bytes)| bytes)
        .collect();
    set.reverse();
    for _ in 0..set.len() {
        for bytes in &set {
            reader2.import_segment_from_set(bytes, &set)?;
        }
        if reader2.exists("peer-file")? {
            break;
        }
    }
    assert_eq!(reader2.content_units("renamed")?, units);
    assert!(reader2.exists("peer-file")?);
    Ok(())
}

/// A failed re-send stops the author's writes. A crash leaves the pages due:
/// after a restart they go out before the next ordinary record, and pages
/// already queued are not sent twice.
#[test]
fn a_failed_re_send_stops_writes_and_goes_first_after_restart() -> Result<()> {
    use super::{RESEND_FAULT, ResendFault};
    for fault in [ResendFault::BeforeSend, ResendFault::AfterSend] {
        let dir = TempDir::new()?;
        let path = dir.path().join("author");
        let author = vault(&dir, "author");
        let pending = PendingDevice::new("reader")?;
        let bundle = author.enroll_device(&pending.request()?)?;
        let reader = pending.complete(
            dir.path().join("reader"),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        author.set_write_options(crate::core::VaultWriteOptions {
            chunking: crate::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..crate::core::VaultWriteOptions::default()
        })?;
        author.write_file("file", &[3u8; 3 * 1024])?;
        author.flush_pending_records()?;
        for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
            reader.import_segment(&bytes)?;
        }
        let units = author.content_units("file")?;
        let pages = page_digests(&units)?;
        forget_pages(&reader, &pages)?;
        let cut = frontier(&reader);
        author.move_file("file", "renamed")?;
        author.flush_pending_records()?;
        let before = author.local_frontier()?;
        RESEND_FAULT.with(|cell| cell.set(Some(fault)));
        assert!(matches!(admit_compaction(&author), Err(Error::Io(_))));
        // Fail-stop: no ordinary record goes out while the pages are due.
        assert!(author.write_file("blocked", b"x").is_err());
        RESEND_FAULT.with(|cell| cell.set(None));
        if fault == ResendFault::BeforeSend {
            assert_eq!(author.local_frontier()?, before);
        }
        // Restart, as after a crash.
        author.close()?;
        let author = Vault::open(&path, "password")?;
        author.write_file("next", b"ordinary")?;
        author.flush_pending_records()?;
        let chain: Vec<_> = author
            .export_segments_since(&cut)?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        let inner = author.lock_inner()?;
        let mut records = Vec::new();
        for bytes in &chain[1..] {
            let header = segment::peek_header(bytes)?;
            let key = inner
                .index_keys
                .get(&header.epoch)
                .ok_or(Error::Aborted)?
                .snapshot();
            records.extend(inner.decode_index_segment(bytes, &key)?.records);
        }
        drop(inner);
        let first_version = records
            .iter()
            .position(|record| matches!(record, IndexRecord::Version(_)))
            .ok_or(Error::Aborted)?;
        let sent: Vec<_> = records
            .iter()
            .filter_map(|record| match record {
                IndexRecord::Manifest(page) => Some(page.digest()),
                _ => None,
            })
            .collect::<Result<_>>()?;
        assert_eq!(sent, pages, "{fault:?}: each due page exactly once");
        assert!(
            records[..first_version]
                .iter()
                .filter(|record| matches!(record, IndexRecord::Manifest(_)))
                .count()
                == pages.len(),
            "{fault:?}: pages precede the next ordinary record"
        );
        for bytes in &chain {
            assert_eq!(
                reader.import_segment_from_set(bytes, &chain)?,
                ImportOutcome::Imported
            );
        }
        assert_eq!(reader.content_units("renamed")?, units);
        assert!(reader.exists("next")?);
        assert!(!reader.exists("blocked")?);
    }
    Ok(())
}

/// A re-send batch longer than one scan pass: 65 distinct full leaf pages
/// and the root of one file, sent again after an anchor. The reader reads
/// the batch over two passes and resolves the file only once it is complete.
#[test]
fn a_re_send_batch_longer_than_one_pass_resolves() -> Result<()> {
    use crate::core::index::manifest::ManifestPage;

    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        dir.path().join("reader"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    let units: Vec<_> = (0..65 * 4096u64)
        .map(|i| UnitRef {
            id: *blake3::hash(&i.to_le_bytes()).as_bytes(),
            plain_len: 4 * 1024 * 1024,
        })
        .collect();
    let manifest = crate::core::index::manifest::Manifest::build(&units)?;
    {
        let mut inner = author.lock_inner()?;
        let mut body = inner.new_body(0, false);
        body.units = units.clone();
        body.size = units.len() as u64 * 4 * 1024 * 1024;
        let record = inner.new_path_record("large".into(), VersionBody::Content(body))?;
        inner.commit(vec![IndexRecord::Version(record)])?;
    }
    author.flush_pending_records()?;
    for (_, bytes) in author.export_segments_since(&frontier(&reader))? {
        reader.import_segment(&bytes)?;
    }
    assert!(reader.exists("large")?);
    let digests: Vec<_> = manifest.pages.iter().map(|(digest, _)| *digest).collect();
    forget_pages(&reader, &digests)?;
    let cut = frontier(&reader);
    author.move_file("large", "offline")?;
    author.flush_pending_records()?;
    admit_compaction(&author)?;
    author.flush_pending_records()?;
    let chain: Vec<_> = author
        .export_segments_since(&cut)?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    let mut leaves = BTreeSet::new();
    let mut roots = 0;
    {
        let inner = author.lock_inner()?;
        let key = inner.index_keys[&inner.current_epoch].snapshot();
        for bytes in &chain[1..] {
            for record in inner.decode_index_segment(bytes, &key)?.records {
                if let IndexRecord::Manifest(page) = record {
                    match &page {
                        ManifestPage::Leaf(_) => assert!(leaves.insert(page.digest()?)),
                        ManifestPage::Root(_) => roots += 1,
                    }
                }
            }
        }
    }
    assert_eq!((leaves.len(), roots), (65, 1));
    let resent = chain.len() - 1;
    eprintln!("re-send batch segments={resent}");
    assert!(resent > PAGE_RESEND_SCAN_SEGMENTS_COUNT);
    let origin = segment::peek_header(&chain[0])?.seq;
    assert!(matches!(
        reader.import_segment_with_later(&chain[0], &chain[1..]),
        Err(Error::NotFound(_))
    ));
    let progress = reader
        .resend_scan_progress(&chain[0])?
        .ok_or(Error::Aborted)?;
    assert_eq!(
        progress.next_seq,
        origin + PAGE_RESEND_SCAN_SEGMENTS_COUNT as u64 + 1
    );
    let start = (progress.next_seq - origin) as usize;
    assert_eq!(
        reader.import_segment_with_later(&chain[0], &chain[start..])?,
        ImportOutcome::Imported
    );
    assert_eq!(
        reader.content_units("offline")?,
        units.iter().map(|unit| unit.id).collect::<Vec<_>>()
    );
    Ok(())
}

/// Another device proposes the next anchor and a third finalizes it while
/// the author is offline. A signer votes only for a cut that holds every
/// ordinary segment it has applied, so the author votes first and then
/// renames its file offline, against the anchor it still has. The file's
/// carrier is below the new cut and the rename above it, naming the pages
/// without carrying them; the new anchor's checkpoint keeps those pages, but
/// only for versions signed against it. A device joins empty at the new
/// anchor. The author comes back and admits the anchor; its re-send is held
/// until the joined device holds the rename and waits for its pages. Then
/// the joined device, and the devices that crossed both anchors, read the
/// file and every later record.
#[cfg(feature = "sync")]
#[test]
fn a_re_send_after_another_device_anchors_reaches_old_and_new_readers()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use super::{RESEND_FAULT, ResendFault};
    use crate::sync::VaultSyncEngine;
    let AnchoredReader {
        author,
        reader: second,
        store,
        temporary,
        recovery,
        maintenance,
    } = anchored_reader()?;
    let root = temporary.path().canonicalize()?;
    let first = author.finality_head()?.ok_or("missing first anchor")?;
    struct SharedClock(std::sync::atomic::AtomicU64);
    impl Clock for SharedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let start = now.as_millis() as u64 + 4 * 3_600_000;
    let clock = Arc::new(SharedClock(std::sync::atomic::AtomicU64::new(start)));
    author.set_clock(clock.clone())?;
    second.set_clock(clock.clone())?;
    let plain = |vault: &Vault| -> std::result::Result<(), Box<dyn std::error::Error>> {
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, store.as_ref()).synchronize()?;
        Ok(())
    };
    let maintained = |vault: &Vault| -> std::result::Result<(), Box<dyn std::error::Error>> {
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, store.as_ref())
            .with_maintenance_options(maintenance)
            .synchronize()?;
        Ok(())
    };
    let read = |vault: &Vault,
                path: &str,
                stage: &str|
     -> std::result::Result<Vec<u8>, Box<dyn std::error::Error>> {
        vault
            .read_file(path)
            .map_err(|error| format!("{stage}: reading {path}: {error:?}").into())
    };
    let init = author.init_info()?;
    let join = |name: &str| -> std::result::Result<Vault, Box<dyn std::error::Error>> {
        Ok(
            crate::sync::join_with_recovery_key_with_credential_context_and_maintenance(
                root.join(name),
                "pw",
                name,
                &init,
                &recovery,
                crate::sync::CredentialContext::new(Arc::new(
                    crate::sync::MemoryCredentialProvider::new(),
                )),
                Default::default(),
                maintenance,
            )?,
        )
    };
    // The lowest full signer proposes. With both devices full, the lower
    // identity proposes and the other becomes the author. Either may write,
    // so both upload to the store and read content from it; a device joined
    // from the store already reads it.
    crate::sync::engine::configure_test_store(&second, store.as_ref(), false)?;
    crate::sync::register_store_content_source(&author, store.clone())?;
    second.set_role(Role::Full)?;
    plain(&second)?;
    let mut middle = None;
    for _ in 0..16 {
        maintained(&author)?;
        maintained(&second)?;
        if let Some(head) = second.finality_head()?
            && head != first
            && author.finality_head()?.as_ref() == Some(&head)
        {
            middle = Some(head);
            break;
        }
    }
    let middle = middle.ok_or("the full second device was not anchored")?;
    let creator_writes = author.device_id()? > second.device_id()?;
    eprintln!("two-anchor author is the creator: {creator_writes}");
    let (author, second) = if creator_writes {
        (author, second)
    } else {
        (second, author)
    };
    // A third signer joins; its vote completes the next anchor.
    let third = join("third")?;
    third.set_clock(clock.clone())?;
    crate::sync::engine::configure_test_store(&third, store.as_ref(), false)?;
    plain(&third)?;
    clock
        .0
        .store(start + 2 * 3_600_000, std::sync::atomic::Ordering::SeqCst);
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..Default::default()
    })?;
    let data = vec![6u8; 3072];
    author.write_file("file", &data)?;
    plain(&author)?;
    for vault in [&second, &third] {
        plain(vault)?;
        assert_eq!(read(vault, "file", "before the anchor")?, data);
    }
    let pages = page_digests(&second.content_units("file")?)?;
    let device = author.device_id()?;
    let own = |vault: &Vault| -> std::result::Result<SegmentRef, Box<dyn std::error::Error>> {
        Ok(vault
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == device)
            .ok_or("missing author tip")?)
    };
    let carried = own(&author)?;
    // The second device proposes; once the author holds the published
    // candidate it verifies the checkpoint and votes.
    let mut proposed = Vec::new();
    for _ in 0..8 {
        maintained(&second)?;
        plain(&author)?;
        proposed = author.finality_candidates()?;
        if !proposed.is_empty() {
            break;
        }
    }
    assert_eq!(proposed.len(), 1, "the second device proposed one cut");
    let proposed = proposed.remove(0);
    for _ in 0..24 {
        maintained(&author)?;
        if author.finality_vote(middle.hash()?)?.is_some() {
            break;
        }
    }
    assert!(author.finality_vote(middle.hash()?)?.is_some());
    assert_eq!(author.finality_head()?.as_ref(), Some(&middle));
    let voted = own(&author)?;
    // Offline, the author renames the file and writes on.
    author.move_file("file", "offline")?;
    author.flush_pending_records()?;
    let renamed_at = own(&author)?;
    let rename = author
        .export_segments_since(&[(device, voted.seq)])?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .find(|bytes| {
            segment::peek_header(bytes)
                .is_ok_and(|header| header.device == device && header.seq == renamed_at.seq)
        })
        .ok_or("missing rename segment")?;
    for i in 1..70 {
        author.write_file(&format!("other-{i}"), b"single")?;
        author.flush_pending_records()?;
    }
    // The third device votes and the anchor is final. The proposer stays
    // away until then: on seeing the author's vote it would propose a newer
    // cut, which the author cannot sign because it leaves out the rename.
    let mut last = None;
    for _ in 0..24 {
        maintained(&third)?;
        if let Some(head) = third.finality_head()?
            && head != middle
        {
            last = Some(head);
            break;
        }
    }
    let last = last.ok_or("the third device did not finalize the anchor")?;
    plain(&third)?;
    plain(&second)?;
    second.vote_available_finality_candidates()?;
    assert_eq!(last, proposed);
    assert_eq!(second.finality_head()?.as_ref(), Some(&last));
    assert_eq!(author.finality_head()?.as_ref(), Some(&middle));
    let cut = last
        .frontier
        .iter()
        .find(|tip| tip.device == device)
        .ok_or("the cut omits the author")?;
    eprintln!(
        "two-anchor author cut={} rename={}",
        cut.seq, renamed_at.seq
    );
    assert!(cut.seq >= carried.seq && cut.seq <= voted.seq && cut.seq < renamed_at.seq);
    // A device joins empty at the new anchor.
    let joined = join("joined")?;
    assert_eq!(joined.finality_head()?.as_ref(), Some(&last));
    assert_eq!(read(&joined, "file", "joined at the anchor")?, data);
    // The author comes back and admits the anchor; its re-send is held.
    RESEND_FAULT.with(|cell| cell.set(Some(ResendFault::BeforeSend)));
    author.flush_pending_records()?;
    let held = VaultSyncEngine::new(&author, store.as_ref()).synchronize()?;
    assert!(
        held.store_index_frontier
            .get(&device)
            .is_some_and(|seq| *seq >= renamed_at.seq),
        "the author published its chain through the rename"
    );
    assert_eq!(author.finality_head()?.as_ref(), Some(&last));
    for _ in 0..3 {
        plain(&joined)?;
    }
    assert!(!joined.exists("offline")?);
    assert!(
        joined.resend_scan_progress(&rename)?.is_some(),
        "the joined device holds the rename and waits for its pages"
    );
    // The author sends the pages before anything else.
    RESEND_FAULT.with(|cell| cell.set(None));
    let before = own(&author)?;
    author.write_file("after-second", b"later")?;
    plain(&author)?;
    let resent = author
        .export_segments_since(&[(device, before.seq)])?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .find(|bytes| {
            segment::peek_header(bytes)
                .is_ok_and(|header| header.device == device && header.seq == before.seq + 1)
        })
        .ok_or("the author sent nothing")?;
    assert_eq!(manifest_pages_in(&author, &resent)?, pages);
    for (vault, name) in [(&joined, "joined"), (&second, "second"), (&third, "third")] {
        let mut rounds = 0;
        while !vault.exists("after-second")? {
            plain(vault)?;
            rounds += 1;
            assert!(rounds <= 6, "the scan stopped advancing");
        }
        eprintln!("two-anchor re-send resolved on {name} after {rounds} rounds");
        assert_eq!(read(vault, "offline", name)?, data);
        assert_eq!(read(vault, "other-69", name)?, b"single");
        assert_eq!(read(vault, "after-second", name)?, b"later");
    }
    Ok(())
}

/// Through a store, over sync rounds: the reader resumes its scan each round
/// until it reaches a re-send 150 positions on, then takes the independent
/// records after it. A second anchor follows; the reader that waited keeps
/// going across it, and a device that joins at the new anchor reads it all.
#[cfg(feature = "sync")]
#[test]
fn a_store_reader_resumes_a_long_re_send_scan_across_rounds()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::sync::VaultSyncEngine;
    let AnchoredReader {
        author,
        reader,
        store,
        temporary,
        recovery,
        maintenance,
    } = anchored_reader()?;
    let sync = |vault: &Vault| -> std::result::Result<(), Box<dyn std::error::Error>> {
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, store.as_ref()).synchronize()?;
        Ok(())
    };
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..Default::default()
    })?;
    let data = vec![5u8; 3072];
    author.write_file("file", &data)?;
    sync(&author)?;
    sync(&reader)?;
    let units = reader.content_units("file")?;
    forget_pages(&reader, &page_digests(&units)?)?;
    author.move_file("file", "offline")?;
    author.flush_pending_records()?;
    for i in 1..150 {
        author.write_file(&format!("other-{i}"), b"single")?;
        author.flush_pending_records()?;
    }
    admit_compaction(&author)?;
    sync(&author)?;
    let mut rounds = 0;
    while !reader.exists("offline")? {
        sync(&reader)?;
        rounds += 1;
        assert!(rounds <= 8, "the scan stopped advancing");
    }
    eprintln!("store re-send at +150 resolved after {rounds} sync rounds");
    sync(&reader)?;
    assert_eq!(reader.content_units("offline")?, units);
    assert_eq!(reader.read_file("offline")?, data);
    assert_eq!(reader.read_file("other-149")?, b"single");
    // A second anchor over all of it, once the anchor interval has passed.
    struct SharedClock(std::sync::atomic::AtomicU64);
    impl Clock for SharedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let clock = Arc::new(SharedClock(std::sync::atomic::AtomicU64::new(
        now.as_millis() as u64 + 7_200_000 + 86_400_000 + 60_000,
    )));
    author.set_clock(clock.clone())?;
    reader.set_clock(clock)?;
    let before = author.finality_head()?;
    // Every member signs: both devices run maintenance.
    let engine =
        VaultSyncEngine::new(&author, store.as_ref()).with_maintenance_options(maintenance);
    let signer =
        VaultSyncEngine::new(&reader, store.as_ref()).with_maintenance_options(maintenance);
    for _ in 0..32 {
        engine.synchronize()?;
        signer.synchronize()?;
        if author.finality_head()? != before {
            break;
        }
    }
    let second = author.finality_head()?.ok_or("missing second anchor")?;
    assert_ne!(Some(&second), before.as_ref());
    engine.synchronize()?;
    author.write_file("after-second", b"later")?;
    sync(&author)?;
    for _ in 0..4 {
        sync(&reader)?;
    }
    assert_eq!(reader.read_file("after-second")?, b"later");
    assert_eq!(reader.read_file("offline")?, data);
    let root = temporary.path().canonicalize()?;
    let joined = crate::sync::join_with_recovery_key_with_credential_context_and_maintenance(
        root.join("joined"),
        "pw",
        "joined",
        &author.init_info()?,
        &recovery,
        crate::sync::CredentialContext::new(Arc::new(crate::sync::MemoryCredentialProvider::new())),
        Default::default(),
        maintenance,
    )?;
    for _ in 0..4 {
        sync(&joined)?;
    }
    assert_eq!(joined.read_file("offline")?, data);
    assert_eq!(joined.read_file("other-149")?, b"single");
    assert_eq!(joined.read_file("after-second")?, b"later");
    Ok(())
}

/// Through a store: the reader waits at a version whose page it lacks, then
/// resolves it from the page its author re-sent in a later segment.
#[cfg(feature = "sync")]
#[test]
fn a_store_reader_waits_for_and_takes_a_re_sent_page()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::sync::VaultSyncEngine;
    let AnchoredReader {
        author,
        reader,
        store,
        temporary,
        ..
    } = anchored_reader()?;
    #[cfg(feature = "iroh-p2p")]
    let root = temporary.path().canonicalize()?;
    #[cfg(not(feature = "iroh-p2p"))]
    let _temporary = temporary;
    #[cfg(feature = "iroh-p2p")]
    let anchor = author.finality_head()?.ok_or("missing store anchor")?;
    let sync = |vault: &Vault| -> std::result::Result<(), Box<dyn std::error::Error>> {
        for _ in 0..3 {
            vault.flush_pending_records()?;
            VaultSyncEngine::new(vault, store.as_ref()).synchronize()?;
        }
        Ok(())
    };
    let data: Vec<u8> = [6, 7, 8]
        .into_iter()
        .flat_map(|byte| [byte; 1024])
        .collect();
    let mut units = Vec::new();
    for plaintext in data.chunks_exact(1024) {
        let (id, ciphertext) = author.seal_unit_for_test(plaintext)?;
        author
            .lock_inner()?
            .cas
            .put_staged_chunk(&id, &ciphertext)?;
        author.append_remote_pack_unit(id, &ciphertext)?;
        units.push(UnitRef {
            id,
            plain_len: 1024,
        });
    }
    let page = crate::core::index::manifest::Manifest::build(&units)?
        .pages
        .remove(0)
        .1;
    let version = {
        let mut inner = author.lock_inner()?;
        let mut body = inner.new_body(0, false);
        body.size = data.len() as u64;
        body.units = units;
        // Model the author's pre-compaction carried-page marker without
        // giving the cold reader the page or altering its checkpoint state.
        let tx = inner.db.write()?;
        crate::core::storage::manifest_pages::put_in_store(&tx, &page)?;
        tx.commit()?;
        let record =
            inner.new_path_record("after-checkpoint".into(), VersionBody::Content(body))?;
        let version = record.id;
        inner.commit(vec![IndexRecord::Version(record)])?;
        version
    };
    sync(&author).map_err(|error| format!("publish manifest reference: {error:?}"))?;
    sync(&reader).map_err(|error| format!("wait for manifest page: {error:?}"))?;
    assert!(!reader.exists("after-checkpoint")?);
    // A concurrent page from an authorized foreign writer does not resolve
    // the reference, even once the waiting reader holds the exact bytes.
    reader
        .lock_inner()?
        .commit(vec![IndexRecord::Manifest(page.clone())])?;
    sync(&reader)?;
    assert!(!reader.exists("after-checkpoint")?);
    #[cfg(feature = "iroh-p2p")]
    let paired = {
        let pending = PendingDevice::new("paired reader")?.with_role(crate::core::Role::Partial);
        let bundle = author.enroll_device(&pending.request()?)?;
        sync(&author)?;
        let paired = crate::sync::pairing::complete_enrollment(
            pending,
            root.join("paired"),
            "pw",
            bundle,
            Default::default(),
        )?;
        assert_eq!(paired.role()?, crate::core::Role::Partial);
        assert_eq!(paired.finality_head()?.as_ref(), Some(&anchor));
        assert_eq!(paired.read_file("at-checkpoint")?, b"checkpoint body");
        assert!(!paired.exists("after-checkpoint")?);
        paired
    };
    author
        .lock_inner()?
        .commit(vec![IndexRecord::Manifest(page)])?;
    sync(&author).map_err(|error| format!("publish replacement page: {error:?}"))?;
    sync(&reader).map_err(|error| format!("apply replacement page: {error:?}"))?;
    assert_eq!(reader.head("after-checkpoint")?.version, version);
    assert_eq!(reader.read_file("after-checkpoint")?, data);
    #[cfg(feature = "iroh-p2p")]
    {
        sync(&paired)?;
        assert_eq!(paired.head("after-checkpoint")?.version, version);
        assert_eq!(paired.read_file("after-checkpoint")?, data);
    }
    Ok(())
}

/// Over P2P only, with no store: a reader that lacks a page, as one that
/// began from an anchor whose checkpoint dropped it, answers a pushed version
/// naming the page as deferred instead of failing the exchange. Its own pull
/// from the author then offers the later segment that re-sends the page.
#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_p2p_reader_waits_for_and_takes_a_re_sent_page()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::sync::{RelayConfig, p2p::P2pSyncNode};
    let temporary = tempfile::tempdir()?;
    let author = Arc::new(Vault::create(temporary.path().join("author"), "pw")?);
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = Arc::new(pending.complete(
        temporary.path().join("reader"),
        "pw",
        &bundle,
        Default::default(),
    )?);
    author.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..crate::core::VaultWriteOptions::default()
    })?;
    let data = vec![7u8; 3 * 1024];
    author.write_file("file", &data)?;
    author.flush_pending_records()?;
    reader.flush_pending_records()?;
    let author_node = P2pSyncNode::bind(author.clone(), RelayConfig::no_relay()).await?;
    let reader_node = P2pSyncNode::bind(reader.clone(), RelayConfig::no_relay()).await?;
    let author_addr = author_node.node_addr().await?;
    let reader_addr = reader_node.node_addr().await?;
    reader_node.synchronize(author_addr.clone()).await?;
    let units = reader.content_units("file")?;
    assert_eq!(units, author.content_units("file")?);
    let digest = crate::core::index::manifest::Manifest::build(
        &units
            .iter()
            .map(|id| UnitRef {
                id: *id,
                plain_len: 1024,
            })
            .collect::<Vec<_>>(),
    )?
    .pages[0]
        .0;
    {
        let inner = reader.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(
            crate::core::storage::metadata_store::Table::ManifestPages,
            &digest,
        )?;
        tx.commit()?;
    }
    // Committed before the author admitted the anchor: the rename carries no
    // page. Pushed to the reader, it waits; the exchange does not fail.
    author.move_file("file", "renamed")?;
    author.flush_pending_records()?;
    author_node.synchronize(reader_addr.clone()).await?;
    assert!(reader.content_units("renamed").is_err());
    // The reader's own pull finds no later page yet and waits as well.
    reader_node.synchronize(author_addr.clone()).await?;
    assert!(reader.content_units("renamed").is_err());
    {
        let mut inner = author.lock_inner()?;
        let tx = inner.db.write()?;
        crate::core::storage::anchor_archive::VerifiedCompaction::default()
            .install(&tx, [1; 32])?;
        tx.commit()?;
        inner.recarry_own_pages_after(0)?;
    }
    author.flush_pending_records()?;
    // The push stops at the waiting version; the re-sent page behind it is
    // not pushed, and the exchange still succeeds.
    author_node.synchronize(reader_addr.clone()).await?;
    // The reader's pull offers the later segment and the version resolves.
    reader_node.synchronize(author_addr.clone()).await?;
    assert_eq!(reader.content_units("renamed")?, units);
    let reading = reader.clone();
    let read = tokio::task::spawn_blocking(move || reading.read_file("renamed")).await??;
    assert_eq!(read, data);
    author_node.shutdown().await?;
    reader_node.shutdown().await?;
    Ok(())
}

/// Files whose manifests do not fit one segment. A full leaf page goes out
/// in its own segment as soon as the writer fills it, so the version commit
/// carries only the last page and the root; when even those overflow one
/// segment, the later batch part resolves through the pages of the earlier
/// ones. Another device resolves and reads both files.
#[test]
fn another_device_resolves_a_file_whose_pages_exceed_one_segment() -> Result<()> {
    use crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS;
    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    let pending = PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        dir.path().join("reader"),
        "password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    let mut options = crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 2,
        },
        ..crate::core::VaultWriteOptions::default()
    };
    options.publisher.publish_window_ms = 0;
    // Small segments make a leaf page alone fill one.
    options.publisher.segment_target_bytes = 64 * 1024;
    author.set_write_options(options)?;
    reader.add_content_source(author.cached_ciphertext_source()?)?;
    let content = |units: usize| -> Vec<u8> {
        (0..units * 2)
            .map(|index| (index / 2 % 251 + index % 2 * 7) as u8)
            .collect()
    };
    for (path, units) in [
        ("streamed", 2 * MANIFEST_LEAF_MAX_UNITS + 1),
        ("batched", 2 * MANIFEST_LEAF_MAX_UNITS - 1),
    ] {
        let data = content(units);
        author.write_file(path, &data)?;
        author.flush_pending_records()?;
        let written = author.content_units(path)?;
        assert_eq!(written.len(), units);
        // (part, parts, pages, versions) of every segment from the author.
        let mut layout = Vec::new();
        let exported = author.export_segments_since(&frontier(&reader))?;
        {
            let inner = author.lock_inner()?;
            for (_, bytes) in &exported {
                let header = segment::peek_header(bytes)?;
                let key = inner
                    .index_keys
                    .get(&header.epoch)
                    .ok_or(Error::Aborted)?
                    .snapshot();
                let decoded = inner.decode_index_segment(bytes, &key)?;
                let count = |page: bool| {
                    decoded
                        .records
                        .iter()
                        .filter(|record| {
                            if page {
                                matches!(record, IndexRecord::Manifest(_))
                            } else {
                                matches!(record, IndexRecord::Version(_))
                            }
                        })
                        .count()
                };
                let batch = decoded.batch.map_or((0, 0), |batch| (batch.part, batch.of));
                layout.push((batch.0, batch.1, count(true), count(false)));
            }
        }
        if path == "streamed" {
            // Both full leaves went out before the version, each on its own.
            assert!(
                layout
                    .iter()
                    .filter(|segment| *segment == &(0, 0, 1, 0))
                    .count()
                    == 2
                    && layout
                        .iter()
                        .any(|segment| segment.3 == 1 && segment.2 == 2),
                "{path}: {layout:?}"
            );
        } else {
            // The last page and the root do not fit beside the version.
            assert!(
                layout.iter().any(|segment| segment.1 > 1 && segment.3 == 1),
                "{path}: {layout:?}"
            );
        }
        for (_, bytes) in exported {
            match reader.import_segment(&bytes)? {
                ImportOutcome::Imported | ImportOutcome::Duplicate | ImportOutcome::Held => {}
                outcome => panic!("segment import ended as {outcome:?}"),
            }
        }
        assert_eq!(reader.content_units(path)?, written);
        let boundary = MANIFEST_LEAF_MAX_UNITS * 2;
        assert_eq!(
            reader.read_range(path, boundary as u64 - 3, 5)?,
            data[boundary - 3..boundary + 2]
        );
    }
    Ok(())
}

#[test]
fn an_entry_keeps_its_file_or_directory_type_for_life() {
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    vault.write_file("f", b"file").unwrap();
    vault.create_directory("d").unwrap();
    let (file, directory, body) = {
        let inner = vault.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let file = live_file(&tx, "f").unwrap().unwrap();
        let directory = directories::live_dirs_at(&tx, "d").unwrap().remove(0);
        (file.clone(), directory, file.body().unwrap().clone())
    };
    let records = {
        let inner = vault.lock_inner().unwrap();
        let tx = inner.db.read().unwrap();
        let key = tx.crypto().object_identity_key().unwrap();
        let file_id_for = |id: &crate::core::index::ObjectIdentity| key.file_id(id);
        let file_key = path_identity(&tx, file.file).unwrap().object_key;
        let dir_key = path_identity(&tx, directory.0).unwrap().object_key;
        let dir_on_file = crate::core::index::ObjectIdentity::from_wire_key(
            crate::core::index::NamespaceKind::Path,
            crate::core::index::EntryKind::Directory,
            file_key,
        )
        .unwrap();
        let file_on_dir = crate::core::index::ObjectIdentity::from_wire_key(
            crate::core::index::NamespaceKind::Path,
            crate::core::index::EntryKind::File,
            dir_key,
        )
        .unwrap();
        vec![
            // A directory version whose parent is a file version, and the reverse.
            IndexRecord::Version(
                VersionRecord::new_with_identity(
                    file_id_for(&dir_on_file).unwrap(),
                    file.state.heads,
                    "f".into(),
                    VersionBody::Directory(Default::default()),
                    dir_on_file,
                )
                .unwrap(),
            ),
            IndexRecord::Version(
                VersionRecord::new_with_identity(
                    file_id_for(&file_on_dir).unwrap(),
                    directory.1.heads,
                    "d".into(),
                    VersionBody::Content(body),
                    file_on_dir,
                )
                .unwrap(),
            ),
        ]
    };
    vault.inner.lock().unwrap().commit(records).unwrap();
    let entries = vault.list("").unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.kind))
            .collect::<Vec<_>>(),
        [("d", EntryKind::Directory), ("f", EntryKind::File)]
    );
    assert_eq!(vault.read_file("f").unwrap(), b"file");
    assert!(vault.list_directory("d").unwrap().is_empty());
}

fn unit_lengths(vault: &Vault, path: &str) -> Vec<u32> {
    let inner = vault.lock_inner().unwrap();
    let located = inner.locate_or_not_found(path).unwrap();
    located
        .body()
        .unwrap()
        .units
        .iter()
        .map(|unit| unit.plain_len)
        .collect()
}

#[test]
fn a_writer_ends_a_unit_at_the_end_of_an_embedded_preview() {
    let dir = tempfile::tempdir().unwrap();
    let vault = vault(&dir, "a");
    let (jpeg, thumbnail) =
        crate::core::attributes::analysis::tests::jpeg_with_thumbnail(64, 48, false);
    // A picture larger than the preview: the default chunker would keep a
    // file this small in one unit.
    let mut file = jpeg.clone();
    file.extend((0..50_000u32).map(|n| (n % 251) as u8));
    for (path, bytes) in [("with-preview.jpg", &file), ("small.jpg", &jpeg)] {
        vault.write_file(path, bytes).unwrap();
        let info = vault.get_file_info(path).unwrap();
        let preview = crate::core::attributes::preview_of(&info.attributes, info.size).unwrap();
        let lengths = unit_lengths(&vault, path);
        assert_eq!(lengths[0] as u64, preview.end(), "{path}");
        assert_eq!(lengths.iter().map(|n| *n as u64).sum::<u64>(), info.size);
        assert_eq!(
            vault
                .read_range(path, preview.offset, preview.length)
                .unwrap(),
            thumbnail
        );
    }
    assert_eq!(unit_lengths(&vault, "with-preview.jpg").len(), 2);
    // A file without a preview is not split.
    vault
        .write_file("plain.txt", &vec![b'a'; file.len()])
        .unwrap();
    assert_eq!(unit_lengths(&vault, "plain.txt").len(), 1);
    // A rewrite with the same preview reuses the preview unit.
    let first = vault.content_units("with-preview.jpg").unwrap();
    let mut changed = file.clone();
    *changed.last_mut().unwrap() ^= 1;
    vault.write_file("with-preview.jpg", &changed).unwrap();
    let second = vault.content_units("with-preview.jpg").unwrap();
    assert_eq!(first[0], second[0]);
    assert_ne!(first[1], second[1]);
}

#[test]
fn a_preview_larger_than_a_unit_is_not_split_off() {
    let dir = tempfile::tempdir().unwrap();
    let vault = vault(&dir, "a");
    let options = VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 16,
        },
        ..VaultWriteOptions::default()
    };
    vault.set_write_options(options).unwrap();
    let (jpeg, thumbnail) =
        crate::core::attributes::analysis::tests::jpeg_with_thumbnail(64, 48, false);
    vault.write_file("photo.jpg", &jpeg).unwrap();
    let info = vault.get_file_info("photo.jpg").unwrap();
    assert!(crate::core::attributes::preview_of(&info.attributes, info.size).is_some());
    assert!(
        unit_lengths(&vault, "photo.jpg")
            .iter()
            .all(|length| *length <= 16)
    );
    assert_eq!(vault.read_file("photo.jpg").unwrap(), jpeg);
    assert!(!thumbnail.is_empty());
}

fn reference_import_peer(root: &TempDir, source: &Vault) -> Vault {
    let pending = PendingDevice::new("reference-transaction-peer").unwrap();
    let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
    let peer = pending
        .complete(
            root.path().join("reference-peer"),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    exchange(source, &peer);
    peer
}

fn reference_count(vault: &Vault, hash: &[u8; 32]) -> u32 {
    let mut inner = vault.inner.lock().unwrap();
    // Completed fixture reads must not contribute transient handle references.
    handles::collect_closed_locked(&mut inner);
    inner.cas.get_ref_count(hash).unwrap()
}

#[test]
fn rejected_imported_content_does_not_acquire_a_reference() {
    let root = TempDir::new().unwrap();
    let source = vault(&root, "source");
    source
        .write_file("body", b"reference ownership fixture")
        .unwrap();
    source.create_directory("directory").unwrap();
    let peer = reference_import_peer(&root, &source);
    let hash = units(&source, "body")[0].id;
    let before = reference_count(&peer, &hash);
    let record = {
        let inner = source.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let body = live_file(&tx, "body")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone();
        let directory = directories::live_dirs_at(&tx, "directory")
            .unwrap()
            .remove(0);
        let dir_key = path_identity(&tx, directory.0).unwrap().object_key;
        let file_on_dir = crate::core::index::ObjectIdentity::from_wire_key(
            crate::core::index::NamespaceKind::Path,
            crate::core::index::EntryKind::File,
            dir_key,
        )
        .unwrap();
        let file_id = tx
            .crypto()
            .object_identity_key()
            .unwrap()
            .file_id(&file_on_dir)
            .unwrap();
        VersionRecord::new_with_identity(
            file_id,
            directory.1.heads,
            "directory".into(),
            VersionBody::Content(body),
            file_on_dir,
        )
        .unwrap()
    };
    source
        .inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(record.clone())])
        .unwrap();
    let segments = source.export_segments_since(&frontier(&peer)).unwrap();
    assert_eq!(segments.len(), 1);
    assert_eq!(
        peer.import_segment(&segments[0].1).unwrap(),
        ImportOutcome::Imported
    );
    assert!(
        peer.inner
            .lock()
            .unwrap()
            .db
            .read()
            .unwrap()
            .version(&record.id)
            .unwrap()
            .is_none()
    );
    assert!(peer.list_directory("directory").unwrap().is_empty());
    assert_eq!(
        peer.read_file("body").unwrap(),
        b"reference ownership fixture"
    );
    assert_eq!(
        reference_count(&peer, &hash),
        before,
        "A rejected version must not retain its content"
    );
}

#[test]
fn rolled_back_import_does_not_commit_reference_counts() {
    use crate::core::audit::{AuditConfig, AuditEntryPoint, AuditMode};
    let root = TempDir::new().unwrap();
    let source = vault(&root, "source");
    source
        .write_file("body", b"reference rollback fixture")
        .unwrap();
    let peer = reference_import_peer(&root, &source);
    let hash = units(&source, "body")[0].id;
    let before = reference_count(&peer, &hash);
    let body = {
        let inner = source.inner.lock().unwrap();
        live_file(&inner.db.read().unwrap(), "body")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone()
    };
    let records = (0..9)
        .map(|n| {
            IndexRecord::Version(
                authored_path_version(
                    &source,
                    format!("batch/{n}"),
                    VersionBody::Content(body.clone()),
                )
                .unwrap(),
            )
        })
        .collect();
    source.inner.lock().unwrap().commit(records).unwrap();
    let segments = source.export_segments_since(&frontier(&peer)).unwrap();
    assert_eq!(segments.len(), 1);
    let original_frontier = peer.local_frontier().unwrap();
    let mut config = AuditConfig {
        event_max_bytes: 1024,
        queue_max_bytes: 2048,
        ..AuditConfig::default()
    };
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    peer.set_audit_config(config).unwrap();
    assert!(matches!(
        peer.import_segment(&segments[0].1),
        Err(Error::AuditUnavailable(_))
    ));
    assert_eq!(peer.local_frontier().unwrap(), original_frontier);
    for n in 0..9 {
        assert!(!peer.exists(&format!("batch/{n}")).unwrap());
    }
    assert_eq!(
        reference_count(&peer, &hash),
        before,
        "Reference counts must roll back with rejected metadata"
    );
    peer.set_audit_config(AuditConfig::default()).unwrap();
    assert_eq!(
        peer.import_segment(&segments[0].1).unwrap(),
        ImportOutcome::Imported
    );
    assert_eq!(reference_count(&peer, &hash), before + 9);
    for n in 0..9 {
        assert_eq!(
            peer.read_file(&format!("batch/{n}")).unwrap(),
            b"reference rollback fixture"
        );
    }
}

#[test]
fn incomplete_import_batch_has_no_visible_content_references() {
    let root = TempDir::new().unwrap();
    let source = vault(&root, "source");
    source
        .write_file("body", b"reference batch fixture")
        .unwrap();
    let peer = reference_import_peer(&root, &source);
    let hash = units(&source, "body")[0].id;
    let before = reference_count(&peer, &hash);
    let body = {
        let inner = source.inner.lock().unwrap();
        live_file(&inner.db.read().unwrap(), "body")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone()
    };
    let count = 513;
    let records: Vec<IndexRecord> = (0..count)
        .map(|n| {
            IndexRecord::Version(
                authored_path_version(
                    &source,
                    format!("batch/{n}"),
                    VersionBody::Content(body.clone()),
                )
                .unwrap(),
            )
        })
        .collect();
    {
        let mut inner = source.inner.lock().unwrap();
        let time = inner.clock.now_ms();
        let bytes =
            crate::core::vault::test_record_payload_bytes(&records, inner.device_id, time).unwrap();
        inner.write_options.publisher.segment_target_bytes = bytes * 3 / 5;
        inner.commit_with_time(records, Some(time)).unwrap();
    }
    let segments = source.export_segments_since(&frontier(&peer)).unwrap();
    assert_eq!(segments.len(), 2);
    assert_eq!(
        peer.import_segment(&segments[0].1).unwrap(),
        ImportOutcome::Imported
    );
    assert!(!peer.exists("batch/0").unwrap());
    assert_eq!(
        reference_count(&peer, &hash),
        before,
        "An incomplete batch must not publish content references"
    );
    assert_eq!(
        peer.import_segment(&segments[1].1).unwrap(),
        ImportOutcome::Imported
    );
    assert_eq!(reference_count(&peer, &hash), before + count as u32);
    for n in [0, count - 1] {
        assert_eq!(
            peer.read_file(&format!("batch/{n}")).unwrap(),
            b"reference batch fixture"
        );
    }
    assert_eq!(
        peer.import_segment(&segments[1].1).unwrap(),
        ImportOutcome::Duplicate
    );
    assert_eq!(reference_count(&peer, &hash), before + count as u32);
}

#[test]
fn rolled_back_shared_restore_does_not_commit_reference_counts() {
    use crate::core::audit::{AuditConfig, AuditEntryPoint, AuditMode};
    let root = TempDir::new().unwrap();
    let v = vault(&root, "shared-restore");
    let names = (0..9).map(|n| format!("restore/{n}")).collect::<Vec<_>>();
    // Distinct bodies: units are named by plaintext, so equal bodies would
    // share one unit and one reference count.
    for name in &names {
        v.write_file(
            name,
            format!("atomic restore reference fixture {name}").as_bytes(),
        )
        .unwrap();
    }
    let hashes = names
        .iter()
        .map(|name| units(&v, name)[0].id)
        .collect::<Vec<_>>();
    for name in &names {
        v.delete_file(name).unwrap();
    }
    let before = hashes
        .iter()
        .map(|hash| reference_count(&v, hash))
        .collect::<Vec<_>>();
    let mut config = AuditConfig {
        event_max_bytes: 1024,
        queue_max_bytes: 2048,
        ..AuditConfig::default()
    };
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    v.set_audit_config(config).unwrap();
    assert!(matches!(
        v.restore_trash_prefix("restore"),
        Err(Error::AuditUnavailable(_))
    ));
    for name in &names {
        assert!(!v.exists(name).unwrap());
    }
    let after = hashes
        .iter()
        .map(|hash| reference_count(&v, hash))
        .collect::<Vec<_>>();
    assert_eq!(
        after, before,
        "Shared version references must roll back with their metadata"
    );
    v.set_audit_config(AuditConfig::default()).unwrap();
    assert_eq!(v.restore_trash_prefix("restore").unwrap().restored, 9);
    for (name, hash) in names.iter().zip(&hashes) {
        assert_eq!(
            v.read_file(name).unwrap(),
            format!("atomic restore reference fixture {name}").as_bytes()
        );
        assert_eq!(reference_count(&v, hash), 2);
    }
}

#[test]
fn shared_commit_counts_only_newly_accepted_versions() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "shared-commit");
    v.write_file("body", b"common commit reference fixture")
        .unwrap();
    v.create_directory("directory").unwrap();
    let hash = units(&v, "body")[0].id;
    let (body, directory) = {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        (
            live_file(&tx, "body")
                .unwrap()
                .unwrap()
                .body()
                .unwrap()
                .clone(),
            directories::live_dirs_at(&tx, "directory")
                .unwrap()
                .remove(0),
        )
    };
    let record =
        authored_path_version(&v, "direct".into(), VersionBody::Content(body.clone())).unwrap();
    v.inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(record.clone())])
        .unwrap();
    assert_eq!(
        reference_count(&v, &hash),
        2,
        "The common commit must publish each accepted content occurrence"
    );
    v.inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(record)])
        .unwrap();
    assert_eq!(
        reference_count(&v, &hash),
        2,
        "An already accepted version must not acquire another reference"
    );
    let rejected = {
        let inner = v.lock_inner().unwrap();
        let tx = inner.db.read().unwrap();
        let dir_key = path_identity(&tx, directory.0).unwrap().object_key;
        let file_on_dir = crate::core::index::ObjectIdentity::from_wire_key(
            crate::core::index::NamespaceKind::Path,
            crate::core::index::EntryKind::File,
            dir_key,
        )
        .unwrap();
        let file_id = tx
            .crypto()
            .object_identity_key()
            .unwrap()
            .file_id(&file_on_dir)
            .unwrap();
        VersionRecord::new_with_identity(
            file_id,
            directory.1.heads,
            "directory".into(),
            VersionBody::Content(body),
            file_on_dir,
        )
        .unwrap()
    };
    v.inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(rejected)])
        .unwrap();
    assert_eq!(
        reference_count(&v, &hash),
        2,
        "Rejected variants must not acquire references"
    );
    assert_eq!(
        v.read_file("direct").unwrap(),
        b"common commit reference fixture"
    );
}

#[test]
fn failed_shared_range_discards_staging_and_preserves_current() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "failed-range");
    v.write_file("body", &[69; 64]).unwrap();
    let original = v.head("body").unwrap().version;
    let hash = units(&v, "body")[0].id;
    let before = v
        .inner
        .lock()
        .unwrap()
        .cas
        .cached_units()
        .unwrap()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let (epoch, key) = {
        let mut inner = v.inner.lock().unwrap();
        let epoch = inner.current_epoch;
        (epoch, inner.index_keys.remove(&epoch).unwrap())
    };
    let failed = v.write_range("body", 4, &[7; 4]);
    v.inner.lock().unwrap().index_keys.insert(epoch, key);
    assert!(matches!(failed, Err(Error::Locked(_))));
    assert_eq!(v.head("body").unwrap().version, original);
    let after = v
        .inner
        .lock()
        .unwrap()
        .cas
        .cached_units()
        .unwrap()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        after, before,
        "A failed range must release its unpublished unit and pin"
    );
    assert_eq!(reference_count(&v, &hash), 1);
    assert_eq!(v.read_file("body").unwrap(), [69; 64]);
    v.write_range("body", 4, &[7; 4]).unwrap();
    let mut expected = [69; 64];
    expected[4..8].fill(7);
    assert_eq!(v.read_file("body").unwrap(), expected);
    assert_eq!(reference_count(&v, &units(&v, "body")[0].id), 1);
    assert_eq!(reference_count(&v, &hash), 1);
}

#[test]
fn shared_range_reuses_missing_suffix_without_fetching_it() {
    use std::sync::atomic::{AtomicU64, Ordering};
    struct MissingSource {
        hash: [u8; 32],
        ciphertext: Vec<u8>,
        fetches: Arc<AtomicU64>,
    }
    impl crate::core::storage::CiphertextSource for MissingSource {
        fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok((hash == self.hash).then(|| self.ciphertext.clone()))
        }
    }
    let root = TempDir::new().unwrap();
    let v = vault(&root, "sparse-range");
    v.set_role(Role::Partial).unwrap();
    let mut options = v.write_options().unwrap();
    options.chunking = ChunkingStrategy::Fixed {
        chunk_size_bytes: 128 * 1024,
    };
    v.set_write_options(options).unwrap();
    // Each 128 KiB unit differs: equal plaintext would share one unit.
    let mut expected: Vec<u8> = (0..512 * 1024)
        .map(|index| 69 + (index / (128 * 1024)) as u8)
        .collect();
    v.write_file_with(
        "body",
        &expected,
        ContentType::Given(crate::core::attributes::OCTET_STREAM.into()),
        Publish::Rules,
    )
    .unwrap();
    let old = units(&v, "body");
    assert_eq!(old.len(), 4);
    let missing = old[3].id;
    let pack = v.flush_remote_pack(true).unwrap().unwrap();
    let bytes = v.prepared_remote_pack_bytes(&pack).unwrap();
    v.lock_inner()
        .unwrap()
        .cas
        .cache_confirmed_pack(&pack.locator, &bytes)
        .unwrap();
    std::fs::remove_file(
        v.path
            .join("staging")
            .join(format!("{:016x}.pack", pack.prepared.pack_id.slot())),
    )
    .unwrap();
    let ciphertext = v
        .lock_inner()
        .unwrap()
        .cas
        .take_cached_chunk_for_test(&missing)
        .unwrap()
        .unwrap();
    let fetches = Arc::new(AtomicU64::new(0));
    v.add_content_source(Arc::new(MissingSource {
        hash: missing,
        ciphertext,
        fetches: fetches.clone(),
    }))
    .unwrap();
    let offset = crate::core::attributes::HEAD_WINDOW_BYTES + 4;
    v.write_range("body", offset as u64, &[7; 4]).unwrap();
    expected[offset..offset + 4].fill(7);
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        0,
        "Untouched missing suffix must stay lazy"
    );
    assert_eq!(units(&v, "body")[3].id, missing);
    assert_eq!(reference_count(&v, &missing), 2);
    assert!(
        !v.inner
            .lock()
            .unwrap()
            .cas
            .has_cached_chunk(&missing)
            .unwrap()
    );
    assert_eq!(v.read_file("body").unwrap(), expected);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[test]
fn copying_a_private_body_publishes_its_ciphertext_location() -> Result<()> {
    let root = TempDir::new()?;
    let v = vault(&root, "private-copy");
    v.set_role(Role::Partial)?;
    v.set_local_only_patterns(&["private".into()])?;
    let body = b"private file copied into the shared namespace";
    v.write_file("private", body)?;
    assert!(v.flush_remote_pack(true)?.is_none());
    v.copy_file("private", "shared")?;
    let pack = v
        .flush_remote_pack(true)?
        .ok_or(Error::ContentUnavailable)?;
    assert_eq!(pack.locator.units()[0].0, units(&v, "shared")[0].id);
    v.delete_file("private")?;
    assert_eq!(v.read_file("shared")?, body);
    Ok(())
}

#[test]
fn local_entry_transactions_own_reference_creation_and_removal() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "local-reference-owner");
    v.write_file("shared", b"local transaction reference fixture")
        .unwrap();
    let hash = units(&v, "shared")[0].id;
    let entry = {
        let inner = v.inner.lock().unwrap();
        let body = live_file(&inner.db.read().unwrap(), "shared")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone();
        LocalEntry {
            path: "local-copy".into(),
            id: FileId::random(),
            body: Some(body),
            revision: 1,
            created_ms: 1,
        }
    };
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::put(&tx, &entry).unwrap();
        assert_eq!(inner.cas.get_ref_count(&hash).unwrap(), 1);
    }
    assert_eq!(reference_count(&v, &hash), 1);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::put(&tx, &entry).unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        reference_count(&v, &hash),
        2,
        "The local entry transaction must publish its own occurrence"
    );
    assert_eq!(
        v.read_file("local-copy").unwrap(),
        b"local transaction reference fixture"
    );
    assert_eq!(reference_count(&v, &hash), 2);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::remove(&tx, &entry).unwrap();
        assert_eq!(inner.cas.get_ref_count(&hash).unwrap(), 2);
    }
    assert!(v.exists("local-copy").unwrap());
    assert_eq!(reference_count(&v, &hash), 2);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::remove(&tx, &entry).unwrap();
        tx.commit().unwrap();
    }
    assert!(!v.exists("local-copy").unwrap());
    assert_eq!(reference_count(&v, &hash), 1);
}

#[test]
fn failed_copy_into_local_parent_does_not_retain_shared_source() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "local-copy-rollback");
    v.write_file("shared", b"shared source for rejected local copy")
        .unwrap();
    v.write_file("parent", b"a file, not a parent directory")
        .unwrap();
    v.set_local_only_patterns(&["*.local".into()]).unwrap();
    let hash = units(&v, "shared")[0].id;
    let before = reference_count(&v, &hash);
    assert!(matches!(
        v.copy_file("shared", "parent/child.local"),
        Err(Error::NotDirectory)
    ));
    assert!(!v.exists("parent/child.local").unwrap());
    assert_eq!(
        reference_count(&v, &hash),
        before,
        "A failed local creation must not retain its source"
    );
    assert_eq!(
        v.read_file("shared").unwrap(),
        b"shared source for rejected local copy"
    );
}

#[test]
fn failed_local_range_discards_staging_and_preserves_entry() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "failed-local-range");
    v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    v.write_file(".DS_Store", &[69; 64]).unwrap();
    let (entry, reverse, before) = {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let entry = local_entries::by_path(&tx, ".DS_Store").unwrap().unwrap();
        let reverse = tx
            .range_raw(Table::LocalUnitRefs, &entry.id.0, None, 1)
            .unwrap()
            .remove(0);
        (entry, reverse, inner.cas.cached_units().unwrap())
    };
    let hash = entry.body.as_ref().unwrap().units[0].id;
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        tx.remove_raw(Table::LocalUnitRefs, &reverse.0).unwrap();
        tx.commit().unwrap();
    }
    assert!(matches!(
        v.write_range(".DS_Store", 4, &[7; 4]),
        Err(Error::Corrupted(_))
    ));
    {
        let inner = v.inner.lock().unwrap();
        assert_eq!(
            local_entries::by_id(&inner.db.read().unwrap(), &entry.id).unwrap(),
            Some(entry)
        );
        assert_eq!(inner.cas.cached_units().unwrap(), before);
        let tx = inner.db.write().unwrap();
        tx.put_raw(Table::LocalUnitRefs, &reverse.0, &reverse.1)
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(reference_count(&v, &hash), 1);
    assert_eq!(v.read_file(".DS_Store").unwrap(), [69; 64]);
    v.write_range(".DS_Store", 4, &[7; 4]).unwrap();
    let mut expected = [69; 64];
    expected[4..8].fill(7);
    assert_eq!(v.read_file(".DS_Store").unwrap(), expected);
    assert_eq!(reference_count(&v, &hash), 0);
}

#[test]
fn local_entry_removal_preserves_an_independent_read_snapshot() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "local-snapshot");
    v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    v.write_file(".DS_Store", b"pinned local-only content")
        .unwrap();
    let (snapshot, hash) = {
        let mut inner = v.inner.lock().unwrap();
        let body = local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
            .unwrap()
            .unwrap()
            .body
            .unwrap();
        (
            handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap(),
            body.units[0].id,
        )
    };
    assert_eq!(reference_count(&v, &hash), 2);
    v.delete_file(".DS_Store").unwrap();
    assert_eq!(reference_count(&v, &hash), 1);
    v.maintain_retirements().unwrap();
    let mut bytes = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"pinned local-only content");
    assert!(!v.exists(".DS_Store").unwrap());
    drop(snapshot);
    assert_eq!(reference_count(&v, &hash), 0);
}

fn durable_reference_row(vault: &Vault, hash: &[u8; 32]) -> u32 {
    let inner = vault.inner.lock().unwrap();
    let read = inner.db.db.begin_read().unwrap();
    let table = read
        .open_table(crate::core::storage::cas::REF_COUNTS_TABLE)
        .unwrap();
    table
        .get(hash.as_slice())
        .unwrap()
        .map(|row| {
            <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(row.value())
            .unwrap()
            .reference_count
        })
        .unwrap_or(0)
}

#[test]
fn runtime_snapshots_do_not_persist_transient_reference_counts() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "runtime-snapshots");
    v.set_local_only_patterns(&["local".into()]).unwrap();
    v.write_file("local", b"independent process-local read pins")
        .unwrap();
    let body = {
        let inner = v.inner.lock().unwrap();
        local_entries::by_path(&inner.db.read().unwrap(), "local")
            .unwrap()
            .unwrap()
            .body
            .unwrap()
    };
    let hash = body.units[0].id;
    let mut observed = vec![durable_reference_row(&v, &hash)];
    let (first, second) = {
        let mut inner = v.inner.lock().unwrap();
        (
            handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap(),
            handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap(),
        )
    };
    observed.push(durable_reference_row(&v, &hash));
    v.delete_file("local").unwrap();
    observed.push(durable_reference_row(&v, &hash));
    v.maintain_retirements().unwrap();
    observed.push(durable_reference_row(&v, &hash));
    for snapshot in [&first, &second] {
        let mut bytes = Vec::new();
        snapshot
            .read_range_to_writer(0, snapshot.size_bytes(), &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"independent process-local read pins");
    }
    drop(first);
    v.collect_closed_file_handles().unwrap();
    observed.push(durable_reference_row(&v, &hash));
    let mut bytes = Vec::new();
    second
        .read_range_to_writer(0, second.size_bytes(), &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"independent process-local read pins");
    drop(second);
    v.collect_closed_file_handles().unwrap();
    observed.push(durable_reference_row(&v, &hash));
    assert!(!v.exists("local").unwrap());
    assert_eq!(
        observed,
        [1, 1, 0, 0, 0, 0],
        "Only authenticated retained occurrences belong in the durable count row"
    );
}

#[test]
fn unlinked_handle_mutations_do_not_create_durable_occurrences() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "runtime-orphan");
    v.set_local_only_patterns(&["local".into()]).unwrap();
    v.write_file("local", &[69; 32]).unwrap();
    let handle = v
        .open_file_handle_with_options("local", false, false, false)
        .unwrap();
    v.delete_file("local").unwrap();
    handle.write_range(4, &[7; 4]).unwrap();
    handle.flush().unwrap();
    let hash = {
        let inner = v.inner.lock().unwrap();
        let hashes = handles::snapshot_hashes(&inner);
        assert_eq!(hashes.len(), 1);
        hashes[0]
    };
    let mut observed = vec![durable_reference_row(&v, &hash)];
    v.maintain_retirements().unwrap();
    observed.push(durable_reference_row(&v, &hash));
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes).unwrap();
    let mut expected = [69; 32];
    expected[4..8].fill(7);
    assert_eq!(bytes, expected);
    assert!(!handle.is_linked().unwrap());
    assert!(!v.exists("local").unwrap());
    drop(handle);
    v.collect_closed_file_handles().unwrap();
    observed.push(durable_reference_row(&v, &hash));
    assert_eq!(
        observed,
        [0, 0, 0],
        "Private orphan bodies must not become persistent index references"
    );
}

#[test]
fn local_protection_rows_commit_atomically_and_cas_enforces_them() {
    #[derive(prost::Message)]
    struct ProtectionProjection {
        #[prost(uint32, tag = "1")]
        local_only_count: u32,
    }
    let root = TempDir::new().unwrap();
    let v = vault(&root, "persistent-local-protection");
    v.set_local_only_patterns(&["local".into()]).unwrap();
    v.write_file("local", b"durable protection and runtime protection")
        .unwrap();
    let entry = {
        let inner = v.inner.lock().unwrap();
        local_entries::by_path(&inner.db.read().unwrap(), "local")
            .unwrap()
            .unwrap()
    };
    let hash = entry.body.as_ref().unwrap().units[0].id;
    let count = || {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.db.begin_read().unwrap();
        let table = tx
            .open_table(crate::core::storage::kv::TableDef::new("protect_count"))
            .unwrap();
        table.get(hash.as_slice()).unwrap().map(|row| {
            crate::core::wire::decode_message::<ProtectionProjection>(row.value())
                .unwrap()
                .local_only_count
        })
    };
    assert_eq!(count(), Some(1));
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::remove(&tx, &entry).unwrap();
    }
    assert_eq!(count(), Some(1));
    {
        let inner = v.inner.lock().unwrap();
        let report = inner.cas.evict_to_budget(0, &Default::default()).unwrap();
        assert_eq!(report.evicted_units, 0);
    }
    let handle = v
        .open_file_handle_with_options("local", false, false, false)
        .unwrap();
    v.delete_file("local").unwrap();
    assert_eq!(count(), None, "Zero persistent protection is an absent row");
    {
        let inner = v.inner.lock().unwrap();
        let report = inner.cas.evict_to_budget(0, &Default::default()).unwrap();
        assert_eq!(
            report.evicted_units, 0,
            "The runtime pin still protects ciphertext"
        );
    }
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes).unwrap();
    assert_eq!(bytes, b"durable protection and runtime protection");
    drop(handle);
    v.collect_closed_file_handles().unwrap();
    assert_eq!(durable_reference_row(&v, &hash), 0);
    assert_eq!(count(), None);
}

#[test]
fn runtime_pin_crash_child() {
    let Some(path) = std::env::var_os("CIPHERFS_RUNTIME_PIN_CRASH_FIXTURE") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let v = Vault::open(&path, "runtime-crash-password").unwrap();
    let handle = v
        .open_file_handle_with_options("body", false, false, false)
        .unwrap();
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes).unwrap();
    assert_eq!(bytes, b"process crash keeps only durable occurrences");
    std::fs::write(path.join("runtime-pin-ready"), b"pinned and authenticated").unwrap();
    // No destructors or graceful close: inspect the actual durable row afterwards.
    std::process::abort();
}

#[test]
fn runtime_pin_process_crash_needs_no_durable_count_repair() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("runtime-crash");
    let v = Vault::create(&path, "runtime-crash-password").unwrap();
    v.write_file("body", b"process crash keeps only durable occurrences")
        .unwrap();
    let hash = units(&v, "body")[0].id;
    v.close().unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "core::vault::tests::runtime_pin_crash_child",
            "--nocapture",
        ])
        .env("CIPHERFS_RUNTIME_PIN_CRASH_FIXTURE", &path)
        .output()
        .unwrap();
    assert!(!child.status.success());
    assert_eq!(
        std::fs::read(path.join("runtime-pin-ready")).unwrap(),
        b"pinned and authenticated",
        "The child must reach the live authenticated handle before aborting"
    );
    {
        // Open redb directly, before Vault opening could run any repair maintenance.
        let database =
            crate::core::storage::kv::KvDatabase::open_redb(path.join("metadata.redb")).unwrap();
        let read = database.begin_read().unwrap();
        let table = read
            .open_table(crate::core::storage::cas::REF_COUNTS_TABLE)
            .unwrap();
        let row = table.get(hash.as_slice()).unwrap().unwrap();
        let count = <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(row.value())
        .unwrap()
        .reference_count;
        assert_eq!(
            count, 1,
            "A process crash must leave no persisted runtime pin"
        );
    }
    let v = Vault::open(&path, "runtime-crash-password").unwrap();
    assert_eq!(
        v.read_file("body").unwrap(),
        b"process crash keeps only durable occurrences"
    );
}

#[test]
fn accepted_segment_hashes_and_author_targets_survive_body_collection() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "source-index");
    v.write_file("body", b"permanent signed source identity")
        .unwrap();
    let head = v.head("body").unwrap();
    let (name, bytes) = v.export_segments_since(&[]).unwrap().pop().unwrap();
    let crate::core::index::ObjectName::Segment {
        device, seq, hash, ..
    } = name
    else {
        panic!("Expected segment name")
    };
    let reference = SegmentRef { device, seq, hash };
    let key = crate::core::storage::metadata_store::segment_key(&reference.device, reference.seq);
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let hashes = read
            .open_table(crate::core::storage::kv::TableDef::new("segment_hashes"))
            .unwrap();
        assert_eq!(
            hashes.get(key.as_slice()).unwrap().unwrap().value(),
            reference.hash
        );
        let mut contribution = key.to_vec();
        contribution.extend_from_slice(&0u32.to_be_bytes());
        contribution.push(1);
        contribution.extend_from_slice(&head.file.0);
        contribution.extend_from_slice(&head.version.0);
        let index = read
            .open_table(crate::core::storage::kv::TableDef::new("author_index"))
            .unwrap();
        assert_eq!(
            index.get(contribution.as_slice()).unwrap().unwrap().value(),
            b""
        );
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        let mut changed = tx
            .segment_meta(&reference.device, reference.seq)
            .unwrap()
            .unwrap();
        changed.hash[0] ^= 1;
        assert!(tx.put_plain(Table::SegmentMeta, &key, &changed).is_err());
        tx.commit().unwrap();
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        // Direct fault fixture: the hash must remain after payload/metadata collection.
        tx.remove_raw(Table::Segments, &key).unwrap();
        tx.remove_raw(Table::SegmentMeta, &key).unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(v.import_segment(&bytes).unwrap(), ImportOutcome::Duplicate);
    assert_eq!(
        v.read_file("body").unwrap(),
        b"permanent signed source identity"
    );
}

#[test]
fn authority_partition_and_contribution_rows_roll_back_together() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "authority-partition");
    let event = {
        let inner = v.inner.lock().unwrap();
        let source = inner.authority_events().unwrap().remove(0);
        crate::core::index::apply::IndexEvent {
            record: source.record,
            record_body: source.record_body,
            device: source.device,
            seq: source.seq,
            time_ms: source.time_ms,
            ordinal: source.ordinal,
        }
    };
    let mut proposed = event.clone();
    proposed.seq += 100;
    let before = {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let table = read
            .open_table(crate::core::storage::kv::TableDef::new("authority_inputs"))
            .unwrap();
        table
            .get(event.key().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec()
    };
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        tx.put_index_event(&proposed).unwrap();
        tx.put_index_event(&event).unwrap();
    }
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let table = read
            .open_table(crate::core::storage::kv::TableDef::new("authority_inputs"))
            .unwrap();
        assert!(table.get(proposed.key().as_slice()).unwrap().is_none());
        assert_eq!(
            table.get(event.key().as_slice()).unwrap().unwrap().value(),
            before
        );
        assert!(
            inner
                .db
                .read()
                .unwrap()
                .get_raw(Table::IndexEvents, &event.key())
                .unwrap()
                .is_none()
        );
    }
    assert!(!v.members().unwrap().is_empty());
}

#[test]
fn unchanged_authority_refresh_preserves_persistent_projection_bytes() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "unchanged-authority");
    let mut inner = v.inner.lock().unwrap();
    let digest = |inner: &VaultInner| {
        let tx = inner.db.read().unwrap();
        let mut hash = blake3::Hasher::new();
        for table in [Table::EpochKeys, Table::Members] {
            hash.update(table.name().as_bytes());
            for (key, value) in tx.range_raw(table, &[], None, usize::MAX).unwrap() {
                hash.update(&key);
                hash.update(&(value.len() as u64).to_le_bytes());
                hash.update(&value);
            }
        }
        *hash.finalize().as_bytes()
    };
    let before = digest(&inner);
    inner.refresh_authority(false).unwrap();
    inner.refresh_authority(false).unwrap();
    assert_eq!(
        digest(&inner),
        before,
        "Unchanged authority must not reseal or rewrite its projection"
    );
}

#[test]
fn dependency_checks_use_permanent_hashes_after_metadata_collection() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "permanent-dependency");
    v.write_file("body", b"retained dependency identity")
        .unwrap();
    let (name, _) = v.export_segments_since(&[]).unwrap().pop().unwrap();
    let crate::core::index::ObjectName::Segment {
        device, seq, hash, ..
    } = name
    else {
        panic!("Expected segment")
    };
    let dep = SegmentRef { device, seq, hash };
    let inner = v.inner.lock().unwrap();
    let synthetic_seed = Zeroizing::new([77; 32]);
    let signer = DeviceKey::from_seed(&synthetic_seed).unwrap();
    let mut candidate = crate::core::index::Segment {
        causality: crate::core::index::SegmentCausality {
            base: crate::core::index::SourceBase::Anchor(inner.trust_anchor.genesis_hash),
            ..Default::default()
        },
        format: crate::core::wire::LOCAL_MAX_FORMAT,
        vault_id: inner.vault_id,
        device: signer.device_id(),
        seq: 1,
        prev: None,
        epoch: inner.current_epoch,
        time_ms: 1,
        batch: None,
        records: vec![IndexRecord::RetentionPolicy(
            crate::core::index::RetentionPolicy::default(),
        )],
        record_commits: Vec::new(),
        record_bodies: vec![],
    };
    crate::core::storage::source_clocks::prepare_from(
        &inner.db.read().unwrap(),
        &mut candidate,
        &[dep],
    )
    .unwrap();
    candidate.prepare_record_bodies().unwrap();
    {
        let tx = inner.db.write().unwrap();
        tx.remove_raw(
            Table::SegmentMeta,
            &crate::core::storage::metadata_store::segment_key(&dep.device, dep.seq),
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let encode = |candidate: &crate::core::index::Segment| {
        let wire = crate::core::index::segment::encode(
            candidate,
            &inner.index_keys[&inner.current_epoch],
            &signer,
        )
        .unwrap();
        crate::core::index::segment::verify_signature(&wire).unwrap();
        crate::core::index::segment::segment_hash(&wire)
    };
    assert_eq!(
        crate::core::index::apply::precheck(
            &inner.db.read().unwrap(),
            &candidate,
            &encode(&candidate),
            &inner.vault_id,
            &inner.membership
        )
        .unwrap(),
        None
    );
    assert!(
        !inner.membership.is_member(&candidate.device),
        "Dependency identity alone grants no membership"
    );
    candidate.causality.listed[0].hash[0] ^= 1;
    assert!(matches!(
        crate::core::index::apply::precheck(
            &inner.db.read().unwrap(),
            &candidate,
            &encode(&candidate),
            &inner.vault_id,
            &inner.membership
        )
        .unwrap(),
        Some(ImportOutcome::Rejected(_))
    ));
}

#[cfg(feature = "sync")]
pub(in crate::core::vault) fn admit_retirement_with_directory(vault: &Vault, root: &TempDir) {
    admit_retirement_with_directory_from(vault, root, 2 * crate::core::index::retirement::DAY_MS);
}

/// Admit, through directory synchronization, the anchor that confirms the
/// pending proposals at `start_ms` and then, 30 days of default grace later,
/// the successor that selects them. The clock ends two days after that.
#[cfg(feature = "sync")]
pub(in crate::core::vault) fn admit_retirement_with_directory_from(
    vault: &Vault,
    root: &TempDir,
    start_ms: u64,
) {
    struct AnchorClock(u64);
    impl Clock for AnchorClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let day = crate::core::index::retirement::DAY_MS;
    vault.set_clock(Arc::new(AnchorClock(start_ms))).unwrap();
    let path = root.path().join("finality-store");
    std::fs::create_dir_all(&path).unwrap();
    let store = crate::sync::DirectoryObjectStore::open(&path, Default::default()).unwrap();
    crate::sync::engine::configure_test_store(&vault, &store, false).expect("configure store");
    let engine = crate::sync::VaultSyncEngine::new(vault, &store);
    let before = vault
        .finality_head()
        .unwrap()
        .map(|head| head.hash().unwrap());
    let mut confirming = None;
    let mut last = None;
    for _ in 0..128 {
        last = Some(format!("{:?}", engine.synchronize().map(drop)));
        let Some(head) = vault.finality_head().unwrap() else {
            continue;
        };
        let hash = head.hash().unwrap();
        if Some(hash) == before || Some(hash) == confirming {
            continue;
        }
        if confirming.is_none() {
            // The confirming anchor starts grace and selects nothing.
            confirming = Some(hash);
            vault
                .set_clock(Arc::new(AnchorClock(start_ms + 30 * day)))
                .unwrap();
            continue;
        }
        vault.flush_pending_records().unwrap();
        vault.maintain_retirements().unwrap();
        vault
            .set_clock(Arc::new(AnchorClock(start_ms + 32 * day)))
            .unwrap();
        return;
    }
    panic!(
        "retirement anchors not admitted through directory synchronization: head {:?}, confirming {}, last round {last:?}",
        vault.finality_head().unwrap().map(|head| head.height),
        confirming.is_some()
    );
}

fn retirement_due_fixture(root: &TempDir, name: &str, count: usize) -> Vault {
    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            crate::core::index::retirement::DAY_MS
        }
    }
    let v =
        Vault::create_with_clock(root.path().join(name), "password", Arc::new(FixedClock)).unwrap();
    for index in 0..count {
        let path = format!("history/{index}");
        v.write_file(&path, &[index as u8; 32]).unwrap();
        let old = v.head(&path).unwrap().version;
        v.write_file(&path, &[(index + 1) as u8; 32]).unwrap();
        let own = v.device_id().unwrap();
        let last = v
            .flush_pending_records()
            .and_then(|_| v.local_frontier())
            .unwrap()
            .into_iter()
            .find(|p| p.device == own)
            .unwrap();
        v.mark_published(last.seq).unwrap();
        v.purge_version(&old).unwrap().unwrap();
    }
    v
}

#[test]
fn retirement_due_index_is_transactional_and_rebuilt_from_originals() {
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "due-index", 2);
    let proposal = v.retirements().unwrap().remove(0);
    assert_eq!(proposal.effect_epoch_ms, u64::MAX);
    // The legacy work queue has a local wakeup key independent of the certified deadline.
    let original: crate::core::index::retirement::Retirement = v
        .inner
        .lock()
        .unwrap()
        .db
        .read()
        .unwrap()
        .get_sealed(Table::Retirements, &proposal.id.0)
        .unwrap()
        .unwrap();
    let mut key = original.effect_ms().to_be_bytes().to_vec();
    key.extend_from_slice(&proposal.id.0);
    let definition = crate::core::storage::kv::TableDef::new("retirement_due");
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let table = read.open_table(definition).unwrap();
        assert!(
            table
                .get(key.as_slice())
                .unwrap()
                .unwrap()
                .value()
                .is_empty()
        );
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(Table::Retirements.definition())
            .unwrap()
            .remove(proposal.id.0.as_slice())
            .unwrap();
        tx.open_table(definition)
            .unwrap()
            .remove(key.as_slice())
            .unwrap();
        // Both the original projection and its schedule must roll back.
    }
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let table = read.open_table(definition).unwrap();
        assert!(table.get(key.as_slice()).unwrap().is_some());
        assert!(
            inner
                .db
                .read()
                .unwrap()
                .get_raw(Table::Retirements, &proposal.id.0)
                .unwrap()
                .is_some()
        );
    }
    {
        let mut inner = v.inner.lock().unwrap();
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(definition)
            .unwrap()
            .remove(key.as_slice())
            .unwrap();
        tx.commit().unwrap();
        inner.refresh_authority(true).unwrap();
        let read = inner.db.db.begin_read().unwrap();
        let table = read.open_table(definition).unwrap();
        assert!(table.get(key.as_slice()).unwrap().is_some());
    }
    assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
}

#[cfg(feature = "work-metrics")]
#[test]
fn retirement_due_query_ignores_future_proposals_and_unrelated_files() {
    use crate::core::work_metrics::WorkMeasurement;
    // Work counters are process-wide; the ordinary parallel library run must
    // execute this measurement in a child with exactly this one selected test.
    if std::env::var_os("CIPHERFS_RETIREMENT_DUE_MEASUREMENT_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::vault::tests::retirement_due_query_ignores_future_proposals_and_unrelated_files",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_RETIREMENT_DUE_MEASUREMENT_CHILD", "1")
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let root = TempDir::new().unwrap();
    let mut observations = Vec::new();
    for count in [8, 64] {
        let v = retirement_due_fixture(&root, &format!("future-{count}"), count);
        let work = {
            let inner = v.inner.lock().unwrap();
            let measurement = WorkMeasurement::begin_thread().unwrap();
            let effective = crate::core::index::retirement::effective(
                &inner.db.read().unwrap(),
                inner.device_id,
                inner.clock.now_ms(),
            )
            .unwrap();
            assert!(effective.is_empty());
            measurement.finish()
        };
        assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
        let path = root.path().join(format!("future-{count}"));
        v.close().unwrap();
        let reopened = Vault::open(&path, "password").unwrap();
        assert_eq!(reopened.read_file("history/0").unwrap(), [1; 32]);
        reopened.close().unwrap();
        observations.push(serde_json::json!({"future_proposal_count":count,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"retirement_due_query_work_observed",
        "measurement_scope":"effective retirement query before 8/64 real signed proposal deadlines; authenticated reads and reopen excluded",
        "observations":observations
    },"trace":{}})
    );
    assert_eq!(
        logical_work(&observations[0]["work"]),
        logical_work(&observations[1]["work"]),
        "Future proposals and unrelated current/history inputs must not be scanned"
    );
    assert_eq!(observations[0]["work"]["metadata_scan_row_read_count"], 0);
    assert_eq!(
        observations[0]["work"]["metadata_write_transaction_count"],
        0
    );
}

#[cfg(feature = "work-metrics")]
#[test]
fn retirement_target_query_ignores_unrelated_files() {
    use crate::core::work_metrics::WorkMeasurement;
    if std::env::var_os("CIPHERFS_RETIREMENT_TARGET_MEASUREMENT_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::vault::tests::retirement_target_query_ignores_unrelated_files",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_RETIREMENT_TARGET_MEASUREMENT_CHILD", "1")
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    struct MatureClock;
    impl Clock for MatureClock {
        fn now_ms(&self) -> u64 {
            32 * crate::core::index::retirement::DAY_MS
        }
    }
    let root = TempDir::new().unwrap();
    let mut observations = Vec::new();
    for count in [8, 64] {
        let name = format!("target-{count}");
        let v = retirement_due_fixture(&root, &name, 1);
        let target = v.retirements().unwrap()[0].targets[0];
        for index in 0..count {
            // Bytes no fixture file holds: equal plaintext would share a unit
            // with the target and make it related.
            v.write_file(&format!("unrelated/{index}"), &[200, index as u8, 7, 7])
                .unwrap();
        }
        let own = v.device_id().unwrap();
        let last = v
            .flush_pending_records()
            .and_then(|_| v.local_frontier())
            .unwrap()
            .into_iter()
            .find(|p| p.device == own)
            .unwrap();
        v.mark_published(last.seq).unwrap();
        v.set_clock(Arc::new(MatureClock)).unwrap();
        let work = {
            let inner = v.inner.lock().unwrap();
            let tx = inner.db.write().unwrap();
            // Compare identical row widths; incidental neighbours can add up
            // to three members to one physical reverse-location read.
            crate::core::storage::entry_store::unpack_location_groups_for_work_test(&tx).unwrap();
            tx.commit().unwrap();
            let measurement = WorkMeasurement::begin_thread().unwrap();
            let effective = crate::core::index::retirement::effective(
                &inner.db.read().unwrap(),
                inner.device_id,
                inner.clock.now_ms(),
            )
            .unwrap();
            assert_eq!(effective.keys().copied().collect::<Vec<_>>(), [target]);
            measurement.finish()
        };
        assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
        v.close().unwrap();
        let reopened = Vault::open(root.path().join(&name), "password").unwrap();
        assert_eq!(reopened.read_file("history/0").unwrap(), [1; 32]);
        reopened.close().unwrap();
        observations.push(serde_json::json!({"unrelated_file_count":count,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"retirement_target_query_work_observed",
        "measurement_scope":"one elapsed unprotected target with 8/64 unrelated files; content authentication and reopen excluded",
        "observations":observations
    },"trace":{}})
    );
    assert_eq!(
        logical_work(&observations[0]["work"]),
        logical_work(&observations[1]["work"]),
        "A single elapsed target must not scan unrelated files or unpublished records"
    );
    assert_eq!(observations[0]["work"]["metadata_scan_row_read_count"], 2);
    assert_eq!(
        observations[0]["work"]["metadata_write_transaction_count"],
        0
    );
}

#[test]
fn retirement_target_parent_edges_are_transactional_and_omission_is_detected() {
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "parent-index", 1);
    let parent = v.retirements().unwrap()[0].targets[0];
    let child = v.head("history/0").unwrap().version;
    let key = [parent.0.as_slice(), child.0.as_slice()].concat();
    let definition = crate::core::storage::kv::TableDef::new("version_children");
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        assert!(
            read.open_table(definition)
                .unwrap()
                .get(key.as_slice())
                .unwrap()
                .is_some()
        );
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(definition)
            .unwrap()
            .remove(key.as_slice())
            .unwrap();
        // Aborting cannot release the parent relationship.
    }
    {
        let inner = v.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        assert!(
            read.open_table(definition)
                .unwrap()
                .get(key.as_slice())
                .unwrap()
                .is_some()
        );
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(definition)
            .unwrap()
            .remove(key.as_slice())
            .unwrap();
        tx.commit().unwrap();
        let tx = inner.db.read().unwrap();
        assert!(
            crate::core::index::retirement::effective(&tx, inner.device_id, u64::MAX,).is_err(),
            "A missing child edge must fail before releasing an unpublished parent"
        );
    }
}

#[test]
fn retirement_target_keeps_unpublished_versions_and_direct_parents_until_acknowledged() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "unpublished-targets");
    let mut ids = Vec::new();
    for index in 0..3 {
        v.write_file("body", &[index; 32]).unwrap();
        ids.push(v.head("body").unwrap().version);
    }
    {
        let mut inner = v.inner.lock().unwrap();
        let time = inner.clock.now_ms();
        let record = crate::core::index::retirement::retirement_record(
            inner.device_id,
            time,
            &ids,
            crate::core::index::RetireReason::Explicit,
        )
        .unwrap();
        // A signed proposal may name protected targets; grace rechecks reject them.
        inner.commit_with_time(vec![record], Some(time)).unwrap();
        let tx = inner.db.read().unwrap();
        let effective =
            crate::core::index::retirement::effective(&tx, inner.device_id, u64::MAX).unwrap();
        assert!(effective.is_empty());
    }
    let own = v.device_id().unwrap();
    let last = v
        .flush_pending_records()
        .and_then(|_| v.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap();
    v.mark_published(last.seq).unwrap();
    let inner = v.inner.lock().unwrap();
    let tx = inner.db.read().unwrap();
    let effective =
        crate::core::index::retirement::effective(&tx, inner.device_id, u64::MAX).unwrap();
    assert!(effective.contains_key(&ids[0]));
    assert!(effective.contains_key(&ids[1]));
    assert!(
        !effective.contains_key(&ids[2]),
        "The current head remains protected after acknowledgement"
    );
}

#[test]
fn unpublished_carrier_alias_keeps_its_direct_parent_protected() {
    let root = TempDir::new().unwrap();
    let a = vault(&root, "alias-a");
    let pending = crate::core::vault::PendingDevice::new("alias-peer").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("alias-b"),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    a.write_file("body", b"first").unwrap();
    let first = a.head("body").unwrap().version;
    let own = a.device_id().unwrap();
    let first_seq = a
        .flush_pending_records()
        .and_then(|_| a.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    a.mark_published(first_seq).unwrap();
    a.write_file("body", b"middle").unwrap();
    let middle = a.head("body").unwrap().version;
    a.write_file("body", b"current").unwrap();
    exchange(&a, &b);
    {
        let mut inner = b.inner.lock().unwrap();
        let record = inner
            .db
            .read()
            .unwrap()
            .version(&middle)
            .unwrap()
            .unwrap()
            .record;
        // Retain exactly the same version body in another valid signed carrier.
        inner.commit(vec![IndexRecord::Version(record)]).unwrap();
    }
    exchange(&a, &b);
    let current = a.read_file("body").unwrap();
    assert_eq!(current, b"current");
    let mut inner = a.inner.lock().unwrap();
    let time = inner.clock.now_ms();
    let record = crate::core::index::retirement::retirement_record(
        inner.device_id,
        time,
        &[first],
        crate::core::index::RetireReason::Explicit,
    )
    .unwrap();
    inner.commit_with_time(vec![record], Some(time)).unwrap();
    let tx = inner.db.read().unwrap();
    assert!(
        crate::core::index::retirement::protected(&tx, inner.device_id)
            .unwrap()
            .contains(&first),
        "The original unpublished carrier still names this direct parent"
    );
    let effective =
        crate::core::index::retirement::effective(&tx, inner.device_id, u64::MAX).unwrap();
    assert!(
        !effective.contains_key(&first),
        "A duplicate foreign carrier must not hide the own unpublished child's parent protection"
    );
}

fn unpublished_alias_fixture(
    root: &TempDir,
    prefix: &str,
) -> (Vault, Vault, VersionId, VersionId, u64) {
    let a = vault(root, &format!("{prefix}-a"));
    let pending = crate::core::vault::PendingDevice::new("alias-peer").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join(format!("{prefix}-b")),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    a.write_file("body", b"first").unwrap();
    let first = a.head("body").unwrap().version;
    let own = a.device_id().unwrap();
    let first_seq = a
        .flush_pending_records()
        .and_then(|_| a.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    a.mark_published(first_seq).unwrap();
    a.write_file("body", b"middle").unwrap();
    let middle = a.head("body").unwrap().version;
    let middle_seq = a
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    a.write_file("body", b"current").unwrap();
    {
        let mut inner = a.inner.lock().unwrap();
        let record = inner
            .db
            .read()
            .unwrap()
            .version(&middle)
            .unwrap()
            .unwrap()
            .record;
        inner.commit(vec![IndexRecord::Version(record)]).unwrap();
    }
    let duplicate_seq = a
        .flush_pending_records()
        .and_then(|_| a.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    exchange(&a, &b);
    for _ in 0..3 {
        let mut inner = b.inner.lock().unwrap();
        let record = inner
            .db
            .read()
            .unwrap()
            .version(&middle)
            .unwrap()
            .unwrap()
            .record;
        inner.commit(vec![IndexRecord::Version(record)]).unwrap();
    }
    exchange(&a, &b);
    // Acknowledging the selected own carrier cannot acknowledge its later alias.
    a.mark_published(middle_seq).unwrap();
    {
        let mut inner = a.inner.lock().unwrap();
        let time = inner.clock.now_ms();
        let record = crate::core::index::retirement::retirement_record(
            inner.device_id,
            time,
            &[first],
            crate::core::index::RetireReason::Explicit,
        )
        .unwrap();
        inner.commit_with_time(vec![record], Some(time)).unwrap();
    }
    // Authenticate/cache the peer body before closing its only remote source.
    assert_eq!(b.read_file("body").unwrap(), b"current");
    (a, b, first, middle, duplicate_seq)
}

#[test]
fn unpublished_carrier_alias_survives_replay_reopen_and_exact_acknowledgement() {
    let root = TempDir::new().unwrap();
    let (a, b, first, middle, duplicate_seq) = unpublished_alias_fixture(&root, "replay-alias");
    let own = a.device_id().unwrap();
    {
        let mut inner = a.inner.lock().unwrap();
        inner.refresh_authority(true).unwrap();
        let tx = inner.db.read().unwrap();
        assert!(
            tx.seg_versions(&own, duplicate_seq)
                .unwrap()
                .contains(&middle),
            "Replay must retain the original own unpublished carrier even when another source occupies the version projection"
        );
        assert!(
            !crate::core::index::retirement::effective(&tx, own, u64::MAX)
                .unwrap()
                .contains_key(&first)
        );
    }
    assert_eq!(a.read_file("body").unwrap(), b"current");
    a.close().unwrap();
    let a = Vault::open(root.path().join("replay-alias-a"), "password").unwrap();
    {
        let inner = a.inner.lock().unwrap();
        assert!(
            !crate::core::index::retirement::effective(&inner.db.read().unwrap(), own, u64::MAX)
                .unwrap()
                .contains_key(&first)
        );
    }
    let last = a
        .flush_pending_records()
        .and_then(|_| a.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    a.mark_published(last).unwrap();
    {
        let inner = a.inner.lock().unwrap();
        assert!(
            crate::core::index::retirement::effective(&inner.db.read().unwrap(), own, u64::MAX)
                .unwrap()
                .contains_key(&first),
            "Foreign unacknowledged carriers cannot confer own publication protection"
        );
        let read = inner.db.db.begin_read().unwrap();
        for name in ["unpublished_versions", "unpublished_protection"] {
            assert_eq!(
                read.open_table(crate::core::storage::kv::TableDef::new(name))
                    .unwrap()
                    .len()
                    .unwrap(),
                0
            );
        }
    }
    assert_eq!(a.read_file("body").unwrap(), b"current");
    assert_eq!(b.read_file("body").unwrap(), b"current");
}

#[test]
fn unpublished_carrier_alias_source_and_reverse_rows_roll_back_and_detect_omission() {
    let root = TempDir::new().unwrap();
    let (a, _b, first, middle, seq) = unpublished_alias_fixture(&root, "source-alias");
    let sources = crate::core::storage::kv::TableDef::new("unpublished_versions");
    let reverse = crate::core::storage::kv::TableDef::new("unpublished_protection");
    let source = [seq.to_be_bytes().as_slice(), 0u32.to_be_bytes().as_slice()].concat();
    let protection = [middle.0.as_slice(), source.as_slice()].concat();
    {
        let inner = a.inner.lock().unwrap();
        let read = inner.db.db.begin_read().unwrap();
        assert!(
            read.open_table(sources)
                .unwrap()
                .get(source.as_slice())
                .unwrap()
                .is_some()
        );
        assert!(
            read.open_table(reverse)
                .unwrap()
                .get(protection.as_slice())
                .unwrap()
                .is_some()
        );
    }
    {
        let inner = a.inner.lock().unwrap();
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(sources)
            .unwrap()
            .remove(source.as_slice())
            .unwrap();
        tx.open_table(reverse)
            .unwrap()
            .remove(protection.as_slice())
            .unwrap();
    }
    {
        let inner = a.inner.lock().unwrap();
        assert!(
            !crate::core::index::retirement::effective(
                &inner.db.read().unwrap(),
                inner.device_id,
                u64::MAX
            )
            .unwrap()
            .contains_key(&first)
        );
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(sources)
            .unwrap()
            .remove(source.as_slice())
            .unwrap();
        tx.commit().unwrap();
        assert!(
            crate::core::index::retirement::effective(
                &inner.db.read().unwrap(),
                inner.device_id,
                u64::MAX
            )
            .is_err(),
            "A reverse protection cannot survive loss of its original own source"
        );
    }
}

#[test]
fn full_device_preserves_unfinalized_retired_body_in_the_metadata_transaction() {
    struct ElapsedClock;
    impl Clock for ElapsedClock {
        fn now_ms(&self) -> u64 {
            32 * crate::core::index::retirement::DAY_MS
        }
    }
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "shared-held-retirement", 1);
    let old = v.retirements().unwrap().remove(0).targets[0];
    let current_hash = units(&v, "history/0")[0].id;
    let old_hash = {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        tx.version(&old)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .units[0]
            .id
    };
    assert_eq!(durable_reference_row(&v, &old_hash), 1);
    v.set_clock(Arc::new(ElapsedClock)).unwrap();
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        inner.stage_retired_versions(&tx).unwrap();
        assert!(
            tx.get_raw(Table::RetiredVersions, &old.0)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(durable_reference_row(&v, &old_hash), 1);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        inner.stage_retired_versions(&tx).unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        durable_reference_row(&v, &old_hash),
        1,
        "An unfinalized retirement must retain the Full device body"
    );
    assert_eq!(durable_reference_row(&v, &current_hash), 1);
    assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
}

#[test]
fn shared_occurrences_retirement_preserves_reused_units_and_reacquires_once() {
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let root = TempDir::new().unwrap();
    let day = crate::core::index::retirement::DAY_MS;
    let v = Vault::create_with_clock(
        root.path().join("shared-held-reuse"),
        "password",
        Arc::new(FixedClock(day)),
    )
    .unwrap();
    v.write_file("body", b"shared historical and current unit")
        .unwrap();
    let old = v.head("body").unwrap().version;
    let hash = units(&v, "body")[0].id;
    v.set_mtime("body", 17).unwrap();
    assert_eq!(durable_reference_row(&v, &hash), 2);
    let own = v.device_id().unwrap();
    let seq = v
        .flush_pending_records()
        .and_then(|_| v.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
    v.purge_version(&old).unwrap().unwrap();
    #[cfg(feature = "sync")]
    {
        admit_retirement_with_directory(&v, &root);
        v.maintain_retirements().unwrap();
    }
    // The core-only test has no store to authenticate an anchor. A Full
    // vault still holds both occurrences until that cut is admitted.
    let expected = if cfg!(feature = "sync") { 1 } else { 2 };
    for time in [34 * day, 34 * day, day, day, 34 * day] {
        v.set_clock(Arc::new(FixedClock(time))).unwrap();
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        inner.stage_retired_versions(&tx).unwrap();
        tx.commit().unwrap();
        drop(inner);
        assert_eq!(durable_reference_row(&v, &hash), expected);
        assert_eq!(
            v.read_file("body").unwrap(),
            b"shared historical and current unit"
        );
    }
}

#[test]
fn shared_occurrences_staged_retirement_fences_fetch_before_collection() {
    #[cfg(not(feature = "sync"))]
    struct ElapsedClock;
    #[cfg(not(feature = "sync"))]
    impl Clock for ElapsedClock {
        fn now_ms(&self) -> u64 {
            32 * crate::core::index::retirement::DAY_MS
        }
    }
    struct OldBody([u8; 32], Vec<u8>);
    impl crate::core::storage::CiphertextSource for OldBody {
        fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok((hash == self.0).then(|| self.1.clone()))
        }
    }
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "shared-held-fetch-fence", 1);
    #[cfg(not(feature = "sync"))]
    v.set_role(crate::core::Role::Partial).unwrap();
    let old = v.retirements().unwrap().remove(0).targets[0];
    let inner = v.inner.lock().unwrap();
    let hash = inner
        .db
        .read()
        .unwrap()
        .version(&old)
        .unwrap()
        .unwrap()
        .record
        .content()
        .unwrap()
        .units[0]
        .id;
    let bytes = inner.cas.get_cached_chunk(&hash).unwrap().unwrap();
    inner
        .cas
        .set_content_source(Some(Arc::new(OldBody(hash, bytes))))
        .unwrap();
    drop(inner);
    #[cfg(feature = "sync")]
    admit_retirement_with_directory(&v, &root);
    #[cfg(not(feature = "sync"))]
    v.set_clock(Arc::new(ElapsedClock)).unwrap();
    let inner = v.inner.lock().unwrap();
    let tx = inner.db.write().unwrap();
    inner.stage_retired_versions(&tx).unwrap();
    tx.commit().unwrap();
    inner.cas.discard_unreferenced_chunks(&[hash]).unwrap();
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_none());
    assert!(
        inner.cas.get_chunk(&hash).unwrap().is_none(),
        "Committed retirement must fence refetch before maintenance or collection"
    );
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_none());
}

#[test]
fn shared_occurrences_fence_survives_cas_reopen_and_runtime_pin_release() {
    #[cfg(not(feature = "sync"))]
    struct ElapsedClock;
    #[cfg(not(feature = "sync"))]
    impl Clock for ElapsedClock {
        fn now_ms(&self) -> u64 {
            32 * crate::core::index::retirement::DAY_MS
        }
    }
    struct OldBody([u8; 32], Vec<u8>);
    impl crate::core::storage::CiphertextSource for OldBody {
        fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok((hash == self.0).then(|| self.1.clone()))
        }
    }
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "shared-held-fetch-fence-reopen", 1);
    #[cfg(not(feature = "sync"))]
    v.set_role(crate::core::Role::Partial).unwrap();
    let old = v.retirements().unwrap().remove(0).targets[0];
    let inner = v.inner.lock().unwrap();
    let hash = inner
        .db
        .read()
        .unwrap()
        .version(&old)
        .unwrap()
        .unwrap()
        .record
        .content()
        .unwrap()
        .units[0]
        .id;
    let bytes = inner.cas.get_cached_chunk(&hash).unwrap().unwrap();
    inner
        .cas
        .set_content_source(Some(Arc::new(OldBody(hash, bytes.clone()))))
        .unwrap();
    drop(inner);
    #[cfg(feature = "sync")]
    admit_retirement_with_directory(&v, &root);
    #[cfg(not(feature = "sync"))]
    v.set_clock(Arc::new(ElapsedClock)).unwrap();
    let inner = v.inner.lock().unwrap();
    let tx = inner.db.write().unwrap();
    inner.stage_retired_versions(&tx).unwrap();
    tx.commit().unwrap();
    inner.cas.discard_unreferenced_chunks(&[hash]).unwrap();
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_none());
    assert!(
        inner.cas.get_chunk(&hash).unwrap().is_none(),
        "Committed retirement must fence refetch before maintenance or collection"
    );
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_none());
    // Open only CAS against the same committed database, without Vault's
    // authority/retirement maintenance or any volatile retirement set.
    let fresh = crate::core::storage::ContentAddressedStorage::open_shared(
        root.path().join("shared-held-fetch-fence-reopen/storage"),
        &inner.db,
    )
    .unwrap();
    fresh
        .set_content_source(Some(Arc::new(OldBody(hash, bytes.clone()))))
        .unwrap();
    assert!(fresh.get_chunk(&hash).unwrap().is_none());
    inner.cas.pin_runtime_chunks(&[hash]).unwrap();
    assert_eq!(inner.cas.get_chunk(&hash).unwrap(), Some(bytes));
    inner.cas.unpin_runtime_chunks(&[hash]).unwrap();
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_none());
    assert!(inner.cas.get_chunk(&hash).unwrap().is_none());
    assert!(fresh.get_chunk(&hash).unwrap().is_none());
}

// Exact work comparisons include every operation counter. Wall time varies
// even when two observations perform identical logical work.
#[cfg(feature = "work-metrics")]
fn logical_work(work: &serde_json::Value) -> serde_json::Value {
    let mut fields = work.as_object().unwrap().clone();
    fields.remove("redb_commit_duration_ns");
    fields.remove("full_log_mirror_duration_ns");
    fields.remove("metadata_value_read_bytes");
    serde_json::Value::Object(fields)
}

#[cfg(feature = "work-metrics")]
#[test]
fn retirement_work_future_history_does_not_add_a_business_commit_or_scan_unrelated_files() {
    use crate::core::work_metrics::WorkMeasurement;
    if std::env::var_os("CIPHERFS_RETIREMENT_WRITE_MEASUREMENT_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "core::vault::tests::retirement_work_future_history_does_not_add_a_business_commit_or_scan_unrelated_files", "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_RETIREMENT_WRITE_MEASUREMENT_CHILD", "1")
            .output().unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let root = TempDir::new().unwrap();
    let mut observations = Vec::new();
    // Both fixtures use the same protobuf widths in the predecessor segment
    // length, policy queue position, and reference generation read during
    // the write: at 160 files the predecessor segment stays above 16 KiB, as
    // at 4,096. Keep 4,096 files to exercise unrelated-file scaling.
    for count in [160, 4096] {
        let v = retirement_due_fixture(&root, &format!("retirement-write-{count}"), 1);
        for index in 0..count {
            // Bytes no fixture file holds: equal plaintext would share a unit
            // with the target and make it related.
            v.write_file(&format!("unrelated/{index}"), &[200, index as u8, 7, 7])
                .unwrap();
        }
        v.flush_pending_records().unwrap();
        {
            let inner = v.lock_inner().unwrap();
            let tx = inner.db.write().unwrap();
            crate::core::storage::entry_store::unpack_location_groups_for_work_test(&tx).unwrap();
            tx.commit().unwrap();
        }
        let measurement = WorkMeasurement::begin_thread().unwrap();
        v.write_file(
            "after",
            b"one transaction despite future retirement history",
        )
        .unwrap();
        let work = measurement.finish();
        assert_eq!(
            v.read_file("after").unwrap(),
            b"one transaction despite future retirement history"
        );
        assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
        v.close().unwrap();
        observations.push(serde_json::json!({"unrelated_file_count":count,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"retirement_write_work_observed",
        "measurement_scope":"one authenticated write with a future signed retirement and 160/4,096 unrelated files; setup, reads and close excluded",
        "observations":observations
    },"trace":{}})
    );
    for observation in &observations {
        assert_eq!(
            observation["work"]["metadata_commit_count"], 1,
            "Retirement history must not add another metadata commit to ordinary publication"
        );
        assert_eq!(observation["work"]["cas_commit_count"], 0);
        assert_eq!(
            observation["work"]["pack_fsync_count"], 1,
            "The staging pack is the only flushed copy"
        );
    }
    assert_eq!(
        logical_work(&observations[0]["work"]),
        logical_work(&observations[1]["work"]),
        "An unrelated write must not rebuild the retained retirement/reference view"
    );
}

#[test]
fn retirement_work_consumes_effect_and_local_drop_phases_across_reopen() {
    use crate::core::storage::kv::TableDef as TableDefinition;
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    fn work_count(v: &Vault) -> u64 {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .db
            .begin_read()
            .unwrap()
            .open_table(TableDefinition::new("retirement_work"))
            .unwrap()
            .len()
            .unwrap()
    }
    let root = TempDir::new().unwrap();
    let day = crate::core::index::retirement::DAY_MS;
    let v = retirement_due_fixture(&root, "retirement-work-phases", 1);
    let old = v.retirements().unwrap().remove(0).targets[0];
    let hash = {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .units[0]
            .id
    };
    assert_eq!(
        work_count(&v),
        2,
        "A signed proposal must schedule actual effect and drop work"
    );
    v.set_clock(Arc::new(FixedClock(31 * day))).unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(
        work_count(&v),
        1,
        "Completed effect work must be consumed while drop remains queued"
    );
    assert_eq!(durable_reference_row(&v, &hash), 1);
    v.close().unwrap();
    let v = Vault::open_with_clock(
        root.path().join("retirement-work-phases"),
        "password",
        Arc::new(FixedClock(31 * day)),
    )
    .unwrap();
    assert_eq!(work_count(&v), 1);
    v.set_clock(Arc::new(FixedClock(32 * day))).unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(
        work_count(&v),
        0,
        "Completed local drop work must not be replayed on every maintenance"
    );
    assert_eq!(durable_reference_row(&v, &hash), 1);
    #[cfg(feature = "sync")]
    {
        admit_retirement_with_directory(&v, &root);
        v.maintain_retirements().unwrap();
        assert_eq!(durable_reference_row(&v, &hash), 0);
    }
    assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
    v.close().unwrap();
    let v = Vault::open_with_clock(
        root.path().join("retirement-work-phases"),
        "password",
        Arc::new(FixedClock(32 * day)),
    )
    .unwrap();
    assert_eq!(work_count(&v), 0);
    assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
}

#[test]
fn retirement_work_page_cursor_rolls_back_and_resumes_exactly() {
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let root = TempDir::new().unwrap();
    let day = crate::core::index::retirement::DAY_MS;
    let v = Vault::create_with_clock(
        root.path().join("retirement-work-page"),
        "password",
        Arc::new(FixedClock(day)),
    )
    .unwrap();
    // This test moves the due-work cursor by hand. Every background publish
    // commits and so processes due work too, which would move it as well.
    v.lock_inner().unwrap().publisher_signal.stop();
    v.write_file("seed", b"retirement cursor shared ciphertext")
        .unwrap();
    let hash = units(&v, "seed")[0].id;
    let body = {
        let inner = v.inner.lock().unwrap();
        live_file(&inner.db.read().unwrap(), "seed")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone()
    };
    let count = crate::core::storage::retirement_work::MAINTENANCE_BATCH_MAX_COUNT + 1;
    let mut records = Vec::new();
    let mut targets = Vec::new();
    for index in 0..count {
        let mut old_body = body.clone();
        old_body.mtime_ns = 1;
        let old = authored_path_version(
            &v,
            format!("history/{index}"),
            VersionBody::Content(old_body),
        )
        .unwrap();
        targets.push(old.id);
        let mut next_body = body.clone();
        next_body.mtime_ns = 2;
        let next = VersionRecord::new_with_identity(
            old.file,
            vec![old.id],
            format!("history/{index}"),
            VersionBody::Content(next_body),
            old.identity.clone(),
        )
        .unwrap();
        records.extend([IndexRecord::Version(old), IndexRecord::Version(next)]);
    }
    v.inner.lock().unwrap().commit(records).unwrap();
    let own = v.device_id().unwrap();
    let seq = v
        .flush_pending_records()
        .and_then(|_| v.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
    let record = crate::core::index::retirement::retirement_record(
        own,
        day,
        &targets,
        crate::core::index::RetireReason::Explicit,
    )
    .unwrap();
    v.inner.lock().unwrap().commit(vec![record]).unwrap();
    // Flush while nothing is due, so the reopened vault has nothing pending
    // to resume before its publisher is stopped too.
    v.flush_pending_records().unwrap();
    let initial = (2 * count + 1) as u32;
    assert_eq!(durable_reference_row(&v, &hash), initial);
    v.set_clock(Arc::new(FixedClock(32 * day))).unwrap();
    for commit in [false, true] {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        crate::core::storage::retirement_work::process_due(&tx, own, 32 * day).unwrap();
        assert_eq!(
            tx.row_count(Table::RetiredVersions).unwrap(),
            (count - 1) as u64
        );
        let jobs = tx.range_raw(Table::RetireWork, &[], None, 3).unwrap();
        assert_eq!(jobs.len(), 2);
        let (key, value) = jobs.iter().find(|(key, _)| key[40] == 0).unwrap();
        assert_eq!(
            tx.open_sealed::<u64>(Table::RetireWork, key, value)
                .unwrap(),
            (count - 1) as u64
        );
        if commit {
            tx.commit().unwrap();
        } else {
            drop(tx);
        }
        drop(inner);
        assert_eq!(durable_reference_row(&v, &hash), initial);
    }
    v.close().unwrap();
    let v = Vault::open_with_clock(
        root.path().join("retirement-work-page"),
        "password",
        Arc::new(FixedClock(32 * day)),
    )
    .unwrap();
    v.lock_inner().unwrap().publisher_signal.stop();
    // Opening preserves committed work; maintenance is now an explicit action.
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        assert_eq!(
            tx.row_count(Table::RetiredVersions).unwrap(),
            (count - 1) as u64
        );
        assert_eq!(tx.row_count(Table::RetireWork).unwrap(), 2);
    }
    v.rebuild_content_references().unwrap();
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        assert_eq!(tx.row_count(Table::RetiredVersions).unwrap(), count as u64);
        let jobs = tx.range_raw(Table::RetireWork, &[], None, 3).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].0[40], 1);
        assert_eq!(
            tx.open_sealed::<u64>(Table::RetireWork, &jobs[0].0, &jobs[0].1)
                .unwrap(),
            (count - 2) as u64
        );
    }
    v.rebuild_content_references().unwrap();
    assert_eq!(
        v.inner
            .lock()
            .unwrap()
            .db
            .read()
            .unwrap()
            .row_count(Table::RetireWork)
            .unwrap(),
        0
    );
    assert_eq!(durable_reference_row(&v, &hash), initial);
    #[cfg(feature = "sync")]
    {
        // The vault already works at day 32; anchors from the default day 2
        // would put its own segments in its future, and none is proposed.
        admit_retirement_with_directory_from(&v, &root, 32 * day);
        for _ in 0..64 {
            v.maintain_retirements().unwrap();
            if durable_reference_row(&v, &hash) == (count + 1) as u32 {
                break;
            }
        }
        assert_eq!(durable_reference_row(&v, &hash), (count + 1) as u32);
    }
    assert_eq!(
        v.read_file("history/512").unwrap(),
        b"retirement cursor shared ciphertext"
    );
}

#[test]
fn retirement_work_timely_cancel_consumes_tasks_and_keeps_original_edges() {
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "retirement-work-cancel", 1);
    let proposal = v.retirements().unwrap().remove(0);
    v.cancel_retirement(&proposal.id).unwrap();
    let inner = v.inner.lock().unwrap();
    let tx = inner.db.read().unwrap();
    assert_eq!(tx.row_count(Table::RetireWork).unwrap(), 0);
    assert_eq!(tx.row_count(Table::RetireTargets).unwrap(), 1);
    let version = tx.version(&proposal.targets[0]).unwrap().unwrap();
    assert!(version.record.content().is_some());
    assert!(tx.retired(&proposal.targets[0]).unwrap().is_none());
}

// A retirement becomes effective only when an anchor selects it, so this
// needs synchronized anchors.
#[cfg(feature = "sync")]
#[test]
fn retirement_work_completed_phase_is_not_made_pending_by_a_backward_clock() {
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "retirement-work-clock", 1);
    let day = crate::core::index::retirement::DAY_MS;
    // Without a confirming anchor, local time alone leaves it pending.
    v.set_clock(Arc::new(FixedClock(32 * day))).unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(v.retirements().unwrap()[0].state, RetirementState::Pending);
    admit_retirement_with_directory_from(&v, &root, 32 * day);
    v.rebuild_content_references().unwrap();
    assert_eq!(
        v.retirements().unwrap()[0].state,
        RetirementState::Effective
    );
    v.set_clock(Arc::new(FixedClock(day))).unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(
        v.retirements().unwrap()[0].state,
        RetirementState::Effective,
        "A completed durable phase must not become pending after clock rollback"
    );
    assert!(
        v.cancel_retirement(&v.retirements().unwrap()[0].id)
            .is_err()
    );
    assert_eq!(v.file_history("history/0").unwrap().len(), 1);
    v.close().unwrap();
    let v = Vault::open_with_clock(
        root.path().join("retirement-work-clock"),
        "password",
        Arc::new(FixedClock(day)),
    )
    .unwrap();
    assert_eq!(
        v.retirements().unwrap()[0].state,
        RetirementState::Effective
    );
    assert_eq!(v.file_history("history/0").unwrap().len(), 1);
    assert_eq!(v.read_file("history/0").unwrap(), [1; 32]);
}

#[test]
fn retirement_work_corrupt_edges_and_cursors_fail_before_releasing_targets() {
    let root = TempDir::new().unwrap();
    let v = retirement_due_fixture(&root, "retirement-work-faults", 1);
    let proposal = v.retirements().unwrap().remove(0);
    let target = proposal.targets[0];
    let hash = {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .read()
            .unwrap()
            .version(&target)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .units[0]
            .id
    };
    let mut edge = target.0.to_vec();
    edge.extend_from_slice(&proposal.id.0);
    let saved = {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        let saved = tx.get_raw(Table::RetireTargets, &edge).unwrap().unwrap();
        tx.remove_raw(Table::RetireTargets, &edge).unwrap();
        assert!(
            crate::core::storage::retirement_work::refresh_target(
                &tx,
                inner.device_id,
                target,
                proposal.local_drop_epoch_ms
            )
            .is_err()
        );
        assert!(tx.retired(&target).unwrap().is_none());
        tx.commit().unwrap();
        saved
    };
    assert_eq!(durable_reference_row(&v, &hash), 1);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        tx.put_raw(Table::RetireTargets, &edge, &saved).unwrap();
        let jobs = tx.range_raw(Table::RetireWork, &[], None, 3).unwrap();
        let key = jobs.iter().find(|(key, _)| key[40] == 0).unwrap().0.clone();
        tx.put_sealed(Table::RetireWork, &key, &2u64).unwrap();
        assert!(
            crate::core::storage::retirement_work::process_due(
                &tx,
                inner.device_id,
                proposal.local_drop_epoch_ms
            )
            .is_err()
        );
        assert!(tx.retired(&target).unwrap().is_none());
        tx.commit().unwrap();
    }
    assert_eq!(durable_reference_row(&v, &hash), 1);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        let jobs = tx.range_raw(Table::RetireWork, &[], None, 3).unwrap();
        let key = jobs.iter().find(|(key, _)| key[40] == 0).unwrap().0.clone();
        tx.put_sealed(Table::RetireWork, &key, &0u64).unwrap();
        let mut forged = key.clone();
        forged[..8].copy_from_slice(&0u64.to_be_bytes());
        tx.put_sealed(Table::RetireWork, &forged, &0u64).unwrap();
        assert!(
            crate::core::storage::retirement_work::process_due(
                &tx,
                inner.device_id,
                proposal.local_drop_epoch_ms
            )
            .is_err()
        );
        tx.remove_raw(Table::RetireWork, &forged).unwrap();
        crate::core::storage::retirement_work::process_due(
            &tx,
            inner.device_id,
            proposal.local_drop_epoch_ms,
        )
        .unwrap();
        assert!(tx.retired(&target).unwrap().is_some());
        tx.commit().unwrap();
    }
    assert_eq!(durable_reference_row(&v, &hash), 1);
    #[cfg(feature = "sync")]
    {
        admit_retirement_with_directory(&v, &root);
        v.maintain_retirements().unwrap();
        assert_eq!(durable_reference_row(&v, &hash), 0);
    }
}

#[test]
fn retirement_work_late_original_counts_all_proposals_and_cancels_only_one() {
    use crate::core::index::{RetireReason, retirement as r};
    let root = TempDir::new().unwrap();
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let day = r::DAY_MS;
    let v = Vault::create_with_clock(
        root.path().join("retirement-work-late"),
        "password",
        Arc::new(FixedClock(day)),
    )
    .unwrap();
    v.write_file("seed", b"late retirement input ciphertext")
        .unwrap();
    let hash = units(&v, "seed")[0].id;
    let body = {
        let inner = v.inner.lock().unwrap();
        live_file(&inner.db.read().unwrap(), "seed")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone()
    };
    let mut old_body = body.clone();
    old_body.mtime_ns = 1;
    let old = authored_path_version(&v, "late".into(), VersionBody::Content(old_body)).unwrap();
    let own = v.device_id().unwrap();
    let first = r::retirement_record(own, day, &[old.id], RetireReason::Explicit).unwrap();
    let second = r::retirement_record(own, day, &[old.id], RetireReason::Policy).unwrap();
    v.inner.lock().unwrap().commit(vec![first, second]).unwrap();
    let first_id = v
        .retirements()
        .unwrap()
        .into_iter()
        .find(|p| p.reason == RetireReason::Explicit)
        .unwrap()
        .id;
    let mut next_body = body;
    next_body.mtime_ns = 2;
    let next = VersionRecord::new_with_identity(
        old.file,
        vec![old.id],
        "late".into(),
        VersionBody::Content(next_body),
        old.identity.clone(),
    )
    .unwrap();
    v.inner
        .lock()
        .unwrap()
        .commit(vec![
            IndexRecord::Version(old.clone()),
            IndexRecord::Version(next),
        ])
        .unwrap();
    let seq = v
        .flush_pending_records()
        .and_then(|_| v.local_frontier())
        .unwrap()
        .into_iter()
        .find(|p| p.device == own)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
    v.cancel_retirement(&first_id).unwrap();
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let row = crate::core::storage::entry_store::location(&tx, &old.id)
            .unwrap()
            .unwrap();
        assert_eq!(row.retirement_source_count, 2);
        assert_eq!(tx.row_count(Table::RetireTargets).unwrap(), 2);
        assert_eq!(tx.row_count(Table::RetireWork).unwrap(), 2);
    }
    v.set_clock(Arc::new(FixedClock(32 * day))).unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(durable_reference_row(&v, &hash), 3);
    #[cfg(feature = "sync")]
    {
        // Start the anchors at day 32, not the default day 2: work done
        // above at day 32 may already sit in a segment, and a device whose
        // own segment lies in its future proposes no anchor.
        admit_retirement_with_directory_from(&v, &root, 32 * day);
        v.maintain_retirements().unwrap();
        assert_eq!(durable_reference_row(&v, &hash), 2);
    }
    assert_eq!(
        v.read_file("late").unwrap(),
        b"late retirement input ciphertext"
    );
    assert_eq!(
        v.inner
            .lock()
            .unwrap()
            .db
            .read()
            .unwrap()
            .row_count(Table::RetireWork)
            .unwrap(),
        0
    );
}

#[cfg(feature = "work-metrics")]
#[test]
fn local_shadow_publication_and_release_use_one_business_transaction() {
    use crate::core::work_metrics::WorkMeasurement;
    if std::env::var_os("CIPHERFS_LOCAL_SHADOW_MEASUREMENT_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::vault::tests::local_shadow_publication_and_release_use_one_business_transaction",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_LOCAL_SHADOW_MEASUREMENT_CHILD", "1")
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let mut observations = Vec::new();
    for operation in [
        "forced_packed",
        "forced_loose",
        "signed_reuse",
        "import_packed",
    ] {
        let root = TempDir::new().unwrap();
        let (v, source) = if operation == "import_packed" {
            let source = vault(&root, "source");
            (reference_import_peer(&root, &source), Some(source))
        } else {
            (vault(&root, "target"), None)
        };
        v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
        let old_bytes = vec![
            9;
            if operation == "forced_loose" {
                100_000
            } else {
                32
            }
        ];
        v.write_file(".DS_Store", &old_bytes).unwrap();
        let entry = {
            let inner = v.inner.lock().unwrap();
            local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
                .unwrap()
                .unwrap()
        };
        let old_hash = entry.body.as_ref().unwrap().units[0].id;
        let record = (operation == "signed_reuse").then(|| {
            authored_path_version(
                &v,
                ".DS_Store".into(),
                VersionBody::Content(entry.body.clone().unwrap()),
            )
            .unwrap()
        });
        let segments = source.as_ref().map(|source| {
            source
                .write_file_with(
                    ".DS_Store",
                    b"new shared shadow content",
                    ContentType::Detect,
                    Publish::Force,
                )
                .unwrap();
            source.export_segments_since(&frontier(&v)).unwrap()
        });
        let measurement = WorkMeasurement::begin_thread().unwrap();
        if let Some(record) = record {
            v.inner
                .lock()
                .unwrap()
                .commit(vec![IndexRecord::Version(record)])
                .unwrap();
        } else if let Some(segments) = segments {
            for (_, bytes) in segments {
                assert_eq!(v.import_segment(&bytes).unwrap(), ImportOutcome::Imported);
            }
        } else {
            v.write_file_with(
                ".DS_Store",
                b"new shared shadow content",
                ContentType::Detect,
                Publish::Force,
            )
            .unwrap();
        }
        let work = measurement.finish();
        assert!(!v.get_file_info(".DS_Store").unwrap().local_only);
        assert_eq!(
            v.read_file(".DS_Store").unwrap(),
            if operation == "signed_reuse" {
                old_bytes.as_slice()
            } else {
                b"new shared shadow content"
            }
        );
        {
            let inner = v.inner.lock().unwrap();
            let tx = inner.db.read().unwrap();
            assert!(local_entries::by_id(&tx, &entry.id).unwrap().is_none());
            assert!(local_entries::by_path(&tx, ".DS_Store").unwrap().is_none());
        }
        assert_eq!(
            durable_reference_row(&v, &old_hash),
            u32::from(operation == "signed_reuse")
        );
        if operation != "signed_reuse" {
            assert!(
                !v.lock_inner()
                    .unwrap()
                    .cas
                    .has_cached_chunk(&old_hash)
                    .unwrap()
            );
        }
        v.close().unwrap();
        observations.push(serde_json::json!({"operation":operation,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"local_shadow_publication_work_observed",
        "measurement_scope":"shared publication plus local occurrence/protection/address release; setup, body fetch/authentication and close excluded",
        "observations":observations
    },"trace":{}})
    );
    for observation in &observations {
        assert_eq!(
            observation["work"]["metadata_commit_count"], 1,
            "Shared publication and local shadow release must share their business commit"
        );
        assert_eq!(observation["work"]["metadata_write_transaction_count"], 1);
        assert_eq!(
            observation["work"]["cas_commit_count"], 0,
            "Shadow cache addresses must be released in the business writer"
        );
        assert_eq!(observation["work"]["cas_write_transaction_count"], 0);
    }
}

#[test]
fn local_shadow_publication_fault_rolls_back_shared_and_local_ownership() {
    let root = TempDir::new().unwrap();
    let v = vault(&root, "shadow-fault");
    v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    v.write_file(".DS_Store", b"original private body").unwrap();
    let before = frontier(&v);
    let (entry, reverse) = {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        let entry = local_entries::by_path(&tx, ".DS_Store").unwrap().unwrap();
        let row = tx
            .range_raw(Table::LocalUnitRefs, &entry.id.0, None, 1)
            .unwrap()
            .remove(0);
        tx.remove_raw(Table::LocalUnitRefs, &row.0).unwrap();
        tx.commit().unwrap();
        (entry, row)
    };
    let result = v.write_file_with(
        ".DS_Store",
        b"replacement that must not commit",
        ContentType::Detect,
        Publish::Force,
    );
    assert_eq!(
        frontier(&v),
        before,
        "A failed local shadow release must not leave a committed shared source"
    );
    assert!(result.is_err());
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        assert!(live_file(&tx, ".DS_Store").unwrap().is_none());
        assert_eq!(
            local_entries::by_id(&tx, &entry.id).unwrap(),
            Some(entry.clone())
        );
        tx.put_raw(Table::LocalUnitRefs, &reverse.0, &reverse.1)
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        durable_reference_row(&v, &entry.body.as_ref().unwrap().units[0].id),
        1
    );
    assert!(v.get_file_info(".DS_Store").unwrap().local_only);
    assert_eq!(v.read_file(".DS_Store").unwrap(), b"original private body");
}

#[test]
fn local_shadow_authority_in_earlier_batch_part_is_reconciled_on_completion() {
    let root = TempDir::new().unwrap();
    let source = vault(&root, "batch-shadow-source");
    source
        .write_file("seed", b"shared batch shadow body")
        .unwrap();
    let peer = reference_import_peer(&root, &source);
    peer.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    peer.write_file(".DS_Store", b"private before batch")
        .unwrap();
    let mut policy = source.vault_policy().unwrap();
    policy.local_only_patterns = vec!["authority-batch-pattern".into()];
    let mut records = vec![IndexRecord::VaultPolicy(policy.clone())];
    for index in 0..511 {
        records.push(IndexRecord::Version(
            authored_path_version(
                &source,
                format!("batch-padding/{index}"),
                VersionBody::Directory(Default::default()),
            )
            .unwrap(),
        ));
    }
    let body = {
        let inner = source.inner.lock().unwrap();
        live_file(&inner.db.read().unwrap(), "seed")
            .unwrap()
            .unwrap()
            .body()
            .unwrap()
            .clone()
    };
    // Format-1 refuses mixing authority and ordinary records in one commit/batch.
    let mut mixed = vec![IndexRecord::VaultPolicy(policy.clone())];
    mixed.push(IndexRecord::Version(
        authored_path_version(
            &source,
            ".DS_Store".into(),
            VersionBody::Content(body.clone()),
        )
        .unwrap(),
    ));
    assert!(matches!(
        source.inner.lock().unwrap().commit(mixed),
        Err(Error::InvalidConfig(msg)) if msg.contains("mix ordinary, authority, and proof")
    ));
    // A multi-segment authority-only batch holds back earlier parts until completion.
    let records = vec![
        IndexRecord::VaultPolicy(policy.clone()),
        IndexRecord::VaultPolicy(policy.clone()),
    ];
    {
        let mut inner = source.inner.lock().unwrap();
        let time = inner.clock.now_ms();
        inner.write_options.publisher.segment_target_bytes = 1;
        inner.commit_with_time(records, Some(time)).unwrap();
    }
    let segments = source.export_segments_since(&frontier(&peer)).unwrap();
    assert_eq!(segments.len(), 2);
    assert_eq!(
        peer.import_segment(&segments[0].1).unwrap(),
        ImportOutcome::Imported
    );
    assert!(peer.get_file_info(".DS_Store").unwrap().local_only);
    assert_ne!(
        peer.vault_policy().unwrap().local_only_patterns,
        policy.local_only_patterns
    );
    assert_eq!(
        peer.import_segment(&segments[1].1).unwrap(),
        ImportOutcome::Imported
    );
    assert_eq!(
        peer.vault_policy().unwrap().local_only_patterns,
        policy.local_only_patterns,
        "Completing a batch must reconcile authority carried by its earlier parts"
    );
    // Publishing the ordinary file afterwards promotes the shadowed local-only entry.
    let promoted =
        authored_path_version(&source, ".DS_Store".into(), VersionBody::Content(body)).unwrap();
    source
        .inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(promoted)])
        .unwrap();
    for (_, bytes) in source.export_segments_since(&frontier(&peer)).unwrap() {
        assert_eq!(
            peer.import_segment(&bytes).unwrap(),
            ImportOutcome::Imported
        );
    }
    assert!(!peer.get_file_info(".DS_Store").unwrap().local_only);
    assert_eq!(
        peer.read_file(".DS_Store").unwrap(),
        b"shared batch shadow body"
    );
}

#[test]
fn local_shadow_discard_records_recoverable_loose_cleanup_in_business_transaction() {
    use crate::core::storage::kv::TableDef as TableDefinition;
    fn journal_count(v: &Vault) -> u64 {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .db
            .begin_read()
            .unwrap()
            .open_table(TableDefinition::new("cache_discard"))
            .unwrap()
            .len()
            .unwrap()
    }
    let root = TempDir::new().unwrap();
    let v = vault(&root, "shadow-discard-journal");
    v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    v.write_file(".DS_Store", &vec![8; 100_000]).unwrap();
    let entry = {
        let inner = v.inner.lock().unwrap();
        local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
            .unwrap()
            .unwrap()
    };
    let hash = entry.body.as_ref().unwrap().units[0].id;
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::remove(&tx, &entry).unwrap();
        assert_eq!(
            inner
                .cas
                .stage_discard_unreferenced_chunks(&tx, &[hash])
                .unwrap(),
            [hash]
        );
    }
    assert_eq!(journal_count(&v), 0);
    assert_eq!(durable_reference_row(&v, &hash), 1);
    assert!(v.lock_inner().unwrap().staging_space.bytes().unwrap() > 0);
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        local_entries::remove(&tx, &entry).unwrap();
        inner
            .cas
            .stage_discard_unreferenced_chunks(&tx, &[hash])
            .unwrap();
        tx.commit().unwrap();
    }
    // Simulate loss of volatile postcommit cleanup without running Vault open maintenance.
    assert_eq!(
        journal_count(&v),
        1,
        "Staged cleanup needs a durable task before its owner is released"
    );
    assert_eq!(durable_reference_row(&v, &hash), 0);
    assert!(v.lock_inner().unwrap().staging_space.bytes().unwrap() > 0);
}

#[cfg(feature = "work-metrics")]
#[test]
fn local_shadow_cleanup_resumes_known_hashes_without_scanning_unrelated_files() {
    use crate::core::work_metrics::WorkMeasurement;
    if std::env::var_os("CIPHERFS_CACHE_DISCARD_MEASUREMENT_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::vault::tests::local_shadow_cleanup_resumes_known_hashes_without_scanning_unrelated_files",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_CACHE_DISCARD_MEASUREMENT_CHILD", "1")
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let mut observations = Vec::new();
    for unrelated_file_count in [8u32, 64] {
        let root = TempDir::new().unwrap();
        let v = vault(&root, "cache-resume");
        for index in 0..unrelated_file_count {
            v.write_file(&format!("unrelated/{index}"), &index.to_le_bytes())
                .unwrap();
        }
        v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
        v.write_file(".DS_Store", &vec![9; 100_000]).unwrap();
        let (hash, fresh) = {
            let inner = v.inner.lock().unwrap();
            let entry = local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
                .unwrap()
                .unwrap();
            let hash = entry.body.as_ref().unwrap().units[0].id;
            let bytes = inner.cas.get_cached_chunk(&hash).unwrap().unwrap();
            let tx = inner.db.write().unwrap();
            local_entries::remove(&tx, &entry).unwrap();
            inner
                .cas
                .stage_discard_unreferenced_chunks(&tx, &[hash])
                .unwrap();
            tx.commit().unwrap();
            // Only reopen CAS. Neither Vault maintenance nor its global collector runs.
            let fresh = crate::core::storage::ContentAddressedStorage::unlocated_fixture(
                root.path().join("discard-fixture"),
                &inner.db,
            )
            .unwrap();
            // The unit is named by its plaintext; only the vault's keys check it.
            fresh
                .set_unit_verifier(Arc::new(
                    inner
                        .subtree_unit_keys(crate::core::index::SubtreeId::ROOT)
                        .unwrap()
                        .for_local(true),
                ))
                .unwrap();
            fresh.write_unlocated_for_test(&hash, &bytes).unwrap();
            (hash, fresh)
        };
        assert!(fresh.get_cached_chunk(&hash).unwrap().is_some());
        let measurement = WorkMeasurement::begin_thread().unwrap();
        let report = fresh.resume_cache_discards().unwrap();
        let work = measurement.finish();
        assert_eq!(report.completed_count, 1);
        assert!(report.reclaimed_bytes > 0);
        assert!(fresh.get_cached_chunk(&hash).unwrap().is_none());
        assert_eq!(fresh.resume_cache_discards().unwrap().completed_count, 0);
        for index in 0..unrelated_file_count {
            assert_eq!(
                v.read_file(&format!("unrelated/{index}")).unwrap(),
                index.to_le_bytes()
            );
        }
        assert_eq!(work.metadata_write_transaction_count, 0);
        assert_eq!(work.cas_write_transaction_count, 1);
        assert_eq!(work.cas_commit_count, 1);
        assert_eq!(work.cas_scan_row_read_count, 1);
        assert_eq!(work.directory_entry_scan_count, 0);
        observations
            .push(serde_json::json!({"unrelated_file_count":unrelated_file_count,"work":work}));
    }
    assert_eq!(
        logical_work(&observations[0]["work"]),
        logical_work(&observations[1]["work"])
    );
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"local_shadow_cleanup_work_observed",
        "measurement_scope":"one committed loose discard task on fresh CAS; setup, open, validation reads and close excluded",
        "observations":observations
    },"trace":{}})
    );
}

#[test]
fn local_shadow_publication_preserves_captured_private_snapshots() {
    for size in [32, 100_000] {
        let root = TempDir::new().unwrap();
        let v = vault(&root, "shadow-snapshot");
        v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
        let original = vec![5; size];
        v.write_file(".DS_Store", &original).unwrap();
        let (snapshot, hash) = {
            let mut inner = v.inner.lock().unwrap();
            let body = local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
                .unwrap()
                .unwrap()
                .body
                .unwrap();
            (
                handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap(),
                body.units[0].id,
            )
        };
        v.write_file_with(
            ".DS_Store",
            b"public replacement",
            ContentType::Detect,
            Publish::Force,
        )
        .unwrap();
        assert_eq!(durable_reference_row(&v, &hash), 0);
        assert_eq!(reference_count(&v, &hash), 1);
        assert_eq!(v.read_file(".DS_Store").unwrap(), b"public replacement");
        let mut bytes = Vec::new();
        snapshot
            .read_range_to_writer(0, snapshot.size_bytes(), &mut bytes)
            .unwrap();
        assert_eq!(bytes, original);
        drop(snapshot);
        assert_eq!(reference_count(&v, &hash), 0);
        assert!(!v.lock_inner().unwrap().cas.has_cached_chunk(&hash).unwrap());
        assert_eq!(v.read_file(".DS_Store").unwrap(), b"public replacement");
    }
}

#[test]
fn local_shadow_cleanup_defers_pins_and_rejects_malformed_tasks_before_deleting() {
    use crate::core::storage::kv::TableDef as TableDefinition;
    let root = TempDir::new().unwrap();
    let v = vault(&root, "shadow-cleanup-fault");
    v.set_local_only_patterns(&[".DS_Store".into()]).unwrap();
    v.write_file(".DS_Store", &vec![7; 100_000]).unwrap();
    let inner = v.inner.lock().unwrap();
    let entry = local_entries::by_path(&inner.db.read().unwrap(), ".DS_Store")
        .unwrap()
        .unwrap();
    let hash = entry.body.as_ref().unwrap().units[0].id;
    let tx = inner.db.write().unwrap();
    local_entries::remove(&tx, &entry).unwrap();
    inner
        .cas
        .stage_discard_unreferenced_chunks(&tx, &[hash])
        .unwrap();
    tx.commit().unwrap();
    let definition = TableDefinition::new("cache_discard");
    let bad_hash = [255; 32];
    assert_ne!(hash, bad_hash);
    {
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(definition)
            .unwrap()
            .insert(bad_hash.as_slice(), &[1][..])
            .unwrap();
        tx.commit().unwrap();
    }
    // Even a later corrupt row must be validated before an earlier file is removed.
    assert_eq!(inner.cas.get_ref_count(&hash).unwrap(), 0);
    assert!(inner.cas.resume_cache_discards().is_err());
    assert!(inner.staging_space.bytes().unwrap() > 0);
    assert_eq!(
        inner
            .db
            .db
            .begin_read()
            .unwrap()
            .open_table(definition)
            .unwrap()
            .len()
            .unwrap(),
        2
    );
    {
        let tx = inner.db.db.begin_write().unwrap();
        tx.open_table(definition)
            .unwrap()
            .remove(bad_hash.as_slice())
            .unwrap();
        tx.commit().unwrap();
    }
    inner.cas.pin_runtime_chunks(&[hash]).unwrap();
    assert_eq!(
        inner.cas.resume_cache_discards().unwrap().completed_count,
        0
    );
    assert!(inner.cas.get_chunk(&hash).unwrap().is_some());
    // Restoring a real local owner cancels its queued cleanup and fetch fence.
    let tx = inner.db.write().unwrap();
    local_entries::put(&tx, &entry).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        inner.cas.resume_cache_discards().unwrap().completed_count,
        0
    );
    inner.cas.unpin_runtime_chunks(&[hash]).unwrap();
    assert!(inner.cas.get_cached_chunk(&hash).unwrap().is_some());
    drop(inner);
    assert_eq!(v.read_file(".DS_Store").unwrap(), vec![7; 100_000]);
}

#[test]
fn retirement_source_budget_signed_batch_keeps_complete_body_until_source_evaluation_finishes() {
    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            crate::core::index::retirement::DAY_MS
        }
    }
    let root = TempDir::new().unwrap();
    let v = Vault::create_with_clock(
        root.path().join("signed-source-budget"),
        "password",
        Arc::new(FixedClock),
    )
    .unwrap();
    v.write_file("history", b"original historical source-budget body")
        .unwrap();
    let old = v.head("history").unwrap().version;
    let hash = units(&v, "history")[0].id;
    v.write_file("history", b"current source-budget body")
        .unwrap();
    let own = v.device_id().unwrap();
    v.mark_published(
        frontier(&v)
            .into_iter()
            .find(|(id, _)| *id == own)
            .unwrap()
            .1,
    )
    .unwrap();
    let snapshot = {
        let mut inner = v.inner.lock().unwrap();
        let body = inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .clone();
        handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap()
    };
    let mut records = Vec::new();
    for index in 0..1025u64 {
        let other = VersionId(*blake3::hash(&index.to_be_bytes()).as_bytes());
        assert_ne!(other, old);
        let mut targets = vec![old, other];
        targets.sort();
        records.push(
            crate::core::index::retirement::retirement_record(
                own,
                crate::core::index::retirement::DAY_MS,
                &targets,
                crate::core::index::RetireReason::Explicit,
            )
            .unwrap(),
        );
    }
    v.inner.lock().unwrap().commit(records).unwrap();
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        crate::core::storage::retirement_work::process_due(
            &tx,
            own,
            32 * crate::core::index::retirement::DAY_MS,
        )
        .unwrap();
        assert!(tx.retired(&old).unwrap().is_none());
        let progress = tx
            .get_sealed::<crate::core::wire::metadata_generated::LocalRetirementEvaluation>(
                Table::RetireEvaluation,
                &old.0,
            )
            .unwrap()
            .unwrap();
        assert!((1023..=1024).contains(&progress.processed_source_count));
        tx.commit().unwrap();
    }
    assert_eq!(durable_reference_row(&v, &hash), 1);
    let mut historical = Vec::new();
    v.read_version_to_writer(&old, &mut historical).unwrap();
    assert_eq!(historical, b"original historical source-budget body");
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        crate::core::storage::retirement_work::process_due(
            &tx,
            own,
            32 * crate::core::index::retirement::DAY_MS,
        )
        .unwrap();
        assert!(tx.retired(&old).unwrap().is_some());
        tx.commit().unwrap();
    }
    assert_eq!(durable_reference_row(&v, &hash), 1);
    #[cfg(feature = "sync")]
    {
        admit_retirement_with_directory(&v, &root);
        for _ in 0..64 {
            v.maintain_retirements().unwrap();
            if durable_reference_row(&v, &hash) == 0 {
                break;
            }
        }
        assert_eq!(durable_reference_row(&v, &hash), 0);
    }
    assert!(v.read_version_to_writer(&old, std::io::sink()).is_err());
    let mut bytes = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"original historical source-budget body");
    assert_eq!(
        v.read_file("history").unwrap(),
        b"current source-budget body"
    );
}

#[test]
fn retirement_protection_budget_signed_aliases_and_acknowledgement_preserve_snapshot_ownership() {
    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            crate::core::index::retirement::DAY_MS
        }
    }
    let root = TempDir::new().unwrap();
    let day = crate::core::index::retirement::DAY_MS;
    let v = Vault::create_with_clock(
        root.path().join("signed-protection-budget"),
        "password",
        Arc::new(FixedClock),
    )
    .unwrap();
    v.write_file("history", b"protected historical body")
        .unwrap();
    let old = v.head("history").unwrap().version;
    let hash = units(&v, "history")[0].id;
    let record = {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
    };
    v.write_file("history", b"current body").unwrap();
    v.inner
        .lock()
        .unwrap()
        .commit(vec![IndexRecord::Version(record); 1024])
        .unwrap();
    let own = v.device_id().unwrap();
    v.inner
        .lock()
        .unwrap()
        .commit(vec![
            crate::core::index::retirement::retirement_record(
                own,
                day,
                &[old],
                crate::core::index::RetireReason::Explicit,
            )
            .unwrap(),
        ])
        .unwrap();
    let snapshot = {
        let mut inner = v.inner.lock().unwrap();
        let body = inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .clone();
        handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap()
    };
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        crate::core::storage::retirement_work::process_due(&tx, own, 32 * day).unwrap();
        let value = tx
            .get_sealed::<crate::core::wire::metadata_generated::LocalRetirementEvaluation>(
                Table::RetireEvaluation,
                &old.0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            value
                .protection
                .unwrap()
                .unpublished_scan
                .unwrap()
                .processed_source_count,
            1024
        );
        assert!(tx.retired(&old).unwrap().is_none());
        tx.commit().unwrap();
    }
    assert_eq!(durable_reference_row(&v, &hash), 1);
    let last = frontier(&v)
        .into_iter()
        .find(|(id, _)| *id == own)
        .unwrap()
        .1;
    v.mark_published(last).unwrap();
    assert_eq!(durable_reference_row(&v, &hash), 1);
    #[cfg(feature = "sync")]
    {
        admit_retirement_with_directory(&v, &root);
        v.maintain_retirements().unwrap();
        assert_eq!(durable_reference_row(&v, &hash), 0);
    }
    let mut bytes = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"protected historical body");
    assert!(v.read_version_to_writer(&old, std::io::sink()).is_err());
    assert_eq!(v.read_file("history").unwrap(), b"current body");
}

#[cfg(feature = "sync")]
#[test]
fn retirement_occurrence_budget_signed_ciphertext_suffix_repair_and_snapshot_survive_collection() {
    #[cfg(feature = "work-metrics")]
    if std::env::var_os("CIPHERFS_RETIREMENT_OCCURRENCE_SIGNED_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "core::vault::tests::retirement_occurrence_budget_signed_ciphertext_suffix_repair_and_snapshot_survive_collection", "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_RETIREMENT_OCCURRENCE_SIGNED_CHILD", "1").output().unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            crate::core::index::retirement::DAY_MS
        }
    }
    let root = TempDir::new().unwrap();
    let day = crate::core::index::retirement::DAY_MS;
    let v = Vault::create_with_clock(
        root.path().join("signed-occurrences"),
        "password",
        Arc::new(FixedClock),
    )
    .unwrap();
    v.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 64,
        },
        ..VaultWriteOptions::default()
    })
    .unwrap();
    // Every 64-byte unit starts with its own index, so no two are equal:
    // equal plaintext would be one unit.
    let original: Vec<u8> = (0..2049 * 64)
        .map(|n: usize| {
            if n % 64 < 4 {
                ((n / 64) as u32).to_le_bytes()[n % 64]
            } else {
                (n % 251) as u8
            }
        })
        .collect();
    v.write_file("history", &original).unwrap();
    let old = v.head("history").unwrap().version;
    let old_units = units(&v, "history");
    assert_eq!(old_units.len(), 2049);
    let snapshot = {
        let mut inner = v.inner.lock().unwrap();
        let body = inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
            .content()
            .unwrap()
            .clone();
        handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap()
    };
    v.write_file("history", b"current authenticated body")
        .unwrap();
    let own = v.device_id().unwrap();
    v.mark_published(
        frontier(&v)
            .into_iter()
            .find(|(id, _)| *id == own)
            .unwrap()
            .1,
    )
    .unwrap();
    v.inner
        .lock()
        .unwrap()
        .commit(vec![
            crate::core::index::retirement::retirement_record(
                own,
                day,
                &[old],
                crate::core::index::RetireReason::Explicit,
            )
            .unwrap(),
        ])
        .unwrap();
    for _ in 0..2 {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.write().unwrap();
        crate::core::storage::retirement_work::process_due(&tx, own, 32 * day).unwrap();
        assert!(tx.retired(&old).unwrap().is_none());
        tx.commit().unwrap();
    }
    let mut bytes = Vec::new();
    v.read_version_to_writer(&old, &mut bytes).unwrap();
    assert_eq!(bytes, original);
    #[cfg(feature = "sync")]
    admit_retirement_with_directory(&v, &root);
    // The public maintenance path advances release, verifies the remaining
    // suffix owner during full count repair, and runs the physical collector.
    for _ in 0..8 {
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread().unwrap();
        v.rebuild_content_references().unwrap();
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(
                work.metadata_point_lookup_count < 50_000,
                "Full repair must not validate the complete body again per remaining occurrence: {work:?}"
            );
        }
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let row = crate::core::storage::entry_store::location(&tx, &old)
            .unwrap()
            .unwrap();
        if row.shared_release_next_ordinal.is_some() {
            break;
        }
    }
    {
        let inner = v.inner.lock().unwrap();
        let tx = inner.db.read().unwrap();
        let row = crate::core::storage::entry_store::location(&tx, &old)
            .unwrap()
            .unwrap();
        assert!(!row.shared_references_held);
        assert_eq!(row.shared_release_next_ordinal, Some(1024));
        crate::core::storage::retirement_work::require_release_owner(&tx, &old, &row).unwrap();
    }
    assert_eq!(durable_reference_row(&v, &old_units[0].id), 0);
    assert_eq!(durable_reference_row(&v, &old_units[1024].id), 1);
    assert_eq!(durable_reference_row(&v, &old_units[2048].id), 1);
    assert!(v.read_version_to_writer(&old, std::io::sink()).is_err());
    let mut pinned = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut pinned)
        .unwrap();
    assert_eq!(pinned, original);
    assert_eq!(
        v.read_file("history").unwrap(),
        b"current authenticated body"
    );
    // A later carrier cannot undo an admitted retirement or restore its released prefix.
    let record = {
        let inner = v.inner.lock().unwrap();
        inner
            .db
            .read()
            .unwrap()
            .version(&old)
            .unwrap()
            .unwrap()
            .record
    };
    v.inner
        .lock()
        .unwrap()
        .commit_with_time(vec![IndexRecord::Version(record)], None)
        .unwrap();
    v.flush_pending_records().unwrap();
    assert_eq!(durable_reference_row(&v, &old_units[0].id), 0);
    assert!(v.read_version_to_writer(&old, std::io::sink()).is_err());
    v.mark_published(
        frontier(&v)
            .into_iter()
            .find(|(id, _)| *id == own)
            .unwrap()
            .1,
    )
    .unwrap();
    v.rebuild_content_references().unwrap();
    assert_eq!(durable_reference_row(&v, &old_units[0].id), 0);
    assert_eq!(durable_reference_row(&v, &old_units[1024].id), 0);
    let mut after = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut after)
        .unwrap();
    assert_eq!(after, original);
}

#[test]
fn local_value_pages_signed_original_keeps_ciphertext_snapshot_and_reopen() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("paged-signed-original");
    let v = Vault::create(&path, "password").unwrap();
    v.write_file("history", b"authenticated paged original content")
        .unwrap();
    let old = v.head("history").unwrap().version;
    let (record, snapshot) = {
        let mut inner = v.inner.lock().unwrap();
        let input = inner.db.read().unwrap().version(&old).unwrap().unwrap();
        let body = input.record.content().unwrap().clone();
        let record = VersionRecord::new_with_identity(
            input.record.file,
            vec![old],
            input.record.path,
            VersionBody::Content(body.clone()),
            input.record.identity,
        )
        .unwrap();
        let snapshot = handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap();
        (record, snapshot)
    };
    let mut bytes = record.original_body().body().to_vec();
    let padding_bytes = 7 * 1024 * 1024;
    for mut value in [(101 << 3) | 2, padding_bytes] {
        while value >= 128 {
            bytes.push((value as u8 & 127) | 128);
            value >>= 7;
        }
        bytes.push(value as u8);
    }
    bytes.resize(bytes.len() + padding_bytes, 11);
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &bytes,
    ));
    let record = {
        let inner = v.inner.lock().unwrap();
        VersionRecord::from_original_with_file(
            id,
            crate::core::wire::HashedBytes::new(bytes),
            crate::core::wire::VersionFile::Key(inner.db.object_identity_key().unwrap()),
            &crate::core::index::manifest::NoPages,
        )
        .unwrap()
    };
    let original_hash = blake3::hash(record.original_body().body());
    // Preserve a large unknown field in the signed original while staying
    // within the format's checkpoint contribution limit.
    let wire = v.export_segments_since(&[]).unwrap().pop().unwrap().1;
    let carrier = {
        let inner = v.inner.lock().unwrap();
        let header = segment::verify_signature(&wire).unwrap();
        let key = &inner.index_keys[&header.epoch];
        let mut source = inner.decode_index_segment(&wire, key).unwrap();
        source.seq += 1;
        source.prev = Some(segment::segment_hash(&wire));
        source.time_ms = source.time_ms.max(inner.clock.now_ms());
        source.records = vec![IndexRecord::Version(record)];
        source.record_bodies.clear();
        source.record_commits.clear();
        source.prepare_record_bodies().unwrap();
        crate::core::storage::source_clocks::prepare(&inner.db.read().unwrap(), &mut source)
            .unwrap();
        segment::encode(&source, key, inner.device().unwrap()).unwrap()
    };
    assert_eq!(v.import_segment(&carrier).unwrap(), ImportOutcome::Imported);
    assert_eq!(v.head("history").unwrap().version, id);
    assert_eq!(
        v.read_file("history").unwrap(),
        b"authenticated paged original content"
    );
    let mut previous = Vec::new();
    snapshot
        .read_range_to_writer(0, snapshot.size_bytes(), &mut previous)
        .unwrap();
    assert_eq!(previous, b"authenticated paged original content");
    {
        let inner = v.inner.lock().unwrap();
        assert!(
            inner
                .db
                .read()
                .unwrap()
                .row_count(Table::LocalValuePages)
                .unwrap()
                > 0
        );
        let input = inner.db.read().unwrap().version(&id).unwrap().unwrap();
        assert_eq!(
            blake3::hash(input.record.original_body().body()),
            original_hash
        );
    }
    drop(snapshot);
    v.close().unwrap();
    let reopened = Vault::open(&path, "password").unwrap();
    assert_eq!(reopened.head("history").unwrap().version, id);
    assert_eq!(
        reopened.read_file("history").unwrap(),
        b"authenticated paged original content"
    );
    let inner = reopened.inner.lock().unwrap();
    let input = inner.db.read().unwrap().version(&id).unwrap().unwrap();
    assert_eq!(
        blake3::hash(input.record.original_body().body()),
        original_hash
    );
}

#[test]
fn path_creation_key_survives_moves_and_changes_for_copies_and_recreation() -> Result<()> {
    fn checked(vault: &Vault, path: &str) -> Result<(FileId, crate::core::index::ObjectIdentity)> {
        let info = vault.get_file_info(path)?;
        let inner = vault.lock_inner()?;
        let stored = inner
            .db
            .read()?
            .version(&info.version)?
            .ok_or_else(|| Error::Corrupted("Fixture current input missing".into()))?;
        let master = inner
            .epoch_keys
            .get(&inner.genesis_key_epoch)
            .ok_or_else(|| Error::Corrupted("Fixture master missing".into()))?;
        crate::core::index::ObjectIdentityKey::from_master(master)?
            .verify(&stored.record.identity, info.file)?;
        assert_eq!(
            stored.record.identity.namespace_kind,
            crate::core::index::NamespaceKind::Path
        );
        Ok((info.file, stored.record.identity))
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault");
    let vault = Vault::create(&path, "pw")?;
    vault.write_file("old", b"original")?;
    let original = checked(&vault, "old")?;
    vault.move_file("old", "moved")?;
    assert_eq!(checked(&vault, "moved")?, original);
    vault.write_file("old", b"new creation at the old path")?;
    let recreated = checked(&vault, "old")?;
    assert_ne!(recreated.0, original.0);
    assert_ne!(recreated.1, original.1);
    vault.copy_file("moved", "copy")?;
    let copied = checked(&vault, "copy")?;
    assert_ne!(copied.0, original.0);
    assert_ne!(copied.1, original.1);
    vault.copy_file_with_overwrite("moved", "old", true)?;
    let overwritten = checked(&vault, "old")?;
    assert_ne!(overwritten.0, recreated.0);
    assert_ne!(overwritten.1, recreated.1);
    vault.set_attribute("moved", "org.example.identity", b"preserved")?;
    vault.write_range("moved", 0, b"changed")?;
    vault.truncate_file("moved", 3)?;
    assert_eq!(checked(&vault, "moved")?, original);
    vault.close()?;
    let reopened = Vault::open(path, "pw")?;
    assert_eq!(checked(&reopened, "moved")?, original);
    assert_eq!(checked(&reopened, "copy")?, copied);
    assert_eq!(checked(&reopened, "old")?, overwritten);
    Ok(())
}

#[test]
fn path_identity_tampering_is_rejected_before_import_or_commit() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let a = Vault::create(directory.path().join("a"), "pw")?;
    let pending = PendingDevice::new("identity observer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        directory.path().join("b"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    a.write_file("item", b"original")?;
    exchange(&a, &b);
    a.write_file("item", b"next")?;
    let wires = a.export_segments_since(&frontier(&b))?;
    let inner = a.lock_inner()?;
    let mut selected = None;
    for (_, wire) in wires {
        let header = segment::peek_header(&wire)?;
        if header.device != inner.device_id {
            continue;
        }
        let key = inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Fixture index key missing".into()))?;
        let decoded = inner.decode_index_segment(&wire, key)?;
        if decoded
            .records
            .iter()
            .any(|record| matches!(record, IndexRecord::Version(_)))
        {
            selected = Some((
                decoded,
                key.snapshot(),
                DeviceKey::from_seed(inner.device()?.seed_bytes())?,
            ));
        }
    }
    let identity_key = crate::core::index::ObjectIdentityKey::from_master(
        &inner.epoch_keys[&inner.genesis_key_epoch],
    )?;
    drop(inner);
    let (mut source, key, signer) =
        selected.ok_or_else(|| Error::Corrupted("Fixture business segment missing".into()))?;
    let mut changed = None;
    for record in &mut source.records {
        if let IndexRecord::Version(version) = record {
            let mut identity = version.identity.clone();
            let last = identity.object_key.len() - 1;
            identity.object_key[last] ^= 1;
            let forged = VersionRecord::new_with_identity(
                version.file,
                version.parents.clone(),
                version.path.clone(),
                version.body.clone(),
                identity,
            )?;
            *version = forged.clone();
            changed = Some(forged);
            break;
        }
    }
    let forged = changed.ok_or_else(|| Error::Corrupted("Fixture version missing".into()))?;
    source.record_bodies.clear();
    source.prepare_record_bodies()?;
    let bytes = segment::encode(&source, &key, &signer)?;
    let decoded = segment::decode_with_identity_key(&bytes, &key, &identity_key)?;
    let ordinal = source
        .records
        .iter()
        .position(|record| matches!(record, IndexRecord::Version(_)))
        .unwrap();
    let IndexRecord::Version(derived) = &decoded.records[ordinal] else {
        unreachable!()
    };
    assert_eq!(derived.file, identity_key.file_id(&forged.identity)?);
    assert_ne!(derived.file, forged.file);

    use crate::core::wire::generated as pb;
    use prost::Message;
    let mut bodies = source.record_bodies.clone();
    let mut record: pb::IndexRecordBody =
        crate::core::wire::decode_message(bodies[ordinal].body())?;
    let Some(pb::index_record_body::Kind::Version(ref mut wrapped)) = record.kind else {
        unreachable!()
    };
    let mut body: pb::VersionBody = crate::core::wire::decode_message(wrapped)?;
    assert_eq!(body.object_key.len(), 16);
    body.object_key.pop();
    *wrapped = body.encode_to_vec();
    bodies[ordinal] = crate::core::wire::HashedBytes::new(record.encode_to_vec());
    let malformed = segment::encode_raw_record_bodies_for_test(&source, &bodies, &key, &signer)?;
    segment::verify_signature(&malformed)?;
    let before = b.local_frontier()?;
    assert!(matches!(
        b.import_segment(&malformed),
        Err(Error::Corrupted(_))
    ));
    assert_eq!(b.local_frontier()?, before);
    assert_eq!(b.read_file("item")?, b"original");
    let mut inner = a.lock_inner()?;
    assert!(
        matches!(inner.commit(vec![IndexRecord::Version(forged)]), Err(Error::Corrupted(message)) if message.contains("Object key and FileId differ"))
    );
    drop(inner);
    exchange(&a, &b);
    assert_eq!(b.read_file("item")?, b"next");
    Ok(())
}

#[test]
#[ignore = "scale rehearsal with 266240 units and 65 distinct full leaves"]
fn recarry_distinct_full_leaves() -> Result<()> {
    use crate::core::index::manifest::ManifestPage;

    let dir = TempDir::new()?;
    let author = vault(&dir, "author");
    // Synthetic unit references exercise the real page and segment encoders
    // without writing a tebibyte of ciphertext.
    {
        let mut inner = author.lock_inner()?;
        let mut body = inner.new_body(0, false);
        body.units = (0..65 * 4096u64)
            .map(|i| UnitRef {
                id: *blake3::hash(&i.to_le_bytes()).as_bytes(),
                plain_len: 4 * 1024 * 1024,
            })
            .collect();
        body.size = body.units.len() as u64 * 4 * 1024 * 1024;
        let tx = inner.db.write()?;
        for (_, page) in crate::core::index::manifest::Manifest::build(&body.units)?.pages {
            crate::core::storage::manifest_pages::put_in_store(&tx, &page)?;
        }
        tx.commit()?;
        let record = inner.new_path_record("large".into(), VersionBody::Content(body))?;
        inner.commit(vec![IndexRecord::Version(record)])?;
    }
    let before = frontier(&author);
    let own = author.device_id()?;
    let after = before
        .iter()
        .find(|(device, _)| *device == own)
        .ok_or(Error::Aborted)?
        .1;
    author.move_file("large", "offline")?;
    let renamed = frontier(&author);
    {
        let mut inner = author.lock_inner()?;
        let tx = inner.db.write()?;
        crate::core::storage::manifest_pages::mark_compacted_except(&tx, &Default::default())?;
        tx.commit()?;
        inner.recarry_own_pages_after(after)?;
    }
    author.flush_pending_records()?;
    let resent = author.export_segments_since(&renamed)?;
    let inner = author.lock_inner()?;
    let key = inner.index_keys[&inner.current_epoch].snapshot();
    let mut leaves = BTreeSet::new();
    let mut roots = 0;
    for (_, bytes) in &resent {
        let carrier = inner.decode_index_segment(bytes, &key)?;
        for record in carrier.records {
            if let IndexRecord::Manifest(page) = record {
                match &page {
                    ManifestPage::Leaf(units) => {
                        assert_eq!(units.len(), 4096);
                        assert_eq!(page.canonical_bytes()?.len(), 184_320);
                        assert!(leaves.insert(page.digest()?));
                    }
                    ManifestPage::Root(children) => {
                        assert_eq!(children.len(), 65);
                        roots += 1;
                    }
                }
            }
        }
    }
    eprintln!("distinct leaves={} segments={}", leaves.len(), resent.len());
    assert_eq!((leaves.len(), roots), (65, 1));
    assert!(resent.len() > 64);
    Ok(())
}

#[cfg(feature = "sync")]
impl Vault {
    pub(crate) fn commit_manifest_only_fixture(&self) -> Result<SegmentRef> {
        self.flush_pending_records()?;
        let units = (0..16u32)
            .map(|n| UnitRef {
                id: *blake3::hash(&n.to_le_bytes()).as_bytes(),
                plain_len: 1024,
            })
            .collect::<Vec<_>>();
        let page = crate::core::index::manifest::Manifest::build(&units)?
            .pages
            .remove(0)
            .1;
        self.lock_inner()?
            .commit(vec![IndexRecord::Manifest(page)])?;
        self.flush_pending_records()?;
        let author = self.device_id()?;
        self.local_frontier()?
            .into_iter()
            .find(|tip| tip.device == author)
            .ok_or(Error::Aborted)
    }
}

// Opening once re-read every index event while the vault held a manifest
// page, decoding and verifying each event's whole segment again: 116 s on a
// Full vault of 15 million objects. Opening must read the same metadata rows
// however many index events exist.
#[cfg(feature = "work-metrics")]
#[test]
fn opening_reads_the_same_rows_however_many_index_events_exist() -> Result<()> {
    let open_rows = |files_count: usize| -> Result<(u64, u64)> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        // Two units per file, so every file publishes a manifest page event.
        let mut options = vault.write_options()?;
        options.chunking = crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 4096,
        };
        vault.set_write_options(options)?;
        for index in 0..files_count {
            let mut body = vec![0; 8192];
            blake3::Hasher::new_derive_key("cipherfs open cost file")
                .update(&(index as u64).to_le_bytes())
                .finalize_xof()
                .fill(&mut body);
            vault.write_file(&format!("file/{index:04}"), &body)?;
        }
        // Units still in an open staging pack are reread on open; that work is
        // bounded by the pack size, not by the vault, so seal it first.
        vault.flush_remote_pack(true)?;
        vault.close()?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let reopened = Vault::open(root.path(), "pw")?;
        let work = measurement.finish();
        let events_count = reopened
            .lock_inner()?
            .db
            .read()?
            .row_count(Table::IndexEvents)?;
        reopened.close()?;
        Ok((events_count, work.metadata_scan_row_read_count))
    };
    let (few_events, few_rows) = open_rows(2)?;
    let (many_events, many_rows) = open_rows(200)?;
    assert!(
        many_events >= few_events + 100,
        "{few_events} -> {many_events} events"
    );
    assert_eq!(few_rows, many_rows);
    Ok(())
}

// A sequential read asks the stores for the units after it, so a store that
// downloads one object at a time slowly can run several downloads at once.
// A read that jumps elsewhere asks for nothing ahead.
#[test]
fn sequential_reads_ask_the_stores_for_the_units_ahead() {
    struct HintedSource {
        copies: std::collections::HashMap<[u8; 32], Vec<u8>>,
        hinted: Mutex<Vec<[u8; 32]>>,
    }
    impl crate::core::storage::CiphertextSource for HintedSource {
        fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
            let hash: [u8; 32] = hash.try_into().unwrap();
            Ok(self.copies.get(&hash).cloned())
        }
        fn hint_units(&self, hashes: &[[u8; 32]]) {
            self.hinted.lock().unwrap().extend_from_slice(hashes);
        }
    }
    let dir = TempDir::new().unwrap();
    let vault = vault(&dir, "v");
    let mut options = vault.write_options().unwrap();
    options.chunking = crate::core::chunking::ChunkingStrategy::Fixed {
        chunk_size_bytes: 1024 * 1024,
    };
    vault.set_write_options(options).unwrap();
    const UNIT: u64 = 1024 * 1024;
    let body: Vec<u8> = (0..16 * UNIT).map(|index| (index % 253) as u8).collect();
    vault.write_file("file", &body).unwrap();
    let file_units = units(&vault, "file");
    assert_eq!(file_units.len(), 16);
    let copies = file_units
        .iter()
        .map(|unit| {
            (
                unit.id,
                vault.get_cached_ciphertext(&unit.id).unwrap().unwrap(),
            )
        })
        .collect();
    vault
        .lock_inner()
        .unwrap()
        .remove_staging_pack_for_test(&file_units[0].id)
        .unwrap();
    let source = Arc::new(HintedSource {
        copies,
        hinted: Mutex::default(),
    });
    vault.set_content_source(source.clone()).unwrap();
    let handle = vault.open_file_handle("file").unwrap();

    let mut output = Vec::new();
    handle.read_range_to_writer(0, UNIT, &mut output).unwrap();
    assert_eq!(output, body[..UNIT as usize]);
    let ahead: Vec<[u8; 32]> = file_units[1..].iter().map(|unit| unit.id).collect();
    assert_eq!(*source.hinted.lock().unwrap(), ahead);

    source.hinted.lock().unwrap().clear();
    output.clear();
    handle
        .read_range_to_writer(10 * UNIT, UNIT, &mut output)
        .unwrap();
    assert_eq!(output, body[(10 * UNIT) as usize..(11 * UNIT) as usize]);
    assert!(source.hinted.lock().unwrap().is_empty());

    // Continuing from there is sequential again, even when the read starts a
    // little past where the previous one ended; only units still missing are
    // asked for.
    output.clear();
    handle
        .read_range_to_writer(11 * UNIT + 4096, UNIT - 4096, &mut output)
        .unwrap();
    assert_eq!(
        output,
        body[(11 * UNIT + 4096) as usize..(12 * UNIT) as usize]
    );
    let hinted = source.hinted.lock().unwrap().clone();
    assert!(!hinted.is_empty());
    assert!(
        hinted
            .iter()
            .all(|hash| file_units[12..].iter().any(|unit| unit.id == *hash))
    );
}

/// A file `doc` whose one attribute `user.tag=v` carries `18 07`, an
/// unassigned field 3 of `Attribute`. `test_recover.py` shares these bytes and
/// this identity.
const NESTED_UNKNOWN_BODY: &str = "0801121011111111111111111111111111111111\
    2203646f638201142a0f0a08757365722e74616712017618\
    07820100";
const NESTED_UNKNOWN_ID: &str = "b3-ea6jv59f0j5p8vf23pef760g5k8hhy37xn7a18bfn23d4er9vntg";

/// `message` with `suffix` appended inside the submessage reached through `path`.
fn append_inside(message: &[u8], path: &[u32], suffix: &[u8]) -> Vec<u8> {
    use prost::encoding::{WireType, decode_key, decode_varint, encode_key, encode_varint};
    let Some((&field, rest)) = path.split_first() else {
        return [message, suffix].concat();
    };
    let (mut input, mut output) = (message, Vec::new());
    while !input.is_empty() {
        let start = input;
        let (number, wire) = decode_key(&mut input).unwrap();
        let payload = match wire {
            WireType::Varint => {
                decode_varint(&mut input).unwrap();
                None
            }
            WireType::LengthDelimited => {
                let length = decode_varint(&mut input).unwrap() as usize;
                let (payload, tail) = input.split_at(length);
                input = tail;
                Some(payload)
            }
            other => panic!("unexpected wire type {other:?}"),
        };
        match payload {
            Some(payload) if number == field => {
                let inner = append_inside(payload, rest, suffix);
                encode_key(number, wire, &mut output);
                encode_varint(inner.len() as u64, &mut output);
                output.extend(inner);
            }
            _ => output.extend_from_slice(&start[..start.len() - input.len()]),
        }
    }
    output
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The version that `body` is, identified by the hash of exactly these bytes.
fn version_from_bytes(body: &[u8], file: crate::core::index::FileId) -> Result<VersionRecord> {
    let original = crate::core::wire::HashedBytes::new(body.to_vec());
    let id = VersionId(crate::core::helpers::try_bytes_into(
        original
            .derive_blake3(crate::core::format::labels::VERSION_ID)?
            .as_bytes(),
    )?);
    VersionRecord::from_original_with_file(
        id,
        original,
        crate::core::wire::VersionFile::Local(file),
        &crate::core::index::manifest::NoPages,
    )
}

#[test]
fn freeze_review_nested_unknown_field_fixed_body_keeps_its_bytes_and_id() {
    let bytes: Vec<u8> = (0..NESTED_UNKNOWN_BODY.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&NESTED_UNKNOWN_BODY[at..at + 2], 16).unwrap())
        .collect();
    let record = version_from_bytes(&bytes, crate::core::index::FileId([7; 16])).unwrap();
    assert_eq!(record.original_body().body(), bytes.as_slice());
    assert_eq!(record.id.to_string(), NESTED_UNKNOWN_ID);
    assert_eq!(record.to_protobuf().unwrap(), bytes);
    let attributes = &record.content().unwrap().attributes;
    assert_eq!(attributes.len(), 1);
    assert_eq!(
        (attributes[0].key.as_str(), attributes[0].value.as_slice()),
        ("user.tag", b"v".as_slice())
    );
    // The same known fields without `18 07` have another identity.
    let known = VersionRecord::compute_id(
        &record.parents,
        &record.path,
        &record.body,
        &record.identity,
    )
    .unwrap();
    assert_ne!(record.id, known);
}

#[test]
fn freeze_review_nested_unknown_field_is_relayed_verbatim_and_dropped_by_a_rename() {
    use crate::core::storage::metadata_store::TxRead as _;
    let dir = TempDir::new().unwrap();
    let a = Vault::create(dir.path().join("a"), "pw").unwrap();
    let pending = PendingDevice::new("renaming device").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(dir.path().join("b"), "pw", &bundle, Default::default())
        .unwrap();
    a.write_file("doc", b"content").unwrap();
    a.set_attribute("doc", "user.tag", b"v").unwrap();
    let head = a.current_path_version("doc").unwrap();
    let stored = |vault: &Vault, id: &VersionId| {
        let inner = vault.lock_inner().unwrap();
        inner.db.read().unwrap().version(id).unwrap().unwrap()
    };
    let parent = stored(&a, &head).record;
    assert_eq!(parent.content().unwrap().attributes.len(), 1);
    let plain = VersionRecord::new_with_identity(
        parent.file,
        vec![head],
        "doc".into(),
        parent.body.clone(),
        parent.identity.clone(),
    )
    .unwrap();
    // `ContentBody content = 16`, then `Attribute attributes = 5`.
    let body = append_inside(plain.original_body().body(), &[16, 5], &[0x18, 0x07]);
    assert_eq!(body.len(), plain.original_body().body().len() + 2);
    let record = version_from_bytes(&body, parent.file).unwrap();
    let id = record.id;
    assert_ne!(id, plain.id);
    assert_eq!(record.body, plain.body);

    a.flush_pending_records().unwrap();
    a.lock_inner()
        .unwrap()
        .commit(vec![IndexRecord::Version(record)])
        .unwrap();
    a.flush_pending_records().unwrap();
    let own = a.device_id().unwrap();
    let source = a
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|source| source.device == own)
        .unwrap();
    let contribution = a.checkpoint_version_contribution(source, 0).unwrap();
    let input: crate::core::wire::generated::IndexRecord =
        crate::core::wire::decode_message(contribution.value()).unwrap();
    assert!(contains_bytes(&input.body, &body));

    exchange(&a, &b);
    for vault in [&a, &b] {
        let held = stored(vault, &id);
        assert_eq!(held.record.original_body().body(), body.as_slice());
        assert!(contains_bytes(held.original_record_body.body(), &body));
        assert_eq!(vault.current_path_version("doc").unwrap(), id);
    }

    b.move_file("doc", "renamed").unwrap();
    let successor = stored(&b, &b.current_path_version("renamed").unwrap()).record;
    assert_eq!(successor.parents, vec![id]);
    assert_eq!(
        successor.content().unwrap().attributes,
        plain.content().unwrap().attributes
    );
    let written = successor.original_body().body();
    // The whole entry, its length covering the key and value and nothing else.
    assert!(contains_bytes(
        written,
        b"\x2a\x0d\x0a\x08user.tag\x12\x01v"
    ));
    assert!(!contains_bytes(written, b"\x12\x01v\x18\x07"));
    assert_eq!(b.attribute("renamed", "user.tag").unwrap().unwrap(), b"v");
}
