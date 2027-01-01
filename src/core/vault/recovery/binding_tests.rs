//! Recovery setup and rotation bound by the recovery key's own signature (F11).
use super::*;
use crate::core::index::manifest::NoPages;
use crate::core::index::recovery_binding::{sign_rotation, verify_rotation_signature};

fn limits() -> LogicalArtifactLimits {
    LogicalArtifactLimits::default()
}

fn own_history(vault: &Vault) -> Result<Vec<Vec<u8>>> {
    let device = vault.device_id()?;
    let mut history = Vec::new();
    for seq in 1.. {
        let Some((_, bytes)) = vault.segment(&device, seq)? else {
            break;
        };
        history.push(bytes);
    }
    Ok(history)
}

fn records(vault: &Vault, bytes: &[u8]) -> Result<Vec<IndexRecord>> {
    let inner = vault.lock_inner()?;
    let header = segment::verify_signature(bytes)?;
    let key = inner.index_keys.get(&header.epoch).ok_or(Error::Aborted)?;
    Ok(segment::decode_from_epoch_keys(
        bytes,
        key,
        Some(inner.genesis_key_epoch),
        &inner.epoch_keys,
        &NoPages,
    )?
    .records)
}

fn join(
    init: &InitInfo,
    key: &RecoveryKey,
    envelopes: &[(ObjectName, Vec<u8>)],
    history: &[Vec<u8>],
) -> Result<VerifiedRecoveryLog> {
    VerifiedRecoveryLog::read(init, key, envelopes, limits(), |visit| {
        for bytes in history {
            visit(bytes)?;
        }
        Ok(())
    })
}

fn open_ordinary_epoch(vault: &Vault) -> Result<KeyEpoch> {
    let mut inner = vault.lock_inner()?;
    let (public, verify) = (
        inner.membership.recovery_pk,
        inner.membership.recovery_verify_pk,
    );
    let records = inner.new_epoch_records(public, verify, None, None)?;
    inner.commit(records)?;
    Ok(inner.current_epoch)
}

#[test]
fn genesis_holds_only_the_master_commitment_and_setup_is_a_signed_epoch() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, key) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    let history = own_history(&owner)?;
    let genesis = records(&owner, &history[0])?;
    let genesis_epoch = owner.lock_inner()?.genesis_key_epoch;
    assert!(matches!(genesis[0], IndexRecord::Genesis));
    assert!(!genesis.iter().any(|record| matches!(
        record,
        IndexRecord::EpochKeys {
            recovery_rotation: Some(_),
            ..
        }
    )));
    let setup = records(&owner, &history[1])?;
    let anchor = owner.init_info()?.trust_anchor;
    let IndexRecord::EpochKeys {
        epoch,
        recovery_pk,
        recovery_verify_pk,
        recovery_rotation,
        ..
    } = &setup[0]
    else {
        return Err(Error::Other("setup does not open an epoch first".into()));
    };
    assert_ne!(*epoch, genesis_epoch);
    assert_eq!(*recovery_pk, Some(key.public_key()));
    let sig: [u8; 64] =
        crate::core::helpers::try_bytes_into(recovery_rotation.as_deref().ok_or(Error::Aborted)?)?;
    assert!(verify_rotation_signature(
        &anchor,
        recovery_pk.as_ref().ok_or(Error::Aborted)?,
        recovery_verify_pk.as_ref().ok_or(Error::Aborted)?,
        *epoch,
        &sig,
    ));
    // Setup returns the key, but only the caller can say it was delivered.
    assert_eq!(owner.recovery_key_status()?, RecoveryKeyStatus::Undelivered);
    assert!(!owner.has_recovery_key()?);
    owner.confirm_recovery_key_delivered(&key)?;
    assert_eq!(owner.recovery_key_status()?, RecoveryKeyStatus::Configured);
    let envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    let joined = join(&owner.init_info()?, &key, &[envelope], &history)?.complete(
        &root.path().join("joined"),
        "pw",
        "joined".into(),
        &owner.init_info()?,
        &key,
        limits(),
        true,
    )?;
    assert_eq!(joined.vault_id()?, owner.vault_id()?);
    Ok(())
}

#[test]
fn an_unconfigured_vault_names_no_recovery_key() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "pw")?;
    assert_eq!(
        owner.recovery_key_status()?,
        RecoveryKeyStatus::Unconfigured
    );
    assert_eq!(owner.lock_inner()?.membership.recovery_pk, None);
    assert!(owner.recovery_envelope(limits())?.is_none());
    let stranger = RecoveryKey::generate()?;
    assert!(join(&owner.init_info()?, &stranger, &[], &own_history(&owner)?).is_err());
    Ok(())
}

#[test]
fn later_setup_and_rotation_separate_old_backups_from_current_entitlement() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "pw")?;
    owner.write_file("before", b"before setup")?;
    let first = owner.set_up_recovery_key()?;
    owner.confirm_recovery_key_delivered(&first)?;
    owner.flush_pending_records()?;
    let old_envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    let old_history = own_history(&owner)?;
    let init = owner.init_info()?;
    // Before rotation: the key is current.
    join(&init, &first, &[old_envelope.clone()], &old_history)?;
    let second = owner.rotate_recovery_key()?;
    owner.confirm_recovery_key_delivered(&second)?;
    owner.flush_pending_records()?;
    let new_envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    let history = own_history(&owner)?;
    let envelopes = [old_envelope.clone(), new_envelope];
    // The historical key still opens the old backup's keys ...
    let opened = RecoveryEnvelope::open_object(
        Some(old_envelope.0),
        &old_envelope.1,
        &init.trust_anchor,
        limits(),
    )?
    .open_epoch_keys(&first)?;
    let genesis_epoch = owner.lock_inner()?.genesis_key_epoch;
    assert!(opened.contains_key(&genesis_epoch));
    // ... and joins the old store state, which a signature cannot date ...
    join(&init, &first, &envelopes, &old_history)?;
    // ... but is not entitled to join the current one.
    assert!(matches!(
        join(&init, &first, &envelopes, &history),
        Err(Error::InvalidPassword)
    ));
    join(&init, &second, &envelopes, &history)?;
    Ok(())
}

#[test]
fn ordinary_epochs_after_setup_keep_the_rotation_binding() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, key) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    let bound = owner.current_epoch()?;
    let first = open_ordinary_epoch(&owner)?;
    let second = open_ordinary_epoch(&owner)?;
    assert!(bound != first && first != second);
    {
        let inner = owner.lock_inner()?;
        assert_eq!(inner.membership.recovery_pk, Some(key.public_key()));
        assert_eq!(inner.membership.current_epoch(), Some(second));
    }
    owner.flush_pending_records()?;
    let envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    join(
        &owner.init_info()?,
        &key,
        &[envelope],
        &own_history(&owner)?,
    )?;
    Ok(())
}

#[test]
fn rotation_without_epoch_opening_preserves_the_previous_key() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, first) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    owner.confirm_recovery_key_delivered(&first)?;
    let before = owner.current_epoch()?;
    let second = owner.rotate_recovery_key()?;
    owner.flush_pending_records()?;
    let after = owner.current_epoch()?;
    assert_ne!(before, after);
    let inner = owner.lock_inner()?;
    let mut events = inner.authority_events()?;
    assert!(events.iter().any(|event| {
        if let IndexRecord::EpochKeys {
            epoch,
            recovery_pk: Some(pk),
            recovery_verify_pk: Some(vpk),
            recovery_rotation: Some(sig),
            ..
        } = &event.record
        {
            *epoch == after
                && crate::core::helpers::try_bytes_into::<64>(sig).is_ok_and(|s| {
                    verify_rotation_signature(&inner.trust_anchor, pk, vpk, *epoch, &s)
                })
        } else {
            false
        }
    }));
    let count = events.len();
    events.retain(
        |event| !matches!(event.record, IndexRecord::EpochKeys { epoch, .. } if epoch == after),
    );
    assert_eq!(events.len() + 1, count);
    let view = crate::core::index::MembershipView::rebuild(&inner.trust_anchor, &events)?;
    assert_eq!(view.current_epoch(), Some(before));
    assert_eq!(view.recovery_pk, Some(first.public_key()));
    assert_eq!(view.recovery_verify_pk, Some(first.verification_key()));
    assert_ne!(view.recovery_pk, Some(second.public_key()));
    Ok(())
}

#[test]
fn rotations_without_a_valid_self_signature_have_no_effect() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "pw")?;
    let other = Vault::create(root.path().join("other"), "pw")?;
    let key = RecoveryKey::generate()?;
    let epoch_before = owner.current_epoch()?;
    let other_anchor = other.init_info()?.trust_anchor;
    for forge in 0..3 {
        let mut inner = owner.lock_inner()?;
        let mut records = inner.new_epoch_records(None, None, None, Some(&key))?;
        let Some(IndexRecord::EpochKeys {
            epoch,
            recovery_rotation,
            ..
        }) = records.first_mut()
        else {
            return Err(Error::Aborted);
        };
        match forge {
            // A damaged signature.
            0 => recovery_rotation.as_mut().ok_or(Error::Aborted)?[0] ^= 1,
            // A valid signature transplanted from another vault's identity.
            1 => {
                let foreign = sign_rotation(&other_anchor, &key, *epoch)?;
                *recovery_rotation = Some(foreign.to_vec());
            }
            // The epoch opening alone, with keys nobody signed for.
            _ => {
                *recovery_rotation = None;
            }
        }
        let _ = inner.commit(records);
        assert_eq!(inner.membership.recovery_pk, None, "forgery {forge}");
        assert_eq!(inner.membership.recovery_verify_pk, None, "forgery {forge}");
    }
    assert_eq!(
        owner.recovery_key_status()?,
        RecoveryKeyStatus::Unconfigured
    );
    let _ = epoch_before;
    Ok(())
}

#[test]
fn missing_or_foreign_evidence_and_a_forged_vault_refuse_the_key() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, key) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    owner.write_file("data", b"owner data")?;
    owner.flush_pending_records()?;
    let init = owner.init_info()?;
    let envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    let history = own_history(&owner)?;
    // The setup segment is missing: the store gives no rotation evidence.
    let without_setup: Vec<_> = history
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 1)
        .map(|(_, bytes)| bytes.clone())
        .collect();
    assert!(join(&init, &key, &[envelope.clone()], &without_setup).is_err());
    // Archive-only evidence without the anchored genesis is not enough either.
    assert!(join(&init, &key, &[envelope.clone()], &history[1..]).is_err());

    // A self-consistent forged vault that names the victim's public keys but
    // cannot sign for them never binds the victim's key.
    let forger = Vault::create(root.path().join("forger"), "pw")?;
    {
        let mut inner = forger.lock_inner()?;
        let records = inner.new_epoch_records(
            Some(key.public_key()),
            Some(key.verification_key()),
            None,
            None,
        )?;
        let _ = inner.commit(records);
        assert_eq!(inner.membership.recovery_pk, None);
    }
    let forged_init = forger.init_info()?;
    assert!(
        join(
            &forged_init,
            &key,
            &[envelope.clone()],
            &own_history(&forger)?
        )
        .is_err()
    );
    // External anchor mismatch: the genuine store against another anchor.
    assert!(join(&forged_init, &key, &[envelope.clone()], &history).is_err());
    join(&init, &key, &[envelope], &history)?;
    Ok(())
}

#[test]
fn interrupted_setup_is_undelivered_and_an_admin_rotates_again() -> Result<()> {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "pw")?;
    let lost = RecoveryKey::generate()?;
    // The setup segment is committed, then the process stops before the user
    // ever sees the key.
    owner.lock_inner()?.commit_recovery_rotation(&lost)?;
    drop(owner);
    let owner = Vault::open(root.path().join("owner"), "pw")?;
    assert_eq!(owner.recovery_key_status()?, RecoveryKeyStatus::Undelivered);
    assert!(!owner.has_recovery_key()?);
    let fresh = owner.set_up_recovery_key()?;
    assert_ne!(fresh.verification_key(), lost.verification_key());
    assert!(owner.confirm_recovery_key_delivered(&lost).is_err());
    owner.confirm_recovery_key_delivered(&fresh)?;
    assert_eq!(owner.recovery_key_status()?, RecoveryKeyStatus::Configured);
    assert!(matches!(
        owner.set_up_recovery_key(),
        Err(Error::AlreadyExists(_))
    ));
    owner.flush_pending_records()?;
    let envelope = owner.recovery_envelope(limits())?.ok_or(Error::Aborted)?;
    let history = own_history(&owner)?;
    assert!(join(&owner.init_info()?, &lost, &[envelope.clone()], &history).is_err());
    join(&owner.init_info()?, &fresh, &[envelope], &history)?;
    Ok(())
}

#[test]
fn concurrent_rotations_settle_on_one_effective_key() -> Result<()> {
    fn exchange(from: &Vault, to: &Vault) -> Result<()> {
        let mut pending: Vec<_> = from
            .export_segments_since(&[])?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        for _ in 0..20 {
            let mut next = Vec::new();
            for bytes in pending {
                if matches!(
                    to.import_segment(&bytes)?,
                    crate::core::ImportOutcome::Deferred { .. }
                ) {
                    next.push(bytes);
                }
            }
            pending = next;
            if pending.is_empty() {
                break;
            }
        }
        Ok(())
    }
    let root = tempfile::tempdir()?;
    let (a, initial) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.confirm_recovery_key_delivered(&initial)?;
    let pending = PendingDevice::new("b")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &bundle, limits())?;
    exchange(&a, &b)?;
    let from_a = a.rotate_recovery_key()?;
    let from_b = b.rotate_recovery_key()?;
    exchange(&a, &b)?;
    exchange(&b, &a)?;
    let effective = |vault: &Vault| -> Result<Option<[u8; 32]>> {
        Ok(vault.lock_inner()?.membership.recovery_verify_pk)
    };
    assert_eq!(effective(&a)?, effective(&b)?);
    let winner = effective(&a)?;
    assert!(winner == Some(from_a.verification_key()) || winner == Some(from_b.verification_key()));
    assert_ne!(winner, Some(initial.verification_key()));
    Ok(())
}

/// Stores for the Python reader: before and after a rotation, plus a foreign anchor.
#[cfg(feature = "sync")]
#[test]
fn recovery_binding_reader_parity_fixture() -> Result<()> {
    use crate::sync::{DirectoryObjectStore, VaultSyncEngine};
    use std::path::Path;

    fn publish(vault: &Vault, path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)?;
        let store = DirectoryObjectStore::open(path, Default::default())
            .map_err(|error| Error::Other(error.to_string()))?;
        for _ in 0..3 {
            vault.flush_pending_records()?;
            crate::sync::engine::configure_test_store(vault, &store, false)?;
            VaultSyncEngine::new(vault, &store)
                .synchronize()
                .map_err(|error| Error::Other(error.to_string()))?;
        }
        Ok(())
    }
    fn copy(from: &Path, to: &Path) -> Result<()> {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let target = to.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy(&entry.path(), &target)?;
            } else {
                std::fs::copy(entry.path(), target)?;
            }
        }
        Ok(())
    }
    fn write_init_info(path: &Path, info: &InitInfo) -> Result<()> {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": info.trust_anchor,
            "stores": info.stores,
        }))
        .map_err(|error| Error::Other(error.to_string()))?;
        Ok(std::fs::write(path, bytes)?)
    }

    let root = tempfile::tempdir()?;
    let fixture = std::env::var_os("CIPHERFS_RECOVERY_BINDING_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.path().join("fixture"));
    std::fs::create_dir_all(&fixture)?;
    let (owner, first) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    owner.confirm_recovery_key_delivered(&first)?;
    owner.write_file("before.txt", b"written before the rotation\n")?;
    publish(&owner, &fixture.join("store"))?;
    copy(&fixture.join("store"), &fixture.join("old-store"))?;
    let second = owner.rotate_recovery_key()?;
    owner.confirm_recovery_key_delivered(&second)?;
    owner.write_file("after.txt", b"written after the rotation\n")?;
    publish(&owner, &fixture.join("store"))?;
    let (other, _) = Vault::create_with_recovery_key(root.path().join("other"), "pw")?;
    std::fs::write(
        fixture.join("first-key.txt"),
        first.to_text().expose_secret(),
    )?;
    std::fs::write(
        fixture.join("second-key.txt"),
        second.to_text().expose_secret(),
    )?;
    write_init_info(&fixture.join("init-info.json"), &owner.init_info()?)?;
    write_init_info(&fixture.join("other-init-info.json"), &other.init_info()?)?;
    Ok(())
}
