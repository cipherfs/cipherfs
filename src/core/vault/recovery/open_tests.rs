use super::*;
fn config(vault: &Vault) -> Result<VaultConfig> {
    vault
        .lock_inner()?
        .db
        .get_vault_config()?
        .ok_or_else(|| Error::Corrupted("Test vault config missing".into()))
}

#[test]
fn active_recovery_reset_keeps_lease_identity_keys_versions_and_open_handles() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let (vault, recovery) = Vault::create_with_recovery_key(&path, "forgotten")?;
    vault.write_file("note", b"public recovery fixture")?;
    let clone = vault.clone();
    let handle = vault.open_file_handle("note")?;
    let before_owner = vault.owner_info()?;
    let before_device = vault.device_id()?;
    let before_segments = vault.export_segments_since(&[])?;
    let before_config = config(&vault)?;
    let (before_local_key, before_epoch_keys) = {
        let inner = vault.lock_inner()?;
        (
            inner.local_key.snapshot(),
            super::copy_epoch_keys(&inner.epoch_keys),
        )
    };
    vault.reset_password_for_open_vault(&recovery, "replacement")?;
    assert_eq!(vault.owner_info()?, before_owner);
    assert_eq!(crate::core::read_owner(&path)?, Some(before_owner));
    assert_eq!(vault.device_id()?, before_device);
    assert_eq!(vault.export_segments_since(&[])?, before_segments);
    assert!(matches!(
        vault.verify_password("forgotten"),
        Err(Error::InvalidPassword)
    ));
    clone.verify_password("replacement")?;
    let after_config = config(&vault)?;
    assert_ne!(before_config.password_wrap, after_config.password_wrap);
    assert_eq!(before_config.recovery_wrap, after_config.recovery_wrap);
    assert_eq!(before_config.recovery_pk, after_config.recovery_pk);
    {
        let inner = vault.lock_inner()?;
        // Do not use equality macros that would print secret buffers on failure.
        assert!(*inner.local_key == *before_local_key);
        assert!(super::copy_epoch_keys(&inner.epoch_keys) == before_epoch_keys);
    }
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes)?;
    assert_eq!(bytes, b"public recovery fixture");
    clone.write_file("after-reset", b"still live")?;
    drop(handle);
    drop(clone);
    drop(vault);
    let reopened = Vault::open(&path, "replacement")?;
    assert_eq!(reopened.device_id()?, before_device);
    assert_eq!(reopened.read_file("after-reset")?, b"still live");
    Ok(())
}

#[test]
fn wrong_rotated_and_disabled_recovery_keys_cannot_mutate_a_live_vault() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, previous_key) =
        Vault::create_with_recovery_key(root.path().join("vault"), "password")?;
    vault.write_file("note", b"preserved")?;
    let before_owner = vault.owner_info()?;
    let before_segments = vault.export_segments_since(&[])?;
    let old_config = config(&vault)?;
    assert!(matches!(
        vault.reset_password_for_open_vault(&RecoveryKey::generate().unwrap(), "bad"),
        Err(Error::InvalidPassword)
    ));
    assert_eq!(config(&vault)?, old_config);
    assert_eq!(vault.owner_info()?, before_owner);
    assert_eq!(vault.export_segments_since(&[])?, before_segments);
    vault.verify_password("password")?;
    let current_key = vault.rotate_recovery_key()?;
    let current_config = config(&vault)?;
    let current_segments = vault.export_segments_since(&[])?;
    assert!(matches!(
        vault.reset_password_for_open_vault(&previous_key, "bad"),
        Err(Error::InvalidPassword)
    ));
    assert_eq!(config(&vault)?, current_config);
    assert_eq!(vault.export_segments_since(&[])?, current_segments);
    // Replaying an authentic old local wrap cannot override current signed
    // recovery authority, even though the former key can decrypt that wrap.
    vault.lock_inner()?.db.put_vault_config(&old_config)?;
    assert!(matches!(
        vault.reset_password_for_open_vault(&previous_key, "bad"),
        Err(Error::InvalidPassword)
    ));
    assert!(matches!(
        vault.reset_password_for_open_vault(&current_key, "bad"),
        Err(Error::InvalidPassword)
    ));
    assert_eq!(config(&vault)?, old_config);
    vault.lock_inner()?.db.put_vault_config(&current_config)?;
    vault.reset_password_for_open_vault(&current_key, "current")?;
    vault.verify_password("current")?;
    assert_eq!(vault.read_file("note")?, b"preserved");
    let disabled = Vault::create(root.path().join("disabled"), "password")?;
    let disabled_config = config(&disabled)?;
    assert!(matches!(
        disabled.reset_password_for_open_vault(&current_key, "bad"),
        Err(Error::InvalidPassword)
    ));
    assert_eq!(config(&disabled)?, disabled_config);
    Ok(())
}

#[test]
fn authenticated_recovery_wrap_for_another_local_identity_cannot_reset_password() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, recovery) = Vault::create_with_recovery_key(root.path(), "password")?;
    let mut forged = config(&vault)?;
    let (mut other_secrets, before_key) = {
        let inner = vault.lock_inner()?;
        (
            local_secrets(inner.device()?.seed_bytes(), &inner.local_key),
            inner.local_key.snapshot(),
        )
    };
    other_secrets[0] ^= 1;
    forged.recovery_wrap = crate::core::crypto::seal::seal(
        &recovery.public_key(),
        &encoded_local_secrets(&other_secrets)?,
        crate::core::format::labels::LOCAL_SECRETS,
        &[],
    )?;
    vault.lock_inner()?.db.put_vault_config(&forged)?;
    let before_owner = vault.owner_info()?;
    assert!(matches!(
        vault.reset_password_for_open_vault(&recovery, "bad"),
        Err(Error::Corrupted(_))
    ));
    assert_eq!(config(&vault)?, forged);
    assert_eq!(vault.owner_info()?, before_owner);
    assert!(*vault.lock_inner()?.local_key == *before_key);
    vault.verify_password("password")?;
    Ok(())
}
