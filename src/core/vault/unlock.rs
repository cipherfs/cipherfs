//! Independent local unlock sources. Source mutations never create shared records.
use super::*;
use crate::core::storage::UnlockSourceInfo;
use crate::core::storage::unlock_sources::{
    self as sources, PASSWORD_SOURCE_ID, RECOVERY_SOURCE_ID,
};

impl Vault {
    /// Open an existing device through an external 32-byte unlock key.
    pub fn open_with_unlock_key(
        path: impl AsRef<std::path::Path>,
        source_id: &str,
        key: &[u8; 32],
    ) -> Result<Self> {
        crate::core::crypto::memory::harden_process_memory()?;
        let path = path.as_ref().to_path_buf();
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let db = MetadataStore::open_in_vault_dir(&path)?;
        let secrets = sources::unlock_symmetric(&db, source_id, key)?;
        let local_key = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[32..])?);
        let vault = Self::open_with_local_key(path, db, local_key, owner)?;
        if vault.lock_inner()?.device()?.seed_bytes().as_slice() != &secrets[..32] {
            return Err(Error::Corrupted("Local unlock identity mismatch".into()));
        }
        Ok(vault)
    }

    /// List this device's independent source identities after unlock.
    pub fn unlock_sources(&self) -> Result<Vec<UnlockSourceInfo>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let result: Result<Vec<UnlockSourceInfo>> =
                (|| sources::source_infos(&self.lock_inner()?.db))();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Wrap the current local secrets with an external high-entropy service key.
    /// Provision and retain that key outside the vault; Core never stores it.
    pub fn add_unlock_key_source(&self, source_id: &str, key: &[u8; 32]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let plaintext = crate::core::wire::local::encode_local_secrets(
                inner.device()?.seed_bytes(),
                &inner.local_key,
            );
            sources::register_symmetric(&inner.db, source_id, &plaintext, key)
        })
    }

    /// Add a password source when it has been removed. Password rotation uses
    /// the existing authenticated password-change operation.
    pub fn add_password_unlock_source(&self, password: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let previous = inner.db.get_vault_config()?;
            let secrets = local_secrets(inner.device()?.seed_bytes(), &inner.local_key);
            let (_, mut config) = password_config(password, &secrets, previous.as_ref())?;
            config.recovery_wrap.clear();
            config.recovery_pk = None;
            sources::register_wrap(
                &inner.db,
                PASSWORD_SOURCE_ID,
                &crate::core::wire::metadata_generated::LocalUnlockSource {
                    source: Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Password(config.password_source()?)),
                },
            )
        })
    }

    /// Enable the local recovery wrap using current authenticated recovery
    /// authority. This does not rotate or publish a new shared recovery key.
    pub fn enable_recovery_unlock_source(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let Some(public_key) = &inner.membership.recovery_pk else {
                return Err(Error::InvalidConfig(
                    "Recovery authority is not configured".into(),
                ));
            };
            let plaintext = crate::core::wire::local::encode_local_secrets(
                inner.device()?.seed_bytes(),
                &inner.local_key,
            );
            let ciphertext =
                crate::core::crypto::seal::seal(public_key, &plaintext, crate::core::format::labels::LOCAL_SECRETS, &[])?;
            sources::register_wrap(
                &inner.db,
                RECOVERY_SOURCE_ID,
                &crate::core::wire::metadata_generated::LocalUnlockSource {
                    source: Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Recovery(
                        crate::core::wire::metadata_generated::LocalRecoveryUnlock {
                            recipient_public_key: Some(crate::core::wire::index::recipient_key_to_proto(public_key)),
                            wrap: Some(crate::core::wire::index::sealed_box_to_proto(&ciphertext)?),
                        }
                    )),
                },
            )
        })
    }

    /// Remove exactly one local source. Removing the last source is refused.
    pub fn remove_unlock_source(&self, source_id: &str) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            sources::remove_source(&self.lock_inner()?.db, source_id)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn independent_sources_add_remove_rotate_and_reopen_without_changing_shared_records()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let (vault, recovery) = Vault::create_with_recovery_key(root.path(), "password")?;
        vault.write_file("file", b"independent source fixture")?;
        let shared = vault.export_segments_since(&[])?;
        let identity = vault.device_id()?;
        let first = Zeroizing::new([0x31; 32]);
        let second = Zeroizing::new([0x72; 32]);
        vault.add_unlock_key_source("service", &first)?;
        vault.add_unlock_key_source("replacement", &second)?;
        assert!(vault.add_unlock_key_source("service", &first).is_err());
        assert!(vault.add_unlock_key_source("password", &first).is_err());
        assert!(vault.add_unlock_key_source("zero", &[0; 32]).is_err());
        assert!(vault.remove_unlock_source("password")?);
        assert!(vault.remove_unlock_source("recovery")?);
        assert_eq!(vault.export_segments_since(&[])?, shared);
        vault.close()?;
        assert!(Vault::open(root.path(), "password").is_err());
        assert!(
            Vault::reset_password_with_recovery_key(root.path(), &recovery, "unexpected").is_err()
        );
        assert!(Vault::open_with_unlock_key(root.path(), "service", &[0x32; 32]).is_err());
        let vault = Vault::open_with_unlock_key(root.path(), "service", &first)?;
        assert_eq!(vault.device_id()?, identity);
        assert_eq!(vault.read_file("file")?, b"independent source fixture");
        assert!(vault.remove_unlock_source("service")?);
        assert!(matches!(
            vault.remove_unlock_source("replacement"),
            Err(Error::PermissionDenied(_))
        ));
        vault.add_password_unlock_source("new-password")?;
        vault.enable_recovery_unlock_source()?;
        assert_eq!(vault.unlock_sources()?.len(), 3);
        assert_eq!(vault.export_segments_since(&[])?, shared);
        vault.close()?;
        assert!(Vault::open_with_unlock_key(root.path(), "service", &first).is_err());
        let vault = Vault::open(root.path(), "new-password")?;
        assert_eq!(vault.device_id()?, identity);
        vault.close()?;
        let vault = Vault::reset_password_with_recovery_key(root.path(), &recovery, "recovered")?;
        assert_eq!(vault.read_file("file")?, b"independent source fixture");
        Ok(())
    }
}
