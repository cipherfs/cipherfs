//! Reversible sealing retains the database owner while revoking every old view.
use super::*;
use crate::core::storage::unlock_sources;

impl VaultInner {
    fn seal_material(&mut self) {
        self.unlocked = false;
        self.sealed = true;
        self.server_heat.clear();
        self.content_access_live.seal();
        self.unit_cache.close();
        self.page_tables.clear();
        self.revoke_content_keys();
        handles::revoke_all_locked(self);
        self.epoch_keys.clear();
        self.index_keys.clear();
        self.device = None;
        zeroize::Zeroize::zeroize(&mut *self.local_key);
        self.db.lock();
        self.checkpoint_inputs.clear();
        *self.frozen_membership_cache.get_mut() = Default::default();
        *self.checkpoint_authority_cache.get_mut() = Default::default();
        *self.authority_headers.get_mut() = Default::default();
        self.audit_generation = None;
        self.pending_key_segments.clear();
    }
}

impl Vault {
    /// Acquire an existing vault's owner lease without loading any secret keys.
    /// All content and metadata operations fail with [`Error::Sealed`].
    pub fn open_sealed(path: impl AsRef<std::path::Path>) -> Result<Self> {
        crate::core::crypto::memory::harden_process_memory()?;
        let path = path.as_ref().to_path_buf();
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let db = MetadataStore::open_in_vault_dir(&path)?;
        if unlock_sources::source_infos(&db)?.is_empty() {
            return Err(Error::Corrupted("Vault has no unlock source".into()));
        }
        let cas = Arc::new(ContentAddressedStorage::open_shared(&path, &db)?);
        let audit_manager =
            crate::core::audit::manager::AuditManager::sealed(Arc::as_ptr(&db.db) as usize);
        let inner = VaultInner {
            db,
            cas,
            chunker: ChunkingStrategy::default(),
            write_options: VaultWriteOptions::default(),
            remote_packs: std::collections::BTreeMap::new(),
            staged_publication_pending: false,
            staging_space: super::staging_space::StagingSpace::new(&path),
            full_storage_io: Arc::default(),
            full_storage_pending: false,
            full_storage_configured: false,
            checkpoint_inputs: BTreeMap::new(),
            handles: handles::HandleRegistry::default(),
            return_pins: Default::default(),
            server_heat: BTreeMap::new(),
            content_activity: Arc::default(),
            content_io: Arc::new(streaming::WriteAdmission::sealed()),
            content_keys: Mutex::default(),
            unit_cache: super::unit_cache::UnitPlaintextCache::closed(),
            page_tables: super::range::PageOffsetCache::new(),
            device: None,
            device_id: DeviceId([0; 32]),
            device_name: String::new(),
            vault_id: VaultId([0; 16]),
            trust_anchor: crate::core::index::membership::TrustAnchor {
                vault_id: VaultId([0; 16]),
                genesis_device: DeviceId([0; 32]),
                genesis_hash: [0; 32],
            },
            epoch_keys: BTreeMap::new(),
            index_keys: BTreeMap::new(),
            epoch_key_pool: Default::default(),
            pending_key_segments: BTreeMap::new(),
            format_blocks: BTreeMap::new(),
            format_stop_required: None,
            approved_upgrade: Default::default(),
            genesis_key_epoch: KeyEpoch([0; 32]),
            current_epoch: KeyEpoch([0; 32]),
            membership: MembershipView::default(),
            frozen_membership_cache: Default::default(),
            checkpoint_authority_cache: Default::default(),
            authority_headers: Default::default(),
            recovery_reclamation_observations: BTreeMap::new(),
            local_key: crate::core::crypto::memory::LockedKey::new(&[0; 32])?,
            unlocked: false,
            sealed: true,
            content_access_live: Arc::new(AccessState::sealed()),
            clock: Arc::new(SystemClock),
            publisher_signal: Arc::default(),
            pending_observation: None,
            historical_candidate_sources_audited: false,
            rules: super::local_only::RuleCache::default(),
            audit_generation: None,
            audit_manager,
            owner: Arc::new(Mutex::new(owner)),
        };
        inner.owner_lease()?.publish()?;
        Ok(Self {
            path,
            audit: inner.audit_manager.clone(),
            inner: Arc::new(Mutex::new(inner)),
            writes: Arc::new(streaming::WriteAdmission::sealed()),
            publisher_owner: None,
        }
        .attach_publisher()?)
    }

    /// Whether the current owner generation is sealed. This operational query
    /// does not reveal any file, device or key metadata.
    pub fn is_sealed(&self) -> bool {
        self.inner.lock().map_or(true, |inner| inner.sealed)
    }

    /// Stop new streaming writes, drain admitted writes, then clear live keys.
    /// The owner lease stays held. Callers must stop external synchronization
    /// and mount workers before requesting this Core transition.
    pub fn seal(&self) -> Result<bool> {
        let _transition = self
            .audit
            .transition
            .lock()
            .map_err(|_| Error::Locked("Vault lifecycle unavailable".into()))?;
        let content_io = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
            if inner.sealed {
                return Ok(false);
            }
            inner.check()?;
            inner.content_io.clone()
        };
        let mut audit = self.audit_scope(crate::core::audit::AuditOperation::Seal, false);
        self.writes.seal()?;
        content_io.seal()?;
        self.audit.block_admissions()?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        if inner.sealed {
            return Ok(false);
        }
        inner.check()?;
        inner.seal_material();
        drop(inner);
        let result = Ok(true);
        let recorded = match audit.as_mut() {
            Ok(scope) => scope.finish(&result),
            Err(_) => Err(crate::core::audit::persistence::unavailable(None, None)),
        };
        let drained = self.audit.shutdown();
        recorded?;
        drained?;
        result
    }

    /// Authenticate and unseal the same owner using its local password source.
    pub fn unseal_with_password(&self, password: &str) -> Result<bool> {
        self.unseal_using(|db| {
            let config = db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            unlock_vault_config(&config, password).map(|(_, secrets)| secrets)
        })
    }

    /// Unseal with an external service, native-store or remote 32-byte key.
    pub fn unseal_with_unlock_key(&self, source_id: &str, key: &[u8; 32]) -> Result<bool> {
        self.unseal_using(|db| unlock_sources::unlock_symmetric(db, source_id, key))
    }

    /// Authenticate the existing independent recovery wrap without changing a
    /// password, device identity or shared recovery authority.
    pub fn unseal_with_recovery_key(&self, recovery: &RecoveryKey) -> Result<bool> {
        self.unseal_using(|db| {
            let config = db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            if config.recovery_wrap.is_empty() || config.recovery_pk != Some(recovery.public_key())
            {
                return Err(Error::InvalidPassword);
            }
            let bytes = recovery.open_sealed(
                &config.recovery_wrap,
                crate::core::format::labels::LOCAL_SECRETS,
                &[],
            )?;
            crate::core::wire::local::decode_local_secrets(&bytes)
        })
    }

    fn unseal_using(
        &self,
        unlock: impl FnOnce(&MetadataStore) -> Result<Zeroizing<[u8; 64]>>,
    ) -> Result<bool> {
        let _transition = self
            .audit
            .transition
            .lock()
            .map_err(|_| Error::Locked("Vault lifecycle unavailable".into()))?;
        crate::core::crypto::memory::harden_process_memory()?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        if !inner.sealed && !inner.unlocked {
            return Err(Error::Locked("Vault is closed".into()));
        }
        let secrets = unlock(&inner.db).map_err(|error| {
            if inner.sealed
                && self
                    .audit
                    .config()
                    .mode(crate::core::audit::AuditContext::current().entry_point())
                    != crate::core::audit::AuditMode::Off
            {
                self.audit.note_sealed_denial();
            }
            error
        })?;
        if inner.unlocked {
            let expected = local_secrets(inner.device()?.seed_bytes(), &inner.local_key);
            if expected
                .iter()
                .zip(secrets.iter())
                .fold(0u8, |difference, (a, b)| difference | (a ^ b))
                != 0
            {
                return Err(Error::InvalidPassword);
            }
            return Ok(false);
        }
        let local_key = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[32..])?);
        let mut db = inner.db.locked_view();
        db.unlock(&local_key, true)?;
        let identity = db.read()?.identity()?;
        if identity.device_seed.as_slice() != &secrets[..32] {
            return Err(Error::Corrupted("Local unlock identity mismatch".into()));
        }
        let device = DeviceKey::from_seed(&identity.device_seed)?;
        let epoch_keys: BTreeMap<_, _> = db.read()?.epoch_keys()?.into_iter().collect();
        if epoch_keys.is_empty() {
            return Err(Error::Corrupted("Vault has no key epoch".into()));
        }
        let (epoch_keys, index_keys) = retain_epoch_keys(&epoch_keys)?;
        if let Some(master) = epoch_keys.get(&identity.genesis_key_epoch) {
            db.initialize_object_identity(master)?;
        }
        let format_blocks = sync::load_format_blocks(&db)?;
        let format_stop_required = sync::load_format_stop_required(&db)?;
        let retained_local_key = crate::core::crypto::memory::LockedKey::new(&local_key)?;
        inner.db = db;
        inner.device_id = device.device_id();
        inner.device = Some(device);
        inner.device_name = identity.device_name.clone();
        inner.vault_id = identity.vault_id;
        inner.trust_anchor = identity.trust_anchor;
        inner.genesis_key_epoch = identity.genesis_key_epoch;
        inner.epoch_keys = epoch_keys;
        inner.index_keys = index_keys;
        // Authority replay below selects the current epoch. The local key
        // inventory can include decryption-only history in any identifier order.
        inner.current_epoch = identity.genesis_key_epoch;
        inner.format_blocks = format_blocks;
        inner.format_stop_required = format_stop_required;
        inner.local_key = retained_local_key;
        inner.membership = MembershipView::default();
        inner.unlocked = true;
        let result = (|| {
            inner.refresh_unit_verifier()?;
            inner
                .cas
                .set_located_reader(Arc::new(super::remote_packs::LocatedReader::new(
                    &self.path,
                    inner.db.weak_reader()?,
                    inner.device_id,
                    inner.staging_space.clone(),
                )?))?;
            super::remote_packs::recover_open_packs(&self.path, &mut inner)?;
            inner.cas.recover_received_units()?;
            inner.restore_staged_publication_pending()?;
            inner.load_full_storage_configuration()?;
            inner.restore_full_storage_pending()?;
            inner.refresh_return_pins()?;
            inner.refresh_authority(false)?;
            inner.settle_staging_without_store()?;
            inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            let config = inner
                .db
                .read()?
                .get_sealed(Table::Settings, crate::core::audit::manager::CONFIG_KEY)?
                .unwrap_or_default();
            Ok(config)
        })();
        let audit_config = match result {
            Ok(config) => config,
            Err(error) => {
                inner.seal_material();
                return Err(error);
            }
        };
        // Authentication is complete, but no public call may use the loaded keys
        // until the independent writer has recovered and recorded unlock.
        inner.unlocked = false;
        *self.audit.config.write().unwrap_or_else(|p| p.into_inner()) = audit_config;
        self.audit
            .config_loaded
            .store(true, std::sync::atomic::Ordering::Release);
        drop(inner);
        if let Err(error) = self.audit_unlock_barrier() {
            let _ = self.audit.shutdown();
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
            inner.seal_material();
            return Err(error);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        inner.content_io.resume()?;
        self.writes.resume()?;
        inner.content_access_live = Arc::new(AccessState::live_with_membership(&inner.membership));
        inner.unit_cache = super::unit_cache::UnitPlaintextCache::new(
            inner.write_options.plaintext_unit_cache_max_bytes,
        );
        inner.unlocked = true;
        inner.sealed = false;
        self.audit
            .blocked
            .store(false, std::sync::atomic::Ordering::Release);
        if inner.resume_pending_observation()? || inner.staged_pack_delay_ms().is_some() {
            inner.publisher_signal.request();
        }
        Ok(true)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::{io::Write, sync::mpsc, time::Duration};

    #[test]
    fn symmetric_unlock_reference_fixture() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = std::env::var_os("CIPHERFS_SEALING_REFERENCE_DIRECTORY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| temporary.path().to_path_buf());
        std::fs::create_dir_all(&root)?;
        let key = Zeroizing::new([
            0x18, 0xe7, 0xf9, 0x21, 0x05, 0xe5, 0x8c, 0xe4, 0x79, 0xe4, 0x8f, 0x8d, 0x0f, 0x77,
            0x94, 0xdb, 0xef, 0x4d, 0x5f, 0x81, 0x23, 0x9b, 0x1f, 0x2e, 0x6c, 0xb7, 0xe8, 0x1c,
            0x6d, 0xe0, 0xb2, 0x02,
        ]);
        let vault = Vault::create(root.join("vault"), "reference-password")?;
        vault.write_file("file", b"symmetric reference plaintext")?;
        vault.add_unlock_key_source("service", &key)?;
        vault.remove_unlock_source("password")?;
        vault.remove_unlock_source("recovery")?;
        vault.close()?;
        // The external recovery input is never placed inside the vault directory.
        std::fs::write(root.join("key"), &*key)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("key"), std::fs::Permissions::from_mode(0o400))?;
        }
        std::fs::create_dir_all(root.join("plaintext"))?;
        std::fs::write(
            root.join("plaintext/file"),
            b"symmetric reference plaintext",
        )?;
        Ok(())
    }

    fn keys_are_cleared(vault: &Vault) {
        let inner = vault.inner.lock().unwrap();
        assert!(inner.sealed && !inner.unlocked);
        assert!(inner.epoch_keys.is_empty() && inner.index_keys.is_empty());
        assert!(inner.device.is_none());
        assert!(*inner.local_key == [0; 32]);
        assert!(inner.db.read().is_err());
    }

    #[test]
    fn substituted_wrap_identity_never_unseals() -> Result<()> {
        let _ = ();
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let key = Zeroizing::new([0x62; 32]);
        vault.add_unlock_key_source("original", &key)?;
        vault.seal()?;
        let inner = vault.inner.lock().unwrap();
        let database = inner.db.shared().upgrade().unwrap();
        let tx = database
            .begin_write()
            .map_err(|_| Error::Other("Fixture database unavailable".into()))?;
        {
            let mut table = tx
                .open_table(crate::core::storage::kv::TableDef::new("unlock_sources"))
                .map_err(|_| Error::Other("Fixture table unavailable".into()))?;
            let original = table
                .get(b"original".as_slice())
                .map_err(|_| Error::Other("Fixture wrap unavailable".into()))?
                .unwrap()
                .value()
                .to_vec();
            table
                .insert(b"substituted".as_slice(), original.as_slice())
                .map_err(|_| Error::Other("Fixture insertion failed".into()))?;
        }
        tx.commit()
            .map_err(|_| Error::Other("Fixture commit failed".into()))?;
        drop(inner);
        assert!(vault.unseal_with_unlock_key("substituted", &key).is_err());
        keys_are_cleared(&vault);
        assert!(vault.unseal_with_unlock_key("original", &key)?);
        Ok(())
    }

    #[test]
    fn sealed_start_retains_one_owner_and_failed_authentication_never_loads_keys() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("file", b"sealed start fixture")?;
        let device = vault.device_id()?;
        vault.close()?;
        let vault = Vault::open_sealed(root.path())?;
        let owner = vault.owner_info()?;
        assert!(vault.is_sealed());
        keys_are_cleared(&vault);
        assert!(matches!(
            Vault::open(root.path(), "password"),
            Err(Error::Owned(_) | Error::Locked(_))
        ));
        assert!(matches!(vault.read_file("file"), Err(Error::Sealed)));
        assert!(matches!(vault.list_files(), Err(Error::Sealed)));
        assert!(matches!(vault.device_id(), Err(Error::Sealed)));
        assert!(matches!(vault.stores(), Err(Error::Sealed)));
        assert!(matches!(
            vault.write_file("new", b"denied"),
            Err(Error::Sealed)
        ));
        assert!(matches!(
            vault.unseal_with_password("wrong"),
            Err(Error::InvalidPassword)
        ));
        keys_are_cleared(&vault);
        assert!(vault.unseal_with_password("password")?);
        assert!(!vault.is_sealed());
        assert_eq!(vault.owner_info()?, owner);
        assert_eq!(vault.device_id()?, device);
        assert_eq!(vault.read_file("file")?, b"sealed start fixture");
        assert!(!vault.unseal_with_password("password")?);
        assert!(vault.unseal_with_password("wrong").is_err());
        Ok(())
    }

    #[test]
    fn unseal_keeps_old_handles_snapshots_and_stages_revoked_and_all_sources_independent()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let (vault, recovery) = Vault::create_with_recovery_key(root.path(), "password")?;
        vault.write_file("file", b"seal generation fixture")?;
        let key = Zeroizing::new([0x52; 32]);
        vault.add_unlock_key_source("service", &key)?;
        let owner = vault.owner_info()?;
        let device = vault.device_id()?;
        let handle = vault.open_file_handle("file")?;
        let snapshot = handle.read_snapshot()?;
        let staged = vault.prepare_write("file")?;
        assert!(vault.seal()?);
        assert!(!vault.seal()?);
        keys_are_cleared(&vault);
        assert_eq!(vault.owner_info()?, owner);
        assert!(matches!(handle.info(), Err(Error::Sealed)));
        assert!(matches!(
            snapshot.read_to_writer(&mut Vec::new()),
            Err(Error::Sealed)
        ));
        assert!(
            vault
                .unseal_with_unlock_key("service", &[0x53; 32])
                .is_err()
        );
        keys_are_cleared(&vault);
        assert!(vault.unseal_with_unlock_key("service", &key)?);
        assert_eq!(vault.device_id()?, device);
        assert_eq!(vault.read_file("file")?, b"seal generation fixture");
        assert!(handle.info().is_err());
        assert!(snapshot.read_to_writer(&mut Vec::new()).is_err());
        assert!(
            staged
                .read_from_reader(std::io::Cursor::new(b"revoked stage"))
                .is_err()
        );
        vault.write_file("new", b"new generation")?;
        vault.seal()?;
        assert!(vault.unseal_with_recovery_key(&recovery)?);
        assert_eq!(vault.read_file("new")?, b"new generation");
        assert_eq!(vault.owner_info()?, owner);
        Ok(())
    }

    #[test]
    fn seal_drains_a_writer_callback_before_acknowledging() -> Result<()> {
        struct Sink {
            entered: Option<mpsc::Sender<()>>,
            release: mpsc::Receiver<()>,
        }
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(entered) = self.entered.take() {
                    entered
                        .send(())
                        .map_err(|_| std::io::Error::other("sink observer closed"))?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| std::io::Error::other("sink fixture release timed out"))?;
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("file", b"admitted read callback fixture")?;
        let reader = vault.clone();
        let (entered, observe) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let read = std::thread::spawn(move || {
            reader.read_to_writer(
                "file",
                Sink {
                    entered: Some(entered),
                    release: released,
                },
            )
        });
        observe
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| Error::Other("Read callback was not entered".into()))?;
        let sealing = vault.clone();
        let (done, completed) = mpsc::channel();
        let seal = std::thread::spawn(move || {
            let _ = done.send(sealing.seal());
        });
        let early = completed.recv_timeout(Duration::from_millis(50));
        let acknowledged_early = early.is_ok();
        release
            .send(())
            .map_err(|_| Error::Other("Read callback release failed".into()))?;
        read.join()
            .map_err(|_| Error::Other("Reader worker stopped".into()))??;
        let result = match early {
            Ok(result) => result,
            Err(_) => completed
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| Error::Other("Seal did not drain".into()))?,
        };
        seal.join()
            .map_err(|_| Error::Other("Seal worker stopped".into()))?;
        assert!(
            !acknowledged_early,
            "Seal acknowledged before the admitted reader drained"
        );
        assert!(result?);
        keys_are_cleared(&vault);
        vault.unseal_with_password("password")?;
        vault.write_file("after", b"resumed admission")?;
        assert_eq!(vault.read_file("after")?, b"resumed admission");
        Ok(())
    }
}
