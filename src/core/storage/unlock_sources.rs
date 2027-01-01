//! Public local ciphertext wraps; plaintext secrets never enter this table.
use super::kv::KvWriteTx;
use super::metadata_store::{MetadataStore, Table, TxRead, VaultConfig, WriteTx, db_error};
use crate::core::crypto::{Argon2Params, EncryptionAlgorithm, KdfAlgorithm};
use crate::core::wire::{decode_message, metadata_generated::LocalUnlockSource};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const PASSWORD_SOURCE_ID: &str = "password";
pub(in crate::core) const RECOVERY_SOURCE_ID: &str = "recovery";
const MAX_UNLOCK_SOURCES: usize = 32;
const MAX_WRAP_SIZE_BYTES: usize = 64 * 1024;
const UNLOCK_POLICY_KEY: &[u8] = b"unlock-policy/v1";

fn stage_recovery_policy(tx: &KvWriteTx, disabled: bool) -> Result<()> {
    let encoded = crate::core::wire::metadata_generated::LocalUnlockPolicy {
        recovery_disabled: disabled,
    }
    .encode_to_vec();
    tx.open_table(Table::Settings.definition())
        .map_err(db_error)?
        .insert(UNLOCK_POLICY_KEY, encoded.as_slice())
        .map_err(db_error)?;
    Ok(())
}

pub(in crate::core) fn recovery_auto_enabled(store: &MetadataStore) -> Result<bool> {
    let tx = store
        .db
        .begin_read()
        .inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::MetadataReadTransaction,
                1,
            )
        })
        .map_err(db_error)?;
    let table = tx
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    let value = table
        .get(UNLOCK_POLICY_KEY)
        .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
        .map_err(db_error)?;
    match value {
        None => Ok(true),
        Some(value) if value.value().len() <= 1024 => Ok(!decode_message::<
            crate::core::wire::metadata_generated::LocalUnlockPolicy,
        >(value.value())?
        .recovery_disabled),
        Some(_) => Err(Error::Corrupted(
            "Unlock policy exceeds its size limit".into(),
        )),
    }
}

pub(in crate::core) fn validate_source_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(Error::InvalidConfig(
            "Invalid unlock source identity".into(),
        ));
    }
    Ok(())
}

fn validate(id: &str, row: &LocalUnlockSource) -> Result<()> {
    validate_source_id(id)?;
    match row.source.as_ref() {
        Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Password(
            password,
        )) if id == PASSWORD_SOURCE_ID => {
            VaultConfig::from_password_source(password.clone())?;
        }
        Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Recovery(
            recovery,
        )) if id == RECOVERY_SOURCE_ID => {
            let recipient = crate::core::wire::required(
                recovery.recipient_public_key.clone(),
                "recovery recipient",
            )?;
            crate::core::wire::index::recipient_key_from_proto(&recipient)?;
            let wrap = crate::core::wire::required(recovery.wrap.clone(), "recovery wrap")?;
            crate::core::wire::index::sealed_box_from_proto(&wrap)?;
        }
        Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Symmetric(
            symmetric,
        )) if id != PASSWORD_SOURCE_ID && id != RECOVERY_SOURCE_ID => {
            let wrap = crate::core::wire::required(symmetric.wrap.clone(), "symmetric wrap")?;
            if EncryptionAlgorithm::try_from(
                u32::try_from(wrap.algorithm)
                    .map_err(|_| Error::Corrupted("Invalid symmetric algorithm".into()))?,
            )? != EncryptionAlgorithm::XChaCha20Poly1305
                || wrap.nonce.len() != 24
                || !(16..=4096).contains(&wrap.ciphertext.len())
            {
                return Err(Error::Corrupted("Invalid symmetric unlock framing".into()));
            }
        }
        _ => return Err(Error::Corrupted("Invalid unlock source framing".into())),
    }
    Ok(())
}

/// One independent source for this device's local secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockSourceKind {
    /// Argon2id password wrapping.
    Password,
    /// A sealed box addressed to current recovery authority.
    Recovery,
    /// An external high-entropy 32-byte service or native-store key.
    Symmetric,
}

/// Public source metadata; secret material is resolved outside Core.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnlockSourceInfo {
    /// Exact local source identity.
    pub id: String,
    /// The source's wrapping scheme.
    pub kind: UnlockSourceKind,
}

pub(in crate::core) fn source_wrap(store: &MetadataStore, id: &str) -> Result<LocalUnlockSource> {
    validate_source_id(id)?;
    let tx = store
        .db
        .begin_read()
        .inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::MetadataReadTransaction,
                1,
            )
        })
        .map_err(db_error)?;
    let table = tx
        .open_table(Table::UnlockWraps.definition())
        .map_err(db_error)?;
    let value = table
        .get(id.as_bytes())
        .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
        .map_err(db_error)?
        .ok_or_else(|| Error::NotFound("Unlock source is missing".into()))?;
    if value.value().len() > MAX_WRAP_SIZE_BYTES {
        return Err(Error::Corrupted(
            "Unlock wrap exceeds its size limit".into(),
        ));
    }
    let row = decode_message::<LocalUnlockSource>(value.value())?;
    validate(id, &row)?;
    Ok(row)
}

pub(in crate::core) fn source_infos(store: &MetadataStore) -> Result<Vec<UnlockSourceInfo>> {
    let tx = store
        .db
        .begin_read()
        .inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::MetadataReadTransaction,
                1,
            )
        })
        .map_err(db_error)?;
    let table = tx
        .open_table(Table::UnlockWraps.definition())
        .map_err(db_error)?;
    if table.len().map_err(db_error)? > MAX_UNLOCK_SOURCES as u64 {
        return Err(Error::Corrupted("Too many unlock sources".into()));
    }
    let mut sources = Vec::new();
    for item in table.iter().map_err(db_error)? {
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
        let (id, row) = item.map_err(db_error)?;
        let id = std::str::from_utf8(id.value())
            .map_err(|_| Error::Corrupted("Invalid unlock source identity".into()))?;
        if row.value().len() > MAX_WRAP_SIZE_BYTES {
            return Err(Error::Corrupted(
                "Unlock wrap exceeds its size limit".into(),
            ));
        }
        let row = decode_message::<LocalUnlockSource>(row.value())?;
        validate(id, &row)?;
        let kind = match row.source {
            Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Password(
                _,
            )) => UnlockSourceKind::Password,
            Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Recovery(
                _,
            )) => UnlockSourceKind::Recovery,
            Some(
                crate::core::wire::metadata_generated::local_unlock_source::Source::Symmetric(_),
            ) => UnlockSourceKind::Symmetric,
            None => return Err(Error::Corrupted("Unlock source branch is missing".into())),
        };
        sources.push(UnlockSourceInfo {
            id: id.to_owned(),
            kind,
        });
    }
    Ok(sources)
}

pub(in crate::core) fn register_wrap(
    store: &MetadataStore,
    id: &str,
    row: &LocalUnlockSource,
) -> Result<()> {
    let encoded = encode(id, row)?;
    let tx = store.unsealed_write()?;
    {
        let mut table = tx
            .open_table(Table::UnlockWraps.definition())
            .map_err(db_error)?;
        if table
            .get(id.as_bytes())
            .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
            .map_err(db_error)?
            .is_some()
        {
            return Err(Error::AlreadyExists("Unlock source already exists".into()));
        }
        if table.len().map_err(db_error)? >= MAX_UNLOCK_SOURCES as u64 {
            return Err(Error::InvalidConfig("Too many unlock sources".into()));
        }
        table
            .insert(id.as_bytes(), encoded.as_slice())
            .map_err(db_error)?;
    }
    if id == RECOVERY_SOURCE_ID {
        stage_recovery_policy(&tx, false)?;
    }
    tx.commit()
        .inspect(|_| {
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataCommit, 1)
        })
        .map_err(db_error)
}

pub(in crate::core) fn remove_source(store: &MetadataStore, id: &str) -> Result<bool> {
    validate_source_id(id)?;
    let tx = store.unsealed_write()?;
    {
        let mut table = tx
            .open_table(Table::UnlockWraps.definition())
            .map_err(db_error)?;
        if table
            .get(id.as_bytes())
            .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
            .map_err(db_error)?
            .is_none()
        {
            return Ok(false);
        }
        if table.len().map_err(db_error)? <= 1 {
            return Err(Error::PermissionDenied(
                "The last unlock source cannot be removed".into(),
            ));
        }
        table.remove(id.as_bytes()).map_err(db_error)?;
    }
    if id == RECOVERY_SOURCE_ID {
        stage_recovery_policy(&tx, true)?;
    }
    tx.commit()
        .inspect(|_| {
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataCommit, 1)
        })
        .map_err(db_error)?;
    Ok(true)
}

fn symmetric_aad(id: &str) -> Vec<u8> {
    let mut aad = crate::core::format::labels::LOCAL_UNLOCK_SOURCE
        .as_bytes()
        .to_vec();
    aad.push(0);
    aad.extend_from_slice(&EncryptionAlgorithm::XChaCha20Poly1305.id().to_be_bytes());
    aad.extend_from_slice(&crate::core::helpers::length_u32be(id.len()));
    aad.extend_from_slice(id.as_bytes());
    aad
}

#[cfg(test)]
#[test]
fn symmetric_unlock_source_aad_uses_big_endian_identity_length() {
    let aad = symmetric_aad("source");
    let prefix = crate::core::format::labels::LOCAL_UNLOCK_SOURCE.len() + 1 + 4;
    assert_eq!(&aad[prefix..prefix + 4], &6u32.to_be_bytes());
    assert_ne!(&aad[prefix..prefix + 4], &6u32.to_le_bytes());
    let cipher = crate::core::crypto::ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305);
    let key = [3; 32];
    let (nonce, sealed) = cipher.encrypt_with_aad(b"secret", &aad, &key).unwrap();
    assert_eq!(
        cipher
            .decrypt_with_aad(&sealed, &nonce, &aad, &key)
            .unwrap(),
        b"secret"
    );
    assert!(
        cipher
            .decrypt_with_aad(&sealed, &nonce, &symmetric_aad("other"), &key)
            .is_err()
    );
}

pub(in crate::core) fn register_symmetric(
    store: &MetadataStore,
    id: &str,
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<()> {
    validate_source_id(id)?;
    if matches!(id, PASSWORD_SOURCE_ID | RECOVERY_SOURCE_ID) || key.iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidConfig(
            "Invalid symmetric unlock source".into(),
        ));
    }
    crate::core::wire::local::decode_local_secrets(plaintext)?;
    let (nonce, ciphertext) =
        crate::core::crypto::ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305)
            .encrypt_with_aad(plaintext, &symmetric_aad(id), key)?;
    register_wrap(
        store,
        id,
        &LocalUnlockSource {
            source: Some(
                crate::core::wire::metadata_generated::local_unlock_source::Source::Symmetric(
                    crate::core::wire::metadata_generated::LocalSymmetricUnlock {
                        wrap: Some(crate::core::wire::generated::AeadCiphertext {
                            algorithm: EncryptionAlgorithm::XChaCha20Poly1305.id() as i32,
                            nonce,
                            ciphertext,
                        }),
                    },
                ),
            ),
        },
    )
}

pub(in crate::core) fn unlock_symmetric(
    store: &MetadataStore,
    id: &str,
    key: &[u8; 32],
) -> Result<zeroize::Zeroizing<[u8; 64]>> {
    let row = source_wrap(store, id)?;
    let Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Symmetric(
        symmetric,
    )) = row.source
    else {
        return Err(Error::InvalidConfig(
            "A symmetric unlock source is required".into(),
        ));
    };
    let wrap = crate::core::wire::required(symmetric.wrap, "symmetric wrap")?;
    let plaintext = zeroize::Zeroizing::new(
        crate::core::crypto::ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305)
            .decrypt_with_aad(&wrap.ciphertext, &wrap.nonce, &symmetric_aad(id), key)
            .map_err(|_| Error::InvalidPassword)?,
    );
    crate::core::wire::local::decode_local_secrets(&plaintext)
}

fn encode(id: &str, row: &LocalUnlockSource) -> Result<Vec<u8>> {
    validate(id, row)?;
    if row.encoded_len() > MAX_WRAP_SIZE_BYTES {
        return Err(Error::Corrupted(
            "Unlock wrap exceeds its size limit".into(),
        ));
    }
    Ok(row.encode_to_vec())
}

fn password_record(config: &VaultConfig) -> Result<Option<LocalUnlockSource>> {
    if config.password_wrap.is_empty() {
        return Ok(None);
    }
    let mut password = config.clone();
    password.recovery_wrap.clear();
    password.recovery_pk = None;
    Ok(Some(LocalUnlockSource {
        source: Some(
            crate::core::wire::metadata_generated::local_unlock_source::Source::Password(
                password.password_source()?,
            ),
        ),
    }))
}
fn recovery_record(config: &VaultConfig) -> Result<Option<LocalUnlockSource>> {
    if config.recovery_wrap.is_empty() && config.recovery_pk.is_none() {
        return Ok(None);
    }
    let public_key = config
        .recovery_pk
        .as_ref()
        .ok_or_else(|| Error::Corrupted("Missing recovery wrap recipient".into()))?;
    let row = LocalUnlockSource {
        source: Some(
            crate::core::wire::metadata_generated::local_unlock_source::Source::Recovery(
                crate::core::wire::metadata_generated::LocalRecoveryUnlock {
                    recipient_public_key: Some(crate::core::wire::index::recipient_key_to_proto(
                        public_key,
                    )),
                    wrap: Some(crate::core::wire::index::sealed_box_to_proto(
                        &config.recovery_wrap,
                    )?),
                },
            ),
        ),
    };
    validate(RECOVERY_SOURCE_ID, &row)?;
    Ok(Some(row))
}

pub(super) fn read_config(store: &MetadataStore) -> Result<Option<VaultConfig>> {
    let tx = store
        .db
        .begin_read()
        .inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::MetadataReadTransaction,
                1,
            )
        })
        .map_err(db_error)?;
    let table = tx
        .open_table(Table::UnlockWraps.definition())
        .map_err(db_error)?;
    if table.is_empty().map_err(db_error)? {
        return Ok(None);
    }
    if table.len().map_err(db_error)? > MAX_UNLOCK_SOURCES as u64 {
        return Err(Error::Corrupted("Too many unlock sources".into()));
    }
    let mut password = None;
    let mut recovery = None;
    for entry in table.iter().map_err(db_error)? {
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
        let (id, value) = entry.map_err(db_error)?;
        let id = std::str::from_utf8(id.value())
            .map_err(|_| Error::Corrupted("Invalid unlock source identity".into()))?;
        if value.value().len() > MAX_WRAP_SIZE_BYTES {
            return Err(Error::Corrupted(
                "Unlock wrap exceeds its size limit".into(),
            ));
        }
        let row = decode_message::<LocalUnlockSource>(value.value())?;
        validate(id, &row)?;
        match row.source {
            Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Password(
                value,
            )) => {
                password = Some(VaultConfig::from_password_source(value)?);
            }
            Some(crate::core::wire::metadata_generated::local_unlock_source::Source::Recovery(
                value,
            )) => {
                recovery = Some(value);
            }
            Some(
                crate::core::wire::metadata_generated::local_unlock_source::Source::Symmetric(_),
            ) => {}
            None => return Err(Error::Corrupted("Unlock source branch is missing".into())),
        }
    }
    let parameters = Argon2Params::default();
    // Empty password framing explicitly means that source was removed. This
    // in-memory projection is never encoded as a VaultConfig.
    let mut config = password.unwrap_or_else(|| VaultConfig {
        password_wrap: Vec::new(),
        nonce: Vec::new(),
        salt: Vec::new(),
        argon2_m_cost: parameters.m_cost,
        argon2_t_cost: parameters.t_cost,
        argon2_parallelism: parameters.parallelism,
        encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
        kdf_algorithm: KdfAlgorithm::Argon2id,
        recovery_wrap: Vec::new(),
        recovery_pk: None,
    });
    if let Some(row) = recovery {
        let wrap = crate::core::wire::required(row.wrap, "recovery wrap")?;
        let recipient =
            crate::core::wire::required(row.recipient_public_key, "recovery recipient")?;
        config.recovery_wrap = crate::core::wire::index::sealed_box_from_proto(&wrap)?;
        config.recovery_pk = Some(crate::core::wire::index::recipient_key_from_proto(
            &recipient,
        )?);
    }
    Ok(Some(config))
}

pub(super) fn write_config(store: &MetadataStore, config: &VaultConfig) -> Result<()> {
    let password = password_record(config)?
        .map(|row| encode(PASSWORD_SOURCE_ID, &row))
        .transpose()?;
    let recovery = recovery_record(config)?
        .map(|row| encode(RECOVERY_SOURCE_ID, &row))
        .transpose()?;
    let reenables_recovery = recovery.is_some();
    let tx = store.unsealed_write()?;
    {
        let mut table = tx
            .open_table(Table::UnlockWraps.definition())
            .map_err(db_error)?;
        for (id, value) in [
            (PASSWORD_SOURCE_ID, password),
            (RECOVERY_SOURCE_ID, recovery),
        ] {
            if let Some(value) = value {
                table
                    .insert(id.as_bytes(), value.as_slice())
                    .map_err(db_error)?;
            } else {
                table.remove(id.as_bytes()).map_err(db_error)?;
            }
        }
        if table.is_empty().map_err(db_error)? {
            return Err(Error::InvalidConfig(
                "At least one unlock source is required".into(),
            ));
        }
    }
    if reenables_recovery {
        stage_recovery_policy(&tx, false)?;
    }
    tx.commit()
        .inspect(|_| {
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataCommit, 1)
        })
        .map_err(db_error)
}

/// Keep recovery-authority updates in their existing single metadata transaction.
pub(in crate::core) fn stage_config(tx: &WriteTx<'_>, config: &VaultConfig) -> Result<()> {
    let password = password_record(config)?
        .map(|row| encode(PASSWORD_SOURCE_ID, &row))
        .transpose()?;
    let recovery = recovery_record(config)?
        .map(|row| encode(RECOVERY_SOURCE_ID, &row))
        .transpose()?;
    let reenables_recovery = recovery.is_some();
    for (id, value) in [
        (PASSWORD_SOURCE_ID, password),
        (RECOVERY_SOURCE_ID, recovery),
    ] {
        if let Some(value) = value {
            tx.put_raw(Table::UnlockWraps, id.as_bytes(), &value)?;
        } else {
            tx.remove_raw(Table::UnlockWraps, id.as_bytes())?;
        }
    }
    if tx.range_raw(Table::UnlockWraps, &[], None, 1)?.is_empty() {
        return Err(Error::InvalidConfig(
            "At least one unlock source is required".into(),
        ));
    }
    if reenables_recovery {
        tx.put_raw(
            Table::Settings,
            UNLOCK_POLICY_KEY,
            &crate::core::wire::metadata_generated::LocalUnlockPolicy {
                recovery_disabled: false,
            }
            .encode_to_vec(),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod format_polish_tests {
    use super::*;

    #[test]
    fn format_polish_typed_unlock_source_requires_exactly_one_branch() -> Result<()> {
        let empty = LocalUnlockSource::default();
        assert!(validate("password", &empty).is_err());
        let conflicting = [0x0a, 0x00, 0x12, 0x00];
        assert!(decode_message::<LocalUnlockSource>(&conflicting).is_err());
        let unknown_only = [0xa0, 0x06, 0x01];
        assert!(decode_message::<LocalUnlockSource>(&unknown_only).is_err());
        Ok(())
    }
}
