//! Device-local sealing of database values and keyed lookup hashes.
//!
//! Keys come from a random per-device storage key, never from the vault key,
//! so a database copied to another device reveals neither names nor records.

use crate::core::crypto::memory::{LockedKey, RevocableKey};
use crate::core::crypto::{AlgorithmFamily, AlgorithmScope, EncryptionAlgorithm};
use crate::core::index::ObjectIdentityKey;
use crate::core::wire::{decode_message, ensure_usable, generated as pb};
use crate::core::{Error, Result};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use prost::Message;
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;

/// Value-sealing and lookup keys. Neither Debug nor Clone.
pub(in crate::core) struct LocalCrypto {
    seal_key_secret: std::sync::Arc<RevocableKey>,
    lookup_key_secret: LockedKey,
    object_identity_key: std::sync::OnceLock<ObjectIdentityKey>,
}

impl LocalCrypto {
    pub(in crate::core) fn derive(local_key: &[u8; 32]) -> Result<Self> {
        let seal = Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::LOCAL_SEAL,
            local_key,
        ));
        let lookup = Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::LOCAL_LOOKUP,
            local_key,
        ));
        Ok(Self {
            seal_key_secret: RevocableKey::new(&seal)?,
            lookup_key_secret: LockedKey::new(&lookup)?,
            object_identity_key: Default::default(),
        })
    }

    /// Independent audit worker capability, with no retained lookup key.
    pub(in crate::core) fn derive_audit(local_key: &[u8; 32]) -> Result<Self> {
        let seal = Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::LOCAL_SEAL,
            local_key,
        ));
        Ok(Self {
            seal_key_secret: RevocableKey::new(&seal)?,
            lookup_key_secret: LockedKey::new(&[0; 32])?,
            object_identity_key: Default::default(),
        })
    }

    pub(in crate::core) fn initialize_object_identity(&self, master: &[u8; 32]) -> Result<()> {
        if self.object_identity_key.get().is_none() {
            let key = ObjectIdentityKey::from_master(master)?;
            let _ = self.object_identity_key.set(key);
        }
        Ok(())
    }

    pub(in crate::core) fn object_identity_key(&self) -> Option<&ObjectIdentityKey> {
        self.object_identity_key.get()
    }

    pub(in crate::core) fn version_file(&self) -> crate::core::wire::VersionFile<'_> {
        self.object_identity_key().map_or(
            crate::core::wire::VersionFile::Missing,
            crate::core::wire::VersionFile::Key,
        )
    }

    /// Revocation waits only for the short key borrow during cipher construction.
    pub(in crate::core) fn revoke_audit(&self) {
        self.seal_key_secret.revoke();
    }

    /// Keyed hash of a domain-separated identity, used as a table key.
    pub(in crate::core) fn lookup(&self, domain: &str, identity: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.lookup_key_secret);
        hasher.update(&crate::core::helpers::length_u32be(domain.len()));
        hasher.update(domain.as_bytes());
        hasher.update(identity);
        *hasher.finalize().as_bytes()
    }

    pub(in crate::core) fn aad(table: &str, key: &[u8], algorithm: EncryptionAlgorithm) -> Vec<u8> {
        let mut aad = crate::core::format::labels::LOCAL_ROW.as_bytes().to_vec();
        aad.push(0);
        aad.extend_from_slice(&algorithm.id().to_be_bytes());
        aad.extend_from_slice(&crate::core::helpers::length_u32be(table.len()));
        aad.extend_from_slice(table.as_bytes());
        aad.extend_from_slice(&crate::core::helpers::length_u32be(key.len()));
        aad.extend_from_slice(key);
        aad
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(&self.seal_key_secret.borrow()?[..])
            .map_err(|_| Error::EncryptionError("Invalid local key".into()))
    }

    /// Seal a protobuf value bound to its table, key and explicit crypto metadata.
    pub(in crate::core) fn seal(&self, table: &str, key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_BYTES];
        crate::core::crypto::fill_random(&mut nonce)?;
        self.seal_with_nonce(table, key, value, &nonce)
    }

    fn seal_with_nonce(
        &self,
        table: &str,
        key: &[u8],
        value: &[u8],
        nonce: &[u8; NONCE_BYTES],
    ) -> Result<Vec<u8>> {
        let algorithm = EncryptionAlgorithm::XChaCha20Poly1305;
        ensure_usable(
            AlgorithmFamily::Aead,
            algorithm.id(),
            AlgorithmScope::LocalAead,
        )?;
        if value.len() > crate::core::index::segment::MAX_SEGMENT_BYTES - TAG_BYTES {
            return Err(Error::Corrupted(
                "Local record exceeds the size limit".into(),
            ));
        }
        let ciphertext = self
            .cipher()?
            .encrypt(
                crate::core::crypto::aead_nonce(nonce)?,
                Payload {
                    msg: value,
                    aad: &Self::aad(table, key, algorithm),
                },
            )
            .map_err(|_| Error::EncryptionError("Local record encryption failed".into()))?;
        let sealed = pb::AeadCiphertext {
            algorithm: algorithm.id() as i32,
            nonce: nonce.to_vec(),
            ciphertext,
        };
        if sealed.encoded_len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
            return Err(Error::Corrupted(
                "Local record exceeds the size limit".into(),
            ));
        }
        Ok(sealed.encode_to_vec())
    }

    /// A bounded negative equality probe over the existing canonical inline frame.
    /// The candidate uses the old nonce only in memory and is never published.
    /// A matching probe still requires opening and comparing the complete old value.
    pub(in crate::core) fn differs_from_probe(
        &self,
        table: &str,
        key: &[u8],
        value: &[u8],
        prefix: &[u8],
        suffix: &[u8],
        physical_bytes: usize,
    ) -> Result<bool> {
        // Canonical algorithm 1, followed by a 24-byte nonce. Other frames take
        // the full authenticated reader; this probe changes no wire encoding.
        if prefix.len() < 28 || prefix[..4] != [8, 1, 18, 24] || suffix.len() != TAG_BYTES {
            return Ok(false);
        }
        // A legal paged replacement may be larger than an inline AEAD frame
        // can seal. Size alone proves it differs; do not encrypt that candidate.
        if value.len() > physical_bytes {
            return Ok(true);
        }
        let nonce: [u8; NONCE_BYTES] = prefix[4..28]
            .try_into()
            .map_err(|_| Error::Corrupted("Invalid local nonce probe".into()))?;
        let candidate = Zeroizing::new(self.seal_with_nonce(table, key, value, &nonce)?);
        Ok(candidate.len() != physical_bytes
            || !candidate.starts_with(prefix)
            || &candidate[candidate.len() - TAG_BYTES..] != suffix)
    }

    /// Open only a tagged protobuf envelope; substitution between keys or tables fails.
    pub(in crate::core) fn open(
        &self,
        table: &str,
        key: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(member) = sealed.strip_prefix(super::checkpoint_pool_group::SEALED_MEMBER) {
            return super::checkpoint_pool_group::open_member(self, table, key, member);
        }
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataDecrypt, 1);
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::MetadataDecryptBytes,
            sealed.len() as u64,
        );
        let message: pb::AeadCiphertext = decode_message(sealed)?;
        let id = u32::try_from(message.algorithm)
            .map_err(|_| Error::Corrupted("Unknown local AEAD algorithm".into()))?;
        let algorithm = EncryptionAlgorithm::try_from(id)?;
        ensure_usable(
            AlgorithmFamily::Aead,
            algorithm.id(),
            AlgorithmScope::LocalAead,
        )?;
        if message.nonce.len() != NONCE_BYTES || message.ciphertext.len() < TAG_BYTES {
            return Err(Error::Corrupted("Invalid local record framing".into()));
        }
        let plaintext = self
            .cipher()?
            .decrypt(
                crate::core::crypto::aead_nonce(&message.nonce)?,
                Payload {
                    msg: &message.ciphertext,
                    aad: &Self::aad(table, key, algorithm),
                },
            )
            .map_err(|_| Error::Corrupted("Local record authentication failed".into()))?;
        Ok(Zeroizing::new(plaintext))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sealed_values_bind_table_and_key() {
        let crypto = LocalCrypto::derive(&[1; 32]).unwrap();
        let sealed = crypto.seal("files", b"k", b"value").unwrap();
        assert_eq!(
            crypto.open("files", b"k", &sealed).unwrap().as_slice(),
            b"value"
        );
        assert!(crypto.open("files", b"other", &sealed).is_err());
        assert!(crypto.open("paths", b"k", &sealed).is_err());
        assert!(
            LocalCrypto::derive(&[2; 32])
                .unwrap()
                .open("files", b"k", &sealed)
                .is_err()
        );
        assert_ne!(
            crypto.lookup(crate::core::format::labels::LOOKUP_PATH, b"a"),
            crypto.lookup(crate::core::format::labels::LOOKUP_DIRECTORY, b"a")
        );
        let domain = crate::core::format::labels::LOOKUP_PATH;
        let mut old_order = blake3::Hasher::new_keyed(&crypto.lookup_key_secret);
        old_order.update(&(domain.len() as u64).to_le_bytes());
        old_order.update(domain.as_bytes());
        old_order.update(b"a");
        assert_ne!(
            crypto.lookup(domain, b"a"),
            *old_order.finalize().as_bytes()
        );
    }

    #[test]
    fn equality_probe_only_rejects_changed_candidates_and_preserves_full_authentication()
    -> Result<()> {
        let crypto = LocalCrypto::derive(&[1; 32])?;
        let small = crypto.seal("settings", b"key", b"small")?;
        assert!(crypto.differs_from_probe(
            "settings",
            b"key",
            &vec![42; crate::core::index::segment::MAX_SEGMENT_BYTES],
            &small[..33],
            &small[small.len() - TAG_BYTES..],
            small.len()
        )?);
        for length in [0, 17, 127, 1024, 65537] {
            let value = vec![42; length];
            let sealed = crypto.seal("settings", b"key", &value)?;
            let prefix = &sealed[..33];
            let suffix = &sealed[sealed.len() - TAG_BYTES..];
            assert!(!crypto.differs_from_probe(
                "settings",
                b"key",
                &value,
                prefix,
                suffix,
                sealed.len()
            )?);
            assert!(crypto.differs_from_probe(
                "settings",
                b"key",
                &vec![43; length + 1],
                prefix,
                suffix,
                sealed.len()
            )?);
            assert!(crypto.differs_from_probe(
                "settings",
                b"other",
                &value,
                prefix,
                suffix,
                sealed.len()
            )?);
            assert!(crypto.differs_from_probe(
                "other",
                b"key",
                &value,
                prefix,
                suffix,
                sealed.len()
            )?);
            assert!(!crypto.differs_from_probe(
                "settings",
                b"key",
                &value,
                b"unsupported",
                suffix,
                sealed.len()
            )?);
            if length >= 127 {
                let mut corrupt = sealed.clone();
                corrupt[40] ^= 1;
                assert!(!crypto.differs_from_probe(
                    "settings",
                    b"key",
                    &value,
                    &corrupt[..33],
                    &corrupt[corrupt.len() - TAG_BYTES..],
                    corrupt.len()
                )?);
                assert!(crypto.open("settings", b"key", &corrupt).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn local_envelopes_reject_algorithm_nonce_and_positional_frame_changes() -> Result<()> {
        let crypto = LocalCrypto::derive(&[1; 32])?;
        let sealed = crypto.seal("files", b"k", b"synthetic value")?;
        let baseline: pb::AeadCiphertext = decode_message(&sealed)?;
        assert_eq!(
            baseline.algorithm,
            EncryptionAlgorithm::XChaCha20Poly1305.id() as i32
        );
        let mut nonce_tamper = baseline.clone();
        nonce_tamper.nonce[0] ^= 1;
        assert!(
            crypto
                .open("files", b"k", &nonce_tamper.encode_to_vec())
                .is_err()
        );
        for algorithm in [0, 2, 3, 99] {
            let mut changed = baseline.clone();
            changed.algorithm = algorithm;
            assert!(
                crypto
                    .open("files", b"k", &changed.encode_to_vec())
                    .is_err()
            );
        }
        let mut short_nonce = baseline.clone();
        short_nonce.nonce.pop();
        assert!(
            crypto
                .open("files", b"k", &short_nonce.encode_to_vec())
                .is_err()
        );
        let mut short_ciphertext = baseline.clone();
        short_ciphertext.ciphertext.truncate(15);
        assert!(
            crypto
                .open("files", b"k", &short_ciphertext.encode_to_vec())
                .is_err()
        );
        let mut native = baseline.nonce;
        native.extend_from_slice(&baseline.ciphertext);
        assert!(crypto.open("files", b"k", &native).is_err());
        let mut unknown = sealed;
        unknown.extend_from_slice(&[0xa0, 0x06, 7]);
        assert!(crypto.open("files", b"k", &unknown).is_err());
        Ok(())
    }
}
