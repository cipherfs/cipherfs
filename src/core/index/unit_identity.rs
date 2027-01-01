//! Plaintext-named content units and content encryption schemes.
//!
//! A unit is named by a keyed hash of its plaintext, so encrypting it again,
//! under another key epoch or another scheme, keeps its name and every version
//! that references it. The name key depends only on the master key and the
//! subtree; it never rotates with key epochs.

use super::{KeyEpoch, SubtreeId, VaultId};
use crate::core::crypto::memory::LockedKey;
use crate::core::format::labels;
use crate::core::{Error, Result};
use zeroize::Zeroizing;

/// A unit's identity: keyed BLAKE3 of its plaintext under `K_unit(S)`.
pub type UnitId = [u8; 32];

/// `K_unit_root`, derived from the genesis epoch key `K_0` alone.
pub struct UnitIdentityKey(LockedKey);

impl UnitIdentityKey {
    /// Derive `K_unit_root` from the 32-byte genesis epoch key `K_0`.
    pub fn from_master(genesis_epoch_key: &[u8; 32]) -> Result<Self> {
        let key = Zeroizing::new(blake3::derive_key(labels::UNIT_IDENTITY, genesis_epoch_key));
        Ok(Self(LockedKey::new(&key)?))
    }

    /// `K_unit(S)` of one subtree.
    pub fn subtree(&self, subtree: &SubtreeId) -> UnitSubtreeKey {
        UnitSubtreeKey(Zeroizing::new(self.subtree_key_bytes(subtree)))
    }

    /// The bytes of `K_unit(S)`, for a caller that keeps them revocable.
    pub(in crate::core) fn subtree_key_bytes(&self, subtree: &SubtreeId) -> [u8; 32] {
        subtree_key_from_root(&self.0, subtree)
    }

    /// The bytes of `K_unit_root`, for a caller that keeps them revocable
    /// and derives subtree keys later.
    pub(in crate::core) fn root_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.snapshot()
    }
}

/// `K_unit(S) = derive_key("cipherfs unit subtree v1", K_unit_root ‖ S)`.
pub(in crate::core) fn subtree_key_from_root(root: &[u8; 32], subtree: &SubtreeId) -> [u8; 32] {
    let mut input = Zeroizing::new([0; 48]);
    input[..32].copy_from_slice(root);
    input[32..].copy_from_slice(&subtree.0);
    blake3::derive_key(labels::UNIT_SUBTREE, &*input)
}

/// `K_unit(S)`: names the units of one subtree.
pub struct UnitSubtreeKey(Zeroizing<[u8; 32]>);

impl UnitSubtreeKey {
    /// A key used directly, such as a device-local identity key.
    pub(in crate::core) fn from_bytes(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// The identity of one plaintext unit.
    pub fn unit_id(&self, plaintext: &[u8]) -> UnitId {
        *blake3::keyed_hash(&self.0, plaintext).as_bytes()
    }
}

/// A complete content encryption construction: key derivation, nonce, tag,
/// AAD layout and how the plaintext is encoded before encryption. A scheme
/// names all of them; nothing else varies.
///
/// Every positive 31-bit number is a scheme a record may carry. A number
/// this build does not know is kept as it is: the record stays valid and its
/// copies are simply not opened here. Numbers are never reused.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct ContentScheme(u32);

impl ContentScheme {
    /// XChaCha20-Poly1305 with a random 24-byte nonce prefixed to the
    /// ciphertext, a per-unit BLAKE3-derived key and a 16-byte tag, around
    /// the plaintext itself.
    pub const V1: Self = Self(1);

    /// The same construction around one Zstandard frame of the plaintext
    /// instead of the plaintext (FORMAT 6.8).
    pub const V2: Self = Self(2);

    /// The scheme new content is written with.
    pub const CURRENT: Self = Self::V1;

    /// Every scheme this build opens, in the order a copy that states no
    /// encryption is tried.
    pub const OPENED: [Self; 2] = [Self::V1, Self::V2];

    /// The largest number a scheme may have.
    pub const MAX_CODE: u32 = 0x7fff_ffff;

    /// Registered numeric identifier.
    pub fn code(self) -> u32 {
        self.0
    }

    /// The scheme a record names: any number from 1 to [`Self::MAX_CODE`],
    /// known to this build or not. Zero and larger numbers are invalid.
    pub fn from_code(code: u32) -> Result<Self> {
        if (1..=Self::MAX_CODE).contains(&code) {
            Ok(Self(code))
        } else {
            Err(Error::Corrupted(format!(
                "Invalid content encryption scheme {code}"
            )))
        }
    }

    /// Whether this build opens copies under the scheme.
    pub fn is_opened(self) -> bool {
        Self::OPENED.contains(&self)
    }

    /// Bytes the scheme adds around its encoded plaintext: nonce and tag.
    /// Every scheme this build knows stores the same 40 bytes.
    pub fn overhead_bytes(self) -> u64 {
        u64::from(super::PACKED_UNIT_OVERHEAD_BYTES)
    }
}

/// Registered identifier of the hash algorithm that names key epochs (BLAKE3).
pub const EPOCH_ID_ALGORITHM: u32 = 1;
/// Registered identifier of the hash algorithm that names units (BLAKE3).
pub const UNIT_ID_ALGORITHM: u32 = 1;

/// Intermediate per-epoch subtree key:
/// `K_epoch_sub = derive_key("cipherfs epoch subtree v1", K ‖ S)`.
pub fn epoch_subtree_key(epoch_key: &[u8; 32], subtree: &SubtreeId) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0u8; 48]);
    input[..32].copy_from_slice(epoch_key);
    input[32..].copy_from_slice(&subtree.0);
    Zeroizing::new(blake3::derive_key(labels::EPOCH_SUBTREE, &*input))
}

/// The key one unit is encrypted under:
/// `derive_key("cipherfs unit key v1", K_epoch_sub ‖ u32be(scheme) ‖ u32be(1) ‖ unit_id32)`.
pub fn unit_key(
    scheme: ContentScheme,
    epoch_key: &[u8; 32],
    subtree: &SubtreeId,
    unit: &UnitId,
) -> Zeroizing<[u8; 32]> {
    let sub = epoch_subtree_key(epoch_key, subtree);
    let mut input = Zeroizing::new(Vec::with_capacity(32 + 4 + 4 + 32));
    input.extend_from_slice(&*sub);
    input.extend_from_slice(&scheme.code().to_be_bytes());
    input.extend_from_slice(&UNIT_ID_ALGORITHM.to_be_bytes());
    input.extend_from_slice(unit);
    Zeroizing::new(blake3::derive_key(labels::UNIT_KEY, &input))
}

/// AAD binding a unit's ciphertext to its scheme, vault, subtree, typed key
/// epoch (`u32be(1) ‖ epoch32`) and typed unit identity (`u32be(1) ‖ unit32`).
/// It carries no length: the identity commits to the plaintext.
pub fn unit_aad(
    scheme: ContentScheme,
    vault: &VaultId,
    subtree: &SubtreeId,
    epoch: &KeyEpoch,
    unit: &UnitId,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(labels::UNIT_DATA.len() + 1 + 4 + 16 + 16 + 4 + 32 + 4 + 32);
    aad.extend_from_slice(labels::UNIT_DATA.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&scheme.code().to_be_bytes());
    aad.extend_from_slice(&vault.0);
    aad.extend_from_slice(&subtree.0);
    aad.extend_from_slice(&EPOCH_ID_ALGORITHM.to_be_bytes());
    aad.extend_from_slice(&epoch.0);
    aad.extend_from_slice(&UNIT_ID_ALGORITHM.to_be_bytes());
    aad.extend_from_slice(unit);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_is_named_by_its_plaintext_and_subtree_only() -> Result<()> {
        let key = UnitIdentityKey::from_master(&[7; 32])?;
        let root = key.subtree(&SubtreeId::ROOT);
        let other = key.subtree(&SubtreeId([1; 16]));
        assert_eq!(root.unit_id(b"photo"), root.unit_id(b"photo"));
        assert_ne!(root.unit_id(b"photo"), root.unit_id(b"photo!"));
        assert_ne!(root.unit_id(b"photo"), other.unit_id(b"photo"));
        let rotated = UnitIdentityKey::from_master(&[8; 32])?;
        assert_ne!(
            root.unit_id(b"photo"),
            rotated.subtree(&SubtreeId::ROOT).unit_id(b"photo")
        );
        Ok(())
    }

    #[test]
    fn the_unit_key_and_aad_bind_every_input() {
        let unit = [3; 32];
        let base = unit_key(ContentScheme::V1, &[1; 32], &SubtreeId::ROOT, &unit);
        assert_ne!(
            *base,
            *unit_key(ContentScheme::V1, &[2; 32], &SubtreeId::ROOT, &unit)
        );
        assert_ne!(
            *base,
            *unit_key(ContentScheme::V1, &[1; 32], &SubtreeId([1; 16]), &unit)
        );
        assert_ne!(
            *base,
            *unit_key(ContentScheme::V1, &[1; 32], &SubtreeId::ROOT, &[4; 32])
        );
        let aad = unit_aad(
            ContentScheme::V1,
            &VaultId([5; 16]),
            &SubtreeId::ROOT,
            &KeyEpoch([6; 32]),
            &unit,
        );
        let epoch_alg_offset = labels::UNIT_DATA.len() + 1 + 4 + 16 + 16;
        assert_eq!(
            &aad[epoch_alg_offset..epoch_alg_offset + 4],
            &EPOCH_ID_ALGORITHM.to_be_bytes()
        );
        assert_eq!(
            aad.len(),
            labels::UNIT_DATA.len() + 1 + 4 + 16 + 16 + 4 + 32 + 4 + 32
        );
        for changed in [
            unit_aad(
                ContentScheme::V1,
                &VaultId([9; 16]),
                &SubtreeId::ROOT,
                &KeyEpoch([6; 32]),
                &unit,
            ),
            unit_aad(
                ContentScheme::V1,
                &VaultId([5; 16]),
                &SubtreeId([1; 16]),
                &KeyEpoch([6; 32]),
                &unit,
            ),
            unit_aad(
                ContentScheme::V1,
                &VaultId([5; 16]),
                &SubtreeId::ROOT,
                &KeyEpoch([7; 32]),
                &unit,
            ),
            unit_aad(
                ContentScheme::V1,
                &VaultId([5; 16]),
                &SubtreeId::ROOT,
                &KeyEpoch([6; 32]),
                &[4; 32],
            ),
        ] {
            assert_ne!(aad, changed);
        }
        assert_eq!(ContentScheme::from_code(1).ok(), Some(ContentScheme::V1));
        // A number this build does not know stays the number it is.
        for code in [99, ContentScheme::MAX_CODE] {
            let scheme = ContentScheme::from_code(code).ok();
            assert_eq!(scheme.map(ContentScheme::code), Some(code));
            assert_eq!(scheme.map(ContentScheme::is_opened), Some(false));
        }
        for code in [0, ContentScheme::MAX_CODE + 1, u32::MAX] {
            assert!(ContentScheme::from_code(code).is_err());
        }
    }
}
