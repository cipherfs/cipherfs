//! The single unified frame of every unsigned encrypted `k/` page (`CFSPAGE\n`).
//!
//! ```text
//! [0, 8)    "CFSPAGE\n"
//! [8, 12)   version      u32be(1)
//! [12, 28)  vault_id     VaultId16
//! [28, 32)  header_len   u32be(44)
//! [32, 76)  header44     u32be(epoch_hash_alg) ‖ key_epoch32 ‖ u32be(aead_alg) ‖ u32be(kind)
//! [76, 100) nonce24
//! [100, len) ciphertext ‖ tag16   (XChaCha20-Poly1305 under index_key(key_epoch))
//!
//! aad   = bytes[0, 76)
//! nonce = keyed_hash(index_key, "cipherfs page nonce v1" ‖ 0x00 ‖ aad ‖ plaintext)[0..24]
//! ```
//!
//! The whole object, frame included, is at most [`PAGE_MAX_BYTES`] (8 MiB).
//! The nonce rule is a writer policy: readers authenticate the stored nonce
//! without recomputing it.

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::core::index::{KeyEpoch, ObjectName, VaultId};
use crate::core::{Error, Result};

/// The sole magic of every `k/` page in format 1.
pub const PAGE_MAGIC: &[u8; 8] = b"CFSPAGE\n";
/// Largest page, frame and tag included (8 MiB).
pub const PAGE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Bytes before the fixed 44-byte header: magic (8), version (4), vault_id (16), and header length (4).
pub const PREFIX_BYTES: usize = 32;
/// Fixed header length of page layout version 1:
/// `u32be(epoch_hash_alg) ‖ key_epoch32 ‖ u32be(aead_alg) ‖ u32be(kind)`.
pub const HEADER_BYTES: usize = 44;
/// Authenticated prefix bytes before the 24-byte nonce (`32 + 44 = 76`).
pub const AAD_PREFIX_BYTES: usize = PREFIX_BYTES + HEADER_BYTES;
/// Total frame bytes around the plaintext: prefix (32), header (44), nonce (24), tag (16).
pub const OVERHEAD_BYTES: usize = AAD_PREFIX_BYTES + 24 + 16;
/// The only page layout version of format 1.
pub const VERSION: u32 = 1;
/// Epoch hash algorithm identifier (BLAKE3).
const EPOCH_HASH_ALGORITHM: u32 = 1;
/// AEAD algorithm identifier of XChaCha20-Poly1305.
const AEAD: u32 = 1;

/// Registered `CFSPAGE\n` page kinds, grouped by semantic family with headroom.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PageKind {
    /// Closed `CheckpointShardPayload` (checkpoint data family `1..=15`).
    Shard = 1,
    /// Closed `CheckpointCataloguePayload` (checkpoint data family `1..=15`).
    Catalogue = 2,
    /// Fixed-width `PageList` branch (page-list family `16..=31`).
    PageListBranch = 16,
    /// Compacted version-identity sorted data leaf (anchor-state family `32..=47`).
    CompactedData = 33,
    /// Head-version bitmap chunk over `Entries` (anchor-state family `32..=47`).
    HeadBitmap = 34,
    /// Retired-version bitmap chunk over `Entries` (anchor-state family `32..=47`).
    RetiredBitmap = 35,
    /// Released-pack bitmap chunk over `Locators` (anchor-state family `32..=47`).
    ReleasedBitmap = 36,
    /// Compacted dead-pack `PackId80` sorted data leaf (anchor-state family `32..=47`).
    CompactedPackData = 37,
    /// Length-prefixed signed `CFSSEGM\n` authority archive stream (archive family `48..=63`).
    AuthorityArchive = 48,
    /// Length-prefixed canonical `AnchorArchive` stream (archive family `48..=63`).
    AnchorArchive = 49,
    /// Sorted `PackId80` dead-packs reclamation leaf (reclamation family `64..=79`).
    DeadPacks = 64,
    /// Repacked-packs reclamation leaf (reclamation family `64..=79`).
    RepackedPacks = 65,
    /// Sorted binary `SupersededObjectRef` reclamation leaf (reclamation family `64..=79`).
    SupersededObjects = 66,
}

impl PageKind {
    /// Registered numeric identifier written in bytes `[72, 76)`.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// Decode a page kind code. `0` is corrupt; unknown nonzero codes are
    /// reported as [`Error::Unsupported`] for forward compatibility.
    pub fn from_code(code: u32) -> Result<Self> {
        match code {
            0 => Err(Error::Corrupted("Zero CFSPAGE kind".into())),
            1 => Ok(Self::Shard),
            2 => Ok(Self::Catalogue),
            16 => Ok(Self::PageListBranch),
            33 => Ok(Self::CompactedData),
            34 => Ok(Self::HeadBitmap),
            35 => Ok(Self::RetiredBitmap),
            36 => Ok(Self::ReleasedBitmap),
            37 => Ok(Self::CompactedPackData),
            48 => Ok(Self::AuthorityArchive),
            49 => Ok(Self::AnchorArchive),
            64 => Ok(Self::DeadPacks),
            65 => Ok(Self::RepackedPacks),
            66 => Ok(Self::SupersededObjects),
            other => Err(Error::Unsupported(format!(
                "Unsupported CFSPAGE kind {other}"
            ))),
        }
    }
}

/// Unauthenticated header fields extracted from a well-formed `CFSPAGE\n` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageHeader {
    /// Vault identity from `[12, 28)`.
    pub vault_id: VaultId,
    /// Epoch whose `index_key` encrypts this page.
    pub key_epoch: KeyEpoch,
    /// Kind of payload contained inside this page.
    pub kind: PageKind,
}

/// One authenticated `CFSPAGE\n` object.
pub struct OpenedPage {
    /// Authenticated header fields.
    pub header: PageHeader,
    /// Decrypted page payload.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// Nonce chosen by the writer.
    pub nonce: [u8; 24],
}

fn corrupted(what: &str) -> Error {
    Error::Corrupted(format!("Invalid {what} page frame"))
}

/// The writer's deterministic nonce for `plaintext` under `aad`.
pub fn derive_nonce(index_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> [u8; 24] {
    let mut hash = blake3::Hasher::new_keyed(index_key);
    hash.update(super::labels::PAGE_NONCE.as_bytes());
    hash.update(&[0]);
    hash.update(aad);
    hash.update(plaintext);
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&hash.finalize().as_bytes()[..24]);
    nonce
}

/// Total wire byte length of a sealed `CFSPAGE\n` carrying `plaintext_len` bytes.
pub fn sealed_len(plaintext_len: usize) -> usize {
    OVERHEAD_BYTES + plaintext_len
}

/// Seal one unified `CFSPAGE\n` object. `nonce` overrides the derived nonce
/// for exact reconstruction of a page whose writer chose another one.
pub fn seal_kind(
    vault: VaultId,
    epoch: KeyEpoch,
    kind: PageKind,
    index_key: &[u8; 32],
    plaintext: &[u8],
    nonce: Option<[u8; 24]>,
) -> Result<Vec<u8>> {
    let length = sealed_len(plaintext.len());
    if length > PAGE_MAX_BYTES {
        return Err(Error::Corrupted("Page exceeds 8 MiB".into()));
    }
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(PAGE_MAGIC);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.extend_from_slice(&vault.0);
    bytes.extend_from_slice(&(HEADER_BYTES as u32).to_be_bytes());
    bytes.extend_from_slice(&EPOCH_HASH_ALGORITHM.to_be_bytes());
    bytes.extend_from_slice(&epoch.0);
    bytes.extend_from_slice(&AEAD.to_be_bytes());
    bytes.extend_from_slice(&kind.code().to_be_bytes());
    let nonce = nonce.unwrap_or_else(|| derive_nonce(index_key, &bytes, plaintext));
    let ciphertext = XChaCha20Poly1305::new(index_key.into())
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: plaintext,
                aad: &bytes,
            },
        )
        .map_err(|_| Error::EncryptionError("Page encryption failed".into()))?;
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    Ok(bytes)
}

/// Inspect the unauthenticated `CFSPAGE\n` header before decryption so the
/// caller can look up `index_key(key_epoch)`.
///
/// Magic and version are checked before version-1 size or header-length bounds
/// so a higher page version with different limits always reports
/// [`Error::Unsupported`] rather than [`Error::Corrupted`]. An epoch hash
/// algorithm above 1 or an unknown nonzero `PageKind` also returns
/// [`Error::Unsupported`].
pub fn peek_header(bytes: &[u8]) -> Result<PageHeader> {
    if bytes.len() < 12 || &bytes[..8] != PAGE_MAGIC {
        return Err(corrupted("CFSPAGE"));
    }
    let version = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[8..12])?);
    crate::core::wire::require_container_version(version, VERSION, "page")?;
    if bytes.len() < OVERHEAD_BYTES || bytes.len() > PAGE_MAX_BYTES {
        return Err(corrupted("CFSPAGE"));
    }
    let vault_id = VaultId(crate::core::helpers::try_bytes_into(&bytes[12..28])?);
    let header_len =
        u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[28..32])?) as usize;
    if header_len != HEADER_BYTES {
        return Err(corrupted("CFSPAGE"));
    }
    let epoch_hash_alg = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[32..36])?);
    match epoch_hash_alg {
        0 => return Err(corrupted("CFSPAGE")),
        1 => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported CFSPAGE epoch hash algorithm {other}"
            )));
        }
    }
    let key_epoch = KeyEpoch(crate::core::helpers::try_bytes_into(&bytes[36..68])?);
    let aead_alg = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[68..72])?);
    match aead_alg {
        0 => return Err(corrupted("CFSPAGE")),
        AEAD => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported CFSPAGE AEAD algorithm {other}"
            )));
        }
    }
    let kind_code = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[72..76])?);
    let kind = PageKind::from_code(kind_code)?;
    Ok(PageHeader {
        vault_id,
        key_epoch,
        kind,
    })
}

/// Authenticate and decrypt one unified `CFSPAGE\n` object, requiring its
/// authenticated `vault_id` and `PageKind` to match.
pub fn open_kind(
    vault: VaultId,
    expected_kind: PageKind,
    bytes: &[u8],
    index_key: &[u8; 32],
) -> Result<OpenedPage> {
    let header = peek_header(bytes)?;
    if header.vault_id != vault {
        return Err(Error::Corrupted("CFSPAGE vault mismatch".into()));
    }
    if header.kind != expected_kind {
        return Err(Error::Corrupted("Unexpected CFSPAGE kind".into()));
    }
    let nonce: [u8; 24] =
        crate::core::helpers::try_bytes_into(&bytes[AAD_PREFIX_BYTES..AAD_PREFIX_BYTES + 24])?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new(index_key.into())
            .decrypt(
                crate::core::crypto::aead_nonce(&nonce)?,
                Payload {
                    msg: &bytes[AAD_PREFIX_BYTES + 24..],
                    aad: &bytes[..AAD_PREFIX_BYTES],
                },
            )
            .map_err(|_| Error::Corrupted("CFSPAGE authentication failed".into()))?,
    );
    Ok(OpenedPage {
        header,
        plaintext,
        nonce,
    })
}

/// Bytes of a binary page reference inside `PageListBranch` (`PageRef40`:
/// `u32be(hash_alg) ‖ hash32 ‖ u32be(length)`).
pub const REFERENCE_BYTES: usize = 40;

/// Append the fixed-width 40-byte reference of a `k/` page (`PageRef40`).
pub fn encode_reference(out: &mut Vec<u8>, page: &ObjectName) -> Result<()> {
    let ObjectName::CheckpointData { hash, len } = page else {
        return Err(Error::Corrupted(
            "A page reference names another object".into(),
        ));
    };
    if *len < OVERHEAD_BYTES as u64 || *len > PAGE_MAX_BYTES as u64 {
        return Err(Error::Corrupted("Invalid page reference length".into()));
    }
    out.extend_from_slice(&EPOCH_HASH_ALGORITHM.to_be_bytes());
    out.extend_from_slice(hash);
    out.extend_from_slice(&(*len as u32).to_be_bytes());
    Ok(())
}

/// Decode one 40-byte `k/` page reference (`PageRef40`).
/// A zero hash algorithm is [`Error::Corrupted`]; an unknown nonzero hash
/// algorithm is [`Error::Unsupported`].
pub fn decode_reference(bytes: &[u8]) -> Result<ObjectName> {
    if bytes.len() != REFERENCE_BYTES {
        return Err(Error::Corrupted("Truncated page reference".into()));
    }
    let hash_alg = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[..4])?);
    match hash_alg {
        0 => {
            return Err(Error::Corrupted(
                "Zero page reference hash algorithm".into(),
            ));
        }
        EPOCH_HASH_ALGORITHM => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported page reference hash algorithm {other}"
            )));
        }
    }
    let hash = crate::core::helpers::try_bytes_into(&bytes[4..36])?;
    let len = u64::from(u32::from_be_bytes(crate::core::helpers::try_bytes_into(
        &bytes[36..40],
    )?));
    if len < OVERHEAD_BYTES as u64 || len > PAGE_MAX_BYTES as u64 {
        return Err(Error::Corrupted("Invalid page reference length".into()));
    }
    Ok(ObjectName::CheckpointData { hash, len })
}

/// Split `count` 40-byte references off the front of `bytes`.
pub fn take_references(bytes: &[u8], count: usize) -> Result<(Vec<ObjectName>, &[u8])> {
    let size = count
        .checked_mul(REFERENCE_BYTES)
        .filter(|size| *size <= bytes.len())
        .ok_or_else(|| Error::Corrupted("Truncated page references".into()))?;
    let (references, rest) = bytes.split_at(size);
    Ok((
        references
            .chunks_exact(REFERENCE_BYTES)
            .map(decode_reference)
            .collect::<Result<_>>()?,
        rest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_are_fixed_width_and_bounded() -> Result<()> {
        let page = ObjectName::CheckpointData {
            hash: [9; 32],
            len: OVERHEAD_BYTES as u64 + 4,
        };
        let mut out = Vec::new();
        encode_reference(&mut out, &page)?;
        assert_eq!(out.len(), REFERENCE_BYTES);
        assert_eq!(REFERENCE_BYTES, 40);
        assert_eq!(decode_reference(&out)?, page);
        let mut zero_alg = out.clone();
        zero_alg[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            decode_reference(&zero_alg),
            Err(Error::Corrupted(_))
        ));
        let mut future_alg = out.clone();
        future_alg[..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            decode_reference(&future_alg),
            Err(Error::Unsupported(_))
        ));
        out.extend_from_slice(&[1; 3]);
        assert!(take_references(&out, 2).is_err());
        assert_eq!(take_references(&out, 1)?.1, &[1; 3]);
        for len in [0, OVERHEAD_BYTES as u64 - 1, PAGE_MAX_BYTES as u64 + 1] {
            let wrong = ObjectName::CheckpointData { hash: [9; 32], len };
            assert!(encode_reference(&mut Vec::new(), &wrong).is_err());
        }
        Ok(())
    }

    #[test]
    fn seal_and_open_round_trip_and_classify_unsupported_frames() -> Result<()> {
        let vault = VaultId([3; 16]);
        let epoch = KeyEpoch([5; 32]);
        let key = [7; 32];
        let bytes = seal_kind(vault, epoch, PageKind::HeadBitmap, &key, b"body", None)?;
        assert_eq!(bytes.len(), sealed_len(4));
        assert_eq!(OVERHEAD_BYTES, 116);

        let header = peek_header(&bytes)?;
        assert_eq!(header.vault_id, vault);
        assert_eq!(header.key_epoch, epoch);
        assert_eq!(header.kind, PageKind::HeadBitmap);

        let opened = open_kind(vault, PageKind::HeadBitmap, &bytes, &key)?;
        assert_eq!(opened.header, header);
        assert_eq!(&opened.plaintext[..], b"body");

        let again = seal_kind(
            vault,
            epoch,
            PageKind::HeadBitmap,
            &key,
            b"body",
            Some(opened.nonce),
        )?;
        assert_eq!(again, bytes);

        for index in 0..AAD_PREFIX_BYTES {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert!(
                open_kind(vault, PageKind::HeadBitmap, &changed, &key).is_err(),
                "{index}"
            );
        }
        assert!(open_kind(VaultId([4; 16]), PageKind::HeadBitmap, &bytes, &key).is_err());
        assert!(matches!(
            open_kind(vault, PageKind::RetiredBitmap, &bytes, &key),
            Err(Error::Corrupted(_))
        ));

        let mut later_version = bytes.clone();
        later_version[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            peek_header(&later_version),
            Err(Error::Unsupported(_))
        ));
        // Higher versions with smaller or larger sizes must still report Unsupported, not Corrupted.
        assert!(matches!(
            peek_header(&later_version[..20]),
            Err(Error::Unsupported(_))
        ));
        let mut oversized_v2 = vec![0u8; PAGE_MAX_BYTES + 1];
        oversized_v2[..8].copy_from_slice(PAGE_MAGIC);
        oversized_v2[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            peek_header(&oversized_v2),
            Err(Error::Unsupported(_))
        ));

        let mut unknown_kind = bytes.clone();
        unknown_kind[72..76].copy_from_slice(&99u32.to_be_bytes());
        assert!(matches!(
            peek_header(&unknown_kind),
            Err(Error::Unsupported(_))
        ));

        let mut zero_aead = bytes.clone();
        zero_aead[68..72].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(peek_header(&zero_aead), Err(Error::Corrupted(_))));
        let mut unknown_aead = bytes.clone();
        unknown_aead[68..72].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            peek_header(&unknown_aead),
            Err(Error::Unsupported(_))
        ));

        let mut unknown_hash_alg = bytes.clone();
        unknown_hash_alg[32..36].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            peek_header(&unknown_hash_alg),
            Err(Error::Unsupported(_))
        ));

        assert!(peek_header(&bytes[..OVERHEAD_BYTES - 1]).is_err());
        Ok(())
    }

    #[test]
    fn pages_are_bounded_at_eight_mib_including_the_frame() -> Result<()> {
        let key = [1; 32];
        let epoch = KeyEpoch([2; 32]);
        let fits = vec![0; PAGE_MAX_BYTES - OVERHEAD_BYTES];
        assert_eq!(
            seal_kind(VaultId([0; 16]), epoch, PageKind::Shard, &key, &fits, None)?.len(),
            PAGE_MAX_BYTES
        );
        let over = vec![0; PAGE_MAX_BYTES - OVERHEAD_BYTES + 1];
        assert!(seal_kind(VaultId([0; 16]), epoch, PageKind::Shard, &key, &over, None).is_err());
        Ok(())
    }
}
