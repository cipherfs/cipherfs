//! Universal 80-byte prefix of every signed store object: segments (`CFSSEGM\n`),
//! checkpoint manifests (`CFSCMAN\n`), recovery objects (`CFSRCVR\n`), stop
//! notices (`CFSSTOP\n`) and access-audit segments (`CFSAUDT\n`).
//!
//! ```text
//! prefix   = magic8 ‖ u32be(format) ‖ VaultId16 ‖ u32be(signer_id_type) ‖ signer32
//!            ‖ u64be(sequence) ‖ u32be(signature_algorithm) ‖ u32be(h)
//!
//! Epoch-encrypted (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n`, h = 40):
//!   rest   = u32be(1) ‖ key_epoch32 ‖ u32be(1)
//!   object = prefix ‖ rest ‖ nonce24 ‖ ciphertext ‖ tag16 ‖ signature64
//!   aad    = bytes[0, 120)
//!
//! Recovery object (`CFSRCVR\n`, sequence = epoch_generation >= 1, h = 0):
//!   object = prefix ‖ canonical RecoveryPayload ‖ signature64
//!
//! Format-1 stop notice (`CFSSTOP\n`, sequence = anchor_height >= 1, h = 40, 184 B):
//!   rest   = u32be(1) ‖ candidate32 ‖ u32be(required_format)
//!   object = prefix ‖ rest ‖ signature64
//! ```
//!
//! The 80-byte prefix keeps its layout across wire formats and shares its first
//! 28 bytes (`magic8 ‖ u32be(num) ‖ VaultId16`) with `CFSPAGE\n`. If a store object
//! passes its canonical name BLAKE3 and length check, has a known signed magic,
//! and declares `format > 1`, `signer_id_type > 1`, or `signature_algorithm > 1`,
//! readers report [`Error::Unsupported`] rather than [`Error::Corrupted`].
//!
//! **Barrier safety:** Only an object whose outer signature verifies under a
//! supported algorithm and an authorized member may write a persistent local
//! `FormatBlock`. An unverified unknown-algorithm object must never lock a
//! local database.

use crate::core::index::{DeviceId, KeyEpoch, VaultId};
use crate::core::{Error, Result};
use std::ops::Range;

/// Magic of an encrypted, signed index segment (`i/`).
pub const SEGMENT_MAGIC: &[u8; 8] = b"CFSSEGM\n";
/// Magic of an encrypted, signed checkpoint manifest (`c/`).
pub const CHECKPOINT_MANIFEST_MAGIC: &[u8; 8] = b"CFSCMAN\n";
/// Magic of a signed recovery object (`r/`).
pub const RECOVERY_MAGIC: &[u8; 8] = b"CFSRCVR\n";
/// Magic of a signed format stop notice (`u/`).
pub const STOP_NOTICE_MAGIC: &[u8; 8] = b"CFSSTOP\n";
/// Magic of an encrypted, signed access-audit segment (`a/`).
pub const AUDIT_MAGIC: &[u8; 8] = b"CFSAUDT\n";

/// Format 1 wire format number.
pub const FORMAT_V1: u32 = 1;
/// `signer_id_type = 1`: 32-byte `DeviceId` equals the device's Ed25519 public key.
pub const SIGNER_ID_ED25519: u32 = 1;
/// `signature_algorithm = 1`: pure Ed25519 (RFC 8032, 64-byte trailing signature).
pub const SIGNATURE_ALG_ED25519: u32 = 1;
/// Length of an Ed25519 trailing signature in bytes.
pub const SIGNATURE_BYTES_ED25519: usize = 64;
/// Hash algorithm identifier for BLAKE3.
pub const HASH_ALG_BLAKE3: u32 = 1;
/// AEAD algorithm identifier for XChaCha20-Poly1305.
pub const AEAD_ALG_XCHACHA20POLY1305: u32 = 1;

/// Magic byte range.
pub const MAGIC: Range<usize> = 0..8;
/// Offset of the wire format number.
pub const FORMAT: usize = 8;
/// The 16-byte vault identity, identical to `CFSPAGE\n[12, 28)`.
pub const VAULT_ID: Range<usize> = 12..28;
/// Offset of `signer_id_type` (format 1: `1` = Ed25519 public key).
pub const SIGNER_ID_TYPE: usize = 28;
/// Alias for [`SIGNER_ID_TYPE`].
pub const PUBLIC_KEY_ALGORITHM: usize = SIGNER_ID_TYPE;
/// The signer's permanent 32-byte `DeviceId`.
pub const SIGNER: Range<usize> = 32..64;
/// The signer's sequence (`seq`, `publication_seq`, `epoch_generation`, or `anchor_height`).
pub const SEQUENCE: Range<usize> = 64..72;
/// Offset of the signature algorithm.
pub const SIGNATURE_ALGORITHM: usize = 72;
/// Offset of `h`, the length of the format-specific rest of the header.
pub const REST_LENGTH: usize = 76;
/// Fixed-width prefix shared by every signed object across wire formats.
pub const PREFIX_BYTES: usize = 80;

/// Length of the format-1 rest-of-header for epoch-encrypted objects (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n`).
pub const EPOCH_REST_BYTES: u32 = 40;
/// Alias for [`EPOCH_REST_BYTES`].
pub const REST_BYTES: u32 = EPOCH_REST_BYTES;
/// Length of the format-1 rest-of-header for recovery objects (`CFSRCVR\n`).
pub const RECOVERY_REST_BYTES: u32 = 0;
/// Length of the format-1 rest-of-header for stop notices (`CFSSTOP\n`).
pub const STOP_NOTICE_REST_BYTES: u32 = 40;
/// Exact total wire length of a format-1 stop notice (`80 + 40 + 64 = 184` bytes, `000000b8`).
pub const STOP_NOTICE_BYTES: usize =
    PREFIX_BYTES + STOP_NOTICE_REST_BYTES as usize + SIGNATURE_BYTES_ED25519;

/// Offset of the epoch hash algorithm in epoch-encrypted objects (format 1).
pub const EPOCH_HASH_ALGORITHM: usize = 80;
/// The 32-byte key epoch identity in epoch-encrypted objects (format 1).
pub const EPOCH: Range<usize> = 84..116;
/// Offset of the AEAD algorithm in epoch-encrypted objects (format 1).
pub const AEAD_ALGORITHM: usize = 116;
/// Associated data length: every byte before the nonce in epoch-encrypted objects (format 1).
pub const AAD_BYTES: usize = 120;
/// The 24-byte nonce in epoch-encrypted objects (format 1).
pub const NONCE: Range<usize> = 120..144;
/// Bytes before ciphertext in epoch-encrypted objects (format 1).
pub const HEADER_BYTES: usize = 144;
/// Minimum valid byte length of a format-1 epoch-encrypted signed object:
/// `144` header + `16` Poly1305 tag + `64` Ed25519 signature = `224` bytes.
pub const MIN_EPOCH_SIGNED_BYTES: usize = HEADER_BYTES + 16 + SIGNATURE_BYTES_ED25519;

/// Candidate hash algorithm offset inside a format-1 stop notice's rest-of-header.
pub const STOP_NOTICE_CANDIDATE_HASH_ALGORITHM: usize = 80;
/// Candidate digest range inside a format-1 stop notice's rest-of-header.
pub const STOP_NOTICE_CANDIDATE: Range<usize> = 84..116;
/// `required_format` offset inside a format-1 stop notice's rest-of-header.
pub const STOP_NOTICE_REQUIRED_FORMAT: usize = 116;

/// Parsed universal 80-byte signed-object prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedPrefix {
    /// 8-byte object magic.
    pub magic: [u8; 8],
    /// Wire format number (`>= 1`).
    pub format: u32,
    /// 16-byte vault identity from `[12, 28)`.
    pub vault_id: VaultId,
    /// Signer identifier type (`1` = Ed25519 public key).
    pub signer_id_type: u32,
    /// Signer's permanent 32-byte `DeviceId`.
    pub signer: DeviceId,
    /// Object sequence (`>= 1`).
    pub sequence: u64,
    /// Trailing signature algorithm (`1` = Ed25519).
    pub signature_algorithm: u32,
    /// Byte length `h` of the format-specific rest-of-header.
    pub rest_length: u32,
}

impl SignedPrefix {
    /// Whether this build knows how to verify the trailing signature directly.
    ///
    /// Only when this is `true` and the signature verifies under an authorized
    /// member may a higher `format` create a persistent local `FormatBlock`.
    pub fn can_verify_signature_locally(&self) -> bool {
        self.signer_id_type == SIGNER_ID_ED25519
            && self.signature_algorithm == SIGNATURE_ALG_ED25519
    }

    /// Require format 1 and supported format-1 signer/signature algorithms.
    /// Higher versions or unknown nonzero algorithm identifiers return
    /// [`Error::Unsupported`].
    pub fn ensure_format_one(&self) -> Result<()> {
        if self.format > FORMAT_V1 {
            return Err(Error::Unsupported(format!(
                "Unsupported signed wire format {}",
                self.format
            )));
        }
        if self.signer_id_type > SIGNER_ID_ED25519 {
            return Err(Error::Unsupported(format!(
                "Unsupported signer identifier type {}",
                self.signer_id_type
            )));
        }
        if self.signature_algorithm > SIGNATURE_ALG_ED25519 {
            return Err(Error::Unsupported(format!(
                "Unsupported signature algorithm {}",
                self.signature_algorithm
            )));
        }
        Ok(())
    }
}

/// Write the universal 80-byte signed prefix using format-1 Ed25519 identifiers.
pub fn write_prefix(
    magic: &[u8; 8],
    format: u32,
    vault_id: VaultId,
    signer: &DeviceId,
    sequence: u64,
    rest_length: u32,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PREFIX_BYTES);
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&format.to_be_bytes());
    bytes.extend_from_slice(&vault_id.0);
    bytes.extend_from_slice(&SIGNER_ID_ED25519.to_be_bytes());
    bytes.extend_from_slice(&signer.0);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&SIGNATURE_ALG_ED25519.to_be_bytes());
    bytes.extend_from_slice(&rest_length.to_be_bytes());
    bytes
}

/// Write the 144-byte format-1 header of an epoch-encrypted signed object
/// (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n`), ending with `nonce`.
pub fn write_epoch_header(
    magic: &[u8; 8],
    format: u32,
    vault_id: VaultId,
    signer: &DeviceId,
    seq: u64,
    epoch: &KeyEpoch,
    nonce: &[u8; 24],
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_BYTES);
    bytes.extend_from_slice(&write_prefix(
        magic,
        format,
        vault_id,
        signer,
        seq,
        EPOCH_REST_BYTES,
    ));
    bytes.extend_from_slice(&HASH_ALG_BLAKE3.to_be_bytes());
    bytes.extend_from_slice(&epoch.0);
    bytes.extend_from_slice(&AEAD_ALG_XCHACHA20POLY1305.to_be_bytes());
    bytes.extend_from_slice(nonce);
    bytes
}

/// Alias for [`write_epoch_header`].
pub fn write(
    magic: &[u8; 8],
    format: u32,
    vault_id: VaultId,
    signer: &DeviceId,
    seq: u64,
    epoch: &KeyEpoch,
    nonce: &[u8; 24],
) -> Vec<u8> {
    write_epoch_header(magic, format, vault_id, signer, seq, epoch, nonce)
}

/// Write the 80-byte format-1 prefix of a signed recovery object (`CFSRCVR\n`).
/// `epoch_generation` must be `>= 1` and `h = 0`.
pub fn write_recovery_prefix(
    format: u32,
    vault_id: VaultId,
    signer: &DeviceId,
    epoch_generation: u64,
) -> Vec<u8> {
    write_prefix(
        RECOVERY_MAGIC,
        format,
        vault_id,
        signer,
        epoch_generation,
        RECOVERY_REST_BYTES,
    )
}

/// Parsed format-1 epoch-encrypted signed header (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedEpochHeader {
    /// Universal 80-byte signed prefix.
    pub prefix: SignedPrefix,
    /// 32-byte key-epoch identity from `[84, 116)`.
    pub key_epoch: KeyEpoch,
    /// 24-byte AEAD nonce from `[120, 144)`.
    pub nonce: [u8; 24],
}

/// Parsed format-1 `CFSSTOP\n` stop notice (184 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedStopNotice {
    /// Universal 80-byte signed prefix (`sequence` is `anchor_height >= 1`).
    pub prefix: SignedPrefix,
    /// Vault identity from `prefix.vault_id` (`[12, 28)`).
    pub vault_id: VaultId,
    /// Admitted anchor candidate identity from `[84, 116)`.
    pub candidate_hash: [u8; 32],
    /// Minimum required wire format from `[116, 120)` (`>= 2`).
    pub required_format: u32,
}

/// Write the 120-byte signed body of a format-1 stop notice (`CFSSTOP\n`):
/// 80-byte prefix (`format = 1`, `vault_id`, `sequence = anchor_height`, `h = 40`)
/// plus `u32be(1) ‖ candidate32 ‖ u32be(required_format)`.
/// Appending the 64-byte Ed25519 signature yields the 184-byte stop notice.
pub fn write_stop_notice_prefix(
    signer: &DeviceId,
    anchor_height: u64,
    vault: VaultId,
    candidate_hash: &[u8; 32],
    required_format: u32,
) -> Result<Vec<u8>> {
    if anchor_height == 0 || required_format <= FORMAT_V1 {
        return Err(Error::InvalidConfig(
            "Stop notice requires anchor_height >= 1 and required_format >= 2".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(PREFIX_BYTES + STOP_NOTICE_REST_BYTES as usize);
    bytes.extend_from_slice(&write_prefix(
        STOP_NOTICE_MAGIC,
        FORMAT_V1,
        vault,
        signer,
        anchor_height,
        STOP_NOTICE_REST_BYTES,
    ));
    bytes.extend_from_slice(&HASH_ALG_BLAKE3.to_be_bytes());
    bytes.extend_from_slice(candidate_hash);
    bytes.extend_from_slice(&required_format.to_be_bytes());
    Ok(bytes)
}

/// Parse and classify the 144-byte format-1 header of an epoch-encrypted signed
/// object (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n`).
///
/// Format, signer-ID type, signature algorithm, epoch hash algorithm or AEAD
/// algorithm values above 1 return [`Error::Unsupported`]; zeros, wrong magic,
/// wrong `h`, or truncated objects (`< 224` bytes) return [`Error::Corrupted`].
pub fn parse_epoch_header(bytes: &[u8], expected_magic: &[u8; 8]) -> Result<ParsedEpochHeader> {
    let prefix = parse_prefix(bytes, expected_magic)?;
    check_rest_length(bytes)?;
    if bytes.len() < MIN_EPOCH_SIGNED_BYTES {
        return Err(Error::Corrupted(
            "Truncated epoch-encrypted signed object".into(),
        ));
    }
    match u32_at(bytes, EPOCH_HASH_ALGORITHM)? {
        0 => return Err(Error::Corrupted("Zero epoch hash algorithm".into())),
        HASH_ALG_BLAKE3 => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported epoch hash algorithm {other}"
            )));
        }
    }
    match u32_at(bytes, AEAD_ALGORITHM)? {
        0 => return Err(Error::Corrupted("Zero AEAD algorithm".into())),
        AEAD_ALG_XCHACHA20POLY1305 => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported AEAD algorithm {other}"
            )));
        }
    }
    let key_epoch = KeyEpoch(crate::core::helpers::try_bytes_into(&bytes[EPOCH])?);
    let nonce = crate::core::helpers::try_bytes_into(&bytes[NONCE])?;
    Ok(ParsedEpochHeader {
        prefix,
        key_epoch,
        nonce,
    })
}

/// Parse a format-1 `CFSSTOP\n` stop notice without verifying its signature
/// (callers must verify the Ed25519 signature over `bytes[..120]` and authorize
/// `prefix.signer` against the admitted anchor chain's `required_signers`).
///
/// Prefix `format > 1`, `signer_id_type > 1`, `signature_algorithm > 1`, or
/// `candidate_hash_alg > 1` return [`Error::Unsupported`] (which `u/` readers
/// skip without error).
pub fn parse_stop_notice(bytes: &[u8]) -> Result<ParsedStopNotice> {
    let prefix = parse_prefix(bytes, STOP_NOTICE_MAGIC)?;
    check_rest_length_for(bytes, STOP_NOTICE_REST_BYTES)?;
    if bytes.len() != STOP_NOTICE_BYTES {
        return Err(Error::Corrupted(
            "Invalid format-1 stop notice length".into(),
        ));
    }
    match u32_at(bytes, STOP_NOTICE_CANDIDATE_HASH_ALGORITHM)? {
        0 => {
            return Err(Error::Corrupted(
                "Zero stop notice candidate hash algorithm".into(),
            ));
        }
        HASH_ALG_BLAKE3 => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported stop notice candidate hash algorithm {other}"
            )));
        }
    }
    let required_format = u32_at(bytes, STOP_NOTICE_REQUIRED_FORMAT)?;
    if required_format <= FORMAT_V1 {
        return Err(Error::Corrupted(
            "Stop notice required_format must be at least 2".into(),
        ));
    }
    Ok(ParsedStopNotice {
        vault_id: prefix.vault_id,
        prefix,
        candidate_hash: crate::core::helpers::try_bytes_into(&bytes[STOP_NOTICE_CANDIDATE])?,
        required_format,
    })
}

/// Parse the 80-byte prefix without rejecting `format > 1` or unknown nonzero
/// algorithm IDs. Zero values for `format`, `signer_id_type`, `sequence` or
/// `signature_algorithm`, wrong magic, or truncated input return [`Error::Corrupted`].
///
/// Callers reading from a store must verify the canonical object name's BLAKE3
/// and length first so corrupted transport bytes are never misclassified as
/// unsupported.
pub fn parse_prefix_raw(bytes: &[u8], expected_magic: &[u8; 8]) -> Result<SignedPrefix> {
    if bytes.len() < PREFIX_BYTES || &bytes[MAGIC] != expected_magic {
        return Err(Error::Corrupted("Invalid signed object prefix".into()));
    }
    let format = u32_at(bytes, FORMAT)?;
    let vault_id = VaultId(crate::core::helpers::try_bytes_into(&bytes[VAULT_ID])?);
    let signer_id_type = u32_at(bytes, SIGNER_ID_TYPE)?;
    let signer = DeviceId(crate::core::helpers::try_bytes_into(&bytes[SIGNER])?);
    let sequence = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[SEQUENCE])?);
    let signature_algorithm = u32_at(bytes, SIGNATURE_ALGORITHM)?;
    let rest_length = u32_at(bytes, REST_LENGTH)?;
    if format == 0 || signer_id_type == 0 || sequence == 0 || signature_algorithm == 0 {
        return Err(Error::Corrupted(
            "Zero format, sequence, or algorithm in signed prefix".into(),
        ));
    }
    Ok(SignedPrefix {
        magic: *expected_magic,
        format,
        vault_id,
        signer_id_type,
        signer,
        sequence,
        signature_algorithm,
        rest_length,
    })
}

/// Parse the 80-byte prefix and require format 1 and Ed25519 identifiers,
/// returning [`Error::Unsupported`] for higher versions or unknown nonzero
/// algorithms.
pub fn parse_prefix(bytes: &[u8], expected_magic: &[u8; 8]) -> Result<SignedPrefix> {
    let prefix = parse_prefix_raw(bytes, expected_magic)?;
    prefix.ensure_format_one()?;
    Ok(prefix)
}

/// The `u32be` at `at`; returns [`Error::Corrupted`] when truncated.
pub fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(crate::core::helpers::try_bytes_into(
        bytes
            .get(at..at + 4)
            .ok_or_else(|| Error::Corrupted("Truncated signed header".into()))?,
    )?))
}

/// Check `h` against the expected format-1 rest length for a specific signed object kind.
/// For `format > 1`, verifies only that `PREFIX_BYTES + h` fits inside `bytes`.
pub fn check_rest_length_for(bytes: &[u8], expected_format_one_rest: u32) -> Result<()> {
    let format = u32_at(bytes, FORMAT)?;
    let rest = u32_at(bytes, REST_LENGTH)?;
    if format == FORMAT_V1 && rest != expected_format_one_rest {
        return Err(Error::Corrupted("Invalid signed header length".into()));
    }
    let end = PREFIX_BYTES
        .checked_add(rest as usize)
        .ok_or_else(|| Error::Corrupted("Signed header length overflow".into()))?;
    if end > bytes.len() {
        return Err(Error::Corrupted("Truncated signed header rest".into()));
    }
    Ok(())
}

/// Check `h` for an epoch-encrypted signed object (`EPOCH_REST_BYTES = 40`).
pub fn check_rest_length(bytes: &[u8]) -> Result<()> {
    check_rest_length_for(bytes, EPOCH_REST_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_header_offsets_and_rest_checks_match_format_one() -> Result<()> {
        let vault = VaultId([4; 16]);
        let header = write_epoch_header(
            SEGMENT_MAGIC,
            FORMAT_V1,
            vault,
            &DeviceId([7; 32]),
            9,
            &KeyEpoch([5; 32]),
            &[3; 24],
        );
        assert_eq!(header.len(), HEADER_BYTES);
        let prefix = parse_prefix(&header, SEGMENT_MAGIC)?;
        assert_eq!(prefix.format, 1);
        assert_eq!(prefix.vault_id, vault);
        assert_eq!(prefix.signer_id_type, SIGNER_ID_ED25519);
        assert_eq!(prefix.signer, DeviceId([7; 32]));
        assert_eq!(prefix.sequence, 9);
        assert_eq!(prefix.signature_algorithm, SIGNATURE_ALG_ED25519);
        assert_eq!(prefix.rest_length, EPOCH_REST_BYTES);
        assert!(prefix.can_verify_signature_locally());
        assert_eq!(PREFIX_BYTES + EPOCH_REST_BYTES as usize, AAD_BYTES);
        assert_eq!(&header[EPOCH], &[5; 32]);
        assert_eq!(&header[NONCE], &[3; 24]);
        check_rest_length(&header)?;

        let mut longer = header.clone();
        longer[REST_LENGTH..REST_LENGTH + 4].copy_from_slice(&44u32.to_be_bytes());
        assert!(matches!(
            check_rest_length(&longer),
            Err(Error::Corrupted(_))
        ));
        longer[FORMAT..FORMAT + 4].copy_from_slice(&2u32.to_be_bytes());
        check_rest_length(&longer)?;
        assert!(matches!(
            parse_prefix(&longer, SEGMENT_MAGIC),
            Err(Error::Unsupported(_))
        ));
        let raw = parse_prefix_raw(&longer, SEGMENT_MAGIC)?;
        assert_eq!(raw.format, 2);
        assert!(raw.can_verify_signature_locally());

        let mut unknown_sig = header.clone();
        unknown_sig[SIGNATURE_ALGORITHM..SIGNATURE_ALGORITHM + 4]
            .copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            parse_prefix(&unknown_sig, SEGMENT_MAGIC),
            Err(Error::Unsupported(_))
        ));
        assert!(!parse_prefix_raw(&unknown_sig, SEGMENT_MAGIC)?.can_verify_signature_locally());

        let mut zero_signer_type = header.clone();
        zero_signer_type[SIGNER_ID_TYPE..SIGNER_ID_TYPE + 4].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            parse_prefix_raw(&zero_signer_type, SEGMENT_MAGIC),
            Err(Error::Corrupted(_))
        ));
        let mut full_segment = header.clone();
        full_segment.extend_from_slice(&[0u8; 16 + SIGNATURE_BYTES_ED25519]);
        assert_eq!(full_segment.len(), MIN_EPOCH_SIGNED_BYTES);
        let parsed_epoch = parse_epoch_header(&full_segment, SEGMENT_MAGIC)?;
        assert_eq!(parsed_epoch.key_epoch, KeyEpoch([5; 32]));
        assert_eq!(parsed_epoch.nonce, [3; 24]);

        let mut future_hash = full_segment.clone();
        future_hash[EPOCH_HASH_ALGORITHM..EPOCH_HASH_ALGORITHM + 4]
            .copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            parse_epoch_header(&future_hash, SEGMENT_MAGIC),
            Err(Error::Unsupported(_))
        ));
        let mut future_aead = full_segment.clone();
        future_aead[AEAD_ALGORITHM..AEAD_ALGORITHM + 4].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            parse_epoch_header(&future_aead, SEGMENT_MAGIC),
            Err(Error::Unsupported(_))
        ));
        let mut zero_aead = full_segment.clone();
        zero_aead[AEAD_ALGORITHM..AEAD_ALGORITHM + 4].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            parse_epoch_header(&zero_aead, SEGMENT_MAGIC),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn recovery_and_stop_notice_prefixes_match_fixed_sizes() -> Result<()> {
        let recovery = write_recovery_prefix(FORMAT_V1, VaultId([4; 16]), &DeviceId([2; 32]), 4);
        assert_eq!(recovery.len(), PREFIX_BYTES);
        let parsed = parse_prefix(&recovery, RECOVERY_MAGIC)?;
        assert_eq!(parsed.sequence, 4);
        assert_eq!(parsed.rest_length, RECOVERY_REST_BYTES);
        check_rest_length_for(&recovery, RECOVERY_REST_BYTES)?;

        assert!(
            write_stop_notice_prefix(&DeviceId([8; 32]), 0, VaultId([4; 16]), &[9; 32], 2).is_err()
        );
        assert!(
            write_stop_notice_prefix(&DeviceId([8; 32]), 12, VaultId([4; 16]), &[9; 32], 1)
                .is_err()
        );

        let mut stop =
            write_stop_notice_prefix(&DeviceId([8; 32]), 12, VaultId([4; 16]), &[9; 32], 2)?;
        stop.extend_from_slice(&[0xaa; SIGNATURE_BYTES_ED25519]);
        assert_eq!(stop.len(), STOP_NOTICE_BYTES);
        assert_eq!(STOP_NOTICE_BYTES, 184);
        let parsed_stop = parse_stop_notice(&stop)?;
        assert_eq!(parsed_stop.prefix.sequence, 12);
        assert_eq!(parsed_stop.prefix.rest_length, STOP_NOTICE_REST_BYTES);
        assert_eq!(parsed_stop.vault_id, VaultId([4; 16]));
        assert_eq!(parsed_stop.candidate_hash, [9; 32]);
        assert_eq!(parsed_stop.required_format, 2);

        let mut future_stop = stop.clone();
        future_stop[STOP_NOTICE_CANDIDATE_HASH_ALGORITHM..STOP_NOTICE_CANDIDATE_HASH_ALGORITHM + 4]
            .copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            parse_stop_notice(&future_stop),
            Err(Error::Unsupported(_))
        ));
        let mut bad_required = stop.clone();
        bad_required[STOP_NOTICE_REQUIRED_FORMAT..STOP_NOTICE_REQUIRED_FORMAT + 4]
            .copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            parse_stop_notice(&bad_required),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
