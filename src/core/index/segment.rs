//! Signed, encrypted per-device log segments.
//!
//! `CFSSEGM\n` authenticates its original fixed header (format, public-key,
//! epoch-hash, AEAD and signature IDs) as both AEAD AAD and outer Ed25519
//! signature input. The encrypted protobuf payload retains original record bodies.

use super::ids::{DeviceId, KeyEpoch, SegmentRef, VaultId};
use super::records::IndexRecord;
use crate::core::crypto::{
    AlgorithmFamily, AlgorithmScope, DeviceKey, EncryptionAlgorithm, HashAlgorithm,
    PublicKeyAlgorithm, SIGNATURE_BYTES, SignatureAlgorithm, verify_device_signature,
};
use crate::core::wire::{generated as pb, index as values, metadata_generated as mpb};
use crate::core::{Error, Result, wire::HashedBytes};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use prost::Message;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Segment wire magic.
pub const SEGMENT_MAGIC: &[u8; 8] = b"CFSSEGM\n";
/// Fixed header length before the ciphertext.
pub const SEGMENT_HEADER_BYTES: usize = crate::core::format::signed_header::HEADER_BYTES;
/// Largest accepted segment. It leaves room for the 4-byte container length
/// prefix and the 12-byte container header, so the largest segment still fits
/// in one container of at most 32 MiB (`FORMAT.md` section 7.1).
pub const MAX_SEGMENT_BYTES: usize = 32 * 1024 * 1024 - 16;
const TAG_BYTES: usize = 16;

/// One part of a multi-segment batch; records apply only when all parts arrived.
/// A batch is identified by `(author, seq - part + 1)` along the `previous_hash` chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPart {
    /// 1-based part number.
    pub part: u32,
    /// Total number of parts.
    pub of: u32,
}

impl BatchPart {
    /// Sequence number of part 1 of this batch, given the sequence of this part.
    pub fn first_seq(self, seq: u64) -> Option<u64> {
        if self.of < 2 || self.part == 0 || self.part > self.of {
            return None;
        }
        seq.checked_sub(u64::from(self.part - 1))
            .filter(|first| *first >= 1)
    }
}

/// One immutable entry of a device's log.
#[derive(Clone)]
pub struct Segment {
    /// Authenticated wire format selected from actual local and member support.
    pub format: u32,
    /// Vault this segment belongs to.
    pub vault_id: VaultId,
    /// Authoring device.
    pub device: DeviceId,
    /// Position in the device's log, starting at 1.
    pub seq: u64,
    /// Hash of the device's previous segment; `None` only at seq 1.
    pub prev: Option<[u8; 32]>,
    /// Key epoch of the index key.
    pub epoch: KeyEpoch,
    /// Author's clock when sealing.
    pub time_ms: u64,
    /// Signed base, author list and permission context.
    pub causality: SegmentCausality,
    /// Multi-segment batch membership.
    pub batch: Option<BatchPart>,
    /// Records applied atomically (with the rest of the batch).
    pub records: Vec<IndexRecord>,
    /// Immutable original bodies, exactly aligned with records by ordinal.
    pub record_bodies: Vec<HashedBytes>,
    /// Fixed commit facts, aligned with records; empty only during local authoring.
    pub record_commits: Vec<RecordCommit>,
}

/// Authenticated causal context retained independently of mutable projections.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SegmentCausality {
    /// Original signed base context, with an explicit genesis bootstrap marker.
    pub base: super::SourceBase,
    /// Signed permission context: its own counter and predecessor, and the
    /// foreign permission tips past the base anchor's authority tips.
    pub authority: super::SegmentAuthority,
    /// Signed author list: every other author whose known position lies past
    /// the base anchor's cut, in strict device order. The complete past joins
    /// it with the base cut and the author's own predecessor.
    pub listed: Vec<SegmentRef>,
    /// Verbatim encoded `SegmentContext` bytes preserved from open decoded
    /// segments; empty when newly authored (encoded on demand).
    #[serde(default)]
    pub raw_context: Vec<u8>,
}

impl PartialEq for SegmentCausality {
    fn eq(&self, other: &Self) -> bool {
        self.base == other.base
            && self.authority == other.authority
            && self.listed == other.listed
            && (self.raw_context.is_empty()
                || other.raw_context.is_empty()
                || self.raw_context == other.raw_context)
    }
}
impl Eq for SegmentCausality {}

/// Facts assigned to a record before its signed publication position is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommit {
    /// Original local commit time in Unix epoch milliseconds.
    pub commit_time_ms: u64,
}

impl PartialEq for Segment {
    fn eq(&self, other: &Self) -> bool {
        self.format == other.format
            && self.vault_id == other.vault_id
            && self.device == other.device
            && self.seq == other.seq
            && self.prev == other.prev
            && self.epoch == other.epoch
            && self.time_ms == other.time_ms
            && self.causality == other.causality
            && self.batch == other.batch
            && self.records == other.records
            && self.record_bodies == other.record_bodies
            && self.commits().ok() == other.commits().ok()
    }
}
impl Eq for Segment {}

impl std::fmt::Debug for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Segment")
            .field("format", &self.format)
            .field("vault_id", &self.vault_id)
            .field("device", &self.device)
            .field("seq", &self.seq)
            .field(
                "prev",
                &self
                    .prev
                    .as_ref()
                    .map(|hash| crate::core::crypto::text::DebugValue("b3-", hash)),
            )
            .field("epoch", &self.epoch)
            .field("time_ms", &self.time_ms)
            .field("causality", &self.causality)
            .field("batch", &self.batch)
            .field("records", &self.records)
            .field("record_bodies", &self.record_bodies)
            .field("record_commits", &self.record_commits)
            .finish()
    }
}

impl Segment {
    /// Read a record's fixed commit facts. Locally constructed synchronous
    /// segments can derive them before signing; decoded segments require them.
    pub fn record_commit(&self, ordinal: usize) -> Result<RecordCommit> {
        if !self.record_commits.is_empty() {
            if self.record_commits.len() != self.records.len() {
                return Err(Error::Corrupted(
                    "Segment commit facts are not ordinal-aligned".into(),
                ));
            }
            return self
                .record_commits
                .get(ordinal)
                .copied()
                .ok_or_else(|| Error::Corrupted("Segment commit ordinal is out of range".into()));
        }
        self.synchronous_record_commit(ordinal, self.record_body(ordinal)?)
    }

    fn synchronous_record_commit(
        &self,
        _ordinal: usize,
        _body: &HashedBytes,
    ) -> Result<RecordCommit> {
        Ok(RecordCommit {
            commit_time_ms: self.time_ms,
        })
    }

    /// Encode this segment's open `SegmentContext` bytes, returning preserved
    /// verbatim bytes if present and no structured field was mutated.
    pub(in crate::core) fn context_bytes(&self) -> Result<Vec<u8>> {
        let authority = self.causality.authority.to_proto()?;
        let expected = pb::SegmentContext {
            previous_hash: self.prev.as_ref().map(values::digest_to_proto),
            sealed_epoch_ms: self.time_ms,
            batch: self.batch.map(|batch| pb::BatchPart {
                part: batch.part,
                count: batch.of,
            }),
            base_anchor: self.causality.base.to_proto(),
            author_list: self
                .causality
                .listed
                .iter()
                .map(values::segment_ref_to_proto)
                .collect(),
            authority: (authority != pb::SegmentAuthority::default()).then_some(authority),
        };
        if !self.causality.raw_context.is_empty()
            && pb::SegmentContext::decode(self.causality.raw_context.as_slice()).is_ok_and(
                |mut decoded| {
                    if decoded.authority == Some(pb::SegmentAuthority::default()) {
                        decoded.authority = None;
                    }
                    decoded == expected
                },
            )
        {
            return Ok(self.causality.raw_context.clone());
        }
        Ok(expected.encode_to_vec())
    }

    fn commits(&self) -> Result<Vec<RecordCommit>> {
        (0..self.records.len())
            .map(|ordinal| self.record_commit(ordinal))
            .collect()
    }

    /// Explicitly prepare a newly authored segment, refusing to rewrite existing originals.
    pub fn prepare_record_bodies(&mut self) -> Result<()> {
        if !self.record_bodies.is_empty() {
            return Err(Error::Corrupted(
                "Cannot prepare already retained record bodies".into(),
            ));
        }
        self.record_bodies = super::encode_record_bodies(&self.records, self.device)?;
        if self.seq == 1 && super::authority::carries_authority(self) {
            self.causality.authority.sequence = 1;
        }
        self.validate_record_bodies()
    }

    /// Borrow a raw record body after checking exact ordinal alignment.
    pub fn record_body(&self, ordinal: usize) -> Result<&HashedBytes> {
        if self.records.len() != self.record_bodies.len() {
            return Err(Error::Corrupted(
                "Segment record bodies are not ordinal-aligned".into(),
            ));
        }
        self.record_bodies
            .get(ordinal)
            .ok_or_else(|| Error::Corrupted("Segment record ordinal is out of range".into()))
    }

    /// Reject missing sidecars and known-field edits without rewriting any original body.
    pub fn validate_record_bodies(&self) -> Result<()> {
        self.causality.base.validate_source(self)?;
        self.validate_list()?;
        if !self.record_commits.is_empty() && self.record_commits.len() != self.records.len() {
            return Err(Error::Corrupted(
                "Segment commit facts are not ordinal-aligned".into(),
            ));
        }
        if self.batch.is_some()
            && self.records.iter().any(|record| {
                matches!(
                    record,
                    IndexRecord::RecoveryClaim
                        | IndexRecord::RecoveryObjection { .. }
                        | IndexRecord::RecoveryClaimActivation { .. }
                )
            })
        {
            return Err(Error::Corrupted(
                "Recovery notice records must not be batched".into(),
            ));
        }
        if self.records.len() != self.record_bodies.len() {
            return Err(Error::Corrupted(
                "Segment record bodies are not ordinal-aligned".into(),
            ));
        }
        for (ordinal, record) in self.records.iter().enumerate() {
            if self.record_commit(ordinal)?.commit_time_ms > self.time_ms {
                return Err(Error::Corrupted(
                    "Record commit time exceeds publication time".into(),
                ));
            }
            super::validate_record_body(self.record_body(ordinal)?, record, self.device)?;
        }
        super::authority::validate_signed(self)?;
        Ok(())
    }

    /// The signed list is ordered, bounded and never names the author.
    fn validate_list(&self) -> Result<()> {
        super::causality::validate_frontier(&self.causality.listed)?;
        if self
            .causality
            .listed
            .iter()
            .any(|reference| reference.device == self.device)
        {
            return Err(Error::Corrupted("Author list names its own author".into()));
        }
        Ok(())
    }
}

// Serde carries validated originals, never mutable record projections.
// Production segment payloads and database values use protobuf.
#[derive(Serialize, Deserialize)]
struct OriginalSegment {
    format: u32,
    vault_id: VaultId,
    device: DeviceId,
    seq: u64,
    #[serde(with = "crate::core::crypto::text::optional_blake3")]
    prev: Option<[u8; 32]>,
    epoch: KeyEpoch,
    time_ms: u64,
    causality: SegmentCausality,
    batch: Option<BatchPart>,
    records: Vec<HashedBytes>,
    record_files: Vec<Option<super::FileId>>,
    record_commits: Vec<RecordCommit>,
    // Resolved units of each multi-unit version, a local copy checked against
    // its content root when read back; empty for every other record.
    record_units: Vec<Vec<super::UnitRef>>,
}

impl Serialize for Segment {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !crate::core::wire::has_segment_decoder(self.format) {
            return Err(serde::ser::Error::custom("Invalid cached segment format"));
        }
        self.validate_record_bodies()
            .map_err(serde::ser::Error::custom)?;
        OriginalSegment {
            format: self.format,
            vault_id: self.vault_id,
            device: self.device,
            seq: self.seq,
            prev: self.prev,
            epoch: self.epoch,
            time_ms: self.time_ms,
            causality: self.causality.clone(),
            batch: self.batch,
            records: self.record_bodies.clone(),
            record_files: self
                .records
                .iter()
                .map(|record| {
                    if let super::IndexRecord::Version(version) = record {
                        Some(version.file)
                    } else {
                        None
                    }
                })
                .collect(),
            record_commits: self.commits().map_err(serde::ser::Error::custom)?,
            record_units: self
                .records
                .iter()
                .map(|record| match record {
                    super::IndexRecord::Version(version) => match version.content() {
                        Some(body) if body.units.len() > 1 => body.units.clone(),
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                })
                .collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Segment {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let original = OriginalSegment::deserialize(deserializer)?;
        if !crate::core::wire::has_segment_decoder(original.format) {
            return Err(serde::de::Error::custom("Invalid cached segment format"));
        }
        if original.records.len() != original.record_files.len()
            || original.records.len() != original.record_units.len()
        {
            return Err(serde::de::Error::custom(
                "Invalid cached segment file projection",
            ));
        }
        let mut pages = crate::core::wire::records::record_pages(&original.records)
            .map_err(serde::de::Error::custom)?;
        for units in &original.record_units {
            pages.extend(
                &super::manifest::Manifest::build(units).map_err(serde::de::Error::custom)?,
            );
        }
        let records = original
            .records
            .iter()
            .zip(&original.record_files)
            .map(|(body, file)| {
                crate::core::wire::records::decode_record_with_file(
                    body,
                    original.device,
                    file.map_or(
                        crate::core::wire::VersionFile::Missing,
                        crate::core::wire::VersionFile::Local,
                    ),
                    &pages,
                )
            })
            .collect::<Result<_>>()
            .map_err(serde::de::Error::custom)?;
        let segment = Self {
            format: original.format,
            vault_id: original.vault_id,
            device: original.device,
            seq: original.seq,
            prev: original.prev,
            epoch: original.epoch,
            time_ms: original.time_ms,
            causality: original.causality,
            batch: original.batch,
            records,
            record_bodies: original.records,
            record_commits: original.record_commits,
        };
        if segment.record_commits.len() != segment.records.len() {
            return Err(serde::de::Error::custom(
                "Missing signed record commit facts",
            ));
        }
        segment
            .validate_record_bodies()
            .map_err(serde::de::Error::custom)?;
        Ok(segment)
    }
}

/// Plaintext header fields, readable before authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Claimed wire format; it confers no authority until the full outer signature is verified.
    pub format: u32,
    /// Claimed 16-byte vault identity from the 80-byte signed prefix `[12, 28)`.
    pub vault_id: VaultId,
    /// Registered algorithm of the claimed author public key.
    pub public_key_algorithm: PublicKeyAlgorithm,
    /// Claimed author.
    pub device: DeviceId,
    /// Claimed sequence number.
    pub seq: u64,
    /// Claimed index-key epoch.
    pub epoch: KeyEpoch,
    /// Registered hash algorithm of the epoch identity.
    pub epoch_hash_algorithm: HashAlgorithm,
    /// Registered payload AEAD algorithm.
    pub aead_algorithm: EncryptionAlgorithm,
    /// Registered outer-signature algorithm.
    pub signature_algorithm: SignatureAlgorithm,
}

/// Header values before payload algorithms are interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) struct RawSegmentHeader {
    pub format: u32,
    pub vault_id: VaultId,
    pub public_key_algorithm: u32,
    pub device: DeviceId,
    pub seq: u64,
    pub epoch: KeyEpoch,
    pub epoch_hash_algorithm: u32,
    pub aead_algorithm: u32,
    pub signature_algorithm: u32,
}

/// Derive the index key of one epoch.
pub fn index_key(epoch_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        crate::core::format::labels::INDEX_KEY,
        epoch_key,
    ))
}

/// BLAKE3 of complete wire bytes; names and chains segments.
pub fn segment_hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

pub(in crate::core) fn cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::EncryptionError("Invalid index key".into()))
}

/// Read the unauthenticated header; malformed framing is corruption.
pub fn peek_header(bytes: &[u8]) -> Result<SegmentHeader> {
    let raw = peek_raw_header(bytes)?;
    Ok(SegmentHeader {
        format: raw.format,
        vault_id: raw.vault_id,
        public_key_algorithm: PublicKeyAlgorithm::try_from(raw.public_key_algorithm)?,
        device: raw.device,
        seq: raw.seq,
        epoch: raw.epoch,
        epoch_hash_algorithm: HashAlgorithm::try_from(raw.epoch_hash_algorithm)?,
        aead_algorithm: EncryptionAlgorithm::try_from(raw.aead_algorithm)?,
        signature_algorithm: SignatureAlgorithm::try_from(raw.signature_algorithm)?,
    })
}

pub(super) fn peek_raw_header(bytes: &[u8]) -> Result<RawSegmentHeader> {
    if bytes.len() > MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted("Invalid segment framing".into()));
    }
    use crate::core::format::signed_header as h;
    let prefix = h::parse_prefix_raw(bytes, SEGMENT_MAGIC)?;
    h::check_rest_length(bytes)?;
    if prefix.format == h::FORMAT_V1 && bytes.len() < h::MIN_EPOCH_SIGNED_BYTES {
        return Err(Error::Corrupted("Invalid segment framing".into()));
    }
    let epoch_hash_algorithm = if bytes.len() >= h::EPOCH_HASH_ALGORITHM + 4 {
        h::u32_at(bytes, h::EPOCH_HASH_ALGORITHM)?
    } else {
        0
    };
    let epoch = if bytes.len() >= h::EPOCH.end {
        KeyEpoch(crate::core::helpers::try_bytes_into(&bytes[h::EPOCH])?)
    } else {
        KeyEpoch([0; 32])
    };
    let aead_algorithm = if bytes.len() >= h::AEAD_ALGORITHM + 4 {
        h::u32_at(bytes, h::AEAD_ALGORITHM)?
    } else {
        0
    };
    Ok(RawSegmentHeader {
        format: prefix.format,
        vault_id: prefix.vault_id,
        public_key_algorithm: prefix.signer_id_type,
        device: prefix.signer,
        seq: prefix.sequence,
        epoch_hash_algorithm,
        epoch,
        aead_algorithm,
        signature_algorithm: prefix.signature_algorithm,
    })
}

/// Verify the known outer signing scheme while retaining raw payload algorithm IDs.
pub(in crate::core) fn authenticated_raw_header(bytes: &[u8]) -> Result<RawSegmentHeader> {
    let header = peek_raw_header(bytes)?;
    if header.public_key_algorithm > crate::core::format::signed_header::SIGNER_ID_ED25519
        || header.signature_algorithm > crate::core::format::signed_header::SIGNATURE_ALG_ED25519
    {
        return Err(Error::Unsupported(
            "Unsupported outer signer or signature algorithm".into(),
        ));
    }
    let public_key = PublicKeyAlgorithm::try_from(header.public_key_algorithm)
        .map_err(|_| Error::Corrupted("Unknown outer public-key algorithm".into()))?;
    let signature_algorithm = SignatureAlgorithm::try_from(header.signature_algorithm)
        .map_err(|_| Error::Corrupted("Unknown outer signature algorithm".into()))?;
    crate::core::wire::ensure_usable(
        AlgorithmFamily::PublicKey,
        public_key.id(),
        AlgorithmScope::Signature,
    )?;
    crate::core::wire::ensure_usable(
        AlgorithmFamily::Signature,
        signature_algorithm.id(),
        AlgorithmScope::Signature,
    )?;
    if bytes.len() < crate::core::format::signed_header::PREFIX_BYTES + SIGNATURE_BYTES {
        return Err(Error::Corrupted("Truncated signed segment".into()));
    }
    let (signed, signature) = bytes.split_at(bytes.len() - SIGNATURE_BYTES);
    let mut array = [0u8; SIGNATURE_BYTES];
    array.copy_from_slice(signature);
    verify_device_signature(&header.device, signed, &array)?;
    Ok(header)
}

/// Seal and sign a segment authored by `key`.
pub fn encode(segment: &Segment, index_key: &[u8; 32], key: &DeviceKey) -> Result<Vec<u8>> {
    if segment.device != key.device_id() || segment.seq == 0 {
        return Err(Error::InvalidConfig("Segment author mismatch".into()));
    }
    if segment.format != crate::core::wire::ACTIVE_WRITE_FORMAT
        || !crate::core::wire::has_segment_decoder(segment.format)
    {
        return Err(Error::InvalidConfig(
            "Writer format is not implemented".into(),
        ));
    }
    segment.validate_record_bodies()?;
    let plaintext = Zeroizing::new(streamed_payload(segment)?);
    seal_payload(segment, &plaintext, index_key, key)
}

// Test fixtures can reach readers with malformed bodies while retaining real AEAD and signatures.
#[cfg(test)]
pub(in crate::core) fn encode_raw_record_bodies_for_test(
    segment: &Segment,
    bodies: &[HashedBytes],
    index_key: &[u8; 32],
    key: &DeviceKey,
) -> Result<Vec<u8>> {
    let plaintext = Zeroizing::new(payload(segment, bodies)?.encode_to_vec());
    seal_payload(segment, &plaintext, index_key, key)
}

fn seal_payload(
    segment: &Segment,
    plaintext: &[u8],
    index_key: &[u8; 32],
    key: &DeviceKey,
) -> Result<Vec<u8>> {
    if segment.device != key.device_id() || segment.seq == 0 {
        return Err(Error::InvalidConfig("Segment author mismatch".into()));
    }
    let mut nonce = [0u8; 24];
    crate::core::crypto::fill_random(&mut nonce)?;
    let mut bytes = crate::core::format::signed_header::write(
        SEGMENT_MAGIC,
        segment.format,
        segment.vault_id,
        &segment.device,
        segment.seq,
        &segment.epoch,
        &nonce,
    );
    bytes.reserve(plaintext.len() + TAG_BYTES + SIGNATURE_BYTES);
    let ciphertext = cipher(index_key)?
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: plaintext,
                aad: &bytes[..crate::core::format::signed_header::AAD_BYTES],
            },
        )
        .map_err(|_| Error::EncryptionError("Segment encryption failed".into()))?;
    bytes.extend_from_slice(&ciphertext);
    let signature = key.sign(&bytes);
    bytes.extend_from_slice(&signature);
    if bytes.len() > MAX_SEGMENT_BYTES {
        return Err(Error::Unsupported("Segment exceeds the size limit".into()));
    }
    Ok(bytes)
}

/// Authenticate original bytes and interpret registered payload algorithms without a format gate.
/// Import and container scans use the raw authenticated header instead when they
/// must retain payload identifiers that this build cannot interpret.
pub fn authenticated_header(bytes: &[u8]) -> Result<SegmentHeader> {
    interpret_authenticated_header(authenticated_raw_header(bytes)?)
}

/// Interpret payload algorithms only after callers have handled the authenticated format.
pub(in crate::core) fn interpret_authenticated_header(
    raw: RawSegmentHeader,
) -> Result<SegmentHeader> {
    if raw.format == 0 {
        return Err(Error::Corrupted("Wire format must be at least 1".into()));
    }
    let header = SegmentHeader {
        format: raw.format,
        vault_id: raw.vault_id,
        public_key_algorithm: PublicKeyAlgorithm::try_from(raw.public_key_algorithm)?,
        device: raw.device,
        seq: raw.seq,
        epoch: raw.epoch,
        epoch_hash_algorithm: HashAlgorithm::try_from(raw.epoch_hash_algorithm).map_err(|_| {
            if !crate::core::wire::has_segment_decoder(raw.format) {
                Error::UnsupportedFormat {
                    format: raw.format,
                    supported: crate::core::wire::LOCAL_MAX_FORMAT,
                }
            } else {
                Error::Corrupted("Unsupported hash algorithm in format 1".into())
            }
        })?,
        aead_algorithm: EncryptionAlgorithm::try_from(raw.aead_algorithm).map_err(|_| {
            if !crate::core::wire::has_segment_decoder(raw.format) {
                Error::UnsupportedFormat {
                    format: raw.format,
                    supported: crate::core::wire::LOCAL_MAX_FORMAT,
                }
            } else {
                Error::Corrupted("Unsupported AEAD algorithm in format 1".into())
            }
        })?,
        signature_algorithm: SignatureAlgorithm::try_from(raw.signature_algorithm)?,
    };
    crate::core::wire::ensure_usable(
        AlgorithmFamily::Hash,
        header.epoch_hash_algorithm.id(),
        AlgorithmScope::IdentityHash,
    )?;
    crate::core::wire::ensure_usable(
        AlgorithmFamily::Aead,
        header.aead_algorithm.id(),
        AlgorithmScope::IndexAead,
    )?;
    Ok(header)
}

/// Verify the original outer signature, then reject unsupported authenticated formats.
pub fn verify_signature(bytes: &[u8]) -> Result<SegmentHeader> {
    let raw = authenticated_raw_header(bytes)?;
    crate::core::wire::require_supported_format(raw.format)?;
    interpret_authenticated_header(raw)
}

/// Signed bytes paired with the header authenticated from those same bytes.
pub(in crate::core) struct AuthenticatedSegment<'a> {
    bytes: &'a [u8],
    header: SegmentHeader,
}

pub(in crate::core) struct RecoverySource {
    pub(in crate::core) vault_id: VaultId,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) batch: Option<BatchPart>,
    pub(in crate::core) authority_records: Vec<IndexRecord>,
}

pub(in crate::core) struct AnchorSource {
    pub(in crate::core) vault_id: VaultId,
    #[allow(dead_code)]
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) base: super::SourceBase,
    pub(in crate::core) anchor_records: Vec<IndexRecord>,
}

#[cfg(all(test, feature = "sync"))]
pub(in crate::core) struct AuthorWireMeasurement {
    pub bytes: [usize; 7],
    pub authority: bool,
    pub frontier_entries: usize,
    pub deps_entries: usize,
    pub authority_deps_entries: usize,
    pub missing: usize,
    pub extra: usize,
    pub differing_positions: usize,
    pub reordered: bool,
}

/// Byte contributions to the real writer's signed permission history.
#[cfg(all(test, feature = "sync"))]
pub(in crate::core) fn measure_authority_wire(
    carrier: &AuthenticatedSegment<'_>,
    index_key: &[u8; 32],
) -> Result<AuthorWireMeasurement> {
    use crate::core::wire::borrowed::visit_fields;
    use crate::core::wire::generated::{SegmentContext, SegmentPayload};
    use crate::core::wire::index::segment_ref_from_proto;
    use prost::Message;
    use prost::encoding::WireType;

    let payload = carrier.open_payload(index_key)?;
    let decoded = SegmentPayload::decode(&payload[..])
        .map_err(|error| Error::Corrupted(error.to_string()))?;
    let context = SegmentContext::decode(decoded.context.as_slice())
        .map_err(|error| Error::Corrupted(error.to_string()))?;
    let mut frontier = 0;
    let mut admission = 0;
    let mut rotation = 0;
    let mut authority_deps = 0;
    let field_len = |tag: u32, bytes: &[u8]| {
        prost::encoding::encoded_len_varint((u64::from(tag) << 3) | 2)
            + prost::encoding::encoded_len_varint(bytes.len() as u64)
            + bytes.len()
    };
    visit_fields(&decoded.context, |tag, kind, field| {
        if kind == WireType::LengthDelimited {
            match tag {
                5 => frontier += field_len(tag, field),
                6 => authority_deps += field_len(tag, field),
                _ => {}
            }
        }
        Ok(())
    })?;
    for record in &decoded.records {
        visit_fields(&record.body, |record_tag, kind, value| {
            if kind != WireType::LengthDelimited || !matches!(record_tag, 17 | 32) {
                return Ok(());
            }
            visit_fields(value, |tag, kind, bytes| {
                if kind == WireType::LengthDelimited {
                    match (record_tag, tag) {
                        (17, 11) => admission += field_len(tag, bytes),
                        (32, 16..=19) => rotation += field_len(tag, bytes),
                        _ => {}
                    }
                }
                Ok(())
            })
        })?;
    }
    let accounted = frontier + admission + rotation + authority_deps;
    let other = carrier
        .bytes()
        .len()
        .checked_sub(accounted)
        .ok_or_else(|| {
            Error::Corrupted("Authority size breakdown exceeds the signed source".into())
        })?;
    for reference in &context.author_list {
        segment_ref_from_proto(reference)?;
    }
    let auth = context.authority.as_ref();
    Ok(AuthorWireMeasurement {
        bytes: [frontier, admission, rotation, 0, authority_deps, 0, other],
        authority: auth.is_some_and(|a| a.carries_authority),
        frontier_entries: context.author_list.len(),
        deps_entries: 0,
        authority_deps_entries: auth.map_or(0, |a| a.dependencies.len()),
        missing: 0,
        extra: 0,
        differing_positions: 0,
        reordered: false,
    })
}

/// Original bytes with a verified outer signature and uninterpreted payload algorithms.
pub(in crate::core) struct AuthenticatedRawSegment<'a> {
    bytes: &'a [u8],
    header: RawSegmentHeader,
}

impl<'a> AuthenticatedRawSegment<'a> {
    pub(in crate::core) fn new(bytes: &'a [u8]) -> Result<Self> {
        Ok(Self {
            bytes,
            header: authenticated_raw_header(bytes)?,
        })
    }

    pub(in crate::core) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub(in crate::core) fn header(&self) -> &RawSegmentHeader {
        &self.header
    }

    pub(in crate::core) fn supported(self) -> Result<AuthenticatedSegment<'a>> {
        crate::core::wire::require_supported_format(self.header.format)?;
        Ok(AuthenticatedSegment {
            bytes: self.bytes,
            header: interpret_authenticated_header(self.header)?,
        })
    }
}

#[derive(Default)]
pub(in crate::core) struct AuthenticatedSegmentHeaders {
    // The digest covers the complete wire bytes, including the signature.
    headers: std::collections::BTreeMap<[u8; 32], RawSegmentHeader>,
    decoded: std::collections::BTreeMap<[u8; 32], DecodedAuthoritySegment>,
}

struct DecodedAuthoritySegment {
    epoch_key_hash: blake3::Hash,
    identity_key_hash: Option<blake3::Hash>,
    segment: std::sync::Arc<Segment>,
}

impl AuthenticatedSegmentHeaders {
    pub(in crate::core) fn authenticate<'a>(
        &mut self,
        originals: &'a [impl AsRef<[u8]>],
    ) -> Result<Vec<AuthenticatedRawSegment<'a>>> {
        let mut headers = std::collections::BTreeMap::new();
        let mut carriers = Vec::with_capacity(originals.len());
        for bytes in originals {
            let bytes = bytes.as_ref();
            let hash = segment_hash(bytes);
            let header = match headers.get(&hash).or_else(|| self.headers.get(&hash)) {
                Some(header) => *header,
                None => authenticated_raw_header(bytes)?,
            };
            headers.insert(hash, header);
            carriers.push(AuthenticatedRawSegment { bytes, header });
        }
        self.decoded.retain(|hash, _| headers.contains_key(hash));
        self.headers = headers;
        Ok(carriers)
    }

    pub(in crate::core) fn decode_authority<K: std::ops::Deref<Target = [u8; 32]>>(
        &mut self,
        carrier: &AuthenticatedSegment<'_>,
        hash: [u8; 32],
        epoch_key: &[u8; 32],
        genesis_epoch: Option<KeyEpoch>,
        keys: &std::collections::BTreeMap<KeyEpoch, K>,
    ) -> Result<std::sync::Arc<Segment>> {
        let epoch_key_hash = blake3::hash(epoch_key);
        let identity_key_hash = genesis_epoch
            .and_then(|epoch| keys.get(&epoch))
            .map(|key| blake3::hash(&**key));
        if let Some(cached) = self.decoded.get(&hash)
            && cached.epoch_key_hash == epoch_key_hash
            && cached.identity_key_hash == identity_key_hash
        {
            return Ok(cached.segment.clone());
        }
        let segment = std::sync::Arc::new(carrier.decode_from_epoch_keys(
            &index_key(epoch_key),
            genesis_epoch,
            keys,
            &super::manifest::UnresolvedPages,
        )?);
        self.decoded.insert(
            hash,
            DecodedAuthoritySegment {
                epoch_key_hash,
                identity_key_hash,
                segment: segment.clone(),
            },
        );
        Ok(segment)
    }
}

/// Strict 3-class segment isolation (`FORMAT.md §6.1`):
/// - Ordinary: tags `1..=15` and `80..=111` (empty segment is ordinary)
/// - Authority: tags `16..=79` (`carries_authority` MUST be `true`)
/// - Proof: tags `112..=127` (forbidden inside any `BatchPart`)
/// Every non-empty segment must contain records of exactly one class.
fn check_segment_class(records: &[pb::IndexRecord], context: &pb::SegmentContext) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Class {
        Ordinary,
        Authority,
        Proof,
    }
    let mut class: Option<Class> = None;
    for record in records {
        let (tag, _) = prost::encoding::decode_key(&mut record.body.as_slice())
            .map_err(|_| Error::Corrupted("Invalid index record body tag".into()))?;
        let next = match tag {
            1..=15 | 80..=111 => Class::Ordinary,
            16..=79 => Class::Authority,
            112..=127 => Class::Proof,
            _ => {
                return Err(Error::Corrupted(format!(
                    "Unknown index record variant {tag}"
                )));
            }
        };
        if let Some(prev) = class {
            if prev != next {
                return Err(Error::Corrupted(
                    "A segment must not mix ordinary, authority, and proof records".into(),
                ));
            }
        } else {
            class = Some(next);
        }
    }
    let class = class.unwrap_or(Class::Ordinary);
    let carries_authority = context
        .authority
        .as_ref()
        .is_some_and(|a| a.carries_authority);
    if carries_authority != (class == Class::Authority) {
        return Err(Error::Corrupted(
            "Segment carries_authority flag disagrees with its record class".into(),
        ));
    }
    if class == Class::Proof && context.batch.is_some() {
        return Err(Error::Corrupted(
            "A segment with a proof record must not be part of a batch".into(),
        ));
    }
    Ok(())
}

impl<'a> AuthenticatedSegment<'a> {
    /// Inspect authenticated log metadata without resolving unrelated content pages.
    pub(in crate::core) fn recovery_source(&self, index_key: &[u8; 32]) -> Result<RecoverySource> {
        let plaintext = self.open_payload(index_key)?;
        let payload: pb::SegmentPayload = crate::core::wire::decode_message(&plaintext)?;
        let context: pb::SegmentContext = crate::core::wire::decode_message(&payload.context)?;
        check_segment_class(&payload.records, &context)?;
        let mut authority_records = Vec::new();
        for record in payload.records {
            let mut authority = false;
            crate::core::wire::borrowed::visit_fields(&record.body, |tag, _, _| {
                authority |= (16..=79).contains(&tag);
                Ok(())
            })?;
            if authority {
                let record = crate::core::wire::records::decode_record(
                    &HashedBytes::new(record.body),
                    self.header.device,
                )?;
                authority_records.push(record);
            }
        }
        Ok(RecoverySource {
            vault_id: self.header.vault_id,
            time_ms: context.sealed_epoch_ms,
            batch: context.batch.map(|batch| BatchPart {
                part: batch.part,
                of: batch.count,
            }),
            authority_records,
        })
    }

    /// Inspect anchor candidate and vote records without requiring the genesis object identity key.
    pub(in crate::core) fn anchor_source(&self, index_key: &[u8; 32]) -> Result<AnchorSource> {
        let plaintext = self.open_payload(index_key)?;
        let payload: pb::SegmentPayload = crate::core::wire::decode_message(&plaintext)?;
        let context: pb::SegmentContext = crate::core::wire::decode_message(&payload.context)?;
        check_segment_class(&payload.records, &context)?;
        let base = match context.base_anchor {
            Some(digest) => {
                super::SourceBase::Anchor(crate::core::wire::index::digest_from_proto(&digest)?)
            }
            None => super::SourceBase::Genesis,
        };
        let mut anchor_records = Vec::new();
        for record in payload.records {
            let mut is_anchor = false;
            crate::core::wire::borrowed::visit_fields(&record.body, |tag, _, _| {
                is_anchor |= matches!(tag, 113 | 114);
                Ok(())
            })?;
            if is_anchor {
                let record = crate::core::wire::records::decode_record(
                    &HashedBytes::new(record.body),
                    self.header.device,
                )?;
                anchor_records.push(record);
            }
        }
        Ok(AnchorSource {
            vault_id: self.header.vault_id,
            device: self.header.device,
            base,
            anchor_records,
        })
    }

    fn open_payload(&self, index_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let signed = &self.bytes()[..self.bytes().len() - SIGNATURE_BYTES];
        let (header, ciphertext) = signed.split_at(SEGMENT_HEADER_BYTES);
        let aad = &header[..crate::core::format::signed_header::AAD_BYTES];
        Ok(Zeroizing::new(
            cipher(index_key)?
                .decrypt(
                    crate::core::crypto::aead_nonce(
                        &header[crate::core::format::signed_header::NONCE],
                    )?,
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::Corrupted("Segment authentication failed".into()))?,
        ))
    }
    pub(in crate::core) fn new(bytes: &'a [u8]) -> Result<Self> {
        AuthenticatedRawSegment::new(bytes)?.supported()
    }

    pub(in crate::core) fn header(&self) -> &SegmentHeader {
        &self.header
    }

    pub(in crate::core) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub(in crate::core) fn decode_from_epoch_keys<K: std::ops::Deref<Target = [u8; 32]>>(
        &self,
        index_key: &[u8; 32],
        genesis_epoch: Option<KeyEpoch>,
        keys: &std::collections::BTreeMap<KeyEpoch, K>,
        pages: &dyn super::manifest::PageSource,
    ) -> Result<Segment> {
        let identity = genesis_epoch
            .and_then(|epoch| keys.get(&epoch))
            .map(|master| super::ObjectIdentityKey::from_master(master))
            .transpose()?;
        decode_authenticated_index_segment(
            self,
            index_key,
            identity.as_ref(),
            pages.allow_unresolved(),
            |digest, _| pages.page(digest),
        )
    }
}

/// Authenticate and open a segment whose records do not require the vault
/// object identity key, nor manifest pages outside the segment.
pub fn decode(bytes: &[u8], index_key: &[u8; 32]) -> Result<Segment> {
    decode_index_segment(bytes, index_key, None, &super::manifest::NoPages)
}

/// Authenticate, decrypt and bind version projections to the stable object
/// identity key; manifests resolve through the segment's own pages only.
pub fn decode_with_identity_key(
    bytes: &[u8],
    index_key: &[u8; 32],
    identity_key: &super::ObjectIdentityKey,
) -> Result<Segment> {
    decode_with_pages(bytes, index_key, identity_key, &super::manifest::NoPages)
}

/// As `decode_with_identity_key`, also resolving manifests through `pages`.
pub fn decode_with_pages(
    bytes: &[u8],
    index_key: &[u8; 32],
    identity_key: &super::ObjectIdentityKey,
    pages: &dyn super::manifest::PageSource,
) -> Result<Segment> {
    decode_index_segment(bytes, index_key, Some(identity_key), pages)
}

pub(in crate::core) fn decode_from_epoch_keys<K: std::ops::Deref<Target = [u8; 32]>>(
    bytes: &[u8],
    index_key: &[u8; 32],
    genesis_epoch: Option<KeyEpoch>,
    keys: &std::collections::BTreeMap<KeyEpoch, K>,
    pages: &dyn super::manifest::PageSource,
) -> Result<Segment> {
    let identity = genesis_epoch
        .and_then(|epoch| keys.get(&epoch))
        .map(|master| super::ObjectIdentityKey::from_master(master))
        .transpose()?;
    decode_index_segment(bytes, index_key, identity.as_ref(), pages)
}

/// Authenticate a segment and return its batch membership and the manifest
/// pages it carries, without resolving any of its versions.
pub(in crate::core) fn batch_pages(
    bytes: &[u8],
    index_key: &[u8; 32],
) -> Result<(Option<BatchPart>, super::manifest::PageMap)> {
    let carrier = page_carrier(bytes, index_key)?;
    let batch = carrier.batch_part()?;
    Ok((batch, carrier.pages))
}

pub(in crate::core) struct PageCarrier {
    batch: Option<pb::BatchPart>,
    pub vault_id: VaultId,
    pub previous_hash: Option<[u8; 32]>,
    /// Signed author list, relative to `base`.
    pub listed: Vec<super::SegmentRef>,
    pub base: super::SourceBase,
    pub pages: super::manifest::PageMap,
}

impl PageCarrier {
    pub(in crate::core) fn batch_part(&self) -> Result<Option<BatchPart>> {
        self.batch
            .as_ref()
            .map(|batch| {
                Ok(BatchPart {
                    part: batch.part,
                    of: batch.count,
                })
            })
            .transpose()
    }
}

/// Authenticate and decrypt a page carrier without resolving its versions.
pub(in crate::core) fn page_carrier(bytes: &[u8], index_key: &[u8; 32]) -> Result<PageCarrier> {
    let parsed_header = verify_signature(bytes)?;
    let signed = &bytes[..bytes.len() - SIGNATURE_BYTES];
    let (header, ciphertext) = signed.split_at(SEGMENT_HEADER_BYTES);
    let aad = &header[..crate::core::format::signed_header::AAD_BYTES];
    let plaintext = Zeroizing::new(
        cipher(index_key)?
            .decrypt(
                crate::core::crypto::aead_nonce(
                    &header[crate::core::format::signed_header::NONCE],
                )?,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Corrupted("Segment authentication failed".into()))?,
    );
    let value: pb::SegmentPayload = crate::core::wire::decode_message(&plaintext)?;
    let context: pb::SegmentContext = crate::core::wire::decode_message(&value.context)?;
    check_segment_class(&value.records, &context)?;
    let bodies = value
        .records
        .into_iter()
        .map(|record| HashedBytes::new(record.body))
        .collect::<Vec<_>>();
    Ok(PageCarrier {
        batch: context.batch,
        vault_id: parsed_header.vault_id,
        previous_hash: context
            .previous_hash
            .as_ref()
            .map(values::digest_from_proto)
            .transpose()?,
        listed: context
            .author_list
            .iter()
            .map(values::segment_ref_from_proto)
            .collect::<Result<_>>()?,
        base: super::SourceBase::from_proto(context.base_anchor.as_ref())?,
        pages: crate::core::wire::records::record_pages(&bodies)?,
    })
}

/// The pages of the parts before `part` of a batch whose last stored part
/// is at `seq`, read from `stored` and opened with `key_of` the segment's epoch.
pub(in crate::core) fn earlier_batch_pages(
    batch: BatchPart,
    device: &super::DeviceId,
    seq: u64,
    stored: impl Fn(u64) -> Result<Option<Vec<u8>>>,
    key_of: impl Fn(&super::KeyEpoch) -> Result<[u8; 32]>,
) -> Result<super::manifest::PageMap> {
    let mut pages = super::manifest::PageMap::default();
    let mut expected_hash: Option<[u8; 32]> = None;
    for part in 1..batch.part {
        let position = seq - u64::from(batch.part - part);
        let bytes = stored(position)?
            .ok_or_else(|| Error::NotFound("An earlier batch part is not held".into()))?;
        let header = peek_header(&bytes)?;
        if header.device != *device {
            return Err(Error::Corrupted("A batch part has another author".into()));
        }
        let carrier = page_carrier(&bytes, &key_of(&header.epoch)?)?;
        let held = carrier.batch_part()?;
        if held.is_none_or(|held| held.part != part || held.of != batch.of) {
            return Err(Error::Corrupted(
                "A batch part differs from its batch".into(),
            ));
        }
        if let Some(prev_hash) = expected_hash {
            if carrier.previous_hash != Some(prev_hash) {
                return Err(Error::Corrupted(
                    "A batch part broke the previous_hash chain".into(),
                ));
            }
        }
        expected_hash = Some(segment_hash(&bytes));
        pages.0.extend(carrier.pages.0);
    }
    Ok(pages)
}

/// Authenticate and open a segment. A version's manifest resolves through the
/// page records before it in the same segment, then `pages`, which a reader
/// limits to pages a published segment carried (see `PublishedPages`).
pub(in crate::core) fn decode_index_segment(
    bytes: &[u8],
    index_key: &[u8; 32],
    identity_key: Option<&super::ObjectIdentityKey>,
    pages: &dyn super::manifest::PageSource,
) -> Result<Segment> {
    let authenticated = AuthenticatedSegment::new(bytes)?;
    decode_authenticated_index_segment(
        &authenticated,
        index_key,
        identity_key,
        pages.allow_unresolved(),
        |digest, _| pages.page(digest),
    )
}

/// The signed causal context of a segment being decoded, before its base cut
/// is known: enough to rebuild its complete past once the cut is.
#[derive(Clone, Copy, Debug)]
pub(in crate::core) struct SignedPast<'a> {
    pub device: super::DeviceId,
    pub seq: u64,
    pub prev: Option<[u8; 32]>,
    pub base: super::SourceBase,
    pub listed: &'a [super::SegmentRef],
}

impl SignedPast<'_> {
    /// The complete past given the base anchor's cut.
    pub(in crate::core) fn complete(
        &self,
        base: &super::BaseCut,
    ) -> Result<Vec<super::SegmentRef>> {
        super::causality::past(
            self.device,
            self.seq,
            self.prev,
            &base.frontier,
            self.listed,
        )
    }
}

pub(in crate::core) fn decode_index_segment_with_lookup(
    bytes: &[u8],
    index_key: &[u8; 32],
    identity_key: Option<&super::ObjectIdentityKey>,
    lookup: impl Fn(&[u8; 32], &SignedPast<'_>) -> Result<Option<super::manifest::ManifestPage>>,
) -> Result<Segment> {
    let authenticated = AuthenticatedSegment::new(bytes)?;
    decode_authenticated_index_segment(&authenticated, index_key, identity_key, false, lookup)
}

/// Every record contribution this segment produces must fit an empty shard.
/// Authority and policy records (tags 16..=79) produce none; proof records
/// (tags 112..=116) are checked as the segment's descriptor.
pub(in crate::core) fn validate_original_contribution_sizes(
    segment: &Segment,
    first_ordinal: u32,
) -> Result<()> {
    use crate::core::index::checkpoint::{CONTRIBUTION_ADMISSION_MAX_BYTES, Contribution};

    for (ordinal, record) in segment.records.iter().enumerate() {
        if crate::core::index::membership::is_membership_input(record)
            || matches!(
                record,
                IndexRecord::CheckpointAttestation(_)
                    | IndexRecord::AnchorCandidate(_)
                    | IndexRecord::AnchorVoteV1(_)
                    | IndexRecord::ReclamationPlan(_)
                    | IndexRecord::ReclamationCompleted(_)
            )
        {
            continue;
        }
        let encoded_bytes = match record {
            IndexRecord::Manifest(page) => {
                Contribution::encoded_len_for_lengths(32, 1 + page.canonical_bytes()?.len())
            }
            _ => {
                Contribution::original_record_contribution_encoded_len(segment, ordinal as u32, 44)?
            }
        };
        if encoded_bytes > CONTRIBUTION_ADMISSION_MAX_BYTES {
            return Err(Error::OriginalContributionTooLarge {
                device: segment.device,
                record_ordinal: first_ordinal + ordinal as u32,
                encoded_bytes,
                limit_bytes: CONTRIBUTION_ADMISSION_MAX_BYTES,
            });
        }
    }
    Ok(())
}

/// The segment descriptor, which for a proof carrier is the complete signed
/// segment alone, must fit an empty shard.
pub(in crate::core) fn validate_descriptor_contribution_size(
    segment: &Segment,
    source_length_bytes: usize,
) -> Result<()> {
    use crate::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES;
    let encoded_bytes = crate::core::index::checkpoint_inputs::descriptor_contribution_encoded_len(
        segment,
        source_length_bytes as u64,
    )?;
    if encoded_bytes > CONTRIBUTION_ADMISSION_MAX_BYTES {
        return Err(Error::OriginalContributionTooLarge {
            device: segment.device,
            record_ordinal: segment.records.len() as u32,
            encoded_bytes,
            limit_bytes: CONTRIBUTION_ADMISSION_MAX_BYTES,
        });
    }
    Ok(())
}

fn decode_authenticated_index_segment(
    authenticated: &AuthenticatedSegment<'_>,
    index_key: &[u8; 32],
    identity_key: Option<&super::ObjectIdentityKey>,
    allow_unresolved: bool,
    lookup: impl Fn(&[u8; 32], &SignedPast<'_>) -> Result<Option<super::manifest::ManifestPage>>,
) -> Result<Segment> {
    struct LookupPages<F>(F, bool);
    impl<F> super::manifest::PageSource for LookupPages<F>
    where
        F: Fn(&[u8; 32]) -> Result<Option<super::manifest::ManifestPage>>,
    {
        fn page(&self, digest: &[u8; 32]) -> Result<Option<super::manifest::ManifestPage>> {
            (self.0)(digest)
        }

        fn allow_unresolved(&self) -> bool {
            self.1
        }
    }

    let header = authenticated.header();
    let plaintext = authenticated.open_payload(index_key)?;
    let value: pb::SegmentPayload = crate::core::wire::decode_message(&plaintext)?;
    let raw_context = value.context;
    let context: pb::SegmentContext = crate::core::wire::decode_message(&raw_context)?;
    check_segment_class(&value.records, &context)?;
    let authority = match context.authority.as_ref() {
        Some(value) => super::SegmentAuthority::from_proto(value)?,
        None => super::SegmentAuthority::default(),
    };
    let listed = context
        .author_list
        .iter()
        .map(values::segment_ref_from_proto)
        .collect::<Result<Vec<_>>>()?;
    super::causality::validate_frontier(&listed)?;
    let record_commits = value
        .records
        .iter()
        .map(|record| RecordCommit {
            commit_time_ms: record.committed_epoch_ms,
        })
        .collect::<Vec<_>>();
    if record_commits
        .iter()
        .any(|record| record.commit_time_ms > context.sealed_epoch_ms)
    {
        return Err(Error::Corrupted(
            "Record commit time exceeds publication time".into(),
        ));
    }
    let record_bodies = value
        .records
        .into_iter()
        .map(|record| HashedBytes::new(record.body))
        .collect::<Vec<_>>();
    let device = header.device;
    let base = super::SourceBase::from_proto(context.base_anchor.as_ref())?;
    let prev = context
        .previous_hash
        .as_ref()
        .map(values::digest_from_proto)
        .transpose()?;
    let signed = SignedPast {
        device,
        seq: header.seq,
        prev,
        base,
        listed: &listed,
    };
    let pages = LookupPages(
        |digest: &[u8; 32]| lookup(digest, &signed),
        allow_unresolved,
    );
    let mut own = super::manifest::PageMap::default();
    let mut records = Vec::with_capacity(record_bodies.len());
    for body in &record_bodies {
        let record = crate::core::wire::records::decode_record_with_file(
            body,
            device,
            identity_key.map_or(
                crate::core::wire::VersionFile::Missing,
                crate::core::wire::VersionFile::Key,
            ),
            &super::manifest::Layered(&own, &pages),
        )?;
        if let IndexRecord::Manifest(page) = &record {
            own.0.insert(page.digest()?, page.clone());
        }
        records.push(record);
    }
    let segment = Segment {
        format: header.format,
        vault_id: header.vault_id,
        device,
        seq: header.seq,
        prev,
        epoch: header.epoch,
        time_ms: context.sealed_epoch_ms,
        causality: SegmentCausality {
            base,
            authority,
            listed,
            raw_context,
        },
        batch: context.batch.map(|batch| BatchPart {
            part: batch.part,
            of: batch.count,
        }),
        records,
        record_bodies,
        record_commits,
    };
    if segment.seq == 0 || (segment.seq == 1) != segment.prev.is_none() {
        return Err(Error::Corrupted(
            "Invalid signed segment predecessor".into(),
        ));
    }
    segment.validate_list()?;
    if let Some(batch) = segment.batch {
        if batch.of < 2
            || batch.part == 0
            || batch.part > batch.of
            || u64::from(batch.part) > segment.seq
            || segment
                .seq
                .checked_add(u64::from(batch.of - batch.part))
                .is_none()
        {
            return Err(Error::Corrupted("Invalid segment batch".into()));
        }
    }
    segment.causality.base.validate_source(&segment)?;
    super::authority::validate_signed(&segment)?;
    validate_original_contribution_sizes(&segment, 0)?;
    validate_descriptor_contribution_size(&segment, authenticated.bytes().len())?;
    Ok(segment)
}

fn original_record(
    segment: &Segment,
    ordinal: usize,
    body: &HashedBytes,
) -> Result<pb::IndexRecord> {
    let commit = match segment.record_commits.get(ordinal) {
        Some(commit) => *commit,
        None => segment.synchronous_record_commit(ordinal, body)?,
    };
    Ok(pb::IndexRecord {
        body: body.body().to_vec(),
        committed_epoch_ms: commit.commit_time_ms,
    })
}

// Encode record envelopes one at a time into the bounded AEAD plaintext buffer.
fn streamed_payload(segment: &Segment) -> Result<Vec<u8>> {
    let prefix = payload(segment, &[])?;
    let mut length = prefix.encoded_len();
    for (ordinal, body) in segment.record_bodies.iter().enumerate() {
        let record_length = original_record(segment, ordinal, body)?.encoded_len();
        length = length
            .checked_add(
                1 + prost::encoding::encoded_len_varint(record_length as u64) + record_length,
            )
            .ok_or_else(|| Error::Unsupported("Segment length overflow".into()))?;
    }
    if length > MAX_SEGMENT_BYTES - SEGMENT_HEADER_BYTES - TAG_BYTES - SIGNATURE_BYTES {
        return Err(Error::Unsupported("Segment exceeds the size limit".into()));
    }
    let mut output = Vec::with_capacity(length);
    let failed = |_| Error::Corrupted("Bounded segment encoding failed".into());
    prefix.encode(&mut output).map_err(failed)?;
    for (ordinal, body) in segment.record_bodies.iter().enumerate() {
        prost::encoding::encode_key(2, prost::encoding::WireType::LengthDelimited, &mut output);
        original_record(segment, ordinal, body)?
            .encode_length_delimited(&mut output)
            .map_err(failed)?;
    }
    Ok(output)
}

fn payload(segment: &Segment, bodies: &[HashedBytes]) -> Result<mpb::OriginalSegmentPayload> {
    Ok(mpb::OriginalSegmentPayload {
        context: segment.context_bytes()?,
        records: bodies
            .iter()
            .enumerate()
            .map(|(ordinal, body)| original_record(segment, ordinal, body))
            .collect::<Result<_>>()?,
    })
}

#[cfg(test)]
mod reader_parity_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn decode_authenticated_raw_record(body: Vec<u8>) -> Result<Segment> {
        decode_authenticated_record(body, 0)
    }

    fn decode_authenticated_record(body: Vec<u8>, authority_sequence: u64) -> Result<Segment> {
        let key = DeviceKey::from_seed(&[19; 32])?;
        let index = index_key(&[3; 32]);
        let mut source = sample(&key);
        source.causality.authority.sequence = authority_sequence;
        let wire =
            encode_raw_record_bodies_for_test(&source, &[HashedBytes::new(body)], &index, &key)?;
        let identity = super::super::ObjectIdentityKey::from_master(&[3; 32])?;
        decode_with_identity_key(&wire, &index, &identity)
    }

    /// Every reader of decrypted records on a segment with these records.
    fn read_everywhere(records: Vec<IndexRecord>, batch: Option<BatchPart>) -> Vec<Result<()>> {
        let key = DeviceKey::from_seed(&[19; 32]).unwrap();
        let index = index_key(&[3; 32]);
        let mut source = sample(&key);
        source.record_bodies =
            super::super::encode_record_bodies(&records, key.device_id()).unwrap();
        source.records = records;
        source.batch = batch;
        let wire = encode_raw_record_bodies_for_test(&source, &source.record_bodies, &index, &key)
            .unwrap();
        let authenticated = AuthenticatedSegment::new(&wire).unwrap();
        vec![
            decode(&wire, &index).map(drop),
            page_carrier(&wire, &index).map(drop),
            authenticated.anchor_source(&index).map(drop),
            authenticated.recovery_source(&index).map(drop),
        ]
    }

    fn proof(byte: u8) -> IndexRecord {
        IndexRecord::CheckpointAttestation(super::super::CheckpointAttestation {
            manifest_hash: [byte; 32],
        })
    }

    #[test]
    fn a_proof_record_shares_a_segment_with_proof_records_only() {
        let other = || IndexRecord::CancelRetire {
            id: super::super::RetirementId([5; 32]),
        };
        for records in [vec![other(), proof(1)], vec![proof(1), other()]] {
            for result in read_everywhere(records, None) {
                assert!(matches!(
                    result,
                    Err(Error::Corrupted(message))
                        if message == "A segment must not mix ordinary, authority, and proof records"
                ));
            }
        }
        for records in [vec![other(), other()], vec![proof(1), proof(2)]] {
            for result in read_everywhere(records, None) {
                result.unwrap();
            }
        }
    }

    /// `check_proof_records` reads only a body's first tag; `validate_variant_framing`
    /// refuses every body with an unknown tag or a second field.
    #[test]
    fn a_proof_field_behind_another_field_refuses_the_segment() -> Result<()> {
        let key = DeviceKey::from_seed(&[19; 32])?;
        let index = index_key(&[3; 32]);
        let source = sample(&key);
        let encoded =
            |record: &IndexRecord| super::super::encode_record_body(record, key.device_id());
        let other = encoded(&IndexRecord::CancelRetire {
            id: super::super::RetirementId([5; 32]),
        })?;
        for (first, message) in [
            // Tag 95 names no record variant.
            (vec![0xfa, 0x05, 0], "Unknown index record variant 95"),
            (
                other.body().to_vec(),
                "Record body must have exactly one variant",
            ),
        ] {
            let hidden = HashedBytes::new([first.as_slice(), encoded(&proof(1))?.body()].concat());
            for bodies in [
                vec![hidden.clone()],
                vec![other.clone(), hidden.clone()],
                vec![hidden.clone(), other.clone()],
            ] {
                let wire = encode_raw_record_bodies_for_test(&source, &bodies, &index, &key)?;
                assert!(matches!(
                    decode(&wire, &index),
                    Err(Error::Corrupted(reason)) if reason == message
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn a_proof_segment_is_no_part_of_a_batch() {
        let batch = Some(BatchPart { part: 1, of: 2 });
        for records in [vec![proof(1)], vec![proof(1), proof(2)]] {
            for result in read_everywhere(records, batch) {
                assert!(matches!(
                    result,
                    Err(Error::Corrupted(message))
                        if message == "A segment with a proof record must not be part of a batch"
                ));
            }
        }
    }

    /// A manifest page serves only the records after it in a segment.
    #[test]
    fn a_page_resolves_only_versions_after_it_in_the_segment() -> Result<()> {
        use super::super::{
            ContentBody, EntryKind, ObjectIdentity, SubtreeId, UnitRef, VersionBody,
        };
        let key = DeviceKey::from_seed(&[19; 32])?;
        let index = index_key(&[3; 32]);
        let identity = super::super::ObjectIdentityKey::from_master(&[3; 32])?;
        let units = (0..3u8)
            .map(|byte| UnitRef {
                id: [byte + 1; 32],
                plain_len: 4,
            })
            .collect::<Vec<_>>();
        let body = ContentBody {
            size: 12,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: units.clone(),
            content_type: crate::core::attributes::OCTET_STREAM.to_owned(),
            attributes: Vec::new(),
        };
        let obj_id = ObjectIdentity::path_from_token(EntryKind::File, [4; 16]);
        let file_id = identity.file_id(&obj_id)?;
        let version = IndexRecord::Version(super::super::VersionRecord::new_with_identity(
            file_id,
            Vec::new(),
            "file".into(),
            VersionBody::Content(body),
            obj_id,
        )?);
        let manifest = super::super::manifest::Manifest::build(&units)?;
        let page = IndexRecord::Manifest(manifest.pages[0].1.clone());
        let decode = |records: Vec<IndexRecord>| -> Result<Segment> {
            let mut source = sample(&key);
            source.record_bodies = super::super::encode_record_bodies(&records, key.device_id())?;
            source.records = records;
            let wire =
                encode_raw_record_bodies_for_test(&source, &source.record_bodies, &index, &key)?;
            decode_with_identity_key(&wire, &index, &identity)
        };
        let decoded = decode(vec![page.clone(), version.clone()])?;
        assert!(matches!(
            &decoded.records[1],
            IndexRecord::Version(record) if record.content().is_some_and(|body| body.units == units)
        ));
        assert!(matches!(
            decode(vec![version, page]),
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    fn put_bytes(tag: u32, value: &[u8], output: &mut Vec<u8>) {
        prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, output);
        prost::encoding::encode_varint(value.len() as u64, output);
        output.extend_from_slice(value);
    }

    fn put_varint(tag: u32, value: u64, output: &mut Vec<u8>) {
        prost::encoding::encode_key(tag, prost::encoding::WireType::Varint, output);
        prost::encoding::encode_varint(value, output);
    }

    #[test]
    fn pack_locator_bound_counts_the_exact_signed_record() -> Result<()> {
        use crate::core::index::{MAX_PACK_LOCATOR_RECORD_BYTES, ObjectName, PackLocator};

        let key = DeviceKey::from_seed(&[19; 32])?;
        let locator = PackLocator::from_units(
            ObjectName::Pack {
                owner: key.device_id(),
                slot: 1,
                hash: [7; 32],
                len: 41,
            },
            [(
                [8; 32],
                0,
                41,
                crate::core::index::UnitEncryption {
                    scheme: crate::core::index::ContentScheme::V1,
                    epoch: KeyEpoch::for_key(&[3; 32]),
                    subtree: crate::core::index::SubtreeId::ROOT,
                },
            )],
        );
        let canonical =
            super::super::encode_record_body(&IndexRecord::PackLocator(locator), key.device_id())?;
        let Some(pb::index_record_body::Kind::PackLocator(locator)) =
            pb::IndexRecordBody::decode(canonical.body()).unwrap().kind
        else {
            unreachable!();
        };
        let encoded_locator = locator.encode_to_vec();
        // One tag and four length bytes around the locator, and a two-byte
        // tag and four length bytes around the unknown extension within it.
        let wire_headers = 11;
        for record_size in [
            MAX_PACK_LOCATOR_RECORD_BYTES,
            MAX_PACK_LOCATOR_RECORD_BYTES + 1,
        ] {
            let mut locator = encoded_locator.clone();
            put_bytes(
                100,
                &vec![0; record_size - wire_headers - locator.len()],
                &mut locator,
            );
            let mut record = Vec::with_capacity(record_size);
            put_bytes(2, &locator, &mut record);
            assert_eq!(record.len(), record_size);
            let decoded = decode_authenticated_raw_record(record);
            if record_size > MAX_PACK_LOCATOR_RECORD_BYTES {
                assert!(
                    matches!(decoded, Err(Error::Corrupted(message)) if message.contains("locator record"))
                );
                continue;
            }
            let decoded = decoded?;
            assert_eq!(decoded.record_body(0)?.body().len(), record_size);
            let IndexRecord::PackLocator(projected) = &decoded.records[0] else {
                unreachable!();
            };
            assert_eq!(projected.record_bytes()?, canonical.body().len());
        }
        Ok(())
    }

    #[test]
    fn format_polish_authenticated_segment_rejects_duplicate_pack_unit_length() -> Result<()> {
        let digest = pb::Digest {
            algorithm: 1,
            value: vec![7; 32],
        };
        let group = |unit: &[u8]| {
            let mut group = pb::PackUnitGroup {
                scheme: 1,
                key_epoch: Some(pb::Digest {
                    algorithm: 1,
                    value: vec![1; 32],
                }),
                subtree_id: None,
                units: Vec::new(),
            }
            .encode_to_vec();
            put_bytes(4, unit, &mut group);
            group
        };
        let mut unit = pb::PackUnit {
            unit_id: Some(digest.clone()),
            offset_bytes: 0,
            ciphertext_length_bytes: 16,
        }
        .encode_to_vec();
        unit.extend_from_slice(&[0x18, 0x10]);
        let mut locator = Vec::new();
        put_varint(1, 1, &mut locator);
        put_bytes(2, &digest.encode_to_vec(), &mut locator);
        put_varint(3, 16, &mut locator);
        put_bytes(4, &group(&unit), &mut locator);
        let mut record = Vec::new();
        put_bytes(2, &locator, &mut record);
        assert!(decode_authenticated_raw_record(record).is_err());

        let valid_unit = pb::PackUnit {
            unit_id: Some(digest.clone()),
            offset_bytes: 0,
            ciphertext_length_bytes: 16,
        }
        .encode_to_vec();
        let mut valid_locator = Vec::new();
        put_varint(1, 1, &mut valid_locator);
        put_bytes(2, &digest.encode_to_vec(), &mut valid_locator);
        put_varint(3, 16, &mut valid_locator);
        put_bytes(4, &group(&valid_unit), &mut valid_locator);
        let mut valid_record = Vec::new();
        put_bytes(2, &valid_locator, &mut valid_record);
        assert!(decode_authenticated_raw_record(valid_record).is_ok());
        Ok(())
    }

    #[test]
    fn format_polish_authenticated_segment_rejects_version_boolean_two() -> Result<()> {
        let record = |executable: u8| {
            let content = pb::ContentBody {
                content: Some(pb::content_body::Content::Empty(pb::Empty {})),
                ..Default::default()
            };
            let mut content_wire = vec![0x10, executable];
            content_wire.extend_from_slice(&content.encode_to_vec());
            let mut original = Vec::new();
            put_varint(1, 1, &mut original);
            put_bytes(2, &[4; 16], &mut original);
            put_bytes(4, b"file", &mut original);
            put_bytes(16, &content_wire, &mut original);
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::Version(original)),
            }
            .encode_to_vec()
        };
        let valid = decode_authenticated_raw_record(record(1));
        assert!(
            valid.is_ok(),
            "valid version control failed: {:?}",
            valid.err()
        );
        assert!(decode_authenticated_raw_record(record(2)).is_err());
        Ok(())
    }

    #[test]
    fn format_polish_authenticated_segment_rejects_policy_durations_out_of_range() -> Result<()> {
        let policy_record = |notice_ms: u64| {
            let mut policy = Vec::new();
            put_varint(2, notice_ms, &mut policy);
            let mut record = Vec::new();
            put_bytes(64, &policy, &mut record);
            record
        };
        for notice_ms in [
            crate::core::DAY_MS - 1,
            crate::core::index::MAX_POLICY_DURATION_MS + 1,
        ] {
            assert!(decode_authenticated_record(policy_record(notice_ms), 1).is_err());
        }

        let valid = decode_authenticated_record(policy_record(crate::core::DAY_MS), 1);
        assert!(
            valid.is_ok(),
            "valid policy control failed: {:?}",
            valid.err()
        );
        Ok(())
    }

    #[test]
    fn streamed_payload_matches_canonical_record_order_and_envelopes() -> Result<()> {
        let key = DeviceKey::from_seed(&[19; 32])?;
        let mut segment = sample(&key);
        segment.records = (0..600)
            .map(|ordinal| IndexRecord::MemberUpdate {
                name: Some(format!("streamed-{ordinal}")),
                role: None,
                max_format: None,
                readable_content_schemes: None,
            })
            .collect();
        segment.record_commits.clear();
        segment.record_bodies =
            super::super::encode_record_bodies(&segment.records, segment.device)?;
        assert_eq!(
            streamed_payload(&segment)?,
            payload(&segment, &segment.record_bodies)?.encode_to_vec()
        );
        Ok(())
    }

    #[test]
    fn published_record_envelopes_preserve_order_and_commit_time() -> Result<()> {
        #[derive(prost::Message)]
        struct Envelope {
            #[prost(bytes = "vec", tag = "1")]
            body: Vec<u8>,
            #[prost(uint64, tag = "2")]
            commit_time_ms: u64,
        }
        let key = DeviceKey::from_seed(&[19; 32])?;
        let mut segment = sample(&key);
        segment.records = (0..2)
            .map(|ordinal| IndexRecord::MemberUpdate {
                name: Some(format!("commit-{ordinal}")),
                role: None,
                max_format: None,
                readable_content_schemes: None,
            })
            .collect();
        segment.record_bodies =
            super::super::encode_record_bodies(&segment.records, segment.device)?;
        let message = payload(&segment, &segment.record_bodies)?;
        assert_eq!(message.records.len(), 2);
        for (ordinal, record) in message.records.iter().enumerate() {
            let envelope = Envelope::decode(record.encode_to_vec().as_slice()).unwrap();
            assert_eq!(envelope.commit_time_ms, segment.time_ms);
            assert_eq!(envelope.body, segment.record_bodies[ordinal].body());
        }
        Ok(())
    }

    #[test]
    fn resealing_preserves_each_record_commit_fact() -> Result<()> {
        let key = DeviceKey::from_seed(&[19; 32])?;
        let index = index_key(&[3; 32]);
        let mut segment = sample(&key);
        segment.records = (0..2)
            .map(|ordinal| IndexRecord::MemberUpdate {
                name: Some(format!("record-{ordinal}")),
                role: None,
                max_format: None,
                readable_content_schemes: None,
            })
            .collect();
        segment.record_bodies =
            super::super::encode_record_bodies(&segment.records, segment.device)?;
        segment.causality.authority.sequence = 1;
        segment.record_commits = vec![
            RecordCommit {
                commit_time_ms: 100,
            },
            RecordCommit {
                commit_time_ms: 250,
            },
        ];
        segment.time_ms = 1000;
        let first = decode(&encode(&segment, &index, &key)?, &index)?;
        segment.time_ms = 9000;
        let second = decode(&encode(&segment, &index, &key)?, &index)?;
        assert_eq!(first.record_commits, second.record_commits);
        assert_eq!(first.record_bodies, second.record_bodies);
        assert_ne!(first.time_ms, second.time_ms);
        let cached = serde_json::to_vec(&second).unwrap();
        assert_eq!(serde_json::from_slice::<Segment>(&cached).unwrap(), second);
        Ok(())
    }

    fn sample(key: &DeviceKey) -> Segment {
        let records = vec![];
        Segment {
            causality: SegmentCausality {
                base: super::super::SourceBase::Anchor([7; 32]),
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: VaultId([7; 16]),
            device: key.device_id(),
            seq: 1,
            prev: None,
            epoch: KeyEpoch::for_key(&[3; 32]),
            time_ms: 5,
            batch: None,
            record_commits: Vec::new(),
            record_bodies: super::super::encode_record_bodies(&records, key.device_id()).unwrap(),
            records,
        }
    }

    /// Proof carriers at the 16,384-author maximum with the longest lists and
    /// largest positions. The shared descriptor holds only the signed segment
    /// and fits the admission bound; the former layout that repeated the
    /// segment's context beside it did not. Run with --nocapture for sizes.
    #[test]
    fn proof_carrier_descriptors_at_the_author_maximum() -> Result<()> {
        use crate::core::index::checkpoint::{
            CONTRIBUTION_ADMISSION_MAX_BYTES as LIMIT, Contribution,
        };
        use crate::core::index::checkpoint_inputs::descriptor_contribution_encoded_len;
        use crate::core::index::{AuthorityRef, MAX_LISTED_AUTHORS, ObjectName, finality};

        let key = DeviceKey::from_seed(&[26; 32])?;
        let own = key.device_id();
        let mut devices = (0..MAX_LISTED_AUTHORS as u32)
            .map(|index| {
                let mut seed = [27; 32];
                seed[..4].copy_from_slice(&index.to_be_bytes());
                Ok(DeviceKey::from_seed(&seed)?.device_id())
            })
            .collect::<Result<Vec<_>>>()?;
        devices.sort();
        let foreign = devices.clone();
        devices.push(own);
        devices.sort();
        let author = |index: usize| devices[index];
        let position = |device| SegmentRef {
            device,
            seq: u64::MAX,
            hash: [5; 32],
        };
        let listed = foreign.iter().copied().map(position).collect::<Vec<_>>();
        let tip = |device| AuthorityRef {
            device,
            authority_seq: u64::MAX,
            segment_seq: u64::MAX,
            hash: [5; 32],
        };
        let carrier = |record: IndexRecord| -> Result<Segment> {
            let mut segment = sample(&key);
            segment.seq = u64::MAX;
            segment.prev = Some([6; 32]);
            segment.time_ms = u64::MAX;
            segment.causality.listed = listed.clone();
            segment.causality.authority = crate::core::index::SegmentAuthority {
                sequence: u64::MAX - 1,
                previous: Some(AuthorityRef {
                    device: own,
                    authority_seq: u64::MAX - 1,
                    segment_seq: u64::MAX - 1,
                    hash: [6; 32],
                }),
                dependencies: foreign.iter().copied().map(tip).collect(),
            };
            segment.record_bodies = vec![super::super::encode_record_body(&record, own)?];
            segment.records = vec![record];
            segment.record_commits = vec![RecordCommit {
                commit_time_ms: u64::MAX,
            }];
            Ok(segment)
        };
        let candidate = finality::SignedCandidate {
            vault_id: VaultId([7; 16]),
            previous_anchor: [2; 32],
            height: u64::MAX,
            checkpoint: ObjectName::Checkpoint {
                publisher: DeviceId([3; 32]),
                publication_seq: u64::MAX,
                hash: [4; 32],
                len: crate::core::index::checkpoint_manifest::MANIFEST_MAX_BYTES as u64,
            },
            frontier: (0..MAX_LISTED_AUTHORS)
                .map(|i| position(author(i)))
                .collect(),
            authority_tips: (0..MAX_LISTED_AUTHORS).map(|i| tip(author(i))).collect(),
            configuration_digest: [7; 32],
            finalized_epoch_ms: u64::MAX,
            compacted_versions: Vec::new(),
            head_bitmap_pages: finality::retained_state::PageList::default(),
            retired_bitmap_pages: finality::retained_state::PageList::default(),
            released_bitmap_pages: finality::retained_state::PageList::default(),
            compacted_packs: Vec::new(),
            plans: (0..finality::CANDIDATE_MAX_PLANS)
                .map(|index| finality::PlanDecision {
                    plan: {
                        let mut plan = [0xa5; 32];
                        plan[..8].copy_from_slice(&(index as u64).to_be_bytes());
                        plan
                    },
                    accepted: true,
                    author: author(index),
                })
                .collect(),
            upgrade_to_format: 0,
        };
        let index = index_key(&[3; 32]);
        let mut report = Vec::new();
        let mut sizes = Vec::new();
        for (label, record) in [
            ("anchor candidate", IndexRecord::AnchorCandidate(candidate)),
            (
                "anchor vote",
                IndexRecord::AnchorVoteV1(finality::AnchorVoteV1 {
                    candidate_hash: [1; 32],
                    previous_anchor: [2; 32],
                    voter: own,
                    signature: vec![3; 64],
                    survivors_verified: true,
                }),
            ),
            (
                "checkpoint attestation",
                IndexRecord::CheckpointAttestation(super::super::CheckpointAttestation {
                    manifest_hash: [1; 32],
                }),
            ),
            (
                "reclamation completed",
                IndexRecord::ReclamationCompleted(finality::ReclamationCompleted { plan: [8; 32] }),
            ),
        ] {
            let segment = match carrier(record) {
                Ok(segment) => segment,
                Err(error) => {
                    report.push(format!("{label}: carrier error {error}"));
                    continue;
                }
            };
            let wire =
                encode_raw_record_bodies_for_test(&segment, &segment.record_bodies, &index, &key)?;
            let descriptor = descriptor_contribution_encoded_len(&segment, wire.len() as u64)?;
            let hash = segment_hash(&wire);
            let shared = crate::core::index::checkpoint_inputs::OriginalContributions::new(
                &segment,
                hash,
                wire.len() as u64,
            )
            .with_original_source(&wire)
            .next()
            .ok_or(Error::Aborted)??;
            assert_eq!(shared.contribution.encoded_len(), descriptor);
            assert!(descriptor <= LIMIT, "{label}: {descriptor}");
            let short = Contribution::original_record_contribution_encoded_len(&segment, 0, 44)?;
            assert!(short <= LIMIT, "{label}: {short}");
            report.push(format!(
                "{label}: segment {} record body {} descriptor {descriptor} record {short} limit {LIMIT}",
                wire.len(),
                segment.record_body(0)?.body().len(),
            ));
            sizes.push(descriptor);
        }
        eprintln!("PROOF-MEASURE\n{}", report.join("\n"));
        assert_eq!(sizes.len(), 4, "{report:?}");
        Ok(())
    }

    /// Membership history produces no record contribution, so its record is
    /// not charged; an ordinary record at the same size is rejected.
    #[test]
    fn membership_records_are_exempt_from_the_record_admission_bound() -> Result<()> {
        use crate::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES as LIMIT;

        let key = DeviceKey::from_seed(&[25; 32])?;
        let mut segment = sample(&key);
        segment.records = vec![IndexRecord::VaultPolicy(Default::default())];
        segment.record_bodies = vec![HashedBytes::new(vec![0; LIMIT + 1])];
        segment.record_commits = vec![RecordCommit { commit_time_ms: 5 }];
        validate_original_contribution_sizes(&segment, 0)?;
        segment.records = vec![IndexRecord::CancelRetire {
            id: super::super::RetirementId([1; 32]),
        }];
        assert!(matches!(
            validate_original_contribution_sizes(&segment, 3),
            Err(Error::OriginalContributionTooLarge {
                record_ordinal: 3,
                limit_bytes: LIMIT,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn author_list_survives_decode_reseal_and_cached_serde() -> Result<()> {
        let key = DeviceKey::from_seed(&[23; 32])?;
        let mut entry = sample(&key);
        let dependency = SegmentRef {
            device: DeviceId([42; 32]),
            seq: 7,
            hash: [17; 32],
        };
        entry.causality.listed = vec![dependency];
        let wire = encode(&entry, &[3; 32], &key)?;
        let decoded = decode(&wire, &[3; 32])?;
        assert_eq!(decoded.causality.listed, vec![dependency]);
        let cached: Segment = serde_json::from_slice(
            &serde_json::to_vec(&decoded).map_err(|e| Error::Other(e.to_string()))?,
        )
        .map_err(|e| Error::Other(e.to_string()))?;
        let resealed = decode(&encode(&cached, &[3; 32], &key)?, &[3; 32])?;
        assert_eq!(resealed.causality.listed, vec![dependency]);
        Ok(())
    }

    /// The retired dependency field rejects its segment, and a list never
    /// names the segment's own author.
    #[test]
    fn retired_dependency_field_and_own_author_reject_the_segment() -> Result<()> {
        let key = DeviceKey::from_seed(&[22; 32])?;
        let entry = sample(&key);
        let index = index_key(&[3; 32]);
        let mut payload = payload(&entry, &entry.record_bodies)?.encode_to_vec();
        let reference = values::segment_ref_to_proto(&SegmentRef {
            device: DeviceId([42; 32]),
            seq: 7,
            hash: [17; 32],
        })
        .encode_to_vec();
        prost::encoding::encode_key(4, prost::encoding::WireType::LengthDelimited, &mut payload);
        prost::encoding::encode_varint(reference.len() as u64, &mut payload);
        payload.extend_from_slice(&reference);
        let bytes = seal_payload(&entry, &payload, &index, &key)?;
        assert!(decode(&bytes, &index).is_err());
        let mut own = sample(&key);
        own.seq = 2;
        own.prev = Some([1; 32]);
        own.causality.listed = vec![SegmentRef {
            device: key.device_id(),
            seq: 1,
            hash: [1; 32],
        }];
        assert!(encode(&own, &index, &key).is_err());
        Ok(())
    }

    #[test]
    fn round_trip_and_every_failure_mode() {
        let key = DeviceKey::generate().unwrap();
        let index = index_key(&[3; 32]);
        let bytes = encode(&sample(&key), &index, &key).unwrap();
        assert_eq!(decode(&bytes, &index).unwrap(), sample(&key));
        assert_eq!(peek_header(&bytes).unwrap().seq, 1);
        let mut headers = AuthenticatedSegmentHeaders::default();
        let originals = std::slice::from_ref(&bytes);
        for _ in 0..2 {
            assert_eq!(
                headers.authenticate(originals).unwrap()[0].header(),
                &authenticated_raw_header(&bytes).unwrap()
            );
        }
        let carrier = headers.authenticate(originals).unwrap().remove(0);
        let carrier = carrier.supported().unwrap();
        let hash = segment_hash(&bytes);
        let genesis_epoch = KeyEpoch::for_key(&[3; 32]);
        let mut keys = std::collections::BTreeMap::from([(genesis_epoch, Box::new([3; 32]))]);
        let first = headers
            .decode_authority(&carrier, hash, &[3; 32], Some(genesis_epoch), &keys)
            .unwrap();
        let repeat = headers
            .decode_authority(&carrier, hash, &[3; 32], Some(genesis_epoch), &keys)
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &repeat));
        assert!(
            headers
                .decode_authority(&carrier, hash, &[4; 32], Some(genesis_epoch), &keys)
                .is_err()
        );
        keys.clear();
        let without_identity = headers
            .decode_authority(&carrier, hash, &[3; 32], Some(genesis_epoch), &keys)
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(&first, &without_identity));
        assert_eq!(first, without_identity);
        // Wrong index key: signature fine, AEAD fails.
        assert!(matches!(
            decode(&bytes, &index_key(&[4; 32])),
            Err(Error::Corrupted(_))
        ));
        // Any flipped byte breaks the signature.
        for position in [0usize, 9, 41, 60, 80, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[position] ^= 1;
            assert!(decode(&tampered, &index).is_err());
            assert!(headers.authenticate(&[tampered]).is_err());
        }
        assert!(decode(&bytes[..bytes.len() - 1], &index).is_err());
        // A different author cannot reuse the signature.
        let other = DeviceKey::generate().unwrap();
        let mut forged = bytes.clone();
        forged[32..64].copy_from_slice(&other.device_id().0);
        assert!(decode(&forged, &index).is_err());
    }

    #[test]
    fn sidecar_alignment_and_projection_changes_are_never_silently_repaired() {
        let key = DeviceKey::from_seed(&[19; 32]).unwrap();
        let index = index_key(&[3; 32]);
        let mut segment = sample(&key);
        segment.records.push(IndexRecord::MemberUpdate {
            name: Some("synthetic name".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        });
        assert!(encode(&segment, &index, &key).is_err());
        segment.prepare_record_bodies().unwrap();
        assert!(segment.prepare_record_bodies().is_err());
        let stored = encode(&segment, &index, &key).unwrap();
        let reopened = decode(&stored, &index).unwrap();
        assert_eq!(reopened.record_bodies, segment.record_bodies);
        if let IndexRecord::MemberUpdate { name, .. } = &mut segment.records[0] {
            *name = Some("synthetic changed".into());
        }
        assert!(segment.validate_record_bodies().is_err());
        assert!(encode(&segment, &index, &key).is_err());
        segment.record_bodies.clear();
        assert!(segment.validate_record_bodies().is_err());
    }

    #[test]
    fn raw_fixture_has_valid_signature_and_reaches_record_validation() {
        let key = DeviceKey::from_seed(&[20; 32]).unwrap();
        let segment = sample(&key);
        let index = index_key(&[3; 32]);
        let unknown_record = HashedBytes::new(vec![0x82, 0x01, 0]);
        let bytes =
            encode_raw_record_bodies_for_test(&segment, &[unknown_record], &index, &key).unwrap();
        assert_eq!(verify_signature(&bytes).unwrap().device, key.device_id());
        assert!(decode(&bytes, &index).is_err());
    }

    #[test]
    fn authenticated_high_format_is_distinct_from_unsigned_claims_and_unknown_algorithms()
    -> Result<()> {
        let key = DeviceKey::from_seed(&[22; 32])?;
        let index = index_key(&[3; 32]);
        let mut segment = sample(&key);
        let bytes = encode(&segment, &index, &key)?;
        assert_eq!(&bytes[..8], b"CFSSEGM\n");
        assert_eq!(SEGMENT_HEADER_BYTES, 144);
        let mut forged = bytes.clone();
        forged[8..12].copy_from_slice(&3u32.to_be_bytes());
        assert!(!matches!(
            verify_signature(&forged),
            Err(Error::UnsupportedFormat { .. })
        ));
        segment.format = 3;
        assert!(encode(&segment, &index, &key).is_err());
        let high = encode_raw_record_bodies_for_test(&segment, &[], &index, &key)?;
        assert_eq!(authenticated_header(&high)?.format, 3);
        assert!(matches!(
            verify_signature(&high),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        assert!(matches!(
            decode(&high, &index),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        let mut unknown = high;
        unknown[116..120].copy_from_slice(&99u32.to_be_bytes());
        let end = unknown.len() - SIGNATURE_BYTES;
        let signature = key.sign(&unknown[..end]);
        unknown[end..].copy_from_slice(&signature);
        assert!(matches!(
            verify_signature(&unknown),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        segment.format = 0;
        let zero = encode_raw_record_bodies_for_test(&segment, &[], &index, &key)?;
        assert!(matches!(verify_signature(&zero), Err(Error::Corrupted(_))));
        let mut invalid_magic = bytes;
        invalid_magic[..8].copy_from_slice(b"BADMAGIC");
        assert!(peek_header(&invalid_magic).is_err());
        Ok(())
    }
}
