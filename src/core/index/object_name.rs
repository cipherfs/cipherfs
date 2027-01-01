//! Immutable, prefix-listable object names shared by stores and peers, plus the
//! binary [`SupersededObjectRef`] encoding used in `PageKind::SupersededObjects`.
//!
//! Opaque identities (`DeviceId`, `StoreId`) use unprefixed canonical lower-case
//! Crockford base32; hash values keep their registered `b3-` prefix. Sequence
//! numbers are 16-digit lower-case hexadecimal and byte lengths 8-digit
//! lower-case hexadecimal (`:08x`), so every name is lower case and safe on
//! case-insensitive filesystems.
//!
//! Sequence-named namespaces (`i/`, `a/`, `c/`, `p/`) place each object in a
//! shard directory named by the high 13 of its 16 sequence digits, so one
//! directory holds at most 4,096 objects and the lexical order of complete
//! names still equals sequence order. Hash-named namespaces (`k/`, `r/`) shard
//! by the first `HASH_SHARD_CHARS` characters of the base32 digest.

use super::ids::{DeviceId, StoreId};
use crate::core::crypto::{AlgorithmFamily, AlgorithmScope, Digest, HashAlgorithm};
use crate::core::format::page_frame::{OVERHEAD_BYTES as PAGE_OVERHEAD_BYTES, PAGE_MAX_BYTES};
use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Prefix listing every access-audit segment.
pub const AUDIT_PREFIX: &str = "a/";
/// Prefix listing every index segment container.
pub const SEGMENT_PREFIX: &str = "i/";
/// Prefix listing every remote content pack.
pub const PACK_PREFIX: &str = "p/";
/// Prefix listing checkpoint manifests by publisher and independent publication sequence.
pub const CHECKPOINT_PREFIX: &str = "c/";
/// Prefix listing unified `CFSPAGE\n` objects.
pub const CHECKPOINT_DATA_PREFIX: &str = "k/";
/// Maximum canonical object-name byte length in every namespace.
pub const MAX_OBJECT_NAME_BYTES: usize = 256;
/// Maximum byte length of a store container, checkpoint manifest, recovery object,
/// audit segment, or stop notice (32 MiB).
pub const MAX_STORE_OBJECT_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum byte length of a checkpoint manifest or recovery object (32 MiB).
pub const MAX_MANIFEST_OR_RECOVERY_BYTES: u64 = MAX_STORE_OBJECT_BYTES;
/// Directory-store path budget, in characters, for the longest object name.
pub const DIRECTORY_STORE_PATH_BUDGET_CHARS: usize = 192;
/// Maximum supported object-name component length in characters.
pub const MAX_OBJECT_NAME_COMPONENT_CHARS: usize = 140;
/// Hex digits of a sequence that name its shard directory: the high 13 of 16.
pub const SEQUENCE_SHARD_DIGITS: usize =
    super::store_layout::DEFAULT_SEQUENCE_SHARD_DIGITS as usize;
const HASH_SHARD_CHARS: usize = super::store_layout::DEFAULT_HASH_SHARD_CHARS as usize;
/// Sequences sharing one shard directory (the low three hex digits).
const SEQUENCE_SHARD_OBJECTS_COUNT: u64 = 1 << (4 * (16 - SEQUENCE_SHARD_DIGITS));
/// Most segments one container holds.
const MAX_CONTAINER_SEGMENTS: u64 = 4096;
/// Hash algorithm identifier for BLAKE3 in binary superseded-object references.
const SUPERSEDED_HASH_ALG_BLAKE3: u32 = 1;

/// Shard directory component of a sequence: its high 13 hex digits, a prefix
/// of the full 16-digit sequence that follows it.
struct Shard(u64);

impl fmt::Display for Shard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:0width$x}",
            self.0 / SEQUENCE_SHARD_OBJECTS_COUNT,
            width = SEQUENCE_SHARD_DIGITS
        )
    }
}

/// A parsed store or peer-transfer object name.
///
/// Format 1 has no `v/` vault marker; `cipherfs-store.json` supplies `vault_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ObjectName {
    /// Permanent format publication barrier (`u/b3-<hash>-<len:08x>`).
    FormatNotice {
        /// Digest of the complete signed notice.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Exact wire size (`1..=MAX_SEGMENT_BYTES`; format-1 `CFSSTOP\n` is 184 B).
        len: u64,
    },
    /// The store's own random identity (`s/<StoreId>`).
    Store(StoreId),
    /// One device log segment (peer-to-peer transfer only; ignored in stores).
    Segment {
        /// Author.
        device: DeviceId,
        /// Position in the author's log.
        seq: u64,
        /// BLAKE3 of the wire bytes.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Wire length.
        len: u64,
    },
    /// One independently signed access-audit segment (`a/`).
    AuditSegment {
        /// Author.
        device: DeviceId,
        /// Position in the author's log.
        seq: u64,
        /// BLAKE3 of the wire bytes.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Wire length.
        len: u64,
    },
    /// A remote content pack (`p/`).
    Pack {
        /// Owner of the durable allocation slot.
        owner: DeviceId,
        /// Nonzero owner-local slot, independent of author sequence.
        slot: u64,
        /// BLAKE3 of the pack bytes.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Pack length.
        len: u64,
    },
    /// Signed checkpoint manifest with a publisher-local publication sequence (`c/`).
    Checkpoint {
        /// Original publishing device.
        publisher: DeviceId,
        /// Nonzero sequence independent of ordinary author log positions.
        publication_seq: u64,
        /// BLAKE3 of the complete immutable manifest container.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Complete physical length in bytes.
        len: u64,
    },
    /// Unified encrypted `CFSPAGE\n` object (`k/<h>/b3-<hash>-<len:08x>`).
    CheckpointData {
        /// BLAKE3 of all physical bytes; the authenticated container identifies its kind.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Complete physical length in bytes.
        len: u64,
    },
    /// Signed `CFSRCVR\n` recovery object (`r/<h>/b3-<hash>-<len:08x>`).
    Recovery {
        /// BLAKE3 of the complete signed `CFSRCVR\n` bytes.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Complete physical length in bytes.
        len: u64,
    },
    /// Consecutive segments of one device concatenated into one container (`i/`).
    SegmentContainer {
        /// Author of every contained segment.
        device: DeviceId,
        /// Sequence number of the first contained segment.
        first: u64,
        /// Sequence number of the last contained segment.
        last: u64,
        /// BLAKE3 of the complete container bytes.
        #[serde(with = "crate::core::crypto::text::blake3")]
        hash: [u8; 32],
        /// Complete container length.
        len: u64,
    },
}

impl ObjectName {
    /// Whether an immutable log container ends within the supplied anchor cut.
    /// Ordinary segment names and containers straddling the cut stay in place.
    pub fn sealed_container_covered_by(&self, frontier: &[super::SegmentRef]) -> bool {
        let Self::SegmentContainer { device, last, .. } = self else {
            return false;
        };
        frontier
            .iter()
            .any(|tip| tip.device == *device && tip.seq >= *last)
    }

    /// Exact physical format stop notice identity.
    pub fn format_notice(bytes: &[u8]) -> Result<Self> {
        let len = bytes.len() as u64;
        if len == 0 || len > MAX_STORE_OBJECT_BYTES {
            return Err(malformed("Invalid format notice length"));
        }
        Ok(Self::FormatNotice {
            hash: *blake3::hash(bytes).as_bytes(),
            len,
        })
    }

    /// Exact physical checkpoint manifest identity; no authority is inferred.
    pub fn checkpoint(publisher: DeviceId, publication_seq: u64, bytes: &[u8]) -> Result<Self> {
        let len = bytes.len() as u64;
        if publication_seq == 0 || len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
            return Err(malformed("Checkpoint sequence or length is out of bounds"));
        }
        Ok(Self::Checkpoint {
            publisher,
            publication_seq,
            hash: *blake3::hash(bytes).as_bytes(),
            len,
        })
    }

    /// Exact immutable `CFSPAGE\n` object identity; no authority is inferred.
    pub fn checkpoint_data(bytes: &[u8]) -> Result<Self> {
        let len = bytes.len() as u64;
        if len < PAGE_OVERHEAD_BYTES as u64 || len > PAGE_MAX_BYTES as u64 {
            return Err(malformed("Checkpoint page length is out of bounds"));
        }
        Ok(Self::CheckpointData {
            hash: *blake3::hash(bytes).as_bytes(),
            len,
        })
    }

    /// Exact physical `CFSRCVR\n` recovery object identity; no authority is inferred.
    pub fn recovery(bytes: &[u8]) -> Result<Self> {
        let len = bytes.len() as u64;
        if len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
            return Err(malformed("Recovery object length is out of bounds"));
        }
        Ok(Self::Recovery {
            hash: *blake3::hash(bytes).as_bytes(),
            len,
        })
    }

    /// Container name committing to the exact container `bytes` of segments `first..=last`.
    pub fn segment_container(
        device: DeviceId,
        first: u64,
        last: u64,
        bytes: &[u8],
    ) -> Result<Self> {
        let name = Self::SegmentContainer {
            device,
            first,
            last,
            hash: *blake3::hash(bytes).as_bytes(),
            len: bytes.len() as u64,
        };
        name.check_container_bounds()?;
        Ok(name)
    }

    fn check_container_bounds(&self) -> Result<()> {
        match *self {
            Self::SegmentContainer {
                first, last, len, ..
            } if first >= 1
                && first <= last
                && last - first < MAX_CONTAINER_SEGMENTS
                && len > 0
                && len <= MAX_STORE_OBJECT_BYTES =>
            {
                Ok(())
            }
            Self::SegmentContainer { .. } => Err(malformed("Invalid segment container bounds")),
            _ => Ok(()),
        }
    }

    /// The pack name committing to `payload`.
    pub fn pack(owner: DeviceId, slot: u64, payload: &[u8]) -> Result<Self> {
        Ok(Self::pack_slot(super::PackId::new(
            owner,
            slot,
            *blake3::hash(payload).as_bytes(),
            payload.len() as u64,
        )?))
    }

    /// Canonical physical name of a complete frozen pack identity.
    pub fn pack_slot(identity: super::PackId) -> Self {
        Self::Pack {
            owner: identity.owner(),
            slot: identity.slot(),
            hash: identity.hash(),
            len: identity.length_bytes(),
        }
    }

    /// Complete pack identity, rejecting other object kinds and invalid slots.
    pub fn pack_id(&self) -> Option<super::PackId> {
        match *self {
            Self::Pack {
                owner,
                slot,
                hash,
                len,
            } => super::PackId::new(owner, slot, hash, len).ok(),
            _ => None,
        }
    }

    /// Expected (hash, length) of the payload, when the name commits to them.
    pub fn expected_content(&self) -> Option<([u8; 32], u64)> {
        match *self {
            Self::Segment { hash, len, .. }
            | Self::AuditSegment { hash, len, .. }
            | Self::Pack { hash, len, .. }
            | Self::Checkpoint { hash, len, .. }
            | Self::FormatNotice { hash, len }
            | Self::CheckpointData { hash, len }
            | Self::Recovery { hash, len }
            | Self::SegmentContainer { hash, len, .. } => Some((hash, len)),
            Self::Store(_) => None,
        }
    }

    /// Whether `payload` matches the hash and length the name commits to.
    pub fn matches_payload(&self, payload: &[u8]) -> bool {
        match self.expected_content() {
            Some((hash, len)) => {
                payload.len() as u64 == len && blake3::hash(payload).as_bytes() == &hash
            }
            None => true,
        }
    }

    /// Shard directory component of `seq` (its high 13 hex digits).
    pub fn sequence_shard(seq: u64) -> String {
        Shard(seq).to_string()
    }

    /// Prefix listing one device's segments.
    pub fn device_segment_prefix(device: &DeviceId) -> String {
        format!("i/{device}/")
    }

    /// Prefix listing every segment name of `device` at exactly `seq`.
    pub fn segment_position_prefix(device: &DeviceId, seq: u64) -> String {
        format!("i/{device}/{}/{seq:016x}-", Shard(seq))
    }

    /// Relative path of the unsealed tail file that starts at segment `first`.
    /// The leading dot keeps it out of every object listing.
    pub fn index_tail_path(device: &DeviceId, first: u64) -> String {
        format!("i/{device}/{}/.open-{first:016x}", Shard(first))
    }

    /// Prefix listing one device's access-audit segments.
    pub fn device_audit_prefix(device: &DeviceId) -> String {
        format!("a/{device}/")
    }

    /// Prefix listing one owner's packs.
    pub fn owner_pack_prefix(owner: &DeviceId) -> String {
        format!("p/{owner}/")
    }

    /// Exclusive listing cursor after every segment of `device` at or below `seq`.
    pub fn segment_cursor_after(device: &DeviceId, seq: u64) -> String {
        // '~' sorts after '-'; the shard directory is a prefix of the
        // fixed-width sequence, so later shards and positions order after it.
        format!("i/{device}/{}/{seq:016x}~", Shard(seq))
    }

    /// Parse one canonical name; anything else is `None`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::parse_checked(name).ok()
    }

    /// Parse a supported canonical name with a diagnostic that never includes input text.
    pub fn parse_checked(name: &str) -> Result<Self> {
        if name.len() > MAX_OBJECT_NAME_BYTES {
            return Err(malformed("Object name exceeds the size limit"));
        }
        let (kind, rest) = name
            .split_once('/')
            .ok_or_else(|| malformed("Invalid object-name framing"))?;
        let object = match kind {
            "u" => {
                let (hash, len) = split_length(rest)?;
                if len == 0 || len > MAX_STORE_OBJECT_BYTES {
                    return Err(malformed("Invalid format notice length"));
                }
                Self::FormatNotice {
                    hash: parse_digest(hash)?,
                    len,
                }
            }
            "s" => Self::Store(
                rest.parse()
                    .map_err(|_| malformed("Invalid store-marker identity"))?,
            ),
            "i" | "a" | "c" => {
                let (device, rest) = rest
                    .split_once('/')
                    .ok_or_else(|| malformed("Invalid segment-name framing"))?;
                let (shard, rest) = rest
                    .split_once('/')
                    .ok_or_else(|| malformed("Invalid segment-name shard framing"))?;
                let (position, len) = split_length(rest)?;
                let (seq, hash) = position
                    .split_once('-')
                    .ok_or_else(|| malformed("Invalid segment-name framing"))?;
                let seq = parse_sequence(shard, seq, "Invalid object-name sequence")?;
                if seq == 0 {
                    return Err(malformed("Object-name sequence must be nonzero"));
                }
                let device = parse_device(device)?;
                if kind == "i" {
                    if let Some((last, hash)) = hash.split_once('-') {
                        if last.len() == 16 {
                            if !is_lower_hex(last) {
                                return Err(malformed("Invalid container last sequence"));
                            }
                            let container = Self::SegmentContainer {
                                device,
                                first: seq,
                                last: u64::from_str_radix(last, 16)
                                    .map_err(|_| malformed("Invalid container last sequence"))?,
                                hash: parse_digest(hash)?,
                                len,
                            };
                            container.check_container_bounds()?;
                            if container.to_string() != name {
                                return Err(malformed("Noncanonical object name"));
                            }
                            return Ok(container);
                        }
                    }
                }
                let hash = parse_digest(hash)?;
                if kind == "c" {
                    if len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
                        return Err(malformed("Checkpoint length is out of bounds"));
                    }
                    Self::Checkpoint {
                        publisher: device,
                        publication_seq: seq,
                        hash,
                        len,
                    }
                } else if kind == "a" {
                    if len == 0 || len > MAX_STORE_OBJECT_BYTES {
                        return Err(malformed("Audit segment length is out of bounds"));
                    }
                    Self::AuditSegment {
                        device,
                        seq,
                        hash,
                        len,
                    }
                } else {
                    if len == 0 || len > super::segment::MAX_SEGMENT_BYTES as u64 {
                        return Err(malformed("Segment length is out of bounds"));
                    }
                    Self::Segment {
                        device,
                        seq,
                        hash,
                        len,
                    }
                }
            }
            "k" | "r" => {
                let (shard, rest) = rest
                    .split_once('/')
                    .ok_or_else(|| malformed("Invalid sharded object-name framing"))?;
                let (hash, len) = split_length(rest)?;
                let digest = parse_digest(hash)?;
                if shard != hash.get(3..3 + HASH_SHARD_CHARS).unwrap_or_default() {
                    return Err(malformed("Object-name shard differs from its hash"));
                }
                if kind == "k" {
                    if len < PAGE_OVERHEAD_BYTES as u64 || len > PAGE_MAX_BYTES as u64 {
                        return Err(malformed("Checkpoint page length is out of bounds"));
                    }
                    Self::CheckpointData { hash: digest, len }
                } else {
                    if len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
                        return Err(malformed("Recovery object length is out of bounds"));
                    }
                    Self::Recovery { hash: digest, len }
                }
            }
            "p" => {
                let (owner, rest) = rest
                    .split_once('/')
                    .ok_or_else(|| malformed("Invalid pack-name framing"))?;
                let (shard, rest) = rest
                    .split_once('/')
                    .ok_or_else(|| malformed("Invalid pack-name shard framing"))?;
                let (position, len) = split_length(rest)?;
                let (slot, hash) = position
                    .split_once('-')
                    .ok_or_else(|| malformed("Invalid pack-name slot framing"))?;
                let slot = parse_sequence(shard, slot, "Invalid pack-name slot")?;
                Self::pack_slot(
                    super::PackId::new(parse_device(owner)?, slot, parse_digest(hash)?, len)
                        .map_err(|error| Error::Corrupted(error.to_string()))?,
                )
            }
            _ => return Err(malformed("Unknown object-name namespace")),
        };
        if object.to_string() != name {
            return Err(malformed("Noncanonical object name"));
        }
        Ok(object)
    }
}

/// Binary reference to one superseded store object inside a
/// `PageKind::SupersededObjects` (`66`) reclamation leaf (`FORMAT.md §6.4`).
///
/// Layouts:
/// - Tag `1` (`CheckpointManifest`, 81 bytes):
///   `u8(1) ‖ publisher32 ‖ u64be(publication_seq) ‖ u32be(1) ‖ hash32 ‖ u32be(len)`
/// - Tag `2` (`Page`, 41 bytes):
///   `u8(2) ‖ u32be(1) ‖ hash32 ‖ u32be(len)`
/// - Tag `3` (`Recovery`, 41 bytes):
///   `u8(3) ‖ u32be(1) ‖ hash32 ‖ u32be(len)`
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupersededObjectRef {
    /// A superseded `c/` checkpoint manifest.
    CheckpointManifest {
        /// Original publishing device.
        publisher: DeviceId,
        /// Nonzero publication sequence.
        publication_seq: u64,
        /// BLAKE3 digest of the manifest bytes.
        hash: [u8; 32],
        /// Exact byte length (`1..=33,554,432`).
        len: u32,
    },
    /// A superseded `k/` `CFSPAGE\n` object.
    Page {
        /// BLAKE3 digest of the page bytes.
        hash: [u8; 32],
        /// Exact byte length (`96..=8,388,608`).
        len: u32,
    },
    /// A superseded `r/` `CFSRCVR\n` recovery object.
    Recovery {
        /// BLAKE3 digest of the recovery object bytes.
        hash: [u8; 32],
        /// Exact byte length (`1..=33,554,432`).
        len: u32,
    },
}

impl SupersededObjectRef {
    /// Binary wire size of a `CheckpointManifest` reference.
    pub const MANIFEST_BYTES: usize = 81;
    /// Binary wire size of a `Page` reference.
    pub const PAGE_BYTES: usize = 41;
    /// Binary wire size of a `Recovery` reference.
    #[cfg(test)]
    pub const RECOVERY_BYTES: usize = 41;

    /// Convert a superseded `c/`, `k/`, or `r/` [`ObjectName`] into its binary reference.
    pub fn from_object_name(name: &ObjectName) -> Result<Self> {
        match *name {
            ObjectName::Checkpoint {
                publisher,
                publication_seq,
                hash,
                len,
            } => {
                if publication_seq == 0 || len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
                    return Err(malformed(
                        "Invalid superseded checkpoint manifest reference",
                    ));
                }
                Ok(Self::CheckpointManifest {
                    publisher,
                    publication_seq,
                    hash,
                    len: len as u32,
                })
            }
            ObjectName::CheckpointData { hash, len } => {
                if len < PAGE_OVERHEAD_BYTES as u64 || len > PAGE_MAX_BYTES as u64 {
                    return Err(malformed("Invalid superseded page reference length"));
                }
                Ok(Self::Page {
                    hash,
                    len: len as u32,
                })
            }
            ObjectName::Recovery { hash, len } => {
                if len == 0 || len > MAX_MANIFEST_OR_RECOVERY_BYTES {
                    return Err(malformed("Invalid superseded recovery object length"));
                }
                Ok(Self::Recovery {
                    hash,
                    len: len as u32,
                })
            }
            _ => Err(malformed(
                "Superseded object reference must name a checkpoint manifest, page, or recovery object",
            )),
        }
    }

    /// Reconstruct the canonical [`ObjectName`] named by this reference.
    pub fn to_object_name(self) -> ObjectName {
        match self {
            Self::CheckpointManifest {
                publisher,
                publication_seq,
                hash,
                len,
            } => ObjectName::Checkpoint {
                publisher,
                publication_seq,
                hash,
                len: u64::from(len),
            },
            Self::Page { hash, len } => ObjectName::CheckpointData {
                hash,
                len: u64::from(len),
            },
            Self::Recovery { hash, len } => ObjectName::Recovery {
                hash,
                len: u64::from(len),
            },
        }
    }

    /// Append this reference's canonical binary representation to `out`.
    pub fn encode(self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::CheckpointManifest {
                publisher,
                publication_seq,
                hash,
                len,
            } => {
                if publication_seq == 0
                    || len == 0
                    || u64::from(len) > MAX_MANIFEST_OR_RECOVERY_BYTES
                {
                    return Err(malformed(
                        "Invalid superseded checkpoint manifest reference",
                    ));
                }
                out.push(1);
                out.extend_from_slice(&publisher.0);
                out.extend_from_slice(&publication_seq.to_be_bytes());
                out.extend_from_slice(&SUPERSEDED_HASH_ALG_BLAKE3.to_be_bytes());
                out.extend_from_slice(&hash);
                out.extend_from_slice(&len.to_be_bytes());
            }
            Self::Page { hash, len } => {
                if (len as usize) < PAGE_OVERHEAD_BYTES || (len as usize) > PAGE_MAX_BYTES {
                    return Err(malformed("Invalid superseded page reference length"));
                }
                out.push(2);
                out.extend_from_slice(&SUPERSEDED_HASH_ALG_BLAKE3.to_be_bytes());
                out.extend_from_slice(&hash);
                out.extend_from_slice(&len.to_be_bytes());
            }
            Self::Recovery { hash, len } => {
                if len == 0 || u64::from(len) > MAX_MANIFEST_OR_RECOVERY_BYTES {
                    return Err(malformed("Invalid superseded recovery object length"));
                }
                out.push(3);
                out.extend_from_slice(&SUPERSEDED_HASH_ALG_BLAKE3.to_be_bytes());
                out.extend_from_slice(&hash);
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode the next binary superseded-object reference from the front of `bytes`.
    /// Unknown nonzero tags (`> 3`) or hash algorithms (`> 1`) return [`Error::Unsupported`].
    pub fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(malformed("Truncated superseded object reference"));
        };
        match tag {
            0 => Err(malformed("Zero superseded object tag")),
            1 => {
                if rest.len() < Self::MANIFEST_BYTES - 1 {
                    return Err(malformed("Truncated superseded manifest reference"));
                }
                let publisher = DeviceId(crate::core::helpers::try_bytes_into(&rest[..32])?);
                let publication_seq =
                    u64::from_be_bytes(crate::core::helpers::try_bytes_into(&rest[32..40])?);
                let hash_alg =
                    u32::from_be_bytes(crate::core::helpers::try_bytes_into(&rest[40..44])?);
                check_superseded_hash_alg(hash_alg)?;
                let hash = crate::core::helpers::try_bytes_into(&rest[44..76])?;
                let len = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&rest[76..80])?);
                if publication_seq == 0
                    || len == 0
                    || u64::from(len) > MAX_MANIFEST_OR_RECOVERY_BYTES
                {
                    return Err(malformed(
                        "Invalid superseded checkpoint manifest reference",
                    ));
                }
                Ok((
                    Self::CheckpointManifest {
                        publisher,
                        publication_seq,
                        hash,
                        len,
                    },
                    &rest[80..],
                ))
            }
            2 | 3 => {
                if rest.len() < Self::PAGE_BYTES - 1 {
                    return Err(malformed("Truncated superseded object reference"));
                }
                let hash_alg =
                    u32::from_be_bytes(crate::core::helpers::try_bytes_into(&rest[..4])?);
                check_superseded_hash_alg(hash_alg)?;
                let hash = crate::core::helpers::try_bytes_into(&rest[4..36])?;
                let len = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&rest[36..40])?);
                if tag == 2 {
                    if (len as usize) < PAGE_OVERHEAD_BYTES || (len as usize) > PAGE_MAX_BYTES {
                        return Err(malformed("Invalid superseded page reference length"));
                    }
                    Ok((Self::Page { hash, len }, &rest[40..]))
                } else {
                    if len == 0 || u64::from(len) > MAX_MANIFEST_OR_RECOVERY_BYTES {
                        return Err(malformed("Invalid superseded recovery object length"));
                    }
                    Ok((Self::Recovery { hash, len }, &rest[40..]))
                }
            }
            other => Err(Error::Unsupported(format!(
                "Unsupported superseded object tag {other}"
            ))),
        }
    }
}

fn check_superseded_hash_alg(hash_alg: u32) -> Result<()> {
    match hash_alg {
        0 => Err(malformed("Zero superseded object hash algorithm")),
        SUPERSEDED_HASH_ALG_BLAKE3 => Ok(()),
        other => Err(Error::Unsupported(format!(
            "Unsupported superseded object hash algorithm {other}"
        ))),
    }
}

#[cfg(test)]
#[test]
fn anchor_covers_only_whole_log_containers_of_the_same_author() {
    let own = DeviceId([1; 32]);
    let other = DeviceId([2; 32]);
    let frontier = [super::SegmentRef {
        device: own,
        seq: 7,
        hash: [8; 32],
    }];
    let container = |device, last| ObjectName::SegmentContainer {
        device,
        first: 3,
        last,
        hash: [9; 32],
        len: 1000,
    };
    assert!(container(own, 7).sealed_container_covered_by(&frontier));
    assert!(!container(own, 8).sealed_container_covered_by(&frontier));
    assert!(!container(other, 7).sealed_container_covered_by(&frontier));
    let ordinary = ObjectName::Segment {
        device: own,
        seq: 7,
        hash: [9; 32],
        len: 1000,
    };
    assert!(!ordinary.sealed_container_covered_by(&frontier));
}

fn malformed(message: &'static str) -> Error {
    Error::Corrupted(message.into())
}

fn parse_device(text: &str) -> Result<DeviceId> {
    text.parse()
        .map_err(|_| malformed("Invalid object-name device identity"))
}

fn parse_digest(text: &str) -> Result<[u8; 32]> {
    match text.split_once('-').map(|(algorithm, _)| algorithm) {
        Some("b3") => {}
        Some(_) => {
            return Err(Error::Unsupported(
                "Unknown object-name hash algorithm".into(),
            ));
        }
        None => return Err(malformed("Object-name hash algorithm is missing")),
    }
    crate::core::wire::ensure_usable(
        AlgorithmFamily::Hash,
        HashAlgorithm::Blake3.id(),
        AlgorithmScope::IdentityHash,
    )?;
    let digest: Digest = text
        .parse()
        .map_err(|_| malformed("Invalid object-name digest"))?;
    crate::core::helpers::try_bytes_into(digest.as_bytes())
}

fn split_length(text: &str) -> Result<(&str, u64)> {
    let (body, length) = text
        .rsplit_once('-')
        .ok_or_else(|| malformed("Object-name length is missing"))?;
    Ok((body, parse_len(length)?))
}

/// A 16-digit lower-hex sequence below the shard directory that must equal
/// its high 13 digits.
fn parse_sequence(shard: &str, text: &str, message: &'static str) -> Result<u64> {
    if text.len() != 16 || !is_lower_hex(text) {
        return Err(malformed(message));
    }
    if shard.len() != SEQUENCE_SHARD_DIGITS || !text.starts_with(shard) {
        return Err(malformed("Object-name shard differs from its sequence"));
    }
    u64::from_str_radix(text, 16).map_err(|_| malformed(message))
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// An object length: exactly eight lower-case hex digits (`:08x`).
fn parse_len(text: &str) -> Result<u64> {
    if text.len() != 8 || !is_lower_hex(text) {
        return Err(malformed("Invalid object-name length"));
    }
    u64::from_str_radix(text, 16).map_err(|_| malformed("Invalid object-name length"))
}

impl fmt::Display for ObjectName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FormatNotice { hash, len } => write!(
                formatter,
                "u/{}-{len:08x}",
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
            Self::Store(id) => write!(formatter, "s/{id}"),
            Self::Segment {
                device,
                seq,
                hash,
                len,
            } => write!(
                formatter,
                "i/{device}/{}/{seq:016x}-{}-{len:08x}",
                Shard(*seq),
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
            Self::AuditSegment {
                device,
                seq,
                hash,
                len,
            } => write!(
                formatter,
                "a/{device}/{}/{seq:016x}-{}-{len:08x}",
                Shard(*seq),
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
            Self::Pack {
                owner,
                slot,
                hash,
                len,
            } => write!(
                formatter,
                "p/{owner}/{}/{slot:016x}-{}-{len:08x}",
                Shard(*slot),
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
            Self::Checkpoint {
                publisher,
                publication_seq,
                hash,
                len,
            } => write!(
                formatter,
                "c/{publisher}/{}/{publication_seq:016x}-{}-{len:08x}",
                Shard(*publication_seq),
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
            Self::CheckpointData { hash, len } => {
                let digest = Digest::new(HashAlgorithm::Blake3, hash)
                    .map_err(|_| fmt::Error)?
                    .to_string();
                write!(
                    formatter,
                    "k/{}/{}-{len:08x}",
                    &digest[3..3 + HASH_SHARD_CHARS],
                    digest
                )
            }
            Self::Recovery { hash, len } => {
                let digest = Digest::new(HashAlgorithm::Blake3, hash)
                    .map_err(|_| fmt::Error)?
                    .to_string();
                write!(
                    formatter,
                    "r/{}/{}-{len:08x}",
                    &digest[3..3 + HASH_SHARD_CHARS],
                    digest
                )
            }
            Self::SegmentContainer {
                device,
                first,
                last,
                hash,
                len,
            } => write!(
                formatter,
                "i/{device}/{}/{first:016x}-{last:016x}-{}-{len:08x}",
                Shard(*first),
                Digest::new(HashAlgorithm::Blake3, hash).map_err(|_| fmt::Error)?
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_reject_noncanonical_forms() {
        let names = [
            ObjectName::Store(StoreId([2; 16])),
            ObjectName::FormatNotice {
                hash: [6; 32],
                len: 184,
            },
            ObjectName::Segment {
                device: DeviceId([3; 32]),
                seq: 17,
                hash: [4; 32],
                len: 99,
            },
            ObjectName::Pack {
                owner: DeviceId([7; 32]),
                slot: 1,
                hash: [0xab; 32],
                len: 6 * 1024 * 1024,
            },
            ObjectName::Recovery {
                hash: [5; 32],
                len: 120,
            },
        ];
        for name in names {
            let text = name.to_string();
            assert!(!text.contains('.'));
            assert_eq!(ObjectName::parse(&text), Some(name));
        }
        let segment = names[2].to_string();
        assert!(ObjectName::parse(&segment.to_uppercase()).is_none());
        assert!(ObjectName::parse(&segment.replace("-00000063", "-0000063")).is_none());
        assert!(ObjectName::parse(&segment.replace("-00000063", "-99")).is_none());
        assert!(ObjectName::parse(&format!("{segment}-1")).is_none());
        assert!(ObjectName::parse("i/../x").is_none());
        assert!(ObjectName::parse("tmp/x").is_none());
        // `v/` vault markers are removed in format 1.
        assert!(ObjectName::parse(&format!("v/{}", "0".repeat(26))).is_none());

        // `u/` accepts any length in 1..=MAX_SEGMENT_BYTES (supporting future notices).
        let future_notice = ObjectName::FormatNotice {
            hash: [8; 32],
            len: 512,
        };
        assert_eq!(
            ObjectName::parse(&future_notice.to_string()),
            Some(future_notice)
        );
        assert!(ObjectName::parse(&format!("u/b3-{}-00000000", "0".repeat(52))).is_none());

        let device = DeviceId([3; 32]);
        let cursor = ObjectName::segment_cursor_after(&device, 17);
        assert!(segment.as_str() < cursor.as_str());
        let next = ObjectName::Segment {
            device,
            seq: 18,
            hash: [0; 32],
            len: 1,
        }
        .to_string();
        assert!(cursor < next);
    }

    #[test]
    fn all_names_have_independent_leading_zero_vectors() -> Result<()> {
        let value = "0".repeat(52);
        let device = DeviceId([0; 32]);
        let fixtures = [
            (
                ObjectName::Store(StoreId([0; 16])),
                format!("s/{}", "0".repeat(26)),
            ),
            (
                ObjectName::FormatNotice {
                    hash: [0; 32],
                    len: 184,
                },
                format!("u/b3-{value}-000000b8"),
            ),
            (
                ObjectName::Segment {
                    device,
                    seq: 16,
                    hash: [0; 32],
                    len: 1,
                },
                format!("i/{value}/0000000000000/0000000000000010-b3-{value}-00000001"),
            ),
            (
                ObjectName::AuditSegment {
                    device,
                    seq: 0x1000,
                    hash: [0; 32],
                    len: 1,
                },
                format!("a/{value}/0000000000001/0000000000001000-b3-{value}-00000001"),
            ),
            (
                ObjectName::Checkpoint {
                    publisher: device,
                    publication_seq: 0xfff,
                    hash: [0; 32],
                    len: 1,
                },
                format!("c/{value}/0000000000000/0000000000000fff-b3-{value}-00000001"),
            ),
            (
                ObjectName::Pack {
                    owner: device,
                    slot: 16,
                    hash: [0; 32],
                    len: 1,
                },
                format!("p/{value}/0000000000000/0000000000000010-b3-{value}-00000001"),
            ),
            (
                ObjectName::Recovery {
                    hash: [0; 32],
                    len: MAX_MANIFEST_OR_RECOVERY_BYTES,
                },
                format!("r/0/b3-{value}-02000000"),
            ),
        ];
        for (name, expected) in fixtures {
            assert_eq!(name.to_string(), expected);
            assert_eq!(ObjectName::parse_checked(&expected)?, name);
        }
        assert_eq!(
            ObjectName::device_segment_prefix(&device),
            format!("i/{value}/")
        );
        assert_eq!(
            ObjectName::segment_position_prefix(&device, 0x1234_5678_9abc_def0),
            format!("i/{value}/123456789abcd/123456789abcdef0-")
        );
        assert_eq!(
            ObjectName::segment_cursor_after(&device, 0x1fff),
            format!("i/{value}/0000000000001/0000000000001fff~")
        );
        Ok(())
    }

    #[test]
    fn superseded_object_refs_encode_decode_and_classify_errors() -> Result<()> {
        let refs = [
            SupersededObjectRef::CheckpointManifest {
                publisher: DeviceId([1; 32]),
                publication_seq: 7,
                hash: [2; 32],
                len: 256,
            },
            SupersededObjectRef::Page {
                hash: [3; 32],
                len: PAGE_OVERHEAD_BYTES as u32 + 10,
            },
            SupersededObjectRef::Recovery {
                hash: [4; 32],
                len: 512,
            },
        ];
        let mut buf = Vec::new();
        for item in refs {
            let start = buf.len();
            item.encode(&mut buf)?;
            let expected_len = match item {
                SupersededObjectRef::CheckpointManifest { .. } => {
                    SupersededObjectRef::MANIFEST_BYTES
                }
                SupersededObjectRef::Page { .. } => SupersededObjectRef::PAGE_BYTES,
                SupersededObjectRef::Recovery { .. } => SupersededObjectRef::RECOVERY_BYTES,
            };
            assert_eq!(buf.len() - start, expected_len);
            assert_eq!(
                SupersededObjectRef::from_object_name(&item.to_object_name())?,
                item
            );
        }
        let mut cursor = buf.as_slice();
        let mut decoded = Vec::new();
        while !cursor.is_empty() {
            let (item, rest) = SupersededObjectRef::decode_next(cursor)?;
            decoded.push(item);
            cursor = rest;
        }
        assert_eq!(decoded, refs);

        // Unknown nonzero tag -> Unsupported.
        assert!(matches!(
            SupersededObjectRef::decode_next(&[4; 41]),
            Err(Error::Unsupported(_))
        ));
        // Zero tag -> Corrupted.
        assert!(matches!(
            SupersededObjectRef::decode_next(&[0; 41]),
            Err(Error::Corrupted(_))
        ));
        // Unknown hash algorithm -> Unsupported.
        let mut future_hash = Vec::new();
        refs[1].encode(&mut future_hash)?;
        future_hash[1..5].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            SupersededObjectRef::decode_next(&future_hash),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn sharded_names_order_by_sequence_and_cursors_cross_shard_boundaries() {
        let device = DeviceId([9; 32]);
        let mut seqs = vec![1u64, 0xffe, 0xfff, 0x1000, 0x1001, 0x1fff, 0x2000, 0x10000];
        seqs.extend([u64::MAX - 1, u64::MAX, 0xffff_ffff_ffff_f000]);
        seqs.sort_unstable();
        let kinds: [fn(u64) -> ObjectName; 4] = [
            |seq| ObjectName::Segment {
                device: DeviceId([9; 32]),
                seq,
                hash: [seq as u8; 32],
                len: 7,
            },
            |seq| ObjectName::AuditSegment {
                device: DeviceId([9; 32]),
                seq,
                hash: [1; 32],
                len: 7,
            },
            |seq| ObjectName::Checkpoint {
                publisher: DeviceId([9; 32]),
                publication_seq: seq,
                hash: [2; 32],
                len: 7,
            },
            |seq| ObjectName::Pack {
                owner: DeviceId([9; 32]),
                slot: seq,
                hash: [3; 32],
                len: 7,
            },
        ];
        for kind in kinds {
            let names: Vec<String> = seqs.iter().map(|seq| kind(*seq).to_string()).collect();
            let mut sorted = names.clone();
            sorted.sort();
            assert_eq!(sorted, names);
            for (seq, name) in seqs.iter().zip(&names) {
                let (directory, file) = name.rsplit_once('/').unwrap_or_default();
                let shard = directory.rsplit('/').next().unwrap_or_default();
                assert_eq!(shard, ObjectName::sequence_shard(*seq));
                assert!(file.starts_with(&format!("{shard}{:03x}", seq & 0xfff)));
                assert_eq!(ObjectName::parse(name), Some(kind(*seq)));
            }
        }
        for window in seqs.windows(2) {
            let cursor = ObjectName::segment_cursor_after(&device, window[0]);
            assert!(kinds[0](window[0]).to_string() < cursor);
            assert!(cursor < kinds[0](window[1]).to_string());
            let position = ObjectName::segment_position_prefix(&device, window[0]);
            assert!(kinds[0](window[0]).to_string().starts_with(&position));
            assert!(!kinds[0](window[1]).to_string().starts_with(&position));
        }
    }

    #[test]
    fn malformed_and_unsupported_names_are_diagnosed_without_input() {
        let name = ObjectName::Segment {
            device: DeviceId([0; 32]),
            seq: 16,
            hash: [0; 32],
            len: 1,
        }
        .to_string();
        for malformed_name in [
            name.replace("0000000000000010", "0000000000000000"),
            name.replace("0000000000000010", "000000000000000A"),
            name.replace("0000000000000010", "10"),
            name.replace("-00000001", "-00000000"),
            name.replace("i/", "a/").replace("-00000001", "-00000000"),
            format!("k/0/b3-{}-0000005f", "0".repeat(52)),
            format!("k/0/b3-{}-00800001", "0".repeat(52)),
            format!("r/0/b3-{}-02000001", "0".repeat(52)),
            name.replace("-00000001", "-1"),
            name.replace("-00000001", "-000000001"),
            name.replace("-00000001", "-0000000A"),
            name.replace("b3-000", "b3-O00"),
            name.replace("b3-000", "b3-0000"),
            format!(
                "i/ed25519-{}/0000000000000/0000000000000010-b3-{}-00000001",
                "0".repeat(52),
                "0".repeat(52)
            ),
            name.replace("/0000000000000/", "/"),
            format!("{name}/extra"),
            "v/00000000000000000000000000".to_owned(),
            "s/111111111111111".to_owned(),
            format!("s/{}", "0".repeat(25)),
            "x".repeat(257),
        ] {
            let error = ObjectName::parse_checked(&malformed_name);
            assert!(matches!(error, Err(Error::Corrupted(_))));
            assert!(ObjectName::parse(&malformed_name).is_none());
        }
        for unsupported in [
            name.replace("b3-", "sha256-"),
            name.replace("b3-", "sha512-"),
            name.replace("b3-", "unknown-secret-value."),
        ] {
            let error = ObjectName::parse_checked(&unsupported);
            assert!(matches!(error, Err(Error::Unsupported(_))));
            if let Err(error) = error {
                assert!(!error.to_string().contains(&unsupported));
                assert!(!error.to_string().contains("secret-value"));
            }
            assert!(ObjectName::parse(&unsupported).is_none());
        }
    }

    #[test]
    fn hash_sharded_k_and_r_names_require_matching_shard() -> Result<()> {
        for name in [
            ObjectName::checkpoint_data(&[0xaa; PAGE_OVERHEAD_BYTES])?,
            ObjectName::recovery(b"recovery payload")?,
        ] {
            let text = name.to_string();
            assert_eq!(ObjectName::parse_checked(&text)?, name);
            let prefix = &text[..2];
            let wrong = text.replacen(prefix, &format!("{prefix}z/"), 1);
            assert!(ObjectName::parse_checked(&wrong).is_err());
            let flat = format!(
                "{prefix}{}",
                text.split_once('/').unwrap().1.split_once('/').unwrap().1
            );
            assert!(ObjectName::parse_checked(&flat).is_err());
        }
        Ok(())
    }

    #[test]
    fn object_json_requires_canonical_typed_values()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let name = ObjectName::Segment {
            device: DeviceId([0; 32]),
            seq: 1,
            hash: [0; 32],
            len: 2,
        };
        let mut value = serde_json::to_value(name)?;
        assert_eq!(value["Segment"]["device"], "0".repeat(52));
        assert_eq!(value["Segment"]["hash"], format!("b3-{}", "0".repeat(52)));
        assert_eq!(serde_json::from_value::<ObjectName>(value.clone())?, name);
        value["Segment"]["hash"] = serde_json::to_value([0u8; 32])?;
        assert!(serde_json::from_value::<ObjectName>(value.clone()).is_err());
        value["Segment"]["hash"] = serde_json::json!(format!("sha256-{}", "0".repeat(52)));
        assert!(serde_json::from_value::<ObjectName>(value).is_err());
        Ok(())
    }

    fn widest_names() -> Vec<ObjectName> {
        let device = DeviceId([0xff; 32]);
        let hash = [0xff; 32];
        vec![
            ObjectName::Store(StoreId([0xff; 16])),
            ObjectName::FormatNotice {
                hash,
                len: MAX_STORE_OBJECT_BYTES,
            },
            ObjectName::Segment {
                device,
                seq: u64::MAX,
                hash,
                len: super::super::segment::MAX_SEGMENT_BYTES as u64,
            },
            ObjectName::AuditSegment {
                device,
                seq: u64::MAX,
                hash,
                len: MAX_STORE_OBJECT_BYTES,
            },
            ObjectName::Checkpoint {
                publisher: device,
                publication_seq: u64::MAX,
                hash,
                len: MAX_MANIFEST_OR_RECOVERY_BYTES,
            },
            ObjectName::Pack {
                owner: device,
                slot: u64::MAX,
                hash,
                len: super::super::MAX_PACK_OBJECT_BYTES,
            },
            ObjectName::CheckpointData {
                hash,
                len: PAGE_MAX_BYTES as u64,
            },
            ObjectName::Recovery {
                hash,
                len: MAX_MANIFEST_OR_RECOVERY_BYTES,
            },
        ]
    }

    #[test]
    fn object_names_fit_the_pinned_path_budget() -> Result<()> {
        let mut longest = 0;
        let mut longest_component = 0;
        for name in widest_names() {
            let text = name.to_string();
            assert_eq!(ObjectName::parse_checked(&text)?, name);
            longest = longest.max(text.len());
            for component in text.split('/') {
                longest_component = longest_component.max(component.len());
            }
        }
        // Without the old 8-char `ed25519-` prefix, segment/audit/checkpoint/pack are 150 chars.
        assert_eq!(longest, 150);
        assert_eq!(longest_component, 81);
        assert!(longest <= DIRECTORY_STORE_PATH_BUDGET_CHARS);
        assert!(longest_component <= MAX_OBJECT_NAME_COMPONENT_CHARS);
        Ok(())
    }

    fn container(first: u64, last: u64) -> ObjectName {
        ObjectName::SegmentContainer {
            device: DeviceId([9; 32]),
            first,
            last,
            hash: [6; 32],
            len: 4 * 1024 * 1024,
        }
    }

    #[test]
    fn container_names_round_trip_and_the_longest_fits_the_budget() {
        let name = container(0x1234_5678, 0x1234_5678 + 4095);
        let text = name.to_string();
        assert_eq!(ObjectName::parse(&text), Some(name));
        assert!(text.starts_with(&format!("i/{}/", DeviceId([9; 32]))));
        assert!(text.contains("/0000000012345/0000000012345678-0000000012346677-b3-"));
        let longest = ObjectName::SegmentContainer {
            device: DeviceId([9; 32]),
            first: u64::MAX - 4095,
            last: u64::MAX,
            hash: [0xff; 32],
            len: MAX_STORE_OBJECT_BYTES,
        }
        .to_string();
        assert_eq!(longest.chars().count(), 167);
        assert!(longest.chars().count() <= DIRECTORY_STORE_PATH_BUDGET_CHARS);
        let widest_path = crate::core::index::store_layout::StoreLayout::new(15, 1)
            .unwrap()
            .path_of(&longest)
            .unwrap();
        assert_eq!(widest_path.chars().count(), 169);
        assert!(widest_path.chars().count() <= DIRECTORY_STORE_PATH_BUDGET_CHARS);
        assert_eq!(DIRECTORY_STORE_PATH_BUDGET_CHARS, 192);
    }
}
