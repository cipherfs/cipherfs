//! Shared index records. Every record is implicitly stamped with the origin
//! device and time of the segment that carries it.

use super::ids::{DeviceId, FileId, KeyEpoch, RetirementId, StoreId, SubtreeId, VersionId};
use super::manifest::{Manifest, ManifestPage, PageMap, PageSource};
use super::object_name::ObjectName;
use crate::core::attributes::Attribute;
use crate::core::crypto::HashAlgorithm;
use crate::core::{Error, Result, wire::HashedBytes};
use prost::Message;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Format-one record variants required for independent byte recovery.
/// These numbers name `IndexRecordBody` variants, not local database rows.
pub const CORE_RECORD_KINDS: &[u32] = &[
    1, 2, 3, 4, 16, 17, 18, 19, 20, 32, 33, 34, 48, 49, 50, 51, 64, 65, 113, 114,
];
/// Known format-one variants that a core-only recovery reader may skip.
pub const EXTENSION_RECORD_KINDS: &[u32] = &[80, 81, 96, 112, 115, 116];

/// Maximum plaintext size of one authenticated content unit.
pub const MAX_UNIT_PLAINTEXT_BYTES: u32 = 16 * 1024 * 1024;
/// Every content scheme stores a 24-byte nonce and 16-byte tag with each
/// unit, around the plaintext (scheme 1) or a shorter encoding of it.
pub const PACKED_UNIT_OVERHEAD_BYTES: u32 = 40;
/// Most units one pack may hold. A pack is sealed when it reaches this count,
/// whatever its length, so its locator fits one checkpoint shard and its
/// survivors fit one reclamation page.
pub const MAX_PACK_UNITS: usize = 32_768;
/// Largest original record that carries one pack locator: the 3 MiB a
/// checkpoint shard reserves for one original record beside a full source
/// stamp. Writers seal a pack before one more unit or group would cross it.
pub const MAX_PACK_LOCATOR_RECORD_BYTES: usize = 3 * 1024 * 1024;
/// Most encryption groups one pack may hold, derived from the locator bound:
/// a full pack whose every unit is its own root-subtree group still fits it,
/// so the bound admits a group per unit and the unit limit is the tighter one.
pub const MAX_PACK_ENCRYPTION_GROUPS: usize = MAX_PACK_UNITS;
/// Maximum UTF-8 length of a vault path.
pub const MAX_PATH_BYTES: usize = 12_288;
/// Maximum UTF-8 length of one logical path component.
pub const MAX_PATH_COMPONENT_BYTES: usize = 765;

/// One record of the shared index.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexRecord {
    /// Self-authored successor participation; its admitted anchor is the carrying segment's `base_anchor`.
    MemberActive,
    /// Captured successor dormancy; preceding voters remain independently required.
    MemberDormant(super::finality::MemberDormant),
    /// Exact store reclamation plan for an anchor candidate.
    ReclamationPlan(super::finality::ReclamationPlan),
    /// Executor's confirmation that an accepted plan's objects are absent.
    ReclamationCompleted(super::finality::ReclamationCompleted),
    /// Canonical format-1 finality candidate.
    AnchorCandidate(super::finality::SignedCandidate),
    /// Format-1 independent vote by the carrying author.
    AnchorVoteV1(super::finality::AnchorVoteV1),
    /// Independent complete approval, carried by this author's ordinary signed log.
    CheckpointAttestation(super::CheckpointAttestation),
    /// Vault genesis, authenticated by the init trust anchor; genesis key epoch is in the segment header.
    Genesis,
    /// A new version of one file: content, directory, or file/directory tombstone.
    Version(VersionRecord),
    /// One content-manifest page, addressed by its digest.
    Manifest(ManifestPage),
    /// A device joined the vault.
    Member(MemberRecord),
    /// Independent recognition of a recovery admission; device is `introduction.device`, epoch is the carrier's header epoch.
    RecoveryRatification {
        /// Exact self-Member segment (seq 1) being recognized.
        introduction: super::SegmentRef,
    },
    /// A provisional recovery member requests management authority; device is author, notice starts at `committed_epoch_ms`.
    RecoveryClaim,
    /// An existing member explicitly vetoes a claim.
    RecoveryObjection {
        /// Exact claim segment.
        claim: super::SegmentRef,
    },
    /// The claimant activates at or after the notice deadline.
    RecoveryClaimActivation {
        /// Exact claim segment.
        claim: super::SegmentRef,
    },
    /// Self-authored member update; the updated member is always the carrying segment's author.
    MemberUpdate {
        /// New human-readable name.
        name: Option<String>,
        /// New content role.
        role: Option<Role>,
        /// New supported-format maximum; absent leaves the current advertisement unchanged.
        max_format: Option<u32>,
        /// Readable content schemes; absent leaves unchanged.
        #[serde(default)]
        readable_content_schemes: Option<Vec<u32>>,
    },
    /// The publishing device's own relative synchronization position.
    SyncPosition(SyncPosition),
    /// A device was revoked; cutoff is its position in the segment's complete past and new epoch is opened by `EpochKeys` in the same segment.
    Revoke {
        /// Revoked device.
        device: DeviceId,
    },
    /// Keys of a new epoch sealed to members and optionally to the recovery key.
    /// Generation, excluded set and opening time follow from parents, same-segment revocations and `committed_epoch_ms`.
    EpochKeys {
        /// The new epoch.
        epoch: KeyEpoch,
        /// Prior heads preserved as historical decryption material.
        parents: Vec<KeyEpoch>,
        /// Decryption-only epoch identities carried alongside the parents.
        #[serde(default)]
        historical_key_epochs: Vec<KeyEpoch>,
        /// The parent and historical keys encrypted under the new one.
        prev_key_under_new: Vec<u8>,
        /// Epoch key sealed to each remaining member.
        wraps: Vec<(DeviceId, Vec<u8>)>,
        /// Recovery public key used for this epoch.
        #[serde(with = "crate::core::crypto::text::optional_recipient")]
        recovery_pk: Option<crate::core::crypto::hybrid_kem::RecipientKey>,
        /// Recovery enrollment verification key used for this epoch.
        #[serde(with = "crate::core::crypto::text::optional_ed25519")]
        recovery_verify_pk: Option<[u8; 32]>,
        /// Epoch key sealed to the recovery public key.
        recovery_wrap: Vec<u8>,
        /// Self-signature by `recovery_verify_pk` when recovery keys differ from all parents.
        #[serde(default)]
        recovery_rotation: Option<Vec<u8>>,
    },
    /// Supplemental per-member key wraps for an already-opened key epoch.
    EpochWrap {
        /// Previously opened key epoch receiving supplemental wraps.
        epoch: KeyEpoch,
        /// Epoch key sealed to each listed member.
        wraps: Vec<(DeviceId, Vec<u8>)>,
    },
    /// Vault-wide retention policy (authority chain, causal-latest winner).
    RetentionPolicy(RetentionPolicy),
    /// Authorized vault-wide epoch rotation, recovery notice, dormancy and local-only policy.
    VaultPolicy(VaultPolicy),
    /// Versions entering pending retirement.
    Retire {
        /// Retirement identity.
        id: RetirementId,
        /// Retired versions.
        targets: Vec<VersionId>,
        /// Why the versions retire.
        reason: RetireReason,
        /// Start of the grace period (`== committed_epoch_ms`).
        pending_since_ms: u64,
        /// Immutable original retirement preimage, retained with its identity.
        data: HashedBytes,
    },
    /// Cancels a pending retirement.
    CancelRetire {
        /// Retirement being cancelled.
        id: RetirementId,
    },
    /// Owner's sole immutable pack publication and complete unit catalogue.
    PackLocator(PackLocator),
}

impl std::fmt::Debug for IndexRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::core::crypto::text::DebugValue;
        match self {
            Self::MemberActive => f.write_str("MemberActive"),
            Self::MemberDormant(value) => f.debug_tuple("MemberDormant").field(value).finish(),
            Self::ReclamationPlan(value) => f.debug_tuple("ReclamationPlan").field(value).finish(),
            Self::ReclamationCompleted(value) => {
                f.debug_tuple("ReclamationCompleted").field(value).finish()
            }
            Self::CheckpointAttestation(value) => {
                f.debug_tuple("CheckpointAttestation").field(value).finish()
            }
            Self::Genesis => f.write_str("Genesis"),
            Self::Version(value) => f.debug_tuple("Version").field(value).finish(),
            Self::Manifest(value) => f.debug_tuple("Manifest").field(value).finish(),
            Self::Member(value) => f.debug_tuple("Member").field(value).finish(),
            Self::RecoveryRatification { introduction } => f
                .debug_struct("RecoveryRatification")
                .field("introduction", introduction)
                .finish(),
            Self::RecoveryClaim => f.write_str("RecoveryClaim"),
            Self::RecoveryObjection { claim } => f
                .debug_struct("RecoveryObjection")
                .field("claim", claim)
                .finish(),
            Self::RecoveryClaimActivation { claim } => f
                .debug_struct("RecoveryClaimActivation")
                .field("claim", claim)
                .finish(),
            Self::MemberUpdate {
                name,
                role,
                max_format,
                readable_content_schemes,
            } => f
                .debug_struct("MemberUpdate")
                .field("name", name)
                .field("role", role)
                .field("max_format", max_format)
                .field("readable_content_schemes", readable_content_schemes)
                .finish(),
            Self::SyncPosition(value) => f.debug_tuple("SyncPosition").field(value).finish(),
            Self::Revoke { device } => f.debug_struct("Revoke").field("device", device).finish(),
            Self::EpochKeys {
                epoch,
                parents,
                historical_key_epochs,
                prev_key_under_new,
                wraps,
                recovery_pk,
                recovery_verify_pk,
                recovery_wrap,
                recovery_rotation,
            } => f
                .debug_struct("EpochKeys")
                .field("epoch", epoch)
                .field("parents", parents)
                .field("historical_key_epochs", historical_key_epochs)
                .field("prev_key_under_new", prev_key_under_new)
                .field("wraps", wraps)
                .field(
                    "recovery_pk",
                    &recovery_pk.as_ref().map(|key| DebugValue("x-wing-", key)),
                )
                .field(
                    "recovery_verify_pk",
                    &recovery_verify_pk
                        .as_ref()
                        .map(|key| DebugValue("ed25519-", key)),
                )
                .field("recovery_wrap", recovery_wrap)
                .field(
                    "recovery_rotation",
                    &recovery_rotation
                        .as_ref()
                        .map(|sig| DebugValue("ed25519-sig-", sig)),
                )
                .finish(),
            Self::EpochWrap { epoch, wraps } => f
                .debug_struct("EpochWrap")
                .field("epoch", epoch)
                .field("wraps", wraps)
                .finish(),
            Self::VaultPolicy(value) => f.debug_tuple("VaultPolicy").field(value).finish(),
            Self::RetentionPolicy(value) => f.debug_tuple("RetentionPolicy").field(value).finish(),
            Self::Retire {
                id,
                targets,
                reason,
                pending_since_ms,
                data,
            } => f
                .debug_struct("Retire")
                .field("id", id)
                .field("targets", targets)
                .field("reason", reason)
                .field("pending_since_ms", pending_since_ms)
                .field("data", data)
                .finish(),
            Self::CancelRetire { id } => f.debug_struct("CancelRetire").field("id", id).finish(),
            Self::AnchorCandidate(value) => f.debug_tuple("AnchorCandidate").field(value).finish(),
            Self::AnchorVoteV1(value) => f.debug_tuple("AnchorVoteV1").field(value).finish(),
            Self::PackLocator(value) => f.debug_tuple("PackLocator").field(value).finish(),
        }
    }
}

/// Reader maximum local-only patterns one policy may carry.
pub const READER_MAX_LOCAL_ONLY_PATTERNS: usize = 1024;
/// Reader maximum local-only pattern length in bytes.
pub const READER_MAX_LOCAL_ONLY_PATTERN_BYTES: usize = 4096;
/// Reader maximum local-only rule file names one policy may carry.
pub const READER_MAX_LOCAL_ONLY_RULE_FILES: usize = 64;
/// Writer default maximum local-only patterns one policy may carry.
pub const MAX_LOCAL_ONLY_PATTERNS: usize = 256;
/// Writer default maximum local-only pattern length in bytes.
pub const MAX_LOCAL_ONLY_PATTERN_BYTES: usize = 1024;
/// Writer default maximum local-only rule file names one policy may carry.
pub const MAX_LOCAL_ONLY_RULE_FILES: usize = 8;

/// Patterns written into a new vault by `init`.
pub const FACTORY_LOCAL_ONLY_PATTERNS: [&str; 8] = [
    ".DS_Store",
    "._*",
    "Thumbs.db",
    "desktop.ini",
    ".Spotlight-V100",
    ".Trashes",
    ".fseventsd",
    "$RECYCLE.BIN",
];
/// Rule file names written into a new vault by `init`.
pub const FACTORY_LOCAL_ONLY_RULE_FILES: [&str; 1] = [".cipherfs-local"];

/// Shared management policy. Without a publication, scheduled rotation is
/// disabled and no entry is local-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPolicy {
    /// Key epoch lifetime in milliseconds; zero disables scheduled rotation.
    pub key_epoch_rotation_ms: u64,
    /// Recovery notice duration in milliseconds, at least one day.
    pub recovery_notice_ms: u64,
    /// Milliseconds of inactivity before a manager may declare a member
    /// dormant, at least one day.
    #[serde(default = "default_offline_member_max_ms")]
    pub offline_member_max_ms: u64,
    /// Gitignore-syntax patterns; a new entry that matches stays on its device.
    #[serde(default)]
    pub local_only_patterns: Vec<String>,
    /// Names of in-tree gitignore-syntax rule files.
    #[serde(default)]
    pub local_only_rule_files: Vec<String>,
}

impl Default for VaultPolicy {
    fn default() -> Self {
        Self {
            key_epoch_rotation_ms: 0,
            recovery_notice_ms: 7 * DAY_MS,
            offline_member_max_ms: default_offline_member_max_ms(),
            local_only_patterns: Vec::new(),
            local_only_rule_files: Vec::new(),
        }
    }
}

impl VaultPolicy {
    /// The policy `init` publishes: no rotation, seven days notice and the
    /// factory local-only patterns and rule file.
    pub fn factory() -> Self {
        Self {
            local_only_patterns: FACTORY_LOCAL_ONLY_PATTERNS
                .iter()
                .map(|pattern| (*pattern).to_owned())
                .collect(),
            local_only_rule_files: FACTORY_LOCAL_ONLY_RULE_FILES
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            ..Self::default()
        }
    }

    /// Structural validation shared by publishers and readers. It does not
    /// depend on a gitignore implementation, so a reader never rejects a
    /// signed record because its matcher is older or newer than the author's.
    pub fn validate(&self) -> Result<()> {
        if self.offline_member_max_ms < DAY_MS
            || self.offline_member_max_ms > MAX_POLICY_DURATION_MS
        {
            return Err(Error::InvalidConfig(
                "Offline member limit must be one day to one hundred years".into(),
            ));
        }
        if self.recovery_notice_ms < DAY_MS || self.recovery_notice_ms > MAX_POLICY_DURATION_MS {
            return Err(Error::InvalidConfig(
                "Recovery notice must be one day to one hundred years".into(),
            ));
        }
        if self.key_epoch_rotation_ms > MAX_POLICY_DURATION_MS {
            return Err(Error::InvalidConfig(
                "Key epoch rotation exceeds one hundred years".into(),
            ));
        }
        validate_local_only_patterns_with_limits(
            &self.local_only_patterns,
            READER_MAX_LOCAL_ONLY_PATTERNS,
            READER_MAX_LOCAL_ONLY_PATTERN_BYTES,
        )?;
        if self.local_only_rule_files.len() > READER_MAX_LOCAL_ONLY_RULE_FILES {
            return Err(Error::InvalidConfig(format!(
                "A policy carries at most {READER_MAX_LOCAL_ONLY_RULE_FILES} local-only rule files"
            )));
        }
        for name in &self.local_only_rule_files {
            if name.contains('/') || validate_path(name).is_err() {
                return Err(Error::InvalidConfig(
                    "A local-only rule file is one canonical file name".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validation before publication: enforce writer default policy limits and
    /// require every pattern to parse under gitignore syntax.
    pub fn validate_for_publication(&self) -> Result<()> {
        self.validate()?;
        validate_local_only_patterns(&self.local_only_patterns)?;
        if self.local_only_rule_files.len() > MAX_LOCAL_ONLY_RULE_FILES {
            return Err(Error::InvalidConfig(format!(
                "A policy carries at most {MAX_LOCAL_ONLY_RULE_FILES} local-only rule files"
            )));
        }
        crate::core::vault::local_only_matcher::check_patterns(&self.local_only_patterns)
    }
}

fn default_offline_member_max_ms() -> u64 {
    90 * DAY_MS
}

use super::retirement::DAY_MS;
/// Longest shared policy or retention duration: one hundred years of 365 days.
pub const MAX_POLICY_DURATION_MS: u64 = 100 * 365 * DAY_MS;

/// Structural limits of a list of gitignore lines under the writer defaults:
/// bounded, single-line, nonempty (ignoring ASCII whitespace `' '`, `'\t'`,
/// `'\r'`, `'\n'`) and not a comment (escape a leading `#` as `\#`).
pub fn validate_local_only_patterns(patterns: &[String]) -> Result<()> {
    validate_local_only_patterns_with_limits(
        patterns,
        MAX_LOCAL_ONLY_PATTERNS,
        MAX_LOCAL_ONLY_PATTERN_BYTES,
    )
}

fn validate_local_only_patterns_with_limits(
    patterns: &[String],
    max_patterns: usize,
    max_pattern_bytes: usize,
) -> Result<()> {
    if patterns.len() > max_patterns {
        return Err(Error::InvalidConfig(format!(
            "At most {max_patterns} local-only patterns are allowed"
        )));
    }
    for pattern in patterns {
        if pattern.trim_matches([' ', '\t', '\r', '\n']).is_empty()
            || pattern.len() > max_pattern_bytes
            || pattern.starts_with('#')
            || pattern.contains(['\n', '\r', '\0'])
        {
            return Err(Error::InvalidConfig(format!(
                "A local-only pattern is one nonempty gitignore line of at most {max_pattern_bytes} bytes that is not a comment"
            )));
        }
    }
    Ok(())
}

/// Where units live inside one remote pack (`p/…`). Any store may hold the
/// pack; readers try every store they know.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLocator {
    /// Pack object name; always [`ObjectName::Pack`].
    pub pack: ObjectName,
    /// Units grouped by how they are encrypted, in authored order.
    pub groups: Vec<PackUnitGroup>,
}

/// Units of one pack that share a scheme, key epoch and subtree; with the
/// locator alone a holder of the keys can open every unit.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackUnitGroup {
    /// Content encryption scheme.
    pub scheme: super::ContentScheme,
    /// Key epoch the units are encrypted under.
    pub epoch: KeyEpoch,
    /// Subtree whose unit identity key names the units.
    pub subtree: SubtreeId,
    /// (unit identity, offset, ciphertext length) inside the pack.
    #[serde(with = "crate::core::crypto::text::digest_ranges")]
    pub units: Vec<([u8; 32], u64, u64)>,
}

/// How one located unit is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UnitEncryption {
    /// Content encryption scheme.
    pub scheme: super::ContentScheme,
    /// Key epoch.
    pub epoch: KeyEpoch,
    /// Subtree.
    pub subtree: SubtreeId,
}

impl PackUnitGroup {
    /// The encryption every unit of the group shares.
    pub fn encryption(&self) -> UnitEncryption {
        UnitEncryption {
            scheme: self.scheme,
            epoch: self.epoch,
            subtree: self.subtree,
        }
    }
}

impl std::fmt::Debug for PackUnitGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackUnitGroup")
            .field("scheme", &self.scheme)
            .field("epoch", &self.epoch)
            .field("subtree", &self.subtree)
            .field(
                "units",
                &crate::core::crypto::text::DigestRangesDebug(&self.units),
            )
            .finish()
    }
}

impl std::fmt::Debug for PackLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackLocator")
            .field("pack", &self.pack)
            .field("groups", &self.groups)
            .finish()
    }
}

impl UnitEncryption {
    /// Scheme 1 under a deterministic test epoch in the root subtree.
    #[cfg(test)]
    pub(in crate::core) const TEST: Self = Self {
        scheme: super::ContentScheme::V1,
        epoch: KeyEpoch([0x11; 32]),
        subtree: SubtreeId::ROOT,
    };
}

/// One unit of a catalogue: identity, offset, ciphertext length and encryption.
pub type CatalogueUnit = ([u8; 32], u64, u64, UnitEncryption);

impl PackLocator {
    /// Every located unit with its encryption, in authored order.
    pub fn located_units(&self) -> impl Iterator<Item = CatalogueUnit> + '_ {
        self.groups.iter().flat_map(|group| {
            let encryption = group.encryption();
            group
                .units
                .iter()
                .map(move |(unit, offset, length)| (*unit, *offset, *length, encryption))
        })
    }

    /// Every (unit identity, offset, ciphertext length), in authored order,
    /// collected.
    pub fn units(&self) -> Vec<([u8; 32], u64, u64)> {
        self.unit_ranges().collect()
    }

    /// Every (unit identity, offset, ciphertext length), in authored order.
    pub fn unit_ranges(&self) -> impl Iterator<Item = ([u8; 32], u64, u64)> + '_ {
        self.groups
            .iter()
            .flat_map(|group| group.units.iter().copied())
    }

    /// The unit at one position of the authored order.
    pub fn unit_at(&self, mut index: usize) -> Option<CatalogueUnit> {
        for group in &self.groups {
            if let Some((unit, offset, length)) = group.units.get(index) {
                return Some((*unit, *offset, *length, group.encryption()));
            }
            index -= group.units.len();
        }
        None
    }

    /// Number of located units.
    pub fn unit_count(&self) -> usize {
        self.groups.iter().map(|group| group.units.len()).sum()
    }

    /// A locator of one group: the shape a writer seals.
    pub fn single(
        pack: ObjectName,
        encryption: UnitEncryption,
        units: Vec<([u8; 32], u64, u64)>,
    ) -> Self {
        Self {
            pack,
            groups: vec![PackUnitGroup {
                scheme: encryption.scheme,
                epoch: encryption.epoch,
                subtree: encryption.subtree,
                units,
            }],
        }
    }

    /// Regroup located units by encryption, keeping first-seen group order and
    /// unit order within each group.
    pub fn from_units(pack: ObjectName, units: impl IntoIterator<Item = CatalogueUnit>) -> Self {
        let mut groups: Vec<PackUnitGroup> = Vec::new();
        for (unit, offset, length, encryption) in units {
            match groups
                .iter_mut()
                .find(|group| group.encryption() == encryption)
            {
                Some(group) => group.units.push((unit, offset, length)),
                None => groups.push(PackUnitGroup {
                    scheme: encryption.scheme,
                    epoch: encryption.epoch,
                    subtree: encryption.subtree,
                    units: vec![(unit, offset, length)],
                }),
            }
        }
        Self { pack, groups }
    }

    /// Exact bytes of the original record (`IndexRecordBody`) carrying this
    /// locator.
    pub fn record_bytes(&self) -> Result<usize> {
        Ok(delimited_field_bytes(
            crate::core::wire::index::locator_to_proto(self)?.encoded_len(),
        ))
    }

    /// Whether the name is a valid pack, every group is nonempty, every unit
    /// identity is unique across the pack, ranges partition `[0, length_bytes)`
    /// without gaps or overlap, and the unit, group and record bounds hold.
    pub fn is_well_formed(&self) -> bool {
        let Some(identity) = self.pack.pack_id() else {
            return false;
        };
        if self.groups.is_empty()
            || self.groups.len() > MAX_PACK_ENCRYPTION_GROUPS
            || self.groups.iter().any(|group| group.units.is_empty())
            || self.unit_count() > MAX_PACK_UNITS
        {
            return false;
        }
        let mut seen_units = std::collections::BTreeSet::new();
        let mut ranges = Vec::with_capacity(self.unit_count());
        for (unit, offset, unit_len) in self.unit_ranges() {
            if unit_len == 0
                || offset
                    .checked_add(unit_len)
                    .is_none_or(|end| end > identity.length_bytes())
                || !seen_units.insert(unit)
            {
                return false;
            }
            ranges.push((offset, unit_len));
        }
        ranges.sort_unstable();
        let mut end = 0u64;
        for (offset, unit_len) in ranges {
            if offset != end {
                return false;
            }
            let Some(next) = offset.checked_add(unit_len) else {
                return false;
            };
            end = next;
        }
        end == identity.length_bytes()
            && self
                .record_bytes()
                .is_ok_and(|bytes| bytes <= MAX_PACK_LOCATOR_RECORD_BYTES)
    }
}

/// Bytes of a length-delimited field with a one-byte tag.
fn delimited_field_bytes(length: usize) -> usize {
    1 + prost::length_delimiter_len(length) + length
}

/// Exact size of a pack locator's original record, kept up to date as units
/// are added in authored order. A writer starts from the largest possible pack
/// header, so the size it tracks never falls below the sealed record's.
#[derive(Clone, Debug)]
pub(in crate::core) struct LocatorSize {
    pack_field: usize,
    /// Encoded length of each group message.
    groups: std::collections::HashMap<UnitEncryption, usize>,
    group_fields: usize,
    units: usize,
}

impl LocatorSize {
    /// The size of an empty locator of this pack.
    pub(in crate::core) fn new(pack: &ObjectName) -> Result<Self> {
        let id = pack
            .pack_id()
            .ok_or_else(|| Error::Corrupted("Locator requires a complete pack identity".into()))?;
        Ok(Self {
            pack_field: crate::core::wire::index::locator_header_len(id),
            groups: std::collections::HashMap::new(),
            group_fields: 0,
            units: 0,
        })
    }

    /// The size of an empty locator under the longest pack header a writer can
    /// be given when it seals.
    pub(in crate::core) fn for_writer() -> Self {
        let pack = ObjectName::Pack {
            owner: DeviceId([0xff; 32]),
            slot: u64::MAX,
            hash: [0xff; 32],
            len: super::MAX_PACK_OBJECT_BYTES,
        };
        Self::new(&pack).unwrap_or(Self {
            pack_field: 64,
            groups: std::collections::HashMap::new(),
            group_fields: 0,
            units: 0,
        })
    }

    fn group_header(encryption: UnitEncryption) -> usize {
        crate::core::wire::index::group_header_len(encryption)
    }

    fn unit_field(offset: u64, length: u64) -> usize {
        delimited_field_bytes(crate::core::wire::index::unit_len(offset, length))
    }

    /// Record bytes after adding one unit, and the group's new length.
    fn after(&self, offset: u64, length: u64, encryption: UnitEncryption) -> (usize, usize) {
        let old = self.groups.get(&encryption).copied();
        let group = old.unwrap_or_else(|| Self::group_header(encryption))
            + Self::unit_field(offset, length);
        let fields =
            self.group_fields - old.map_or(0, delimited_field_bytes) + delimited_field_bytes(group);
        (delimited_field_bytes(self.pack_field + fields), group)
    }

    /// Whether one more unit keeps the locator within every pack bound.
    pub(in crate::core) fn admits(
        &self,
        offset: u64,
        length: u64,
        encryption: UnitEncryption,
    ) -> bool {
        self.units < MAX_PACK_UNITS
            && (self.groups.contains_key(&encryption)
                || self.groups.len() < MAX_PACK_ENCRYPTION_GROUPS)
            && self.after(offset, length, encryption).0 <= MAX_PACK_LOCATOR_RECORD_BYTES
    }

    /// Whether every unit, appended in order, keeps the locator within its bounds.
    pub(in crate::core) fn admits_all(
        &self,
        units: impl IntoIterator<Item = (u64, u64, UnitEncryption)>,
    ) -> bool {
        let mut size = self.clone();
        units.into_iter().all(|(offset, length, encryption)| {
            let admitted = size.admits(offset, length, encryption);
            if admitted {
                size.add(offset, length, encryption);
            }
            admitted
        })
    }

    /// Account for one more unit.
    pub(in crate::core) fn add(&mut self, offset: u64, length: u64, encryption: UnitEncryption) {
        let (_, group) = self.after(offset, length, encryption);
        let old = self.groups.insert(encryption, group);
        self.group_fields =
            self.group_fields - old.map_or(0, delimited_field_bytes) + delimited_field_bytes(group);
        self.units += 1;
    }

    /// Bytes of the original record so far.
    #[cfg(test)]
    pub(in crate::core) fn record_bytes(&self) -> usize {
        delimited_field_bytes(self.pack_field + self.group_fields)
    }

    /// Whether a further unit may not fit: the largest unit in a new group
    /// at `offset` would cross a bound.
    pub(in crate::core) fn is_full(&self, offset: u64) -> bool {
        let widest = UnitEncryption {
            scheme: super::ContentScheme::V1,
            epoch: KeyEpoch([0xff; 32]),
            subtree: SubtreeId([0xff; 16]),
        };
        let group = Self::group_header(widest)
            + Self::unit_field(
                offset,
                u64::from(MAX_UNIT_PLAINTEXT_BYTES) + u64::from(PACKED_UNIT_OVERHEAD_BYTES),
            );
        self.units >= MAX_PACK_UNITS
            || self.groups.len() >= MAX_PACK_ENCRYPTION_GROUPS
            || delimited_field_bytes(
                self.pack_field + self.group_fields + delimited_field_bytes(group),
            ) > MAX_PACK_LOCATOR_RECORD_BYTES
    }
}

/// A version of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRecord {
    /// Stable file identity.
    pub file: FileId,
    /// Immutable namespace and raw identity key, authenticated by the original body.
    pub identity: super::ObjectIdentity,
    /// BLAKE3 of the immutable original protobuf body.
    pub id: VersionId,
    /// Heads this version supersedes; empty for a new file.
    pub parents: Vec<VersionId>,
    /// Path attribute of this version.
    pub path: String,
    /// Content or deletion.
    pub body: VersionBody,
    original_body: HashedBytes,
}

/// Content, explicit directory, or typed file/directory tombstone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionBody {
    /// File content references and metadata (`EntryKind::File`).
    Content(ContentBody),
    /// An explicit directory entry with its open attributes (`EntryKind::Directory`).
    Directory(DirectoryBody),
    /// Explicit deletion of a file entry (`EntryKind::File`).
    FileTombstone,
    /// Explicit deletion of a directory entry (`EntryKind::Directory`).
    DirectoryTombstone,
}

impl VersionBody {
    /// The entry class cryptographically bound into `FileId`.
    pub fn entry_kind(&self) -> super::EntryKind {
        match self {
            Self::Content(_) | Self::FileTombstone => super::EntryKind::File,
            Self::Directory(_) | Self::DirectoryTombstone => super::EntryKind::Directory,
        }
    }
}

/// The fields of an explicit directory entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryBody {
    /// Open attributes, sorted by key.
    pub attributes: Vec<Attribute>,
}

/// Content references of one version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentBody {
    /// Plaintext length in bytes.
    pub size: u64,
    /// Modification time, signed Unix epoch nanoseconds.
    pub mtime_ns: i64,
    /// Executable permission, best effort.
    pub executable: bool,
    /// True for a symbolic link (`NAMESPACE_KIND_PATH` only; `content_type`
    /// must be absent on the wire and `units` must be a single inline unit of
    /// `1..=12,288` UTF-8 bytes without NUL).
    #[serde(default)]
    pub is_symlink: bool,
    /// Key subtree; currently always the root.
    pub subtree: SubtreeId,
    /// Plaintext units in order.
    pub units: Vec<UnitRef>,
    /// Lowercase `type/subtype` without parameters; required.
    pub content_type: String,
    /// Open attributes, sorted by key.
    pub attributes: Vec<Attribute>,
}

/// One plaintext content unit, independent of how and where it is encrypted.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRef {
    /// Keyed BLAKE3 of the plaintext under the subtree's unit identity key.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub id: [u8; 32],
    /// Plaintext length.
    pub plain_len: u32,
}

impl UnitRef {
    /// Upper bound of one stored copy of this unit under any scheme this
    /// build opens: the plaintext length plus nonce and tag. A budget for
    /// fetching and reserving space, never the length of an actual copy;
    /// a copy's exact range comes from its locator.
    pub fn stored_len_bound(&self) -> u64 {
        u64::from(self.plain_len) + u64::from(PACKED_UNIT_OVERHEAD_BYTES)
    }
}

impl std::fmt::Debug for UnitRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnitRef")
            .field(
                "id",
                &crate::core::crypto::text::DebugValue("b3-", &self.id),
            )
            .field("plain_len", &self.plain_len)
            .finish()
    }
}

/// A device's content role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Keeps all unretired content.
    Full,
    /// Keeps pinned and recently read content.
    Partial,
}

impl IndexRecord {
    pub(in crate::core) fn requires_write(&self) -> bool {
        matches!(
            self,
            Self::Version(_)
                | Self::Manifest(_)
                | Self::PackLocator(_)
                | Self::Retire { .. }
                | Self::CancelRetire { .. }
                | Self::ReclamationPlan(_)
                | Self::ReclamationCompleted(_)
        )
    }
}

/// A permission role fixed at enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessRole {
    /// Read and publish ordinary data.
    ReadWrite,
    /// Read data.
    ReadOnly,
    /// Administer the vault, subject to independent recovery admission checks.
    Admin,
}

/// A vault member.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    /// Device identity and signing key.
    pub device: DeviceId,
    /// Human-readable name.
    pub name: String,
    /// X-Wing public key for sealed secrets.
    #[serde(with = "crate::core::crypto::text::recipient")]
    pub kx_pk: crate::core::crypto::hybrid_kem::RecipientKey,
    /// Content role.
    pub role: Role,
    /// Exact display label, never an authorization identity or revocation group.
    pub owner_label: String,
    /// Declared permission role, independent of content retention.
    pub access_role: AccessRole,
    /// Member that added this device; itself for a self-introduction.
    pub added_by: DeviceId,
    /// Epoch keys sealed to this device.
    pub sealed_epoch_key_bundle: Vec<u8>,
    /// Recovery enrollment proof; empty for an existing member's enrollment.
    pub recovery_proof: Vec<u8>,
    /// Current epoch whose recovery authority authorized self-enrollment.
    pub enrollment_epoch: KeyEpoch,
    /// Latest authenticated maximum wire format supported by this member.
    pub max_format: u32,
    /// Readable content schemes declared by this member; `None` defaults to `{1, 2}`.
    #[serde(default)]
    pub readable_content_schemes: Option<Vec<u32>>,
}

/// Reader maximum byte length for member `name` and `owner_label`.
pub const READER_MAX_MEMBER_LABEL_BYTES: usize = 1024;
/// Writer default maximum byte length for member `name` and `owner_label`.
pub const WRITER_DEFAULT_MAX_MEMBER_LABEL_BYTES: usize = 256;

impl MemberRecord {
    /// Validate the immutable member declarations against reader limits.
    pub fn validate_declarations(&self) -> Result<()> {
        validate_owner_label(&self.owner_label)?;
        if self.name.len() > READER_MAX_MEMBER_LABEL_BYTES {
            return Err(Error::InvalidConfig(format!(
                "Device name exceeds {READER_MAX_MEMBER_LABEL_BYTES} UTF-8 bytes"
            )));
        }
        Ok(())
    }
}

/// Validate an exact, nonempty display label without trimming or normalization
/// against the reader limit (`1..=1,024` UTF-8 bytes).
pub fn validate_owner_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > READER_MAX_MEMBER_LABEL_BYTES {
        return Err(Error::InvalidConfig(format!(
            "Owner label must contain 1–{READER_MAX_MEMBER_LABEL_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

/// Validate an exact, nonempty display label against the writer default limit
/// (`1..=256` UTF-8 bytes).
pub fn validate_owner_label_for_write(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > WRITER_DEFAULT_MAX_MEMBER_LABEL_BYTES {
        return Err(Error::InvalidConfig(format!(
            "Owner label must contain 1–{WRITER_DEFAULT_MAX_MEMBER_LABEL_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

impl std::fmt::Debug for MemberRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberRecord")
            .field("device", &self.device)
            .field("name", &self.name)
            .field(
                "kx_pk",
                &crate::core::crypto::text::DebugValue("x-wing-", &self.kx_pk),
            )
            .field("role", &self.role)
            .field("owner_label", &self.owner_label)
            .field("access_role", &self.access_role)
            .field("added_by", &self.added_by)
            .field(
                "sealed_epoch_key_bundle_length_bytes",
                &self.sealed_epoch_key_bundle.len(),
            )
            .field("recovery_proof", &self.recovery_proof)
            .field("enrollment_epoch", &self.enrollment_epoch)
            .field("max_format", &self.max_format)
            .field("readable_content_schemes", &self.readable_content_schemes)
            .finish()
    }
}

/// Relative position map encoded against either zero or the carrying segment's
/// `SegmentContext.base_anchor` exact cut positions (`FORMAT.md §7.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionList {
    /// Unlisted authors default to zero when false, or to `base_anchor`'s cut position when true.
    pub rest_at_base: bool,
    /// Explicit per-author positions differing from the default, strictly ordered by device_id.
    pub entries: Vec<(DeviceId, u64)>,
}

impl PositionList {
    /// Expand a relative list against `base` (each author's `base_anchor` cut position).
    pub fn expand(
        &self,
        base: &std::collections::BTreeMap<DeviceId, u64>,
    ) -> std::collections::BTreeMap<DeviceId, u64> {
        let mut result = if self.rest_at_base {
            base.clone()
        } else {
            std::collections::BTreeMap::new()
        };
        for &(device, seq) in &self.entries {
            if seq == 0 {
                result.remove(&device);
            } else {
                result.insert(device, seq);
            }
        }
        result
    }

    /// Pick the shorter relative encoding (`rest_at_base = false` vs `true`).
    pub fn encode_shortest(
        expanded: &std::collections::BTreeMap<DeviceId, u64>,
        base: &std::collections::BTreeMap<DeviceId, u64>,
    ) -> Self {
        let absolute: Vec<(DeviceId, u64)> = expanded
            .iter()
            .filter(|(_, seq)| **seq > 0)
            .map(|(d, s)| (*d, *s))
            .collect();
        let mut relative = Vec::new();
        for (&device, &seq) in expanded {
            if seq > 0 && base.get(&device).copied().unwrap_or(0) != seq {
                relative.push((device, seq));
            }
        }
        for (&device, &base_seq) in base {
            if base_seq > 0 && expanded.get(&device).copied().unwrap_or(0) == 0 {
                relative.push((device, 0));
            }
        }
        relative.sort_unstable_by_key(|(device, _)| *device);
        if relative.len() < absolute.len() {
            Self {
                rest_at_base: true,
                entries: relative,
            }
        } else {
            Self {
                rest_at_base: false,
                entries: absolute,
            }
        }
    }
}

/// A device's own relative synchronization position.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPosition {
    /// Relative per-device sequence numbers whose content this device holds.
    pub content: PositionList,
    /// Per-store relative positions this device has published, strictly ordered by store_id.
    pub stores: Vec<(StoreId, PositionList)>,
}

/// Vault-wide retention policy. All durations are milliseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Age after which non-current versions retire.
    pub version_max_age_ms: u64,
    /// Age after which deleted files retire.
    pub trash_max_age_ms: u64,
    /// Versions per file kept regardless of age.
    pub min_versions_per_file: u32,
    /// Grace period of a pending retirement.
    pub grace_ms: u64,
    /// Local content margin following the grace deadline.
    pub local_drop_margin_ms: u64,
    /// Store content delay following the local drop deadline.
    pub store_gc_delay_ms: u64,
}

impl RetentionPolicy {
    pub(in crate::core) fn effective_version_max_age_ms(&self) -> u64 {
        self.version_max_age_ms
    }
    pub(in crate::core) fn effective_trash_max_age_ms(&self) -> u64 {
        self.trash_max_age_ms
    }
    pub(in crate::core) fn effective_grace_ms(&self) -> u64 {
        self.grace_ms
    }

    /// Bound durations to one hundred years; zero means immediate.
    pub fn validate(&self) -> Result<()> {
        if [
            self.version_max_age_ms,
            self.trash_max_age_ms,
            self.grace_ms,
            self.local_drop_margin_ms,
            self.store_gc_delay_ms,
        ]
        .iter()
        .any(|value| *value > MAX_POLICY_DURATION_MS)
        {
            return Err(Error::InvalidConfig(
                "Retention duration exceeds its limit".into(),
            ));
        }
        Ok(())
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        let day = super::retirement::DAY_MS;
        Self {
            version_max_age_ms: 365 * day,
            trash_max_age_ms: 365 * day,
            min_versions_per_file: 1,
            grace_ms: 30 * day,
            local_drop_margin_ms: super::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: super::retirement::STORE_GC_DELAY_MS,
        }
    }
}

/// Why versions retire (`FORMAT.md §7.5`: open positive 31-bit enum `1..=2^31-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetireReason {
    /// A user purged them (`1`).
    Explicit,
    /// The retention policy selected them (`2`).
    Policy,
    /// Any other valid positive 31-bit reason (`3..=i32::MAX`) preserved verbatim.
    Unknown(u32),
}

impl RetireReason {
    /// Human-readable label for display and API responses.
    pub fn as_str(&self) -> std::borrow::Cow<'static, str> {
        match *self {
            Self::Explicit => std::borrow::Cow::Borrowed("explicit"),
            Self::Policy => std::borrow::Cow::Borrowed("policy"),
            Self::Unknown(code) => std::borrow::Cow::Owned(format!("unknown({code})")),
        }
    }
}

impl VersionRecord {
    /// Build a version with explicit immutable identity attributes.
    pub fn new_with_identity(
        file: FileId,
        parents: Vec<VersionId>,
        path: String,
        body: VersionBody,
        identity: super::ObjectIdentity,
    ) -> Result<Self> {
        let original_body =
            crate::core::wire::records::version_preimage(&parents, &path, &body, &identity)?;
        let id = VersionId(crate::core::helpers::try_bytes_into(
            original_body
                .derive_blake3(crate::core::format::labels::VERSION_ID)?
                .as_bytes(),
        )?);
        let record = Self {
            file,
            identity,
            id,
            parents,
            path,
            body,
            original_body,
        };
        record.validate()?;
        Ok(record)
    }

    /// Construct a syntactic unit-test fixture without a master-key context.
    /// Authenticated Vault fixtures must use a real key-derived identity instead.
    #[cfg(test)]
    pub(in crate::core) fn new(
        file: FileId,
        parents: Vec<VersionId>,
        path: String,
        body: VersionBody,
    ) -> Result<Self> {
        let entry_kind = body.entry_kind();
        Self::new_with_identity(
            file,
            parents,
            path,
            body,
            super::ObjectIdentity::path_from_token(entry_kind, file.0),
        )
    }

    /// Encode a newly authored preimage and derive its identity; readers use original_body.
    pub fn compute_id(
        parents: &[VersionId],
        path: &str,
        body: &VersionBody,
        identity: &super::ObjectIdentity,
    ) -> Result<VersionId> {
        let body = crate::core::wire::records::version_preimage(parents, path, body, identity)?;
        Ok(VersionId(crate::core::helpers::try_bytes_into(
            body.derive_blake3(crate::core::format::labels::VERSION_ID)?
                .as_bytes(),
        )?))
    }

    /// Borrow the immutable original preimage, including fields unknown to this reader.
    pub fn original_body(&self) -> &HashedBytes {
        &self.original_body
    }

    /// Verify original bytes before decoding a version's known-field projection.
    /// A version with two or more units resolves only through `from_original_with_pages`.
    pub fn from_original(
        id: VersionId,
        original_body: HashedBytes,
        key: &super::ObjectIdentityKey,
    ) -> Result<Self> {
        Self::from_original_with_pages(id, original_body, key, &super::manifest::NoPages)
    }

    /// Verify and decode an original, resolving its manifest through `pages`.
    pub fn from_original_with_pages(
        id: VersionId,
        original_body: HashedBytes,
        key: &super::ObjectIdentityKey,
        pages: &dyn PageSource,
    ) -> Result<Self> {
        Self::from_original_with_file(
            id,
            original_body,
            crate::core::wire::VersionFile::Key(key),
            pages,
        )
    }

    /// Decode a version, resolving a manifest through `pages`.
    pub(in crate::core) fn from_original_with_file(
        id: VersionId,
        original_body: HashedBytes,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn PageSource,
    ) -> Result<Self> {
        original_body.verify_blake3(
            &crate::core::crypto::Digest::new(HashAlgorithm::Blake3, &id.0)?,
            crate::core::format::labels::VERSION_ID,
        )?;
        let fields = crate::core::wire::records::version_projection(&original_body, pages)?;
        let file = file.resolve(&fields.identity)?;
        let record = Self {
            file,
            identity: fields.identity,
            id,
            parents: fields.parents,
            path: fields.path,
            body: fields.body,
            original_body,
        };
        record.validate_with_pages(pages)?;
        Ok(record)
    }

    /// Return the original `VersionBody` preimage bytes after validating the projection.
    pub fn to_protobuf(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.original_body.body().to_vec())
    }

    /// Decode a raw `VersionBody` preimage.
    /// A version with two or more units resolves only through `from_original_with_pages`.
    pub fn from_protobuf(body: Vec<u8>, key: &super::ObjectIdentityKey) -> Result<Self> {
        Self::from_protobuf_with_file(
            body,
            crate::core::wire::VersionFile::Key(key),
            &super::manifest::NoPages,
        )
    }

    pub(in crate::core) fn from_protobuf_with_file(
        body: Vec<u8>,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn PageSource,
    ) -> Result<Self> {
        let original = HashedBytes::new(body);
        let id = VersionId(crate::core::helpers::try_bytes_into(
            original
                .derive_blake3(crate::core::format::labels::VERSION_ID)?
                .as_bytes(),
        )?);
        Self::from_original_with_file(id, original, file, pages)
    }

    /// The manifest pages of this version's content, rebuilt from its units.
    pub fn manifest_pages(&self) -> Result<PageMap> {
        let mut pages = PageMap::default();
        if let VersionBody::Content(body) = &self.body {
            pages.extend(&Manifest::build(&body.units)?);
        }
        Ok(pages)
    }

    /// Validate identity, path and content framing.
    pub fn validate(&self) -> Result<()> {
        self.validate_with_pages(&super::manifest::NoPages)
    }

    fn validate_with_pages(&self, pages: &dyn PageSource) -> Result<()> {
        self.identity.validate()?;
        if self.identity.entry_kind != self.body.entry_kind() {
            return Err(Error::Corrupted(
                "Version body kind differs from its object identity entry kind".into(),
            ));
        }
        match self.identity.namespace_kind {
            super::NamespaceKind::Path => validate_path(&self.path)?,
            super::NamespaceKind::Object
                if !self.path.is_empty() || self.body.entry_kind() != super::EntryKind::File =>
            {
                return Err(Error::Corrupted(
                    "Object versions require an empty path and file content or a file tombstone"
                        .into(),
                ));
            }
            super::NamespaceKind::Object => {
                if let VersionBody::Content(body) = &self.body
                    && body.is_symlink
                {
                    return Err(Error::Corrupted(
                        "Symbolic links are only permitted in PATH namespace".into(),
                    ));
                }
            }
        }
        self.original_body.verify_blake3(
            &crate::core::crypto::Digest::new(HashAlgorithm::Blake3, &self.id.0)?,
            crate::core::format::labels::VERSION_ID,
        )?;
        // The units held must be exactly the ones the original references.
        let held = self.manifest_pages()?;
        let source: &dyn PageSource = if pages.allow_unresolved() {
            &super::manifest::Layered(&held, pages)
        } else {
            &held
        };
        let decoded = crate::core::wire::records::version_projection(&self.original_body, source)?;
        if (&self.identity, &self.parents, &self.path, &self.body)
            != (
                &decoded.identity,
                &decoded.parents,
                &decoded.path,
                &decoded.body,
            )
        {
            return Err(Error::Corrupted(
                "Version projection differs from original body".into(),
            ));
        }
        let mut parents = self.parents.clone();
        parents.sort();
        parents.dedup();
        // A writer names at most 16,384 heads, its own earlier versions first;
        // further heads stay heads until a later write names them.
        if parents.len() != self.parents.len()
            || self.parents.len() > super::MAX_VERSION_PARENTS
            || self.parents.contains(&self.id)
        {
            return Err(Error::Corrupted("Invalid version parents".into()));
        }
        match &self.body {
            VersionBody::Content(body) => body.validate()?,
            VersionBody::Directory(body) => {
                crate::core::attributes::validate_attributes(&body.attributes)?
            }
            VersionBody::FileTombstone | VersionBody::DirectoryTombstone => {}
        }
        Ok(())
    }

    /// Whether this version deletes its file or directory.
    pub fn is_tombstone(&self) -> bool {
        matches!(
            self.body,
            VersionBody::FileTombstone | VersionBody::DirectoryTombstone
        )
    }

    /// Whether this version is a live explicit directory entry.
    pub fn is_directory(&self) -> bool {
        matches!(self.body, VersionBody::Directory(_))
    }

    /// Entry class (file vs directory) fixed by this version's body and `FileId`.
    pub fn entry_kind(&self) -> super::EntryKind {
        self.body.entry_kind()
    }

    /// Content of a non-deleted file version.
    pub fn content(&self) -> Option<&ContentBody> {
        match &self.body {
            VersionBody::Content(body) => Some(body),
            VersionBody::Directory(_)
            | VersionBody::FileTombstone
            | VersionBody::DirectoryTombstone => None,
        }
    }
}

impl Serialize for VersionRecord {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let envelope = self.to_protobuf().map_err(serde::ser::Error::custom)?;
        // A manifest's units travel with the record: a local copy, checked
        // against the original's content root when read back.
        let units = match &self.body {
            VersionBody::Content(body) if body.units.len() > 1 => body.units.clone(),
            _ => Vec::new(),
        };
        (self.file, envelope.encode_to_vec(), units).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VersionRecord {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let (file, bytes, units) = <(FileId, Vec<u8>, Vec<UnitRef>)>::deserialize(deserializer)?;
        let envelope =
            crate::core::wire::decode_message(&bytes).map_err(serde::de::Error::custom)?;
        let mut pages = PageMap::default();
        pages.extend(&Manifest::build(&units).map_err(serde::de::Error::custom)?);
        Self::from_protobuf_with_file(
            envelope,
            crate::core::wire::VersionFile::Local(file),
            &pages,
        )
        .map_err(serde::de::Error::custom)
    }
}

/// Encode each newly authored record once, preserving the exact ordinal alignment.
pub fn encode_record_bodies(records: &[IndexRecord], author: DeviceId) -> Result<Vec<HashedBytes>> {
    records
        .iter()
        .map(|record| encode_record_body(record, author))
        .collect()
}

/// Encode one newly authored shared record without rewriting nested original preimages.
pub fn encode_record_body(record: &IndexRecord, author: DeviceId) -> Result<HashedBytes> {
    crate::core::wire::records::encode_record(record, author)
}

/// Decode a raw shared record with its authenticated carrying author as context.
pub fn decode_record_body(body: &HashedBytes, author: DeviceId) -> Result<IndexRecord> {
    crate::core::wire::records::decode_record(body, author)
}

/// Verify original preimages and reject any mismatch in the cached known-field projection.
pub fn validate_record_body(
    body: &HashedBytes,
    record: &IndexRecord,
    author: DeviceId,
) -> Result<()> {
    let (context, pages) = match record {
        IndexRecord::Version(version) => (
            crate::core::wire::VersionFile::Local(version.file),
            version.manifest_pages()?,
        ),
        _ => (crate::core::wire::VersionFile::Missing, PageMap::default()),
    };
    if crate::core::wire::records::decode_record_with_file(body, author, context, &pages)?
        != *record
    {
        return Err(Error::Corrupted(
            "Record projection differs from original body".into(),
        ));
    }
    Ok(())
}

/// Match an immutable admission while allowing derived name, role and capability changes.
pub fn validate_member_admission(body: &HashedBytes, member: &MemberRecord) -> Result<()> {
    let IndexRecord::Member(mut original) = decode_record_body(body, member.added_by)? else {
        return Err(Error::Corrupted(
            "Member admission body has the wrong record kind".into(),
        ));
    };
    original.name.clone_from(&member.name);
    original.role = member.role;
    if member.max_format == 0 {
        return Err(Error::Corrupted(
            "Member format capability must be at least 1".into(),
        ));
    }
    original.max_format = member.max_format;
    original.readable_content_schemes = member.readable_content_schemes.clone();
    if original != *member {
        return Err(Error::Corrupted(
            "Current member differs from immutable admission".into(),
        ));
    }
    Ok(())
}

impl ContentBody {
    /// Check unit lengths against the declared size.
    pub fn validate(&self) -> Result<()> {
        let mut total = 0u64;
        for unit in &self.units {
            if unit.plain_len == 0 || unit.plain_len > MAX_UNIT_PLAINTEXT_BYTES {
                return Err(Error::Corrupted("Invalid content unit".into()));
            }
            total = total
                .checked_add(u64::from(unit.plain_len))
                .ok_or_else(|| Error::Corrupted("Content size overflow".into()))?;
        }
        if total != self.size {
            return Err(Error::Corrupted("Content units do not match size".into()));
        }
        crate::core::attributes::validate_content_type(&self.content_type)?;
        crate::core::attributes::validate_attributes(&self.attributes)
    }

    /// Set the content type and derived attributes from the leading bytes of
    /// the content, leaving other attributes in place.
    pub fn apply_analysis(&mut self, analysis: &crate::core::attributes::Analysis) {
        analysis.apply(&mut self.content_type, &mut self.attributes);
    }

    /// The embedded preview image, when `cipherfs.preview` is valid and lies
    /// within the content.
    pub fn preview(&self) -> Option<crate::core::attributes::Preview> {
        crate::core::attributes::analysis::preview_of(&self.attributes, self.size)
    }
}

/// Canonical vault paths: no leading or trailing slash, no empty, `.` or `..`
/// components, no NUL, at most 12,288 bytes and 765 bytes per component.
pub fn validate_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.contains('\0')
        || path.split('/').any(|part| {
            part.is_empty() || part == "." || part == ".." || part.len() > MAX_PATH_COMPONENT_BYTES
        })
    {
        return Err(Error::invalid_path(path));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn public_record_fields_use_canonical_hash_key_and_range_text()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: DeviceId([1; 32]),
            name: "synthetic member".into(),
            kx_pk: crate::core::crypto::hybrid_kem::recipient_public_key(&[2; 32]),
            role: Role::Full,
            added_by: DeviceId([3; 32]),
            sealed_epoch_key_bundle: Vec::new(),
            recovery_proof: Vec::new(),
            enrollment_epoch: KeyEpoch([1; 32]),
            max_format: 1,
            readable_content_schemes: None,
        };
        let json = serde_json::to_value(&member)?;
        assert_eq!(json["device"], member.device.to_string());
        assert!(
            json["kx_pk"]
                .as_str()
                .is_some_and(|value| value.starts_with("x-wing-"))
        );
        assert_eq!(
            serde_json::from_value::<MemberRecord>(json.clone())?,
            member
        );
        let mut invalid = json;
        invalid["kx_pk"] = serde_json::Value::String(member.device.to_string());
        assert!(serde_json::from_value::<MemberRecord>(invalid).is_err());
        assert!(format!("{member:?}").contains("x-wing-"));

        let locator = PackLocator::single(
            ObjectName::Pack {
                owner: crate::core::index::DeviceId([7; 32]),
                slot: 1,
                hash: [4; 32],
                len: 12,
            },
            crate::core::index::UnitEncryption::TEST,
            vec![([5; 32], 3, 9), ([6; 32], 0, 3)],
        );
        assert!(locator.is_well_formed());
        let mut full = PackLocator::single(
            ObjectName::Pack {
                owner: crate::core::index::DeviceId([7; 32]),
                slot: 1,
                hash: [4; 32],
                len: MAX_PACK_UNITS as u64,
            },
            crate::core::index::UnitEncryption::TEST,
            (0..=MAX_PACK_UNITS as u64)
                .map(|index| {
                    let mut hash = [0; 32];
                    hash[..8].copy_from_slice(&index.to_be_bytes());
                    (hash, index, 1)
                })
                .collect(),
        );
        assert!(!full.is_well_formed());
        full.groups[0].units.pop();
        assert!(full.is_well_formed());
        let json = serde_json::to_value(&locator)?;
        assert!(
            json["groups"][0]["units"][0][0]
                .as_str()
                .is_some_and(|value| value.starts_with("b3-"))
        );
        assert_eq!(json["groups"][0]["units"][0][1], 3);
        assert_eq!(json["groups"][0]["units"][1][1], 0);
        assert_eq!(serde_json::from_value::<PackLocator>(json)?, locator);
        assert!(format!("{locator:?}").contains("b3-"));

        let unit = UnitRef {
            id: [7; 32],
            plain_len: 4,
        };
        let json = serde_json::to_value(&unit)?;
        assert!(
            json["id"]
                .as_str()
                .is_some_and(|value| value.starts_with("b3-"))
        );
        assert_eq!(serde_json::from_value::<UnitRef>(json)?, unit);
        Ok(())
    }

    #[test]
    fn identity_covers_every_field_and_paths_are_canonical() {
        let file = FileId::random();
        let version =
            VersionRecord::new(file, vec![], "a/b".into(), VersionBody::FileTombstone).unwrap();
        version.validate().unwrap();
        let mut moved = version.clone();
        moved.path = "a/c".into();
        assert!(moved.validate().is_err());
        let long = "x".repeat(MAX_PATH_COMPONENT_BYTES + 1);
        for bad in ["", "/a", "a/", "a//b", "a/./b", "a/../b", "a\0b", &long] {
            assert!(validate_path(bad).is_err(), "{bad:?}");
        }
        validate_path("a/b c/d.txt").unwrap();
        validate_path("caf\u{e9}").unwrap();
        validate_path("caf\u{65}\u{301}").unwrap();
        validate_path(&"x".repeat(MAX_PATH_COMPONENT_BYTES)).unwrap();
    }

    #[test]
    fn logical_path_utf8_byte_limits() {
        let vectors = include_str!("../../../tests/core/path-boundaries.json");
        let cases: Vec<(bool, String, usize, String)> = serde_json::from_str(vectors).unwrap();
        for (valid, unit, count, tail) in cases {
            let path = unit.repeat(count) + &tail;
            assert_eq!(validate_path(&path).is_ok(), valid, "{path:?}");
        }
        let component = "漢".repeat(255);
        let mut parts = vec![component.clone(); 16];
        parts.push("a".repeat(32));
        let path = parts.join("/");
        validate_path(&component).unwrap();
        assert!(validate_path(&format!("{component}a")).is_err());
        assert_eq!(path.len(), 12_288);
        validate_path(&path[..12_287]).unwrap();
        assert_eq!(path.len(), MAX_PATH_BYTES);
        validate_path(&path).unwrap();
        assert!(validate_path(&format!("{path}a")).is_err());
    }

    #[test]
    fn original_version_unknown_fields_survive_protobuf_and_projection_edits_fail() {
        let version = VersionRecord::new(
            FileId([1; 16]),
            vec![],
            "synthetic/path".into(),
            VersionBody::FileTombstone,
        )
        .unwrap();
        let mut raw = version.original_body().body().to_vec();
        // Unknown field 99, varint 7, belongs to the authenticated version preimage.
        raw.extend_from_slice(&[0x98, 0x06, 7]);
        let body = HashedBytes::new(raw.clone());
        let id = VersionId(
            crate::core::helpers::try_bytes_into(
                body.derive_blake3("cipherfs version id v1")
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap(),
        );
        let decoded = VersionRecord::from_original_with_file(
            id,
            body,
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )
        .unwrap();
        assert_ne!(decoded.id, version.id);
        let stored = decoded.to_protobuf().unwrap().encode_to_vec();
        let reopened = VersionRecord::from_protobuf_with_file(
            crate::core::wire::decode_message(&stored).unwrap(),
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )
        .unwrap();
        assert_eq!(reopened.original_body().body(), raw);
        assert_eq!(reopened, decoded);
        let mut changed = decoded.clone();
        changed.path = "synthetic/changed".into();
        assert!(changed.validate().is_err());
        assert!(changed.to_protobuf().is_err());
        let mut modified = raw;
        modified[0] ^= 1;
        assert!(
            VersionRecord::from_original_with_file(
                id,
                HashedBytes::new(modified),
                crate::core::wire::VersionFile::Missing,
                &crate::core::index::manifest::NoPages,
            )
            .is_err()
        );
    }

    fn subtree_group_units(count: u64) -> Vec<CatalogueUnit> {
        (0..count)
            .map(|index| {
                let mut unit = [0xa5; 32];
                unit[..8].copy_from_slice(&index.to_be_bytes());
                let mut epoch = [0x3c; 32];
                epoch[..8].copy_from_slice(&index.to_be_bytes());
                let mut subtree = [0x5a; 16];
                subtree[..8].copy_from_slice(&index.to_be_bytes());
                (
                    unit,
                    index * 41,
                    41,
                    UnitEncryption {
                        scheme: super::super::ContentScheme::V1,
                        epoch: KeyEpoch(epoch),
                        subtree: SubtreeId(subtree),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn a_pack_locator_record_stays_within_its_limit() -> Result<()> {
        let count = MAX_PACK_UNITS as u64;
        let pack = ObjectName::Pack {
            owner: DeviceId([7; 32]),
            slot: 1,
            hash: [4; 32],
            len: count * 41,
        };
        let units = subtree_group_units(count);
        // A group per unit, each in its own subtree, crosses the record bound
        // before the unit limit.
        let over = PackLocator::from_units(pack, units.iter().copied());
        assert!(over.record_bytes()? > MAX_PACK_LOCATOR_RECORD_BYTES);
        assert!(!over.is_well_formed());
        // The size a writer tracks is exact for the real name and never below
        // it for the widest name.
        let mut exact = LocatorSize::new(&pack)?;
        let mut writer = LocatorSize::for_writer();
        let mut admitted = 0;
        for (_, offset, length, encryption) in &units {
            if !writer.admits(*offset, *length, *encryption) {
                break;
            }
            writer.add(*offset, *length, *encryption);
            exact.add(*offset, *length, *encryption);
            admitted += 1;
        }
        let sealed_pack = ObjectName::Pack {
            owner: DeviceId([7; 32]),
            slot: 1,
            hash: [4; 32],
            len: admitted as u64 * 41,
        };
        let sealed = PackLocator::from_units(sealed_pack, units[..admitted].iter().copied());
        assert_eq!(exact.record_bytes(), sealed.record_bytes()?);
        assert!(writer.record_bytes() >= sealed.record_bytes()?);
        assert!(writer.is_full(admitted as u64 * 41));
        // What a writer seals, every reader accepts; one unit more is refused.
        assert!(sealed.is_well_formed());
        let mut exact_limit = admitted;
        while {
            let p = ObjectName::Pack {
                owner: DeviceId([7; 32]),
                slot: 1,
                hash: [4; 32],
                len: (exact_limit + 1) as u64 * 41,
            };
            PackLocator::from_units(p, units[..exact_limit + 1].iter().copied()).is_well_formed()
        } {
            exact_limit += 1;
        }
        assert!(exact_limit - admitted < 2);
        let over_pack = ObjectName::Pack {
            owner: DeviceId([7; 32]),
            slot: 1,
            hash: [4; 32],
            len: (exact_limit + 1) as u64 * 41,
        };
        assert!(
            !PackLocator::from_units(over_pack, units[..exact_limit + 1].iter().copied())
                .is_well_formed()
        );
        // Groups beyond the derived group limit are refused even when small.
        let mut many = PackLocator::single(pack, UnitEncryption::TEST, vec![([1; 32], 0, 1)]);
        many.groups = (0..=MAX_PACK_ENCRYPTION_GROUPS)
            .map(|_| many.groups[0].clone())
            .collect();
        assert!(!many.is_well_formed());
        Ok(())
    }

    #[test]
    fn a_version_names_at_most_the_author_limit_of_parents() {
        let parents = |count: usize| -> Vec<VersionId> {
            (0..count)
                .map(|index| {
                    let mut id = [0x77; 32];
                    id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                    VersionId(id)
                })
                .collect()
        };
        let version = |count: usize| {
            VersionRecord::new(
                FileId([9; 16]),
                parents(count),
                "docs/note.txt".into(),
                VersionBody::FileTombstone,
            )
        };
        assert!(version(super::super::MAX_VERSION_PARENTS).is_ok());
        assert!(version(super::super::MAX_VERSION_PARENTS + 1).is_err());
    }
}
