//! The shared index: identities, records, signed per-device log segments,
//! the current-version rule and membership.
//!
//! Every device appends immutable [`Segment`]s to its own log. Devices accept
//! another device's segments in chain order once their causal dependencies
//! are applied; a remembered frontier rejects rollbacks. There is no mutable
//! head object anywhere.

pub(in crate::core) mod apply;
pub mod authority;
pub(in crate::core) mod causal_source;
pub(in crate::core) mod causality;
pub mod checkpoint;
mod checkpoint_attestation;
pub(in crate::core) mod content_frame;
pub use checkpoint_attestation::CheckpointAttestation;
pub mod checkpoint_catalogue;
pub mod checkpoint_inputs;
pub mod checkpoint_manifest;
pub mod container;
pub mod finality;
pub(in crate::core) mod identity_projection;
mod ids;
#[cfg(test)]
mod limit_measurements;
pub mod manifest;
pub(in crate::core) mod membership;
mod membership_claims;
mod object_identity;
mod object_name;
mod pack_id;
pub(in crate::core) mod pack_publication;
pub(in crate::core) mod positions;
mod records;
pub(in crate::core) mod recovery_binding;
pub mod retirement;
pub(in crate::core) mod retirement_finalization;
pub mod segment;
mod select;
pub(in crate::core) mod source_base;
pub mod store_layout;
mod unit_identity;
pub use source_base::SourceBase;
pub(in crate::core) use unit_identity::subtree_key_from_root;
pub use unit_identity::{
    ContentScheme, UNIT_ID_ALGORITHM, UnitId, UnitIdentityKey, UnitSubtreeKey, unit_aad, unit_key,
};

pub use apply::ImportOutcome;
pub use authority::{AuthorityRef, SegmentAuthority};
pub use causality::{
    BaseCut, MAX_LISTED_AUTHORS, MAX_UNREVOKED_MEMBERS, MAX_VAULT_AUTHORS, MAX_VERSION_PARENTS,
};
pub use ids::{
    DeviceId, FileId, KeyEpoch, RetirementId, SegmentRef, StoreId, SubtreeId, VaultId, VersionId,
};
pub use membership::{MembershipView, TrustAnchor};
pub use object_identity::{
    EntryKind, MAX_OBJECT_KEY_BYTES, NamespaceKind, ObjectIdentity, ObjectIdentityKey,
};
pub(in crate::core) use object_name::SupersededObjectRef;
pub use object_name::{
    AUDIT_PREFIX, CHECKPOINT_DATA_PREFIX, CHECKPOINT_PREFIX, DIRECTORY_STORE_PATH_BUDGET_CHARS,
    MAX_MANIFEST_OR_RECOVERY_BYTES, MAX_OBJECT_NAME_BYTES, MAX_OBJECT_NAME_COMPONENT_CHARS,
    ObjectName, PACK_PREFIX, SEGMENT_PREFIX, SEQUENCE_SHARD_DIGITS,
};
pub use pack_id::{MAX_PACK_OBJECT_BYTES, PackId};
pub(in crate::core) use records::LocatorSize;
pub use records::{
    AccessRole, CORE_RECORD_KINDS, CatalogueUnit, ContentBody, DirectoryBody,
    EXTENSION_RECORD_KINDS, FACTORY_LOCAL_ONLY_PATTERNS, FACTORY_LOCAL_ONLY_RULE_FILES,
    IndexRecord, MAX_LOCAL_ONLY_PATTERN_BYTES, MAX_LOCAL_ONLY_PATTERNS, MAX_LOCAL_ONLY_RULE_FILES,
    MAX_PACK_ENCRYPTION_GROUPS, MAX_PACK_LOCATOR_RECORD_BYTES, MAX_PACK_UNITS, MAX_PATH_BYTES,
    MAX_PATH_COMPONENT_BYTES, MAX_POLICY_DURATION_MS, MAX_UNIT_PLAINTEXT_BYTES, MemberRecord,
    PACKED_UNIT_OVERHEAD_BYTES, PackLocator, PackUnitGroup, PositionList,
    READER_MAX_MEMBER_LABEL_BYTES, RetentionPolicy, RetireReason, Role, SyncPosition,
    UnitEncryption, UnitRef, VaultPolicy, VersionBody, VersionRecord, decode_record_body,
    encode_record_bodies, encode_record_body, validate_local_only_patterns,
    validate_member_admission, validate_owner_label, validate_owner_label_for_write, validate_path,
    validate_record_body,
};
pub use segment::{BatchPart, RecordCommit, Segment, SegmentCausality};
#[cfg(test)]
pub(in crate::core) use select::{Ancestor, precedes, present};
pub use select::{Candidate, CausalOrder, SameDeviceOrder, select_current};

/// Transport part size of a multipart object (`FORMAT.md` section 7.4).
pub const TRANSPORT_PART_BYTES: u64 = 8 * 1024 * 1024;
/// Largest transport root of a multipart object.
pub const MAX_TRANSPORT_ROOT_BYTES: u64 = 512 * 1024;
/// Most parts of one multipart object.
pub const MAX_TRANSPORT_PARTS: u32 = 4096;
