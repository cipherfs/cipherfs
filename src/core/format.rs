//! Self-describing vaults: the format specification, its public vectors and the
//! reference decryptor, written as plain files next to a vault's data.
//!
//! The specification is `docs/FORMAT.md`, embedded byte for byte; the decryptor
//! is `tools/recover.py`. Neither contains keys or user data. Tests compare the
//! constants the specification quotes with the ones defined here and in the
//! modules that use them.

use crate::core::{Error, Result};
use std::io::Read;
use std::path::Path;

mod descriptor_json;
pub use descriptor_json::validate_unique_json;

/// Key-derivation contexts, AAD prefixes and signed-body domains of format 1.
///
/// BLAKE3 `derive_key` contexts and keyed-hash inputs; the format uses no HKDF.
pub mod labels {
    /// Seal key for local database values, from the local storage key.
    pub const LOCAL_SEAL: &str = "cipherfs local row key v1";
    /// AAD domain of a sealed local row.
    pub const LOCAL_ROW: &str = "cipherfs local row v1";
    /// Lookup key for keyed table keys, from the local storage key.
    pub const LOCAL_LOOKUP: &str = "cipherfs local lookup v1";
    /// Lookup domain for a reverse version-location group fence.
    pub const VERSION_LOCATION_FENCE: &str = "cipherfs version location fence v1";
    /// Canonical verified authority source set for the local policy projection.
    pub const LOCAL_POLICY_AUTHORITY: &str = "cipherfs local policy authority sources v1";
    /// Exact ordered native table names for a local publication/cleanup journal.
    pub const LOCAL_TABLE_GENERATION: &str = "cipherfs local table generation v1";
    /// Exact ordered native source tables of a checkpoint shadow baseline.
    pub const LOCAL_CHECKPOINT_SHADOW_LAYOUT: &str = "cipherfs local checkpoint shadow layout v1";
    /// Per-device audit key, from epoch key and author identity (outside store format-1 promise).
    pub const AUDIT_KEY: &str = "cipherfs audit v1";
    /// Epoch index encryption domain.
    pub const INDEX_KEY: &str = "cipherfs index v1";
    /// `K_unit_root` from the genesis epoch key `K_0`; names units, never rotates.
    pub const UNIT_IDENTITY: &str = "cipherfs unit identity v1";
    /// `K_unit(S)` from `K_unit_root` and a subtree.
    pub const UNIT_SUBTREE: &str = "cipherfs unit subtree v1";
    /// Intermediate per-epoch subtree key `K_epoch_sub` from `K` and `S`.
    pub const EPOCH_SUBTREE: &str = "cipherfs epoch subtree v1";
    /// Per-unit content key, from `K_epoch_sub`, scheme and unit identity.
    pub const UNIT_KEY: &str = "cipherfs unit key v1";
    /// Identity of every 32-byte epoch key, including genesis `K_0`.
    pub const EPOCH_IDENTITY: &str = "cipherfs epoch identity v1";
    /// Stable FileId key derived from genesis epoch key `K_0`, independent of rotating epochs.
    pub const OBJECT_IDENTITY: &str = "cipherfs object identity v1";
    /// Keyed-hash domain for a file identity.
    pub const FILE_ID: &str = "cipherfs file id v1";
    /// X-Wing seed derived from a device seed.
    pub const DEVICE_KX: &str = "cipherfs device x-wing seed v1";
    /// X-Wing seed derived from the recovery key.
    pub const RECOVERY_KX: &str = "cipherfs recovery x-wing seed v1";
    /// Sealed-box key from the X-Wing shared secret, ciphertext, and recipient.
    pub const SEALED_BOX: &str = "cipherfs x-wing sealed box v1";
    /// Two checksum bytes of the recovery key text.
    pub const RECOVERY_CHECKSUM: &str = "cipherfs recovery key checksum v1";
    /// Domain of a recovery enrollment body.
    pub const RECOVERY_ENROLLMENT: &str = "cipherfs recovery enrollment v1";
    /// Recovery signing seed derived from a recovery key.
    pub const RECOVERY_SIGNING_KEY: &str = "cipherfs recovery signing key v1";
    /// Domain of the recovery-key signature over a recovery rotation.
    pub const RECOVERY_ROTATION: &str = "cipherfs recovery rotation v1";
    /// Digest of a canonical content-manifest leaf page.
    pub const MANIFEST_LEAF: &str = "cipherfs manifest leaf v1";
    /// Digest of a canonical content-manifest root page.
    pub const MANIFEST_ROOT: &str = "cipherfs manifest root v1";
    /// Version identity of a version body.
    pub const VERSION_ID: &str = "cipherfs version id v1";
    /// Retirement identity of a retirement body.
    pub const RETIREMENT_ID: &str = "cipherfs retirement id v1";
    /// Identity of canonical anchor candidate bytes.
    pub const ANCHOR_CANDIDATE: &str = "cipherfs anchor candidate v1";
    /// Domain of the independent anchor vote signature.
    pub const ANCHOR_VOTE: &str = "cipherfs anchor vote v1";
    /// Identity of the anchor's canonical signer configuration.
    pub const ANCHOR_CONFIGURATION: &str = "cipherfs anchor configuration v1";
    /// Identity of a canonical reclamation plan.
    pub const RECLAMATION_PLAN: &str = "cipherfs reclamation plan v1";
    /// Keyed BLAKE3 domain of a writer's page nonce.
    pub const PAGE_NONCE: &str = "cipherfs page nonce v1";
    /// Immutable checkpoint contribution `derive_key` XOF context.
    pub const CONTRIBUTION: &str = "cipherfs contribution v1";
    /// Complete per-author checkpoint contribution aggregate identity.
    pub const CHECKPOINT_AUTHOR_ROOT: &str = "cipherfs checkpoint author root v1";
    /// AAD context of the password and recovery wraps of the local secrets.
    pub const LOCAL_SECRETS: &str = "cipherfs local secrets v1";
    /// AAD prefix for previous epoch keys under a new epoch.
    pub const EPOCH_CHAIN: &str = "cipherfs epoch chain v1";
    /// Derived key for previous epoch keys under a new epoch.
    pub const EPOCH_CHAIN_KEY: &str = "cipherfs epoch chain key v1";
    /// AAD prefix of an epoch key sealed to a member.
    pub const EPOCH_MEMBER_WRAP: &str = "cipherfs epoch member wrap v1";
    /// AAD prefix of the complete epoch-key bundle in a member admission.
    pub const MEMBER_ADMISSION_BUNDLE: &str = "cipherfs member admission bundle v1";
    /// AAD prefix of an epoch key sealed to the recovery key.
    pub const EPOCH_RECOVERY_WRAP: &str = "cipherfs epoch recovery wrap v1";
    /// AAD prefix of a `CFSRCVR\n` recovery object's complete epoch-key bundle.
    pub const RECOVERY_BUNDLE: &str = "cipherfs recovery bundle v1";
    /// AAD prefix of a content unit.
    pub const UNIT_DATA: &str = "cipherfs unit data v1";
    /// Lookup domain of `local_paths` keys.
    pub const LOOKUP_PATH: &str = "cipherfs path lookup v1";
    /// Parent lookup domain in `local_children`, `namespace`, `dirs` and `directory_paths`.
    pub const LOOKUP_DIRECTORY: &str = "cipherfs dir lookup v1";
    /// Child lookup domain in `local_children`, `namespace` and `dirs`.
    pub const LOOKUP_CHILD: &str = "cipherfs child lookup v1";
    /// Lookup domain naming a received unit's staging directory.
    pub const LOOKUP_RECEIVED_UNIT: &str = "cipherfs received unit lookup v1";

    /// Device-local AAD and independently keyed persisted lookup domains.
    pub const LOCAL_UNLOCK_SOURCE: &str = "cipherfs local unlock source v1";
    /// Local-only entry version identity.
    pub const LOCAL_ENTRY_VERSION: &str = "cipherfs local entry version v1";
    /// Device-local key that names local-only units, apart from every shared unit.
    pub const LOCAL_UNIT_IDENTITY: &str = "cipherfs local unit identity v1";
    /// Hash domain for a non-authenticating public audit subject.
    pub const AUDIT_PUBLIC_SUBJECT: &str = "cipherfs audit public subject v1";
    /// Derivation context for a peer's store identifier.
    pub const P2P_STORE_ID: &str = "cipherfs p2p store id v1";
    /// Lookup domain for a local value scan source.
    pub const LOCAL_VALUE_SCAN_SOURCE: &str = "cipherfs local value scan source v1";
    /// Lookup domain for a local value replacement source.
    pub const LOCAL_VALUE_REPLACEMENT_SOURCE: &str = "cipherfs local value replacement source v1";
    /// Lookup domain for a local value owner.
    pub const LOCAL_VALUE_OWNER: &str = "cipherfs local value owner v1";
    /// Lookup domain for a local value generation.
    pub const LOCAL_VALUE_GENERATION: &str = "cipherfs local value generation v1";
    /// Lookup domain for the retention-policy winner MAC.
    pub const RETENTION_ORDER_WINNER: &str = "cipherfs retention policy order winner v1";
    /// Lookup domain for a retention-policy authority source.
    pub const RETENTION_AUTHORITY_SOURCE: &str = "cipherfs retention policy authority source v1";
    /// Lookup domain for a checkpoint input item.
    pub const CHECKPOINT_INPUT_ITEM: &str = "cipherfs checkpoint input item v1";
    /// Lookup domain for checkpoint input state.
    pub const CHECKPOINT_INPUT_STATE: &str = "cipherfs checkpoint input state v1";
    /// Lookup domain for a checkpoint input partition.
    pub const CHECKPOINT_INPUT_PARTITION: &str = "cipherfs checkpoint input partition v1";
    /// Lookup domain for checkpoint import scratch state.
    pub const CHECKPOINT_IMPORT_SCRATCH: &str = "cipherfs checkpoint import scratch v1";

    /// Persistent settings-row identities; these are keys, not BLAKE3 labels.
    pub const LOCAL_STORES_SETTING: &str = "local-stores/v1";
    /// Settings key for the local content policy.
    pub const LOCAL_CONTENT_POLICY_SETTING: &str = "local-content-policy/v1";
    /// Settings key for local-only patterns.
    pub const LOCAL_ONLY_PATTERNS_SETTING: &str = "local-only-patterns/v1";
    /// Settings key for local sync peers.
    pub const LOCAL_SYNC_PEERS_SETTING: &str = "local-sync-peers/v1";
    /// Settings key for the retirement observation timestamp.
    pub const RETIREMENT_OBSERVED_SETTING: &str = "retirement-observed-epoch-ms/v1";
    /// Settings key for the access audit policy.
    pub const ACCESS_AUDIT_SETTING: &str = "access-audit-policy/v1";
    /// Settings key for the server cache policy.
    pub const SERVER_CACHE_SETTING: &str = "server-cache-policy/v1";
    /// Settings key prefix for blocked wire formats.
    pub const WIRE_FORMAT_BLOCK_PREFIX: &str = "wire-format-block/v1/";
    /// Settings key for vault-wide upgrade stop requirement.
    pub const FORMAT_STOP_REQUIRED_SETTING: &str = "format-stop-required/v1";
    /// Settings key for the unlock policy.
    pub const UNLOCK_POLICY_SETTING: &str = "unlock-policy/v1";
    /// Settings key for an undelivered recovery rotation verification key.
    pub const RECOVERY_DELIVERY_PENDING_SETTING: &str = "recovery-delivery-pending/v1";

    // Pairing protocol (outside store format-1 promise, not in `ALL`).
    /// Domain of a signed device enrollment request in `pairing.proto`.
    pub const DEVICE_ENROLLMENT: &str = "cipherfs device enrollment v1";

    /// Persisted format-1 labels and settings keys, in specification order
    /// (`FORMAT.md §3.2` and `LOCAL-FORMAT.md §3.1–3.2`).
    pub const ALL: &[&str] = &[
        LOCAL_SEAL,
        LOCAL_ROW,
        LOCAL_LOOKUP,
        VERSION_LOCATION_FENCE,
        LOCAL_POLICY_AUTHORITY,
        LOCAL_TABLE_GENERATION,
        LOCAL_CHECKPOINT_SHADOW_LAYOUT,
        INDEX_KEY,
        AUDIT_KEY,
        UNIT_IDENTITY,
        UNIT_SUBTREE,
        EPOCH_SUBTREE,
        UNIT_KEY,
        EPOCH_IDENTITY,
        OBJECT_IDENTITY,
        FILE_ID,
        DEVICE_KX,
        RECOVERY_KX,
        SEALED_BOX,
        RECOVERY_CHECKSUM,
        RECOVERY_ENROLLMENT,
        RECOVERY_SIGNING_KEY,
        RECOVERY_ROTATION,
        MANIFEST_LEAF,
        MANIFEST_ROOT,
        VERSION_ID,
        RETIREMENT_ID,
        ANCHOR_CANDIDATE,
        ANCHOR_VOTE,
        ANCHOR_CONFIGURATION,
        RECLAMATION_PLAN,
        PAGE_NONCE,
        CONTRIBUTION,
        CHECKPOINT_AUTHOR_ROOT,
        LOCAL_SECRETS,
        EPOCH_CHAIN,
        EPOCH_CHAIN_KEY,
        EPOCH_MEMBER_WRAP,
        MEMBER_ADMISSION_BUNDLE,
        EPOCH_RECOVERY_WRAP,
        RECOVERY_BUNDLE,
        UNIT_DATA,
        LOOKUP_PATH,
        LOOKUP_DIRECTORY,
        LOOKUP_CHILD,
        LOOKUP_RECEIVED_UNIT,
        LOCAL_UNLOCK_SOURCE,
        LOCAL_ENTRY_VERSION,
        LOCAL_UNIT_IDENTITY,
        AUDIT_PUBLIC_SUBJECT,
        P2P_STORE_ID,
        LOCAL_VALUE_SCAN_SOURCE,
        LOCAL_VALUE_REPLACEMENT_SOURCE,
        LOCAL_VALUE_OWNER,
        LOCAL_VALUE_GENERATION,
        RETENTION_ORDER_WINNER,
        RETENTION_AUTHORITY_SOURCE,
        CHECKPOINT_INPUT_ITEM,
        CHECKPOINT_INPUT_STATE,
        CHECKPOINT_INPUT_PARTITION,
        CHECKPOINT_IMPORT_SCRATCH,
        LOCAL_STORES_SETTING,
        LOCAL_CONTENT_POLICY_SETTING,
        LOCAL_ONLY_PATTERNS_SETTING,
        LOCAL_SYNC_PEERS_SETTING,
        RETIREMENT_OBSERVED_SETTING,
        ACCESS_AUDIT_SETTING,
        SERVER_CACHE_SETTING,
        WIRE_FORMAT_BLOCK_PREFIX,
        FORMAT_STOP_REQUIRED_SETTING,
        UNLOCK_POLICY_SETTING,
        RECOVERY_DELIVERY_PENDING_SETTING,
    ];
}

/// Domain separation for application-local metadata extensions.
pub(in crate::core) mod local_labels {
    /// Non-authenticating audit subject, never the original session or endpoint token.
    pub const AUDIT_PUBLIC_SUBJECT: &str = super::labels::AUDIT_PUBLIC_SUBJECT;
}

/// The byte-precise format specification, identical to `docs/FORMAT.md`.
pub const SPECIFICATION: &str = include_str!("../../docs/FORMAT.md");
/// The device-local vault format specification, identical to `docs/LOCAL-FORMAT.md`.
pub const LOCAL_SPECIFICATION: &str = include_str!("../../docs/LOCAL-FORMAT.md");
/// The single-file reference decryptor, identical to `tools/recover.py`.
pub const REFERENCE_DECRYPTOR: &str = include_str!("../../tools/recover.py");
/// The multi-volume export entry, identical to `tools/recover_stream.py`. It
/// imports the reference decryptor beside it and adds no parser of its own.
pub const STREAM_DECRYPTOR: &str = include_str!("../../tools/recover_stream.py");

/// Specification file name in a vault or store root.
pub const SPECIFICATION_FILE: &str = "FORMAT.md";
/// Directory of public vectors and their expected outputs.
pub const VECTORS_DIRECTORY: &str = "format-vectors";
/// Reference decryptor file name.
pub const DECRYPTOR_FILE: &str = "recover.py";
/// Multi-volume export entry file name, beside the reference decryptor.
pub const STREAM_DECRYPTOR_FILE: &str = "recover_stream.py";

macro_rules! vectors {
    ($($name:literal),* $(,)?) => {
        /// Public golden vectors and `manifest.json`, their expected outputs.
        pub const VECTORS: &[(&str, &[u8])] = &[
            $(($name, include_bytes!(concat!("../../tests/core/vectors/", $name))),)*
            ("manifest.json", include_bytes!("../../tests/core/format-vectors/manifest.json")),
        ];
    };
}

vectors!(
    "aead-xchacha20.pb",
    "algorithm-values.txt",
    "audit-payload.pb",
    "audit.cfs",
    "database-schema.pb",
    "directory-version-body.pb",
    "directory-version-envelope.pb",
    "ed25519-signature.txt",
    "local-original-page.json",
    "checkpoint-approval-proof.json",
    "local-protection-count.pb",
    "local-unit-index.pb",
    "local-value-pages.json",
    "object-names.txt",
    "pack-locator-value.pb",
    "segment-meta.pb",
    "segment-payload.pb",
    "segment.cfs",
    "segment-container.cfs",
    "signed-bytes.pb",
    "signer-public.txt",
    "local-unlock-source.pb",
    "version-body-unknown.pb",
    "version-body.pb",
    "version-envelope.pb",
    "version-id-unknown.txt",
    "version-id.txt",
    "walkthrough.bin",
    "walkthrough.md",
);

/// Whether a new vault or store receives the self-describing files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptionOptions {
    /// Write `FORMAT.md`, schemas, vectors and `recover.py`; on by default.
    pub write_description: bool,
}

impl Default for DescriptionOptions {
    fn default() -> Self {
        Self {
            write_description: true,
        }
    }
}

fn described_constant(document: &str, name: &str) -> Option<u32> {
    document.lines().find_map(|line| {
        let cells = table_cells(line)?;
        (cells.first()? == name).then(|| cells.get(1)?.parse().ok())?
    })
}

/// The wire format a store specification describes, read from its constants table.
pub fn described_wire_format(specification: &str) -> Option<u32> {
    described_constant(specification, "Wire format")
}

/// The local database schema a local-format specification describes.
pub fn described_database_schema(local_specification: &str) -> Option<u32> {
    described_constant(local_specification, "Database schema")
}

/// The wire format and database schema a specification describes, read from
/// `specification` (falling back to [`LOCAL_SPECIFICATION`] for the database
/// schema when `specification` is a shared store specification).
pub fn described_version(specification: &str) -> Option<(u32, u32)> {
    let wire = described_wire_format(specification)?;
    let schema = described_database_schema(specification)
        .or_else(|| described_database_schema(LOCAL_SPECIFICATION))?;
    Some((wire, schema))
}

/// Cells of one Markdown table row, trimmed and without code backticks.
pub(in crate::core) fn table_cells(line: &str) -> Option<Vec<String>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    Some(
        inner
            .split('|')
            .map(|cell| cell.trim().trim_matches('`').to_owned())
            .collect(),
    )
}

/// Write the shared description and the device-local row definitions into a vault.
pub fn write_description(directory: &Path) -> Result<()> {
    write_shared_description(directory)?;
    publish(
        &directory.join("LOCAL-FORMAT.md"),
        include_bytes!("../../docs/LOCAL-FORMAT.md"),
        false,
    )?;
    publish(
        &directory.join(LOCAL_PROTO_FILE),
        LOCAL_PROTO.as_bytes(),
        false,
    )?;
    crate::core::storage::sync_directory(directory)?;
    Ok(())
}

/// Refresh the public and device-local descriptions beside an existing vault database.
pub fn refresh_vault_description(directory: &Path) -> Result<()> {
    if !crate::core::storage::MetadataStore::vault_metadata_exists(directory) {
        return Err(Error::InvalidPath(
            "Vault metadata database is missing".into(),
        ));
    }
    write_description(directory)
}

/// Refresh descriptions at a directory store with a valid store descriptor.
pub fn refresh_store_description(directory: &Path) -> Result<()> {
    let mut descriptor = Vec::new();
    std::fs::File::open(directory.join(STORE_DESCRIPTOR_NAME))?
        .take((store_descriptor::MAX_STORE_DESCRIPTOR_BYTES + 1) as u64)
        .read_to_end(&mut descriptor)?;
    StoreDescriptor::parse(&descriptor)?;
    write_shared_description(directory)?;
    crate::core::storage::sync_directory(directory)?;
    Ok(())
}

/// Write the shared specification, vectors and decryptor into `directory`.
/// Directory stores have no local metadata database or unlock-source table.
/// Each file is published by rename; the caller syncs the directory.
pub fn write_shared_description(directory: &Path) -> Result<()> {
    let vectors = directory.join(VECTORS_DIRECTORY);
    std::fs::create_dir_all(&vectors)?;
    for (name, bytes) in VECTORS {
        publish(&vectors.join(name), bytes, false)?;
    }
    crate::core::storage::sync_directory(&vectors)?;
    for (name, schema) in SHARED_SCHEMAS {
        publish(&directory.join(name), schema.as_bytes(), false)?;
    }
    publish(
        &directory.join(DECRYPTOR_FILE),
        REFERENCE_DECRYPTOR.as_bytes(),
        true,
    )?;
    publish(
        &directory.join(STREAM_DECRYPTOR_FILE),
        STREAM_DECRYPTOR.as_bytes(),
        true,
    )?;
    let development = directory.join("development");
    std::fs::create_dir_all(&development)?;
    publish(
        &development.join("format-limits.md"),
        include_bytes!("../../docs/development/format-limits.md"),
        false,
    )?;
    crate::core::storage::sync_directory(&development)?;
    publish(
        &directory.join(SPECIFICATION_FILE),
        SPECIFICATION.as_bytes(),
        false,
    )?;
    Ok(())
}

const LOCAL_PROTO_FILE: &str = "local_metadata.proto";
const LOCAL_PROTO: &str = include_str!("../../proto/local_metadata.proto");
const SHARED_SCHEMAS: &[(&str, &str)] =
    &[("cipherfs.proto", include_str!("../../proto/cipherfs.proto"))];

fn publish(destination: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| Error::InvalidPath("Description file has no parent".into()))?;
    let temporary = parent.join(format!(".description-{}.tmp", uuid::Uuid::new_v4()));
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, bytes)?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(not(unix))]
        let _ = executable;
        drop(file);
        std::fs::rename(&temporary, destination)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.map_err(Error::Io)
}

pub mod page_frame;
pub mod signed_header;
pub mod store_descriptor;
pub use store_descriptor::{STORE_DESCRIPTOR_NAME, StoreDescriptor};

#[cfg(test)]
mod closed_past_vectors;
#[cfg(test)]
mod consistency_tests;
#[cfg(test)]
mod frame_vector_tests;
#[cfg(test)]
mod presentation_vectors;
#[cfg(test)]
mod vector_tests;
