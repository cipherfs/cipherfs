//! Signed checkpoint publication envelopes (`CFSCMAN\n`, `FORMAT.md §6.4`).

use super::checkpoint_catalogue::CatalogueReference;
pub use super::finality::retained_state::PageList;
use super::{DeviceId, KeyEpoch, ObjectName, SegmentRef, VaultId};
use crate::core::crypto::DeviceKey;
use crate::core::format::signed_header;
use crate::core::wire::{generated as pb, index as values, required};
use crate::core::{Error, Result};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use prost::Message;
use zeroize::Zeroizing;

/// Signed encrypted checkpoint publication container magic.
pub const MANIFEST_MAGIC: &[u8; 8] = b"CFSCMAN\n";
/// Fixed header, authenticated both as AEAD AAD and outer signature input.
pub const MANIFEST_HEADER_BYTES: usize = signed_header::HEADER_BYTES;
/// Maximum complete publication size, including header, tag and signature (32 MiB).
pub const MANIFEST_MAX_BYTES: usize = 32 * 1024 * 1024;
const TRAILER_BYTES: usize = 16 + 64;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Captured reader/writer resource bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestLimits {
    /// Largest complete signed physical container in bytes.
    pub manifest_max_bytes: usize,
}

impl Default for ManifestLimits {
    fn default() -> Self {
        Self {
            manifest_max_bytes: MANIFEST_MAX_BYTES,
        }
    }
}

impl ManifestLimits {
    pub(in crate::core) fn validate(self) -> Result<()> {
        if self.manifest_max_bytes <= MANIFEST_HEADER_BYTES + TRAILER_BYTES
            || self.manifest_max_bytes > MANIFEST_MAX_BYTES
        {
            return Err(invalid("Checkpoint manifest limits are out of range"));
        }
        Ok(())
    }
}

pub use super::authority::AuthorityRef;

/// One complete per-author aggregate; the publisher cannot approve other authors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorRoot {
    /// Exact source author.
    pub author: DeviceId,
    /// Domain-separated BLAKE3 of `CheckpointAuthorCommitment`.
    pub root: [u8; 32],
    /// Exact total count across kinds 1..=5, including zero for an empty author set.
    pub contribution_count: u64,
}

/// Authenticated sizing inputs for one immutable checkpoint cut (`FORMAT.md §6.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexSizeSummary {
    /// Sealed catalogue and shard bytes, deduplicated by name.
    pub catalogue_and_shard_length_bytes: u64,
    /// Sealed archive page bytes (`authority_archive_pages` + `anchor_archive_pages`), deduplicated by name.
    pub archive_length_bytes: u64,
    /// Exact signed record body bytes across kinds 1, 2, 4, 5.
    pub original_record_body_length_bytes: u64,
    /// Signed records counted by source position across kinds 1, 2, 4, 5.
    pub original_record_count: u64,
    /// Inline unit occurrences in retained `Entries` plus `ManifestLeaf` unit counts in `ManifestPages`.
    pub unit_reference_count: u64,
}

impl IndexSizeSummary {
    pub(in crate::core) fn add_original(
        &mut self,
        kind: super::checkpoint::ContributionKind,
        contribution: &super::checkpoint::Contribution,
    ) -> Result<()> {
        use super::checkpoint::ContributionKind;
        if kind == ContributionKind::SegmentDescriptors {
            return Ok(());
        }
        if kind == ContributionKind::ManifestPages {
            if let super::manifest::ManifestPage::Leaf(units) = contribution.page()? {
                self.unit_reference_count =
                    checked_size_sum(self.unit_reference_count, units.len() as u64)?;
            }
            return Ok(());
        }
        let input: pb::IndexRecord = crate::core::wire::decode_message(contribution.value())?;
        crate::core::wire::validate_message_profile("IndexRecordBody", &input.body)?;
        let original: pb::IndexRecordBody = crate::core::wire::decode_message(&input.body)?;
        let units = match original.kind {
            Some(pb::index_record_body::Kind::Version(version_bytes)) => {
                crate::core::wire::validate_message_profile("VersionBody", &version_bytes)?;
                let body: pb::VersionBody = crate::core::wire::decode_message(&version_bytes)?;
                match body.version {
                    Some(pb::version_body::Version::Content(content)) => usize::from(matches!(
                        content.content,
                        Some(pb::content_body::Content::Unit(_))
                    )),
                    _ => 0,
                }
            }
            _ => 0,
        };
        self.original_record_body_length_bytes = checked_size_sum(
            self.original_record_body_length_bytes,
            input.body.len() as u64,
        )?;
        self.original_record_count = checked_size_sum(self.original_record_count, 1)?;
        self.unit_reference_count = checked_size_sum(self.unit_reference_count, units as u64)?;
        Ok(())
    }
}

pub(in crate::core) fn checked_size_sum(total: u64, length: u64) -> Result<u64> {
    total
        .checked_add(length)
        .ok_or_else(|| invalid("Checkpoint index size summary overflow"))
}

/// Immutable canonical checkpoint publication claim (`CheckpointManifest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Exact vault identity.
    pub vault_id: VaultId,
    /// Signed publisher identity (from `CFSCMAN\n` header).
    pub publisher: DeviceId,
    /// Independent nonzero checkpoint publication sequence (from `CFSCMAN\n` header).
    pub publication_seq: u64,
    /// Exact preceding finality anchor (or pinned genesis hash).
    pub base_anchor: [u8; 32],
    /// Device-sorted unique complete cut (`cut` on wire).
    pub frontier: Vec<SegmentRef>,
    /// Device-sorted sparse authority tips.
    pub authority_tips: Vec<AuthorityRef>,
    /// Exact recursive catalogue root.
    pub catalog_root: CatalogueReference,
    /// One root for every cut author, in identical device order.
    pub author_roots: Vec<AuthorRoot>,
    /// Ordered pages containing signed authority, policy, batch-companion and dormancy-named originals.
    pub authority_archive_pages: PageList,
    /// Ordered pages containing canonical predecessor `AnchorArchive` proofs.
    pub anchor_archive_pages: PageList,
    /// Authenticated size measurements for the exact checkpoint cut.
    pub index_size_summary: IndexSizeSummary,
}

impl Manifest {
    fn validate(&self, limits: ManifestLimits) -> Result<()> {
        limits.validate()?;
        if self.publication_seq == 0
            || self.base_anchor == [0; 32]
            || self.frontier.is_empty()
            || self.frontier.len() != self.author_roots.len()
        {
            return Err(invalid(
                "Invalid checkpoint manifest position, base or author coverage",
            ));
        }
        let mut previous = None;
        let mut has_publisher = false;
        for (reference, root) in self.frontier.iter().zip(&self.author_roots) {
            if reference.seq == 0
                || previous.is_some_and(|d| d >= reference.device)
                || root.author != reference.device
            {
                return Err(invalid(
                    "Checkpoint frontier and author roots must have identical unique sorted coverage",
                ));
            }
            has_publisher |= reference.device == self.publisher;
            previous = Some(reference.device);
        }
        if !has_publisher {
            return Err(invalid("Checkpoint cut omits its publisher"));
        }
        previous = None;
        for tip in &self.authority_tips {
            tip.to_proto()?;
            let frontier = self
                .frontier
                .binary_search_by_key(&tip.device, |p| p.device)
                .ok()
                .map(|index| self.frontier[index]);
            if previous.is_some_and(|d| d >= tip.device)
                || frontier.is_none_or(|p| {
                    p.seq < tip.segment_seq || (p.seq == tip.segment_seq && p.hash != tip.hash)
                })
            {
                return Err(invalid(
                    "Checkpoint authority tips are unordered or outside the cut",
                ));
            }
            previous = Some(tip.device);
        }
        self.catalog_root.canonical_bytes()?;
        let (_, root_length) = self
            .catalog_root
            .name()
            .expected_content()
            .ok_or_else(|| invalid("Checkpoint catalogue root has no sealed length"))?;
        if self.index_size_summary.catalogue_and_shard_length_bytes < root_length {
            return Err(invalid(
                "Checkpoint index size summary is smaller than its catalogue root",
            ));
        }
        for list in self.archive_lists() {
            list.to_proto()?;
        }
        Ok(())
    }

    pub(in crate::core) fn archive_lists(&self) -> [PageList; 2] {
        [self.authority_archive_pages, self.anchor_archive_pages]
    }

    fn to_proto(&self, limits: ManifestLimits) -> Result<pb::CheckpointManifest> {
        self.validate(limits)?;
        Ok(pb::CheckpointManifest {
            base_anchor: Some(values::digest_to_proto(&self.base_anchor)),
            cut: self
                .frontier
                .iter()
                .map(values::segment_ref_to_proto)
                .collect(),
            authority_tips: self
                .authority_tips
                .iter()
                .map(|tip| tip.to_proto())
                .collect::<Result<_>>()?,
            catalogue_root: Some(self.catalog_root.to_proto()?),
            author_roots: self
                .author_roots
                .iter()
                .map(|r| pb::CheckpointAuthorRoot {
                    root: Some(values::digest_to_proto(&r.root)),
                    contribution_count: r.contribution_count,
                })
                .collect(),
            authority_archive_pages: self.authority_archive_pages.to_proto()?,
            anchor_archive_pages: self.anchor_archive_pages.to_proto()?,
            index_size_summary: Some(pb::CheckpointIndexSizeSummary {
                catalogue_and_shard_length_bytes: self
                    .index_size_summary
                    .catalogue_and_shard_length_bytes,
                archive_length_bytes: self.index_size_summary.archive_length_bytes,
                original_record_body_length_bytes: self
                    .index_size_summary
                    .original_record_body_length_bytes,
                original_record_count: self.index_size_summary.original_record_count,
                unit_reference_count: self.index_size_summary.unit_reference_count,
            }),
        })
    }

    fn from_proto(
        p: &pb::CheckpointManifest,
        header: ManifestHeader,
        limits: ManifestLimits,
    ) -> Result<Self> {
        let frontier = p
            .cut
            .iter()
            .map(values::segment_ref_from_proto)
            .collect::<Result<Vec<_>>>()?;
        if p.author_roots.len() != frontier.len() {
            return Err(invalid("Checkpoint author roots do not cover the frontier"));
        }
        let author_roots = p
            .author_roots
            .iter()
            .zip(&frontier)
            .map(|(root, tip)| {
                Ok(AuthorRoot {
                    author: tip.device,
                    root: values::digest_from_proto(required(
                        root.root.as_ref(),
                        "checkpoint author root",
                    )?)?,
                    contribution_count: root.contribution_count,
                })
            })
            .collect::<Result<_>>()?;
        let size = required(
            p.index_size_summary.as_ref(),
            "checkpoint index size summary",
        )?;
        let result = Self {
            index_size_summary: IndexSizeSummary {
                catalogue_and_shard_length_bytes: size.catalogue_and_shard_length_bytes,
                archive_length_bytes: size.archive_length_bytes,
                original_record_body_length_bytes: size.original_record_body_length_bytes,
                original_record_count: size.original_record_count,
                unit_reference_count: size.unit_reference_count,
            },
            vault_id: header.vault_id,
            publisher: header.publisher,
            publication_seq: header.publication_seq,
            base_anchor: values::digest_from_proto(required(
                p.base_anchor.as_ref(),
                "checkpoint base anchor",
            )?)?,
            frontier,
            authority_tips: p
                .authority_tips
                .iter()
                .map(AuthorityRef::from_proto)
                .collect::<Result<_>>()?,
            catalog_root: CatalogueReference::from_proto(required(
                p.catalogue_root.as_ref(),
                "checkpoint catalogue root",
            )?)?,
            author_roots,
            authority_archive_pages: PageList::from_proto(p.authority_archive_pages.as_ref())?,
            anchor_archive_pages: PageList::from_proto(p.anchor_archive_pages.as_ref())?,
        };
        result.validate(limits)?;
        Ok(result)
    }

    /// Encode this manifest into its canonical protobuf plaintext bytes within `limits`.
    pub fn canonical_bytes(&self, limits: ManifestLimits) -> Result<Vec<u8>> {
        let value = self.to_proto(limits)?;
        if value.encoded_len() > limits.manifest_max_bytes - MANIFEST_HEADER_BYTES - TRAILER_BYTES {
            return Err(invalid(
                "Checkpoint manifest plaintext exceeds its byte limit",
            ));
        }
        Ok(value.encode_to_vec())
    }

    /// Decode and validate a manifest from canonical protobuf plaintext bytes and its authenticated `header`.
    pub fn from_canonical_bytes(
        bytes: &[u8],
        header: ManifestHeader,
        limits: ManifestLimits,
    ) -> Result<Self> {
        limits.validate()?;
        if bytes.len() > limits.manifest_max_bytes - MANIFEST_HEADER_BYTES - TRAILER_BYTES {
            return Err(invalid(
                "Checkpoint manifest plaintext exceeds its byte limit",
            ));
        }
        let value: pb::CheckpointManifest = crate::core::wire::decode_message(bytes)?;
        if value.encode_to_vec() != bytes {
            return Err(invalid("Noncanonical checkpoint manifest"));
        }
        Self::from_proto(&value, header, limits)
    }
}

/// Mathematically authenticated outer publisher claim, independent of membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestHeader {
    /// Wire format version from the `CFSCMAN\n` header.
    pub format: u32,
    /// Vault identity from the 80-byte signed prefix `[12, 28)`.
    pub vault_id: VaultId,
    /// Signing publisher device identity.
    pub publisher: DeviceId,
    /// Nonzero independent checkpoint publication sequence.
    pub publication_seq: u64,
    /// Key epoch used to encrypt the manifest payload.
    pub key_epoch: KeyEpoch,
}

/// Check framing and the complete outer Ed25519 signature before decryption.
pub fn verify_manifest_signature(bytes: &[u8], limits: ManifestLimits) -> Result<ManifestHeader> {
    limits.validate()?;
    if bytes.len() > limits.manifest_max_bytes {
        return Err(invalid("Checkpoint manifest exceeds configured size limit"));
    }
    let prefix = signed_header::parse_prefix_raw(bytes, MANIFEST_MAGIC)?;
    if prefix.signer_id_type > signed_header::SIGNER_ID_ED25519
        || prefix.signature_algorithm > signed_header::SIGNATURE_ALG_ED25519
    {
        return Err(Error::Unsupported(
            "Unsupported checkpoint manifest signer or signature algorithm".into(),
        ));
    }
    if bytes.len() < signed_header::PREFIX_BYTES + crate::core::crypto::SIGNATURE_BYTES {
        return Err(invalid("Truncated checkpoint manifest"));
    }
    let sig_start = bytes.len() - crate::core::crypto::SIGNATURE_BYTES;
    let signature: [u8; 64] = crate::core::helpers::try_bytes_into(&bytes[sig_start..])?;
    crate::core::crypto::verify_device_signature(&prefix.signer, &bytes[..sig_start], &signature)?;
    crate::core::wire::require_supported_format(prefix.format)?;
    let parsed = signed_header::parse_epoch_header(bytes, MANIFEST_MAGIC)?;
    Ok(ManifestHeader {
        format: parsed.prefix.format,
        vault_id: parsed.prefix.vault_id,
        publisher: parsed.prefix.signer,
        publication_seq: parsed.prefix.sequence,
        key_epoch: parsed.key_epoch,
    })
}

/// Encrypt and sign a checkpoint [`Manifest`] into a `CFSCMAN\n` container.
pub fn seal_manifest(
    manifest: &Manifest,
    epoch: KeyEpoch,
    index_key: &[u8; 32],
    key: &DeviceKey,
    limits: ManifestLimits,
    format: u32,
) -> Result<Vec<u8>> {
    let mut nonce = [0; 24];
    crate::core::crypto::fill_random(&mut nonce)?;
    seal_manifest_with_nonce(manifest, epoch, index_key, key, limits, nonce, format)
}

pub(in crate::core) fn seal_manifest_with_nonce(
    manifest: &Manifest,
    epoch: KeyEpoch,
    index_key: &[u8; 32],
    key: &DeviceKey,
    limits: ManifestLimits,
    nonce: [u8; 24],
    format: u32,
) -> Result<Vec<u8>> {
    crate::core::wire::require_supported_format(format)?;
    if manifest.publisher != key.device_id() {
        return Err(invalid(
            "Checkpoint manifest publisher does not match signing identity",
        ));
    }
    let plaintext = Zeroizing::new(manifest.canonical_bytes(limits)?);
    let mut bytes = signed_header::write(
        MANIFEST_MAGIC,
        format,
        manifest.vault_id,
        &manifest.publisher,
        manifest.publication_seq,
        &epoch,
        &nonce,
    );
    let ciphertext = XChaCha20Poly1305::new(index_key.into())
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: &plaintext,
                aad: &bytes[..signed_header::AAD_BYTES],
            },
        )
        .map_err(|_| Error::EncryptionError("Checkpoint manifest encryption failed".into()))?;
    bytes.extend_from_slice(&ciphertext);
    bytes.extend_from_slice(&key.sign(&bytes));
    Ok(bytes)
}

/// Fully checked publication envelope; source and membership admission remain pending.
#[derive(Clone, Debug)]
pub struct OpenedManifest {
    /// Canonical `c/` object name committing to the signed manifest bytes.
    pub name: ObjectName,
    /// Key epoch used to decrypt the manifest payload.
    pub key_epoch: KeyEpoch,
    /// Decoded and validated checkpoint manifest body.
    pub manifest: Manifest,
}

/// Verify the outer signature, decrypt, and validate a `CFSCMAN\n` checkpoint manifest container.
pub fn open_manifest(
    bytes: &[u8],
    index_key: &[u8; 32],
    limits: ManifestLimits,
) -> Result<OpenedManifest> {
    let header = verify_manifest_signature(bytes, limits)?;
    let nonce: [u8; 24] = crate::core::helpers::try_bytes_into(&bytes[signed_header::NONCE])?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new(index_key.into())
            .decrypt(
                crate::core::crypto::aead_nonce(&nonce)?,
                Payload {
                    msg: &bytes[signed_header::HEADER_BYTES..bytes.len() - 64],
                    aad: &bytes[..signed_header::AAD_BYTES],
                },
            )
            .map_err(|_| invalid("Checkpoint manifest authentication failed"))?,
    );
    let manifest = Manifest::from_canonical_bytes(&plaintext, header, limits)?;
    Ok(OpenedManifest {
        name: ObjectName::checkpoint(header.publisher, header.publication_seq, bytes)?,
        key_epoch: header.key_epoch,
        manifest,
    })
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use crate::core::crypto::{PublicKeyAlgorithm, SignatureAlgorithm};

    #[test]
    fn newer_manifest_format_is_unsupported_only_after_authentication() -> Result<()> {
        let mut bytes = [0; MANIFEST_HEADER_BYTES + TRAILER_BYTES];
        let key = DeviceKey::from_seed(&[1; 32])?;
        bytes[..8].copy_from_slice(MANIFEST_MAGIC);
        bytes[8..12].copy_from_slice(&(crate::core::wire::LOCAL_MAX_FORMAT + 1).to_be_bytes());
        bytes[12..28].copy_from_slice(&[0x11; 16]);
        bytes[28..32].copy_from_slice(&PublicKeyAlgorithm::Ed25519.id().to_be_bytes());
        bytes[32..64].copy_from_slice(&key.device_id().0);
        bytes[64..72].copy_from_slice(&1u64.to_be_bytes());
        bytes[72..76].copy_from_slice(&SignatureAlgorithm::Ed25519.id().to_be_bytes());
        bytes[76..80].copy_from_slice(&(signed_header::REST_BYTES as u32).to_be_bytes());
        let signed_len = bytes.len() - 64;
        let signature = key.sign(&bytes[..signed_len]);
        bytes[signed_len..].copy_from_slice(&signature);
        assert!(matches!(
            open_manifest(&bytes, &[0; 32], ManifestLimits::default()),
            Err(Error::UnsupportedFormat {
                format: 2,
                supported: 1
            })
        ));
        Ok(())
    }
}
