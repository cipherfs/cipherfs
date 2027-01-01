//! Shared record codecs. Identity and signature checks use only immutable original bytes.

use prost::Message;

use crate::core::index::{
    ContentBody, DeviceId, DirectoryBody, EntryKind, IndexRecord, MemberRecord, PositionList,
    RetentionPolicy, RetireReason, RetirementId, StoreId, SubtreeId, SyncPosition, VersionBody,
    VersionId, VersionRecord,
};
use crate::core::{Error, Result};

use super::{HashedBytes, SignedBytes, decode_message, generated as pb, index::*, required};

pub(in crate::core) struct VersionProjection {
    pub(in crate::core) identity: crate::core::index::ObjectIdentity,
    pub(in crate::core) parents: Vec<VersionId>,
    pub(in crate::core) path: String,
    pub(in crate::core) body: VersionBody,
}

pub(in crate::core) fn version_preimage(
    parents: &[VersionId],
    path: &str,
    body: &VersionBody,
    identity: &crate::core::index::ObjectIdentity,
) -> Result<HashedBytes> {
    if identity.entry_kind != body.entry_kind() {
        return Err(Error::Corrupted(
            "Version body kind differs from its object identity entry kind".into(),
        ));
    }
    let object_key = identity.wire_key()?.to_vec();
    let version = match body {
        VersionBody::Content(value) => pb::version_body::Version::Content(content_to_proto(value)?),
        VersionBody::Directory(value) => {
            crate::core::attributes::validate_attributes(&value.attributes)?;
            pb::version_body::Version::Directory(pb::DirectoryBody {
                attributes: attributes_to_proto(&value.attributes),
            })
        }
        VersionBody::FileTombstone => pb::version_body::Version::FileTombstone(pb::Empty {}),
        VersionBody::DirectoryTombstone => {
            pb::version_body::Version::DirectoryTombstone(pb::Empty {})
        }
    };
    let preimage = pb::VersionBody {
        namespace_kind: match identity.namespace_kind {
            crate::core::index::NamespaceKind::Path => 1,
            crate::core::index::NamespaceKind::Object => 2,
        },
        object_key,
        parents: parents.iter().map(|id| digest_to_proto(&id.0)).collect(),
        path: path.into(),
        version: Some(version),
    }
    .encode_to_vec();
    #[cfg(test)]
    let preimage = match TEST_VERSION_CONTRIBUTION_BYTES.get() {
        Some((target, commit_time_ms)) => {
            pad_version_preimage_for_test(preimage, target, commit_time_ms)?
        }
        None => preimage,
    };
    Ok(HashedBytes::new(preimage))
}

#[cfg(test)]
thread_local! {
    /// Test-only: give each authored version preimage an open field so that
    /// its record contribution, committed at the given time, has exactly the
    /// given encoded length.
    pub(in crate::core) static TEST_VERSION_CONTRIBUTION_BYTES:
        std::cell::Cell<Option<(usize, u64)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn pad_version_preimage_for_test(
    preimage: Vec<u8>,
    target: usize,
    commit_time_ms: u64,
) -> Result<Vec<u8>> {
    use prost::encoding::{WireType, encode_key, encode_varint};
    let padded = |padding: usize| {
        let mut body = preimage.clone();
        encode_key(100, WireType::LengthDelimited, &mut body);
        encode_varint(padding as u64, &mut body);
        body.resize(body.len() + padding, 0);
        body
    };
    let length = |body: &[u8]| {
        let record = pb::IndexRecordBody {
            kind: Some(pb::index_record_body::Kind::Version(body.to_vec())),
        }
        .encode_to_vec();
        crate::core::index::checkpoint::Contribution::encoded_len_for_lengths(
            44,
            pb::IndexRecord {
                body: record,
                committed_epoch_ms: commit_time_ms,
            }
            .encoded_len(),
        )
    };
    let mut padding = target.saturating_sub(length(&preimage));
    for _ in 0..8 {
        let body = padded(padding);
        let reached = length(&body);
        if reached == target {
            return Ok(body);
        }
        padding = (padding + target)
            .checked_sub(reached)
            .ok_or_else(|| Error::Corrupted("Version padding underflow".into()))?;
    }
    Err(Error::Corrupted(
        "Version padding did not reach its target".into(),
    ))
}

pub(in crate::core) fn version_projection(
    body: &HashedBytes,
    pages: &dyn crate::core::index::manifest::PageSource,
) -> Result<VersionProjection> {
    let value = decode_version_preimage(body.body())?;
    let namespace_kind = match value.namespace_kind {
        1 => crate::core::index::NamespaceKind::Path,
        2 => crate::core::index::NamespaceKind::Object,
        _ => return Err(Error::Corrupted("Unknown version namespace kind".into())),
    };
    let (entry_kind, body) = match required(value.version, "version kind")? {
        pb::version_body::Version::Content(value) => {
            let content =
                crate::core::index::manifest::content_ref_from_proto(value.content.as_ref())?;
            (
                EntryKind::File,
                VersionBody::Content(content_from_proto(&value, &content, pages)?),
            )
        }
        pb::version_body::Version::Directory(value) => (
            EntryKind::Directory,
            VersionBody::Directory(DirectoryBody {
                attributes: attributes_from_proto(&value.attributes)?,
            }),
        ),
        pb::version_body::Version::FileTombstone(_) => {
            (EntryKind::File, VersionBody::FileTombstone)
        }
        pb::version_body::Version::DirectoryTombstone(_) => {
            (EntryKind::Directory, VersionBody::DirectoryTombstone)
        }
    };
    let identity = crate::core::index::ObjectIdentity::from_wire_key(
        namespace_kind,
        entry_kind,
        value.object_key,
    )?;
    Ok(VersionProjection {
        identity,
        parents: value
            .parents
            .iter()
            .map(|id| Ok(VersionId(digest_from_proto(id)?)))
            .collect::<Result<_>>()?,
        path: value.path,
        body,
    })
}

/// Check the unified Format-1 wire profile and read the version without loading content pages.
pub(in crate::core) fn decode_version_preimage(bytes: &[u8]) -> Result<pb::VersionBody> {
    validate_version_record_framing(bytes)?;
    decode_message(bytes)
}

fn validate_version_record_framing(bytes: &[u8]) -> Result<()> {
    super::validate_message_profile("VersionBody", bytes)
}

fn content_to_proto(value: &ContentBody) -> Result<pb::ContentBody> {
    value.validate()?;
    if value.is_symlink
        && (value.content_type != crate::core::attributes::OCTET_STREAM
            || value.units.len() != 1
            || value.size == 0
            || value.size > crate::core::index::MAX_PATH_BYTES as u64)
    {
        return Err(Error::Corrupted(
            "Invalid symlink ContentBody constraints".into(),
        ));
    }
    let manifest = crate::core::index::manifest::Manifest::build(&value.units)?;
    Ok(pb::ContentBody {
        mtime_epoch_ns: value.mtime_ns,
        executable: value.executable,
        subtree_id: (value.subtree != SubtreeId::ROOT).then(|| value.subtree.0.to_vec()),
        content_type: (value.content_type != crate::core::attributes::OCTET_STREAM)
            .then(|| value.content_type.clone()),
        attributes: attributes_to_proto(&value.attributes),
        is_symlink: value.is_symlink,
        content: Some(crate::core::index::manifest::content_ref_to_proto(
            &manifest.content,
        )),
    })
}

fn attributes_to_proto(attributes: &[crate::core::attributes::Attribute]) -> Vec<pb::Attribute> {
    attributes
        .iter()
        .map(|attribute| pb::Attribute {
            key: attribute.key.clone(),
            value: attribute.value.clone(),
        })
        .collect()
}

/// Decode and validate an attribute list; any violation rejects the record.
fn attributes_from_proto(
    attributes: &[pb::Attribute],
) -> Result<Vec<crate::core::attributes::Attribute>> {
    let attributes: Vec<_> = attributes
        .iter()
        .map(|attribute| {
            crate::core::attributes::Attribute::new(attribute.key.clone(), attribute.value.clone())
        })
        .collect();
    crate::core::attributes::validate_attributes(&attributes)?;
    Ok(attributes)
}

pub(in crate::core) fn encode_content_body(value: &ContentBody) -> Result<Vec<u8>> {
    Ok(content_to_proto(value)?.encode_to_vec())
}

/// Decode a content body, resolving a manifest through `pages`.
pub(in crate::core) fn decode_content_body(
    bytes: &[u8],
    pages: &dyn crate::core::index::manifest::PageSource,
) -> Result<ContentBody> {
    let value = decode_message::<pb::ContentBody>(bytes)?;
    let content = crate::core::index::manifest::content_ref_from_proto(value.content.as_ref())?;
    content_from_proto(&value, &content, pages)
}

/// Decode the metadata of a content body that carries no content reference:
/// size zero and no units.
pub(in crate::core) fn decode_content_metadata(bytes: &[u8]) -> Result<ContentBody> {
    let value = decode_message::<pb::ContentBody>(bytes)?;
    if value.content.is_some() {
        return Err(Error::Corrupted(
            "Content metadata carries a content reference".into(),
        ));
    }
    content_from_proto(
        &value,
        &crate::core::index::manifest::ContentRef::Empty,
        &crate::core::index::manifest::NoPages,
    )
}

fn content_from_proto(
    value: &pb::ContentBody,
    content: &crate::core::index::manifest::ContentRef,
    pages: &dyn crate::core::index::manifest::PageSource,
) -> Result<ContentBody> {
    if value.is_symlink {
        if value.content_type.is_some() {
            return Err(Error::Corrupted(
                "Symlink ContentBody must not set content_type".into(),
            ));
        }
        if value.content.is_some() {
            match content {
                crate::core::index::manifest::ContentRef::Unit(unit)
                    if unit.plain_len >= 1
                        && unit.plain_len as usize <= crate::core::index::MAX_PATH_BYTES => {}
                _ => {
                    return Err(Error::Corrupted(
                        "Symlink ContentBody must hold a single inline unit of 1..=12,288 bytes"
                            .into(),
                    ));
                }
            }
        }
    }
    let mut units = Vec::new();
    let size = match crate::core::index::manifest::walk(content, pages, |unit| {
        units.push(unit);
        Ok(())
    }) {
        Ok(size) => size,
        Err(Error::NotFound(_)) if pages.allow_unresolved() => {
            units.clear();
            0
        }
        Err(error) => return Err(error),
    };
    let subtree = super::index::subtree_from_proto(value.subtree_id.as_deref())?;
    let body = ContentBody {
        size,
        mtime_ns: value.mtime_epoch_ns,
        executable: value.executable,
        is_symlink: value.is_symlink,
        subtree,
        units,
        content_type: value
            .content_type
            .as_deref()
            .unwrap_or(crate::core::attributes::OCTET_STREAM)
            .into(),
        attributes: attributes_from_proto(&value.attributes)?,
    };
    body.validate()?;
    Ok(body)
}

pub(in crate::core) fn member_to_proto(value: &MemberRecord) -> Result<pb::MemberRecord> {
    value.validate_declarations()?;
    if value.max_format == 0 {
        return Err(Error::Corrupted(
            "Member format capability must be at least 1".into(),
        ));
    }
    if let Some(schemes) = &value.readable_content_schemes {
        validate_content_scheme_set(schemes)?;
    }
    Ok(pb::MemberRecord {
        device_id: device_to_bytes(value.device),
        added_by_device_id: device_to_bytes(value.added_by),
        key_exchange_public_key: Some(recipient_key_to_proto(&value.kx_pk)),
        access_role: access_role_to_proto(value.access_role),
        storage_role: role_to_proto(value.role),
        name: value.name.clone(),
        owner_label: value.owner_label.clone(),
        max_format: value.max_format,
        readable_content_schemes: value.readable_content_schemes.as_ref().map(|schemes| {
            pb::ContentSchemeSet {
                schemes: schemes.clone(),
            }
        }),
        enrollment_key_epoch: Some(epoch_to_proto(value.enrollment_epoch)),
        sealed_epoch_key_bundle: if value.sealed_epoch_key_bundle.is_empty() {
            None
        } else {
            Some(sealed_box_to_proto(&value.sealed_epoch_key_bundle)?)
        },
        recovery_proof: if value.recovery_proof.is_empty() {
            None
        } else {
            Some(
                SignedBytes::decode_protobuf_with_domain(
                    crate::core::format::labels::RECOVERY_ENROLLMENT,
                    &value.recovery_proof,
                )?
                .to_protobuf(),
            )
        },
    })
}

pub(in crate::core) fn member_from_proto(value: &pb::MemberRecord) -> Result<MemberRecord> {
    crate::core::index::validate_owner_label(&value.owner_label)?;
    if value.name.len() > crate::core::index::READER_MAX_MEMBER_LABEL_BYTES {
        return Err(Error::Corrupted(
            "Member name exceeds reader byte limit".into(),
        ));
    }
    if value.max_format == 0 {
        return Err(Error::Corrupted(
            "Member format capability must be at least 1".into(),
        ));
    }
    let readable_content_schemes = match &value.readable_content_schemes {
        Some(set) => {
            validate_content_scheme_set(&set.schemes)?;
            Some(set.schemes.clone())
        }
        None => None,
    };
    let recovery_proof = value
        .recovery_proof
        .clone()
        .map(|signed| {
            SignedBytes::from_protobuf_with_domain(
                crate::core::format::labels::RECOVERY_ENROLLMENT,
                signed,
            )
        })
        .transpose()?;
    if let Some(proof) = &recovery_proof {
        let enrollment: pb::RecoveryEnrollmentBody =
            crate::core::wire::decode_message(proof.body())?;
        device_from_bytes(&enrollment.device_id)?;
        recipient_key_from_proto(required(
            enrollment.key_exchange_public_key.as_ref(),
            "recovery enrollment recipient",
        )?)?;
        epoch_from_proto(required(
            enrollment.enrollment_key_epoch.as_ref(),
            "recovery enrollment epoch",
        )?)?;
        crate::core::index::validate_owner_label(&enrollment.owner_label)?;
        access_role_from_proto(enrollment.access_role)?;
        if let Some(set) = &enrollment.readable_content_schemes {
            validate_content_scheme_set(&set.schemes)?;
        }
        if enrollment.max_format == 0 {
            return Err(Error::Corrupted(
                "Recovery enrollment capability must be at least 1".into(),
            ));
        }
    }
    let sealed_epoch_key_bundle = value
        .sealed_epoch_key_bundle
        .as_ref()
        .map(sealed_box_from_proto)
        .transpose()?
        .unwrap_or_default();
    if !sealed_epoch_key_bundle.is_empty()
        && crate::core::wire::keys::admission_bundle_key_count(&sealed_epoch_key_bundle).is_none()
    {
        return Err(Error::Corrupted(
            "Invalid admission bundle ciphertext length".into(),
        ));
    }
    Ok(MemberRecord {
        owner_label: value.owner_label.clone(),
        access_role: access_role_from_proto(value.access_role)?,
        device: device_from_bytes(&value.device_id)?,
        name: value.name.clone(),
        kx_pk: recipient_key_from_proto(required(
            value.key_exchange_public_key.as_ref(),
            "member key agreement",
        )?)?,
        role: role_from_proto(value.storage_role)?,
        added_by: device_from_bytes(&value.added_by_device_id)?,
        sealed_epoch_key_bundle,
        recovery_proof: recovery_proof
            .map(|proof| proof.encode_protobuf())
            .unwrap_or_default(),
        enrollment_epoch: epoch_from_proto(required(
            value.enrollment_key_epoch.as_ref(),
            "enrollment epoch",
        )?)?,
        max_format: value.max_format,
        readable_content_schemes,
    })
}

fn ensure_unique<T: Ord>(values: impl Iterator<Item = T>) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(Error::Corrupted("Duplicate protobuf map key".into()));
        }
    }
    Ok(())
}

fn ensure_ordered<T: Ord>(values: impl Iterator<Item = T>) -> Result<()> {
    let mut previous = None;
    for value in values {
        if previous.as_ref().is_some_and(|previous| previous >= &value) {
            return Err(Error::Corrupted(
                "Protobuf map keys are not strictly ordered".into(),
            ));
        }
        previous = Some(value);
    }
    Ok(())
}

fn position_list_to_proto(value: &PositionList) -> Result<pb::PositionList> {
    let mut entries = value.entries.clone();
    entries.sort_by_key(|(device, _)| *device);
    ensure_unique(entries.iter().map(|(device, _)| *device))?;
    Ok(pb::PositionList {
        rest_at_base: value.rest_at_base,
        entries: entries
            .into_iter()
            .map(|(device, seq)| pb::DeviceSequence {
                device_id: device_to_bytes(device),
                sequence: seq,
            })
            .collect(),
    })
}

fn position_list_from_proto(value: &pb::PositionList) -> Result<PositionList> {
    let entries = value
        .entries
        .iter()
        .map(|entry| Ok((device_from_bytes(&entry.device_id)?, entry.sequence)))
        .collect::<Result<Vec<_>>>()?;
    ensure_ordered(entries.iter().map(|(device, _)| *device))?;
    Ok(PositionList {
        rest_at_base: value.rest_at_base,
        entries,
    })
}

pub(in crate::core) fn position_to_proto(value: &SyncPosition) -> Result<pb::SyncPosition> {
    let mut stores = value.stores.iter().collect::<Vec<_>>();
    stores.sort_by_key(|(id, _)| *id);
    ensure_unique(stores.iter().map(|(id, _)| *id))?;
    Ok(pb::SyncPosition {
        content: Some(position_list_to_proto(&value.content)?),
        stores: stores
            .into_iter()
            .map(|(id, positions)| {
                Ok(pb::StorePosition {
                    store_id: id.0.to_vec(),
                    positions: Some(position_list_to_proto(positions)?),
                })
            })
            .collect::<Result<_>>()?,
    })
}

pub(in crate::core) fn position_from_proto(value: &pb::SyncPosition) -> Result<SyncPosition> {
    let content = value
        .content
        .as_ref()
        .map(position_list_from_proto)
        .transpose()?
        .unwrap_or_default();
    let stores = value
        .stores
        .iter()
        .map(|entry| {
            Ok((
                StoreId(crate::core::helpers::try_bytes_into(&entry.store_id)?),
                entry
                    .positions
                    .as_ref()
                    .map(position_list_from_proto)
                    .transpose()?
                    .unwrap_or_default(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure_ordered(stores.iter().map(|(id, _)| *id))?;
    Ok(SyncPosition { content, stores })
}

pub(in crate::core) fn policy_to_proto(value: &RetentionPolicy) -> pb::RetentionPolicy {
    pb::RetentionPolicy {
        version_max_age_ms: value.version_max_age_ms,
        trash_max_age_ms: value.trash_max_age_ms,
        min_versions_per_file: value.min_versions_per_file,
        grace_ms: value.grace_ms,
        local_drop_margin_ms: value.local_drop_margin_ms,
        store_gc_delay_ms: value.store_gc_delay_ms,
    }
}

pub(in crate::core) fn policy_from_proto(value: pb::RetentionPolicy) -> RetentionPolicy {
    RetentionPolicy {
        version_max_age_ms: value.version_max_age_ms,
        trash_max_age_ms: value.trash_max_age_ms,
        min_versions_per_file: value.min_versions_per_file,
        grace_ms: value.grace_ms,
        local_drop_margin_ms: value.local_drop_margin_ms,
        store_gc_delay_ms: value.store_gc_delay_ms,
    }
}

pub(in crate::core) fn reason_to_proto(value: RetireReason) -> u32 {
    match value {
        RetireReason::Explicit => pb::RetirementReason::Explicit as u32,
        RetireReason::Policy => pb::RetirementReason::Policy as u32,
        RetireReason::Unknown(code) => code,
    }
}

pub(in crate::core) fn reason_from_proto(value: u32) -> Result<RetireReason> {
    if value == 0 || value > i32::MAX as u32 {
        return Err(Error::Corrupted("Invalid retirement reason".into()));
    }
    match pb::RetirementReason::try_from(value as i32) {
        Ok(pb::RetirementReason::Explicit) => Ok(RetireReason::Explicit),
        Ok(pb::RetirementReason::Policy) => Ok(RetireReason::Policy),
        _ => Ok(RetireReason::Unknown(value)),
    }
}

pub(in crate::core) fn retirement_preimage(
    device: DeviceId,
    time_ms: u64,
    targets: &[VersionId],
    reason: RetireReason,
) -> HashedBytes {
    HashedBytes::new(
        pb::RetirementBody {
            device_id: device_to_bytes(device),
            pending_since_epoch_ms: time_ms,
            targets: targets.iter().map(|id| digest_to_proto(&id.0)).collect(),
            reason: reason_to_proto(reason),
        }
        .encode_to_vec(),
    )
}

fn retirement_from_proto(body: Vec<u8>, author: DeviceId) -> Result<IndexRecord> {
    let data = HashedBytes::new(body);
    let id = crate::core::helpers::try_bytes_into(
        data.derive_blake3(crate::core::format::labels::RETIREMENT_ID)?
            .as_bytes(),
    )?;
    super::validate_message_profile("RetirementBody", data.body())?;
    let fields: pb::RetirementBody = decode_message(data.body())?;
    if device_from_bytes(&fields.device_id)? != author {
        return Err(Error::Corrupted(
            "Retirement preimage author mismatch".into(),
        ));
    }
    Ok(IndexRecord::Retire {
        id: RetirementId(id),
        targets: fields
            .targets
            .iter()
            .map(|id| Ok(VersionId(digest_from_proto(id)?)))
            .collect::<Result<_>>()?,
        reason: reason_from_proto(fields.reason)?,
        pending_since_ms: fields.pending_since_epoch_ms,
        data,
    })
}

fn check_recovery_authority(record: &IndexRecord) -> Result<()> {
    match record {
        IndexRecord::EpochKeys {
            recovery_pk,
            recovery_verify_pk,
            recovery_rotation,
            ..
        } => {
            if recovery_pk.is_some() != recovery_verify_pk.is_some() {
                return Err(Error::Corrupted("Incomplete recovery authority".into()));
            }
            if let Some(sig) = recovery_rotation {
                if sig.len() != 64 || recovery_pk.is_none() {
                    return Err(Error::Corrupted(
                        "Invalid recovery rotation signature".into(),
                    ));
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn wraps_to_proto(wraps: &[(DeviceId, Vec<u8>)]) -> Result<Vec<pb::DeviceKeyWrap>> {
    let mut entries = wraps.iter().collect::<Vec<_>>();
    entries.sort_by_key(|(device, _)| *device);
    ensure_unique(entries.iter().map(|(device, _)| *device))?;
    entries
        .into_iter()
        .map(|(device, key)| {
            Ok(pb::DeviceKeyWrap {
                device_id: device_to_bytes(*device),
                sealed_key: Some(sealed_box_to_proto(key)?),
            })
        })
        .collect()
}

fn wraps_from_proto(wraps: &[pb::DeviceKeyWrap]) -> Result<Vec<(DeviceId, Vec<u8>)>> {
    let decoded = wraps
        .iter()
        .map(|entry| {
            Ok((
                device_from_bytes(&entry.device_id)?,
                sealed_box_from_proto(required(entry.sealed_key.as_ref(), "epoch sealed wrap")?)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure_ordered(decoded.iter().map(|(device, _)| *device))?;
    Ok(decoded)
}

pub(in crate::core) fn encode_record(
    record: &IndexRecord,
    author: DeviceId,
) -> Result<HashedBytes> {
    use pb::index_record_body::Kind;
    check_recovery_authority(record)?;
    let kind = match record {
        IndexRecord::MemberActive => Kind::MemberActive(pb::MemberActive {}),
        IndexRecord::MemberDormant(value) => {
            value.validate_shape()?;
            Kind::MemberDormant(pb::MemberDormant {
                last_position: Some(segment_ref_to_proto(&value.last_position)),
                last_position_epoch_ms: value.last_position_epoch_ms,
                observed_epoch_ms: value.observed_epoch_ms,
                offline_member_max_ms: value.offline_member_max_ms,
            })
        }
        IndexRecord::ReclamationPlan(value) => Kind::ReclamationPlan(value.to_proto()?),
        IndexRecord::ReclamationCompleted(value) => {
            value.validate()?;
            Kind::ReclamationCompleted(pb::ReclamationCompleted {
                plan: Some(digest_to_proto(&value.plan)),
            })
        }
        IndexRecord::Genesis => Kind::Genesis(pb::Genesis {}),
        IndexRecord::Version(value) => Kind::Version(value.to_protobuf()?),
        IndexRecord::Manifest(page) => {
            page.canonical_bytes()?;
            match page {
                crate::core::index::manifest::ManifestPage::Leaf(units) => {
                    Kind::ManifestLeaf(pb::ManifestLeaf {
                        units: units.iter().map(unit_to_proto).collect(),
                    })
                }
                crate::core::index::manifest::ManifestPage::Root(leaves) => {
                    Kind::ManifestRoot(pb::ManifestRoot {
                        leaves: leaves.iter().map(digest_to_proto).collect(),
                    })
                }
            }
        }
        IndexRecord::Member(value) => Kind::Member(member_to_proto(value)?),
        IndexRecord::RecoveryRatification { introduction } => {
            Kind::RecoveryRatification(pb::RecoveryRatification {
                introduction: Some(segment_ref_to_proto(introduction)),
            })
        }
        IndexRecord::RecoveryClaim => Kind::RecoveryClaim(pb::RecoveryClaim {}),
        IndexRecord::RecoveryObjection { claim } => {
            Kind::RecoveryObjection(pb::RecoveryObjection {
                claim: Some(segment_ref_to_proto(claim)),
            })
        }
        IndexRecord::RecoveryClaimActivation { claim } => {
            Kind::RecoveryClaimActivation(pb::RecoveryClaimActivation {
                claim: Some(segment_ref_to_proto(claim)),
            })
        }
        IndexRecord::MemberUpdate {
            name,
            role,
            max_format,
            readable_content_schemes,
        } => {
            if *max_format == Some(0) {
                return Err(Error::Corrupted(
                    "Member format capability must be at least 1".into(),
                ));
            }
            if let Some(schemes) = readable_content_schemes {
                validate_content_scheme_set(schemes)?;
            }
            Kind::MemberUpdate(pb::MemberUpdate {
                name: name.clone(),
                storage_role: role.map(role_to_proto),
                max_format: *max_format,
                readable_content_schemes: readable_content_schemes.as_ref().map(|schemes| {
                    pb::ContentSchemeSet {
                        schemes: schemes.clone(),
                    }
                }),
            })
        }
        IndexRecord::SyncPosition(value) => Kind::SyncPosition(position_to_proto(value)?),
        IndexRecord::Revoke { device } => Kind::Revocation(pb::Revocation {
            device_id: device_to_bytes(*device),
        }),
        IndexRecord::EpochKeys {
            epoch,
            parents,
            historical_key_epochs,
            prev_key_under_new,
            wraps,
            recovery_pk,
            recovery_verify_pk,
            recovery_wrap,
            recovery_rotation,
        } => Kind::EpochKeys(pb::EpochKeys {
            key_epoch: Some(epoch_to_proto(*epoch)),
            parents: parents.iter().map(|epoch| epoch_to_proto(*epoch)).collect(),
            historical_key_epochs: historical_key_epochs
                .iter()
                .map(|epoch| epoch_to_proto(*epoch))
                .collect(),
            previous_key_under_new: if prev_key_under_new.is_empty() {
                None
            } else {
                Some(fixed_aead_to_proto(prev_key_under_new)?)
            },
            wraps: wraps_to_proto(wraps)?,
            recovery_public_key: recovery_pk.as_ref().map(recipient_key_to_proto),
            recovery_verification_public_key: optional_ed25519_to_proto(recovery_verify_pk),
            recovery_wrap: if recovery_wrap.is_empty() {
                None
            } else {
                Some(sealed_box_to_proto(recovery_wrap)?)
            },
            recovery_rotation: recovery_rotation.as_ref().map(|sig| pb::Signature {
                algorithm: 1,
                value: sig.clone(),
            }),
        }),
        IndexRecord::EpochWrap { epoch, wraps } => Kind::EpochWrap(pb::EpochWrap {
            key_epoch: Some(epoch_to_proto(*epoch)),
            wraps: wraps_to_proto(wraps)?,
        }),
        IndexRecord::VaultPolicy(value) => {
            value.validate()?;
            Kind::VaultPolicy(pb::VaultPolicy {
                key_epoch_rotation_ms: value.key_epoch_rotation_ms,
                recovery_notice_ms: value.recovery_notice_ms,
                offline_member_max_ms: (value.offline_member_max_ms
                    != crate::core::VaultPolicy::default().offline_member_max_ms)
                    .then_some(value.offline_member_max_ms),
                local_only_patterns: value.local_only_patterns.clone(),
                local_only_rule_files: value.local_only_rule_files.clone(),
            })
        }
        IndexRecord::CheckpointAttestation(value) => {
            Kind::CheckpointAttestation(value.to_proto(author)?)
        }
        IndexRecord::AnchorCandidate(value) => {
            Kind::AnchorCandidate(decode_message(&value.canonical_bytes()?)?)
        }
        IndexRecord::AnchorVoteV1(value) => Kind::AnchorVote(decode_message(
            &value.format_vote(author)?.canonical_bytes()?,
        )?),
        IndexRecord::RetentionPolicy(value) => Kind::RetentionPolicy(policy_to_proto(value)),
        IndexRecord::Retire { data, .. } => {
            if retirement_from_proto(data.body().to_vec(), author)? != *record {
                return Err(Error::Corrupted(
                    "Retirement projection differs from original body".into(),
                ));
            }
            Kind::Retirement(data.body().to_vec())
        }
        IndexRecord::CancelRetire { id } => {
            Kind::RetirementCancellation(pb::RetirementCancellation {
                id: Some(digest_to_proto(&id.0)),
            })
        }
        IndexRecord::PackLocator(value) => {
            if value.pack.pack_id().is_none_or(|id| id.owner() != author) {
                return Err(Error::Corrupted(
                    "Pack locator owner differs from segment author".into(),
                ));
            }
            Kind::PackLocator(locator_to_proto(value)?)
        }
    };
    Ok(HashedBytes::new(
        pb::IndexRecordBody { kind: Some(kind) }.encode_to_vec(),
    ))
}

/// A declared set of readable content schemes: strictly increasing numbers
/// from 1 to 2^31 − 1 that include the two schemes every format-1 reader opens.
pub(in crate::core) fn validate_content_scheme_set(schemes: &[u32]) -> Result<()> {
    let ordered = schemes.windows(2).all(|pair| pair[0] < pair[1]);
    let bounded = schemes
        .iter()
        .all(|scheme| (1..=i32::MAX as u32).contains(scheme));
    if !ordered || !bounded || !schemes.contains(&1) || !schemes.contains(&2) {
        return Err(Error::Corrupted(
            "Readable content schemes must ascend strictly and include 1 and 2".into(),
        ));
    }
    Ok(())
}

/// Decode a record that is not a multi-unit version, or whose pages are not needed.
pub(in crate::core) fn decode_record(body: &HashedBytes, author: DeviceId) -> Result<IndexRecord> {
    decode_record_with_file(
        body,
        author,
        super::VersionFile::Missing,
        &crate::core::index::manifest::NoPages,
    )
}

/// The manifest page a record body carries, if it is a page record.
pub(in crate::core) fn decode_page_record(
    body: &HashedBytes,
) -> Result<Option<crate::core::index::manifest::ManifestPage>> {
    let mut tag = None;
    super::borrowed::visit_fields(body.body(), |field, _, _| {
        tag.get_or_insert(field);
        Ok(())
    })?;
    match tag {
        Some(3 | 4) => match decode_record(body, DeviceId([0; 32]))? {
            IndexRecord::Manifest(page) => Ok(Some(page)),
            _ => Err(Error::Corrupted("Invalid manifest page record".into())),
        },
        _ => Ok(None),
    }
}

/// The pages carried by a set of record bodies, keyed by digest.
pub(in crate::core) fn record_pages(
    bodies: &[HashedBytes],
) -> Result<crate::core::index::manifest::PageMap> {
    let mut pages = crate::core::index::manifest::PageMap::default();
    for body in bodies {
        if let Some(page) = decode_page_record(body)? {
            pages.0.insert(page.digest()?, page);
        }
    }
    Ok(pages)
}

/// The bytes of the single field `tag` of a record body.
fn record_field(bytes: &[u8], tag: u32) -> Result<Vec<u8>> {
    let mut found = None;
    super::borrowed::visit_fields(bytes, |field, _, value| {
        if field == tag {
            if found.is_some() {
                return Err(Error::Corrupted("Repeated record variant".into()));
            }
            found = Some(value.to_vec());
        }
        Ok(())
    })?;
    found.ok_or_else(|| Error::Corrupted("Missing record variant".into()))
}

/// Decode a record, resolving a version's manifest through `pages`.
pub(in crate::core) fn decode_record_with_file(
    body: &HashedBytes,
    author: DeviceId,
    file: super::VersionFile<'_>,
    pages: &dyn crate::core::index::manifest::PageSource,
) -> Result<IndexRecord> {
    validate_variant_framing(body.body())?;
    let value: pb::IndexRecordBody = decode_message(body.body())?;
    use pb::index_record_body::Kind;
    let record: Result<IndexRecord> = match required(value.kind, "record kind")? {
        Kind::MemberDormant(value) => {
            let last_position = segment_ref_from_proto(required(
                value.last_position.as_ref(),
                "dormant position",
            )?)?;
            let record = crate::core::index::finality::MemberDormant {
                device: last_position.device,
                last_position,
                last_position_epoch_ms: value.last_position_epoch_ms,
                observed_epoch_ms: value.observed_epoch_ms,
                offline_member_max_ms: value.offline_member_max_ms,
            };
            record.validate_shape()?;
            Ok(IndexRecord::MemberDormant(record))
        }
        Kind::MemberActive(_) => Ok(IndexRecord::MemberActive),
        Kind::ReclamationPlan(value) => {
            let record = crate::core::index::finality::ReclamationPlan::from_proto(&value)?;
            if record.canonical_bytes()? != record_payload(body.body())? {
                return Err(Error::Corrupted(
                    "Reclamation plan record is not canonical".into(),
                ));
            }
            Ok(IndexRecord::ReclamationPlan(record))
        }
        Kind::ReclamationCompleted(value) => {
            let record = crate::core::index::finality::ReclamationCompleted {
                plan: digest_from_proto(required(value.plan.as_ref(), "completed plan")?)?,
            };
            record.validate()?;
            Ok(IndexRecord::ReclamationCompleted(record))
        }
        Kind::Genesis(_) => Ok(IndexRecord::Genesis),
        Kind::Version(value) => Ok(IndexRecord::Version(
            VersionRecord::from_protobuf_with_file(value, file, pages)?,
        )),
        Kind::ManifestLeaf(_) => Ok(IndexRecord::Manifest(
            crate::core::index::manifest::ManifestPage::decode_leaf(&record_field(
                body.body(),
                3,
            )?)?,
        )),
        Kind::ManifestRoot(_) => Ok(IndexRecord::Manifest(
            crate::core::index::manifest::ManifestPage::decode_root(&record_field(
                body.body(),
                4,
            )?)?,
        )),
        Kind::Member(value) => Ok(IndexRecord::Member(member_from_proto(&value)?)),
        Kind::RecoveryRatification(value) => Ok(IndexRecord::RecoveryRatification {
            introduction: segment_ref_from_proto(required(
                value.introduction.as_ref(),
                "ratification introduction",
            )?)?,
        }),
        Kind::RecoveryClaim(_) => Ok(IndexRecord::RecoveryClaim),
        Kind::RecoveryObjection(value) => Ok(IndexRecord::RecoveryObjection {
            claim: segment_ref_from_proto(required(value.claim.as_ref(), "objection claim")?)?,
        }),
        Kind::RecoveryClaimActivation(value) => Ok(IndexRecord::RecoveryClaimActivation {
            claim: segment_ref_from_proto(required(value.claim.as_ref(), "activation claim")?)?,
        }),
        Kind::MemberUpdate(value) => {
            if value.max_format == Some(0) {
                return Err(Error::Corrupted(
                    "Member format capability must be at least 1".into(),
                ));
            }
            let readable_content_schemes = match value.readable_content_schemes {
                Some(set) => {
                    validate_content_scheme_set(&set.schemes)?;
                    Some(set.schemes)
                }
                None => None,
            };
            Ok(IndexRecord::MemberUpdate {
                name: value.name,
                role: value.storage_role.map(role_from_proto).transpose()?,
                max_format: value.max_format,
                readable_content_schemes,
            })
        }
        Kind::SyncPosition(value) => Ok(IndexRecord::SyncPosition(position_from_proto(&value)?)),
        Kind::Revocation(value) => Ok(IndexRecord::Revoke {
            device: device_from_bytes(&value.device_id)?,
        }),
        Kind::EpochKeys(value) => Ok(IndexRecord::EpochKeys {
            epoch: epoch_from_proto(required(value.key_epoch.as_ref(), "new epoch")?)?,
            parents: value
                .parents
                .iter()
                .map(epoch_from_proto)
                .collect::<Result<_>>()?,
            historical_key_epochs: value
                .historical_key_epochs
                .iter()
                .map(epoch_from_proto)
                .collect::<Result<_>>()?,
            prev_key_under_new: value
                .previous_key_under_new
                .as_ref()
                .map(fixed_aead_from_proto)
                .transpose()?
                .unwrap_or_default(),
            wraps: wraps_from_proto(&value.wraps)?,
            recovery_pk: value
                .recovery_public_key
                .as_ref()
                .map(recipient_key_from_proto)
                .transpose()?,
            recovery_verify_pk: optional_ed25519_from_proto(
                value.recovery_verification_public_key.as_ref(),
            )?,
            recovery_wrap: value
                .recovery_wrap
                .as_ref()
                .map(sealed_box_from_proto)
                .transpose()?
                .unwrap_or_default(),
            recovery_rotation: value
                .recovery_rotation
                .as_ref()
                .map(|signature| {
                    if signature.algorithm != 1 || signature.value.len() != 64 {
                        return Err(Error::Corrupted(
                            "Unsupported recovery rotation signature".into(),
                        ));
                    }
                    Ok(signature.value.clone())
                })
                .transpose()?,
        }),
        Kind::EpochWrap(value) => Ok(IndexRecord::EpochWrap {
            epoch: epoch_from_proto(required(value.key_epoch.as_ref(), "wrapped epoch")?)?,
            wraps: wraps_from_proto(&value.wraps)?,
        }),
        Kind::VaultPolicy(value) => {
            let policy = crate::core::VaultPolicy {
                key_epoch_rotation_ms: value.key_epoch_rotation_ms,
                recovery_notice_ms: value.recovery_notice_ms,
                offline_member_max_ms: value
                    .offline_member_max_ms
                    .unwrap_or(crate::core::VaultPolicy::default().offline_member_max_ms),
                local_only_patterns: value.local_only_patterns,
                local_only_rule_files: value.local_only_rule_files,
            };
            policy.validate()?;
            Ok(IndexRecord::VaultPolicy(policy))
        }
        Kind::AnchorCandidate(_) => Ok(IndexRecord::AnchorCandidate(
            crate::core::index::finality::SignedCandidate::from_canonical_bytes(record_payload(
                body.body(),
            )?)?,
        )),
        Kind::AnchorVote(_) => Ok(IndexRecord::AnchorVoteV1(
            crate::core::index::finality::AnchorVoteV1::from_format(
                crate::core::index::finality::format_vote::FormatVote::from_canonical_bytes(
                    record_payload(body.body())?,
                )?,
                author,
            ),
        )),
        Kind::CheckpointAttestation(value) => Ok(IndexRecord::CheckpointAttestation(
            crate::core::index::CheckpointAttestation::from_proto(&value, author)?,
        )),
        Kind::RetentionPolicy(value) => Ok(IndexRecord::RetentionPolicy(policy_from_proto(value))),
        Kind::Retirement(value) => retirement_from_proto(value, author),
        Kind::RetirementCancellation(value) => Ok(IndexRecord::CancelRetire {
            id: RetirementId(digest_from_proto(required(
                value.id.as_ref(),
                "retirement cancellation identity",
            )?)?),
        }),
        Kind::PackLocator(value) => {
            if body.body().len() > crate::core::index::MAX_PACK_LOCATOR_RECORD_BYTES {
                return Err(Error::Corrupted(
                    "Pack locator record exceeds its byte bound".into(),
                ));
            }
            Ok(IndexRecord::PackLocator(locator_from_proto(
                &value, author,
            )?))
        }
    };
    let record = record?;
    check_recovery_authority(&record)?;
    Ok(record)
}

fn record_payload(mut body: &[u8]) -> Result<&[u8]> {
    let _key = super::primitives::decode_minimal_varint(&mut body)?;
    let length = usize::try_from(super::primitives::decode_minimal_varint(&mut body)?)
        .map_err(|_| Error::Corrupted("Record length overflow".into()))?;
    body.get(..length)
        .ok_or_else(|| Error::Corrupted("Invalid record body framing".into()))
}

/// Extract raw unknown-field bytes (field numbers strictly greater than
/// `max_known_field`) from an encoded `IndexRecordBody` whose inner message is
/// an open policy (`VaultPolicy` has known fields `1..=5`, `RetentionPolicy`
/// has known fields `1..=6`). Format-1 requires non-decreasing field numbers,
/// so all unknown fields sit contiguously at the tail of the inner message.
pub(in crate::core) fn extract_policy_unknown_fields(
    record_body: &[u8],
    max_known_field: u32,
) -> Vec<u8> {
    let Ok(mut cursor) = record_payload(record_body) else {
        return Vec::new();
    };
    while !cursor.is_empty() {
        let field_start = cursor;
        let Ok(raw_key) = super::primitives::decode_minimal_varint(&mut cursor) else {
            return Vec::new();
        };
        let number = (raw_key >> 3) as u32;
        if number > max_known_field {
            return field_start.to_vec();
        }
        let wire = (raw_key & 7) as u8;
        match wire {
            0 => {
                if super::primitives::decode_minimal_varint(&mut cursor).is_err() {
                    return Vec::new();
                }
            }
            1 => {
                if cursor.len() < 8 {
                    return Vec::new();
                }
                cursor = &cursor[8..];
            }
            2 => {
                let Ok(len) = super::primitives::decode_minimal_varint(&mut cursor)
                    .and_then(|n| usize::try_from(n).map_err(|_| Error::Corrupted("len".into())))
                else {
                    return Vec::new();
                };
                if cursor.len() < len {
                    return Vec::new();
                }
                cursor = &cursor[len..];
            }
            5 => {
                if cursor.len() < 4 {
                    return Vec::new();
                }
                cursor = &cursor[4..];
            }
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

/// Append preserved raw unknown-field bytes to an encoded `IndexRecordBody`
/// carrying an open policy (`VaultPolicy` or `RetentionPolicy`) and re-validate
/// the outer `IndexRecordBody` against the Format-1 protobuf profile.
pub(in crate::core) fn append_policy_unknown_fields(
    encoded: &HashedBytes,
    unknown_fields: &[u8],
) -> Result<HashedBytes> {
    if unknown_fields.is_empty() {
        return Ok(encoded.clone());
    }
    let mut cursor = encoded.body();
    let key = super::primitives::decode_minimal_varint(&mut cursor)?;
    let length = usize::try_from(super::primitives::decode_minimal_varint(&mut cursor)?)
        .map_err(|_| Error::Corrupted("Record length overflow".into()))?;
    let inner = cursor
        .get(..length)
        .ok_or_else(|| Error::Corrupted("Invalid record body framing".into()))?;
    let mut out = Vec::with_capacity(encoded.body().len() + unknown_fields.len() + 4);
    prost::encoding::encode_varint(key, &mut out);
    prost::encoding::encode_varint((inner.len() + unknown_fields.len()) as u64, &mut out);
    out.extend_from_slice(inner);
    out.extend_from_slice(unknown_fields);
    super::validate_message_profile("IndexRecordBody", &out)?;
    Ok(HashedBytes::new(out))
}

// IndexRecordBody has no ordinary top-level fields: every tag names one of the 26 record variants.
fn validate_variant_framing(body: &[u8]) -> Result<()> {
    let mut cursor = body;
    let mut count = 0usize;
    while !cursor.is_empty() {
        let key = super::primitives::decode_minimal_varint(&mut cursor)?;
        if !matches!(
            key >> 3,
            1 | 2
                | 3
                | 4
                | 16
                | 17
                | 18
                | 19
                | 20
                | 32
                | 33
                | 34
                | 48
                | 49
                | 50
                | 51
                | 64
                | 65
                | 80
                | 81
                | 96
                | 112
                | 113
                | 114
                | 115
                | 116
        ) || key & 7 != 2
        {
            return Err(Error::Corrupted(format!(
                "Unknown index record variant {}",
                key >> 3
            )));
        }
        let length = usize::try_from(super::primitives::decode_minimal_varint(&mut cursor)?)
            .map_err(|_| Error::Corrupted("Record length overflow".into()))?;
        cursor = cursor
            .get(length..)
            .ok_or_else(|| Error::Corrupted("Invalid record body framing".into()))?;
        count += 1;
    }
    if count != 1 {
        return Err(Error::Corrupted(
            "Record body must have exactly one variant".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{crypto::DeviceKey, index::KeyEpoch};

    fn test_epoch() -> KeyEpoch {
        KeyEpoch::for_key(&[0x42; 32])
    }

    /// The body of a locator record whose one group carries `scheme` as the
    /// raw varint bytes given, or no scheme field at all.
    fn locator_body_with_scheme(scheme: Option<&[u8]>) -> Result<Vec<u8>> {
        let group = pb::PackUnitGroup {
            scheme: 0,
            key_epoch: Some(epoch_to_proto(test_epoch())),
            subtree_id: None,
            units: vec![pb::PackUnit {
                unit_id: Some(digest_to_proto(&[3; 32])),
                offset_bytes: 0,
                ciphertext_length_bytes: 80,
            }],
        };
        let mut group_bytes = Vec::new();
        if let Some(raw) = scheme {
            group_bytes.push(0x08);
            group_bytes.extend_from_slice(raw);
        }
        group_bytes.extend_from_slice(&group.encode_to_vec());
        let mut locator = pb::PackLocator {
            slot: 1,
            hash: Some(digest_to_proto(&[9; 32])),
            length_bytes: 80,
            groups: Vec::new(),
        }
        .encode_to_vec();
        locator.push(0x22);
        prost::encoding::encode_varint(group_bytes.len() as u64, &mut locator);
        locator.extend_from_slice(&group_bytes);
        let mut body = vec![0x12];
        prost::encoding::encode_varint(locator.len() as u64, &mut body);
        body.extend_from_slice(&locator);
        Ok(body)
    }

    #[test]
    fn a_locator_keeps_every_positive_31_bit_scheme_and_rejects_the_rest() -> Result<()> {
        let author = DeviceKey::from_seed(&[6; 32])?.device_id();
        let varint = |value: u64| {
            let mut bytes = Vec::new();
            prost::encoding::encode_varint(value, &mut bytes);
            bytes
        };
        let max = crate::core::index::ContentScheme::MAX_CODE;
        for code in [1u32, 2, 99, max - 1, max] {
            let body = HashedBytes::new(locator_body_with_scheme(Some(&varint(u64::from(code))))?);
            let IndexRecord::PackLocator(locator) = decode_record(&body, author)? else {
                return Err(Error::Corrupted("Not a locator".into()));
            };
            assert_eq!(locator.groups[0].scheme.code(), code);
            assert_eq!(
                encode_record(&IndexRecord::PackLocator(locator), author)?.body(),
                body.body()
            );
        }
        // Missing, zero, negative, 2^31, wide varint, and non-minimal varints all fail.
        let rejected = [
            None,
            Some(varint(0)),
            Some(varint(u64::MAX)),
            Some(varint(u64::from(i32::MAX as u32) + 1)),
            Some(varint((1 << 32) + 1)),
            Some(vec![0x81, 0x00]),
        ];
        for raw in rejected.iter().map(Option::as_deref) {
            let body = HashedBytes::new(locator_body_with_scheme(raw)?);
            assert!(
                decode_record(&body, author).is_err(),
                "scheme {raw:?} was accepted"
            );
        }
        Ok(())
    }

    #[test]
    fn content_version_rejects_old_identity_widths_and_other_content_shapes() -> Result<()> {
        let author = DeviceId([6; 32]);
        let content = pb::ContentBody {
            content: Some(pb::content_body::Content::Empty(pb::Empty {})),
            ..Default::default()
        };
        let version = pb::VersionBody {
            namespace_kind: 1,
            object_key: vec![1; 16],
            path: "notes.txt".into(),
            version: Some(pb::version_body::Version::Content(content.clone())),
            ..Default::default()
        };
        let key = crate::core::index::ObjectIdentityKey::from_master(&[7; 32])?;
        let decode_bytes = |body: Vec<u8>| {
            let wire = pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::Version(body)),
            };
            decode_record_with_file(
                &HashedBytes::new(wire.encode_to_vec()),
                author,
                super::super::VersionFile::Key(&key),
                &crate::core::index::manifest::NoPages,
            )
        };
        let decode = |body: &pb::VersionBody| decode_bytes(body.encode_to_vec());
        decode(&version)?;
        let old_token = pb::VersionBody {
            object_key: vec![1; 32],
            ..version.clone()
        };
        assert!(matches!(
            decode(&old_token),
            Err(Error::Corrupted(message)) if message.contains("expected 16 bytes")
        ));
        let with = |content: pb::ContentBody| pb::VersionBody {
            version: Some(pb::version_body::Version::Content(content)),
            ..version.clone()
        };
        assert!(
            decode(&with(pb::ContentBody {
                content: None,
                ..content.clone()
            }))
            .is_err()
        );
        assert!(
            decode(&with(pb::ContentBody {
                subtree_id: Some(vec![0; 16]),
                ..content.clone()
            }))
            .is_err()
        );
        let unit = pb::ContentBody {
            content: Some(pb::content_body::Content::Unit(pb::UnitRef {
                unit_id: Some(super::super::index::digest_to_proto(&[3; 32])),
                plaintext_length_bytes: 5,
            })),
            ..Default::default()
        };
        decode(&with(unit))?;
        assert!(
            decode(&with(pb::ContentBody {
                content: Some(pb::content_body::Content::ContentRoot(
                    super::super::index::digest_to_proto(&[4; 32])
                )),
                ..Default::default()
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn member_decoder_rejects_unknown_signed_recovery_epoch_algorithm() -> Result<()> {
        let key = crate::core::crypto::DeviceKey::from_seed(&[25; 32])?;
        let enrollment = pb::RecoveryEnrollmentBody {
            vault_id: vec![1; 16],
            device_id: device_to_bytes(key.device_id()),
            key_exchange_public_key: Some(recipient_key_to_proto(&key.kx_public())),
            access_role: 1,
            storage_role: 1,
            name: "synthetic recovery enrollment".into(),
            owner_label: "default".into(),
            max_format: 1,
            readable_content_schemes: None,
            enrollment_key_epoch: Some(pb::Digest {
                algorithm: 2,
                value: vec![0; 32],
            }),
        };
        let proof = SignedBytes::sign_with_domain(
            crate::core::format::labels::RECOVERY_ENROLLMENT,
            enrollment.encode_to_vec(),
            &key,
        )?;
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: key.device_id(),
            name: enrollment.name,
            kx_pk: key.kx_public(),
            role: crate::core::index::Role::Full,
            added_by: key.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: proof.encode_protobuf(),
            enrollment_epoch: test_epoch(),
            max_format: 1,
            readable_content_schemes: None,
        };
        let body = encode_record(&IndexRecord::Member(member), key.device_id())?;
        assert!(decode_record(&body, key.device_id()).is_err());
        Ok(())
    }

    #[test]
    fn retention_policy_uses_independent_millisecond_fields() -> Result<()> {
        let policy = RetentionPolicy {
            version_max_age_ms: 1,
            trash_max_age_ms: 2,
            min_versions_per_file: 3,
            grace_ms: 4,
            local_drop_margin_ms: 5,
            store_gc_delay_ms: 6,
        };
        let encoded = policy_to_proto(&policy).encode_to_vec();
        assert_eq!(
            encoded,
            [0x08, 1, 0x10, 2, 0x18, 3, 0x20, 4, 0x28, 5, 0x30, 6]
        );
        let decoded = policy_from_proto(crate::core::wire::decode_message(&encoded)?);
        assert_eq!(decoded, policy);
        Ok(())
    }

    #[test]
    fn offline_member_limit_defaults_and_rejects_explicit_zero() -> Result<()> {
        let author = DeviceKey::from_seed(&[15; 32])?.device_id();
        let day = crate::core::index::retirement::DAY_MS;
        let body = |offline_member_max_ms| {
            HashedBytes::new(
                pb::IndexRecordBody {
                    kind: Some(pb::index_record_body::Kind::VaultPolicy(pb::VaultPolicy {
                        recovery_notice_ms: day,
                        offline_member_max_ms,
                        ..Default::default()
                    })),
                }
                .encode_to_vec(),
            )
        };
        let IndexRecord::VaultPolicy(policy) = decode_record(&body(None), author)? else {
            panic!("expected policy");
        };
        assert_eq!(policy.offline_member_max_ms, 90 * day);
        assert!(decode_record(&body(Some(0)), author).is_err());
        assert!(decode_record(&body(Some(day - 1)), author).is_err());
        let configured = crate::core::VaultPolicy {
            offline_member_max_ms: 12 * day,
            ..Default::default()
        };
        let record = IndexRecord::VaultPolicy(configured);
        assert_eq!(
            decode_record(&encode_record(&record, author)?, author)?,
            record
        );
        Ok(())
    }

    #[test]
    fn readable_content_schemes_ascend_and_include_both_format_one_schemes() -> Result<()> {
        let author = DeviceKey::from_seed(&[17; 32])?.device_id();
        let update = |schemes: Vec<u32>| {
            HashedBytes::new(
                pb::IndexRecordBody {
                    kind: Some(pb::index_record_body::Kind::MemberUpdate(
                        pb::MemberUpdate {
                            readable_content_schemes: Some(pb::ContentSchemeSet { schemes }),
                            ..Default::default()
                        },
                    )),
                }
                .encode_to_vec(),
            )
        };
        assert!(decode_record(&update(vec![1, 2]), author).is_ok());
        assert!(decode_record(&update(vec![1, 2, 9]), author).is_ok());
        for invalid in [
            vec![],
            vec![1],
            vec![2, 1],
            vec![1, 1, 2],
            vec![0, 1, 2],
            vec![1, 2, 1 << 31],
        ] {
            assert!(decode_record(&update(invalid), author).is_err());
        }
        Ok(())
    }

    #[test]
    fn unknown_member_fields_are_preserved_but_unknown_record_variants_are_rejected() -> Result<()>
    {
        let key = DeviceKey::from_seed(&[11; 32])?;
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: key.device_id(),
            name: "synthetic member".into(),
            kx_pk: key.kx_public(),
            role: crate::core::index::Role::Full,
            added_by: key.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: vec![],
            enrollment_epoch: test_epoch(),
            max_format: 1,
            readable_content_schemes: None,
        };
        let mut member_bytes = member_to_proto(&member)?.encode_to_vec();
        member_bytes.extend_from_slice(&[0x98, 0x06, 9]);
        let mut raw = vec![0x8a, 0x01];
        prost::encoding::encode_varint(member_bytes.len() as u64, &mut raw);
        raw.extend_from_slice(&member_bytes);
        let body = HashedBytes::new(raw.clone());
        let projection = decode_record(&body, key.device_id())?;
        assert_eq!(projection, IndexRecord::Member(member));
        crate::core::index::validate_record_body(&body, &projection, key.device_id())?;
        let stored = pb::IndexRecord {
            body: body.body().to_vec(),
            ..Default::default()
        }
        .encode_to_vec();
        let reopened: pb::IndexRecord = decode_message(&stored)?;
        assert_eq!(reopened.body, raw);
        for tag in 21..=29 {
            let mut raw = Vec::new();
            prost::encoding::encode_varint((tag << 3) | 2, &mut raw);
            raw.push(0);
            assert!(decode_record(&HashedBytes::new(raw), key.device_id()).is_err());
        }
        Ok(())
    }

    #[test]
    fn member_active_record_round_trip() -> Result<()> {
        let key = DeviceKey::from_seed(&[14; 32])?;
        let record = IndexRecord::MemberActive;
        let encoded = encode_record(&record, key.device_id())?;
        assert_eq!(decode_record(&encoded, key.device_id())?, record);
        Ok(())
    }

    #[test]
    fn anchor_records_round_trip_and_reject_noncanonical_original_payload() -> Result<()> {
        use crate::core::index::{
            ObjectName, SegmentRef, VaultId,
            finality::{
                AnchorVoteV1, SignedCandidate, format_vote::FormatVote, retained_state::PageList,
            },
        };
        let key = DeviceKey::from_seed(&[31; 32])?;
        let author = key.device_id();
        let candidate = SignedCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: author,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![SegmentRef {
                device: author,
                seq: 1,
                hash: [5; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: [6; 32],
            finalized_epoch_ms: 7,
            compacted_versions: Vec::new(),
            head_bitmap_pages: PageList::default(),
            retired_bitmap_pages: PageList::default(),
            released_bitmap_pages: PageList::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
        };
        let vote = FormatVote::sign(
            &key,
            candidate.vault_id,
            candidate.previous_anchor,
            candidate.hash()?,
            false,
        )?;
        let records = [
            IndexRecord::AnchorCandidate(candidate.clone()),
            IndexRecord::AnchorVoteV1(AnchorVoteV1::from_format(vote, author)),
        ];
        for record in records {
            let encoded = encode_record(&record, author)?;
            assert_eq!(decode_record(&encoded, author)?, record);
        }
        let mut inner = candidate.canonical_bytes()?;
        inner.extend_from_slice(&[0x98, 0x06, 1]);
        let mut outer = Vec::new();
        prost::encoding::encode_varint((98 << 3) | 2, &mut outer);
        prost::encoding::encode_varint(inner.len() as u64, &mut outer);
        outer.extend_from_slice(&inner);
        assert!(decode_record(&HashedBytes::new(outer), author).is_err());
        Ok(())
    }

    #[test]
    fn freeze_review_open_retirement_reason_roundtrip() -> Result<()> {
        let author = crate::core::crypto::DeviceKey::from_seed(&[0x44; 32])?.device_id();
        let target = VersionId([0x55; 32]);
        assert_eq!(RetireReason::Unknown(99).as_str(), "unknown(99)");
        let record = crate::core::index::retirement::retirement_record(
            author,
            1_760_000_000_000,
            &[target],
            RetireReason::Unknown(99),
        )?;
        let encoded = encode_record(&record, author)?;
        let decoded = decode_record(&encoded, author)?;
        match decoded {
            IndexRecord::Retire {
                reason, targets, ..
            } => {
                assert_eq!(reason, RetireReason::Unknown(99));
                assert_eq!(targets, vec![target]);
            }
            other => panic!("Expected Retire record, got {other:?}"),
        }
        assert!(
            crate::core::index::retirement::retirement_record(
                author,
                1_760_000_000_000,
                &[target],
                RetireReason::Unknown(0),
            )
            .is_err()
        );
        Ok(())
    }
}
