//! Explicit local-row protobuf conversions shared with snapshot replay.

use super::{
    HashedBytes, WireValue, decode_message, generated as pb, index::*, metadata_generated as mpb,
    required,
};
use crate::core::index::apply::IndexEvent;
use crate::core::index::membership::AuthorityEvent;
use crate::core::index::retirement::{Cancellation, PolicyPublication, RetiredVersion, Retirement};
use crate::core::index::{self, DeviceId, IndexRecord, KeyEpoch, VersionId};
use crate::core::storage::metadata_store::{
    ChildEntry, FrontierEntry, Identity, MemberState, PackLocatorValue, SegmentMeta,
    StoredSyncPosition, StoredVersion, TrashRow,
};
use crate::core::storage::{StoreConfig, StoreLocation};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

macro_rules! codec {
    ($domain:ty, $message:ty) => {
        impl WireValue for $domain {
            fn encode_wire(&self) -> Result<Vec<u8>> {
                Ok(self.to_protobuf()?.encode_to_vec())
            }
            fn decode_wire(bytes: &[u8]) -> Result<Self> {
                Self::from_protobuf(decode_message::<$message>(bytes)?)
            }
        }
    };
}

impl SegmentMeta {
    pub(in crate::core) fn to_protobuf(&self) -> Result<mpb::SegmentMeta> {
        self.validate_format()?;
        if let Some(batch) = self.batch {
            validate_batch(&batch)?;
        }
        Ok(mpb::SegmentMeta {
            key_epoch: Some(epoch_to_proto(self.epoch)),
            previous_hash: self.prev.as_ref().map(digest_to_proto),
            hash: Some(digest_to_proto(&self.hash)),
            length_bytes: self.len,
            sealed_epoch_ms: self.time_ms,
            deps: self.deps.iter().map(segment_ref_to_proto).collect(),
            batch: self.batch.map(|batch| pb::BatchPart {
                part: batch.part,
                count: batch.of,
            }),
            format: self.format,
        })
    }
    pub(in crate::core) fn from_protobuf(value: mpb::SegmentMeta) -> Result<Self> {
        let batch = value
            .batch
            .map(|batch| -> Result<index::BatchPart> {
                let batch = index::BatchPart {
                    part: batch.part,
                    of: batch.count,
                };
                validate_batch(&batch)?;
                Ok(batch)
            })
            .transpose()?;
        let meta = Self {
            epoch: epoch_from_proto(required(value.key_epoch.as_ref(), "metadata epoch")?)?,
            prev: value
                .previous_hash
                .as_ref()
                .map(digest_from_proto)
                .transpose()?,
            hash: digest_from_proto(required(value.hash.as_ref(), "metadata hash")?)?,
            len: value.length_bytes,
            time_ms: value.sealed_epoch_ms,
            deps: value
                .deps
                .iter()
                .map(segment_ref_from_proto)
                .collect::<Result<_>>()?,
            batch,
            format: value.format,
        };
        meta.validate_format()?;
        Ok(meta)
    }
}
codec!(SegmentMeta, mpb::SegmentMeta);

fn validate_batch(batch: &index::BatchPart) -> Result<()> {
    if batch.part == 0 || batch.of == 0 || batch.part > batch.of {
        return Err(Error::Corrupted("Invalid snapshot batch".into()));
    }
    Ok(())
}

impl StoredVersion {
    pub(in crate::core) fn to_protobuf(&self) -> Result<mpb::StoredVersion> {
        self.validate_original()?;
        Ok(mpb::StoredVersion {
            key_epoch: Some(epoch_to_proto(self.epoch)),
            version: self.record.to_protobuf()?,
            device_id: device_to_bytes(self.device),
            sequence: self.seq,
            ordinal: self.ordinal,
            sealed_epoch_ms: self.time_ms,
            original_record_body: self.original_record_body.body().to_vec(),
            units: crate::core::index::manifest::local_version_units(&self.record),
        })
    }
    pub(in crate::core) fn from_protobuf(
        value: mpb::StoredVersion,
        file: super::VersionFile<'_>,
    ) -> Result<Self> {
        let device = device_from_bytes(&value.device_id)?;
        let original_record_body = HashedBytes::new(value.original_record_body);
        let pages = crate::core::index::manifest::local_pages(&value.units)?;
        let IndexRecord::Version(record) = crate::core::wire::records::decode_record_with_file(
            &original_record_body,
            device,
            file,
            &pages,
        )?
        else {
            return Err(Error::Corrupted(
                "Stored version body is not a version".into(),
            ));
        };
        if value.version.is_empty() {
            return Err(Error::Corrupted("Missing version projection".into()));
        }
        let projection =
            index::VersionRecord::from_protobuf_with_file(value.version, file, &pages)?;
        if record != projection {
            return Err(Error::Corrupted(
                "Stored version projection mismatch".into(),
            ));
        }
        let stored = Self {
            epoch: epoch_from_proto(required(value.key_epoch.as_ref(), "stored version epoch")?)?,
            record,
            device,
            seq: value.sequence,
            ordinal: value.ordinal,
            time_ms: value.sealed_epoch_ms,
            original_record_body,
        };
        stored.validate_original()?;
        Ok(stored)
    }
}
impl WireValue for StoredVersion {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.to_protobuf()?.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Self::decode_wire_with_file(bytes, super::VersionFile::Missing)
    }
    fn decode_wire_with_file(bytes: &[u8], file: super::VersionFile<'_>) -> Result<Self> {
        Self::from_protobuf(decode_message(bytes)?, file)
    }
}

impl IndexEvent {
    pub(in crate::core) fn to_protobuf(&self) -> Result<mpb::IndexEvent> {
        self.validate_original()?;
        Ok(mpb::IndexEvent {
            record_body: self.record_body.body().to_vec(),
            device_id: device_to_bytes(self.device),
            sequence: self.seq,
            sealed_epoch_ms: self.time_ms,
            ordinal: self.ordinal,
        })
    }
    pub(in crate::core) fn from_protobuf(value: mpb::IndexEvent) -> Result<Self> {
        let device = device_from_bytes(&value.device_id)?;
        let record_body = HashedBytes::new(value.record_body);
        let event = Self {
            record: index::decode_record_body(&record_body, device)?,
            record_body,
            device,
            seq: value.sequence,
            time_ms: value.sealed_epoch_ms,
            ordinal: value.ordinal,
        };
        event.validate_original()?;
        Ok(event)
    }
}
codec!(IndexEvent, mpb::IndexEvent);

impl AuthorityEvent {
    pub(in crate::core) fn to_protobuf(&self) -> Result<mpb::AuthorityEvent> {
        index::validate_record_body(&self.record_body, &self.record, self.device)?;
        Ok(mpb::AuthorityEvent {
            authority: Some(self.authority.to_proto()?),
            record_body: self.record_body.body().to_vec(),
            device_id: device_to_bytes(self.device),
            sequence: self.seq,
            key_epoch: Some(epoch_to_proto(self.epoch)),
            sealed_epoch_ms: self.time_ms,
            hash: Some(digest_to_proto(&self.hash)),
            deps: self.deps.iter().map(segment_ref_to_proto).collect(),
            ordinal: self.ordinal,
        })
    }
    pub(in crate::core) fn from_protobuf(value: mpb::AuthorityEvent) -> Result<Self> {
        let authority = index::SegmentAuthority::from_proto(required(
            value.authority.as_ref(),
            "original authority context",
        )?)?;
        let device = device_from_bytes(&value.device_id)?;
        let record_body = HashedBytes::new(value.record_body);
        Ok(Self {
            authority,
            record: index::decode_record_body(&record_body, device)?,
            record_body,
            device,
            seq: value.sequence,
            epoch: epoch_from_proto(required(value.key_epoch.as_ref(), "authority epoch")?)?,
            time_ms: value.sealed_epoch_ms,
            hash: digest_from_proto(required(value.hash.as_ref(), "authority hash")?)?,
            deps: value
                .deps
                .iter()
                .map(segment_ref_from_proto)
                .collect::<Result<_>>()?,
            ordinal: value.ordinal,
        })
    }
}
codec!(AuthorityEvent, mpb::AuthorityEvent);

impl MemberState {
    pub(in crate::core) fn to_protobuf(&self) -> Result<mpb::MemberState> {
        index::validate_member_admission(&self.admission_body, &self.member)?;
        let readable_content_schemes =
            self.member
                .readable_content_schemes
                .as_ref()
                .map(|schemes| pb::ContentSchemeSet {
                    schemes: schemes.clone(),
                });
        Ok(mpb::MemberState {
            admission_body: self.admission_body.body().to_vec(),
            name: self.member.name.clone(),
            storage_role: role_to_proto(self.member.role),
            max_format: self.member.max_format,
            readable_content_schemes,
        })
    }
    pub(in crate::core) fn from_protobuf(value: mpb::MemberState) -> Result<Self> {
        let admission_body = HashedBytes::new(value.admission_body);
        // A Member body has no author-dependent preimage. Its inviter remains in its original body.
        let IndexRecord::Member(mut member) =
            index::decode_record_body(&admission_body, DeviceId([0; 32]))?
        else {
            return Err(Error::Corrupted(
                "Member admission body has the wrong record kind".into(),
            ));
        };
        member.name = value.name;
        member.role = role_from_proto(value.storage_role)?;
        member.max_format = value.max_format;
        member.readable_content_schemes = value.readable_content_schemes.map(|set| set.schemes);
        index::validate_member_admission(&admission_body, &member)?;
        Ok(Self {
            admission_body,
            member,
        })
    }
}
codec!(MemberState, mpb::MemberState);

impl Zeroize for mpb::LocalDeviceIdentity {
    fn zeroize(&mut self) {
        self.device_seed_secret.zeroize();
    }
}
impl Zeroize for pb::EpochKeyMaterial {
    fn zeroize(&mut self) {
        self.key_secret.zeroize();
    }
}

impl WireValue for Identity {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let value = Zeroizing::new(mpb::LocalDeviceIdentity {
            vault_id: self.vault_id.0.to_vec(),
            trust_anchor: Some(anchor_to_proto(&self.trust_anchor)),
            device_seed_secret: self.device_seed.to_vec(),
            device_name: self.device_name.clone(),
            genesis_key_epoch: Some(epoch_to_proto(self.genesis_key_epoch)),
        });
        Ok(value.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        check_secret_body_size(bytes)?;
        super::validate_message_profile("LocalDeviceIdentity", bytes)?;
        let mut value = mpb::LocalDeviceIdentity::default();
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut seed_present = false;
        super::borrowed::visit_fields(bytes, |tag, wire_type, field| {
            if (1..=5).contains(&tag) && wire_type != prost::encoding::WireType::LengthDelimited {
                return Err(Error::Corrupted("Invalid local identity protobuf".into()));
            }
            match tag {
                1 => value.vault_id = field.to_vec(),
                2 => value
                    .trust_anchor
                    .get_or_insert_with(pb::TrustAnchor::default)
                    .merge(field)
                    .map_err(|_| Error::Corrupted("Invalid identity trust anchor".into()))?,
                3 => {
                    if field.len() != 32 {
                        return Err(Error::Corrupted("Invalid device seed length".into()));
                    }
                    seed.copy_from_slice(field);
                    seed_present = true;
                }
                4 => {
                    value.device_name = std::str::from_utf8(field)
                        .map_err(|_| Error::Corrupted("Invalid local device name".into()))?
                        .into()
                }
                5 => value
                    .genesis_key_epoch
                    .get_or_insert_with(pb::Digest::default)
                    .merge(field)
                    .map_err(|_| Error::Corrupted("Invalid identity genesis key epoch".into()))?,
                _ => {}
            }
            Ok(())
        })?;
        if !seed_present {
            return Err(Error::Corrupted("Missing device seed".into()));
        }
        let vault_id = index::VaultId(crate::core::helpers::try_bytes_into(&value.vault_id)?);
        let trust_anchor = anchor_from_proto(required(
            value.trust_anchor.as_ref(),
            "identity trust anchor",
        )?)?;
        let genesis_key_epoch = epoch_from_proto(required(
            value.genesis_key_epoch.as_ref(),
            "identity genesis key epoch",
        )?)?;
        if vault_id != trust_anchor.vault_id {
            return Err(Error::Corrupted("Identity vault anchor mismatch".into()));
        }
        Ok(Self {
            vault_id,
            trust_anchor,
            device_seed: *seed,
            device_name: value.device_name,
            genesis_key_epoch,
        })
    }
}

pub(in crate::core) struct EpochKeyRow {
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) key_secret: Zeroizing<[u8; 32]>,
}
impl WireValue for EpochKeyRow {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if KeyEpoch::for_key(&self.key_secret) != self.epoch {
            return Err(Error::Corrupted("Epoch key identity mismatch".into()));
        }
        let value = Zeroizing::new(pb::EpochKeyMaterial {
            key_epoch: Some(epoch_to_proto(self.epoch)),
            key_secret: self.key_secret.to_vec(),
        });
        Ok(value.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        check_secret_body_size(bytes)?;
        super::validate_message_profile("EpochKeyMaterial", bytes)?;
        let mut identity = None;
        let mut key_secret = Zeroizing::new([0u8; 32]);
        let mut key_present = false;
        super::borrowed::visit_fields(bytes, |tag, wire_type, field| {
            if (1..=2).contains(&tag) && wire_type != prost::encoding::WireType::LengthDelimited {
                return Err(Error::Corrupted("Invalid epoch key protobuf".into()));
            }
            match tag {
                1 => identity
                    .get_or_insert_with(pb::Digest::default)
                    .merge(field)
                    .map_err(|_| Error::Corrupted("Invalid local epoch key identity".into()))?,
                2 => {
                    if field.len() != 32 {
                        return Err(Error::Corrupted("Invalid epoch secret length".into()));
                    }
                    key_secret.copy_from_slice(field);
                    key_present = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        if !key_present {
            return Err(Error::Corrupted("Missing epoch secret".into()));
        }
        let epoch = epoch_from_proto(required(identity.as_ref(), "local epoch key identity")?)?;
        if KeyEpoch::for_key(&key_secret) != epoch {
            return Err(Error::Corrupted("Epoch key identity mismatch".into()));
        }
        Ok(Self { epoch, key_secret })
    }
}

fn check_secret_body_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted(
            "Secret protobuf row exceeds the size limit".into(),
        ));
    }
    Ok(())
}

fn ids_to_proto(ids: &[VersionId]) -> Vec<pb::Digest> {
    ids.iter().map(|id| digest_to_proto(&id.0)).collect()
}
fn ids_from_proto(ids: &[pb::Digest]) -> Result<Vec<VersionId>> {
    ids.iter()
        .map(|id| Ok(VersionId(digest_from_proto(id)?)))
        .collect()
}
impl WireValue for Vec<VersionId> {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(mpb::VersionIdList {
            versions: ids_to_proto(self),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        ids_from_proto(&decode_message::<mpb::VersionIdList>(bytes)?.versions)
    }
}
impl WireValue for BTreeSet<VersionId> {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.iter().copied().collect::<Vec<_>>().encode_wire()
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let ids = Vec::<VersionId>::decode_wire(bytes)?;
        if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Corrupted(
                "Unordered or duplicate version set".into(),
            ));
        }
        Ok(ids.into_iter().collect())
    }
}

impl ChildEntry {
    fn to_protobuf(&self) -> Result<mpb::ChildEntry> {
        Ok(mpb::ChildEntry {
            name: self.name.clone(),
            file_paths: self.file_paths,
            below: self.below,
        })
    }
    fn from_protobuf(value: mpb::ChildEntry) -> Result<Self> {
        Ok(Self {
            name: value.name,
            file_paths: value.file_paths,
            below: value.below,
        })
    }
}
codec!(ChildEntry, mpb::ChildEntry);
impl TrashRow {
    fn to_protobuf(&self) -> Result<mpb::TrashRow> {
        Ok(mpb::TrashRow {
            path: self.path.clone(),
            sealed_epoch_ms: self.time_ms,
        })
    }
    fn from_protobuf(value: mpb::TrashRow) -> Result<Self> {
        Ok(Self {
            path: value.path,
            time_ms: value.sealed_epoch_ms,
        })
    }
}
codec!(TrashRow, mpb::TrashRow);
impl WireValue for FrontierEntry {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(mpb::LocalFrontierEntry {
            sequence: self.seq,
            segment_hash: self.hash.to_vec(),
            applied_sequence: self.applied_seq,
            total_length_bytes: self.total_bytes,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: mpb::LocalFrontierEntry = decode_message(bytes)?;
        Ok(Self {
            seq: value.sequence,
            hash: crate::core::helpers::try_bytes_into(&value.segment_hash)?,
            applied_seq: value.applied_sequence,
            total_bytes: value.total_length_bytes,
        })
    }
}
impl PackLocatorValue {
    pub(in crate::core) fn encode_range(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(mpb::PackLocatorValue {
            offset_bytes: self.offset_bytes,
            length_bytes: u32::try_from(self.length_bytes)
                .map_err(|_| Error::Corrupted("Pack unit length exceeds uint32".into()))?,
            group: self.group,
        }
        .encode_to_vec())
    }

    pub(in crate::core) fn decode_range(bytes: &[u8], pack_length_bytes: u64) -> Result<Self> {
        let value: mpb::PackLocatorValue = super::decode_message(bytes)?;
        let row = Self {
            pack_length_bytes,
            offset_bytes: value.offset_bytes,
            length_bytes: u64::from(value.length_bytes),
            group: value.group,
        };
        row.validate()?;
        Ok(row)
    }
}
impl StoredSyncPosition {
    fn to_protobuf(&self) -> Result<mpb::StoredSyncPosition> {
        Ok(mpb::StoredSyncPosition {
            sequence: self.seq,
            position: Some(super::records::position_to_proto(&self.position)?),
        })
    }
    fn from_protobuf(value: mpb::StoredSyncPosition) -> Result<Self> {
        Ok(Self {
            seq: value.sequence,
            position: super::records::position_from_proto(&required(
                value.position,
                "stored sync position",
            )?)?,
        })
    }
}
codec!(StoredSyncPosition, mpb::StoredSyncPosition);
impl PolicyPublication {
    fn to_protobuf(&self) -> Result<mpb::PolicyPublication> {
        Ok(mpb::PolicyPublication {
            policy: Some(super::records::policy_to_proto(&self.policy)),
            device_id: device_to_bytes(self.device),
            sequence: self.seq,
            sealed_epoch_ms: self.time_ms,
        })
    }
    fn from_protobuf(value: mpb::PolicyPublication) -> Result<Self> {
        Ok(Self {
            policy: super::records::policy_from_proto(required(
                value.policy,
                "retention publication policy",
            )?),
            device: device_from_bytes(&value.device_id)?,
            seq: value.sequence,
            time_ms: value.sealed_epoch_ms,
        })
    }
}
codec!(PolicyPublication, mpb::PolicyPublication);
impl Retirement {
    fn to_protobuf(&self) -> Result<mpb::RetirementStateRow> {
        Ok(mpb::RetirementStateRow {
            id: Some(digest_to_proto(&self.id.0)),
            targets: ids_to_proto(&self.targets),
            reason: super::records::reason_to_proto(self.reason),
            pending_since_epoch_ms: self.pending_since_ms,
            grace_ms: self.grace_ms,
            local_drop_margin_ms: self.local_drop_margin_ms,
            store_gc_delay_ms: self.store_gc_delay_ms,
            device_id: device_to_bytes(self.device),
            sequence: self.seq,
            sealed_epoch_ms: self.time_ms,
        })
    }
    fn from_protobuf(value: mpb::RetirementStateRow) -> Result<Self> {
        Ok(Self {
            id: index::RetirementId(digest_from_proto(required(
                value.id.as_ref(),
                "retirement row identity",
            )?)?),
            targets: ids_from_proto(&value.targets)?,
            reason: super::records::reason_from_proto(value.reason)?,
            pending_since_ms: value.pending_since_epoch_ms,
            grace_ms: value.grace_ms,
            local_drop_margin_ms: value.local_drop_margin_ms,
            store_gc_delay_ms: value.store_gc_delay_ms,
            device: device_from_bytes(&value.device_id)?,
            seq: value.sequence,
            time_ms: value.sealed_epoch_ms,
        })
    }
}
codec!(Retirement, mpb::RetirementStateRow);
impl WireValue for Vec<Cancellation> {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(mpb::RetirementCancellationList {
            entries: self
                .iter()
                .map(|entry| mpb::RetirementCancellationEntry {
                    device_id: device_to_bytes(entry.device),
                    sequence: entry.seq,
                    sealed_epoch_ms: entry.time_ms,
                })
                .collect(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        decode_message::<mpb::RetirementCancellationList>(bytes)?
            .entries
            .into_iter()
            .map(|entry| {
                Ok(Cancellation {
                    device: device_from_bytes(&entry.device_id)?,
                    seq: entry.sequence,
                    time_ms: entry.sealed_epoch_ms,
                })
            })
            .collect()
    }
}
impl RetiredVersion {
    fn to_protobuf(&self) -> Result<mpb::RetiredVersion> {
        Ok(mpb::RetiredVersion {
            effect_epoch_ms: self.effect_epoch_ms,
            local_drop_epoch_ms: self.local_drop_epoch_ms,
            store_gc_epoch_ms: self.store_gc_epoch_ms,
        })
    }
    fn from_protobuf(value: mpb::RetiredVersion) -> Result<Self> {
        Ok(Self {
            effect_epoch_ms: value.effect_epoch_ms,
            local_drop_epoch_ms: value.local_drop_epoch_ms,
            store_gc_epoch_ms: value.store_gc_epoch_ms,
        })
    }
}
codec!(RetiredVersion, mpb::RetiredVersion);

impl crate::core::vault::StoreGcObservation {
    fn to_protobuf(&self) -> Result<mpb::StoreGcObservation> {
        Ok(mpb::StoreGcObservation {
            first_seen_epoch_ms: self.first_seen_epoch_ms,
            repacked_epoch_ms: self.repacked_epoch_ms,
            replacements: self
                .replacements
                .iter()
                .map(|name| {
                    name.pack_id()
                        .map(|id| id.to_bytes().to_vec())
                        .ok_or_else(|| {
                            Error::Corrupted("GC replacement must be a canonical pack".into())
                        })
                })
                .collect::<Result<_>>()?,
        })
    }
    fn from_protobuf(value: mpb::StoreGcObservation) -> Result<Self> {
        Ok(Self {
            first_seen_epoch_ms: value.first_seen_epoch_ms,
            repacked_epoch_ms: value.repacked_epoch_ms,
            replacements: value
                .replacements
                .iter()
                .map(|bytes| {
                    Ok(index::ObjectName::pack_slot(index::PackId::from_bytes(
                        bytes,
                    )?))
                })
                .collect::<Result<_>>()?,
        })
    }
}
codec!(
    crate::core::vault::StoreGcObservation,
    mpb::StoreGcObservation
);

pub(in crate::core) fn store_to_proto(store: &StoreConfig) -> Result<mpb::StoreConfig> {
    let kind = match &store.location {
        StoreLocation::Volumes { .. } => {
            return Err(Error::InvalidConfig(
                "Volume groups require the device-local store encoding".into(),
            ));
        }
        StoreLocation::WebDav { endpoint_url } => {
            mpb::store_location::Kind::Webdav(mpb::WebDavLocation {
                endpoint_url: crate::core::storage::validate_webdav_endpoint(endpoint_url)?,
            })
        }
        StoreLocation::Directory { path, cloud_folder } => {
            if !path.is_absolute() {
                return Err(Error::Corrupted(
                    "Directory store path is not absolute".into(),
                ));
            }
            mpb::store_location::Kind::Directory(mpb::DirectoryLocation {
                cloud_folder: *cloud_folder,
                path: path
                    .to_str()
                    .ok_or_else(|| Error::InvalidConfig("Store path must be valid UTF-8".into()))?
                    .into(),
            })
        }
        StoreLocation::S3 {
            bucket,
            region,
            endpoint,
            prefix,
        } => mpb::store_location::Kind::S3(mpb::S3Location {
            bucket: bucket.clone(),
            region: region.clone(),
            endpoint_url: endpoint.clone(),
            prefix: prefix.clone(),
        }),
    };
    Ok(mpb::StoreConfig {
        store_id: store.id.0.to_vec(),
        location: Some(mpb::StoreLocation { kind: Some(kind) }),
        name_encoding: store.name_encoding.id() as i32,
    })
}
pub(in crate::core) fn store_from_proto(store: &mpb::StoreConfig) -> Result<StoreConfig> {
    let mut location = match required(
        required(store.location.as_ref(), "store location")?
            .kind
            .as_ref(),
        "store location kind",
    )? {
        mpb::store_location::Kind::Webdav(webdav) => StoreLocation::WebDav {
            endpoint_url: crate::core::storage::validate_webdav_endpoint(&webdav.endpoint_url)
                .map_err(|_| Error::Corrupted("Invalid WebDAV public collection URL".into()))?,
        },
        mpb::store_location::Kind::Directory(directory) => {
            if !std::path::Path::new(&directory.path).is_absolute() {
                return Err(Error::Corrupted(
                    "Directory store path is not absolute".into(),
                ));
            }
            StoreLocation::Directory {
                path: directory.path.clone().into(),
                cloud_folder: directory.cloud_folder,
            }
        }
        mpb::store_location::Kind::S3(s3) => StoreLocation::S3 {
            bucket: s3.bucket.clone(),
            region: s3.region.clone(),
            endpoint: s3.endpoint_url.clone(),
            prefix: s3.prefix.clone(),
        },
    };
    location.detect_cloud_folder();
    let name_encoding = crate::core::ObjectNameEncoding::try_from(store.name_encoding as u32)
        .map_err(|_| Error::Unsupported("Unknown store object-name encoding".into()))?;
    Ok(StoreConfig {
        credential_ref: None,
        creation_layout: None,
        id: index::StoreId(crate::core::helpers::try_bytes_into(&store.store_id)?),
        location,
        name_encoding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;

    #[test]
    fn gc_observation_can_persist_a_pack_identity() -> Result<()> {
        let pack =
            index::PackId::new(DeviceKey::from_seed(&[7; 32])?.device_id(), 1, [8; 32], 128)?;
        let name = index::ObjectName::pack_slot(pack);
        let observation = crate::core::vault::StoreGcObservation {
            first_seen_epoch_ms: 1,
            repacked_epoch_ms: Some(2),
            replacements: vec![name],
        };
        let reopened =
            crate::core::vault::StoreGcObservation::decode_wire(&observation.encode_wire()?)?;
        assert_eq!(reopened.replacements, vec![name]);
        Ok(())
    }

    #[test]
    fn store_from_proto_rejects_relative_paths_and_round_trips_unicode() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("資料");
        let store = StoreConfig::new(
            index::StoreId([7; 16]),
            StoreLocation::Directory {
                path: path.clone(),
                cloud_folder: false,
            },
        );
        let proto = store_to_proto(&store)?;
        assert_eq!(store_from_proto(&proto)?.location, store.location);
        for invalid in ["", "a/b"] {
            let mut bad = proto.clone();
            if let Some(mpb::store_location::Kind::Directory(directory)) =
                &mut bad.location.as_mut().unwrap().kind
            {
                directory.path = invalid.into();
            }
            assert!(matches!(store_from_proto(&bad), Err(Error::Corrupted(_))));
            let invalid_store = StoreConfig::new(
                index::StoreId([7; 16]),
                StoreLocation::Directory {
                    path: invalid.into(),
                    cloud_folder: false,
                },
            );
            assert!(matches!(
                store_to_proto(&invalid_store),
                Err(Error::Corrupted(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn secret_rows_parse_without_secret_vec_temporaries_and_reject_partial_fields() -> Result<()> {
        let identity = Identity {
            vault_id: index::VaultId([1; 16]),
            genesis_key_epoch: KeyEpoch([1; 32]),
            trust_anchor: index::TrustAnchor {
                vault_id: index::VaultId([1; 16]),
                genesis_device: DeviceKey::from_seed(&[2; 32])?.device_id(),
                genesis_hash: [3; 32],
            },
            device_seed: [4; 32],
            device_name: "synthetic identity".into(),
        };
        let mut encoded = Zeroizing::new(identity.encode_wire()?);
        let restored = Identity::decode_wire(&encoded)?;
        assert!(restored.device_seed == identity.device_seed);
        assert_eq!(restored.device_name, identity.device_name);
        // LocalDeviceIdentity is closed in format 1: unknown fields are rejected.
        let mut with_unknown = Zeroizing::new(encoded.to_vec());
        with_unknown.extend_from_slice(&[0xa0, 0x06, 7]);
        assert!(Identity::decode_wire(&with_unknown).is_err());
        encoded.extend_from_slice(&[0x1a, 0x20, 1]);
        assert!(Identity::decode_wire(&encoded).is_err());
        let row = EpochKeyRow {
            epoch: KeyEpoch::for_key(&[5; 32]),
            key_secret: Zeroizing::new([5; 32]),
        };
        let mut encoded = Zeroizing::new(row.encode_wire()?);
        let restored = EpochKeyRow::decode_wire(&encoded)?;
        assert!(restored.key_secret == row.key_secret);
        encoded.extend_from_slice(&[0x12, 0x1f]);
        assert!(EpochKeyRow::decode_wire(&encoded).is_err());
        assert!(EpochKeyRow::decode_wire(&[5; 32]).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod golden_row_tests {
    use super::*;

    #[test]
    fn public_metadata_vectors_match_domain_row_codecs() -> Result<()> {
        let bytes = include_bytes!("../../../tests/core/vectors/segment-meta.pb");
        let meta = SegmentMeta {
            epoch: KeyEpoch([0; 32]),
            prev: None,
            hash: [0x44; 32],
            len: 123,
            time_ms: 1_700_000_000_000,
            deps: vec![],
            batch: None,
            format: 1,
        };
        assert_eq!(meta.encode_wire()?, bytes);
        assert_eq!(SegmentMeta::decode_wire(bytes)?, meta);
        for format in [0, 2, 99] {
            let mut changed = meta.to_protobuf()?;
            changed.format = format;
            assert!(SegmentMeta::decode_wire(&changed.encode_to_vec()).is_err());
        }
        let bytes = include_bytes!("../../../tests/core/vectors/pack-locator-value.pb");
        let locator = PackLocatorValue {
            pack_length_bytes: 100,
            offset_bytes: 20,
            length_bytes: 30,
            group: 0,
        };
        assert_eq!(locator.encode_range()?, bytes);
        let restored = PackLocatorValue::decode_range(bytes, 100)?;
        assert_eq!(restored.pack_length_bytes, 100);
        assert_eq!(restored.offset_bytes, 20);
        assert_eq!(restored.length_bytes, 30);
        let oversized = PackLocatorValue {
            pack_length_bytes: u64::from(u32::MAX) + 1,
            offset_bytes: 0,
            length_bytes: u64::from(u32::MAX) + 1,
            group: 0,
        };
        assert!(oversized.encode_range().is_err());
        assert!(
            PackLocatorValue::decode_range(&[0x18, 0x80, 0x80, 0x80, 0x80, 0x10], 100).is_err()
        );
        for (offset_bytes, length_bytes) in [(20, 0), (99, 2), (u64::MAX, 1)] {
            let malformed = mpb::PackLocatorValue {
                offset_bytes,
                length_bytes,
                group: 0,
            };
            assert!(PackLocatorValue::decode_range(&malformed.encode_to_vec(), 100).is_err());
        }
        Ok(())
    }
}

#[cfg(test)]
mod local_frontier_tests {
    use super::*;

    #[test]
    fn local_frontier_sequences_use_uint64_varints() -> Result<()> {
        for (value, encoded_len) in [(1, 47), (127, 47), (128, 49), (1 << 48, 59), (u64::MAX, 65)] {
            let frontier = FrontierEntry {
                seq: value,
                hash: [17; 32],
                applied_seq: value,
                total_bytes: value,
            };
            let encoded = frontier.encode_wire()?;
            assert_eq!(encoded.len(), encoded_len);
            assert_eq!(FrontierEntry::decode_wire(&encoded)?, frontier);
        }
        Ok(())
    }
}
