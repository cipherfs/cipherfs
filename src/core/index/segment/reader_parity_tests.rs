//! Emit shared wire inputs and test native decoding before independent replay.

use super::*;
use crate::core::format::StoreDescriptor;
use crate::core::index::{ObjectIdentity, ObjectName, SourceBase, container};
use crate::core::storage::VaultConfig;
use crate::core::wire::metadata_generated::LocalPasswordUnlock;
use std::path::Path;

fn fixture_segment(key: &DeviceKey) -> Segment {
    Segment {
        format: crate::core::wire::LOCAL_MAX_FORMAT,
        vault_id: VaultId([7; 16]),
        device: key.device_id(),
        seq: 1,
        prev: None,
        epoch: KeyEpoch([0; 32]),
        time_ms: 1,
        causality: SegmentCausality {
            base: SourceBase::Anchor([7; 32]),
            ..Default::default()
        },
        batch: None,
        records: vec![],
        record_bodies: vec![],
        record_commits: vec![],
    }
}

fn signed_version(
    signer: &DeviceKey,
    segment: &Segment,
    index: &[u8; 32],
    path: &str,
    unit_length: Option<u32>,
) -> Result<Vec<u8>> {
    let version = match unit_length {
        Some(length) => pb::version_body::Version::Content(pb::ContentBody {
            content: Some(pb::content_body::Content::Unit(pb::UnitRef {
                unit_id: Some(values::digest_to_proto(&[8; 32])),
                plaintext_length_bytes: length,
            })),
            ..Default::default()
        }),
        None => pb::version_body::Version::FileTombstone(pb::Empty {}),
    };
    let identity = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [4; 16]);
    let body = pb::VersionBody {
        namespace_kind: 1,
        object_key: identity.wire_key()?.to_vec(),
        path: path.into(),
        version: Some(version),
        ..Default::default()
    }
    .encode_to_vec();
    sign_version_body(signer, segment, index, body)
}

fn sign_version_body(
    signer: &DeviceKey,
    segment: &Segment,
    index: &[u8; 32],
    body: Vec<u8>,
) -> Result<Vec<u8>> {
    let record = pb::IndexRecordBody {
        kind: Some(pb::index_record_body::Kind::Version(body)),
    };
    encode_raw_record_bodies_for_test(
        segment,
        &[HashedBytes::new(record.encode_to_vec())],
        index,
        signer,
    )
}

fn signed_version_boundaries(root: &Path, signer: &DeviceKey, index: &[u8; 32]) -> Result<()> {
    let source = fixture_segment(signer);
    let component = "漢".repeat(255);
    assert_eq!(component.len(), 765);
    let mut parts = vec![component.clone(); 16];
    parts.push("b".repeat(32));
    let path = parts.join("/");
    assert_eq!(path.len(), 12_288);
    for (label, path, length) in [
        ("path", path, None),
        ("component", component, None),
        ("unit", "content".into(), Some(16 * 1024 * 1024)),
    ] {
        for delta in 0..=1 {
            let mut path = path.clone();
            let length = length.map(|length| length + delta);
            if length.is_none() && delta == 1 {
                path.push('b');
            }
            let wire = signed_version(signer, &source, index, &path, length)?;
            verify_signature(&wire)?;
            assert_eq!(decode(&wire, index).is_ok(), delta == 0, "{label} {delta}");
            std::fs::write(root.join(format!("{label}-{delta}.cfs")), wire)?;
        }
    }
    Ok(())
}

fn checkpoint_contribution_boundaries(
    root: &Path,
    signer: &DeviceKey,
    index: &[u8; 32],
) -> Result<()> {
    use crate::core::index::checkpoint::{CONTRIBUTION_ADMISSION_MAX_BYTES, Contribution};
    use prost::encoding::{WireType, encode_key, encode_varint};

    let version = pb::VersionBody {
        namespace_kind: 1,
        object_key: ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [4; 16])
            .wire_key()?
            .to_vec(),
        path: "checkpoint-boundary".into(),
        version: Some(pb::version_body::Version::FileTombstone(pb::Empty {})),
        ..Default::default()
    }
    .encode_to_vec();
    let retirement = pb::RetirementBody {
        device_id: values::device_to_bytes(signer.device_id()),
        pending_since_epoch_ms: 1,
        targets: vec![values::digest_to_proto(&[7; 32])],
        reason: 1,
    }
    .encode_to_vec();
    let locator = crate::core::index::PackLocator::from_units(
        ObjectName::Pack {
            owner: signer.device_id(),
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
                epoch: KeyEpoch([0; 32]),
                subtree: crate::core::index::SubtreeId::ROOT,
            },
        )],
    );
    let body = crate::core::index::encode_record_body(
        &IndexRecord::PackLocator(locator),
        signer.device_id(),
    )?;
    let Some(pb::index_record_body::Kind::PackLocator(locator)) =
        pb::IndexRecordBody::decode(body.body())
            .map_err(|_| Error::Corrupted("Invalid fixture locator".into()))?
            .kind
    else {
        return Err(Error::Corrupted("Missing fixture locator".into()));
    };
    let locator = locator.encode_to_vec();
    let limit = CONTRIBUTION_ADMISSION_MAX_BYTES;

    for (label, tag, raw, key_bytes, limit) in [
        ("version", 1, version, 44, limit),
        ("retirement", 80, retirement, 44, limit),
        (
            "locator",
            2,
            locator,
            44,
            crate::core::index::MAX_PACK_LOCATOR_RECORD_BYTES,
        ),
    ] {
        let build = |padding: Option<usize>| {
            let mut body = raw.clone();
            if let Some(padding) = padding {
                encode_key(100, WireType::LengthDelimited, &mut body);
                encode_varint(padding as u64, &mut body);
                body.resize(body.len() + padding, 0);
            }
            let mut record = Vec::new();
            encode_key(tag, WireType::LengthDelimited, &mut record);
            encode_varint(body.len() as u64, &mut record);
            record.extend_from_slice(&body);
            HashedBytes::new(record)
        };
        let mut source = fixture_segment(signer);
        let original = build(None);
        source.records.push(crate::core::index::decode_record_body(
            &original,
            signer.device_id(),
        )?);
        // A record contribution carries the record body and the stamp of its
        // two commit fields; the locator keeps its separate record bound.
        let measured = |source: &Segment| {
            if tag == 2 {
                Ok(source.record_body(0)?.body().len())
            } else {
                Contribution::original_record_contribution_encoded_len(source, 0, key_bytes)
            }
        };
        source.record_bodies = vec![build(Some(limit))];
        let padding = 2 * limit - measured(&source)?;
        for delta in [-1, 0, 1] {
            source.record_bodies[0] = build(Some(
                padding.checked_add_signed(delta).ok_or(Error::Aborted)?,
            ));
            assert_eq!(
                measured(&source)?,
                limit.checked_add_signed(delta).ok_or(Error::Aborted)?
            );
            let wire =
                encode_raw_record_bodies_for_test(&source, &source.record_bodies, index, signer)?;
            let decoded = decode(&wire, index);
            if delta <= 0 {
                let accepted = decoded?;
                assert_eq!(accepted.record_body(0)?, &source.record_bodies[0]);
                checkpoint_record_round_trip(&accepted, &wire, index)?;
            } else {
                assert!(decoded.is_err(), "{label}");
            }
            std::fs::write(root.join(format!("checkpoint-{label}-{delta}.cfs")), wire)?;
        }
        if tag != 2 {
            // Verify the contribution encoding length matches admission measurement.
            let full = |source: &Segment| -> Result<usize> {
                Ok(Contribution::encoded_len_for_lengths(
                    key_bytes,
                    Contribution::original_record_input(source, 0)?.len(),
                ))
            };
            source.record_bodies[0] = build(Some(limit));
            let padding = 2 * limit - full(&source)?;
            for delta in [-1, 0] {
                source.record_bodies[0] = build(Some(
                    padding.checked_add_signed(delta).ok_or(Error::Aborted)?,
                ));
                assert_eq!(
                    full(&source)?,
                    limit.checked_add_signed(delta).ok_or(Error::Aborted)?
                );
                let wire = encode_raw_record_bodies_for_test(
                    &source,
                    &source.record_bodies,
                    index,
                    signer,
                )?;
                let accepted = decode(&wire, index)?;
                checkpoint_record_round_trip(&accepted, &wire, index)?;
                let item = crate::core::index::checkpoint_inputs::OriginalContributions::new(
                    &accepted,
                    segment_hash(&wire),
                    wire.len() as u64,
                )
                .nth(1)
                .ok_or_else(|| Error::Corrupted("Missing full-stamp record".into()))??;
                assert_eq!(item.contribution.encoded_len(), measured(&accepted)?);
            }
        }
    }

    // A proof record makes the descriptor the whole signed segment alone.
    // Author lists are closed messages of at most 16,384 entries, so only
    // further large records bring a descriptor to its bound; the proof
    // carrier is written at an ordinary size for the derivation check.
    let mut proof = fixture_segment(signer);
    let record =
        IndexRecord::ReclamationCompleted(crate::core::index::finality::ReclamationCompleted {
            plan: [8; 32],
        });
    proof.record_bodies = vec![crate::core::index::encode_record_body(
        &record,
        signer.device_id(),
    )?];
    proof.records = vec![record];
    proof.causality.listed = vec![SegmentRef {
        device: DeviceKey::from_seed(&[20; 32])?.device_id(),
        seq: 1,
        hash: [5; 32],
    }];
    let wire = encode_raw_record_bodies_for_test(&proof, &proof.record_bodies, index, signer)?;
    let decoded = decode(&wire, index)?;
    checkpoint_descriptor_round_trip(
        &decoded,
        crate::core::index::checkpoint_inputs::descriptor_contribution_encoded_len(
            &proof,
            wire.len() as u64,
        )?,
        &wire,
        index,
    )?;
    std::fs::write(root.join("checkpoint-proof-0.cfs"), wire)?;
    canonical_locator_boundaries(root, signer, index)
}

/// The bounded descriptor of an accepted source seals into one shard.
fn checkpoint_descriptor_round_trip(
    segment: &Segment,
    expected_bytes: usize,
    wire: &[u8],
    index_key: &[u8; 32],
) -> Result<()> {
    use crate::core::index::checkpoint::{
        CONTRIBUTION_ADMISSION_MAX_BYTES, ContributionKind, ShardLimits, open_shard, seal_shard,
    };
    use crate::core::index::checkpoint_inputs::OriginalContributions;

    let descriptor = OriginalContributions::new(segment, segment_hash(wire), wire.len() as u64)
        .with_original_source(wire)
        .next()
        .ok_or_else(|| Error::Corrupted("Missing checkpoint fixture descriptor".into()))??;
    assert_eq!(descriptor.kind, ContributionKind::SegmentDescriptors);
    assert!(expected_bytes <= CONTRIBUTION_ADMISSION_MAX_BYTES);
    assert_eq!(descriptor.contribution.encoded_len(), expected_bytes);
    let limits = ShardLimits::default();
    let input = descriptor.contribution;
    let shard = seal_shard(
        segment.vault_id,
        ContributionKind::SegmentDescriptors,
        segment.epoch,
        index_key,
        std::slice::from_ref(&input),
        limits,
    )?;
    assert_eq!(
        open_shard(
            segment.vault_id,
            ContributionKind::SegmentDescriptors,
            index_key,
            &shard,
            limits
        )?,
        (segment.epoch, vec![input])
    );
    Ok(())
}

fn checkpoint_record_round_trip(
    segment: &Segment,
    wire: &[u8],
    index_key: &[u8; 32],
) -> Result<()> {
    use crate::core::index::checkpoint::{ShardLimits, open_shard, seal_shard};
    use crate::core::index::checkpoint_inputs::{ClassifiedContribution, OriginalContributions};

    let mut inputs = OriginalContributions::new(segment, segment_hash(wire), wire.len() as u64);
    let _descriptor = inputs
        .next()
        .ok_or_else(|| Error::Corrupted("Missing checkpoint fixture descriptor".into()))??;
    let ClassifiedContribution { kind, contribution } = inputs
        .next()
        .ok_or_else(|| Error::Corrupted("Missing checkpoint fixture record".into()))??;
    assert!(inputs.next().is_none());
    let input = contribution;
    let limits = ShardLimits::default();
    let shard = seal_shard(
        segment.vault_id,
        kind,
        segment.epoch,
        index_key,
        std::slice::from_ref(&input),
        limits,
    )?;
    let (opened_epoch, restored) = open_shard(segment.vault_id, kind, index_key, &shard, limits)?;
    assert_eq!(opened_epoch, segment.epoch);
    assert_eq!(restored, [input]);
    assert_eq!(
        restored[0].record_input()?.body.as_slice(),
        segment.record_body(0)?.body()
    );
    Ok(())
}

fn canonical_locator_boundaries(root: &Path, signer: &DeviceKey, index: &[u8; 32]) -> Result<()> {
    use crate::core::index::MAX_PACK_LOCATOR_RECORD_BYTES as LIMIT;
    const FIRST_LEN: u64 = 1 << 21;
    let make_group = |position: u64, offset_bytes: u64, ciphertext_length_bytes: u64| {
        let mut identity = [1; 32];
        identity[..8].copy_from_slice(&position.to_be_bytes());
        pb::PackUnitGroup {
            scheme: 1,
            key_epoch: Some(values::epoch_to_proto(KeyEpoch([0; 32]))),
            subtree_id: Some(identity[..16].to_vec()),
            units: vec![pb::PackUnit {
                unit_id: Some(values::digest_to_proto(&identity)),
                offset_bytes,
                ciphertext_length_bytes,
            }],
        }
    };
    let sample_group = make_group(1, FIRST_LEN, 127);
    let group_size = sample_group.encoded_len();
    let group_bytes = 1 + prost::length_delimiter_len(group_size) + group_size;
    let first_group = make_group(0, 0, FIRST_LEN);
    let first_size = first_group.encoded_len();
    let first_bytes = 1 + prost::length_delimiter_len(first_size) + first_size;
    let mut locator = pb::PackLocator {
        slot: 1,
        hash: Some(values::digest_to_proto(&[7; 32])),
        length_bytes: FIRST_LEN,
        groups: Vec::new(),
    };
    let header_bytes = 1 + prost::length_delimiter_len(LIMIT) + locator.encoded_len() + first_bytes;
    let tail_count = (LIMIT - header_bytes) / group_bytes;
    let remainder = LIMIT - header_bytes - tail_count * group_bytes;
    assert!(remainder < tail_count);
    locator.groups.push(first_group);
    let mut offset = FIRST_LEN;
    for index in 0..tail_count as u64 {
        let length = if (index as usize) < remainder {
            128
        } else {
            127
        };
        locator.groups.push(make_group(index + 1, offset, length));
        offset += length;
    }
    locator.length_bytes = offset;
    let mut record = pb::IndexRecordBody {
        kind: Some(pb::index_record_body::Kind::PackLocator(locator)),
    };
    let source = fixture_segment(signer);
    for delta in 0..=1 {
        assert_eq!(record.encoded_len(), LIMIT + delta);
        let raw = HashedBytes::new(record.encode_to_vec());
        let wire =
            encode_raw_record_bodies_for_test(&source, std::slice::from_ref(&raw), index, signer)?;
        let decoded = decode(&wire, index);
        if delta == 0 {
            let accepted = decoded?;
            assert_eq!(accepted.record_body(0)?, &raw);
            checkpoint_record_round_trip(&accepted, &wire, index)?;
        } else {
            assert!(decoded.is_err());
        }
        std::fs::write(
            root.join(format!("checkpoint-locator-canonical-{delta}.cfs")),
            wire,
        )?;
        if let Some(pb::index_record_body::Kind::PackLocator(locator)) = &mut record.kind {
            let bump_index = 1 + remainder;
            locator.groups[bump_index].units[0].ciphertext_length_bytes = 128;
            for group in &mut locator.groups[bump_index + 1..] {
                group.units[0].offset_bytes += 1;
            }
            locator.length_bytes += 1;
        }
    }
    Ok(())
}

fn retired_content_field_vectors(root: &Path, signer: &DeviceKey, index: &[u8; 32]) -> Result<()> {
    use prost::encoding::{WireType, encode_key, encode_varint};

    let source = fixture_segment(signer);
    let identity = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [4; 16]);
    for (label, in_unit, tag, accepts) in [
        ("content-new", false, 100, true),
        ("unit-new", true, 100, false),
    ] {
        let mut unit = pb::UnitRef {
            unit_id: Some(values::digest_to_proto(&[8; 32])),
            plaintext_length_bytes: 1,
        }
        .encode_to_vec();
        if in_unit {
            encode_key(tag, WireType::Varint, &mut unit);
            encode_varint(1, &mut unit);
        }

        let mut content = Vec::new();
        encode_key(17, WireType::LengthDelimited, &mut content);
        encode_varint(unit.len() as u64, &mut content);
        content.extend_from_slice(&unit);
        if !in_unit {
            encode_key(tag, WireType::Varint, &mut content);
            encode_varint(1, &mut content);
        }

        let mut body = pb::VersionBody {
            namespace_kind: 1,
            object_key: identity.wire_key()?.to_vec(),
            path: "content".into(),
            ..Default::default()
        }
        .encode_to_vec();
        encode_key(16, WireType::LengthDelimited, &mut body);
        encode_varint(content.len() as u64, &mut body);
        body.extend_from_slice(&content);
        let wire = sign_version_body(signer, &source, index, body)?;
        verify_signature(&wire)?;
        assert_eq!(decode(&wire, index).is_ok(), accepts, "{label}");
        std::fs::write(root.join(format!("retired-{label}.cfs")), wire)?;
    }
    Ok(())
}

fn segment_container_boundaries(root: &Path, signer: &DeviceKey, index: &[u8; 32]) -> Result<()> {
    use prost::encoding::{WireType, encode_key, encode_varint};

    let mut source = fixture_segment(signer);
    let identity = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [4; 16]);
    let base_version = pb::VersionBody {
        namespace_kind: 1,
        object_key: identity.wire_key()?.to_vec(),
        path: "pad".into(),
        version: Some(pb::version_body::Version::FileTombstone(pb::Empty {})),
        ..Default::default()
    }
    .encode_to_vec();
    let padded_record = |padding: usize| -> HashedBytes {
        let mut body = base_version.clone();
        encode_key(100, WireType::LengthDelimited, &mut body);
        encode_varint(padding as u64, &mut body);
        body.resize(body.len() + padding, 0);
        let record = pb::IndexRecordBody {
            kind: Some(pb::index_record_body::Kind::Version(body)),
        };
        HashedBytes::new(record.encode_to_vec())
    };
    let payload_length = MAX_SEGMENT_BYTES - SEGMENT_HEADER_BYTES - TAG_BYTES - SIGNATURE_BYTES;
    let fixed = padded_record(7_000_000);
    let mut pad_last = 3_000_000usize;
    let mut records = vec![
        fixed.clone(),
        fixed.clone(),
        fixed.clone(),
        fixed,
        padded_record(pad_last),
    ];
    let mut plaintext = payload(&source, &records)?.encode_to_vec();
    pad_last += payload_length - plaintext.len();
    records[4] = padded_record(pad_last);
    plaintext = payload(&source, &records)?.encode_to_vec();
    assert_eq!(plaintext.len(), payload_length);
    let segment = seal_payload(&source, &plaintext, index, signer)?;
    assert_eq!(segment.len(), 33_554_416);
    decode(&segment, index)?;
    let mut sealed = container::encode(&[&segment])?;
    assert_eq!(sealed.len(), 33_554_432);
    assert_eq!(container::decode_sealed(&sealed)?.len(), 1);
    std::fs::write(root.join("container-bytes.cfs"), &sealed)?;
    sealed.push(0);
    assert!(container::decode_sealed(&sealed).is_err());
    let mut segment = segment;
    segment.push(0);
    assert!(decode(&segment, index).is_err());

    let mut entries = Vec::new();
    for seq in 1..=4097 {
        source.seq = seq;
        entries.push(encode(&source, index, signer)?);
    }
    let mut sealed = container::encode(
        &entries[..4096]
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>(),
    )?;
    assert_eq!(container::decode_sealed(&sealed)?.len(), 4096);
    std::fs::write(root.join("container-count.cfs"), &sealed)?;
    let extra = &entries[4096];
    sealed.extend_from_slice(&(extra.len() as u32).to_be_bytes());
    sealed.extend_from_slice(extra);
    assert!(container::decode_sealed(&sealed).is_err());
    std::fs::write(root.join("container-count-over.cfs"), sealed)?;
    Ok(())
}

fn descriptor_and_name_boundaries(root: &Path) -> Result<()> {
    let mut bytes = StoreDescriptor::new(VaultId([7; 16]), Default::default()).to_bytes();
    bytes.resize(65_536, b' ');
    StoreDescriptor::parse(&bytes)?;
    std::fs::write(root.join("descriptor.json"), &bytes)?;
    bytes.push(b' ');
    assert!(StoreDescriptor::parse(&bytes).is_err());

    // The current object-name grammar has no canonical 256-byte name.
    // An exact-limit string reaches the grammar check, whereas an over-limit
    // string fails the framing budget even though both inputs are rejected.
    let name = format!("x/{}", "é".repeat(127));
    assert_eq!(name.len(), 256);
    let diagnostic = |value: &str| {
        ObjectName::parse_checked(value)
            .err()
            .map(|error| error.to_string())
    };
    assert!(diagnostic(&name).is_some_and(|error| !error.contains("size limit")));
    assert!(diagnostic(&format!("{name}x")).is_some_and(|error| error.contains("size limit")));
    std::fs::write(root.join("object-name.txt"), name)?;
    Ok(())
}

fn argon2_boundaries(root: &Path) -> Result<()> {
    for (label, max, baseline) in [
        ("memory", 262_144, [8, 1, 1]),
        ("iterations", 10, [8, 1, 1]),
        ("parallelism", 16, [128, 1, 1]),
    ] {
        for delta in 0..=1 {
            let [mut memory_kib, mut iterations, mut parallelism] = baseline;
            match label {
                "memory" => memory_kib = max + delta,
                "iterations" => iterations = max + delta,
                _ => parallelism = max + delta,
            }
            let wire = LocalPasswordUnlock {
                kdf: Some(mpb::KdfParameters {
                    algorithm: 1,
                    salt: vec![3; 16],
                    parameters: Some(mpb::kdf_parameters::Parameters::Argon2id(
                        mpb::Argon2idParameters {
                            memory_kib,
                            iterations,
                            parallelism,
                            output_length_bytes: 32,
                            version: 0x13,
                        },
                    )),
                }),
                wrap: Some(pb::AeadCiphertext {
                    algorithm: 1,
                    nonce: vec![4; 24],
                    ciphertext: vec![5; 16],
                }),
            };
            let bytes = wire.encode_to_vec();
            assert_eq!(VaultConfig::from_password_source(wire).is_ok(), delta == 0);
            std::fs::write(root.join(format!("argon2-{label}-{delta}.pb")), bytes)?;
        }
    }
    Ok(())
}

#[test]
fn format_boundary_reader_parity_fixture() -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_BOUNDARY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| scratch.path().join("boundaries"));
    std::fs::create_dir(&root)?;
    let signer = DeviceKey::from_seed(&[19; 32])?;
    let index = index_key(&[3; 32]);
    std::fs::write(root.join("index-key.bin"), index.as_slice())?;
    signed_version_boundaries(&root, &signer, &index)?;
    checkpoint_contribution_boundaries(&root, &signer, &index)?;
    retired_content_field_vectors(&root, &signer, &index)?;
    segment_container_boundaries(&root, &signer, &index)?;
    descriptor_and_name_boundaries(&root)?;
    argon2_boundaries(&root)
}

/// Measure a historical segment referenced only by surviving Entries.
/// Charge the descriptor once, including its key and shard field framing.
#[test]
#[allow(clippy::print_stderr)]
fn historical_source_context_round_trip() -> Result<()> {
    use crate::core::index::checkpoint::Contribution;
    use crate::core::index::checkpoint_inputs::OriginalContributions;

    fn cost(input: &Contribution) -> usize {
        let length = pb::CheckpointContribution {
            key: input.key().to_vec(),
            value: input.value().to_vec(),
        }
        .encoded_len();
        1 + prost::length_delimiter_len(length) + length
    }

    let signer = DeviceKey::from_seed(&[19; 32])?;
    let index = [42; 32];
    for count in [1u8, 100] {
        let mut source = fixture_segment(&signer);
        for seed in 20..30 {
            source.causality.listed.push(SegmentRef {
                device: DeviceKey::from_seed(&[seed; 32])?.device_id(),
                seq: 1,
                hash: [seed; 32],
            });
        }
        source
            .causality
            .listed
            .sort_by_key(|reference| reference.device);
        for ordinal in 0..count {
            let wire = signed_version(
                &signer,
                &fixture_segment(&signer),
                &index,
                &format!("{ordinal:040x}"),
                Some(100),
            )?;
            let single = decode(&wire, &index)?;
            source.records.push(single.records[0].clone());
            source.record_bodies.push(single.record_body(0)?.clone());
            source.record_commits.push(RecordCommit {
                commit_time_ms: u64::from(ordinal) + 1,
            });
        }
        source.time_ms = u64::from(count);
        let wire =
            encode_raw_record_bodies_for_test(&source, &source.record_bodies, &index, &signer)?;
        let segment = decode(&wire, &index)?;
        let mut inputs =
            OriginalContributions::new(&segment, segment_hash(&wire), wire.len() as u64);
        let descriptor = inputs
            .next()
            .ok_or_else(|| Error::Corrupted("Missing historical source".into()))??
            .contribution;
        let mut shared = cost(&descriptor);
        for _ in 0..count {
            let item = inputs
                .next()
                .ok_or_else(|| Error::Corrupted("Missing historical entry".into()))??;
            shared += cost(&item.contribution);
        }
        assert!(inputs.next().is_none());
        eprintln!("entries={count} shared={shared}");
    }
    Ok(())
}
