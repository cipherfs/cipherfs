//! Original-input regression tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::core::index::ImportOutcome;
use crate::core::wire::{HashedBytes, generated as proto};
use prost::Message;

fn append_unknown_variant_field(body: &[u8], unknown_field: &[u8]) -> Vec<u8> {
    let mut remaining = body;
    let tag = prost::encoding::decode_varint(&mut remaining).unwrap();
    let tag_length = body.len() - remaining.len();
    let length = usize::try_from(prost::encoding::decode_varint(&mut remaining).unwrap()).unwrap();
    assert_eq!(tag & 7, 2);
    assert!(matches!(tag >> 3, 1 | 65));
    assert_eq!(length, remaining.len());
    // Preserve the variant key and every original inner byte; only its length changes.
    let mut output = body[..tag_length].to_vec();
    prost::encoding::encode_varint(
        u64::try_from(length + unknown_field.len()).unwrap(),
        &mut output,
    );
    output.extend_from_slice(remaining);
    output.extend_from_slice(unknown_field);
    output
}

fn enroll(path: &std::path::Path, owner: &Vault) -> Vault {
    let pending = PendingDevice::new("original-input-reader").unwrap();
    let bundle = owner.enroll_device(&pending.request().unwrap()).unwrap();
    pending
        .complete(
            path,
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap()
}

fn import_all(source: &Vault, target: &Vault) {
    for (_, bytes) in source.export_segments_since(&[]).unwrap() {
        target.import_segment(&bytes).unwrap();
    }
}

#[test]
fn version_original_at_the_checkpoint_bound_survives_and_one_extra_byte_rejects() {
    use crate::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES as LIMIT;

    let directory = tempfile::tempdir().unwrap();
    let publisher = Vault::create(directory.path().join("publisher"), "pw").unwrap();
    let reader = enroll(&directory.path().join("reader"), &publisher);
    import_all(&publisher, &reader);
    let frontier = reader
        .local_frontier()
        .unwrap()
        .iter()
        .map(|reference| (reference.device, reference.seq))
        .collect::<Vec<_>>();
    publisher.write_file("oversized-body", b"").unwrap();
    let (_, wire) = publisher
        .export_segments_since(&frontier)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let inner = publisher.lock_inner().unwrap();
    let header = segment::peek_header(&wire).unwrap();
    let index_key = inner.index_keys.get(&header.epoch).unwrap();
    let mut authored = inner.decode_index_segment(&wire, index_key).unwrap();
    let ordinal = authored
        .records
        .iter()
        .position(|record| matches!(record, IndexRecord::Version(_)))
        .unwrap();
    let body =
        proto::IndexRecordBody::decode(authored.record_body(ordinal).unwrap().body()).unwrap();
    let pad = |segment: &mut Segment, bytes: usize| {
        let mut body = body.clone();
        let Some(proto::index_record_body::Kind::Version(version)) = body.kind.as_mut() else {
            panic!("Expected version record");
        };
        prost::encoding::encode_key(100, prost::encoding::WireType::LengthDelimited, version);
        prost::encoding::encode_varint(bytes as u64, version);
        version.resize(version.len() + bytes, 0);
        segment.record_bodies[ordinal] = HashedBytes::new(body.encode_to_vec());
        segment.records[ordinal] = crate::core::wire::records::decode_record_with_file(
            &segment.record_bodies[ordinal],
            header.device,
            crate::core::wire::VersionFile::Key(inner.db.object_identity_key().unwrap()),
            &crate::core::index::manifest::NoPages,
        )
        .unwrap();
    };
    let contribution_size = |segment: &Segment| {
        crate::core::index::checkpoint::Contribution::original_record_contribution_encoded_len(
            segment,
            ordinal as u32,
            44,
        )
        .unwrap()
    };
    pad(&mut authored, LIMIT);
    let padding = 2 * LIMIT - contribution_size(&authored);
    pad(&mut authored, padding + 1);
    assert_eq!(contribution_size(&authored), LIMIT + 1);
    let oversized = segment::encode(&authored, index_key, inner.device().unwrap()).unwrap();
    pad(&mut authored, padding);
    assert_eq!(contribution_size(&authored), LIMIT);
    let boundary = segment::encode(&authored, index_key, inner.device().unwrap()).unwrap();
    let expected = authored.record_body(ordinal).unwrap().body().to_vec();
    drop(inner);

    let before = reader.local_frontier().unwrap();
    assert!(matches!(
        reader.import_segment(&oversized),
        Err(Error::OriginalContributionTooLarge { .. })
    ));
    assert_eq!(reader.local_frontier().unwrap(), before);
    assert_eq!(
        reader.import_segment(&boundary).unwrap(),
        ImportOutcome::Imported
    );
    let input = reader
        .checkpoint_version_contribution(
            crate::core::index::SegmentRef {
                device: header.device,
                seq: header.seq,
                hash: segment::segment_hash(&boundary),
            },
            ordinal as u32,
        )
        .unwrap();
    let retained = proto::IndexRecord::decode(input.value()).unwrap();
    assert_eq!(retained.body, expected);
    assert!(reader.finality_head().unwrap().is_none());
}

#[test]
fn unknown_record_fields_survive_import_reopen_and_log_relay() {
    let directory = tempfile::tempdir().unwrap();
    let publisher = Vault::create(directory.path().join("publisher"), "pw").unwrap();
    let reader_path = directory.path().join("reader");
    let reader = enroll(&reader_path, &publisher);
    let receiver = enroll(&directory.path().join("receiver"), &publisher);
    import_all(&publisher, &reader);
    import_all(&publisher, &receiver);
    publisher
        .write_file("unknown-body", b"synthetic content")
        .unwrap();
    let publisher_id = publisher.device_id().unwrap();
    let reader_frontier: Vec<_> = reader
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|reference| (reference.device, reference.seq))
        .collect();
    let (_, original) = publisher
            .export_segments_since(&reader_frontier)
            .unwrap()
            .into_iter()
            .find(|(name, _)| {
                matches!(name, ObjectName::Segment { device, .. } if *device == publisher_id)
            })
            .unwrap();
    let inner = publisher.lock_inner().unwrap();
    let header = segment::peek_header(&original).unwrap();
    let mut authored = inner
        .decode_index_segment(&original, inner.index_keys.get(&header.epoch).unwrap())
        .unwrap();
    let ordinal = authored
        .records
        .iter()
        .position(|record| matches!(record, IndexRecord::Version(_)))
        .unwrap();
    let mut body =
        proto::IndexRecordBody::decode(authored.record_body(ordinal).unwrap().body()).unwrap();
    let Some(proto::index_record_body::Kind::Version(version)) = body.kind.as_mut() else {
        panic!("Expected version record");
    };
    let data = version;
    data.extend_from_slice(&[0xa0, 0x06, 0x2a]);
    let digest = HashedBytes::new(data.clone())
        .derive_blake3("cipherfs version id v1")
        .unwrap();
    let version_body = body.encode_to_vec();
    let version_carrier = HashedBytes::new(version_body.clone());
    authored.records[ordinal] = crate::core::wire::records::decode_record_with_file(
        &version_carrier,
        publisher_id,
        crate::core::wire::VersionFile::Key(inner.db.object_identity_key().unwrap()),
        &crate::core::index::manifest::NoPages,
    )
    .unwrap();
    authored.record_bodies[ordinal] = version_carrier;

    let bytes = segment::encode(
        &authored,
        inner.index_keys.get(&header.epoch).unwrap(),
        inner.device().unwrap(),
    )
    .unwrap();
    let authored_hash = segment::segment_hash(&bytes);

    let policy = IndexRecord::RetentionPolicy(crate::core::RetentionPolicy::default());
    let policy_body = append_unknown_variant_field(
        crate::core::index::encode_record_body(&policy, publisher_id)
            .unwrap()
            .body(),
        &[0xa0, 0x06, 0x2c],
    );
    let mut policy_seg = authored.clone();
    policy_seg.seq += 1;
    policy_seg.prev = Some(authored_hash);
    policy_seg.records = vec![policy];
    policy_seg.record_bodies = vec![HashedBytes::new(policy_body.clone())];
    policy_seg.record_commits = vec![crate::core::index::RecordCommit {
        commit_time_ms: authored.time_ms,
    }];
    policy_seg.causality.authority.sequence = policy_seg
        .causality
        .authority
        .previous
        .map_or(0, |previous| previous.authority_seq)
        + 1;
    let policy_bytes = segment::encode(
        &policy_seg,
        inner.index_keys.get(&header.epoch).unwrap(),
        inner.device().unwrap(),
    )
    .unwrap();
    drop(inner);
    assert_eq!(
        reader.import_segment(&bytes).unwrap(),
        ImportOutcome::Imported
    );
    assert_eq!(
        reader.import_segment(&policy_bytes).unwrap(),
        ImportOutcome::Imported
    );
    drop(reader);
    let reader = Vault::open(&reader_path, "pw").unwrap();
    let reference = reader
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|p| p.device == publisher_id)
        .unwrap();
    let retained = |vault: &Vault| {
        let inner = vault.lock_inner().unwrap();
        let tx = inner.db.read().unwrap();
        let version_id = crate::core::index::VersionId(digest.as_bytes().try_into().unwrap());
        let version = tx.retained_version(&version_id).unwrap().unwrap();
        assert_eq!(version.original_record_body.body(), version_body.as_slice());
        assert!(
            tx.all_sealed::<apply::IndexEvent>(Table::AuthorityInputs)
                .unwrap()
                .iter()
                .any(|(_, event)| event.record_body.body() == policy_body.as_slice())
        );
    };
    retained(&reader);
    let (_, forwarded_version) = reader
        .segment(&publisher_id, reference.seq - 1)
        .unwrap()
        .unwrap();
    assert_eq!(forwarded_version, bytes);
    let (_, forwarded_policy) = reader
        .segment(&publisher_id, reference.seq)
        .unwrap()
        .unwrap();
    assert_eq!(forwarded_policy, policy_bytes);
    import_all(&reader, &receiver);
    assert_eq!(
        receiver
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|p| p.device == publisher_id)
            .unwrap(),
        reference
    );
    retained(&receiver);
    let (_, forwarded_again) = receiver
        .segment(&publisher_id, reference.seq - 1)
        .unwrap()
        .unwrap();
    assert_eq!(forwarded_again, bytes);
    let (_, forwarded_policy_again) = receiver
        .segment(&publisher_id, reference.seq)
        .unwrap()
        .unwrap();
    assert_eq!(forwarded_policy_again, policy_bytes);
    receiver
        .add_content_source(publisher.cached_ciphertext_source().unwrap())
        .unwrap();
    assert_eq!(
        receiver.read_file("unknown-body").unwrap(),
        b"synthetic content"
    );
    reader.fsck(true).unwrap();
    receiver.fsck(true).unwrap();
}

#[test]
fn identical_concurrent_versions_preserve_signed_origins_during_log_replay() {
    let dir = tempfile::tempdir().unwrap();
    let a = Vault::create(dir.path().join("a"), "pw").unwrap();
    a.write_file("base", b"same content and parent").unwrap();
    let b = enroll(&dir.path().join("b"), &a);
    import_all(&a, &b);
    import_all(&b, &a);
    let reader = enroll(&dir.path().join("reader"), &a);
    import_all(&a, &reader);
    import_all(&b, &reader);
    reader.write_file("offline", b"keep local branch").unwrap();
    let unpublished = reader.unpublished_count().unwrap();
    let local_reader = enroll(&dir.path().join("local-reader"), &a);
    import_all(&a, &local_reader);
    import_all(&b, &local_reader);
    let file = a.get_file_info("base").unwrap().file;
    local_reader.move_file_id(&file, "moved").unwrap();
    let local_unpublished = local_reader.unpublished_count().unwrap();
    a.move_file_id(&file, "moved").unwrap();
    b.move_file_id(&file, "moved").unwrap();
    assert_eq!(
        a.head("moved").unwrap().version,
        b.head("moved").unwrap().version
    );
    import_all(&b, &a);
    let version = a.head("moved").unwrap().version;
    import_all(&a, &reader);
    import_all(&b, &reader);
    assert_eq!(reader.head("moved").unwrap().version, version);
    assert_eq!(reader.read_file("offline").unwrap(), b"keep local branch");
    assert_eq!(reader.unpublished_count().unwrap(), unpublished);
    import_all(&a, &local_reader);
    import_all(&b, &local_reader);
    assert_eq!(
        local_reader.version_info(&version).unwrap().origin_device,
        local_reader.device_id().unwrap()
    );
    assert_eq!(local_reader.unpublished_count().unwrap(), local_unpublished);
    reader.fsck(true).unwrap();
    local_reader.fsck(true).unwrap();
}
