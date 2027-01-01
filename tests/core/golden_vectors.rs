//! Fixed public wire vectors. Synthetic secret inputs stay in guarded test buffers.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use cipherfs::core::{
    Cipher, Digest, EncryptionAlgorithm, HashAlgorithm, ObjectName, PublicKey, PublicKeyAlgorithm,
    Signature, SignatureAlgorithm, VersionId, XChaCha20Cipher,
    crypto::DeviceKey,
    index::{self, IndexRecord, KeyEpoch, Segment, VaultId, VersionBody, VersionRecord},
    wire::{HashedBytes, SignedBytes, generated as pb, metadata_generated as mpb},
};
use prost::Message;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type PublicVectors = Vec<(&'static str, Vec<u8>)>;

#[derive(Clone, PartialEq, Message)]
struct LocalUnlockSourceVector {
    #[prost(oneof = "local_unlock_source_vector::Source", tags = "1, 2, 3")]
    source: Option<local_unlock_source_vector::Source>,
}

mod local_unlock_source_vector {
    use super::LocalPasswordUnlockVector;
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Source {
        #[prost(message, tag = "1")]
        Password(LocalPasswordUnlockVector),
        #[prost(bytes, tag = "2")]
        Recovery(Vec<u8>),
        #[prost(bytes, tag = "3")]
        Symmetric(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, Message)]
struct LocalPasswordUnlockVector {
    #[prost(message, optional, tag = "1")]
    kdf: Option<mpb::KdfParameters>,
    #[prost(message, optional, tag = "2")]
    wrap: Option<pb::AeadCiphertext>,
}

fn algorithm_values() -> String {
    format!(
        concat!(
            "b3-0000000000000000000000000000000000000000000000000000\n",
            "ed25519-0000000000000000000000000000000000000000000000000000\n",
            "x-wing-{}\n",
            "ed25519-0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n",
            "00000000000000000000000000\n",
        ),
        "0".repeat(1946),
    )
}
const OBJECT_NAMES: &str = concat!(
    "i/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000001-b3-0000000000000000000000000000000000000000000000000000-00000001\n",
    "i/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000001-0000000000000002-b3-0000000000000000000000000000000000000000000000000000-000003e8\n",
    "p/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000001-b3-0000000000000000000000000000000000000000000000000000-00000001\n",
    "r/0/b3-0000000000000000000000000000000000000000000000000000-00000001\n",
    "u/b3-0000000000000000000000000000000000000000000000000000-000000b8\n",
    "s/00000000000000000000000004\n",
);

#[allow(clippy::unwrap_used)]
fn signer() -> DeviceKey {
    let synthetic_seed = Zeroizing::new([0x61; 32]);
    DeviceKey::from_seed(&synthetic_seed).unwrap()
}

fn synthetic_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0x72; 32])
}

fn fixture_object_key() -> cipherfs::core::Result<index::ObjectIdentityKey> {
    index::ObjectIdentityKey::from_master(&synthetic_key())
}

fn digest(bytes: &[u8; 32]) -> pb::Digest {
    pb::Digest {
        algorithm: 1,
        value: bytes.to_vec(),
    }
}

fn version() -> cipherfs::core::Result<VersionRecord> {
    let identity = index::ObjectIdentity::path_from_token(index::EntryKind::File, [0x11; 16]);
    VersionRecord::new_with_identity(
        fixture_object_key()?.file_id(&identity)?,
        vec![VersionId([0x22; 32]), VersionId([0x33; 32])],
        "fixtures/golden-tombstone".into(),
        VersionBody::FileTombstone,
        identity,
    )
}

fn directory_version() -> cipherfs::core::Result<VersionRecord> {
    let identity = index::ObjectIdentity::path_from_token(index::EntryKind::Directory, [0x44; 16]);
    VersionRecord::new_with_identity(
        fixture_object_key()?.file_id(&identity)?,
        vec![],
        "fixtures/golden-directory".into(),
        VersionBody::Directory(Default::default()),
        identity,
    )
}

#[test]
fn format_one_path_record_encoded_sizes() -> TestResult {
    for (record, previous_size, current_size) in
        [(version()?, 142, 126), (directory_version()?, 66, 50)]
    {
        let body_bytes = record.to_protobuf()?;
        assert_eq!(body_bytes.len(), current_size);

        let mut previous = pb::VersionBody::decode(body_bytes.as_slice())?;
        previous.object_key.extend_from_slice(&[0; 16]);
        let previous = previous.encode_to_vec();
        assert_eq!(previous.len(), previous_size);
    }
    Ok(())
}

#[test]
fn format_one_content_version_identity_size_savings() -> TestResult {
    let key = fixture_object_key()?;
    for (identity, path, path_token_growth, expected_savings) in [
        (
            index::ObjectIdentity::path_from_token(index::EntryKind::File, [0x11; 16]),
            "notes.txt",
            16,
            16,
        ),
        (index::ObjectIdentity::object(b"sample object")?, "", 0, 0),
    ] {
        let version = VersionRecord::new_with_identity(
            key.file_id(&identity)?,
            vec![],
            path.into(),
            VersionBody::Content(index::ContentBody {
                size: 0,
                mtime_ns: 0,
                executable: false,
                is_symlink: false,
                subtree: index::SubtreeId::ROOT,
                units: vec![],
                content_type: "application/octet-stream".into(),
                attributes: vec![],
            }),
            identity,
        )?;
        let body_bytes = version.to_protobuf()?;
        let mut previous = pb::VersionBody::decode(body_bytes.as_slice())?;
        previous
            .object_key
            .resize(previous.object_key.len() + path_token_growth, 0);
        // A content body carries no lineage identity at all.
        let Some(pb::version_body::Version::Content(_)) = previous.version.as_ref() else {
            return Err("expected content version".into());
        };
        let previous = previous.encode_to_vec();
        assert_eq!(body_bytes.len() + expected_savings, previous.len());
    }
    Ok(())
}

fn aead_message(
    algorithm: EncryptionAlgorithm,
    body: &[u8],
) -> Result<pb::AeadCiphertext, Box<dyn std::error::Error>> {
    let key = synthetic_key();
    let nonce: Vec<u8> = (0..24).collect();
    let ciphertext = match algorithm {
        EncryptionAlgorithm::XChaCha20Poly1305 => XChaCha20Poly1305::new((&*key).into())
            .encrypt(<&XNonce>::try_from(&nonce[..])?, body)
            .map_err(|_| "synthetic XChaCha encryption failed")?,
    };
    Ok(pb::AeadCiphertext {
        algorithm: algorithm.id() as i32,
        nonce,
        ciphertext,
    })
}

fn segment() -> cipherfs::core::Result<Segment> {
    let key = signer();
    let mut value = Segment {
        causality: cipherfs::core::index::SegmentCausality {
            base: cipherfs::core::index::SourceBase::Anchor([7; 32]),
            ..Default::default()
        },
        format: 1,
        vault_id: VaultId([0x51; 16]),
        device: key.device_id(),
        seq: 1,
        prev: None,
        epoch: KeyEpoch([0; 32]),
        time_ms: 1_700_000_000_000,
        batch: None,
        records: vec![IndexRecord::Version(version()?)],
        record_commits: Vec::new(),
        record_bodies: vec![],
    };
    value.prepare_record_bodies()?;
    Ok(value)
}

fn segment_payload(value: &Segment) -> cipherfs::core::Result<Vec<u8>> {
    let context = pb::SegmentContext {
        previous_hash: None,
        sealed_epoch_ms: value.time_ms,
        batch: None,
        base_anchor: Some(digest(&[7; 32])),
        author_list: vec![],
        authority: None,
    };
    Ok(pb::SegmentPayload {
        context: context.encode_to_vec(),
        records: value
            .record_bodies
            .iter()
            .enumerate()
            .map(|(ordinal, body)| {
                let commit = value.record_commit(ordinal)?;
                Ok(pb::IndexRecord {
                    body: body.body().to_vec(),
                    committed_epoch_ms: commit.commit_time_ms,
                })
            })
            .collect::<cipherfs::core::Result<_>>()?,
    }
    .encode_to_vec())
}

fn signed_frame(mut header: Vec<u8>, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let key = synthetic_key();
    let nonce: Vec<u8> = (0..24).collect();
    let ciphertext = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            <&XNonce>::try_from(&nonce[..])?,
            Payload {
                msg: body,
                aad: &header[..120],
            },
        )
        .map_err(|_| "synthetic container encryption failed")?;
    header.extend_from_slice(&ciphertext);
    header.extend_from_slice(&signer().sign(&header));
    Ok(header)
}

fn fixed_segment_frame(body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut header = Vec::new();
    header.extend_from_slice(index::segment::SEGMENT_MAGIC);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&[0x51; 16]);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&signer().device_id().0);
    header.extend_from_slice(&1u64.to_be_bytes());
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&40u32.to_be_bytes());
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&[0; 32]);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend(0..24);
    assert_eq!(header.len(), index::segment::SEGMENT_HEADER_BYTES);
    signed_frame(header, body)
}

fn audit_vector() -> TestResultValue<(Vec<u8>, Vec<u8>)> {
    let payload = cipherfs::core::wire::audit_generated::AuditSegmentPayload {
        previous_hash: None,
        sealed_epoch_ms: 42,
        events: vec![cipherfs::core::wire::audit_generated::AuditEvent {
            audit_schema_version: 1,
            event_kind: 4,
            sequence: 1,
            event_id: vec![1; 16],
            operation_id: vec![7; 16],
            operation_layer: 2,
            started_epoch_ms: 40,
            recorded_epoch_ms: 42,
            duration_ms: 2,
            actor: Some(cipherfs::core::wire::audit_generated::AuditActor {
                device_id: signer().device_id().0.to_vec(),
                identity_source: 5,
                identity_assurance: 3,
                ..Default::default()
            }),
            file_id: Some(vec![0x11; 16]),
            version_id: Some(digest(&[0x22; 32])),
            operation: 6,
            purpose: 1,
            result: 2,
            commit_state: 1,
            delivery_state: 3,
            requested_offset_bytes: Some(0),
            requested_length_bytes: Some(6),
            output_bytes: Some(6),
            version_size_bytes: Some(20),
            count_accuracy: 1,
            ..Default::default()
        }],
    }
    .encode_to_vec();
    let mut header = fixed_segment_frame(&[])?[..144].to_vec();
    header[..8].copy_from_slice(b"CFSAUDT\n");
    let mut material = [0; 64];
    material[..32].copy_from_slice(&[0x45; 32]);
    material[32..].copy_from_slice(&signer().device_id().0);
    let key = Zeroizing::new(blake3::derive_key(
        cipherfs::core::format::labels::AUDIT_KEY,
        &material,
    ));
    let ciphertext = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            <&XNonce>::try_from(&header[120..144])?,
            Payload {
                msg: &payload,
                aad: &header[..120],
            },
        )
        .map_err(|_| "synthetic audit encryption failed")?;
    header.extend_from_slice(&ciphertext);
    header.extend_from_slice(&signer().sign(&header));
    let decoded = cipherfs::core::audit::AuditSegment::decode(&header, &[0x45; 32])?;
    assert_eq!(decoded.events[0].output_bytes, Some(6));
    Ok((payload, header))
}
type TestResultValue<T> = Result<T, Box<dyn std::error::Error>>;

fn public_vectors() -> Result<PublicVectors, Box<dyn std::error::Error>> {
    let record = version()?;
    let directory = directory_version()?;
    let body = record.original_body().body().to_vec();
    let mut unknown = body.clone();
    unknown.extend_from_slice(&[0x98, 0x06, 0x07]);
    let unknown_body = HashedBytes::new(unknown.clone());
    let unknown_id = unknown_body.derive_blake3("cipherfs version id v1")?;
    let signed = SignedBytes::sign_with_domain(
        cipherfs::core::format::labels::RECOVERY_ENROLLMENT,
        unknown.clone(),
        &signer(),
    )?;
    let mut vectors = vec![
        ("version-body.pb", body.clone()),
        ("version-body-unknown.pb", unknown),
        ("version-envelope.pb", record.to_protobuf()?.encode_to_vec()),
        ("version-id.txt", format!("{}\n", record.id).into_bytes()),
        (
            "directory-version-body.pb",
            directory.original_body().body().to_vec(),
        ),
        (
            "directory-version-envelope.pb",
            directory.to_protobuf()?.encode_to_vec(),
        ),
        (
            "version-id-unknown.txt",
            format!("{unknown_id}\n").into_bytes(),
        ),
        ("signed-bytes.pb", signed.encode_protobuf()),
        (
            "signer-public.txt",
            format!("{}\n", signed.signer()).into_bytes(),
        ),
        (
            "ed25519-signature.txt",
            format!("{}\n", signed.signature()).into_bytes(),
        ),
    ];
    for (name, algorithm) in [("aead-xchacha20.pb", EncryptionAlgorithm::XChaCha20Poly1305)] {
        vectors.push((name, aead_message(algorithm, &body)?.encode_to_vec()));
    }
    let payload = segment_payload(&segment()?)?;
    let frame = fixed_segment_frame(&payload)?;
    vectors.push((
        "segment-container.cfs",
        cipherfs::core::index::container::encode(&[frame.as_slice()])?,
    ));
    vectors.push(("segment.cfs", frame));
    vectors.push(("segment-payload.pb", payload));
    let wrap = aead_message(EncryptionAlgorithm::XChaCha20Poly1305, &body)?;
    let unlock = LocalUnlockSourceVector {
        source: Some(local_unlock_source_vector::Source::Password(
            LocalPasswordUnlockVector {
                kdf: Some(mpb::KdfParameters {
                    algorithm: mpb::KdfAlgorithm::Argon2id as i32,
                    salt: b"synthetic-salt".to_vec(),
                    parameters: Some(mpb::kdf_parameters::Parameters::Argon2id(
                        mpb::Argon2idParameters {
                            memory_kib: 64,
                            iterations: 2,
                            parallelism: 3,
                            output_length_bytes: 32,
                            version: 19,
                        },
                    )),
                }),
                wrap: Some(wrap),
            },
        )),
    };
    vectors.push(("local-unlock-source.pb", unlock.encode_to_vec()));
    vectors.push((
        "database-schema.pb",
        cipherfs::core::wire::metadata_generated::DatabaseSchema { schema: Some(1) }
            .encode_to_vec(),
    ));
    vectors.push((
        "segment-meta.pb",
        cipherfs::core::wire::metadata_generated::SegmentMeta {
            key_epoch: Some(digest(&[0; 32])),
            previous_hash: None,
            hash: Some(digest(&[0x44; 32])),
            length_bytes: 123,
            sealed_epoch_ms: 1_700_000_000_000,
            deps: vec![],
            batch: None,
            format: 1,
        }
        .encode_to_vec(),
    ));
    vectors.push((
        "pack-locator-value.pb",
        cipherfs::core::wire::metadata_generated::PackLocatorValue {
            offset_bytes: 20,
            length_bytes: 30,
            group: 0,
        }
        .encode_to_vec(),
    ));
    // LocalProtectionCount tag 1, uint32 300; the Core codec also consumes this row.
    vectors.push(("local-protection-count.pb", vec![0x08, 0xac, 0x02]));
    vectors.push((
        "local-unit-index.pb",
        mpb::LocalUnitIndex {
            reference_count: 1,
            cache_present: true,
            ..Default::default()
        }
        .encode_to_vec(),
    ));
    vectors.push(("algorithm-values.txt", algorithm_values().into_bytes()));
    vectors.push(("object-names.txt", OBJECT_NAMES.as_bytes().to_vec()));
    let (payload, wire) = audit_vector()?;
    vectors.push(("audit-payload.pb", payload));
    vectors.push(("audit.cfs", wire));
    Ok(vectors)
}

fn vector(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let staged = std::env::var_os("CIPHERFS_WRITE_FORMAT_VECTORS")
        .map(std::path::PathBuf::from)
        .filter(|path| path.exists());
    let directory = staged.unwrap_or_else(|| {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vectors")
    });
    Ok(std::fs::read(directory.join(name))?)
}

fn local_value_pages_vector(single_source: bool) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    #[derive(Clone, PartialEq, Message)]
    struct Manifest {
        #[prost(uint64, tag = "1")]
        length_bytes: u64,
        #[prost(bytes = "vec", tag = "2")]
        content_hash: Vec<u8>,
        #[prost(bytes = "vec", repeated, tag = "3")]
        page_hashes: Vec<Vec<u8>>,
        #[prost(bool, tag = "4")]
        single_page_source: bool,
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn unhex(value: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        (0..value.len())
            .step_by(2)
            .map(|i| Ok(u8::from_str_radix(&value[i..i + 2], 16)?))
            .collect()
    }
    fn lookup(key: &[u8; 32], domain: &str, value: &[u8]) -> [u8; 32] {
        let mut hash = blake3::Hasher::new_keyed(key);
        hash.update(&(domain.len() as u32).to_be_bytes());
        hash.update(domain.as_bytes());
        hash.update(value);
        *hash.finalize().as_bytes()
    }
    fn seal(
        key: &[u8; 32],
        table: &str,
        row: &[u8],
        plain: &[u8],
        saved: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // Only the published nonce is an input; derive all ciphertext and framing
        // again from the known plaintext and public synthetic key.
        let frame = pb::AeadCiphertext::decode(saved)?;
        assert_eq!(frame.nonce.len(), 24);
        let mut aad = cipherfs::core::format::labels::LOCAL_ROW
            .as_bytes()
            .to_vec();
        aad.push(0);
        aad.extend_from_slice(&1u32.to_be_bytes());
        aad.extend_from_slice(&(table.len() as u32).to_be_bytes());
        aad.extend_from_slice(table.as_bytes());
        aad.extend_from_slice(&(row.len() as u32).to_be_bytes());
        aad.extend_from_slice(row);
        let ciphertext = XChaCha20Poly1305::new(key.into())
            .encrypt(
                <&XNonce>::try_from(frame.nonce.as_slice())?,
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| "paged vector encryption failed")?;
        Ok(pb::AeadCiphertext {
            algorithm: 1,
            nonce: frame.nonce,
            ciphertext,
        }
        .encode_to_vec())
    }
    let filename = if single_source {
        "local-original-page.json"
    } else {
        "local-value-pages.json"
    };
    let table = if single_source {
        "versions"
    } else {
        "settings"
    };
    let row_key = if single_source {
        b"original-page-vector".as_slice()
    } else {
        b"paged-vector".as_slice()
    };
    let saved: serde_json::Value = serde_json::from_slice(&vector(filename)?)?;
    let local_key = [7; 32];
    let seal_key = blake3::derive_key(cipherfs::core::format::labels::LOCAL_SEAL, &local_key);
    let lookup_key = blake3::derive_key(cipherfs::core::format::labels::LOCAL_LOOKUP, &local_key);
    let plain = cipherfs::core::wire::metadata_generated::BytesValue {
        value: if single_source {
            vec![12; 64 * 1024 + 17]
        } else {
            vec![11; 1024 * 1024 + 17]
        },
    }
    .encode_to_vec();
    let content_hash = blake3::hash(&plain);
    let mut identity = table.as_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(row_key);
    let owner = lookup(
        &lookup_key,
        cipherfs::core::format::labels::LOCAL_VALUE_OWNER,
        &identity,
    );
    let generation = lookup(
        &lookup_key,
        cipherfs::core::format::labels::LOCAL_VALUE_GENERATION,
        content_hash.as_bytes(),
    );
    let mut pages = Vec::new();
    for (ordinal, chunk) in plain.chunks(1024 * 1024).enumerate() {
        let mut key = owner.to_vec();
        key.extend_from_slice(&generation);
        key.extend_from_slice(&(ordinal as u32).to_be_bytes());
        let frame = unhex(
            saved["pages"][ordinal]["sealed"]
                .as_str()
                .ok_or("missing page nonce")?,
        )?;
        pages.push(serde_json::json!({"key":hex(&key),"sealed":hex(&seal(&seal_key,"local_value_pages",&key,chunk,&frame)?)}));
    }
    let manifest = Manifest {
        single_page_source: single_source,
        length_bytes: plain.len() as u64,
        content_hash: content_hash.as_bytes().to_vec(),
        page_hashes: plain
            .chunks(1024 * 1024)
            .map(|chunk| blake3::hash(chunk).as_bytes().to_vec())
            .collect(),
    }
    .encode_to_vec();
    let saved_root = unhex(saved["sealed"].as_str().ok_or("missing root nonce")?)?;
    let mut root = b"\0CFSVPAG".to_vec();
    root.extend_from_slice(&seal(
        &seal_key,
        &format!("{table}/paged-value"),
        row_key,
        &manifest,
        saved_root.get(8..).ok_or("missing root prefix")?,
    )?);
    Ok(serde_json::to_vec_pretty(
        &serde_json::json!({"local_key":hex(&local_key),"table":table,"row_key":hex(row_key),
        "sealed":hex(&root),"pages":pages,"length_bytes":plain.len(),"plaintext_hash":hex(content_hash.as_bytes())}),
    )?)
}

fn checkpoint_approval_vector() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use index::{SegmentRef, SourceBase, checkpoint_manifest as manifest};
    let input = if let Some(path) = std::env::var_os("CIPHERFS_APPROVAL_SOURCE_PATH") {
        std::fs::read(path)?
    } else {
        vector("checkpoint-approval-proof.json")?
    };
    let saved: serde_json::Value = serde_json::from_slice(&input)?;
    let field = |name: &str| saved[name].as_str().ok_or("missing approval fixture field");
    let master = Zeroizing::new(
        <[u8; 32]>::try_from(hex::decode(field("synthetic_master_key")?)?)
            .map_err(|_| "wrong synthetic master key length")?,
    );
    let key = index::segment::index_key(&master);
    let wire = hex::decode(field("proof_wire")?)?;
    let proof = mpb::CheckpointAttestationProof::decode(wire.as_slice())?;
    assert_eq!(
        proof.encode_to_vec(),
        wire,
        "consume complete canonical portable proof"
    );
    let opened = manifest::open_manifest(&proof.manifest, &key, Default::default())?;
    let mut originals = std::collections::BTreeMap::new();
    for bytes in &proof.authority_segments {
        let source = index::segment::decode_with_identity_key(
            bytes,
            &key,
            &index::ObjectIdentityKey::from_master(&master)?,
        )?;
        assert_eq!(source.vault_id, opened.manifest.vault_id);
        assert!(
            source.records.iter().any(|r| matches!(
                r,
                IndexRecord::Genesis { .. }
                    | IndexRecord::Member(_)
                    | IndexRecord::MemberUpdate { .. }
            )),
            "this fixture contains only original permission carriers"
        );
        let reference = SegmentRef {
            device: source.device,
            seq: source.seq,
            hash: index::segment::segment_hash(bytes),
        };
        assert!(
            originals
                .insert(
                    (source.device, source.causality.authority.sequence),
                    (reference, source)
                )
                .is_none()
        );
    }
    let (genesis_reference, genesis) = originals
        .values()
        .find(|(_, s)| {
            s.records
                .iter()
                .any(|r| matches!(r, IndexRecord::Genesis { .. }))
        })
        .ok_or("missing genesis")?;
    assert_eq!(genesis.causality.base, SourceBase::Genesis);
    assert_eq!(genesis_reference.hash, opened.manifest.base_anchor);
    assert_eq!(genesis.epoch, KeyEpoch::for_key(&master));
    for (reference, source) in originals.values() {
        if reference != genesis_reference {
            assert_eq!(
                source.causality.base,
                SourceBase::Anchor(genesis_reference.hash)
            );
        }
        if let Some(parent) = source.causality.authority.previous {
            let (actual, _) = originals
                .get(&(parent.device, parent.authority_seq))
                .ok_or("missing permission predecessor")?;
            assert_eq!((actual.seq, actual.hash), (parent.segment_seq, parent.hash));
            assert_eq!(
                parent.authority_seq + 1,
                source.causality.authority.sequence
            );
        } else {
            assert_eq!(source.causality.authority.sequence, 1);
        }
        for parent in &source.causality.authority.dependencies {
            let (actual, _) = originals
                .get(&(parent.device, parent.authority_seq))
                .ok_or("missing permission dependency")?;
            assert_eq!((actual.seq, actual.hash), (parent.segment_seq, parent.hash));
        }
    }
    let claimed = proof.source.as_ref().ok_or("missing approval source")?;
    let author = index::DeviceId(
        claimed
            .device_id
            .clone()
            .try_into()
            .map_err(|_| "wrong author length")?,
    );
    let mut previous = *opened
        .manifest
        .frontier
        .iter()
        .find(|r| r.device == author)
        .ok_or("missing cut author")?;
    let mut approved = None;
    for bytes in &proof.author_suffix {
        let source = index::segment::decode_with_identity_key(
            bytes,
            &key,
            &index::ObjectIdentityKey::from_master(&master)?,
        )?;
        assert_eq!(source.vault_id, opened.manifest.vault_id);
        assert_eq!(source.device, author);
        assert_eq!(source.seq, previous.seq + 1);
        assert_eq!(source.prev, Some(previous.hash));
        assert_eq!(
            source.causality.base,
            SourceBase::Anchor(genesis_reference.hash)
        );
        assert!(!source.causality.listed.iter().any(|p| p.device == author));
        assert!(
            source.batch.is_none(),
            "public fixture uses one standalone approval"
        );
        let reference = SegmentRef {
            device: author,
            seq: source.seq,
            hash: index::segment::segment_hash(bytes),
        };
        if source.seq == claimed.sequence {
            assert_eq!(
                claimed,
                &pb::SegmentRef {
                    device_id: author.0.to_vec(),
                    sequence: reference.seq,
                    hash: Some(digest(&reference.hash))
                }
            );
            let IndexRecord::CheckpointAttestation(value) = source
                .records
                .get(proof.ordinal as usize)
                .ok_or("missing approval ordinal")?
            else {
                return Err("wrong approval kind".into());
            };
            assert_eq!(
                value.manifest_hash,
                index::segment::segment_hash(&proof.manifest)
            );
            let author_root = *opened
                .manifest
                .author_roots
                .iter()
                .find(|r| r.author == author)
                .ok_or("missing manifest author root")?;
            approved = Some((reference, author_root));
        }
        previous = reference;
    }
    let (reference, author_root) = approved.ok_or("missing original approval carrier")?;
    assert_eq!(previous, reference);
    Ok(serde_json::to_vec_pretty(&serde_json::json!({
        "synthetic":"Every key and identity in this fixture is public synthetic test material.",
        "proof_wire":hex::encode(proof.encode_to_vec()),"manifest_name":opened.name.to_string(),"author":hex::encode(author.0),
        "vault_id":hex::encode(opened.manifest.vault_id.0),"genesis_device":hex::encode(genesis_reference.device.0),
        "genesis_hash":hex::encode(genesis_reference.hash),"synthetic_master_key":hex::encode(*master),
        "source_seq":reference.seq,"source_hash":hex::encode(reference.hash),
        "author_root":hex::encode(author_root.root),"contribution_count":author_root.contribution_count,
    }))?)
}

#[test]
fn signed_malformed_version_vectors_match_original_bytes() -> TestResult {
    let template = include_str!("format-vectors/protobuf-profile.json");
    let corpus: serde_json::Value = serde_json::from_str(template)?;
    let destination = std::env::var_os("CIPHERFS_WRITE_PROFILE_CORPUS");
    let mut generated = template.to_owned();
    let cases = corpus["signed_version_originals"]
        .as_array()
        .ok_or("Missing signed malformed version vectors")?;
    let version = directory_version()?;
    let original = version.original_body().body();
    let segment = segment()?;
    for case in cases {
        let mut body = original.to_vec();
        match case["name"].as_str() {
            Some("signed_directory_then_tombstone") => body.extend_from_slice(&[0x92, 0x01, 0x00]),
            Some("signed_namespace_uint32_overflow") => {
                assert_eq!(&body[..2], &[8, 1]);
                body.splice(1..2, [0x81, 0x80, 0x80, 0x80, 0x10]);
            }
            _ => return Err("Unknown signed malformed version vector".into()),
        }
        let mut payload = pb::SegmentPayload::decode(segment_payload(&segment)?.as_slice())?;
        payload.records[0].body = pb::IndexRecordBody {
            kind: Some(pb::index_record_body::Kind::Version(body.clone())),
        }
        .encode_to_vec();
        let wire = fixed_segment_frame(&payload.encode_to_vec())?;
        if destination.is_some() {
            for (field, bytes) in [
                ("version_body_hex", body.as_slice()),
                ("signed_segment_hex", &wire),
            ] {
                let previous = case[field].as_str().ok_or("Missing signed corpus field")?;
                let entry = format!("\"{field}\": \"{previous}\"");
                let replacement = format!("\"{field}\": \"{}\"", hex::encode(bytes));
                generated = generated.replacen(&entry, &replacement, 1);
            }
        } else {
            assert_eq!(
                case["version_body_hex"].as_str(),
                Some(hex::encode(&body).as_str())
            );
            assert_eq!(
                case["signed_segment_hex"].as_str(),
                Some(hex::encode(&wire).as_str())
            );
        }
        index::segment::verify_signature(&wire)?;
        assert!(
            index::segment::decode_with_identity_key(
                &wire,
                &synthetic_key(),
                &fixture_object_key()?,
            )
            .is_err()
        );
    }
    if let Some(destination) = destination {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        file.write_all(generated.as_bytes())?;
    }
    Ok(())
}

#[test]
fn every_public_vector_matches_all_original_bytes() -> TestResult {
    let mut expected = public_vectors()?;
    assert_eq!(expected.len(), 24);
    expected.push(("local-value-pages.json", local_value_pages_vector(false)?));
    expected.push(("local-original-page.json", local_value_pages_vector(true)?));
    expected.push((
        "checkpoint-approval-proof.json",
        checkpoint_approval_vector()?,
    ));
    // `core::vault::tests::walkthrough` rebuilds these byte for byte; a staged
    // corpus takes the committed copies.
    for name in ["walkthrough.bin", "walkthrough.md"] {
        expected.push((name, vector(name)?));
    }
    if let Some(destination) = std::env::var_os("CIPHERFS_WRITE_FORMAT_VECTORS") {
        let destination = std::path::PathBuf::from(destination);
        if destination.exists() {
            return Err("Refusing to replace Git-tracked public vectors".into());
        }
        if destination.starts_with(env!("CARGO_MANIFEST_DIR")) {
            let tracked = std::process::Command::new("git")
                .args(["ls-files", "--"])
                .arg(&destination)
                .output()?;
            if !tracked.status.success() || !tracked.stdout.is_empty() {
                return Err("Refusing to replace Git-tracked public vectors".into());
            }
        }
        std::fs::create_dir(&destination)?;
        for (name, bytes) in &expected {
            std::fs::write(destination.join(name), bytes)?;
        }
    }
    let expected_names: std::collections::BTreeSet<String> = expected
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    let mut actual_names = std::collections::BTreeSet::new();
    let directory = std::env::var_os("CIPHERFS_WRITE_FORMAT_VECTORS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vectors")
        });
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        assert!(entry.file_type()?.is_file());
        actual_names.insert(
            entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF8 vector filename")?,
        );
    }
    assert_eq!(
        actual_names, expected_names,
        "every committed vector must have a full-byte consumer"
    );
    for (name, bytes) in expected {
        assert_eq!(vector(name)?, bytes, "full original vector differs: {name}");
    }
    Ok(())
}

#[test]
fn version_originals_and_signatures_authenticate_the_pinned_bytes() -> TestResult {
    let record = version()?;
    let body = vector("version-body.pb")?;
    assert_eq!(record.original_body().body(), body);
    assert_eq!(
        VersionRecord::from_protobuf(body.clone(), &fixture_object_key()?)?,
        record
    );
    let directory = directory_version()?;
    let dir_body = vector("directory-version-body.pb")?;
    assert_eq!(
        VersionRecord::from_protobuf(dir_body.clone(), &fixture_object_key()?)?,
        directory
    );
    assert!(directory.is_directory());
    let decoded = pb::VersionBody::decode(vector("directory-version-body.pb")?.as_slice())?;
    assert_eq!(
        decoded.version,
        Some(pb::version_body::Version::Directory(
            pb::DirectoryBody::default()
        ))
    );
    let unknown = HashedBytes::new(vector("version-body-unknown.pb")?);
    let id = unknown.derive_blake3("cipherfs version id v1")?;
    let restored = VersionRecord::from_original(
        VersionId(id.as_bytes().try_into()?),
        unknown.clone(),
        &fixture_object_key()?,
    )?;
    assert_eq!(restored.original_body(), &unknown);
    assert_eq!(
        VersionRecord::from_protobuf(restored.to_protobuf()?, &fixture_object_key()?)?
            .original_body(),
        &unknown
    );
    assert_ne!(restored.id, record.id);
    assert_eq!(restored.path, record.path);
    let mut changed_projection = restored.clone();
    changed_projection.path.push_str("-changed");
    assert!(changed_projection.to_protobuf().is_err());
    let mut changed = unknown.body().to_vec();
    changed[0] ^= 1;
    assert!(
        VersionRecord::from_original(
            restored.id,
            HashedBytes::new(changed),
            &fixture_object_key()?
        )
        .is_err()
    );
    let domain = cipherfs::core::format::labels::RECOVERY_ENROLLMENT;
    let signed = SignedBytes::decode_protobuf_with_domain(domain, &vector("signed-bytes.pb")?)?;
    signed.verify_signature_with_domain(domain)?;
    assert_eq!(signed.body(), unknown.body());
    assert_eq!(
        signed.encode_protobuf(),
        SignedBytes::sign_with_domain(domain, unknown.body().to_vec(), &signer())?
            .encode_protobuf()
    );
    let mut body = signed.body().to_vec();
    body[0] ^= 1;
    assert!(
        SignedBytes::from_parts_with_domain(
            domain,
            body,
            signed.signature().clone(),
            signed.signer().clone()
        )
        .is_err()
    );
    let mut signature = signed.signature().as_bytes().to_vec();
    signature[0] ^= 1;
    assert!(
        SignedBytes::from_parts_with_domain(
            domain,
            signed.body().to_vec(),
            Signature::new(SignatureAlgorithm::Ed25519, &signature)?,
            signed.signer().clone()
        )
        .is_err()
    );
    let other_seed = Zeroizing::new([0x62; 32]);
    let other = DeviceKey::from_seed(&other_seed)?;
    assert!(
        SignedBytes::from_parts_with_domain(
            domain,
            signed.body().to_vec(),
            signed.signature().clone(),
            PublicKey::new(PublicKeyAlgorithm::Ed25519, &other.device_id().0)?
        )
        .is_err()
    );
    let debug = format!("{signed:?}");
    assert!(!debug.contains("golden-tombstone"));
    Ok(())
}

#[test]
fn all_aead_vectors_interoperate_with_production_decryption() -> TestResult {
    let body = vector("version-body.pb")?;
    let key = synthetic_key();
    let wrong_key = Zeroizing::new([0x73; 32]);
    let ciphers: [(&str, Box<dyn Cipher>); 1] =
        [("aead-xchacha20.pb", Box::new(XChaCha20Cipher::new()))];
    for (name, cipher) in ciphers {
        let value = pb::AeadCiphertext::decode(vector(name)?.as_slice())?;
        assert_eq!(value.algorithm, cipher.algorithm().id() as i32);
        assert_eq!(value, aead_message(cipher.algorithm(), &body)?);
        assert_eq!(cipher.decrypt(&value.ciphertext, &value.nonce, &key)?, body);
        assert!(
            cipher
                .decrypt(&value.ciphertext, &value.nonce, &wrong_key)
                .is_err()
        );
        let mut nonce = value.nonce.clone();
        nonce[0] ^= 1;
        assert!(cipher.decrypt(&value.ciphertext, &nonce, &key).is_err());
        let mut ciphertext = value.ciphertext.clone();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 1;
        assert!(cipher.decrypt(&ciphertext, &value.nonce, &key).is_err());
        assert!(EncryptionAlgorithm::try_from(99u32).is_err());
    }
    let unlock_bytes = vector("local-unlock-source.pb")?;
    let unlock = LocalUnlockSourceVector::decode(unlock_bytes.as_slice())?;
    let Some(local_unlock_source_vector::Source::Password(password)) = unlock.source else {
        return Err("password unlock source variant missing".into());
    };
    let kdf = password.kdf.ok_or("password KDF parameters missing")?;
    assert_eq!(kdf.salt, b"synthetic-salt");
    let Some(mpb::kdf_parameters::Parameters::Argon2id(parameters)) = kdf.parameters else {
        return Err("Argon2id parameter branch missing".into());
    };
    assert_eq!(parameters.memory_kib, 64);
    assert_eq!(parameters.iterations, 2);
    assert_eq!(password.wrap.ok_or("password wrap missing")?.algorithm, 1);
    let schema = cipherfs::core::wire::metadata_generated::DatabaseSchema::decode(
        vector("database-schema.pb")?.as_slice(),
    )?;
    assert_eq!(schema.schema, Some(1));
    Ok(())
}

#[test]
fn fixed_segment_and_random_writer_share_the_same_payload_codec() -> TestResult {
    let key = synthetic_key();
    let expected = segment()?;
    let fixed = vector("segment.cfs")?;
    let payload = vector("segment-payload.pb")?;
    assert_eq!(fixed_segment_frame(&payload)?, fixed);
    assert_eq!(
        index::segment::decode_with_identity_key(&fixed, &key, &fixture_object_key()?)?,
        expected
    );
    assert_eq!(index::segment::peek_header(&fixed)?.seq, 1);
    let random = index::segment::encode(&expected, &key, &signer())?;
    assert_eq!(&random[..120], &fixed[..120]);
    assert_eq!(
        index::segment::decode_with_identity_key(&random, &key, &fixture_object_key()?)?,
        expected
    );
    let signed = &random[..random.len() - cipherfs::core::crypto::SIGNATURE_BYTES];
    let (header, ciphertext) = signed.split_at(index::segment::SEGMENT_HEADER_BYTES);
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(
                <&XNonce>::try_from(&header[120..144])?,
                Payload {
                    msg: ciphertext,
                    aad: &header[..120],
                },
            )
            .map_err(|_| "production segment ciphertext authentication failed")?,
    );
    assert_eq!(plaintext.as_slice(), payload);
    for offset in [8, 12, 28, 72, 76, 80, 116, fixed.len() - 1] {
        let mut changed = fixed.clone();
        changed[offset] ^= 1;
        assert!(
            index::segment::decode_with_identity_key(&changed, &key, &fixture_object_key()?)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn literal_canonical_text_vectors_preserve_prefixes_lengths_and_newlines() -> TestResult {
    // Integration regenerates algorithm-values.txt with the format-1 KEM change.
    let expected_values = algorithm_values();
    assert_eq!(vector("algorithm-values.txt")?, expected_values.as_bytes());
    assert_eq!(vector("object-names.txt")?, OBJECT_NAMES.as_bytes());
    let values = [
        Digest::new(HashAlgorithm::Blake3, &[0; 32])?.to_string(),
        PublicKey::new(PublicKeyAlgorithm::Ed25519, &[0; 32])?.to_string(),
        PublicKey::new(PublicKeyAlgorithm::XWing, &[0; 1216])?.to_string(),
        Signature::new(SignatureAlgorithm::Ed25519, &[0; 64])?.to_string(),
        VaultId([0; 16]).to_string(),
    ];
    assert_eq!(format!("{}\n", values.join("\n")), expected_values);
    for line in OBJECT_NAMES.lines() {
        let parsed = ObjectName::parse_checked(line)?;
        assert_eq!(parsed.to_string(), line);
    }
    for invalid in [
        "p/01/b3-0000000000000000000000000000000000000000000000000000-1",
        "p/00/b3-0000000000000000000000000000000000000000000000000000-01",
        "p/00/sha256-0000000000000000000000000000000000000000000000000000-1",
        "p/00/B3-0000000000000000000000000000000000000000000000000000-1",
        "v/0000000000000000000000000",
        "v/1111111111111111",
        "v/ZZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "s/00000000000000000000000001",
    ] {
        assert!(ObjectName::parse_checked(invalid).is_err());
    }
    let digest: Digest = "b3-0000000000000000000000000000000000000000000000000000".parse()?;
    assert_eq!(digest.as_bytes(), [0; 32]);
    assert!(
        "B3-0000000000000000000000000000000000000000000000000000"
            .parse::<Digest>()
            .is_err()
    );
    // Base58 text of the same digest is rejected.
    assert!(format!("b3-{}", "1".repeat(32)).parse::<Digest>().is_err());
    Ok(())
}

#[test]
fn audit_vector_verifies_with_independent_epoch_device_domain_and_rejects_tamper() -> TestResult {
    use cipherfs::core::audit::{AuditChain, AuditSegment};
    let wire = vector("audit.cfs")?;
    let decoded = AuditSegment::decode(&wire, &[0x45; 32])?;
    assert_eq!(decoded.vault_id, VaultId([0x51; 16]));
    let mut chain = AuditChain::new(decoded.vault_id, signer().device_id(), 100)?;
    chain.accept(&wire, &[0x45; 32])?;
    assert!(chain.accept(&wire, &[0x45; 32]).is_err());
    assert!(AuditSegment::decode(&wire, &[0x46; 32]).is_err());
    assert!(index::segment::decode(&wire, &[0x45; 32]).is_err());
    for at in [
        0,
        8,
        12,
        16,
        48,
        56,
        60,
        64,
        68,
        100,
        104,
        128,
        wire.len() - 1,
    ] {
        let mut bad = wire.clone();
        bad[at] ^= 1;
        assert!(AuditSegment::decode(&bad, &[0x45; 32]).is_err());
    }
    Ok(())
}

/// Every content scheme 2 case in the committed manifest, checked with the
/// AEAD and Zstandard libraries directly: each case passes the AEAD under its
/// stated key and AAD, an `open` case decodes to its unit, and every refused
/// case has a scheme 1 copy that opens.
#[test]
fn content_frame_vectors_pass_the_aead_and_decode_independently() -> TestResult {
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/core/format-vectors/manifest.json"),
    )?)?;
    let check = manifest["checks"]
        .as_array()
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check["kind"] == "content-frames")
        })
        .ok_or("the manifest has no content-frames check")?;
    let text = |value: &serde_json::Value| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(hex::decode(value.as_str().ok_or("missing hex")?)?)
    };
    let vault = text(&check["vault_id"])?;
    let epoch_keys = check["epoch_keys"]
        .as_array()
        .ok_or("missing epoch keys")?
        .iter()
        .map(|key| {
            let key = text(key)?;
            let epoch = blake3::derive_key("cipherfs epoch identity v1", &key).to_vec();
            Ok((epoch, key))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let mut opened = 0;
    for case in check["cases"].as_array().ok_or("missing cases")? {
        let name = case["name"].as_str().unwrap_or("");
        let sealed = &case["sealed"];
        let scheme = u32::try_from(sealed["scheme"].as_u64().ok_or("scheme")?)?;
        let (epoch, subtree) = (text(&sealed["epoch"])?, text(&sealed["subtree"])?);
        let unit = text(&case["unit_id"])?;
        let epoch_key = &epoch_keys
            .iter()
            .find(|(candidate, _)| *candidate == epoch)
            .ok_or("unknown epoch")?
            .1;
        let key_of = |scheme: u32| {
            let sub = blake3::derive_key(
                "cipherfs epoch subtree v1",
                &[epoch_key.as_slice(), &subtree].concat(),
            );
            let preimage = [
                sub.as_slice(),
                &scheme.to_be_bytes(),
                &1u32.to_be_bytes(),
                &unit,
            ]
            .concat();
            blake3::derive_key("cipherfs unit key v1", &preimage)
        };
        let aad_of = |scheme: u32| {
            [
                b"cipherfs unit data v1\0".as_slice(),
                &scheme.to_be_bytes(),
                &vault,
                &subtree,
                &1u32.to_be_bytes(),
                &epoch,
                &1u32.to_be_bytes(),
                &unit,
            ]
            .concat()
        };
        assert_eq!(key_of(scheme).to_vec(), text(&case["unit_key"])?, "{name}");
        assert_eq!(aad_of(scheme), text(&case["unit_aad"])?, "{name}");
        let open =
            |scheme: u32, ciphertext: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                Ok(XChaCha20Poly1305::new((&key_of(scheme)).into())
                    .decrypt(
                        <&XNonce>::try_from(&ciphertext[..24])?,
                        Payload {
                            msg: &ciphertext[24..],
                            aad: &aad_of(scheme),
                        },
                    )
                    .map_err(|_| format!("{name}: AEAD"))?)
            };
        let encoded = open(scheme, &text(&case["ciphertext"])?)?;
        assert_eq!(
            encoded.len() as u64,
            case["frame_length"].as_u64().ok_or("frame length")?,
            "{name}"
        );
        let expected = case["plaintext_blake3"].as_str().ok_or("plaintext hash")?;
        let length = usize::try_from(case["plain_length"].as_u64().ok_or("length")?)?;
        if case["layer"] == "open" {
            let plaintext = if scheme == 2 {
                zstd::bulk::decompress(&encoded, length)?
            } else {
                encoded
            };
            assert_eq!(plaintext.len(), length, "{name}");
            assert_eq!(
                hex::encode(blake3::hash(&plaintext).as_bytes()),
                expected,
                "{name}"
            );
            opened += 1;
        } else {
            let good = open(1, &text(&case["good_ciphertext"])?)?;
            assert_eq!(
                hex::encode(blake3::hash(&good).as_bytes()),
                expected,
                "{name}"
            );
        }
    }
    assert!(opened > 0);
    Ok(())
}
