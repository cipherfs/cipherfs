//! `tests/format-vectors/manifest.json`: expected outputs for the public vectors
//! and synthetic step vectors for every key-chain step of the specification.
//!
//! Inputs are fixed synthetic values, never real keys or user data. Fixed
//! nonces and ephemeral keys replace randomness; production decoders, unwraps
//! and openers must accept every generated value before it is written.

use crate::core::Result;
use crate::core::crypto::{
    ContentCipher, DeviceKey, EncryptionAlgorithm, KdfAlgorithm, RecoveryKey,
};
use crate::core::format::labels;
use crate::core::index::ContentBody;
use crate::core::index::{FileId, KeyEpoch, SubtreeId, VaultId, VersionBody, VersionRecord};
use crate::core::storage::VaultConfig;
use crate::core::storage::local_crypto::LocalCrypto;
use crate::core::wire::generated as pb;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use prost::Message;
use rand::SeedableRng;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use x_wing::Encapsulate;

pub(super) const SYNTHETIC_KEY: [u8; 32] = [0x72; 32];
const DEVICE_SEED: [u8; 32] = [0x61; 32];
const LOCAL_KEY: [u8; 32] = [0x6c; 32];
const RECOVERY_SECRET: [u8; 32] = [0x52; 32];
const EPOCH_KEY: [u8; 32] = [0x45; 32];
const VAULT_ID: [u8; 16] = [0x51; 16];
const PASSWORD: &str = "synthetic password";
const SALT: &[u8] = b"synthetic-salt";

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn seeded_device(seed: u8) -> Result<crate::core::index::DeviceId> {
    Ok(DeviceKey::from_seed(&[seed; 32])?.device_id())
}

fn xchacha(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    chacha20poly1305::XChaCha20Poly1305::new(key.into())
        .encrypt(
            crate::core::crypto::aead_nonce(nonce)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| {
            crate::core::Error::EncryptionError("Synthetic vector encryption failed".into())
        })
}

/// The production sealed-box construction with fixed encapsulation randomness and nonce.
fn sealed_box(
    recipient: &crate::core::crypto::hybrid_kem::RecipientKey,
    plaintext: &[u8],
    label: &str,
    context: &[u8],
    seed: u8,
) -> Result<Vec<u8>> {
    let public = crate::core::crypto::hybrid_kem::validated_encapsulation_key(recipient)?;
    let mut rng = rand::rngs::StdRng::from_seed([seed; 32]);
    let (kem_ciphertext, shared) = public.encapsulate_with_rng(&mut rng);
    let kem_id = crate::core::crypto::PublicKeyAlgorithm::XWing.id();
    let mut material = Vec::new();
    material.extend_from_slice(shared.as_slice());
    material.extend_from_slice(&kem_id.to_be_bytes());
    material.extend_from_slice(kem_ciphertext.as_slice());
    material.extend_from_slice(recipient);
    let key = blake3::derive_key(labels::SEALED_BOX, &material);
    let nonce = [seed.wrapping_add(1); 24];
    let mut aad = label.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&kem_id.to_be_bytes());
    aad.extend_from_slice(kem_ciphertext.as_slice());
    aad.extend_from_slice(recipient);
    aad.extend_from_slice(context);
    let ciphertext = xchacha(&key, &nonce, plaintext, &aad)?;
    Ok(pb::SealedBox {
        kem_ciphertext: Some(pb::KemCiphertext {
            algorithm: kem_id as i32,
            value: kem_ciphertext.to_vec(),
        }),
        ciphertext: Some(pb::AeadCiphertext {
            algorithm: 1,
            nonce: nonce.to_vec(),
            ciphertext,
        }),
    }
    .encode_to_vec())
}

fn configuration() -> Result<(VaultConfig, String)> {
    let manager = crate::core::crypto::KeyManager::with_params(crate::core::crypto::Argon2Params {
        m_cost: 64,
        t_cost: 2,
        parallelism: 3,
        output_len: 32,
    });
    let salt = argon2::password_hash::phc::SaltString::from_b64("c3ludGhldGljLXNhbHQ")
        .map_err(|_| crate::core::Error::Corrupted("Synthetic salt".into()))?;
    let kek = manager.derive_kek(PASSWORD, &salt)?;
    let secrets = crate::core::wire::local::encode_local_secrets(&DEVICE_SEED, &LOCAL_KEY);
    let nonce = [0x4e; 24];
    let mut aad = labels::LOCAL_SECRETS.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(&1u32.to_be_bytes());
    let recovery = RecoveryKey::from_secret_for_test(RECOVERY_SECRET).unwrap();
    let config = VaultConfig {
        password_wrap: xchacha(&kek, &nonce, &secrets, &aad)?,
        nonce: nonce.to_vec(),
        kdf_algorithm: KdfAlgorithm::Argon2id,
        salt: SALT.to_vec(),
        argon2_m_cost: 64,
        argon2_t_cost: 2,
        argon2_parallelism: 3,
        encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
        recovery_wrap: sealed_box(
            &recovery.public_key(),
            &secrets,
            labels::LOCAL_SECRETS,
            &[],
            0x40,
        )?,
        recovery_pk: Some(recovery.public_key()),
    };
    let (_, opened) = crate::core::vault::unlock_vault_config(&config, PASSWORD)?;
    assert_eq!(opened[..32], DEVICE_SEED);
    assert_eq!(opened[32..], LOCAL_KEY);
    let opened = recovery.open_sealed(&config.recovery_wrap, labels::LOCAL_SECRETS, &[])?;
    assert_eq!(opened.as_slice(), secrets.as_slice());
    Ok((config, hex(&kek)))
}

fn content_check(algorithm: EncryptionAlgorithm, name: &str) -> Result<Value> {
    content_vector(
        algorithm,
        name,
        &[b"synthetic unit one", b"synthetic unit two!"],
        "text/plain",
        vec![crate::core::Attribute::new(
            "org.example.label",
            *b"synthetic",
        )],
    )
}

/// Sample images as a writer stores them: the type and `cipherfs.*` attributes
/// derived from the file, and a unit boundary at the end of an embedded preview.
fn image_check(name: &str, file: &[u8]) -> Result<Value> {
    let analysis = crate::core::attributes::analyze(file);
    let mut content_type = String::new();
    let mut attributes = vec![crate::core::Attribute::new("org.example.label", *b"sample")];
    analysis.apply(&mut content_type, &mut attributes);
    let boundary = analysis
        .preview
        .as_ref()
        .map_or(file.len(), |preview| preview.end() as usize);
    let (first, second) = file.split_at(boundary);
    let units: Vec<&[u8]> = [first, second]
        .into_iter()
        .filter(|u| !u.is_empty())
        .collect();
    content_vector(
        EncryptionAlgorithm::XChaCha20Poly1305,
        name,
        &units,
        &content_type,
        attributes,
    )
}

fn content_vector(
    algorithm: EncryptionAlgorithm,
    name: &str,
    plaintexts: &[&[u8]],
    content_type: &str,
    attributes: Vec<crate::core::Attribute>,
) -> Result<Value> {
    use crate::core::index::{ContentScheme, UnitIdentityKey, unit_aad, unit_key};
    let cipher = ContentCipher::new(algorithm);
    let scheme = ContentScheme::V1;
    let vault = VaultId(VAULT_ID);
    let epoch = KeyEpoch::for_key(&EPOCH_KEY);
    let mut body = ContentBody {
        size: plaintexts.iter().map(|plain| plain.len() as u64).sum(),
        mtime_ns: 1_700_000_000_123_456_789,
        executable: false,
        is_symlink: false,
        subtree: SubtreeId::ROOT,
        units: Vec::new(),
        content_type: content_type.into(),
        attributes: attributes.clone(),
    };
    let root_key = blake3::derive_key(labels::UNIT_IDENTITY, &SYNTHETIC_KEY);
    let subtree_preimage = [root_key.as_slice(), &body.subtree.0].concat();
    let subtree_key = blake3::derive_key(labels::UNIT_SUBTREE, &subtree_preimage);
    let names = UnitIdentityKey::from_master(&SYNTHETIC_KEY)?.subtree(&body.subtree);
    let mut units = Vec::new();
    for (index, plaintext) in plaintexts.iter().enumerate() {
        let id = names.unit_id(plaintext);
        assert_eq!(id, *blake3::keyed_hash(&subtree_key, plaintext).as_bytes());
        let epoch_subtree = blake3::derive_key(
            labels::EPOCH_SUBTREE,
            &[EPOCH_KEY.as_slice(), &body.subtree.0].concat(),
        );
        let key_preimage = [
            epoch_subtree.as_slice(),
            &scheme.code().to_be_bytes(),
            &crate::core::index::UNIT_ID_ALGORITHM.to_be_bytes(),
            &id,
        ]
        .concat();
        let key = unit_key(scheme, &EPOCH_KEY, &body.subtree, &id);
        assert_eq!(*key, blake3::derive_key(labels::UNIT_KEY, &key_preimage));
        let aad = unit_aad(scheme, &vault, &body.subtree, &epoch, &id);
        let nonce = vec![0x30 + index as u8; cipher.nonce_size()];
        let ciphertext = xchacha(
            &key,
            &nonce
                .clone()
                .try_into()
                .map_err(|_| crate::core::Error::Corrupted("nonce".into()))?,
            plaintext,
            &aad,
        )?;
        assert_eq!(
            cipher.decrypt_with_aad(&ciphertext, &nonce, &aad, &key)?,
            *plaintext
        );
        let ciphertext = [nonce, ciphertext].concat();
        body.units.push(crate::core::index::UnitRef {
            id,
            plain_len: plaintext.len() as u32,
        });
        units.push(json!({
            "unit_id": hex(&id),
            "unit_key_preimage": hex(&key_preimage),
            "unit_key": hex(&*key),
            "unit_aad": hex(&aad),
            "ciphertext": hex(&ciphertext),
        }));
    }
    let record = VersionRecord::new(
        FileId([0x11; 16]),
        Vec::new(),
        "fixtures/content".into(),
        VersionBody::Content(body.clone()),
    )?;
    let decoded: pb::VersionBody =
        crate::core::wire::decode_message(record.original_body().body())?;
    let Some(pb::version_body::Version::Content(content)) = decoded.version else {
        return Err(crate::core::Error::Corrupted(
            "Synthetic content body".into(),
        ));
    };
    let plaintext: Vec<u8> = plaintexts.concat();
    // A body of more than one unit names its manifest by digest, so the
    // vector carries the pages a reader needs, in digest order.
    let mut pages: Vec<_> = record.manifest_pages()?.0.into_iter().collect();
    pages.sort_by_key(|(digest, _)| *digest);
    let pages = pages
        .iter()
        .map(|(digest, page)| {
            Ok(json!({
                "digest": hex(digest),
                "kind": if page.is_root() { "root" } else { "leaf" },
                "wire": hex(&page.canonical_bytes()?),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "name": name, "kind": "content", "step": "6.8",
        "manifest_pages": pages,
        "master_key": hex(&SYNTHETIC_KEY),
        "epoch_key": hex(&EPOCH_KEY),
        "epoch": hex(&epoch.0),
        "vault_id": hex(&VAULT_ID),
        "scheme": scheme.code(),
        "content_body": hex(&content.encode_to_vec()),
        "unit_identity_context": labels::UNIT_IDENTITY,
        "unit_root_key": hex(&root_key),
        "unit_subtree_context": labels::UNIT_SUBTREE,
        "unit_subtree_preimage": hex(&subtree_preimage),
        "unit_subtree_key": hex(&subtree_key),
        "unit_key_context": labels::UNIT_KEY,
        "units": units,
        "plaintext": hex(&plaintext),
        "content_type": content_type,
        "attributes": attributes.iter().map(|a| json!([a.key, hex(&a.value)])).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod format_polish_content_tests {
    use super::*;

    #[test]
    fn content_unit_keys_bind_scheme_and_identity_and_names_repeat() -> Result<()> {
        let empty = content_vector(
            EncryptionAlgorithm::XChaCha20Poly1305,
            "empty",
            &[],
            "application/octet-stream",
            Vec::new(),
        )?;
        assert_eq!(empty["units"].as_array().map(Vec::len), Some(0));
        let multi = content_vector(
            EncryptionAlgorithm::XChaCha20Poly1305,
            "multi",
            &[b"first", b"second unit", b"first"],
            "application/octet-stream",
            Vec::new(),
        )?;
        let units = multi["units"]
            .as_array()
            .ok_or_else(|| crate::core::Error::Corrupted("missing units".into()))?;
        assert_eq!(units.len(), 3);
        // The same plaintext has the same name and key; a fresh nonce gives
        // other ciphertext.
        assert_eq!(units[0]["unit_id"], units[2]["unit_id"]);
        assert_eq!(units[0]["unit_key"], units[2]["unit_key"]);
        assert_ne!(units[0]["unit_id"], units[1]["unit_id"]);
        assert_ne!(units[0]["ciphertext"], units[2]["ciphertext"]);
        let preimage = units[0]["unit_key_preimage"]
            .as_str()
            .ok_or_else(|| crate::core::Error::Corrupted("missing preimage".into()))?;
        // Epoch subtree key, scheme 1, identity algorithm 1, identity.
        assert_eq!(preimage.len(), 2 * (32 + 4 + 4 + 32));
        assert_eq!(&preimage[64..80], "0000000100000001");
        Ok(())
    }
}

fn object_identity_vector() -> Result<Value> {
    use crate::core::index::{NamespaceKind, ObjectIdentity, ObjectIdentityKey};
    let key = ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?;
    let path = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [0x41; 16]);
    let identities = vec![
        ObjectIdentity::object(&[0])?,
        ObjectIdentity::object(&[1; 160])?,
        ObjectIdentity::object(&[2; 1024])?,
        ObjectIdentity::object(b"a/b\0c")?,
        ObjectIdentity::object("é".as_bytes())?,
        ObjectIdentity::object("e\u{301}".as_bytes())?,
        path.clone(),
        ObjectIdentity::object(&path.object_key)?,
    ];
    let samples = identities
        .iter()
        .map(|identity| -> Result<Value> {
            let namespace_kind = if identity.namespace_kind == NamespaceKind::Path {
                1
            } else {
                2
            };
            let entry_kind = identity.entry_kind.code();
            let mut preimage = labels::FILE_ID.as_bytes().to_vec();
            preimage.push(0);
            preimage.push(namespace_kind);
            preimage.push(entry_kind);
            preimage.extend_from_slice(&identity.object_key);
            Ok(
                json!({"namespace_kind":namespace_kind, "entry_kind":entry_kind,
            "key_hex":hex(&identity.object_key), "file_id_preimage_hex":hex(&preimage),
            "file_id_hex":hex(&key.file_id(identity)?.0)}),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(
        json!({"name":"stable byte-exact object and path identity", "kind":"object-identity", "step":"6.9",
        "synthetic_master_key_hex":hex(&SYNTHETIC_KEY),
        "derived_identity_key_hex":hex(&blake3::derive_key(labels::OBJECT_IDENTITY, &SYNTHETIC_KEY)),
        "samples":samples}),
    )
}

fn epoch_chain_vector(with_history: bool) -> Result<Value> {
    use crate::core::crypto::AlgorithmScope;
    let epoch = KeyEpoch::for_key(&EPOCH_KEY);
    let chain_key = blake3::derive_key(labels::EPOCH_CHAIN_KEY, &EPOCH_KEY);
    let mut context = labels::EPOCH_CHAIN.as_bytes().to_vec();
    context.extend_from_slice(&VAULT_ID);
    context.extend_from_slice(&1u32.to_be_bytes());
    context.extend_from_slice(&epoch.0);
    let nonce = [0x48; 24];
    let mut aad = labels::EPOCH_CHAIN.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&VAULT_ID);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&epoch.0);
    let parent_epoch = KeyEpoch::for_key(&SYNTHETIC_KEY);
    let mut old_keys =
        std::collections::BTreeMap::from([(parent_epoch, zeroize::Zeroizing::new(SYNTHETIC_KEY))]);
    let historical_key = [0x49; 32];
    let historical_id = KeyEpoch::for_key(&historical_key);
    let history = if with_history {
        old_keys.insert(historical_id, zeroize::Zeroizing::new(historical_key));
        vec![historical_id]
    } else {
        vec![]
    };
    let plaintext = crate::core::wire::keys::encode_epoch_keys(&old_keys);
    let ciphertext = xchacha(&chain_key, &nonce, &plaintext, &aad)?;
    let frame = pb::AeadCiphertext {
        algorithm: 1,
        nonce: nonce.to_vec(),
        ciphertext,
    };
    assert_eq!(
        crate::core::wire::keys::open_aead(
            &chain_key,
            &frame,
            labels::EPOCH_CHAIN,
            &context[labels::EPOCH_CHAIN.len()..],
            AlgorithmScope::SealedBoxAead
        )?,
        plaintext
    );
    assert_eq!(
        crate::core::vault::devices::verified_epoch_chain(
            &EPOCH_KEY,
            &frame.encode_to_vec(),
            &VaultId(VAULT_ID),
            epoch,
            &[parent_epoch],
            &history,
        ),
        old_keys,
    );
    Ok(
        json!({"name":if with_history {"historical epoch key alongside parent"} else {"previous epoch keys under derived chain key"}, "kind":"epoch-chain", "step":"6.6",
        "epoch_key":hex(&EPOCH_KEY), "parent_epoch_key":hex(&SYNTHETIC_KEY), "vault_id":hex(&VAULT_ID), "key_epoch":hex(&epoch.0),
        "chain_context":labels::EPOCH_CHAIN, "chain_key_preimage":hex(&EPOCH_KEY),
        "chain_key":hex(&chain_key), "aad_preimage":hex(&aad),
        "plaintext":hex(&*plaintext), "frame":hex(&frame.encode_to_vec()),
        "historical_key_epochs":history.iter().map(|id| hex(&id.0)).collect::<Vec<_>>() }),
    )
}

fn identity_roots_vector() -> Result<Value> {
    use crate::core::index::{ObjectIdentity, ObjectIdentityKey, VersionId, VersionRecord};
    use crate::core::storage::metadata_store::StoredVersion;
    use crate::core::wire::WireValue;
    let path = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [0x41; 16]);
    let object = ObjectIdentity::object(&path.object_key)?;
    let identity_key = ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?;
    let make = |identity: ObjectIdentity,
                time_ms,
                parents: Vec<VersionId>,
                body: VersionBody|
     -> Result<StoredVersion> {
        let path = if identity.namespace_kind == crate::core::index::NamespaceKind::Path {
            "root-vector"
        } else {
            ""
        };
        let file = identity_key.file_id(&identity)?;
        let record = VersionRecord::new_with_identity(file, parents, path.into(), body, identity)?;
        let device = seeded_device(0x61)?;
        Ok(StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &crate::core::index::IndexRecord::Version(record.clone()),
                device,
            )?,
            record,
            device,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms,
        })
    };
    let content = |value: u8| {
        VersionBody::Content(ContentBody {
            size: 0,
            mtime_ns: i64::from(value),
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: Vec::new(),
            content_type: "application/octet-stream".into(),
            attributes: Vec::new(),
        })
    };
    let p = make(path.clone(), 20, vec![], content(1))?;
    let o = make(object.clone(), 10, vec![], content(2))?;
    let child = make(path.clone(), 30, vec![p.record.id], content(3))?;
    let switch = make(object.clone(), 40, vec![p.record.id], content(4))?;
    let earlier = make(path.clone(), 5, vec![], content(5))?;
    let anonymous = make(object.clone(), 1, vec![], VersionBody::FileTombstone)?;
    let bad_child = make(object.clone(), 2, vec![anonymous.record.id], content(6))?;
    let good_child = make(object.clone(), 31, vec![o.record.id], content(7))?;
    let orphan = make(object, 2, vec![VersionId([0x42; 32])], content(8))?;
    let dir_path =
        ObjectIdentity::path_from_token(crate::core::index::EntryKind::Directory, [0x41; 16]);
    let directory = make(
        dir_path.clone(),
        3,
        vec![],
        VersionBody::Directory(crate::core::index::DirectoryBody::default()),
    )?;
    let deleted_directory = make(
        dir_path,
        4,
        vec![directory.record.id],
        VersionBody::DirectoryTombstone,
    )?;
    let cases = [
        (
            "object root is earlier",
            vec![p.clone(), child.clone(), switch.clone(), o.clone()],
            vec![p.record.id, child.record.id, o.record.id],
            None,
        ),
        (
            "arrival reversal",
            vec![o.clone(), switch, child.clone(), p.clone()],
            vec![p.record.id, child.record.id, o.record.id],
            None,
        ),
        (
            "earlier path arrives late",
            vec![o.clone(), child.clone(), p.clone(), earlier.clone()],
            vec![earlier.record.id, p.record.id, child.record.id, o.record.id],
            None,
        ),
        (
            "ineligible earlier root",
            vec![earlier.clone(), o.clone(), p.clone()],
            vec![o.record.id, p.record.id],
            Some(earlier.record.id),
        ),
        (
            "anonymous tombstone and descendants",
            vec![anonymous, bad_child, o.clone()],
            vec![o.record.id],
            None,
        ),
        (
            "missing parent cannot create",
            vec![orphan.clone()],
            vec![],
            None,
        ),
        (
            "valid parent arrives late",
            vec![good_child.clone(), o.clone(), orphan],
            vec![o.record.id, good_child.record.id],
            None,
        ),
        (
            "directory class and its tombstone",
            vec![
                p.clone(),
                child.clone(),
                directory.clone(),
                deleted_directory.clone(),
            ],
            vec![
                p.record.id,
                child.record.id,
                directory.record.id,
                deleted_directory.record.id,
            ],
            None,
        ),
    ];
    let mut samples = Vec::new();
    for (name, mut inputs, expected, excluded) in cases {
        for (index, input) in inputs.iter_mut().enumerate() {
            input.seq = index as u64 + 1;
        }
        let expected: std::collections::BTreeSet<_> = expected.into_iter().collect();
        assert_eq!(
            crate::core::index::identity_projection::select(&inputs, |v| Ok(
                Some(v.record.id) != excluded
            ))?
            .selected,
            expected,
            "identity projection vector: {name}"
        );
        let rows = inputs.iter().map(|v| -> Result<Value> { Ok(json!({
            "input_hex":hex(&crate::core::storage::entry_store::VersionInput(v.clone()).encode_wire()?),
            "source_eligible":Some(v.record.id) != excluded,
        })) }).collect::<Result<Vec<_>>>()?;
        samples.push(json!({"name":name,"inputs":rows,
            "selected_version_ids_hex":expected.into_iter().map(|id| hex(&id.0)).collect::<Vec<_>>()}));
    }
    Ok(
        json!({"name":"valid creation roots and complete identity parent DAGs", "kind":"identity-roots", "step":"8.1",
        "synthetic_master_key_hex":hex(&SYNTHETIC_KEY), "samples":samples}),
    )
}

fn member_declarations_vector() -> Result<Value> {
    let device = DeviceKey::from_seed(&DEVICE_SEED)?;
    let recovery = RecoveryKey::from_secret_for_test(RECOVERY_SECRET)?;
    let mut member = crate::core::index::MemberRecord {
        device: device.device_id(),
        name: "synthetic declaration vector".into(),
        kx_pk: device.kx_public(),
        role: crate::core::index::Role::Partial,
        owner_label: "synthetic owner".into(),
        access_role: crate::core::index::AccessRole::Admin,
        added_by: device.device_id(),
        sealed_epoch_key_bundle: vec![],
        recovery_proof: vec![],
        enrollment_epoch: KeyEpoch([0; 32]),
        max_format: 1,
        readable_content_schemes: None,
    };
    let body = crate::core::index::membership::enrollment_message(VaultId(VAULT_ID), &member)?;
    let signed_message =
        crate::core::wire::domain_signed_message(labels::RECOVERY_ENROLLMENT, &body);
    let signature = crate::core::crypto::Signature::new(
        crate::core::crypto::SignatureAlgorithm::Ed25519,
        &recovery.sign(&signed_message),
    )?;
    let signer = crate::core::crypto::PublicKey::new(
        crate::core::crypto::PublicKeyAlgorithm::Ed25519,
        &recovery.verification_key(),
    )?;
    member.recovery_proof = crate::core::wire::SignedBytes::from_parts_with_domain(
        labels::RECOVERY_ENROLLMENT,
        body.clone(),
        signature,
        signer,
    )?
    .encode_protobuf();
    let original = crate::core::index::encode_record_body(
        &crate::core::index::IndexRecord::Member(member.clone()),
        member.device,
    )?;
    assert_eq!(
        crate::core::index::decode_record_body(&original, member.device)?,
        crate::core::index::IndexRecord::Member(member.clone())
    );
    Ok(
        json!({"name":"member declarations bound into recovery enrollment", "kind":"member-declarations", "step":"8.2",
        "member_record_hex":hex(original.body()), "enrollment_body_hex":hex(&body),
        "recovery_verifier_hex":hex(&recovery.verification_key()), "owner_label":member.owner_label,
        "access_role":3, "storage_role":2}),
    )
}

fn pending_vector(
    record: crate::core::index::IndexRecord,
    name: &str,
    device: crate::core::DeviceId,
) -> Result<Value> {
    let version_id = match &record {
        crate::core::index::IndexRecord::Version(version) => Some(hex(&version.id.0)),
        _ => None,
    };
    let referenced_content_bytes = crate::core::storage::pending::record_content_bytes(&record);
    let body = crate::core::index::encode_record_body(&record, device)?;
    let commit = crate::core::index::RecordCommit {
        commit_time_ms: 1000,
    };
    let record = crate::core::wire::metadata_generated::LocalPendingRecord {
        original_record: body.body().to_vec(),
        committed_epoch_ms: 1000,
    };
    let state = crate::core::wire::metadata_generated::LocalPendingPublication {
        first_id: 128,
        last_allocated_id: 128,
        planned_sequence: 9,
        key_epoch: vec![0; 32],
        record_count: 1,
        payload_length_bytes: crate::core::storage::pending::wire_length(&body, commit),
        min_committed_epoch_ms: 1000,
        max_committed_epoch_ms: 1000,
        referenced_content_bytes,
    };
    Ok(json!({"name":name,"kind":"local-pending","step":"5.2",
        "record":hex(&record.encode_to_vec()),"state":hex(&state.encode_to_vec()),
        "original_record":hex(body.body()),"version_id":version_id,"referenced_content_bytes":referenced_content_bytes}))
}

fn manifest() -> Result<String> {
    use crate::core::{index::ObjectIdentityKey, wire::WireValue};
    let (config, kek) = configuration()?;
    let config_bytes = config.password_source()?.encode_to_vec();
    let recovery = RecoveryKey::from_secret_for_test(RECOVERY_SECRET).unwrap();
    let local = LocalCrypto::derive(&LOCAL_KEY)?;
    let seal_key = blake3::derive_key(labels::LOCAL_SEAL, &LOCAL_KEY);
    let lookup_key = blake3::derive_key(labels::LOCAL_LOOKUP, &LOCAL_KEY);
    let lookup = local.lookup(labels::LOOKUP_PATH, b"docs/report.txt");
    let mut expected_lookup = blake3::Hasher::new_keyed(&lookup_key);
    let mut lookup_preimage = (labels::LOOKUP_PATH.len() as u32).to_be_bytes().to_vec();
    lookup_preimage.extend_from_slice(labels::LOOKUP_PATH.as_bytes());
    lookup_preimage.extend_from_slice(b"docs/report.txt");
    expected_lookup.update(&lookup_preimage);
    assert_eq!(expected_lookup.finalize().as_bytes(), &lookup);
    let mut old_lookup = blake3::Hasher::new_keyed(&lookup_key);
    old_lookup.update(&(labels::LOOKUP_PATH.len() as u64).to_le_bytes());
    old_lookup.update(labels::LOOKUP_PATH.as_bytes());
    old_lookup.update(b"docs/report.txt");
    assert_ne!(old_lookup.finalize().as_bytes(), &lookup);
    let unlock_identity = b"synthetic-source";
    let mut unlock_source_aad = labels::LOCAL_UNLOCK_SOURCE.as_bytes().to_vec();
    unlock_source_aad.push(0);
    unlock_source_aad.extend_from_slice(&1u32.to_be_bytes());
    unlock_source_aad.extend_from_slice(&(unlock_identity.len() as u32).to_be_bytes());
    unlock_source_aad.extend_from_slice(unlock_identity);
    let row_key = [0x11; 16];
    let row_value = crate::core::wire::metadata_generated::BytesValue {
        value: b"synthetic local row".to_vec(),
    }
    .encode_to_vec();
    let row_nonce = [0x4d; 24];
    let row_aad = LocalCrypto::aad("files", &row_key, EncryptionAlgorithm::XChaCha20Poly1305);
    let sealed_row = pb::AeadCiphertext {
        algorithm: 1,
        nonce: row_nonce.to_vec(),
        ciphertext: xchacha(&seal_key, &row_nonce, &row_value, &row_aad)?,
    }
    .encode_to_vec();
    assert_eq!(
        local.open("files", &row_key, &sealed_row)?.as_slice(),
        row_value.as_slice()
    );
    let device = DeviceKey::from_seed(&DEVICE_SEED)?;
    let epoch = KeyEpoch::for_key(&EPOCH_KEY);
    let member_wrap_aad = crate::core::vault::devices::member_wrap_aad(&VaultId(VAULT_ID), epoch);
    let sealed_epoch_key = sealed_box(
        &device.kx_public(),
        &EPOCH_KEY,
        labels::EPOCH_MEMBER_WRAP,
        &member_wrap_aad,
        0x46,
    )?;
    assert_eq!(
        device
            .open_sealed(
                &sealed_epoch_key,
                labels::EPOCH_MEMBER_WRAP,
                &member_wrap_aad
            )?
            .as_slice(),
        EPOCH_KEY
    );
    let recovery_wrap_aad =
        crate::core::vault::devices::recovery_wrap_aad(&VaultId(VAULT_ID), epoch);
    let sealed_recovery_key = sealed_box(
        &recovery.public_key(),
        &EPOCH_KEY,
        labels::EPOCH_RECOVERY_WRAP,
        &recovery_wrap_aad,
        0x47,
    )?;
    assert_eq!(
        recovery
            .open_sealed(
                &sealed_recovery_key,
                labels::EPOCH_RECOVERY_WRAP,
                &recovery_wrap_aad
            )?
            .as_slice(),
        EPOCH_KEY
    );
    let recovery_bundle_aad = crate::core::vault::devices::recovery_bundle_aad(epoch);
    let bundle_keys =
        std::collections::BTreeMap::from([(epoch, zeroize::Zeroizing::new(EPOCH_KEY))]);
    let bundle_plaintext = crate::core::wire::keys::encode_epoch_keys(&bundle_keys);
    let sealed_recovery_bundle = sealed_box(
        &recovery.public_key(),
        &bundle_plaintext,
        labels::RECOVERY_BUNDLE,
        &recovery_bundle_aad,
        0x49,
    )?;
    assert_eq!(
        recovery
            .open_sealed(
                &sealed_recovery_bundle,
                labels::RECOVERY_BUNDLE,
                &recovery_bundle_aad
            )?
            .as_slice(),
        bundle_plaintext.as_slice()
    );
    let version_body = std::fs::read(vector_path("version-body.pb"))?;
    let version_id = blake3::derive_key(labels::VERSION_ID, &version_body);
    let policy = crate::core::VaultPolicy {
        key_epoch_rotation_ms: 90 * crate::core::DAY_MS,
        recovery_notice_ms: 7 * crate::core::DAY_MS,
        offline_member_max_ms: 90 * crate::core::DAY_MS,
        local_only_patterns: vec![".DS_Store".into(), "target/".into(), "!keep.log".into()],
        local_only_rule_files: vec![".cipherfs-local".into()],
    };
    let policy_body = crate::core::index::encode_record_body(
        &crate::core::index::IndexRecord::VaultPolicy(policy.clone()),
        device.device_id(),
    )?;
    assert_eq!(
        crate::core::index::decode_record_body(&policy_body, device.device_id())?,
        crate::core::index::IndexRecord::VaultPolicy(policy)
    );
    let epoch_record = crate::core::index::IndexRecord::EpochKeys {
        epoch,
        parents: vec![KeyEpoch([0; 32])],
        recovery_pk: Some(recovery.public_key()),
        recovery_verify_pk: Some(recovery.verification_key()),
        wraps: vec![(device.device_id(), sealed_epoch_key.clone())],
        recovery_wrap: vec![],
        recovery_rotation: None,
        historical_key_epochs: vec![],
        prev_key_under_new: vec![],
    };
    let epoch_body = crate::core::index::encode_record_body(&epoch_record, device.device_id())?;
    assert_eq!(
        crate::core::index::decode_record_body(&epoch_body, device.device_id())?,
        epoch_record
    );
    let reference = crate::core::index::SegmentRef {
        device: device.device_id(),
        seq: 2,
        hash: [0x43; 32],
    };
    let notice_records = [
        crate::core::index::IndexRecord::RecoveryClaim,
        crate::core::index::IndexRecord::RecoveryObjection { claim: reference },
        crate::core::index::IndexRecord::RecoveryClaimActivation { claim: reference },
    ]
    .iter()
    .map(|record| {
        let body = crate::core::index::encode_record_body(record, device.device_id())?;
        assert_eq!(
            crate::core::index::decode_record_body(&body, device.device_id())?,
            *record
        );
        Ok(hex(body.body()))
    })
    .collect::<Result<Vec<_>>>()?;
    let received_hash = id_text_bytes::<32>();
    let received_encryption = crate::core::index::UnitEncryption {
        scheme: crate::core::index::ContentScheme::CURRENT,
        // Not the unit's bytes: the path may name the epoch but never the unit.
        epoch: crate::core::index::KeyEpoch([0x3c; 32]),
        subtree: crate::core::index::SubtreeId([0x5a; 16]),
    };
    // A received unit's directory is named by the device-local lookup of the
    // unit, never by the unit itself.
    let received_local_key = [0x4c; 32];
    let received_keys =
        crate::core::storage::local_crypto::LocalCrypto::derive(&received_local_key)?;
    let mut checks = vec![
        json!({
            "kind": "received-unit-name",
            "name": "one received copy per encryption before a pack locator arrives",
            "unit_hash_hex": hex(&received_hash),
            "local_key_hex": hex(&received_local_key),
            "scheme": received_encryption.scheme.code(),
            "key_epoch_hex": hex(&received_encryption.epoch.0),
            "subtree_id_hex": hex(&received_encryption.subtree.0),
            "path": format!(
                "staging/{}/{}",
                crate::core::vault::incoming_units::name(&received_keys, &received_hash),
                crate::core::vault::incoming_units::copy_name(received_encryption)
            ),
        }),
        json!({
            "kind": "cache-descriptor",
            "name": "device-owned cache volume descriptor",
            "json": crate::core::vault::cache_storage::descriptor_format_vector()?,
            "vault_id_hex": hex(&[0; 16]),
            "device_id_hex": hex(&[0; 32]),
            "volume_id_hex": hex(&[0; 16]),
        }),
        object_identity_vector()?,
        identity_roots_vector()?,
        super::presentation_vectors::shown_presentation_vector()?,
        super::closed_past_vectors::closed_past_vector()?,
        member_declarations_vector()?,
        {
            let original = std::fs::read(vector_path("segment.cfs"))?;
            let mut payload: crate::core::wire::metadata_generated::OriginalSegmentPayload =
                crate::core::wire::decode_message(&std::fs::read(vector_path(
                    "segment-payload.pb",
                ))?)?;
            let mut context: pb::SegmentContext =
                crate::core::wire::decode_message(&payload.context)?;
            let previous_hash = [0x70; 32];
            context.previous_hash = Some(crate::core::wire::index::digest_to_proto(&previous_hash));
            context.authority = Some(pb::SegmentAuthority {
                previous_authority: None,
                dependencies: vec![],
                carries_authority: true,
            });
            // The own predecessor comes from previous_hash, never the list.
            context.author_list = vec![];
            let sealed_epoch_ms = context.sealed_epoch_ms;
            payload.context = context.encode_to_vec();
            let record = crate::core::index::IndexRecord::MemberUpdate {
                name: Some("archive member update".into()),
                role: Some(crate::core::index::Role::Partial),
                max_format: Some(1),
                readable_content_schemes: None,
            };
            let body = crate::core::index::encode_record_body(&record, device.device_id())?;
            payload.records = vec![pb::IndexRecord {
                body: body.body().to_vec(),
                committed_epoch_ms: sealed_epoch_ms,
            }];
            let mut wire = original[..120].to_vec();
            wire[64..72].copy_from_slice(&7u64.to_be_bytes());
            let nonce = [0x6d; 24];
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&xchacha(
                &SYNTHETIC_KEY,
                &nonce,
                &payload.encode_to_vec(),
                &wire[..120],
            )?);
            wire.extend_from_slice(&device.sign(&wire));
            let source = crate::core::index::segment::decode(&wire, &SYNTHETIC_KEY)?;
            assert!(crate::core::index::authority::carries_authority(&source));
            let reference = crate::core::index::AuthorityRef {
                device: source.device,
                authority_seq: 1,
                segment_seq: 7,
                hash: crate::core::index::segment::segment_hash(&wire),
            };
            let mapping = reference.to_proto()?.encode_to_vec();
            let key = [source.device.0.as_slice(), &1u64.to_be_bytes()].concat();
            let nonce = [0x6f; 24];
            let aad = LocalCrypto::aad(
                "authority_map",
                &key,
                EncryptionAlgorithm::XChaCha20Poly1305,
            );
            let sealed = pb::AeadCiphertext {
                algorithm: 1,
                nonce: nonce.to_vec(),
                ciphertext: xchacha(&seal_key, &nonce, &mapping, &aad)?,
            }
            .encode_to_vec();
            assert_eq!(
                local.open("authority_map", &key, &sealed)?.as_slice(),
                mapping.as_slice()
            );
            json!({"name":"sealed permanent permission counter map", "kind":"authority-archive", "step":"2.3",
                "scope":"Signed source/counter binding and local sealed row encoding; no membership, checkpoint approval or finality.",
                "source_wire":hex(&wire), "index_key":hex(&SYNTHETIC_KEY), "mapping":hex(&mapping), "map_key":hex(&key),
                "sealed_mapping":hex(&sealed), "local_key":hex(&LOCAL_KEY)})
        },
        {
            let original = std::fs::read(vector_path("segment.cfs"))?;
            let template: crate::core::wire::metadata_generated::OriginalSegmentPayload =
                crate::core::wire::decode_message(&std::fs::read(vector_path(
                    "segment-payload.pb",
                ))?)?;
            let template_context: pb::SegmentContext =
                crate::core::wire::decode_message(&template.context)?;
            let index_key = crate::core::index::segment::index_key(&SYNTHETIC_KEY);
            let genesis_epoch = KeyEpoch::for_key(&SYNTHETIC_KEY);
            let mut previous = None;
            let mut parent_tips = Vec::new();
            let mut wires: Vec<Vec<u8>> = Vec::new();
            let mut rejected_genesis = Vec::new();
            for (number, seq) in [1u64, 4, 9].into_iter().enumerate() {
                let counter = number as u64 + 1;
                let records = if number == 0 {
                    let mut context = [0; 84];
                    context[..16].copy_from_slice(&VAULT_ID);
                    context[16..20].copy_from_slice(&1u32.to_be_bytes());
                    context[20..52].copy_from_slice(&genesis_epoch.0);
                    context[52..].copy_from_slice(&device.device_id().0);
                    let bundle = sealed_box(
                        &device.kx_public(),
                        &crate::core::wire::keys::encode_epoch_keys(&BTreeMap::from([(
                            genesis_epoch,
                            &SYNTHETIC_KEY,
                        )])),
                        labels::MEMBER_ADMISSION_BUNDLE,
                        &context,
                        0x71,
                    )?;
                    vec![
                        crate::core::index::IndexRecord::Genesis,
                        crate::core::index::IndexRecord::Member(crate::core::index::MemberRecord {
                            owner_label: "default".into(),
                            access_role: crate::core::index::AccessRole::ReadWrite,
                            device: device.device_id(),
                            name: "sparse authority vector".into(),
                            kx_pk: device.kx_public(),
                            role: crate::core::index::Role::Full,
                            added_by: device.device_id(),
                            sealed_epoch_key_bundle: bundle,
                            recovery_proof: vec![],
                            enrollment_epoch: genesis_epoch,
                            max_format: 1,
                            readable_content_schemes: None,
                        }),
                    ]
                } else {
                    vec![crate::core::index::IndexRecord::VaultPolicy(
                        crate::core::index::VaultPolicy {
                            key_epoch_rotation_ms: counter,
                            ..Default::default()
                        },
                    )]
                };
                let mut payload = template.clone();
                let mut seg_ctx = template_context.clone();
                let predecessor_hash = [0x40 + number as u8; 32];
                seg_ctx.base_anchor = if number == 0 {
                    None
                } else {
                    Some(crate::core::wire::index::digest_to_proto(
                        &crate::core::index::segment::segment_hash(&wires[0]),
                    ))
                };
                seg_ctx.previous_hash =
                    (seq > 1).then(|| crate::core::wire::index::digest_to_proto(&predecessor_hash));
                seg_ctx.author_list = vec![];
                seg_ctx.authority = Some(pb::SegmentAuthority {
                    previous_authority: previous
                        .map(|reference: crate::core::index::AuthorityRef| reference.to_proto())
                        .transpose()?,
                    dependencies: vec![],
                    carries_authority: true,
                });
                payload.context = seg_ctx.encode_to_vec();
                payload.records = records
                    .iter()
                    .map(|record| {
                        Ok(pb::IndexRecord {
                            body: crate::core::index::encode_record_body(
                                record,
                                device.device_id(),
                            )?
                            .body()
                            .to_vec(),
                            committed_epoch_ms: template_context.sealed_epoch_ms,
                        })
                    })
                    .collect::<Result<_>>()?;
                let sign =
                    |payload: &crate::core::wire::metadata_generated::OriginalSegmentPayload,
                     nonce: [u8; 24]|
                     -> Result<Vec<u8>> {
                        let mut wire = original[..120].to_vec();
                        wire[64..72].copy_from_slice(&seq.to_be_bytes());
                        wire[84..116].copy_from_slice(&genesis_epoch.0);
                        wire.extend_from_slice(&nonce);
                        wire.extend_from_slice(&xchacha(
                            &index_key,
                            &nonce,
                            &payload.encode_to_vec(),
                            &wire[..120],
                        )?);
                        wire.extend_from_slice(&device.sign(&wire));
                        Ok(wire)
                    };
                let wire = sign(&payload, [0x60 + number as u8; 24])?;
                if number == 0 {
                    let crate::core::index::IndexRecord::Member(member) = &records[1] else {
                        return Err(crate::core::Error::Corrupted(
                            "Missing genesis vector member".into(),
                        ));
                    };
                    for (name, seed) in [("missing-field-12", 0x74)] {
                        let mut variant = payload.clone();
                        let mut value = crate::core::wire::records::member_to_proto(member)?;
                        value.sealed_epoch_key_bundle = None;
                        let member_bytes = value.encode_to_vec();
                        let mut body = vec![0x8a, 0x01];
                        prost::encoding::encode_varint(member_bytes.len() as u64, &mut body);
                        body.extend_from_slice(&member_bytes);
                        variant.records[1].body = body;
                        let invalid = sign(&variant, [seed; 24])?;
                        let expected = "Genesis member must carry exactly one sealed epoch key";
                        assert!(
                            matches!(crate::core::index::segment::decode(&invalid, &index_key),
                                Err(crate::core::Error::Corrupted(message)) if message.contains(expected)),
                            "{name}"
                        );
                        rejected_genesis.push(json!({"reason":name,"source_wire":hex(&invalid)}));
                    }
                }
                let source = crate::core::index::segment::decode(&wire, &index_key)?;
                assert_eq!(
                    source.causality.authority,
                    crate::core::index::authority::from_parent_tips(&source, parent_tips)?
                );
                let position = crate::core::index::SegmentRef {
                    device: device.device_id(),
                    seq,
                    hash: crate::core::index::segment::segment_hash(&wire),
                };
                parent_tips = source.causality.authority.after(position, true)?;
                previous = parent_tips.first().copied();
                wires.push(wire);
            }
            json!({"name":"permission-only chain across ordinary log gaps", "kind":"sparse-authority-chain", "step":"2.3",
                "scope":"Exact signed permission graph with anchored genesis and master binding; no file-state completeness, checkpoint approval or finality.",
                "source_wires":wires.iter().map(|wire| hex(wire)).collect::<Vec<_>>(),
                "rejected_genesis":rejected_genesis,
                "index_key":hex(&index_key[..]), "master_key":hex(&SYNTHETIC_KEY), "vault_id":hex(&VAULT_ID),
                "genesis_device":hex(&device.device_id().0), "genesis_hash":hex(blake3::hash(&wires[0]).as_bytes()),
                "authority_counters":[1,2,3], "ordinary_positions":[1,4,9]})
        },
        {
            let mut payload: crate::core::wire::metadata_generated::OriginalSegmentPayload =
                crate::core::wire::decode_message(&std::fs::read(vector_path(
                    "segment-payload.pb",
                ))?)?;
            let mut context: pb::SegmentContext =
                crate::core::wire::decode_message(&payload.context)?;
            let observed = crate::core::index::SegmentRef {
                device: seeded_device(0x39)?,
                seq: 23,
                hash: [0x3a; 32],
            };
            let reference = crate::core::wire::index::segment_ref_to_proto(&observed);
            let record = crate::core::index::IndexRecord::Revoke {
                device: observed.device,
            };
            context.authority = Some(pb::SegmentAuthority {
                previous_authority: None,
                dependencies: vec![],
                carries_authority: true,
            });
            let body = crate::core::index::encode_record_body(&record, device.device_id())?;
            context.author_list = vec![reference];
            let sealed_epoch_ms = context.sealed_epoch_ms;
            payload.context = context.encode_to_vec();
            payload.records = vec![pb::IndexRecord {
                body: body.body().to_vec(),
                committed_epoch_ms: sealed_epoch_ms,
            }];
            let original = std::fs::read(vector_path("segment.cfs"))?;
            let mut wire = original[..120].to_vec();
            let nonce = [0x38; 24];
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&xchacha(
                &SYNTHETIC_KEY,
                &nonce,
                &payload.encode_to_vec(),
                &wire[..120],
            )?);
            wire.extend_from_slice(&device.sign(&wire));
            let source = crate::core::index::segment::decode(&wire, &SYNTHETIC_KEY)?;
            assert_eq!(source.records, vec![record]);
            json!({"name":"exact observed revocation cutoff", "kind":"revocation-observed", "step":"2.3",
                "scope":"Mathematical signed source binding; no authority proof, epoch approval or finality.",
                "wire":hex(&wire), "index_key":hex(&SYNTHETIC_KEY),
                "target":hex(&observed.device.0), "accepted_through_seq":observed.seq, "observed_hash":hex(&observed.hash)})
        },
        {
            let mut payload: crate::core::wire::metadata_generated::OriginalSegmentPayload =
                crate::core::wire::decode_message(&std::fs::read(vector_path(
                    "segment-payload.pb",
                ))?)?;
            let mut context: pb::SegmentContext =
                crate::core::wire::decode_message(&payload.context)?;
            let dependency = crate::core::index::SegmentRef {
                device: seeded_device(0x31)?,
                seq: 17,
                hash: [0x32; 32],
            };
            context.author_list = vec![crate::core::wire::index::segment_ref_to_proto(&dependency)];
            payload.context = context.encode_to_vec();
            let original_wire = std::fs::read(vector_path("segment.cfs"))?;
            let mut wire = original_wire[..120].to_vec();
            let nonce = [0x37; 24];
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&xchacha(
                &SYNTHETIC_KEY,
                &nonce,
                &payload.encode_to_vec(),
                &wire[..120],
            )?);
            wire.extend_from_slice(&device.sign(&wire));
            let source = crate::core::index::segment::decode(&wire, &SYNTHETIC_KEY)?;
            assert_eq!(source.causality.listed, vec![dependency]);
            let contribution =
                crate::core::index::checkpoint::Contribution::from_version(&source, 0)?;
            json!({"name":"signed author list past the base cut", "kind":"causal-source-original", "step":"2.3",
                "scope":"Mathematical signed source claim; no parent authority proof or checkpoint approval.",
                "wire":hex(&wire), "index_key":hex(&SYNTHETIC_KEY), "key":hex(contribution.key()),
                "value":hex(contribution.value()), "commit_time_ms":contribution.commit_time_ms(),
                "parent_author":hex(&dependency.device.0),"parent_seq":dependency.seq,"parent_hash":hex(&dependency.hash)})
        },
        {
            use crate::core::index::checkpoint::{
                Contribution, ContributionKind, ShardLimits, seal_shard_with_nonce,
            };
            use crate::core::index::checkpoint_catalogue::{
                CatalogueLimits, CatalogueWalker, ShardReference,
            };
            use crate::core::index::checkpoint_manifest::{
                AuthorRoot, Manifest, ManifestLimits, open_manifest, seal_manifest_with_nonce,
            };
            let segment_bytes = std::fs::read(vector_path("segment.cfs"))?;
            let segment_hash = crate::core::index::segment::segment_hash(&segment_bytes);
            let source = crate::core::index::segment::decode(&segment_bytes, &SYNTHETIC_KEY)?;
            let input = Contribution::from_version(&source, 0)?;
            let shard_bytes = seal_shard_with_nonce(
                VaultId(VAULT_ID),
                ContributionKind::Entries,
                KeyEpoch(EPOCH_KEY),
                &SYNTHETIC_KEY,
                std::slice::from_ref(&input),
                ShardLimits::default(),
                [0x22; 24],
            )?;
            let shard = ShardReference::from_shard(
                VaultId(VAULT_ID),
                ContributionKind::Entries,
                &SYNTHETIC_KEY,
                &shard_bytes,
                ShardLimits::default(),
            )?;
            let leaf_payload = pb::CheckpointCataloguePayload {
                level: 0,
                entries: vec![pb::CheckpointCatalogueEntry {
                    kind: Some(pb::checkpoint_catalogue_entry::Kind::Shard(
                        crate::core::wire::decode_message(&shard.canonical_bytes()?)?,
                    )),
                }],
            };
            let (leaf, leaf_bytes) = catalogue_fixture_page(
                leaf_payload,
                shard.first_bound(),
                shard.last_bound(),
                0x23,
            )?;
            let root_payload = pb::CheckpointCataloguePayload {
                level: 1,
                entries: vec![pb::CheckpointCatalogueEntry {
                    kind: Some(pb::checkpoint_catalogue_entry::Kind::Child(
                        crate::core::wire::decode_message(&leaf.canonical_bytes()?)?,
                    )),
                }],
            };
            let (root, root_bytes) = catalogue_fixture_page(
                root_payload,
                shard.first_bound(),
                shard.last_bound(),
                0x24,
            )?;
            let mut walker =
                CatalogueWalker::new(VaultId(VAULT_ID), root.clone(), CatalogueLimits::default())?;
            let mut fetch = |name: &crate::core::index::ObjectName| {
                Ok(if *name == root.name() {
                    Some(root_bytes.clone())
                } else if *name == leaf.name() {
                    Some(leaf_bytes.clone())
                } else {
                    None
                })
            };
            assert_eq!(
                walker.next(&mut fetch, &SYNTHETIC_KEY)?,
                Some(shard.clone())
            );
            assert!(walker.next(&mut fetch, &SYNTHETIC_KEY)?.is_none());
            assert!(walker.is_complete());
            let mut index_size_summary =
                crate::core::index::checkpoint_manifest::IndexSizeSummary {
                    catalogue_and_shard_length_bytes: (root_bytes.len()
                        + leaf_bytes.len()
                        + shard_bytes.len())
                        as u64,
                    ..Default::default()
                };
            index_size_summary.add_original(ContributionKind::Entries, &input)?;
            let claim = Manifest {
                vault_id: VaultId(VAULT_ID),
                publisher: device.device_id(),
                publication_seq: 7,
                base_anchor: [0x42; 32],
                frontier: vec![crate::core::index::SegmentRef {
                    device: source.device,
                    seq: source.seq,
                    hash: segment_hash,
                }],
                authority_tips: vec![],
                catalog_root: root.clone(),
                author_roots: vec![AuthorRoot {
                    author: source.device,
                    root: [0x78; 32],
                    contribution_count: 1,
                }],
                authority_archive_pages: Default::default(),
                anchor_archive_pages: Default::default(),
                index_size_summary,
            };
            let wire = seal_manifest_with_nonce(
                &claim,
                KeyEpoch(EPOCH_KEY),
                &SYNTHETIC_KEY,
                &device,
                ManifestLimits::default(),
                [0x25; 24],
                1,
            )?;
            assert_eq!(
                open_manifest(&wire, &SYNTHETIC_KEY, ManifestLimits::default())?.manifest,
                claim
            );
            json!({"name":"signed checkpoint publication and recursive catalogue", "kind":"checkpoint-publication", "step":"2.3",
                "scope":"Mathematically authenticated publication claim; no author approval or finality permission.",
                "vault_id":hex(&VAULT_ID), "index_key":hex(&SYNTHETIC_KEY), "base_anchor":hex(&[0x42; 32]),
                "genesis_hash":hex(&[0x43; 32]),
                "manifest_wire":hex(&wire), "manifest_payload":hex(&claim.canonical_bytes(ManifestLimits::default())?),
                "manifest_name":crate::core::index::ObjectName::checkpoint(device.device_id(),7,&wire)?.to_string(),
                "catalogue_root":hex(&root.canonical_bytes()?), "catalogue_pages":[
                    {"name":root.name().to_string(),"wire":hex(&root_bytes)}, {"name":leaf.name().to_string(),"wire":hex(&leaf_bytes)}],
                "shard_reference":hex(&shard.canonical_bytes()?),"shard_wire":hex(&shard_bytes)})
        },
        {
            use crate::core::index::checkpoint::{CONTRIBUTION_ADMISSION_MAX_BYTES, Contribution};
            let bytes = std::fs::read(vector_path("segment.cfs"))?;
            let original = crate::core::index::segment::decode(&bytes, &SYNTHETIC_KEY)?;
            let hash = crate::core::index::segment::segment_hash(&bytes);
            let input = Contribution::from_version(&original, 0)?;
            let descriptor = crate::core::index::checkpoint_inputs::OriginalContributions::new(
                &original,
                hash,
                bytes.len() as u64,
            )
            .next()
            .ok_or_else(|| crate::core::Error::Corrupted("Missing vector descriptor".into()))??
            .contribution;
            json!({"name":"checkpoint immutable original source", "kind":"checkpoint-record-input", "step":"7.4",
                "file":"segment.cfs", "index_key":hex(&SYNTHETIC_KEY),
                "key":hex(input.key()), "value":hex(input.value()), "commit_time_ms":input.commit_time_ms(),
                "descriptor_key":hex(descriptor.key()), "descriptor_value":hex(descriptor.value()),
                "contribution_admission_max_bytes":CONTRIBUTION_ADMISSION_MAX_BYTES})
        },
        {
            use crate::core::index::checkpoint::{
                ContributionKind, LtHashState, ShardLimits, seal_shard, test_contribution,
            };
            let record_body = |path: &str, token: [u8; 16]| -> Vec<u8> {
                let version_body = pb::VersionBody {
                    namespace_kind: 1,
                    object_key: token.to_vec(),
                    path: path.into(),
                    version: Some(pb::version_body::Version::FileTombstone(pb::Empty {})),
                    ..Default::default()
                }
                .encode_to_vec();
                pb::IndexRecordBody {
                    kind: Some(pb::index_record_body::Kind::Version(version_body)),
                }
                .encode_to_vec()
            };
            let a = test_contribution(vec![1; 44], record_body("a", [1; 16]), 1_000)?;
            let b = test_contribution(vec![2; 44], record_body("b", [2; 16]), 1_001)?;
            let base = [0x42; 32];
            let genesis = [0x43; 32];
            let mut commitment = LtHashState::empty(VaultId(VAULT_ID), genesis);
            let element = commitment.element(ContributionKind::Entries, &a);
            commitment.insert(ContributionKind::Entries, &a);
            commitment.insert(ContributionKind::Entries, &b);
            let bytes = seal_shard(
                VaultId(VAULT_ID),
                ContributionKind::Entries,
                KeyEpoch(EPOCH_KEY),
                &SYNTHETIC_KEY,
                &[a.clone(), b.clone()],
                ShardLimits::default(),
            )?;
            let state = *commitment.state();
            commitment.remove(ContributionKind::Entries, &a);
            json!({"name":"bounded immutable checkpoint shard", "kind":"checkpoint-shard", "step":"7.4",
                "vault_id":hex(&VAULT_ID), "base_anchor":hex(&base), "genesis_hash":hex(&genesis),
                "index_key":hex(&SYNTHETIC_KEY),
                "wire":hex(&bytes),
                "contributions":[{"key":hex(a.key()),"value":hex(a.value()),"commit_time_ms":a.commit_time_ms()},
                    {"key":hex(b.key()),"value":hex(b.value()),"commit_time_ms":b.commit_time_ms()}],
                "element_a":hex(&element), "state":hex(&state), "only_b":hex(commitment.state()),
                "shard_name":crate::core::index::ObjectName::checkpoint_data(&bytes)?.to_string(),
                "publisher":hex(&device.device_id().0),
                "manifest_name":crate::core::index::ObjectName::checkpoint(device.device_id(),42,b"synthetic manifest payload")?.to_string()})
        },
        json!({"name": "recovery notice management records", "kind": "recovery-notice-records", "step": "8",
            "claim_record": notice_records[0], "objection_record": notice_records[1], "activation_record": notice_records[2],
            "claim_record_time_epoch_ms": 1_700_000_000_000u64, "objection_record_time_epoch_ms": 1_700_000_000_001u64,
            "activation_record_time_epoch_ms": 1_700_604_800_000u64}),
        json!({"name": "management policy and epoch opening", "kind": "management-records", "step": "8",
            "policy_record": hex(policy_body.body()), "epoch_record": hex(epoch_body.body()),
            "key_epoch_rotation_ms": 7776000000u64, "recovery_notice_ms": 604800000u64, "declared_epoch_ms": 1_700_000_000_000u64, "opened_epoch_ms": 1_700_000_000_000u64,
            "local_only_patterns": [".DS_Store", "target/", "!keep.log"], "local_only_rule_files": [".cipherfs-local"]}),
        json!({"name": "base32 16 bytes", "kind": "id-text", "step": "2.2",
               "bytes": hex(&id_text_bytes::<16>()), "text": crate::core::crypto::encode_id_text(&id_text_bytes::<16>())}),
        json!({"name": "base32 32 bytes", "kind": "id-text", "step": "2.2",
               "bytes": hex(&[0xff; 32]), "text": crate::core::crypto::encode_id_text(&[0xff; 32])}),
        json!({"name": "base32 64 bytes", "kind": "id-text", "step": "2.2",
               "bytes": hex(&id_text_bytes::<64>()), "text": crate::core::crypto::encode_id_text(&id_text_bytes::<64>())}),
        json!({"name": "canonical algorithm values", "kind": "algorithm-values", "step": "2.2",
               "file": "algorithm-values.txt",
               "lines": std::fs::read_to_string(vector_path("algorithm-values.txt"))?.lines().collect::<Vec<_>>(),
               "lengths": [32, 32, 1216, 64, 16]}),
        json!({"name": "object names", "kind": "object-names", "step": "4.2",
               "file": "object-names.txt",
               "kinds": ["segment", "segment-container", "pack", "recovery", "format-notice", "store"],
               "invalid": ["p/01/b3-0000000000000000000000000000000000000000000000000000-00000001",
                           "p/00/b3-0000000000000000000000000000000000000000000000000000-0000001",
                           "p/00/B3-0000000000000000000000000000000000000000000000000000-00000001",
                           "i/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000002-0000000000000001-b3-0000000000000000000000000000000000000000000000000000-000003e8",
                           "i/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000001-0000000000000001-b3-0000000000000000000000000000000000000000000000000000-00000001",
                           "i/0000000000000000000000000000000000000000000000000000/0000000000000/0000000000000001-0000000000001001-b3-0000000000000000000000000000000000000000000000000000-000003e8",
                           "v/00000000000000000000000000", "s/00000000000000000000000001",
                           "v/1111111111111111", "v/ZZZZZZZZZZZZZZZZZZZZZZZZZZ"]}),
        json!({"name": "Argon2id key-encryption key", "kind": "argon2id", "step": "6.1",
               "password": PASSWORD, "salt": "c3ludGhldGljLXNhbHQ", "memory_kib": 64, "iterations": 2,
               "parallelism": 3, "output": kek}),
        json!({"name": "password unlock", "kind": "password-unlock", "step": "6.1",
               "password": PASSWORD, "config": hex(&config_bytes),
               "device_seed": hex(&DEVICE_SEED), "local_key": hex(&LOCAL_KEY)}),
        json!({"name": "recovery unlock", "kind": "recovery-unlock", "step": "6.2",
               "recovery_key": recovery.to_text().expose_secret(), "recovery_secret": hex(&RECOVERY_SECRET),
               "recovery_public": hex(&recovery.public_key()), "wrap": hex(&config.recovery_wrap),
               "device_seed": hex(&DEVICE_SEED), "local_key": hex(&LOCAL_KEY)}),
        json!({"name": "local rows", "kind": "local-rows", "step": "5.4",
               "local_key": hex(&LOCAL_KEY), "seal_key": hex(&seal_key), "lookup_key": hex(&lookup_key),
               "domain": labels::LOOKUP_PATH, "identity": "docs/report.txt", "lookup_preimage": hex(&lookup_preimage), "lookup": hex(&lookup),
               "unlock_source_identity": "synthetic-source", "unlock_source_aad_preimage": hex(&unlock_source_aad),
               "table": "files", "row_key": hex(&row_key), "sealed": hex(&sealed_row),
               "plaintext": hex(&row_value)}),
        {
            let mut modulus = [0xff; 32];
            modulus[0] = 0xed;
            modulus[31] = 0x7f;
            let mut before_modulus = modulus;
            before_modulus[0] -= 1;
            let mut above_modulus = modulus;
            above_modulus[0] += 1;
            let mut high_bit = [0; 32];
            high_bit[31] = 0x80;
            let values = [
                ([0; 32], true),
                (before_modulus, true),
                (modulus, false),
                (above_modulus, false),
                (high_bit, false),
            ];
            for (bytes, canonical) in &values {
                assert_eq!(
                    crate::core::crypto::hybrid_kem::validate_x25519_coordinate(bytes).is_ok(),
                    *canonical
                );
            }
            json!({"name": "canonical X25519 public key encodings", "kind": "x25519-canonical",
            "step": "3.1", "cases": values.map(|(bytes, accepted)| json!({
                "value": hex(&bytes), "accepted": accepted
            }))})
        },
        {
            struct SliceRng<'a>(&'a [u8]);
            impl rand::TryRng for SliceRng<'_> {
                type Error = std::convert::Infallible;
                fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                    let mut out = [0u8; 4];
                    self.try_fill_bytes(&mut out)?;
                    Ok(u32::from_le_bytes(out))
                }
                fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                    let mut out = [0u8; 8];
                    self.try_fill_bytes(&mut out)?;
                    Ok(u64::from_le_bytes(out))
                }
                fn try_fill_bytes(
                    &mut self,
                    dst: &mut [u8],
                ) -> std::result::Result<(), Self::Error> {
                    let (head, tail) = self.0.split_at(dst.len());
                    dst.copy_from_slice(head);
                    self.0 = tail;
                    Ok(())
                }
            }
            impl rand::TryCryptoRng for SliceRng<'_> {}

            use x_wing::{
                Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, KeyExport,
                TryDecapsulate,
            };
            let cases: Vec<Value> =
                serde_json::from_str(include_str!("../../../tests/core/x_wing_revision_11.json"))
                    .map_err(|error| crate::core::Error::Corrupted(error.to_string()))?;
            assert_eq!(cases.len(), 3, "expected 3 X-Wing Appendix C KAT vectors");
            for case in &cases {
                let decode_hex = |field: &str| -> Result<Vec<u8>> {
                    let text = case[field].as_str().ok_or_else(|| {
                        crate::core::Error::Corrupted(format!("missing X-Wing KAT {field}"))
                    })?;
                    hex::decode(text).map_err(|e| crate::core::Error::Corrupted(e.to_string()))
                };
                let seed: [u8; 32] = decode_hex("seed")?.try_into().unwrap();
                let sk: [u8; 32] = decode_hex("sk")?.try_into().unwrap();
                let pk: [u8; 1216] = decode_hex("pk")?.try_into().unwrap();
                let eseed: [u8; 64] = decode_hex("eseed")?.try_into().unwrap();
                let ct: [u8; 1120] = decode_hex("ct")?.try_into().unwrap();
                let ss: [u8; 32] = decode_hex("ss")?.try_into().unwrap();
                assert_eq!(seed, sk);
                let dk = DecapsulationKeyRejectNonContrib::from(sk);
                let ek = dk.encapsulation_key();
                assert_eq!(ek.to_bytes().as_slice(), &pk);
                let expected_ct = Ciphertext::from(ct);
                assert_eq!(dk.try_decapsulate(&expected_ct).unwrap().as_slice(), &ss);
                let mut rng = SliceRng(&eseed);
                let (encap_ct, encap_ss) = ek.encapsulate_with_rng(&mut rng);
                assert!(rng.0.is_empty());
                assert_eq!(encap_ct, expected_ct);
                assert_eq!(encap_ss.as_slice(), &ss);
            }
            json!({"name": "X-Wing revision 11 Appendix C known-answer tests",
                   "kind": "x-wing-kat", "step": "3.1", "cases": cases})
        },
        json!({"name": "device keys and a sealed epoch key", "kind": "device-keys", "step": "6.5",
               "device_seed": hex(&DEVICE_SEED), "device_id": device.device_id().to_string(),
               "kx_public": hex(&device.kx_public()), "vault_id": hex(&VAULT_ID),
               "key_epoch": hex(&epoch.0), "sealed_epoch_key": hex(&sealed_epoch_key),
               "member_wrap_context": labels::EPOCH_MEMBER_WRAP,
               "member_wrap_preimage": hex(&member_wrap_aad),
               "epoch_key": hex(&EPOCH_KEY)}),
        epoch_chain_vector(false)?,
        epoch_chain_vector(true)?,
        json!({"name":"recovery wraps and complete epoch bundle", "kind":"recovery-key-wraps", "step":"6.6",
            "recovery_secret":hex(&RECOVERY_SECRET), "recovery_public":hex(&recovery.public_key()),
            "vault_id":hex(&VAULT_ID), "key_epoch":hex(&epoch.0), "epoch_key":hex(&EPOCH_KEY),
            "recovery_wrap_context":labels::EPOCH_RECOVERY_WRAP,
            "recovery_wrap_preimage":hex(&recovery_wrap_aad), "recovery_wrap":hex(&sealed_recovery_key),
            "bundle_context":labels::RECOVERY_BUNDLE,
            "bundle_preimage":hex(&recovery_bundle_aad), "bundle_plaintext":hex(&*bundle_plaintext),
            "sealed_bundle":hex(&sealed_recovery_bundle)}),
        json!({"name": "epoch identity and index key", "kind": "epoch", "step": "6.6",
               "epoch_key": hex(&EPOCH_KEY), "key_epoch": hex(&epoch.0),
               "index_key": hex(&*crate::core::index::segment::index_key(&EPOCH_KEY))}),
        content_check(
            EncryptionAlgorithm::XChaCha20Poly1305,
            "content units, XChaCha20-Poly1305",
        )?,
        super::frame_vector_tests::content_frame_check()?,
        super::frame_vector_tests::mixed_pack_check()?,
        image_check(
            "JPEG with an EXIF thumbnail",
            &crate::core::attributes::analysis::tests::jpeg_with_thumbnail(640, 480, false).0,
        )?,
        image_check(
            "PNG",
            &crate::core::attributes::analysis::tests::png_image(3, 5),
        )?,
        json!({"name": "XChaCha20-Poly1305 frame", "kind": "aead", "step": "3",
               "file": "aead-xchacha20.pb", "algorithm": 1, "key": hex(&SYNTHETIC_KEY), "aad": "",
               "plaintext_file": "version-body.pb"}),
        json!({"name": "version identity", "kind": "version-id", "step": "6.9",
               "body_file": "version-body.pb", "id_file": "version-id.txt"}),
        json!({"name": "version identity with an unknown field", "kind": "version-id", "step": "6.9",
               "body_file": "version-body-unknown.pb", "id_file": "version-id-unknown.txt"}),
        json!({"name": "version envelope", "kind": "version-envelope", "step": "8",
               "file": "version-envelope.pb", "body_file": "version-body.pb",
               "master_key": hex(&SYNTHETIC_KEY), "file_id": hex(&ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?.file_id(&crate::core::index::ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [0x11; 16]))?.0), "path": "fixtures/golden-tombstone",
               "namespace_kind":1, "object_key_hex":hex(&crate::core::index::ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [0x11; 16]).object_key),
               "parents": [hex(&[0x22; 32]), hex(&[0x33; 32])], "tombstone": true}),
        json!({"name": "directory entry version envelope", "kind": "version-envelope", "step": "8",
               "file": "directory-version-envelope.pb", "body_file": "directory-version-body.pb",
               "master_key": hex(&SYNTHETIC_KEY), "file_id": hex(&ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?.file_id(&crate::core::index::ObjectIdentity::path_from_token(crate::core::index::EntryKind::Directory, [0x44; 16]))?.0), "path": "fixtures/golden-directory",
               "namespace_kind":1, "object_key_hex":hex(&crate::core::index::ObjectIdentity::path_from_token(crate::core::index::EntryKind::Directory, [0x44; 16]).object_key),
               "parents": [], "tombstone": false, "directory": true}),
        json!({"name": "signed original bytes", "kind": "signed-bytes", "step": "7.3",
               "file": "signed-bytes.pb", "body_file": "version-body-unknown.pb",
               "domain": labels::RECOVERY_ENROLLMENT,
               "signer_file": "signer-public.txt", "signature_file": "ed25519-signature.txt"}),
        json!({"name": "CFSSEGM\n segment", "kind": "segment", "step": "7.1",
               "file": "segment.cfs", "index_key": hex(&SYNTHETIC_KEY), "payload_file": "segment-payload.pb",
               "device": device.device_id().to_string(), "seq": 1, "version_ids": [hex(&version_id)],
               "commit_times_ms": [1_700_000_000_000u64]}),
        {
            let container = std::fs::read(vector_path("segment-container.cfs"))?;
            let segment = std::fs::read(vector_path("segment.cfs"))?;
            json!({"name": "CFSSCTR\n segment container", "kind": "segment-container", "step": "7.2",
                   "file": "segment-container.cfs", "segment_file": "segment.cfs",
                   "device": device.device_id().to_string(), "first_seq": 1, "last_seq": 1,
                   "container_name": crate::core::index::ObjectName::segment_container(
                       device.device_id(), 1, 1, &container)?.to_string(),
                   "segment_length": segment.len()})
        },
        {
            use crate::core::format::StoreDescriptor;
            let canonical = String::from_utf8(
                StoreDescriptor::new(VaultId([0; 16]), Default::default()).to_bytes(),
            )
            .unwrap();
            let cases = [
                ("canonical", canonical.clone(), "accepted"),
                (
                    "unknown member",
                    canonical.replace("\"version\":1", "\"version\":1,\"note\":\"x\""),
                    "accepted",
                ),
                (
                    "later version",
                    canonical.replace("\"version\":1", "\"version\":2"),
                    "unsupported",
                ),
                (
                    "unsupported sequence shard digits",
                    canonical.replace("\"sequence_shard_chars\":13", "\"sequence_shard_chars\":11"),
                    "unsupported",
                ),
                (
                    "unsupported hash shard chars",
                    canonical.replace("\"hash_shard_chars\":1", "\"hash_shard_chars\":3"),
                    "unsupported",
                ),
                (
                    "missing sequence shard digits",
                    canonical.replace("\"sequence_shard_chars\":13,", ""),
                    "invalid",
                ),
                (
                    "missing hash shard chars",
                    canonical.replace(",\"hash_shard_chars\":1", ""),
                    "invalid",
                ),
                (
                    "repeated member",
                    canonical.replace("\"version\":1", "\"version\":1,\"version\":1"),
                    "invalid",
                ),
            ];
            let mut listed = Vec::new();
            for (name, text, result) in cases {
                assert!(name == "canonical" || text != canonical, "{name}");
                let parsed = StoreDescriptor::parse(text.as_bytes());
                match result {
                    "accepted" => assert!(parsed.is_ok(), "{name}"),
                    "unsupported" => {
                        assert!(
                            matches!(parsed, Err(crate::core::Error::Unsupported(_))),
                            "{name}"
                        )
                    }
                    _ => assert!(
                        matches!(parsed, Err(crate::core::Error::Corrupted(_))),
                        "{name}"
                    ),
                }
                listed.push(json!({"name": name, "text": text, "result": result}));
            }
            json!({"name": "store descriptor", "kind": "store-descriptor", "step": "4.2",
                   "cases": listed})
        },
        json!({"name": "CFSAUDT\n independent audit", "kind": "audit-segment", "step": "11",
               "file": "audit.cfs", "epoch_key": hex(&[0x45; 32]), "payload_file": "audit-payload.pb",
               "device": device.device_id().to_string(), "seq": 1, "event_ids": [hex(&[1; 16])],
               "vault_id": hex(&[0x51; 16])}),
        json!({"name": "database schema row", "kind": "protobuf", "step": "5.2",
               "file": "database-schema.pb", "uints": {"1": 1}}),
        json!({"name": "pack locator row", "kind": "protobuf", "step": "5.2",
               "file": "pack-locator-value.pb", "uints": {"1": 20, "2": 30}}),
        json!({"name": "segment metadata row", "kind": "protobuf", "step": "5.2",
               "file": "segment-meta.pb", "uints": {"4": 123, "5": 1_700_000_000_000u64, "8": 1},
               "digests": {"1": hex(&[0; 32]), "3": hex(&[0x44; 32])}}),
        json!({"name": "persistent local-only protection count", "kind": "protobuf", "step": "5.3",
               "file": "local-protection-count.pb", "uints": {"1": 300}}),
        json!({"name": "local unit with one reference and observed cache presence", "kind": "protobuf", "step": "5.3",
               "file": "local-unit-index.pb", "uints": {"1": 1, "2": 1}}),
        json!({"name": "local password unlock source", "kind": "local-unlock-source", "step": "6.1",
               "file": "local-unlock-source.pb", "plaintext_file": "version-body.pb", "key": hex(&SYNTHETIC_KEY)}),
        json!({"name": "paged device-local value", "kind": "local-value-pages", "step": "5.4",
               "file": "local-value-pages.json"}),
        json!({"name": "single-page original input", "kind": "local-value-pages", "step": "5.4",
               "file": "local-original-page.json"}),
        json!({"name": "device-local frontier", "kind": "local-frontier", "step": "5.2",
               "encoded": hex(&crate::core::storage::metadata_store::FrontierEntry {seq: 128, hash: [0x44;32], applied_seq:127, total_bytes: 1u64 << 48}.encode_wire()?),
               "sequence":128,"applied_sequence":127,"total_length_bytes":1u64 << 48,"segment_hash":hex(&[0x44;32])}),
        json!({"name":"mandatory retirement target outcome slot","kind":"local-retirement-slot","step":"5.2",
            "encodings":[
                {"encoded":hex(&crate::core::storage::retirement_outcomes::Slot(false).encode_wire()?),"rejected":false},
                {"encoded":hex(&crate::core::storage::retirement_outcomes::Slot(true).encode_wire()?),"rejected":true},
            ],"invalid":["0802","08010800","0a00"]}),
        {
            let publication = crate::core::index::retirement::PolicyPublication {
                policy: crate::core::index::RetentionPolicy::default(),
                device: seeded_device(0x71)?,
                seq: 128,
                time_ms: 1_700_000_000_000,
            };
            let bytes = publication.encode_wire()?;
            let slot = crate::core::wire::metadata_generated::LocalRetentionPolicyOrder {
                publication_hash: blake3::hash(&bytes).as_bytes().to_vec(),
            };
            let order = crate::core::storage::policy_order::key(&publication);
            let crypto = LocalCrypto::derive(&LOCAL_KEY)?;
            let authority_source = [0x82; 32];
            let authority = crypto.lookup(
                crate::core::storage::policy_order::AUTHORITY_MAC_DOMAIN,
                &authority_source,
            );
            let mut payload = 1u64.to_be_bytes().to_vec();
            payload.extend_from_slice(&order);
            payload.extend_from_slice(&authority);
            payload.extend_from_slice(&1u64.to_be_bytes());
            payload.extend_from_slice(blake3::hash(&bytes).as_bytes());
            let winner = crate::core::wire::metadata_generated::LocalRetentionPolicyWinner {
                publication_count: 1,
                order_key: order.to_vec(),
                authentication_tag: crypto
                    .lookup(
                        crate::core::storage::policy_order::WINNER_MAC_DOMAIN,
                        &payload,
                    )
                    .to_vec(),
                authority_fingerprint: authority.to_vec(),
                original_event_count: 1,
            };
            json!({"name":"current retention policy ordering slot","kind":"local-retention-policy-order","step":"5.2",
                "key":hex(&order),"publication":hex(&bytes),"slot":hex(&slot.encode_to_vec()),
                "local_key":hex(&LOCAL_KEY),"authority_source":hex(&authority_source),"winner":hex(&winner.encode_to_vec())})
        },
        {
            let file_id = [0x31; 16];
            let mut cursor = b"policy-candidate-version/v1/".to_vec();
            cursor.extend_from_slice(&file_id);
            cursor.extend(17u64.to_be_bytes().map(|byte| !byte));
            cursor.extend([0x44u8; 32].map(|byte| !byte));
            let file = crate::core::wire::metadata_generated::LocalPolicyCandidateFile {
                oldest_time_epoch_ms: 17,
                next_due_epoch_ms: Some(0),
                cursor,
                kept_version_count: 128,
                next_future_epoch_ms: Some(4096),
                queue_position: 27,
            };
            let sweep = crate::core::wire::metadata_generated::LocalPolicyCandidateSweep {
                after_file_id: Some(file_id.to_vec()),
            };
            json!({"name":"resumable due policy candidate file","kind":"local-policy-candidate-cursor","step":"5.2",
                "file_id":hex(&file_id),"version_id":hex(&[0x44;32]),"file_cursor":hex(&file.encode_to_vec()),
                "sweep_cursor":hex(&sweep.encode_to_vec()),"oldest_time_epoch_ms":17,"next_due_epoch_ms":0,
                "kept_version_count":128,"next_future_epoch_ms":4096,"queue_position":27})
        },
        {
            let mut after_key = vec![0x31; 69];
            after_key[32] = 1;
            let journal = crate::core::wire::metadata_generated::LocalCompactionJournal {
                kind: crate::core::wire::metadata_generated::LocalCompactionKind::OccurrenceCountRebuild as i32,
                phase: crate::core::wire::metadata_generated::LocalCompactionPhase::Copying as i32,
                source_generation: 128,
                after_key: Some(after_key),
                pending_hash: vec![0x31; 32],
                pending_reference_count: 3,
                pending_protection_count: 1,
                scanned_occurrence_count: 17,
                validated_unit_count: 8,
                unit_index_revision: 128,
                staged_unit_row_count: 8,
                ..Default::default()
            };
            let generation =
                crate::core::wire::metadata_generated::LocalReferenceSourceGeneration {
                    generation: 128,
                };
            json!({"name":"resumable reference count copy","kind":"local-reference-repair-cursor","step":"5.3",
                "journal":hex(&journal.encode_to_vec()),"generation":hex(&generation.encode_to_vec()),
                "source_generation":128,"scanned_occurrence_count":17,"validated_unit_count":8,
                "unit_index_revision":128,"staged_unit_row_count":8})
        },
        {
            let identity = crate::core::index::PackId::new(
                seeded_device(0x31)?,
                128,
                [0x41; 32],
                6 * 1024 * 1024,
            )?;
            let slot = crate::core::wire::metadata_generated::LocalPackSlot {
                state: 1,
                prepared_pack_intern_id: Some(128),
                units_root: vec![0x51; 32],
                pack_identity: identity.to_bytes().to_vec(),
                ..Default::default()
            };
            let counter = crate::core::wire::metadata_generated::LocalCounter {
                last_allocated: 128,
            };
            let reverse =
                crate::core::wire::metadata_generated::LocalPackInternRef { intern_id: 128 };
            json!({"name":"canonical slot pack preparation","kind":"local-slot-pack","step":"5.2",
                "identity":hex(&identity.to_bytes()),"slot":hex(&slot.encode_to_vec()),
                "counter":hex(&counter.encode_to_vec()),"reverse":hex(&reverse.encode_to_vec()),
                "owner":hex(&identity.owner().0),"slot_index":128,"length_bytes":6*1024*1024,
                "ciphertext_hash":hex(&[0x41;32]),"units_root":hex(&[0x51;32])})
        },
        {
            let owner = seeded_device(0x31)?;
            let ciphertext = [vec![0x11; 41], vec![0x22; 48]].concat();
            let identity = crate::core::index::PackId::new(
                owner,
                128,
                *blake3::hash(&ciphertext).as_bytes(),
                ciphertext.len() as u64,
            )?;
            let locator = crate::core::index::PackLocator::single(
                crate::core::index::ObjectName::pack_slot(identity),
                crate::core::index::UnitEncryption::TEST,
                vec![
                    (*blake3::hash(&ciphertext[..41]).as_bytes(), 0, 41),
                    (*blake3::hash(&ciphertext[41..]).as_bytes(), 41, 48),
                ],
            );
            let root = crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?;
            let record_body = crate::core::index::encode_record_body(
                &crate::core::index::IndexRecord::PackLocator(locator.clone()),
                owner,
            )?;
            json!({"name":"signed owner slot catalogue","kind":"slot-pack-publication","step":"5.2",
                "identity":hex(&identity.to_bytes()),"ciphertext":hex(&ciphertext),"pack_name":locator.pack.to_string(),
                "locator":hex(&crate::core::wire::index::locator_to_proto(&locator)?.encode_to_vec()),
                "record_body":hex(record_body.body()),"units_root":hex(&root)})
        },
        pending_vector(
            crate::core::index::IndexRecord::Version(VersionRecord::new(
                FileId([0x22; 16]),
                vec![],
                "pending/object".into(),
                VersionBody::FileTombstone,
            )?),
            "durable local pending original",
            device.device_id(),
        )?,
        {
            use crate::core::index::checkpoint_inputs::{AuthorCommitment, OriginalContributions};
            let source = crate::core::storage::checkpoint_contributions::projection_fixture()?;
            let signer = DeviceKey::from_seed(&[0x6a; 32])?;
            let generated = crate::core::index::segment::encode(&source, &SYNTHETIC_KEY, &signer)?;
            let plaintext = chacha20poly1305::XChaCha20Poly1305::new((&SYNTHETIC_KEY).into())
                .decrypt(
                    crate::core::crypto::aead_nonce(&generated[120..144])?,
                    Payload {
                        msg: &generated[144..generated.len() - 64],
                        aad: &generated[..120],
                    },
                )
                .map_err(|_| {
                    crate::core::Error::Corrupted(
                        "Synthetic checkpoint source cannot be opened".into(),
                    )
                })?;
            let mut wire = generated[..120].to_vec();
            let nonce = [0x6b; 24];
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&xchacha(&SYNTHETIC_KEY, &nonce, &plaintext, &wire[..120])?);
            wire.extend_from_slice(&signer.sign(&wire));
            let source = crate::core::index::segment::decode(&wire, &SYNTHETIC_KEY)?;
            let identity = crate::core::index::segment::segment_hash(&wire);
            let mut aggregate = AuthorCommitment::empty(source.vault_id, [7; 32], source.device)?;
            let mut inputs = Vec::new();
            for input in OriginalContributions::new(&source, identity, wire.len() as u64) {
                let input = input?;
                aggregate.insert(input.kind, &input.contribution)?;
                inputs.push(json!({"kind":input.kind as u32,"key":hex(input.contribution.key()),
                    "value":hex(input.contribution.value()),"commit_time_ms":input.contribution.commit_time_ms()}));
            }
            let root = aggregate.author_root()?;
            json!({"name":"complete checkpoint source projections and author aggregate","kind":"checkpoint-author-commitment","step":"2.3",
                "scope":"Portable immutable projection and complete five-kind aggregate from a mathematically signed synthetic source; no membership, author approval, GC-state records or finality admission.",
                "wire":hex(&wire),"index_key":hex(&SYNTHETIC_KEY),"vault_id":hex(&source.vault_id.0),
                "base_anchor":hex(&[7;32]),"author":hex(&source.device.0),"inputs":inputs,
                "aggregate":hex(&aggregate.canonical_bytes()?),"root":hex(&root.root),"contribution_count":root.contribution_count,
                "kind_counts":[1,1,1,1,2]})
        },
        {
            use crate::core::index::{CheckpointAttestation, IndexRecord};
            let author = device.device_id();
            let value = CheckpointAttestation {
                manifest_hash: [0x31; 32],
            };
            let wire = crate::core::index::encode_record_body(
                &IndexRecord::CheckpointAttestation(value.clone()),
                author,
            )?;
            json!({"name":"author approval binds entire immutable checkpoint claim","kind":"checkpoint-attestation","step":"2.3",
                "scope":"Original ordinary-log record encoding; signed carrier authority and independent author verification are checked by native integration tests.",
                "wire":hex(wire.body()),"manifest_hash":hex(&value.manifest_hash),
                "author":hex(&author.0)})
        },
        {
            let bytes = std::fs::read(vector_path("checkpoint-approval-proof.json"))?;
            let fixture: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|error| crate::core::Error::Other(error.to_string()))?;
            json!({"name":"portable native approval originals and K0 permission graph","kind":"checkpoint-attestation-proof","step":"2.3",
                "scope":"A real native export/import fixture. Independent reader verifies signatures, exact bindings, author bridge and K0 permission graph; native membership policy is covered by Core integration tests. No physical shard or shadow admission claim.",
                "file":"checkpoint-approval-proof.json","file_blake3":hex(blake3::hash(&bytes).as_bytes()),
                "manifest_name":fixture["manifest_name"],"author":fixture["author"],"source_seq":fixture["source_seq"],
                "source_hash":fixture["source_hash"],"author_root":fixture["author_root"],"contribution_count":fixture["contribution_count"]})
        },
        {
            let wire = crate::core::storage::reference_repair::table_generation_vector()?;
            json!({"name":"atomic table generation and bounded retirement cursor","kind":"local-table-generation","step":"5.3",
                "journal":hex(&wire),"generation":128,"remaining_row_counts":[0,8],
                "retired_row_count":17,"reclaimed_row_count":9})
        },
    ];
    checks.push(pending_vector(
        crate::core::index::IndexRecord::Version(VersionRecord::new(
            FileId([0x23; 16]),
            vec![],
            "pending/content".into(),
            VersionBody::Content(ContentBody {
                size: 24,
                mtime_ns: 0,
                executable: false,
                is_symlink: false,
                subtree: SubtreeId::ROOT,
                content_type: "application/octet-stream".into(),
                attributes: vec![],
                units: vec![crate::core::index::UnitRef {
                    id: [0x31; 32],
                    plain_len: 24,
                }],
            }),
        )?),
        "pending version content byte budget",
        device.device_id(),
    )?);
    checks.push(pending_vector(
        crate::core::index::IndexRecord::PackLocator(crate::core::index::PackLocator::single(
            crate::core::index::ObjectName::pack_slot(crate::core::index::PackId::new(
                device.device_id(),
                129,
                [0x33; 32],
                40,
            )?),
            crate::core::index::UnitEncryption::TEST,
            vec![([0x34; 32], 0, 40)],
        )),
        "pending pack content byte budget",
        device.device_id(),
    )?);
    for (name, cursor) in [
        (
            "empty audit publication cursor",
            crate::core::wire::metadata_generated::LocalAuditCursor::default(),
        ),
        (
            "audit payload quota and recording clock",
            crate::core::wire::metadata_generated::LocalAuditCursor {
                last_event_sequence: 2,
                outbox_length_bytes: 1280,
                outbox_payload_bytes: 288,
                oldest_outbox_event_epoch_ms: Some(0),
                ..Default::default()
            },
        ),
    ] {
        checks.push(json!({"name":name,"kind":"local-audit-cursor","step":"5.2",
            "encoded":hex(&cursor.encode_to_vec()),"quota_bytes":cursor.outbox_length_bytes,
            "payload_bytes":cursor.outbox_payload_bytes,"oldest_at_epoch_ms":cursor.oldest_outbox_event_epoch_ms}));
    }
    let name = crate::core::ObjectName::Checkpoint {
        publisher: device.device_id(),
        publication_seq: 7,
        hash: [0x71; 32],
        len: 1024,
    };
    checks.push(json!({
        "name":"exact pending native store checkpoint bootstrap",
        "kind":"local-store-checkpoint-bootstrap", "step":"5.5",
        "scope":"Device-local scheduling only; no checkpoint, permission, content or GC authority.",
        "wire":hex(&crate::core::Vault::store_checkpoint_bootstrap_format_vector(name)?),
        "manifest_name":name.to_string(),
    }));
    // Shared-schema protobuf profile positive/negative checks (no Local* messages).
    {
        let valid_digest = crate::core::wire::index::digest_to_proto(&[0x11; 32]).encode_to_vec();
        // Explicit default zero on implicit scalar field 1 of Digest (noncanonical).
        let explicit_zero_digest = vec![0x08, 0x00];
        // Unknown field tag 99 on closed message Digest.
        let unknown_on_closed_digest = [&valid_digest[..], &[0x98, 0x06, 0x01]].concat();
        // Unknown field tag 99 on open message MemberUpdate (permitted).
        let open_member_update = vec![0x10, 0x01, 0x98, 0x06, 0x01];
        // Duplicate singular field 1 on Digest.
        let duplicate_singular_digest = [&valid_digest[..], &[0x08, 0x01]].concat();
        let cases = vec![
            ("valid Digest", "Digest", valid_digest, true),
            (
                "noncanonical explicit zero on Digest",
                "Digest",
                explicit_zero_digest,
                false,
            ),
            (
                "unknown field on closed Digest",
                "Digest",
                unknown_on_closed_digest,
                false,
            ),
            (
                "unknown field on open MemberUpdate",
                "MemberUpdate",
                open_member_update,
                true,
            ),
            (
                "duplicate singular field on Digest",
                "Digest",
                duplicate_singular_digest,
                false,
            ),
        ];
        for (label, message, wire, expected) in &cases {
            let actual = crate::core::wire::validate_message_profile(message, wire).is_ok();
            assert_eq!(actual, *expected, "protobuf-profile vector failed: {label}");
        }
        checks.push(json!({
            "name": "shared protobuf wire profile positive and negative cases",
            "kind": "protobuf-profile",
            "step": "2.1",
            "cases": cases.iter().map(|(label, message, wire, expected)| json!({
                "label": label,
                "message": message,
                "wire": hex(wire),
                "accept": expected,
            })).collect::<Vec<_>>(),
        }));
    }
    // Strict Ed25519 point admission and mixed-order rejection cases (FORMAT.md §3.1).
    {
        // Identity point (order 1), order-2 point, and a mixed-order point (valid pubkey + order-2).
        let identity_pt = {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        };
        let order_two_pt = {
            // y = -1 mod p = 2^255 - 20
            let mut b = [0xffu8; 32];
            b[0] = 0xec;
            b[31] = 0x7f;
            b
        };
        let noncanonical_y = {
            // y = p = 2^255 - 19 (not reduced mod p)
            let mut b = [0xffu8; 32];
            b[0] = 0xed;
            b[31] = 0x7f;
            b
        };
        let valid_pub = device.device_id().0;
        let msg = b"cipherfs ed25519 strictness vector";
        let valid_sig = device.sign(msg);
        assert!(
            crate::core::crypto::verify_device_signature(
                &crate::core::DeviceId(valid_pub),
                msg,
                &valid_sig
            )
            .is_ok()
        );
        assert!(
            crate::core::crypto::verify_device_signature(
                &crate::core::DeviceId(identity_pt),
                msg,
                &valid_sig
            )
            .is_err()
        );
        assert!(
            crate::core::crypto::verify_device_signature(
                &crate::core::DeviceId(order_two_pt),
                msg,
                &valid_sig
            )
            .is_err()
        );
        assert!(
            crate::core::crypto::verify_device_signature(
                &crate::core::DeviceId(noncanonical_y),
                msg,
                &valid_sig
            )
            .is_err()
        );
        let mut bad_r_sig = valid_sig;
        bad_r_sig[..32].copy_from_slice(&order_two_pt);
        assert!(
            crate::core::crypto::verify_device_signature(
                &crate::core::DeviceId(valid_pub),
                msg,
                &bad_r_sig
            )
            .is_err()
        );
        checks.push(json!({
            "name": "strict Ed25519 point and signature admission",
            "kind": "ed25519-strict",
            "step": "3.1",
            "message": hex(msg),
            "valid_public_key": hex(&valid_pub),
            "valid_signature": hex(&valid_sig),
            "rejected_public_keys": [
                {"label": "identity point", "public_key": hex(&identity_pt)},
                {"label": "order-2 point", "public_key": hex(&order_two_pt)},
                {"label": "noncanonical y == p", "public_key": hex(&noncanonical_y)},
            ],
            "rejected_signatures": [
                {"label": "order-2 R point", "signature": hex(&bad_r_sig)},
            ],
        }));
    }
    // Written by `vault::tests::walkthrough`; last, as it reads a whole store.
    checks.push(json!({
        "name": "one small history from object names to exported bytes",
        "kind": "walkthrough", "step": "9",
        "page": "walkthrough.md", "objects": "walkthrough.bin",
    }));
    let mut text = serde_json::to_string_pretty(&json!({
        "format": crate::core::wire::LOCAL_MAX_FORMAT,
        "format_revision": 1,
        "database_schema": crate::core::storage::schema::CURRENT_SCHEMA,
        "synthetic": "Every key, password and seed here is a public synthetic test value.",
        "checks": checks,
    }))
    .map_err(|error| crate::core::Error::Other(error.to_string()))?;
    text.push('\n');
    Ok(text)
}

/// Bytes 0, 1, 2, ... of a fixed-length ID text vector.
fn id_text_bytes<const N: usize>() -> [u8; N] {
    std::array::from_fn(|index| index as u8)
}

fn vector_path(name: &str) -> std::path::PathBuf {
    std::env::var_os("CIPHERFS_VECTOR_SOURCE_DIRECTORY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vectors")
        })
        .join(name)
}

fn catalogue_fixture_page(
    payload: pb::CheckpointCataloguePayload,
    first: (crate::core::index::checkpoint::ContributionKind, &[u8]),
    last: (crate::core::index::checkpoint::ContributionKind, &[u8]),
    seed: u8,
) -> Result<(
    crate::core::index::checkpoint_catalogue::CatalogueReference,
    Vec<u8>,
)> {
    let bytes = crate::core::format::page_frame::seal_kind(
        VaultId(VAULT_ID),
        KeyEpoch(EPOCH_KEY),
        crate::core::format::page_frame::PageKind::Catalogue,
        &SYNTHETIC_KEY,
        &payload.encode_to_vec(),
        Some([seed; 24]),
    )?;
    let reference = pb::CheckpointCatalogueReference {
        page: Some(pb::PageReference {
            hash: Some(crate::core::wire::index::digest_to_proto(
                blake3::hash(&bytes).as_bytes(),
            )),
            length_bytes: bytes.len() as u64,
        }),
        level: payload.level,
        first_kind: first.0 as i32,
        first_key: first.1.to_vec(),
        last_kind: last.0 as i32,
        last_key: last.1.to_vec(),
    };
    Ok((
        crate::core::index::checkpoint_catalogue::CatalogueReference::from_canonical_bytes(
            &reference.encode_to_vec(),
        )?,
        bytes,
    ))
}

#[test]
fn committed_manifest_matches_the_production_key_chain() -> Result<()> {
    let generated = manifest()?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/core/format-vectors/manifest.json");
    if let Some(destination) = std::env::var_os("CIPHERFS_WRITE_FORMAT_VECTORS") {
        let destination = std::path::PathBuf::from(destination);
        if destination.exists() {
            return Err(crate::core::Error::Other(
                "Refusing to replace a Git-tracked format manifest".into(),
            ));
        }
        if destination.starts_with(env!("CARGO_MANIFEST_DIR")) {
            let tracked = std::process::Command::new("git")
                .args(["ls-files", "--"])
                .arg(&destination)
                .output()?;
            if !tracked.status.success() || !tracked.stdout.is_empty() {
                return Err(crate::core::Error::Other(
                    "Refusing to replace a Git-tracked format manifest".into(),
                ));
            }
        }
        std::fs::write(&destination, &generated)?;
        return Ok(());
    }
    assert_eq!(std::fs::read_to_string(path)?, generated);
    Ok(())
}
