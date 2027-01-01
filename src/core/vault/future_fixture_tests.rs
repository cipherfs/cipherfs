//! Writer for the authenticated future-format and malformed-store fixtures.
//! Set `CIPHERFS_FUTURE_STORE_FIXTURE_PATH` to an absent staging directory and
//! run `write_authenticated_future_fixture`. Install the three `*-segment.hex`
//! files beside `authenticated-store-baseline`; install the remaining staged
//! files as the baseline and update the frozen test pins from their contents.
use super::*;
use crate::core::index::segment;
use crate::core::wire::{HashedBytes, generated as pb};
use crate::sync::{
    DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
};
use prost::Message;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn sync(
    vault: &Vault,
    store: &DirectoryObjectStore,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    for _ in 0..3 {
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, store).synchronize()?;
    }
    Ok(())
}

fn fixture_hashes(
    root: &Path,
    directory: &Path,
    hashes: &mut BTreeMap<String, String>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            fixture_hashes(root, &path, hashes)?;
        } else {
            let relative = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            if !relative.ends_with("-segment.hex") && relative != "hashes.json" {
                hashes.insert(
                    relative,
                    blake3::hash(&std::fs::read(path)?).to_hex().to_string(),
                );
            }
        }
    }
    Ok(())
}
#[test]
fn write_authenticated_future_fixture() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let Some(target) = std::env::var_os("CIPHERFS_FUTURE_STORE_FIXTURE_PATH").map(PathBuf::from)
    else {
        return Ok(());
    };
    if target.exists() {
        return Err(Error::InvalidConfig("Fixture destination must not exist".into()).into());
    }
    std::fs::create_dir(&target)?;
    let target = target.canonicalize()?;
    let temporary = tempfile::tempdir()?;
    let (a, recovery) = Vault::create_with_recovery_key(temporary.path().join("a"), "pw")?;
    std::fs::create_dir(target.join("volume"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        target.join("volume"),
        ObjectStoreLimits::default(),
    )?);
    register_store_content_source(&a, store.clone())?;
    crate::sync::engine::configure_any_test_store(&a, store.as_ref(), false)?;
    a.write_file("shared/readme.txt", b"authenticated fixture\n")?;
    sync(&a, &store)?;
    let pending = PendingDevice::new("other")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        temporary.path().join("b"),
        "pw",
        &bundle,
        Default::default(),
    )?;
    register_store_content_source(&b, store.clone())?;
    crate::sync::engine::configure_any_test_store(&b, store.as_ref(), false)?;
    sync(&a, &store)?;
    sync(&b, &store)?;
    b.write_file("from-b.txt", b"other author\n")?;
    sync(&b, &store)?;
    sync(&a, &store)?;
    sync(&b, &store)?;
    a.set_vault_policy(crate::core::VaultPolicy::default())?;
    sync(&a, &store)?;
    sync(&b, &store)?;
    let author = a.device_id()?;
    let other = b.device_id()?;
    let author_head = a
        .local_frontier()?
        .into_iter()
        .find(|x| x.device == author)
        .ok_or_else(|| Error::Corrupted("missing author head".into()))?;
    let other_head = a
        .local_frontier()?
        .into_iter()
        .find(|x| x.device == other)
        .ok_or_else(|| Error::Corrupted("missing other head".into()))?;
    // The author's recovery setup follows genesis in its own segment.
    assert_eq!((author_head.seq, other_head.seq), (8, 4));
    // Recovery setup opens a new epoch, so each segment opens with its own
    // epoch's index key.
    let (keys, signer, identity) = {
        let inner = a.lock_inner()?;
        (
            inner
                .index_keys
                .iter()
                .map(|(epoch, key)| (*epoch, key.snapshot()))
                .collect::<BTreeMap<_, _>>(),
            DeviceKey::from_seed(inner.device()?.seed_bytes())?,
            crate::core::index::ObjectIdentityKey::from_master(
                &inner.epoch_keys[&inner.genesis_key_epoch],
            )?,
        )
    };
    let mut wires: Vec<_> = a
        .export_segments_since(&[])?
        .into_iter()
        .map(|(_, wire)| wire)
        .filter(|wire| segment::peek_header(wire).is_ok_and(|head| head.device == author))
        .collect();
    wires.sort_by_key(|wire| segment::peek_header(wire).unwrap().seq);
    let key_for = |wire: &[u8]| -> std::result::Result<KeyEpoch, Error> {
        let epoch = segment::peek_header(wire)?.epoch;
        if keys.contains_key(&epoch) {
            Ok(epoch)
        } else {
            Err(Error::Corrupted("missing segment epoch key".into()))
        }
    };
    let mut version = None;
    for wire in &wires {
        let decoded = segment::decode_with_identity_key(wire, &keys[&key_for(wire)?], &identity)?;
        for body in decoded.record_bodies {
            let parsed = pb::IndexRecordBody::decode(body.body())?;
            if let Some(pb::index_record_body::Kind::Version(value)) = parsed.kind {
                let v = pb::VersionBody::decode(value.as_slice())?;
                if matches!(v.version, Some(pb::version_body::Version::Content(_))) {
                    version = Some(value);
                }
            }
        }
    }
    let version = version.ok_or_else(|| Error::Corrupted("missing content version".into()))?;
    let last = wires
        .last()
        .ok_or_else(|| Error::Corrupted("missing author segment".into()))?;
    let key = &keys[&key_for(last)?];
    let mut next = segment::decode_with_identity_key(last, key, &identity)?;
    next.seq = author_head.seq + 1;
    next.prev = Some(segment::segment_hash(last));
    next.batch = None;
    let mut future = next.clone();
    future.format = 2;
    let mut future_wire = segment::encode_raw_record_bodies_for_test(&future, &[], key, &signer)?;
    future_wire[80..84].copy_from_slice(&99u32.to_be_bytes());
    future_wire[116..120].copy_from_slice(&99u32.to_be_bytes());
    let sig = signer.sign(&future_wire[..future_wire.len() - 64]);
    let at = future_wire.len() - 64;
    future_wire[at..].copy_from_slice(&sig);
    std::fs::write(
        target.join("authenticated-future-segment.hex"),
        hex::encode(future_wire),
    )?;
    for (name, oversized) in [
        ("authenticated-malformed-version-segment.hex", false),
        ("authenticated-oversized-namespace-segment.hex", true),
    ] {
        let mut bad = version.clone();
        if oversized {
            let mut body = pb::VersionBody::decode(bad.as_slice())?;
            body.namespace_kind = 0;
            bad = body.encode_to_vec();
            bad.push(8);
            prost::encoding::encode_varint(1u64 << 32, &mut bad);
        } else {
            bad.extend_from_slice(&[50, 0]);
        }
        let raw = pb::IndexRecordBody {
            kind: Some(pb::index_record_body::Kind::Version(bad)),
        }
        .encode_to_vec();
        let wire = segment::encode_raw_record_bodies_for_test(
            &next,
            &[HashedBytes::new(raw)],
            key,
            &signer,
        )?;
        std::fs::write(target.join(name), hex::encode(wire))?;
    }
    let init = a.init_info()?;
    std::fs::write(
        target.join("init-info.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"format":"cipherfs-init-info", "version":1, "trust_anchor":init.trust_anchor, "stores":[]}),
        )?,
    )?;
    std::fs::write(
        target.join("recovery-key.txt"),
        format!("{}\n", recovery.to_text().expose_secret()),
    )?;
    std::fs::write(
        target.join("fixture-metadata.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"author":author.to_string(),"other":other.to_string(),"author_hex":hex::encode(author.0),"other_hex":hex::encode(other.0),"author_seq":author_head.seq,"other_seq":other_head.seq}),
        )?,
    )?;
    let mut hashes = BTreeMap::new();
    fixture_hashes(&target, &target, &mut hashes)?;
    let mut encoded = serde_json::to_vec_pretty(&hashes)?;
    encoded.push(b'\n');
    std::fs::write(target.join("hashes.json"), encoded)?;
    Ok(())
}
