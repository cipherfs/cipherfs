//! The `walkthrough` vector (`FORMAT.md §9`): one file, two concurrent heads,
//! one compaction and one export, written by production code under a fixed
//! clock and fixed test randomness. `walkthrough.bin` holds the store objects
//! and `walkthrough.md` the values a reader computes from them.
//!
//! A process builds this store once: the engine keeps state per store identity.

use super::*;
use crate::core::crypto::hybrid_kem;
use crate::core::format::page_frame::{self, PageKind};
use crate::core::format::{labels, signed_header};
use crate::core::index::finality::format_anchor::configuration_digest;
use crate::core::index::finality::retained_state::{self, PageList};
use crate::core::index::finality::{AnchorCandidate, SignedCandidate};
use crate::core::index::{
    Ancestor, Candidate, CausalOrder, ObjectIdentityKey, UnitIdentityKey, precedes, present,
    subtree_key_from_root, unit_aad, unit_key,
};
use crate::core::index::{checkpoint_manifest, segment};
use crate::core::wire::index::page_ref_from_proto;
use crate::core::wire::{decode_message, generated as pb};
use crate::sync::{DirectoryObjectStore, StoreMaintenanceOptions, VaultSyncEngine};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use std::fmt::{Display, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};

type AnyError = Box<dyn std::error::Error>;
type TestResult<T = ()> = std::result::Result<T, AnyError>;
type Objects = BTreeMap<String, Vec<u8>>;

const PASSWORD: &str = "walkthrough test password";
const START_MS: u64 = 1_767_225_600_000;
const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// The grace of a vault without a `RetentionPolicy` record (`FORMAT.md §7.4`).
const DEFAULT_GRACE_MS: u64 = 30 * DAY_MS;
const PAGE_FILE: &str = "walkthrough.md";
const OBJECTS_FILE: &str = "walkthrough.bin";
const INTRODUCTION: &str = "\
# From a stored name to an exported file

One small history to follow by hand, with `FORMAT.md` for the rules, `walkthrough.bin` for the bytes and tools for hexadecimal, BLAKE3 and XChaCha20-Poly1305. Without an X-Wing tool, take the shared secret as given. Device a writes the file `report` and moves it to `moved` while device b edits `report`. The devices finalize a first cut, retire the first version and, 31 days later, finalize a second cut that compacts it. Then the store is exported.

Every value here is synthetic. The clock starts at 1767225600000 (Unix epoch milliseconds), the random bytes come from a fixed sequence, and the keys protect nothing. Both devices use the password `walkthrough test password`; it guards their local databases only, and no store object depends on it.

Numbers are decimal and bytes are lowercase hexadecimal. A comma between inputs of a hash means that their bytes follow each other. `recover.py check-vectors format-vectors` recomputes each table and names the heading and the row that does not hold.
";

struct FixedClock(AtomicU64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn collect(root: &std::path::Path) -> TestResult<Objects> {
    let mut objects = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                objects.insert(name, std::fs::read(&path)?);
            }
        }
    }
    Ok(objects)
}

/// Run the history on two devices; returns the recovery key and the store.
fn build() -> TestResult<(String, Objects)> {
    let _fixed = crate::core::crypto::fixed_randomness::install();
    let root = TempDir::new()?;
    let clock = Arc::new(FixedClock(AtomicU64::new(START_MS)));
    let advance = |ms: u64| clock.0.fetch_add(ms, Ordering::SeqCst);
    let master_key = random_key();
    let epoch = devices::epoch_id(&master_key);
    let (a, recovery) = Vault::create_device(
        root.path().join("a"),
        PASSWORD,
        VaultId::random(),
        epoch,
        &[(epoch, master_key)],
        VaultCreateOptions {
            recovery_key: true,
            ..Default::default()
        },
        clock.clone(),
    )?;
    let recovery = recovery.ok_or("no recovery key")?.to_text();
    let pending = PendingDevice::new("b")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        root.path().join("b"),
        PASSWORD,
        &enrollment,
        Default::default(),
    )?;
    b.set_clock(clock.clone())?;
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(&store_path, Default::default())?);
    for vault in [&a, &b] {
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        crate::sync::engine::configure_test_store(vault, &store, false)?;
    }
    let sync = |vault: &Vault, publishes: bool| -> TestResult {
        VaultSyncEngine::new(vault, store.as_ref())
            .with_maintenance_options(StoreMaintenanceOptions {
                checkpoint_publication_enabled: publishes,
                finality_application_profile_enabled: true,
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            })
            .synchronize()?;
        Ok(())
    };
    advance(1000);
    a.write_file("report", b"original content")?;
    let base = a.current_path_version("report")?;
    exchange(&a, &b);
    advance(1000);
    a.move_file("report", "moved")?;
    advance(1000);
    b.write_file("report", b"edited content")?;
    exchange(&a, &b);
    advance(1000);
    for (vault, publishes) in [(&a, false), (&b, false), (&a, false)] {
        sync(vault, publishes)?;
    }
    a.purge_version(&base)?;
    // The first anchor needs a settled cut, the second one the end of the grace.
    advance(2 * HOUR_MS);
    for (vault, publishes) in [
        (&a, true),
        (&a, true),
        (&b, false),
        (&b, false),
        (&a, false),
    ] {
        sync(vault, publishes)?;
    }
    for vault in [&a, &b] {
        assert_eq!(vault.finality_head()?.ok_or("no first anchor")?.height, 1);
        assert_eq!(vault.read_file("moved")?, b"edited content");
    }
    // Resolve the two-head conflict so the common ancestor `base` is no longer protected.
    advance(1000);
    b.write_file("moved", b"edited content")?;
    exchange(&a, &b);
    advance(31 * DAY_MS);
    for (vault, publishes) in [
        (&b, true),
        (&b, true),
        (&a, false),
        (&a, false),
        (&b, false),
        (&b, false),
        (&a, false),
    ] {
        sync(vault, publishes)?;
    }
    for vault in [&a, &b] {
        assert_eq!(vault.finality_head()?.ok_or("no second anchor")?.height, 2);
        let paths: Vec<_> = vault
            .list("")?
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(paths, ["moved"]);
        assert_eq!(vault.read_file("moved")?, b"edited content");
    }
    Ok((recovery.expose_secret().to_string(), collect(&store_path)?))
}

/// The page being written. Every row is `label | value | how it is computed`.
struct Page(String);

impl Page {
    fn section(&mut self, heading: &str, text: &str, columns: &str) -> TestResult {
        write!(
            self.0,
            "\n## {heading}\n\n{text}\n\n| {columns} |\n| --- | --- | --- |\n"
        )?;
        Ok(())
    }

    fn row(&mut self, label: impl Display, value: impl Display, how: impl Display) -> TestResult {
        writeln!(self.0, "| {label} | `{value}` | {how} |")?;
        Ok(())
    }
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One segment of a `.open-` tail, opened down to its `SegmentPayload`.
struct Opened {
    label: String,
    start: usize,
    wire: Vec<u8>,
    epoch: KeyEpoch,
    plaintext: Vec<u8>,
    bodies: Vec<pb::index_record_body::Kind>,
    segment: crate::core::index::Segment,
}

fn open(key: &[u8; 32], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> TestResult<Vec<u8>> {
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    Ok(XChaCha20Poly1305::new(key.into())
        .decrypt(crate::core::crypto::aead_nonce(nonce)?, payload)
        .map_err(|_| "authentication failed")?)
}

struct Past<'a>(&'a [Opened]);

impl CausalOrder for Past<'_> {
    fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool {
        precedes(earlier, later, || {
            self.0.iter().any(|opened| {
                (opened.segment.device, opened.segment.seq) == (later.device, later.seq)
                    && opened
                        .segment
                        .causality
                        .listed
                        .iter()
                        .any(|tip| tip.device == earlier.device && tip.seq >= earlier.seq)
            })
        })
    }
}

/// Write the page for the store of `build`, and choose the bundled objects.
#[allow(clippy::too_many_lines)]
fn describe(recovery_text: &str, store: &Objects) -> TestResult<(String, Vec<u8>)> {
    let mut page = Page(String::from(INTRODUCTION));

    // The two devices, by their tails: device a wrote the genesis segment.
    let secret = RecoveryKey::parse(recovery_text)?;
    let recoveries: Vec<_> = store.iter().filter(|(n, _)| n.starts_with("r/")).collect();
    let anchor_of = |wire: &[u8]| -> TestResult<(pb::RecoveryPayload, DeviceId)> {
        let end = wire.len() - signed_header::SIGNATURE_BYTES_ED25519;
        let payload: pb::RecoveryPayload = decode_message(&wire[signed_header::PREFIX_BYTES..end])?;
        let author = payload
            .trust_anchor
            .clone()
            .ok_or("no trust anchor")?
            .genesis_device_id;
        Ok((payload, DeviceId(author.as_slice().try_into()?)))
    };
    let device_a = anchor_of(recoveries[0].1)?.1;
    let (recovery_name, recovery_wire) = *recoveries
        .iter()
        .find(|(_, wire)| wire[32..64] == device_a.0)
        .ok_or("device a wrote no recovery object")?;
    let payload = anchor_of(recovery_wire)?.0;

    // Keys.
    let vault = VaultId(
        payload
            .trust_anchor
            .as_ref()
            .ok_or("no trust anchor")?
            .vault_id
            .as_slice()
            .try_into()?,
    );
    let sealed = payload.sealed_keys.clone().ok_or("no sealed keys")?;
    let last_epoch = payload.key_epoch.clone().ok_or("no key epoch")?;
    let context = [
        &recovery_wire[..signed_header::PREFIX_BYTES],
        &1u32.to_be_bytes(),
        &last_epoch.value,
    ]
    .concat();
    let bundle_bytes = secret.open_sealed(
        &prost::Message::encode_to_vec(&sealed),
        labels::RECOVERY_BUNDLE,
        &context,
    )?;
    let bundle: pb::EpochKeyBundle = decode_message(&bundle_bytes)?;
    let mut epochs = BTreeMap::new();
    for material in &bundle.keys {
        let key: [u8; 32] = material.key_secret.as_slice().try_into()?;
        epochs.insert(devices::epoch_id(&key), key);
    }
    let tail_a = store
        .iter()
        .find(|(name, wire)| name.starts_with("i/") && wire[48..80] == device_a.0)
        .ok_or("no tail of device a")?;
    let genesis_epoch = segment::peek_header(&tail_a.1[16..])?.epoch;
    let epoch_0 = genesis_epoch;
    let epoch_1 = *epochs
        .keys()
        .find(|epoch| **epoch != epoch_0)
        .ok_or("no second epoch")?;
    let (master, key_1) = (epochs[&epoch_0], epochs[&epoch_1]);
    let index_key_1 = segment::index_key(&key_1);
    let identity_key = ObjectIdentityKey::from_master(&master)?;

    // Segments.
    let mut segments: Vec<Opened> = Vec::new();
    for (name, wire) in store.iter().filter(|(name, _)| name.starts_with("i/")) {
        let device = if name == tail_a.0 { "a" } else { "b" };
        let mut position = 12;
        while position < wire.len() {
            let length = u32::from_be_bytes(wire[position..position + 4].try_into()?) as usize;
            let start = position + 4;
            let bytes = wire[start..start + length].to_vec();
            position = start + length;
            let header = segment::peek_header(&bytes)?;
            let key = segment::index_key(&epochs[&header.epoch]);
            let plaintext = open(
                &key,
                &bytes[120..144],
                &bytes[..120],
                &bytes[144..bytes.len() - 64],
            )?;
            let value: pb::SegmentPayload = decode_message(&plaintext)?;
            let bodies = value
                .records
                .iter()
                .map(|record| {
                    let body: pb::IndexRecordBody = decode_message(&record.body)?;
                    body.kind.ok_or_else(|| "a record without a variant".into())
                })
                .collect::<TestResult<_>>()?;
            segments.push(Opened {
                label: format!("{device}{}", header.seq),
                start,
                epoch: header.epoch,
                segment: segment::decode_with_identity_key(&bytes, &key, &identity_key)?,
                wire: bytes,
                plaintext,
                bodies,
            });
        }
    }
    segments.sort_by_key(|opened| (opened.label.as_bytes()[0], opened.segment.seq));
    let device_b = segments.last().ok_or("no segments")?.segment.device;
    let labelled = |label: &str| {
        segments
            .iter()
            .find(|opened| opened.label == label)
            .ok_or_else(|| format!("no segment {label}"))
    };
    let name_b = store
        .iter()
        .find(|(name, wire)| name.starts_with("i/") && wire[48..80] == device_b.0)
        .and_then(|(name, _)| name.split('/').nth(1));
    let label_at =
        |device: DeviceId, seq: u64| format!("{}{seq}", if device == device_a { "a" } else { "b" });

    // Anchors.
    let mut candidates: Vec<(&Opened, SignedCandidate)> = segments
        .iter()
        .filter_map(|opened| match opened.segment.records.first() {
            Some(IndexRecord::AnchorCandidate(value)) => Some((opened, value.clone())),
            _ => None,
        })
        .collect();
    candidates.sort_by_key(|(_, value)| value.height);
    let [(carrier_1, signed_1), (carrier_2, signed_2)] = &candidates[..] else {
        return Err("two candidates expected".into());
    };
    let first_anchor = AnchorCandidate::resolve(signed_1, &Default::default())?;
    let second_anchor = AnchorCandidate::resolve(signed_2, &first_anchor.cut())?;
    let mut superseded = checkpoint_objects(store, signed_1, vault, &index_key_1)?;
    for name in checkpoint_objects(store, signed_2, vault, &index_key_1)? {
        superseded.remove(&name);
    }

    // The authority archive holds a1 to a3 again, so the page rebuilds it.
    let archive: Vec<u8> = ["a1", "a2", "a3"]
        .iter()
        .map(|label| {
            let wire = &labelled(label)?.wire;
            Ok([&(wire.len() as u32).to_be_bytes()[..], wire].concat())
        })
        .collect::<TestResult<Vec<_>>>()?
        .concat();
    let (archive_name, archive_page) = retained_state::seal_page(
        vault,
        epoch_1,
        PageKind::AuthorityArchive,
        &index_key_1,
        &archive,
    )?;
    let stored = store
        .iter()
        .find(|(_, wire)| **wire == archive_page)
        .ok_or("the authority archive page differs from a1 to a3")?;
    assert!(stored.0.ends_with(&archive_name.to_string()[2..]));

    page.section(
        "Physical objects",
        "`walkthrough.bin` is these objects one after another, in this order. After its last `b3-` a name gives the BLAKE3 of the object in the base32 of section 2.2 and its length in 8 hexadecimal digits, so each name but the descriptor, the empty store marker and the two open tails can be checked against its bytes (sections 4 and 6.2). Two parts of the store are left out for size: the first checkpoint, which the second one replaces, and one page that the bytes here rebuild (see Compaction).",
        "Object | Start and length | Content",
    )?;
    let mut objects = Vec::new();
    let mut starts = BTreeMap::new();
    for (name, wire) in store {
        let kept = name == "cipherfs-store.json"
            || name == recovery_name
            || (name != stored.0
                && !superseded.contains(name)
                && ["s/", "i/", "p/", "c/", "k/"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix)));
        if !kept {
            continue;
        }
        let content = match &name[..2] {
            "ci" => "store descriptor, with the VaultId".into(),
            "s/" => "store marker, named by the StoreId".into(),
            "i/" if name == tail_a.0 => "open tail of device a".into(),
            "i/" => "open tail of device b".into(),
            "p/" => "pack: nonce, ciphertext and tag of one unit".into(),
            "r/" => "recovery object of device a".into(),
            "c/" => "checkpoint manifest".into(),
            _ => format!(
                "page, kind {}",
                u32::from_be_bytes(wire[72..76].try_into()?)
            ),
        };
        page.row(
            format!("`{name}`"),
            format!("{} {}", objects.len(), wire.len()),
            content,
        )?;
        starts.insert(name.clone(), objects.len());
        objects.extend_from_slice(wire);
    }

    page.section(
        "Recovery key and epoch keys",
        "The recovery key is the only secret a reader starts with. It opens the box in the `r/` object, and the box holds both epoch keys (sections 2.3, 5.1, 5.2 and 6.3).",
        "Name | Value | Computed from",
    )?;
    let raw_secret = decode_recovery_text(recovery_text)?;
    let seed = blake3::derive_key(labels::RECOVERY_KX, &raw_secret);
    let kem = sealed.kem_ciphertext.clone().ok_or("no KEM ciphertext")?;
    let recipient = secret.public_key();
    let shared = shared_secret(&seed, &kem.value)?;
    let binding = [
        &shared[..],
        &crate::core::crypto::PublicKeyAlgorithm::XWing
            .id()
            .to_be_bytes(),
        &kem.value,
        &recipient[..],
    ]
    .concat();
    let box_key = blake3::derive_key(labels::SEALED_BOX, &binding);
    page.row("recovery key", recovery_text, "given; a test credential")?;
    page.row(
        "recovery secret",
        hex(raw_secret),
        "first 32 bytes of the decoded text",
    )?;
    page.row(
        "X-Wing seed",
        hex(seed),
        format!("derive_key(\"{}\", recovery secret)", labels::RECOVERY_KX),
    )?;
    page.row(
        "shared secret",
        hex(shared),
        "X-Wing decapsulation of the KEM ciphertext in field 4",
    )?;
    page.row(
        "box key",
        hex(box_key),
        format!(
            "derive_key(\"{}\", shared secret, u32be(2), KEM ciphertext, public key)",
            labels::SEALED_BOX
        ),
    )?;
    page.row(
        "K_0",
        hex(master),
        "the key of the genesis epoch in the opened `EpochKeyBundle`; also the master key",
    )?;
    page.row("K_1", hex(key_1), "the other key of the bundle")?;
    let label = labels::EPOCH_IDENTITY;
    page.row(
        "epoch 0",
        hex(epoch_0.0),
        format!("derive_key(\"{label}\", K_0)"),
    )?;
    page.row(
        "epoch 1",
        hex(epoch_1.0),
        format!("derive_key(\"{label}\", K_1)"),
    )?;

    page.section(
        "Derived keys",
        "The index keys open segments, manifests and pages. The other keys come from K_0 and never change (sections 5.3 to 5.5).",
        "Name | Value | Computed from",
    )?;
    let index_key_0 = segment::index_key(&master);
    let label = labels::INDEX_KEY;
    page.row(
        "index key 0",
        hex(*index_key_0),
        format!("derive_key(\"{label}\", K_0)"),
    )?;
    page.row(
        "index key 1",
        hex(*index_key_1),
        format!("derive_key(\"{label}\", K_1)"),
    )?;
    page.row(
        "object identity key",
        hex(blake3::derive_key(labels::OBJECT_IDENTITY, &master)),
        format!("derive_key(\"{}\", K_0)", labels::OBJECT_IDENTITY),
    )?;
    let unit_root = UnitIdentityKey::from_master(&master)?.root_bytes();
    page.row(
        "unit identity root",
        hex(*unit_root),
        format!("derive_key(\"{}\", K_0)", labels::UNIT_IDENTITY),
    )?;
    let subtree = SubtreeId::ROOT;
    let unit_names = subtree_key_from_root(&unit_root, &subtree);
    page.row(
        "unit identity key",
        hex(unit_names),
        format!(
            "derive_key(\"{}\", unit identity root, 16 zero bytes of the root subtree)",
            labels::UNIT_SUBTREE
        ),
    )?;

    page.section(
        "Segments",
        "After its 12-byte header a tail holds `u32be(length)` and one signed segment, repeated. Bytes 84 to 115 of a segment name its epoch. The value gives the start in the tail, the length, the epoch, the record kinds and the first 8 bytes of the segment's identity, which is its BLAKE3. The last rows open `a4` completely; bytes 0 to 119 are its associated data (sections 6.1 and 6.2).",
        "Segment | Start, length, epoch, kinds, identity | Meaning",
    )?;
    for opened in &segments {
        let kinds: Vec<_> = opened.bodies.iter().map(|body| kind(body).0).collect();
        let meaning: Vec<_> = opened.bodies.iter().map(|body| kind(body).1).collect();
        page.row(
            &opened.label,
            format!(
                "{} {} {} {} {}",
                opened.start,
                opened.wire.len(),
                u8::from(opened.epoch == epoch_1),
                kinds.join(","),
                hex(&segment::segment_hash(&opened.wire)[..8])
            ),
            meaning.join(", "),
        )?;
    }
    let first = labelled("a4")?;
    page.row("a4 nonce", hex(&first.wire[120..144]), "bytes 120 to 143")?;
    page.row(
        "a4 plaintext",
        hex(&first.plaintext),
        "XChaCha20-Poly1305 under index key 1 of bytes 144 to 64 before the end; a `SegmentPayload`",
    )?;

    page.section(
        "Versions",
        "Device a wrote `report` (`a4`) and moved it (`a5`); device b, which had only seen `a4`, edited it (`b1`). Each body is the signed `VersionBody` of the record (sections 5.5 and 7.1).",
        "Name | Value | Computed from",
    )?;
    let mut versions = Vec::new();
    for (name, label) in [("base", "a4"), ("move", "a5"), ("edit", "b1")] {
        let opened = labelled(label)?;
        let Some(IndexRecord::Version(version)) = opened.segment.records.first() else {
            return Err(format!("{label} holds no version").into());
        };
        let pb::index_record_body::Kind::Version(record) = &opened.bodies[0] else {
            return Err(format!("{label} holds no version").into());
        };
        let time_ms = opened.segment.record_commit(0)?.commit_time_ms;
        assert_eq!(blake3::derive_key(labels::VERSION_ID, record), version.id.0);
        page.row(
            format!("{name} body"),
            hex(record),
            format!("record of `{label}`"),
        )?;
        page.row(
            format!("{name} VersionId"),
            hex(version.id.0),
            format!("derive_key(\"{}\", {name} body)", labels::VERSION_ID),
        )?;
        page.row(
            format!("{name} path and time"),
            format!("{} {time_ms}", version.path),
            "the body, and the commit time of its record",
        )?;
        versions.push((
            name,
            version,
            opened.segment.device,
            opened.segment.seq,
            time_ms,
        ));
    }
    let [base, moved, edit] = &versions[..] else {
        return Err("three versions expected".into());
    };
    page.row(
        "object key",
        hex(&base.1.identity.object_key),
        "the same in the three bodies",
    )?;
    assert!(
        versions
            .iter()
            .all(|v| v.1.identity == base.1.identity && v.1.file == base.1.file)
    );
    page.row(
        "FileId",
        hex(base.1.file.0),
        format!(
            "first 16 bytes of keyed_hash(object identity key, \"{}\", bytes 00 01 01, object key)",
            labels::FILE_ID
        ),
    )?;

    page.section(
        "First finality cut",
        &format!(
            "Candidate 1 is the record of `{}`. It fixes how far each device's log counts, and both writers sign it. Once their votes are in the store, the cut is final (section 7.6).",
            carrier_1.label
        ),
        "Name | Value | Computed from",
    )?;
    let identity_1 = signed_1.hash()?;
    page.row(
        "candidate 1 identity",
        hex(identity_1),
        format!(
            "derive_key(\"{}\", the candidate message)",
            labels::ANCHOR_CANDIDATE
        ),
    )?;
    page.row(
        "previous anchor",
        hex(signed_1.previous_anchor),
        "candidate field 3; the identity of `a1`, the genesis segment",
    )?;
    assert_eq!(
        signed_1.previous_anchor,
        segment::segment_hash(&labelled("a1")?.wire)
    );
    page.row(
        "height and finalized time",
        format!("{} {}", signed_1.height, signed_1.finalized_epoch_ms),
        "candidate fields 4 and 9",
    )?;
    for tip in &first_anchor.frontier {
        let label = label_at(tip.device, tip.seq);
        assert_eq!(tip.hash, segment::segment_hash(&labelled(&label)?.wire));
        page.row(
            format!("cut of device {}", &label[..1]),
            format!("{} {}", tip.seq, hex(tip.hash)),
            format!("candidate field 6; the identity of `{label}`"),
        )?;
    }
    let mut signers = [device_a, device_b];
    signers.sort();
    let configuration = configuration_digest(vault, &signers)?;
    assert_eq!(configuration, signed_1.configuration_digest);
    page.row(
        "signer configuration",
        hex(configuration),
        format!(
            "derive_key(\"{}\", VaultId, u32be(2), both DeviceIds in ascending order); candidate field 8",
            labels::ANCHOR_CONFIGURATION
        ),
    )?;
    let votes: Vec<_> = segments
        .iter()
        .filter_map(|opened| match &opened.bodies[0] {
            pb::index_record_body::Kind::AnchorVote(vote)
                if vote
                    .candidate
                    .as_ref()
                    .is_some_and(|d| d.value == identity_1) =>
            {
                Some((opened, vote))
            }
            _ => None,
        })
        .collect();
    assert_eq!(votes.len(), 2);
    let preimage = [
        labels::ANCHOR_VOTE.as_bytes(),
        &[0],
        &vault.0,
        &1u32.to_be_bytes(),
        &signed_1.previous_anchor,
        &1u32.to_be_bytes(),
        &identity_1,
        &[u8::from(votes[0].1.survivors_verified)],
    ]
    .concat();
    page.row(
        "vote preimage",
        hex(&preimage),
        format!(
            "\"{}\", 00, VaultId, u32be(1), previous anchor, u32be(1), candidate 1 identity, vote field 4",
            labels::ANCHOR_VOTE
        ),
    )?;
    for (opened, vote) in &votes {
        assert_eq!(vote.survivors_verified, votes[0].1.survivors_verified);
        let signature = &vote.signature.as_ref().ok_or("unsigned vote")?.value;
        crate::core::crypto::verify_device_signature(
            &opened.segment.device,
            &preimage,
            signature.as_slice().try_into()?,
        )?;
        page.row(
            format!("vote of device {}", &opened.label[..1]),
            hex(signature),
            format!(
                "record of `{}`; Ed25519 over the preimage by its author",
                opened.label
            ),
        )?;
    }

    // Bitmaps over the version records inside a cut, in position order.
    let fetch = |name: ObjectName| -> crate::core::Result<Option<Vec<u8>>> {
        let suffix = name.to_string()[2..].to_string();
        Ok(store
            .iter()
            .find(|(path, _)| path.starts_with("k/") && path.ends_with(&suffix))
            .map(|(_, wire)| wire.clone()))
    };
    let leaves = |list: &PageList, kinds: &[PageKind]| -> TestResult<Vec<(String, Vec<u8>)>> {
        let names =
            retained_state::page_list_pages(vault, epoch_1, &index_key_1, list, &mut { fetch })?;
        assert_eq!(names.len(), kinds.len());
        names
            .into_iter()
            .zip(kinds)
            .map(|(name, kind)| {
                let suffix = name.to_string()[2..].to_string();
                let (path, wire) = store
                    .iter()
                    .find(|(path, _)| path.starts_with("k/") && path.ends_with(&suffix))
                    .ok_or("a page is missing")?;
                let plain = retained_state::open_page(vault, epoch_1, *kind, &index_key_1, wire)?;
                Ok((path.clone(), plain))
            })
            .collect()
    };
    let mut rows: Vec<_> = versions.iter().map(|v| (v.2, v.3, v.0, v.1.id)).collect();
    rows.sort();
    let bits = |heads: &[VersionId]| {
        rows.iter().enumerate().fold(0u8, |byte, (index, row)| {
            byte | if heads.contains(&row.3) {
                0x80 >> index
            } else {
                0
            }
        })
    };
    page.section(
        "Head bitmap",
        "A checkpoint sorts the version records of its cut by DeviceId, sequence and ordinal; both cuts here hold the same three. Bit 0, the highest bit of the first byte, belongs to the first of them. `a0` is `1010 0000`: the edit and the move are heads, and the base has successors. Nothing is retired, and neither pack is released (section 6.4).",
        "Name | Value | Computed from",
    )?;
    for (index, (device, seq, name, id)) in rows.iter().enumerate() {
        page.row(
            format!("bit {index}"),
            format!("{} {}", label_at(*device, *seq), hex(id.0)),
            format!("the {name}"),
        )?;
    }
    let [(head_name, heads)] =
        &leaves(&first_anchor.head_bitmap_pages, &[PageKind::HeadBitmap])?[..]
    else {
        return Err("one head page expected".into());
    };
    assert_eq!(heads, &[bits(&[moved.1.id, edit.1.id])]);
    page.row(
        "head bitmap page",
        starts[head_name],
        "candidate field 11; the start of the object it names",
    )?;
    page.row("head bitmap", hex(heads), "the page under index key 1")?;
    for (name, list, kind, field) in [
        (
            "retired bitmap",
            &first_anchor.retired_bitmap_pages,
            PageKind::RetiredBitmap,
            12,
        ),
        (
            "released bitmap",
            &first_anchor.released_bitmap_pages,
            PageKind::ReleasedBitmap,
            13,
        ),
    ] {
        let plain = &leaves(list, &[kind])?[0].1;
        assert_eq!(plain, &[0]);
        page.row(
            name,
            hex(plain),
            format!("the page of candidate field {field}"),
        )?;
    }

    // The merged presentation of both heads, before and after the compaction.
    let heads = [moved, edit];
    let shown = |compacted: &[VersionId]| -> TestResult<_> {
        let rivals = heads.map(|head| Candidate {
            version: head.1.id,
            device: head.2,
            seq: head.3,
            ordinal: 0,
            time_ms: head.4,
            is_tombstone: false,
            expired: false,
        });
        let shown = present(
            &rivals,
            &heads.map(|head| head.1),
            &Past(&segments),
            |id| {
                Ok((!compacted.contains(id)).then(|| Ancestor {
                    parents: base.1.parents.clone(),
                    time_ms: base.4,
                }))
            },
            |id| {
                assert_eq!(*id, base.1.id);
                Ok(base.1.clone())
            },
        )?
        .ok_or("no presentation")?;
        Ok((
            heads[shown.winner].0,
            shown.base,
            heads[shown.content].0,
            &heads[shown.path].1.path,
        ))
    };
    let (winner, merge_base, content, path) = shown(&[])?;
    assert_eq!(
        (winner, merge_base, content, path.as_str()),
        ("edit", Some(base.1.id), "edit", "moved")
    );
    page.section(
        "Merged presentation",
        "Neither head saw the other: `b1` lists device a only up to `a4`, and `a5` lists nothing of device b. The file therefore has two heads, and a reader of anchor 1 shows them merged (section 7.1).",
        "Name | Value | Computed from",
    )?;
    page.row(
        "selected head",
        winner,
        "neither head precedes the other, so the later commit time wins",
    )?;
    page.row(
        "merge base",
        "base",
        "the only version both heads descend from",
    )?;
    page.row(
        "shown content",
        content,
        "the only head whose content differs from the base",
    )?;
    page.row(
        "shown path",
        path,
        "the move is the only head whose path differs from the base",
    )?;

    // Retirement and compaction.
    let resolved_opened = segments
        .iter()
        .find(|opened| {
            opened.segment.device == device_b
                && opened.segment.seq > edit.3
                && matches!(
                    opened.segment.records.first(),
                    Some(IndexRecord::Version(_))
                )
        })
        .ok_or("no resolved version")?;
    let Some(IndexRecord::Version(resolved_version)) = resolved_opened.segment.records.first()
    else {
        return Err("resolved segment holds no version".into());
    };
    let retirement = segments
        .iter()
        .find_map(|opened| match &opened.bodies[0] {
            pb::index_record_body::Kind::Retirement(value) => Some((opened, value)),
            _ => None,
        })
        .ok_or("no retirement")?;
    page.section(
        "Compaction",
        &format!(
            "Device a asked to retire the base in `{}`. Anchor 1 is the first whose cut holds that record, so its finalized time starts the grace: 30 days, as this vault has no `RetentionPolicy` record. An unresolved multi-head conflict protects its common ancestors from retirement, so device b resolves the conflict in `{}` at `moved`. Anchor 2, the record of `{}`, is the first after the deadline and retires the base (sections 6.4, 7.1 and 7.5).",
            retirement.0.label, resolved_opened.label, carrier_2.label
        ),
        "Name | Value | Computed from",
    )?;
    page.row(
        "retirement body",
        hex(retirement.1),
        format!(
            "record of `{}`; field 3 is the base VersionId",
            retirement.0.label
        ),
    )?;
    let deadline = signed_1.finalized_epoch_ms + DEFAULT_GRACE_MS;
    assert!(signed_1.finalized_epoch_ms < deadline && deadline <= signed_2.finalized_epoch_ms);
    page.row(
        "deadline",
        deadline,
        format!("finalized time of anchor 1 plus {DEFAULT_GRACE_MS}"),
    )?;
    page.row(
        "candidate 2 identity",
        hex(signed_2.hash()?),
        format!(
            "derive_key(\"{}\", the candidate message)",
            labels::ANCHOR_CANDIDATE
        ),
    )?;
    assert_eq!(signed_2.previous_anchor, identity_1);
    page.row(
        "candidate 2 height and finalized time",
        format!("{} {}", signed_2.height, signed_2.finalized_epoch_ms),
        "candidate fields 4 and 9; not before the deadline",
    )?;
    page.row(
        "checkpoint manifest",
        starts[&signed_2.checkpoint.to_string()],
        "candidate field 5; the start of the object it names, a `CFSCMAN` container under index key 1",
    )?;
    page.row(
        "authority archive page",
        &stored.0,
        "left out of `walkthrough.bin`; kind 48 under index key 1, its plaintext is `u32be(length)` and bytes of `a1`, `a2`, `a3`, its nonce the derived one of section 6.4",
    )?;
    let compacted = if let Some(first_gen) = second_anchor.compacted_versions.first() {
        leaves(&first_gen.pages, &[PageKind::CompactedData])?
    } else {
        Vec::new()
    };
    let retired = leaves(
        &second_anchor.retired_bitmap_pages,
        &[PageKind::RetiredBitmap],
    )?;
    let heads_2 = leaves(&second_anchor.head_bitmap_pages, &[PageKind::HeadBitmap])?;
    if !compacted.is_empty() {
        assert_eq!(
            compacted[0].1,
            [
                &1u32.to_be_bytes()[..],
                &1u32.to_be_bytes(),
                &base.1.id.0,
                &base.1.file.0,
                &[1]
            ]
            .concat()
        );
    }
    let mut rows_2 = rows.clone();
    rows_2.push((
        resolved_opened.segment.device,
        resolved_opened.segment.seq,
        "resolved",
        resolved_version.id,
    ));
    rows_2.sort();
    let bits_2 = |targets: &[VersionId]| {
        rows_2.iter().enumerate().fold(0u8, |byte, (index, row)| {
            byte | if targets.contains(&row.3) {
                0x80 >> index
            } else {
                0
            }
        })
    };
    assert_eq!(retired[0].1, [bits_2(&[base.1.id])]);
    assert_eq!(heads_2[0].1, [bits_2(&[resolved_version.id])]);
    page.row(
        "retired bitmap",
        hex(&retired[0].1),
        "the base bit in anchor 2's version order",
    )?;
    page.row(
        "head bitmap",
        hex(&heads_2[0].1),
        "only the resolved version is a head",
    )?;
    if !compacted.is_empty() {
        page.row(
            "compacted data",
            hex(&compacted[0].1),
            "page of kind 33: u32be(1), u32be(one entry), base VersionId, FileId, 01 for a file",
        )?;
    }
    let path = &resolved_version.path;
    page.row("shown content", "resolved", "the sole surviving head")?;
    page.row("shown path", path, "the sole surviving head")?;

    // Content.
    let locator = segments
        .iter()
        .find_map(|opened| match &opened.bodies[0] {
            pb::index_record_body::Kind::PackLocator(value)
                if opened.segment.device == device_b =>
            {
                Some((opened, value))
            }
            _ => None,
        })
        .ok_or("no locator of device b")?;
    page.section(
        "Exported plaintext",
        &format!(
            "The edit has one unit. The locator in `{}` says which pack holds it, and where. Opening it gives the file that an export of this store writes (sections 5.4, 7.2 and 8).",
            locator.0.label
        ),
        "Name | Value | Computed from",
    )?;
    let VersionBody::Content(body) = &edit.1.body else {
        return Err("the edit has no content".into());
    };
    let [unit] = &body.units[..] else {
        return Err("one unit expected".into());
    };
    let group = &locator.1.groups[0];
    let range = &group.units[0];
    let pack = store
        .iter()
        .find(|(name, _)| name.starts_with("p/") && name.split('/').nth(1) == name_b)
        .ok_or("no pack of device b")?;
    let at = range.offset_bytes as usize;
    let copy = &pack.1[at..at + range.ciphertext_length_bytes as usize];
    let scheme = crate::core::index::ContentScheme::from_code(u32::try_from(group.scheme)?)?;
    assert_eq!(group.key_epoch.as_ref().ok_or("no epoch")?.value, epoch_1.0);
    page.row(
        "unit identity",
        hex(unit.id),
        "`ContentBody` field 17 of the edit body",
    )?;
    page.row(
        "pack",
        starts[pack.0],
        "slot, hash and length in the locator; the start of the object they name",
    )?;
    page.row(
        "scheme, offset and length",
        format!("{} {at} {}", scheme.code(), copy.len()),
        "the same locator",
    )?;
    let key = unit_key(scheme, &key_1, &subtree, &unit.id);
    let aad = unit_aad(scheme, &vault, &subtree, &epoch_1, &unit.id);
    page.row(
        "unit key",
        hex(*key),
        format!(
            "derive_key(\"{}\", derive_key(\"{}\", K_1, 16 zero bytes), u32be(scheme), u32be(1), unit identity)",
            labels::UNIT_KEY,
            labels::EPOCH_SUBTREE
        ),
    )?;
    page.row(
        "unit associated data",
        hex(&aad),
        format!(
            "\"{}\", 00, u32be(scheme), VaultId, 16 zero bytes, u32be(1), epoch 1, u32be(1), unit identity",
            labels::UNIT_DATA
        ),
    )?;
    page.row(
        "unit nonce",
        hex(&copy[..24]),
        "the first 24 bytes of the range",
    )?;
    let plaintext = open(&key, &copy[..24], &aad, &copy[24..])?;
    assert_eq!(plaintext, b"edited content");
    assert_eq!(
        blake3::keyed_hash(&unit_names, &plaintext).as_bytes(),
        &unit.id
    );
    page.row(
        "unit plaintext",
        hex(&plaintext),
        "the rest of the range, opened; keyed_hash(unit identity key, plaintext) is the unit identity",
    )?;
    page.row("exported file", path, "the shown path")?;
    page.row(
        "exported text",
        String::from_utf8(plaintext)?,
        "the exported bytes read as UTF-8",
    )?;
    Ok((page.0, objects))
}

/// The 32 key bytes of a recovery key text (`FORMAT.md §2.3`).
fn decode_recovery_text(text: &str) -> TestResult<[u8; 32]> {
    let mut bytes = [0u8; 32];
    for (symbol, character) in text.chars().filter(|c| *c != '-').enumerate() {
        let value = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
            .find(character)
            .ok_or("not a base32 symbol")?;
        for bit in (0..5).filter(|bit| value & (0x10 >> bit) != 0) {
            let position = symbol * 5 + bit;
            if let Some(byte) = bytes.get_mut(position / 8) {
                *byte |= 0x80 >> (position % 8);
            }
        }
    }
    Ok(bytes)
}

/// The manifest, catalogue page and shards of one candidate's checkpoint.
fn checkpoint_objects(
    store: &Objects,
    candidate: &SignedCandidate,
    vault: VaultId,
    index_key: &[u8; 32],
) -> TestResult<BTreeSet<String>> {
    let path = |page: &ObjectName| {
        let suffix = page.to_string()[2..].to_string();
        store
            .keys()
            .find(|name| name.starts_with("k/") && name.ends_with(&suffix))
            .cloned()
            .ok_or("a checkpoint page is missing")
    };
    let manifest = candidate.checkpoint.to_string();
    let opened = checkpoint_manifest::open_manifest(
        store.get(&manifest).ok_or("a manifest is missing")?,
        index_key,
        Default::default(),
    )?;
    let catalogue = path(&opened.manifest.catalog_root.name())?;
    let page = page_frame::open_kind(vault, PageKind::Catalogue, &store[&catalogue], index_key)?;
    let payload: pb::CheckpointCataloguePayload = decode_message(&page.plaintext)?;
    assert_eq!(payload.level, 0, "this checkpoint has one catalogue page");
    let mut names = BTreeSet::from([manifest, catalogue]);
    for entry in payload.entries {
        let Some(pb::checkpoint_catalogue_entry::Kind::Shard(shard)) = entry.kind else {
            return Err("a leaf catalogue page lists a child".into());
        };
        let reference = shard.page.ok_or("a shard without a page")?;
        names.insert(path(&page_ref_from_proto(&reference)?)?);
    }
    Ok(names)
}

fn shared_secret(seed: &[u8; 32], ciphertext: &[u8]) -> TestResult<[u8; 32]> {
    use x_wing::TryDecapsulate as _;
    let ciphertext: [u8; hybrid_kem::KEM_CIPHERTEXT_BYTES] = ciphertext.try_into()?;
    let shared = x_wing::DecapsulationKeyRejectNonContrib::from(*seed)
        .try_decapsulate(&x_wing::Ciphertext::from(ciphertext))
        .map_err(|_| "decapsulation failed")?;
    Ok(shared.as_slice().try_into()?)
}

/// The field number and a short name of a record in this history.
fn kind(body: &pb::index_record_body::Kind) -> (&'static str, &'static str) {
    use pb::index_record_body::Kind;
    match body {
        Kind::Version(_) => ("1", "version"),
        Kind::PackLocator(_) => ("2", "pack locator"),
        Kind::Genesis(_) => ("16", "genesis"),
        Kind::Member(_) => ("17", "member"),
        Kind::EpochKeys(_) => ("32", "epoch keys"),
        Kind::Retirement(_) => ("80", "retirement"),
        Kind::SyncPosition(_) => ("96", "synchronization position"),
        Kind::AnchorCandidate(_) => ("113", "anchor candidate"),
        Kind::AnchorVote(_) => ("114", "anchor vote"),
        _ => ("0", "unexpected"),
    }
}

/// Set `CIPHERFS_WALKTHROUGH_OUT` to an existing directory to write new copies.
#[test]
fn format_walkthrough_is_what_production_code_writes() -> TestResult {
    let (recovery, store) = build()?;
    let (page, objects) = describe(&recovery, &store)?;
    if let Some(target) = std::env::var_os("CIPHERFS_WALKTHROUGH_OUT") {
        for (name, bytes) in [(PAGE_FILE, page.as_bytes()), (OBJECTS_FILE, &objects[..])] {
            std::fs::File::create_new(std::path::Path::new(&target).join(name))?
                .write_all(bytes)?;
        }
        return Ok(());
    }
    let bundled = |name: &str| {
        crate::core::format::VECTORS
            .iter()
            .find(|(bundled, _)| *bundled == name)
            .map(|(_, bytes)| *bytes)
            .ok_or_else(|| format!("{name} is not bundled"))
    };
    let expected = std::str::from_utf8(bundled(PAGE_FILE)?)?;
    let mut heading = "introduction";
    for (written, stated) in page.lines().zip(expected.lines()) {
        heading = written.strip_prefix("## ").unwrap_or(heading);
        assert_eq!(written, stated, "{PAGE_FILE} differs in \"{heading}\"");
    }
    assert!(page == expected, "{PAGE_FILE} differs in length");
    let expected = bundled(OBJECTS_FILE)?;
    let differs = objects.iter().zip(expected).position(|(a, b)| a != b);
    assert_eq!(differs, None, "{OBJECTS_FILE} differs from this byte on");
    assert_eq!(
        objects.len(),
        expected.len(),
        "{OBJECTS_FILE} differs in length"
    );
    Ok(())
}
