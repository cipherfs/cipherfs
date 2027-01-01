//! Content scheme 2 vectors (FORMAT 6.8): one set of compressed-unit cases
//! that the native reader, `recover.py check-vectors`, the golden vector
//! test and the reader parity test all run.
//!
//! Every case is sealed with the correct unit key and AAD of the encryption
//! it states, so a frame case passes the AEAD and reaches the check it
//! targets. `layer` names that check: `open` opens; `header` fails before
//! any output is allocated; `frame` fails while decoding; `identity`
//! decodes to bytes that are not the unit; `stated` names an encryption the
//! copy was not sealed under. Each failing case carries a good scheme-1 copy
//! of the same unit, which a reader must still open after refusing the bad
//! one.

use crate::core::index::content_frame::{self, FrameWriter};
use crate::core::index::{
    ContentScheme, KeyEpoch, SubtreeId, UnitEncryption, UnitIdentityKey, UnitRef, VaultId,
    unit_aad, unit_key,
};
use crate::core::{Error, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde_json::{Value, json};

pub(in crate::core) const MASTER_KEY: [u8; 32] = [0x72; 32];
pub(in crate::core) const LOCAL_KEY: [u8; 32] = [0x6c; 32];
const EPOCH_KEY: [u8; 32] = [0x45; 32];
const OTHER_EPOCH_KEY: [u8; 32] = [0x46; 32];
const VAULT: [u8; 16] = [0x51; 16];
const OTHER_SUBTREE: SubtreeId = SubtreeId([0x5b; 16]);
const MIB: usize = 1024 * 1024;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|error| Error::Corrupted(error.to_string()))
}

/// Compressible text of `length` bytes.
fn text(length: usize, salt: u8) -> Vec<u8> {
    b"synthetic compressible unit text "
        .iter()
        .cycle()
        .enumerate()
        .map(|(index, byte)| if index % 97 == 0 { byte ^ salt } else { *byte })
        .take(length)
        .collect()
}

/// Incompressible bytes of `length`, fixed by `seed`.
fn noise(seed: u8, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    blake3::Hasher::new()
        .update(&[seed])
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

/// What a level-3 encoder writes for `plaintext`, with or without a frame
/// checksum, before any reader check.
fn encoder_output(plaintext: &[u8], checksum: bool) -> Result<Vec<u8>> {
    use zstd::zstd_safe::CParameter;
    let failed = |_| Error::Other("Synthetic Zstandard encoding failed".into());
    let mut compressor = zstd::bulk::Compressor::new(content_frame::LEVEL).map_err(failed)?;
    for parameter in [
        CParameter::ChecksumFlag(checksum),
        CParameter::ContentSizeFlag(true),
        CParameter::DictIdFlag(false),
    ] {
        compressor.set_parameter(parameter).map_err(failed)?;
    }
    compressor.compress(plaintext).map_err(failed)
}

fn descriptor(frame: &[u8]) -> (u8, bool) {
    (frame[4] >> 6, frame[4] & 0x20 != 0)
}

/// The blocks of `frame` under a new header: the content size field of
/// `flag` holding `size`, and the window byte when not single-segment.
fn reheader(frame: &[u8], flag: u8, window: Option<u8>, size: u64) -> Result<Vec<u8>> {
    let blocks = &frame[content_frame::parse_header(frame)?.header_len..];
    let mut output = frame[..4].to_vec();
    output.push((flag << 6) | if window.is_none() { 0x20 } else { 0 });
    output.extend(window);
    match flag {
        0 => output.push(size as u8),
        1 => output.extend_from_slice(&((size - 256) as u16).to_le_bytes()),
        2 => output.extend_from_slice(&(size as u32).to_le_bytes()),
        _ => output.extend_from_slice(&size.to_le_bytes()),
    }
    output.extend_from_slice(blocks);
    Ok(output)
}

/// A skippable frame of four bytes.
fn skippable() -> Vec<u8> {
    let mut frame = vec![0x50, 0x2a, 0x4d, 0x18];
    frame.extend_from_slice(&4u32.to_le_bytes());
    frame.extend_from_slice(b"skip");
    frame
}

fn epoch_key_of(epoch: KeyEpoch) -> Result<[u8; 32]> {
    [EPOCH_KEY, OTHER_EPOCH_KEY]
        .into_iter()
        .find(|key| KeyEpoch::for_key(key) == epoch)
        .ok_or_else(|| Error::Corrupted("Unknown synthetic epoch".into()))
}

fn seal(encryption: UnitEncryption, id: &[u8; 32], encoded: &[u8], nonce: u8) -> Result<Vec<u8>> {
    let key = unit_key(
        encryption.scheme,
        &epoch_key_of(encryption.epoch)?,
        &encryption.subtree,
        id,
    );
    let aad = unit_aad(
        encryption.scheme,
        &VaultId(VAULT),
        &encryption.subtree,
        &encryption.epoch,
        id,
    );
    let nonce = [nonce; 24];
    let sealed = chacha20poly1305::XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: encoded,
                aad: &aad,
            },
        )
        .map_err(|_| Error::EncryptionError("Synthetic unit encryption failed".into()))?;
    Ok([nonce.as_slice(), &sealed].concat())
}

/// The bytes sealed under `encryption`, opened with its key and AAD.
fn unseal(encryption: UnitEncryption, id: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let key = unit_key(
        encryption.scheme,
        &epoch_key_of(encryption.epoch)?,
        &encryption.subtree,
        id,
    );
    let aad = unit_aad(
        encryption.scheme,
        &VaultId(VAULT),
        &encryption.subtree,
        &encryption.epoch,
        id,
    );
    let nonce: [u8; 24] = crate::core::helpers::try_bytes_into(&ciphertext[..24])?;
    chacha20poly1305::XChaCha20Poly1305::new((&*key).into())
        .decrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: &ciphertext[24..],
                aad: &aad,
            },
        )
        .map_err(|_| Error::Corrupted("Synthetic unit does not open".into()))
}

fn unit_id(plaintext: &[u8], subtree: SubtreeId, local: bool) -> Result<[u8; 32]> {
    if local {
        let mut input = LOCAL_KEY.to_vec();
        input.extend_from_slice(&subtree.0);
        let key = blake3::derive_key(crate::core::format::labels::LOCAL_UNIT_IDENTITY, &input);
        return Ok(*blake3::keyed_hash(&key, plaintext).as_bytes());
    }
    Ok(UnitIdentityKey::from_master(&MASTER_KEY)?
        .subtree(&subtree)
        .unit_id(plaintext))
}

fn encryption_json(encryption: UnitEncryption) -> Value {
    json!({"scheme": encryption.scheme.code(), "epoch": hex(&encryption.epoch.0),
           "subtree": hex(&encryption.subtree.0)})
}

#[derive(Default)]
struct Cases {
    nonce: u8,
    cases: Vec<Value>,
}

/// One case: `plaintext` is the unit, `reference` its referenced length,
/// `encoded` the bytes sealed under `sealed`, read as `stated`.
struct Case<'a> {
    name: &'a str,
    group: &'a str,
    layer: &'a str,
    plaintext: &'a [u8],
    encoded: &'a [u8],
    sealed: UnitEncryption,
    stated: Option<UnitEncryption>,
    local: bool,
}

impl Cases {
    fn next_nonce(&mut self) -> u8 {
        self.nonce = self.nonce.wrapping_add(1);
        self.nonce
    }

    fn push(&mut self, case: Case<'_>) -> Result<()> {
        let id = unit_id(case.plaintext, case.sealed.subtree, case.local)?;
        let nonce = self.next_nonce();
        let ciphertext = seal(case.sealed, &id, case.encoded, nonce)?;
        // Every case passes the AEAD under the encryption it was sealed with.
        assert_eq!(unseal(case.sealed, &id, &ciphertext)?, case.encoded);
        let key = unit_key(
            case.sealed.scheme,
            &epoch_key_of(case.sealed.epoch)?,
            &case.sealed.subtree,
            &id,
        );
        let aad = unit_aad(
            case.sealed.scheme,
            &VaultId(VAULT),
            &case.sealed.subtree,
            &case.sealed.epoch,
            &id,
        );
        let mut value = json!({
            "name": case.name, "group": case.group, "layer": case.layer,
            "unit_id": hex(&id), "plain_length": case.plaintext.len(),
            "identity": if case.local { "local" } else { "shared" },
            "sealed": encryption_json(case.sealed),
            "stated": case.stated.map(encryption_json),
            "unit_key": hex(&*key), "unit_aad": hex(&aad),
            "frame_length": case.encoded.len(),
            "ciphertext": hex(&ciphertext),
            "plaintext_blake3": hex(blake3::hash(case.plaintext).as_bytes()),
        });
        if case.layer != "open" {
            let good = UnitEncryption {
                scheme: ContentScheme::V1,
                ..case.sealed
            };
            let nonce = self.next_nonce();
            value["good_ciphertext"] = json!(hex(&seal(good, &id, case.plaintext, nonce)?));
        }
        self.cases.push(value);
        Ok(())
    }
}

fn exact(scheme: ContentScheme) -> UnitEncryption {
    UnitEncryption {
        scheme,
        epoch: KeyEpoch::for_key(&EPOCH_KEY),
        subtree: SubtreeId::ROOT,
    }
}

/// The smallest run of one repeated byte the writer stores under scheme 2.
fn smallest_compressible() -> Result<usize> {
    let mut writer = FrameWriter::new()?;
    (1..=256)
        .find(|length| writer.compress(&vec![b'a'; *length]).is_some())
        .ok_or_else(|| Error::Other("No compressible sample".into()))
}

/// A unit of `length` bytes, noise followed by text, whose encoder output
/// has a length `accept` admits.
fn tuned(length: usize, accept: impl Fn(usize) -> bool) -> Result<(Vec<u8>, Vec<u8>)> {
    for random in (0..=length).rev() {
        let mut plaintext = noise(9, random);
        plaintext.extend(text(length - random, 3));
        let frame = encoder_output(&plaintext, false)?;
        if accept(frame.len()) {
            return Ok((plaintext, frame));
        }
    }
    Err(Error::Other("No tuned sample".into()))
}

/// A single-segment frame with a two-byte size, holding `raw` as a raw block
/// then `run` copies of `byte` as a run-length block; and its content.
fn raw_and_run(raw: &[u8], byte: u8, run: usize) -> (Vec<u8>, Vec<u8>) {
    let mut content = raw.to_vec();
    content.resize(raw.len() + run, byte);
    let size = u16::try_from(content.len() - 256).unwrap_or(u16::MAX);
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x60];
    frame.extend_from_slice(&size.to_le_bytes());
    // Block headers: size << 3 | type << 1 | last.
    frame.extend_from_slice(&((raw.len() as u32) << 3).to_le_bytes()[..3]);
    frame.extend_from_slice(raw);
    frame.extend_from_slice(&(((run as u32) << 3) | (1 << 1) | 1).to_le_bytes()[..3]);
    frame.push(byte);
    (content, frame)
}

#[test]
fn declared_size_lower_bound_precedes_the_frame_length_check() -> Result<()> {
    for size in 0..=2u8 {
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, size, (size << 3) | 1, 0, 0];
        frame.resize(9 + usize::from(size), 0);
        assert_eq!(
            content_frame::parse_header(&frame)?.content_size,
            u64::from(size)
        );
        let reason = if size == 0 {
            "the content size is zero"
        } else {
            "the frame is not shorter than its content"
        };
        let result = content_frame::check_header(&frame, Some(u32::from(size)));
        assert!(matches!(result, Err(Error::Corrupted(message)) if message.ends_with(reason)));
    }
    Ok(())
}

/// Every scheme-2 case, and the smallest compressible sample length.
pub(in crate::core) fn content_frame_check() -> Result<Value> {
    content_frame_cases(false)
}

fn content_frame_cases(include_boundaries: bool) -> Result<Value> {
    let v2 = exact(ContentScheme::V2);
    let mut cases = Cases::default();
    let mut push = |name, group, layer, plaintext: &[u8], encoded: &[u8]| {
        cases.push(Case {
            name,
            group,
            layer,
            plaintext,
            encoded,
            sealed: v2,
            stated: Some(v2),
            local: false,
        })
    };

    // Success.
    let short = text(200, 1);
    let short_frame = encoder_output(&short, false)?;
    assert_eq!(descriptor(&short_frame), (0, true));
    push(
        "single segment, one-byte size",
        "success",
        "open",
        &short,
        &short_frame,
    )?;
    let lowest = text(256, 2);
    let lowest_frame = encoder_output(&lowest, false)?;
    assert_eq!(descriptor(&lowest_frame), (1, true));
    push(
        "two-byte size at its lowest value",
        "success",
        "open",
        &lowest,
        &lowest_frame,
    )?;
    let unit = text(1000, 4);
    let frame = encoder_output(&unit, false)?;
    assert_eq!(descriptor(&frame), (1, true));
    push("two-byte size plus 256", "success", "open", &unit, &frame)?;
    push(
        "four-byte size of a short unit (nonminimal)",
        "success",
        "open",
        &unit,
        &reheader(&frame, 2, None, 1000)?,
    )?;
    push(
        "eight-byte size of a short unit (nonminimal)",
        "success",
        "open",
        &unit,
        &reheader(&frame, 3, None, 1000)?,
    )?;
    let large = text(4 * MIB, 5);
    let large_frame = encoder_output(&large, false)?;
    assert_eq!(descriptor(&large_frame), (2, false));
    push(
        "explicit window, four-byte size",
        "success",
        "open",
        &large,
        &large_frame,
    )?;
    let smallest = smallest_compressible()?;
    let sample = vec![b'a'; smallest];
    let sample_frame = FrameWriter::new()?
        .compress(&sample)
        .ok_or(Error::Aborted)?;
    push(
        "smallest compressible sample",
        "success",
        "open",
        &sample,
        &sample_frame,
    )?;
    let largest = text(16 * MIB, 6);
    let largest_frame = encoder_output(&largest, false)?;
    push("a 16 MiB unit", "success", "open", &largest, &largest_frame)?;
    push(
        "window of exactly 16 MiB",
        "success",
        "open",
        &largest,
        &reheader(&largest_frame, 2, Some(0x70), 16 * MIB as u64)?,
    )?;
    if include_boundaries {
        for (name, length, layer) in [
            ("one byte shorter than the unit", 985, "open"),
            ("one byte longer than the unit", 987, "header"),
        ] {
            let (plain, frame) = raw_and_run(&noise(9, length), b'x', 1000 - length);
            assert_eq!(frame.len(), length + 14);
            assert_eq!(
                zstd::bulk::decompress(&frame, 1000).ok(),
                Some(plain.clone())
            );
            push(
                name,
                if length == 985 {
                    "success"
                } else {
                    "frame-body"
                },
                layer,
                &plain,
                &frame,
            )?;
        }
        let below = &largest[..largest.len() - 1];
        let encoded = encoder_output(below, false)?;
        push(
            "one byte below 16 MiB with the preceding window code",
            "success",
            "open",
            below,
            &reheader(&encoded, 2, Some(0x6f), below.len() as u64)?,
        )?;
    }
    let (between, between_frame) = tuned(1000, |frame| frame > 900 && frame < 1000)?;
    push(
        "frame between 90% and 100% of the unit",
        "success",
        "open",
        &between,
        &between_frame,
    )?;

    // Header failures.
    let mut changed = frame.clone();
    changed[0] ^= 1;
    push(
        "wrong magic number",
        "frame-header",
        "header",
        &unit,
        &changed,
    )?;
    let mut changed = frame[..5].to_vec();
    changed[4] |= 0x01;
    changed.push(7);
    changed.extend_from_slice(&frame[5..]);
    push(
        "dictionary identifier",
        "frame-header",
        "header",
        &unit,
        &changed,
    )?;
    let checked = encoder_output(&unit, true)?;
    assert_ne!(checked[4] & 0x04, 0);
    push("checksum flag", "frame-header", "header", &unit, &checked)?;
    for (name, bit) in [("reserved bit", 0x08), ("unused bit", 0x10)] {
        let mut changed = frame.clone();
        changed[4] |= bit;
        push(name, "frame-header", "header", &unit, &changed)?;
    }
    let mut changed = frame[..4].to_vec();
    changed.extend_from_slice(&[0x00, 0x50]);
    changed.extend_from_slice(&frame[content_frame::parse_header(&frame)?.header_len..]);
    push("no content size", "frame-header", "header", &unit, &changed)?;
    push(
        "content size of zero",
        "frame-header",
        "header",
        &unit,
        &reheader(&frame, 0, None, 0)?,
    )?;
    push(
        "content size of 16 MiB + 1",
        "frame-header",
        "header",
        &unit,
        &reheader(&frame, 2, Some(0x70), 16 * MIB as u64 + 1)?,
    )?;
    push(
        "eight-byte content size of 2^64 - 1",
        "frame-header",
        "header",
        &unit,
        &reheader(&frame, 3, Some(0x50), u64::MAX)?,
    )?;
    let longer = [unit.as_slice(), b"x"].concat();
    push(
        "content size differs from the reference",
        "frame-header",
        "header",
        &unit,
        &encoder_output(&longer, false)?,
    )?;
    push(
        "window over 16 MiB",
        "frame-header",
        "header",
        &unit,
        &reheader(&frame, 1, Some(0x71), 1000)?,
    )?;

    // Frame body failures. A level-3 encoder never writes a frame as long
    // as its unit (it falls back to a raw block, 9 B or more longer), so
    // this one is built from a raw block and a run-length block.
    let (equal, equal_frame) = raw_and_run(&noise(9, 986), b'x', 14);
    assert_eq!((equal.len(), equal_frame.len()), (1000, 1000));
    assert_eq!(
        zstd::bulk::decompress(&equal_frame, 1000).ok(),
        Some(equal.clone())
    );
    push(
        "frame as long as the unit",
        "frame-body",
        "header",
        &equal,
        &equal_frame,
    )?;
    let random = noise(4, 1000);
    let random_frame = encoder_output(&random, false)?;
    assert!(random_frame.len() > 1000);
    push(
        "frame longer than the unit",
        "frame-body",
        "header",
        &random,
        &random_frame,
    )?;
    push(
        "truncated frame",
        "frame-body",
        "frame",
        &unit,
        &frame[..frame.len() - 1],
    )?;
    push(
        "frame declares more than it decodes to",
        "frame-body",
        "frame",
        &longer,
        &reheader(&frame, 1, None, 1001)?,
    )?;
    push(
        "frame declares less than it decodes to",
        "frame-body",
        "frame",
        &unit[..999],
        &reheader(&frame, 1, None, 999)?,
    )?;
    push(
        "two frames",
        "frame-body",
        "frame",
        &unit,
        &[frame.as_slice(), &frame].concat(),
    )?;
    push(
        "trailing byte",
        "frame-body",
        "frame",
        &unit,
        &[frame.as_slice(), &[0]].concat(),
    )?;
    push(
        "skippable frame before",
        "frame-body",
        "header",
        &unit,
        &[skippable(), frame.clone()].concat(),
    )?;
    push(
        "skippable frame after",
        "frame-body",
        "frame",
        &unit,
        &[frame.clone(), skippable()].concat(),
    )?;
    let other = text(1000, 8);
    assert_ne!(other, unit);
    push(
        "decodes to another unit of the same length",
        "frame-body",
        "identity",
        &unit,
        &encoder_output(&other, false)?,
    )?;

    // Combination: scheme 1 beside scheme 2, other epochs, subtrees and
    // identities, and stated encryptions the copy was not sealed under.
    let v1 = exact(ContentScheme::V1);
    let other_epoch = UnitEncryption {
        epoch: KeyEpoch::for_key(&OTHER_EPOCH_KEY),
        ..v2
    };
    let other_subtree = UnitEncryption {
        subtree: OTHER_SUBTREE,
        ..v2
    };
    let combination = [
        (
            "scheme 1 copy of the same unit",
            "open",
            v1,
            Some(v1),
            false,
        ),
        (
            "probed without a stated encryption",
            "open",
            v2,
            None,
            false,
        ),
        ("device-local identity", "open", v2, Some(v2), true),
        (
            "another held epoch",
            "open",
            other_epoch,
            Some(other_epoch),
            false,
        ),
        (
            "another subtree",
            "open",
            other_subtree,
            Some(other_subtree),
            false,
        ),
        ("stated as scheme 1", "stated", v2, Some(v1), false),
        (
            "scheme 1 copy stated as scheme 2",
            "stated",
            v1,
            Some(v2),
            false,
        ),
        (
            "stated under another epoch",
            "stated",
            v2,
            Some(other_epoch),
            false,
        ),
        (
            "stated under another subtree",
            "stated",
            v2,
            Some(other_subtree),
            false,
        ),
    ];
    for (name, layer, sealed, stated, local) in combination {
        let encoded = if sealed.scheme == ContentScheme::V1 {
            unit.clone()
        } else {
            frame.clone()
        };
        cases.push(Case {
            name,
            group: "combination",
            layer,
            plaintext: &unit,
            encoded: &encoded,
            sealed,
            stated,
            local,
        })?;
    }
    Ok(json!({
        "name": "content scheme 2 frames", "kind": "content-frames", "step": "6.8",
        "master_key": hex(&MASTER_KEY), "local_key": hex(&LOCAL_KEY),
        "epoch_keys": [hex(&EPOCH_KEY), hex(&OTHER_EPOCH_KEY)],
        "vault_id": hex(&VAULT),
        "smallest_compressible_bytes": smallest,
        "cases": cases.cases,
    }))
}

/// The units of the mixed-pack version and its record.
fn mixed_version() -> Result<(Vec<Vec<u8>>, crate::core::index::VersionRecord)> {
    let plaintexts = vec![text(3000, 11), noise(12, 2000), text(5000, 13)];
    let body = crate::core::index::ContentBody {
        size: plaintexts.iter().map(|plain| plain.len() as u64).sum(),
        mtime_ns: 1_700_000_000_000_000_000,
        executable: false,
        is_symlink: false,
        subtree: SubtreeId::ROOT,
        units: plaintexts
            .iter()
            .map(|plain| {
                Ok(UnitRef {
                    id: unit_id(plain, SubtreeId::ROOT, false)?,
                    plain_len: plain.len() as u32,
                })
            })
            .collect::<Result<_>>()?,
        content_type: "application/octet-stream".into(),
        attributes: Vec::new(),
    };
    let record = crate::core::index::VersionRecord::new(
        crate::core::index::FileId([0x12; 16]),
        Vec::new(),
        "fixtures/mixed".into(),
        crate::core::index::VersionBody::Content(body),
    )?;
    Ok((plaintexts, record))
}

/// The mixed packs of the combination group: the same three units sealed
/// with schemes 2, 1, 1 in one pack and 1, 1, 2 in another (the middle unit
/// does not compress). The version names only the units, so both packs
/// serve the one version.
pub(in crate::core) fn mixed_pack_check() -> Result<Value> {
    let (plaintexts, record) = mixed_version()?;
    let units = record.content().ok_or(Error::Aborted)?.units.clone();
    let mut writer = FrameWriter::new()?;
    let mut packs = Vec::new();
    let v1 = ContentScheme::V1;
    let v2 = ContentScheme::V2;
    for (pack, wanted) in [(0u8, [v2, v1, v1]), (1, [v1, v2, v2])] {
        let mut bytes = Vec::new();
        let mut entries = Vec::new();
        for (index, (plain, unit)) in plaintexts.iter().zip(&units).enumerate() {
            let (scheme, encoded) = match writer.compress(plain) {
                Some(frame) if wanted[index] == v2 => (v2, frame.to_vec()),
                _ => (v1, plain.clone()),
            };
            let nonce = 0x80 + pack * 8 + index as u8;
            let ciphertext = seal(exact(scheme), &unit.id, &encoded, nonce)?;
            entries.push(
                json!({"unit_id": hex(&unit.id), "plain_length": unit.plain_len,
                                "offset": bytes.len(), "length": ciphertext.len(),
                                "scheme": scheme.code()}),
            );
            bytes.extend_from_slice(&ciphertext);
        }
        packs.push(json!({"units": entries, "bytes": hex(&bytes)}));
    }
    Ok(json!({
        "name": "one version read from packs that mix schemes 1 and 2",
        "kind": "content-mixed-packs", "step": "6.8",
        "master_key": hex(&MASTER_KEY), "epoch_key": hex(&EPOCH_KEY), "vault_id": hex(&VAULT),
        "version_id": hex(&record.id.0),
        "packs": packs,
        "plaintext_blake3": hex(blake3::hash(&plaintexts.concat()).as_bytes()),
    }))
}

fn stated_of(value: &Value) -> Result<Option<UnitEncryption>> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(UnitEncryption {
        scheme: ContentScheme::from_code(value["scheme"].as_u64().unwrap_or(0) as u32)?,
        epoch: KeyEpoch(crate::core::helpers::try_bytes_into(&unhex(
            value["epoch"].as_str().unwrap_or(""),
        )?)?),
        subtree: SubtreeId(crate::core::helpers::try_bytes_into(&unhex(
            value["subtree"].as_str().unwrap_or(""),
        )?)?),
    }))
}

/// Run every case through the native reader: each opens, or is refused
/// after the AEAD passes and fails at its layer, and a good copy of the same
/// unit then opens. Returns what the reader did with each case.
fn run_native(check: &Value) -> Result<serde_json::Map<String, Value>> {
    let mut results = serde_json::Map::new();
    let epochs = [EPOCH_KEY, OTHER_EPOCH_KEY];
    let mut groups = std::collections::BTreeSet::new();
    let cases = check["cases"].as_array().ok_or(Error::Aborted)?;
    for case in cases {
        let name = case["name"].as_str().unwrap_or("");
        groups.insert(case["group"].as_str().unwrap_or("").to_owned());
        let sealed = stated_of(&case["sealed"])?.ok_or(Error::Aborted)?;
        let stated = stated_of(&case["stated"])?;
        let id: [u8; 32] =
            crate::core::helpers::try_bytes_into(&unhex(case["unit_id"].as_str().unwrap_or(""))?)?;
        let unit = UnitRef {
            id,
            plain_len: case["plain_length"].as_u64().unwrap_or(0) as u32,
        };
        let keys = crate::core::vault::UnitKeys::for_test(
            VaultId(VAULT),
            &MASTER_KEY,
            &LOCAL_KEY,
            &epochs,
            sealed.subtree,
        )?;
        let ciphertext = unhex(case["ciphertext"].as_str().unwrap_or(""))?;
        let expected = case["plaintext_blake3"].as_str().unwrap_or("");
        let layer = case["layer"].as_str().unwrap_or("");
        let opened = keys.open_candidate(&unit, stated, &ciphertext);
        if layer == "open" {
            let (encryption, plaintext) = opened?;
            assert_eq!(encryption, sealed, "{name}");
            assert_eq!(hex(blake3::hash(&plaintext).as_bytes()), expected, "{name}");
            results.insert(name.to_owned(), json!("open"));
            continue;
        }
        assert!(opened.is_err(), "{name} opened");
        // Without the stated encryption the probe refuses it as well, unless
        // the case is only a wrong statement.
        if layer != "stated" {
            assert!(
                keys.open_candidate(&unit, None, &ciphertext).is_err(),
                "{name}"
            );
        }
        // The failure is the targeted one: the AEAD passes first.
        let encoded = unseal(sealed, &id, &ciphertext)?;
        let header = content_frame::check_header(&encoded, Some(unit.plain_len));
        match layer {
            "header" => assert!(header.is_err(), "{name}"),
            "frame" => {
                assert!(header.is_ok(), "{name}");
                assert!(
                    content_frame::decode(&encoded, Some(unit.plain_len)).is_err(),
                    "{name}"
                );
            }
            "identity" => {
                let plaintext = content_frame::decode(&encoded, Some(unit.plain_len))?;
                assert_ne!(hex(blake3::hash(&plaintext).as_bytes()), expected, "{name}");
            }
            "stated" => assert_eq!(
                keys.open_candidate(&unit, Some(sealed), &ciphertext)?.0,
                sealed
            ),
            _ => return Err(Error::Corrupted(format!("Unknown layer {layer}"))),
        }
        // Another good copy of the same unit still reads.
        let good = unhex(case["good_ciphertext"].as_str().unwrap_or(""))?;
        let (_, plaintext) = keys.open_candidate(&unit, None, &good)?;
        assert_eq!(hex(blake3::hash(&plaintext).as_bytes()), expected, "{name}");
        results.insert(name.to_owned(), json!("refuse"));
    }
    assert_eq!(
        groups.into_iter().collect::<Vec<_>>(),
        ["combination", "frame-body", "frame-header", "success"]
    );
    assert!(
        check["smallest_compressible_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 1)
    );
    Ok(results)
}

#[test]
fn every_content_frame_vector_opens_or_fails_at_its_layer_in_the_native_reader() -> Result<()> {
    let results = run_native(&content_frame_check()?)?;
    assert!(results.values().any(|result| result == "open"));
    assert!(results.values().any(|result| result == "refuse"));
    Ok(())
}

/// Read the mixed-pack version from each pack with the native reader.
/// Returns the schemes read, pack by pack.
fn run_mixed(check: &Value) -> Result<Vec<u32>> {
    let (_, record) = mixed_version()?;
    let body = record.content().ok_or(Error::Aborted)?;
    let keys = crate::core::vault::UnitKeys::for_test(
        VaultId(VAULT),
        &MASTER_KEY,
        &LOCAL_KEY,
        &[EPOCH_KEY],
        SubtreeId::ROOT,
    )?;
    let mut schemes = Vec::new();
    for pack in check["packs"].as_array().ok_or(Error::Aborted)? {
        let bytes = unhex(pack["bytes"].as_str().unwrap_or(""))?;
        let mut plaintext = Vec::new();
        for (unit, entry) in body
            .units
            .iter()
            .zip(pack["units"].as_array().ok_or(Error::Aborted)?)
        {
            assert_eq!(entry["unit_id"].as_str(), Some(hex(&unit.id).as_str()));
            let offset = entry["offset"].as_u64().unwrap_or(0) as usize;
            let length = entry["length"].as_u64().unwrap_or(0) as usize;
            let scheme = ContentScheme::from_code(entry["scheme"].as_u64().unwrap_or(0) as u32)?;
            schemes.push(scheme.code());
            let (_, opened) =
                keys.open_candidate(unit, Some(exact(scheme)), &bytes[offset..offset + length])?;
            plaintext.extend_from_slice(&opened);
        }
        assert_eq!(
            hex(blake3::hash(&plaintext).as_bytes()),
            check["plaintext_blake3"].as_str().unwrap_or("")
        );
    }
    // One pack mixes the schemes, and the first and last units each have a
    // copy under both.
    assert_eq!(
        check["version_id"].as_str(),
        Some(hex(&record.id.0).as_str())
    );
    Ok(schemes)
}

#[test]
fn a_version_reads_the_same_from_packs_that_mix_schemes() -> Result<()> {
    assert_eq!(run_mixed(&mixed_pack_check()?)?, [2, 1, 1, 1, 1, 2]);
    Ok(())
}

/// The same cases with the native results, where the reader parity test
/// reads them (`CIPHERFS_CONTENT_FRAME_FIXTURE_PATH`).
#[test]
fn content_frame_reader_parity_fixture() -> Result<()> {
    let frames = content_frame_cases(true)?;
    let mixed = mixed_pack_check()?;
    let fixture = json!({
        "native": run_native(&frames)?, "mixed_schemes": run_mixed(&mixed)?,
        "frames": frames, "mixed": mixed,
    });
    if let Some(path) = std::env::var_os("CIPHERFS_CONTENT_FRAME_FIXTURE_PATH") {
        let text =
            serde_json::to_string(&fixture).map_err(|error| Error::Other(error.to_string()))?;
        std::fs::write(path, text)?;
    }
    Ok(())
}
