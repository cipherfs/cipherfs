//! Byte sizes behind the format 1 limit table, measured with the real encoders.
#![allow(clippy::unwrap_used)]

use super::manifest::{MANIFEST_LEAF_MAX_UNITS, MANIFEST_ROOT_MAX_LEAVES, ManifestPage};
use super::records::MAX_PACK_UNITS;
use super::*;
use crate::core::attributes::Attribute;
use crate::core::wire::{generated as pb, index as values};
use prost::Message;
use std::fmt::Write;

fn pack_name(slot: u64, len: u64) -> ObjectName {
    ObjectName::Pack {
        owner: DeviceId([7; 32]),
        slot,
        hash: [4; 32],
        len,
    }
}

fn unit_hash(index: u64) -> [u8; 32] {
    let mut hash = [0xa5; 32];
    hash[..8].copy_from_slice(&index.to_be_bytes());
    hash
}

/// A pack of `count` units of `unit_bytes` ciphertext each, in `groups` groups.
fn locator(count: u64, unit_bytes: u64, groups: u64, subtrees: bool, slot: u64) -> PackLocator {
    let units = (0..count).map(|index| {
        let group = index % groups;
        let mut epoch = [0x3c; 32];
        epoch[..8].copy_from_slice(&group.to_be_bytes());
        let mut subtree = [0x5a; 16];
        subtree[..8].copy_from_slice(&group.to_be_bytes());
        (
            unit_hash(index),
            index * unit_bytes,
            unit_bytes,
            UnitEncryption {
                scheme: ContentScheme::V1,
                epoch: KeyEpoch(epoch),
                subtree: if subtrees {
                    SubtreeId(subtree)
                } else {
                    SubtreeId::ROOT
                },
            },
        )
    });
    PackLocator::from_units(pack_name(slot, count * unit_bytes), units)
}

fn locator_bytes(locator: &PackLocator) -> (usize, usize) {
    let message = crate::core::wire::index::locator_to_proto(locator)
        .unwrap()
        .encoded_len();
    let record = 1 + prost::length_delimiter_len(message) + message;
    (message, record)
}

fn record_bytes(record: &IndexRecord) -> usize {
    encode_record_body(record, DeviceId([1; 32]))
        .unwrap()
        .body()
        .len()
}

fn version(parents: usize, path: &str, body: VersionBody) -> VersionRecord {
    VersionRecord::new(
        FileId([9; 16]),
        (0..parents)
            .map(|index| VersionId(unit_hash(index as u64)))
            .collect(),
        path.into(),
        body,
    )
    .unwrap()
}

fn content(units: Vec<UnitRef>, content_type: &str, attributes: Vec<Attribute>) -> VersionBody {
    VersionBody::Content(ContentBody {
        size: units.iter().map(|unit| u64::from(unit.plain_len)).sum(),
        mtime_ns: 1_764_000_000_000_000_000,
        executable: false,
        is_symlink: false,
        subtree: SubtreeId::ROOT,
        units,
        content_type: content_type.into(),
        attributes,
    })
}

fn longest_path() -> String {
    let mut parts = vec!["漢".repeat(255); 16];
    parts.push("a".repeat(32));
    let path = parts.join("/");
    assert_eq!(path.len(), records::MAX_PATH_BYTES);
    path
}

/// Attributes that spend the 4,096-byte budget on the most entries: the
/// shortest distinct keys that contain a dot, each with an empty value.
fn most_attributes() -> Vec<Attribute> {
    let symbols: Vec<char> = (0x21u8..0x7f)
        .filter(|byte| *byte != b'.')
        .map(char::from)
        .collect();
    let mut keys: Vec<String> = Vec::new();
    for symbol in &symbols {
        keys.push(format!("{symbol}."));
        keys.push(format!(".{symbol}"));
    }
    for first in &symbols {
        for second in &symbols {
            keys.push(format!("{first}.{second}"));
        }
    }
    keys.sort_by_key(|key| key.len());
    let mut total = 0;
    let mut chosen = Vec::new();
    for key in keys {
        if total + key.len() > crate::core::attributes::MAX_ATTRIBUTES_BYTES {
            break;
        }
        total += key.len();
        chosen.push(key);
    }
    chosen.sort();
    chosen
        .into_iter()
        .map(|key| Attribute::new(key, Vec::new()))
        .collect()
}

fn longest_content_type() -> String {
    let content_type = format!("a/{}", "b".repeat(253));
    assert_eq!(
        content_type.len(),
        crate::core::attributes::MAX_CONTENT_TYPE_BYTES
    );
    content_type
}

#[test]
fn format_version_record_canonical_upper_bound() {
    let mut attributes = vec![Attribute::new(".", vec![0])];
    for ascii in (0u8..=127).map(char::from) {
        attributes.push(Attribute::new(format!(".{ascii}"), vec![0]));
        if ascii != '.' {
            attributes.push(Attribute::new(format!("{ascii}."), vec![0]));
        }
    }
    assert_eq!(attributes.len(), 256);
    for index in 0..832 {
        let (left, right) = (
            char::from((index / 128) as u8),
            char::from((index % 128) as u8),
        );
        let value = vec![0; if index == 831 { 2 } else { 1 }];
        attributes.push(Attribute::new(format!("{left}.{right}"), value));
    }
    attributes.sort_by(|left, right| left.key.cmp(&right.key));
    assert_eq!(
        attributes
            .iter()
            .map(|attr| attr.key.len() + attr.value.len())
            .sum::<usize>(),
        crate::core::attributes::MAX_ATTRIBUTES_BYTES,
    );
    let unit = UnitRef {
        id: [8; 32],
        plain_len: 16 * 1024 * 1024,
    };
    let record = version(
        MAX_VERSION_PARENTS,
        &longest_path(),
        VersionBody::Content(ContentBody {
            size: u64::from(unit.plain_len),
            mtime_ns: i64::MAX,
            executable: true,
            is_symlink: false,
            subtree: SubtreeId([1; 16]),
            units: vec![unit],
            content_type: longest_content_type(),
            attributes,
        }),
    );
    assert_eq!(record_bytes(&IndexRecord::Version(record)), 645_870);
}

// The bounds the table derives from the measured sizes: a pack of root-subtree
// groups fits the locator record, one of subtree groups does not, a candidate
// lists 16,384 authors, and a full root page fits a checkpoint shard.
const _: () = assert!(2_883_227 <= records::MAX_PACK_LOCATOR_RECORD_BYTES);
const _: () = assert!(3_473_051 > records::MAX_PACK_LOCATOR_RECORD_BYTES);
// Worst candidate, estimated: 10,000 bytes fixed (including 64 compacted-version
// generations + 64 compacted-pack generations + 3 bitmap PageLists) plus 181 per
// author (85 B frontier entry + 96 B authority tip at u64::MAX) for 16,384 authors
// and 76 per verdict for 512 verdicts — well within the 3 MiB reserve.
const WORST_CANDIDATE_BYTES: usize = 10_000 + 16_384 * 181 + finality::CANDIDATE_MAX_PLANS * 76;
const _: () = assert!(WORST_CANDIDATE_BYTES == 3_014_416);
const _: () = assert!(WORST_CANDIDATE_BYTES + 2 + 4 <= finality::CANDIDATE_MAX_BYTES);
const _: () = assert!(2_490_413 < checkpoint::SHARD_MAX_BYTES);

/// Measured sizes; the format 1 limit table quotes them.
const MEASURED: &str = r#"locator 1 group, 41 B units, slot 1: message 1507010 record 1507014
locator 1 group, 600 B units, slot 2^40: message 1569431 record 1569435
locator 1 group, 1024 B units, slot 2^40: message 1570891 record 1570895
locator 32768 groups (epochs), root subtree, 41 B: message 2883222 record 2883227
locator 32768 groups (epoch+subtree), 41 B: message 3473046 record 3473051
locator 32768 groups (epoch+subtree), 600 B, slot 2^40: message 3535467 record 3535472
locator 1 units in 1 subtree groups: 144
locator 1 units in 1 root groups: 126
locator 2 units in 2 subtree groups: 248
locator 2 units in 2 root groups: 212
locator 3 units in 3 subtree groups: 352
locator 3 units in 3 root groups: 298
version small 1 unit, new file: preimage 104 record 106
version small 1 unit, 1 parent: preimage 142 record 145
version content root, 1 parent: preimage 137 record 140
version rename content root, 1 parent: preimage 140 record 143
version largest (path 12288, type 255, most attributes), 0 parents: preimage 22425 record 22429
version largest, 1 parent: preimage 22463 record 22467
version largest, 16384 parents: preimage 645017 record 645021
version path 12288, one 4096 B attribute, 0 parents: preimage 16726 record 16730
attributes in the largest: 1427
version parents: 0 -> 104, 1 -> 142, 100 -> 3904
anchor per author at seq 1048576: frontier entry 78 authority tip 82
anchor per author at seq 4294967296: frontier entry 80 authority tip 86
anchor per author at seq 18446744073709551615: frontier entry 85 authority tip 96
anchor candidate with 1 authors (seq 2^32): 362
anchor candidate with 1000 authors (seq 2^32): 166196
anchor candidate with 16384 authors (seq 2^32): 2719940
anchor candidate with 16384 authors (seq 2^64-1) and 512 verdicts: canonical 3013238 record 3013244
anchor plan decision: 76
vote: format-1 AnchorVote 148 archived proof 106 (field 108)
plan page child name: 68 (small page 68)
manifest leaf: canonical 184320 record 184324 contribution 184359 shard element 184363
manifest root: canonical 2490368 record 2490373 contribution 2490408 shard element 2490413
checkpoint attestation: message 38 record 41
author commitment max: 2216
"#;

fn full_candidate(author: impl Fn(usize) -> DeviceId) -> finality::SignedCandidate {
    finality::SignedCandidate {
        vault_id: VaultId([1; 16]),
        previous_anchor: [2; 32],
        height: u64::MAX,
        checkpoint: ObjectName::Checkpoint {
            publisher: DeviceId([3; 32]),
            publication_seq: u64::MAX,
            hash: [4; 32],
            len: checkpoint_manifest::MANIFEST_MAX_BYTES as u64,
        },
        frontier: (0..MAX_LISTED_AUTHORS)
            .map(|index| SegmentRef {
                device: author(index),
                seq: u64::MAX,
                hash: [5; 32],
            })
            .collect(),
        authority_tips: (0..MAX_LISTED_AUTHORS)
            .map(|index| AuthorityRef {
                device: author(index),
                authority_seq: u64::MAX,
                segment_seq: u64::MAX,
                hash: [6; 32],
            })
            .collect(),
        configuration_digest: [7; 32],
        finalized_epoch_ms: u64::MAX,
        compacted_versions: (0..64)
            .map(|bit| finality::retained_state::CompactedGeneration {
                end_height: u64::MAX << (63 - bit),
                pages: finality::retained_state::PageList {
                    count: 8_192u64.pow(3),
                    depth: 3,
                    top: Some(ObjectName::CheckpointData {
                        hash: [8; 32],
                        len: 1_048_576,
                    }),
                },
            })
            .collect(),
        head_bitmap_pages: finality::retained_state::PageList {
            count: 8_192u64.pow(3),
            depth: 3,
            top: Some(ObjectName::CheckpointData {
                hash: [9; 32],
                len: 1_048_576,
            }),
        },
        retired_bitmap_pages: finality::retained_state::PageList {
            count: 8_192u64.pow(3),
            depth: 3,
            top: Some(ObjectName::CheckpointData {
                hash: [10; 32],
                len: 1_048_576,
            }),
        },
        released_bitmap_pages: finality::retained_state::PageList {
            count: 8_192u64.pow(3),
            depth: 3,
            top: Some(ObjectName::CheckpointData {
                hash: [11; 32],
                len: 1_048_576,
            }),
        },
        compacted_packs: (0..64)
            .map(|bit| finality::retained_state::CompactedGeneration {
                end_height: u64::MAX << (63 - bit),
                pages: finality::retained_state::PageList {
                    count: 8_192u64.pow(3),
                    depth: 3,
                    top: Some(ObjectName::CheckpointData {
                        hash: [12; 32],
                        len: 1_048_576,
                    }),
                },
            })
            .collect(),
        plans: (0..finality::CANDIDATE_MAX_PLANS)
            .map(|index| finality::PlanDecision {
                plan: unit_hash(index as u64),
                accepted: true,
                author: author(index),
            })
            .collect(),
        upgrade_to_format: u32::MAX,
    }
}

#[test]
#[allow(clippy::print_stderr)]
fn full_candidate_reader_parity_fixture() {
    let mut authors: Vec<_> = (0..MAX_LISTED_AUTHORS)
        .map(|index| {
            let seed = unit_hash(index as u64);
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            DeviceId(key.verifying_key().to_bytes())
        })
        .collect();
    authors.sort_unstable();
    let mut largest = full_candidate(|index| authors[index]);
    if let ObjectName::Checkpoint { publisher, .. } = &mut largest.checkpoint {
        *publisher = authors[0];
    }
    let bytes = largest.canonical_bytes().unwrap();
    let decoded = finality::SignedCandidate::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(decoded, largest);
    assert_eq!(decoded.frontier.len(), 16_384);
    assert_eq!(decoded.authority_tips.len(), 16_384);
    assert_eq!(decoded.plans.len(), 512);
    let record = record_bytes(&IndexRecord::AnchorCandidate(largest));
    assert!(bytes.len() <= WORST_CANDIDATE_BYTES);
    assert_eq!(record, bytes.len() + 6);
    assert!(record <= finality::CANDIDATE_MAX_BYTES);
    eprintln!(
        "full candidate {} bytes, original {record} bytes",
        bytes.len()
    );
    if let Some(path) = std::env::var_os("CIPHERFS_BOUNDARY_FIXTURE_PATH") {
        std::fs::write(
            std::path::PathBuf::from(path).with_extension("candidate"),
            bytes,
        )
        .unwrap();
    }
}

/// Every size behind the limit table, so a change to an encoder that moves
/// one shows here first.
#[test]
fn format_limit_measurements_hold() {
    let mut report = String::new();

    // Pack locators.
    let full = MAX_PACK_UNITS as u64;
    for (label, unit_bytes, groups, subtrees, slot) in [
        ("1 group, 41 B units, slot 1", 41, 1, false, 1),
        ("1 group, 600 B units, slot 2^40", 600, 1, false, 1 << 40),
        (
            "1 group, 1024 B units, slot 2^40",
            MAX_PACK_OBJECT_BYTES / full,
            1,
            false,
            1 << 40,
        ),
        (
            "32768 groups (epochs), root subtree, 41 B",
            41,
            full,
            false,
            1,
        ),
        ("32768 groups (epoch+subtree), 41 B", 41, full, true, 1),
        (
            "32768 groups (epoch+subtree), 600 B, slot 2^40",
            600,
            full,
            true,
            1 << 40,
        ),
    ] {
        let (message, record) = locator_bytes(&locator(full, unit_bytes, groups, subtrees, slot));
        writeln!(report, "locator {label}: message {message} record {record}").unwrap();
    }
    for groups in [1u64, 2, 3] {
        let (message, _) = locator_bytes(&locator(groups, 41, groups, true, 1));
        writeln!(
            report,
            "locator {groups} units in {groups} subtree groups: {message}"
        )
        .unwrap();
        let (message, _) = locator_bytes(&locator(groups, 41, groups, false, 1));
        writeln!(
            report,
            "locator {groups} units in {groups} root groups: {message}"
        )
        .unwrap();
    }

    // Version records.
    let small_unit = UnitRef {
        id: [3; 32],
        plain_len: 1_000,
    };
    let two_units = vec![
        small_unit,
        UnitRef {
            id: [4; 32],
            ..small_unit
        },
    ];
    let small = version(
        0,
        "docs/note.txt",
        content(vec![small_unit], "text/plain", vec![]),
    );
    let small_parent = version(
        1,
        "docs/note.txt",
        content(vec![small_unit], "text/plain", vec![]),
    );
    let rooted = version(
        1,
        "docs/note.txt",
        content(two_units.clone(), "text/plain", vec![]),
    );
    let renamed = version(
        1,
        "docs/renamed.txt",
        content(two_units.clone(), "text/plain", vec![]),
    );
    let attributes = most_attributes();
    let largest = version(
        0,
        &longest_path(),
        content(
            two_units.clone(),
            &longest_content_type(),
            attributes.clone(),
        ),
    );
    let largest_one_parent = version(
        1,
        &longest_path(),
        content(
            two_units.clone(),
            &longest_content_type(),
            attributes.clone(),
        ),
    );
    let largest_with_all_parents = version(
        MAX_VERSION_PARENTS,
        &longest_path(),
        content(
            two_units.clone(),
            &longest_content_type(),
            attributes.clone(),
        ),
    );
    let one_attribute = version(
        0,
        &longest_path(),
        content(
            two_units,
            &longest_content_type(),
            vec![Attribute::new("a.b", vec![0; 4093])],
        ),
    );
    for (label, record) in [
        ("small 1 unit, new file", &small),
        ("small 1 unit, 1 parent", &small_parent),
        ("content root, 1 parent", &rooted),
        ("rename content root, 1 parent", &renamed),
        (
            "largest (path 12288, type 255, most attributes), 0 parents",
            &largest,
        ),
        ("largest, 1 parent", &largest_one_parent),
        ("largest, 16384 parents", &largest_with_all_parents),
        (
            "path 12288, one 4096 B attribute, 0 parents",
            &one_attribute,
        ),
    ] {
        writeln!(
            report,
            "version {label}: preimage {} record {}",
            record.original_body().body().len(),
            record_bytes(&IndexRecord::Version(record.clone()))
        )
        .unwrap();
    }
    writeln!(report, "attributes in the largest: {}", attributes.len()).unwrap();
    let parents = |count: usize| {
        version(
            count,
            "docs/note.txt",
            content(vec![small_unit], "text/plain", vec![]),
        )
        .original_body()
        .body()
        .len()
    };
    writeln!(
        report,
        "version parents: 0 -> {}, 1 -> {}, 100 -> {}",
        parents(0),
        parents(1),
        parents(100)
    )
    .unwrap();

    // Anchors.
    let segment_ref = |seq: u64| {
        values::segment_ref_to_proto(&SegmentRef {
            device: DeviceId([2; 32]),
            seq,
            hash: [5; 32],
        })
    };
    let authority_ref = |seq: u64| pb::AuthorityRef {
        device_id: values::device_to_bytes(DeviceId([2; 32])),
        authority_sequence: seq,
        segment_sequence: seq,
        hash: Some(values::digest_to_proto(&[6; 32])),
    };
    for seq in [1u64 << 20, 1 << 32, u64::MAX] {
        let frontier = segment_ref(seq).encoded_len();
        let tip = authority_ref(seq).encoded_len();
        writeln!(
            report,
            "anchor per author at seq {seq}: frontier entry {} authority tip {}",
            1 + prost::length_delimiter_len(frontier) + frontier,
            1 + prost::length_delimiter_len(tip) + tip
        )
        .unwrap();
    }
    let candidate = |authors: usize, seq: u64| pb::AnchorCandidate {
        format: 1,
        vault_id: vec![1; 16],
        previous_anchor: Some(values::digest_to_proto(&[2; 32])),
        height: u64::MAX,
        checkpoint: Some(pb::CheckpointManifestObject {
            publisher_device_id: values::device_to_bytes(DeviceId([3; 32])),
            publication_sequence: 1,
            hash: Some(values::digest_to_proto(&[4; 32])),
            length_bytes: 1,
        }),
        author_list: (0..authors).map(|_| segment_ref(seq)).collect(),
        authority_tips: (0..authors).map(|_| authority_ref(seq)).collect(),
        configuration_digest: Some(values::digest_to_proto(&[3; 32])),
        finalized_epoch_ms: u64::MAX,
        compacted_versions: Vec::new(),
        head_bitmap_pages: None,
        retired_bitmap_pages: None,
        released_bitmap_pages: None,
        compacted_packs: Vec::new(),
        plans: Vec::new(),
        upgrade_to_format: 0,
    };
    for authors in [1usize, 1_000, 16_384] {
        writeln!(
            report,
            "anchor candidate with {authors} authors (seq 2^32): {}",
            candidate(authors, 1 << 32).encoded_len()
        )
        .unwrap();
    }
    // The largest candidate a writer can build, wrapped as its original record.
    let author = |index: usize| {
        let mut device = [0xff; 32];
        device[..2].copy_from_slice(&(index as u16).to_be_bytes());
        DeviceId(device)
    };
    let largest = full_candidate(author);
    let canonical = largest.canonical_bytes().unwrap().len();
    let record = record_bytes(&IndexRecord::AnchorCandidate(largest));
    assert!(record <= WORST_CANDIDATE_BYTES + 2 + 4);
    assert!(record <= finality::CANDIDATE_MAX_BYTES);
    writeln!(
        report,
        "anchor candidate with 16384 authors (seq 2^64-1) and 512 verdicts: canonical {canonical} record {record}"
    )
    .unwrap();
    let plan = pb::AnchorPlanDecision {
        plan: Some(values::digest_to_proto(&[8; 32])),
        verdict: pb::AnchorPlanVerdict::Accepted as i32,
        author_device_id: values::device_to_bytes(DeviceId([2; 32])),
    }
    .encoded_len();
    writeln!(
        report,
        "anchor plan decision: {}",
        1 + prost::length_delimiter_len(plan) + plan
    )
    .unwrap();
    let vote = pb::AnchorVote {
        candidate: Some(values::digest_to_proto(&[1; 32])),
        previous_anchor: Some(values::digest_to_proto(&[2; 32])),
        signature: Some(pb::Signature {
            algorithm: 1,
            value: vec![3; 64],
        }),
        survivors_verified: true,
    };
    let proof = pb::AnchorVoteProof {
        author_device_id: values::device_to_bytes(DeviceId([2; 32])),
        signature: vote.signature.clone(),
        survivors_verified: vote.survivors_verified,
    }
    .encoded_len();
    writeln!(
        report,
        "vote: format-1 AnchorVote {} archived proof {} (field {})",
        vote.encoded_len(),
        proof,
        1 + prost::length_delimiter_len(proof) + proof,
    )
    .unwrap();

    // Reclamation plan page children.
    let child = ObjectName::CheckpointData {
        hash: [1; 32],
        len: 8 * 1024 * 1024,
    }
    .to_string()
    .len();
    let small_child = ObjectName::CheckpointData {
        hash: [1; 32],
        len: 200,
    }
    .to_string()
    .len();
    writeln!(
        report,
        "plan page child name: {child} (small page {small_child})"
    )
    .unwrap();

    // Manifest pages.
    let largest_unit = |index: u64| UnitRef {
        id: unit_hash(index),
        plain_len: records::MAX_UNIT_PLAINTEXT_BYTES,
    };
    let leaf = ManifestPage::Leaf(
        (0..MANIFEST_LEAF_MAX_UNITS as u64)
            .map(largest_unit)
            .collect(),
    );
    let root = ManifestPage::Root(
        (0..MANIFEST_ROOT_MAX_LEAVES as u64)
            .map(unit_hash)
            .collect(),
    );
    for (label, page) in [("leaf", &leaf), ("root", &root)] {
        let canonical = page.canonical_bytes().unwrap().len();
        let record = record_bytes(&IndexRecord::Manifest(page.clone()));
        let contribution = checkpoint::Contribution::manifest_page(page).unwrap();
        let entry = 1
            + prost::length_delimiter_len(contribution.key().len())
            + contribution.key().len()
            + 1
            + prost::length_delimiter_len(contribution.value().len())
            + contribution.value().len();
        writeln!(
            report,
            "manifest {label}: canonical {canonical} record {record} contribution {entry} shard element {}",
            1 + prost::length_delimiter_len(entry) + entry
        )
        .unwrap();
    }
    let attestation = pb::CheckpointAttestation {
        manifest_hash: Some(values::digest_to_proto(&[1; 32])),
    }
    .encoded_len();
    let attestation_record = record_bytes(&IndexRecord::CheckpointAttestation(
        checkpoint_attestation::CheckpointAttestation {
            manifest_hash: [1; 32],
        },
    ));
    let author_commitment = pb::CheckpointAuthorCommitment {
        vault_id: vec![1; 16],
        base_anchor: Some(values::digest_to_proto(&[2; 32])),
        author_device_id: values::device_to_bytes(DeviceId([3; 32])),
        kind_counts: (1..=5)
            .map(|kind| pb::CheckpointAuthorKindCount {
                kind,
                contribution_count: u64::MAX,
            })
            .collect(),
        lthash: vec![0xaa; 2_048],
    }
    .encoded_len();
    writeln!(
        report,
        "checkpoint attestation: message {attestation} record {attestation_record}"
    )
    .unwrap();
    writeln!(report, "author commitment max: {author_commitment}").unwrap();
    assert_eq!(report, MEASURED);
}

/// Measured author-list and lifetime sizes; the format 1 limit table quotes them.
const LIST_MEASURED: &str = "\
segment list, 10 active: after an anchor 702 B (9 authors), complete 702 B (9 authors)
segment list, 250 active: after an anchor 19422 B (249 authors), complete 19422 B (249 authors)
segment list, 1000 active: after an anchor 77922 B (999 authors), complete 77922 B (999 authors)
segment list, 10 active + 1000 revoked: after an anchor 702 B (9 authors), complete 78702 B (1009 authors)
manifest per author: cut 85 tip 96 root 51 total 232
manifest fixed at most 4320; lifetime authors at most 144612
";

/// Bytes of one segment's signed author list (payload field 11) naming
/// `count` authors at sequence 2^20, with its field tag and length.
fn list_field_bytes(count: usize) -> usize {
    pb::SegmentContext {
        author_list: (0..count)
            .map(|index| {
                values::segment_ref_to_proto(&SegmentRef {
                    device: DeviceId(unit_hash(index as u64)),
                    seq: 1 << 20,
                    hash: [5; 32],
                })
            })
            .collect(),
        ..Default::default()
    }
    .encoded_len()
}

/// Per-segment list bytes before and after anchors, and the lifetime author
/// count the 32 MiB checkpoint manifest admits.
#[test]
fn author_list_and_lifetime_measurements_hold() {
    let mut report = String::new();
    // After an anchor every active writer's vote lies past its cut, so a
    // segment lists at least the other active writers. Before the first
    // anchor, and in the former complete form, it lists every other author.
    for (label, active, revoked) in [
        ("10 active", 10usize, 0usize),
        ("250 active", 250, 0),
        ("1000 active", 1_000, 0),
        ("10 active + 1000 revoked", 10, 1_000),
    ] {
        writeln!(
            report,
            "segment list, {label}: after an anchor {} B ({} authors), complete {} B ({} authors)",
            list_field_bytes(active - 1),
            active - 1,
            list_field_bytes(active + revoked - 1),
            active + revoked - 1,
        )
        .unwrap();
    }

    // Each manifest author costs one cut entry, one authority tip and one
    // author root, at the largest sequences and counts.
    let entry = |len: usize| 1 + prost::length_delimiter_len(len) + len;
    let cut = values::segment_ref_to_proto(&SegmentRef {
        device: DeviceId([1; 32]),
        seq: u64::MAX,
        hash: [2; 32],
    })
    .encoded_len();
    let tip = AuthorityRef {
        device: DeviceId([1; 32]),
        authority_seq: u64::MAX,
        segment_seq: u64::MAX,
        hash: [3; 32],
    }
    .to_proto()
    .unwrap()
    .encoded_len();
    let root = pb::CheckpointAuthorRoot {
        root: Some(values::digest_to_proto(&[4; 32])),
        contribution_count: u64::MAX,
    }
    .encoded_len();
    let per_author = entry(cut) + entry(tip) + entry(root);
    // Container header and trailer plus generous room for fixed manifest fields.
    let fixed = checkpoint_manifest::MANIFEST_HEADER_BYTES + 16 + 64 + 4_096;
    let lifetime = (checkpoint_manifest::MANIFEST_MAX_BYTES - fixed) / per_author;
    writeln!(
        report,
        "manifest per author: cut {} tip {} root {} total {per_author}",
        entry(cut),
        entry(tip),
        entry(root)
    )
    .unwrap();
    writeln!(
        report,
        "manifest fixed at most {fixed}; lifetime authors at most {lifetime}"
    )
    .unwrap();
    assert!(
        MAX_VAULT_AUTHORS <= lifetime,
        "the lifetime author limit must fit the manifest:\n{report}"
    );
    assert_eq!(report, LIST_MEASURED);
}
