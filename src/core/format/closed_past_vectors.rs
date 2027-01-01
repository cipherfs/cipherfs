//! The `closed-past` vector of `format-vectors/manifest.json`: whether a segment
//! is accepted, refused or waits, given what is known of its parents and the cuts
//! of the admitted anchors (`FORMAT.md §6.1`).
//!
//! Every verdict is written by hand below. The import check of a metadata store
//! that holds exactly the stated anchors and parents must give it before the case
//! is emitted.

use super::vector_tests::{hex, seeded_device};
use crate::core::crypto::DeviceKey;
use crate::core::index::apply::{ImportOutcome, precheck};
use crate::core::index::finality::format_anchor::{FormatAnchor, configuration_digest};
use crate::core::index::finality::{AnchorCandidate, format_vote::FormatVote};
use crate::core::index::{
    AuthorityRef, BaseCut, DeviceId, IndexRecord, KeyEpoch, MembershipView, ObjectName, Segment,
    SegmentAuthority, SegmentCausality, SegmentRef, SourceBase, TrustAnchor, VaultId,
};
use crate::core::storage::anchor_archive::{ArchiveRow, insert_verified};
use crate::core::storage::metadata_store::{
    FrontierEntry, Identity, MetadataStore, Table, WriteTx, segment_key,
};
use crate::core::storage::source_clocks;
use crate::core::{Error, Result};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const VAULT: VaultId = VaultId([0x51; 16]);
const GENESIS: [u8; 32] = [0x47; 32];
const SIGNER_SEED: [u8; 32] = [0x5b; 32];
const AUTHORS: [(&str, u8); 3] = [("a", 0x31), ("b", 0x32), ("c", 0x33)];

/// Permission segments: the author's own permission counter at a position.
const PERMISSIONS: [(&str, u64); 3] = [("a8", 1), ("c2", 1), ("c5", 2)];

/// Anchors in chain order: name, cut, permission tips.
const ANCHORS: [(&str, &[&str], &[&str]); 3] = [
    ("first", &["a5", "b3", "c2"], &["c2"]),
    ("second", &["a7", "b5", "c4"], &["c2"]),
    ("third", &["a7", "b7", "c6"], &["c5"]),
];

/// A segment a reader may hold, written over the genesis base.
struct Held {
    name: &'static str,
    past: &'static [&'static str],
    previous: Option<&'static str>,
    dependencies: &'static [&'static str],
    tips_after: &'static [&'static str],
}

const HELD: [Held; 8] = [
    held("a7", &["a6", "b5", "c4"], None, &["c2"], &["c2"]),
    held("a8", &["a7", "b6", "c4"], None, &["c2"], &["a8", "c2"]),
    held("b4", &["b3"], None, &[], &[]),
    held("b6", &["b5", "c3"], None, &["c2"], &["c2"]),
    held("b7", &["b6", "c6"], None, &["c5"], &["c5"]),
    held("c4", &["c3"], Some("c2"), &[], &["c2"]),
    held("c5", &["c4"], Some("c2"), &[], &["c5"]),
    held("c6", &["c5"], Some("c5"), &[], &["c5"]),
];

const fn held(
    name: &'static str,
    past: &'static [&'static str],
    previous: Option<&'static str>,
    dependencies: &'static [&'static str],
    tips_after: &'static [&'static str],
) -> Held {
    Held {
        name,
        past,
        previous,
        dependencies,
        tips_after,
    }
}

/// The signed lists of the judged segment, and what its reader knows.
#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    verdict: &'static str,
    /// Latest first.
    admitted: &'static [&'static str],
    base: &'static str,
    predecessor: &'static str,
    listed: &'static [&'static str],
    previous: Option<&'static str>,
    dependencies: &'static [&'static str],
    held: &'static [&'static str],
}

/// A successor of `a7` that carries no foreign position, over the second cut.
const SUCCESSOR: Case = Case {
    name: "",
    verdict: "",
    admitted: &["second", "first"],
    base: "second",
    predecessor: "a7",
    listed: &[],
    previous: None,
    dependencies: &[],
    held: &[],
};

const CASES: &[Case] = &[
    Case {
        name: "covers every parent past the cut",
        verdict: "accept",
        listed: &["b6", "c5"],
        dependencies: &["c5"],
        held: &["b6", "c4", "c5"],
        ..SUCCESSOR
    },
    Case {
        name: "the base supplies the position and the permission tip a parent knew",
        verdict: "accept",
        listed: &["b6"],
        held: &["b6"],
        ..SUCCESSOR
    },
    Case {
        name: "omits a position a parent past the cut knew",
        verdict: "refuse",
        listed: &["b7", "c5"],
        dependencies: &["c5"],
        held: &["b6", "b7", "c5", "c6"],
        ..SUCCESSOR
    },
    Case {
        name: "the same segment after an anchor covers that parent",
        verdict: "accept",
        admitted: &["third", "second", "first"],
        listed: &["b7", "c5"],
        dependencies: &["c5"],
        held: &["b6", "b7", "c5", "c6"],
        ..SUCCESSOR
    },
    Case {
        name: "names another hash for a position a parent past the cut knew",
        verdict: "refuse",
        base: "first",
        listed: &["b6", "c3-other"],
        held: &["b6"],
        ..SUCCESSOR
    },
    Case {
        name: "omits a permission tip a parent past the cut knew",
        verdict: "refuse",
        base: "genesis",
        listed: &["b6", "c3"],
        held: &["b6"],
        ..SUCCESSOR
    },
    Case {
        name: "omits the permission segment it lists as a parent",
        verdict: "refuse",
        listed: &["c5"],
        held: &["c5"],
        ..SUCCESSOR
    },
    Case {
        name: "covers a predecessor past the cut",
        verdict: "accept",
        predecessor: "a8",
        listed: &["b6"],
        previous: Some("a8"),
        held: &["a8", "b6"],
        ..SUCCESSOR
    },
    Case {
        name: "omits a position its predecessor past the cut knew",
        verdict: "refuse",
        predecessor: "a8",
        previous: Some("a8"),
        held: &["a8", "b6"],
        ..SUCCESSOR
    },
    Case {
        name: "omits its predecessor's own permission segment",
        verdict: "refuse",
        predecessor: "a8",
        listed: &["b6"],
        held: &["a8", "b6"],
        ..SUCCESSOR
    },
    Case {
        name: "a listed parent past the cut is not held",
        verdict: "wait",
        listed: &["b6"],
        ..SUCCESSOR
    },
    Case {
        name: "the predecessor past the cut is not held",
        verdict: "wait",
        predecessor: "a8",
        listed: &["b6"],
        previous: Some("a8"),
        held: &["b6"],
        ..SUCCESSOR
    },
    Case {
        name: "over an older base, lists a position inside the cut nobody can check",
        verdict: "accept",
        base: "first",
        listed: &["b4-other"],
        ..SUCCESSOR
    },
    Case {
        name: "lists a position inside the cut of which other bytes are held",
        verdict: "accept",
        base: "first",
        listed: &["b4-other"],
        held: &["b4"],
        ..SUCCESSOR
    },
    Case {
        name: "over the genesis base, omits what its held predecessor inside the cut knew",
        verdict: "accept",
        base: "genesis",
        held: &["a7"],
        ..SUCCESSOR
    },
    Case {
        name: "over the genesis base, its predecessor inside the cut is not held",
        verdict: "accept",
        base: "genesis",
        ..SUCCESSOR
    },
    Case {
        name: "a parent where the cut ends, with the hash of the cut",
        verdict: "accept",
        base: "first",
        listed: &["b5"],
        ..SUCCESSOR
    },
    Case {
        name: "a parent where the cut ends, with another hash",
        verdict: "refuse",
        base: "first",
        listed: &["b5-other"],
        ..SUCCESSOR
    },
    Case {
        name: "a predecessor where the cut ends, with another hash",
        verdict: "refuse",
        base: "genesis",
        predecessor: "a7-other",
        ..SUCCESSOR
    },
    Case {
        name: "a parent inside the latest cut where an earlier cut ends, with its hash",
        verdict: "accept",
        base: "genesis",
        listed: &["b3"],
        ..SUCCESSOR
    },
    Case {
        name: "a parent inside the latest cut where an earlier cut ends, with another hash",
        verdict: "refuse",
        base: "genesis",
        listed: &["b3-other"],
        ..SUCCESSOR
    },
    Case {
        name: "covers every parent before any anchor is admitted",
        verdict: "accept",
        admitted: &[],
        base: "genesis",
        listed: &["b6", "c4"],
        dependencies: &["c2"],
        held: &["a7", "b6", "c4"],
        ..SUCCESSOR
    },
    Case {
        name: "a parent is not held before any anchor is admitted",
        verdict: "wait",
        admitted: &[],
        base: "genesis",
        listed: &["b6", "c4"],
        dependencies: &["c2"],
        held: &["a7", "c4"],
        ..SUCCESSOR
    },
];

/// `b4-other` is another segment of author `b` at sequence 4.
fn position(name: &str) -> Result<SegmentRef> {
    let (author, seq) = name.trim_end_matches("-other").split_at(1);
    let seed = AUTHORS.iter().find(|(label, _)| *label == author);
    let (_, seed) = seed.ok_or(Error::Aborted)?;
    Ok(SegmentRef {
        device: seeded_device(*seed)?,
        seq: seq.parse().map_err(|_| Error::Aborted)?,
        hash: *blake3::hash(name.as_bytes()).as_bytes(),
    })
}

fn positions(names: &[&str]) -> Result<Vec<SegmentRef>> {
    let mut found = names
        .iter()
        .map(|name| position(name))
        .collect::<Result<Vec<_>>>()?;
    found.sort_unstable_by_key(|position| position.device);
    Ok(found)
}

fn permission(name: &str) -> Result<AuthorityRef> {
    let known = PERMISSIONS.iter().find(|(label, _)| *label == name);
    let (_, authority_seq) = known.ok_or(Error::Aborted)?;
    let at = position(name)?;
    Ok(AuthorityRef {
        device: at.device,
        authority_seq: *authority_seq,
        segment_seq: at.seq,
        hash: at.hash,
    })
}

fn permissions(names: &[&str]) -> Result<Vec<AuthorityRef>> {
    let mut found = names
        .iter()
        .map(|name| permission(name))
        .collect::<Result<Vec<_>>>()?;
    found.sort_unstable_by_key(|tip| tip.device);
    Ok(found)
}

/// The anchors with their hashes, in chain order.
fn anchors() -> Result<Vec<(ArchiveRow, [u8; 32])>> {
    let key = DeviceKey::from_seed(&SIGNER_SEED)?;
    let signer = key.device_id();
    let (mut previous, mut base) = (GENESIS, BaseCut::default());
    let mut chain = Vec::new();
    for (height, (_, cut, tips)) in (1..).zip(ANCHORS) {
        let candidate = AnchorCandidate {
            vault_id: VAULT,
            previous_anchor: previous,
            height,
            checkpoint: ObjectName::Checkpoint {
                publisher: signer,
                publication_seq: height,
                hash: [height as u8; 32],
                len: 4,
            },
            frontier: positions(cut)?,
            authority_tips: permissions(tips)?,
            configuration_digest: configuration_digest(VAULT, &[signer])?,
            finalized_epoch_ms: height,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        }
        .relative_to(&base)?;
        let hash = candidate.hash()?;
        let vote = FormatVote::sign(&key, VAULT, previous, hash, false)?;
        (previous, base) = (hash, candidate.cut());
        let proof = FormatAnchor {
            candidate,
            votes: vec![(signer, vote)],
        };
        let configuration = vec![signer];
        chain.push((
            ArchiveRow {
                proof,
                configuration,
            },
            hash,
        ));
    }
    Ok(chain)
}

/// The successor of `predecessor` with these signed lists.
fn successor(
    predecessor: SegmentRef,
    base: [u8; 32],
    listed: Vec<SegmentRef>,
    previous: Option<&str>,
    dependencies: &[&str],
    carries: bool,
) -> Result<Segment> {
    let previous = previous.map(permission).transpose()?;
    let records = if carries {
        vec![IndexRecord::VaultPolicy(Default::default())]
    } else {
        Vec::new()
    };
    Ok(Segment {
        format: 1,
        vault_id: VAULT,
        device: predecessor.device,
        seq: predecessor.seq + 1,
        prev: Some(predecessor.hash),
        epoch: KeyEpoch([0x45; 32]),
        time_ms: 1,
        causality: SegmentCausality {
            base: SourceBase::Anchor(base),
            authority: SegmentAuthority {
                sequence: previous.map_or(0, |tip| tip.authority_seq) + u64::from(carries),
                previous,
                dependencies: permissions(dependencies)?,
            },
            listed,
            raw_context: Vec::new(),
        },
        batch: None,
        records,
        record_bodies: Vec::new(),
        record_commits: Vec::new(),
    })
}

/// Hold one segment as a reader does that accepted it.
fn hold(tx: &WriteTx<'_>, name: &str) -> Result<SegmentRef> {
    let row = HELD.iter().find(|row| row.name == name);
    let row = row.ok_or(Error::Aborted)?;
    let at = position(name)?;
    let past = positions(row.past)?;
    let (own, listed): (Vec<_>, Vec<_>) = past.iter().partition(|tip| tip.device == at.device);
    let carries = PERMISSIONS.iter().any(|(label, _)| *label == name);
    let segment = successor(
        own[0],
        GENESIS,
        listed,
        row.previous,
        row.dependencies,
        carries,
    )?;
    assert_eq!(segment.seq, at.seq, "{name}");
    source_clocks::record_verified(tx, &segment, at.hash)?;
    tx.put_raw(
        Table::SegmentHashes,
        &segment_key(&at.device, at.seq),
        &at.hash,
    )?;
    assert_eq!(source_clocks::read(tx, at)?, past, "{name}");
    assert_eq!(
        source_clocks::authority_frontier(tx, at)?,
        permissions(row.tips_after)?,
        "{name}"
    );
    Ok(at)
}

/// What importing the segment decides on a reader in the stated position.
fn judge(store: &MetadataStore, case: &Case) -> Result<&'static str> {
    let chain = anchors()?;
    let anchor = |name: &str| ANCHORS.iter().position(|(label, ..)| *label == name);
    // Dropped without a commit: every case starts from the empty store.
    let tx = store.write()?;
    tx.put_identity(&Identity {
        vault_id: VAULT,
        genesis_key_epoch: KeyEpoch([0x45; 32]),
        device_seed: SIGNER_SEED,
        device_name: "closed past vector".into(),
        trust_anchor: TrustAnchor {
            vault_id: VAULT,
            genesis_device: seeded_device(0x34)?,
            genesis_hash: GENESIS,
        },
    })?;
    let mut tips: BTreeMap<DeviceId, SegmentRef> = BTreeMap::new();
    for name in case.admitted.iter().rev() {
        let (row, _) = &chain[anchor(name).ok_or(Error::Aborted)?];
        insert_verified(&tx, row, &row.configuration, 1)?;
        let cut = &row.proof.candidate.frontier;
        tips.extend(cut.iter().map(|tip| (tip.device, *tip)));
    }
    for name in case.held {
        let at = hold(&tx, name)?;
        let tip = tips.entry(at.device).or_insert(at);
        if tip.seq < at.seq {
            *tip = at;
        }
    }
    for (device, tip) in &tips {
        let entry = FrontierEntry {
            seq: tip.seq,
            hash: tip.hash,
            applied_seq: tip.seq,
            total_bytes: 0,
        };
        tx.put_frontier(device, &entry)?;
    }
    let segment = successor(
        position(case.predecessor)?,
        anchor(case.base).map_or(GENESIS, |index| chain[index].1),
        positions(case.listed)?,
        case.previous,
        case.dependencies,
        false,
    )?;
    let hash = *blake3::hash(case.name.as_bytes()).as_bytes();
    match precheck(&tx, &segment, &hash, &VAULT, &MembershipView::default())? {
        None => Ok("accept"),
        Some(ImportOutcome::Rejected(_)) => Ok("refuse"),
        Some(ImportOutcome::Deferred { .. }) => Ok("wait"),
        Some(other) => Err(Error::Other(format!("{}: {other:?}", case.name))),
    }
}

/// Every position the vector names, with its author, sequence and hash.
fn named_positions() -> Result<Map<String, Value>> {
    let mut names = BTreeSet::new();
    for (_, cut, _) in ANCHORS {
        names.extend(cut);
    }
    for row in &HELD {
        names.extend(row.past);
        names.insert(&row.name);
    }
    for case in CASES {
        names.extend(case.listed);
        names.insert(&case.predecessor);
    }
    names.extend(PERMISSIONS.iter().map(|(name, _)| name));
    let mut rows = Map::new();
    for name in names {
        let at = position(name)?;
        rows.insert(
            (*name).into(),
            json!({"author": &name[..1], "sequence": at.seq, "hash_hex": hex(&at.hash)}),
        );
    }
    Ok(rows)
}

pub(super) fn closed_past_vector() -> Result<Value> {
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("closed-past.redb"))?;
    store.unlock(&[7; 32], false)?;
    let mut cases = Vec::new();
    for case in CASES {
        assert_eq!(judge(&store, case)?, case.verdict, "{}", case.name);
        cases.push(json!({
            "name": case.name,
            "verdict": case.verdict,
            "admitted_anchors": case.admitted,
            "base": case.base,
            "predecessor": case.predecessor,
            "author_list": case.listed,
            "previous_permission": case.previous,
            "permission_dependencies": case.dependencies,
            "held": case.held,
        }));
    }
    let mut devices = Map::new();
    for (name, seed) in AUTHORS {
        devices.insert(name.into(), hex(&seeded_device(seed)?.0).into());
    }
    let mut chain = Map::new();
    for ((name, cut, tips), (row, _)) in ANCHORS.iter().zip(anchors()?) {
        let wire = row.proof.candidate.canonical_bytes()?;
        chain.insert(
            (*name).into(),
            json!({"candidate_hex": hex(&wire), "cut": cut, "permission_tips": tips}),
        );
    }
    let mut segments = Map::new();
    for row in &HELD {
        segments.insert(
            row.name.into(),
            json!({
                "complete_past": row.past,
                "previous_permission": row.previous,
                "permission_dependencies": row.dependencies,
                "permission_tips_after": row.tips_after,
            }),
        );
    }
    Ok(json!({
        "name": "closed past of a segment",
        "kind": "closed-past",
        "step": "6.1",
        "scope": "The judged segment follows `predecessor` and carries no permission record. `admitted_anchors` runs from the latest to the first. A reader holds the `segments` in `held` and nothing else past the latest cut. `refuse` is judged again after another anchor is admitted.",
        "genesis_hash_hex": hex(&GENESIS),
        "devices": devices,
        "positions": named_positions()?,
        "permission_sequences": PERMISSIONS.into_iter().collect::<BTreeMap<_, _>>(),
        "anchors": chain,
        "segments": segments,
        "cases": cases,
    }))
}

#[test]
fn closed_past_vector_cases_match_the_written_verdicts() -> Result<()> {
    closed_past_vector().map(drop)
}
