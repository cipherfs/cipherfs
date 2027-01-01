//! The `shown-presentation` vector of `format-vectors/manifest.json`: which
//! version a file shows, at which path, and which file a contended path shows
//! (`FORMAT.md §7.1`).
//!
//! Every expected value is written by hand below; production code must give it
//! before the case is emitted. Each file is judged with its heads in the given
//! and in the reverse order.

use super::vector_tests::{SYNTHETIC_KEY, hex, seeded_device};
use crate::core::attributes::Attribute;
use crate::core::index::{
    Ancestor, Candidate, CausalOrder, ContentBody, DeviceId, DirectoryBody, EntryKind, IndexRecord,
    KeyEpoch, ObjectIdentity, ObjectIdentityKey, SubtreeId, UnitRef, VersionBody, VersionId,
    VersionRecord, encode_record_body, precedes, present, select_current,
};
use crate::core::storage::anchor_locks::unit_expired;
use crate::core::storage::entry_store::VersionInput;
use crate::core::storage::metadata_store::StoredVersion;
use crate::core::wire::{VersionFile, WireValue, generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Past = BTreeMap<DeviceId, u64>;

struct Row {
    name: &'static str,
    version: StoredVersion,
    past: Past,
}

/// Where a version comes from; its complete past covers its parents and `after`.
struct Source<'a> {
    author: u8,
    time_ms: u64,
    parents: &'a [&'a str],
    after: &'a [&'a str],
}

fn by<'a>(author: u8, time_ms: u64, parents: &'a [&'a str]) -> Source<'a> {
    Source {
        author,
        time_ms,
        parents,
        after: &[],
    }
}

struct Location {
    unit: u8,
    pack: &'static str,
    released: bool,
    compacted: bool,
}

fn located(unit: u8, pack: &'static str) -> Location {
    Location {
        unit,
        pack,
        released: false,
        compacted: false,
    }
}

fn released(unit: u8, pack: &'static str) -> Location {
    Location {
        released: true,
        ..located(unit, pack)
    }
}

fn compacted(unit: u8, pack: &'static str) -> Location {
    Location {
        compacted: true,
        ..released(unit, pack)
    }
}

/// The expected view of one file.
struct Shown {
    heads: &'static [&'static str],
    expired: &'static [&'static str],
    selected: &'static str,
    base: Option<&'static str>,
    content: &'static str,
    path: &'static str,
    deleted: bool,
}

/// A file that shows its selected head as a whole.
fn whole(heads: &'static [&'static str], selected: &'static str, path: &'static str) -> Shown {
    Shown {
        heads,
        expired: &[],
        selected,
        base: None,
        content: selected,
        path,
        deleted: false,
    }
}

/// A file whose heads were compared with `base`.
fn merged(
    heads: &'static [&'static str],
    selected: &'static str,
    base: &'static str,
    content: &'static str,
    path: &'static str,
) -> Shown {
    Shown {
        base: Some(base),
        content,
        ..whole(heads, selected, path)
    }
}

struct Case {
    name: &'static str,
    rows: Vec<Row>,
    locations: Vec<Location>,
    compacted: Vec<&'static str>,
    files: Vec<Shown>,
    at_path: Vec<(&'static str, &'static str)>,
}

impl Case {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            rows: Vec::new(),
            locations: Vec::new(),
            compacted: Vec::new(),
            files: Vec::new(),
            at_path: Vec::new(),
        }
    }

    fn row(&self, name: &str) -> Result<&Row> {
        self.rows
            .iter()
            .find(|row| row.name == name)
            .ok_or_else(|| Error::Other(format!("{}: no version {name}", self.name)))
    }

    fn name_of(&self, id: &VersionId) -> Result<&'static str> {
        self.rows
            .iter()
            .find(|row| row.version.record.id == *id)
            .map(|row| row.name)
            .ok_or_else(|| Error::Other(format!("{}: unknown version", self.name)))
    }

    fn put(
        &mut self,
        name: &'static str,
        source: &Source<'_>,
        make: impl FnOnce(Vec<VersionId>) -> Result<VersionRecord>,
    ) -> Result<VersionId> {
        let device = seeded_device(source.author)?;
        let mut past = Past::new();
        for seen in source.parents.iter().chain(source.after) {
            let row = self.row(seen)?;
            let position = (row.version.device, row.version.seq);
            for (author, seq) in row.past.iter().map(|(a, s)| (*a, *s)).chain([position]) {
                let covered = past.entry(author).or_default();
                *covered = seq.max(*covered);
            }
        }
        let seq = 1 + self
            .rows
            .iter()
            .filter(|row| row.version.device == device)
            .map(|row| row.version.seq)
            .max()
            .unwrap_or(0);
        let parents = source
            .parents
            .iter()
            .map(|parent| Ok(self.row(parent)?.version.record.id))
            .collect::<Result<_>>()?;
        let record = make(parents)?;
        let id = record.id;
        // A VersionId does not cover its author: equal versions would be one.
        assert!(
            self.name_of(&id).is_err(),
            "{}: {name} is repeated",
            self.name
        );
        self.rows.push(Row {
            name,
            version: StoredVersion {
                original_record_body: encode_record_body(
                    &IndexRecord::Version(record.clone()),
                    device,
                )?,
                record,
                device,
                seq,
                ordinal: 0,
                epoch: KeyEpoch([0; 32]),
                time_ms: source.time_ms,
            },
            past,
        });
        Ok(id)
    }

    /// Add a version of the path entry that `file` numbers.
    fn add(
        &mut self,
        name: &'static str,
        file: u8,
        source: Source<'_>,
        path: &str,
        body: VersionBody,
    ) -> Result<VersionId> {
        let identity = ObjectIdentity::path_from_token(body.entry_kind(), [file; 16]);
        self.put(name, &source, |parents| {
            let file = ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?.file_id(&identity)?;
            VersionRecord::new_with_identity(file, parents, path.into(), body, identity)
        })
    }

    /// Add a version whose `ContentBody` is given as wire bytes.
    fn add_wire(
        &mut self,
        name: &'static str,
        file: u8,
        source: Source<'_>,
        path: &str,
        content: &[u8],
    ) -> Result<VersionId> {
        use prost::encoding::{WireType, encode_key, encode_varint};
        let identity = ObjectIdentity::path_from_token(EntryKind::File, [file; 16]);
        self.put(name, &source, |parents| {
            let mut body = pb::VersionBody {
                namespace_kind: 1,
                object_key: identity.object_key.clone(),
                parents: parents
                    .iter()
                    .map(|id| crate::core::wire::index::digest_to_proto(&id.0))
                    .collect(),
                path: path.into(),
                version: None,
            }
            .encode_to_vec();
            encode_key(16, WireType::LengthDelimited, &mut body);
            encode_varint(content.len() as u64, &mut body);
            body.extend_from_slice(content);
            VersionRecord::from_protobuf_with_file(
                body,
                VersionFile::Key(&ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?),
                &crate::core::index::manifest::NoPages,
            )
        })
    }

    /// The usual start: a base at `a`, one device that moved it and one that
    /// edited it.
    fn move_and_edit(name: &'static str, move_ms: u64, edit_ms: u64) -> Result<Self> {
        let mut case = Self::new(name);
        case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
        case.add("move", 1, by(2, move_ms, &["base"]), "b", content(1))?;
        case.add("edit", 1, by(3, edit_ms, &["base"]), "a", content(2))?;
        Ok(case)
    }

    fn shows(mut self, file: Shown) -> Self {
        self.files.push(file);
        self
    }

    fn candidate(&self, row: &Row) -> Result<Candidate> {
        let units = row
            .version
            .record
            .content()
            .map_or(&[][..], |body| &body.units);
        let mut expired = false;
        for unit in units {
            expired |= unit_expired(
                self.locations
                    .iter()
                    .filter(|location| [location.unit; 32] == unit.id)
                    .map(|location| Ok((!location.compacted).then_some(location.released))),
            )?;
        }
        Ok(Candidate {
            version: row.version.record.id,
            device: row.version.device,
            seq: row.version.seq,
            ordinal: row.version.ordinal,
            time_ms: row.version.time_ms,
            is_tombstone: row.version.record.is_tombstone(),
            expired,
        })
    }

    /// Require the expected view from production code, for one order of heads.
    fn judge(&self, file: &Shown, heads: &[&'static str]) -> Result<()> {
        let rows = heads
            .iter()
            .map(|name| self.row(name))
            .collect::<Result<Vec<_>>>()?;
        let candidates = rows
            .iter()
            .map(|row| self.candidate(row))
            .collect::<Result<Vec<_>>>()?;
        let mut expired: Vec<_> = (0..rows.len())
            .filter(|&index| candidates[index].expired)
            .map(|index| rows[index].name)
            .collect();
        let mut expected = file.expired.to_vec();
        expired.sort_unstable();
        expected.sort_unstable();
        assert_eq!(expired, expected, "{}: index expiration", self.name);
        let records: Vec<_> = rows.iter().map(|row| &row.version.record).collect();
        let ancestor = |id: &VersionId| {
            let row = self.row(self.name_of(id)?)?;
            Ok(
                (!self.compacted.contains(&row.name) && row.version.record.file == records[0].file)
                    .then(|| Ancestor {
                        parents: row.version.record.parents.clone(),
                        time_ms: row.version.time_ms,
                    }),
            )
        };
        let load = |id: &VersionId| Ok(self.row(self.name_of(id)?)?.version.record.clone());
        let shown = present(&candidates, &records, self, ancestor, load)?
            .ok_or_else(|| Error::Other(format!("{}: a file has no heads", self.name)))?;
        assert_eq!(
            (
                rows[shown.winner].name,
                shown.base.map(|base| self.name_of(&base)).transpose()?,
                rows[shown.content].name,
                records[shown.path].path.as_str(),
                records[shown.content].is_tombstone(),
            ),
            (
                file.selected,
                file.base,
                file.content,
                file.path,
                file.deleted
            ),
            "{}: merged presentation",
            self.name
        );
        Ok(())
    }

    fn emit(self) -> Result<Value> {
        for file in &self.files {
            let mut heads = file.heads.to_vec();
            self.judge(file, &heads)?;
            heads.reverse();
            self.judge(file, &heads)?;
        }
        for (path, name) in &self.at_path {
            let mut rivals = self
                .files
                .iter()
                .filter(|file| file.path == *path && !file.deleted)
                .map(|file| self.candidate(self.row(file.content)?))
                .collect::<Result<Vec<_>>>()?;
            assert!(rivals.len() > 1, "{}: nothing meets at {path}", self.name);
            for _ in 0..2 {
                let shown = select_current(&rivals, &self).map(|(index, _)| rivals[index].version);
                assert_eq!(
                    shown,
                    Some(self.row(name)?.version.record.id),
                    "{}",
                    self.name
                );
                rivals.reverse();
            }
        }
        let versions = self
            .rows
            .iter()
            .map(|row| -> Result<Value> {
                Ok(json!({
                    "name": row.name,
                    "version_id_hex": hex(&row.version.record.id.0),
                    "input_hex": hex(&VersionInput(row.version.clone()).encode_wire()?),
                    "complete_past": row.past.iter()
                        .map(|(author, seq)| json!([hex(&author.0), seq]))
                        .collect::<Vec<_>>(),
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({
            "name": self.name,
            "versions": versions,
            "locations": self.locations.iter().map(|location| json!({
                "unit_id_hex": hex(&[location.unit; 32]),
                "pack": location.pack,
                "released": location.released,
                "compacted": location.compacted,
            })).collect::<Vec<_>>(),
            "compacted_versions": self.compacted,
            "files": self.files.iter().map(|file| json!({
                "heads": file.heads,
                "index_expired": file.expired,
                "selected": file.selected,
                "base": file.base,
                "content_version": file.content,
                "path": file.path,
                "deleted": file.deleted,
            })).collect::<Vec<_>>(),
            "shown_at_path": self.at_path.iter().copied().collect::<BTreeMap<_, _>>(),
        }))
    }
}

impl CausalOrder for Case {
    fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool {
        precedes(earlier, later, || {
            self.rows
                .iter()
                .find(|row| row.version.record.id == later.version)
                .and_then(|row| row.past.get(&earlier.device))
                .is_some_and(|seq| *seq >= earlier.seq)
        })
    }
}

/// Content that differs from other marks in its modification time only.
fn content(mark: i64) -> VersionBody {
    with_units(mark, &[])
}

fn with_units(mark: i64, units: &[u8]) -> VersionBody {
    VersionBody::Content(ContentBody {
        size: units.len() as u64,
        mtime_ns: mark,
        executable: false,
        is_symlink: false,
        subtree: SubtreeId::ROOT,
        units: units
            .iter()
            .map(|unit| UnitRef {
                id: [*unit; 32],
                plain_len: 1,
            })
            .collect(),
        content_type: "application/octet-stream".into(),
        attributes: Vec::new(),
    })
}

fn directory(value: &[u8]) -> VersionBody {
    VersionBody::Directory(DirectoryBody {
        attributes: vec![Attribute {
            key: "test.label".into(),
            value: value.to_vec(),
        }],
    })
}

fn selection_cases() -> Result<Vec<Case>> {
    let mut cases = Vec::new();

    let mut case = Case::move_and_edit(
        "a causally later delete that cites neither head",
        2000,
        3000,
    )?;
    let after = Source {
        after: &["move", "edit"],
        ..by(4, 500, &["base"])
    };
    case.add("delete", 1, after, "a", VersionBody::FileTombstone)?;
    cases.push(case.shows(Shown {
        deleted: true,
        ..whole(&["move", "delete", "edit"], "delete", "a")
    }));

    let mut case = Case::new("a concurrent delete loses to older content");
    case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("move", 1, by(2, 2000, &["base"]), "b", content(1))?;
    let delete = by(3, 3000, &["base"]);
    case.add("delete", 1, delete, "a", VersionBody::FileTombstone)?;
    cases.push(case.shows(whole(&["delete", "move"], "move", "b")));

    let mut case = Case::new("expired content loses to a concurrent delete");
    case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("edit", 1, by(2, 3000, &["base"]), "a", with_units(2, &[1]))?;
    let delete = by(3, 2000, &["base"]);
    case.add("delete", 1, delete, "a", VersionBody::FileTombstone)?;
    case.locations.push(released(1, "p"));
    cases.push(case.shows(Shown {
        expired: &["edit"],
        deleted: true,
        ..whole(&["edit", "delete"], "delete", "a")
    }));

    let mut case = Case::new("equal times are decided by the VersionId");
    let mut mark = 1;
    loop {
        case.rows.clear();
        let greater = case.add("greater", 1, by(1, 1000, &[]), "a", content(mark))?;
        let smaller = case.add("smaller", 1, by(2, 1000, &[]), "b", content(0))?;
        if greater > smaller {
            break;
        }
        mark += 1;
    }
    cases.push(case.shows(whole(&["smaller", "greater"], "greater", "a")));

    let mut case = Case::new("which locations expire a unit");
    let expired = |heads: &'static [&'static str], path| Shown {
        expired: heads,
        ..whole(heads, heads[0], path)
    };
    for (file, name, units) in [
        (1, "one of two units released", &[1, 2][..]),
        (2, "no location", &[3]),
        (3, "released and unreleased", &[4]),
        (4, "compacted only", &[5]),
        (5, "compacted and released", &[6]),
    ] {
        case.add(name, file, by(file, 1000, &[]), name, with_units(1, units))?;
    }
    case.locations = vec![
        released(1, "p"),
        located(2, "q"),
        released(4, "p"),
        located(4, "q"),
        compacted(5, "r"),
        compacted(6, "r"),
        released(6, "p"),
    ];
    cases.push(
        case.shows(expired(
            &["one of two units released"],
            "one of two units released",
        ))
        .shows(whole(&["no location"], "no location", "no location"))
        .shows(whole(
            &["released and unreleased"],
            "released and unreleased",
            "released and unreleased",
        ))
        .shows(whole(
            &["compacted only"],
            "compacted only",
            "compacted only",
        ))
        .shows(expired(
            &["compacted and released"],
            "compacted and released",
        )),
    );

    let mut case = Case::new("an expired file loses its path to a readable one");
    case.add("readable", 1, by(1, 1000, &[]), "a", with_units(1, &[1]))?;
    case.add("expired", 2, by(2, 2000, &[]), "a", with_units(2, &[2]))?;
    case.locations = vec![located(1, "q"), released(2, "p")];
    case.at_path.push(("a", "readable"));
    cases.push(
        case.shows(whole(&["readable"], "readable", "a"))
            .shows(Shown {
                expired: &["expired"],
                ..whole(&["expired"], "expired", "a")
            }),
    );
    Ok(cases)
}

fn merge_cases() -> Result<Vec<Case>> {
    let mut cases = Vec::new();
    let both: &'static [&'static str] = &["move", "edit"];

    cases.push(
        Case::move_and_edit("a move and a later edit", 2000, 3000)?
            .shows(merged(both, "edit", "base", "edit", "b")),
    );
    cases.push(
        Case::move_and_edit("an edit and a later move", 3000, 2000)?
            .shows(merged(both, "move", "base", "edit", "b")),
    );

    for (name, gone) in [
        ("the edit has expired", &["edit"][..]),
        ("the move has expired", &["move"]),
        ("the move and the edit have expired", both),
    ] {
        let mut case = Case::new(name);
        case.add("base", 1, by(1, 1000, &[]), "a", with_units(1, &[1]))?;
        case.add("move", 1, by(2, 2000, &["base"]), "b", with_units(1, &[1]))?;
        case.add("edit", 1, by(3, 3000, &["base"]), "a", with_units(1, &[2]))?;
        for (unit, head) in [(1, "move"), (2, "edit")] {
            case.locations.push(if gone.contains(&head) {
                released(unit, "p")
            } else {
                located(unit, "q")
            });
        }
        let shown = match gone {
            ["edit"] => whole(both, "move", "b"),
            ["move"] => whole(both, "edit", "a"),
            _ => merged(both, "edit", "base", "edit", "b"),
        };
        cases.push(case.shows(Shown {
            expired: gone,
            ..shown
        }));
    }

    let mut case = Case::move_and_edit("the selected head changed nothing", 2000, 3000)?;
    case.add("rewrite", 1, by(4, 4000, &["base"]), "a", content(1))?;
    let heads = &["rewrite", "edit", "move"];
    cases.push(case.shows(merged(heads, "rewrite", "base", "edit", "b")));

    let mut case = Case::new("the later of two edits has the smaller VersionId");
    let mut mark = 3;
    loop {
        case.rows.clear();
        case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
        let early = case.add("early edit", 1, by(2, 2000, &["base"]), "a", content(2))?;
        let late = case.add("late edit", 1, by(3, 3000, &["base"]), "a", content(mark))?;
        case.add("rewrite", 1, by(4, 4000, &["base"]), "a", content(1))?;
        if late < early {
            break;
        }
        mark += 1;
    }
    let heads = &["early edit", "rewrite", "late edit"];
    cases.push(case.shows(merged(heads, "rewrite", "base", "late edit", "a")));

    let mut case = Case::move_and_edit("two moves and an edit", 2000, 4000)?;
    case.add("later move", 1, by(4, 3000, &["base"]), "c", content(1))?;
    let heads = &["later move", "move", "edit"];
    cases.push(case.shows(merged(heads, "edit", "base", "edit", "c")));

    let mut case = Case::move_and_edit("a delete with no common ancestor", 2000, 3000)?;
    case.add("other root", 1, by(4, 900, &[]), "a", content(4))?;
    let delete = by(4, 4000, &["other root"]);
    case.add("delete", 1, delete, "a", VersionBody::FileTombstone)?;
    let heads = &["delete", "move", "edit"];
    cases.push(case.shows(merged(heads, "edit", "base", "edit", "b")));

    let mut case = Case::new("no common ancestor");
    case.add("left root", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("right root", 1, by(2, 1000, &[]), "b", content(2))?;
    case.add("left", 1, by(1, 2000, &["left root"]), "c", content(1))?;
    case.add("right", 1, by(2, 3000, &["right root"]), "b", content(3))?;
    cases.push(case.shows(whole(&["left", "right"], "right", "b")));

    let mut case = Case::new("a move and an attribute change of a directory");
    case.add("base", 1, by(1, 1000, &[]), "a", directory(b"old"))?;
    case.add("move", 1, by(2, 3000, &["base"]), "b", directory(b"old"))?;
    case.add("edit", 1, by(3, 2000, &["base"]), "a", directory(b"new"))?;
    cases.push(case.shows(merged(both, "move", "base", "edit", "b")));

    let mut case = Case::new("an object merges its content only");
    let identity = ObjectIdentity::object(b"key")?;
    for (name, source, body) in [
        ("base", by(1, 1000, &[]), content(1)),
        ("edit", by(2, 2000, &["base"]), content(2)),
        ("rewrite", by(3, 3000, &["base"]), content(1)),
    ] {
        case.put(name, &source, |parents| {
            let file = ObjectIdentityKey::from_master(&SYNTHETIC_KEY)?.file_id(&identity)?;
            VersionRecord::new_with_identity(file, parents, String::new(), body, identity.clone())
        })?;
    }
    cases.push(case.shows(merged(&["edit", "rewrite"], "rewrite", "base", "edit", "")));

    // The moved file competes at its new path with the time of its content.
    let mut case = Case::move_and_edit("a merged file meets another file", 4000, 2000)?;
    case.add("other", 2, by(4, 3000, &[]), "b", content(5))?;
    case.at_path.push(("b", "other"));
    cases.push(
        case.shows(merged(both, "move", "base", "edit", "b"))
            .shows(whole(&["other"], "other", "b")),
    );
    Ok(cases)
}

fn base_cases() -> Result<Vec<Case>> {
    let mut cases = Vec::new();
    let both: &'static [&'static str] = &["move", "edit"];

    let mut case = Case::move_and_edit("the base is compacted", 2000, 3000)?;
    case.compacted.push("base");
    cases.push(case.shows(whole(both, "edit", "a")));

    let mut case = Case::new("the only way to the base is compacted");
    case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("between", 1, by(1, 1500, &["base"]), "a", content(1))?;
    case.add("move", 1, by(2, 2000, &["between"]), "b", content(1))?;
    case.add("edit", 1, by(3, 3000, &["between"]), "a", content(2))?;
    case.compacted.push("between");
    cases.push(case.shows(whole(both, "edit", "a")));

    // The compacted version no longer orders the common ancestors, so the older
    // one becomes the base through its fast clock.
    let mut case = Case::new("a version between two common ancestors is compacted");
    case.add("older", 1, by(1, 5000, &[]), "z", content(1))?;
    case.add("between", 1, by(1, 1500, &["older"]), "a", content(1))?;
    case.add("newer", 1, by(1, 1000, &["between"]), "a", content(2))?;
    let parents = &["newer", "older"];
    case.add("move", 1, by(2, 2000, parents), "b", content(2))?;
    case.add("edit", 1, by(3, 3000, parents), "a", content(3))?;
    case.compacted.push("between");
    cases.push(case.shows(merged(both, "edit", "older", "edit", "a")));

    for (name, right_ms) in [
        ("concurrent common ancestors are decided by time", 1400),
        ("concurrent common ancestors of one time", 1500),
    ] {
        let mut case = Case::new(name);
        let mut mark = 9;
        loop {
            case.rows.clear();
            case.add("root", 1, by(1, 5000, &[]), "a", content(1))?;
            let left = case.add("left", 1, by(1, 1500, &["root"]), "left", content(1))?;
            let right = by(4, right_ms, &["root"]);
            let right = case.add("right", 1, right, "right", content(mark))?;
            let parents = &["left", "right"];
            case.add("move", 1, by(2, 2000, parents), "final", content(1))?;
            case.add("edit", 1, by(3, 3000, parents), "left", content(2))?;
            // Time decides against the VersionId, and the VersionId alone in a tie.
            if (left > right) == (right_ms == 1500) {
                break;
            }
            mark += 1;
        }
        cases.push(case.shows(merged(both, "edit", "left", "edit", "final")));
    }

    // Compared with the other file, which is newer, both heads would count as
    // edits and the later one would give the content.
    let mut case = Case::new("a parent in another file is not the base");
    case.add("base", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("other", 2, by(4, 1500, &[]), "a", content(4))?;
    let parents = &["base", "other"];
    case.add("keep", 1, by(2, 4000, parents), "a", content(1))?;
    case.add("edit", 1, by(3, 3000, parents), "a", content(2))?;
    cases.push(case.shows(merged(&["keep", "edit"], "keep", "base", "edit", "a")));

    let mut case = Case::new("a common ancestor behind another file does not count");
    case.add("shared", 1, by(1, 1000, &[]), "a", content(1))?;
    case.add("other root", 2, by(4, 1000, &[]), "a", content(4))?;
    let through = by(4, 1500, &["other root", "shared"]);
    case.add("other", 2, through, "a", content(4))?;
    case.add("left root", 1, by(2, 1000, &[]), "a", content(6))?;
    case.add("right root", 1, by(3, 1000, &[]), "a", content(7))?;
    let left = by(2, 2000, &["left root", "other"]);
    case.add("move", 1, left, "b", content(1))?;
    let right = by(3, 3000, &["right root", "other"]);
    case.add("edit", 1, right, "a", content(2))?;
    cases.push(case.shows(whole(both, "edit", "a")));
    Ok(cases)
}

fn content_cases() -> Result<Vec<Case>> {
    let mut cases = Vec::new();
    let both: &'static [&'static str] = &["move", "edit"];
    let plain = pb::ContentBody {
        mtime_epoch_ns: 1,
        content: Some(pb::content_body::Content::Empty(pb::Empty {})),
        ..Default::default()
    };
    // Field 100, one byte long, is unassigned.
    let mut unknown = plain.encode_to_vec();
    unknown.extend_from_slice(&[0xa2, 0x06, 0x01, 0x55]);
    let explicit = pb::ContentBody {
        content_type: Some("application/octet-stream".into()),
        ..plain
    }
    .encode_to_vec();
    for (name, wire) in [
        ("a move that drops an unknown content field", unknown),
        (
            "a move that drops the explicit default content type",
            explicit,
        ),
    ] {
        let mut case = Case::new(name);
        case.add_wire("base", 1, by(1, 1000, &[]), "a", &wire)?;
        case.add("move", 1, by(2, 3000, &["base"]), "b", content(1))?;
        case.add("edit", 1, by(3, 2000, &["base"]), "a", content(2))?;
        cases.push(case.shows(merged(both, "move", "base", "edit", "b")));
    }
    Ok(cases)
}

pub(super) fn shown_presentation_vector() -> Result<Value> {
    let cases = [
        selection_cases()?,
        merge_cases()?,
        base_cases()?,
        content_cases()?,
    ]
    .into_iter()
    .flatten()
    .map(Case::emit)
    .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "name": "shown version and merged presentation",
        "kind": "shown-presentation",
        "step": "7.1",
        "synthetic_master_key_hex": hex(&SYNTHETIC_KEY),
        "cases": cases,
    }))
}

#[test]
fn shown_presentation_cases_match_the_written_expectations() -> Result<()> {
    shown_presentation_vector().map(drop)
}
