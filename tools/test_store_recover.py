"""Store-only recovery regressions with pinned Python dependencies."""

from pathlib import Path
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import recover
from test_recover import bytes_field, varint, device_public_key, synthetic_admission_bundle_field


@unittest.skipUnless(os.environ.get("CIPHERFS_RETIRED_MANIFEST_STORE_FIXTURE_PATH"),
                     "needs the reclaimed manifest fixture")
class RecomputedAnchorSourceTests(unittest.TestCase):
    @staticmethod
    def position(version):
        return (version.id, version.device, version.seq, version.ordinal, version.original_record)

    def recompute(self, store, pages, compacted):
        # Only for the single-writer fixture with one eligible source per ID.
        # A comparison witness is not in general the retained original.
        versions, _ = recover.checkpoint_replay_inputs(store, pages, compacted)
        entries = sum(len(inputs) for kind, inputs in pages if kind == 1)
        self.assertLessEqual(entries, len(versions) + len(compacted))
        self.assertEqual(len({v.device for v in versions.values()}), 1)
        parents = {parent for v in versions.values() for parent in v.parents}
        heads = [v for v in versions.values() if v.id not in parents]
        self.assertEqual(len({v.file_id for v in heads}), len(heads))
        self.assertTrue(any(v.is_tombstone for v in heads))
        return {v.file_id: self.position(v) for v in heads}

    def test_shown_and_manifest_streams_are_independently_required(self):
        root = Path(os.environ["CIPHERFS_RETIRED_MANIFEST_STORE_FIXTURE_PATH"])
        original = recover.open_anchored_checkpoint_snapshot
        checked = set()

        def inspect(store, candidate, votes, carriers, wire, data):
            snapshot = original(store, candidate, votes, carriers, wire, data)
            if not snapshot[5] or checked:
                return snapshot
            keys = {epoch: recover.derive_key(recover.INDEX_KEY, secret)
                    for epoch, secret in store.epoch_keys.items()}
            manifest = recover.verify_anchor_checkpoint_claim(candidate, wire, keys)
            _, head_names = recover.cfspage_list(
                candidate["head_bitmap_pages"], data, store.vault_id,
                keys.get, store.hash_shard_chars)
            manifest_names = []
            for ref_wire in recover.iter_checkpoint_shard_references(
                manifest.bytes(4), store.vault_id, data.get, keys.get,
                hash_shard_chars=store.hash_shard_chars,
            ):
                (kind, _), _, ref = recover._checkpoint_shard_reference(ref_wire)
                if kind == recover.CHECKPOINT_MANIFEST_PAGES:
                    _, _, name = recover._checkpoint_data_reference(ref.bytes(2))
                    manifest_names.append(name)
            streams = {"head_bitmap_pages": head_names, "manifest_shards": manifest_names}
            for names in streams.values():
                self.assertTrue(names)
            self.assertTrue(set(streams["head_bitmap_pages"]).isdisjoint(streams["manifest_shards"]))
            for field, names in streams.items():
                incomplete = data.copy()
                _, (digest, size) = recover.parse_object_name(names[-1])
                del incomplete[recover._checkpoint_data_name(digest, size, store.hash_shard_chars)]
                with self.assertRaisesRegex(recover.FormatError, "is missing"):
                    original(store, candidate, votes, carriers, wire, incomplete)
                checked.add(field)
            again = original(store, candidate, votes, carriers, wire, data)
            self.assertEqual(again[5], snapshot[5])
            for index in (snapshot, again):
                self.assertTrue(all(len(vs) == 1 for vs in index[1].values()))
                self.assertEqual(self.recompute(store, index[0], index[2]),
                                 {f: self.position(vs[0]) for f, vs in index[1].items()})
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            recover.Store(str(root / "store"),
                          recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                          trust_anchor=recover.parse_init_info_trust_anchor(
                              (root / "init-info.json").read_bytes()))
        self.assertEqual(checked, {"head_bitmap_pages", "manifest_shards"})

    def test_sources_before_suffix(self):
        root = Path(os.environ["CIPHERFS_RETIRED_MANIFEST_STORE_FIXTURE_PATH"])
        original = recover.open_anchored_checkpoint_snapshot
        checked = {}

        def inspect(store, candidate, *args):
            snapshot = original(store, candidate, *args)
            pages, heads, compacted = snapshot[:3]
            # Every anchor keeps its checkpoint, so the lower anchors are
            # opened too. The first anchor confirms the retirement and selects
            # nothing; its successor compacts the retired version (F9).
            self.assertEqual(len(compacted), 0 if candidate["height"] == 1 else 1)
            self.assertTrue(all(len(vs) == 1 for vs in heads.values()))
            actual = self.recompute(store, pages, compacted)
            self.assertEqual(actual, {f: self.position(vs[0]) for f, vs in heads.items()})
            checked[candidate["height"]] = len(actual)
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            recover.Store(str(root / "store"),
                          recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                          trust_anchor=recover.parse_init_info_trust_anchor(
                              (root / "init-info.json").read_bytes()))
        self.assertEqual(max(checked), 5)
        # One more shown file per anchor, as the native writer counts them.
        self.assertEqual(checked, {height: height + 2 for height in checked})
        self.assertEqual(checked.get(5), 7)


@unittest.skipUnless(os.environ.get("CIPHERFS_DUPLICATE_ANCHOR_FIXTURE_PATH"),
                     "needs the duplicate-source anchor fixture")
class DuplicateAnchorSourceTests(unittest.TestCase):
    @staticmethod
    def source_order(descriptors):
        pending = {}
        for key, value in descriptors.items():
            author, seq = key[:32], int.from_bytes(key[32:], "big")
            ctx = recover.parse_segment_context(value.bytes(4), author, seq)
            deps = [(dep_author, dep_seq)
                    for dep_author, dep_seq, _ in recover.checkpoint_descriptor_past(author, seq, value)]
            pending[author, seq] = ctx["time_ms"], deps
        order = {}
        while pending:
            ready = [(seal, author, seq) for (author, seq), (seal, deps) in pending.items()
                     if (author, seq - 1) not in pending and all(ref not in pending for ref in deps)]
            if not ready:
                raise AssertionError("cyclic fixture descriptors")
            _, author, seq = min(ready)
            del pending[author, seq]
            order[author, seq] = len(order)
        return order

    def recompute(self, store, pages, compacted):
        # This first cut has no ineligible version writers. Read each original
        # before deduplication so comparison order cannot erase provenance.
        descriptors = recover.checkpoint_descriptors(pages, recover.checkpoint_index_keys(store))
        order = self.source_order(descriptors)
        sources = {}
        for kind, inputs in pages:
            if kind != 1:
                continue
            for key, body, time in inputs:
                entry = recover.validate_protobuf_profile("IndexRecord", body)
                descriptor = descriptors[key[:40]]
                version = recover.StoredVersion.__new__(recover.StoredVersion)
                version.device = key[:32]
                version.seq, version.ordinal = struct.unpack(">QI", key[32:44])
                version.original_record = entry.bytes(1)
                version.time_ms, version.epoch = time, recover.digest(descriptor.message(2))
                version.checkpoint_frontier = recover.checkpoint_descriptor_past(
                    version.device, version.seq, descriptor)
                version.parse_record(master_key=store.master_key())
                if version.id not in compacted:
                    sources.setdefault(version.id, []).append(version)

        def rank(v):
            return (v.time_ms, v.device, v.seq, v.ordinal)

        def before(x, y):
            if x.device == y.device:
                return (x.seq, x.ordinal) < (y.seq, y.ordinal)
            return any(d == x.device and seq >= x.seq for d, seq, _ in y.checkpoint_frontier)

        active = [min(group, key=rank) for group in sources.values()]
        parents = {parent for v in active for parent in v.parents}
        heads = {}
        for v in active:
            if v.id not in parents:
                heads.setdefault(v.file_id, []).append(v)
        shown = {f: recover.select_current(group, before) for f, group in heads.items()}
        repeated = next(v for v in shown.values() if v.path == "repeated")
        witnesses = sources[repeated.id]
        self.assertEqual(len({v.device for v in witnesses}), 2)
        self.assertEqual(repeated.time_ms, min(v.time_ms for v in witnesses))
        fork = next(v for v in shown.values() if v.path == "fork")
        self.assertEqual(len(heads[fork.file_id]), 2)
        self.assertNotIn("late", [v.path for v in shown.values()])
        return heads

    def test_same_compaction_before_and_after_log_collection(self):
        root = Path(os.environ["CIPHERFS_DUPLICATE_ANCHOR_FIXTURE_PATH"])
        key = recover.parse_recovery_key((root / "recovery-key.txt").read_text())
        trust = recover.parse_init_info_trust_anchor((root / "init-info.json").read_bytes())

        def read(directory):
            store = recover.Store(str(root / directory), key, trust_anchor=trust)
            self.assertGreaterEqual(len(store.admitted_anchors), 1)
            _, heads, compacted = store.anchor_compaction[:3]
            self.assertTrue(compacted)
            normalized_heads = {file_id: sorted(ids) for file_id, ids in heads.items()}
            files = {name: (version.id, store.read(version)) for name, version, _ in store.current_files()}
            self.assertEqual(files["document"][1], b"current anchor fixture")
            self.assertEqual(files["late"][1], b"written while dormant")
            return store.admitted_anchors, normalized_heads, compacted, files

        before, after = read("before-gc"), read("store")
        left, right = before[-1], after[-1]
        self.assertEqual(sorted(left.keys() - right.keys()), [])
        self.assertEqual(sorted(right.keys() - left.keys()), [])
        for name in sorted(left):
            self.assertEqual(left[name], right[name], name)
        self.assertEqual(before, after)

    def test_selected_positions_survive_log_collection(self):
        root = Path(os.environ["CIPHERFS_DUPLICATE_ANCHOR_FIXTURE_PATH"])
        original = recover.open_anchored_checkpoint_snapshot
        position = RecomputedAnchorSourceTests.position
        checked = set()

        def inspect(store, candidate, *args):
            snapshot = original(store, candidate, *args)
            pages, heads, compacted = snapshot[:3]
            computed = self.recompute(store, pages, compacted)
            self.assertEqual({f: sorted(position(v) for v in vs) for f, vs in computed.items()},
                             {f: sorted(position(v) for v in vs) for f, vs in heads.items()})
            checked.add(candidate["height"])
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            store = recover.Store(str(root / "store"),
                                  recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                                  trust_anchor=recover.parse_init_info_trust_anchor(
                                      (root / "init-info.json").read_bytes()))
        self.assertIn(1, checked)
        files = {name: v for name, v, _ in store.current_files()}
        self.assertEqual(store.read(files["late"]), b"written while dormant")
        self.assertEqual(store.read(files["repeated"]), b"restorable")


@unittest.skipUnless(os.environ.get("CIPHERFS_RELEASED_ANCHOR_FIXTURE_PATH"),
                     "needs the superseded checkpoint fixture")
class ReleasedAnchorSourceTests(unittest.TestCase):
    def test_historical_position_without_first_checkpoint(self):
        root = Path(os.environ["CIPHERFS_RELEASED_ANCHOR_FIXTURE_PATH"])
        original = recover.open_anchored_checkpoint_snapshot
        position = RecomputedAnchorSourceTests.position
        checked = set()

        def inspect(store, candidate, *args):
            snapshot = original(store, candidate, *args)
            pages, heads, compacted = snapshot[:3]
            versions, _ = recover.checkpoint_replay_inputs(store, pages, compacted)
            self.assertEqual(len(versions), len({v.file_id for v in versions.values()}))
            actual = {v.file_id: position(v) for v in versions.values()}
            self.assertEqual({f: [pos] for f, pos in actual.items()},
                             {f: [position(v) for v in vs] for f, vs in heads.items()})
            survivor = next(v for v in versions.values() if v.path == "survivor")
            descriptor = survivor.device + struct.pack(">Q", survivor.seq)
            # A historical original joins its descriptor, carried once below the base.
            self.assertIn(descriptor, recover.checkpoint_descriptors(pages, recover.checkpoint_index_keys(store)))
            checked.add(candidate["height"])
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            store = recover.Store(str(root / "store"),
                                  recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                                  trust_anchor=recover.parse_init_info_trust_anchor(
                                      (root / "init-info.json").read_bytes()))
        self.assertGreaterEqual(max(checked), 3)
        files = {name: v for name, v, _ in store.current_files()}
        self.assertEqual(store.read(files["survivor"]), b"before release")


@unittest.skipUnless(os.environ.get("CIPHERFS_CROSS_GENERATION_FIXTURE_PATH"),
                     "needs the cross-generation checkpoint fixture")
class CrossGenerationSourceTests(unittest.TestCase):
    # The plain run, and a run whose visible multi-unit version (open fields)
    # fills a contribution to exactly the admission bound.
    FILLS = ("", "-open-fields")

    def test_historical_originals_join_their_carried_descriptors(self):
        base = os.environ["CIPHERFS_CROSS_GENERATION_FIXTURE_PATH"]
        for fill in self.FILLS:
            with self.subTest(fill=fill or "none"):
                self.check_fixture(Path(base + fill), fill)

    def check_fixture(self, root, fill):
        self.assertTrue(root.is_dir(), root)
        original = recover.open_anchored_checkpoint_snapshot
        checked = set()

        def inspect(store, candidate, *args):
            snapshot = original(store, candidate, *args)
            pages, heads, _ = snapshot[:3]
            descriptors = recover.checkpoint_descriptors(pages, recover.checkpoint_index_keys(store))
            for versions in heads.values():
                for version in versions:
                    self.assertIn(version.device + struct.pack(">Q", version.seq), descriptors)
            checked.add(candidate["height"])
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            store = recover.Store(str(root / "store"),
                                  recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                                  trust_anchor=recover.parse_init_info_trust_anchor(
                                      (root / "init-info.json").read_bytes()))
        self.assertGreaterEqual(max(checked), 3)
        files = {name: v for name, v, _ in store.current_files()}
        if fill == "-open-fields":
            shown = files["multi"]
            self.assertEqual(recover.checkpoint_record_contribution_size(
                1, shown.original_record, shown.time_ms),
                recover.CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES)
        self.assertEqual(store.read(files["multi"]), bytes(i * 7 % 251 for i in range(8 * 1024 + 17)))
        self.assertEqual(store.read(files["peer"]), b"depends on the owner")
        self.assertEqual(store.read(files["after-peer"]), b"depends on the peer")


@unittest.skipUnless(os.environ.get("CIPHERFS_SMALL_VAULT_GENERATIONS_FIXTURE_PATH"),
                     "needs the small-vault generations fixture")
class SmallVaultGenerationTests(unittest.TestCase):
    """A third generation recovers, from the store and the rotated recovery
    key alone, what the first two generations wrote."""

    def test_third_generation_reads_what_the_first_two_wrote(self):
        root = Path(os.environ["CIPHERFS_SMALL_VAULT_GENERATIONS_FIXTURE_PATH"])
        expected = json.loads((root / "expected.json").read_bytes())
        # Pages come only from what this store holds: the last anchor dropped
        # the deleted file's pages, and the version that names them again
        # carries them.
        recover.MANIFEST_PAGES.clear()
        store = recover.Store(str(root / "store"),
                              recover.parse_recovery_key((root / "recovery-key.txt").read_text().strip()),
                              trust_anchor=recover.parse_init_info_trust_anchor(
                                  (root / "init-info.json").read_bytes()))
        self.assertEqual(store.partial_reasons, [])
        files = {name: version for name, version, _ in store.current_files()}
        wanted = sorted(path.name for path in (root / "expected").iterdir())
        self.assertEqual(sorted(files), wanted)
        for name in wanted:
            body = (root / "expected" / name).read_bytes()
            self.assertEqual(files[name].content.size, len(body), name)
            self.assertEqual(store.read(files[name]), body, name)
        for name in expected["deleted"]:
            self.assertNotIn(name, files)
        for page in expected["resent_pages"]:
            self.assertIn(bytes.fromhex(page), recover.MANIFEST_PAGES)
        # Every copy keeps its scheme, the one no reader opens included, and
        # no read reported it.
        for name, units in expected["unit_schemes"].items():
            located = [unit.id for unit in files[name].content.units]
            self.assertEqual(len(located), len(units), name)
            for unit, schemes in zip(located, units):
                found = {location[5][0] for location in store.cas.locations[unit]
                         if location[0] not in store.cas.released_paths}
                self.assertEqual(found, set(schemes), name)
        self.assertIn(expected["future_scheme"],
                      {scheme for units in expected["unit_schemes"].values()
                       for schemes in units for scheme in schemes})
        self.assertEqual(store.cas.unsupported_schemes, set())


@unittest.skipUnless(os.environ.get("CIPHERFS_GAP_ANCHOR_FIXTURE_PATH"),
                     "needs the historical ordering fixture")
class GapAnchorSourceTests(unittest.TestCase):
    def test_missing_page_only_predecessor_changes_order(self):
        root = Path(os.environ["CIPHERFS_GAP_ANCHOR_FIXTURE_PATH"])
        missing = json.loads((root / "missing-source.json").read_bytes())
        author = bytes.fromhex(missing["author"])
        gap = author + struct.pack(">Q", missing["seq"])
        original = recover.open_anchored_checkpoint_snapshot
        checked = set()

        def inspect(store, candidate, *args):
            snapshot = original(store, candidate, *args)
            if candidate["height"] < 3:
                return snapshot
            pages, heads, compacted = snapshot[:3]
            descriptors = recover.checkpoint_descriptors(pages, recover.checkpoint_index_keys(store))
            self.assertNotIn(gap, descriptors)
            witnesses = []
            for kind, inputs in pages:
                if kind == recover.CHECKPOINT_MANIFEST_PAGES:
                    continue
                for key, value, time in inputs:
                    self.assertNotEqual(key[:40], gap)
                    if kind != 1:
                        continue
                    entry = recover.validate_protobuf_profile("IndexRecord", value)
                    descriptor = descriptors[key[:40]]
                    v = recover.StoredVersion.__new__(recover.StoredVersion)
                    v.original_record = entry.bytes(1)
                    v.epoch = recover.digest(descriptor.message(2))
                    v.device = key[:32]
                    v.seq, v.ordinal = struct.unpack(">QI", key[32:44])
                    v.time_ms = time
                    ctx = recover.parse_segment_context(descriptor.bytes(4), v.device, v.seq)
                    v.checkpoint_frontier = recover.checkpoint_descriptor_past(
                        v.device, v.seq, descriptor)
                    v.parse_record(master_key=store.master_key())
                    if v.path == "repeated" and v.id not in compacted:
                        witnesses.append((v, ctx["time_ms"]))
            parents = {p for v, _ in witnesses for p in v.parents}
            heads_repeated = [(v, seal) for v, seal in witnesses if v.id not in parents]
            self.assertEqual(len(heads_repeated), 2)
            self.assertEqual(heads_repeated[0][0].id, heads_repeated[1][0].id)
            earlier, later = sorted(heads_repeated, key=lambda pair: pair[1])
            self.assertLess(earlier[1], later[1])
            self.assertTrue(any(d == author and seq == missing["seq"]
                                for d, seq, _ in earlier[0].checkpoint_frontier))
            self.assertFalse(any(d == author and seq >= missing["seq"]
                                 for d, seq, _ in later[0].checkpoint_frontier))
            file_heads = heads[later[0].file_id]
            self.assertEqual(len(file_heads), 1)
            actual = file_heads[0]
            self.assertEqual((actual.device, actual.seq, actual.ordinal, actual.original_record),
                             (later[0].device, later[0].seq, later[0].ordinal, later[0].original_record))
            checked.add(candidate["height"])
            return snapshot

        with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", side_effect=inspect):
            store = recover.Store(str(root / "store"),
                                  recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                                  trust_anchor=recover.parse_init_info_trust_anchor(
                                      (root / "init-info.json").read_bytes()))
        self.assertTrue(checked)
        self.assertNotIn((author, missing["seq"]), store.accepted)


class CoreRegistryTests(unittest.TestCase):
    def test_record_registry_matches_format_and_proto(self):
        root = Path(__file__).resolve().parents[1]
        rust = (root / "src/core/index/records.rs").read_text()
        document = (root / "docs/FORMAT.md").read_text()
        records = document.split("## 7. Records and consensus rules\n", 1)[1].split("### 7.1", 1)[0]
        registries = []
        for name in ("CORE_RECORD_KINDS", "EXTENSION_RECORD_KINDS"):
            match = re.search(r"pub const " + name + r": &\[u32\] = &\[(.*?)\];", rust, re.S)
            self.assertIsNotNone(match, "missing Rust record registry: " + name)
            declared = [int(number) for number in re.findall(r"\d+", match.group(1))]
            registries.append(declared)
        documented = []
        for cell in re.findall(r"^\| `([0-9, .]+)` \|", records, re.M):
            for part in cell.split(","):
                part = part.strip()
                if ".." in part:
                    start, end = map(int, part.split("..", 1))
                    documented.extend(range(start, end + 1))
                else:
                    documented.append(int(part))
        self.assertEqual(sorted(documented), sorted(registries[0] + registries[1]))
        self.assertEqual(set(registries[0]), recover.CORE_RECORD_KINDS)
        proto = (root / "proto/cipherfs.proto").read_text()
        body = proto.split("message IndexRecordBody {", 1)[1].split("\n}\n", 1)[0]
        variants = [int(number) for number in re.findall(r"= (\d+);", body)]
        self.assertFalse(set(registries[0]) & set(registries[1]))
        self.assertEqual(sorted(variants), sorted(registries[0] + registries[1]))
        self.assertLessEqual(len(document.splitlines()), 720)


class AtomicBatchTests(unittest.TestCase):
    def test_manifest_pending_keeps_the_prior_version_with_or_without_a_checkpoint(self):
        author = device_public_key(1)
        master = bytes(32)
        genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master)
        digest = lambda value: b"\x08\x01" + bytes_field(2, value)

        def file_record(key, path, content, parent=None):
            body = b"\x08\x01" + bytes_field(2, key)
            if parent is not None:
                body += bytes_field(3, digest(parent))
            body += bytes_field(4, path) + bytes_field(16, content)
            return bytes_field(1, body)

        def source(seq, record, batch=None):
            return SimpleNamespace(
                device=author, seq=seq, epoch=genesis_epoch, batch=batch,
                prev=bytes([seq - 1]) * 32, identity=bytes([seq]) * 32,
                listed=[], author_list=[], records=[record],
                record_commits=[seq])

        empty = bytes_field(16, b"")
        key = bytes([1]) * 16
        first = source(1, file_record(key, b"kept", empty))
        prior = recover.StoredVersion.from_record(first, 0, master)
        companion = source(2, file_record(bytes([2]) * 16, b"companion", empty), (1, 2))
        unresolved = bytes_field(18, digest(bytes([243]) * 32))
        missing = source(3, file_record(key, b"kept", unresolved, prior.id), (2, 2))
        authority = SimpleNamespace(record_authorized=lambda _: True)
        for cold in (False, True):
            with self.subTest(checkpoint=cold), mock.patch.object(recover, "ACCEPTED_SEGMENTS", None):
                suffix = [companion, missing] if cold else [first, companion, missing]
                store = SimpleNamespace(
                    accepted={(author, entry.seq): entry for entry in suffix},
                    genesis_epoch=genesis_epoch,
                    epoch_keys={genesis_epoch: master},
                    master_key=lambda: master,
                    partial_reasons=[])
                snapshot = ({prior.id: prior}, []) if cold else None
                _, _, pending = recover.project_store_version_records(
                    store, store.accepted, authority, snapshot=snapshot)
                self.assertEqual(pending[:2], (author, 3))
                self.assertIsInstance(pending[2], recover.MissingManifestPage)
                recover.defer_store_manifest_source(store, *pending[:2])
                versions, _, pending = recover.project_store_version_records(
                    store, store.accepted, authority, snapshot=snapshot)
                self.assertIsNone(pending)
                self.assertEqual(list(versions), [prior.id])
                self.assertEqual(versions[prior.id].content.units, [])
                self.assertIn("manifest page pending", store.partial_reasons[0])

    def test_declared_missing_parts_do_not_allocate_or_report_absent_positions(self):
        author = device_public_key(1)
        first = SimpleNamespace(device=author, seq=1, batch=None, listed=[],
                                author_list=[], prev=None, identity=bytes([1]) * 32)
        part = SimpleNamespace(device=author, seq=2, batch=(1, 0xffffffff),
                               listed=[], author_list=[], prev=first.identity,
                               identity=bytes([2]) * 32)
        reasons = []
        def bounded_range(*args):
            result = range(*args)
            self.assertLess(len(result), 100_000, "allocated by declared missing batch count")
            return result
        with mock.patch.object(recover, "range", bounded_range, create=True):
            visible = recover.complete_core_batches({(author, 1): first, (author, 2): part}, reasons)
        self.assertEqual(visible, {(author, 1): first})
        self.assertIn("incomplete atomic batch", " ".join(reasons))
        self.assertLess(len(" ".join(reasons)), 1024)

    def test_incomplete_or_corrupt_groups_hide_dependent_history(self):
        author, other = device_public_key(1), device_public_key(2)
        def segment(device, seq, batch=None, deps=()):
            return SimpleNamespace(device=device, seq=seq, batch=batch,
                                   carries_authority=False,
                                   listed=list(deps), author_list=list(deps),
                                   prev=bytes([seq - 1]) * 32,
                                   identity=bytes([seq]) * 32)
        first = segment(author, 1)
        part1 = segment(author, 2, (1, 3))
        part2 = segment(author, 3, (2, 3))
        part3 = segment(author, 4, (3, 3))
        dependent = segment(other, 1, deps=[(author, 2, part1.identity)])
        for name, parts in (
            ("missing last", [part1, part2]),
            ("missing middle", [part1, part3]),
            ("wrong count", [part1, segment(author, 3, (2, 4)), part3]),
            ("ordinary interruption", [part1, segment(author, 3), part3]),
        ):
            with self.subTest(case=name):
                received = {(s.device, s.seq): s for s in [first, *parts, dependent]}
                reasons = []
                visible = recover.complete_core_batches(received, reasons)
                self.assertEqual(set(visible), {(author, 1)})
                self.assertTrue(reasons)
        received = {(s.device, s.seq): s for s in [first, part1, part2, part3, dependent]}
        reasons = []
        self.assertEqual(recover.complete_core_batches(received, reasons), received)
        self.assertEqual(reasons, [])


class StoreRoleReplayTests(unittest.TestCase):
    """Exercise the history and archive projections with authenticated source facts."""

    vault_id = bytes([7]) * 16
    master_key = bytes(32)
    genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master_key)

    @classmethod
    def member(cls, device, sponsor, access_role):
        xwing = (b"\x08" + varint(recover.PUBLIC_KEY_X_WING)
                 + bytes_field(2, recover.XWingPrivateKey(bytes([4]) * 32).public))
        epoch_digest = b"\x08\x01" + bytes_field(2, cls.genesis_epoch)
        return (bytes_field(1, device)
                + bytes_field(2, sponsor)
                + bytes_field(3, xwing)
                + b"\x20" + varint(access_role)
                + b"\x28\x01"
                + bytes_field(6, b"device")
                + bytes_field(7, b"default")
                + b"\x40\x01"
                + bytes_field(10, epoch_digest)
                + synthetic_admission_bundle_field())

    def signed_source(self, seed, records, seq=1, prev=None):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        device = signer.public_key().public_bytes_raw()
        nonce = bytes([seed, seq]) + bytes(22)
        digest_wire = lambda value: b"\x08\x01" + bytes_field(2, value)
        parent = self.genesis
        reference = bytes_field(1, parent.device) + b"\x10\x01" + bytes_field(3, digest_wire(parent.identity))
        authority_parent = (bytes_field(1, parent.device) + b"\x10\x01\x18\x01"
                            + bytes_field(4, digest_wire(parent.identity)))
        carries = any(tag in recover.CHECKPOINT_MEMBERSHIP_RECORD_TAGS for tag, _ in records)
        authority = bytes_field(2, authority_parent) + (b"\x18\x01" if carries else b"")
        context = (
            (bytes_field(1, digest_wire(prev)) if prev is not None else b"")
            + b"\x10\x02"
            + bytes_field(4, digest_wire(parent.identity))
            + bytes_field(5, reference)
            + bytes_field(6, authority)
        )
        payload = bytes_field(1, context)
        for tag, value in records:
            payload += bytes_field(2, bytes_field(1, bytes_field(tag, value)) + b"\x10\x02")
        header = (recover.SEGMENT_MAGIC + struct.pack(">I", 1) + self.vault_id
                  + struct.pack(">I", 1) + device
                  + struct.pack(">QIII", seq, 1, 40, 1) + self.genesis_epoch
                  + struct.pack(">I", 1) + nonce)
        index_key = recover.derive_key(recover.INDEX_KEY, self.master_key)
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            payload, header[:120], nonce, index_key)
        signed = header + ciphertext
        return recover.open_core_segment(signed + signer.sign(signed), {self.genesis_epoch: index_key})

    def setUp(self):
        self.admin, self.reader, self.writer = (device_public_key(seed) for seed in (1, 2, 3))
        self.good_policy = b"\x10" + varint(9 * recover.DAY_MS)
        self.good_retention = b"\x20\x08"
        genesis_records = [
            (16, b""), (17, self.member(self.admin, self.admin, 3)),
            (17, self.member(self.reader, self.admin, 2)),
            (17, self.member(self.writer, self.admin, 1)),
            (64, self.good_policy), (65, self.good_retention),
        ]
        genesis_wire = [bytes_field(tag, value) for tag, value in genesis_records]
        self.genesis = SimpleNamespace(device=self.admin, seq=1, batch=None, prev=None,
            epoch=self.genesis_epoch, time_ms=1, identity=recover.blake3_hash(b"".join(genesis_wire)),
            base_anchor=b"", listed=[], author_list=[], records=genesis_wire,
            record_commits=[1 for _ in genesis_wire],
            carries_authority=True, authority_context=(1, None, ()), authority_listed=(1, None, ()))
        # Sources signed against the genesis restore an empty base cut.
        recover.register_genesis_anchor(self.genesis.identity, self.admin)
        version = b"\x08\x02" + bytes_field(2, b"from-reader") + bytes_field(18, b"")
        digest_wire = lambda value: b"\x08\x01" + bytes_field(2, value)
        unit = bytes_field(1, digest_wire(bytes([5]) * 32)) + b"\x18\x40"
        group = b"\x08\x01" + bytes_field(2, digest_wire(self.genesis_epoch)) + bytes_field(4, unit)
        locator = b"\x08\x01" + bytes_field(2, digest_wire(bytes([4]) * 32)) + b"\x18\x40" + bytes_field(4, group)
        self.read_only = self.signed_source(2, [(1, version), (2, locator)], seq=1)
        self.read_only_policy = self.signed_source(
            2, [(64, b"\x10" + varint(recover.DAY_MS))], seq=2, prev=self.read_only.identity)
        self.read_write = self.signed_source(3, [(64, b"\x10" + varint(recover.DAY_MS)), (65, b"\x20\x01")], seq=1)
        originals = [self.genesis, self.read_only, self.read_only_policy, self.read_write]
        tips = sorted((self.genesis, self.read_only_policy, self.read_write), key=lambda s: s.device)
        self.sources = {(source.device, source.seq): source for source in originals}
        self.store = recover.Store.__new__(recover.Store)
        self.store.vault_id = self.vault_id
        self.store.genesis = (self.vault_id, self.admin, self.genesis.identity)
        self.store.genesis_epoch = self.genesis_epoch
        self.store.accepted = self.sources
        self.store.epoch_keys = {self.genesis_epoch: self.master_key}
        self.store.sequence_shard_digits = 13
        self.candidate = {
            "vault_id": self.vault_id,
            "frontier": [(source.device, source.seq, source.identity) for source in tips],
            "authority_tips": [(source.device, 1, source.seq, source.identity) for source in tips],
        }

    def test_full_history_ignores_read_only_data_and_non_admin_policies(self):
        authority = recover.CoreStoreAuthority(self.store)
        self.assertTrue(authority.authorized(self.reader, 1), "the carrier remains accepted")
        self.assertEqual(authority.claim_notice_ms(), 9 * recover.DAY_MS)
        self.assertTrue(authority.can_rotate_epoch(self.writer))
        self.assertFalse(authority.can_rotate_epoch(self.reader))
        self.assertEqual(recover.project_store_version_records(self.store, self.sources, authority),
                         ({}, [], None))
        locations = {}
        active, _, policies, _, _ = recover.anchor_retirement_cut(
            self.store, self.candidate, locations)
        self.assertEqual(active, {})
        self.assertEqual(locations, {})
        self.assertEqual([(event.device, policy.original) for event, policy in policies],
                         [(self.admin, self.good_retention)])

    def test_checkpoint_archive_ignores_read_only_data_and_non_admin_policies(self):
        _, _, authority = recover.anchor_archived_cut_facts(self.store, self.candidate, self.sources)
        self.assertTrue(authority.authorized(self.reader, 1), "the carrier remains accepted")
        self.assertEqual(authority.claim_notice_ms(), 9 * recover.DAY_MS)
        # Retention is a core authority event evaluated against the reconstructed cut.
        policies = []
        for source in self.sources.values():
            for ordinal, original in enumerate(source.records):
                record = recover.Message(original)
                if record.has(65):
                    event = recover.CoreAuthorityEvent(source, ordinal, 65, record.message(65))
                    if authority.management_at(event):
                        policies.append(event.value.original)
        self.assertEqual(policies, [self.good_retention])
        # A contribution holds its original record and commit time; source context
        # comes from the shared segment descriptor.
        source = self.read_only
        position = self.reader + struct.pack(">Q", source.seq)
        descriptor = recover.checkpoint_segment_input(
            source.wire, source.payload, source.device, source.seq, source.epoch)
        pages = [(3, [(position, descriptor, 0)])]
        for kind, ordinal in ((1, 0), (2, 1)):
            pages.append((kind, [(position + struct.pack(">I", ordinal),
                                  recover.checkpoint_record_value(source.records[ordinal], 2), 2)]))
        self.assertEqual(recover.checkpoint_replay_inputs(self.store, pages, set(), authority),
                         ({}, []))


class MalformedBatchStoreTests(unittest.TestCase):
    """Exercise the real signed-store decode loop with bounded hostile suffixes."""
    @classmethod
    def setUpClass(cls):
        cls.fixture = Path(__file__).resolve().parents[1] / "tests/core/vector-vault"
        cls.recovery_key = recover.parse_recovery_key((cls.fixture / "recovery-key.txt").read_text())
        with contextlib.redirect_stderr(io.StringIO()):
            cls.baseline = recover.Store(str(cls.fixture / "volume"), cls.recovery_key)

    def segment(self, seq, prev, batch):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x61]) * 32)
        device = signer.public_key().public_bytes_raw()
        digest_wire = lambda value: b"\x08\x01" + bytes_field(2, value)
        nonce = seq.to_bytes(24, "big")
        header = (recover.SEGMENT_MAGIC + struct.pack(">I", 1) + self.baseline.vault_id
                  + struct.pack(">I", 1) + device
                  + struct.pack(">QIII", seq, 1, 40, 1) + self.baseline.genesis_epoch
                  + struct.pack(">I", 1) + nonce)
        context = b""
        if prev is not None:
            context += bytes_field(1, digest_wire(prev))
        if batch is not None:
            part, count = batch
            batch_body = (b"\x08" + varint(part) if part else b"") + (b"\x10" + varint(count) if count else b"")
            context += bytes_field(3, batch_body)
        context += bytes_field(4, digest_wire(self.baseline.genesis[2]))
        payload = bytes_field(1, context)
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            payload, header[:120], nonce, recover.derive_key(recover.INDEX_KEY,
                                                     self.baseline.master_key()))
        signed = header + ciphertext
        return device, signed + signer.sign(signed)

    def check_suffix(self, batch, reason):
        device, first = self.segment(1, None, batch)
        _, second = self.segment(2, recover.blake3_hash(first), None)
        container = (recover.CONTAINER_HEADER + struct.pack(">I", len(first)) + first
                     + struct.pack(">I", len(second)) + second)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "store"
            shutil.copytree(self.fixture / "volume", root)
            tail = root / "i" / recover.base32(device) / "0000000000000" / ".open-0000000000000001"
            tail.parent.mkdir(parents=True)
            tail.write_bytes(container)
            def bounded_range(*args):
                result = range(*args)
                self.assertLess(len(result), 100_000, "allocated by declared missing batch count")
                return result
            with mock.patch.object(recover, "range", bounded_range, create=True), \
                    contextlib.redirect_stderr(io.StringIO()):
                store = recover.Store(str(root), self.recovery_key)
        self.assertEqual(set(store.versions), set(self.baseline.versions))
        self.assertEqual(set(store.accepted), set(self.baseline.accepted))
        self.assertIn(reason, " ".join(store.partial_reasons))

    def test_malformed_first_part_discards_pending_snapshot_suffix(self):
        self.check_suffix((0, 2), "corrupt atomic batch")

    def test_huge_declared_count_stays_bounded_and_reports_corrupt_successor(self):
        self.check_suffix((1, 0xffffffff), "corrupt atomic batch")

    def test_batch_count_and_final_sequence_fit_their_wire_widths(self):
        keys = {self.baseline.genesis_epoch: recover.derive_key(recover.INDEX_KEY,
                                              self.baseline.master_key())}
        for seq, batch, reason in (
            (1, (1, 1 << 32), "protobuf uint32 exceeds its wire width"),
            (0xffffffffffffffff, (1, 2), "invalid signed batch position"),
        ):
            with self.subTest(seq=seq, batch=batch):
                _, wire = self.segment(seq, bytes(32) if seq > 1 else None, batch)
                with self.assertRaisesRegex(recover.FormatError, reason):
                    recover.open_core_segment(wire, keys)
        _, wire = self.segment(0xffffffffffffffff, bytes(32), (2, 2))
        self.assertEqual(recover.open_core_segment(wire, keys).batch, (2, 2))


@unittest.skipUnless(os.environ.get("CIPHERFS_BATCH_STORE_FIXTURE_PATH"),
                     "requires the native signed batch store fixture")
class SignedAtomicStoreTests(unittest.TestCase):
    def test_directory_move_applies_only_with_all_signed_parts(self):
        fixture = Path(os.environ["CIPHERFS_BATCH_STORE_FIXTURE_PATH"])
        expected = {}
        for case, source in (("complete", "new-tree"),
                             ("missing-last", "old-tree"),
                             ("missing-middle", "old-tree"),
                             ("wrong-id", "old-tree"),
                             ("ordinary-successor", "old-tree")):
            expected[case] = {path.relative_to(fixture / source): path.read_bytes()
                              for path in (fixture / source).rglob("*") if path.is_file()}
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        for reader in ("recover.py", "recover_stream.py"):
            for case in expected:
                with self.subTest(reader=reader, case=case), tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary) / "out"
                    completed = subprocess.run([
                        sys.executable, str(Path(__file__).with_name(reader)), "export-store",
                        str(fixture / case / "store"), str(output), "--trust-anchor",
                        str(fixture / "init-info.json"),
                    ], env=environment, capture_output=True, text=True, check=False)
                    self.assertEqual(completed.returncode == 0, case == "complete", completed.stderr)
                    report = output / "missing.json"
                    self.assertEqual(report.exists(), case != "complete")
                    if case in ("wrong-id", "ordinary-successor"):
                        self.assertIn("corrupt", report.read_text())
                    actual = {path.relative_to(output): path.read_bytes()
                              for path in output.rglob("*") if path.is_file() and path != report}
                    self.assertEqual(actual, expected[case])


class CheckpointDescriptorTests(unittest.TestCase):
    def test_checkpoint_descriptor_coverage_starts_above_each_author_base(self):
        first, second, digest = device_public_key(1), device_public_key(2), bytes([2]) * 32
        frontier = [(first, 4, digest), (second, 1, digest)]
        base = [(first, 3, digest)]
        typed_digest = lambda value: b"\x08\x01" + bytes_field(2, value)

        def item(author, sequence, identity=digest):
            body = (bytes_field(1, typed_digest(identity))
                    + bytes_field(2, typed_digest(bytes([3]) * 32))
                    + b"\x18\x01"
                    + b"\x28\x01"
                    + b"\x30" + varint(recover.MIN_SIGNED_OBJECT_BYTES))
            return author + struct.pack(">Q", sequence), body, 0

        exact = [item(first, 4), item(second, 1)]
        recover.verify_checkpoint_descriptor_coverage(frontier, base, [(3, exact)])
        for unreferenced in (item(first, 3), item(first, 2)):
            with self.subTest(seq=struct.unpack(">Q", unreferenced[0][32:])[0]), \
                    self.assertRaisesRegex(recover.FormatError, "at or below base has no record contribution"):
                recover.verify_checkpoint_descriptor_coverage(
                    frontier, base, [(3, [unreferenced, *exact])])
        with self.assertRaisesRegex(recover.FormatError, "coverage differs"):
            recover.verify_checkpoint_descriptor_coverage(frontier, base, [(3, exact[1:])])
        referenced_base = [(1, [(first + struct.pack(">QI", 3, 0), b"", 0)])]
        recover.verify_checkpoint_descriptor_coverage(
            frontier, base, [(3, [item(first, 3), *exact]), *referenced_base])
        with self.assertRaisesRegex(recover.FormatError, "differs from its base"):
            recover.verify_checkpoint_descriptor_coverage(
                frontier, base, [(3, [item(first, 3, bytes(32)), *exact]), *referenced_base])


@unittest.skipUnless(os.environ.get("CIPHERFS_COMPACTION_STORE_FIXTURE_PATH"),
                     "requires the native compacted store fixture")
class CompactedStoreTests(unittest.TestCase):
    def test_both_readers_export_the_reopened_compacted_file(self):
        fixture = Path(os.environ["CIPHERFS_COMPACTION_STORE_FIXTURE_PATH"])
        expected = (fixture / "plaintext/fragmented.bin").read_bytes()
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        for reader in ("recover.py", "recover_stream.py"):
            with self.subTest(reader=reader), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "out"
                completed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name(reader)), "export-store",
                    str(fixture / "store"), str(output), "--trust-anchor",
                    str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual([path.relative_to(output) for path in output.rglob("*") if path.is_file()],
                                 [Path("fragmented.bin")])
                self.assertEqual((output / "fragmented.bin").read_bytes(), expected)


class CoreSegmentTests(unittest.TestCase):
    def test_store_reader_uses_schema_derived_typed_message_profiles(self):
        import json

        corpus = json.loads((Path(__file__).resolve().parents[1] /
                             "tests/core/format-vectors/protobuf-profile.json").read_text())
        for case in corpus["typed_messages"]:
            with self.subTest(case=case["name"]):
                if case["valid"]:
                    recover.validate_protobuf_profile(case["message"], bytes.fromhex(case["wire"]))
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.validate_protobuf_profile(case["message"], bytes.fromhex(case["wire"]))

    def carrier(self, record_body, committed_epoch_ms=None, payload_suffix=b"",
                carries_authority=None):
        directory = Path(__file__).resolve().parents[1] / "tests/core/vectors"
        wire, key = (directory / "segment.cfs").read_bytes(), bytes([0x72]) * 32
        original = recover.Message(recover.aead_open(1, key, wire[120:144], wire[144:-64], wire[:120]))
        context_wire = original.bytes(1)
        ctx = recover.Message(context_wire)
        sealed_ms = ctx.uint(2)
        if carries_authority is None and record_body is not None:
            try:
                carries_authority = bool(
                    set(recover.Message(record_body).fields) & recover.CHECKPOINT_MEMBERSHIP_RECORD_TAGS)
            except recover.FormatError:
                carries_authority = False
        if carries_authority:
            context_wire = context_wire + bytes_field(6, b"\x18\x01")
        payload = bytes_field(1, context_wire)
        if record_body is not None:
            commit_ms = sealed_ms if committed_epoch_ms is None else committed_epoch_ms
            record = bytes_field(1, record_body) + (b"\x10" + varint(commit_ms) if commit_ms else b"")
            payload += bytes_field(2, record)
        payload += payload_suffix
        encrypted = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            payload, wire[:120], wire[120:144], key)
        signed = wire[:144] + encrypted
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x61]) * 32)
        return signed + signer.sign(signed), {wire[84:116]: key}

    def test_signed_payload_rejects_duplicate_unused_known_fields(self):
        wire, keys = self.carrier(None, payload_suffix=bytes_field(1, b""))
        for reader in (recover.open_core_segment, recover.open_segment):
            with self.subTest(reader=reader.__name__), self.assertRaisesRegex(
                    recover.FormatError, "repeated singular protobuf field 1"):
                reader(wire, keys)

    def test_included_extension_body_is_preserved_without_decoding(self):
        body = bytes_field(96, bytes_field(120, b"opaque open extension"))
        wire, keys = self.carrier(body)
        self.assertEqual(recover.open_core_segment(wire, keys).records, [body])

    def test_unassigned_and_multivariant_records_are_rejected(self):
        for body in (bytes_field(22, b""), bytes_field(26, b""), bytes_field(27, b""),
                     bytes_field(99, b"") + bytes_field(100, b"")):
            wire, keys = self.carrier(body)
            with self.assertRaises(recover.FormatError):
                recover.open_core_segment(wire, keys)

    def test_signature_and_commit_time_are_authenticated(self):
        wire, keys = self.carrier(bytes_field(65, b""), committed_epoch_ms=(1 << 63))
        with self.assertRaisesRegex(recover.FormatError, "record commit time exceeds publication time"):
            recover.open_core_segment(wire, keys)
        wire, keys = self.carrier(bytes_field(65, b""))
        with self.assertRaises(recover.FormatError):
            recover.open_core_segment(wire[:-1] + bytes([wire[-1] ^ 1]), keys)

    def test_authenticated_future_header_is_distinct_from_corrupt_current_header(self):
        original, keys = self.carrier(bytes_field(96, b""))
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x61]) * 32)

        def signed_header(format_id, aead_id, hash_id):
            wire = bytearray(original)
            struct.pack_into(">I", wire, 8, format_id)
            struct.pack_into(">I", wire, 80, hash_id)
            struct.pack_into(">I", wire, 116, aead_id)
            wire[-64:] = signer.sign(wire[:-64])
            return bytes(wire)

        future = signed_header(2, 99, 99)
        for reader in (recover.open_core_segment, recover.open_segment):
            for available_keys in (keys, {}):
                with self.subTest(reader=reader.__name__, has_key=bool(available_keys)), \
                        self.assertRaises(recover.UnsupportedSegment) as caught:
                    reader(future, available_keys)
                self.assertEqual((caught.exception.format_id, caught.exception.aead_id,
                                  caught.exception.epoch_hash_id), (2, 99, 99))

        bad_signature = future[:-1] + bytes([future[-1] ^ 1])
        for reader in (recover.open_core_segment, recover.open_segment):
            with self.subTest(reader=reader.__name__), self.assertRaisesRegex(
                    recover.FormatError, "invalid Ed25519 signature"):
                reader(bad_signature, keys)

        for aead_id, hash_id in ((99, 1), (1, 99)):
            unsupported = signed_header(1, aead_id, hash_id)
            for reader in (recover.open_core_segment, recover.open_segment):
                with self.subTest(reader=reader.__name__, aead=aead_id, hash=hash_id):
                    with self.assertRaisesRegex(recover.UnsupportedVersion, "unsupported segment"):
                        reader(unsupported, keys)

        for aead_id, hash_id in ((0, 1), (1, 0)):
            malformed = signed_header(1, aead_id, hash_id)
            for reader in (recover.open_core_segment, recover.open_segment):
                with self.subTest(reader=reader.__name__, aead=aead_id, hash=hash_id):
                    with self.assertRaisesRegex(recover.FormatError, "zero epoch hash or AEAD algorithm") as err:
                        reader(malformed, keys)
                    self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)

    def test_upgrade_barrier_keeps_supported_prefix_and_unrelated_authors(self):
        author, unrelated = bytes([1]) * 32, bytes([2]) * 32
        pending = {(author, 2): "future", (author, 3): "later", (unrelated, 1): "other"}
        received = {(author, 1): "prefix", (author, 2): "future", (unrelated, 1): "other"}
        recover.block_author_suffix(pending, received, author, 2)
        self.assertEqual(pending, {(unrelated, 1): "other"})
        self.assertEqual(received, {(author, 1): "prefix", (unrelated, 1): "other"})

    def test_frozen_future_segment_preserves_full_store_prefix_and_other_author(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/authenticated-store-baseline"
        segment_path = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/authenticated-future-segment.hex"
        wire = bytes.fromhex(segment_path.read_text().strip())
        author, seq = wire[32:64], struct.unpack_from(">Q", wire, 64)[0]
        self.assertEqual((seq, struct.unpack_from(">I", wire, 8)[0],
                          struct.unpack_from(">I", wire, 80)[0],
                          struct.unpack_from(">I", wire, 116)[0]), (9, 2, 99, 99))
        recovery_key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "volume"
            shutil.copytree(fixture / "volume", root)
            tail = root / "i" / recover.base32(author) / "0000000000000" / ".open-0000000000000001"
            with tail.open("ab") as handle:
                handle.write(struct.pack(">I", len(wire)) + wire)
            with contextlib.redirect_stderr(io.StringIO()):
                store = recover.Store(str(root), recovery_key)

        authors = {device: max(position for candidate, position in store.accepted if candidate == device)
                   for device in store.members}
        # The baseline's other author is the one its own open container names.
        others = [recover.unbase32(path.name, 32) for path in (fixture / "volume" / "i").iterdir()]
        self.assertEqual(authors, {author: 8, next(other for other in others if other != author): 4})
        self.assertTrue(any("authenticated unsupported segment format 2" in reason
                            for reason in store.partial_reasons))

    def test_signed_malformed_version_store_keeps_partial_status_and_namespace(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/authenticated-store-baseline"
        recovery_key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        cases = (
            ("authenticated-malformed-version-segment.hex",
             "corrupt segment header",
             ("multiple protobuf oneof branches", "out-of-order protobuf field", "carries_authority disagrees")),
            ("authenticated-oversized-namespace-segment.hex",
             "corrupt segment header",
             ("unknown namespace kind", "out-of-order protobuf field", "carries_authority disagrees")),
        )
        for filename, partial_text, error_texts in cases:
            with self.subTest(fixture=filename), tempfile.TemporaryDirectory() as temporary:
                segment_path = Path(__file__).resolve().parents[1] / "tests/sync/fixtures" / filename
                wire = bytes.fromhex(segment_path.read_text().strip())
                author, seq = wire[32:64], struct.unpack_from(">Q", wire, 64)[0]
                self.assertEqual(seq, 9)
                root = Path(temporary) / "volume"
                shutil.copytree(fixture / "volume", root)
                tail = root / "i" / recover.base32(author) / "0000000000000" / ".open-0000000000000001"
                with tail.open("ab") as handle:
                    handle.write(struct.pack(">I", len(wire)) + wire)
                with contextlib.redirect_stderr(io.StringIO()):
                    store = recover.Store(str(root), recovery_key)

                authors = {device: max(position for candidate, position in store.accepted if candidate == device)
                           for device in store.members}
                others = [recover.unbase32(path.name, 32)
                          for path in (fixture / "volume" / "i").iterdir()]
                self.assertEqual(authors, {author: 8, next(other for other in others if other != author): 4})
                self.assertTrue(any(partial_text in reason and any(text in reason for text in error_texts)
                                    for reason in store.partial_reasons), store.partial_reasons)
                self.assertEqual([path for path, _, _ in store.current_files()],
                                 ["from-b.txt", "shared/readme.txt"])

    def test_signed_malformed_version_originals_match_the_shared_corpus(self):
        import json

        corpus = json.loads((Path(__file__).resolve().parents[1] /
                             "tests/core/format-vectors/protobuf-profile.json").read_text())
        for case in corpus["signed_version_originals"]:
            wire = bytes.fromhex(case["signed_segment_hex"])
            keys = {wire[84:116]: bytes([0x72]) * 32}
            with self.subTest(case=case["name"]):
                with self.assertRaises(recover.FormatError):
                    segment = recover.open_core_segment(wire, keys)
                    recover.StoredVersion.from_record(segment, 0, bytes([0x72]) * 32)

    def test_member_declarations_are_critical_and_independent_of_storage_role(self):
        device = device_public_key(1)
        public_key = recover.XWingPrivateKey(bytes([2]) * 32).public
        prefix = (bytes_field(1, device)
                  + bytes_field(2, device)
                  + bytes_field(3, b"\x08" + varint(recover.PUBLIC_KEY_X_WING) + bytes_field(2, public_key)))
        suffix = b"\x40\x01" + bytes_field(10, b"\x08\x01" + bytes_field(2, bytes([9]) * 32))
        for storage_role in (1, 2):
            role_wire = b"\x28" + varint(storage_role)
            for access_role in (1, 2, 3):
                value = (prefix + b"\x20" + varint(access_role) + role_wire
                         + bytes_field(7, "owner/é".encode()) + suffix)
                recover.check_core_record(17, recover.Message(value))
            for label, role in ((b"", 1), (b"x" * 1025, 1), (b"owner", 0), (b"owner", 4)):
                access_wire = b"\x20" + varint(role) if role else b""
                label_wire = bytes_field(7, label) if label else b""
                value = prefix + access_wire + role_wire + label_wire + suffix
                with self.assertRaises(recover.FormatError):
                    recover.check_core_record(17, recover.Message(value))

    def test_recovery_enrollment_declarations_cannot_be_reused(self):
        import json
        from types import SimpleNamespace
        root = Path(__file__).resolve().parents[1]
        checks = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())["checks"]
        check = next(check for check in checks if check["kind"] == "member-declarations")
        member = recover.Message(recover.Message(bytes.fromhex(check["member_record_hex"])).bytes(17))
        body = recover.Message(bytes.fromhex(check["enrollment_body_hex"]))
        store = recover.Store.__new__(recover.Store)
        store.vault_id = body.bytes(1)
        store.recovery_verifiers = {recover.digest(member.message(10)): bytes.fromhex(check["recovery_verifier_hex"])}
        source = SimpleNamespace(seq=1, device=recover.device_id_bytes(member.bytes(1)))
        self.assertTrue(store.self_admission(member, source))

        def rebuild_member(overrides):
            out = bytearray()
            for tag, values in sorted(member.fields.items()):
                if tag in overrides:
                    out += overrides[tag]
                else:
                    for kind, value in values:
                        out += bytes_field(tag, value) if kind == 2 else varint(tag << 3) + varint(value)
            return bytes(out)

        for changed in (rebuild_member({7: bytes_field(7, b"other-" + member.text(7).encode())}),
                        rebuild_member({4: b"\x20\x01"})):
            with self.assertRaisesRegex(recover.FormatError, "differs from member"):
                store.self_admission(recover.Message(changed), source)

    def test_unknown_critical_role_is_not_a_skippable_extension(self):
        for role in (0, 3, 99):
            body = bytes_field(18, b"\x10" + varint(role))
            wire, keys = self.carrier(body)
            with self.assertRaisesRegex(recover.FormatError, "role"):
                recover.open_core_segment(wire, keys)


class FormatPolishTests(unittest.TestCase):
    """Authenticated full-reader regressions for interpreted record bodies."""

    def signed_record(self, body, carries_authority=None):
        return CoreSegmentTests().carrier(body, carries_authority=carries_authority)

    def test_signed_segment_rejects_duplicate_pack_unit_length(self):
        digest = b"\x08\x01" + bytes_field(2, bytes([7]) * 32)
        pack_header = b"\x08\x01" + bytes_field(2, digest) + b"\x18\x29"
        group = lambda unit: b"\x08\x01" + bytes_field(2, digest) + bytes_field(4, unit)
        unit = bytes_field(1, digest) + b"\x18\x29\x18\x29"
        locator = pack_header + bytes_field(4, group(unit))
        wire, keys = self.signed_record(bytes_field(2, locator))
        with self.assertRaisesRegex(recover.FormatError, "repeated singular"):
            recover.open_segment(wire, keys)
        valid_unit = bytes_field(1, digest) + b"\x18\x29"
        valid_locator = pack_header + bytes_field(4, group(valid_unit))
        wire, keys = self.signed_record(bytes_field(2, valid_locator))
        recover.open_segment(wire, keys)

    def test_signed_version_rejects_boolean_two(self):
        def body(executable):
            content = b"\x10" + varint(executable) + bytes_field(16, b"")
            return b"\x08\x02" + bytes_field(2, b"file") + bytes_field(16, content)

        def signed_version(executable):
            original = body(executable)
            return self.signed_record(bytes_field(1, original))

        wire, keys = signed_version(2)
        with self.assertRaisesRegex(recover.FormatError, "boolean"):
            recover.open_segment(wire, keys)
        wire, keys = signed_version(1)
        recover.open_segment(wire, keys)

    def test_signed_vault_policy_rejects_durations_out_of_range(self):
        policy = b"\x10" + varint(recover.MAX_POLICY_DURATION_MS + 1)
        wire, keys = self.signed_record(bytes_field(64, policy), carries_authority=True)
        with self.assertRaisesRegex(recover.FormatError, "recovery notice duration"):
            recover.open_segment(wire, keys)
        policy = b"\x10" + varint(recover.DAY_MS)
        wire, keys = self.signed_record(bytes_field(64, policy), carries_authority=True)
        recover.open_segment(wire, keys)


@unittest.skipUnless(os.environ.get("CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"), "needs the Rust anchor fixture")
class AnchorStoreRecoveryTests(unittest.TestCase):
    def test_finalized_retirement_anchor_exports_complete_store(self):
        fixture = Path(os.environ["CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        self.assertEqual(store.partial_reasons, [])
        self.assertTrue(store.admitted_anchors, "the real three-device store must admit its anchor")
        self.assertTrue(store.closed_positions, "the offline member must have a closed position")
        self.assertTrue(any(author in store.closed_positions and seq > store.closed_positions[author][1]
                            for author, seq in store.anchor_evidence), "fixture must include a closed suffix")
        files = store.current_files()
        self.assertEqual([item[0] for item in files], ["document", "late"])
        self.assertEqual(store.read(files[0][1]), b"current anchor fixture")
        self.assertEqual(store.read(files[1][1]), b"written while dormant")
        returned = [(closed, store.accepted.get((author, closed[1] + 1)))
                    for author, closed in store.closed_positions.items()]
        returned = [(closed, first) for closed, first in returned if first is not None]
        self.assertTrue(returned)
        for closed, first in returned:
            self.assertTrue(recover.Message(first.records[0]).has(20))
            self.assertEqual(first.prev, closed[2])
            abandoned = []
            for path in (fixture / "store" / "i").rglob("*"):
                if not path.is_file():
                    continue
                try:
                    entries = recover.container_segments(
                        path.read_bytes(), sealed=not path.name.startswith(".open-")
                    )
                except recover.FormatError:
                    continue
                abandoned.extend(wire for author, seq, wire in entries
                                 if author == first.device and seq == first.seq
                                 and recover.blake3_hash(wire) != first.identity)
            self.assertTrue(abandoned, "the physical abandoned segment must remain")
            self.assertTrue(all(recover.blake3_hash(wire) != first.identity for wire in abandoned))
            late = next(item[1] for item in files if item[0] == "late")
            self.assertGreater(late.seq, first.seq)
        self.assertTrue(store.anchor_compaction[2], "anchor must finalize a retirement")
        output = fixture.parent / (fixture.name + "-export")
        try:
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                result = recover.write_export(str(output), files, store.current_directories(),
                                              store.read, store.verify_carrier, store.current_objects(),
                                              partial_reasons=store.partial_reasons)
            self.assertEqual(result, 0)
            self.assertEqual((output / "document").read_bytes(), b"current anchor fixture")
            self.assertEqual((output / "late").read_bytes(), b"written while dormant")
            self.assertFalse((output / "missing.json").exists())
        finally:
            if output.exists():
                shutil.rmtree(output)


    def test_retirement_cut_needs_both_policy_and_proposal_sources(self):
        fixture = Path(os.environ["CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        candidates = {}
        for source in store.anchor_evidence.values():
            for raw in source.records:
                record = recover.Message(raw)
                if record.has(113):
                    candidate = recover.parse_anchor_candidate(record.message(113).original)
                    candidates[candidate["identity"]] = candidate
        self.assertGreaterEqual(len(store.admitted_anchors), 1)
        selecting = candidates[store.admitted_anchors[-1]]
        ancestors = [candidates[item] for item in store.admitted_anchors[:-1]]
        limits = {author: seq for author, seq, _ in selecting["frontier"]}
        originals = {pos: src for pos, src in store.anchor_evidence.items()
                     if pos[1] <= limits.get(pos[0], 0)}
        keys = {epoch: recover.derive_key(recover.INDEX_KEY, secret)
                for epoch, secret in store.epoch_keys.items()}

        def selections(sources):
            with mock.patch.object(store, "accepted", sources):
                return recover.anchor_retirement_selections(store, selecting, {}, ancestors=ancestors)

        expected = selections(originals)
        self.assertEqual(expected, set(store.anchor_compaction[2]))
        self.assertTrue(expected)
        for kind in (65, 80):
            positions = [pos for pos, src in originals.items()
                         if any(recover.Message(raw).has(kind) for raw in src.records)]
            self.assertTrue(positions)
            for position in positions:
                with self.subTest(kind=kind, position=position):
                    remaining = originals.copy()
                    removed = remaining.pop(position)
                    with self.assertRaisesRegex(recover.FormatError, "source history is incomplete"):
                        selections(remaining)
                    recovered = recover.open_core_segment(removed.wire, keys, anchor_evidence_only=True)
                    self.assertEqual(recovered.identity, removed.identity)
                    remaining[position] = recovered
                    self.assertEqual(selections(remaining), expected)

    def test_missing_selection_leaf_keeps_retirement_pending(self):
        fixture = Path(os.environ["CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            original = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        self.assertTrue(original.anchor_compaction[2])
        self.assertGreaterEqual(len(original.admitted_anchors), 1)
        prior, selecting = original.admitted_anchors[:-1], original.admitted_anchors[-1]
        keys = recover.checkpoint_index_keys(original)
        data = {path.relative_to(fixture / "store").as_posix(): path.read_bytes()
                for path in (fixture / "store" / "k").rglob("*") if path.is_file()}
        selecting_candidate = next(
            candidate for source in original.accepted.values() for raw in source.records
            if recover.Message(raw).has(113)
            and (candidate := recover.parse_anchor_candidate(recover.Message(raw).message(113).original))["identity"]
            == selecting
        )
        all_names = []
        for _, page_list in selecting_candidate["compacted_pages"]:
            names, _ = recover.cfspage_list(
                page_list, data, original.vault_id,
                keys.get, original.hash_shard_chars)
            all_names.extend(names)
        leaves = {recover._checkpoint_data_name(*recover.parse_object_name(name)[1], original.hash_shard_chars)
                  for name in all_names}
        self.assertTrue(leaves)
        for name in sorted(leaves):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                copied = Path(directory) / "store"
                shutil.copytree(fixture / "store", copied)
                (copied / name).unlink()
                with contextlib.redirect_stderr(io.StringIO()):
                    pending = recover.Store(str(copied), key, trust_anchor=anchor)
                self.assertEqual(pending.admitted_anchors, prior)
                self.assertNotIn(selecting, pending.admitted_anchors)
                compacted_after = (set(pending.anchor_compaction[2])
                                   if getattr(pending, "anchor_compaction", None) else set())
                self.assertEqual(compacted_after, set())
                self.assertTrue(any("anchor" in reason for reason in pending.partial_reasons))

    def test_missing_retained_root_keeps_anchor_pending(self):
        fixture = Path(os.environ["CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            original = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        first_anchor = original.admitted_anchors[0]
        candidate = next(
            candidate for source in original.accepted.values() for raw in source.records
            if recover.Message(raw).has(113)
            and (candidate := recover.parse_anchor_candidate(recover.Message(raw).message(113).original))["identity"]
            == first_anchor
        )
        top = candidate["head_bitmap_pages"]["top"]
        self.assertIsNotNone(top)
        name = recover._checkpoint_data_name(*recover.parse_object_name(top)[1], original.hash_shard_chars)
        with tempfile.TemporaryDirectory() as directory:
            copied = Path(directory) / "store"
            shutil.copytree(fixture / "store", copied)
            (copied / name).unlink()
            with contextlib.redirect_stderr(io.StringIO()):
                pending = recover.Store(str(copied), key, trust_anchor=anchor)
            self.assertEqual(pending.admitted_anchors, [])
            self.assertIsNone(getattr(pending, "anchor_compaction", None))
            self.assertTrue(any("anchor" in reason for reason in pending.partial_reasons))


@unittest.skipUnless(os.environ.get("CIPHERFS_PLAN_STORE_FIXTURE_PATH"), "needs the Rust plan fixture")
class PlanStoreRecoveryTests(unittest.TestCase):
    def test_anchor_listing_a_plan_is_admitted_and_the_plan_is_skipped(self):
        fixture = Path(os.environ["CIPHERFS_PLAN_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        self.assertEqual(store.partial_reasons, [])
        self.assertGreaterEqual(len(store.admitted_anchors), 2)
        # The plan can be carried by the verified snapshot instead of the ordinary suffix.
        expected_anchor = (fixture / "listing-anchor-id.bin").read_bytes()
        expected_packs = set((fixture / "plan-packs.txt").read_text().splitlines())
        self.assertIn(expected_anchor, store.admitted_anchors)
        self.assertTrue(expected_packs)
        self.assertEqual(store.released_paths, expected_packs)
        files = store.current_files()
        self.assertEqual([item[0] for item in files], ["document"])
        self.assertEqual(store.read(files[0][1]), b"current")


@unittest.skipUnless(os.environ.get("CIPHERFS_RECLAIMED_STORE_FIXTURE_PATH"), "needs the Rust reclaimed-store fixture")
class ReclaimedStoreRecoveryTests(unittest.TestCase):
    def load(self):
        fixture = Path(os.environ["CIPHERFS_RECLAIMED_STORE_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        dead = (fixture / "dead-packs.txt").read_text().split()
        proof_roots = (fixture / "completed-plan-root.txt").read_text().split()
        self.assertTrue(proof_roots)
        for proof_root in proof_roots:
            self.assertFalse((fixture / "store" / proof_root).exists(), proof_root)
        return fixture, store, dead

    def test_a_completed_reclamation_exports_the_current_files_completely(self):
        fixture, store, dead = self.load()
        self.assertEqual(store.partial_reasons, [])
        self.assertGreaterEqual(len(store.admitted_anchors), 2)
        # The packs of the accepted plan are gone from the store and are no
        # locations: the reader names exactly them.
        self.assertTrue(dead)
        for name in dead:
            self.assertFalse((fixture / "store" / name).exists(), name)
        self.assertEqual(store.released_paths, set(dead))
        # The completion is a signed extension record the reader skips.
        self.assertIn(116, store.skipped)
        # In Format 1 (§6.4), the retired version is compacted into
        # compacted_pages (and pruned from Entries at the latest anchor), or
        # remains expired when still present with only released pack locations.
        expired = [version for version in store.versions.values() if store.version_expired(version)]
        self.assertTrue(expired or (store.anchor_compaction and store.anchor_compaction[2]))
        self.assertTrue(all(store.read(version) is None for version in expired))
        files = store.current_files()
        self.assertEqual([item[0] for item in files], ["document", "later"])
        self.assertEqual(store.read(files[0][1]), b"current")
        self.assertEqual(store.read(files[1][1]), b"written after the reclamation")
        output = fixture.parent / (fixture.name + "-export")
        try:
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                result = recover.write_export(str(output), files, store.current_directories(),
                                              store.read, store.verify_carrier, store.current_objects(),
                                              partial_reasons=store.partial_reasons)
            self.assertEqual(result, 0)
            self.assertEqual((output / "document").read_bytes(), b"current")
            self.assertEqual((output / "later").read_bytes(), b"written after the reclamation")
            self.assertFalse((output / "missing.json").exists())
        finally:
            if output.exists():
                shutil.rmtree(output)

    def test_without_its_pages_an_accepted_plan_makes_the_recovery_partial(self):
        fixture, store, dead = self.load()
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        reclamation_kinds = {
            recover.PAGE_KIND_RELEASED_BITMAP,
            recover.PAGE_KIND_COMPACTED_PACK_DATA,
            recover.PAGE_KIND_DEAD_PACKS,
            recover.PAGE_KIND_REPACKED_PACKS,
            recover.PAGE_KIND_SUPERSEDED_OBJECTS,
        }
        with tempfile.TemporaryDirectory() as directory:
            copied = Path(directory) / "store"
            shutil.copytree(fixture / "store", copied)
            pages = [path for path in (copied / "k").rglob("*") if path.is_file()
                     and path.read_bytes().startswith(recover.PAGE_MAGIC)
                     and recover.peek_cfspage_header(path.read_bytes())[2] in reclamation_kinds]
            self.assertTrue(pages)
            for path in pages:
                path.unlink(missing_ok=True)
            with contextlib.redirect_stderr(io.StringIO()):
                partial = recover.Store(str(copied), key, trust_anchor=anchor)
            self.assertTrue(any("is missing" in reason for reason in partial.partial_reasons),
                            partial.partial_reasons)
            self.assertEqual(partial.released_paths, set())


@unittest.skipUnless(os.environ.get("CIPHERFS_REPACKED_STORE_FIXTURE_PATH"), "needs the Rust repacked-store fixture")
class RepackedStoreRecoveryTests(unittest.TestCase):
    def test_a_repacked_store_exports_the_kept_file_from_its_survivor(self):
        fixture = Path(os.environ["CIPHERFS_REPACKED_STORE_FIXTURE_PATH"])
        store_path = fixture / "store"
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        released = (fixture / "released-pack.txt").read_text().strip()
        survivor = (fixture / "survivor-pack.txt").read_text().strip()
        self.assertFalse((store_path / released).exists())
        self.assertTrue((store_path / survivor).is_file())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(store_path), key, trust_anchor=anchor)
        self.assertEqual(store.partial_reasons, [])
        self.assertEqual(store.released_paths, {released})
        files = store.current_files()
        kept = next(version for path, version, _ in files if path == "kept")
        for unit in kept.content.units:
            self.assertIn(survivor, {location[0] for location in store.cas.locations[unit.id]})
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "export"
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                result = recover.write_export(str(output), files, store.current_directories(),
                                              store.read, store.verify_carrier, store.current_objects(),
                                              partial_reasons=store.partial_reasons)
            self.assertEqual(result, 0)
            self.assertEqual((output / "kept").read_bytes(), b"content of the kept file")
            self.assertFalse((output / "missing.json").exists())

    def test_a_released_pack_is_read_only_when_no_live_copy_remains(self):
        """A present released pack is passed over for a live copy, and read
        once every live copy is gone."""
        fixture = Path(os.environ["CIPHERFS_REPACKED_STORE_FIXTURE_PATH"])
        released = (fixture / "released-pack.txt").read_text().strip()
        survivor = (fixture / "survivor-pack.txt").read_text().strip()
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            store_path = Path(directory) / "store"
            shutil.copytree(fixture / "store", store_path)
            old_path = store_path / released
            old_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixture / "released-pack.bin", old_path)
            with contextlib.redirect_stderr(io.StringIO()):
                store = recover.Store(str(store_path), key, trust_anchor=anchor)
            self.assertEqual(store.released_paths, {released})
            kept = next(version for path, version, _ in store.current_files() if path == "kept")
            for unit in kept.content.units:
                locations = store.cas.locations[unit.id]
                self.assertIn(released, {location[0] for location in locations})
                self.assertIn(survivor, {location[0] for location in locations})
                # Released first (it must be skipped), then the survivor, ahead of any
                # other live replica the fixture holds.
                locations.sort(key=lambda location: (location[0] != released, location[0] != survivor))
            self.assertEqual(store.read(kept), b"content of the kept file")
            self.assertNotIn(released, store.cas.packs)
            self.assertIn(survivor, store.cas.packs)

            # Format 1 §5.4 multi-store read availability: prefer non-released packs,
            # but fall back to a physically present released pack when no live replica
            # remains, and report expired only once all candidate packs are absent.
            live_paths = {
                location[0]
                for unit in kept.content.units
                for location in store.cas.locations[unit.id]
                if location[0] not in store.released_paths
            }
            for live_path in live_paths:
                (store_path / live_path).unlink(missing_ok=True)
            with contextlib.redirect_stderr(io.StringIO()):
                store = recover.Store(str(store_path), key, trust_anchor=anchor)
            self.assertEqual(store.released_paths, {released})
            kept = next(version for path, version, _ in store.current_files() if path == "kept")
            self.assertFalse(store.version_expired(kept))
            self.assertEqual(store.read(kept), b"content of the kept file")
            self.assertIn(released, store.cas.packs)

            (store_path / released).unlink(missing_ok=True)
            with contextlib.redirect_stderr(io.StringIO()):
                store = recover.Store(str(store_path), key, trust_anchor=anchor)
            self.assertEqual(store.released_paths, {released})
            kept = next(version for path, version, _ in store.current_files() if path == "kept")
            # Format 1 §5.4 / §7.1: version_expired() is deterministic index-only
            # (survivor is still live in the index, not released), while read()
            # returns None once both live and released pack files are absent.
            self.assertFalse(store.version_expired(kept))
            self.assertIsNone(store.read(kept))
            self.assertNotIn(released, store.cas.packs)


@unittest.skipUnless(os.environ.get("CIPHERFS_DORMANT_ROTATION_FIXTURE_PATH"), "needs the Rust rotated recovery fixture")
class DormantRotationRecoveryTests(unittest.TestCase):
    def test_superseded_key_reads_older_history_and_current_key_exports_all(self):
        fixture = Path(os.environ["CIPHERFS_DORMANT_ROTATION_FIXTURE_PATH"])
        reader = Path(__file__).with_name("recover.py")
        with tempfile.TemporaryDirectory() as temporary:
            for key_file in ("old-recovery-key.txt", "recovery-key.txt"):
                output = Path(temporary) / key_file
                environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / key_file).read_text().strip())
                result = subprocess.run(
                    [sys.executable, str(reader), "export-store", str(fixture / "store"),
                     str(output), "--trust-anchor", str(fixture / "init-info.json")],
                    env=environment, capture_output=True, text=True, check=False)
                if key_file == "old-recovery-key.txt":
                    # F11: a superseded key still confirms the vault and reads
                    # the history sealed to it, including both returns written
                    # before the rotation, but is not entitled to join. The
                    # segments under the rotated epoch stay unread: partial.
                    self.assertEqual(result.returncode, 3, result.stderr)
                    self.assertIn("vault identity: confirmed", result.stderr)
                    self.assertIn("recovery key: historical; it can read this backup but is no longer "
                                  "entitled to join", result.stderr)
                    self.assertNotIn("recovery key: current", result.stderr)
                    self.assertIn("epoch keys missing", result.stderr)
                    self.assertTrue((output / "missing.json").is_file(), result.stderr)
                    self.assertEqual((output / "first-return").read_bytes(), b"first offline write")
                    self.assertEqual((output / "second-return").read_bytes(), b"second offline write")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("recovery key: current in this store", result.stderr)
                    self.assertEqual((output / "first-return").read_bytes(), b"first offline write")
                    self.assertEqual((output / "second-return").read_bytes(), b"second offline write")


@unittest.skipUnless(os.environ.get("CIPHERFS_SECOND_RETURN_FIXTURE_PATH"), "needs the Rust second-return fixture")
class SecondReturnRecoveryTests(unittest.TestCase):
    def test_export_uses_checkpoint_after_the_executor_deletes_covered_history(self):
        fixture = Path(os.environ["CIPHERFS_SECOND_RETURN_FIXTURE_PATH"])
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        key = recover.parse_recovery_key(environment["CIPHERFS_RECOVERY_KEY_SECRET"])
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        expected_samples = json.loads((fixture / "recovery-samples.json").read_text())
        reader = Path(__file__).with_name("recover.py")
        exported = []
        with tempfile.TemporaryDirectory() as temporary:
            for store in ("full-history-store", "archive-only-store"):
                output = Path(temporary) / store
                result = subprocess.run(
                    [sys.executable, str(reader), "export-store", str(fixture / store),
                     str(output), "--trust-anchor", str(fixture / "init-info.json")],
                    env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                exported.append({path.relative_to(output).as_posix(): path.read_bytes()
                                 for path in output.rglob("*") if path.is_file()})
                with contextlib.redirect_stderr(io.StringIO()):
                    view = recover.Store(str(fixture / store), key, trust_anchor=anchor)
                self.assertEqual(view.partial_reasons, [])
                versions = {path: version for path, version, _ in view.current_files()}
                for path, expected in expected_samples.items():
                    plaintext = exported[-1][path]
                    self.assertEqual("b3-" + recover.base32(versions[path].id), expected["version"])
                    self.assertEqual(len(plaintext), expected["length_bytes"])
                    self.assertEqual(recover.blake3_hash(plaintext).hex(), expected["blake3"])
        self.assertEqual(exported[0], exported[1])
        self.assertEqual(exported[1]["first-return"], b"first offline write")
        self.assertEqual(exported[1]["second-return"], b"second offline write")

    def test_second_return_reconstructs_both_writes(self):
        fixture = Path(os.environ["CIPHERFS_SECOND_RETURN_FIXTURE_PATH"])
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            store = recover.Store(str(fixture / "store"), key, trust_anchor=anchor)
        self.assertEqual(store.partial_reasons, [])
        returns = {}
        for (author, seq), source in store.accepted.items():
            if source.records and recover.Message(source.records[0]).has(20):
                returns.setdefault(author, []).append(seq)
        self.assertTrue(any(len(positions) == 2 for positions in returns.values()), returns)
        self.assertGreaterEqual(len(store.admitted_anchors), 2)
        root = fixture / "store"
        data = {path.relative_to(root).as_posix(): path.read_bytes()
                for path in (root / "k").rglob("*") if path.is_file()}
        sparse = SimpleNamespace(vault_id=store.vault_id, genesis=anchor,
                                 genesis_epoch=store.genesis_epoch,
                                 epoch_keys=store.epoch_keys,
                                 master_key=store.master_key,
                                 hash_shard_chars=store.hash_shard_chars, sequence_shard_digits=store.sequence_shard_digits,
                                 accepted={},
                                 self_admission=store.self_admission)
        archived_predecessors = 0
        for path in (root / "c").rglob("*"):
            if not path.is_file():
                continue
            wire = path.read_bytes()
            index_key = recover.derive_key(recover.INDEX_KEY, store.epoch_keys[wire[84:116]])
            manifest = recover.open_checkpoint_manifest(wire, index_key, store.vault_id)
            if recover.anchor_identity(manifest.message(1)) != anchor[2]:
                suffix = (source.wire for source in store.anchor_evidence.values())
                certificates = [(candidate, signed_votes, carriers) for candidate, signed_votes, carriers in
                                recover.checkpoint_suffix_certificates(sparse, manifest, wire, suffix)
                                if candidate["identity"] in store.admitted_anchors]
                if not certificates:
                    continue
                [(candidate, signed_votes, carriers)] = certificates
                head = candidate, signed_votes, carriers, wire
                self.assertTrue(recover.verify_checkpoint_archives(sparse, manifest, data, head=head))
                with self.assertRaisesRegex(recover.FormatError, "anchor vote set is incomplete"):
                    recover.verify_checkpoint_archives(sparse, manifest, data, head=(candidate, [], carriers, wire))
                with self.assertRaisesRegex(recover.FormatError, "anchor candidate lacks authorized carrier"):
                    recover.verify_checkpoint_archives(sparse, manifest, data, head=(candidate, signed_votes, [], wire))
                (pages, heads, compacted, used, chain, _,
                 released_from_bitmap, compacted_packs, _) = recover.open_anchored_checkpoint_snapshot(
                    sparse, candidate, signed_votes, carriers, wire, data)
                self.assertTrue(heads)
                self.assertTrue(used)
                limits = {author: sequence for author, sequence, _ in candidate["frontier"]}
                post_cut = {position: source for position, source in store.accepted.items()
                            if position[1] > limits.get(position[0], 0)}
                replayed, pending = recover.replay_anchored_suffix(post_cut, candidate["frontier"])
                self.assertTrue(post_cut)
                self.assertEqual(pending, set())
                self.assertEqual(replayed, post_cut)
                result = recover.find_anchored_checkpoint(
                    sparse, {path.relative_to(root).as_posix(): wire}, data, post_cut)
                self.assertIsNotNone(result)
                selected, _, selected_suffix, _, _ = result
                self.assertEqual(selected["identity"], candidate["identity"])
                self.assertEqual(selected_suffix, post_cut)
                authority, _ = recover.checkpoint_suffix_authority(sparse, manifest, data, replayed)
                self.assertEqual(set(authority.members), store.members)
                versions, locators = recover.checkpoint_replay_inputs(sparse, pages, compacted, authority)
                self.assertTrue({version.id for group in heads.values() for version in group} <= versions.keys())
                self.assertTrue(locators)
                merged, merged_locators, malformed = recover.project_store_version_records(
                    sparse, replayed, authority, snapshot=(versions, locators))
                self.assertIsNone(malformed)
                self.assertEqual(merged.keys(), store.versions.keys() - compacted)
                cold = recover.Store.__new__(recover.Store)
                cold.genesis_epoch = store.genesis_epoch
                cold.epoch_keys, cold.accepted, cold.versions = store.epoch_keys, replayed, merged
                cold.checkpoint_versions = versions
                cold.vault_id, cold.hash_shard_chars = store.vault_id, store.hash_shard_chars
                cold.sequence_shard_digits, cold.partial_reasons = store.sequence_shard_digits, []
                candidates = {anchor["identity"]: anchor for anchor in chain}
                cold.released_paths = (
                    set(released_from_bitmap)
                    | {recover.pack_id_object_path(pack, store.sequence_shard_digits) for pack in compacted_packs}
                    | cold.verify_reclamation_plans(
                        candidates, data, used, anchor_chain=list(candidates),
                        archived_records=recover.checkpoint_reclamation_records(
                            pages, authority, recover.checkpoint_index_keys(store)),
                        authority=authority, allow_pruned_history=True)
                )
                self.assertEqual(cold.released_paths, store.released_paths)
                cold.cas = recover.StoreCas(str(root), store.sequence_shard_digits)
                cold.cas.released_paths = cold.released_paths
                for owner, locator in merged_locators:
                    cold.cas.add_locator(locator, owner)
                cold.anchor_compaction = (limits, {file: [v.id for v in group] for file, group in heads.items()}, compacted)
                cold.build_view()
                recovered = {item[0]: item[1] for item in cold.current_files()}
                self.assertEqual(cold.read(recovered["before"]), b"before")
                self.assertEqual(cold.read(recovered["first-return"]), b"first offline write")
                self.assertEqual(cold.read(recovered["second-return"]), b"second offline write")
                with tempfile.TemporaryDirectory() as temp:
                    compacted_store = Path(temp) / "store"
                    shutil.copytree(root, compacted_store)
                    for container in (compacted_store / "i").rglob("*"):
                        if not container.is_file() or container.name.startswith(".open-"):
                            continue
                        name = container.relative_to(compacted_store).as_posix()
                        kind, identity = recover.parse_object_name(
                            name, store.sequence_shard_digits, store.hash_shard_chars)
                        if kind == "segment-container" and identity[2] <= limits.get(identity[0], 0):
                            container.unlink()
                    def export(target):
                        process = subprocess.run(
                            [sys.executable, recover.__file__, "export-store", str(compacted_store),
                             str(target), "--trust-anchor", str(fixture / "init-info.json")],
                            env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
                                fixture / "recovery-key.txt").read_text().strip()),
                            capture_output=True, text=True, check=False)
                        self.assertEqual(process.returncode, 0, process.stderr)
                        self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()},
                                         {"before": b"before", "first-return": b"first offline write",
                                          "second-return": b"second offline write"})

                    export(Path(temp) / "export")
                    shutil.rmtree(compacted_store / "i")
                    for (device, sequence), source in post_cut.items():
                        position = f"{sequence:016x}"
                        directory = (compacted_store / "i" / recover.base32(device)
                                     / position[:store.sequence_shard_digits])
                        directory.mkdir(parents=True, exist_ok=True)
                        container = recover.CONTAINER_HEADER + struct.pack(">I", len(source.wire)) + source.wire
                        identity = recover.base32(recover.blake3_hash(container))
                        (directory / f"{position}-{position}-b3-{identity}-{len(container):08x}").write_bytes(container)
                    export(Path(temp) / "export-without-covered-sources")
                with self.assertRaisesRegex(recover.FormatError, "invalid or duplicate"):
                    recover.verify_checkpoint_author_roots(sparse, manifest, pages + pages)
                sparse.genesis = (anchor[0], anchor[1], bytes(32))
                with self.assertRaisesRegex(recover.FormatError, "store differs from trust anchor"):
                    recover.verify_checkpoint_archives(sparse, manifest, data)
                sparse.genesis = anchor
                archived_predecessors += 1
        self.assertGreater(archived_predecessors, 0)
        files = {item[0]: item[1] for item in store.current_files()}
        self.assertEqual(store.read(files["before"]), b"before")
        self.assertEqual(store.read(files["first-return"]), b"first offline write")
        self.assertEqual(store.read(files["second-return"]), b"second offline write")


@unittest.skipUnless(os.environ.get("CIPHERFS_EVOLUTION_REHEARSAL_FIXTURE_PATH"),
                     "needs the Rust evolution rehearsal fixture")
class EvolutionRehearsalTests(unittest.TestCase):
    """Both readers on the stores one upgrade walk left behind (FORMAT.md 6.5, 8, 10)."""
    STAGES = ("admitted", "sealed", "reclaimed", "format-two", "guardrail")

    def check(self, case, expected):
        root = Path(os.environ["CIPHERFS_EVOLUTION_REHEARSAL_FIXTURE_PATH"])
        for variant in ("walk", "interrupted"):
            fixture = root / variant / case
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
                fixture / "recovery-key.txt").read_text().strip())
            for reader in ("recover.py", "recover_stream.py"):
                with self.subTest(variant=variant, reader=reader), tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary) / "out"
                    completed = subprocess.run([
                        sys.executable, str(Path(__file__).with_name(reader)), "export-store",
                        str(fixture / "store"), str(output), "--trust-anchor",
                        str(fixture / "init-info.json"),
                    ], env=environment, capture_output=True, text=True, check=False)
                    expected(fixture, completed, output)

    def assert_exports(self, fixture, completed, output):
        def tree(root):
            return {str(path.relative_to(root)): path.read_bytes()
                    for path in root.rglob("*") if path.is_file()}

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(tree(output), tree(fixture / "plaintext"))

    def assert_stops(self, fixture, completed, output):
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(completed.stderr.strip().splitlines()[-1:],
                         ["error: store requires format 2, upgrade the reader"])
        self.assertEqual(list(output.parent.iterdir()), [], "the reader left files")

    def test_the_store_exports_before_the_upgrade(self):
        self.check("before", self.assert_exports)

    def test_every_stage_stops_with_notices(self):
        # No notice exists yet when the upgrade has only been admitted.
        for stage in self.STAGES[1:]:
            with self.subTest(stage=stage):
                self.check(f"{stage}-notices", self.assert_stops)

    def test_every_stage_stops_without_notices(self):
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                self.check(f"{stage}-no-notices", self.assert_stops)


@unittest.skipUnless(os.environ.get("CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH"),
                     "needs the Rust merged presentation fixture")
class MergedPresentationTests(unittest.TestCase):
    maxDiff = None

    def assert_same_tree(self, case, store=None):
        fixture = Path(os.environ["CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH"]) / case

        def tree(root):
            return {str(path.relative_to(root)): path.read_bytes()
                    for path in root.rglob("*") if path.is_file()}

        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        for reader in ("recover.py", "recover_stream.py"):
            with self.subTest(reader=reader), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "out"
                completed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name(reader)), "export-store",
                    str(store or fixture / "store"), str(output), "--trust-anchor",
                    str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual({"reader": tree(output)}, {"reader": tree(fixture / "plaintext")},
                                 "the reader's export (first) differs from the native one (second)")

    def assert_starts_from_a_checkpoint(self, case, merges):
        fixture = Path(os.environ["CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH"]) / case
        listing = json.loads((fixture / "listing.json").read_text())
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        with tempfile.TemporaryDirectory() as temporary:
            suffix_only = Path(temporary) / "store"
            # The readers replay the whole log while the store still has it, and
            # start from the checkpoint once the segments inside its cut are gone.
            for root in (fixture / "store", suffix_only):
                from_checkpoint = root == suffix_only
                with self.subTest(from_checkpoint=from_checkpoint):
                    store, presented = self.open_presenting(root, key, anchor)
                    self.assertEqual(store.partial_reasons, [])
                    files = {}
                    for path, version, contenders in store.current_files():
                        self.assertEqual(contenders, 1)
                        heads, _ = presented[version.file_id]
                        files[path] = {
                            "file_id": version.file_id.hex(), "version_id": version.id.hex(),
                            "head_version_ids": sorted(head.id.hex() for head in heads),
                            "attributes": {name: value.hex() for name, value in version.content.attributes},
                        }
                        for head in heads:
                            self.assertEqual((head.device, head.seq) in store.accepted, not from_checkpoint)
                    self.assertEqual(files, listing["files"])
                    bases = {bytes.fromhex(identity) for identity in listing["merge_base_version_ids"]}
                    self.assertEqual(len(bases), 2)
                    # Format-1 protects ancestors of unresolved multi-head conflicts from retirement,
                    # so none of the conflict bases or path-to-base versions are compacted and merges stay intact.
                    self.assertEqual(set(store.anchor_compaction[2]), set())
                    self.assertEqual(hasattr(store, "checkpoint_versions"), from_checkpoint)
                    if from_checkpoint:
                        self.assertEqual(bases & store.checkpoint_versions.keys(), bases)
                    # `contended` merges with its base as well; both its heads changed the content.
                    used = {base.id for _, base in presented.values() if base is not None}
                    self.assertEqual(bases & used, bases)
                    self.assert_same_tree(case, root)
                if not from_checkpoint:
                    self.copy_without_covered_segments(root, suffix_only, store)

    def open_presenting(self, root, key, anchor):
        presented = {}
        original = recover.present_heads

        def present(heads, *arguments):
            result = original(heads, *arguments)
            presented[heads[0].file_id] = heads, result[1]
            return result

        with mock.patch.object(recover, "present_heads", side_effect=present), \
                contextlib.redirect_stderr(io.StringIO()):
            return recover.Store(str(root), key, trust_anchor=anchor), presented

    def copy_without_covered_segments(self, source, target, store):
        """Keep only the segments past the cut of the anchor that `store` admitted."""
        shutil.copytree(source, target, ignore=lambda directory, names: (
            ["i"] if Path(directory) == source else []))
        cut = store.anchor_compaction[0]
        for (device, sequence), segment in store.anchor_evidence.items():
            if sequence <= cut.get(device, 0):
                continue
            position = f"{sequence:016x}"
            directory = target / "i" / recover.base32(device) / position[:store.sequence_shard_digits]
            directory.mkdir(parents=True, exist_ok=True)
            container = recover.CONTAINER_HEADER + struct.pack(">I", len(segment.wire)) + segment.wire
            identity = recover.base32(recover.blake3_hash(container))
            (directory / f"{position}-{position}-b3-{identity}-{len(container):08x}").write_bytes(container)

    def test_merged_presentation_of_a_concurrent_move_and_edit(self):
        self.assert_same_tree("live-base")

    def test_merged_presentation_ends_when_the_base_is_compacted(self):
        self.assert_same_tree("compacted-base")

    def test_merged_presentation_from_a_checkpoint_with_its_base(self):
        self.assert_starts_from_a_checkpoint("checkpoint-live-base", merges=True)

    def test_merged_presentation_from_a_checkpoint_without_its_base(self):
        self.assert_starts_from_a_checkpoint("checkpoint-compacted-base", merges=False)

    def test_merged_presentation_from_a_checkpoint_without_the_path_to_its_base(self):
        self.assert_starts_from_a_checkpoint("checkpoint-compacted-path", merges=False)


@unittest.skipUnless(os.environ.get("CIPHERFS_STORE_EXPORT_FIXTURE_PATH"), "needs the Rust store fixture")
class StoreRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.fixture = Path(os.environ["CIPHERFS_STORE_EXPORT_FIXTURE_PATH"])
        self.store = self.root / "store"
        shutil.copytree(self.fixture / "store", self.store)

    def export(self, key=None, anchor=None):
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            key or (self.fixture / "recovery-key.txt").read_text().strip()))
        return subprocess.run([
            sys.executable, str(Path(recover.__file__)), "export-store", str(self.store),
            str(self.root / "out"), "--trust-anchor", str(anchor or self.fixture / "init-info.json"),
        ], env=environment, capture_output=True, text=True, check=False)

    def test_core_logs_export_every_byte_without_local_database(self):
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        sys.stdout.write(result.stderr)
        expected = {p.relative_to(self.fixture / "plaintext"): p.read_bytes()
                    for p in (self.fixture / "plaintext").rglob("*") if p.is_file()}
        actual = {p.relative_to(self.root / "out"): p.read_bytes()
                  for p in (self.root / "out").rglob("*") if p.is_file()}
        self.assertEqual(actual, expected)
        for directory in (self.fixture / "empty-directories.txt").read_text().splitlines():
            self.assertTrue((self.root / "out" / directory).is_dir())
        self.assertNotIn(Path("from-c/beyond-cutoff.txt"), actual)
        self.assertNotIn(Path("to-delete.txt"), actual)
        self.assertIn("core record kinds:", result.stderr)

    def test_moved_file_with_mixed_unit_epochs_recovers_from_store(self):
        key = recover.parse_recovery_key((self.fixture / "recovery-key.txt").read_text())
        store = recover.Store(str(self.store), key)
        files = {path: version for path, version, _ in store.current_files()}
        self.assertNotIn("data/before-move.bin", files)
        version = files["data/mixed-epoch.bin"]
        self.assertEqual(len(version.content.units), 3)
        # Units name plaintext; the epochs of their ciphertext live in the
        # locators, and every one of them must open.
        self.assertEqual(store.read(version),
                         (self.fixture / "plaintext/data/mixed-epoch.bin").read_bytes())

    def test_objects_keep_raw_keys_and_local_reader_matches_store_only_export(self):
        key = recover.parse_recovery_key((self.fixture / "recovery-key.txt").read_text().strip())
        store = recover.Store(str(self.store), key)
        local = recover.Vault(str(self.fixture / "local-vault"), password="pw")
        expected_keys = {b"raw\0/key", bytes([0xff]) * 160, bytes([0xa5]) * 1024,
                         b"epoch\0object", b"empty\0object", b"ratified\0object",
                         b"after\0recovery-rotation"}
        store_keys = {version.object_key for version in store.current_objects()}
        self.assertEqual(store_keys, {version.object_key for version in local.current_objects()})
        self.assertEqual(len(store_keys - expected_keys), 1)
        extra = next(iter(store_keys - expected_keys))
        self.assertEqual(len(extra), 16)
        self.assertEqual(extra, dict((path, version.object_key)
                                     for path, version, _ in store.current_files())["namespace-conflict.txt"])
        self.assertTrue(expected_keys <= store_keys)
        remote = {version.object_key: version for version in store.current_objects()}
        for version in local.current_objects():
            local.verify_carrier(version)
            store.verify_carrier(remote[version.object_key])
            self.assertEqual(version.file_id, remote[version.object_key].file_id)
            self.assertEqual(local.read(version), store.read(remote[version.object_key]))
        result = subprocess.run([
            sys.executable, str(Path(recover.__file__)), "export", str(self.fixture / "local-vault"),
            str(self.root / "local-export"),
        ], env=dict(os.environ, CIPHERFS_PASSWORD_SECRET="pw"), capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("object mapping directory: objects-2", result.stderr)
        expected = {p.relative_to(self.fixture / "plaintext"): p.read_bytes()
                    for p in (self.fixture / "plaintext").rglob("*") if p.is_file()}
        actual = {p.relative_to(self.root / "local-export"): p.read_bytes()
                  for p in (self.root / "local-export").rglob("*") if p.is_file()}
        self.assertEqual(actual, expected)

    def test_wrong_recovery_key_reports_partial_result(self):
        result = self.export(recover.recovery_key_text(bytes([0x42]) * 32))
        self.assertEqual(result.returncode, 3)
        self.assertIn("epoch keys missing", result.stderr)
        self.assertTrue((self.root / "out/missing.json").is_file())

    def test_missing_recovery_objects_reports_partial_result(self):
        shutil.rmtree(self.store / "r")
        result = self.export()
        self.assertEqual(result.returncode, 3)
        self.assertIn("epoch keys missing", result.stderr)
        self.assertTrue((self.root / "out/missing.json").is_file())

    def test_epoch_wrap_learns_new_key_from_initial_recovery_object(self):
        # This regression predates rotation: retain that exact phase and key.
        shutil.rmtree(self.store)
        shutil.copytree(self.fixture / "pre-rotation-store", self.store)
        # Leave only initial-epoch recovery objects. Since F11 genesis holds no
        # recovery key: the initial key is set up in the epoch opened after
        # epoch zero (generation 1). The newer key must come from the accepted
        # EpochKeys.recovery_wrap, which holds 32 raw bytes.
        envelopes = {path: recover.parse_recovery_envelope(path.read_bytes())
                     for path in (self.store / "r").rglob("*") if path.is_file()}
        self.assertNotIn(bytes(32), {envelope["epoch"] for envelope in envelopes.values()})
        initial = min(envelope["generation"] for envelope in envelopes.values())
        self.assertEqual(initial, 1)
        self.assertGreater(len({envelope["epoch"] for envelope in envelopes.values()}), 1)
        for path, envelope in envelopes.items():
            if envelope["generation"] != initial:
                path.unlink()
        result = self.export((self.fixture / "initial-recovery-key.txt").read_text().strip())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "out/after-revocation.txt").read_bytes(),
                         (self.fixture / "plaintext/after-revocation.txt").read_bytes())

    def test_corrupted_segment_is_reported_and_export_fails(self):
        segment = next((self.store / "i").rglob(".open-*"))
        wire = bytearray(segment.read_bytes())
        wire[130] ^= 1
        segment.write_bytes(wire)
        result = self.export()
        self.assertEqual(result.returncode, 3)
        self.assertIn(segment.relative_to(self.store).as_posix(), result.stderr)
        self.assertTrue((self.root / "out/missing.json").is_file())

    def test_wrong_anchor_fails_before_creating_target(self):
        anchor = self.root / "anchor.txt"
        document = json.loads((self.fixture / "init-info.json").read_text())
        document["trust_anchor"]["genesis_hash"] = "b3-" + recover.base32(bytes([1]) * 32)
        anchor.write_text(json.dumps(document))
        result = self.export(anchor=anchor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trust anchor", result.stderr)
        self.assertFalse((self.root / "out").exists())

    def test_missing_pack_returns_three_and_keeps_other_files(self):
        shutil.rmtree(self.store / "p")
        result = self.export()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("content not held", result.stderr)
        self.assertTrue((self.root / "out" / "empty-dir").is_dir())


if __name__ == "__main__":
    unittest.main()
