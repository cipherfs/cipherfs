"""Exercise the additive streaming adapter against the frozen reader fixture."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import recover
from test_recover import (bad_store_descriptors, nested_store_descriptor, store_descriptor_wire,
                          write_content_store)


class StreamRecoveryTests(unittest.TestCase):
    fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
    script = Path(__file__).with_name("recover_stream.py")

    def test_stream_reader_uses_schema_derived_typed_message_profiles(self):
        corpus = Path(__file__).resolve().parents[1] / "tests/core/format-vectors/protobuf-profile.json"
        for case in json.loads(corpus.read_bytes())["typed_messages"]:
            with self.subTest(case=case["name"]):
                if case["valid"]:
                    recover.validate_protobuf_profile(case["message"], bytes.fromhex(case["wire"]))
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.validate_protobuf_profile(case["message"], bytes.fromhex(case["wire"]))

    def test_stream_reader_uses_shared_version_wire_profile_corpus(self):
        corpus = Path(__file__).resolve().parents[1] / "tests/core/format-vectors/protobuf-profile.json"
        for case in json.loads(corpus.read_bytes())["version_body"]:
            with self.subTest(case=case["name"]):
                if case["valid"]:
                    recover.validate_version_record_wire(bytes.fromhex(case["wire"]))
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.validate_version_record_wire(bytes.fromhex(case["wire"]))

    def test_stream_reader_rejects_the_shared_signed_malformed_originals(self):
        corpus = Path(__file__).resolve().parents[1] / "tests/core/format-vectors/protobuf-profile.json"
        for case in json.loads(corpus.read_bytes())["signed_version_originals"]:
            wire = bytes.fromhex(case["signed_segment_hex"])
            keys = {wire[84:116]: bytes([0x72]) * 32}
            with self.subTest(case=case["name"]), self.assertRaises(recover.FormatError):
                segment = recover.open_core_segment(wire, keys)
                recover.StoredVersion.from_record(segment, 0, bytes([0x72]) * 32)

    def test_store_segments_register_their_manifest_pages(self):
        # A multi-unit version names its content root; the leaf page travels
        # as its own record in a store segment, read with no local vault.
        key = recover.parse_recovery_key((self.fixture / "recovery-key.txt").read_text().strip())
        anchor = recover.parse_init_info_trust_anchor((self.fixture / "init-info.json").read_bytes())
        recover.MANIFEST_PAGES.clear()
        store = recover.Store(str(self.fixture / "store"), key, anchor)
        rooted = [version for _, version, _ in store.current_files()
                  if version.content is not None and version.content._root is not None]
        self.assertTrue(rooted)
        for version in rooted:
            self.assertGreaterEqual(len(version.content.units), 2)

    def run_export(self, store, target, reader=None):
        return subprocess.run([
            sys.executable, str(reader or self.script), "export-store", str(store), str(target),
            "--trust-anchor", str(self.fixture / "init-info.json"),
        ], env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            self.fixture / "recovery-key.txt").read_text().strip()),
            capture_output=True, text=True, check=False)

    def damage_live_unit(self, root, damage):
        key = recover.parse_recovery_key((self.fixture / "recovery-key.txt").read_text().strip())
        anchor = recover.parse_init_info_trust_anchor((self.fixture / "init-info.json").read_bytes())
        store = recover.Store(str(root), key, anchor)
        filename = "docs/readme.txt"
        version = next(version for path, version, _ in store.current_files() if path == filename)
        unit = version.content.units[0]
        locations = {(path, offset) for path, offset, *_ in store.cas.locations[unit.id]
                     if path not in store.cas.released_paths and (root / path).is_file()}
        self.assertTrue(locations)
        if damage == "removed":
            for path in {path for path, _ in locations}:
                (root / path).unlink()
        else:
            for path, offset in locations:
                with (root / path).open("r+b") as handle:
                    handle.seek(offset)
                    first = handle.read(1)
                    handle.seek(offset)
                    handle.write(bytes([first[0] ^ 1]))
        return filename

    def test_frozen_plaintext_and_empty_directories(self):
        before = {path.relative_to(self.fixture): path.read_bytes()
                  for path in self.fixture.rglob("*") if path.is_file()}
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "plaintext"
            result = self.run_export(self.fixture / "store", target)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = {path.relative_to(self.fixture / "plaintext"): path.read_bytes()
                        for path in (self.fixture / "plaintext").rglob("*") if path.is_file()}
            actual = {path.relative_to(target): path.read_bytes()
                      for path in target.rglob("*") if path.is_file()}
            self.assertEqual(actual, expected)
            for path in (self.fixture / "empty-directories.txt").read_text().splitlines():
                self.assertTrue((target / path).is_dir(), path)
        self.assertEqual(before, {path.relative_to(self.fixture): path.read_bytes()
                                 for path in self.fixture.rglob("*") if path.is_file()})

    def test_corrupted_pack_reports_partial_export(self):
        with tempfile.TemporaryDirectory() as root:
            store, target = Path(root) / "store", Path(root) / "plaintext"
            shutil.copytree(self.fixture / "store", store)
            damaged = self.damage_live_unit(store, "invalid")
            result = self.run_export(store, target)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertTrue(target.is_dir())
            self.assertTrue((target / "missing.json").is_file())
            report = json.loads((target / "missing.json").read_text())
            self.assertGreater(report["missing_files_count"], 0)
            self.assertIn(damaged, report["missing_paths"])
            expected = {path.relative_to(self.fixture / "plaintext"): path.read_bytes()
                        for path in (self.fixture / "plaintext").rglob("*") if path.is_file()}
            intact = {path.relative_to(target): path.read_bytes() for path in target.rglob("*")
                      if path.is_file() and path.name not in ("missing.json", "keys.jsonl")}
            self.assertTrue(intact)
            self.assertTrue(all(expected[path] == contents for path, contents in intact.items()))

    def test_removed_pack_reports_partial_export(self):
        with tempfile.TemporaryDirectory() as root:
            store, target = Path(root) / "store", Path(root) / "plaintext"
            shutil.copytree(self.fixture / "store", store)
            damaged = self.damage_live_unit(store, "removed")
            result = self.run_export(store, target)
            self.assertEqual(result.returncode, 3, result.stderr)
            report = json.loads((target / "missing.json").read_text())
            self.assertGreater(report["missing_files_count"], 0)
            self.assertIn(damaged, report["missing_paths"])
            expected = {path.relative_to(self.fixture / "plaintext"): path.read_bytes()
                        for path in (self.fixture / "plaintext").rglob("*") if path.is_file()}
            intact = {path.relative_to(target): path.read_bytes() for path in target.rglob("*")
                      if path.is_file() and path.name not in ("missing.json", "keys.jsonl")}
            self.assertTrue(intact)
            self.assertTrue(all(expected[path] == contents for path, contents in intact.items()))

    def test_existing_target_is_preserved(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "plaintext"
            target.mkdir()
            marker = target / "marker"
            marker.write_bytes(b"existing target")
            result = self.run_export(self.fixture / "store", target)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("target must not exist", result.stderr)
            self.assertEqual(marker.read_bytes(), b"existing target")
            self.assertEqual(list(target.iterdir()), [marker])

    def test_both_commands_salvage_the_same_incomplete_store(self):
        expected = {path.relative_to(self.fixture / "plaintext"): path.read_bytes()
                    for path in (self.fixture / "plaintext").rglob("*") if path.is_file()}
        for damage in ("removed", "invalid"):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as root:
                store = Path(root) / "store"
                shutil.copytree(self.fixture / "store", store)
                damaged = self.damage_live_unit(store, damage)
                reports = []
                for reader in (self.script, self.script.with_name("recover.py")):
                    target = Path(root) / reader.stem
                    result = self.run_export(store, target, reader)
                    self.assertEqual(result.returncode, 3, result.stderr)
                    report = json.loads((target / "missing.json").read_text())
                    self.assertIn(damaged, report["missing_paths"])
                    actual = {path.relative_to(target): path.read_bytes()
                              for path in target.rglob("*") if path.is_file()
                              and path.name not in ("missing.json", "keys.jsonl")}
                    self.assertTrue(actual)
                    self.assertTrue(all(expected[path] == contents for path, contents in actual.items()))
                    reports.append((set(report["missing_paths"]), actual))
                self.assertEqual(reports[0], reports[1])


class DescriptorErrorCommandTests(unittest.TestCase):
    def test_both_commands_report_bad_descriptors_without_a_traceback(self):
        fixture = StreamRecoveryTests.fixture
        secret = (fixture / "recovery-key.txt").read_text().strip()
        with tempfile.TemporaryDirectory() as temporary:
            store, target = Path(temporary) / "store", Path(temporary) / "plaintext"
            store.mkdir()
            for name, wire, unsupported in bad_store_descriptors():
                (store / "cipherfs-store.json").write_bytes(wire)
                for script in ("recover.py", "recover_stream.py"):
                    with self.subTest(case=name, script=script):
                        result = subprocess.run(
                            [sys.executable, "-B", str(Path(__file__).with_name(script)),
                             "export-store", str(store), str(target)],
                            env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret),
                            capture_output=True, text=True, check=False)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertTrue(result.stderr.startswith("error: "), result.stderr)
                        self.assertEqual("unsupported" in result.stderr, unsupported, result.stderr)
                        self.assertNotIn(secret, result.stderr)
                        self.assertFalse(target.exists())

    def test_both_commands_reject_a_descriptor_nested_past_the_bound(self):
        fixture = StreamRecoveryTests.fixture
        secret = (fixture / "recovery-key.txt").read_text().strip()
        with tempfile.TemporaryDirectory() as temporary:
            store, target = Path(temporary) / "store", Path(temporary) / "plaintext"
            store.mkdir()
            (store / "cipherfs-store.json").write_bytes(nested_store_descriptor(("[",), 127))
            for script in ("recover.py", "recover_stream.py"):
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, "-B", str(Path(__file__).with_name(script)),
                         "export-store", str(store), str(target)],
                        env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret),
                        capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stderr, "error: store descriptor nests too deeply\n")
                    self.assertFalse(target.exists())


    # File modes do not deny root or Windows, so the open itself is made to fail.
    DENY_DESCRIPTOR = """
import builtins, errno, os, runpy, sys
real_open = builtins.open
def deny(file, *args, **kwargs):
    if str(file).endswith("cipherfs-store.json"):
        raise PermissionError(errno.EACCES, "Permission denied", file)
    return real_open(file, *args, **kwargs)
builtins.open = deny
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(sys.argv[0]))
runpy.run_path(sys.argv[0], run_name="__main__")
"""

    def test_both_commands_report_an_unreadable_store_in_one_line(self):
        fixture = StreamRecoveryTests.fixture
        secret = (fixture / "recovery-key.txt").read_text().strip()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            missing, directory, denied, plain = (
                root / name for name in ("missing", "directory", "denied", "plain"))
            (missing / "s").mkdir(parents=True)
            (missing / "s" / recover.base32(bytes([1]) * 16)).touch()
            (directory / "cipherfs-store.json").mkdir(parents=True)
            denied.mkdir()
            (denied / "cipherfs-store.json").write_bytes(store_descriptor_wire())
            plain.write_bytes(b"not a store")
            unread = "cannot read store descriptor"
            cases = [
                ("missing descriptor", missing, unread, ()),
                ("descriptor is a directory", directory, unread, ()),
                ("descriptor is not readable", denied, unread, ("-c", self.DENY_DESCRIPTOR)),
                ("missing root", root / "absent", "is unavailable", ()),
                ("root is a file", plain, "is unavailable", ()),
            ]
            for name, store, reason, shim in cases:
                for script in ("recover.py", "recover_stream.py"):
                    with self.subTest(case=name, script=script):
                        target = root / "plaintext"
                        result = subprocess.run(
                            [sys.executable, "-B", *shim, str(Path(__file__).with_name(script)),
                             "export-store", str(store), str(target)],
                            env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret),
                            capture_output=True, text=True, check=False)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                        self.assertTrue(result.stderr.startswith("error: "), result.stderr)
                        self.assertIn(reason, result.stderr)
                        self.assertNotIn(secret, result.stderr)
                        self.assertFalse(target.exists())

class SymlinkExportTests(unittest.TestCase):
    """Both commands check link targets on the decrypted content, export the
    rest of the store, and never let a link steer a later path."""

    LINK, PLAIN, LIMIT = "inode/symlink", "text/plain", 12_288

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def export_both(self, entries, lose=()):
        """Export one store with each command; both must agree. Returns (exit
        code, exported files, report or None, stderr per command, objects)."""
        store = self.root / "store"
        secret, packs, objects = write_content_store([store], entries)
        for plaintext in lose:
            (store / packs[plaintext]).unlink()
        outcomes, diagnostics = [], []
        for script in ("recover.py", "recover_stream.py"):
            target = self.root / ("out-" + script)
            result = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).with_name(script)), "export-store",
                 str(store), str(target)],
                env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret), capture_output=True, text=True)
            self.assertTrue(target.is_dir(), result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            report = target / "missing.json"
            recorded = report.read_text() if report.exists() else "null"
            for text in (result.stdout, result.stderr, recorded):
                self.assertNotIn(secret, text)
            self.assertFalse([path for path in target.rglob("*") if path.is_symlink()])
            files = {str(path.relative_to(target)): path.read_bytes()
                     for path in target.rglob("*") if path.is_file() and path != report}
            loaded = json.loads(recorded)
            if loaded is not None:
                loaded.pop("missing_files_count", None)
            outcomes.append((result.returncode, files, loaded))
            diagnostics.append(result.stderr)
        self.assertEqual(outcomes[0], outcomes[1])
        return (*outcomes[0], diagnostics, objects)

    def test_valid_targets_become_regular_files_with_a_notice(self):
        links = {
            "one": [b"a"],
            "longest": [b"x" * self.LIMIT],
            "utf8": [b"caf\xc3\xa9"],
        }
        entries = [(path, self.LINK, units) for path, units in links.items()]
        entries.append(("kept", self.PLAIN, [b"ordinary"]))
        code, files, report, diagnostics, _ = self.export_both(entries)
        self.assertEqual(code, 0, diagnostics)
        self.assertIsNone(report)
        self.assertEqual(files, dict({path: b"".join(units) for path, units in links.items()},
                                     kept=b"ordinary"))
        for stderr in diagnostics:
            for path in links:
                self.assertIn("symlink materialized as regular file: %s\n" % path, stderr)
            self.assertNotIn("regular file: kept", stderr)

    def test_invalid_targets_are_left_out_of_a_partial_export(self):
        text, nul = "is not valid UTF-8", "contains a NUL byte"
        cases = {
            "not-text": ([b"\xff\xfe"], text),
            "nul": ([b"bad\0target"], nul),
        }
        entries = [("links/" + path, self.LINK, units) for path, (units, _) in cases.items()]
        entries += [("good-link", self.LINK, [b"kept"]), ("kept", self.PLAIN, [b"ordinary"]),
                    ("empty-file", self.PLAIN, [])]
        code, files, report, diagnostics, _ = self.export_both(entries)
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {"good-link": b"kept", "kept": b"ordinary", "empty-file": b""})
        reasons = ["symlink target for %r %s" % ("links/" + path, why)
                   for path, (_, why) in sorted(cases.items())]
        self.assertEqual(sorted(report["partial_reasons"]), sorted(reasons))
        self.assertEqual((report["missing_paths"], report["colliding_paths"]), ([], []))
        for stderr in diagnostics:
            for reason in reasons:
                self.assertIn("partial recovery: %s\n" % reason, stderr)
            self.assertNotIn("regular file: links/", stderr)

    def test_multi_unit_link_is_rejected_during_replay(self):
        code, files, report, diagnostics, _ = self.export_both([
            ("split", self.LINK, [b"caf\xc3", b"\xa9"]),
        ])
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {})
        self.assertIn("requires a single inline unit", report["partial_reasons"][0])

    def test_empty_link_is_rejected_during_replay(self):
        code, files, report, diagnostics, _ = self.export_both([("empty", self.LINK, [])])
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {})
        self.assertIn("requires a single inline unit", report["partial_reasons"][0])

    def test_oversized_target_is_rejected_without_its_content(self):
        long_target = b"x" * (self.LIMIT + 1)
        code, files, report, diagnostics, _ = self.export_both(
            [("long", self.LINK, [long_target])],
            lose=(long_target,))
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {})
        self.assertTrue(
            any("symlink ContentBody requires a single inline unit of 1..=12,288 bytes" in r
                for r in report["partial_reasons"]),
            report["partial_reasons"])

    def test_invalid_object_link_is_left_out_of_the_object_mapping(self):
        code, files, report, diagnostics, _ = self.export_both(
            [(None, self.LINK, [b"kept"])])
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {})
        self.assertTrue(
            any("symlink only permitted in PATH namespace" in r for r in report["partial_reasons"]),
            report["partial_reasons"])

    def test_later_paths_never_go_through_a_link(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "existing").write_bytes(b"untouched")
        entries = [
            ("absolute", self.LINK, [str(outside).encode()]),
            ("absolute/planted", self.PLAIN, [b"planted"]),
            ("absolute/existing", self.PLAIN, [b"overwritten"]),
            ("relative", self.LINK, [b"../outside"]),
            ("relative/planted", self.PLAIN, [b"planted"]),
            # An invalid link is not there to collide with.
            ("hollow", self.LINK, [b"bad\0target"]),
            ("hollow/child", self.PLAIN, [b"child"]),
        ]
        code, files, report, diagnostics, _ = self.export_both(entries)
        self.assertEqual(code, 3, diagnostics)
        self.assertEqual(files, {"absolute": str(outside).encode(), "relative": b"../outside",
                                 "hollow/child": b"child"})
        self.assertEqual(report["colliding_paths"],
                         ["absolute/existing", "absolute/planted", "relative/planted"])
        self.assertEqual({path.name: path.read_bytes() for path in outside.iterdir()},
                         {"existing": b"untouched"})


if __name__ == "__main__":
    unittest.main()
