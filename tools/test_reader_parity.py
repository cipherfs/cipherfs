"""Compare the independent exports with native reference fixtures."""
from argparse import Namespace
from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
import struct
import subprocess
import sys
import json
import tempfile
import unittest
from unittest.mock import patch

import recover
import recover_stream


@unittest.skipUnless(os.environ.get("CIPHERFS_BOUNDARY_FIXTURE_PATH"), "requires the full native candidate")
class FullCandidateTests(unittest.TestCase):
    def test_full_candidate(self):
        wire = Path(os.environ["CIPHERFS_BOUNDARY_FIXTURE_PATH"]).with_suffix(".candidate").read_bytes()
        self.assertLessEqual(len(wire) + 6, 3 * 1024 * 1024)
        # Its predecessor chain is absent: check the signed lists themselves.
        with self.assertRaises(recover.MissingAnchorBase):
            recover.parse_anchor_candidate(wire)
        candidate = recover.parse_signed_candidate(wire)
        candidate["frontier"] = candidate["listed_frontier"]
        candidate["authority_tips"] = candidate["listed_authority_tips"]
        self.assertEqual(len(candidate["frontier"]), 16384)
        self.assertEqual(len(candidate["authority_tips"]), 16384)
        self.assertEqual(len(candidate["plans"]), 512)
        maximum = (1 << 64) - 1
        self.assertEqual(candidate["height"], maximum)
        self.assertEqual(candidate["finalized_epoch_ms"], maximum)
        for entry, tip in zip(candidate["frontier"], candidate["authority_tips"]):
            self.assertEqual(entry[0], tip[0])
            self.assertEqual(entry[1], maximum)
            self.assertEqual(tip[1:3], (maximum, maximum))


@unittest.skipUnless(sys.platform.startswith("linux") and os.environ.get("CIPHERFS_LARGE_EXPORT_FIXTURE_PATH"),
                     "requires the native large-file fixture and Linux address-space limits")
class LargeFileExportTests(unittest.TestCase):
    def test_both_bundled_readers_export_over_the_process_memory_budget(self):
        import hashlib
        import resource

        fixture = Path(os.environ["CIPHERFS_LARGE_EXPORT_FIXTURE_PATH"])
        budget_bytes = 320 * 1024 * 1024
        length_bytes = 384 * 1024 * 1024

        def constrain_address_space():
            resource.setrlimit(resource.RLIMIT_AS, (budget_bytes, budget_bytes))

        expected = hashlib.sha256()
        unit = b"\x91" * (1024 * 1024)
        for _ in range(length_bytes // len(unit)):
            expected.update(unit)
        cases = (
            ("vault", "export", {"CIPHERFS_PASSWORD_SECRET": "pw"}, []),
            ("store", "export-store",
             {"CIPHERFS_RECOVERY_KEY_SECRET": (fixture / "recovery-key.txt").read_text().strip()},
             ["--trust-anchor", str(fixture / "init-info.json")]),
        )
        with tempfile.TemporaryDirectory() as temporary:
            for kind, command, credentials, arguments in cases:
                with self.subTest(kind=kind):
                    source = fixture / kind
                    target = Path(temporary) / kind
                    result = subprocess.run(
                        [sys.executable, "-B", str(source / "recover.py"), command,
                         str(source), str(target), *arguments],
                        env={**os.environ, **credentials}, capture_output=True, text=True,
                        preexec_fn=constrain_address_space, timeout=300,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    recovered = target / "large.bin"
                    self.assertEqual(recovered.stat().st_size, length_bytes)
                    with recovered.open("rb") as output:
                        self.assertEqual(hashlib.file_digest(output, "sha256").digest(), expected.digest())


class RecoveryCandidateTests(unittest.TestCase):
    def test_store_candidates_in_both_orders_and_without_a_valid_candidate(self):
        fixture = Path(os.environ["CIPHERFS_RECOVERY_CANDIDATE_FIXTURE_PATH"])
        store = fixture / "store"
        candidates = (fixture / "candidates.txt").read_text().splitlines()
        expected = (fixture / "body.txt").read_bytes()
        real_walk = os.walk

        def ordered_walk(names):
            def walk(root, **options):
                for directory, children, files in real_walk(root, **options):
                    if Path(directory) == store / "r":
                        # Candidates sit in one directory per key epoch.
                        below = {path.relative_to(store).as_posix()
                                 for path in Path(directory).rglob("*") if path.is_file()}
                        self.assertEqual(below, set(candidates))
                        children[:] = []
                        # Deliver one entry per yield to control the order through
                        # the store reader's per-directory alphabetical sort.
                        for name in names:
                            yield str(store / Path(name).parent), [], [Path(name).name]
                    else:
                        yield directory, children, files
            return walk

        readers = {
            "regular": recover.command_export_store,
            "stream": lambda args: recover_stream.export_store(args, args.store, False),
        }
        orders = {
            "invalid-first": candidates,
            "valid-first": list(reversed(candidates)),
            "invalid-only": candidates[:-1],
        }
        key = (fixture / "recovery-key.txt").read_text().strip()
        with tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=key):
            for reader_name, read in readers.items():
                for order, names in orders.items():
                    with self.subTest(reader=reader_name, order=order):
                        target = Path(scratch) / (reader_name + "-" + order)
                        args = Namespace(store=str(store), target=str(target),
                                         trust_anchor=str(fixture / "init-info.json"))
                        diagnostics = StringIO()
                        with patch.object(recover.os, "walk", ordered_walk(names)), redirect_stderr(diagnostics):
                            result = read(args)
                        for rejected in candidates[:-1]:
                            self.assertIn("ignored store object: " + rejected, diagnostics.getvalue())
                        if order == "invalid-only":
                            self.assertNotEqual(result, 0)
                            self.assertIn("no matching recovery object", diagnostics.getvalue())
                            self.assertFalse((target / "body.txt").exists())
                        else:
                            self.assertFalse(result, diagnostics.getvalue())
                            self.assertEqual((target / "body.txt").read_bytes(), expected)


    def test_candidate_resource_and_io_errors_abort_even_with_a_good_candidate(self):
        fixture = Path(os.environ["CIPHERFS_RECOVERY_CANDIDATE_FIXTURE_PATH"])
        root = fixture / "store"
        candidates = (fixture / "candidates.txt").read_text().splitlines()
        malformed = root / candidates[0]
        key = recover.parse_recovery_key((fixture / "recovery-key.txt").read_text().strip())
        anchor = recover.parse_init_info_trust_anchor((fixture / "init-info.json").read_bytes())
        real_open = open
        parse = recover.parse_recovery_envelope
        invalid_signature = (root / candidates[1]).read_bytes()

        def fail_read(path, *args, **kwargs):
            if Path(path) == malformed:
                raise PermissionError("fixture denied candidate read")
            return real_open(path, *args, **kwargs)

        def small_budget(wire, **kwargs):
            if wire == invalid_signature:
                return parse(wire, max_wire_bytes=len(wire) - 1, **kwargs)
            return parse(wire, **kwargs)

        with patch.object(recover, "open", side_effect=fail_read, create=True):
            with self.assertRaisesRegex(PermissionError, "candidate read"):
                recover.Store(str(root), key, anchor)
        with patch.object(recover, "parse_recovery_envelope", side_effect=small_budget):
            with self.assertRaisesRegex(recover.ResourceLimitError, "local budget"):
                recover.Store(str(root), key, anchor)


@unittest.skipUnless(os.environ.get("CIPHERFS_RECOVERY_BINDING_FIXTURE_PATH"),
                     "requires the native recovery-binding fixture")
class RecoveryBindingTests(unittest.TestCase):
    """Identity and entitlement come from the recovery key's signed rotation (F11)."""

    def export(self, reader, store, key_file, anchor_file, target):
        fixture = Path(os.environ["CIPHERFS_RECOVERY_BINDING_FIXTURE_PATH"])
        key = (fixture / key_file).read_text().strip()
        args = Namespace(store=str(fixture / store), target=str(target),
                         trust_anchor=str(fixture / anchor_file) if anchor_file else None)
        diagnostics = StringIO()
        with patch.dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=key), redirect_stderr(diagnostics):
            try:
                result = reader(args)
            except recover.FormatError as error:
                result = "error: " + str(error)
        return result, diagnostics.getvalue()

    def test_both_readers_separate_current_historical_and_foreign(self):
        readers = {
            "regular": recover.command_export_store,
            "stream": lambda args: recover_stream.export_store(args, args.store, False),
        }
        cases = (
            # The rotated key on the latest store, with and without the anchor.
            ("current", "store", "second-key.txt", "init-info.json", True, "current"),
            ("current-no-anchor", "store", "second-key.txt", None, True, "current"),
            # The first key was current in the old backup.
            ("old-backup", "old-store", "first-key.txt", "init-info.json", True, "current"),
            # The first key still reads history but is no longer entitled to join.
            ("historical", "store", "first-key.txt", "init-info.json", False, "historical"),
            # An independently saved anchor of another vault never verifies.
            ("anchor-mismatch", "store", "second-key.txt", "other-init-info.json", False, None),
        )
        with tempfile.TemporaryDirectory() as scratch:
            for reader_name, reader in readers.items():
                for name, store, key, anchor, success, standing in cases:
                    with self.subTest(reader=reader_name, case=name):
                        target = Path(scratch) / (reader_name + "-" + name)
                        result, diagnostics = self.export(reader, store, key, anchor, target)
                        self.assertNotIn("recovery key: current" if standing != "current"
                                         else "recovery key: historical", diagnostics)
                        if standing is not None:
                            self.assertIn("recovery key: " + standing, diagnostics)
                            self.assertIn("vault identity: confirmed", diagnostics)
                        if success:
                            self.assertFalse(result, diagnostics)
                            self.assertEqual((target / "before.txt").read_bytes(),
                                             b"written before the rotation\n")
                        else:
                            self.assertTrue(result, diagnostics)
                        if store == "store" and success:
                            self.assertEqual((target / "after.txt").read_bytes(),
                                             b"written after the rotation\n")
                        if name == "historical":
                            self.assertFalse((target / "after.txt").exists())


class ContentFrameParityTests(unittest.TestCase):
    def test_declared_size_lower_bound_precedes_the_frame_length_check(self):
        for size in range(3):
            frame = bytes.fromhex("28 b5 2f fd 20") + bytes([size, (size << 3) | 1, 0, 0]) + bytes(size)
            self.assertEqual(recover.zstd_frame_header(frame), (size, size))
            reason = "declares no content" if size == 0 else "frame is not shorter"
            with self.assertRaisesRegex(recover.FormatError, reason):
                recover.check_zstd_frame(frame, size)

    def test_every_native_content_frame_case_gives_the_same_result(self):
        with open(os.environ["CIPHERFS_CONTENT_FRAME_FIXTURE_PATH"], encoding="utf-8") as source:
            fixture = json.load(source)
        self.assertEqual(recover.verify_content_frames(fixture["frames"]), fixture["native"])
        self.assertEqual(recover.verify_mixed_packs(fixture["mixed"]), fixture["mixed_schemes"])


class RetainedLimits(unittest.TestCase):
    @staticmethod
    def _seal_page(vault_id, epoch, kind, key, plaintext):
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt
        prefix = (recover.PAGE_MAGIC
                  + struct.pack(">I", 1)
                  + vault_id
                  + struct.pack(">II", recover.PAGE_HEADER_BYTES, 1)
                  + epoch
                  + struct.pack(">II", 1, kind))
        nonce = recover.page_nonce(key, prefix, plaintext)
        ct = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, prefix, nonce, key)
        wire = prefix + nonce + ct
        name = recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire), 1)
        return name, wire

    def test_branch_count(self):
        for count in (8191, 8192, 8193):
            names = [recover._checkpoint_data_name(i.to_bytes(32, "big"), recover.PAGE_OVERHEAD_BYTES)
                     for i in range(count)]
            wire = (struct.pack(">BI", 1, count)
                    + b"".join(struct.pack(">I", 1) + recover.parse_object_name(name)[1][0]
                               + struct.pack(">I", recover.PAGE_OVERHEAD_BYTES) for name in names))
            if count <= 8192:
                self.assertEqual(recover.decode_page_list_branch(wire), (1, names))
            else:
                with self.assertRaises(recover.FormatError):
                    recover.decode_page_list_branch(wire)

    def test_list_depth(self):
        for depth in range(1, 4):
            end = 8192 ** depth
            self.assertEqual(recover.page_list_depth(end - 1), depth)
            self.assertEqual(recover.page_list_depth(end), depth)
            if depth < 3:
                self.assertEqual(recover.page_list_depth(end + 1), depth + 1)
            else:
                with self.assertRaises(recover.FormatError):
                    recover.page_list_depth(end + 1)

    def test_compacted_version_and_pack_leaves(self):
        # PageKind 33 (CompactedData): u32be(1) || u32be(count: 1..=21399) || count * (VersionId32 || FileId16 || u8(class))
        fid1, fid2 = (1).to_bytes(16, "big"), (2).to_bytes(16, "big")
        ok_versions = (struct.pack(">II", 1, 2)
                       + (1).to_bytes(32, "big") + fid1 + b"\x01"
                       + (2).to_bytes(32, "big") + fid2 + b"\x03")
        self.assertEqual(
            recover.decode_compacted_version_page(ok_versions),
            [((1).to_bytes(32, "big"), fid1, 1), ((2).to_bytes(32, "big"), fid2, 3)],
        )
        with self.assertRaises(recover.FormatError):
            recover.decode_compacted_version_page(struct.pack(">II", 1, 21400) + bytes(21400 * 49))
        with self.assertRaises(recover.UnsupportedVersion):
            recover.decode_compacted_version_page(struct.pack(">II", 2, 1) + bytes(48) + b"\x01")
        with self.assertRaises(recover.FormatError):
            recover.decode_compacted_version_page(struct.pack(">II", 1, 1) + bytes(48) + b"\x04")

        # PageKind 37 (CompactedPackData): u32be(count: 1..=13107) || count * PackId80
        def pack80(slot):
            return bytes([1]) * 32 + struct.pack(">QI", slot, 1) + bytes([2]) * 32 + struct.pack(">I", 128)

        ok_packs = struct.pack(">I", 2) + pack80(1) + pack80(2)
        self.assertEqual(recover.decode_compacted_pack_page(ok_packs), [pack80(1), pack80(2)])
        with self.assertRaises(recover.FormatError):
            recover.decode_compacted_pack_page(struct.pack(">I", 2) + pack80(2) + pack80(1))
        with self.assertRaises(recover.FormatError):
            recover.decode_compacted_pack_page(struct.pack(">I", 13108) + bytes(13108 * 80))

    def test_bitmap_blocks(self):
        capacity = 1048576
        for size in (capacity - 1, capacity, capacity + 1):
            data = b"\x80" + bytes(size - 2) + b"\x01"
            pages = [data[i:i + capacity] for i in range(0, size, capacity)]
            self.assertEqual(bytes(recover.decode_bitmap_pages(pages, size * 8)), data)
            with self.assertRaises(recover.FormatError):
                recover.decode_bitmap_pages(pages[:-1], size * 8)
        with self.assertRaises(recover.FormatError):
            recover.decode_bitmap_pages([data], size * 8)

    def test_generation_count_at_maximum_height(self):
        vault_id, epoch, key = bytes([3]) * 16, bytes([5]) * 32, bytes([7]) * 32
        maximum = (1 << 64) - 1
        for count in (63, 64, 65):
            runs = {(maximum << bit) & maximum: bit for bit in range(min(count, 64))}
            if count == 65:
                runs[1] = 64
            data, gens = {}, []
            for end, identity in sorted(runs.items()):
                d_name, d_wire = self._seal_page(
                    vault_id, epoch, recover.PAGE_KIND_COMPACTED_DATA, key,
                    struct.pack(">II", 1, 1) + identity.to_bytes(8, "big") + bytes(24) + bytes(16) + b"\x01")
                data[d_name] = d_wire
                plist = {"count": 1, "depth": 0, "top": d_name}
                gens.append((end, plist))
            if count == 65:
                with self.assertRaises(recover.FormatError):
                    recover.compacted_generations(gens, data, vault_id, lambda _: key, 1, maximum)
            else:
                expected = {i.to_bytes(8, "big") + bytes(24): (bytes(16), 1) for i in range(count)}
                self.assertEqual(
                    recover.compacted_generations(gens, data, vault_id, lambda _: key, 1, maximum),
                    expected)


class FormatBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(os.environ["CIPHERFS_BOUNDARY_FIXTURE_PATH"])
        self.keys = {bytes(32): (self.root / "index-key.bin").read_bytes()}

    def read_version(self, name):
        wire = (self.root / name).read_bytes()
        segment = recover.open_core_segment(wire, self.keys)
        return recover.StoredVersion.from_record(segment, 0, bytes([3]) * 32)

    def test_signed_path_and_component_limits_are_utf8_byte_counts(self):
        for label, accepted_length, diagnostic in (
                ("path", 12_288, "path exceeds its byte limit"),
                ("component", 765, "noncanonical path")):
            with self.subTest(limit=label):
                version = self.read_version(label + "-0.cfs")
                self.assertEqual(len(version.path.encode("utf-8")), accepted_length)
                with self.assertRaisesRegex(recover.FormatError, diagnostic):
                    self.read_version(label + "-1.cfs")

    def test_open_content_and_closed_unit_extension_fields(self):
        version = self.read_version("retired-content-new.cfs")
        self.assertEqual(version.content.units[0].plain_length, 1)
        with self.assertRaises(recover.FormatError):
            self.read_version("retired-unit-new.cfs")

    def test_signed_unit_limit_is_checked_before_pack_lookup(self):
        version = self.read_version("unit-0.cfs")
        self.assertEqual(version.content.units[0].plain_length, 16 * 1024 * 1024)
        with self.assertRaisesRegex(recover.FormatError, "invalid content unit"):
            self.read_version("unit-1.cfs")

    def test_checkpoint_contribution_and_locator_bounds_on_signed_originals(self):
        limit = recover.checkpoint_contribution_admission_max(
            8 * 1024 * 1024, recover.ADMISSION_HEADROOM_BYTES)
        self.assertEqual(limit, 8_384_451)

        def largest_record(segment):
            sizes = []
            for raw, commit_time in zip(segment.records, segment.record_commits):
                tag = next(iter(recover.Message(raw).fields))
                size = recover.checkpoint_record_contribution_size(tag, raw, commit_time)
                if size is not None:
                    sizes.append(size)
            return max(sizes)

        def descriptor(wire):
            payload, _, header = self.unchecked_payload(wire)
            value = recover.checkpoint_segment_input(wire, payload, *header)
            return recover.checkpoint_contribution_size(40, len(value))

        cases = (
            ("version", "", "contribution exceeds", lambda wire, segment: largest_record(segment), limit),
            ("retirement", "", "contribution exceeds", lambda wire, segment: largest_record(segment), limit),
            ("locator", "", "locator record exceeds", lambda wire, segment: len(segment.records[0]),
             recover.MAX_PACK_LOCATOR_RECORD_BYTES),
        )
        for label, encoding, diagnostic, measure, bound in cases:
            with self.subTest(record=label, encoding=encoding):
                accepted = (self.root / f"checkpoint-{label}{encoding}-0.cfs").read_bytes()
                rejected = (self.root / f"checkpoint-{label}{encoding}-1.cfs").read_bytes()
                below = (self.root / f"checkpoint-{label}{encoding}--1.cfs").read_bytes()
                below_store = recover.open_core_segment(below, self.keys)
                self.assertEqual(recover.open_segment(below, self.keys).records, below_store.records)
                self.assertEqual(measure(below, below_store), bound - 1)
                vault_layout = recover.open_segment(accepted, self.keys)
                store_layout = recover.open_core_segment(accepted, self.keys)
                self.assertEqual(vault_layout.records, store_layout.records)
                self.assertEqual(len(store_layout.records), 1)
                _, unchecked, _ = self.unchecked_payload(rejected)
                if label == "locator":
                    # The separate locator record bound, as before.
                    self.assertLessEqual(measure(accepted, store_layout), bound)
                    self.assertGreater(measure(rejected, unchecked), bound)
                else:
                    self.assertEqual(measure(accepted, store_layout), bound)
                    self.assertEqual(measure(rejected, unchecked), bound + 1)
                for reader in (recover.open_segment, recover.open_core_segment):
                    with self.assertRaisesRegex(recover.FormatError, diagnostic):
                        reader(rejected, self.keys)
        # The proof descriptor shares only its signed segment; a reader derives
        # every other field from that segment, exactly as the full builder does.
        # Author lists are closed messages, so no descriptor boundary remains.
        accepted = (self.root / "checkpoint-proof-0.cfs").read_bytes()
        segment = recover.open_segment(accepted, self.keys)
        arguments = (accepted, segment.payload, segment.device, segment.seq, segment.epoch)
        value = recover.checkpoint_segment_input(*arguments)
        self.assertEqual(value, recover.checkpoint_field(16, accepted))
        derived = recover.expand_checkpoint_descriptor(
            value, self.keys, segment.device + segment.seq.to_bytes(8, "big"))
        self.assertEqual(derived.original, recover.checkpoint_segment_full_input(
            accepted, segment.payload, segment.epoch, include_proof=True))

    def unchecked_payload(self, wire):
        """Decrypt a signed segment without admission checks, to measure what admission rejects."""
        _, _, device, seq, epoch, _, _ = recover.authenticate_segment_header(wire)
        plaintext = recover.aead_open(1, self.keys[epoch], wire[120:144], wire[144:-64], wire[:120])
        payload = recover.Message(plaintext)
        segment = recover.Segment()
        segment.records = [record.bytes(1) for record in payload.repeated_messages(2)]
        segment.record_commits = [record.uint(2) for record in payload.repeated_messages(2)]
        return payload, segment, (device, seq, epoch)

    def test_segment_and_container_byte_limits(self):
        wire = (self.root / "container-bytes.cfs").read_bytes()
        self.assertEqual(len(wire), 33_554_432)
        [(_, _, segment)] = recover.container_segments(wire, sealed=True)
        self.assertEqual(len(segment), 33_554_416)
        recover.open_core_segment(segment, self.keys)
        with self.assertRaisesRegex(recover.ResourceLimitError, "segment exceeds"):
            recover.open_core_segment(segment + b"\0", self.keys)
        with self.assertRaisesRegex(recover.ResourceLimitError, "container exceeds"):
            recover.container_segments(wire + b"\0", sealed=True)

    def test_container_entry_count(self):
        wire = (self.root / "container-count.cfs").read_bytes()
        self.assertEqual(len(recover.container_segments(wire, sealed=True)), 4096)
        excess = (self.root / "container-count-over.cfs").read_bytes()
        with self.assertRaisesRegex(recover.ResourceLimitError, "entry limit"):
            recover.container_segments(excess, sealed=True)

    def test_store_descriptor_and_object_name_byte_limits(self):
        descriptor = (self.root / "descriptor.json").read_bytes()
        self.assertEqual(len(descriptor), 65_536)
        recover.parse_store_descriptor(descriptor)
        with self.assertRaisesRegex(recover.FormatError, "exceeds 65536"):
            recover.parse_store_descriptor(descriptor + b" ")
        name = (self.root / "object-name.txt").read_text(encoding="utf-8")
        self.assertEqual(len(name.encode("utf-8")), 256)
        with self.assertRaisesRegex(recover.FormatError, "unknown object kind"):
            recover.parse_object_name(name)
        with self.assertRaisesRegex(recover.FormatError, "byte limit"):
            recover.parse_object_name(name + "x")

    def test_argon2_limits_before_derivation(self):
        for label, expected in (
                ("memory", (262_144, 1, 1)),
                ("iterations", (8, 10, 1)),
                ("parallelism", (128, 1, 16))):
            with self.subTest(limit=label), patch.object(recover, "argon2id", return_value=bytes(32)) as derive:
                accepted = (self.root / ("argon2-" + label + "-0.pb")).read_bytes()
                rejected = (self.root / ("argon2-" + label + "-1.pb")).read_bytes()
                # The fixture's wrap is inert. A permitted configuration reaches
                # derivation before the wrap authentication check.
                with self.assertRaisesRegex(recover.FormatError, "wrong password"):
                    recover.unlock_with_password(accepted, "fixture")
                derive.assert_called_once_with(b"fixture", bytes([3]) * 16, *expected)
                derive.reset_mock()
                with self.assertRaisesRegex(recover.FormatError, "parameters exceed supported limits"):
                    recover.unlock_with_password(rejected, "fixture")
                derive.assert_not_called()


if __name__ == "__main__":
    unittest.main()
