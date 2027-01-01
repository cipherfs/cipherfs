"""Parser regressions run by the existing reference-decryptor container check."""

from pathlib import Path
import json
import os
import shutil
import struct
import unittest

import recover


def seal_page(kind, epoch, body, vault, key, nonce=bytes(24), aead_alg=1, epoch_hash_alg=1, version=1):
    """One Format-1 CFSPAGE\\n frame with 76-byte header (AAD = prefix)."""
    header = struct.pack(">I", epoch_hash_alg) + epoch + struct.pack(">II", aead_alg, kind)
    prefix = recover.PAGE_MAGIC + struct.pack(">I", version) + vault + struct.pack(">I", len(header)) + header
    sealed = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        body, prefix, nonce, key)
    return prefix + nonce + sealed


def page_ref(name):
    """The fixed-width 40-byte PageRef40 to the page called ``name``."""
    identity, length = recover.parse_object_name(name)[1]
    return struct.pack(">I", 1) + identity + struct.pack(">I", length)


def local_row_aad(table, key, algorithm=1):
    name = table.encode("utf-8")
    return (recover.LOCAL_ROW.encode() + b"\0" + struct.pack(">II", algorithm, len(name))
            + name + struct.pack(">I", len(key)) + key)


def device_public_key(seed):
    return recover.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key().public_bytes_raw()

def synthetic_admission_bundle_field():
    """Public ciphertext shape for synthetic authority-event fixtures."""
    x_ct = recover.X25519PrivateKey.from_private_bytes(b"\x11" * 32).public_key().public_bytes_raw()
    ct = bytes(recover.ML_KEM_CIPHERTEXT_BYTES) + x_ct
    kem = uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, ct)
    frame = uint_field(1, 1) + bytes_field(2, bytes(24)) + bytes_field(3, bytes(90))
    return bytes_field(11, bytes_field(1, kem) + bytes_field(2, frame))


class PackSizeBoundaryTests(unittest.TestCase):
    def test_pack_size_boundaries_are_shared_by_identity_readers(self):
        path = Path(__file__).resolve().parents[1] / "tests/core/pack-size-boundaries.txt"
        for line in path.read_text().splitlines():
            outcome, encoded = line.split()
            raw = bytes.fromhex(encoded)
            owner, slot, hash_alg, digest_value, length = struct.unpack(">32sQI32sI", raw)
            self.assertEqual(hash_alg, 1)
            identity = raw
            name = recover.sharded_object_name("p", owner, slot, digest_value, length)
            digest = uint_field(1, 1) + bytes_field(2, digest_value)
            unit = bytes_field(1, digest) + uint_field(3, length)
            group = uint_field(1, 1) + bytes_field(2, digest) + bytes_field(4, unit)
            locator_wire = uint_field(1, slot) + bytes_field(2, digest) + uint_field(3, length) + bytes_field(4, group)
            readers = (
                lambda: recover.pack_identity(identity),
                lambda: recover.parse_object_name(name),
                lambda: recover.pack_locator_identity(recover.Message(locator_wire), owner),
                lambda: recover.check_core_record(2, recover.Message(locator_wire), owner),
                lambda: recover.pack_id_object_path(identity, 13),
            )
            with self.subTest(outcome=outcome, length=length):
                if outcome == "accept":
                    self.assertEqual(length, 33554432)
                    for read in readers:
                        read()
                else:
                    self.assertEqual(outcome, "reject")
                    self.assertEqual(length, 33554433)
                    for read in readers:
                        with self.assertRaisesRegex(recover.FormatError, "33554432"):
                            read()


class XWingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(__file__).resolve().parents[1] / "tests/core"
        cls.vectors = [{key: bytes.fromhex(value) for key, value in entry.items()}
                       for entry in json.loads((directory / "x_wing_revision_11.json").read_text())]
        cls.rejections = json.loads((directory / "x_wing_rejection_cases.json").read_text())

    @staticmethod
    def typed_key(value):
        return uint_field(1, 2) + bytes_field(2, value)

    @classmethod
    def sealed_box(cls, encapsulation, nonce, ciphertext):
        aead = uint_field(1, 1) + bytes_field(2, nonce) + bytes_field(3, ciphertext)
        return bytes_field(1, cls.typed_key(encapsulation)) + bytes_field(2, aead)

    def test_revision_11_vectors(self):
        self.assertEqual(len(self.vectors), 3)
        for index, vector in enumerate(self.vectors):
            with self.subTest(vector=index):
                self.assertEqual(vector["seed"], vector["sk"])
                key = recover.XWingPrivateKey(vector["seed"])
                self.assertEqual(key.public, vector["pk"])
                self.assertEqual(key.decapsulate(vector["ct"]), vector["ss"])
                self.assertEqual(recover.recipient_key(
                    recover.Message(self.typed_key(vector["pk"]))), vector["pk"])

    @staticmethod
    def mutate(value, case):
        operation = case["operation"]
        if operation == "truncate":
            return value[:case["length"]]
        value = bytearray(value)
        offset = case["offset"]
        if operation == "replace":
            replacement = bytes.fromhex(case["hex"])
            value[offset:offset + len(replacement)] = replacement
        elif operation == "or":
            value[offset] |= case["value"]
        elif operation == "mask_or":
            value[offset] = (value[offset] & case["and"]) | case["or"]
        elif operation == "fill":
            length = case["length"]
            value[offset:offset + length] = bytes([case["value"]]) * length
        elif operation == "xor":
            value[offset] ^= case["value"]
        else:
            raise AssertionError("unknown vector operation: " + operation)
        return bytes(value)

    def test_shared_rejection_cases(self):
        self.assertEqual(self.rejections["baseline"], "x_wing_revision_11.json[0]")
        vector = self.vectors[0]
        key = recover.XWingPrivateKey(vector["sk"])
        nonce, label, context, plain = bytes(24), b"purpose", b"context", b"epoch key"
        binding = bytes.fromhex("00000002") + vector["ct"] + vector["pk"]
        outer_key = recover.derive_key("cipherfs x-wing sealed box v1", vector["ss"] + binding)
        aad = label + bytes.fromhex("0000000001") + binding + context
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            plain, aad, nonce, outer_key)
        sealed = self.sealed_box(vector["ct"], nonce, ciphertext)
        self.assertEqual(recover.open_sealed_box(key, sealed, label, context), plain)
        with self.assertRaisesRegex(recover.FormatError, "sealed-box authentication failed"):
            recover.open_sealed_box(key, sealed, label, b"wrong context")

        verifier = uint_field(1, 1) + bytes_field(2, device_public_key(21))
        for case in self.rejections["cases"]:
            with self.subTest(case=case):
                invalid = self.mutate(vector[case["field"]], case)
                if "also" in case:
                    invalid = self.mutate(invalid, case["also"])
                stage = case["reject_at"]
                if stage == "recipient admission":
                    # The original carries this key in EpochKeys (tag 32) for later recovery.
                    epoch_digest = uint_field(1, 1) + bytes_field(2, bytes([1]) * 32)
                    rotation = (bytes_field(1, epoch_digest)
                                + bytes_field(16, self.typed_key(invalid))
                                + bytes_field(17, verifier))
                    with self.assertRaises(recover.FormatError):
                        recover.check_core_record(32, recover.Message(rotation))
                    continue
                box = self.sealed_box(invalid, nonce, ciphertext)
                if stage == "ciphertext framing":
                    with self.assertRaises(recover.FormatError):
                        recover.sealed_box_fields(recover.Message(box))
                    continue
                if stage == "decapsulation":
                    with self.assertRaisesRegex(recover.FormatError, "non-contributory"):
                        recover.sealed_box_fields(recover.Message(box))
                        key.decapsulate(invalid)
                    continue
                recover.sealed_box_fields(recover.Message(box))
                self.assertEqual(stage, "outer envelope authentication")
                self.assertNotEqual(key.decapsulate(invalid), vector["ss"])
                with self.assertRaisesRegex(recover.FormatError, "sealed-box authentication failed"):
                    recover.open_sealed_box(key, box, label, context)

    def test_recipient_rejects_second_coefficient_at_modulus(self):
        public = self.vectors[0]["pk"]
        invalid = public[:1] + bytes(((public[1] & 15) | 16, 208)) + public[3:]
        with self.assertRaisesRegex(recover.FormatError, "noncanonical ML-KEM public coefficient"):
            recover.recipient_key(recover.Message(self.typed_key(invalid)))

    def test_algorithm_text_vectors_include_hyphenated_x_wing_prefix(self):
        from unittest.mock import patch

        widths = [32, 32, 1216, 64, 16]
        prefixes = ["b3-", "ed25519-", "x-wing-", "ed25519-", ""]
        lines = [prefix + recover.base32(bytes(width)) for prefix, width in zip(prefixes, widths)]
        checker = recover.VectorChecker(".")
        check = {"file": "algorithm-values.txt", "lines": lines, "lengths": widths}
        with patch.object(checker, "file", return_value="\n".join(lines).encode("ascii")):
            checker.check_algorithm_values(check)

    def test_walkthrough_names_the_step_that_does_not_hold(self):
        import contextlib
        import io
        from unittest.mock import patch

        directory = Path(__file__).resolve().parents[1] / "tests/core"
        checks = json.loads((directory / "format-vectors/manifest.json").read_bytes())["checks"]
        check = next(check for check in checks if check["kind"] == "walkthrough")
        page, objects = ((directory / "vectors" / check[name]).read_bytes() for name in ("page", "objects"))

        def run(page, objects):
            files = {check["page"]: page, check["objects"]: objects}
            with patch.object(recover.VectorChecker, "file", lambda _, name: files[name]), \
                    contextlib.redirect_stderr(io.StringIO()):
                recover.VectorChecker(".").run(check)

        run(page, objects)
        lines = page.decode().splitlines(keepends=True)
        # A changed object is found at the first step that reads it: hashed names
        # in the listing, the open tail in its segments.
        tail = next(line for line in lines if "/.open-" in line)
        for start, heading in ((0, "Physical objects"), (int(tail.split("`")[3].split()[0]), "Segments")):
            changed = bytearray(objects)
            changed[start + 200] ^= 1
            with self.assertRaisesRegex(recover.FormatError, ": %s: " % heading):
                run(page, bytes(changed))
        # A changed value is found in its own row of its own section.
        for heading, label in (
                ("Recovery key and epoch keys", "box key"), ("Derived keys", "index key 1"),
                ("Segments", "a4 plaintext"), ("Versions", "edit VersionId"),
                ("First finality cut", "vote of device b"), ("Head bitmap", "head bitmap"),
                ("Merged presentation", "shown path"), ("Compaction", "retired bitmap"),
                ("Exported plaintext", "exported text")):
            at = next(index for index in range(lines.index("## %s\n" % heading), len(lines))
                      if lines[index].startswith("| %s | " % label))
            for replacement in ([], [lines[at].replace("` |", "0` |", 1)]):
                changed = "".join(lines[:at] + replacement + lines[at + 1:]).encode()
                with self.assertRaisesRegex(recover.FormatError, ": %s: %s differs" % (heading, label)):
                    run(changed, objects)

    def test_higher_store_format_requests_upgrade(self):
        descriptor = dict(format="cipherfs-store", version=2)
        with self.assertRaisesRegex(recover.FormatError, "unsupported"):
            recover.parse_store_descriptor(json.dumps(descriptor).encode())

    def test_higher_segment_format_requires_an_authentic_signature(self):
        signer = recover.Ed25519PrivateKey.generate()
        header = bytearray(recover.SEGMENT_MAGIC + bytes(136))
        struct.pack_into(">I", header, 8, recover.FORMAT + 1)
        header[12:28] = bytes([1]) * 16
        struct.pack_into(">I", header, 28, 1)
        header[32:64] = signer.public_key().public_bytes_raw()
        struct.pack_into(">QII", header, 64, 1, 1, 40)
        signed = bytes(header) + signer.sign(bytes(header))
        with self.assertRaisesRegex(recover.UnsupportedSegment, "unsupported"):
            recover.authenticate_segment_header(signed)
        with self.assertRaisesRegex(recover.FormatError, "invalid Ed25519 signature"):
            recover.authenticate_segment_header(signed[:100] + b"x" + signed[101:])

    def test_absent_recovery_authority_uses_field_presence(self):
        self.assertEqual(recover.optional_recovery_authority(recover.Message(b""), 1, 2),
                         (None, None))
        recipient = bytes_field(1, self.typed_key(self.vectors[0]["pk"]))
        with self.assertRaisesRegex(recover.FormatError, "incomplete recovery authority"):
            recover.optional_recovery_authority(recover.Message(recipient), 1, 2)

    def test_disabled_authority_does_not_use_provisional_verifiers(self):
        from unittest.mock import Mock

        authority = recover.CoreStoreAuthority.__new__(recover.CoreStoreAuthority)
        authority.store = Mock()
        self.assertFalse(authority.proof(Mock(), Mock(), None))
        authority.store.self_admission.assert_not_called()


class StrictEd25519Tests(unittest.TestCase):
    def test_shared_vectors(self):
        vectors = json.loads((Path(__file__).resolve().parents[1] /
                              "tests/core/ed25519-strict-vectors.json").read_text())
        for vector in vectors:
            with self.subTest(vector=vector["name"]):
                result = True
                try:
                    recover.ed25519_verify(bytes.fromhex(vector["public_key_hex"]),
                                           bytes.fromhex(vector["signature_hex"]),
                                           bytes.fromhex(vector["message_hex"]))
                except recover.FormatError:
                    result = False
                self.assertEqual(result, vector["valid"])

    def test_rotation_message_size(self):
        anchor = bytes(16), bytes(32), bytes(32)
        for size in (1215, 1216, 1217):
            args = anchor, bytes(size), bytes(32), bytes(32)
            if size == 1216:
                self.assertEqual(len(recover.recovery_rotation_message(*args)), 1410)
            else:
                with self.assertRaises(recover.FormatError):
                    recover.recovery_rotation_message(*args)

    def test_recovery_rotation_rejects_weak_verification_keys(self):
        def public_key(algorithm, value):
            return b"\x08" + varint(algorithm) + bytes_field(2, value)

        recipient = recover.XWingPrivateKey(bytes([5]) * 32).public
        epoch_digest = uint_field(1, 1) + bytes_field(2, bytes([6]) * 32)

        def rotation(verification_key):
            return recover.Message(
                bytes_field(1, epoch_digest) +
                bytes_field(16, public_key(recover.PUBLIC_KEY_X_WING, recipient)) +
                bytes_field(17, public_key(1, verification_key)) +
                bytes_field(19, varint(1 << 3) + varint(1) + bytes_field(2, bytes(64))))

        recover.check_core_record(32, rotation(device_public_key(7)))
        for weak in (bytes([1]) + bytes(31),
                     bytes.fromhex("ec" + "ff" * 30 + "7f")):
            with self.subTest(verification_key=weak.hex()):
                with self.assertRaisesRegex(recover.FormatError, "small-order Ed25519 point"):
                    recover.check_core_record(32, rotation(weak))

    def test_stored_segment_rejects_weak_signer_and_signature_point(self):
        manifest = json.loads((Path(__file__).resolve().parents[1] /
                               "tests/core/format-vectors/manifest.json").read_text())
        check = next(item for item in manifest["checks"] if item["kind"] == "causal-source-original")
        wire = bytes.fromhex(check["wire"])
        keys = {wire[84:116]: bytes.fromhex(check["index_key"])}
        identity = bytes([1]) + bytes(31)
        forged = bytearray(wire)
        forged[32:64] = identity
        forged[-64:] = identity + bytes(32)
        weak_r = bytearray(wire)
        weak_r[-64:-32] = bytes.fromhex("ec" + "ff" * 30 + "7f")
        for reader in (recover.open_segment, recover.open_core_segment):
            with self.subTest(reader=reader.__name__):
                reader(wire, keys)
                for corrupted in (forged, weak_r):
                    with self.assertRaisesRegex(recover.FormatError, "small-order Ed25519 point"):
                        reader(bytes(corrupted), keys)


class HostPathTests(unittest.TestCase):
    def test_logical_path_utf8_byte_limits(self):
        source = Path(__file__).resolve().parents[1] / "tests/core/path-boundaries.json"
        for valid, unit, count, tail in json.loads(source.read_text(encoding="utf-8")):
            path = unit * count + tail
            with self.subTest(path=path):
                if valid:
                    recover.check_export_layout([path])
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.check_export_layout([path])
        path = "/".join(["漢" * 255] * 16 + ["a" * 32])
        self.assertEqual(len(path.encode()), 12288)
        recover.check_export_layout([path[:-1], path])
        with self.assertRaises(recover.FormatError):
            recover.check_export_layout([path + "a"])

    def test_export_file_directory_collision(self):
        for paths in (["a", "a/b"], ["a/b", "a"]):
            with self.assertRaisesRegex(recover.FormatError, "both a file and a directory"):
                recover.check_export_layout(paths)
            recover.check_export_layout(paths, allow_conflicts=True)

    def test_windows_components_are_classified_before_export(self):
        unsafe = (r"..\outside.txt", r"C:\outside.txt", r"\outside.txt",
                  r"ok/..\..\outside.txt", r"C:relative.txt", r"\\host\share",
                  "name:stream", "CON.txt", "con .txt", "COM¹.log",
                  "trailing. ", "less<than", "line\nfeed",
                  # The union of both readers' device names: COM0, LPT0, CONIN$, CONOUT$.
                  "COM0", "lpt0.txt", "CONIN$", "conout$.log")
        for path in unsafe:
            with self.subTest(path=path):
                safe, _, reasons = recover.classify_export_layout([(path, b"")], [], windows=True)
                self.assertEqual(safe, [])
                self.assertEqual(len(reasons), 1)
        for path in ("ordinary.txt", "dir/ordinary.txt", "a+b", "file_name"):
            with self.subTest(path=path):
                safe, _, reasons = recover.classify_export_layout([(path, b"")], [], windows=True)
                self.assertEqual(len(safe), 1)
                self.assertEqual(reasons, [])
        safe, _, reasons = recover.classify_export_layout(
            [("unsafe\\parent/child", b""), ("safe/child", b"")],
            [("unsafe\\parent", None), ("safe", None)], windows=True)
        self.assertEqual([item[0] for item in safe], ["safe/child"])
        self.assertEqual(len(reasons), 2)


class AeadIdentifierTests(unittest.TestCase):
    def test_other_aead_identifiers_are_unknown(self):
        for identifier in (2, 3):
            with self.subTest(identifier=identifier):
                wire = varint(1 << 3) + varint(identifier)
                with self.assertRaisesRegex(recover.FormatError, "unknown AEAD algorithm"):
                    recover.aead_ciphertext(recover.Message(wire))
                with self.assertRaisesRegex(recover.UnsupportedVersion, "unsupported AEAD algorithm"):
                    recover.aead_open(identifier, bytes(32), bytes(12), bytes(16), b"")


class FormatPolishTests(unittest.TestCase):
    def test_versioned_init_info_trust_anchor_is_bounded_canonical_and_duplicate_safe(self):
        vault_id = recover.base32(bytes([1]) * 16)
        device_id = recover.base32(bytes([2]) * 32)
        genesis_hash = bytes([3]) * 32
        anchor = {"vault_id": vault_id, "genesis_device": device_id,
                  "genesis_hash": "b3-" + recover.base32(genesis_hash), "unknown_anchor_member": True}
        info = {"trust_anchor": anchor, "stores": [], "unknown_info_member": 9}
        document = {"format": "cipherfs-init-info", "version": 1,
                    **info, "unknown_document_member": {"x": 1}}
        raw = json.dumps(document).encode()
        self.assertEqual(recover.parse_init_info_trust_anchor(raw),
                         (bytes([1]) * 16, bytes([2]) * 32, genesis_hash))
        for version in (True, 1.0, 2, None):
            with self.subTest(version=version), self.assertRaises(recover.FormatError):
                recover.parse_init_info_trust_anchor(json.dumps(dict(document, version=version)).encode())
        with self.assertRaisesRegex(recover.FormatError, "duplicate"):
            recover.parse_init_info_trust_anchor(
                raw[:-1] + b',"unknown_document_member":2}')
        with self.assertRaisesRegex(recover.FormatError, "duplicate"):
            duplicate_anchor = json.dumps(document).replace(
                '"unknown_anchor_member": true', '"extra":0,"extra":1')
            recover.parse_init_info_trust_anchor(duplicate_anchor.encode())
        with self.assertRaises(recover.FormatError):
            recover.parse_init_info_trust_anchor(raw + b" " * 65537)
        invalid_anchor = dict(anchor, genesis_hash="b3-" + recover.base32(bytes(32)).upper())
        invalid = dict(document, trust_anchor=invalid_anchor)
        with self.assertRaisesRegex(recover.FormatError, "genesis hash"):
            recover.parse_init_info_trust_anchor(json.dumps(invalid).encode())

    def test_repeated_manifest_leaf_stays_paged_at_the_format_limit(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        unit = SimpleNamespace(plain_length=7)
        root, leaf = bytes([31]) * 32, bytes([32]) * 32
        pages = {root: ("root", [leaf] * 65536), leaf: ("leaf", [unit] * 4096)}
        with patch.object(recover, "MANIFEST_PAGES", pages), \
                patch.object(recover, "page_serves", return_value=True) as serves:
            body = recover.ContentBody(recover.Message(bytes_field(18, recover._digest_wire(root))))
            self.assertEqual(body.size, 7 * (1 << 28))
            self.assertEqual(len(body.units), 1 << 28)
            self.assertIs(body.units[-1], unit)
            self.assertEqual(list(body.units[4095:4097]), [unit, unit])
            self.assertIs(next(iter(body.units)), unit)
            self.assertEqual(serves.call_count, 2)

    def test_content_body_has_exactly_one_content_reference(self):
        from types import SimpleNamespace
        units = [SimpleNamespace(id=bytes([index]) * 32, plain_length=10 + index) for index in range(3)]
        empty = recover.ContentBody(recover.Message(bytes_field(16, b"")))
        self.assertEqual((empty.units, empty.size), ([], 0))
        single = recover.ContentBody(recover.Message(bytes_field(17, recover._unit_wire(units[0]))))
        self.assertEqual([(unit.id, unit.plain_length) for unit in single.units], [(units[0].id, 10)])
        leaf = b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)
        root = recover.derive_key(recover.MANIFEST_LEAF, leaf)
        body = recover.ContentBody(recover.Message(bytes_field(18, recover._digest_wire(root))))
        recover.MANIFEST_PAGES.pop(root, None)
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            body.units
        # A page must re-encode to its own bytes: here a non-minimal length.
        with self.assertRaises(recover.FormatError):
            recover.register_manifest_page(3, leaf[:1] + bytes([leaf[1] | 0x80, 0]) + leaf[2:])
        recover.register_manifest_page(3, leaf)
        self.assertEqual([unit.plain_length for unit in body.units], [10, 11, 12])
        self.assertEqual(body.size, 33)
        for wire in (b"", bytes_field(16, b"") + bytes_field(17, recover._unit_wire(units[0]))):
            with self.subTest(wire=wire.hex()), self.assertRaisesRegex(
                    recover.FormatError, "exactly one content reference"):
                recover.ContentBody(recover.Message(wire))
        with self.assertRaisesRegex(recover.FormatError, "root subtree"):
            recover.ContentBody(recover.Message(bytes_field(3, bytes(16)) + bytes_field(16, b"")))

    def test_a_unit_is_named_by_plaintext_and_opens_only_as_itself(self):
        from types import SimpleNamespace
        master, epoch_key, vault_id = bytes([1]) * 32, bytes([9]) * 32, bytes([5]) * 16
        epoch, subtree = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key), bytes(16)
        names = recover.unit_names(master, subtree)
        self.assertEqual(names, recover.derive_key(
            recover.UNIT_SUBTREE, recover.derive_key(recover.UNIT_IDENTITY, master) + subtree))
        plaintext = b"ten year old photo"
        unit = SimpleNamespace(id=recover.keyed_hash(names, plaintext), plain_length=len(plaintext))
        key = recover.unit_key(epoch_key, subtree, unit.id)
        aad = recover.unit_aad(vault_id, subtree, epoch, unit.id)
        self.assertEqual(aad, recover.UNIT_AAD + b"\0" + struct.pack(">I", 1) + vault_id + subtree
                         + struct.pack(">I", 1) + epoch + struct.pack(">I", 1) + unit.id)
        nonce = bytes([7]) * 24
        packed = nonce + recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            plaintext, aad, nonce, key)
        keys = {bytes(32): master, epoch: epoch_key}
        self.assertEqual(recover.open_unit(unit, packed, keys, vault_id, subtree, [names]), plaintext)
        # Another vault, another identity or a changed nonce does not open.
        self.assertIsNone(recover.open_unit(unit, packed, keys, bytes(16), subtree, [names]))
        other = SimpleNamespace(id=bytes(32), plain_length=len(plaintext))
        self.assertIsNone(recover.open_unit(other, packed, keys, vault_id, subtree, [names]))
        changed = bytes([packed[0] ^ 1]) + packed[1:]
        self.assertIsNone(recover.open_unit(unit, changed, keys, vault_id, subtree, [names]))
        # The right keys but a name of another key are not this unit.
        self.assertIsNone(recover.open_unit(unit, packed, keys, vault_id, subtree, [bytes(32)]))
        # 9.2: a stated encryption is the only one tried, and only in the
        # reader's subtree, with a known scheme and a held epoch.
        stated = (recover.CONTENT_SCHEME_V1, epoch, subtree)
        self.assertEqual(recover.open_unit(unit, packed, keys, vault_id, subtree, [names], stated),
                         plaintext)
        for refused in ((recover.CONTENT_SCHEME_V1, bytes(32), subtree),
                        (recover.CONTENT_SCHEME_V1, bytes([9]) * 32, subtree),
                        (recover.CONTENT_SCHEME_V1, epoch, bytes([1]) * 16),
                        (2, epoch, subtree)):
            self.assertIsNone(recover.open_unit(unit, packed, keys, vault_id, subtree, [names], refused))
        # A copy of another length is not this unit under scheme 1.
        self.assertIsNone(recover.open_unit(unit, packed + b"x", keys, vault_id, subtree, [names]))

    def test_typed_password_source_uses_raw_salt_bytes_and_limits(self):
        parameters = (varint(1 << 3) + varint(65536) + varint(2 << 3) + varint(2)
                      + varint(3 << 3) + varint(1) + varint(4 << 3) + varint(32)
                      + varint(5 << 3) + varint(0x13))
        wrap = (varint(1 << 3) + varint(1) + bytes_field(2, bytes(24))
                + bytes_field(3, bytes(16)))
        for length in (7, 49):
            kdf = varint(1 << 3) + varint(1) + bytes_field(2, bytes(length)) + bytes_field(3, parameters)
            with self.subTest(length=length), self.assertRaisesRegex(
                    recover.FormatError, "invalid salt length"):
                recover.unlock_with_password(bytes_field(1, kdf) + bytes_field(2, wrap), "password")
        for length in (8, 48):
            kdf = varint(1 << 3) + varint(1) + bytes_field(2, bytes(length)) + bytes_field(3, parameters)
            with self.subTest(length=length), self.assertRaisesRegex(
                    recover.FormatError, "wrong password"):
                recover.unlock_with_password(bytes_field(1, kdf) + bytes_field(2, wrap), "password")

    def test_python_local_secret_consumer_rejects_duplicate_singular_fields(self):
        seed, local_key = bytes([1]) * 32, bytes([2]) * 32
        valid = bytes_field(1, seed) + bytes_field(2, local_key)
        self.assertEqual(recover.local_secrets(valid), (seed, local_key))
        with self.assertRaises(recover.FormatError):
            recover.local_secrets(valid + b"\x18\x01")
        for field, bad in (
                (1, bytes_field(1, seed) + bytes_field(1, seed) + bytes_field(2, local_key)),
                (2, valid + bytes_field(2, local_key))):
            with self.subTest(field=field), self.assertRaisesRegex(
                    recover.FormatError, "repeated singular"):
                recover.local_secrets(bad)

    def test_python_recovered_key_consumer_rejects_duplicate_material_fields(self):
        from unittest.mock import patch
        key = bytes([9]) * 32
        identity = bytes_field(1, b"\x08\x01" + bytes_field(
            2, recover.derive_key(recover.EPOCH_IDENTITY, key)))
        material = identity + bytes_field(2, key)
        bundle = bytes_field(1, material)

        class Consumer:
            recovery_key = bytes(32)
            vault_id = bytes(16)

            def __init__(self):
                self.epoch_keys = {}

            def add_epoch_key(self, digest, value):
                self.epoch_keys[digest] = value

        consumer = Consumer()
        with patch.object(recover, "open_sealed_box", return_value=bundle):
            recover.Store.add_keys(consumer, b"sealed", bytes(32), bytes(64))
        self.assertEqual(len(consumer.epoch_keys), 1)
        # Closed EpochKeyBundle / EpochKeyMaterial reject unknown fields.
        with patch.object(recover, "open_sealed_box",
                          return_value=bytes_field(1, material + b"\xa0\x06\x01")):
            with self.assertRaises(recover.FormatError):
                recover.Store.add_keys(Consumer(), b"sealed", bytes(32), bytes(64))

        duplicate = identity + identity + bytes_field(2, key)
        with patch.object(recover, "open_sealed_box",
                          return_value=bytes_field(1, duplicate)):
            with self.assertRaisesRegex(recover.FormatError, "repeated singular"):
                recover.Store.add_keys(Consumer(), b"sealed", bytes(32), bytes(64))
        duplicate_key = identity + bytes_field(2, key) + bytes_field(2, key)
        with patch.object(recover, "open_sealed_box",
                          return_value=bytes_field(1, duplicate_key)):
            with self.assertRaisesRegex(recover.FormatError, "repeated singular"):
                recover.Store.add_keys(Consumer(), b"sealed", bytes(32), bytes(64))

    def test_list_marks_local_only_file_and_directory(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from types import SimpleNamespace
        from unittest.mock import patch
        entry = object.__new__(recover.LocalStored)
        entry.path, entry.id = "private.txt", bytes([1]) * 32
        entry.content = SimpleNamespace(size=3, content_type="text/plain", attributes=[])
        entry.attributes = []
        vault = SimpleNamespace(current_files=lambda: [(entry.path, entry, 1)],
                                current_directories=lambda: [("private-dir", entry)])
        output = StringIO()
        with patch.object(recover, "open_vault", return_value=vault), redirect_stdout(output):
            recover.command_list(SimpleNamespace(vault="", recovery_key=None,
                                                  source_id=None, key_file=None))
        self.assertEqual(output.getvalue().count("(local-only)"), 2)

    def test_vault_policy_durations_are_bounded_milliseconds(self):
        day, most = recover.DAY_MS, recover.MAX_POLICY_DURATION_MS
        recover.check_core_record(64, recover.Message(b"\x08\x01\x10" + varint(day)))
        recover.check_core_record(64, recover.Message(b"\x08" + varint(most) + b"\x10" + varint(most)))
        for wire in (b"\x10" + varint(day - 1), b"\x10" + varint(most + 1),
                     b"\x08" + varint(most + 1) + b"\x10" + varint(day)):
            with self.assertRaises(recover.FormatError):
                recover.check_core_record(64, recover.Message(wire))

    def test_vault_policy_offline_limit_is_optional_and_positive(self):
        notice = b"\x10" + varint(recover.DAY_MS)
        recover.check_core_record(64, recover.Message(notice))
        recover.check_core_record(64, recover.Message(notice + b"\x18" + varint(recover.DAY_MS)))
        for limit in (0, recover.DAY_MS - 1, recover.MAX_POLICY_DURATION_MS + 1):
            with self.assertRaisesRegex(recover.FormatError, "offline member limit"):
                recover.check_core_record(64, recover.Message(notice + b"\x18" + varint(limit)))

    def test_vault_policy_local_only_lists_are_bounded(self):
        def policy(patterns=(), rule_files=()):
            wire = b"\x10" + varint(recover.DAY_MS)
            for pattern in patterns:
                wire += b"\x22" + varint(len(pattern)) + pattern
            for name in rule_files:
                wire += b"\x2a" + varint(len(name)) + name
            return recover.Message(wire)

        recover.check_core_record(64, policy([b"a" * 4096] * 1024, [b".cipherfs-local"] * 64))
        recover.check_core_record(64, policy([b"\\#kept", b" a ", "　x".encode()], [b"x" * 765]))
        with self.assertRaisesRegex(recover.FormatError, "too many local-only patterns"):
            recover.check_core_record(64, policy([b"a"] * 1025))
        for pattern in (b"", b" \t", b"a" * 4097, b"#comment",
                        b"a\nb", b"a\rb", b"a\0b", b"\xff"):
            with self.subTest(pattern=pattern), self.assertRaises(recover.FormatError):
                recover.check_core_record(64, policy([pattern]))
        with self.assertRaisesRegex(recover.FormatError, "too many local-only rule files"):
            recover.check_core_record(64, policy(rule_files=[b"a"] * 65))
        for name in (b"", b".", b"..", b"a/b", b"a\0", b"x" * 766, b"\xff"):
            with self.subTest(name=name), self.assertRaises(recover.FormatError):
                recover.check_core_record(64, policy(rule_files=[name]))

    def test_catalogue_limits_stop_at_the_format_values(self):
        with self.assertRaisesRegex(recover.FormatError, "invalid catalogue limits"):
            recover.open_checkpoint_catalogue_page(b"", bytes(16), b"", bytes(32), fanout_max_count=129)
        with self.assertRaisesRegex(recover.FormatError, "invalid catalogue depth limit"):
            next(iter(recover.iter_checkpoint_shard_references(b"", bytes(16), None, None,
                                                               depth_max_count=17)))

    def test_return_record_requires_a_nonzero_anchor_identity_and_author(self):
        # Format-1 MemberActive is an empty message; carrier context carries the author and base anchor.
        recover.check_core_record(20, recover.Message(b""), bytes([2]) * 32)
        for invalid in (b"\x08\x81\x00", b"\x0b\x0c", b"\x0a\x05"):
            with self.assertRaises(recover.FormatError):
                recover.check_core_record(20, recover.Message(invalid), bytes([2]) * 32)
        with self.assertRaisesRegex(recover.FormatError, "author is missing"):
            recover.check_core_record(20, recover.Message(b""))

    def test_reclamation_records_are_known_extensions(self):
        for tag in (115, 116):
            with self.subTest(tag=tag):
                self.assertIn(tag, recover.KNOWN_RECORD_KINDS)
                self.assertNotIn(tag, recover.CORE_RECORD_KINDS)

    def test_local_stored_profiles_opaque_content_before_projection(self):
        from types import SimpleNamespace
        identity = bytes([3]) * 16
        content = b"\x10\x02" + bytes_field(4, b"text/plain") + bytes_field(16, b"")
        row = (bytes_field(1, b"local.txt") + b"\x10\x01" + bytes_field(3, identity)
               + bytes_field(4, content) + b"\x28\x01")
        with self.assertRaisesRegex(recover.FormatError, "boolean"):
            recover.LocalStored(recover.Message(row))

        local_key, nonce = bytes([4]) * 32, bytes(24)
        algorithm = recover.AEAD_XCHACHA20POLY1305
        seal_key = recover.derive_key(recover.LOCAL_SEAL, local_key)
        aad = local_row_aad("entries", identity, algorithm)
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            row, aad, nonce, seal_key)
        sealed = (b"\x08" + varint(algorithm) + bytes_field(2, nonce)
                  + bytes_field(3, ciphertext))
        database = SimpleNamespace(get=lambda table, key: sealed)
        authenticated_rows = recover.LocalRows(database, local_key)
        with self.assertRaisesRegex(recover.FormatError, "boolean"):
            recover.LocalStored(authenticated_rows.get("entries", identity))

    def test_locator_profile_rejects_duplicate_pack_name(self):
        owner = device_public_key(1)
        pack_header = (uint_field(1, 1)
                       + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                       + uint_field(3, 41))
        unit = bytes_field(1, b"\x08\x01" + bytes_field(2, bytes([2]) * 32)) + uint_field(3, 41)
        group = (b"\x08\x01" + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                 + bytes_field(4, unit))
        valid = recover.Message(pack_header + bytes_field(4, group))
        locations = recover.validate_pack_locator(valid, owner, 13)
        self.assertEqual(len(locations), 1)
        cas = recover.StoreCas("unused", sequence_shard_digits=7)
        cas.add_locator(valid, owner)
        self.assertEqual(sum(map(len, cas.locations.values())), 1)
        # Each location keeps its group's encryption; the root subtree is
        # omitted on the wire and stated as all zeros.
        self.assertEqual(next(iter(cas.locations.values()))[0][5],
                         (recover.CONTENT_SCHEME_V1, bytes(32), bytes(16)))
        self.assertEqual(cas.packs, {})
        locator = recover.Message(uint_field(1, 1) + pack_header + bytes_field(4, group))
        with self.assertRaisesRegex(recover.FormatError, "repeated singular"):
            recover.validate_pack_locator(locator, owner, 13)

    def test_locator_keeps_every_positive_31_bit_scheme_and_rejects_the_rest(self):
        owner = device_public_key(1)
        pack_header = (uint_field(1, 1)
                       + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                       + uint_field(3, 41))
        unit = bytes_field(1, b"\x08\x01" + bytes_field(2, bytes([2]) * 32)) + uint_field(3, 41)

        def locator(raw_scheme):
            scheme = b"" if raw_scheme is None else b"\x08" + raw_scheme
            group = (scheme + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                     + bytes_field(4, unit))
            return recover.Message(pack_header + bytes_field(4, group))

        for code in (1, 2, 99, 0x7ffffffe, 0x7fffffff):
            locations = recover.validate_pack_locator(locator(varint(code)), owner, 13, with_encryption=True)
            self.assertEqual(locations[0][-1][0], code)
        # 2.1: the raw varint is checked before narrowing, and non-minimal varints are rejected.
        for raw in (None, varint(0), varint(2**64 - 1), varint(2**31), varint(2**32 + 1), b"\x81\x00"):
            with self.subTest(raw=raw), self.assertRaises(recover.FormatError):
                recover.validate_pack_locator(locator(raw), owner, 13)

    def test_an_unopened_scheme_is_never_read_and_names_an_upgrade(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wanted = b"the copy that opens"
            (root / "unit.pack").write_bytes(wanted)
            identity = recover.blake3_hash(wanted)
            unit_hash = recover.blake3_hash(wanted)
            known = (recover.CONTENT_SCHEME_V1, bytes(32), bytes(16))
            future = (99, bytes(32), bytes(16))
            readable = ("unit.pack", 0, len(wanted), identity, len(wanted), known)
            # The future copy's pack does not exist: reading it would show as unreadable.
            unopened = ("future.pack", 0, len(wanted), identity, len(wanted), future)
            offered = []

            def opener(packed, encryption=None):
                offered.append(encryption)
                return packed if recover.blake3_hash(packed) == unit_hash else None
            for order in ([unopened, readable], [readable, unopened]):
                cas = recover.StoreCas(temporary)
                cas.locations[unit_hash] = order
                self.assertEqual(cas.get(unit_hash, opener), wanted)
                self.assertNotIn(future, offered)
            cas = recover.StoreCas(temporary)
            cas.locations[unit_hash] = [unopened]
            self.assertIsNone(cas.get(unit_hash, opener))
            self.assertEqual(cas.unsupported_schemes, {99})
            self.assertEqual(cas.unreadable_packs, set())
            self.assertNotIn(future, offered)
            self.assertEqual(recover.unsupported_scheme_reasons(cas.unsupported_schemes),
                             ["content scheme 99 is not opened by this reader; a newer version reads it"])

    def test_locator_bounds_units_groups_and_record_bytes(self):
        owner = device_public_key(1)

        def header(unit_count):
            return (uint_field(1, 1)
                    + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                    + uint_field(3, unit_count * 41))

        def unit(index):
            identity = index.to_bytes(8, "big") + bytes([2]) * 24
            offset = uint_field(2, index * 41) if index else b""
            return bytes_field(1, b"\x08\x01" + bytes_field(2, identity)) + offset + uint_field(3, 41)

        def group(index, units):
            subtree = index.to_bytes(8, "big") + bytes([5]) * 8
            body = (b"\x08\x01" + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes(32)))
                    + bytes_field(3, subtree))
            return bytes_field(4, body + b"".join(bytes_field(4, unit(u)) for u in units))

        full = recover.Message(header(recover.MAX_PACK_UNITS) + group(1, range(recover.MAX_PACK_UNITS)))
        self.assertEqual(len(recover.validate_pack_locator(full, owner, 13)), recover.MAX_PACK_UNITS)
        over = recover.Message(header(recover.MAX_PACK_UNITS + 1) + group(1, range(recover.MAX_PACK_UNITS + 1)))
        with self.assertRaisesRegex(recover.FormatError, "too many units"):
            recover.validate_pack_locator(over, owner, 13)
        # A group per unit, each in its own subtree, crosses the record bound.
        wide = recover.Message(
            header(recover.MAX_PACK_UNITS)
            + b"".join(group(i + 1, [i]) for i in range(recover.MAX_PACK_UNITS)))
        with self.assertRaisesRegex(recover.FormatError, "byte bound|too many unit groups"):
            recover.validate_pack_locator(wide, owner, 13)

    def test_checkpoint_admission_formula_fits_an_otherwise_empty_shard(self):
        shard = 8 * 1024 * 1024
        overhead = recover.PAGE_OVERHEAD_BYTES
        headroom = recover.ADMISSION_HEADROOM_BYTES
        limit = recover.checkpoint_contribution_admission_max(shard, headroom)
        self.assertEqual(limit, 8_384_451)
        self.assertEqual(recover.checkpoint_contribution_admission_max(), limit)
        self.assertEqual(recover.CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES, limit)
        self.assertLessEqual(overhead + headroom + 1 + len(varint(limit)) + limit, shard)
        self.assertGreater(overhead + headroom + 1 + len(varint(limit + 1)) + limit + 1, shard)
        # Near a varint length step the formula still returns the largest fitting length.
        for room in (129, 130, 131, 16_386, 16_387):
            n = recover.checkpoint_contribution_admission_max(overhead + headroom + room, headroom)
            self.assertLessEqual(1 + len(varint(n)) + n, room)
            self.assertGreater(1 + len(varint(n + 1)) + n + 1, room)

    def test_checkpoint_admission_counts_short_stamp_record_and_nested_framing(self):
        limit = recover.CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES
        for commit_time in (0, 128):
            for tag in (1, 80, 81, 96):
                key = bytes_field(1, bytes(44))

                def size(record):
                    return len(key) + len(bytes_field(2, recover.checkpoint_record_value(record, commit_time)))

                candidate = bytes(limit)
                at_limit = candidate[:len(candidate) - (size(candidate) - limit)]
                with self.subTest(tag=tag, commit_time=commit_time):
                    self.assertEqual(size(at_limit), limit)
                    self.assertEqual(recover.checkpoint_record_contribution_size(
                        tag, at_limit, commit_time), limit)
                    recover.check_checkpoint_original_size(tag, at_limit, commit_time)
                    with self.assertRaisesRegex(recover.FormatError, "contribution exceeds"):
                        recover.check_checkpoint_original_size(tag, at_limit + b"\0", commit_time)
        # Membership, proof, and manifest page records produce no record contribution.
        for tag in (3, 4, 16, 17, 112, 113, 114, 115, 116):
            self.assertIsNone(recover.checkpoint_record_contribution_size(tag, bytes(limit + 1), 0))
            recover.check_checkpoint_original_size(tag, bytes(limit + 1), 0)

        locator_limit = recover.MAX_PACK_LOCATOR_RECORD_BYTES
        payload = bytes(locator_limit - 1 - len(varint(locator_limit)))
        canonical = bytes_field(2, payload)
        self.assertEqual(len(canonical), locator_limit)
        recover.check_checkpoint_original_size(2, canonical, 128)
        with self.assertRaisesRegex(recover.FormatError, "locator record exceeds"):
            recover.check_checkpoint_original_size(2, canonical + b"\0", 128)

    def test_checkpoint_descriptor_admission_counts_the_exact_segment_input(self):
        limit = recover.CHECKPOINT_CONTRIBUTION_ADMISSION_MAX_BYTES
        device, epoch, base = device_public_key(1), bytes(32), bytes([8]) * 32
        frontier = [(device_public_key(2), 3, bytes([4]) * 32)]

        def wire_of(length):
            wire = bytearray(length)
            wire[8:12] = struct.pack(">I", recover.FORMAT)
            return bytes(wire)

        def payload(proof=False, author_list=None):
            authors = frontier if author_list is None else author_list
            ctx = (bytes_field(1, uint_field(1, 1) + bytes_field(2, bytes([5]) * 32))
                   + uint_field(2, 9)
                   + bytes_field(3, uint_field(1, 1) + uint_field(2, 2))
                   + bytes_field(4, uint_field(1, 1) + bytes_field(2, base))
                   + b"".join(
                       bytes_field(5, bytes_field(1, author) + uint_field(2, seq)
                                   + bytes_field(3, uint_field(1, 1) + bytes_field(2, digest_val)))
                       for author, seq, digest_val in authors)
                   + bytes_field(6, b""))
            body = bytes_field(1, ctx)
            if proof:
                att = bytes_field(112, bytes_field(1, uint_field(1, 1) + bytes_field(2, bytes([9]) * 32)))
                body += bytes_field(2, bytes_field(1, att) + uint_field(2, 1))
            return recover.Message(body), ctx

        def size(wire, message):
            value = recover.checkpoint_segment_input(wire, message, device, 2, epoch)
            return recover.checkpoint_contribution_size(40, len(value))

        # An ordinary descriptor carries the signed SegmentContext bytes; even a
        # list of 16,384 authors stays far below the contribution bound.
        wire = wire_of(208)
        msg, ctx = payload()
        widest = [(device_public_key(2), 3, bytes([4]) * 32)] * recover.MAX_LISTED_AUTHORS
        widest_msg, _ = payload(author_list=widest)
        self.assertLess(size(wire, msg), limit)
        value = recover.check_checkpoint_descriptor_size(wire, msg, device, 2, epoch)
        self.assertLess(recover.checkpoint_contribution_size(
            40, len(recover.checkpoint_segment_input(wire, widest_msg, device, 2, epoch))), limit)
        decoded = recover.Message(value)
        self.assertEqual(recover.digest(decoded.message(1)), recover.blake3_hash(wire))
        self.assertEqual(recover.digest(decoded.message(2)), epoch)
        self.assertEqual((decoded.uint(3), decoded.uint(5), decoded.uint(6)),
                         (recover.FORMAT, 0, len(wire)))
        self.assertEqual(decoded.bytes(4), ctx)
        self.assertFalse(decoded.has(16))

        # A proof segment's shared descriptor is its complete signed segment alone (field 16).
        proof_msg, _ = payload(proof=True)
        length = limit - (size(wire_of(limit), proof_msg) - limit)
        self.assertEqual(size(wire_of(length), proof_msg), limit)
        value = recover.check_checkpoint_descriptor_size(wire_of(length), proof_msg, device, 2, epoch)
        self.assertEqual(recover.Message(value).bytes(16), wire_of(length))
        self.assertEqual(value, recover.checkpoint_field(16, wire_of(length)))
        self.assertEqual(recover.checkpoint_contribution_size(40, len(value)), limit)
        # The full value a reader derives keeps fields 1 to 6 next to field 16.
        full = recover.Message(recover.checkpoint_segment_full_input(
            wire_of(length), proof_msg, epoch))
        self.assertEqual(full.bytes(16), wire_of(length))
        self.assertEqual((full.uint(3), full.uint(5), full.uint(6)),
                         (recover.FORMAT, 1, length))
        with self.assertRaisesRegex(recover.FormatError, "descriptor contribution exceeds"):
            recover.check_checkpoint_descriptor_size(wire_of(length + 1), proof_msg, device, 2, epoch)

    @staticmethod
    def signed_proof_fixture():
        """Signed segments of the approval vector: one holding a proof record, one without."""
        path = Path(__file__).resolve().parents[1] / "tests/core/vectors/checkpoint-approval-proof.json"
        fixture = json.loads(path.read_bytes())
        proof = recover.Message(bytes.fromhex(fixture["proof_wire"]))
        master = bytes.fromhex(fixture["synthetic_master_key"])
        genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master)
        keys = {genesis_epoch: recover.derive_key(recover.INDEX_KEY, master)}
        carrier = plain = None
        for wire in proof.repeated_bytes(2) + proof.repeated_bytes(5):
            segment = recover.open_segment(wire, keys)
            if recover.checkpoint_segment_holds_proof(segment.records):
                carrier = carrier or (wire, segment)
            else:
                plain = plain or (wire, segment)
        assert carrier is not None and plain is not None
        return keys, carrier, plain

    @staticmethod
    def segment_values(wire, segment):
        """Canonical shared value, full derived value and position key of one segment."""
        key = segment.device + struct.pack(">Q", segment.seq)
        return (recover.checkpoint_segment_input(wire, segment.payload, segment.device, segment.seq, segment.epoch),
                recover.checkpoint_segment_full_input(wire, segment.payload, segment.epoch), key)

    def test_proof_descriptor_carries_only_its_segment_and_derives_the_full_value(self):
        keys, (wire, segment), (plain_wire, plain_segment) = self.signed_proof_fixture()
        value, full, key = self.segment_values(wire, segment)
        self.assertEqual(value, recover.checkpoint_field(16, wire))
        derived = recover.expand_checkpoint_descriptor(value, keys, key)
        self.assertEqual(derived.original, full)
        self.assertEqual(recover.digest(derived.message(1)), recover.blake3_hash(wire))
        self.assertEqual(recover.digest(derived.message(2)), segment.epoch)
        self.assertEqual((derived.uint(3), derived.uint(5), derived.uint(6)),
                         (struct.unpack(">I", wire[8:12])[0], len(segment.records), len(wire)))
        self.assertEqual(derived.bytes(4), segment.context_wire)
        self.assertEqual(derived.bytes(16), wire)
        descriptors = recover.checkpoint_descriptors([(3, [(key, value, segment.time_ms)])], keys)
        self.assertEqual(descriptors[key].original, full)
        # A descriptor without a proof record is shared whole and read unchanged.
        plain_value, plain_full, plain_key = self.segment_values(plain_wire, plain_segment)
        self.assertEqual(plain_value, plain_full)
        self.assertFalse(recover.Message(plain_value).has(16))
        self.assertEqual(recover.expand_checkpoint_descriptor(plain_value, {}, plain_key).original, plain_value)
        # The segment opens only with the index key of its own epoch, under its own position.
        with self.assertRaisesRegex(recover.FormatError, "unknown key epoch"):
            recover.expand_checkpoint_descriptor(value, {}, key)
        with self.assertRaisesRegex(recover.FormatError, "unknown key epoch"):
            recover.checkpoint_descriptors([(3, [(key, value, 0)])])
        with self.assertRaisesRegex(recover.FormatError, "key differs from its segment position"):
            recover.expand_checkpoint_descriptor(value, keys, segment.device + struct.pack(">Q", segment.seq + 1))
        changed = bytearray(wire)
        changed[-1] ^= 1
        with self.assertRaises(recover.FormatError):
            recover.expand_checkpoint_descriptor(recover.checkpoint_field(16, bytes(changed)), keys, key)

    def test_proof_descriptor_rejects_any_repeated_derived_field(self):
        keys, (wire, segment), _ = self.signed_proof_fixture()
        value, full, key = self.segment_values(wire, segment)
        decoded = recover.Message(full)
        # Field 16 is the proof carrier itself; fields 1..=6 are derived.
        for tag in range(1, 7):
            with self.subTest(field=tag):
                kind, raw = decoded.fields[tag][0]
                repeated = recover.checkpoint_field(tag, raw) if kind == 2 else uint_field(tag, raw)
                with self.assertRaisesRegex(recover.FormatError, "repeats a field derived"):
                    recover.expand_checkpoint_descriptor(repeated + value, keys, key)
                with self.assertRaisesRegex(recover.FormatError, "repeats a field derived"):
                    recover.checkpoint_descriptors([(3, [(key, repeated + value, 0)])], keys)
        # The whole combined layout, fields 1 to 6 next to field 16, is rejected too.
        with self.assertRaisesRegex(recover.FormatError, "repeats a field derived"):
            recover.expand_checkpoint_descriptor(full, keys, key)

    def test_proof_descriptor_rejects_a_segment_without_proof_records(self):
        keys, _, (plain_wire, plain_segment) = self.signed_proof_fixture()
        _, _, plain_key = self.segment_values(plain_wire, plain_segment)
        with self.assertRaisesRegex(recover.FormatError, "segment without proof records"):
            recover.expand_checkpoint_descriptor(recover.checkpoint_field(16, plain_wire), keys, plain_key)

    def test_proof_descriptor_generation_is_its_derived_sealing_time(self):
        keys, (wire, segment), _ = self.signed_proof_fixture()
        value, _, key = self.segment_values(wire, segment)
        sealed = segment.time_ms
        self.assertGreater(sealed, 0)
        vault = segment.vault_id
        # The shard is sealed under another epoch than the segment's own.
        shard_epoch, shard_key = bytes([9]) * 32, bytes([0x33]) * 32
        index_keys = {**keys, shard_epoch: shard_key}

        plaintext = recover.checkpoint_field(1, recover.checkpoint_field(1, key) + recover.checkpoint_field(2, value))
        data = seal_page(recover.PAGE_KIND_SHARD, shard_epoch, plaintext, vault, shard_key, bytes([4]) * 24)
        opened_epoch, inputs = recover.open_checkpoint_shard(data, vault, 3, shard_key, index_keys=index_keys)
        self.assertEqual(opened_epoch, shard_epoch)
        self.assertEqual(inputs, [(key, value, sealed)])
        # Without the segment epoch's key the derived time is unknown.
        with self.assertRaisesRegex(recover.FormatError, "unknown key epoch"):
            recover.open_checkpoint_shard(data, vault, 3, shard_key)

    def test_checkpoint_records_join_their_descriptor_with_only_the_commit_fields(self):
        author = device_public_key(1)
        vault, epoch, shard_key = bytes([2]) * 16, bytes([3]) * 32, bytes([4]) * 32
        key = author + struct.pack(">QI", 2, 0)
        body = (b"\x08\x01" + bytes_field(2, bytes([5]) * 16) + bytes_field(4, b"a")
                + bytes_field(16, bytes_field(16, b"")))
        record = bytes_field(1, body)
        value = recover.checkpoint_record_value(record, 5)
        self.assertEqual(value, bytes_field(1, record) + uint_field(2, 5))
        self.assertEqual(recover.checkpoint_record_metrics(value), (len(record), 0))
        plaintext = bytes_field(1, bytes_field(1, key) + bytes_field(2, value))
        shard = seal_page(recover.PAGE_KIND_SHARD, epoch, plaintext, vault, shard_key)
        opened_epoch, inputs = recover.open_checkpoint_shard(shard, vault, 1, shard_key)
        self.assertEqual(opened_epoch, epoch)
        self.assertEqual(inputs, [(key, value, 5)])
        # The checkpoint uses the same closed IndexRecord as the segment.
        with self.assertRaises(recover.FormatError):
            recover.checkpoint_record_metrics(value + uint_field(3, 1))
        bad_shard = seal_page(recover.PAGE_KIND_SHARD, epoch,
                              bytes_field(1, bytes_field(1, key) + bytes_field(2, value + uint_field(3, 1))),
                              vault, shard_key)
        with self.assertRaises(recover.FormatError):
            recover.open_checkpoint_shard(bad_shard, vault, 1, shard_key)

    def test_checkpoint_descriptors_below_the_base_follow_their_record_contributions(self):
        first, second, identity = device_public_key(1), device_public_key(2), bytes([2]) * 32
        frontier = [(first, 4, identity), (second, 1, identity)]
        base = [(first, 3, identity)]

        def item(author, sequence, source=identity):
            typed_digest = b"\x08\x01" + bytes_field(2, source)
            epoch_digest = b"\x08\x01" + bytes_field(2, bytes(32))
            ctx = ((bytes_field(1, typed_digest) if sequence > 1 else b"")
                   + uint_field(2, sequence) + bytes_field(6, b""))
            descriptor = (bytes_field(1, typed_digest) + bytes_field(2, epoch_digest)
                          + uint_field(3, 1) + bytes_field(4, ctx)
                          + uint_field(5, 1) + uint_field(6, 208))
            return author + struct.pack(">Q", sequence), descriptor, sequence

        def record(author, sequence):
            return author + struct.pack(">QI", sequence, 0), b"", 0

        cover = recover.verify_checkpoint_descriptor_coverage
        exact = [item(first, 3), item(first, 4), item(second, 1)]
        cover(frontier, base, [(3, [item(first, 4), item(second, 1)])])
        cover(frontier, base, [(3, exact), (1, [record(first, 3)])])
        historical = [item(first, 1), item(first, 2)]
        records = [(1, [record(first, 1), record(first, 3)]), (5, [record(first, 2)])]
        cover(frontier, base, [(3, historical + exact), *records])
        # A descriptor at or below the base that no record contribution references.
        with self.assertRaisesRegex(recover.FormatError, "at or below base has no record contribution"):
            cover(frontier, base, [(3, historical + exact), records[0]])
        with self.assertRaisesRegex(recover.FormatError, "at or below base has no record contribution"):
            cover(frontier, base, [(3, [item(first, 2), *exact]), (1, [record(first, 3)])])
        # A record contribution below the base whose descriptor is missing.
        with self.assertRaisesRegex(recover.FormatError, "lacks a segment descriptor"):
            cover(frontier, base, [(3, [item(first, 1), *exact]), *records])
        with self.assertRaisesRegex(recover.FormatError, "coverage differs"):
            cover(frontier, base, [(3, [item(second, 1)])])
        with self.assertRaisesRegex(recover.FormatError, "differs from its base"):
            cover(frontier, base, [(3, [item(first, 3, bytes(32)), item(first, 4), item(second, 1)]),
                                   (1, [record(first, 3)])])

    def test_version_names_at_most_16384_parents(self):
        def record(count):
            parents = b"".join(
                bytes_field(3, b"\x08\x01" + bytes_field(2, index.to_bytes(8, "big") + bytes(24)))
                for index in range(count))
            body = b"\x08\x01" + bytes_field(2, bytes(16)) + parents + bytes_field(4, b"a") + bytes_field(18, b"")
            version = recover.StoredVersion.__new__(recover.StoredVersion)
            version.original_record = bytes_field(1, body)
            return version
        with self.assertRaisesRegex(recover.FormatError, "more than 16384 parents"):
            record(recover.MAX_VERSION_PARENTS + 1).parse_record(file_id=bytes(16))
        try:
            record(recover.MAX_VERSION_PARENTS).parse_record(file_id=bytes(16))
        except recover.FormatError as error:
            self.assertNotIn("parents", str(error))

    def test_a_signed_list_names_at_most_16384_authors(self):
        with self.assertRaisesRegex(recover.FormatError, "16384 authors"):
            recover.parse_author_list_messages([None] * (recover.MAX_LISTED_AUTHORS + 1))
        with self.assertRaisesRegex(recover.FormatError, "98304 authors"):
            recover.parse_author_list_messages([None] * (recover.MAX_VAULT_AUTHORS + 1),
                                                   recover.MAX_VAULT_AUTHORS)
        self.assertEqual(recover.parse_author_list_messages([]), [])


def named(unit):
    """An opener for tests whose stand-in units are named by their own hash."""
    return lambda packed, encryption=None: packed if recover.blake3_hash(packed) == unit else None


class PackRangeTests(unittest.TestCase):
    def test_vault_reader_recovers_an_exact_archived_original(self):
        import tempfile

        fixtures = Path(__file__).resolve().parents[1] / "tests/core"
        checks = json.loads((fixtures / "format-vectors/manifest.json").read_text())["checks"]
        vector = next(item for item in checks if item["kind"] == "segment-container")
        original = (fixtures / "vectors" / vector["segment_file"]).read_bytes()
        container = (fixtures / "vectors" / vector["file"]).read_bytes()
        device, seq, _ = recover.container_segments(container, sealed=True)[0]

        class Database:
            def get(self, table, position):
                if table == "segment_hashes" and position == device + struct.pack(">Q", seq):
                    return recover.blake3_hash(original)
                return None

        with tempfile.TemporaryDirectory() as temporary:
            filename = Path(temporary) / vector["container_name"]
            filename.parent.mkdir(parents=True)
            filename.write_bytes(container)
            reader = recover.Cas.__new__(recover.Cas)
            reader.full = [(temporary, 13)]
            reader.database = Database()
            self.assertEqual(reader.archived_original(device, seq), original)
            filename.write_bytes(container[:-1] + bytes([container[-1] ^ 1]))
            self.assertIsNone(reader.archived_original(device, seq))

    def test_vault_reader_uses_committed_staging_then_cache(self):
        import tempfile

        owner, vault_id, intern = bytes([3]) * 32, bytes([4]) * 16, struct.pack(">Q", 1)
        first, wanted = b"an absent ciphertext range", b"the wanted ciphertext"
        unit_hash = recover.blake3_hash(wanted)
        pack_length = len(first) + len(wanted)
        identity = owner + intern + struct.pack(">I", 1) + recover.blake3_hash(first + wanted) + struct.pack(">I", pack_length)
        name = b"open-" + b"0" * 32 + b".pack"
        plain = {
            "settings": {},
            "identity": {b"device": bytes_field(1, vault_id)},
            "open_staging_packs": {name: b"\x08" + varint(pack_length)},
            "open_staging_units": {
                unit_hash + name: b"\x08" + varint(len(first)) + b"\x10" + varint(len(wanted))},
            "unit_index": {
                unit_hash: uint_field(3, 1) + bytes_field(4, uint_field(1, len(first))
                                                         + uint_field(2, len(wanted)))},
            "pack_locators": {},
            "packs": {intern: bytes_field(1, identity)},
            "pack_slots": {identity[:40]: b"\x08\x02\x40\x01"},
        }

        class Database:
            tables = plain

            def table(self, table, prefix):
                return ((key, value) for key, value in plain[table].items()
                        if key.startswith(prefix))

            def get(self, table, key):
                return plain[table].get(key)

        class Rows(recover.LocalRows):
            def open(self, table, key, sealed):
                return sealed

            def _open_inline(self, table, key, sealed):
                return sealed

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "staging" / name.decode("ascii")
            stage.parent.mkdir()
            stage.write_bytes(first + wanted + b"uncommitted tail")
            cache = root / "cache"
            cache.mkdir()
            (cache / "cipherfs-cache.json").write_text(json.dumps({
                "format": "cipherfs-cache", "version": 1, "vault_id": recover.base32(vault_id),
                "device_id": recover.base32(owner),
                "volume_id": recover.base32(bytes([5]) * 16),
            }))
            rows = Rows(Database(), bytes(32))
            cas = recover.Cas(root, rows, owner)
            self.assertEqual(cas.get(unit_hash, named(unit_hash)), wanted)
            stage.unlink()
            # Copies named by the unit itself are not received copies.
            shown = stage.parent / ("unit-b3-" + recover.base32(unit_hash))
            shown.mkdir()
            (shown / recover.received_copy_name(1, bytes(32), bytes(16))).write_bytes(wanted)
            self.assertIsNone(cas.get(unit_hash, named(unit_hash)))
            shutil.rmtree(shown)
            received = stage.parent / recover.received_unit_directory(rows, unit_hash)
            self.assertEqual(received.name, "received-" + recover.base32(
                recover.keyed_hash(recover.derive_key(recover.LOCAL_LOOKUP, bytes(32)),
                                   struct.pack(">I", len(recover.LOOKUP_RECEIVED_UNIT))
                                   + recover.LOOKUP_RECEIVED_UNIT.encode() + unit_hash)))
            self.assertNotIn(recover.base32(unit_hash), received.name)
            received.mkdir()
            # A copy is found only under a canonical encryption name.
            (received / "01-x").write_bytes(wanted)
            self.assertIsNone(cas.get(unit_hash, named(unit_hash)))
            (received / "01-x").unlink()
            copy = received / recover.received_copy_name(1, bytes(32), bytes(16))
            copy.write_bytes(wanted)
            self.assertEqual(cas.get(unit_hash, named(unit_hash)), wanted)
            copy.unlink()
            received.rmdir()
            sparse = cache / recover.pack_id_object_path(identity, 13)
            sparse.parent.mkdir(parents=True)
            sparse.write_bytes(bytes(len(first)) + wanted)
            self.assertEqual(cas.get(unit_hash, named(unit_hash)), wanted)
            release_key = b"released-pack/v1/" + recover.pack_id_object_path(identity, 13).encode("ascii") + b"\0"
            plain["settings"][release_key + bytes(32)] = b""
            self.assertIsNone(cas.get(unit_hash, named(unit_hash)))
            del plain["settings"][release_key + bytes(32)]
            sparse.write_bytes(bytes(pack_length))
            self.assertIsNone(cas.get(unit_hash, named(unit_hash)))

    def test_received_copy_names_state_their_encryption_canonically(self):
        epoch, subtree = bytes(range(32)), bytes([0x5a]) * 16
        name = recover.received_copy_name(1, epoch, subtree)
        self.assertEqual(recover.parse_received_copy_name(name), (1, epoch, subtree))
        for bad in ("0" + name, "+" + name, name + "-x", name.upper(),
                    name.replace("-", "--", 1), "x-" + name.split("-", 1)[1]):
            self.assertIsNone(recover.parse_received_copy_name(bad), bad)
        with self.assertRaises(recover.FormatError):
            recover.received_copy_name(1, epoch[:31], subtree)

    def test_live_unit_is_readable_when_another_range_has_been_released(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wanted, dead = b"authenticated live range", b"released authenticated range"
            identity = recover.blake3_hash(wanted + dead)
            unit_hash = recover.blake3_hash(wanted)
            old_hash = recover.blake3_hash(dead)
            (root / "sparse.pack").write_bytes(wanted + bytes(len(dead)))
            cas = recover.StoreCas(temporary)
            cas.locations[unit_hash] = [("sparse.pack", 0, len(wanted), identity, len(wanted + dead))]
            cas.locations[old_hash] = [("sparse.pack", len(wanted), len(dead), identity, len(wanted + dead))]
            self.assertEqual(cas.get(unit_hash, named(unit_hash)), wanted)
            self.assertIsNone(cas.get(old_hash, named(old_hash)))
            self.assertEqual(cas.unreadable_packs, {"sparse.pack"})


    def test_store_candidates_are_tried_in_turn_whatever_their_length(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shorter, wanted = b"short copy", b"the copy that opens"
            pack = shorter + wanted + wanted
            identity = recover.blake3_hash(pack)
            (root / "unit.pack").write_bytes(pack)
            unit_hash = recover.blake3_hash(wanted)
            first = (recover.CONTENT_SCHEME_V1, bytes([1]) * 32, bytes(16))
            elsewhere = (recover.CONTENT_SCHEME_V1, bytes([1]) * 32, bytes([2]) * 16)
            second = (recover.CONTENT_SCHEME_V1, bytes([2]) * 32, bytes(16))
            cas = recover.StoreCas(temporary)
            cas.locations[unit_hash] = [
                ("unit.pack", 0, len(shorter), identity, len(pack), first),
                ("unit.pack", len(shorter), len(wanted), identity, len(pack), elsewhere),
                ("unit.pack", len(shorter) + len(wanted), len(wanted), identity, len(pack), second)]
            offered = []

            def opener(packed, encryption=None):
                offered.append((len(packed), encryption))
                if encryption[2] == bytes(16) and recover.blake3_hash(packed) == unit_hash:
                    return packed
                return None
            self.assertEqual(cas.get(unit_hash, opener), wanted)
            self.assertEqual(offered, [(len(shorter), first), (len(wanted), elsewhere),
                                       (len(wanted), second)])
            # Every candidate refused: no plaintext.
            self.assertIsNone(cas.get(unit_hash, lambda packed, encryption=None: None))


class ManifestProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.saved = (dict(recover.MANIFEST_PAGES), {key: set(value) for key, value in recover.PAGE_ORIGINS.items()},
                      recover.ACCEPTED_SEGMENTS)

    def tearDown(self):
        pages, origins, accepted = self.saved
        recover.MANIFEST_PAGES.clear()
        recover.MANIFEST_PAGES.update(pages)
        recover.PAGE_ORIGINS.clear()
        recover.PAGE_ORIGINS.update(origins)
        recover.ACCEPTED_SEGMENTS = accepted

    @staticmethod
    def leaf(seed):
        units = []
        for index in range(3):
            unit = recover.Unit.__new__(recover.Unit)
            unit.id, unit.plain_length = bytes([seed, index]) * 16, 10
            units.append(unit)
        return b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)

    def test_checkpoint_reachability_uses_pages_in_its_own_shards(self):
        leaf = recover.register_manifest_page(3, self.leaf(1), "local")
        unrelated = recover.register_manifest_page(3, self.leaf(2), "local")
        content = bytes_field(18, recover._digest_wire(leaf))
        body = bytes_field(16, content)
        record = bytes_field(1, body)
        entries = (1, [(b"", bytes_field(1, record), 0)])
        for physical_pages in ([], [leaf, unrelated]):
            shard = (recover.CHECKPOINT_MANIFEST_PAGES,
                     [(page, b"", 0) for page in physical_pages])
            with self.subTest(physical_pages=physical_pages):
                with self.assertRaisesRegex(recover.FormatError, "manifest pages differ"):
                    recover.verify_checkpoint_manifest_reachability([entries, shard])
        reachability = (recover.CHECKPOINT_MANIFEST_PAGES, [(leaf, b"", 0)])
        recover.verify_checkpoint_manifest_reachability([entries, reachability])
        # Format-1 requires every retained kind-1 Entry's manifest pages to be present in kind-6 shards.
        author = device_public_key(1)
        before_cut = author + struct.pack(">QI", 2, 0)
        after_cut = author + struct.pack(">QI", 3, 0)
        historical = (1, [(before_cut, bytes_field(1, record), 0)])
        replayed = (1, [(after_cut, bytes_field(1, record), 0)])
        with self.assertRaisesRegex(recover.FormatError, "manifest pages differ"):
            recover.verify_checkpoint_manifest_reachability([historical])
        with self.assertRaisesRegex(recover.FormatError, "manifest pages differ"):
            recover.verify_checkpoint_manifest_reachability([historical, replayed])
        recover.verify_checkpoint_manifest_reachability([historical, replayed, reachability])

    def test_a_segment_page_serves_only_later_records_and_accepted_segments(self):
        device, other = bytes([1]) * 32, bytes([2]) * 32
        root = recover.register_manifest_page(3, self.leaf(1), ("segment", device, 5, 3))
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, ("segment", device, 5, 2))
        self.assertEqual(len(recover.resolve_manifest(root, ("segment", device, 5, 4))), 3)
        recover.ACCEPTED_SEGMENTS = None
        self.assertEqual(len(recover.resolve_manifest(root, ("segment", other, 1, 0))), 3)
        recover.ACCEPTED_SEGMENTS = {(other, 1)}
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, ("segment", other, 1, 0))
        recover.ACCEPTED_SEGMENTS = {(other, 1), (device, 5)}
        self.assertEqual(len(recover.resolve_manifest(root, ("segment", other, 1, 0))), 3)

    def test_store_replay_requires_authorized_exact_causal_page_carrier(self):
        from types import SimpleNamespace

        device, other = bytes([1]) * 32, bytes([2]) * 32
        identity, fork = bytes([3]) * 32, bytes([4]) * 32
        wire = self.leaf(5)
        root = recover.register_manifest_page(3, wire, ("segment", other, 5, 0, identity))
        record = recover._pb_bytes(3, wire)
        reader_source = SimpleNamespace(author_list=[])
        carrier = SimpleNamespace(identity=identity, device=other, seq=5, epoch=bytes(32),
                                  records=[record], record_commits=[1])
        sources = {(device, 6): reader_source, (other, 5): carrier}
        authorized = set()
        authority = SimpleNamespace(record_authorized=lambda event: event.reference() in authorized)
        scope = recover.StoreManifestSources(sources, authority)
        reader = ("segment", device, 6, 0)

        authorized.add((other, 5, identity))
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, reader, scope)
        reader_source.author_list = [(other, 5, identity)]
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        carrier.identity = fork
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, reader, scope)
        carrier.identity = identity
        authorized.clear()
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, reader, scope)

    def test_store_suffix_uses_only_pages_retained_by_its_signed_base(self):
        from types import SimpleNamespace

        author, other, base, unrelated, identity = (bytes([value]) * 32 for value in range(1, 6))
        wire = self.leaf(12)
        digest = recover.register_manifest_page(3, wire)
        recover.register_manifest_page(3, wire, ("segment", other, 3, 0, identity))
        reader = ("segment", author, 6, 0)
        source = SimpleNamespace(base_anchor=base, author_list=[(other, 3, identity)])
        carrier = SimpleNamespace(identity=identity, device=other, seq=3, epoch=bytes(32),
                                  records=[recover._pb_bytes(3, wire)],
                                  record_commits=[1])
        authority = SimpleNamespace(record_authorized=lambda _: True)
        for log in ({(other, 3): carrier}, {}):
            sources = {(author, 6): source, **log}
            cut = {author: 5, other: 3}
            wrong_base = recover.StoreManifestSources(sources, authority, {unrelated: {digest}}, cut)
            with self.assertRaises(recover.MissingManifestPage):
                recover.resolve_manifest(digest, reader, wrong_base)
            correct_base = recover.StoreManifestSources(sources, authority, {base: {digest}}, cut)
            self.assertEqual(len(recover.resolve_manifest(digest, reader, correct_base)), 3)

    def test_cold_suffix_recovers_authenticated_pages_for_its_predecessor_base(self):
        from types import SimpleNamespace

        vault, epoch, master = b"v" * 16, b"e" * 32, b"k" * 32
        key = recover.derive_key(recover.INDEX_KEY, master)
        base = b"b" * 32
        device = device_public_key(9)

        def seal(page_kind, plaintext, nonce_byte):
            wire = seal_page(page_kind, epoch, plaintext, vault, key, bytes([nonce_byte]) * 24)
            identity = recover.blake3_hash(wire)
            return recover._checkpoint_data_name(identity, len(wire)), wire

        leaf = self.leaf(15)
        leaf_hash = recover.derive_key(recover.MANIFEST_LEAF, leaf)
        body = bytes_field(16, bytes_field(18, recover._digest_wire(leaf_hash)))
        version = recover.derive_key(recover.VERSION_ID, body)
        file_id = bytes([0x41]) * 16
        # Format-1 inline CompactedGeneration (PageKind 33 behind PageKind 16 branch; 49 B entries).
        compacted_name, compacted_wire = seal(
            recover.PAGE_KIND_COMPACTED_DATA, struct.pack(">II", 1, 1) + version + file_id + b"\x01", 3)
        branch_name, branch_wire = seal(
            recover.PAGE_KIND_PAGE_LIST_BRANCH,
            b"\x01" + struct.pack(">I", 1) + page_ref(compacted_name), 5)

        def data_ref(name):
            identity, length = recover.parse_object_name(name)[1]
            return bytes_field(1, recover._digest_wire(identity)) + uint_field(2, length)

        page_list = recover.decode_page_list(uint_field(1, 1) + bytes_field(2, data_ref(compacted_name)))
        proof_data = {compacted_name: compacted_wire}
        all_names, leaves = recover.cfspage_list(page_list, proof_data, vault, {epoch: key}.get, 1)
        self.assertEqual(set(all_names), {compacted_name})
        self.assertEqual(recover.compacted_generations([(2, page_list)], proof_data, vault, {epoch: key}.get, 1, 2),
                         {version: (file_id, 1)})
        with self.assertRaises(recover.FormatError):
            recover.compacted_generations([(2, page_list)], {}, vault, {epoch: key}.get, 1, 2)

        # Format-1 predecessor manifest pages arrive in kind-6 checkpoint shards (PageKind 1).
        shard_plain = bytes_field(1, bytes_field(1, leaf_hash) + bytes_field(2, b"\1" + leaf))
        _, shard_wire = seal(recover.PAGE_KIND_SHARD, shard_plain, 1)
        _, inputs = recover.open_checkpoint_shard(shard_wire, vault, recover.CHECKPOINT_MANIFEST_PAGES, key)
        identities, unit_count = recover.checkpoint_manifest_pages(inputs)
        self.assertEqual((identities, unit_count), ([leaf_hash], 3))
        record = bytes_field(1, body)
        entries = [(1, [(device + struct.pack(">QI", 2, 0), bytes_field(1, record), 0)]),
                   (recover.CHECKPOINT_MANIFEST_PAGES, inputs)]
        recover.verify_checkpoint_manifest_reachability(entries)

        sources = {(device, 2): SimpleNamespace(base_anchor=base)}
        missing_scope = recover.StoreManifestSources(sources, None, {})
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(leaf_hash, ("segment", device, 2, 0), missing_scope)
        scope = recover.StoreManifestSources(sources, None, {base: set(identities)})
        self.assertEqual(len(recover.resolve_manifest(leaf_hash, ("segment", device, 2, 0), scope)), 3)

    def test_store_page_resend_distance(self):
        from types import SimpleNamespace

        for distance in (63, 64, 65, 130):
            with self.subTest(distance=distance):
                device = bytes([distance]) * 32
                leaf = self.leaf(distance)
                sources = {}
                for seq in range(1, distance + 2):
                    sources[device, seq] = SimpleNamespace(
                        device=device, seq=seq, epoch=bytes(32),
                        identity=seq.to_bytes(32, "big"), prev=(seq - 1).to_bytes(32, "big"))
                carrier = sources[device, distance + 1]
                carrier.records = [recover._pb_bytes(3, leaf)]
                carrier.record_commits = [1]
                origin = ("segment", device, carrier.seq, 0, carrier.identity)
                root = recover.register_manifest_page(3, leaf, origin)
                authority = SimpleNamespace(record_authorized=lambda _: True, can_write_at=lambda *_: True)
                scope = recover.StoreManifestSources(sources, authority)
                reader = ("segment", device, 1, 0)
                del sources[device, carrier.seq]
                with self.assertRaises(recover.MissingManifestPage):
                    recover.resolve_manifest(root, reader, scope)
                sources[device, carrier.seq] = carrier
                self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)

    def test_store_replay_re_sent_page_requires_a_complete_author_chain(self):
        from types import SimpleNamespace

        device = bytes([1]) * 32
        first_hash, middle_hash, page_hash = (bytes([value]) * 32 for value in (2, 3, 4))
        leaf = self.leaf(8)
        root = recover.register_manifest_page(3, leaf, ("segment", device, 10, 0, page_hash))
        carrier = SimpleNamespace(identity=page_hash, prev=middle_hash, device=device,
                                  seq=10, epoch=bytes(32), records=[recover._pb_bytes(3, leaf)],
                                  record_commits=[1])
        sources = {(device, 8): SimpleNamespace(identity=first_hash), (device, 10): carrier}
        unauthorized = set()
        authority = SimpleNamespace(record_authorized=lambda _: True,
                                    can_write_at=lambda author, seq: (author, seq) not in unauthorized)
        scope = recover.StoreManifestSources(sources, authority)
        reader = ("segment", device, 8, 0)
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[device, 9] = SimpleNamespace(identity=middle_hash, prev=bytes(32))
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[device, 9].prev = first_hash
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        sources[device, 8].batch = (1, 3)
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[device, 8].batch = None
        carrier.batch = (1, 2)
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[device, 11] = SimpleNamespace(identity=bytes([18]) * 32, prev=page_hash)
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        # The batch must be complete; its later parts are absent here.
        carrier.batch = (1, 64)
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        carrier.batch = None
        other, dependency_hash = bytes([21]) * 32, bytes([22]) * 32
        carrier.author_list = [(other, 3, dependency_hash)]
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        # A dependency that itself follows the waiting segment, naming the
        # linked chain, cannot hold the re-send back: the mutual wait
        # resolves. Naming another hash at that position does not.
        sources[other, 3] = SimpleNamespace(identity=dependency_hash,
                                           author_list=[(device, 8, bytes([23]) * 32)])
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[other, 3].author_list = [(device, 9, bytes([23]) * 32)]
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(root, reader, scope)
        sources[other, 3].author_list = [(device, 8, first_hash)]
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        sources[other, 3].author_list = [(device, 9, middle_hash)]
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        sources[other, 3].author_list = [(device, 7, bytes([20]) * 32)]
        self.assertEqual(len(recover.resolve_manifest(root, reader, scope)), 3)
        del carrier.author_list
        for seq in (9, 10):
            unauthorized.add((device, seq))
            with self.assertRaises(recover.MissingManifestPage):
                recover.resolve_manifest(root, reader, scope)
            unauthorized.clear()

        # No distance limit: a carrier 200 positions on resolves once every
        # position between links, and not while one is missing.
        far = 8 + 200
        distant = self.leaf(9)
        far_hash = bytes([24]) * 32
        distant_id = recover.register_manifest_page(
            3, distant, ("segment", device, far, 0, far_hash))
        previous = page_hash
        for position in range(11, far):
            identity = struct.pack(">Q", position) * 4
            sources[device, position] = SimpleNamespace(identity=identity, prev=previous)
            previous = identity
        sources[device, far] = SimpleNamespace(
            identity=far_hash, prev=previous, device=device, seq=far, epoch=bytes(32),
            records=[recover._pb_bytes(3, distant)], record_commits=[1])
        self.assertEqual(len(recover.resolve_manifest(distant_id, reader, scope)), 3)
        middle = sources.pop((device, 100))
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(distant_id, reader, scope)
        sources[device, 100] = middle
        unauthorized.add((device, 150))
        with self.assertRaises(recover.MissingManifestPage):
            recover.resolve_manifest(distant_id, reader, scope)
        unauthorized.clear()

    def test_missing_manifest_is_unavailable_to_both_store_exporters(self):
        from types import SimpleNamespace
        import recover_stream

        absent = bytes([0x77]) * 32
        body = recover.ContentBody(recover.Message(recover._pb_bytes(18, recover._digest_wire(absent))))
        version = SimpleNamespace(content=body)
        store = recover.Store.__new__(recover.Store)
        self.assertFalse(store.version_expired(version))
        self.assertIsNone(store.read(version))
        self.assertFalse(recover_stream.complete_content(store, version))
        with self.assertRaises(recover.MissingManifestPage):
            _ = body.size

    def test_missing_page_defers_the_atomic_commit_and_its_dependents(self):
        from types import SimpleNamespace

        author, dependent, independent = (bytes([value]) * 32 for value in (1, 2, 3))

        def segment(device, seq, *, membership=None, deps=()):
            return SimpleNamespace(device=device, seq=seq, batch=membership,
                                   listed=list(deps), author_list=list(deps), prev=None)

        sources = {
            (author, 1): segment(author, 1),
            (author, 2): segment(author, 2, membership=(1, 2)),
            (author, 3): segment(author, 3, membership=(2, 2)),
            (author, 4): segment(author, 4),
            (dependent, 1): segment(dependent, 1, deps=[(author, 2, bytes(32))]),
            (independent, 1): segment(independent, 1),
        }
        store = SimpleNamespace(accepted=sources, partial_reasons=[])
        recover.defer_store_manifest_source(store, author, 3)
        self.assertEqual(set(store.accepted), {(author, 1), (independent, 1)})
        self.assertIn("manifest page pending", store.partial_reasons[0])

    def test_a_page_its_author_re_sent_later_resolves_an_earlier_version(self):
        device = bytes([4]) * 32
        root = recover.register_manifest_page(3, self.leaf(4), ("segment", device, 9, 0))
        recover.ACCEPTED_SEGMENTS = {(device, 7), (device, 9)}
        self.assertEqual(len(recover.resolve_manifest(root, ("segment", device, 7, 1))), 3)
        # Not once the later segment is not accepted.
        recover.ACCEPTED_SEGMENTS = {(device, 7)}
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(root, ("segment", device, 7, 1))

    def test_unpublished_local_pages_serve_only_local_rows(self):
        from types import SimpleNamespace
        recover.ACCEPTED_SEGMENTS = None
        local, published = self.leaf(2), self.leaf(3)
        keys = {recover.derive_key(recover.MANIFEST_LEAF, wire): wire for wire in (local, published)}
        flags = {recover.derive_key(recover.MANIFEST_LEAF, local): 0,
                 recover.derive_key(recover.MANIFEST_LEAF, published): 1}
        rows = SimpleNamespace(
            database=SimpleNamespace(table=lambda name: [(key, None) for key in keys]),
            open=lambda table, key, sealed: bytes([1, flags[key]]) + keys[key])
        recover.register_local_manifest_pages(rows)
        reader = ("segment", bytes([1]) * 32, 9, 0)
        local_root = recover.derive_key(recover.MANIFEST_LEAF, local)
        published_root = recover.derive_key(recover.MANIFEST_LEAF, published)
        with self.assertRaisesRegex(recover.FormatError, "not held"):
            recover.resolve_manifest(local_root, reader)
        self.assertEqual(len(recover.resolve_manifest(local_root)), 3)
        self.assertEqual(len(recover.resolve_manifest(published_root, reader)), 3)
        # The retired "possibly compacted" flag is refused.
        flags[published_root] = 2
        with self.assertRaisesRegex(recover.FormatError, "invalid local manifest page"):
            recover.register_local_manifest_pages(rows)


def store_descriptor_wire(*, drop=(), **overrides):
    """A canonical descriptor with members replaced or removed."""
    members = dict(format="cipherfs-store", version=1, vault_id="0" * 26,
                   name_encoding="base32-crockford", sequence_shard_chars=13, hash_shard_chars=1)
    members.update(overrides)
    for name in drop:
        del members[name]
    return json.dumps(members, separators=(",", ":")).encode()


def nested_store_descriptor(openers, levels):
    """A descriptor whose unknown member nests `levels` containers, cycling through `openers`."""
    chosen = [openers[index % len(openers)] for index in range(levels)]
    closers = {"[": "]", '{"a":': "}"}
    value = "".join(chosen) + "0" + "".join(closers[opener] for opener in reversed(chosen))
    return store_descriptor_wire()[:-1] + b',"extra":' + value.encode() + b"}"


def bad_store_descriptors():
    """(name, bytes, unsupported) in the classes of the Rust `StoreDescriptor::parse`."""
    good = store_descriptor_wire()
    cases = [
        ("oversized", good + b" " * (65537 - len(good)), False),
        ("empty", b"", False),
        ("array", b"[]", False),
        ("string", b'"cipherfs-store"', False),
        ("null", b"null", False),
        ("number", b"1", False),
        ("invalid UTF-8", good[:-1] + b',"x":"\xff"}', False),
        ("byte order mark", b"\xef\xbb\xbf" + good, False),
        ("UTF-16", good.decode().encode("utf-16"), False),
        ("not-a-number constant", good[:-1] + b',"x":NaN}', False),
        ("lone surrogate", good[:-1] + b',"x":"\\ud800"}', False),
        ("float out of range", good[:-1] + b',"x":1e400}', False),
        ("integer out of float range", good[:-1] + b',"x":1' + b"0" * 400 + b"}", False),
        ("integer past the digit limit", good[:-1] + b',"x":1' + b"0" * 5000 + b"}", False),
        ("deep nesting", b"[" * 60000, False),
        ("nesting past the bound", nested_store_descriptor(("[",), 127), False),
        ("repeated member", good[:-1] + b',"x":0,"x":1}', False),
        ("nested repeated member", good[:-1] + b',"x":{"y":0,"y":1}}', False),
        ("other format", store_descriptor_wire(format="other"), False),
        ("format of another type", store_descriptor_wire(format=1), False),
        ("other format with a later version", store_descriptor_wire(format="other", version=2), False),
        ("version zero", store_descriptor_wire(version=0), False),
        ("later version", store_descriptor_wire(version=2), True),
        ("later version at the u64 bound", store_descriptor_wire(version=2**64 - 1), True),
        ("version past u64", store_descriptor_wire(version=2**64), False),
        ("later version without other fields",
         store_descriptor_wire(version=2, drop=("vault_id", "hash_shard_chars")), True),
        ("unknown name encoding", store_descriptor_wire(name_encoding="base58"), True),
        ("unknown name encoding with an invalid vault_id",
         store_descriptor_wire(name_encoding="base58", vault_id="x"), True),
        ("unknown name encoding without vault_id",
         store_descriptor_wire(name_encoding="base58", drop=("vault_id",)), False),
        ("unknown name encoding with a mistyped width",
         store_descriptor_wire(name_encoding="base58", hash_shard_chars="1"), False),
        ("short vault_id", store_descriptor_wire(vault_id="0" * 25), False),
        ("upper case vault_id", store_descriptor_wire(vault_id="A" * 26), False),
        ("noncanonical vault_id", store_descriptor_wire(vault_id="0" * 25 + "1"), False),
        ("invalid vault_id with an unknown width",
         store_descriptor_wire(vault_id="x", hash_shard_chars=3), False),
    ]
    for field in ("format", "version", "vault_id", "name_encoding",
                  "sequence_shard_chars", "hash_shard_chars"):
        cases.append(("missing " + field, store_descriptor_wire(drop=(field,)), False))
        cases.append(("null " + field, store_descriptor_wire(**{field: None}), False))
    for field in ("format", "vault_id", "name_encoding"):
        cases.append(("integer " + field, store_descriptor_wire(**{field: 1}), False))
    for field in ("version", "sequence_shard_chars", "hash_shard_chars"):
        for label, value in (("string", "1"), ("boolean", True), ("float", 1.0),
                             ("negative", -1), ("past u64", 2**64)):
            cases.append((label + " " + field, store_descriptor_wire(**{field: value}), False))
        cases.append(("negative zero " + field,
                      store_descriptor_wire(**{field: 7777}).replace(b"7777", b"-0"), False))
    for field, values in (("sequence_shard_chars", (0, 11, 16, 255, 256, 2**64 - 1)),
                          ("hash_shard_chars", (3, 255, 256, 2**64 - 1))):
        for value in values:
            cases.append(("%s %d" % (field, value), store_descriptor_wire(**{field: value}), True))
    return cases


class StoreDescriptorClassificationTests(unittest.TestCase):
    def test_bad_descriptors_take_the_rust_error_class(self):
        for name, wire, unsupported in bad_store_descriptors():
            with self.subTest(case=name):
                with self.assertRaises(recover.FormatError) as error:
                    recover.parse_store_descriptor(wire)
                self.assertEqual(isinstance(error.exception, recover.UnsupportedVersion), unsupported,
                                 str(error.exception))

    def test_supported_descriptor_bounds_are_accepted(self):
        for field, values in (("sequence_shard_chars", (12, 15)), ("hash_shard_chars", (0, 2))):
            for value in values:
                with self.subTest(field=field, value=value):
                    recover.parse_store_descriptor(store_descriptor_wire(**{field: value}))
        good = store_descriptor_wire()
        recover.parse_store_descriptor(good + b" " * (65536 - len(good)))

    def test_unknown_member_nesting_has_a_fixed_bound(self):
        # The descriptor object is one level, so the member's value has one less than the bound.
        for openers in (("[",), ('{"a":',), ("[", '{"a":')):
            with self.subTest(openers=openers):
                recover.parse_store_descriptor(nested_store_descriptor(openers, 126))
                with self.assertRaises(recover.FormatError) as error:
                    recover.parse_store_descriptor(nested_store_descriptor(openers, 127))
                self.assertNotIsInstance(error.exception, recover.UnsupportedVersion)

    def test_brackets_inside_strings_do_not_count_as_nesting(self):
        brackets = "[{" * 300
        for value in (brackets, '"' + brackets, "\\" + brackets, '\\"' + brackets, brackets + "\\"):
            with self.subTest(value=value[:4], tail=value[-2:]):
                recover.parse_store_descriptor(store_descriptor_wire(extra=value))
        # An even run of backslashes does not escape the quote that ends a string.
        deep = nested_store_descriptor(("[",), 127).replace(b'"extra":', b'"s":"\\\\","extra":')
        with self.assertRaises(recover.FormatError):
            recover.parse_store_descriptor(deep)


class VolumeDescriptorTests(unittest.TestCase):
    def test_stream_reader_checks_volume_descriptor_members_and_bound(self):
        import tempfile
        import recover_stream
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vault_id, store_id, volume_id = (recover.base32(bytes([n]) * 16) for n in (1, 2, 3))
            store = {"format": "cipherfs-store", "version": 1, "vault_id": vault_id,
                     "name_encoding": "base32-crockford",
                     "sequence_shard_chars": 13, "hash_shard_chars": 1}
            (root / "cipherfs-store.json").write_text(json.dumps(store))
            (root / "s").mkdir()
            (root / "s" / store_id).touch()
            descriptor = {"format": "cipherfs-volume", "version": 1, "vault_id": vault_id,
                          "store_id": store_id, "volume_id": volume_id,
                          "volumes": [{"volume_id": volume_id, "detached": False}],
                          "copies": 1, "written_epoch_ms": 0}
            path = root / "cipherfs-volume.json"
            wire = json.dumps(descriptor).encode()
            path.write_bytes(wire + b" " * (65536 - len(wire)))
            self.assertEqual(recover_stream.check_volume_roots([str(root)]), (True, (13, 1)))
            path.write_bytes(wire + b" " * (65537 - len(wire)))
            with self.assertRaises(recover.FormatError):
                recover_stream.check_volume_roots([str(root)])
            for text in (wire[:-1] + b',"future":0}',
                         wire.replace(b'"version": 1', b'"version": true'),
                         wire.replace(b'"version": 1', b'"version": 1.0'),
                         wire.replace(b'"version": 1, ', b''),
                         wire.replace(b'"detached": false', b'"detached": false, "detached": false')):
                path.write_bytes(text)
                with self.assertRaises(recover.FormatError):
                    recover_stream.check_volume_roots([str(root)])


class StoreLayoutTests(unittest.TestCase):
    def test_cache_descriptor_bounds_and_member_rules(self):
        descriptor = {"format": "cipherfs-cache", "version": 1,
                      "vault_id": recover.base32(bytes(16)),
                      "device_id": recover.base32(bytes(32)),
                      "volume_id": recover.base32(bytes([1]) * 16)}
        wire = json.dumps(descriptor).encode()
        self.assertEqual(recover.parse_cache_descriptor(wire), descriptor)
        prefix, suffix = wire[:-1] + b" ", b"}"
        exact = prefix + b" " * (65536 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(recover.parse_cache_descriptor(exact), descriptor)
        with self.assertRaises(recover.FormatError):
            recover.parse_cache_descriptor(exact + b" ")
        for value in (1.0, True, None, 2):
            with self.subTest(version=value), self.assertRaises(recover.FormatError):
                recover.parse_cache_descriptor(json.dumps(dict(descriptor, version=value)).encode())
        missing = dict(descriptor)
        del missing["version"]
        with self.assertRaises(recover.FormatError):
            recover.parse_cache_descriptor(json.dumps(missing).encode())
        for extra in (b',"version":1', b',"unknown":1,"unknown":2', b',"unknown":1'):
            with self.subTest(extra=extra), self.assertRaises(recover.FormatError):
                recover.parse_cache_descriptor(wire[:-1] + extra + b"}")

    def test_dormant_sealed_container_can_supply_an_authenticated_prefix(self):
        key = recover.Ed25519PrivateKey.from_private_bytes(bytes([21]) * 32)
        device = key.public_key().public_bytes_raw()
        header = bytearray(recover.SEGMENT_MAGIC + bytes(152))
        header[8:12] = (1).to_bytes(4, "big")
        header[12:28] = bytes([1]) * 16
        header[28:32] = (1).to_bytes(4, "big")
        header[32:64] = device
        header[64:72] = (1).to_bytes(8, "big")
        header[72:76] = (1).to_bytes(4, "big")
        segment = bytes(header) + key.sign(bytes(header))
        container = recover.CONTAINER_HEADER + len(segment).to_bytes(4, "big") + segment
        torn = container + len(segment).to_bytes(4, "big") + segment[:17]
        residue = []
        with self.assertRaises(recover.FormatError):
            recover.container_segments(torn, sealed=True)
        self.assertEqual(recover.container_segments(torn, sealed=True, residue=residue, allow_torn=True),
                         [(device, 1, segment)])
        self.assertEqual(residue, ["incomplete entry"])

    def test_two_authenticated_container_segments_at_one_position_report_conflict(self):
        signer = recover.Ed25519PrivateKey.generate()
        author = signer.public_key().public_bytes_raw()
        def signed(changed):
            body = bytearray(160)
            body[:8] = recover.SEGMENT_MAGIC
            body[8:12] = struct.pack(">I", 1)
            body[12:28] = bytes([1]) * 16
            body[28:32] = struct.pack(">I", 1)
            body[32:64] = author
            body[64:72] = struct.pack(">Q", 1)
            body[72:76] = struct.pack(">I", 1)
            body[120] = changed
            return bytes(body) + signer.sign(bytes(body))
        wires, reasons = {}, []
        for name, segment in (("first", signed(1)), ("second", signed(2))):
            container = recover.CONTAINER_HEADER + struct.pack(">I", len(segment)) + segment
            entry = recover.container_segments(container, sealed=True)[0]
            recover.add_segment(wires, (entry[0], entry[1]), name, entry[2], reasons)
        self.assertEqual(reasons, ["conflicting segment position: first and second"])
        self.assertEqual(wires[(author, 1)][0], "first")

    def test_open_tail_stops_at_zero_remainder(self):
        self.assertEqual(recover.container_segments(recover.CONTAINER_HEADER + bytes(64), sealed=False), [])
        with self.assertRaises(recover.FormatError):
            recover.container_segments(recover.CONTAINER_HEADER + bytes(64), sealed=True)

    def test_oversized_container_is_a_resource_error(self):
        with self.assertRaises(recover.ResourceLimitError):
            recover.container_segments(recover.CONTAINER_HEADER + bytes(recover.CONTAINER_MAX_BYTES), sealed=False)

    def test_store_descriptor_bound_and_version_type(self):
        descriptor = dict(format="cipherfs-store", version=1,
                          vault_id="0" * 26, name_encoding="base32-crockford",
                          sequence_shard_chars=13, hash_shard_chars=0)
        wire = json.dumps(descriptor).encode()
        self.assertEqual(recover.parse_store_descriptor(wire), descriptor)
        for version in (1.0, True, None, 2):
            with self.subTest(version=version), self.assertRaises(recover.FormatError):
                recover.parse_store_descriptor(json.dumps(dict(descriptor, version=version)).encode())
        # A wire format is declared by each object, not by the store.
        self.assertEqual(recover.parse_store_descriptor(json.dumps(dict(descriptor, wire_format=9)).encode())["version"], 1)
        missing = dict(descriptor)
        del missing["version"]
        with self.assertRaises(recover.FormatError):
            recover.parse_store_descriptor(json.dumps(missing).encode())
        with self.assertRaises(recover.FormatError):
            recover.parse_store_descriptor(wire[:-1] + b',"extra":0,"extra":1}')
        prefix, suffix = wire[:-1] + b',"padding":"', b'"}'
        exact = prefix + b'x' * (65536 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(len(exact), 65536)
        self.assertEqual(recover.parse_store_descriptor(exact)['version'], 1)
        with self.assertRaises(recover.FormatError):
            recover.parse_store_descriptor(prefix + b'x' * (65537 - len(prefix) - len(suffix)) + suffix)
        with self.assertRaises(recover.FormatError):
            recover.parse_store_descriptor(b' ' * 65537)

    def test_descriptor_ranges_and_physical_names(self):
        owner = bytes([7]) * 32
        identity = bytes([8]) * 32
        for digits, chars in ((12, 0), (14, 2), (15, 1)):
            descriptor = dict(format="cipherfs-store", version=1,
                              vault_id="0" * 26, name_encoding="base32-crockford",
                              sequence_shard_chars=digits, hash_shard_chars=chars)
            self.assertEqual(recover.parse_store_descriptor(json.dumps(descriptor).encode()), descriptor)
            name = recover.sharded_object_name("p", owner, 0x12345, identity, 9, digits)
            self.assertEqual(recover.parse_object_name(name, digits, chars)[0], "pack")
            tail = "i/%s/%s/.open-%016x" % (
                recover.base32(owner), ("%016x" % 0x12345)[:digits], 0x12345)
            self.assertEqual(recover.parse_tail_name(tail, digits), (owner, 0x12345))
            hash_text = recover.base32(identity)
            path = "k/%s" % ("b3-%s-00000009" % hash_text)
            if chars:
                path = "k/%s/%s" % (hash_text[:chars], "b3-%s-00000009" % hash_text)
            self.assertEqual(recover.parse_object_name(path, digits, chars)[0], "checkpoint-data")
        for digits, chars in ((11, 1), (16, 1), (13, 3)):
            descriptor["sequence_shard_chars"] = digits
            descriptor["hash_shard_chars"] = chars
            with self.assertRaises(recover.FormatError):
                recover.parse_store_descriptor(json.dumps(descriptor).encode())


def varint(value):
    output = bytearray()
    while value >= 128:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def uint_field(number, value):
    return varint(number << 3) + varint(value)


def bytes_field(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


class ObjectExportTests(unittest.TestCase):
    def test_missing_late_unit_leaves_no_partially_exported_file(self):
        import tempfile
        from types import SimpleNamespace

        body = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)

        def incomplete(_):
            yield b"verified first unit"
            raise recover.MissingExportContent()

        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(
                str(target), [("child/file", version, 1)], [], incomplete, lambda _: None,
            )
            self.assertEqual(result, 3)
            self.assertEqual([entry.name for entry in target.iterdir()], ["missing.json"])
            report = json.loads((target / "missing.json").read_text())
            self.assertEqual(report["missing_paths"], ["child/file"])

    def test_host_name_limit_reports_partial_export(self):
        import errno
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            long_name = "x" * 256
            try:
                (parent / long_name).mkdir()
            except OSError as error:
                if error.errno != errno.ENAMETOOLONG:
                    raise
            else:
                self.skipTest("target filesystem accepts a 256-byte ASCII name")
            body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
            version = SimpleNamespace(content=body)
            files = [(path, version, 1) for path in (long_name, long_name + "/child", "safe")]
            store = SimpleNamespace(current_files=lambda: files,
                current_directories=lambda: [], current_objects=lambda: [],
                verify_carrier=lambda _: None, version_expired=lambda _: False)
            for target in (parent / "direct", parent / "stream"):
                with self.subTest(exporter=target.name):
                    if target.name == "stream":
                        arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                        with patch.object(recover, "Store", return_value=store), \
                             patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                             patch.object(recover, "read_secret", return_value="key"):
                            self.assertEqual(recover_stream.export_store(arguments, "unused", True), 3)
                        expected = b""
                    else:
                        expected = b"bytes"
                        self.assertEqual(recover.write_export(str(target), files, [],
                            lambda _: expected, lambda _: None), 3)
                    self.assertEqual((target / "safe").read_bytes(), expected)
                    report = json.loads((target / "missing.json").read_text())
                    self.assertEqual(len(report["partial_reasons"]), 2)
                    for reason in report["partial_reasons"]:
                        self.assertIn("host name or path limit", reason)

    @unittest.skipUnless(os.name == "nt", "requires the Windows filesystem")
    def test_windows_export_preserves_safe_bytes_and_reports_unsafe_paths(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            absolute = str(parent / "absolute.txt")
            unsafe = (r"..\outside.txt", absolute, "CON.txt", "safe.txt:stream")
            body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
            version = SimpleNamespace(content=body)
            files = [(path, version, 1) for path in (*unsafe, "safe.txt")]
            store = SimpleNamespace(current_files=lambda: files,
                current_directories=lambda: [], current_objects=lambda: [],
                verify_carrier=lambda _: None, version_expired=lambda _: False)
            for target in (parent / "direct", parent / "stream"):
                arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                if target.name == "stream":
                    with patch.object(recover, "Store", return_value=store), \
                         patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                         patch.object(recover, "read_secret", return_value="key"):
                        self.assertEqual(recover_stream.export_store(arguments, "unused", True), 1)
                    expected = b""
                else:
                    expected = b"safe original bytes"
                    self.assertEqual(recover.write_export(str(target), files, [],
                        lambda _: expected, lambda _: None), 3)
                self.assertEqual((target / "safe.txt").read_bytes(), expected)
                self.assertTrue((target / "missing.json").is_file())
                self.assertEqual(sorted(p.name for p in target.iterdir()), ["missing.json", "safe.txt"])
            self.assertEqual(sorted(p.name for p in parent.iterdir()), ["direct", "stream"])

    def test_directory_aliases_are_partial_in_both_readers(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)
        for left, right in (("Case", "case"), ("café", "cafe\u0301")):
            with tempfile.TemporaryDirectory() as temporary:
                probe = Path(temporary) / "probe"
                probe.mkdir()
                (probe / left).mkdir()
                aliases = (probe / right).exists()
                for streaming in (False, True):
                    for explicit in (False, True):
                        with self.subTest(left=left, right=right, streaming=streaming, explicit=explicit):
                            target = Path(temporary) / ("export-%d-%d" % (streaming, explicit))
                            files = [(left + "/a", version, 1), (right + "/b", version, 1)]
                            directories = [(left, version), (right, version)] if explicit else []
                            if streaming:
                                store = SimpleNamespace(current_files=lambda: files,
                                    current_directories=lambda: directories, current_objects=lambda: [],
                                    verify_carrier=lambda _: None, version_expired=lambda _: False)
                                arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                                with patch.object(recover, "Store", return_value=store), \
                                     patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                                     patch.object(recover, "read_secret", return_value="key"):
                                    result = recover_stream.export_store(arguments, "unused", True)
                                self.assertEqual(result, 1 if aliases else 0)
                            else:
                                result = recover.write_export(str(target), files, directories,
                                    lambda _: b"payload", lambda _: None)
                                self.assertEqual(result, 3 if aliases else 0)
                            self.assertTrue((target / left / "a").is_file())
                            if aliases:
                                self.assertFalse((target / right / "b").exists())
                                report = json.loads((target / "missing.json").read_text())
                                self.assertIn(right if explicit else right + "/b", report["colliding_paths"])

    def test_directory_alias_branch_is_deterministic_on_case_sensitive_hosts(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)
        original_mkdir = os.mkdir
        def alias_mkdir(path, *args, **kwargs):
            if os.path.basename(path) == "case" and os.path.basename(os.path.dirname(path)) == "export":
                os.symlink("Case", path)
                return None
            return original_mkdir(path, *args, **kwargs)
        for streaming in (False, True):
            with self.subTest(streaming=streaming), tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary) / "export"
                directories = [("Case", version), ("case", version)]
                files = [("Case/a", version, 1), ("case/b", version, 1)]
                with patch.object(os, "mkdir", side_effect=alias_mkdir):
                    if streaming:
                        store = SimpleNamespace(current_files=lambda: files,
                            current_directories=lambda: directories, current_objects=lambda: [],
                            verify_carrier=lambda _: None, version_expired=lambda _: False)
                        arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                        with patch.object(recover, "Store", return_value=store), \
                             patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                             patch.object(recover, "read_secret", return_value="key"):
                            result = recover_stream.export_store(arguments, "unused", True)
                        self.assertEqual(result, 3)
                    else:
                        result = recover.write_export(str(target), files, directories,
                            lambda _: b"payload", lambda _: None)
                        self.assertEqual(result, 3)
                self.assertFalse((target / "Case/b").exists())
                report = json.loads((target / "missing.json").read_text())
                self.assertIn("case", report["colliding_paths"])

    def test_empty_mixed_and_file_directory_aliases_in_both_readers(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)
        for left, right in (("Case", "case"), ("café", "cafe\u0301")):
            for kind in ("empty", "mixed", "file-directory"):
                for streaming in (False, True):
                    with self.subTest(left=left, right=right, kind=kind, streaming=streaming), tempfile.TemporaryDirectory() as temporary:
                        probe = Path(temporary) / "probe"
                        probe.mkdir()
                        (probe / left).mkdir()
                        aliases = (probe / right).exists()
                        if kind == "empty":
                            directories = [(left, version), (right, version)]
                            files = [("safe", version, 1)]
                            collision = right
                        elif kind == "mixed":
                            directories = [(left, version)]
                            files = [(right + "/child", version, 1), ("safe", version, 1)]
                            collision = right + "/child"
                        else:
                            directories = [(left, version)]
                            files = [(right, version, 1), ("safe", version, 1)]
                            collision = right
                        target = Path(temporary) / "export"
                        if streaming:
                            store = SimpleNamespace(current_files=lambda: files,
                                current_directories=lambda: directories, current_objects=lambda: [],
                                verify_carrier=lambda _: None, version_expired=lambda _: False)
                            arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                            with patch.object(recover, "Store", return_value=store), \
                                 patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                                 patch.object(recover, "read_secret", return_value="key"):
                                result = recover_stream.export_store(arguments, "unused", True)
                            self.assertEqual(result, 1 if aliases else 0)
                        else:
                            result = recover.write_export(str(target), files, directories,
                                lambda _: b"payload", lambda _: None)
                            self.assertEqual(result, 3 if aliases else 0)
                        self.assertTrue((target / "safe").is_file())
                        if aliases:
                            report = json.loads((target / "missing.json").read_text())
                            self.assertIn(collision, report["colliding_paths"])
                            self.assertTrue((target / left).is_dir())
                            self.assertFalse((target / left / "child").exists())

    def test_local_entries_projection_reads_sealed_row_and_path_reference(self):
        from types import SimpleNamespace
        content = bytes_field(4, b"text/plain") + bytes_field(16, b"")
        identity = bytes([3]) * 16
        entry = (bytes_field(1, b"local.txt") + b"\x10\x01" + bytes_field(3, identity)
                 + bytes_field(4, content) + b"\x28\x01")
        reference = recover.Message(bytes_field(1, identity))
        rows = SimpleNamespace(rows=lambda table: [(identity, recover.Message(entry))],
                               lookup=lambda domain, key: bytes(32),
                               get=lambda table, key: reference)
        found = recover.Vault.local_entries(SimpleNamespace(rows=rows))
        self.assertEqual([(value.path, value.file_id, value.content.size) for value in found],
                         [("local.txt", identity, 0)])

    def test_case_alias_on_host_never_replaces_first_export(self):
        import tempfile
        from types import SimpleNamespace
        content = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        first, second = SimpleNamespace(content=content), SimpleNamespace(content=content)
        with tempfile.TemporaryDirectory() as temporary:
            probe = Path(temporary) / "probe"
            probe.mkdir()
            (probe / "Case").write_bytes(b"probe")
            aliases = (probe / "case").exists()
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [("Case", first, 1), ("case", second, 1)],
                                          [], lambda value: b"first" if value is first else b"second",
                                          lambda value: None)
            self.assertEqual(result, 3 if aliases else 0)
            self.assertEqual((target / "Case").read_bytes(), b"first")

    def test_normalization_alias_on_host_never_replaces_first_export(self):
        import tempfile
        from types import SimpleNamespace
        content = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        first, second = SimpleNamespace(content=content), SimpleNamespace(content=content)
        composed, decomposed = "café", "cafe\u0301"
        with tempfile.TemporaryDirectory() as temporary:
            probe = Path(temporary) / "probe"
            probe.mkdir()
            (probe / composed).write_bytes(b"probe")
            aliases = (probe / decomposed).exists()
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [(composed, first, 1), (decomposed, second, 1)],
                                          [], lambda value: b"first" if value is first else b"second",
                                          lambda value: None)
            self.assertEqual(result, 3 if aliases else 0)
            self.assertEqual((target / composed).read_bytes(), b"first")

    def test_stream_export_reports_destination_alias_without_replacing(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)
        store = SimpleNamespace(current_files=lambda: [("same", version, 1), ("same", version, 1),
                                                       ("good", version, 1)],
                                current_directories=lambda: [], current_objects=lambda: [],
                                verify_carrier=lambda _: None, version_expired=lambda _: False)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            arguments = SimpleNamespace(target=str(target), trust_anchor=None)
            with patch.object(recover, "Store", return_value=store), \
                 patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                 patch.object(recover, "read_secret", return_value="key"):
                result = recover_stream.export_store(arguments, "unused", False)
            self.assertEqual(result, 3)
            self.assertEqual((target / "same").read_bytes(), b"")
            self.assertEqual((target / "good").read_bytes(), b"")
            report = json.loads((target / "missing.json").read_text())
            self.assertEqual(report["colliding_paths"], ["same"])

    def test_stream_report_falls_back_after_user_file_and_late_collision(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        version = SimpleNamespace(content=body)
        store = SimpleNamespace(current_files=lambda: [("missing.json", version, 1),
                                                        ("same", version, 1), ("same", version, 1)],
                                current_directories=lambda: [], current_objects=lambda: [],
                                verify_carrier=lambda _: None, version_expired=lambda _: False)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            arguments = SimpleNamespace(target=str(target), trust_anchor=None)
            with patch.object(recover, "Store", return_value=store), \
                 patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                 patch.object(recover, "read_secret", return_value="key"):
                result = recover_stream.export_store(arguments, "unused", True)
            self.assertEqual(result, 3)
            self.assertEqual((target / "missing.json").read_bytes(), b"")
            self.assertEqual((target / "same").read_bytes(), b"")
            report = json.loads((target / "missing-1.json").read_text())
            self.assertEqual(report["colliding_paths"], ["same"])

    def test_local_entry_and_object_are_both_exported(self):
        import tempfile
        from types import SimpleNamespace
        content_wire = bytes_field(4, b"text/plain") + bytes_field(16, b"")
        local_wire = (bytes_field(1, b"local.txt") + b"\x10\x01" + bytes_field(3, bytes([3]) * 16)
                      + bytes_field(4, content_wire) + b"\x28\x01")
        local = recover.LocalStored(recover.Message(local_wire))
        object_ = SimpleNamespace(content=local.content, file_id=bytes([4]) * 16,
                                  object_key=b"opaque")
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [(local.path, local, 1)], [],
                                          lambda version: b"local" if version is local else b"object",
                                          lambda version: None, [object_])
            self.assertEqual(result, 0)
            self.assertEqual((target / "local.txt").read_bytes(), b"local")
            self.assertEqual((target / "objects" / recover.base32(object_.file_id)).read_bytes(), b"object")

    def test_export_command_includes_local_entry_and_object(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        content = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        local = SimpleNamespace(content=content)
        object_ = SimpleNamespace(content=content, file_id=bytes([4]) * 16, object_key=b"opaque")
        vault = SimpleNamespace(current_files=lambda: [("local.txt", local, 1)],
                                current_directories=lambda: [], current_objects=lambda: [object_],
                                iter_content=lambda version: iter(
                                    (b"local" if version is local else b"object",)),
                                verify_carrier=lambda version: None)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            arguments = SimpleNamespace(vault="unused", recovery_key=None, source_id=None,
                                        key_file=None, target=str(target))
            with patch.object(recover, "open_vault", return_value=vault):
                self.assertEqual(recover.command_export(arguments), 0)
            self.assertEqual((target / "local.txt").read_bytes(), b"local")
            self.assertEqual((target / "objects" / recover.base32(object_.file_id)).read_bytes(), b"object")

    def test_file_directory_collision_is_partial(self):
        import tempfile
        from types import SimpleNamespace
        version = SimpleNamespace(content=SimpleNamespace(executable=False, mtime_ns=0, content_type=None))
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [("same", version, 1), ("good", version, 1)],
                                          [("same", version)], lambda value: b"bytes", lambda value: None)
            self.assertEqual(result, 3)
            self.assertTrue((target / "same").is_dir())
            self.assertEqual((target / "good").read_bytes(), b"bytes")

    def test_export_never_replaces_first_file_at_same_destination(self):
        import tempfile
        from types import SimpleNamespace
        content = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        first = SimpleNamespace(content=content)
        second = SimpleNamespace(content=content)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [("same", first, 1), ("same", second, 1)],
                                          [], lambda version: b"first" if version is first else b"second",
                                          lambda version: None)
            self.assertEqual(result, 3)
            self.assertEqual((target / "same").read_bytes(), b"first")

    def test_identity_roots_ignore_arrival_order_missing_parents_and_rejected_descendants(self):
        from types import SimpleNamespace
        key = bytes([7]) * 16
        def version(number, kind, time, parents=(), tombstone=False):
            return SimpleNamespace(id=bytes([number]) * 32, file_id=bytes([4]) * 16,
                object_key=key, namespace_kind=kind, entry_kind=1, time_ms=time, device=bytes([5]) * 32,
                seq=1, ordinal=number, parents=list(parents), is_tombstone=tombstone, is_directory=False)
        path = version(1, 1, 20)
        object_ = version(2, 2, 10)
        child = version(3, 1, 30, [path.id])
        switch = version(4, 2, 40, [path.id])
        anonymous = version(5, 2, 1, tombstone=True)
        orphan = version(6, 2, 2, [bytes([0x42]) * 32])
        inputs = [path, child, switch, anonymous, orphan, object_]
        self.assertEqual(set(recover.select_identity_versions(inputs)), {object_.id})
        self.assertEqual(set(recover.select_identity_versions(reversed(inputs))), {object_.id})
        earlier = version(7, 1, 5)
        self.assertEqual(set(recover.select_identity_versions(inputs + [earlier])), {earlier.id, path.id, child.id})
        collision = version(8, 2, 50)
        collision.object_key = b"different raw key"
        with self.assertRaisesRegex(recover.FormatError, "identity hash collision"):
            recover.select_identity_versions(inputs + [collision])
        alias = version(1, 1, 40)
        middle = version(2, 2, 25)
        selected = recover.select_identity_versions([alias, middle, path])
        self.assertEqual(set(selected), {path.id})
        self.assertEqual(selected[path.id].time_ms, 20)

    def test_local_entry_kind_cannot_relabel_authenticated_namespace(self):
        from types import SimpleNamespace
        for kind, namespace, directory in ((1, 1, False), (2, 1, True), (3, 2, False)):
            entry = recover.Message(b"\x08" + varint(kind))
            version = SimpleNamespace(namespace_kind=namespace, is_directory=directory,
                                      is_tombstone=False, path="" if namespace == 2 else "path")
            recover.check_current_entry_kind(entry, version)
            version.namespace_kind = 3 - namespace
            with self.assertRaises(recover.FormatError):
                recover.check_current_entry_kind(entry, version)

    def test_missing_object_content_keeps_mapping_and_returns_three(self):
        import tempfile
        from types import SimpleNamespace
        object_ = SimpleNamespace(file_id=bytes([5]) * 16, object_key=b"missing")
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [], [], lambda v: None,
                                          lambda v: None, [object_])
            self.assertEqual(result, 3)
            self.assertTrue((target / "objects/keys.jsonl").is_file())
            self.assertFalse((target / "objects" / recover.base32(object_.file_id)).exists())

    def test_binary_object_export_chooses_an_unoccupied_mapping_directory(self):
        import base64
        import tempfile
        from types import SimpleNamespace
        content = SimpleNamespace(executable=False, mtime_ns=0, content_type=None)
        path = SimpleNamespace(content=content)
        object_ = SimpleNamespace(content=content, file_id=bytes([4]) * 16,
                                  object_key=b"../\0binary/key")
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "export"
            result = recover.write_export(str(target), [("objects/visible", path, 1)],
                                          [("objects-1", path)], lambda v: b"body",
                                          lambda v: None, [object_])
            self.assertEqual(result, 0)
            self.assertEqual((target / "objects/visible").read_bytes(), b"body")
            self.assertEqual((target / "objects-2" / recover.base32(object_.file_id)).read_bytes(), b"body")
            mapping = json.loads((target / "objects-2/keys.jsonl").read_text())
            self.assertEqual(mapping["file_id"], recover.base32(object_.file_id))
            self.assertEqual(base64.b64decode(mapping["key_base64"]), object_.object_key)

    def test_object_mapping_directory_avoids_host_aliases_in_both_readers(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import recover_stream
        body = SimpleNamespace(units=[], size=0, executable=False, mtime_ns=0, content_type=None)
        path_version = SimpleNamespace(content=body)
        object_ = SimpleNamespace(content=body, file_id=bytes([4]) * 16, object_key=b"secret")
        with tempfile.TemporaryDirectory() as temporary:
            probe = Path(temporary) / "probe"
            probe.mkdir()
            (probe / "Objects").mkdir()
            alias = (probe / "objects").exists()
            chosen = "objects-1" if alias else "objects"
            files = [("Objects/keys.jsonl", path_version, 1)]
            for streaming in (False, True):
                target = Path(temporary) / ("stream" if streaming else "native")
                if streaming:
                    store = SimpleNamespace(current_files=lambda: files,
                        current_directories=lambda: [], current_objects=lambda: [object_],
                        verify_carrier=lambda _: None, version_expired=lambda _: False)
                    arguments = SimpleNamespace(target=str(target), trust_anchor=None)
                    with patch.object(recover, "Store", return_value=store), \
                         patch.object(recover, "parse_recovery_key", return_value=b"key"), \
                         patch.object(recover, "read_secret", return_value="key"):
                        result = recover_stream.export_store(arguments, "unused", True)
                    self.assertEqual(result, 0)
                    self.assertEqual((target / "Objects/keys.jsonl").read_bytes(), b"")
                else:
                    result = recover.write_export(str(target), files, [],
                        lambda version: b"user" if version is path_version else b"object",
                        lambda _: None, [object_])
                    self.assertEqual(result, 0)
                    self.assertEqual((target / "Objects/keys.jsonl").read_bytes(), b"user")
                self.assertTrue((target / chosen / recover.base32(object_.file_id)).is_file())
                mapping = json.loads((target / chosen / "keys.jsonl").read_text())
                self.assertEqual(mapping["file_id"], recover.base32(object_.file_id))


class ProtobufParserTests(unittest.TestCase):
    def test_optional_local_enum_rejects_explicit_zero(self):
        cases = (("LocalCurrentScan", b"", 1), ("LocalProposalScan", b"\x08\x01", 11), ("LocalRetirementControlScan", b"\x08\x01", 2))
        for name, prefix, tag in cases:
            recover.validate_protobuf_profile(name, prefix)
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile(name, prefix + varint(tag << 3) + b"\x00")
            recover.validate_protobuf_profile(name, prefix + varint(tag << 3) + b"\x01")

    def test_original_references_require_explicit_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalOriginalReferences", b"")
        for phase in range(1, 5):
            recover.validate_protobuf_profile("LocalOriginalReferences", b"\x08" + varint(phase))

    def test_parser_frame_kind_uses_nine_nonzero_slots(self):
        for wire in (b"", b"\x08\x0a"):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile("LocalProtobufFrame", wire)
        for kind in range(1, 10):
            recover.validate_protobuf_profile("LocalProtobufFrame", b"\x08" + varint(kind))

    def test_proposal_and_retirement_control_require_phase(self):
        for name in ("LocalProposalScan", "LocalRetirementControlScan"):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile(name, b"")
            for phase in range(1, 5):
                recover.validate_protobuf_profile(name, b"\x08" + varint(phase))

    def test_retention_and_replacement_require_phase(self):
        for name, tag in (("LocalCheckpointVersionRetention", 4), ("LocalValueReplacement", 5)):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile(name, b"")
            for phase in range(1, 6):
                recover.validate_protobuf_profile(name, varint(tag << 3) + varint(phase))

    def test_checkpoint_original_input_requires_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointOriginalInput", b"")
        for phase in range(1, 4):
            recover.validate_protobuf_profile("LocalCheckpointOriginalInput", b"\x18" + varint(phase))

    def test_checkpoint_execution_requires_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointExecution", b"")
        for phase in range(1, 5):
            recover.validate_protobuf_profile("LocalCheckpointExecution", b"\x18" + varint(phase))

    def test_checkpoint_pack_preflight_requires_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointPackPreflight", b"")
        for phase in range(1, 7):
            recover.validate_protobuf_profile("LocalCheckpointPackPreflight", b"\x20" + varint(phase))

    def test_related_and_child_inputs_require_phase(self):
        for name in ("LocalRelatedCurrent", "LocalChildInput"):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile(name, b"")
            for phase in range(1, 5):
                recover.validate_protobuf_profile(name, b"\x08" + varint(phase))

    def test_version_semantics_require_phase_and_kind(self):
        for wire in (b"", b"\x08\x01", b"\x48\x01"):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile("LocalVersionSemantics", wire)
        for phase in range(1, 4):
            for kind in range(1, 5):
                recover.validate_protobuf_profile("LocalVersionSemantics", b"\x08" + varint(phase) + b"\x48" + varint(kind))

    def test_version_scan_requires_explicit_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalVersionScan", b"")
        for phase in range(1, 6):
            recover.validate_protobuf_profile("LocalVersionScan", b"\x10" + varint(phase))

    def test_checkpoint_import_and_retirement_require_explicit_phase(self):
        for name, tag, maximum in (("LocalCheckpointImportProgress", 2, 5), ("LocalCheckpointInputRetirement", 1, 4)):
            for invalid in (b"", uint_field(tag, maximum + 1)):
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile(name, invalid)
            for phase in range(1, maximum + 1):
                recover.validate_protobuf_profile(name, varint(tag << 3) + varint(phase))

    def test_shadow_progress_requires_explicit_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointShadowProgress", b"")
        for phase in range(1, 24):
            recover.validate_protobuf_profile("LocalCheckpointShadowProgress", b"\x28" + varint(phase))

    def test_checkpoint_activation_requires_explicit_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointActivation", b"")
        for phase in (1, 2, 3, 4):
            recover.validate_protobuf_profile("LocalCheckpointActivation", b"\x20" + varint(phase))

    def test_shadow_registration_requires_explicit_retirement_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointShadowRegistration", b"")
        for phase in (1, 2, 3):
            recover.validate_protobuf_profile("LocalCheckpointShadowRegistration", b"\x50" + varint(phase))

    def test_attestation_job_requires_explicit_phase(self):
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("LocalCheckpointAttestationJob", b"")
        for phase in (1, 2, 3):
            recover.validate_protobuf_profile("LocalCheckpointAttestationJob", b"\x18" + varint(phase))

    def test_local_recovery_decision_rejects_unspecified(self):
        for wire in (b"", b"\x10\x00"):
            with self.assertRaises(recover.FormatError):
                recover.validate_protobuf_profile("LocalRecoveryClaim", wire)
        for value in (1, 2, 3):
            recover.validate_protobuf_profile("LocalRecoveryClaim", b"\x10" + varint(value))

    def test_volume_forget_row_uses_direct_message(self):
        store = bytes([7]) * 16
        class Database:
            def __init__(self, wire):
                self.wire = wire
            def table(self, name):
                return [(b"volume-forget/v1/" + store, self.wire)]
        class Rows:
            def __init__(self, wire):
                self.database = Database(wire)
            def _open_inline(self, table, key, sealed):
                return sealed
        direct = bytes_field(2, store)
        recover.check_volume_forget_intents(Rows(direct))
        with self.assertRaises(recover.FormatError):
            recover.check_volume_forget_intents(Rows(bytes_field(1, direct)))

    def test_checkpoint_import_cursors_reject_empty_and_oversized_keys(self):
        for name, tag, maximum in (("LocalCheckpointImportProgress", 10, 164),
                                   ("LocalCheckpointImportCursor", 3, 164),
                                   ("LocalCheckpointInputRetirement", 6, 162)):
            with self.subTest(message=name):
                base = {"LocalCheckpointImportProgress": b"\x10\x01", "LocalCheckpointInputRetirement": b"\x08\x01"}.get(name, b"")
                recover.validate_protobuf_profile(name, base)
                recover.validate_protobuf_profile(name, base + bytes_field(tag, bytes(maximum)))
                for value in (b"", bytes(maximum + 1)):
                    with self.assertRaises(recover.FormatError):
                        recover.validate_protobuf_profile(name, base + bytes_field(tag, value))

    def test_checkpoint_work_cursors_reject_present_empty_keys(self):
        for name, tag, size in (("LocalCheckpointMergeProgress", 2, 44),
                                ("LocalCheckpointScheduleProgress", 2, 40),
                                ("LocalCheckpointScheduleProgress", 5, 80),
                                ("LocalCheckpointReferenceReset", 2, 69)):
            with self.subTest(message=name, tag=tag):
                base = b"\x08\x01" if name in ("LocalCheckpointMergeProgress", "LocalCheckpointScheduleProgress", "LocalCheckpointReferenceReset") else b""
                recover.validate_protobuf_profile(name, base)
                recover.validate_protobuf_profile(name, base + bytes_field(tag, bytes(size)))
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile(name, base + bytes_field(tag, b""))

    def test_reference_repair_cursor_rejects_present_empty_key(self):
        empty = b"\x08\x01\x10\x01"
        recover.check_reference_repair_journal(recover.Message(empty))
        with self.assertRaises(recover.FormatError):
            recover.check_reference_repair_journal(recover.Message(empty + bytes_field(4, b"")))

    def test_checkpoint_pack_cursors_require_present_identity_lengths(self):
        for name, tag, size in (("LocalCheckpointPackPreflight", 5, 44),
                                ("LocalCheckpointPackPreflight", 8, 80),
                                ("LocalCheckpointPackPreflight", 10, 88),
                                ("LocalCheckpointPackInstallation", 4, 80),
                                ("LocalCheckpointPackInstallation", 7, 32)):
            with self.subTest(message=name, tag=tag):
                base = b"\x18\x01" if name == "LocalCheckpointPackInstallation" else b"\x20\x01"
                recover.validate_protobuf_profile(name, base)
                recover.validate_protobuf_profile(name, base + bytes_field(tag, bytes(size)))
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile(name, base + bytes_field(tag, b""))

    def test_checkpoint_input_cursor_requires_nonempty_present_bytes(self):
        recover.parse_checkpoint_execution_progress(b"\x28\x01")
        recover.parse_checkpoint_execution_progress(b"\x28\x01" + bytes_field(9, b"k"))
        with self.assertRaises(recover.FormatError):
            recover.parse_checkpoint_execution_progress(b"\x28\x01" + bytes_field(9, b""))

    def test_local_cursor_fields_use_optional_bytes(self):
        for name, tag in (("LocalCheckpointExecution", 6), ("LocalCheckpointOwnActivation", 3)):
            with self.subTest(message=name):
                base = b"\x18\x01" if name == "LocalCheckpointExecution" else b""
                recover.validate_protobuf_profile(name, base + bytes_field(tag, bytes(4)))
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile(name, base + varint(tag << 3) + b"\x00")
        recover.validate_protobuf_profile("LocalAuditRetentionScan", bytes_field(1, b"a/name"))

    def test_local_pack_unit_lengths_reject_uint32_overflow(self):
        for name in ("LocalCheckpointPackUnit", "PackLocatorValue"):
            with self.subTest(message=name):
                recover.validate_protobuf_profile(name, b"\x18" + varint((1 << 32) - 1))
                with self.assertRaises(recover.FormatError):
                    recover.validate_protobuf_profile(name, b"\x18" + varint(1 << 32))

    def test_checkpoint_shadow_registration_uses_reordered_fields(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "checkpoint-publication")
        name = check["manifest_name"]
        identity = recover.parse_object_name(name)[1][2][0]
        fence = bytes_field(1, identity) + b"\x11" + struct.pack("<Q", 1) + b"\x18\x01"
        options = b"\x08\x01\x10" + varint(65536) + b"\x18" + varint(1024 * 1024)
        key = b"checkpoint-shadow/v1/" + identity
        for legacy in (False, True):
            names = recover.CHECKPOINT_BASELINE_LEGACY_NAMES if legacy else recover.CHECKPOINT_BASELINE_NAMES
            counts = bytes(len(names))
            registration = (bytes_field(1, name.encode()) + bytes_field(2, fence) + bytes_field(3, options)
                            + bytes_field(4, counts) + bytes_field(5, recover.checkpoint_shadow_layout(legacy=legacy)) + b"\x30\x01\x50\x01")
            recover.check_checkpoint_generation_receipt(key, registration, False)
            with self.assertRaises(recover.FormatError):
                recover.check_checkpoint_generation_receipt(key, registration + b"\x30\x01", False)
        mismatch = (bytes_field(1, name.encode()) + bytes_field(2, fence) + bytes_field(3, options)
                    + bytes_field(4, bytes(len(recover.CHECKPOINT_BASELINE_LEGACY_NAMES)))
                    + bytes_field(5, recover.checkpoint_shadow_layout()) + b"\x30\x01\x50\x01")
        with self.assertRaises(recover.FormatError):
            recover.check_checkpoint_generation_receipt(key, mismatch, False)

    def test_published_pack_rejects_other_object_kinds(self):
        vault = bytes_field(1, bytes_field(1, bytes(16)))
        with self.assertRaises(recover.FormatError):
            recover.pack_locator_identity(recover.Message(vault), device_public_key(1))

    def test_recovery_budget_precedes_schema_profile_allocation(self):
        from unittest.mock import patch

        with patch.object(recover, "validate_protobuf_profile", side_effect=AssertionError):
            with self.assertRaisesRegex(recover.FormatError, "exceeds local budget"):
                recover.parse_recovery_envelope(b"xx", max_wire_bytes=1)

    def test_copied_reader_contains_its_own_protobuf_profiles(self):
        import shutil
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            reader = Path(directory) / "recover.py"
            shutil.copyfile(Path(recover.__file__), reader)
            result = subprocess.run(
                [sys.executable, "-B", "-c",
                 "import recover\n"
                 "assert recover.digest(recover.Message(bytes.fromhex('08011220' + '01' * 32))) == bytes([1]) * 32\n"
                 "recover.validate_version_record_wire(bytes.fromhex('0801'))\n"
                 "try:\n"
                 "    recover.validate_version_record_wire(bytes.fromhex('088100'))\n"
                 "except recover.FormatError:\n"
                 "    pass\n"
                 "else:\n"
                 "    raise AssertionError('non-minimal varint accepted')"],
                cwd=directory, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([path.name for path in Path(directory).iterdir()], ["recover.py"])

    def test_schema_derived_typed_message_profile_corpus(self):
        digest_ok = uint_field(1, 1) + bytes_field(2, bytes([1]) * 32)
        cases = [
            ("digest valid", "Digest", digest_ok, True),
            ("digest unknown field in closed message", "Digest", digest_ok + uint_field(99, 1), False),
            ("digest out-of-range enum", "Digest", uint_field(1, 2) + bytes_field(2, bytes(32)), False),
            ("digest duplicate singular", "Digest", digest_ok + uint_field(1, 1), False),
            ("digest non-minimal varint", "Digest", b"\x08\x81\x00" + bytes_field(2, bytes(32)), False),
            ("index record body genesis valid", "IndexRecordBody", bytes_field(16, b""), True),
            ("index record body unknown field in closed message", "IndexRecordBody", bytes_field(23, b""), False),
            ("index record body oneof conflict", "IndexRecordBody", bytes_field(16, b"") + bytes_field(20, b""), False),
            ("segment payload closed rejects unknown", "SegmentPayload", bytes_field(4, b"x"), False),
            ("recovery payload closed rejects unknown", "RecoveryPayload", uint_field(99, 1), False),
            ("member update open preserves unknown", "MemberUpdate", uint_field(2, 1) + bytes_field(99, b"ext"), True),
            ("member update invalid storage role", "MemberUpdate", uint_field(2, 3), False),
            ("segment context open preserves unknown", "SegmentContext", uint_field(2, 1) + bytes_field(99, b"ext"), True),
            ("batch part uint32 overflow", "BatchPart", uint_field(1, 1 << 32) + uint_field(2, 1), False),
            ("checkpoint record input closed rejects unknown", "IndexRecord",
             bytes_field(1, bytes_field(16, b"")) + uint_field(3, 1), False),
            ("content body oneof conflict", "ContentBody", bytes_field(16, b"") + bytes_field(18, digest_ok), False),
            ("content body open preserves unknown", "ContentBody", bytes_field(16, b"") + bytes_field(99, b"x"), True),
            ("content body invalid utf8 content type", "ContentBody", bytes_field(4, b"\xff") + bytes_field(16, b""), False),
            ("aead ciphertext unknown alg", "AeadCiphertext", uint_field(1, 2), False),
        ]
        for name, message, wire, valid in cases:
            with self.subTest(case=name):
                if valid:
                    recover.validate_protobuf_profile(message, wire)
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.validate_protobuf_profile(message, wire)

    def test_shared_version_record_wire_profile_corpus(self):
        token = bytes([3]) * 16
        cases = [
            ("path file empty content", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"a")
             + bytes_field(16, bytes_field(16, b"")), True),
            ("path directory", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"d")
             + bytes_field(17, b""), True),
            ("path file tombstone", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"a")
             + bytes_field(18, b""), True),
            ("path directory tombstone", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"d")
             + bytes_field(19, b""), True),
            ("open unknown extension preserved", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"a")
             + bytes_field(18, b"") + bytes_field(99, b"ext"), True),
            ("non-minimal varint rejected", b"\x08\x81\x00" + bytes_field(2, token), False),
            ("duplicate singular namespace", b"\x08\x01\x08\x01" + bytes_field(2, token), False),
            ("oneof conflict content and directory", b"\x08\x01" + bytes_field(2, token)
             + bytes_field(16, bytes_field(16, b"")) + bytes_field(17, b""), False),
            ("invalid utf8 path", b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"\xff")
             + bytes_field(18, b""), False),
            ("wire type mismatch on namespace", bytes_field(1, b"x"), False),
        ]
        for name, wire, valid in cases:
            with self.subTest(case=name):
                if valid:
                    recover.validate_version_record_wire(wire)
                else:
                    with self.assertRaises(recover.FormatError):
                        recover.validate_version_record_wire(wire)

    def test_authenticated_malformed_version_originals_match_native_rejection(self):
        corpus = Path(__file__).resolve().parents[1] / "tests/core/format-vectors/protobuf-profile.json"
        cases = json.loads(corpus.read_bytes())["signed_version_originals"]
        for case in cases:
            wire = bytes.fromhex(case["signed_segment_hex"])
            keys = {wire[68:100]: bytes([0x72]) * 32}
            with self.subTest(case=case["name"]), self.assertRaises(recover.FormatError):
                segment = recover.open_core_segment(wire, keys)
                recover.StoredVersion.from_record(segment, 0, bytes([0x72]) * 32)

    def test_singular_protobuf_fields_reject_duplicate_occurrences(self):
        for raw, read in (
            (b"\x08\x01\x08\x02", lambda message: message.uint(1)),
            (b"\x12\x01a\x12\x01b", lambda message: message.bytes(2)),
            (b"\x1a\x00\x1a\x00", lambda message: message.message(3)),
        ):
            with self.assertRaises(recover.FormatError):
                read(recover.Message(raw))

    def test_retirement_identity_hashes_the_original_body(self):
        body = (bytes_field(1, b"\x08\x01" + bytes_field(2, device_public_key(42)))
                + uint_field(2, 123) + bytes_field(3, b"\x08\x01" + bytes_field(2, bytes([7]) * 32))
                + uint_field(4, 1))
        extended = body + bytes.fromhex("980601")
        for original in (body, extended):
            recover.validate_protobuf_profile("RetirementBody", original)
            self.assertEqual(recover.retirement_identity(original),
                             recover.derive_key("cipherfs retirement id v1", original))
        self.assertNotEqual(recover.retirement_identity(body),
                            recover.retirement_identity(extended))
        with self.assertRaisesRegex(recover.FormatError, "retirement body is missing"):
            recover.retirement_identity(b"")

    def test_version_identity_fields_are_required_and_namespace_specific(self):
        token = bytes([3]) * 16
        path_file = b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"path") + bytes_field(16, bytes_field(16, b""))
        self.assertEqual(recover.parse_version_identity(recover.Message(path_file)), (1, 1, token))
        path_dir = b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"dir") + bytes_field(17, b"")
        self.assertEqual(recover.parse_version_identity(recover.Message(path_dir)), (1, 2, token))
        raw = b"object/\0key"
        obj = b"\x08\x02" + bytes_field(2, raw) + bytes_field(16, bytes_field(16, b""))
        self.assertEqual(recover.parse_version_identity(recover.Message(obj)), (2, 1, raw))
        for value in (b"",
                      b"\x08\x03" + bytes_field(2, token) + bytes_field(18, b""),
                      b"\x08\x01" + bytes_field(18, b""),
                      b"\x08\x01" + bytes_field(2, b"mutable/path") + bytes_field(18, b""),
                      b"\x08\x01" + bytes_field(2, bytes(32)) + bytes_field(18, b""),
                      b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"path"),
                      obj + bytes_field(4, b"path"),
                      b"\x08\x02" + bytes_field(2, raw) + bytes_field(17, b""),
                      b"\x08\x02" + bytes_field(2, raw) + bytes_field(19, b""),
                      b"\x08\x02" + bytes_field(2, b"x" * 1025) + bytes_field(18, b"")):
            with self.assertRaises(recover.FormatError):
                recover.parse_version_identity(recover.Message(value))

    def test_object_identity_preserves_bytes_and_rejects_invalid_lengths(self):
        master = bytes([5]) * 32
        keys = (b"\0", b"a/b\0c", b"x" * 160, b"x" * 1024,
                "é".encode(), "e\u0301".encode())
        identities = [recover.object_file_id(master, 2, 1, key) for key in keys]
        self.assertTrue(all(len(identity) == 16 for identity in identities))
        self.assertEqual(len(set(identities)), len(keys))
        self.assertNotEqual(recover.object_file_id(master, 1, 1, bytes([1]) * 16),
                            recover.object_file_id(master, 2, 1, bytes([1]) * 16))
        self.assertNotEqual(recover.object_file_id(master, 1, 1, bytes([1]) * 16),
                            recover.object_file_id(master, 1, 2, bytes([1]) * 16))
        for secret, kind, entry_kind, key in (
                (master, 2, 1, b""), (master, 2, 1, b"x" * 1025),
                (master[:-1], 2, 1, b"x"), (master, 3, 1, b"x"),
                (master, 1, 3, bytes(16)), (master, 2, 2, b"x")):
            with self.assertRaises(recover.FormatError):
                recover.object_file_id(secret, kind, entry_kind, key)

    def test_argon2_salt_length_has_explicit_bounds(self):
        self.assertEqual(len(recover.phc_salt("AAAAAAAAAAA")), 8)
        for salt in ("A" * 3, "A" * 65, "A" * 10):
            with self.assertRaises(recover.FormatError):
                recover.phc_salt(salt)

    def test_store_checkpoint_bootstrap_is_closed_canonical_and_bounded(self):
        directory = Path(__file__).resolve().parents[1] / "tests/core/format-vectors"
        checks = json.loads((directory / "manifest.json").read_bytes())["checks"]
        check = next(check for check in checks if check["kind"] == "local-store-checkpoint-bootstrap")
        wire, name = bytes.fromhex(check["wire"]), check["manifest_name"]
        self.assertEqual(recover.parse_store_checkpoint_bootstrap(wire), name)
        for changed in (b"", wire + wire, wire + b"\x10\x01", b"\x08\x01",
                        bytes_field(1, b"k/0/b3-" + b"0" * 52 + b"-00000001"),
                        bytes_field(1, (name.rsplit("-", 1)[0] + "-02000001").encode()),
                        bytes_field(1, name.replace("0000000000000007", "0000000000000000").encode()),
                        bytes_field(1, b"x" * 1024)):
            with self.assertRaises(recover.FormatError):
                recover.parse_store_checkpoint_bootstrap(changed)

    def recovery_check(self):
        directory = Path(__file__).resolve().parents[1] / "tests/core/format-vectors"
        checks = json.loads((directory / "manifest.json").read_bytes())["checks"]
        check = next(check for check in checks if check["kind"] == "recovery-key-wraps")
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x62]) * 32)
        publisher = signer.public_key().public_bytes_raw()
        epoch = uint_field(1, 1) + bytes_field(2, bytes.fromhex(check["key_epoch"]))
        anchor = (bytes_field(1, bytes.fromhex(check["vault_id"]))
                  + bytes_field(2, publisher)
                  + bytes_field(3, uint_field(1, 1) + bytes_field(2, b"q" * 32)))
        recipient = (uint_field(1, recover.PUBLIC_KEY_X_WING)
                     + bytes_field(2, bytes.fromhex(check["recovery_public"])))
        body = (bytes_field(1, anchor)
                + bytes_field(2, epoch)
                + bytes_field(3, recipient)
                + bytes_field(4, bytes.fromhex(check["sealed_bundle"])))
        prefix = (recover.RECOVERY_MAGIC + struct.pack(">I", 1) + bytes.fromhex(check["vault_id"])
                  + struct.pack(">I", 1) + publisher + struct.pack(">QII", 1, 1, 0))
        wire = prefix + body + signer.sign(prefix + body)
        return {"wire": wire.hex(), "body": body.hex(), "prefix": prefix.hex(), "signer": signer}

    def test_recovery_authenticates_original_body(self):
        check = self.recovery_check()
        wire = bytes.fromhex(check["wire"])
        parsed = recover.parse_recovery_envelope(wire)
        self.assertEqual(parsed["body"], bytes.fromhex(check["body"]))
        self.assertEqual(parsed["prefix"], bytes.fromhex(check["prefix"]))
        with self.assertRaises(recover.FormatError):
            recover.parse_recovery_envelope(wire[:-1] + bytes([wire[-1] ^ 1]))
        # Format-1 RecoveryPayload is closed: even a genuinely signed unknown field is rejected.
        signer = check["signer"]
        prefix = bytes.fromhex(check["prefix"])
        extended = bytes.fromhex(check["body"]) + varint(100 << 3) + b"\x01"
        changed = prefix + extended + signer.sign(prefix + extended)
        with self.assertRaisesRegex(recover.FormatError, "unknown protobuf field"):
            recover.parse_recovery_envelope(changed)

    def test_recovery_rejects_duplicate_carriers_and_honors_nested_budgets(self):
        check = self.recovery_check()
        wire = bytes.fromhex(check["wire"])
        prefix = bytes.fromhex(check["prefix"])
        body = bytes.fromhex(check["body"])
        signer = check["signer"]
        with self.assertRaises(recover.FormatError):
            recover.parse_recovery_envelope(wire + wire)
        for extra, diagnostic in (
            (bytes_field(4, recover.Message(body).bytes(4)), "repeated singular"),
            (bytes_field(8, b""), "unknown protobuf field"),
        ):
            changed_body = body + extra
            changed = prefix + changed_body + signer.sign(prefix + changed_body)
            with self.assertRaisesRegex(recover.FormatError, diagnostic):
                recover.parse_recovery_envelope(changed)
        with self.assertRaises(recover.FormatError):
            recover.parse_recovery_envelope(wire, max_wire_bytes=len(wire) - 1)
        with self.assertRaises(recover.FormatError):
            recover.parse_recovery_envelope(wire, max_entries_count=0)
        recover.parse_recovery_envelope(wire, max_entries_count=1)

    def test_genuinely_signed_deferred_record_is_rejected(self):
        manifest = json.loads((Path(__file__).resolve().parents[1] /
                               "tests/core/format-vectors/manifest.json").read_text())
        check = next(item for item in manifest["checks"] if item["kind"] == "causal-source-original")
        wire, key = bytes.fromhex(check["wire"]), bytes.fromhex(check["index_key"])
        source = recover.open_segment(wire, {wire[84:116]: key})
        plaintext = recover.aead_open(1, key, wire[120:144], wire[144:-64], wire[:120])
        payload = recover.Message(plaintext)
        output = bytearray()
        for tag, values in sorted(payload.fields.items()):
            if tag == 2:
                continue
            for kind, value in values:
                self.assertIn(kind, (0, 2))
                output += bytes_field(tag, value) if kind == 2 else varint(tag << 3) + varint(value)
        old = bytes_field(95, b"")
        envelope = bytes_field(1, old) + uint_field(2, source.time_ms)
        output += bytes_field(2, envelope)
        encrypted = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes(output), wire[:120], wire[120:144], key)
        signed = wire[:144] + encrypted
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x61]) * 32)
        changed = signed + signer.sign(signed)
        recover.ed25519_verify(source.device, changed[-64:], changed[:-64])
        with self.assertRaisesRegex(recover.FormatError, "unknown protobuf field|known variant"):
            recover.open_segment(changed, {wire[84:116]: key})

    def test_checkpoint_maintenance_receipt_binds_name_generation_owner_and_counters(self):
        directory = Path(__file__).resolve().parents[1] / "tests/core/format-vectors"
        manifest = json.loads((directory / "manifest.json").read_bytes())
        fixture = next(value for value in manifest["checks"] if value["kind"] == "checkpoint-publication")
        name = fixture["manifest_name"]
        identity = recover.parse_object_name(name)[1][2][0]
        key = b"checkpoint-maintenance/v1/" + identity
        owner = recover.parse_object_name(name)[1][0]
        wire = bytes_field(1, name.encode()) + b"\x10\x01\x18\x01" + bytes_field(6, owner)
        self.assertTrue(recover.check_checkpoint_maintenance(key, wire).uint(3))
        for changed in (wire + b"\x10\x02", wire + b"\x38\x01", wire + b"\x20\x00",
                        bytes_field(1, name.encode()) + bytes_field(6, owner)):
            with self.assertRaises(recover.FormatError): recover.check_checkpoint_maintenance(key, changed)
        with self.assertRaises(recover.FormatError): recover.check_checkpoint_maintenance(key[:-1], wire)

    def test_checkpoint_table_generation_requires_exact_native_registry_and_retired_counts(self):
        registry = recover.CHECKPOINT_TABLE_GENERATION_NAMES
        self.assertEqual(len(registry), 65)
        wire = b"\x08\x07" + bytes_field(2, recover.table_generation_layout(registry))
        wire += b"\x18\x02\x20\x01\x28" + varint(len(registry)) + b"\x30\x03\x38\x03"
        recover.check_table_generation(recover.Message(wire), [0] * len(registry), registry)
        for wrong_registry, counts in ((registry[:-1], [0] * len(registry)),
                                       (tuple(reversed(registry)), [0] * len(registry)),
                                       (registry, [0] * len(registry) + [1])):
            with self.assertRaises(recover.FormatError):
                recover.check_table_generation(recover.Message(wire), counts, wrong_registry)

    def test_checkpoint_projection_retains_locator_original_and_exact_container_length(self):
        root = Path(__file__).resolve().parents[1]
        directory = root / "tests/core/format-vectors"
        manifest = json.loads((directory / "manifest.json").read_bytes())
        check = dict(next(value for value in manifest["checks"] if value["kind"] == "checkpoint-author-commitment"))
        check.setdefault("genesis_hash", check["base_anchor"])
        checker = recover.VectorChecker(directory)
        checker.check_checkpoint_author_commitment(check)
        import copy
        no_original = copy.deepcopy(check)
        no_original["inputs"] = [item for item in no_original["inputs"]
                                 if not (item["kind"] == 2 and len(bytes.fromhex(item["key"])) == 44)]
        with self.assertRaises(recover.FormatError): checker.check_checkpoint_author_commitment(no_original)
        no_length = copy.deepcopy(check)
        source = next(item for item in no_length["inputs"] if item["kind"] == 3)
        wire = bytes.fromhex(source["value"])
        value = recover.Message(wire)
        suffix = uint_field(6, value.uint(6))
        self.assertTrue(wire.endswith(suffix))
        source["value"] = wire[:-len(suffix)].hex()
        with self.assertRaises(recover.FormatError): checker.check_checkpoint_author_commitment(no_length)

    def test_portable_checkpoint_approval_uses_original_signed_bridge_and_permission_graph(self):
        from types import SimpleNamespace
        path = Path(__file__).resolve().parents[1] / "tests/core/vectors/checkpoint-approval-proof.json"
        fixture = json.loads(path.read_bytes())
        wire = bytes.fromhex(fixture["proof_wire"])
        author = bytes.fromhex(fixture["author"])
        master = bytes.fromhex(fixture["synthetic_master_key"])
        genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master)
        index_key = recover.derive_key(recover.INDEX_KEY, master)
        keys = {genesis_epoch: index_key}
        vault_id, genesis_device, genesis_hash = (
            bytes.fromhex(fixture[name]) for name in ("vault_id", "genesis_device", "genesis_hash"))
        proof = recover.validate_protobuf_profile("CheckpointAttestationProof", wire)
        manifest_wire = proof.bytes(1)
        manifest = recover.open_checkpoint_manifest(manifest_wire, index_key, vault_id)
        authority_sources = recover.verify_sparse_authority(
            proof.repeated_bytes(5), keys, vault_id, genesis_device, genesis_hash, master)
        carrier_wire = proof.repeated_bytes(2)[0]
        carrier = recover.open_segment(carrier_wire, keys)
        ordinal = proof.uint(4)
        self.assertEqual((carrier.device, carrier.seq, carrier.identity),
                         (author, fixture["source_seq"], bytes.fromhex(fixture["source_hash"])))
        attestation = recover.parse_checkpoint_attestation(carrier.records[ordinal], author)
        events = recover.store_authority_events(authority_sources)
        store = SimpleNamespace(vault_id=vault_id, genesis=(vault_id, genesis_device, genesis_hash),
                                genesis_epoch=genesis_epoch,
                                accepted={(s.device, s.seq): s for s in authority_sources},
                                self_admission=lambda *_: False)
        authority = recover.CoreStoreAuthority(store, events)
        self.assertTrue(recover.verify_checkpoint_attestation_acceptance(
            attestation, carrier, manifest_wire, manifest, authority))
        # Reject wrong manifest wire, wrong author, missing authority, and extra closed-message field.
        with self.assertRaisesRegex(recover.FormatError, "manifest hash differs"):
            recover.verify_checkpoint_attestation_acceptance(
                attestation, carrier, manifest_wire[:-1] + bytes([manifest_wire[-1] ^ 1]), manifest, authority)
        with self.assertRaisesRegex(recover.FormatError, "carrier author differs"):
            recover.verify_checkpoint_attestation_acceptance(
                dict(attestation, author=genesis_device), carrier, manifest_wire, manifest, authority)
        with self.assertRaises(recover.FormatError):
            corrupted_auth = proof.repeated_bytes(5)[0]
            recover.verify_sparse_authority([corrupted_auth[:-1] + bytes([corrupted_auth[-1] ^ 1])], keys, vault_id,
                                            genesis_device, genesis_hash, master)
        with self.assertRaises(recover.FormatError):
            recover.validate_protobuf_profile("CheckpointAttestationProof", wire + b"\x30\x01")

    def test_checkpoint_attestation_preserves_exact_claim_and_rejects_wrong_author_cut(self):
        from types import SimpleNamespace
        author, other = device_public_key(42), device_public_key(41)
        digest = lambda raw: b"\x08\x01" + bytes_field(2, raw)
        reference = lambda raw, seq, h=bytes([43]) * 32: (
            bytes_field(1, raw) + b"\x10" + varint(seq) + bytes_field(3, digest(h)))
        manifest_wire = b"synthetic-manifest-wire"
        manifest_hash = recover.blake3_hash(manifest_wire)
        valid = bytes_field(112, bytes_field(1, digest(manifest_hash)))
        attestation = recover.parse_checkpoint_attestation(valid, author)
        self.assertEqual(attestation, {"manifest_hash": manifest_hash, "author": author})
        manifest = recover.Message(bytes_field(2, reference(author, 7)) + bytes_field(2, reference(other, 4)))
        carrier = SimpleNamespace(device=author, seq=8,
                                  author_list=[(author, 7, bytes([43]) * 32), (other, 4, bytes([43]) * 32)])
        authority = SimpleNamespace(authorized=lambda dev, seq: dev == author and seq <= 10)
        self.assertTrue(recover.verify_checkpoint_attestation_acceptance(
            attestation, carrier, manifest_wire, manifest, authority))
        # Unauthorized carrier author is rejected.
        with self.assertRaisesRegex(recover.FormatError, "not authorized"):
            recover.verify_checkpoint_attestation_acceptance(
                attestation, carrier, manifest_wire, manifest, SimpleNamespace(authorized=lambda *_: False))
        # Manifest cut omitting carrier author or at/after carrier seq is rejected.
        for bad_manifest in (
                recover.Message(bytes_field(2, reference(other, 4))),
                recover.Message(bytes_field(2, reference(author, 8)) + bytes_field(2, reference(other, 4)))):
            with self.assertRaisesRegex(recover.FormatError, "omits carrier author"):
                recover.verify_checkpoint_attestation_acceptance(
                    attestation, carrier, manifest_wire, bad_manifest, authority)
        # Carrier past that fails to cover the manifest cut is rejected.
        for bad_past in ([(author, 7, bytes([43]) * 32)],
                         [(author, 7, bytes([43]) * 32), (other, 3, bytes([43]) * 32)],
                         [(author, 7, bytes([43]) * 32), (other, 4, bytes([99]) * 32)]):
            bad_carrier = SimpleNamespace(device=author, seq=8, author_list=bad_past)
            with self.assertRaisesRegex(recover.FormatError, "not covered by carrier"):
                recover.verify_checkpoint_attestation_acceptance(
                    attestation, bad_carrier, manifest_wire, manifest, authority)

    def test_native_checkpoint_layout_requires_closed_bounded_original_values(self):
        identity = bytes([7]) * 32
        fence = bytes_field(1, identity) + b"\x11" + struct.pack("<Q", 1) + b"\x18\x01"
        parsed = recover.parse_checkpoint_fence(fence)
        self.assertEqual((parsed.bytes(1), parsed.fixed64(2), parsed.uint(3)), (identity, 1, 1))
        for invalid in (b"", bytes_field(1, identity[:-1]) + b"\x11" + struct.pack("<Q", 1) + b"\x18\x01",
                        bytes_field(1, identity) + b"\x18\x01",
                        fence + b"\x20\x01", fence + b"\x18\x01", bytes(257)):
            with self.assertRaises(recover.FormatError):
                recover.parse_checkpoint_fence(invalid)

    def test_checkpoint_author_aggregate_requires_all_empty_kind_components(self):
        context = (bytes_field(1, bytes([41]) * 16)
                   + bytes_field(2, b"\x08\x01" + bytes_field(2, bytes([42]) * 32))
                   + bytes_field(3, device_public_key(43)))
        components = [bytes_field(4, b"\x08" + bytes([kind])) for kind in range(1, 6)]
        lthash = bytes_field(5, bytes(2048))
        wire = context + b"".join(components) + lthash
        root, count = recover.checkpoint_author_root(wire)
        self.assertEqual(count, 0)
        self.assertEqual(len(root), 32)
        self.assertEqual(len(recover.parse_checkpoint_author_commitment(wire)[3]), 5)
        for changed in (context + b"".join(components[:-1]) + lthash,
                        context + b"".join(reversed(components)) + lthash,
                        context + b"".join(components) + bytes_field(5, b"\x01" + bytes(2047)),
                        wire + b"\x30\x01"):
            with self.assertRaises(recover.FormatError): recover.checkpoint_author_root(changed)

    def test_source_base_requires_presence_and_independently_pinned_genesis(self):
        author, identity = device_public_key(41), bytes([42]) * 32
        digest = lambda value: b"\x08\x01" + bytes_field(2, value)
        genesis_ctx = uint_field(2, 1) + bytes_field(6, b"")
        self.assertEqual(recover.parse_segment_context(genesis_ctx, author, 1)["base_anchor"], b"")
        non_genesis_ctx = (bytes_field(1, digest(identity)) + uint_field(2, 2)
                           + bytes_field(4, digest(identity)) + bytes_field(6, b""))
        self.assertEqual(recover.parse_segment_context(non_genesis_ctx, author, 2)["base_anchor"], identity)
        recover.verify_source_base_position(b"", author, 1, identity, author, identity)
        recover.verify_source_base_position(identity, author, 2, bytes([43]) * 32, author, identity)
        for wire in (non_genesis_ctx + bytes_field(4, digest(identity)),
                     bytes_field(1, digest(identity)) + uint_field(2, 2)
                     + bytes_field(4, digest(bytes(32))) + bytes_field(6, b"")):
            with self.assertRaises(recover.FormatError):
                recover.parse_segment_context(wire, author, 2)
        for base, seq, original in ((b"", 2, identity), (b"", 1, bytes([43]) * 32), (identity, 1, identity), (bytes([44]) * 32, 2, identity)):
            with self.assertRaises(recover.FormatError):
                recover.verify_source_base_position(base, author, seq, original, author, identity)

    def test_member_update_archive_map_binds_permission_counter_and_original_source(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "authority-archive")
        wire, key = bytes.fromhex(check["source_wire"]), bytes.fromhex(check["map_key"])
        source = recover.open_segment(wire, {wire[84:116]: bytes.fromhex(check["index_key"])})
        self.assertTrue(source.carries_authority)
        self.assertEqual((source.authority_listed[0], source.seq), (1, 7))
        rows = recover.LocalRows(None, bytes.fromhex(check["local_key"]))
        sealed = bytes.fromhex(check["sealed_mapping"])
        raw = rows.open("authority_map", key, sealed)
        recover.verify_authority_mapping(key, raw, source, wire)
        with self.assertRaises(recover.FormatError):
            recover.verify_authority_mapping(source.device + struct.pack(">Q", source.seq), raw, source, wire)
        with self.assertRaises(recover.FormatError):
            rows.open("authority_map", source.device + struct.pack(">Q", source.seq), sealed)

    def test_sparse_permission_batch_keeps_required_ordinary_atomic_companion(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "sparse-authority-chain")
        root_wire = bytes.fromhex(check["source_wires"][0])
        master = bytes.fromhex(check["master_key"])
        genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master)
        key = bytes.fromhex(check["index_key"])
        keys = {genesis_epoch: key}
        initial = recover.open_segment(root_wire, keys)
        policy = recover.open_segment(bytes.fromhex(check["source_wires"][1]), keys).payload.repeated_bytes(2)[0]
        root_hash = recover.blake3_hash(root_wire)
        integer = lambda number, value: varint(number << 3) + varint(value)
        digest = lambda value: b"\x08\x01" + bytes_field(2, value)
        permission_ref = bytes_field(1, initial.device) + integer(2, 1) + integer(3, 1) + bytes_field(4, digest(root_hash))
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x61]) * 32)

        def source(seq, previous, part, carries, record, auth_ref=permission_ref):
            batch = integer(1, part) + integer(2, 2)
            authority = bytes_field(1, auth_ref) + (integer(3, 1) if carries else b"")
            ctx = (bytes_field(1, digest(previous))
                   + integer(2, initial.time_ms)
                   + bytes_field(3, batch)
                   + bytes_field(4, digest(root_hash))
                   + bytes_field(6, authority))
            payload = (bytes_field(1, ctx)
                       + (bytes_field(2, record) if record else b""))
            header = bytearray(root_wire[:144])
            header[64:72] = struct.pack(">Q", seq)
            header[120:144] = bytes([0x77 + part]) * 24
            signed = bytes(header) + recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(payload, bytes(header[:120]), bytes(header[120:144]), key)
            return signed + signer.sign(signed)

        # Format-1: atomic batches cannot mix ordinary and authority classes.
        companion = source(2, root_hash, 1, False, b"")
        permission = source(3, recover.blake3_hash(companion), 2, True, policy)
        args = (keys, bytes.fromhex(check["vault_id"]), bytes.fromhex(check["genesis_device"]),
                bytes.fromhex(check["genesis_hash"]), master)
        with self.assertRaises(recover.FormatError):
            recover.verify_sparse_authority([root_wire, companion, permission], *args)
        # Same-class authority batch requires both parts.
        part1 = source(2, root_hash, 1, True, policy)
        part1_hash = recover.blake3_hash(part1)
        part1_ref = bytes_field(1, initial.device) + integer(2, 2) + integer(3, 2) + bytes_field(4, digest(part1_hash))
        part2 = source(3, part1_hash, 2, True, policy, auth_ref=part1_ref)
        actual = recover.verify_sparse_authority([root_wire, part1, part2], *args)
        self.assertEqual([value.carries_authority for value in actual], [True, True, True])
        with self.assertRaises(recover.FormatError):
            recover.verify_sparse_authority([root_wire, part2], *args)

    def test_sparse_permission_chain_verifies_without_ordinary_file_carriers(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "sparse-authority-chain")
        wires = [bytes.fromhex(wire) for wire in check["source_wires"]]
        master = bytes.fromhex(check["master_key"])
        genesis_epoch = recover.derive_key(recover.EPOCH_IDENTITY, master)
        args = ({genesis_epoch: bytes.fromhex(check["index_key"])}, bytes.fromhex(check["vault_id"]),
                bytes.fromhex(check["genesis_device"]), bytes.fromhex(check["genesis_hash"]), master)
        sources = recover.verify_sparse_authority(wires, *args)
        self.assertEqual([source.seq for source in sources], [1, 4, 9])
        self.assertEqual([source.authority_context[0] for source in sources], [1, 2, 3])
        with self.assertRaises(recover.FormatError):
            recover.verify_sparse_authority([wires[0], wires[2]], *args)
        reasons = {"missing-field-12": "genesis member must carry exactly one sealed epoch key"}
        self.assertEqual({sample["reason"] for sample in check["rejected_genesis"]}, reasons.keys())
        for sample in check["rejected_genesis"]:
            with self.subTest(reason=sample["reason"]), self.assertRaisesRegex(
                    recover.FormatError, reasons[sample["reason"]]):
                recover.open_segment(bytes.fromhex(sample["source_wire"]), args[0])
        recover.VectorChecker(str(root / "tests/core/format-vectors")).run(check)

    def test_authority_counter_is_explicit_and_uses_permission_positions(self):
        def typed(value):
            return b"\x08\x01" + bytes_field(2, value)
        author, previous_hash = device_public_key(31), bytes([32]) * 32
        reference = bytes_field(1, author) + b"\x10\x02\x18\x05" + bytes_field(4, typed(previous_hash))
        raw = bytes_field(1, reference) + b"\x18\x01"
        context, carries = recover.parse_authority_context(raw)
        self.assertEqual((context, carries), ((3, (author, 2, 5, previous_hash), ()), True))
        recover.validate_authority_context((author, 19, bytes(32)), context, True, [(author, 18, bytes(32))])
        recover.validate_authority_context((author, 19, bytes(32)), (2, context[1], ()), False, [(author, 18, bytes(32))])
        for changed in (raw + b"\x18\x01", raw.replace(b"\x18\x01", b"\x18\x81\x00"),
                        bytes_field(1, reference + b"\x28\x01") + b"\x18\x01",
                        raw + b"\x20\x01"):
            with self.assertRaises(recover.FormatError):
                recover.parse_authority_context(changed)
        with self.assertRaises(recover.FormatError):
            recover.validate_authority_context((author, 19, bytes(32)), context, False, [(author, 18, bytes(32))])

    def test_revocation_cutoff_requires_the_exact_authenticated_observed_position(self):
        # Format-1 Revocation (tag 34) carries only device_id; cutoff is derived from carrier causal past.
        device = device_public_key(49)
        recover.check_revocation_reference(bytes_field(34, bytes_field(1, device)), [(device, 7, bytes([50]) * 32)])
        recover.check_revocation_reference(bytes_field(34, bytes_field(1, device)), [])
        recover.check_core_record(34, recover.Message(bytes_field(1, device)))
        for bad in (b"", bytes_field(1, device[:-1]), bytes_field(1, bytes(31)),
                    bytes_field(1, device) + bytes_field(1, device)):
            with self.assertRaises(recover.FormatError):
                recover.check_core_record(34, recover.Message(bad))
        root = Path(__file__).resolve().parents[1] / "tests/core/format-vectors"
        manifest = json.loads((root / "manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "revocation-observed")
        recover.VectorChecker(str(root)).run(check)

    def test_checkpoint_publication_requires_signature_and_every_catalogue_child(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "checkpoint-publication")
        wire, key, vault = (bytes.fromhex(check[name]) for name in ("manifest_wire", "index_key", "vault_id"))
        claim = recover.open_checkpoint_manifest(wire, key, vault)
        typed = lambda value: b"\x08\x01" + bytes_field(2, value)
        object_name = (bytes_field(1, wire[32:64])
                       + uint_field(2, int.from_bytes(wire[64:72], "big"))
                       + bytes_field(3, typed(recover.blake3_hash(wire)))
                       + b"\x20" + varint(len(wire)))
        candidate = {
            "vault_id": vault,
            "checkpoint": object_name,
            "frontier": [(recover.device_id_bytes(ref.bytes(1)), ref.uint(2), recover.digest(ref.message(3)))
                         for ref in claim.repeated_messages(2)],
            "authority_tips": [recover.parse_authority_reference(raw) for raw in claim.repeated_bytes(3)],
        }
        recover.verify_anchor_checkpoint_claim(candidate, wire, {wire[84:116]: key})
        for changed, keys in ((dict(candidate, vault_id=bytes(16)), {wire[84:116]: key}),
                              (dict(candidate, checkpoint=object_name[:-1] + bytes([object_name[-1] ^ 1])),
                               {wire[84:116]: key}),
                              (dict(candidate, frontier=[]), {wire[84:116]: key}),
                              (dict(candidate, authority_tips=candidate["authority_tips"] + [(bytes(32), 1, 1, bytes(32))]),
                               {wire[84:116]: key}),
                              (candidate, {})):
            with self.assertRaises(recover.FormatError):
                recover.verify_anchor_checkpoint_claim(changed, wire, keys)
        corrupt = bytearray(wire)
        corrupt[-1] ^= 1
        for changed, candidate_key, candidate_vault in ((bytes(corrupt), key, vault), (wire, bytes(32), vault),
                                                       (wire, key, bytes(16))):
            with self.assertRaises(recover.FormatError):
                recover.open_checkpoint_manifest(changed, candidate_key, candidate_vault)
        pages = {page["name"]: bytes.fromhex(page["wire"]) for page in check["catalogue_pages"]}
        root_ref = recover._checkpoint_catalogue_reference(claim.bytes(4))
        root_name = recover._checkpoint_data_reference(root_ref.bytes(1))[2]
        with self.assertRaisesRegex(recover.FormatError, "page is unavailable"):
            list(recover.iter_checkpoint_shard_references(claim.bytes(4), vault,
                 lambda name: pages.get(name) if name == root_name else None, lambda _: key))
        complete = list(recover.iter_checkpoint_shard_references(claim.bytes(4), vault, pages.get, lambda _: key))
        self.assertEqual(complete, [bytes.fromhex(check["shard_reference"])])

    def test_checkpoint_shard_has_independent_xof_and_bound_creation_context(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "checkpoint-shard")
        wire = bytes.fromhex(check["wire"])
        vault, genesis, key = (bytes.fromhex(check[name])
                               for name in ("vault_id", "genesis_hash", "index_key"))
        kind = check.get("contribution_kind", 1)
        epoch, inputs = recover.open_checkpoint_shard(wire, vault, kind, key)
        self.assertEqual(len(inputs), 2)
        self.assertEqual(recover.checkpoint_commitment(vault, genesis, kind, inputs), bytes.fromhex(check["state"]))
        for args in ((wire, bytes(16), kind, key),
                     (wire, vault, kind, bytes(32)),
                     (wire[:-1], vault, kind, key),
                     (wire, vault, 3, key)):
            with self.assertRaises(recover.FormatError):
                recover.open_checkpoint_shard(*args)

        # Invalid epoch_hash_alg in CFSPAGE header is rejected.
        with self.assertRaises(recover.FormatError):
            recover.open_checkpoint_shard(wire[:32] + struct.pack(">I", 0) + wire[36:], vault, kind, key)
        offset = recover.PAGE_AAD_PREFIX_BYTES
        aad = wire[:offset]
        plaintext = recover.aead_open(1, key, wire[offset:offset + 24], wire[offset + 24:], aad)
        payload = recover.Message(plaintext)
        for changed in (plaintext + b"\x28\x01", plaintext + b"\x18\x02",
                        plaintext + bytes_field(1, payload.repeated_bytes(1)[-1])):
            encrypted = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                changed, aad, wire[offset:offset + 24], key)
            with self.assertRaises(recover.FormatError):
                recover.open_checkpoint_shard(wire[:offset + 24] + encrypted, vault, kind, key)

    def test_checkpoint_shard_reads_manifest_pages_without_a_source_stamp(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "tests/core/format-vectors/manifest.json").read_text())
        check = next(value for value in manifest["checks"] if value["kind"] == "checkpoint-shard")
        wire = bytes.fromhex(check["wire"])
        vault, genesis, key = (bytes.fromhex(check[name])
                               for name in ("vault_id", "genesis_hash", "index_key"))
        epoch = wire[20:52]
        units = recover.packed_units(b"\x07" * 32 + struct.pack(">I", 3) + b"\x08" * 32 + struct.pack(">I", 4))
        page = b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)
        page_key = recover.derive_key(recover.MANIFEST_LEAF, page)

        def shard(inputs):
            plaintext = b"".join(bytes_field(1, bytes_field(1, k) + bytes_field(2, v)) for k, v in inputs)
            return seal_page(recover.PAGE_KIND_SHARD, epoch, plaintext, vault, key)

        good = shard([(page_key, b"\1" + page)])
        self.assertEqual(recover.open_checkpoint_shard(good, vault, recover.CHECKPOINT_MANIFEST_PAGES, key),
                         (epoch, [(page_key, b"\1" + page, 0)]))
        # Kind-6 manifest pages are verified via reachability, not author LtHash (kinds 1..=5).
        for bad_kind in (recover.CHECKPOINT_MANIFEST_PAGES, 9):
            with self.assertRaises(recover.FormatError):
                recover.checkpoint_element(vault, genesis, bad_kind, page_key, b"\1" + page)
        # Wrong key width or invalid kind is rejected.
        for expected_kind, inputs in (
                (recover.CHECKPOINT_MANIFEST_PAGES, [(page_key[:31], b"\1" + page)]),
                (recover.CHECKPOINT_MANIFEST_PAGES, [(page_key, b"")]),
                (1, [(page_key, b"\1" + page)]),
                (9, [(page_key, b"\1" + page)])):
            with self.assertRaises(recover.FormatError):
                recover.open_checkpoint_shard(shard(inputs), vault, expected_kind, key)

    def test_archival_slot_preserves_distinct_and_selected_record_provenance(self):
        root = Path(__file__).resolve().parents[1]
        body = (root / "tests/core/vectors/version-body.pb").read_bytes()
        identity = recover.derive_key(recover.VERSION_ID, body)
        namespace, entry_kind, raw_key = recover.parse_version_identity(recover.Message(body))
        file_id = recover.object_file_id(bytes([0x72]) * 32, namespace, entry_kind, raw_key)
        selected_record = bytes_field(1, body)
        selected = bytes_field(1, bytes(32)) + bytes_field(2, bytes([5]) * 32) + b"\x18\x03" + bytes_field(5, selected_record)
        location = recover.Message(bytes_field(1, file_id) + b"\x10\x01\x20\x01")

        class Rows:
            def __init__(self, values):
                self.values = values
            def get(self, table, key):
                return self.values.get((table, key))

        for full in (False, True):
            archival_record = selected_record if full else b""
            archived = bytes_field(1, bytes(32)) + bytes_field(2, bytes([6]) * 32) + b"\x18\x04"
            if full:
                archived += bytes_field(5, archival_record)
            rows = Rows({("versions", file_id + identity): recover.Message(selected),
                         ("versions", file_id + identity + b"\x01"): recover.Message(archived)})
            version = recover.retirement_input(rows, identity, location, archived=True)
            self.assertEqual(version.original_record, archival_record if full else selected_record)
            self.assertEqual(version.file_id, file_id)
            self.assertEqual(version.seq, 4)
            self.assertEqual(recover.retirement_input(rows, identity, location).seq, 3)

    def test_archival_slot_is_required_and_embedded_old_header_is_rejected(self):
        root = Path(__file__).resolve().parents[1]
        body = (root / "tests/core/vectors/version-body.pb").read_bytes()
        identity = recover.derive_key(recover.VERSION_ID, body)
        namespace, entry_kind, raw_key = recover.parse_version_identity(recover.Message(body))
        file_id = recover.object_file_id(bytes([0x72]) * 32, namespace, entry_kind, raw_key)
        record = bytes_field(1, body)
        original = recover.Message(bytes_field(1, bytes(32)) + bytes_field(2, bytes([5]) * 32) + b"\x18\x03" + bytes_field(5, record))

        class Rows:
            def get(self, table, key):
                return original if table == "versions" and key == file_id + identity else None

        with self.assertRaisesRegex(recover.FormatError, "archival input slot is missing"):
            recover.retirement_input(Rows(), identity, recover.Message(bytes_field(1, file_id) + b"\x20\x01"), archived=True)
        with self.assertRaisesRegex(recover.FormatError, "wire type mismatch"):
            recover.retirement_input(Rows(), identity, recover.Message(bytes_field(1, file_id) + bytes_field(4, b"old embedded source")), archived=True)

    def test_known_string_rejects_duplicates_and_invalid_utf8(self):
        with self.assertRaisesRegex(recover.FormatError, "repeated occurrence"):
            recover.Message(bytes_field(3, b"first") + bytes_field(3, "last🙂".encode())).text(3)
        for invalid in (b"\xff", b"\xf0\x9f", b"\xc0\x80"):
            with self.assertRaisesRegex(recover.FormatError, "UTF-8"):
                recover.Message(bytes_field(3, invalid)).text(3)

    def test_opaque_bytes_reject_duplicate_occurrences(self):
        message = recover.Message(bytes_field(1, b"\xff") + bytes_field(1, b"last"))
        with self.assertRaisesRegex(recover.FormatError, "repeated occurrence"):
            message.bytes(1)

    def test_unknown_non_group_fields_preserve_following_fields_and_reject_groups(self):
        # Unknown varint/bytes fields are preserved by Message, while proto2 groups (3, 4) are rejected.
        message = recover.Message(b"\x08\x07" + varint((101 << 3) | 2) + b"\x02hi" + b"\x12\x03end")
        self.assertEqual(message.uint(1), 7)
        self.assertEqual(message.bytes(2), b"end")
        self.assertEqual(message.fields[101], [(2, b"hi")])
        for group_bytes in [
            bytes.fromhex("ab06 0801 b306 120178 b406 ac06"),
            bytes.fromhex("0b 0c"),
            bytes.fromhex("ac06"),
            bytes.fromhex("ab06"),
        ]:
            with self.subTest(group=group_bytes.hex()), self.assertRaises(recover.FormatError):
                recover.Message(group_bytes)

    def test_message_nesting_depth_limit_is_64(self):
        # Nested embedded messages up to depth 64 succeed; depth 65 raises FormatError.
        wire = b"\x08\x01"
        for _ in range(64):
            wire = bytes_field(1, wire)
        msg = recover.Message(wire)
        cur = msg
        for _ in range(64):
            cur = cur.message(1)
        self.assertEqual(cur.uint(1), 1)
        too_deep = bytes_field(1, wire)
        cur = recover.Message(too_deep)
        with self.assertRaisesRegex(recover.FormatError, "nesting limit"):
            for _ in range(65):
                cur = cur.message(1)

    def test_varints_enforce_minimal_encoding_and_u64_limits(self):
        for encoded, value in [
            (b"\x00", 0),
            (b"\x7f", 127),
            (b"\x80\x01", 128),
            (b"\x80" * 9 + b"\x01", 1 << 63),
            (b"\xff" * 9 + b"\x01", (1 << 64) - 1),
        ]:
            with self.subTest(encoded=encoded):
                self.assertEqual(recover._varint(encoded, 0), (value, len(encoded)))
        for encoded in [b"\x80", b"\x80\x00", b"\x80" * 9 + b"\x00",
                        b"\x80" * 9 + b"\x02", b"\xff" * 9 + b"\x7f",
                        b"\x80" * 10 + b"\x00"]:
            with self.subTest(encoded=encoded), self.assertRaises(recover.FormatError):
                recover._varint(encoded, 0)

    def test_varint_overflow_is_rejected_in_keys_lengths_and_scalar_values(self):
        overflow = b"\x80" * 9 + b"\x02"
        for body in [overflow + b"\x00", b"\x0a" + overflow, b"\x08" + overflow]:
            with self.subTest(body=body), self.assertRaises(recover.FormatError):
                recover.Message(body)

    def test_field_numbers_and_wire_types_are_strictly_bounded(self):
        maximum = (1 << 29) - 1
        self.assertEqual(recover.Message(varint(maximum << 3) + b"\x01").uint(maximum), 1)
        for key in [0, 19000 << 3, 19999 << 3, (1 << 29) << 3, (1 << 64) - 1,
                    (1 << 3) | 3, (1 << 3) | 4, (1 << 3) | 6, (1 << 3) | 7]:
            field = varint(key) + b"\x00"
            with self.subTest(key=key), self.assertRaises(recover.FormatError):
                recover.Message(field)


class ObjectNameTests(unittest.TestCase):
    def test_tagged_pairs_round_trip_without_filename_extensions(self):
        value = "0" * 52
        names = [
            "i/%s/0000000000000/0000000000000001-b3-%s-00000030" % (value, value),
            "p/%s/0000000000000/0000000000000001-b3-%s-00000030" % (value, value),
            "r/0/b3-%s-00000030" % value,
        ]
        for name in names:
            with self.subTest(name=name):
                self.assertNotIn(".", name)
                recover.parse_object_name(name)

    def test_sharded_names_match_the_sequence_shard(self):
        owner, identity = bytes(range(32)), bytes([7]) * 32
        for kind, category in [("i", "segment"), ("a", "audit-segment"), ("c", "checkpoint"), ("p", "pack")]:
            for seq in [1, 0xfff, 0x1000, 0x1234_5678_9abc_def0, (1 << 64) - 1]:
                with self.subTest(kind=kind, seq=seq):
                    name = recover.sharded_object_name(kind, owner, seq, identity, 48)
                    self.assertTrue(name.startswith("%s/%s/%s/%016x-" % (
                        kind, recover.base32(owner), ("%016x" % seq)[:13], seq)))
                    parsed_kind, parsed = recover.parse_object_name(name)
                    self.assertEqual(parsed_kind, category)
                    self.assertEqual(parsed[:2], (owner, seq))
        value = "0" * 52
        for wrong in [
            "i/%s/0000000000001/0000000000000001-b3-%s-00000030" % (value, value),
            "i/%s/000000000000/0000000000000001-b3-%s-00000030" % (value, value),
            "i/%s/0000000000000001-b3-%s-00000030" % (value, value),
            "p/%s/0000000000000001/b3-%s-00000030" % (value, value),
            "p/%s/0000000000000/0000000000000000-b3-%s-00000030" % (value, value),
            "i/ed25519-%s/0000000000000/0000000000000001-b3-%s-00000030" % (value, value),
        ]:
            with self.subTest(wrong=wrong), self.assertRaises(recover.FormatError):
                recover.parse_object_name(wrong)


def attribute(key, value):
    return bytes_field(1, key.encode()) + bytes_field(2, value)


class AttributeTests(unittest.TestCase):
    def parse(self, *pairs):
        return recover.parse_attributes([recover.Message(attribute(k, v)) for k, v in pairs])

    def test_attribute_lists_must_be_sorted_unique_dotted_and_bounded(self):
        self.assertEqual(self.parse(("a.b", b"1"), ("b.c", b"\xff")), [("a.b", b"1"), ("b.c", b"\xff")])
        for pairs in [
            [("b.c", b""), ("a.b", b"")],
            [("a.b", b""), ("a.b", b"")],
            [("nodot", b"")],
            [("", b"")],
            [("a." + "k" * 254, b"")],
            [("a.b", b"x" * 65534)],
        ]:
            with self.subTest(pairs=[key for key, _ in pairs]), self.assertRaises(recover.FormatError):
                self.parse(*pairs)
        self.assertEqual(len(self.parse(("a.b", b"x" * 65533))), 1)

    def test_content_types_are_lowercase_without_parameters(self):
        for valid in ["text/plain", "image/svg+xml", "application/vnd.a-b.c"]:
            recover.require_content_type(valid)
        for invalid in ["", "text", "Text/plain", "text/plain; charset=utf-8", "/x", "x/", "a/b/c"]:
            with self.subTest(invalid=invalid), self.assertRaises(recover.FormatError):
                recover.require_content_type(invalid)

    def test_a_directory_variant_with_attributes_decodes_them(self):
        body = (b"\x08\x01" + bytes_field(2, bytes(16)) + bytes_field(4, b"d")
                + bytes_field(17, bytes_field(1, attribute("org.example.color", b"blue"))))
        identity = recover.derive_key(recover.VERSION_ID, body)

        def typed_value(value):
            return b"\x08\x01" + bytes_field(2, value)

        row = (bytes_field(1, bytes(32)) + bytes_field(2, bytes([7]) * 32)
               + b"\x18\x01\x20\x01" + bytes_field(5, bytes_field(1, body)))
        version = recover.StoredVersion(recover.Message(row), identity, master_key=bytes([0x72]) * 32)
        self.assertTrue(version.is_directory)
        self.assertEqual(version.attributes, [("org.example.color", b"blue")])
        self.assertEqual(recover.format_attributes(version.attributes + [("x.y", b"\xff")]),
                         ["org.example.color=blue", "x.y=0xff"])

    def test_freeze_review_nested_unknown_field_keeps_the_original_identity(self):
        # A file whose attribute carries 18 07, an unassigned field 3 of
        # Attribute. The freeze_review_nested_unknown_field_fixed_body test in
        # src/core/vault/tests.rs shares these bytes and this identity.
        body = bytes.fromhex(
            "0801121011111111111111111111111111111111"
            "2203646f638201142a0f0a08757365722e74616712017618"
            "07820100")
        version_id = "ea6jv59f0j5p8vf23pef760g5k8hhy37xn7a18bfn23d4er9vntg"
        row = (bytes_field(1, bytes(32)) + bytes_field(2, bytes([7]) * 32)
               + b"\x18\x01\x20\x01" + bytes_field(5, bytes_field(1, body)))
        identity = recover.derive_key(recover.VERSION_ID, body)
        version = recover.StoredVersion(recover.Message(row), identity, master_key=bytes([0x72]) * 32)
        self.assertEqual(recover.base32(version.id), version_id)
        self.assertEqual(version.original_body, body)
        self.assertEqual(version.attributes, [("user.tag", b"v")])
        without = body.replace(b"\x2a\x0f", b"\x2a\x0d").replace(
            b"\x18\x07", b"").replace(b"\x82\x01\x14", b"\x82\x01\x12")
        self.assertEqual(len(without), len(body) - 2)
        self.assertNotEqual(recover.derive_key(recover.VERSION_ID, without), version.id)


class SourceIndexTests(unittest.TestCase):
    def test_retirement_protection_subphases_reject_stale_counts_and_missing_child_cursor(self):
        class Rows:
            def __init__(self):
                self.values = {}

            def get(self, table, key):
                return self.values.get((table, key))

        rows = Rows()
        target, child, device = bytes([7]) * 32, bytes([9]) * 32, bytes([5]) * 32
        rows.values[("version_locations", target)] = recover.Message(b"\x10\x01\x28\x02\x30\x01")
        own = b"\x08\x01\x10\x02" + bytes_field(6, b"\x08\x01")
        recover.check_retirement_protection(rows, target, device, recover.Message(own))
        for bad in (b"\x08\x01\x10\x01" + bytes_field(6, b"\x08\x01"),
                    b"\x08\x01\x10\x02" + bytes_field(6, b"\x08\x02"),
                    b"\x08\x01\x10\x02" + bytes_field(6, b"\x08\x01\x10\x01")):
            with self.assertRaises(recover.FormatError):
                recover.check_retirement_protection(rows, target, device, recover.Message(bad))
        rows.values[("version_children", target + child)] = recover.Message(b"")
        children = b"\x08\x02\x10\x02\x18\x01" + bytes_field(4, child)
        recover.check_retirement_protection(rows, target, device, recover.Message(children))
        with self.assertRaisesRegex(recover.FormatError, "phase"):
            recover.check_retirement_protection(rows, target, device, recover.Message(
                b"\x08\x03\x10\x02\x18\x01" + bytes_field(4, child)))
        del rows.values[("version_children", target + child)]
        with self.assertRaisesRegex(recover.FormatError, "child cursor"):
            recover.check_retirement_protection(rows, target, device, recover.Message(children))

    def test_partial_retirement_evaluation_binds_work_source_cursor_and_zero_candidate(self):
        class Rows:
            def __init__(self):
                self.values = {}

            def get(self, table, key):
                return self.values.get((table, key))

        def digest_value(value):
            return b"\x08\x01" + bytes_field(2, value)

        rows = Rows()
        target, proposal = bytes([7]) * 32, bytes([3]) * 32
        work = bytes(8) + proposal + b"\x00"
        rows.values[("retirement_work", work)] = recover.Message(b"")
        rows.values[("retirements", proposal)] = recover.Message(
            bytes_field(1, digest_value(proposal)) + bytes_field(2, digest_value(target)))
        rows.values[("version_locations", target)] = recover.Message(b"\x40\x02")
        rows.values[("retirement_targets", target + proposal)] = recover.Message(b"")
        prefix = (bytes_field(1, work) + bytes_field(3, bytes([5]) * 32)
                  + bytes_field(10, b"\x08\x03\x10\x00") + bytes_field(11, b"\x18\x01"))
        suffix = b"\x30\x01" + bytes_field(7, proposal) + bytes_field(9, b"")
        value = recover.Message(prefix + b"\x28\x02" + suffix)
        recover.check_retirement_evaluation(rows, target, value)
        for bad in (prefix + suffix, prefix + b"\x28\x00" + suffix,
                    prefix + b"\x28\x02\x10\x01" + suffix,
                    prefix + b"\x28\x02\x40\x01" + suffix):
            with self.assertRaises(recover.FormatError):
                recover.check_retirement_evaluation(rows, target, recover.Message(bad))
        del rows.values[("retirement_targets", target + proposal)]
        with self.assertRaisesRegex(recover.FormatError, "cursor edge"):
            recover.check_retirement_evaluation(rows, target, value)

    def test_retirement_input_cursor_and_suffix_require_complete_original_and_live_work(self):
        def digest_value(value):
            return b"\x08\x01" + bytes_field(2, value)
        unit = bytes_field(1, digest_value(bytes([5]) * 32)) + uint_field(2, 41)
        leaf = bytes_field(1, unit) + bytes_field(1, unit)
        recover.register_manifest_page(3, leaf)
        content = bytes_field(18, digest_value(recover.derive_key(recover.MANIFEST_LEAF, leaf)))
        body = (b"\x08\x01" + bytes_field(2, bytes([3]) * 16)
                + bytes_field(4, b"suffix") + bytes_field(16, content))
        identity = recover.derive_key(recover.VERSION_ID, body)
        original = (bytes_field(1, bytes(32)) + bytes_field(2, bytes([7]) * 32)
                    + b"\x18\x01\x20\x01" + bytes_field(5, bytes_field(1, body)))
        version = recover.StoredVersion(recover.Message(original), identity, file_id=bytes([3]) * 16)
        self.assertIsNotNone(version.content)
        self.assertTrue(version.content.units)
        class Rows:
            def __init__(self): self.values = {}
            def get(self, table, key): return self.values.get((table, key))
            def rows_with_prefix(self, table, prefix):
                return ((key, row) for (name, key), row in self.values.items() if name == table and key.startswith(prefix))
        rows = Rows()
        location_bytes = bytes_field(1, version.file_id) + b"\x10\x01\x40\x01\x48\x01"
        location = recover.Message(location_bytes)
        rows.values[("version_locations", identity)] = location
        rows.values[("versions", version.file_id + identity)] = recover.Message(original)
        for parent in version.parents:
            rows.values[("version_children", parent + identity)] = recover.Message(b"")
        for ordinal, unit in enumerate(version.content.units):
            if ordinal == 0:
                continue
            key = unit.id + b"\x01" + identity + recover.struct.pack(">I", ordinal)
            rows.values[("unit_refs", key)] = recover.Message(b"\x08\x01")
        complete = uint_field(1, len(version.parents)) + uint_field(2, len(version.content.units)) + b"\x18\x01"
        recover.check_retirement_input(rows, identity, location, recover.Message(complete))
        for bad in (complete + uint_field(1, len(version.parents) + 1),
                    complete + uint_field(2, len(version.content.units) + 1), complete + b"\x18\x02"):
            with self.assertRaises(recover.FormatError):
                recover.check_retirement_input(rows, identity, location, recover.Message(bad))
        proposal = bytes([3]) * 32
        work = bytes(8) + proposal + b"\x00"
        day = 86_400_000
        candidate = uint_field(2, day) + uint_field(3, day)
        rows.values[("retirement_work", work)] = recover.Message(b"")
        rows.values[("retirements", proposal)] = recover.Message(bytes_field(1, digest_value(proposal)) + bytes_field(2, digest_value(identity)))
        rows.values[("retirement_targets", identity + proposal)] = recover.Message(b"")
        rows.values[("retired_versions", identity)] = recover.Message(candidate)
        rows.values[("settings", recover.RETIREMENT_OBSERVED_SETTING.encode())] = recover.Message(uint_field(1, day))
        evaluation = (bytes_field(1, work) + bytes_field(3, bytes([5]) * 32) + uint_field(4, day)
                      + b"\x28\x01\x30\x01" + bytes_field(7, proposal) + bytes_field(9, candidate)
                      + bytes_field(10, b"\x08\x03\x10\x00") + bytes_field(11, complete) + b"\x60\x01")
        rows.values[("retirement_evaluation", identity)] = recover.Message(evaluation)
        vault = recover.Vault.__new__(recover.Vault)
        vault.rows = rows
        self.assertIs(vault._check_shared(version, location), version)
        for malformed in (location_bytes + b"\x38\x01", location_bytes + b"\x18\x01",
                          location_bytes + uint_field(9, len(version.content.units))):
            with self.assertRaises(recover.FormatError):
                vault._check_shared(version, recover.Message(malformed))
        rows.values[("retirement_evaluation", identity)] = recover.Message(evaluation + b"\x60\x00")
        with self.assertRaises(recover.FormatError):
            vault._check_shared(version, location)
        rows.values[("retirement_evaluation", identity)] = recover.Message(evaluation)
        del rows.values[("retirement_work", work)]
        with self.assertRaisesRegex(recover.FormatError, "work mismatch"):
            vault._check_shared(version, location)

    def test_cache_release_markers_have_exact_hash_keys_and_empty_values(self):
        class Database:
            def __init__(self, rows):
                self.rows = rows

            def table(self, name):
                return self.rows.get(name, [])

            def get(self, name, key):
                return dict(self.table(name)).get(key)

        recover.check_cache_markers(Database({}))
        settings = [(b"unit-index-stats/v1", struct.pack(">QQ", 1, 7))]
        unit_hash = bytes(32)
        retained = (unit_hash, uint_field(1, 1))
        observed = (bytes([1]) * 32, uint_field(2, 1))
        recover.check_cache_markers(Database({"unit_index": [retained, observed], "settings": settings}))
        for row in ((bytes(31), uint_field(1, 1)), (unit_hash, b""), (unit_hash, uint_field(1, 0))):
            with self.assertRaisesRegex(recover.FormatError, "local unit|noncanonical zero"):
                recover.check_cache_markers(Database({"unit_index": [row], "settings": settings}))
        with self.assertRaisesRegex(recover.FormatError, "unit index accounting"):
            recover.check_cache_markers(Database({"unit_index": [retained]}))
        wrong_stats = [(b"unit-index-stats/v1", struct.pack(">QQ", 2, 7))]
        with self.assertRaisesRegex(recover.FormatError, "unit index accounting"):
            recover.check_cache_markers(Database({"unit_index": [retained, observed], "settings": wrong_stats}))
        for table in ("retired_units", "cache_discard"):
            recover.check_cache_markers(Database({table: [(bytes(32), b"")]}))
            for row in ((bytes(31), b""), (bytes(33), b""), (bytes(32), b"\x00")):
                with self.assertRaisesRegex(recover.FormatError, "cache release marker"):
                    recover.check_cache_markers(Database({table: [row]}))

    def test_shared_held_flag_matches_exact_typed_occurrences(self):
        def digest_value(value):
            return b"\x08\x01" + bytes_field(2, value)
        unit = bytes_field(1, digest_value(bytes([5]) * 32)) + uint_field(2, 41)
        content = bytes_field(17, unit)
        body = (b"\x08\x01" + bytes_field(2, bytes([3]) * 16)
                + bytes_field(4, b"held") + bytes_field(16, content))
        identity = recover.derive_key(recover.VERSION_ID, body)
        digest = b"\x08\x01" + bytes_field(2, identity)
        original = (bytes_field(1, bytes(32)) + bytes_field(2, bytes([7]) * 32)
                    + b"\x18\x01\x20\x01" + bytes_field(5, bytes_field(1, body)))
        version = recover.StoredVersion(recover.Message(original), identity, file_id=bytes([3]) * 16)
        self.assertTrue(version.content.units)
        location = bytes_field(1, version.file_id) + b"\x10\x01"

        class Rows:
            def __init__(self):
                self.values = {}
            def get(self, name, key):
                return self.values.get((name, key))
            def rows_with_prefix(self, name, prefix):
                return ((key, row) for (table, key), row in self.values.items()
                        if table == name and key.startswith(prefix))

        vault = recover.Vault.__new__(recover.Vault)
        vault.rows = Rows()
        self.assertIs(vault._check_shared(version, recover.Message(location)), version)
        held = recover.Message(location + b"\x38\x01")
        with self.assertRaisesRegex(recover.FormatError, "occurrences are incomplete"):
            vault._check_shared(version, held)
        for ordinal, unit in enumerate(version.content.units):
            key = unit.id + b"\x01" + version.id + recover.struct.pack(">I", ordinal)
            vault.rows.values[("unit_refs", key)] = recover.Message(b"\x08\x01")
        self.assertIs(vault._check_shared(version, held), version)
        with self.assertRaisesRegex(recover.FormatError, "occurrences are incomplete"):
            vault._check_shared(version, recover.Message(location))
        vault.rows.values[("unit_refs", key)] = recover.Message(b"\x08\x02")
        with self.assertRaisesRegex(recover.FormatError, "occurrence kind"):
            vault._check_shared(version, held)
        with self.assertRaisesRegex(recover.FormatError, "held flag"):
            vault._check_shared(version, recover.Message(location + b"\x38\x02"))
        # The independent reader checks field 8 against exact proposal edges.
        counted = recover.Message(location + b"\x40\x01")
        with self.assertRaisesRegex(recover.FormatError, "sources are incomplete"):
            vault._check_retirement_sources(version, counted)
        proposal_id = bytes([9]) * 32
        edge = version.id + proposal_id
        vault.rows.values[("retirement_targets", edge)] = recover.Message(b"")
        with self.assertRaisesRegex(recover.FormatError, "disagrees with its proposal"):
            vault._check_retirement_sources(version, counted)
        vault.rows.values[("retirements", proposal_id)] = recover.Message(
            bytes_field(1, digest_value(proposal_id)) + bytes_field(2, digest_value(version.id)))
        vault._check_retirement_sources(version, counted)
        with self.assertRaisesRegex(recover.FormatError, "sources are incomplete"):
            vault._check_retirement_sources(version, recover.Message(location))

    def test_exact_ordinal_and_source_hints_are_required(self):
        root = Path(__file__).resolve().parents[1]
        body = (root / "tests/core/vectors/version-body.pb").read_bytes()
        identity = recover.derive_key(recover.VERSION_ID, body)
        digest = b"\x08\x01" + bytes_field(2, identity)
        row = (bytes_field(1, bytes(32)) + bytes_field(2, bytes([7]) * 32)
               + b"\x18\x01\x20\x01" + bytes_field(5, bytes_field(1, body)) + b"\x30\x07")
        version = recover.StoredVersion(recover.Message(row), identity, master_key=bytes([0x72]) * 32)
        self.assertEqual(version.ordinal, 7)
        position = version.device + recover.struct.pack(">Q", version.seq)
        hint = position + recover.struct.pack(">I", 7) + b"\x01" + version.file_id + version.id

        class Database:
            def __init__(self):
                self.values = {("author_index", hint): b"", ("segment_hashes", position): bytes([4]) * 32}
            def get(self, name, key):
                return self.values.get((name, key))

        vault = recover.Vault.__new__(recover.Vault)
        vault.database = Database()
        vault.pending = None
        vault.rows = vault.database
        for parent in version.parents:
            vault.database.values[("version_children", parent + version.id)] = b""
        self.assertIs(vault._check_source(version), version)
        original_parents = version.parents
        version.parents = [bytes([9]) * 32]
        with self.assertRaisesRegex(recover.FormatError, "parent edge"):
            vault._check_source(version)
        vault.database.values[("version_children", version.parents[0] + version.id)] = b""
        self.assertIs(vault._check_source(version), version)
        version.parents = original_parents
        vault.database.values[("author_index", hint)] = b"invalid"
        with self.assertRaisesRegex(recover.FormatError, "source contribution"):
            vault._check_source(version)
        vault.database.values[("author_index", hint)] = b""
        del vault.database.values[("segment_hashes", position)]
        with self.assertRaisesRegex(recover.FormatError, "source hash"):
            vault._check_source(version)
        with self.assertRaisesRegex(recover.FormatError, "source ordinal"):
            recover.StoredVersion(recover.Message(row[:-2] + b"\x30\x80\x80\x80\x80\x10"), identity)


class LocalValuePageTests(unittest.TestCase):
    def test_local_frontier_sequence_varints_keep_exact_u64_values(self):
        for value in (1, 127, 128, 1 << 48, (1 << 64) - 1):
            encoded = (b"\x08" + varint(value) + bytes_field(2, bytes([17]) * 32)
                       + b"\x18" + varint(value) + b"\x21" + recover.struct.pack("<Q", value))
            row = recover.Message(encoded)
            self.assertEqual([row.uint(1), row.uint(3), row.fixed64(4)], [value] * 3)
            with self.assertRaises(recover.FormatError):
                row.fixed64(1)
        with self.assertRaises(recover.FormatError):
            recover.Message(b"\x08\x01").fixed64(1)
    def fixture(self, name="local-value-pages.json"):
        import json
        value = json.loads((Path(__file__).resolve().parents[1] / "tests/core/vectors" / name).read_bytes())
        class Database:
            def __init__(self):
                self.values = {bytes.fromhex(row["key"]): bytes.fromhex(row["sealed"]) for row in value["pages"]}
            def get(self, table, key):
                self.assert_table = table
                return self.values.get(key)
        database = Database()
        return value, database, recover.LocalRows(database, bytes.fromhex(value["local_key"]))

    def test_single_page_original_fixture_checks_mode_domain_and_complete_content(self):
        value, database, rows = self.fixture("local-original-page.json")
        table, key, sealed = value["table"], bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        plain = rows.open(table, key, sealed)
        self.assertEqual(recover.Message(plain).bytes(1), bytes([12]) * (64 * 1024 + 17))
        self.assertEqual(len(database.values), 1)
        self.assertEqual(recover._blake3.blake3(plain).hexdigest(), value["plaintext_hash"])
        manifest = recover.Message(rows._open_inline(table + "/paged-value", key, sealed[8:]))
        self.assertEqual(manifest.uint(4), 1)
        self.assertEqual(manifest.repeated_bytes(3), [manifest.bytes(2)])

        def root(domain, data):
            nonce = bytes(24)
            aad = local_row_aad(domain + "/paged-value", key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(data, aad, nonce, rows.seal_key)
            return b"\0CFSVPAG" + b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        def body(length, digest, hashes, mode):
            return (b"\x08" + varint(length) + bytes_field(2, digest)
                    + b"".join(bytes_field(3, item) for item in hashes) + b"\x20" + varint(mode))

        length, digest, hashes = manifest.uint(1), manifest.bytes(2), manifest.repeated_bytes(3)
        for domain, invalid in (
                (table, body(length, digest, hashes, 0)),
                ("settings", body(length, digest, hashes, 1)),
                (table, body(64 * 1024, digest, hashes, 1)),
                (table, body(1024 * 1024 + 1, digest, hashes * 2, 1)),
                (table, body(length, bytes(32), hashes, 1)),
                (table, body(length, digest, [bytes(32)], 1))):
            with self.assertRaises(recover.FormatError):
                rows.open(domain, key, root(domain, invalid))
        saved = dict(database.values)
        database.values.clear()
        with self.assertRaisesRegex(recover.FormatError, "page is missing"):
            rows.open(table, key, sealed)
        database.values.update(saved)
        page_key = next(iter(database.values))
        saved_page = database.values[page_key]
        database.values[page_key] = saved_page[:-1] + bytes([saved_page[-1] ^ 1])
        with self.assertRaises(recover.FormatError):
            rows.open(table, key, sealed)

    def test_retirement_proposals_use_the_same_single_page_source_domain(self):
        value, database, rows = self.fixture("local-original-page.json")
        key, sealed = bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        original = rows.open(value["table"], key, sealed)
        manifest = rows._open_inline(value["table"] + "/paged-value", key, sealed[8:])
        digest = recover.Message(manifest).bytes(2)
        table = "retirements"
        owner = rows.lookup(recover.LOCAL_VALUE_OWNER, table.encode() + b"\0" + key)
        generation = rows.lookup(recover.LOCAL_VALUE_GENERATION, digest)

        def seal(domain, row_key, plain):
            nonce = bytes([31]) * 24
            aad = local_row_aad(domain, row_key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, aad, nonce, rows.seal_key)
            return b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        page_key = owner + generation + recover.struct.pack(">I", 0)
        database.values.clear()
        database.values[page_key] = seal("local_value_pages", page_key, original)
        root = b"\0CFSVPAG" + seal(table + "/paged-value", key, manifest)
        self.assertEqual(rows.open(table, key, root), original)
        with self.assertRaisesRegex(recover.FormatError, "invalid local value manifest"):
            rows.open("settings", key, b"\0CFSVPAG" + seal("settings/paged-value", key, manifest))

    def test_merged_originals_bind_single_page_sources_to_exact_optional_table(self):
        value, database, rows = self.fixture("local-original-page.json")
        key, sealed = bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        original = rows.open(value["table"], key, sealed)
        manifest = rows._open_inline(value["table"] + "/paged-value", key, sealed[8:])
        table = "checkpoint_merged_originals"
        digest = recover.Message(manifest).bytes(2)

        def seal(domain, row_key, plain):
            nonce = bytes([35]) * 24
            aad = local_row_aad(domain, row_key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, aad, nonce, rows.seal_key)
            return b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        owner = rows.lookup(recover.LOCAL_VALUE_OWNER, table.encode() + b"\0" + key)
        page_key = owner + rows.lookup(recover.LOCAL_VALUE_GENERATION, digest) + recover.struct.pack(">I", 0)
        database.values.clear()
        database.values[page_key] = seal("local_value_pages", page_key, original)
        root = b"\0CFSVPAG" + seal(table + "/paged-value", key, manifest)
        self.assertEqual(rows.open(table, key, root), original)
        with self.assertRaises(recover.FormatError):
            rows.open("versions", key, root)
        del database.values[page_key]
        with self.assertRaisesRegex(recover.FormatError, "page is missing"):
            rows.open(table, key, root)

    def test_retirement_controls_bind_single_page_sources_to_exact_tables(self):
        value, database, rows = self.fixture("local-original-page.json")
        key, sealed = bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        original = rows.open(value["table"], key, sealed)
        manifest = rows._open_inline(value["table"] + "/paged-value", key, sealed[8:])
        digest = recover.Message(manifest).bytes(2)

        def seal(domain, row_key, plain):
            nonce = bytes([33]) * 24
            aad = local_row_aad(domain, row_key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, aad, nonce, rows.seal_key)
            return b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        for table in ("retirement_cancellations", "retirement_rejected"):
            owner = rows.lookup(recover.LOCAL_VALUE_OWNER, table.encode() + b"\0" + key)
            generation = rows.lookup(recover.LOCAL_VALUE_GENERATION, digest)
            page_key = owner + generation + recover.struct.pack(">I", 0)
            database.values.clear()
            database.values[page_key] = seal("local_value_pages", page_key, original)
            root = b"\0CFSVPAG" + seal(table + "/paged-value", key, manifest)
            self.assertEqual(rows.open(table, key, root), original)
            other = "retirement_rejected" if table == "retirement_cancellations" else "retirement_cancellations"
            with self.assertRaises(recover.FormatError):
                rows.open(other, key, root)
            del database.values[page_key]
            with self.assertRaisesRegex(recover.FormatError, "page is missing"):
                rows.open(table, key, root)

    def test_production_fixture_decrypts_exact_bytes_and_rejects_missing_corrupt_or_swapped_pages(self):
        value, database, rows = self.fixture()
        table, key, sealed = value["table"], bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        plain = rows.open(table, key, sealed)
        self.assertEqual(recover.Message(plain).bytes(1), bytes([11]) * (1024 * 1024 + 17))
        self.assertEqual(recover._blake3.blake3(plain).hexdigest(), value["plaintext_hash"])
        keys = sorted(database.values)
        self.assertEqual(len(keys), 2)
        saved = database.values[keys[-1]]
        del database.values[keys[-1]]
        with self.assertRaisesRegex(recover.FormatError, "page is missing"):
            rows.open(table, key, sealed)
        database.values[keys[-1]] = saved[:-1] + bytes([saved[-1] ^ 1])
        with self.assertRaises(recover.FormatError):
            rows.open(table, key, sealed)
        database.values[keys[-1]] = database.values[keys[0]]
        with self.assertRaises(recover.FormatError):
            rows.open(table, key, sealed)
        database.values[keys[-1]] = bytes(1024 * 1024 + 129)
        with self.assertRaisesRegex(recover.FormatError, "physical limit"):
            rows.open(table, key, sealed)

    def test_manifest_domain_digest_length_and_ordinal_are_bound(self):
        value, database, rows = self.fixture()
        table, key, sealed = value["table"], bytes.fromhex(value["row_key"]), bytes.fromhex(value["sealed"])
        for wrong_table, wrong_key in (("versions", key), (table, key + b"x")):
            with self.assertRaises(recover.FormatError):
                rows.open(wrong_table, wrong_key, sealed)
        body = rows._open_inline(table + "/paged-value", key, sealed[8:])
        manifest = recover.Message(body)
        def root(data):
            nonce = bytes(24)
            aad = local_row_aad(table + "/paged-value", key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(data, aad, nonce, rows.seal_key)
            return b"\0CFSVPAG" + b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)
        hashes = manifest.repeated_bytes(3)
        for bad in (body + b"\x08\x00", body + b"\x08" + varint((1 << 64) - 1),
                    body + bytes_field(2, bytes(31)),
                    b"\x08" + varint(manifest.uint(1)) + bytes_field(2, manifest.bytes(2)) + bytes_field(3, bytes(32)) + bytes_field(3, hashes[-1])):
            with self.assertRaises(recover.FormatError):
                rows.open(table, key, root(bad))


class LocalOriginalPoolGroupTests(unittest.TestCase):
    def test_group_reads_exact_positions_and_checks_the_first_key(self):
        class Database:
            def __init__(self):
                self.values = {}

            def get(self, table, key):
                return self.values.get((table, key))

            def table(self, table, prefix):
                return sorted((key, value) for (name, key), value in self.values.items()
                              if name == table and key.startswith(prefix))

        database = Database()
        rows = recover.LocalRows(database, bytes([7]) * 32)
        table = "checkpoint_merged_originals"
        pool = recover.CHECKPOINT_ORIGINAL_POOL
        scope = recover.CHECKPOINT_POOL_PREFIXES[table]
        source = bytes([12]) * 40
        first = source + struct.pack(">I", 6)
        second = source + struct.pack(">I", 8)
        values = (bytes_field(3, b"one"), bytes_field(3, b"two"))
        group = b"".join(struct.pack(">BH", 4, len(value)) + key[40:] + value
                         for key, value in zip((first, second), values))
        nonce = bytes(24)
        aad = local_row_aad(table + "/group", first)
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            group, aad, nonce, rows.seal_key)
        frame = recover.CHECKPOINT_POOL_GROUP + b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)
        database.values[(pool, scope + first)] = frame
        self.assertEqual(rows.plaintext(table, first), values[0])
        self.assertEqual(rows.plaintext(table, second), values[1])
        self.assertIsNone(rows.plaintext(table, source + struct.pack(">I", 7)))
        self.assertEqual([(key, row.bytes(3)) for key, row in rows.rows_with_prefix(table, second)],
                         [(second, b"two")])
        wrong_key = bytes([13]) * 40 + first[40:]
        database.values[(pool, scope + wrong_key)] = frame
        with self.assertRaises(recover.FormatError):
            rows.plaintext(table, wrong_key)


class FirstSharedReferenceTests(unittest.TestCase):
    def test_resolves_key_only_inline_and_overflow_and_rejects_a_duplicate(self):
        class Database:
            def __init__(self):
                self.rows = {}

            def get(self, table, key):
                return self.rows.get((table, key))

        db = Database()
        reader = recover.LocalRows(db, bytes(32))
        unit, first, second = bytes([3]) * 32, bytes([4]) * 36, bytes([5]) * 36
        first_key = unit + b"\x01" + first
        second_key = unit + b"\x01" + second
        db.rows["unit_index", unit] = b"\x08\x02\x10\x01" + bytes_field(5, first)
        db.rows["unit_refs", second_key] = b""
        self.assertEqual(reader.get("unit_refs", first_key).uint(1), 1)
        self.assertEqual(reader.get("unit_refs", second_key).uint(1), 1)
        db.rows["unit_refs", first_key] = b""
        with self.assertRaisesRegex(recover.FormatError, "duplicate inline"):
            reader.get("unit_refs", first_key)


class VersionLocationGroupTests(unittest.TestCase):
    def test_resolves_exact_member_and_validates_the_whole_group(self):
        class Database:
            row = None

            def predecessor(self, table, key):
                assert table == "version_locations"
                return self.row if self.row[0] <= key else None

        database = Database()
        rows = recover.LocalRows(database, bytes([7]) * 32)
        first, last = bytes([1]) * 32, bytes([3]) * 32
        first_body = bytes([5]) * 16 + b"\x0b" + bytes(11)
        last_body = bytes([6]) * 16 + b"\x15" + bytes(11)

        def group(plaintext):
            nonce = bytes(24)
            aad = local_row_aad("version_locations/group", first)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                plaintext, aad, nonce, rows.seal_key)
            return b"\0\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        frame = group(first_body + last + last_body)
        database.row = first, frame
        self.assertEqual(rows.get("version_locations", first).bytes(1), bytes([5]) * 16)
        header = rows.get("version_locations", last)
        self.assertEqual(header.bytes(1), bytes([6]) * 16)
        self.assertEqual((header.uint(2), header.uint(3), header.uint(4),
                          header.uint(6), header.uint(7)), (1, 0, 1, 1, 0))
        self.assertIsNone(rows.get("version_locations", bytes([2]) * 32))
        database.row = first, group(first_body + first + last_body)
        with self.assertRaisesRegex(recover.FormatError, "group order"):
            rows.get("version_locations", first)
        database.row = bytes(32), frame
        with self.assertRaises(recover.FormatError):
            rows.get("version_locations", last)


class LocalRetirementSlotTests(unittest.TestCase):
    def test_native_aggregate_and_mandatory_authenticated_target_slots_union(self):
        def digest_value(value):
            return b"\x08\x01" + bytes_field(2, value)

        class Database:
            def __init__(self):
                self.values = {}
            def get(self, table, key):
                return self.values.get((table, key))
            def table(self, table):
                return sorted((key, value) for (name, key), value in self.values.items() if name == table)
        database = Database()
        rows = recover.LocalRows(database, bytes([7]) * 32)
        proposal, first, second = bytes([8]) * 32, bytes([1]) * 32, bytes([2]) * 32

        def seal(key, plain, table="retirement_targets"):
            nonce = bytes([37]) * 24
            aad = local_row_aad(table, key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, aad, nonce, rows.seal_key)
            return b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        table = "retirement_rejected"
        database.values[(table, proposal)] = seal(proposal, bytes_field(1, digest_value(first)), table)
        database.values[("retirements", proposal)] = seal(proposal, bytes_field(1, digest_value(proposal)) + bytes_field(2, digest_value(first)) + bytes_field(2, digest_value(second)), "retirements")
        database.values[("retirement_targets", first + proposal)] = seal(first + proposal, b"")
        point = second + proposal
        database.values[("retirement_targets", point)] = seal(point, b"\x08\x01")
        self.assertEqual(rows.rejected_versions(proposal), {first, second})
        raw = database.values[("retirement_targets", point)]
        database.values[("retirement_targets", point)] = raw[:-1] + bytes([raw[-1] ^ 1])
        with self.assertRaises(recover.FormatError):
            rows.rejected_versions(proposal)
        database.values[("retirement_targets", point)] = raw
        for base in (bytes_field(1, digest_value(first)) * 2,
                     bytes_field(1, digest_value(second)) + bytes_field(1, digest_value(first))):
            database.values[(table, proposal)] = seal(proposal, base, table)
            with self.assertRaises(recover.FormatError):
                rows.rejected_versions(proposal)
        del database.values[(table, proposal)]
        self.assertEqual(rows.rejected_versions(proposal), {second})
        del database.values[("retirement_targets", point)]
        database.values[("retirement_targets", point[:-1])] = seal(point[:-1], b"")
        with self.assertRaises(recover.FormatError):
            rows.rejected_versions(proposal)
        del database.values[("retirement_targets", point[:-1])]
        database.values[("retirement_targets", point)] = bytes(129)
        with self.assertRaises(recover.FormatError):
            rows.rejected_versions(proposal)


class AuditSegmentTests(unittest.TestCase):
    def test_public_vector_is_independent_signed_canonical_and_closed(self):
        root = Path(__file__).resolve().parents[1] / "tests/core/vectors"
        wire = (root / "audit.cfs").read_bytes()
        epochs = {wire[84:116]: bytes([0x45]) * 32}
        opened = recover.open_audit_segment(wire, epochs, bytes([0x51]) * 16)
        self.assertEqual(opened.events[0].uint(25), 6)
        self.assertTrue(opened.events[0].has(22))
        self.assertEqual(opened.events[0].uint(22), 0)
        for at in (0, 8, 12, 28, 32, 64, 72, 76, 80, 84, 116, 120, 144, len(wire)-1):
            changed = bytearray(wire); changed[at] ^= 1
            with self.assertRaises(recover.FormatError):
                recover.open_audit_segment(bytes(changed), epochs)
        with self.assertRaises(recover.FormatError):
            recover.open_audit_segment(wire, {wire[84:116]: bytes([0x46])*32})
        with self.assertRaises(recover.FormatError):
            recover.open_audit_segment(wire, epochs, bytes([0x52])*16)
        with self.assertRaises(recover.FormatError):
            recover.open_segment(wire, epochs)
        event = recover.Message((root / "audit-payload.pb").read_bytes()).repeated_bytes(3)[0]
        for bad in (event + b"\xa0\x06\x01", event + b"\x08\x01", event.replace(b"\x08\x01", b"\x08\x81\x00", 1)):
            with self.assertRaises(recover.FormatError):
                recover._audit_event(bad, opened.device)


class LocalCacheDiscardCursorTests(unittest.TestCase):
    def test_cache_cursor_is_an_exact_public_hash_hint(self):
        class Database:
            def __init__(self, key, value):
                self.key = key
                self.value = value

            def table(self, name):
                if name == "settings" and self.value is not None:
                    return [(self.key, self.value)]
                return []

            def get(self, name, key):
                return dict(self.table(name)).get(key)

        for key in (b"cache-discard-after-hash/v1", b"missing-reconcile-after-hash/v1"):
            with self.subTest(cursor=key):
                for value in (None, bytes(32), bytes([255]) * 32):
                    recover.check_cache_markers(Database(key, value))
                for value in (b"", bytes(31), bytes(33), bytes(1_048_576)):
                    with self.assertRaisesRegex(recover.FormatError, "cache scan cursor"):
                        recover.check_cache_markers(Database(key, value))


class LocalRetentionPolicyOrderTests(unittest.TestCase):
    def authority(self, rows):
        return rows.lookup(recover.RETENTION_AUTHORITY_SOURCE, bytes([0x82]) * 32)

    def check(self, rows):
        return recover.check_retention_policy_order(rows, self.authority(rows))

    def fixture(self):
        class Database:
            def __init__(self):
                self.values = {}

            def get(self, table, key):
                return self.values.get((table, key))

            def table(self, table):
                return sorted((key, value) for (name, key), value in self.values.items() if name == table)

        database = Database()
        rows = recover.LocalRows(database, bytes([7]) * 32)

        def seal(table, key, plain):
            nonce = bytes([39]) * 24
            table_bytes = table.encode("utf-8")
            aad = (recover.LOCAL_ROW.encode() + b"\0" + recover.struct.pack(">II", 1, len(table_bytes))
                   + table_bytes + recover.struct.pack(">I", len(key)) + key)
            ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, aad, nonce, rows.seal_key)
            return b"\x08\x01" + bytes_field(2, nonce) + bytes_field(3, ciphertext)

        def add(author, sequence, time_ms, days):
            device = device_public_key(3 - author)
            key = device + recover.struct.pack(">Q", sequence)
            publication = (bytes_field(1, b"\x20" + varint(days)) + bytes_field(2, device)
                           + b"\x18" + varint(sequence) + b"\x20" + varint(time_ms))
            order = recover.retention_policy_order_key(recover.Message(publication))
            database.values[("retention_policies", key)] = seal("retention_policies", key, publication)
            database.values[("retention_policy_order", order)] = seal(
                "retention_policy_order", order, bytes_field(1, recover.blake3_hash(publication)))
            database.values[("index_events", key + bytes(4))] = b"synthetic original position"
            all_orders = [key for (name, key) in database.values if name == "retention_policy_order"]
            count, selected = len(all_orders), min(all_orders)
            authority = self.authority(rows)
            original_count = len(database.table("index_events"))
            selected_source = bytes(value ^ 255 for value in selected[8:])
            selected_hash = recover.blake3_hash(rows._open_inline("retention_policies", selected_source, database.values[("retention_policies", selected_source)]))
            tag = rows.lookup(recover.RETENTION_ORDER_WINNER, recover.struct.pack(">Q", count) + selected + authority + recover.struct.pack(">Q", original_count) + selected_hash)
            database.values[("settings", b"retention-policy-winner/v1")] = (
                b"\x08" + varint(count) + bytes_field(2, selected) + bytes_field(3, tag) + bytes_field(4, authority) + b"\x28" + varint(original_count))
            return key, order, publication

        return rows, database, seal, add

    def test_policy_order_preserves_time_author_sequence_ties_and_empty_default(self):
        rows, database, seal, add = self.fixture()
        self.assertIsNone(self.check(rows))
        add(1, 1, 10, 1)
        add(1, 128, 10, 7)
        self.assertEqual(self.check(rows).uint(4), 7)
        add(2, 1, 10, 30)
        self.assertEqual(self.check(rows).uint(4), 30)
        add(1, 129, 11, 90)
        self.assertEqual(self.check(rows).uint(4), 90)

    def test_policy_order_requires_all_sources_exact_stamps_digests_and_inline_bounds(self):
        for fault in ("missing_slot", "missing_source", "bad_key", "digest", "tamper", "oversized_slot", "oversized_source", "stamp", "missing_winner", "tampered_winner", "oversized_winner", "compensated_missing_winner"):
            with self.subTest(fault=fault):
                rows, database, seal, add = self.fixture()
                add(1, 1, 10, 7)
                key, order, publication = add(2, 128, 10, 90)
                if fault == "missing_slot":
                    del database.values[("retention_policy_order", order)]
                elif fault == "missing_source":
                    del database.values[("retention_policies", key)]
                elif fault == "bad_key":
                    database.values[("retention_policy_order", order[:-1])] = database.values.pop(("retention_policy_order", order))
                elif fault == "digest":
                    database.values[("retention_policy_order", order)] = seal("retention_policy_order", order, bytes_field(1, bytes(32)))
                elif fault == "tamper":
                    value = database.values[("retention_policy_order", order)]
                    database.values[("retention_policy_order", order)] = value[:-1] + bytes([value[-1] ^ 1])
                elif fault == "oversized_slot":
                    database.values[("retention_policy_order", order)] = bytes(129)
                elif fault == "oversized_source":
                    database.values[("retention_policies", key)] = bytes(513)
                elif fault == "stamp":
                    wrong = b"\x00" + order[1:]
                    del database.values[("retention_policy_order", order)]
                    database.values[("retention_policy_order", wrong)] = seal("retention_policy_order", wrong, bytes_field(1, recover.blake3_hash(publication)))
                elif fault == "missing_winner":
                    del database.values[("settings", b"retention-policy-winner/v1")]
                elif fault == "tampered_winner":
                    value = database.values[("settings", b"retention-policy-winner/v1")]
                    database.values[("settings", b"retention-policy-winner/v1")] = value[:-1] + bytes([value[-1] ^ 1])
                elif fault == "oversized_winner":
                    database.values[("settings", b"retention-policy-winner/v1")] = bytes(129)
                elif fault == "compensated_missing_winner":
                    value = database.values.pop(("retention_policy_order", order))
                    database.values[("retention_policy_order", bytes([255]) * 48)] = value
                with self.assertRaises(recover.FormatError):
                    self.check(rows)

    def test_winner_cannot_supply_its_own_expected_authority_or_reuse_an_old_tag(self):
        rows, database, seal, add = self.fixture()
        add(1, 1, 10, 7)
        key, order, publication = add(2, 1, 11, 90)
        old = database.values[("settings", b"retention-policy-winner/v1")]
        expected = rows.lookup(recover.RETENTION_AUTHORITY_SOURCE, bytes([0x83]) * 32)
        with self.assertRaisesRegex(recover.FormatError, "authority sources differ"):
            recover.check_retention_policy_order(rows, expected)
        with self.assertRaisesRegex(recover.FormatError, "authority sources differ"):
            recover.check_retention_policy_order(rows)
        winner = recover.Message(old)
        database.values[("settings", b"retention-policy-winner/v1")] = (
            b"\x08\x02" + bytes_field(2, order) + bytes_field(3, winner.bytes(3)) + bytes_field(4, expected) + b"\x28\x02")
        with self.assertRaisesRegex(recover.FormatError, "authentication failed"):
            recover.check_retention_policy_order(rows, expected)
        database.values[("settings", b"retention-policy-winner/v1")] = old
        self.assertEqual(self.check(rows).uint(4), 90)

    def test_authority_commitment_binds_exact_sorted_positions_and_complete_carriers(self):
        first = bytes([1]) * 32 + recover.struct.pack(">QI", 3, 4)
        second = bytes([2]) * 32 + recover.struct.pack(">QI", 1, 0)
        sources = {first: bytes([7]) * 32, second: bytes([8]) * 32}
        expected = recover.derive_key("cipherfs local policy authority sources v1",
            recover.struct.pack(">I", 2) + first + sources[first] + second + sources[second])
        self.assertEqual(recover.policy_authority_commitment(sources), expected)
        self.assertEqual(recover.policy_authority_commitment(dict(reversed(list(sources.items())))), expected)
        for changed in ({first: sources[first]},
                        {first[:-1] + b"\x05": sources[first], second: sources[second]},
                        {first: bytes([9]) * 32, second: sources[second]}):
            self.assertNotEqual(recover.policy_authority_commitment(changed), expected)
        for malformed in ({bytes(43): bytes(32)}, {first: bytes(31)}):
            with self.assertRaises(recover.FormatError):
                recover.policy_authority_commitment(malformed)

    def test_complete_omission_and_old_empty_or_nonempty_cohorts_cannot_replace_originals(self):
        for fault in ("complete_omission", "old_empty", "old_nonempty"):
            rows, database, seal, add = self.fixture()
            database.values[("index_events", bytes(44))] = b"synthetic non-policy original position"
            authority = self.authority(rows)
            tag = rows.lookup(recover.RETENTION_ORDER_WINNER, recover.struct.pack(">Q", 0) + authority + recover.struct.pack(">Q", 1) + bytes(32))
            database.values[("settings", b"retention-policy-winner/v1")] = bytes_field(3, tag) + bytes_field(4, authority) + b"\x28\x01"
            self.assertIsNone(self.check(rows))
            empty = dict(database.values)
            add(1, 1, 10, 7)
            older = dict(database.values)
            add(1, 2, 11, 90)
            originals = dict(database.table("index_events"))
            for table, key in list(database.values):
                if table in ("retention_policies", "retention_policy_order") or (table, key) == ("settings", b"retention-policy-winner/v1"):
                    del database.values[(table, key)]
            restored = empty if fault == "old_empty" else older if fault == "old_nonempty" else {}
            for (table, key), value in restored.items():
                if table != "index_events":
                    database.values[(table, key)] = value
            self.assertEqual(dict(database.table("index_events")), originals)
            with self.assertRaises(recover.FormatError):
                self.check(rows)

    def test_final_certificate_binds_complete_policy_bytes_at_the_same_source_position(self):
        rows, database, seal, add = self.fixture()
        key, order, _ = add(1, 1, 10, 11)
        prefix_source = database.values[("retention_policies", key)]
        prefix_slot = database.values[("retention_policy_order", order)]
        add(1, 1, 10, 90)
        self.assertEqual(self.check(rows).uint(4), 90)
        certificate = database.values[("settings", b"retention-policy-winner/v1")]
        database.values[("retention_policies", key)] = prefix_source
        database.values[("retention_policy_order", order)] = prefix_slot
        self.assertEqual(database.values[("settings", b"retention-policy-winner/v1")], certificate)
        with self.assertRaisesRegex(recover.FormatError, "authentication failed"):
            self.check(rows)


class LocalPolicyCandidateCursorTests(unittest.TestCase):
    def test_sweep_cursor_distinguishes_absence_from_empty(self):
        class Database:
            def __init__(self, value):
                self.value = value
            def table(self, name):
                return [(b"policy-candidate-sweep/v1", self.value)]

        class Rows:
            def __init__(self, value):
                self.database = Database(value)
            def _open_inline(self, table, key, sealed):
                return sealed

        recover.check_policy_candidate_tasks(Rows(b""))
        recover.check_policy_candidate_tasks(Rows(bytes_field(1, bytes(16))))
        with self.assertRaises(recover.FormatError):
            recover.check_policy_candidate_tasks(Rows(bytes_field(1, b"")))

    def test_pending_completed_and_policy_sweep_cursors_decode_independently(self):
        rows, database, seal, _ = LocalRetentionPolicyOrderTests().fixture()
        recover.check_policy_candidate_tasks(rows)
        file = bytes([0x31]) * 16
        version_key = b"policy-candidate-version/v1/" + file + bytes([0xff]) * 40
        file_key = b"policy-candidate-file/v1/" + file
        due_key = b"policy-candidate-due/v1/" + recover.struct.pack(">QQ", 0, 27) + file
        pending = (b"\x08\x11\x10\x00" + bytes_field(3, version_key)
                   + b"\x20\x80\x01\x28\x80\x20\x30\x1b")
        for key, value in ((file_key, pending),
                           (b"policy-candidate-sweep/v1", bytes_field(1, file)),
                           (b"policy-candidate-queue-position/v1", b"\x08\x1b")):
            database.values[("settings", key)] = seal("settings", key, value)
        for marker in (version_key, due_key):
            database.values[("settings", marker)] = b""
        recover.check_policy_candidate_tasks(rows)
        for marker in (version_key, due_key):
            database.values[("settings", marker)] = seal("settings", marker, b"")
            with self.assertRaises(recover.FormatError):
                recover.check_policy_candidate_tasks(rows)
            database.values[("settings", marker)] = b""
        del database.values[("settings", due_key)]
        database.values[("settings", file_key)] = seal("settings", file_key, b"\x08\x11\x30\x1b")
        recover.check_policy_candidate_tasks(rows)


class RedbPointReadTests(unittest.TestCase):
    def test_prefix_reads_follow_only_intersecting_branches(self):
        database, reads = self.fixture()
        self.assertEqual(list(database.table("rows", b"\x00\x80")), [(b"\x00\x80", b"row\x00\x80")])
        self.assertLessEqual(reads[0], 2)
        reads[0] = 0
        self.assertEqual(list(database.table("rows", b"\x01")), [])
        self.assertLessEqual(reads[0], 2)

    def fixture(self):
        import struct
        pages = {}
        leaf_count = 128
        for index in range(leaf_count):
            page = bytearray(4096)
            page[0] = recover.REDB_LEAF
            struct.pack_into("<H", page, 2, 2)
            keys = [(index * 2 + offset).to_bytes(2, "big") for offset in range(2)]
            position = 20
            for ordinal, key in enumerate(keys):
                page[position:position + len(key)] = key
                position += len(key)
                struct.pack_into("<I", page, 4 + 4 * ordinal, position)
            for ordinal, key in enumerate(keys):
                value = b"row" + key
                page[position:position + len(value)] = value
                position += len(value)
                struct.pack_into("<I", page, 12 + 4 * ordinal, position)
            pages[index + 2] = bytes(page)
        branch = bytearray(4096)
        branch[0] = recover.REDB_BRANCH
        struct.pack_into("<H", branch, 2, leaf_count - 1)
        for index in range(leaf_count):
            struct.pack_into("<Q", branch, 8 + 16 * leaf_count + 8 * index, index + 2)
        position = 8 + 24 * leaf_count + 4 * (leaf_count - 1)
        for index in range(leaf_count - 1):
            branch[position:position + 2] = (index * 2 + 1).to_bytes(2, "big")
            position += 2
            struct.pack_into("<I", branch, 8 + 24 * leaf_count + 4 * index, position)
        pages[1] = bytes(branch)
        definition = bytearray(18)
        definition[9] = 1
        struct.pack_into("<Q", definition, 10, 1)
        database = recover.RedbFile.__new__(recover.RedbFile)
        database.tables = {"rows": bytes(definition)}
        database.page_size = 4096
        database._length = (leaf_count + 2) * 4096
        read_count = [0]
        def page(number):
            read_count[0] += 1
            return pages[number]
        database._page = page
        return database, read_count

    def test_point_reads_follow_one_branch_instead_of_walking_every_leaf(self):
        database, reads = self.fixture()
        for value in (0, 1, 127, 128, 254, 255):
            key = value.to_bytes(2, "big")
            reads[0] = 0
            self.assertEqual(database.get("rows", key), b"row" + key)
            self.assertLessEqual(reads[0], 2)
        reads[0] = 0
        self.assertIsNone(database.get("rows", (256).to_bytes(2, "big")))
        self.assertLessEqual(reads[0], 2)

    def test_predecessor_checks_the_adjacent_leaf_at_a_separator(self):
        database, reads = self.fixture()
        self.assertEqual(database.predecessor("rows", b"\x00\x7f\xff"),
                         (b"\x00\x7f", b"row\x00\x7f"))
        self.assertLessEqual(reads[0], 3)
        self.assertIsNone(database.predecessor("rows", b""))

    def test_table_iteration_is_lazy_and_preserves_native_key_order(self):
        database, reads = self.fixture()
        rows = database.table("rows")
        self.assertEqual(reads[0], 0)
        self.assertEqual(next(iter(rows)), (bytes(2), b"row" + bytes(2)))
        self.assertLessEqual(reads[0], 2)
        database, _ = self.fixture()
        self.assertEqual([key for key, _ in database.table("rows")],
                         [value.to_bytes(2, "big") for value in range(256)])


class ReferenceRepairCheckpointTests(unittest.TestCase):
    def test_active_and_completed_reference_count_copies_have_independent_shapes(self):
        hash_value = bytes([49]) * 32
        after = hash_value + b"\x01" + bytes(32) + bytes(4)
        active = (b"\x08\x01\x10\x01\x18\x07" + bytes_field(4, after)
                  + bytes_field(5, hash_value)
                  + b"\x30\x03\x38\x01\x40\x04\x48\x01" + uint_field(13, 1))
        copied = (b"\x08\x01\x10\x01\x18\x07" + bytes_field(4, after)
                  + uint_field(8, 4) + uint_field(9, 1) + uint_field(11, 1)
                  + bytes_field(12, hash_value) + uint_field(13, 2))
        completed = (b"\x08\x01\x10\x03\x18\x07" + bytes_field(4, after)
                     + uint_field(8, 4) + uint_field(9, 2) + uint_field(11, 1) + uint_field(13, 2))

        class Database:
            def __init__(self, staged):
                self.staged = staged
                self.tables = {"reference_retired_counts": None, "reference_retired_protection": None}
            def table(self, name):
                return self.staged.get(name, [])
            def get(self, name, key):
                return next((value for row, value in self.table(name) if row == key), None)

        class Rows:
            def __init__(self, journal, staged):
                self.journal = journal
                self.database = Database(staged)
            def rows(self, name):
                if not self.journal:
                    return []
                action = 1 if recover.Message(self.journal).uint(2) == 3 else 2
                retired = (b"\x08\x01"
                           + bytes_field(2, recover.reference_table_generation_layout())
                           + b"\x18\x02\x20" + varint(action) + b"\x28\x02")
                return [(b"reference-counts/v1", recover.Message(self.journal)),
                        (b"reference-table-generation/v1", recover.Message(retired))]
            def get(self, name, key):
                return recover.Message(b"\x08\x07")

        recover.check_reference_repair_tasks(Rows(None, {}))
        count = (bytes(32), uint_field(1, 1))
        cache_only = (hash_value, uint_field(2, 1))
        protection = {"reference_repair_protection": [count]}
        recover.check_reference_repair_tasks(Rows(active, dict(protection, reference_repair_counts=[count])))
        recover.check_reference_repair_tasks(
            Rows(copied, dict(protection, reference_repair_counts=[count, cache_only])))
        for stale in ([count], [count, (hash_value, uint_field(1, 1))]):
            with self.assertRaisesRegex(recover.FormatError, "staging cardinality"):
                recover.check_reference_repair_tasks(Rows(copied, dict(protection, reference_repair_counts=stale)))
        recover.check_reference_repair_tasks(Rows(completed, {}))

    def test_table_generation_checks_exact_registry_and_remaining_tree_counts(self):
        def journal(phase=1, index=0, removed=1, layout=None):
            return (b"\x08" + varint(128)
                    + bytes_field(2, layout if layout is not None else recover.reference_table_generation_layout())
                    + b"\x18" + varint(phase) + b"\x20\x01"
                    + (b"\x28" + varint(index) if index else b"")
                    + b"\x30\x05" + (b"\x38" + varint(removed) if removed else b""))
        recover.check_reference_table_generation(recover.Message(journal()), [2, 2])
        recover.check_reference_table_generation(recover.Message(journal(2, 2, 5)), [0, 0])
        for raw, counts in ((journal(), [2, 1]), (journal(index=1), [2, 2]),
                            (journal(2, 2, 4), [0, 1]), (journal(1, 2, 5), [0, 0]),
                            (journal(layout=bytes(32)), [2, 2]),
                            (journal() + b"\x40\x01", [2, 2]),
                            (journal() + b"\x18\x01", [2, 2])):
            with self.assertRaises(recover.FormatError):
                recover.check_reference_table_generation(recover.Message(raw), counts)



class AnchorWireTests(unittest.TestCase):
    def test_retained_state_shared_vector(self):
        # Format-1 inline compaction/archive pages: PageList, PageListBranch (16),
        # CompactedData (33), CompactedPackData (37), and ArchiveRecords (48/49).
        identity, length = bytes([11]) * 32, recover.PAGE_OVERHEAD_BYTES + 16
        name = recover._checkpoint_data_name(identity, length, 1)
        ref = bytes_field(1, recover._digest_wire(identity)) + uint_field(2, length)
        plist = recover.decode_page_list(uint_field(1, 1) + bytes_field(2, ref))
        self.assertEqual(plist, {"depth": 0, "count": 1, "top": name})
        self.assertEqual(recover.decode_page_list(None), {"depth": 0, "count": 0, "top": None})
        for bad in (b"", uint_field(1, 1), bytes_field(2, ref),
                    uint_field(1, 1) + bytes_field(2, ref) + uint_field(3, 1)):
            with self.assertRaises(recover.FormatError):
                recover.decode_page_list(bad)
        branch = b"\x01" + struct.pack(">I", 1) + page_ref(name)
        self.assertEqual(recover.decode_page_list_branch(branch), (1, [name]))
        for bad in (branch + b"x", branch[:-1], b"\x00" + branch[1:],
                    b"\x01" + struct.pack(">I", 0), branch[:-4] + struct.pack(">I", 0)):
            with self.assertRaises(recover.FormatError):
                recover.decode_page_list_branch(bad)
        first, second = bytes([21]) * 32, bytes([22]) * 32
        f1, f2 = bytes([31]) * 16, bytes([32]) * 16
        e1, e2 = first + f1 + b"\x01", second + f2 + b"\x02"
        compacted = struct.pack(">II", 1, 2) + e1 + e2
        self.assertEqual(recover.decode_compacted_version_page(compacted), [(first, f1, 1), (second, f2, 2)])
        for bad in (struct.pack(">II", 0, 1) + e1, struct.pack(">II", 2, 1) + e1,
                    struct.pack(">II", 1, 0), struct.pack(">II", 1, 2) + e1 + e1,
                    struct.pack(">II", 1, 2) + e2 + e1, compacted + b"x",
                    struct.pack(">II", 1, 1) + first + f1 + b"\x00",
                    struct.pack(">II", 1, 1) + first + f1 + b"\x04"):
            with self.assertRaises(recover.FormatError):
                recover.decode_compacted_version_page(bad)

    def test_archive_page_list(self):
        identity, length = bytes([1]) * 32, recover.PAGE_OVERHEAD_BYTES
        name = recover._checkpoint_data_name(identity, length, 1)
        def tree(raw):
            return recover.archive_page_list(recover.Message(bytes_field(6, raw)), 6)
        self.assertIsNone(recover.archive_page_list(recover.Message(b""), 6)["top"])
        top = bytes_field(2, bytes_field(1, recover._digest_wire(identity)) + uint_field(2, length))
        self.assertEqual(tree(uint_field(1, 2) + top), {"depth": 1, "count": 2, "top": name})
        for bad in (b"", top, uint_field(1, 2), top + uint_field(1, 2), uint_field(1, 2) + top + b"\x18\x01"):
            with self.assertRaises(recover.FormatError):
                tree(bad)

    def test_retirement_clock_and_cancellation(self):
        from types import SimpleNamespace
        proposal = SimpleNamespace(device=b"a", seq=2, time_ms=1, before=lambda event: event.after)
        history = [{"frontier": [(b"a", seq, b"h")], "finalized_epoch_ms": seq * 1000}
                   for seq in (1, 2, 3)]
        self.assertIsNone(recover.anchor_proposal_deadline(proposal, [], history[:1]))
        deadline = 2000 + 30 * 86400000
        self.assertEqual(recover.anchor_proposal_deadline(proposal, [], history), deadline)
        identity = bytes([2]) * 32
        target = bytes([4]) * 32
        value = recover.Message(bytes_field(1, b"\x08\x01" + bytes_field(2, identity)))
        def decide(when, controls, prior=None, ancestors=history):
            cut = ({target: None}, {}, [], {identity: (proposal, None, [target])}, controls)
            return recover.anchor_retirement_selections(None, {"finalized_epoch_ms": when},
                                                        prior or set(), cut, ancestors)
        self.assertEqual(decide(deadline, [], ancestors=[]), set())
        self.assertEqual(decide(deadline - 1, []), set())
        self.assertEqual(decide(deadline, []), {target})
        for time in (deadline - 1, deadline, deadline + 1):
            event = SimpleNamespace(value=value, time_ms=time, tag=81, after=True)
            self.assertEqual(decide(deadline + 1, [event]), set())
            event.after = False
            self.assertEqual(decide(deadline + 1, [event]), {target})
            self.assertEqual(decide(deadline + 1, [event], {target}), set())

    def test_direct_delete_parent_requires_expiry_and_confirmed_retirement(self):
        from types import SimpleNamespace
        parent = SimpleNamespace(id=bytes([1]) * 32, file_id=b"f", time_ms=1, parents=[], is_tombstone=False)
        head = SimpleNamespace(id=bytes([2]) * 32, file_id=b"f", time_ms=2, parents=[parent.id], is_tombstone=True)
        proposal = SimpleNamespace(device=b"a", seq=2, time_ms=2, before=lambda _: False)
        history = [{"frontier": [(b"a", 2, b"h")], "finalized_epoch_ms": 2000}]
        deadline = 2000 + 30 * 86400000
        cut = ({parent.id: parent, head.id: head}, {b"f": [head.id]}, [],
               {bytes([9]) * 32: (proposal, None, [parent.id, head.id])}, [])
        # Before grace deadline nothing retires; at deadline only non-head parent retires, head stays protected.
        self.assertEqual(
            recover.anchor_retirement_selections(None, {"finalized_epoch_ms": deadline - 1}, set(), cut, history),
            set())
        self.assertEqual(
            recover.anchor_retirement_selections(None, {"finalized_epoch_ms": deadline}, set(), cut, history),
            {parent.id})

    def test_compaction_rank_breaks_equal_times_by_descending_version_id(self):
        from types import SimpleNamespace
        vault, epoch, master = bytes([1]) * 16, bytes([2]) * 32, bytes([3]) * 32
        key = recover.derive_key(recover.INDEX_KEY, master)
        author = device_public_key(4)
        token = bytes([5]) * 16
        v1_body = b"\x08\x01" + bytes_field(2, token) + bytes_field(4, b"a") + bytes_field(16, bytes_field(16, b""))
        v1_id = recover.derive_key(recover.VERSION_ID, v1_body)
        v2_body = (b"\x08\x01" + bytes_field(2, token) + bytes_field(3, recover._digest_wire(v1_id))
                   + bytes_field(4, b"a") + bytes_field(16, bytes_field(16, b"")))
        v2_id = recover.derive_key(recover.VERSION_ID, v2_body)
        file_id = recover.object_file_id(master, 1, 1, token)
        v1_rec = bytes_field(1, v1_body)
        v2_rec = bytes_field(1, v2_body)

        def stored(vid, rec, ordinal):
            v = recover.StoredVersion.__new__(recover.StoredVersion)
            v.id, v.file_id, v.device, v.seq, v.ordinal, v.time_ms = vid, file_id, author, 1, ordinal, 10
            v.original_record = rec
            v.parse_record(vid, master_key=master)
            return v

        v1, v2 = stored(v1_id, v1_rec, 0), stored(v2_id, v2_rec, 1)
        proposal = SimpleNamespace(device=author, seq=1, time_ms=10, before=lambda _: False)
        ancestors = [{"frontier": [(author, 1, bytes([9]) * 32)], "finalized_epoch_ms": 1000}]
        deadline = 1000 + 30 * 86400000
        cut = ({v1_id: v1, v2_id: v2}, {file_id: [v2_id]}, [], {bytes([8]) * 32: (proposal, None, [v1_id])}, [])

        def seal(kind, plain, n):
            wire = seal_page(kind, epoch, plain, vault, key, bytes([n]) * 24)
            return recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire)), wire

        def plist(count, top_name):
            h, length = recover.parse_object_name(top_name)[1]
            return recover.decode_page_list(
                uint_field(1, count) + bytes_field(2, bytes_field(1, recover._digest_wire(h)) + uint_field(2, length)))

        dat = seal(recover.PAGE_KIND_COMPACTED_DATA, struct.pack(">II", 1, 1) + v1_id + file_id + b"\x01", 2)
        head_bmp = seal(recover.PAGE_KIND_HEAD_BITMAP, bytes([0b01000000]), 4)
        retired_bmp = seal(recover.PAGE_KIND_RETIRED_BITMAP, bytes([0b10000000]), 5)
        bad_head_bmp = seal(recover.PAGE_KIND_HEAD_BITMAP, bytes([0b11000000]), 6)
        data = dict([dat, head_bmp, retired_bmp, bad_head_bmp])
        checkpoint = [(1, [
            (author + struct.pack(">QI", 1, 0), recover.checkpoint_record_value(v1_rec, 10), 10),
            (author + struct.pack(">QI", 1, 1), recover.checkpoint_record_value(v2_rec, 10), 10),
        ])]
        candidate = {
            "height": 2, "finalized_epoch_ms": deadline,
            "compacted_pages": [(2, plist(1, dat[0]))],
            "head_bitmap_pages": plist(1, head_bmp[0]),
            "retired_bitmap_pages": plist(1, retired_bmp[0]),
            "released_bitmap_pages": recover.decode_page_list(None),
            "compacted_packs_pages": [],
        }
        store = SimpleNamespace(vault_id=vault, hash_shard_chars=1, sequence_shard_digits=13,
                                master_key=lambda: master)
        children, heads_out, compacted_out, packs_out = recover.verify_retained_compaction(
            store, candidate, cut, {}, data, {epoch: key}.get, set(), set(), None, checkpoint, ancestors,
            expected_epoch=epoch)
        self.assertEqual((heads_out, compacted_out, packs_out),
                         ({file_id: [v2_id]}, {v1_id: (file_id, 1)}, set()))
        self.assertEqual(children, {dat[0], head_bmp[0], retired_bmp[0]})
        other = bytes([99]) * 32
        with self.assertRaisesRegex(recover.FormatError, "epoch differs"):
            recover.verify_retained_compaction(
                store, candidate, cut, {}, data, {epoch: key}.get, set(), set(), None, checkpoint, ancestors,
                expected_epoch=other)
        # Older generations may be carried, but the bitmaps belong to this manifest.
        with self.assertRaisesRegex(recover.FormatError, "epoch differs"):
            recover.verify_retained_compaction(
                store, dict(candidate, height=3), cut, {}, data, {epoch: key}.get,
                set(), set(), None, checkpoint, ancestors, expected_epoch=other)
        # Marking a retired entry as a head is rejected.
        bad_candidate = dict(candidate, head_bitmap_pages=plist(1, bad_head_bmp[0]))
        with self.assertRaisesRegex(recover.FormatError, "marks a retired entry"):
            recover.verify_retained_compaction(
                store, bad_candidate, cut, {}, data, {epoch: key}.get, set(), set(), None, checkpoint, ancestors,
                expected_epoch=epoch)

    def test_generation_carries(self):
        vault, epoch, key = bytes([1]) * 16, bytes([2]) * 32, bytes([3]) * 32
        data = {}

        def add_page(kind, plain, nonce_byte):
            wire = seal_page(kind, epoch, plain, vault, key, bytes([nonce_byte]) * 24)
            name = recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire))
            data[name] = wire
            return name

        def plist_one(name):
            h, length = recover.parse_object_name(name)[1]
            return recover.decode_page_list(
                uint_field(1, 1) + bytes_field(2, bytes_field(1, recover._digest_wire(h)) + uint_field(2, length)))

        def run(end, value, nonce_base):
            return [(end, plist_one(add_page(
                recover.PAGE_KIND_COMPACTED_DATA,
                struct.pack(">II", 1, 1) + bytes([value]) * 32 + bytes([value]) * 16 + b"\x01",
                nonce_base + 1)))]

        self.assertEqual(
            recover.compacted_generations(run(4, 2, 10) + run(6, 1, 20), data, vault, {epoch: key}.get, 1, 7),
            {bytes([1]) * 32: (bytes([1]) * 16, 1), bytes([2]) * 32: (bytes([2]) * 16, 1)})
        for gens in (run(3, 1, 30), run(4, 1, 40) + run(6, 1, 50), run(6, 1, 60) + run(4, 2, 70),
                     run(8, 1, 100)):
            with self.assertRaises(recover.FormatError):
                recover.compacted_generations(gens, data, vault, {epoch: key}.get, 1, 7)

        # Format-1 inline compacted_packs (PageKind 37) use the same binary-carry rule.
        def pack_id(slot):
            return bytes([6]) * 32 + struct.pack(">QI", slot, 1) + bytes([slot]) * 32 + struct.pack(">I", 100 + slot)

        def pack_run(end, slot, nonce_base):
            return [(end, plist_one(add_page(
                recover.PAGE_KIND_COMPACTED_PACK_DATA, struct.pack(">I", 1) + pack_id(slot), nonce_base + 1)))]

        self.assertEqual(
            recover.compacted_pack_generations(pack_run(4, 2, 110) + pack_run(6, 1, 120),
                                               data, vault, {epoch: key}.get, 1, 7),
            {pack_id(1), pack_id(2)})
        with self.assertRaises(recover.FormatError):
            recover.compacted_pack_generations(pack_run(4, 1, 130) + pack_run(6, 1, 140),
                                               data, vault, {epoch: key}.get, 1, 7)

    def test_selection_page_boundaries(self):
        # Format-1 PageKind 37 (CompactedPackData) & archive record stream (PageKind 48/49).
        def pack_id(slot):
            return bytes([6]) * 32 + struct.pack(">QI", slot, 1) + bytes([slot]) * 32 + struct.pack(">I", 100 + slot)

        p1, p2 = pack_id(1), pack_id(2)
        self.assertEqual(recover.decode_compacted_pack_page(struct.pack(">I", 2) + p1 + p2), [p1, p2])
        for bad in (struct.pack(">I", 0), struct.pack(">I", 2) + p2 + p1,
                    struct.pack(">I", 2) + p1 + p1, struct.pack(">I", 1) + p1 + b"x",
                    struct.pack(">I", 1) + p1[:-1]):
            with self.assertRaises(recover.FormatError):
                recover.decode_compacted_pack_page(bad)
        chunk = struct.pack(">I", 5) + b"hello" + struct.pack(">I", 3) + b"bye"
        self.assertEqual(list(recover.decode_archive_records([chunk], 1024)), [b"hello", b"bye"])
        for bad in ([struct.pack(">I", 0)], [struct.pack(">I", 10) + b"short"],
                    [chunk, chunk], [b"bad"]):
            with self.assertRaises(recover.FormatError):
                list(recover.decode_archive_records(bad, 1024))

    def test_retained_manifest_pages_register_in_digest_order(self):
        def leaf(first):
            units = recover.packed_units(bytes([first]) * 32 + struct.pack(">I", 7)
                                         + bytes([first + 1]) * 32 + struct.pack(">I", 9))
            return b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)
        wires = sorted((leaf(n) for n in (1, 5)),
                       key=lambda wire: recover.derive_key(recover.MANIFEST_LEAF, wire))
        inputs = [(recover.derive_key(recover.MANIFEST_LEAF, wire), b"\1" + wire, 0) for wire in wires]
        found, unit_count = recover.checkpoint_manifest_pages(inputs)
        self.assertEqual(found, [recover.derive_key(recover.MANIFEST_LEAF, wire) for wire in wires])
        self.assertEqual(unit_count, 4)
        self.assertEqual(len(recover.resolve_manifest(found[0])), 2)
        for bad in ([(bytes(32), b"\1" + wires[0], 0)],
                    [(found[0], b"\3" + wires[0], 0)],
                    [(found[0], b"\1" + wires[0], 1)]):
            with self.assertRaises(recover.FormatError):
                recover.checkpoint_manifest_pages(bad)

    def test_checkpoint_manifest_pages_are_keyed_by_digest(self):
        units = recover.packed_units(b"\x07" * 32 + struct.pack(">I", 3) + b"\x08" * 32 + struct.pack(">I", 4))
        wire = b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)
        key = recover.derive_key(recover.MANIFEST_LEAF, wire)
        self.assertEqual(recover.checkpoint_manifest_pages([(key, b"\1" + wire, 0)]), ([key], 2))
        for bad in ([(bytes(32), b"\1" + wire, 0)], [(key, b"\1" + wire, 1)],
                    [(key, b"\3" + wire, 0)], [(key, b"\2" + wire, 0)]):
            with self.assertRaises(recover.FormatError):
                recover.checkpoint_manifest_pages(bad)

    def test_retained_state_decodes_compaction_pages(self):
        identity, length = bytes([17]) * 32, recover.PAGE_OVERHEAD_BYTES + 32
        name = recover._checkpoint_data_name(identity, length, 1)
        reference = bytes_field(1, recover._digest_wire(identity)) + uint_field(2, length)
        self.assertEqual(recover.decode_page_list(uint_field(1, 1) + bytes_field(2, reference)),
                         {"count": 1, "depth": 0, "top": name})
        self.assertEqual(recover.decode_page_list(uint_field(1, 2) + bytes_field(2, reference)),
                         {"count": 2, "depth": 1, "top": name})
        self.assertEqual(recover.page_list_depth(8192), 1)
        self.assertEqual(recover.page_list_depth(8193), 2)
        with self.assertRaises(recover.FormatError):
            recover.page_list_depth(8192 ** 3 + 1)
        branch = b"\x01" + struct.pack(">I", 1) + page_ref(name)
        self.assertEqual(recover.decode_page_list_branch(branch), (1, [name]))
        for bad in (branch + b"x", branch[:-1], b"\x00" + branch[1:],
                    b"\x01" + struct.pack(">I", 0), branch[:-4] + struct.pack(">I", 0)):
            with self.assertRaises(recover.FormatError):
                recover.decode_page_list_branch(bad)

        first, second = bytes([21]) * 32, bytes([22]) * 32
        f1, f2 = bytes([31]) * 16, bytes([32]) * 16
        e1, e2 = first + f1 + b"\x01", second + f2 + b"\x03"
        prefix = struct.pack(">II", 1, 2)
        self.assertEqual(recover.decode_compacted_version_page(prefix + e1 + e2),
                         [(first, f1, 1), (second, f2, 3)])
        for bad in (prefix + e1 + e1, prefix + e2 + e1, prefix + e1, prefix + e1 + e2 + b"x"):
            with self.assertRaises(recover.FormatError):
                recover.decode_compacted_version_page(bad)

    def test_bitmap_decodes_exact_checkpoint_originals(self):
        root = Path(__file__).resolve().parents[1]
        body = (root / "tests/core/vectors/directory-version-body.pb").read_bytes()
        master = bytes([0x72]) * 32
        device = bytes([7]) * 32
        entries = []
        for index in range(4096):
            token = index.to_bytes(16, "big")
            original = (b"\x08\x01" + bytes_field(2, token)
                        + bytes_field(4, recover.Message(body).bytes(4)) + bytes_field(17, b"")
                        + bytes_field(101, bytes(192)))
            ns, entry_kind, raw_key = recover.parse_version_identity(recover.Message(original))
            file_id = recover.object_file_id(master, ns, entry_kind, raw_key)
            version_id = recover.derive_key(recover.VERSION_ID, original)
            record = bytes_field(1, original)
            key = device + struct.pack(">QI", 2, index)
            entries.append((key, recover.checkpoint_record_value(record, 4), 4))
            self.assertEqual(len(version_id), 32)
            self.assertEqual(len(file_id), 16)
        bits = recover.decode_bitmap_pages([bytes([255]) * 512], 4096)
        self.assertEqual(len(bits), 512)
        for index, (key, value, time_ms) in enumerate(entries):
            self.assertTrue(bool(bits[index // 8] & (128 >> (index % 8))))
            rec = recover.validate_protobuf_profile("IndexRecord", value)
            version = recover.StoredVersion.__new__(recover.StoredVersion)
            version.device = key[:32]
            version.seq, version.ordinal = struct.unpack(">QI", key[32:44])
            version.time_ms = time_ms
            version.original_record = rec.bytes(1)
            version.parse_record(master_key=master)
            self.assertEqual(version.path, "fixtures/golden-directory")
            self.assertEqual((version.device, version.seq, version.ordinal, version.time_ms), (device, 2, index, 4))

    def test_bitmap_length_order_and_padding(self):
        full = bytes(1048576)
        last = bytes([128])
        self.assertEqual(recover.decode_bitmap_pages([full, last], 1048576 * 8 + 1)[-1], 128)
        self.assertEqual(recover.decode_bitmap_pages([], 0), b"")
        for pages, n in (([full], 1048576 * 8 + 1), ([last, full], 1048576 * 8 + 1),
                         ([last], 0), ([last + b"x"], 1), ([bytes([1])], 1)):
            with self.assertRaises(recover.FormatError):
                recover.decode_bitmap_pages(pages, n)

    def test_chain_links_require_each_cut_and_signer_set(self):
        def scalar(tag, value):
            return varint(tag * 8) + varint(value)

        def typed(value):
            return scalar(1, 1) + bytes_field(2, value)

        a_key = recover.Ed25519PrivateKey.from_private_bytes(bytes([21]) * 32)
        b_key = recover.Ed25519PrivateKey.from_private_bytes(bytes([22]) * 32)
        a, b = a_key.public_key().public_bytes_raw(), b_key.public_key().public_bytes_raw()
        vault, genesis = bytes([1]) * 16, bytes([2]) * 32
        checkpoint = (bytes_field(1, a) + scalar(2, 1) +
                      bytes_field(3, typed(bytes([3]) * 32)) + scalar(4, 4))
        frontier = bytes_field(1, a) + scalar(2, 1) + bytes_field(3, typed(genesis))

        def make(previous, height, signers, time):
            config = recover.anchor_configuration_digest(vault, sorted(signers))
            # A later candidate lists only what moved past its predecessor: nothing here.
            listed = b"" if height > 1 else (
                bytes_field(6, frontier) + bytes_field(
                    7, bytes_field(1, a) + scalar(2, 1) + scalar(3, 1) + bytes_field(4, typed(genesis))))
            wire = (scalar(1, 1) + bytes_field(2, vault) + bytes_field(3, typed(previous)) +
                    scalar(4, height) + bytes_field(5, checkpoint) + listed +
                    bytes_field(8, typed(config)) + scalar(9, time))
            candidate = recover.parse_anchor_candidate(wire)
            message = (recover.ANCHOR_VOTE.encode() + b"\0" + vault
                       + struct.pack(">I", 1) + previous
                       + struct.pack(">I", 1) + candidate["identity"] + b"\0")
            votes = sorted((key.public_key().public_bytes_raw(),
                            bytes_field(1, typed(candidate["identity"])) + bytes_field(2, typed(previous)) +
                            bytes_field(3, typed(key.sign(message)))) for key in (a_key, b_key)
                           if key.public_key().public_bytes_raw() in signers)
            return candidate, votes, wire

        first, first_votes, first_wire = make(genesis, 1, [a], 10)
        second, second_votes, _ = make(first["identity"], 2, [a, b], 20)
        links = [(first, first_votes, {a: (True, True)}, 10),
                 (second, second_votes, {a: (True, True), b: (True, True)}, 20)]
        head, height, _, signers = recover.verify_anchor_chain_links(vault, a, genesis, 1, links)
        self.assertEqual((head, height, signers), (second["identity"], 2, sorted([a, b])))
        with self.assertRaises(recover.FormatError):
            recover.verify_anchor_chain_links(vault, a, genesis, 1, [links[0], (second, second_votes[:1], links[1][2], 20)])
        with self.assertRaises(recover.FormatError):
            recover.verify_anchor_chain_links(vault, a, genesis, 1, [links[1]])

        from types import SimpleNamespace
        member = (bytes_field(1, a) + bytes_field(2, a) + scalar(4, 3) +
                  bytes_field(10, typed(bytes(32))) + synthetic_admission_bundle_field())
        origin = SimpleNamespace(device=a, seq=1, identity=genesis, epoch=bytes(32),
                                 records=[bytes_field(16, b""), bytes_field(17, member)],
                                 record_commits=[1, 1],
                                 prev=None, listed=[], author_list=[], batch=None, base_anchor=b"",
                                 carries_authority=True, authority_context=(1, None, ()),
                                 authority_listed=(1, None, ()))
        carrier = SimpleNamespace(device=a, seq=2, identity=bytes([9]) * 32, epoch=bytes(32),
                                  records=[bytes_field(113, first_wire), bytes_field(114, first_votes[0][1])],
                                  record_commits=[11, 11],
                                  prev=genesis, listed=[], author_list=[], batch=None, base_anchor=b"")
        store = SimpleNamespace(vault_id=vault, genesis=(vault, a, genesis),
                                genesis_epoch=bytes(32),
                                accepted={(a, 1): origin, (a, 2): carrier},
                                self_admission=lambda member, source, verifier: False)
        self.assertEqual(recover.verify_store_anchor_links(store, [first["identity"]]),
                         (first["identity"], 1, [(a, 1, genesis)], [a]))
        carrier.records.pop()
        with self.assertRaisesRegex(recover.FormatError, "vote carrier is missing"):
            recover.verify_store_anchor_links(store, [first["identity"]])
        carrier.records = [bytes_field(114, first_votes[0][1])]
        with self.assertRaisesRegex(recover.FormatError, "candidate carrier is missing"):
            recover.verify_store_anchor_links(store, [first["identity"]])

    def test_cut_facts_rebuild_membership_and_require_closed_sources(self):
        from types import SimpleNamespace

        def scalar(tag, value):
            return varint(tag * 8) + varint(value)

        def typed(value):
            return scalar(1, 1) + bytes_field(2, value)

        a, b = device_public_key(21), device_public_key(22)
        vault, genesis, second, other = bytes([1]) * 16, bytes([2]) * 32, bytes([3]) * 32, bytes([4]) * 32
        def member(device, sponsor, role):
            return (bytes_field(1, device) + bytes_field(2, sponsor) + scalar(4, role) +
                    bytes_field(10, typed(bytes(32))) + synthetic_admission_bundle_field())
        def source(device, seq, identity, records, times, prev=None, deps=(), batch=None):
            return SimpleNamespace(device=device, seq=seq, identity=identity, epoch=bytes(32),
                                   records=records, record_commits=list(times),
                                   prev=prev, listed=list(deps), author_list=list(deps), batch=batch,
                                   base_anchor=b"")
        first = source(a, 1, genesis, [bytes_field(16, b""), bytes_field(17, member(a, a, 3))], [1, 2])
        admission = source(a, 2, second, [bytes_field(17, member(b, a, 1))], [7], prev=genesis)
        child = source(b, 1, other, [], [], deps=[(a, 2, second)])
        first.carries_authority, first.authority_context = True, (1, None, ())
        admission.carries_authority = True
        admission.authority_context = (2, (a, 1, 1, genesis), ())
        child.carries_authority = False
        child.authority_context = (0, None, ((a, 2, 2, second),))
        # The genesis base cut is empty, so each signed list is the whole context.
        for entry in (first, admission, child):
            entry.authority_listed = entry.authority_context
        store = SimpleNamespace(vault_id=vault, genesis=(vault, a, genesis),
                                genesis_epoch=bytes(32),
                                accepted={(a, 1): first, (a, 2): admission, (b, 1): child},
                                self_admission=lambda member, source, verifier: False)
        def candidate(frontier):
            limits = {author: seq for author, seq, _ in frontier}
            tips = [(a, 2, 2, second)] if limits.get(a, 0) >= 2 else [(a, 1, 1, genesis)]
            return {"vault_id": vault, "frontier": sorted(frontier), "authority_tips": tips}
        self.assertEqual(recover.anchor_cut_facts(store, candidate([(a, 1, genesis)])),
                         ({a: (True, True)}, 2))
        self.assertEqual(recover.anchor_cut_facts(store, candidate([(a, 2, second), (b, 1, other)])),
                         ({a: (True, True), b: (True, True)}, 7))
        archived = {(a, 1): first, (a, 2): admission}
        sparse_store = SimpleNamespace(vault_id=vault, genesis=store.genesis,
                                       genesis_epoch=bytes(32),
                                       accepted={}, self_admission=store.self_admission)
        cut = candidate([(a, 2, second), (b, 1, other)])
        self.assertEqual(recover.anchor_archived_cut_facts(sparse_store, cut, archived)[:2],
                         ({a: (True, True), b: (True, True)}, 7))
        with self.assertRaisesRegex(recover.FormatError, "authority parent is missing"):
            recover.anchor_archived_cut_facts(sparse_store, cut, {(a, 2): admission})
        for frontier in ([(a, 1, genesis), (b, 1, other)], [(a, 2, genesis)], [(b, 1, other)]):
            with self.subTest(frontier=frontier), self.assertRaises(recover.FormatError):
                recover.anchor_cut_facts(store, candidate(frontier))
        admission.batch = (1, 2)
        with self.assertRaisesRegex(recover.FormatError, "checkpoint permission batch is incomplete"):
            recover.anchor_archived_cut_facts(sparse_store, cut, archived)
        with self.assertRaisesRegex(recover.FormatError, "atomic batch"):
            recover.anchor_cut_facts(store, candidate([(a, 2, second)]))
        admission.batch = None
        del store.accepted[(a, 1)]
        with self.assertRaisesRegex(recover.FormatError, "history is incomplete"):
            recover.anchor_cut_facts(store, candidate([(a, 2, second)]))

    def test_compacted_cut_satisfies_dependencies_and_authenticates_boundary(self):
        from types import SimpleNamespace

        a, b = device_public_key(21), device_public_key(22)
        tip = bytes([7]) * 32
        source = SimpleNamespace(device=a, seq=8, prev=tip, listed=[(b, 2, bytes(32))],
                                 author_list=[(b, 2, bytes(32))])
        cut = {a: (7, tip), b: (5, tip)}
        self.assertEqual(recover.replay_source_dependencies({}, [source], cut), (False, False))
        source.prev = bytes(32)
        self.assertEqual(recover.replay_source_dependencies({}, [source], cut), (False, True))
        source.prev = tip
        source.listed = source.author_list = [(b, 6, tip)]
        self.assertEqual(recover.replay_source_dependencies({}, [source], cut), (True, False))

    def test_closed_past_exempts_only_parents_inside_the_cut(self):
        from types import SimpleNamespace

        a, b, c = (device_public_key(i) for i in (21, 22, 23))
        tip, other, parent_hash = (bytes([i]) * 32 for i in (7, 8, 9))
        permission = (c, 1, 2, other)

        def source(device, seq, prev, listed, dependencies=(), identity=bytes(32)):
            past = sorted(listed + ([(device, seq - 1, prev)] if seq > 1 else []))
            return SimpleNamespace(device=device, seq=seq, prev=prev, identity=identity, batch=None,
                                   listed=listed, author_list=past, carries_authority=False,
                                   authority_context=(0, None, tuple(dependencies)))

        parent = source(b, 6, tip, [(c, 4, tip)], [permission], parent_hash)
        accepted = {(b, 6): parent}
        listed = [(b, 6, parent_hash)]
        cut = {a: (7, tip), b: (5, tip), c: (4, tip)}
        honest = source(a, 8, tip, listed + [(c, 4, tip)], [permission])
        no_position = source(a, 8, tip, listed)
        no_tip = source(a, 8, tip, listed + [(c, 4, tip)])
        replay = recover.replay_source_dependencies
        for segment, expected in ((honest, False), (no_position, True), (no_tip, True)):
            # Past the cut the parent is checked in full, inside it not at all.
            self.assertEqual(replay(accepted, [segment], cut), (False, expected))
            self.assertEqual(replay(accepted, [segment], {**cut, b: (6, parent_hash)}), (False, False))
        # Without a cut the refusal waits, since an anchor may cover the parent.
        genesis = source(c, 4, tip, [], [], tip)
        held = {**accepted, (c, 4): genesis, (a, 7): source(a, 7, tip, [], [], tip)}
        self.assertEqual(replay(held, [honest]), (False, False))
        self.assertEqual(replay(held, [no_tip]), (True, False))
        # An earlier admitted cut that ends at the position names its hash.
        lagging = source(a, 8, tip, [(b, 2, other)])
        self.assertEqual(replay({}, [lagging], cut), (False, False))
        self.assertEqual(replay({}, [lagging], cut, {(b, 2): other}), (False, False))
        self.assertEqual(replay({}, [lagging], cut, {(b, 2): tip}), (False, True))
        # One refused segment leaves the rest of the suffix alone.
        no_tip.identity = other
        after = source(a, 9, other, [])
        suffix = {(b, 6): parent, (a, 8): no_tip, (a, 9): after}
        self.assertEqual(recover.replay_anchored_suffix(suffix, [(k, *v) for k, v in cut.items()]),
                         (accepted, {(a, 8), (a, 9)}))

    def test_anchored_suffix_keeps_incomplete_atomic_groups_pending(self):
        from types import SimpleNamespace

        author = device_public_key(21)
        tip, first_hash, second_hash = (bytes([i]) * 32 for i in (7, 8, 9))
        first = SimpleNamespace(device=author, seq=8, prev=tip, identity=first_hash,
                                listed=[], author_list=[], batch=(1, 2),
                                carries_authority=False, authority_context=(0, None, ()))
        second = SimpleNamespace(device=author, seq=9, prev=first_hash, identity=second_hash,
                                 listed=[], author_list=[(author, 8, first_hash)], batch=(2, 2),
                                 carries_authority=False, authority_context=(0, None, ()))
        cut = [(author, 7, tip)]
        self.assertEqual(recover.replay_anchored_suffix({(author, 8): first}, cut),
                         ({}, {(author, 8)}))
        suffix = {(author, 9): second, (author, 8): first}
        self.assertEqual(recover.replay_anchored_suffix(suffix, cut), (suffix, set()))
        second.prev = tip
        with self.assertRaisesRegex(recover.FormatError, "anchored suffix atomic group differs"):
            recover.replay_anchored_suffix(suffix, cut)

    def test_archived_fork_without_vote_positions(self):
        a, b, c = [device_public_key(i) for i in (21, 22, 23)]

        def link(number, seq, voters, revoked=()):
            return {"identity": bytes([number]) * 32, "finalized_epoch_ms": number,
                    "frontier": [(a, seq, bytes(32))], "required_voters": frozenset(voters),
                    "revoked_voters": frozenset(revoked)}

        base = link(1, 1, [a, b, c])
        left = [base, link(2, 4, [a, c])]
        right = [base, link(3, 3, [b])]
        long_right = right + [link(4, 100, [b])]
        for branch in (right, long_right):
            for paths in ([left, branch], [branch, left]):
                self.assertEqual(recover.select_verified_chain(paths), left[-1]["identity"])
            revoked = left + [link(5, 5, [a, c], [b])]
            with self.assertRaisesRegex(recover.FormatError, "revokes"):
                recover.select_verified_chain([branch, revoked])
            for selected in (left[-1], branch[-1]):
                chosen = recover.select_verified_chain([branch, revoked], selected["identity"])
                self.assertEqual(chosen, (revoked if selected == left[-1] else branch)[-1]["identity"])
            with self.assertRaisesRegex(recover.FormatError, "no verified path"):
                recover.select_verified_chain([branch], bytes(32))
        pending = {long_right[-1]["identity"]: {a}}
        self.assertEqual(recover.select_verified_chain([left, long_right], successor_votes=pending),
                         long_right[-1]["identity"])
        with self.assertRaisesRegex(recover.FormatError, "cross-signature"):
            recover.select_verified_chain([left, long_right], left[-1]["identity"], pending)
        cross = right + [link(6, 5, [a, b])]
        with self.assertRaisesRegex(recover.FormatError, "cross-signature"):
            recover.select_verified_chain([left, cross], left[-1]["identity"])
        self.assertEqual(recover.select_verified_chain([left, cross]), cross[-1]["identity"])
        with self.assertRaisesRegex(recover.FormatError, "cross-signatures"):
            recover.select_verified_chain([left + [link(7, 6, [b, c])], cross])

    def test_sibling_revocation_precedes_dormant_rank(self):
        a, b, c = [device_public_key(i) for i in (21, 22, 23)]
        x, y = bytes([1]) * 32, bytes([2]) * 32
        candidates = {
            x: {"identity": x, "finalized_epoch_ms": 4000,
                "frontier": [(a, 3, bytes(32)), (b, 1, bytes(32)), (c, 2, bytes(32))]},
            y: {"identity": y, "finalized_epoch_ms": 1000,
                "frontier": [(a, 1, bytes(32)), (b, 100, bytes(32)), (c, 1, bytes(32))]},
        }
        for reverse in (False, True):
            for reciprocal in ({}, {a: 1, c: 1}):
                branches = [(x, ({a, c}, {b: 1})), (y, ({b}, reciprocal))]
                if reverse:
                    branches.reverse()
                with self.assertRaises(recover.FormatError) as error:
                    recover.check_sibling_revocations(candidates, dict(branches))
                for value in (x.hex(), y.hex(), a.hex(), b.hex(), c.hex(), "4000", "1000"):
                    self.assertIn(value, str(error.exception))
        recover.check_sibling_revocations(candidates, {x: ({a, c}, {}), y: ({b}, {})})

    def test_dormant_replacement_invalidates_only_votes_above_its_cut(self):
        a, b = sorted((device_public_key(21), device_public_key(22)))
        old = {"identity": bytes([1]) * 32, "frontier": [(a, 2, bytes(32)), (b, 1, bytes(32))]}
        new = {"identity": bytes([2]) * 32, "frontier": [(a, 3, bytes(32)), (b, 1, bytes(32))]}
        closed = {b: (b, 1, bytes(32))}
        self.assertTrue(recover.dormant_anchor_replaces(old, {a: 3, b: 2}, new, {a}, closed, {}))
        self.assertFalse(recover.dormant_anchor_replaces(old, {a: 3, b: 1}, new, {a}, closed, {}))
        self.assertFalse(recover.dormant_anchor_replaces(old, {a: 3, b: 2}, new, {a, b}, closed, {}))
        self.assertFalse(recover.dormant_anchor_replaces(old, {a: 3, b: 2}, new, {a}, {}, {}))
        new["frontier"] = [(a, 1, bytes(32)), (b, 1, bytes(32))]
        self.assertFalse(recover.dormant_anchor_replaces(old, {a: 3, b: 2}, new, {a}, closed, {}))

    def test_return_reenters_required_signers(self):
        from types import SimpleNamespace
        a, b = sorted((device_public_key(21), device_public_key(22)))
        old_hash, closed_hash, active_hash = bytes([3]) * 32, bytes([4]) * 32, bytes([5]) * 32
        typed = lambda value: varint(8) + varint(1) + bytes_field(2, value)
        position = bytes_field(1, b) + varint(16) + varint(1) + bytes_field(3, typed(old_hash))
        dormant = recover.Message(bytes_field(1, position)
                                  + varint(16) + varint(1) + varint(24) + varint(1)
                                  + varint(32) + varint(90 * recover.DAY_MS))
        declaration = SimpleNamespace(tag=19, device=b, seq=2, value=dormant,
                                      reference=lambda: (b, 2, closed_hash))
        active = SimpleNamespace(tag=20, device=b, seq=3,
                                 source=SimpleNamespace(prev=closed_hash))
        roles = {a: recover.Message(varint(4 << 3) + varint(3)),
                 b: recover.Message(varint(4 << 3) + varint(1))}
        authority = SimpleNamespace(order=[declaration], members=roles, cutoffs={},
                                    authorized=lambda device, seq: True,
                                    management_at=lambda event: True,
                                    store=SimpleNamespace(accepted={(b, 1): SimpleNamespace(identity=old_hash, time_ms=1)}))
        before = [(a, 1, bytes([6]) * 32), (b, 2, closed_hash)]
        after = [(a, 1, bytes([6]) * 32), (b, 3, active_hash)]
        self.assertEqual(recover.anchor_dormant_positions(authority, before), {b: (b, 2, closed_hash)})
        old_members = recover.anchor_membership_facts(authority, before)
        authority.order.append(active)
        new_members = recover.anchor_membership_facts(authority, after)
        self.assertEqual(recover.anchor_required_signers([a], old_members, new_members), ([a, b], [a, b]))

    def test_required_signers_follow_verified_membership_cuts(self):
        from types import SimpleNamespace

        a, b, c, reader = (bytes([n]) * 32 for n in (1, 2, 3, 4))
        authority = SimpleNamespace(members={a: recover.Message(varint(4 << 3) + b"\x03"),
                                             reader: recover.Message(varint(4 << 3) + b"\x02"),
                                             b: recover.Message(varint(4 << 3) + b"\x01")},
                                    cutoffs={b: 1})
        self.assertEqual(recover.anchor_membership_facts(authority),
                         {a: (True, True), b: (False, True), reader: (True, False)})
        previous = {a: (True, True), b: (True, True), reader: (True, False)}
        self.assertEqual(recover.anchor_required_signers([a, b], previous, previous), ([a, b], [a, b]))
        cut = {a: (True, True), b: (False, True), c: (True, True), reader: (True, False)}
        self.assertEqual(recover.anchor_required_signers([a, b], previous, cut), ([a, c], [a, c]))
        cut[b] = (True, False)
        self.assertEqual(recover.anchor_required_signers([a, b], previous, cut), ([a, b, c], [a, c]))
        for invalid in ([a], [b, a], []):
            with self.assertRaises(recover.FormatError):
                recover.anchor_required_signers(invalid, previous, cut)
        with self.assertRaises(recover.FormatError):
            recover.anchor_required_signers([a, b], previous, {})
        with self.assertRaises(recover.FormatError):
            recover.anchor_required_signers([a], {"x" * 32: (True, True)}, {a: (True, True)})

    def test_candidate_identity_and_independent_vote_signature(self):
        def scalar(tag, value):
            return varint(tag * 8) + varint(value)

        def typed(value):
            return scalar(1, 1) + bytes_field(2, value)

        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([21]) * 32)
        author = signer.public_key().public_bytes_raw()
        vault, previous = bytes([1]) * 16, bytes([2]) * 32
        manifest = (bytes_field(1, author) + scalar(2, 1) +
                    bytes_field(3, typed(bytes([3]) * 32)) + scalar(4, 4))
        frontier = bytes_field(1, author) + scalar(2, 1) + bytes_field(3, typed(bytes([5]) * 32))
        wire = (scalar(1, 1) + bytes_field(2, vault) + bytes_field(3, typed(previous)) +
                scalar(4, 1) + bytes_field(5, manifest) + bytes_field(6, frontier) +
                bytes_field(8, typed(bytes([6]) * 32)) + scalar(9, 10))
        candidate = recover.parse_anchor_candidate(wire)
        recover.check_core_record(113, recover.Message(wire))
        identity = candidate["identity"]
        vector = json.loads((Path(__file__).resolve().parents[1] / "tests/core/anchor-vectors.json").read_text())
        self.assertEqual(wire.hex(), vector["candidate_hex"])
        self.assertEqual(identity.hex(), vector["candidate_id_hex"])
        self.assertEqual(author.hex(), vector["voter_hex"])
        self.assertEqual(identity, recover.derive_key(recover.ANCHOR_CANDIDATE, wire))
        preimage = (recover.ANCHOR_VOTE.encode() + b"\0" + vault
                    + struct.pack(">I", 1) + previous
                    + struct.pack(">I", 1) + identity + b"\0")
        signature = signer.sign(preimage)
        vote = bytes_field(1, typed(identity)) + bytes_field(2, typed(previous)) + bytes_field(3, typed(signature))
        self.assertEqual(vote.hex(), vector["vote_hex"])
        self.assertEqual(signature.hex(), vector["signature_hex"])
        self.assertTrue(recover.verify_anchor_vote(vote, candidate, author))
        self.assertEqual(recover.authenticate_anchor_vote(vote, vault, author), (identity, previous))
        with self.assertRaisesRegex(recover.FormatError, "anchor vote carrier context missing"):
            recover.check_core_record(114, recover.Message(vote))
        with self.assertRaisesRegex(recover.FormatError, "independently verified store chain"):
            recover.check_core_record(114, recover.Message(vote), author, vault)
        for wrong_author, wrong_vault in ((device_public_key(22), vault), (author, bytes(16))):
            with self.assertRaisesRegex(recover.FormatError, "invalid Ed25519 signature"):
                recover.check_core_record(114, recover.Message(vote), wrong_author, wrong_vault)
        self.assertTrue(recover.verify_anchor_vote_set(candidate, [author], [(author, vote)]))
        second_key = recover.Ed25519PrivateKey.from_private_bytes(bytes([22]) * 32)
        second = second_key.public_key().public_bytes_raw()
        second_vote = (bytes_field(1, typed(identity)) + bytes_field(2, typed(previous)) +
                       bytes_field(3, typed(second_key.sign(preimage))))
        complete = sorted([(author, vote), (second, second_vote)])
        signers = sorted([author, second])
        self.assertTrue(recover.verify_anchor_vote_set(candidate, signers, complete))
        for required, supplied in ((signers, complete[:1]),
                                   (signers, [complete[0], complete[0]]),
                                   (signers, list(reversed(complete))),
                                   (list(reversed(signers)), complete),
                                   ([], [])):
            with self.assertRaises(recover.FormatError):
                recover.verify_anchor_vote_set(candidate, required, supplied)
        configuration = recover.anchor_configuration_digest(vault, [author])
        link_wire = wire.replace(bytes_field(8, typed(bytes([6]) * 32)), bytes_field(8, typed(configuration)), 1)
        link = recover.parse_anchor_candidate(link_wire)
        link_preimage = (recover.ANCHOR_VOTE.encode() + b"\0" + vault
                         + struct.pack(">I", 1) + previous
                         + struct.pack(">I", 1) + link["identity"] + b"\0")
        link_vote = (bytes_field(1, typed(link["identity"])) + bytes_field(2, typed(previous)) +
                     bytes_field(3, typed(signer.sign(link_preimage))))
        votes = [(author, link_vote)]
        prior = [(author, 1, bytes([5]) * 32)]
        self.assertTrue(recover.verify_anchor_link(link, votes, [author], [author], previous, 0, prior, 9, 10))
        for args in ((bytes([8]) * 32, 0, prior, 9, 10),
                     (previous, 1, prior, 9, 10),
                     (previous, 0, [(author, 1, bytes([8]) * 32)], 9, 10),
                     (previous, 0, prior, 11, 10),
                     (previous, 0, prior, 9, 11)):
            with self.assertRaises(recover.FormatError):
                recover.verify_anchor_link(link, votes, [author], [author], *args)
        with self.assertRaises(recover.FormatError):
            recover.verify_anchor_vote(vote, candidate, device_public_key(22))
        with self.assertRaises(recover.FormatError):
            recover.parse_anchor_candidate(wire + varint(99 * 8) + b"\x01")
        with self.assertRaises(recover.FormatError):
            recover.verify_anchor_vote(vote + varint(99 * 8) + b"\x01", candidate, author)

        # An accepted plan needs a declared vote from a signer other than its author.
        def declared_vote(key, declared):
            message = preimage[:-1] + bytes([declared])
            return (bytes_field(1, typed(identity)) + bytes_field(2, typed(previous)) +
                    bytes_field(3, typed(key.sign(message))) + (varint(4 * 8) + b"\x01" if declared else b""))
        accepted = dict(candidate, plans=[(bytes([9]) * 32, 1, author)])
        cases = (
            ([author, second], {author: True, second: False}, False),
            ([author, second], {author: False, second: True}, True),
            ([author], {author: False}, False),
            ([author], {author: True}, True),
        )
        keys = {author: signer, second: second_key}
        for required, declarations, admitted in cases:
            supplied = sorted((who, declared_vote(keys[who], declared))
                              for who, declared in declarations.items())
            if admitted:
                self.assertTrue(recover.verify_anchor_vote_set(accepted, sorted(required), supplied))
            else:
                with self.assertRaisesRegex(recover.FormatError, "survivors verified"):
                    recover.verify_anchor_vote_set(accepted, sorted(required), supplied)
        forged = declared_vote(second_key, False) + varint(4 * 8) + b"\x01"
        with self.assertRaises(recover.FormatError):
            recover.authenticate_anchor_vote(forged, vault, second)

    def test_candidate_plan_list_is_ordered_and_pages_are_not_read(self):
        def scalar(tag, value):
            return varint(tag * 8) + varint(value)

        def typed(value):
            return scalar(1, 1) + bytes_field(2, value)

        author = device_public_key(21)
        vault, previous = bytes([1]) * 16, bytes([2]) * 32
        manifest = (bytes_field(1, author) + scalar(2, 1) +
                    bytes_field(3, typed(bytes([3]) * 32)) + scalar(4, 4))
        frontier = bytes_field(1, author) + scalar(2, 1) + bytes_field(3, typed(bytes([5]) * 32))

        def candidate(plans):
            # A zero scalar is absent on the wire.
            decisions = b"".join(bytes_field(15, bytes_field(1, typed(
                plan if isinstance(plan, bytes) else bytes([plan]) * 32)) +
                                             (scalar(2, verdict) if verdict else b"") +
                                             bytes_field(3, author))
                                 for plan, verdict in plans)
            return (scalar(1, 1) + bytes_field(2, vault) + bytes_field(3, typed(previous)) +
                    # Height 1: the first anchor lists its whole cut, needing no predecessor.
                    scalar(4, 1) + bytes_field(5, manifest) + bytes_field(6, frontier) +
                    bytes_field(8, typed(bytes([6]) * 32)) + scalar(9, 10) + decisions)

        parsed = recover.parse_anchor_candidate(candidate([(1, 1), (2, 2), (9, 1)]))
        self.assertEqual(parsed["plans"], [(bytes([1]) * 32, 1, author), (bytes([2]) * 32, 2, author),
                                           (bytes([9]) * 32, 1, author)])
        recover.check_core_record(98, recover.Message(candidate([(1, 1), (2, 2)])))
        self.assertEqual(recover.parse_anchor_candidate(candidate([]))["plans"], [])
        for unordered in ([(2, 1), (1, 1)], [(1, 1), (1, 1)], [(3, 1), (2, 2), (4, 1)]):
            with self.assertRaisesRegex(recover.FormatError, "strictly ordered"):
                recover.parse_anchor_candidate(candidate(unordered))
        with self.assertRaisesRegex(recover.FormatError, "invalid anchor plan verdict"):
            recover.parse_anchor_candidate(candidate([(1, 0)]))
        with self.assertRaisesRegex(recover.FormatError, "outside its declared values"):
            recover.parse_anchor_candidate(candidate([(1, 3)]))
        many = [(struct.pack(">H", index) + bytes(30), 2) for index in range(recover.CANDIDATE_MAX_PLANS + 1)]
        self.assertEqual(len(recover.parse_anchor_candidate(candidate(many[:-1]))["plans"]), 512)
        with self.assertRaisesRegex(recover.FormatError, "more than 512 plans"):
            recover.parse_anchor_candidate(candidate(many))


class ReclamationReaderTests(unittest.TestCase):
    VAULT, EPOCH, KEY = bytes([1]) * 16, bytes([2]) * 32, bytes([3]) * 32
    ANCHOR, STORE = bytes([4]) * 32, bytes([5]) * 16

    def pack(self, slot):
        return (bytes([6]) * 32 + struct.pack(">QI", slot, 1) + bytes([slot]) * 32
                + struct.pack(">I", 100 + slot))

    @staticmethod
    def superseded_ref(name):
        kind, parsed = recover.parse_object_name(name)
        if kind == "checkpoint":
            pub, seq, (h, length) = parsed
            return b"\x01" + pub + struct.pack(">QI", seq, 1) + h + struct.pack(">I", length)
        if kind == "checkpoint-data":
            h, length = parsed
            return b"\x02" + struct.pack(">I", 1) + h + struct.pack(">I", length)
        if kind == "recovery":
            h, length = parsed
            return b"\x03" + struct.pack(">I", 1) + h + struct.pack(">I", length)
        raise AssertionError("unexpected superseded kind: " + kind)

    @staticmethod
    def page_list_wire(leaf_count, top_name):
        identity, length = recover.parse_object_name(top_name)[1]
        ref = bytes_field(1, recover._digest_wire(identity)) + uint_field(2, length)
        return uint_field(1, leaf_count) + bytes_field(2, ref)

    def leaf(self, page_kind, entries, store=None, epoch=None, key=None):
        plain = (store or self.STORE) + struct.pack(">I", len(entries)) + b"".join(entries)
        wire = seal_page(page_kind, epoch or self.EPOCH, plain, self.VAULT, key or self.KEY, bytes([7]) * 24)
        return recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire)), wire

    def branch(self, level, children, epoch=None, key=None):
        plain = bytes([level]) + struct.pack(">I", len(children)) + b"".join(page_ref(name) for name in children)
        wire = seal_page(recover.PAGE_KIND_PAGE_LIST_BRANCH, epoch or self.EPOCH, plain,
                         self.VAULT, key or self.KEY, bytes([8]) * 24)
        return recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire)), wire

    def plan_wire(self, *, dead=None, repacked=None, superseded=None,
                  delete_count, delete_bytes, store=None, anchor=None, not_before=12345):
        out = (bytes_field(1, recover._digest_wire(anchor or self.ANCHOR))
               + bytes_field(2, store or self.STORE))
        if dead is not None:
            out += bytes_field(3, self.page_list_wire(*dead))
        if repacked is not None:
            out += bytes_field(4, self.page_list_wire(*repacked))
        if superseded is not None:
            out += bytes_field(5, self.page_list_wire(*superseded))
        return out + uint_field(6, delete_count) + uint_field(7, delete_bytes) + uint_field(8, not_before)

    def keys(self, epoch):
        return self.KEY if epoch == self.EPOCH else None

    def verify(self, plan_inner, pages, used=None, superseded=None):
        plan = recover.parse_reclamation_plan(plan_inner)
        return recover.verify_reclamation_pages(
            plan, self.VAULT, dict(pages), self.keys, 1, used, superseded)

    def test_a_leaf_and_a_tree_list_the_packs_in_page_order(self):
        first, second, third = self.pack(1), self.pack(2), self.pack(3)
        leaf = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [first, second])
        plan1 = self.plan_wire(dead=(1, leaf[0]), delete_count=2, delete_bytes=203)
        self.assertEqual(self.verify(plan1, [leaf]), [first, second])
        other = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [third])
        root = self.branch(1, [leaf[0], other[0]])
        plan2 = self.plan_wire(dead=(2, root[0]), delete_count=3, delete_bytes=306)
        used = set()
        self.assertEqual(self.verify(plan2, [root, leaf, other], used=used), [first, second, third])
        self.assertEqual(used, {root[0], leaf[0], other[0]})
        path = recover.pack_id_object_path(first, 13)
        self.assertEqual(path, recover.sharded_object_name("p", first[:32], 1, first[44:76], 101, 13))

    def test_superseded_paths_are_sorted_and_excluded_from_pack_releases(self):
        checkpoint = recover.sharded_object_name("c", bytes([8]) * 32, 1, bytes([9]) * 32, 200, 13)
        data = recover._checkpoint_data_name(bytes([10]) * 32, recover.PAGE_OVERHEAD_BYTES + 30)
        low = self.leaf(recover.PAGE_KIND_SUPERSEDED_OBJECTS, [self.superseded_ref(checkpoint)])
        high = self.leaf(recover.PAGE_KIND_SUPERSEDED_OBJECTS, [self.superseded_ref(data)])
        pack = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1)])
        for children in ([low[0], high[0]], [high[0], low[0]], [low[0], low[0]]):
            branch = self.branch(1, children)
            plan = self.plan_wire(dead=(1, pack[0]), superseded=(2, branch[0]),
                                  delete_count=3, delete_bytes=101 + 200 + recover.PAGE_OVERHEAD_BYTES + 30)
            names = []
            def verify():
                return self.verify(plan, [branch, low, high, pack], superseded=names)
            if children == [low[0], high[0]]:
                self.assertEqual(verify(), [self.pack(1)])
                self.assertEqual([kind for kind, _ in names], ["checkpoint", "checkpoint-data"])
            else:
                with self.assertRaisesRegex(recover.FormatError, "unsorted"):
                    verify()

    def test_a_missing_page_is_not_a_format_error_and_a_defect_is(self):
        leaf = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1)])
        other = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(2)])
        root = self.branch(1, [leaf[0], other[0]])
        plan = self.plan_wire(dead=(2, root[0]), delete_count=2, delete_bytes=203)
        with self.assertRaises(KeyError):
            self.verify(plan, [root, leaf])
        # Entries out of order across leaves, a repeated pack, another store, and wrong page kind are refused.
        late = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(5)])
        early = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(4)])
        unordered = self.branch(1, [late[0], early[0]])
        with self.assertRaisesRegex(recover.FormatError, "unsorted"):
            self.verify(self.plan_wire(dead=(2, unordered[0]), delete_count=2, delete_bytes=209),
                        [unordered, late, early])
        dup = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1), self.pack(1)])
        with self.assertRaisesRegex(recover.FormatError, "unsorted"):
            self.verify(self.plan_wire(dead=(1, dup[0]), delete_count=2, delete_bytes=202), [dup])
        with self.assertRaisesRegex(recover.FormatError, "another store"):
            self.verify(self.plan_wire(dead=(1, leaf[0]), delete_count=1, delete_bytes=101,
                                       store=bytes([9]) * 16), [leaf])
        wrong_kind = self.leaf(recover.PAGE_KIND_REPACKED_PACKS, [self.pack(1)])
        with self.assertRaisesRegex(recover.FormatError, "unexpected CFSPAGE kind"):
            self.verify(self.plan_wire(dead=(1, wrong_kind[0]), delete_count=1, delete_bytes=101), [wrong_kind])

    def test_plan_cannot_supersede_a_page_of_its_own_proof(self):
        dead = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1)])
        superseded = self.leaf(recover.PAGE_KIND_SUPERSEDED_OBJECTS, [self.superseded_ref(dead[0])])
        plan = self.plan_wire(dead=(1, dead[0]), superseded=(1, superseded[0]),
                              delete_count=2, delete_bytes=101 + len(dead[1]))
        with self.assertRaisesRegex(recover.FormatError, "supersedes a page of its own proof"):
            self.verify(plan, [dead, superseded])

    def test_valid_plan_page_under_a_different_name_is_refused(self):
        dead = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1)])
        replacement = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(2)])
        plan = self.plan_wire(dead=(1, dead[0]), delete_count=1, delete_bytes=101)
        with self.assertRaisesRegex(recover.FormatError, "differs from its name"):
            self.verify(plan, [(dead[0], replacement[1])])

    def test_plan_root_refuses_empty_repeated_unordered_and_wrong_sections(self):
        # Empty plan (no page lists) is rejected.
        with self.assertRaisesRegex(recover.FormatError, "no page lists"):
            recover.parse_reclamation_plan(self.plan_wire(delete_count=1, delete_bytes=101))
        # Same pack appearing in both dead_packs and repacked_packs is rejected.
        p1 = self.pack(1)
        dead = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [p1])
        repacked_entry = p1 + struct.pack(">II", 1, 1) + bytes([9]) * 32 + self.pack(8)
        repacked = self.leaf(recover.PAGE_KIND_REPACKED_PACKS, [repacked_entry])
        plan = self.plan_wire(dead=(1, dead[0]), repacked=(1, repacked[0]),
                              delete_count=2, delete_bytes=202)
        with self.assertRaisesRegex(recover.FormatError, "more than one plan section"):
            self.verify(plan, [dead, repacked])
        # Wrong totals are rejected.
        bad_total = self.plan_wire(dead=(1, dead[0]), delete_count=1, delete_bytes=999)
        with self.assertRaisesRegex(recover.FormatError, "totals differ"):
            self.verify(bad_total, [dead])

    def test_repacked_leaf_follows_the_dead_packs(self):
        unit = struct.pack(">I", 1) + bytes([9]) * 32 + self.pack(8)
        repacked = self.pack(1) + struct.pack(">I", 1) + unit
        dead = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(2)])
        rewritten = self.leaf(recover.PAGE_KIND_REPACKED_PACKS, [repacked])
        plan = self.plan_wire(dead=(1, dead[0]), repacked=(1, rewritten[0]),
                              delete_count=2, delete_bytes=102 + 101)
        self.assertEqual(self.verify(plan, [dead, rewritten]), [self.pack(2), self.pack(1)])

    def test_a_page_that_does_not_authenticate_is_refused(self):
        _, wire = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [self.pack(1)])
        flipped = wire[:-1] + bytes([wire[-1] ^ 1])
        moved = wire[:20] + bytes([wire[20] ^ 1]) + wire[21:]
        for bad in (flipped, moved, wire[:60], b"X" + wire[1:]):
            with self.assertRaises(recover.FormatError):
                recover.open_cfspage(bad, self.VAULT, recover.PAGE_KIND_DEAD_PACKS, self.keys)
        with self.assertRaisesRegex(recover.FormatError, "is unavailable"):
            recover.open_cfspage(wire, self.VAULT, recover.PAGE_KIND_DEAD_PACKS, lambda epoch: None)
        with self.assertRaises(recover.FormatError):
            recover.open_cfspage(wire, bytes([8]) * 16, recover.PAGE_KIND_DEAD_PACKS, self.keys)

    def test_a_plan_record_names_its_identity_and_pages(self):
        name = recover._checkpoint_data_name(bytes([7]) * 32, recover.PAGE_OVERHEAD_BYTES + 99)
        plan = self.plan_wire(dead=(1, name), delete_count=2, delete_bytes=203, not_before=12345)
        parsed = recover.parse_reclamation_plan(plan)
        self.assertEqual(parsed["identity"], recover.derive_key(recover.RECLAMATION_PLAN, plan))
        self.assertEqual((parsed["previous_anchor"], parsed["store"], parsed["dead_packs"]["top"]),
                         (self.ANCHOR, self.STORE, name))
        self.assertEqual((parsed["delete_count"], parsed["delete_bytes"], parsed["not_before_epoch_ms"]),
                         (2, 203, 12345))

    def test_archived_plan_record_cannot_replace_missing_fence_pages(self):
        pack = self.pack(1)
        store = recover.Store.__new__(recover.Store)
        store.accepted = {}
        store.vault_id = self.VAULT
        store.hash_shard_chars = 1
        store.sequence_shard_digits = 13
        store.epoch_keys = {self.EPOCH: self.KEY}
        store.partial_reasons = []
        # Encrypt the fixture pages under the same derived index key used by Store.
        index_key = recover.derive_key(recover.INDEX_KEY, self.KEY)
        leaf = self.leaf(recover.PAGE_KIND_DEAD_PACKS, [pack], key=index_key)
        released_object = recover._checkpoint_data_name(bytes([19]) * 32, recover.PAGE_OVERHEAD_BYTES + 72)
        metadata = self.leaf(recover.PAGE_KIND_SUPERSEDED_OBJECTS,
                             [self.superseded_ref(released_object)], key=index_key)
        plan_inner = self.plan_wire(dead=(1, leaf[0]), superseded=(1, metadata[0]),
                                    delete_count=2, delete_bytes=101 + recover.PAGE_OVERHEAD_BYTES + 72)
        raw = bytes_field(115, plan_inner)
        identity = recover.parse_reclamation_plan(plan_inner)["identity"]
        admitted = bytes([12]) * 32
        candidates = {admitted: {"previous_anchor": self.ANCHOR, "plans": [(identity, 1, bytes([13]) * 32)]}}
        # This fixture exercises archived pages with no post-anchor sources.
        from types import SimpleNamespace
        authority = SimpleNamespace(can_write_at=lambda *_: False)
        with self.assertRaisesRegex(recover.FormatError, "predecessor reclamation plan"):
            store.verify_reclamation_plans(candidates, dict([leaf]), set(),
                                           anchor_chain=[admitted], archived_records=[raw], authority=authority)
        released_metadata = set()
        self.assertEqual(store.verify_reclamation_plans(
            candidates, dict([leaf, metadata]), set(), anchor_chain=[admitted],
            archived_records=[raw], authority=authority, released_metadata=released_metadata),
            {recover.pack_id_object_path(pack, 13)})
        self.assertEqual(released_metadata, {released_object})
        candidates[admitted]["plans"] = [(identity, 2, bytes([13]) * 32)]
        released_metadata.clear()
        self.assertEqual(store.verify_reclamation_plans(
            candidates, dict([leaf, metadata]), set(), anchor_chain=[admitted],
            archived_records=[raw], authority=authority, released_metadata=released_metadata), set())
        self.assertEqual(released_metadata, set())

    def candidates(self, readable_older=True):
        from types import SimpleNamespace
        def version(identity, time_ms, device, seq, units):
            content = SimpleNamespace(units=[SimpleNamespace(id=unit) for unit in units])
            return SimpleNamespace(id=bytes([identity]) * 32, time_ms=time_ms, device=device, seq=seq,
                                   ordinal=0, is_tombstone=False, content=content)
        readable = version(1, 100, b"a", 1, [bytes([10]) * 32])
        expired = version(2, 900, b"b", 1, [bytes([20]) * 32])
        return readable, expired

    def test_an_expired_version_is_never_preferred_over_a_readable_one(self):
        readable, expired = self.candidates()
        store = recover.Store.__new__(recover.Store)
        released = recover.pack_id_object_path(self.pack(1), 13)
        other = recover.pack_id_object_path(self.pack(2), 13)
        store.released_paths = {released}
        # No pack is present under this root.
        store.cas = recover.StoreCas(os.path.join(os.path.dirname(__file__), "no-such-store"))
        store.cas.released_paths = store.released_paths
        store.cas.locations.update({
            bytes([10]) * 32: [(other, 0, 1, b"", 1)],
            # Located only in a released pack.
            bytes([20]) * 32: [(released, 0, 1, b"", 1)]})
        self.assertFalse(store.version_expired(readable))
        self.assertTrue(store.version_expired(expired))
        # Located in a released pack and in another: readable. Unlocated: readable.
        store.cas.locations[bytes([20]) * 32].append((other, 0, 1, b"", 1))
        self.assertFalse(store.version_expired(expired))
        store.cas.locations.pop(bytes([20]) * 32)
        self.assertFalse(store.version_expired(expired))
        store.cas.locations[bytes([20]) * 32] = [(released, 0, 1, b"", 1)]
        # The later and newer version loses, in either order and whatever the causal order.
        later = lambda earlier, later: (earlier.device, later.device) == (b"a", b"b")
        for candidates in ([readable, expired], [expired, readable]):
            self.assertIs(recover.select_current(candidates, later, store.version_expired), readable)
        # Without the rule, or among versions that are all expired, the usual order decides.
        self.assertIs(recover.select_current([readable, expired], later), expired)
        both = lambda version: True
        self.assertIs(recover.select_current([readable, expired], later, both), expired)
        self.assertIs(recover.select_current([readable, expired], lambda a, b: False, both), expired)
        self.assertIsNone(store.read(expired))


class UnsupportedVersionTests(unittest.TestCase):
    def test_reader_ceiling_does_not_change_original_rules(self):
        from unittest.mock import patch
        with patch.object(recover, "FORMAT", 2):
            recover.require_wire_format(1, "original")
            with self.assertRaises(recover.UnsupportedVersion):
                recover.require_wire_format(2, "unimplemented")
            with self.assertRaises(recover.FormatError):
                recover.require_wire_format(0, "original")

    def test_signed_stop_notice_needs_historical_voter(self):
        key = recover.Ed25519PrivateKey.generate()
        author = key.public_key().public_bytes_raw()
        vault, anchor = b"v" * 16, b"h" * 32
        # Format-1 184-byte CFSSTOP\n notice (FORMAT.md §6.5).
        body = (b"CFSSTOP\n"
                + struct.pack(">I", 1) + vault + struct.pack(">I", 1) + author + struct.pack(">QII", 1, 1, 40)
                + struct.pack(">I", 1) + anchor + struct.pack(">I", 2))
        wire = body + key.sign(body)
        self.assertEqual(len(wire), 184)

        def parse(raw):
            name = "u/b3-" + recover.base32(recover.blake3_hash(raw)) + "-000000b8"
            return recover.parse_stop_notice(name, raw, vault)

        notices = [parse(wire)]
        self.assertIsNotNone(notices[0])
        # Bad signature is skipped cleanly (anti-poisoning).
        self.assertIsNone(parse(wire[:-1] + bytes([wire[-1] ^ 1])))
        # Height above verified anchor chain, mismatched candidate, ordinary anchor (upgrade=0),
        # or mismatched required_format are all silently skipped!
        recover.check_stop_notices(notices, [], {}, {})
        recover.check_stop_notices(notices, [], {}, {}, skip_nonvoter=True)
        recover.check_stop_notices(notices, [b"x" * 32], {b"x" * 32: {author}}, {b"x" * 32: 2}, skip_nonvoter=True)
        recover.check_stop_notices(notices, [anchor], {anchor: {author}}, {anchor: 0})
        recover.check_stop_notices(notices, [anchor], {anchor: {author}}, {})
        recover.check_stop_notices(notices, [anchor], {anchor: {author}}, {anchor: 3})
        with self.assertRaisesRegex(recover.FormatError, "did not vote"):
            recover.check_stop_notices(notices, [anchor], {anchor: set()}, {anchor: 2})
        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
            recover.check_stop_notices(notices, [anchor], {anchor: {author}}, {anchor: 2})
        actual = bytes([99]) * 32
        recover.check_stop_notices(notices, [anchor], {anchor: {actual}}, {anchor: 2}, skip_nonvoter=True)
        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
            recover.check_stop_notices(notices + [(1, anchor, actual, 2)], [anchor],
                                       {anchor: {actual}}, {anchor: 2}, skip_nonvoter=True)

    def test_signed_segment_and_manifest_formats(self):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
        for magic, reader in (
                (recover.SEGMENT_MAGIC, lambda wire: recover.open_core_segment(wire, {})),
                (b"CFSCMAN\n", lambda wire: recover.open_checkpoint_manifest(wire, bytes(32)))):
            with self.subTest(magic=magic):
                header = bytearray(144)
                header[:8] = magic
                struct.pack_into(">I", header, 8, 2)
                header[12:28] = bytes([1]) * 16
                struct.pack_into(">I", header, 28, 1)
                header[32:64] = signer.public_key().public_bytes_raw()
                struct.pack_into(">QIII", header, 64, 1, 1, 40, 1)
                struct.pack_into(">I", header, 116, 1)
                wire = bytes(header) + signer.sign(bytes(header))
                with self.assertRaises(recover.UnsupportedVersion):
                    reader(wire)
                with self.assertRaises(recover.FormatError) as error:
                    reader(wire[:-1] + bytes([wire[-1] ^ 1]))
                self.assertNotIsInstance(error.exception, recover.UnsupportedVersion)

    def test_signed_recovery_envelope_version(self):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
        pub = signer.public_key().public_bytes_raw()
        prefix = b"CFSRCVR\n" + struct.pack(">I", 2) + bytes([1]) * 16 + struct.pack(">I", 1) + pub + struct.pack(">QII", 1, 1, 0)
        wire = prefix + signer.sign(prefix)
        with self.assertRaisesRegex(recover.UnsupportedVersion, "recovery object format 2"):
            recover.parse_recovery_envelope(wire)

    def test_anchor_candidate_format(self):
        for new_fields in (b"", uint_field(100, 1)):
            with self.subTest(new_fields=new_fields):
                with self.assertRaisesRegex(recover.UnsupportedVersion, "anchor candidate format 2"):
                    recover.parse_anchor_candidate(uint_field(1, 2) + new_fields)

    def test_binary_container_versions(self):
        for magic, size, reader in (
                (b"CFSSCTR\n", 12, lambda wire: recover.container_segments(wire, sealed=True)),
                (b"CFSPAGE\n", recover.PAGE_OVERHEAD_BYTES, lambda wire: recover.peek_cfspage_header(wire)),
                (b"CFSPAGE\n", 20, lambda wire: recover.peek_cfspage_header(wire))):
            with self.subTest(magic=magic, size=size):
                with self.assertRaises(recover.UnsupportedVersion):
                    reader(magic + struct.pack(">I", 2) + bytes(size - 12))
                with self.assertRaises(recover.FormatError) as error:
                    reader(magic + bytes(size - 8))
                self.assertNotIsInstance(error.exception, recover.UnsupportedVersion)

    def test_cfspage_44_byte_header_and_aead_algorithm(self):
        vault, epoch, key = bytes([3]) * 16, bytes([5]) * 32, bytes([7]) * 32
        wire = seal_page(recover.PAGE_KIND_COMPACTED_PACK_DATA, epoch, b"body", vault, key)
        self.assertEqual(len(wire), recover.PAGE_OVERHEAD_BYTES + 4)
        self.assertEqual(recover.PAGE_OVERHEAD_BYTES, 116)
        self.assertEqual(recover.ADMISSION_HEADROOM_BYTES, 4036)
        self.assertEqual(recover.CONTRIBUTION_ADMISSION_MAX_BYTES, 8_384_451)
        opened_epoch, plain = recover.open_cfspage(
            wire, vault, recover.PAGE_KIND_COMPACTED_PACK_DATA, key)
        self.assertEqual((opened_epoch, plain), (epoch, b"body"))
        # Zero aead_alg -> FormatError (not UnsupportedVersion); > 1 -> UnsupportedVersion
        zero_aead = wire[:68] + struct.pack(">I", 0) + wire[72:]
        with self.assertRaises(recover.FormatError) as err:
            recover.peek_cfspage_header(zero_aead)
        self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)
        future_aead = wire[:68] + struct.pack(">I", 2) + wire[72:]
        with self.assertRaises(recover.UnsupportedVersion):
            recover.peek_cfspage_header(future_aead)
        # Future epoch_hash_alg -> UnsupportedVersion; future kind -> UnsupportedVersion
        with self.assertRaises(recover.UnsupportedVersion):
            recover.peek_cfspage_header(wire[:32] + struct.pack(">I", 2) + wire[36:])
        with self.assertRaises(recover.UnsupportedVersion):
            recover.peek_cfspage_header(wire[:72] + struct.pack(">I", 99) + wire[76:])

    def test_store_descriptor_versions(self):
        descriptor = dict(format="cipherfs-store", version=1,
                          name_encoding="base32-crockford", vault_id="0" * 26,
                          sequence_shard_chars=13, hash_shard_chars=1)
        for field in ("version",):
            with self.subTest(field=field):
                with self.assertRaises(recover.UnsupportedVersion):
                    recover.parse_store_descriptor(json.dumps(dict(descriptor, **{field: 2})))
                with self.assertRaises(recover.FormatError) as error:
                    recover.parse_store_descriptor(json.dumps(dict(descriptor, **{field: True})))
                self.assertNotIsInstance(error.exception, recover.UnsupportedVersion)

    def test_reclamation_plan_requires_canonical_body(self):
        digest_msg = uint_field(1, 1) + bytes_field(2, bytes([3]) * 32)
        page_ref_msg = bytes_field(1, digest_msg) + uint_field(2, recover.PAGE_OVERHEAD_BYTES + 4)
        page_list_msg = uint_field(1, 1) + bytes_field(2, page_ref_msg)
        prev_anchor = uint_field(1, 1) + bytes_field(2, bytes([1]) * 32)
        plan_inner = (
            bytes_field(1, prev_anchor)
            + bytes_field(2, bytes([2]) * 16)
            + bytes_field(3, page_list_msg)
            + uint_field(6, 5)
            + uint_field(7, 6)
            + uint_field(8, 7)
        )
        parsed = recover.parse_reclamation_plan(plan_inner)
        self.assertEqual(parsed["delete_count"], 5)
        with self.assertRaises(recover.FormatError):
            recover.parse_reclamation_plan(plan_inner + uint_field(127, 1))
        for msg_name, unknown_tag in (("SealedBox", 99), ("SegmentPayload", 99)):
            with self.subTest(msg_name=msg_name, unknown_tag=unknown_tag):
                with self.assertRaisesRegex(recover.FormatError, "unknown protobuf field"):
                    recover.validate_protobuf_profile(msg_name, bytes_field(unknown_tag, b"x"))


class Format1RethinkTests(unittest.TestCase):
    """Focused unit tests for Format-1 finalization rules (Workstream 3)."""

    def test_checkpoint_attestation_is_38_byte_manifest_hash_only(self):
        author = device_public_key(11)
        manifest_hash = bytes([0xab]) * 32
        attestation_inner = bytes_field(1, uint_field(1, 1) + bytes_field(2, manifest_hash))
        self.assertEqual(len(attestation_inner), 38)
        record = bytes_field(112, attestation_inner)
        parsed = recover.parse_checkpoint_attestation(record, author)
        self.assertEqual(parsed, {"manifest_hash": manifest_hash, "author": author})
        # Extra open unknown fields are allowed by Tier 1; invalid digest is rejected.
        bad = bytes_field(112, bytes_field(1, uint_field(1, 1) + bytes_field(2, b"short")))
        with self.assertRaises(recover.FormatError):
            recover.parse_checkpoint_attestation(bad, author)

    def test_sync_position_deterministic_base_anchor_expansion(self):
        a, b, c = (device_public_key(n) for n in (1, 2, 3))
        genesis_hash = bytes([0x11]) * 32
        anchor_hash = bytes([0x22]) * 32
        recover.register_genesis_anchor(genesis_hash, a)
        recover.ANCHOR_CUTS[anchor_hash] = ([(a, 5, bytes([1]) * 32), (b, 3, bytes([2]) * 32)], [])
        try:
            # rest_at_base=True with genesis_hash -> genesis author defaults to 1, others 0
            plist_msg = recover.Message(uint_field(1, 1) + bytes_field(2, bytes_field(1, b) + uint_field(2, 4)))
            plist = recover.parse_position_list(plist_msg)
            self.assertEqual(
                recover.expand_position_list(plist, genesis_hash),
                {a: 1, b: 4},
            )
            # rest_at_base=True with anchor_hash -> unlisted authors default to base cut seq, explicit 0 clears
            override_zero = bytes_field(1, a)  # sequence omitted = 0
            override_c = bytes_field(1, c) + uint_field(2, 2)
            entries_sorted = b"".join(
                bytes_field(2, wire) for _, wire in sorted([(a, override_zero), (c, override_c)]))
            plist2 = recover.parse_position_list(recover.Message(uint_field(1, 1) + entries_sorted))
            self.assertEqual(
                recover.expand_position_list(plist2, anchor_hash),
                {b: 3, c: 2},
            )
            # rest_at_base=False -> unlisted authors default to 0
            plist3 = recover.parse_position_list(recover.Message(bytes_field(2, bytes_field(1, b) + uint_field(2, 7))))
            self.assertEqual(
                recover.expand_position_list(plist3, anchor_hash),
                {b: 7},
            )
        finally:
            recover.ANCHOR_CUTS.pop(anchor_hash, None)

    def test_exact_one_store_marker_and_unsupported_r_precedence(self):
        import tempfile
        vault_id = bytes([0x44]) * 16
        descriptor = json.dumps({
            "format": "cipherfs-store", "version": 1,
            "vault_id": recover.base32(vault_id),
            "name_encoding": "base32-crockford",
            "sequence_shard_chars": 13, "hash_shard_chars": 1,
        }).encode()
        key = bytes([0x55]) * 32

        # All-zero StoreId rejected by parse_object_name
        with self.assertRaises(recover.FormatError):
            recover.parse_object_name("s/" + recover.base32(bytes(16)))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cipherfs-store.json").write_bytes(descriptor)
            # 0 markers -> rejected
            with self.assertRaisesRegex(recover.FormatError, "exactly one store identity marker"):
                recover.Store(str(root), key)
            # 2 markers -> rejected
            (root / "s").mkdir()
            (root / "s" / recover.base32(bytes([1]) * 16)).write_bytes(b"")
            (root / "s" / recover.base32(bytes([2]) * 16)).write_bytes(b"")
            with self.assertRaisesRegex(recover.FormatError, "exactly one store identity marker"):
                recover.Store(str(root), key)
            # Non-empty marker -> rejected
            (root / "s" / recover.base32(bytes([2]) * 16)).unlink()
            (root / "s" / recover.base32(bytes([1]) * 16)).write_bytes(b"x")
            with self.assertRaisesRegex(recover.FormatError, "must be empty"):
                recover.Store(str(root), key)
            # Exact one empty marker + format-2 recovery object -> UnsupportedVersion (NOT RecoveryPartial!)
            (root / "s" / recover.base32(bytes([1]) * 16)).write_bytes(b"")
            signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
            pub = signer.public_key().public_bytes_raw()
            prefix = b"CFSRCVR\n" + struct.pack(">I", 2) + vault_id + struct.pack(">I", 1) + pub + struct.pack(">QII", 1, 1, 0)
            r_wire = prefix + signer.sign(prefix)
            r_hash = recover.base32(recover.blake3_hash(r_wire))
            r_path = root / "r" / r_hash[:1] / f"b3-{r_hash}-{len(r_wire):08x}"
            r_path.parent.mkdir(parents=True, exist_ok=True)
            r_path.write_bytes(r_wire)
            with self.assertRaises(recover.UnsupportedVersion):
                recover.Store(str(root), key)

    def test_multi_store_physically_present_released_pack_remains_readable(self):
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = device_public_key(12)
            unit_id = bytes([0x33]) * 32
            pack_bytes = b"authenticated-extent"
            pack_hash = recover.blake3_hash(pack_bytes)
            rel_path = recover.sharded_object_name("p", owner, 1, pack_hash, len(pack_bytes), 13)
            full_path = root / rel_path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_bytes(pack_bytes)

            cas = recover.StoreCas(str(root), 13)
            cas.locations[unit_id] = [(rel_path, 0, len(pack_bytes), pack_hash, len(pack_bytes), (1, bytes(32), bytes(16)))]
            cas.released_paths = {rel_path}

            store = recover.Store.__new__(recover.Store)
            store.cas = cas
            store.released_paths = {rel_path}
            version = SimpleNamespace(content=SimpleNamespace(units=[SimpleNamespace(id=unit_id)]))

            # Physically present released pack is NOT expired and IS readable!
            self.assertFalse(store.version_expired(version))
            opened = cas.get(unit_id, lambda extent, enc: extent)
            self.assertEqual(opened, pack_bytes)

            # Once physically removed, all candidates are missing AND released -> expired!
            full_path.unlink()
            self.assertTrue(store.version_expired(version))
            self.assertIsNone(cas.get(unit_id, lambda extent, enc: extent))
            self.assertTrue(cas.unit_expired(unit_id))

    @staticmethod
    def _released_unit_store(root, units):
        """A store view over `units`: {unit identity: [(path, size, scheme, released)]}."""
        from types import SimpleNamespace
        cas = recover.StoreCas(str(root), 13)
        for unit_id, copies in units.items():
            cas.locations[unit_id] = [
                (path, 0, size, bytes(32), size, (scheme, bytes(32), bytes(16)))
                for path, size, scheme, _ in copies]
        store = recover.Store.__new__(recover.Store)
        store.cas = cas
        store.released_paths = cas.released_paths = frozenset(
            path for copies in units.values() for path, _, _, released in copies if released)
        # Stand-in units are named by the hash of their stored bytes.
        store.read_unit = lambda body, unit: cas.get(unit.id, named(unit.id))
        content = SimpleNamespace(units=[SimpleNamespace(id=unit_id) for unit_id in units])
        content.size = sum(copies[0][1] if copies else 1 for copies in units.values())
        return store, SimpleNamespace(content=content)

    def _export_failure(self, store, version):
        with self.assertRaises(recover.MissingExportContent) as failure:
            list(store.iter_content(version))
        return str(failure.exception)

    def test_only_a_confirmed_absent_released_pack_expires_content(self):
        import tempfile
        from unittest import mock
        body = b"stored unit"
        unit_id = recover.blake3_hash(body)
        size = len(body)

        def directory(root):
            (root / "a.pack").mkdir()

        def wrong_length(root):
            (root / "a.pack").write_bytes(body + b"!")

        def damaged(root):
            (root / "a.pack").write_bytes(bytes(size))

        def parent_is_a_file(root):
            (root / "p").write_bytes(b"")

        def nothing(root):
            pass

        a, b = "a.pack", "b.pack"
        # (name, copies, physical state, expired, unreadable packs, unsupported schemes)
        cases = (
            ("absent", [(a, size, 1, True)], nothing, True, set(), set()),
            ("every copy absent", [(a, size, 1, True), (b, size, 1, True)], nothing, True, set(), set()),
            ("directory", [(a, size, 1, True)], directory, False, {a}, set()),
            ("absent and directory", [(b, size, 1, True), (a, size, 1, True)], directory, False, {a}, set()),
            ("wrong length", [(a, size, 1, True)], wrong_length, False, {a}, set()),
            ("damaged", [(a, size, 1, True)], damaged, False, {a}, set()),
            ("parent is a file", [("p/a.pack", size, 1, True)], parent_is_a_file, False, {"p/a.pack"}, set()),
            ("unknown scheme", [(a, size, 3, True)], nothing, False, set(), {3}),
            ("absent and unknown scheme", [(a, size, 1, True), (b, size, 3, True)], nothing, False, set(), {3}),
            ("one copy not released", [(a, size, 1, True), (b, size, 1, False)], nothing, False, set(), set()),
            ("no location", [], nothing, False, set(), set()),
        )
        for name, copies, prepare, expired, unreadable, unsupported in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                prepare(Path(tmp))
                store, version = self._released_unit_store(Path(tmp), {unit_id: copies})
                self.assertEqual(self._export_failure(store, version), "content expired" if expired else "")
                self.assertIs(store.version_expired(version), expired)
                self.assertEqual(store.cas.unreadable_packs, unreadable)
                self.assertEqual(store.cas.unsupported_schemes, unsupported)

        with self.subTest(case="input/output error"), tempfile.TemporaryDirectory() as tmp:
            store, version = self._released_unit_store(Path(tmp), {unit_id: [(a, size, 1, True)]})
            with mock.patch("builtins.open", side_effect=OSError(5, "input/output error")):
                self.assertEqual(self._export_failure(store, version), "")
                self.assertFalse(store.version_expired(version))
            self.assertEqual(store.cas.unreadable_packs, {a})

    def test_a_verifiable_released_copy_is_read_past_failed_copies(self):
        import tempfile
        body = b"stored unit"
        unit_id = recover.blake3_hash(body)
        size = len(body)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "directory.pack").mkdir()
            (root / "kept.pack").write_bytes(body)
            store, version = self._released_unit_store(root, {unit_id: [
                ("future.pack", size, 3, False), ("absent.pack", size, 1, False),
                ("directory.pack", size, 1, True), ("kept.pack", size, 1, True)]})
            self.assertEqual(b"".join(store.iter_content(version)), body)
            self.assertFalse(store.version_expired(version))
            # A unit that was read leaves no trace of the copies passed over.
            self.assertEqual(store.cas.unreadable_packs, set())
            self.assertEqual(store.cas.unsupported_schemes, set())

    def test_export_names_expiry_in_any_unit_order_and_stops_at_the_first_unread_unit(self):
        import tempfile
        body = b"stored unit"
        expired = (bytes([1]) * 32, [("absent.pack", 5, 1, True)])
        unreadable = (bytes([2]) * 32, [("directory.pack", 5, 1, True)])
        readable = (recover.blake3_hash(body), [("kept.pack", len(body), 1, False)])
        # (units in file order, reason, units read)
        cases = (
            ([expired, unreadable, readable], "content expired", []),
            ([readable, unreadable, expired], "content expired", []),
            ([unreadable, readable], "", [unreadable[0]]),
            ([readable, unreadable, readable], "", [readable[0], unreadable[0]]),
        )
        for units, reason, wanted in cases:
            with self.subTest(units=[copies[0][0] for _, copies in units]), \
                    tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "directory.pack").mkdir()
                (Path(tmp) / "kept.pack").write_bytes(body)
                store, version = self._released_unit_store(Path(tmp), dict(units))
                version.content.units = [type(version)(id=unit_id) for unit_id, _ in units]
                read_unit, reads = store.read_unit, []

                def counted(content, unit):
                    reads.append(unit.id)
                    return read_unit(content, unit)
                store.read_unit = counted
                self.assertEqual(self._export_failure(store, version), reason)
                self.assertEqual(reads, wanted)

    def test_multi_conflict_heads_and_surviving_ancestors_in_select_identity_versions(self):
        from types import SimpleNamespace
        file_id = bytes([0x77]) * 16
        obj_key = bytes([0x88]) * 16
        compacted_parent = bytes([0x01]) * 32
        ancestor_id = bytes([0x02]) * 32
        head_a_id = bytes([0x03]) * 32
        head_b_id = bytes([0x04]) * 32
        suffix_from_ancestor = bytes([0x05]) * 32
        suffix_from_compacted = bytes([0x06]) * 32

        def ver(vid, parents, seq):
            return SimpleNamespace(
                id=vid, file_id=file_id, object_key=obj_key, namespace_kind=1, entry_kind=1,
                is_directory=False, is_tombstone=False, parents=parents,
                time_ms=seq * 1000, device=bytes([1]) * 32, seq=seq, ordinal=0,
            )

        v_anc = ver(ancestor_id, [compacted_parent], 1)
        v_ha = ver(head_a_id, [ancestor_id], 2)
        v_hb = ver(head_b_id, [ancestor_id], 3)
        v_s1 = ver(suffix_from_ancestor, [ancestor_id], 4)
        v_s2 = ver(suffix_from_compacted, [compacted_parent], 5)

        selected = recover.select_identity_versions(
            [v_anc, v_ha, v_hb, v_s1, v_s2],
            verified_heads={head_a_id, head_b_id},
            verified_ancestors={ancestor_id, head_a_id, head_b_id},
            compacted={compacted_parent: (file_id, 1)},
        )
        self.assertEqual(set(selected), {ancestor_id, head_a_id, head_b_id, suffix_from_ancestor, suffix_from_compacted})


class AuthorListTests(unittest.TestCase):
    """A signed list names only authors past its base anchor's cut."""

    a, b, c = (device_public_key(value) for value in (1, 2, 3))

    @staticmethod
    def h(value):
        return bytes([value]) * 32

    def test_a_list_joins_its_base_cut(self):
        base = sorted([(self.a, 100, self.h(10)), (self.b, 1, self.h(11))])
        self.assertEqual(recover.restore_past(base, [(self.a, 101, self.h(12))]),
                         sorted([(self.a, 101, self.h(12)), (self.b, 1, self.h(11))]))
        self.assertEqual(recover.restore_past([], [(self.c, 4, self.h(13))]), [(self.c, 4, self.h(13))])

    def test_a_list_entry_inside_the_base_cut_or_naming_its_author_is_rejected(self):
        base = [(self.a, 100, self.h(10))]
        for listed in ([(self.a, 100, self.h(10))], [(self.a, 99, self.h(14))]):
            with self.subTest(listed=listed), self.assertRaisesRegex(recover.FormatError, "not past its base cut"):
                recover.restore_past(base, listed)
        with self.assertRaisesRegex(recover.FormatError, "names its own author"):
            recover.restore_past([], [(self.a, 3, self.h(15))], self.a)
        with self.assertRaisesRegex(recover.FormatError, "16384 authors"):
            recover.restore_past([], [None] * (recover.MAX_LISTED_AUTHORS + 1))

    def test_one_position_with_two_hashes_is_a_fork(self):
        with self.assertRaisesRegex(recover.FormatError, "two hashes"):
            recover.merge_past([(self.a, 5, self.h(1))], [(self.a, 5, self.h(2))])

    def test_complete_past_joins_base_list_and_predecessor(self):
        base = self.h(40)
        recover.ANCHOR_CUTS[base] = (sorted([(self.a, 7, self.h(20)), (self.b, 2, self.h(21))]), [])
        try:
            past, authority = recover.join_source(
                self.a, 9, self.h(22), base, [(self.c, 1, self.h(23))], (0, None, ()))
            self.assertEqual(past, sorted([(self.a, 8, self.h(22)), (self.b, 2, self.h(21)), (self.c, 1, self.h(23))]))
            self.assertEqual(authority, (0, None, ()))
            # The base cut may not place the author past its own predecessor.
            for seq, prev in ((8, self.h(24)), (7, self.h(25)), (1, None)):
                with self.subTest(seq=seq), self.assertRaisesRegex(recover.FormatError, "past its predecessor"):
                    recover.join_source(self.a, seq, prev, base, [], (0, None, ()))
            self.assertEqual(recover.join_source(self.a, 8, self.h(20), base, [], (0, None, ()))[0],
                             sorted([(self.a, 7, self.h(20)), (self.b, 2, self.h(21))]))
        finally:
            del recover.ANCHOR_CUTS[base]

    def test_an_unknown_base_waits_instead_of_reading_an_empty_cut(self):
        with self.assertRaises(recover.MissingAnchorBase):
            recover.join_source(self.a, 2, self.h(30), self.h(31), [], (0, None, ()))
        recover.register_genesis_anchor(self.h(32))
        self.assertEqual(recover.join_source(self.a, 2, self.h(30), self.h(32), [], (0, None, ()))[0],
                         [(self.a, 1, self.h(30))])

    def test_unknown_field_in_closed_segment_payload_is_rejected(self):
        with self.assertRaisesRegex(recover.FormatError, "unknown protobuf field 4 in closed SegmentPayload"):
            recover.validate_protobuf_profile("SegmentPayload", bytes_field(4, b"x"))

    def test_revocation_carries_only_device_id(self):
        recover.check_revocation_reference(bytes_field(34, bytes_field(1, self.b)), [(self.b, 6, self.h(51))])
        recover.check_revocation_reference(bytes_field(34, bytes_field(1, self.b)), [])
        with self.assertRaises(recover.FormatError):
            recover.check_revocation_reference(bytes_field(34, bytes_field(1, b"short")), [])


class Format1FreezeReviewTests(unittest.TestCase):
    """Targeted regression tests for the Format-1 freeze review (A1-A4, B1-B5, OpenEnum)."""

    @staticmethod
    def _seal_xwing_box(xwing_private, plaintext, label, context_fields, nonce=bytes(24)):
        a, b = xwing_private._ml_kem.public_key().encapsulate()
        ss_m, ct_m = (a, b) if len(a) == 32 else (b, a)
        eph_x = recover.X25519PrivateKey.from_private_bytes(bytes([0x31]) * 32)
        ct_x = eph_x.public_key().public_bytes_raw()
        ss_x = eph_x.exchange(recover.X25519PublicKey.from_public_bytes(
            xwing_private.public[recover.ML_KEM_PUBLIC_BYTES:]))
        ct = ct_m + ct_x
        shared = recover.hashlib.sha3_256(
            ss_m + ss_x + ct_x + xwing_private.public[recover.ML_KEM_PUBLIC_BYTES:] + recover.X_WING_LABEL
        ).digest()
        binding = struct.pack(">I", recover.PUBLIC_KEY_X_WING) + ct + xwing_private.public
        key = recover.derive_key(recover.SEAL_KEY, shared + binding)
        aad = label + b"\0" + struct.pack(">I", recover.AEAD_XCHACHA20POLY1305) + binding + context_fields
        ciphertext = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)
        kem = uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, ct)
        aead = uint_field(1, recover.AEAD_XCHACHA20POLY1305) + bytes_field(2, nonce) + bytes_field(3, ciphertext)
        return bytes_field(1, kem) + bytes_field(2, aead)

    @staticmethod
    def _seg_ref(author, seq, identity):
        return bytes_field(1, author) + uint_field(2, seq) + bytes_field(3, recover._digest_wire(identity))

    @staticmethod
    def _auth_ref(author, number, seq, identity):
        return (bytes_field(1, author) + uint_field(2, number) + uint_field(3, seq)
                + bytes_field(4, recover._digest_wire(identity)))

    @classmethod
    def _sign_segment(cls, signer, seq, vault_id, epoch, epoch_key, records_with_commits, sealed_ms, *,
                      prev=None, batch=None, base_anchor=b"", listed=(), auth_prev=None, auth_deps=(),
                      carries_authority=False, nonce=bytes(24)):
        device = signer.public_key().public_bytes_raw()
        ctx = b""
        if seq > 1:
            ctx += bytes_field(1, recover._digest_wire(prev))
        if sealed_ms:
            ctx += uint_field(2, sealed_ms)
        if batch is not None:
            ctx += bytes_field(3, uint_field(1, batch[0]) + uint_field(2, batch[1]))
        if base_anchor:
            ctx += bytes_field(4, recover._digest_wire(base_anchor))
        for item in listed:
            ctx += bytes_field(5, cls._seg_ref(*item))
        seg_auth = b""
        if auth_prev is not None:
            seg_auth += bytes_field(1, cls._auth_ref(*auth_prev))
        for dep in auth_deps:
            seg_auth += bytes_field(2, cls._auth_ref(*dep))
        if carries_authority:
            seg_auth += uint_field(3, 1)
        if seg_auth:
            ctx += bytes_field(6, seg_auth)
        payload = bytes_field(1, ctx)
        for rec_wire, commit_ms in records_with_commits:
            entry = bytes_field(1, rec_wire) + (uint_field(2, commit_ms) if commit_ms else b"")
            payload += bytes_field(2, entry)
        header = (recover.SEGMENT_MAGIC + struct.pack(">I", 1) + vault_id + struct.pack(">I", 1) + device
                  + struct.pack(">QII", seq, 1, recover.SIGNED_REST_BYTES)
                  + struct.pack(">I", 1) + epoch + struct.pack(">I", 1))
        index_key = recover.derive_key(recover.INDEX_KEY, epoch_key)
        ct = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(payload, header, nonce, index_key)
        unsigned = header + nonce + ct
        return unsigned + signer.sign(unsigned)

    @staticmethod
    def _member_record_wire(device, sponsor, recipient_pub, *, access_role=3, storage_role=1,
                            name="dev", owner_label="owner", max_format=1, schemes_raw=None,
                            epoch=None, recovery_proof=None):
        pk = uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recipient_pub)
        wire = (bytes_field(1, device) + bytes_field(2, sponsor) + bytes_field(3, pk)
                + uint_field(4, access_role) + uint_field(5, storage_role)
                + bytes_field(6, name.encode("utf-8")) + bytes_field(7, owner_label.encode("utf-8"))
                + uint_field(8, max_format))
        if schemes_raw is not None:
            wire += bytes_field(9, schemes_raw)
        wire += bytes_field(10, recover._digest_wire(epoch))
        wire += synthetic_admission_bundle_field()
        if recovery_proof is not None:
            wire += bytes_field(16, recovery_proof)
        return wire

    @staticmethod
    def _archive_pages(records, page_kind, vault_id, epoch, index_key, nonce_byte):
        blob = b"".join(struct.pack(">I", len(r)) + r for r in records)
        if not blob:
            return None, {}
        wire = seal_page(page_kind, epoch, blob, vault_id, index_key, bytes([nonce_byte]) * 24)
        identity = recover.blake3_hash(wire)
        name = recover._checkpoint_data_name(identity, len(wire), 1)
        ref = bytes_field(1, recover._digest_wire(identity)) + uint_field(2, len(wire))
        return uint_field(1, 1) + bytes_field(2, ref), {name: wire}

    @classmethod
    def _sign_manifest(cls, signer, pub_seq, vault_id, epoch, epoch_key, base_anchor, frontier,
                       authority_tips, auth_archive_list, anchor_archive_list, *,
                       archive_bytes=0, catalogue=None, author_roots=None, record_totals=(),
                       nonce=bytes(24)):
        publisher = signer.public_key().public_bytes_raw()
        root_len = recover.PAGE_OVERHEAD_BYTES + 16
        cat_page_ref = bytes_field(1, recover._digest_wire(bytes([0xee]) * 32)) + uint_field(2, root_len)
        cat_root = bytes_field(1, cat_page_ref)
        physical_bytes = root_len
        # A real catalogue is (root reference, physical bytes it reaches); the
        # placeholders only suit manifests whose shards are never read.
        if catalogue is not None:
            cat_root, physical_bytes = catalogue
        if author_roots is None:
            author_roots = [bytes_field(1, recover._digest_wire(bytes([0xaa]) * 32)) for _ in frontier]
        body = (bytes_field(1, recover._digest_wire(base_anchor))
                + b"".join(bytes_field(2, cls._seg_ref(*item)) for item in frontier)
                + b"".join(bytes_field(3, cls._auth_ref(*item)) for item in authority_tips)
                + bytes_field(4, cat_root)
                + b"".join(bytes_field(5, item) for item in author_roots))
        if auth_archive_list is not None:
            body += bytes_field(6, auth_archive_list)
        if anchor_archive_list is not None:
            body += bytes_field(7, anchor_archive_list)
        summary = uint_field(1, physical_bytes) + (uint_field(2, archive_bytes) if archive_bytes else b"")
        # Original record bytes, records and unit references of the shards.
        summary += b"".join(uint_field(tag, total) for tag, total in enumerate(record_totals, 3) if total)
        body += bytes_field(8, summary)
        header = (b"CFSCMAN\n" + struct.pack(">I", 1) + vault_id + struct.pack(">I", 1) + publisher
                  + struct.pack(">QII", pub_seq, 1, recover.SIGNED_REST_BYTES)
                  + struct.pack(">I", 1) + epoch + struct.pack(">I", 1))
        index_key = recover.derive_key(recover.INDEX_KEY, epoch_key)
        ct = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(body, header, nonce, index_key)
        unsigned = header + nonce + ct
        wire = unsigned + signer.sign(unsigned)
        return recover._checkpoint_manifest_name(wire, 13), wire

    @classmethod
    def _sign_recovery_envelope(cls, signer, generation, vault_id, genesis_device, genesis_hash,
                                current_epoch, recovery_xwing, epoch_keys_map, *, nonce=bytes(24)):
        publisher = signer.public_key().public_bytes_raw()
        prefix = (recover.RECOVERY_MAGIC + struct.pack(">I", 1) + vault_id + struct.pack(">I", 1) + publisher
                  + struct.pack(">QII", generation, 1, 0))
        bundle_wire = b"".join(
            bytes_field(1, bytes_field(1, recover._digest_wire(ep)) + bytes_field(2, key))
            for ep, key in sorted(epoch_keys_map.items())
        )
        sealed = cls._seal_xwing_box(
            recovery_xwing, bundle_wire, recover.RECOVERY_BUNDLE_AAD,
            prefix + recover.recovery_bundle_context(current_epoch), nonce=nonce)
        trust = (bytes_field(1, vault_id) + bytes_field(2, genesis_device)
                 + bytes_field(3, recover._digest_wire(genesis_hash)))
        recipient_msg = uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public)
        payload = (bytes_field(1, trust) + bytes_field(2, recover._digest_wire(current_epoch))
                   + bytes_field(3, recipient_msg) + bytes_field(4, sealed))
        unsigned = prefix + payload
        wire = unsigned + signer.sign(unsigned)
        h = recover.blake3_hash(wire)
        name = f"r/{recover.base32(h)[:1]}/b3-{recover.base32(h)}-{len(wire):08x}"
        return name, wire

    @classmethod
    def _build_candidate_wire(cls, vault_id, previous_anchor, height, manifest_pub, manifest_seq,
                              manifest_hash, manifest_len, listed_frontier, listed_tips,
                              config_digest, finalized_ms, *, upgrade_to_format=0, state=b""):
        manifest_obj = (bytes_field(1, manifest_pub) + uint_field(2, manifest_seq)
                        + bytes_field(3, recover._digest_wire(manifest_hash))
                        + uint_field(4, manifest_len))
        wire = (uint_field(1, 1) + bytes_field(2, vault_id)
                + bytes_field(3, recover._digest_wire(previous_anchor))
                + uint_field(4, height) + bytes_field(5, manifest_obj)
                + b"".join(bytes_field(6, cls._seg_ref(*item)) for item in listed_frontier)
                + b"".join(bytes_field(7, cls._auth_ref(*item)) for item in listed_tips)
                + bytes_field(8, recover._digest_wire(config_digest))
                + (uint_field(9, finalized_ms) if finalized_ms else b"")
                # Encoded fields 10..=15: compaction, bitmaps and plan decisions.
                + state)
        if upgrade_to_format:
            wire += uint_field(16, upgrade_to_format)
        return wire

    @staticmethod
    def _vote_proof_entry(signer, vault_id, previous_anchor, candidate_id, declared=False):
        author = signer.public_key().public_bytes_raw()
        preimage = recover._anchor_vote_preimage(vault_id, previous_anchor, candidate_id, declared)
        sig = signer.sign(preimage)
        sig_msg = uint_field(1, 1) + bytes_field(2, sig)
        return (bytes_field(1, author) + bytes_field(2, sig_msg)
                + (uint_field(3, 1) if declared else b""))

    @staticmethod
    def _sign_stop_notice(signer, height, vault_id, candidate_id, required_format):
        author = signer.public_key().public_bytes_raw()
        body = (b"CFSSTOP\n" + struct.pack(">I", 1) + vault_id + struct.pack(">I", 1) + author
                + struct.pack(">QII", height, 1, 40)
                + struct.pack(">I", 1) + candidate_id + struct.pack(">I", required_format))
        wire = body + signer.sign(body)
        return "u/b3-" + recover.base32(recover.blake3_hash(wire)) + "-000000b8", wire

    def test_a1_candidate_format_peek_and_upgrade_to_format_rules(self):
        # Candidate format=2 over 3 MiB MUST raise UnsupportedVersion before size/profile checks.
        oversized_v2 = uint_field(1, 2) + bytes(3 * 1024 * 1024 + 64)
        with self.assertRaisesRegex(recover.UnsupportedVersion, "anchor candidate format 2"):
            recover.parse_signed_candidate(oversized_v2)
        with self.assertRaisesRegex(recover.UnsupportedVersion, "anchor candidate format 2"):
            recover.parse_signed_candidate(uint_field(1, 2) + b"\xff\xff")
        # format=1 over 3 MiB and format=0 stay FormatError (not UnsupportedVersion).
        for bad in (uint_field(1, 1) + bytes(3 * 1024 * 1024 + 64), uint_field(1, 0)):
            with self.assertRaises(recover.FormatError) as err:
                recover.parse_signed_candidate(bad)
            self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)

        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([41]) * 32)
        author = signer.public_key().public_bytes_raw()
        vault, prev = bytes([1]) * 16, bytes([2]) * 32
        cfg = recover.anchor_configuration_digest(vault, [author])
        base_wire = self._build_candidate_wire(
            vault, prev, 1, author, 1, bytes([3]) * 32, 200,
            [(author, 1, prev)], [(author, 1, 1, prev)], cfg, 100)
        # Explicit zero or 1 for upgrade_to_format is rejected.
        with self.assertRaises(recover.FormatError):
            recover.parse_signed_candidate(base_wire + uint_field(16, 0))
        with self.assertRaisesRegex(recover.FormatError, "upgrade_to_format"):
            recover.parse_signed_candidate(base_wire + uint_field(16, 1))

        up_wire = self._build_candidate_wire(
            vault, prev, 1, author, 1, bytes([3]) * 32, 200,
            [(author, 1, prev)], [(author, 1, 1, prev)], cfg, 100, upgrade_to_format=2)
        up_cand = recover.parse_anchor_candidate(up_wire)
        self.assertEqual(up_cand["upgrade_to_format"], 2)
        preimage = recover._anchor_vote_preimage(vault, prev, up_cand["identity"], False)
        vote = (bytes_field(1, recover._digest_wire(up_cand["identity"]))
                + bytes_field(2, recover._digest_wire(prev))
                + bytes_field(3, uint_field(1, 1) + bytes_field(2, signer.sign(preimage))))
        ro_member = device_public_key(42)
        # Active read-only member at max_format=1 blocks upgrade_to_format=2.
        with self.assertRaisesRegex(recover.FormatError, "active member"):
            recover.verify_anchor_link(
                up_cand, [(author, vote)], [author], [author], prev, 0, [(author, 1, prev)], 10, 10,
                cut_active_max_formats={author: 2, ro_member: 1})
        # Once read-only member advertises max_format=2, upgrade_to_format=2 succeeds.
        self.assertTrue(recover.verify_anchor_link(
            up_cand, [(author, vote)], [author], [author], prev, 0, [(author, 1, prev)], 10, 10,
            cut_active_max_formats={author: 2, ro_member: 2}))
        # Terminal rule: Format-1 successor after an upgrade anchor is rejected.
        next_wire = self._build_candidate_wire(
            vault, up_cand["identity"], 2, author, 2, bytes([4]) * 32, 200,
            [(author, 2, bytes([5]) * 32)], [], cfg, 200)
        next_cand = recover.parse_anchor_candidate(next_wire)
        next_pre = recover._anchor_vote_preimage(vault, up_cand["identity"], next_cand["identity"], False)
        next_vote = (bytes_field(1, recover._digest_wire(next_cand["identity"]))
                     + bytes_field(2, recover._digest_wire(up_cand["identity"]))
                     + bytes_field(3, uint_field(1, 1) + bytes_field(2, signer.sign(next_pre))))
        with self.assertRaisesRegex(recover.FormatError, "cannot follow an anchor that authorized a format upgrade"):
            recover.verify_anchor_link(
                next_cand, [(author, next_vote)], [author], [author], up_cand["identity"], 1,
                up_cand["frontier"], 100, 100, previous_upgrade_to_format=2)

    def test_archive_tail_uses_the_manifest_epoch_even_when_both_keys_are_available(self):
        from types import SimpleNamespace
        old, current, key = b"a" * 32, b"b" * 32, b"c" * 32
        store = SimpleNamespace(vault_id=b"v" * 16, hash_shard_chars=1)
        kind = recover.PAGE_KIND_AUTHORITY_ARCHIVE
        pages, data = self._archive_pages([b"record"], kind, store.vault_id, old, key, 1)
        manifest = recover.Message(bytes_field(6, pages))

        def records(epoch):
            manifest.key_epoch = epoch
            return list(recover.checkpoint_archive_records(
                store, manifest, data, {old: key, current: key}.get, set(), 6, kind, 1024))

        self.assertEqual(records(old), [b"record"])
        with self.assertRaisesRegex(recover.FormatError, "epoch differs"):
            records(current)

    def test_a1_archive_only_stop_notice_h1_and_multi_anchor_with_rotation(self):
        import io
        import contextlib
        import tempfile
        import recover_stream
        from types import SimpleNamespace

        vault_id = bytes([0x61]) * 16
        store_id = bytes([0x62]) * 16
        recovery_secret = bytes([0x63]) * 32
        recovery_xwing = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, recovery_secret))
        recovery_signer = recover.Ed25519PrivateKey.from_private_bytes(
            recover.derive_key(recover.RECOVERY_SIGNING_KEY, recovery_secret))
        recovery_verifier = recovery_signer.public_key().public_bytes_raw()
        creator_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x64]) * 32)
        creator = creator_sk.public_key().public_bytes_raw()
        ro_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x65]) * 32)
        ro_dev = ro_sk.public_key().public_bytes_raw()

        epoch0_key = bytes([0x70]) * 32
        epoch0 = recover.derive_key(recover.EPOCH_IDENTITY, epoch0_key)
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)
        epoch1_key = bytes([0x71]) * 32
        epoch1 = recover.derive_key(recover.EPOCH_IDENTITY, epoch1_key)
        index1 = recover.derive_key(recover.INDEX_KEY, epoch1_key)

        descriptor = json.dumps({
            "format": "cipherfs-store", "version": 1,
            "vault_id": recover.base32(vault_id), "name_encoding": "base32-crockford",
            "sequence_shard_chars": 13, "hash_shard_chars": 1,
        }).encode()

        def write_store_files(root, files):
            root.mkdir(parents=True, exist_ok=True)
            (root / "cipherfs-store.json").write_bytes(descriptor)
            (root / "s").mkdir(parents=True, exist_ok=True)
            (root / "s" / recover.base32(store_id)).write_bytes(b"")
            for rel, content in files.items():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)

        # ---- Case 1: H=1 archive-only store (NO i/, NO p/, NO catalogue_root shards!) ----
        gen_recs = [
            (bytes_field(16, b""), 100),
            (bytes_field(17, self._member_record_wire(
                creator, creator, recovery_xwing.public, access_role=3, storage_role=1,
                max_format=2, epoch=epoch0)), 100),
        ]
        gen_wire = self._sign_segment(
            creator_sk, 1, vault_id, epoch0, epoch0_key, gen_recs, 100, carries_authority=True, nonce=bytes([1]) * 24)
        gen_hash = recover.blake3_hash(gen_wire)
        trust_anchor = (vault_id, creator, gen_hash)
        h1_chain_plain = b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch0 + b"\x12\x20" + epoch0_key
        h1_chain_aad = (recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
                        + recover.epoch_context(vault_id, epoch1))
        h1_chain_ct = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            h1_chain_plain, h1_chain_aad, bytes([2]) * 24, recover.derive_key(recover.EPOCH_CHAIN_KEY, epoch1_key))
        h1_rot_sig = recovery_signer.sign(
            recover.recovery_rotation_message(trust_anchor, recovery_xwing.public, recovery_verifier, epoch1))
        h1_rot_rec = bytes_field(32, (
            bytes_field(1, recover._digest_wire(epoch1))
            + bytes_field(2, recover._digest_wire(epoch0))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, bytes([2]) * 24) + bytes_field(3, h1_chain_ct))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, recovery_verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, h1_rot_sig))
        ))
        rot1_wire = self._sign_segment(
            creator_sk, 2, vault_id, epoch0, epoch0_key, [(h1_rot_rec, 150)], 150,
            prev=gen_hash, base_anchor=gen_hash, auth_prev=(creator, 1, 1, gen_hash),
            carries_authority=True, nonce=bytes([3]) * 24)
        rot1_hash = recover.blake3_hash(rot1_wire)
        cfg1 = recover.anchor_configuration_digest(vault_id, [creator])
        # The anchor is the decision: an archive that proves A_1 approved format 2 stops
        # the reader with a matching notice, with a notice for another format, and with
        # no notice at all. Only an ordinary anchor is left to the notice rules.
        for upgrade_val, notice_fmt, expect_unsupported in (
                (0, 2, False), (0, None, False), (2, 3, True), (2, 2, True), (2, None, True)):
            with self.subTest(case="h1", upgrade=upgrade_val, notice=notice_fmt):
                cand1_wire = self._build_candidate_wire(
                    vault_id, gen_hash, 1, creator, 1, bytes([0x99]) * 32, 300,
                    [(creator, 2, rot1_hash)], [(creator, 2, 2, rot1_hash)],
                    cfg1, 200, upgrade_to_format=upgrade_val)
                cand1_id = recover.derive_key(recover.ANCHOR_CANDIDATE, cand1_wire)
                arch1 = (bytes_field(1, cand1_wire)
                         + bytes_field(2, self._vote_proof_entry(creator_sk, vault_id, gen_hash, cand1_id)))
                auth_list, auth_pages = self._archive_pages(
                    [gen_wire, rot1_wire], recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch0, index0, 11)
                anc_list, anc_pages = self._archive_pages(
                    [arch1], recover.PAGE_KIND_ANCHOR_ARCHIVE, vault_id, epoch0, index0, 12)
                archive_bytes = sum(len(w) for w in list(auth_pages.values()) + list(anc_pages.values()))
                m_name, m_wire = self._sign_manifest(
                    creator_sk, 2, vault_id, epoch0, epoch0_key, cand1_id,
                    [(creator, 2, rot1_hash)], [(creator, 2, 2, rot1_hash)],
                    auth_list, anc_list, archive_bytes=archive_bytes, nonce=bytes([13]) * 24)
                r_name, r_wire = self._sign_recovery_envelope(
                    creator_sk, 1, vault_id, creator, gen_hash, epoch1, recovery_xwing,
                    {epoch0: epoch0_key, epoch1: epoch1_key}, nonce=bytes([14]) * 24)
                files = {m_name: m_wire, r_name: r_wire}
                if notice_fmt is not None:
                    u_name, u_wire = self._sign_stop_notice(creator_sk, 1, vault_id, cand1_id, notice_fmt)
                    files[u_name] = u_wire
                files.update(auth_pages)
                files.update(anc_pages)
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp) / "store"
                    write_store_files(root, files)
                    if expect_unsupported:
                        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
                            recover.Store(str(root), recovery_secret, trust_anchor=trust_anchor)
                        # A verified upgrade without a readable checkpoint has
                        # no snapshot to export, even with the explicit flag.
                        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
                            recover.Store(str(root), recovery_secret, trust_anchor=trust_anchor,
                                          allow_pre_upgrade_snapshot=True)
                        args = SimpleNamespace(trust_anchor=None, target=str(Path(tmp) / "out"))
                        old_env = os.environ.get("CIPHERFS_RECOVERY_KEY_SECRET")
                        try:
                            os.environ["CIPHERFS_RECOVERY_KEY_SECRET"] = recover.recovery_key_text(
                                recovery_secret)
                            with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
                                recover_stream.export_store(args, str(root), True)
                        finally:
                            if old_env is None:
                                os.environ.pop("CIPHERFS_RECOVERY_KEY_SECRET", None)
                            else:
                                os.environ["CIPHERFS_RECOVERY_KEY_SECRET"] = old_env
                    else:
                        with self.assertRaises(recover.RecoveryPartial):
                            recover.Store(str(root), recovery_secret, trust_anchor=trust_anchor)

        # ---- Case 2: Multi-anchor (H=2) archive-only store with epoch rotation & RO MemberUpdate ----
        gen2_recs = [
            (bytes_field(16, b""), 100),
            (bytes_field(17, self._member_record_wire(
                creator, creator, recovery_xwing.public, access_role=3, storage_role=1,
                max_format=2, epoch=epoch0)), 100),
            (bytes_field(17, self._member_record_wire(
                ro_dev, creator, recovery_xwing.public, access_role=2, storage_role=2,
                name="ro", max_format=1, epoch=epoch0)), 100),
        ]
        gen2_wire = self._sign_segment(
            creator_sk, 1, vault_id, epoch0, epoch0_key, gen2_recs, 100, carries_authority=True, nonce=bytes([21]) * 24)
        gen2_hash = recover.blake3_hash(gen2_wire)
        trust2 = (vault_id, creator, gen2_hash)
        # Anchor 1 (ordinary, upgrade_to_format=0): covers gen2_wire
        cand_h1_wire = self._build_candidate_wire(
            vault_id, gen2_hash, 1, creator, 1, bytes([0x88]) * 32, 300,
            [(creator, 1, gen2_hash)], [(creator, 1, 1, gen2_hash)], cfg1, 200, upgrade_to_format=0)
        cand_h1_id = recover.derive_key(recover.ANCHOR_CANDIDATE, cand_h1_wire)
        arch_h1 = (bytes_field(1, cand_h1_wire)
                   + bytes_field(2, self._vote_proof_entry(creator_sk, vault_id, gen2_hash, cand_h1_id)))
        # Creator seq=2 rotates epoch0 -> epoch1 (with signed recovery rotation)
        chain_plain = b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch0 + b"\x12\x20" + epoch0_key
        chain_aad = (recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
                     + recover.epoch_context(vault_id, epoch1))
        chain_ct = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chain_plain, chain_aad, bytes([22]) * 24, recover.derive_key(recover.EPOCH_CHAIN_KEY, epoch1_key))
        rot_msg = recover.recovery_rotation_message(trust2, recovery_xwing.public, recovery_verifier, epoch1)
        rot_sig = recovery_signer.sign(rot_msg)
        epoch_keys_rec = bytes_field(32, (
            bytes_field(1, recover._digest_wire(epoch1))
            + bytes_field(2, recover._digest_wire(epoch0))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, bytes([22]) * 24) + bytes_field(3, chain_ct))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, recovery_verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, rot_sig))
        ))
        seg_c2_wire = self._sign_segment(
            creator_sk, 2, vault_id, epoch0, epoch0_key, [(epoch_keys_rec, 250)], 250,
            prev=gen2_hash, base_anchor=cand_h1_id, auth_prev=(creator, 1, 1, gen2_hash),
            carries_authority=True, nonce=bytes([23]) * 24)
        seg_c2_hash = recover.blake3_hash(seg_c2_wire)
        # RO member seq=1 (under rotated epoch1!) announces MemberUpdate(max_format=2)
        ro_upd_rec = bytes_field(18, uint_field(3, 2))
        seg_ro1_wire = self._sign_segment(
            ro_sk, 1, vault_id, epoch1, epoch1_key, [(ro_upd_rec, 260)], 260,
            base_anchor=cand_h1_id, listed=[(creator, 2, seg_c2_hash)],
            auth_deps=[(creator, 2, 2, seg_c2_hash)], carries_authority=True, nonce=bytes([24]) * 24)
        seg_ro1_hash = recover.blake3_hash(seg_ro1_wire)
        frontier_h2 = sorted([(creator, 2, seg_c2_hash), (ro_dev, 1, seg_ro1_hash)])
        tips_h2 = sorted([(creator, 2, 2, seg_c2_hash), (ro_dev, 1, 1, seg_ro1_hash)])
        cand_h2_wire = self._build_candidate_wire(
            vault_id, cand_h1_id, 2, creator, 2, bytes([0x89]) * 32, 300,
            frontier_h2, tips_h2, cfg1, 300, upgrade_to_format=2)
        cand_h2_id = recover.derive_key(recover.ANCHOR_CANDIDATE, cand_h2_wire)
        arch_h2 = (bytes_field(1, cand_h2_wire)
                   + bytes_field(2, self._vote_proof_entry(creator_sk, vault_id, cand_h1_id, cand_h2_id)))
        auth_segs_sorted = [wire for _, wire in sorted([
            ((creator, 1), gen2_wire), ((creator, 2), seg_c2_wire), ((ro_dev, 1), seg_ro1_wire),
        ])]
        auth2_list, auth2_pages = self._archive_pages(
            auth_segs_sorted, recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch1, index1, 25)
        anc2_list, anc2_pages = self._archive_pages(
            [arch_h1, arch_h2], recover.PAGE_KIND_ANCHOR_ARCHIVE, vault_id, epoch1, index1, 26)
        arch2_bytes = sum(len(w) for w in list(auth2_pages.values()) + list(anc2_pages.values()))
        m2_name, m2_wire = self._sign_manifest(
            creator_sk, 3, vault_id, epoch1, epoch1_key, cand_h2_id, frontier_h2, tips_h2,
            auth2_list, anc2_list, archive_bytes=arch2_bytes, nonce=bytes([27]) * 24)
        r2_name, r2_wire = self._sign_recovery_envelope(
            creator_sk, 2, vault_id, creator, gen2_hash, epoch1, recovery_xwing,
            {epoch0: epoch0_key, epoch1: epoch1_key}, nonce=bytes([28]) * 24)
        u2_name, u2_wire = self._sign_stop_notice(creator_sk, 2, vault_id, cand_h2_id, 2)
        for with_notice in (True, False):
            with self.subTest(case="h2", notice=with_notice):
                files2 = {m2_name: m2_wire, r2_name: r2_wire}
                if with_notice:
                    files2[u2_name] = u2_wire
                files2.update(auth2_pages)
                files2.update(anc2_pages)
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp) / "store-h2"
                    write_store_files(root, files2)
                    with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
                        recover.Store(str(root), recovery_secret, trust_anchor=trust2)

    def test_p0_more_history_accepts_the_same_checkpoint(self):
        """FORMAT.md §6.4: a reader that kept the log inside the base cut accepts the
        compact descriptor of a proof segment there; past the base cut, and for an
        accepted plan that is not completed, only the exact original will do."""
        from types import SimpleNamespace
        from unittest.mock import patch
        keys, (wire, segment), _ = FormatPolishTests.signed_proof_fixture()
        device, seq = segment.device, segment.seq
        key = device + struct.pack(">Q", seq)
        tip = (device, seq, recover.blake3_hash(wire))
        candidate = {"frontier": [tip], "plans": []}

        def source_of(records):
            return SimpleNamespace(records=records, identity=recover.blake3_hash(wire),
                                   epoch=segment.epoch, context_wire=segment.context_wire,
                                   wire=wire, record_commits=[0] * len(records))

        def compact_of(records):
            return (recover.checkpoint_field(1, recover._digest_wire(recover.blake3_hash(wire)))
                    + recover.checkpoint_field(2, recover._digest_wire(segment.epoch))
                    + recover.checkpoint_uint(3, 1)
                    + recover.checkpoint_field(4, segment.context_wire)
                    + recover.checkpoint_uint(5, len(records))
                    + recover.checkpoint_uint(6, len(wire)))

        def verify(body, records, base_frontier, ancestors=(), others=()):
            accepted = {(device, seq): source_of(records)}
            accepted.update(others)
            store = SimpleNamespace(accepted=accepted, epoch_keys={})
            limits = dict(candidate, frontier=[tip] + [(author, number, bytes(32))
                                                        for author, number in dict(others)])
            with patch.object(recover, "checkpoint_index_keys", return_value=keys), \
                    patch.object(recover, "verify_checkpoint_author_roots"):
                recover.verify_anchor_checkpoint_inputs(
                    store, limits, None, [(3, [(key, body, 0)])], base_frontier, ancestors)

        proof = recover.checkpoint_field(16, wire)
        compact = compact_of(segment.records)
        self.assertEqual(compact, recover.checkpoint_segment_full_input(
            wire, segment.payload, segment.epoch, include_proof=False))
        # Inside the base cut the proof is used up: the compact form is the checkpoint's
        # form, and a reader that still holds the original accepts it.
        verify(compact, segment.records, [tip])
        # Past the base cut the exact original is required, as before.
        verify(proof, segment.records, [])
        for base in ([], [(device, seq - 1, bytes(32))]):
            with self.assertRaisesRegex(recover.FormatError, "not exactly its signed segment"):
                verify(compact, segment.records, base)
        with self.assertRaisesRegex(recover.FormatError, "not exactly its signed segment"):
            verify(recover.checkpoint_field(16, wire[:-1] + bytes([wire[-1] ^ 1])),
                   segment.records, [])

        # An accepted plan with no completion inside the base cut keeps its original.
        plan_wire = b"plan"
        plan = recover.derive_key(recover.RECLAMATION_PLAN, plan_wire)
        plan_records = [bytes_field(115, plan_wire)]
        accepted_by = [{"plans": [(plan, 1, device)]}]
        rejected_by = [{"plans": [(plan, 2, device)]}]
        with self.assertRaisesRegex(recover.FormatError, "accepted reclamation plan that is not completed"):
            verify(compact_of(plan_records), plan_records, [tip], accepted_by)
        verify(compact_of(plan_records), plan_records, [tip], rejected_by)
        verify(compact_of(plan_records), plan_records, [tip])
        # Its completion inside the base cut releases the original; one past it does not.
        other = bytes([7]) * 32
        completion = SimpleNamespace(
            records=[bytes_field(116, bytes_field(1, recover._digest_wire(plan)))])
        done = {(other, 1): completion}
        verify(compact_of(plan_records), plan_records, [tip, (other, 1, bytes(32))], accepted_by, done)
        with self.assertRaisesRegex(recover.FormatError, "accepted reclamation plan that is not completed"):
            verify(compact_of(plan_records), plan_records, [tip], accepted_by, done)

    def test_p0_admitted_upgrade_anchor_stops_without_any_notice(self):
        """An approved upgrade on a verified chain stops the reader by itself.

        `u/` notices only point at an archive; they never approve an upgrade a
        second time, and they cannot make an ordinary anchor stop the reader."""
        ordinary = {"identity": bytes([1]) * 32, "height": 1, "upgrade_to_format": 0}
        legacy = {"identity": bytes([2]) * 32, "height": 2}
        upgraded = {"identity": bytes([3]) * 32, "height": 3, "upgrade_to_format": 2}
        recover.require_no_approved_upgrade([])
        recover.require_no_approved_upgrade([ordinary, legacy])
        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 2"):
            recover.require_no_approved_upgrade([ordinary, legacy, upgraded])
        with self.assertRaisesRegex(recover.UnsupportedVersion, "requires format 7"):
            recover.require_no_approved_upgrade([dict(upgraded, upgrade_to_format=7)])

    @classmethod
    def _anchored_log_store(cls, upgrade_to_format, *, tail=None):
        """A store with one voted anchor over genesis and `kept` written after it.
        `tail`, a pair of records and batch position, adds a last segment.

        Returns (recovery secret, candidate identities, store files, names of the
        index containers holding the whole log and only the tail past the cut,
        notice builders)."""
        vault_id, store_id = bytes([0x71]) * 16, bytes([0x72]) * 16
        recovery_secret = bytes([0x73]) * 32
        recovery_xwing = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, recovery_secret))
        recovery_signer = recover.Ed25519PrivateKey.from_private_bytes(
            recover.derive_key(recover.RECOVERY_SIGNING_KEY, recovery_secret))
        recovery_verifier = recovery_signer.public_key().public_bytes_raw()
        creator_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x74]) * 32)
        creator = creator_sk.public_key().public_bytes_raw()
        outsider_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x75]) * 32)

        epoch0_key, epoch1_key = bytes([0x76]) * 32, bytes([0x77]) * 32
        epoch0 = recover.derive_key(recover.EPOCH_IDENTITY, epoch0_key)
        epoch1 = recover.derive_key(recover.EPOCH_IDENTITY, epoch1_key)
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)

        genesis_wire = cls._sign_segment(
            creator_sk, 1, vault_id, epoch0, epoch0_key, [
                (bytes_field(16, b""), 100),
                (bytes_field(17, cls._member_record_wire(
                    creator, creator, recovery_xwing.public, max_format=3, epoch=epoch0)), 100),
            ], 100, carries_authority=True, nonce=bytes([1]) * 24)
        genesis_hash = recover.blake3_hash(genesis_wire)
        trust = (vault_id, creator, genesis_hash)

        # Segment 2 rotates the epoch. Segment 3 writes `kept` outside the cut.
        chain_plain = b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch0 + b"\x12\x20" + epoch0_key
        chain_aad = (recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
                     + recover.epoch_context(vault_id, epoch1))
        chain_ct = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chain_plain, chain_aad, bytes([2]) * 24, recover.derive_key(recover.EPOCH_CHAIN_KEY, epoch1_key))
        signature = recovery_signer.sign(
            recover.recovery_rotation_message(trust, recovery_xwing.public, recovery_verifier, epoch1))
        rotation = bytes_field(32, (
            bytes_field(1, recover._digest_wire(epoch1))
            + bytes_field(2, recover._digest_wire(epoch0))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, bytes([2]) * 24) + bytes_field(3, chain_ct))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, recovery_verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, signature))
        ))
        version_body = (uint_field(1, 1) + bytes_field(2, bytes([0x78]) * 16) + bytes_field(4, b"kept")
                        + bytes_field(16, bytes_field(16, b"")))
        kept = bytes_field(1, version_body)
        second_wire = cls._sign_segment(
            creator_sk, 2, vault_id, epoch0, epoch0_key, [(rotation, 150)], 150,
            prev=genesis_hash, base_anchor=genesis_hash, auth_prev=(creator, 1, 1, genesis_hash),
            carries_authority=True, nonce=bytes([3]) * 24)
        second_hash = recover.blake3_hash(second_wire)
        kept_wire = cls._sign_segment(
            creator_sk, 3, vault_id, epoch0, epoch0_key, [(kept, 160)], 160,
            prev=second_hash, base_anchor=genesis_hash, auth_prev=(creator, 2, 2, second_hash),
            carries_authority=False, nonce=bytes([13]) * 24)
        kept_hash = recover.blake3_hash(kept_wire)

        # The checkpoint of the genesis+rotation cut (active recovery key in cut):
        files = {}

        def add_data(kind, plaintext, nonce_byte):
            wire = seal_page(kind, epoch0, plaintext, vault_id, index0, bytes([nonce_byte]) * 24)
            identity = recover.blake3_hash(wire)
            files[recover._checkpoint_data_name(identity, len(wire), 1)] = wire
            return bytes_field(1, recover._digest_wire(identity)) + uint_field(2, len(wire)), len(wire)

        pos1 = creator + struct.pack(">Q", 1)
        pos2 = creator + struct.pack(">Q", 2)
        p1 = recover.open_segment(genesis_wire, {epoch0: index0}, anchor_evidence_only=True).payload
        p2 = recover.open_segment(second_wire, {epoch0: index0}, anchor_evidence_only=True).payload
        desc1 = recover.checkpoint_segment_input(genesis_wire, p1, creator, 1, epoch0)
        desc2 = recover.checkpoint_segment_input(second_wire, p2, creator, 2, epoch0)
        shard_ref, shard_bytes = add_data(
            recover.PAGE_KIND_SHARD,
            bytes_field(1, bytes_field(1, pos1) + bytes_field(2, desc1))
            + bytes_field(1, bytes_field(1, pos2) + bytes_field(2, desc2)), 4)
        shard = (uint_field(1, 3) + bytes_field(2, shard_ref) + bytes_field(3, pos1)
                 + bytes_field(4, pos2) + uint_field(5, 2))
        page_ref_wire, page_bytes = add_data(
            recover.PAGE_KIND_CATALOGUE, bytes_field(2, bytes_field(1, shard)), 5)
        catalogue = (bytes_field(1, page_ref_wire) + uint_field(3, 3) + bytes_field(4, pos1)
                     + uint_field(5, 3) + bytes_field(6, pos2))

        aggregate = (recover.checkpoint_field(1, vault_id)
                     + recover.checkpoint_field(2, recover._digest_wire(genesis_hash))
                     + recover.checkpoint_field(3, creator))
        inputs = [(kind, [(pos1, desc1, 100), (pos2, desc2, 150)] if kind == 3 else []) for kind in range(1, 6)]
        for kind, items in inputs:
            aggregate += recover.checkpoint_field(
                4, recover.checkpoint_uint(1, kind) + recover.checkpoint_uint(2, len(items)))
        aggregate += recover.checkpoint_field(
            5, recover.checkpoint_author_lthash(vault_id, genesis_hash, inputs))
        author_root = (bytes_field(1, recover._digest_wire(
            recover.derive_key(recover.CHECKPOINT_AUTHOR_ROOT, aggregate))) + uint_field(2, 2))

        authority_list, authority_pages = cls._archive_pages(
            [genesis_wire, second_wire], recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch0, index0, 6)
        files.update(authority_pages)
        frontier = [(creator, 2, second_hash)]
        tips = [(creator, 2, 2, second_hash)]
        manifest_name, manifest_wire = cls._sign_manifest(
            creator_sk, 1, vault_id, epoch0, epoch0_key, genesis_hash, frontier, tips,
            authority_list, None, archive_bytes=sum(map(len, authority_pages.values())),
            catalogue=(catalogue, page_bytes + shard_bytes), author_roots=[author_root],
            nonce=bytes([7]) * 24)
        files[manifest_name] = manifest_wire

        def candidate(configuration, upgrade):
            wire = cls._build_candidate_wire(
                vault_id, genesis_hash, 1, creator, 1, recover.blake3_hash(manifest_wire),
                len(manifest_wire), frontier, tips, configuration, 200, upgrade_to_format=upgrade)
            identity = recover.derive_key(recover.ANCHOR_CANDIDATE, wire)
            preimage = recover._anchor_vote_preimage(vault_id, genesis_hash, identity, False)
            vote = (bytes_field(1, recover._digest_wire(identity))
                    + bytes_field(2, recover._digest_wire(genesis_hash))
                    + bytes_field(3, uint_field(1, 1) + bytes_field(2, creator_sk.sign(preimage))))
            return identity, [(bytes_field(113, wire), 210), (bytes_field(114, vote), 220)]

        anchor_id, anchor_records = candidate(
            recover.anchor_configuration_digest(vault_id, [creator]), upgrade_to_format)
        # A voted sibling that asks for format 3 under a signer configuration
        # that does not exist: it never verifies.
        sibling_id, sibling_records = candidate(bytes([0x79]) * 32, 3)
        third_wire = cls._sign_segment(
            creator_sk, 4, vault_id, epoch0, epoch0_key, anchor_records + sibling_records, 220,
            prev=kept_hash, base_anchor=genesis_hash, auth_prev=(creator, 2, 2, second_hash),
            nonce=bytes([8]) * 24)
        tail_wires = []
        if tail is not None:
            records, batch = tail
            tail_wires.append(cls._sign_segment(
                creator_sk, 5, vault_id, epoch0, epoch0_key, [(record, 230) for record in records], 230,
                prev=recover.blake3_hash(third_wire), batch=batch, base_anchor=genesis_hash,
                auth_prev=(creator, 2, 2, second_hash), nonce=bytes([10]) * 24))

        recovery_name, recovery_wire = cls._sign_recovery_envelope(
            creator_sk, 1, vault_id, creator, genesis_hash, epoch1, recovery_xwing,
            {epoch0: epoch0_key, epoch1: epoch1_key}, nonce=bytes([9]) * 24)
        files[recovery_name] = recovery_wire
        files["cipherfs-store.json"] = json.dumps({
            "format": "cipherfs-store", "version": 1,
            "vault_id": recover.base32(vault_id), "name_encoding": "base32-crockford",
            "sequence_shard_chars": 13, "hash_shard_chars": 1,
        }).encode()
        files["s/" + recover.base32(store_id)] = b""

        def container(first, segments):
            wire = recover.CONTAINER_HEADER + b"".join(struct.pack(">I", len(s)) + s for s in segments)
            sequence = "%016x" % first
            name = "i/%s/%s/%s-%016x-b3-%s-%08x" % (
                recover.base32(creator), sequence[:13], sequence, first + len(segments) - 1,
                recover.base32(recover.blake3_hash(wire)), len(wire))
            return {name: wire}

        logs = {"full log": container(1, [genesis_wire, second_wire, kept_wire, third_wire] + tail_wires),
                "checkpoint and tail": container(3, [kept_wire, third_wire] + tail_wires)}
        notices = {
            "none": None,
            # Signed by a device that is no member, so no required signer of the anchor.
            "non-voter": cls._sign_stop_notice(outsider_sk, 1, vault_id, anchor_id, 2),
            "invalid sibling": cls._sign_stop_notice(creator_sk, 1, vault_id, sibling_id, 3),
        }
        return recovery_secret, anchor_id, files, logs, notices

    def _check_anchored_log_export(self, shape):
        import subprocess
        import sys
        import tempfile

        tools = Path(recover.__file__).resolve().parent
        for upgrade in (0, 2):
            secret, anchor_id, files, logs, notices = self._anchored_log_store(upgrade)
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=recover.recovery_key_text(secret))
            for notice_name, notice in notices.items():
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp) / "store"
                    stored = dict(files, **logs[shape])
                    if notice is not None:
                        stored[notice[0]] = notice[1]
                    for relative, content in stored.items():
                        path = root / relative
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(content)

                    with self.subTest(shape=shape, upgrade=upgrade, notice=notice_name, check="head"):
                        if upgrade:
                            with self.assertRaisesRegex(recover.UnsupportedVersion,
                                                        "^store requires format 2, upgrade the reader$"):
                                recover.Store(str(root), secret)
                        else:
                            store = recover.Store(str(root), secret)
                            self.assertEqual(store.admitted_anchors, [anchor_id])
                            self.assertEqual(store.partial_reasons, [])
                    for script in ("recover.py", "recover_stream.py"):
                        with self.subTest(shape=shape, upgrade=upgrade, notice=notice_name, script=script):
                            target = Path(tmp) / ("out-" + script)
                            result = subprocess.run(
                                [sys.executable, "-B", str(tools / script), "export-store",
                                 str(root), str(target)],
                                env=environment, capture_output=True, text=True)
                            if upgrade:
                                self.assertEqual(result.returncode, 1, result.stderr)
                                self.assertIn("error: store requires format 2, upgrade the reader\n",
                                              result.stderr)
                                self.assertFalse(os.path.lexists(target))
                                if notice_name == "none":
                                    snapshot = subprocess.run(
                                        [sys.executable, "-B", str(tools / script), "export-store",
                                         "--allow-pre-upgrade-snapshot", str(root), str(target)],
                                        env=environment, capture_output=True, text=True)
                                    self.assertEqual(snapshot.returncode, 3, snapshot.stderr)
                                    warning = ("warning: store upgraded to format 2 at anchor height 1; "
                                               "exported pre-upgrade snapshot")
                                    self.assertIn(warning, snapshot.stderr)
                                    self.assertEqual(sorted(item.name for item in target.iterdir()),
                                                     ["missing.json"])
                                    report = json.loads((target / "missing.json").read_bytes())
                                    self.assertIn(warning, report["partial_reasons"])
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                                self.assertEqual([item.name for item in target.iterdir()], ["kept"])
                                self.assertEqual((target / "kept").read_bytes(), b"")

    def test_p0_full_log_store_export_stops_only_on_an_upgrade_anchor(self):
        """The index holds the genesis, the candidate and every vote. Notices
        from a non-voter or for an invalid sibling neither stop nor unstop."""
        self._check_anchored_log_export("full log")

    def test_p0_checkpoint_and_tail_store_export_stops_only_on_an_upgrade_anchor(self):
        """The index starts past the checkpoint cut: genesis is only in the
        checkpoint's authority archive, the anchor only in the tail."""
        self._check_anchored_log_export("checkpoint and tail")

    @classmethod
    def _lagging_reader_store(cls, lagging, *, second_anchor=False):
        """A store in which a read-only member falls behind an anchor.

        Creator: 1 genesis, 2 recovery rotation, 3 admits the reader, 4 votes A1
        over the cut {creator 3, reader 1}, 5 writes `kept` over A1, 6 lists the
        reader's segment 3 and writes `builds`. Reader: 1 lists creator 3; 2, over
        the genesis base, lists the creator position `lagging` or nothing if it is
        None, so it does not cover what segment 1 knew; 3 follows 2. A writer
        cannot fall behind so: it has to vote before the anchor exists.

        `second_anchor` adds creator 7, the vote on A2 over everything before it,
        and 8, which writes `late` over A2. The checkpoint of A2 is not stored.

        `lagging` is (sequence, hash), and True as hash stands for the real one.
        Returns (recovery secret, store files, names of the checkpoint objects,
        A1, the two devices)."""
        vault_id, store_id = bytes([0xc1]) * 16, bytes([0xc2]) * 16
        recovery_secret = bytes([0xc3]) * 32
        recovery_xwing = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, recovery_secret))
        recovery_signer = recover.Ed25519PrivateKey.from_private_bytes(
            recover.derive_key(recover.RECOVERY_SIGNING_KEY, recovery_secret))
        verifier = recovery_signer.public_key().public_bytes_raw()
        creator_sk, reader_sk = (recover.Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)
                                 for byte in (0xc4, 0xc5))
        creator, reader = (key.public_key().public_bytes_raw() for key in (creator_sk, reader_sk))
        epoch0_key, epoch1_key = bytes([0xc6]) * 32, bytes([0xc7]) * 32
        epoch0, epoch1 = (recover.derive_key(recover.EPOCH_IDENTITY, key) for key in (epoch0_key, epoch1_key))
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)
        digest_wire, nonces = recover._digest_wire, iter(range(1, 256))
        logs = {creator: [], reader: []}

        def next_nonce():
            return bytes([next(nonces)]) * 24

        def append(signer, records, time, **context):
            log = logs[signer.public_key().public_bytes_raw()]
            log.append(cls._sign_segment(
                signer, len(log) + 1, vault_id, epoch0, epoch0_key, [(record, time) for record in records],
                time, prev=recover.blake3_hash(log[-1]) if log else None, nonce=next_nonce(), **context))
            return recover.blake3_hash(log[-1])

        def empty_file(token, path):
            return bytes_field(1, (
                uint_field(1, 1) + bytes_field(2, bytes([token]) * 16) + bytes_field(4, path)
                + bytes_field(16, bytes_field(16, b""))))

        genesis = append(creator_sk, [bytes_field(16, b""), bytes_field(17, cls._member_record_wire(
            creator, creator, recovery_xwing.public, epoch=epoch0))], 100, carries_authority=True)
        trust = (vault_id, creator, genesis)
        chain_nonce = next_nonce()
        chain = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch0 + b"\x12\x20" + epoch0_key,
            recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
            + recover.epoch_context(vault_id, epoch1),
            chain_nonce, recover.derive_key(recover.EPOCH_CHAIN_KEY, epoch1_key))
        signature = recovery_signer.sign(
            recover.recovery_rotation_message(trust, recovery_xwing.public, verifier, epoch1))
        rotation = append(creator_sk, [bytes_field(32, (
            bytes_field(1, digest_wire(epoch1)) + bytes_field(2, digest_wire(epoch0))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, chain_nonce) + bytes_field(3, chain))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, signature))))], 150,
            base_anchor=genesis, auth_prev=(creator, 1, 1, genesis), carries_authority=True)
        admission = append(creator_sk, [bytes_field(17, cls._member_record_wire(
            reader, creator, recovery_xwing.public, access_role=2, storage_role=2, epoch=epoch0))], 160,
            base_anchor=genesis, auth_prev=(creator, 2, 2, rotation), carries_authority=True)
        tip = (creator, 3, 3, admission)
        inside = append(reader_sk, [cls._attestation_record(1)], 170, base_anchor=genesis,
                        listed=[(creator, 3, admission)], auth_deps=[tip])

        # The checkpoint of A1 holds the descriptors of its four segments only.
        files = {}
        cut = sorted([(creator, 3, admission), (reader, 1, inside)])

        def add_page(kind, plaintext):
            wire = seal_page(kind, epoch0, plaintext, vault_id, index0, next_nonce())
            identity = recover.blake3_hash(wire)
            files[recover._checkpoint_data_name(identity, len(wire), 1)] = wire
            return bytes_field(1, digest_wire(identity)) + uint_field(2, len(wire)), len(wire)

        rows, author_roots = [], []
        for author, _, _ in cut:
            own = []
            for seq, wire in enumerate(logs[author], 1):
                payload = recover.open_segment(wire, {epoch0: index0}, anchor_evidence_only=True).payload
                own.append((author + struct.pack(">Q", seq),
                            recover.checkpoint_segment_input(wire, payload, author, seq, epoch0), 0))
            inputs = [(kind, own if kind == 3 else []) for kind in range(1, 6)]
            aggregate = (recover.checkpoint_field(1, vault_id) + recover.checkpoint_field(2, digest_wire(genesis))
                         + recover.checkpoint_field(3, author))
            for kind, items in inputs:
                aggregate += recover.checkpoint_field(
                    4, recover.checkpoint_uint(1, kind) + recover.checkpoint_uint(2, len(items)))
            aggregate += recover.checkpoint_field(
                5, recover.checkpoint_author_lthash(vault_id, genesis, inputs))
            author_roots.append(bytes_field(1, digest_wire(recover.derive_key(
                recover.CHECKPOINT_AUTHOR_ROOT, aggregate))) + uint_field(2, len(own)))
            rows += own
        first, last = rows[0][0], rows[-1][0]
        shard, shard_bytes = add_page(recover.PAGE_KIND_SHARD, b"".join(
            bytes_field(1, bytes_field(1, key) + bytes_field(2, body)) for key, body, _ in rows))
        page, page_bytes = add_page(recover.PAGE_KIND_CATALOGUE, bytes_field(2, bytes_field(1, (
            uint_field(1, 3) + bytes_field(2, shard) + bytes_field(3, first) + bytes_field(4, last)
            + uint_field(5, len(rows))))))
        catalogue = (bytes_field(1, page) + uint_field(3, 3) + bytes_field(4, first)
                     + uint_field(5, 3) + bytes_field(6, last))
        authority_list, authority_pages = cls._archive_pages(
            logs[creator][:3], recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch0, index0, next(nonces))
        files.update(authority_pages)
        name, manifest = cls._sign_manifest(
            creator_sk, 1, vault_id, epoch0, epoch0_key, genesis, cut, [tip], authority_list, None,
            archive_bytes=sum(map(len, authority_pages.values())),
            catalogue=(catalogue, shard_bytes + page_bytes), author_roots=author_roots, nonce=next_nonce())
        files[name] = manifest
        checkpoint = set(files)

        def anchor(height, previous, frontier, tips, time, listed):
            identity = recover.blake3_hash(manifest) if height == 1 else bytes([0xcf]) * 32
            candidate = cls._build_candidate_wire(
                vault_id, previous, height, creator, height, identity, len(manifest), frontier, tips,
                recover.anchor_configuration_digest(vault_id, [creator]), time)
            anchor_id = recover.derive_key(recover.ANCHOR_CANDIDATE, candidate)
            signed = creator_sk.sign(recover._anchor_vote_preimage(vault_id, previous, anchor_id, False))
            vote = (bytes_field(1, digest_wire(anchor_id)) + bytes_field(2, digest_wire(previous))
                    + bytes_field(3, uint_field(1, 1) + bytes_field(2, signed)))
            append(creator_sk, [bytes_field(113, candidate), bytes_field(114, vote)], time + 10,
                   base_anchor=previous, listed=listed, auth_prev=tip)
            return anchor_id

        first_anchor = anchor(1, genesis, cut, [tip], 200, [(reader, 1, inside)])
        append(creator_sk, [empty_file(0xd1, b"kept")], 220, base_anchor=first_anchor, auth_prev=tip)
        if lagging is None:
            behind = {}
        else:
            seq, value = lagging
            value = recover.blake3_hash(logs[creator][seq - 1]) if value is True else value
            behind = {"listed": [(creator, seq, value)]}
        for byte in (2, 3):
            behind_hash = append(reader_sk, [cls._attestation_record(byte)], 230, base_anchor=genesis, **behind)
        listed = [(reader, 3, behind_hash)]
        builds = append(creator_sk, [empty_file(0xd2, b"builds")], 240, base_anchor=first_anchor,
                        listed=listed, auth_prev=tip)
        if second_anchor:
            second = anchor(2, first_anchor, sorted([(creator, 6, builds), *listed]), [], 300, listed)
            append(creator_sk, [empty_file(0xd3, b"late")], 320, base_anchor=second, auth_prev=tip)

        name, wire = cls._sign_recovery_envelope(
            creator_sk, 1, vault_id, creator, genesis, epoch1, recovery_xwing,
            {epoch0: epoch0_key, epoch1: epoch1_key}, nonce=next_nonce())
        files[name] = wire
        files["cipherfs-store.json"] = json.dumps({
            "format": "cipherfs-store", "version": 1,
            "vault_id": recover.base32(vault_id), "name_encoding": "base32-crockford",
            "sequence_shard_chars": 13, "hash_shard_chars": 1,
        }).encode()
        files["s/" + recover.base32(store_id)] = b""
        for author, log in logs.items():
            content = recover.CONTAINER_HEADER + b"".join(struct.pack(">I", len(s)) + s for s in log)
            files["i/%s/%013x/%016x-%016x-b3-%s-%08x" % (
                recover.base32(author), 0, 1, len(log), recover.base32(recover.blake3_hash(content)),
                len(content))] = content
        return recovery_secret, files, checkpoint, first_anchor, creator, reader

    def _read_lagging_store(self, history, *, drop_checkpoint=False):
        """Run both exporters and `verify-store`; returns per command the exit
        code, the exported names, the partial reasons and the stderr lines that
        say what was left out."""
        import subprocess
        import sys
        import tempfile

        tools = Path(recover.__file__).resolve().parent
        secret, files, checkpoint, *_ = history
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=recover.recovery_key_text(secret))
        outcomes = {}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "store"
            for relative, content in files.items():
                if drop_checkpoint and relative in checkpoint:
                    continue
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            for script, command in (("recover.py", "export-store"), ("recover_stream.py", "export-store"),
                                    ("recover.py", "verify-store")):
                target = Path(tmp) / ("out-" + script)
                exports = command == "export-store"
                result = subprocess.run(
                    [sys.executable, "-B", str(tools / script), command, str(root)]
                    + ([str(target)] if exports else []),
                    env=environment, capture_output=True, text=True)
                self.assertNotIn("Traceback", result.stderr)
                names, reasons = set(), []
                if exports:
                    self.assertTrue(target.is_dir(), result.stderr)
                    names = {item.name for item in target.iterdir()}
                    if "missing.json" in names:
                        names.remove("missing.json")
                        reasons = json.loads((target / "missing.json").read_bytes())["partial_reasons"]
                outcomes[script if exports else command] = (
                    result.returncode, names, reasons,
                    [line for line in result.stderr.splitlines() if line.startswith("left out segments of ")])
        return outcomes

    @staticmethod
    def _left_out(positions):
        return ["left out segments of %s from sequence %d: refused, or waiting for a dependency or a key"
                % (recover.base32(device), seq) for device, seq in sorted(positions)]

    # What the lagging segment names of the creator's log, whose position 3 is
    # where the cut of A1 ends. A native device that admitted A1 accepts each.
    LAGGING = {"omits every position": None, "names an older position": (2, True)}

    def test_closed_past_whole_log_judges_again_behind_an_admitted_anchor(self):
        """FORMAT.md 6.1. The segments over A2, whose checkpoint is not stored, keep
        the reader off the checkpoint of A1, so it replays the whole log. It admits
        A1 from that log and must then accept what A1 covers, as a native device
        does (`freeze_review_closed_past_gives_one_verdict_behind_an_anchor`)."""
        for case, lagging in self.LAGGING.items():
            history = self._lagging_reader_store(lagging, second_anchor=True)
            outcomes = self._read_lagging_store(history)
            for script in ("recover.py", "recover_stream.py"):
                with self.subTest(case=case, script=script):
                    code, names, reasons, left_out = outcomes[script]
                    self.assertEqual((code, names, left_out), (3, {"kept", "builds"}, []), reasons)
                    # `late` waits for A2 and for nothing else.
                    self.assertEqual(reasons, [
                        "anchor verification pending or invalid: anchor checkpoint is missing or unverified",
                        "segment base is not admitted or omits its anchor history"])

    def test_closed_past_gives_one_export_from_the_checkpoint_and_verifies(self):
        for case, lagging in self.LAGGING.items():
            outcomes = self._read_lagging_store(self._lagging_reader_store(lagging))
            for command, outcome in outcomes.items():
                with self.subTest(case=case, command=command):
                    names = set() if command == "verify-store" else {"kept", "builds"}
                    self.assertEqual(outcome, (0, names, [], []))

    def test_closed_past_refusal_names_the_authors_left_out(self):
        """Another hash where the cut ends is refused for good. Without its
        checkpoint A1 is not admitted and exempts nothing. Either way the rest
        is exported and stderr says whose segments are not."""
        refused = self._lagging_reader_store((3, bytes([0x5a]) * 32))
        waiting = self._lagging_reader_store(None)
        for case, history, second_anchor, drop in (
                ("refused behind the checkpoint", refused, False, False),
                ("refused behind the whole log",
                 self._lagging_reader_store((3, bytes([0x5a]) * 32), second_anchor=True), True, False),
                ("no checkpoint", waiting, False, True)):
            creator, reader = history[-2:]
            outcomes = self._read_lagging_store(history, drop_checkpoint=drop)
            for command, (code, names, reasons, left_out) in outcomes.items():
                with self.subTest(case=case, command=command):
                    self.assertEqual(left_out, self._left_out([(reader, 2), (creator, 6)]))
                    if command == "verify-store":
                        self.assertEqual(code, 1)
                        continue
                    self.assertEqual(code, 3)
                    self.assertTrue(reasons)
                    self.assertEqual(names, set() if drop else {"kept"}, reasons)

    PROOF_SHARED = "segment mixes ordinary, authority, and proof record classes"
    PROOF_BATCHED = "A segment with a proof record must not be part of a batch"

    @staticmethod
    def _attestation_record(byte):
        return bytes_field(112, bytes_field(1, recover._digest_wire(bytes([byte]) * 32)))

    def _read_everywhere(self, records, batch=None):
        """Read one signed segment through every decoder of segment records;
        returns the error text of each, None where it is accepted."""
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x91]) * 32)
        device, epoch_key, base = signer.public_key().public_bytes_raw(), bytes([0x92]) * 32, bytes([0x93]) * 32
        epoch = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key)
        keys = {epoch: recover.derive_key(recover.INDEX_KEY, epoch_key)}
        wire = self._sign_segment(
            signer, 2, bytes([0x94]) * 16, epoch, epoch_key, [(record, 5) for record in records], 5,
            prev=bytes([0x95]) * 32, batch=batch, base_anchor=base, nonce=bytes([1]) * 24)
        readers = {
            "vault": lambda: recover.open_segment(wire, keys),
            "vault evidence": lambda: recover.open_segment(wire, keys, anchor_evidence_only=True),
            "store": lambda: recover.open_core_segment(wire, keys),
            "store evidence": lambda: recover.open_core_segment(wire, keys, anchor_evidence_only=True),
        }
        if any(recover.checkpoint_segment_holds_proof([record]) for record in records):
            readers["proof source"] = lambda: recover.expand_checkpoint_descriptor(
                recover.checkpoint_field(16, wire), keys, device + struct.pack(">Q", 2))
        outcomes = {}
        for name, reader in readers.items():
            try:
                reader()
                outcomes[name] = None
            except recover.FormatError as error:
                self.assertIs(type(error), recover.FormatError)
                outcomes[name] = str(error)
        return outcomes

    def test_proof_record_shares_a_segment_with_proof_records_only(self):
        other = bytes_field(81, bytes_field(1, recover._digest_wire(bytes([5]) * 32)))
        completed = bytes_field(116, bytes_field(1, recover._digest_wire(bytes([6]) * 32)))
        for proof in (self._attestation_record(1), completed):
            for records in ([other, proof], [proof, other], [proof, other, proof]):
                with self.subTest(records=[record.hex() for record in records]):
                    outcomes = self._read_everywhere(records)
                    self.assertEqual(outcomes, dict.fromkeys(outcomes, self.PROOF_SHARED))
        for records in ([other, other], [self._attestation_record(1), self._attestation_record(2)],
                        [self._attestation_record(1), completed]):
            with self.subTest(records=[record.hex() for record in records]):
                outcomes = self._read_everywhere(records)
                self.assertEqual(outcomes, dict.fromkeys(outcomes))

    def test_proof_segment_is_no_part_of_a_batch(self):
        proofs = [self._attestation_record(1), self._attestation_record(2)]
        for batch in ((1, 2), (2, 2)):
            for records in (proofs[:1], proofs):
                with self.subTest(batch=batch, records=len(records)):
                    outcomes = self._read_everywhere(records, batch)
                    self.assertEqual(outcomes, dict.fromkeys(outcomes, self.PROOF_BATCHED))
            other = bytes_field(81, bytes_field(1, recover._digest_wire(bytes([5]) * 32)))
            with self.subTest(batch=batch, records="ordinary"):
                outcomes = self._read_everywhere([other, other], batch)
                self.assertEqual(outcomes, dict.fromkeys(outcomes))

    def test_refused_proof_segment_registers_none_of_its_manifest_pages(self):
        from unittest.mock import patch
        leaf = b"".join(bytes_field(1, bytes_field(1, recover._digest_wire(bytes([byte]) * 32))
                                    + uint_field(2, 1)) for byte in (0xa1, 0xa2))
        page = recover.derive_key(recover.MANIFEST_LEAF, leaf)
        with patch.object(recover, "MANIFEST_PAGES", {}):
            self._read_everywhere([bytes_field(3, leaf), self._attestation_record(1)])
            self.assertNotIn(page, recover.MANIFEST_PAGES)
            self._read_everywhere([bytes_field(3, leaf)])
            self.assertIn(page, recover.MANIFEST_PAGES)

    def test_store_export_reports_a_mixed_or_batched_proof_segment_as_corrupt(self):
        """Both exporters keep the author's log before the refused segment, name
        the segment in the report and return the partial-export status."""
        import subprocess
        import sys
        import tempfile

        tools = Path(recover.__file__).resolve().parent
        proof = self._attestation_record(1)
        later = bytes_field(1, (
            uint_field(1, 1) + bytes_field(2, bytes([0x7a]) * 16) + bytes_field(4, b"later")
            + bytes_field(16, bytes_field(16, b""))))
        for label, tail, refusal in (
                ("mixed, proof last", ([later, proof], None), self.PROOF_SHARED),
                ("mixed, proof first", ([proof, later], None), self.PROOF_SHARED),
                ("batched proof", ([proof], (1, 2)), self.PROOF_BATCHED),
                ("ordinary", ([later], None), None),
                ("proofs only", ([proof, self._attestation_record(2)], None), None)):
            secret, _, files, logs, _ = self._anchored_log_store(0, tail=tail)
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=recover.recovery_key_text(secret))
            for shape, log in logs.items():
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp) / "store"
                    for relative, content in dict(files, **log).items():
                        path = root / relative
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(content)
                    for script in ("recover.py", "recover_stream.py"):
                        with self.subTest(case=label, shape=shape, script=script):
                            target = Path(tmp) / ("out-" + script)
                            result = subprocess.run(
                                [sys.executable, "-B", str(tools / script), "export-store",
                                 str(root), str(target)],
                                env=environment, capture_output=True, text=True)
                            self.assertNotIn("Traceback", result.stderr)
                            names = {item.name for item in target.iterdir()}
                            if refusal is None:
                                self.assertEqual(result.returncode, 0, result.stderr)
                                self.assertEqual(names, {"kept", "later"} if tail[0] == [later] else {"kept"})
                                continue
                            self.assertEqual(result.returncode, 3, result.stderr)
                            self.assertEqual(names, {"kept", "missing.json"})
                            reasons = json.loads((target / "missing.json").read_bytes())["partial_reasons"]
                            self.assertEqual(len(reasons), 1, reasons)
                            self.assertRegex(reasons[0], "^corrupt segment header at i/.*: %s$" % refusal)

    @classmethod
    def _compacted_pack_history(cls, *, replacement=False, repacked=False, old_pack_present=False):
        """One device lets the only pack of a unit go; a member admitted after the
        checkpoint then writes the same bytes again.

        Creator segments (anchor h is voted in the segment after its cut):
          1 genesis          2 recovery rotation
          3 packs P and R, `old` first holding unit x (in P), then unit y (in R),
            and the retirement of the first version
          4 votes A1, cut 3: confirms the retirement
          5 votes A2, cut 4: retires the version, so nothing live names x
          6 plan that deletes P
          7 votes A3, cut 6: accepts the plan, compacts P
          8 P is deleted     9 votes A4, cut 8: its checkpoint omits P's locator
          10 admits the member
          11 pack S and `contended` holding unit z
        The member's segment 1 is concurrent with segment 11 and commits later: a
        new file `contended` holding x. A writer seals a unit again when the only
        copies it knows are fenced, or when it knows none, and publishes the
        version before the locator of the pack that is still open. `replacement`
        adds that locator (pack Q) as the member's segment 2.

        With `repacked`, P also holds the live unit y and the plan moves it to R:
        P is released but not compacted, and every checkpoint keeps its locator.
        `old_pack_present` leaves the bytes of P in the store.

        Returns (recovery secret, store files, index containers by store shape,
        identities of the two contending versions, identity of A4)."""
        day = 24 * 60 * 60 * 1000
        vault_id, store_id = bytes([0xa1]) * 16, bytes([0xa2]) * 16
        recovery_secret = bytes([0xa3]) * 32
        recovery_xwing = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, recovery_secret))
        recovery_signer = recover.Ed25519PrivateKey.from_private_bytes(
            recover.derive_key(recover.RECOVERY_SIGNING_KEY, recovery_secret))
        recovery_verifier = recovery_signer.public_key().public_bytes_raw()
        creator_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0xa4]) * 32)
        creator = creator_sk.public_key().public_bytes_raw()
        member_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0xa5]) * 32)
        member = member_sk.public_key().public_bytes_raw()
        epoch0_key, epoch1_key = bytes([0xa6]) * 32, bytes([0xa7]) * 32
        epoch0 = recover.derive_key(recover.EPOCH_IDENTITY, epoch0_key)
        epoch1 = recover.derive_key(recover.EPOCH_IDENTITY, epoch1_key)
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)
        digest_wire, files, nonces = recover._digest_wire, {}, iter(range(1, 256))

        def next_nonce():
            return bytes([next(nonces)]) * 24

        def add_page(kind, plaintext):
            wire = seal_page(kind, epoch0, plaintext, vault_id, index0, next_nonce())
            identity = recover.blake3_hash(wire)
            files[recover._checkpoint_data_name(identity, len(wire), 1)] = wire
            return identity, len(wire)

        def page_message(page):
            return bytes_field(1, digest_wire(page[0])) + uint_field(2, page[1])

        def page_list(leaves):
            top = leaves[0]
            if len(leaves) > 1:
                top = add_page(recover.PAGE_KIND_PAGE_LIST_BRANCH, b"\x01" + struct.pack(">I", len(leaves))
                               + b"".join(struct.pack(">I", 1) + identity + struct.pack(">I", length)
                                          for identity, length in leaves))
            return uint_field(1, len(leaves)) + bytes_field(2, page_message(top))

        # Units and packs. `make_pack` returns (PackId80, locator record, object).
        root = bytes(16)

        def unit(plaintext):
            identity = recover.keyed_hash(recover.unit_names(epoch0_key, root), plaintext)
            return identity, bytes_field(1, digest_wire(identity)) + uint_field(2, len(plaintext))

        def make_pack(owner, slot, *plaintexts):
            wire, units = b"", b""
            for plaintext in plaintexts:
                identity, _ = unit(plaintext)
                nonce = next_nonce()
                stored = nonce + recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                    plaintext, recover.unit_aad(vault_id, root, epoch0, identity), nonce,
                    recover.unit_key(epoch0_key, root, identity))
                units += bytes_field(4, bytes_field(1, digest_wire(identity))
                                     + (uint_field(2, len(wire)) if wire else b"")
                                     + uint_field(3, len(stored)))
                wire += stored
            group = uint_field(1, recover.CONTENT_SCHEME_V1) + bytes_field(2, digest_wire(epoch0)) + units
            locator = (uint_field(1, slot) + bytes_field(2, digest_wire(recover.blake3_hash(wire)))
                       + uint_field(3, len(wire)) + bytes_field(4, group))
            pack = recover.pack_locator_identity(recover.Message(locator), owner)
            return pack, bytes_field(2, locator), {recover.pack_id_object_path(pack, 13): wire}

        def version(token, path, plaintext, parents=()):
            body = (uint_field(1, 1) + bytes_field(2, bytes([token]) * 16)
                    + b"".join(bytes_field(3, digest_wire(parent)) for parent in parents)
                    + bytes_field(4, path) + bytes_field(16, bytes_field(17, unit(plaintext)[1])))
            return recover.derive_key(recover.VERSION_ID, body), bytes_field(1, body)

        text_x, text_y, text_z = b"bytes written twice", b"bytes that replaced them", b"readable contender"
        pack_p, locator_p, object_p = make_pack(creator, 1, text_x, *([text_y] if repacked else []))
        pack_r, locator_r, object_r = make_pack(creator, 2, text_y)
        _, locator_s, object_s = make_pack(creator, 3, text_z)
        _, locator_q, object_q = make_pack(member, 1, text_x)
        files.update(object_r)
        files.update(object_s)
        if old_pack_present:
            files.update(object_p)
        retired, retired_record = version(0xb1, b"old", text_x)
        current, current_record = version(0xb1, b"old", text_y, [retired])
        readable, readable_record = version(0xb2, b"contended", text_z)
        late, late_record = version(0xb3, b"contended", text_x)

        # The creator's log. `log` holds the wires, `tips` the authority tip.
        log, authority_tip = [], None

        def append(records, sealed_ms, *, base=b"", authority=False):
            nonlocal authority_tip
            seq = len(log) + 1
            wire = cls._sign_segment(
                creator_sk, seq, vault_id, epoch0, epoch0_key, records, sealed_ms,
                prev=recover.blake3_hash(log[-1]) if log else None, base_anchor=base,
                auth_prev=authority_tip, carries_authority=authority, nonce=next_nonce())
            log.append(wire)
            if authority:
                number = authority_tip[1] + 1 if authority_tip else 1
                authority_tip = (creator, number, seq, recover.blake3_hash(wire))

        append([(bytes_field(16, b""), 100),
                (bytes_field(17, cls._member_record_wire(
                    creator, creator, recovery_xwing.public, epoch=epoch0)), 100)], 100, authority=True)
        genesis_hash = recover.blake3_hash(log[0])
        trust = (vault_id, creator, genesis_hash)
        chain_aad = (recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
                     + recover.epoch_context(vault_id, epoch1))
        chain_nonce = next_nonce()
        chain = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch0 + b"\x12\x20" + epoch0_key, chain_aad,
            chain_nonce, recover.derive_key(recover.EPOCH_CHAIN_KEY, epoch1_key))
        signature = recovery_signer.sign(
            recover.recovery_rotation_message(trust, recovery_xwing.public, recovery_verifier, epoch1))
        append([(bytes_field(32, (
            bytes_field(1, digest_wire(epoch1)) + bytes_field(2, digest_wire(epoch0))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, chain_nonce) + bytes_field(3, chain))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery_xwing.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, recovery_verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, signature)))), 150)], 150, base=genesis_hash,
            authority=True)
        retirement = bytes_field(80, (
            bytes_field(1, creator) + uint_field(2, 200) + bytes_field(3, digest_wire(retired))
            + uint_field(4, 1)))
        append([(locator_p, 160), (retired_record, 160), (locator_r, 170), (current_record, 170),
                (retirement, 200)], 200, base=genesis_hash)

        # One checkpoint and anchor per call, over the whole log so far. `state`
        # says what the base anchor already settled, FORMAT.md §6.4 and §7.6.
        authority_wires = log[:2]
        anchors, archives = [genesis_hash], []
        configuration = recover.anchor_configuration_digest(vault_id, [creator])
        base_cut = 0
        generations = {}

        def generation_list(name, height, kind, leaf):
            end = generations.get(name, height)
            if height - end >= (end & -end):
                end = height
            generations[name] = end
            return uint_field(1, end) + bytes_field(2, page_list([add_page(kind, leaf)]))

        def bitmap(kind, bits):
            value = bytearray((len(bits) + 7) // 8)
            for index, bit in enumerate(bits):
                value[index // 8] |= bit * (128 >> (index % 8))
            return page_list([add_page(kind, bytes(value))])

        def anchor(finalized_ms, *, compacted=False, prior_compacted=False, settled=False,
                   released=False, prior_released=False, plan=None, owed=()):
            nonlocal base_cut
            height, base, cut = len(anchors), anchors[-1], len(log)
            tip = (creator, cut, recover.blake3_hash(log[-1]))
            rows = {kind: [] for kind in range(1, 6)}
            versions, packs = [], []
            for seq, wire in enumerate(log, 1):
                position = creator + struct.pack(">Q", seq)
                segment = recover.open_segment(wire, {epoch0: index0}, anchor_evidence_only=True)
                kept = False
                for ordinal, (record, time) in enumerate(zip(segment.records, segment.record_commits)):
                    kind = {1: 1, 2: 2, 80: 5}.get(next(iter(recover.Message(record).fields)))
                    if (kind is None or kind == 1 and prior_compacted and record == retired_record
                            or kind == 2 and prior_released and not repacked and record == locator_p
                            or kind == 5 and settled):
                        continue
                    versions += [record] if kind == 1 else []
                    packs += [record] if kind == 2 else []
                    rows[kind].append((position + struct.pack(">I", ordinal),
                                       recover.checkpoint_record_value(record, time), time))
                    kept = True
                if kept or seq > base_cut or seq in owed:
                    rows[3].append((position, recover.checkpoint_segment_input(
                        wire, segment.payload, creator, seq, epoch0), segment.time_ms))

            entries, physical = [], 0
            for kind, items in rows.items():
                if not items:
                    continue
                page = add_page(recover.PAGE_KIND_SHARD, b"".join(
                    bytes_field(1, bytes_field(1, key) + bytes_field(2, body)) for key, body, _ in items))
                physical += page[1]
                entries.append((kind, items[0][0], items[-1][0], bytes_field(2, bytes_field(1, (
                    uint_field(1, kind) + bytes_field(2, page_message(page)) + bytes_field(3, items[0][0])
                    + bytes_field(4, items[-1][0]) + uint_field(5, len(items)))))))
            page = add_page(recover.PAGE_KIND_CATALOGUE, b"".join(entry[3] for entry in entries))
            catalogue = (bytes_field(1, page_message(page)) + uint_field(3, entries[0][0])
                         + bytes_field(4, entries[0][1]) + uint_field(5, entries[-1][0])
                         + bytes_field(6, entries[-1][2]))
            aggregate = (recover.checkpoint_field(1, vault_id) + recover.checkpoint_field(2, digest_wire(base))
                         + recover.checkpoint_field(3, creator))
            for kind, items in rows.items():
                aggregate += recover.checkpoint_field(
                    4, recover.checkpoint_uint(1, kind) + recover.checkpoint_uint(2, len(items)))
            aggregate += recover.checkpoint_field(
                5, recover.checkpoint_author_lthash(vault_id, genesis_hash, list(rows.items())))
            author_root = (bytes_field(1, digest_wire(recover.derive_key(
                recover.CHECKPOINT_AUTHOR_ROOT, aggregate))) + uint_field(2, sum(map(len, rows.values()))))
            metrics = [recover.checkpoint_record_metrics(body)
                       for kind in (1, 2, 4, 5) for _, body, _ in rows[kind]]
            authority_list, authority_pages = cls._archive_pages(
                authority_wires, recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch0, index0, next(nonces))
            anchor_list, anchor_pages = cls._archive_pages(
                archives, recover.PAGE_KIND_ANCHOR_ARCHIVE, vault_id, epoch0, index0, next(nonces))
            files.update(authority_pages)
            files.update(anchor_pages)
            name, manifest = cls._sign_manifest(
                creator_sk, height, vault_id, epoch0, epoch0_key, base, [tip], [authority_tip],
                authority_list, anchor_list,
                archive_bytes=sum(map(len, [*authority_pages.values(), *anchor_pages.values()])),
                catalogue=(catalogue, physical + page[1]), author_roots=[author_root],
                record_totals=(sum(size for size, _ in metrics), len(metrics),
                               sum(units for _, units in metrics)),
                nonce=next_nonce())
            files[name] = manifest

            state = b""
            if compacted:
                file_id = recover.object_file_id(epoch0_key, 1, 1, bytes([0xb1]) * 16)
                state += bytes_field(10, generation_list(
                    "versions", height, recover.PAGE_KIND_COMPACTED_DATA,
                    struct.pack(">II", 1, 1) + retired + file_id + b"\x01"))
            state += bytes_field(11, bitmap(
                recover.PAGE_KIND_HEAD_BITMAP, [record == current_record for record in versions]))
            state += bytes_field(12, bitmap(
                recover.PAGE_KIND_RETIRED_BITMAP,
                [compacted and record == retired_record for record in versions]))
            state += bytes_field(13, bitmap(
                recover.PAGE_KIND_RELEASED_BITMAP, [released and record == locator_p for record in packs]))
            if released and not repacked:
                state += bytes_field(14, generation_list(
                    "packs", height, recover.PAGE_KIND_COMPACTED_PACK_DATA, struct.pack(">I", 1) + pack_p))
            if plan is not None:
                state += bytes_field(15, bytes_field(1, digest_wire(plan)) + uint_field(2, 1)
                                     + bytes_field(3, creator))
            candidate = cls._build_candidate_wire(
                vault_id, base, height, creator, height, recover.blake3_hash(manifest), len(manifest),
                [tip], [authority_tip] if height == 1 else [], configuration, finalized_ms, state=state)
            identity = recover.derive_key(recover.ANCHOR_CANDIDATE, candidate)
            declared = plan is not None
            signed = creator_sk.sign(recover._anchor_vote_preimage(vault_id, base, identity, declared))
            vote = (bytes_field(1, digest_wire(identity)) + bytes_field(2, digest_wire(base))
                    + bytes_field(3, uint_field(1, 1) + bytes_field(2, signed))
                    + (uint_field(4, 1) if declared else b""))
            append([(bytes_field(113, candidate), finalized_ms + 10), (bytes_field(114, vote), finalized_ms + 20)],
                   finalized_ms + 20, base=base)
            archives.append(bytes_field(1, candidate) + bytes_field(2, cls._vote_proof_entry(
                creator_sk, vault_id, base, identity, declared)))
            anchors.append(identity)
            base_cut = cut

        anchor(300)
        anchor(31 * day, compacted=True)
        if repacked:
            section, leaf = 4, add_page(recover.PAGE_KIND_REPACKED_PACKS, (
                store_id + struct.pack(">I", 1) + pack_p + struct.pack(">II", 1, 1)
                + unit(text_y)[0] + pack_r))
        else:
            section, leaf = 3, add_page(recover.PAGE_KIND_DEAD_PACKS, store_id + struct.pack(">I", 1) + pack_p)
        plan_wire = (bytes_field(1, digest_wire(anchors[-1])) + bytes_field(2, store_id)
                     + bytes_field(section, page_list([leaf])) + uint_field(6, 1)
                     + uint_field(7, struct.unpack(">I", pack_p[76:])[0]) + uint_field(8, 32 * day))
        plan = recover.derive_key(recover.RECLAMATION_PLAN, plan_wire)
        append([(bytes_field(115, plan_wire), 32 * day)], 32 * day, base=anchors[-1])
        anchor(33 * day, compacted=True, prior_compacted=True, settled=True, released=True, plan=plan)
        append([(bytes_field(116, bytes_field(1, digest_wire(plan))), 34 * day)], 34 * day, base=anchors[-1])
        anchor(35 * day, compacted=True, prior_compacted=True, settled=True, released=True,
               prior_released=True, owed=(6,))
        checkpoint_cut = base_cut

        append([(bytes_field(17, cls._member_record_wire(
            member, creator, recovery_xwing.public, name="late", epoch=epoch0)), 36 * day)],
            36 * day, base=anchors[-1], authority=True)
        admission = (creator, len(log), recover.blake3_hash(log[-1]))
        append([(locator_s, 37 * day), (readable_record, 37 * day)], 37 * day, base=anchors[-1])
        member_log = [cls._sign_segment(
            member_sk, 1, vault_id, epoch0, epoch0_key, [(late_record, 38 * day)], 38 * day,
            base_anchor=anchors[-1], listed=[admission],
            auth_deps=[(creator, authority_tip[1], *admission[1:])], nonce=next_nonce())]
        if replacement:
            files.update(object_q)
            member_log.append(cls._sign_segment(
                member_sk, 2, vault_id, epoch0, epoch0_key, [(locator_q, 39 * day)], 39 * day,
                prev=recover.blake3_hash(member_log[0]), base_anchor=anchors[-1], listed=[admission],
                auth_deps=[(creator, authority_tip[1], *admission[1:])], nonce=next_nonce()))

        name, wire = cls._sign_recovery_envelope(
            creator_sk, 1, vault_id, creator, genesis_hash, epoch1, recovery_xwing,
            {epoch0: epoch0_key, epoch1: epoch1_key}, nonce=next_nonce())
        files[name] = wire
        files["cipherfs-store.json"] = json.dumps({
            "format": "cipherfs-store", "version": 1,
            "vault_id": recover.base32(vault_id), "name_encoding": "base32-crockford",
            "sequence_shard_chars": 13, "hash_shard_chars": 1,
        }).encode()
        files["s/" + recover.base32(store_id)] = b""

        def container(author, first, segments):
            content = recover.CONTAINER_HEADER + b"".join(struct.pack(">I", len(s)) + s for s in segments)
            sequence = "%016x" % first
            return {"i/%s/%s/%s-%016x-b3-%s-%08x" % (
                recover.base32(author), sequence[:13], sequence, first + len(segments) - 1,
                recover.base32(recover.blake3_hash(content)), len(content)): content}

        late_log = container(member, 1, member_log)
        shapes = {"full log": {**container(creator, 1, log), **late_log},
                  "checkpoint and tail": {
                      **container(creator, checkpoint_cut + 1, log[checkpoint_cut:]), **late_log}}
        return recovery_secret, files, shapes, {"readable": readable, "late": late}, anchors[-1]

    def _compacted_pack_outcomes(self, **history):
        """What each store shape makes of the history, by shape."""
        import subprocess
        import sys
        import tempfile

        tools = Path(recover.__file__).resolve().parent
        secret, files, shapes, versions, head = self._compacted_pack_history(**history)
        names = {identity: name for name, identity in versions.items()}
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=recover.recovery_key_text(secret))
        outcomes = {}
        for shape, log in shapes.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "store"
                for relative, content in {**files, **log}.items():
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                store = recover.Store(str(root), secret)
                # Both readers verify the same history up to the same anchor, so
                # any difference below is one of judgement, not of damage.
                self.assertEqual(store.admitted_anchors[-1], head, shape)
                self.assertEqual(len(store.admitted_anchors), 4, shape)
                self.assertEqual(store.partial_reasons, [], shape)
                self.assertEqual(len(store.compacted_packs), 0 if history.get("repacked") else 1, shape)
                self.assertEqual(hasattr(store, "checkpoint_versions"), shape != "full log")
                outcome = {
                    "index expired": {name: store.version_index_expired(store.versions[identity])
                                      for name, identity in versions.items()},
                    "shown": {path: names.get(shown.id, "other") for path, shown, _ in store.current_files()},
                }
                for script in ("recover.py", "recover_stream.py"):
                    target = Path(tmp) / ("out-" + script)
                    result = subprocess.run(
                        [sys.executable, "-B", str(tools / script), "export-store", str(root), str(target)],
                        env=environment, capture_output=True, text=True)
                    self.assertNotIn("Traceback", result.stderr)
                    exported = {item.name: item.read_bytes() for item in target.iterdir()}
                    report = exported.pop("missing.json", None)
                    outcome[script] = {"exit": result.returncode, "files": exported,
                                       "expired": [line for line in result.stderr.splitlines()
                                                   if line.startswith("content expired: ")],
                                       "missing.json": None if report is None else json.loads(report)}
                outcomes[shape] = outcome
        return outcomes

    def test_compacted_pack_gives_a_late_version_the_same_expiry_with_or_without_the_old_log(self):
        """FORMAT.md §7.1: keeping more of the log must not change the shown version.

        The only pack of the late version's unit is in `compacted_packs_pages`.
        The full log still holds its locator; the checkpoint omits it. In both the
        version waits for its content and has not expired."""
        self.maxDiff = None
        outcomes = self._compacted_pack_outcomes()
        self.assertEqual(outcomes["full log"], outcomes["checkpoint and tail"])
        self.assertEqual(outcomes["full log"], self.LATE_CONTENT_PENDING)

    # `contended` is missing without being reported as expired.
    LATE_CONTENT_PENDING = {
        "index expired": {"readable": False, "late": False},
        "shown": {"contended": "late", "old": "other"},
        **{script: {
            "exit": 3, "expired": [], "files": {"old": b"bytes that replaced them"},
            "missing.json": {**count, "missing_paths": ["contended"],
                             "colliding_paths": [], "partial_reasons": []},
        } for script, count in (("recover.py", {}), ("recover_stream.py", {"missing_files_count": 1}))},
    }

    def test_released_pack_that_is_not_compacted_expires_a_late_version_in_both_store_shapes(self):
        """The pack keeps a live unit that was repacked, so checkpoints keep its
        locator and it counts as a released location."""
        self.maxDiff = None
        outcomes = self._compacted_pack_outcomes(repacked=True)
        for shape, outcome in outcomes.items():
            with self.subTest(shape=shape):
                self.assertEqual(outcome, {
                    "index expired": {"readable": False, "late": True},
                    "shown": {"contended": "readable", "old": "other"},
                    **{script: {"exit": 0, "expired": [], "missing.json": None,
                                "files": {"contended": b"readable contender",
                                          "old": b"bytes that replaced them"}}
                       for script in ("recover.py", "recover_stream.py")},
                })

    def test_compacted_pack_still_in_the_store_is_read_by_a_reader_that_holds_its_locator(self):
        """FORMAT.md §5.4: both readers judge alike and show the late version. Only
        the reader of the full log knows where its unit lies, so the exports
        differ: that is physical availability, not the expiry rule."""
        self.maxDiff = None
        outcomes = self._compacted_pack_outcomes(old_pack_present=True)
        full, cold = outcomes["full log"], outcomes["checkpoint and tail"]
        self.assertEqual(cold, self.LATE_CONTENT_PENDING)
        for key in ("index expired", "shown"):
            self.assertEqual(full[key], cold[key])
        for script in ("recover.py", "recover_stream.py"):
            self.assertEqual(full[script], {
                "exit": 0, "expired": [], "missing.json": None,
                "files": {"contended": b"bytes written twice", "old": b"bytes that replaced them"}})

    def test_late_version_is_shown_alike_once_its_new_pack_is_published(self):
        self.maxDiff = None
        outcomes = self._compacted_pack_outcomes(replacement=True)
        self.assertEqual(outcomes["full log"], outcomes["checkpoint and tail"])
        outcome = outcomes["full log"]
        self.assertEqual(outcome["index expired"], {"readable": False, "late": False})
        self.assertEqual(outcome["shown"], {"contended": "late", "old": "other"})
        for script in ("recover.py", "recover_stream.py"):
            self.assertEqual(outcome[script], {
                "exit": 0, "expired": [], "missing.json": None,
                "files": {"contended": b"bytes written twice", "old": b"bytes that replaced them"}})

    def test_locations_in_compacted_packs_do_not_count_towards_expiry(self):
        import tempfile
        body = b"stored unit"
        unit_id, size = recover.blake3_hash(body), len(body)
        released, compacted, live = "released.pack", "compacted.pack", "live.pack"
        # (locations, pack bytes in the store, index expired, content expired, readable)
        cases = (
            ([compacted], {}, False, False, False),
            ([compacted], {compacted: body}, False, False, True),
            ([released], {}, True, True, False),
            ([released, compacted], {}, True, True, False),
            ([released, compacted], {compacted: body}, True, False, True),
            ([released, compacted], {compacted: bytes(size)}, True, False, False),
            ([live, compacted], {}, False, False, False),
            ([live, released, compacted], {}, False, False, False),
        )
        for locations, present, index_expired, expired, readable in cases:
            with self.subTest(locations=locations, present=sorted(present)), \
                    tempfile.TemporaryDirectory() as tmp:
                for name, content in present.items():
                    (Path(tmp) / name).write_bytes(content)
                store, version = Format1RethinkTests._released_unit_store(
                    Path(tmp), {unit_id: [(name, size, 1, name != live) for name in locations]})
                store.cas.compacted_paths = frozenset({compacted})
                version.content.size = size
                self.assertIs(store.version_index_expired(version), index_expired)
                self.assertIs(store.version_expired(version), expired)
                if readable:
                    self.assertEqual(b"".join(store.iter_content(version)), body)
                else:
                    with self.assertRaises(recover.MissingExportContent) as failure:
                        list(store.iter_content(version))
                    self.assertEqual(str(failure.exception), "content expired" if expired else "")

    def test_a2_49_byte_compacted_leaf_and_strict_compacted_parent_validation(self):
        from types import SimpleNamespace
        self.assertEqual(recover.COMPACTED_PAGE_MAX_IDS, 21399)
        self.assertEqual(8 + recover.COMPACTED_PAGE_MAX_IDS * 49, 1048559)

        file_x, file_y = bytes([0x11]) * 16, bytes([0x22]) * 16
        key_x, key_y = bytes([0x31]) * 16, bytes([0x32]) * 16
        dir_id, dir_key = bytes([0x44]) * 16, bytes([0x45]) * 16
        obj_x, obj_y = bytes([0x51]) * 16, bytes([0x52]) * 16

        def ver(vid, fid, obj_key, ns, entry_kind, parents, seq, *, tombstone=False):
            return SimpleNamespace(
                id=vid, file_id=fid, object_key=obj_key, namespace_kind=ns, entry_kind=entry_kind,
                is_directory=(entry_kind == 2), is_tombstone=tombstone, parents=parents,
                time_ms=seq * 1000, device=bytes([1]) * 32, seq=seq, ordinal=0,
            )

        p_obj_x = bytes([0x01]) * 32
        p_path_x = bytes([0x02]) * 32
        p_path_y = bytes([0x03]) * 32
        p_dir = bytes([0x04]) * 32
        compacted_meta = {
            p_obj_x: (obj_x, 3),
            p_path_x: (file_x, 1),
            p_path_y: (file_y, 1),
            p_dir: (dir_id, 2),
        }

        # 1. Cross-file OBJECT compacted parent is REJECTED; own-file OBJECT compacted parent ACCEPTED.
        bad_obj = ver(bytes([0x10]) * 32, obj_y, b"y", 2, 1, [p_obj_x], 2)
        ok_obj = ver(bytes([0x11]) * 32, obj_x, b"x", 2, 1, [p_obj_x], 3)
        self.assertEqual(set(recover.select_identity_versions([bad_obj, ok_obj], compacted=compacted_meta)),
                         {ok_obj.id})

        # 2. PATH file citing compacted PATH dir or OBJECT file is REJECTED.
        bad_pf_dir = ver(bytes([0x12]) * 32, file_x, key_x, 1, 1, [p_path_x, p_dir], 4)
        bad_pf_obj = ver(bytes([0x13]) * 32, file_x, key_x, 1, 1, [p_path_x, p_obj_x], 5)
        # 3. PATH dir citing compacted PATH file is REJECTED; own-dir parent ACCEPTED.
        bad_dir = ver(bytes([0x14]) * 32, dir_id, dir_key, 1, 2, [p_path_x], 6)
        ok_dir = ver(bytes([0x15]) * 32, dir_id, dir_key, 1, 2, [p_dir], 7)
        # 4. PATH file citing ONLY cross-file compacted PATH file (no own_parent) REJECTED.
        bad_cross_only = ver(bytes([0x16]) * 32, file_x, key_x, 1, 1, [p_path_y], 8)
        # 5. Legal cross-file PATH file merge (own-file parent + cross-file compacted PATH file) ACCEPTED.
        ok_cross_merge = ver(bytes([0x17]) * 32, file_x, key_x, 1, 1, [p_path_x, p_path_y], 9)
        sel = recover.select_identity_versions(
            [bad_pf_dir, bad_pf_obj, bad_dir, ok_dir, bad_cross_only, ok_cross_merge],
            compacted=compacted_meta,
        )
        self.assertEqual(set(sel), {ok_dir.id, ok_cross_merge.id})

        # 6. Late branch `c` from compacted `p` keeps `{a, b, c}`; merge `m([a, c])` keeps `{b, m}`.
        va = ver(bytes([0x21]) * 32, file_x, key_x, 1, 1, [p_path_x], 10)
        vb = ver(bytes([0x22]) * 32, file_x, key_x, 1, 1, [p_path_x], 11)
        vc = ver(bytes([0x23]) * 32, file_x, key_x, 1, 1, [p_path_x], 12)
        vm = ver(bytes([0x24]) * 32, file_x, key_x, 1, 1, [va.id, vc.id], 13)
        verified_heads = {va.id, vb.id}
        verified_ancestors = {va.id, vb.id}
        sel_c = recover.select_identity_versions(
            [va, vb, vc], verified_heads=verified_heads,
            verified_ancestors=verified_ancestors, compacted={p_path_x: (file_x, 1)})
        suffix_c = sel_c.keys() - verified_ancestors
        heads_c = (verified_heads | suffix_c) - {p for vid in suffix_c for p in sel_c[vid].parents}
        self.assertEqual(heads_c, {va.id, vb.id, vc.id})
        sel_m = recover.select_identity_versions(
            [va, vb, vc, vm], verified_heads=verified_heads,
            verified_ancestors=verified_ancestors, compacted={p_path_x: (file_x, 1)})
        suffix_m = sel_m.keys() - verified_ancestors
        heads_m = (verified_heads | suffix_m) - {p for vid in suffix_m for p in sel_m[vid].parents}
        self.assertEqual(heads_m, {vb.id, vm.id})

    def test_open_enum_retirement_reason(self):
        author = device_public_key(51)
        target = bytes([0x55]) * 32
        self.assertEqual(recover.format_retirement_reason(1), "explicit")
        self.assertEqual(recover.format_retirement_reason(2), "policy")
        self.assertEqual(recover.format_retirement_reason(99), "unknown(99)")
        self.assertEqual(recover.format_retirement_reason(0x7fffffff), "unknown(2147483647)")
        for bad_reason in (0, 0x80000000):
            with self.assertRaises(recover.FormatError):
                recover.format_retirement_reason(bad_reason)
        body_99 = (bytes_field(1, author) + uint_field(2, 500)
                   + bytes_field(3, recover._digest_wire(target)) + uint_field(4, 99))
        recover.check_core_record(80, body_99, author)
        body_0 = bytes_field(1, author) + uint_field(2, 500) + bytes_field(3, recover._digest_wire(target))
        with self.assertRaises(recover.FormatError):
            recover.check_core_record(80, body_0, author)

    def test_a3_vault_wide_reclamation_deletes_survivors_disjointness(self):
        from types import SimpleNamespace
        store_a, store_b = bytes([0x0a]) * 16, bytes([0x0b]) * 16
        pack_p = bytes([6]) * 32 + struct.pack(">QI", 1, 1) + bytes([1]) * 32 + struct.pack(">I", 101)
        pack_q = bytes([6]) * 32 + struct.pack(">QI", 2, 1) + bytes([2]) * 32 + struct.pack(">I", 102)
        plan_a, plan_b = bytes([0x1a]) * 32, bytes([0x1b]) * 32

        # Opposite-repack cross-store (P->Q and Q->P): first accepted, second rejected; reversed order flips.
        self.assertEqual(
            recover.evaluate_reclamation_plans([
                (plan_a, store_a, [pack_p], [pack_q]),
                (plan_b, store_b, [pack_q], [pack_p]),
            ]),
            [(plan_a, 1), (plan_b, 2)],
        )
        self.assertEqual(
            recover.evaluate_reclamation_plans([
                (plan_b, store_b, [pack_q], [pack_p]),
                (plan_a, store_a, [pack_p], [pack_q]),
            ]),
            [(plan_b, 1), (plan_a, 2)],
        )
        # Same-direction cross-store (P->Q on both stores): BOTH accepted!
        self.assertEqual(
            recover.evaluate_reclamation_plans([
                (plan_a, store_a, [pack_p], [pack_q]),
                (plan_b, store_b, [pack_p], [pack_q]),
            ]),
            [(plan_a, 1), (plan_b, 1)],
        )
        # Same-store duplicate delete: second rejected.
        self.assertEqual(
            recover.evaluate_reclamation_plans([
                (plan_a, store_a, [pack_p], [pack_q]),
                (plan_b, store_a, [pack_p], [pack_q]),
            ]),
            [(plan_a, 1), (plan_b, 2)],
        )

        # Verify Store.verify_reclamation_plans rejects an AnchorCandidate accepting opposite cross-store plans.
        vault, epoch, key = bytes([1]) * 16, bytes([2]) * 32, bytes([3]) * 32
        anchor_prev = bytes([4]) * 32
        index_key = recover.derive_key(recover.INDEX_KEY, key)
        store = recover.Store.__new__(recover.Store)
        store.accepted = {}
        store.vault_id = vault
        store.hash_shard_chars = 1
        store.sequence_shard_digits = 13
        store.epoch_keys = {epoch: key}
        store.partial_reasons = []
        authority = SimpleNamespace(can_write_at=lambda *_: False)

        def make_repack_plan(st_id, src_pack, surv_pack, nonce_b):
            entry = src_pack + struct.pack(">II", 1, 1) + bytes([9]) * 32 + surv_pack
            plain = st_id + struct.pack(">I", 1) + entry
            wire = seal_page(recover.PAGE_KIND_REPACKED_PACKS, epoch, plain, vault, index_key, bytes([nonce_b]) * 24)
            name = recover._checkpoint_data_name(recover.blake3_hash(wire), len(wire), 1)
            ref = bytes_field(1, recover._digest_wire(recover.blake3_hash(wire))) + uint_field(2, len(wire))
            plist = uint_field(1, 1) + bytes_field(2, ref)
            src_len = struct.unpack(">I", src_pack[76:80])[0]
            inner = (bytes_field(1, recover._digest_wire(anchor_prev)) + bytes_field(2, st_id)
                     + bytes_field(4, plist) + uint_field(6, 1) + uint_field(7, src_len) + uint_field(8, 1))
            pid = recover.parse_reclamation_plan(inner)["identity"]
            return pid, bytes_field(115, inner), (name, wire)

        pid_a, raw_a, page_a = make_repack_plan(store_a, pack_p, pack_q, 1)
        pid_b_opp, raw_b_opp, page_b_opp = make_repack_plan(store_b, pack_q, pack_p, 2)
        pid_b_same, raw_b_same, page_b_same = make_repack_plan(store_b, pack_p, pack_q, 3)
        admitted = bytes([12]) * 32
        author = bytes([13]) * 32
        opp_cands = {admitted: {"previous_anchor": anchor_prev,
                                "plans": sorted([(pid_a, 1, author), (pid_b_opp, 1, author)])}}
        with self.assertRaisesRegex(recover.FormatError, "conflicting deletes and survivors"):
            store.verify_reclamation_plans(
                opp_cands, dict([page_a, page_b_opp]), set(),
                anchor_chain=[admitted], archived_records=[raw_a, raw_b_opp], authority=authority)
        same_cands = {admitted: {"previous_anchor": anchor_prev,
                                 "plans": sorted([(pid_a, 1, author), (pid_b_same, 1, author)])}}
        released = store.verify_reclamation_plans(
            same_cands, dict([page_a, page_b_same]), set(),
            anchor_chain=[admitted], archived_records=[raw_a, raw_b_same], authority=authority)
        self.assertEqual(released, {recover.pack_id_object_path(pack_p, 13)})

    def test_a4_content_scheme_set_comparison_ignores_unknown_fields(self):
        from types import SimpleNamespace
        vault_id = bytes([0x71]) * 16
        epoch = bytes([0x72]) * 32
        verifier_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x73]) * 32)
        verifier_pk = verifier_sk.public_key().public_bytes_raw()
        member_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x74]) * 32)
        member_dev = member_sk.public_key().public_bytes_raw()
        recipient_pub = recover.XWingPrivateKey(bytes([0x75]) * 32).public

        schemes_plain = bytes.fromhex("0a020102")          # schemes = [1, 2]
        schemes_extra = bytes.fromhex("0a0201021001")      # schemes = [1, 2] + unknown field 2 = 1
        schemes_three = bytes.fromhex("0a03010203")        # schemes = [1, 2, 3]

        def make_proof(body_schemes):
            body = (bytes_field(1, vault_id) + bytes_field(2, member_dev)
                    + bytes_field(3, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recipient_pub))
                    + uint_field(4, 1) + uint_field(5, 1)
                    + bytes_field(6, b"m") + bytes_field(7, b"owner") + uint_field(8, 1))
            if body_schemes is not None:
                body += bytes_field(9, body_schemes)
            body += bytes_field(10, recover._digest_wire(epoch))
            sig = verifier_sk.sign(recover.RECOVERY_ENROLLMENT.encode() + b"\x00" + body)
            return (bytes_field(1, body)
                    + bytes_field(2, uint_field(1, 1) + bytes_field(2, sig))
                    + bytes_field(3, uint_field(1, 1) + bytes_field(2, verifier_pk)))

        store = recover.Store.__new__(recover.Store)
        store.vault_id = vault_id
        store.recovery_verifiers = {epoch: verifier_pk}
        seg = SimpleNamespace(seq=1, device=member_dev)

        # Unknown extension field on open ContentSchemeSet matches cleanly!
        m_ok = recover.Message(self._member_record_wire(
            member_dev, member_dev, recipient_pub, access_role=1, storage_role=1, name="m",
            owner_label="owner", max_format=1, schemes_raw=schemes_plain, epoch=epoch,
            recovery_proof=make_proof(schemes_extra)))
        self.assertTrue(store.self_admission(m_ok, seg))

        # Different scheme list ([1, 2] vs [1, 2, 3]) or presence mismatch is rejected.
        for m_sc, b_sc in ((schemes_plain, schemes_three), (None, schemes_plain), (schemes_plain, None)):
            m_bad = recover.Message(self._member_record_wire(
                member_dev, member_dev, recipient_pub, access_role=1, storage_role=1, name="m",
                owner_label="owner", max_format=1, schemes_raw=m_sc, epoch=epoch,
                recovery_proof=make_proof(b_sc)))
            with self.assertRaises(recover.FormatError):
                store.self_admission(m_bad, seg)

    def test_b1_genesis_commit_time_matches_across_log_and_archive_paths(self):
        vault_id = bytes([0x81]) * 16
        creator_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x82]) * 32)
        creator = creator_sk.public_key().public_bytes_raw()
        recipient_pub = recover.XWingPrivateKey(bytes([0x83]) * 32).public
        epoch0_key = bytes([0x84]) * 32
        epoch0 = recover.derive_key(recover.EPOCH_IDENTITY, epoch0_key)
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)

        # Genesis commit_time=10, second record commit_time=12, segment sealed_time=20.
        gen_wire = self._sign_segment(
            creator_sk, 1, vault_id, epoch0, epoch0_key,
            [(bytes_field(16, b""), 10),
             (bytes_field(17, self._member_record_wire(
                 creator, creator, recipient_pub, access_role=3, storage_role=1, epoch=epoch0)), 12)],
            sealed_ms=20, carries_authority=True, nonce=bytes([1]) * 24)
        gen_hash = recover.blake3_hash(gen_wire)
        gen_seg = recover.open_core_segment(gen_wire, {epoch0: index0}, anchor_evidence_only=True)
        cfg = recover.anchor_configuration_digest(vault_id, [creator])

        for finalized_ms, expect_ok in ((15, True), (11, False)):
            with self.subTest(finalized_ms=finalized_ms):
                cand_wire = self._build_candidate_wire(
                    vault_id, gen_hash, 1, creator, 1, bytes([0x91]) * 32, 300,
                    [(creator, 1, gen_hash)], [(creator, 1, 1, gen_hash)], cfg, finalized_ms)
                cand_id = recover.derive_key(recover.ANCHOR_CANDIDATE, cand_wire)
                pre = recover._anchor_vote_preimage(vault_id, gen_hash, cand_id, False)
                vote_wire = (bytes_field(1, recover._digest_wire(cand_id))
                             + bytes_field(2, recover._digest_wire(gen_hash))
                             + bytes_field(3, uint_field(1, 1) + bytes_field(2, creator_sk.sign(pre))))
                carrier_wire = self._sign_segment(
                    creator_sk, 2, vault_id, epoch0, epoch0_key,
                    [(bytes_field(113, cand_wire), 25), (bytes_field(114, vote_wire), 25)],
                    sealed_ms=25, prev=gen_hash, base_anchor=gen_hash,
                    auth_prev=(creator, 1, 1, gen_hash), carries_authority=False, nonce=bytes([2]) * 24)
                carrier_seg = recover.open_core_segment(carrier_wire, {epoch0: index0}, anchor_evidence_only=True)

                # Full-log path:
                log_store = recover.Store.__new__(recover.Store)
                log_store.vault_id = vault_id
                log_store.genesis = (vault_id, creator, gen_hash)
                log_store.genesis_epoch = epoch0
                log_store.epoch_keys = {epoch0: epoch0_key}
                log_store.accepted = {(creator, 1): gen_seg, (creator, 2): carrier_seg}
                log_store.stop_notices = []
                if expect_ok:
                    recover.verify_store_anchor_links(log_store, [cand_id])
                else:
                    with self.assertRaisesRegex(recover.FormatError, "precedes the verified history"):
                        recover.verify_store_anchor_links(log_store, [cand_id])

                # Archive path:
                arch = (bytes_field(1, cand_wire)
                        + bytes_field(2, self._vote_proof_entry(creator_sk, vault_id, gen_hash, cand_id)))
                auth_list, auth_pages = self._archive_pages(
                    [gen_wire], recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, epoch0, index0, 3)
                anc_list, anc_pages = self._archive_pages(
                    [arch], recover.PAGE_KIND_ANCHOR_ARCHIVE, vault_id, epoch0, index0, 4)
                _, m_wire = self._sign_manifest(
                    creator_sk, 2, vault_id, epoch0, epoch0_key, cand_id,
                    [(creator, 1, gen_hash)], [(creator, 1, 1, gen_hash)],
                    auth_list, anc_list,
                    archive_bytes=sum(len(w) for w in list(auth_pages.values()) + list(anc_pages.values())),
                    nonce=bytes([5]) * 24)
                manifest = recover.open_checkpoint_manifest(m_wire, index0, vault_id)
                arch_store = recover.Store.__new__(recover.Store)
                arch_store.vault_id = vault_id
                arch_store.genesis = (vault_id, creator, gen_hash)
                arch_store.genesis_epoch = epoch0
                arch_store.epoch_keys = {epoch0: epoch0_key}
                arch_store.hash_shard_chars = 1
                arch_store.accepted = {}
                arch_store.stop_notices = []
                data = dict(auth_pages)
                data.update(anc_pages)
                if expect_ok:
                    recover.verify_checkpoint_archives(arch_store, manifest, data)
                    later_key = bytes([0x85]) * 32
                    later = recover.derive_key(recover.EPOCH_IDENTITY, later_key)
                    arch_store.epoch_keys[later] = later_key
                    self.assertEqual(set(recover.checkpoint_index_keys(arch_store, manifest.cut_epochs)),
                                     {epoch0})
                    # All envelopes agree, but this cut only opened the genesis epoch.
                    index = recover.derive_key(recover.INDEX_KEY, later_key)
                    auth, originals = self._archive_pages(
                        [gen_wire], recover.PAGE_KIND_AUTHORITY_ARCHIVE, vault_id, later, index, 6)
                    anchors, proofs = self._archive_pages(
                        [arch], recover.PAGE_KIND_ANCHOR_ARCHIVE, vault_id, later, index, 7)
                    pages = {**originals, **proofs}
                    _, signed = self._sign_manifest(
                        creator_sk, 3, vault_id, later, later_key, cand_id,
                        [(creator, 1, gen_hash)], [(creator, 1, 1, gen_hash)], auth, anchors,
                        archive_bytes=sum(map(len, pages.values())), nonce=bytes([8]) * 24)
                    future = recover.open_checkpoint_manifest(signed, index, vault_id)
                    with self.assertRaisesRegex(recover.FormatError, "epoch is outside the cut"):
                        recover.verify_checkpoint_archives(arch_store, future, pages)
                else:
                    with self.assertRaisesRegex(recover.FormatError, "precedes the verified history"):
                        recover.verify_checkpoint_archives(arch_store, manifest, data)

    def test_b2_stateless_single_shot_retirement_and_post_pruning_resubmission(self):
        from types import SimpleNamespace
        author = b"a" * 32
        target = bytes([0x41]) * 32
        v_head = bytes([0x42]) * 32
        rid = bytes([0x43]) * 32
        grace = 1000
        policy_msg = recover.Message(uint_field(4, grace))
        policy_ev = SimpleNamespace(time_ms=1, before=lambda other: True,
                                    source=SimpleNamespace(records=[b"p"]), ordinal=0)
        proposal = SimpleNamespace(device=author, seq=1, ordinal=0, time_ms=10,
                                   before=lambda ev: (ev.device, ev.seq) > (author, 1))
        a1 = {"frontier": [(author, 1, b"h1")], "finalized_epoch_ms": 1000}
        a2 = {"frontier": [(author, 2, b"h2")], "finalized_epoch_ms": 2000}
        a3_cand = {"frontier": [(author, 3, b"h3")], "finalized_epoch_ms": 3000}

        # At H=2 (finalized=2000 == D): target is still a head -> NOT retired.
        cut_h2 = ({target: None}, {b"f": [target]}, [(policy_ev, policy_msg)],
                  {rid: [(proposal, None, [target])]}, [])
        self.assertEqual(recover.anchor_retirement_selections(None, a2, {}, cut_h2, [a1]), set())

        # At H=3 (finalized=3000 >= D): v_head now covers target (target is no longer a head),
        # NO new proposal -> H=3 MUST NOT retire target (already judged at H=2)!
        cut_h3 = ({target: None, v_head: None}, {b"f": [v_head]}, [(policy_ev, policy_msg)],
                  {rid: [(proposal, None, [target])]}, [])
        self.assertEqual(recover.anchor_retirement_selections(None, a3_cand, {}, cut_h3, [a1, a2]), set())
        # Archive/pruned view (settled proposal already pruned from base_anchor=A_2): also empty!
        cut_h3_pruned = ({target: None, v_head: None}, {b"f": [v_head]}, [(policy_ev, policy_msg)], {}, [])
        self.assertEqual(recover.anchor_retirement_selections(None, a3_cand, {}, cut_h3_pruned, [a1, a2]), set())

        # Zero grace: g=1 -> NOT judged at H=1, judged at H=2, NOT reconsidered at H=3.
        zero_policy = recover.Message(b"")
        cut_zero = ({target: None, v_head: None}, {b"f": [v_head]}, [(policy_ev, zero_policy)],
                    {rid: [(proposal, None, [target])]}, [])
        self.assertEqual(recover.anchor_retirement_selections(None, a1, {}, cut_zero, []), set())
        self.assertEqual(recover.anchor_retirement_selections(None, a2, {}, cut_zero, [a1]), {target})
        self.assertEqual(recover.anchor_retirement_selections(None, a3_cand, {}, cut_zero, [a1, a2]), set())

        # Post-pruning re-submission of identical RetirementBody at (author, seq=3) after A_2 settled seq=1:
        # Starts a fresh grace period from A_3 (finalized=3000 -> D2=4000) and ignores cancellation at seq=2!
        cancel_old = SimpleNamespace(
            device=author, seq=2, ordinal=0, tag=81,
            value=recover.Message(bytes_field(1, recover._digest_wire(rid))))
        resub = SimpleNamespace(device=author, seq=3, ordinal=0, time_ms=10,
                                before=lambda ev: (ev.device, ev.seq) > (author, 3))
        a4_before = {"frontier": [(author, 4, b"h4")], "finalized_epoch_ms": 3999}
        a4_due = {"frontier": [(author, 4, b"h4")], "finalized_epoch_ms": 4000}
        # Full-log cut (has both seq=1 and seq=3):
        cut_full = ({target: None, v_head: None}, {b"f": [v_head]}, [(policy_ev, policy_msg)],
                    {rid: [(proposal, None, [target]), (resub, None, [target])]}, [cancel_old])
        # Pruned cut (only has seq=3):
        cut_pruned = ({target: None, v_head: None}, {b"f": [v_head]}, [(policy_ev, policy_msg)],
                      {rid: [(resub, None, [target])]}, [cancel_old])
        for label, cut in (("full-log", cut_full), ("pruned", cut_pruned)):
            with self.subTest(path=label):
                self.assertEqual(recover.anchor_retirement_selections(None, a4_before, {}, cut, [a1, a2, a3_cand]), set())
                self.assertEqual(recover.anchor_retirement_selections(None, a4_due, {}, cut, [a1, a2, a3_cand]), {target})

    def test_b3_cut_projected_membership_view_log_and_archive_paths(self):
        vault_id = bytes([0x91]) * 16
        creator_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x92]) * 32)
        creator = creator_sk.public_key().public_bytes_raw()
        peer_sk = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x93]) * 32)
        peer = peer_sk.public_key().public_bytes_raw()
        recipient_pub = recover.XWingPrivateKey(bytes([0x94]) * 32).public
        epoch0_key = bytes([0x95]) * 32
        epoch0 = recover.derive_key(recover.EPOCH_IDENTITY, epoch0_key)
        index0 = recover.derive_key(recover.INDEX_KEY, epoch0_key)

        # Genesis: creator (admin, Full=1, max_format=1), peer (writer, Partial=2, max_format=1).
        gen_wire = self._sign_segment(
            creator_sk, 1, vault_id, epoch0, epoch0_key,
            [(bytes_field(16, b""), 10),
             (bytes_field(17, self._member_record_wire(
                 creator, creator, recipient_pub, access_role=3, storage_role=1,
                 max_format=1, epoch=epoch0)), 10),
             (bytes_field(17, self._member_record_wire(
                 peer, creator, recipient_pub, access_role=1, storage_role=2,
                 name="peer", max_format=1, epoch=epoch0)), 10)],
            sealed_ms=10, carries_authority=True, nonce=bytes([1]) * 24)
        gen_hash = recover.blake3_hash(gen_wire)
        gen_seg = recover.open_core_segment(gen_wire, {epoch0: index0}, anchor_evidence_only=True)

        # peer seq=1: MemberUpdate Partial->Full + max_format=2 + schemes=[1, 2, 3].
        schemes_123 = bytes_field(1, bytes([1, 2, 3]))
        p1_wire = self._sign_segment(
            peer_sk, 1, vault_id, epoch0, epoch0_key,
            [(bytes_field(18, uint_field(2, 1) + uint_field(3, 2) + bytes_field(4, schemes_123)), 20)],
            sealed_ms=20, base_anchor=gen_hash, listed=[(creator, 1, gen_hash)],
            auth_deps=[(creator, 1, 1, gen_hash)], carries_authority=True, nonce=bytes([2]) * 24)
        p1_hash = recover.blake3_hash(p1_wire)
        p1_seg = recover.open_core_segment(p1_wire, {epoch0: index0}, anchor_evidence_only=True)

        # creator seq=2: MemberUpdate Full->Partial (omitting max_format & name!).
        c2_wire = self._sign_segment(
            creator_sk, 2, vault_id, epoch0, epoch0_key,
            [(bytes_field(18, uint_field(2, 2)), 30)],
            sealed_ms=30, prev=gen_hash, base_anchor=gen_hash,
            auth_prev=(creator, 1, 1, gen_hash), carries_authority=True, nonce=bytes([3]) * 24)
        c2_hash = recover.blake3_hash(c2_wire)
        c2_seg = recover.open_core_segment(c2_wire, {epoch0: index0}, anchor_evidence_only=True)

        store = recover.Store.__new__(recover.Store)
        store.vault_id = vault_id
        store.genesis = (vault_id, creator, gen_hash)
        store.genesis_epoch = epoch0
        store.epoch_keys = {epoch0: epoch0_key}
        store.accepted = {(creator, 1): gen_seg, (peer, 1): p1_seg, (creator, 2): c2_seg}
        originals = dict(store.accepted)

        # Cut A: {(creator, 1), (peer, 1)} — peer is now Full (Partial->Full), creator is still Full
        # (creator's seq=2 Full->Partial update is OUTSIDE Cut A and MUST NOT apply retroactively!).
        cand_a = {
            "vault_id": vault_id,
            "frontier": sorted([(creator, 1, gen_hash), (peer, 1, p1_hash)]),
            "authority_tips": sorted([(creator, 1, 1, gen_hash), (peer, 1, 1, p1_hash)]),
        }
        # Archive path: peer (Partial->Full) ACCEPTED; creator (still Full at Cut A) ACCEPTED.
        _, _, auth_a_arch = recover.anchor_archived_cut_facts(store, cand_a, originals, publisher=peer)
        self.assertTrue(auth_a_arch.is_full_member(peer))
        self.assertTrue(auth_a_arch.is_full_member(creator))
        self.assertEqual(auth_a_arch.max_format(peer), 2)
        self.assertEqual(auth_a_arch.readable_content_schemes(peer), (1, 2, 3))
        self.assertEqual(auth_a_arch.active_readable_content_schemes(), (1, 2))
        recover.anchor_archived_cut_facts(store, cand_a, originals, publisher=creator)
        # Log path: exact same cut-projected view.
        _, _, auth_a_log = recover.anchor_cut_facts(store, cand_a, include_authority=True)
        self.assertTrue(auth_a_log.is_full_member(peer))
        self.assertTrue(auth_a_log.is_full_member(creator))
        self.assertEqual(auth_a_log.max_format(peer), 2)

        # Cut B: {(creator, 2), (peer, 1)} — creator is now Partial (Full->Partial) -> REJECTED!
        cand_b = {
            "vault_id": vault_id,
            "frontier": sorted([(creator, 2, c2_hash), (peer, 1, p1_hash)]),
            "authority_tips": sorted([(creator, 2, 2, c2_hash), (peer, 1, 1, p1_hash)]),
        }
        with self.assertRaisesRegex(recover.FormatError, "authorized full member"):
            recover.anchor_archived_cut_facts(store, cand_b, originals, publisher=creator)
        _, _, auth_b_arch = recover.anchor_archived_cut_facts(store, cand_b, originals, publisher=peer)
        _, _, auth_b_log = recover.anchor_cut_facts(store, cand_b, include_authority=True)
        self.assertFalse(auth_b_arch.is_full_member(creator))
        self.assertFalse(auth_b_log.is_full_member(creator))
        self.assertEqual(auth_b_log.max_format(creator), 1)
        self.assertEqual(auth_b_log.member_views[creator]["name"], "dev")

    def test_b4_select_current_uses_deterministic_index_only_expiration(self):
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = device_public_key(55)
            u_live, u_rel = bytes([0xa1]) * 32, bytes([0xa2]) * 32
            live_bytes, rel_bytes = b"live-pack-bytes", b"released-pack-bytes"
            live_path = recover.sharded_object_name("p", owner, 1, recover.blake3_hash(live_bytes), len(live_bytes), 13)
            rel_path = recover.sharded_object_name("p", owner, 2, recover.blake3_hash(rel_bytes), len(rel_bytes), 13)
            for p, data in ((live_path, live_bytes), (rel_path, rel_bytes)):
                dest = root / p
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)

            cas = recover.StoreCas(str(root), 13)
            cas.locations[u_live] = [(live_path, 0, len(live_bytes), recover.blake3_hash(live_bytes), len(live_bytes), (1, bytes(32), bytes(16)))]
            cas.locations[u_rel] = [(rel_path, 0, len(rel_bytes), recover.blake3_hash(rel_bytes), len(rel_bytes), (1, bytes(32), bytes(16)))]
            cas.released_paths = {rel_path}

            store = recover.Store.__new__(recover.Store)
            store.cas = cas
            store.released_paths = {rel_path}

            v_live = SimpleNamespace(
                id=bytes([1]) * 32, time_ms=100, device=b"a", seq=1, ordinal=0,
                is_tombstone=False, content=SimpleNamespace(units=[SimpleNamespace(id=u_live)]))
            v_rel = SimpleNamespace(
                id=bytes([2]) * 32, time_ms=900, device=b"b", seq=1, ordinal=0,
                is_tombstone=False, content=SimpleNamespace(units=[SimpleNamespace(id=u_rel)]))
            later = lambda a, b: (a.device, b.device) == (b"a", b"b")

            # Released pack PHYSICALLY PRESENT:
            # - Head selection (version_index_expired) MUST still pick v_live (same as when absent!).
            # - Physical check (version_expired) is False and Cas still opens the released pack!
            self.assertTrue(store.version_index_expired(v_rel))
            self.assertFalse(store.version_expired(v_rel))
            self.assertIs(recover.select_current([v_live, v_rel], later, store.version_index_expired), v_live)
            self.assertEqual(cas.get(u_rel, lambda extent, enc: extent), rel_bytes)

            # Released pack PHYSICALLY ABSENT:
            # - Head selection MUST be identical (v_live).
            # - Physical check (version_expired) is now True -> iter_content raises MissingExportContent("content expired").
            (root / rel_path).unlink()
            self.assertTrue(store.version_index_expired(v_rel))
            self.assertTrue(store.version_expired(v_rel))
            self.assertIs(recover.select_current([v_live, v_rel], later, store.version_index_expired), v_live)
            with self.assertRaisesRegex(recover.MissingExportContent, "content expired"):
                list(store.iter_content(v_rel))

    def test_b5_store_descriptor_and_algorithm_family_unsupported_version(self):
        base = dict(format="cipherfs-store", version=1, name_encoding="base32-crockford",
                    vault_id="0" * 26, sequence_shard_chars=13, hash_shard_chars=1)
        for overrides in (
            {"hash_shard_chars": 3},
            {"sequence_shard_chars": 11},
            {"sequence_shard_chars": 16},
            {"name_encoding": "base64url"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(recover.UnsupportedVersion):
                    recover.parse_store_descriptor(json.dumps(dict(base, **overrides)))
        for overrides in ({"hash_shard_chars": -1}, {"hash_shard_chars": True}, {"name_encoding": 1}):
            with self.subTest(corrupt=overrides):
                with self.assertRaises(recover.FormatError) as err:
                    recover.parse_store_descriptor(json.dumps(dict(base, **overrides)))
                self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)

        # Per-family algorithm IDs: PublicKeyAlgorithm=2 (X-Wing) is active, 3 is UnsupportedVersion, 0 is FormatError.
        self.assertEqual(recover.require_algorithm("public-key", 1), 1)
        self.assertEqual(recover.require_algorithm("public-key", 2), 2)
        with self.assertRaises(recover.UnsupportedVersion):
            recover.require_algorithm("public-key", 3)
        with self.assertRaises(recover.FormatError) as err:
            recover.require_algorithm("public-key", 0)
        self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)
        for family in ("hash", "aead", "signature", "signer-id-type", "object-name-encoding"):
            self.assertEqual(recover.require_algorithm(family, 1), 1)
            with self.assertRaises(recover.UnsupportedVersion):
                recover.require_algorithm(family, 2)
            with self.assertRaises(recover.FormatError) as err:
                recover.require_algorithm(family, 0)
            self.assertNotIsInstance(err.exception, recover.UnsupportedVersion)


def write_content_store(volumes, entries):
    """Write one signed store whose files are `entries`, each a tuple of path
    (None for an OBJECT entry), content type and list of unit plaintexts. Every
    unit has a pack of its own, dealt out over `volumes` in turn; everything
    else is on each volume. Returns (recovery key text, pack name by unit
    plaintext, object FileId texts)."""
    build = Format1FreezeReviewTests
    vault_id, epoch_key, secret = bytes([0x81]) * 16, bytes([0x82]) * 32, bytes([0x83]) * 32
    next_key = bytes([0x84]) * 32
    epoch = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key)
    next_epoch = recover.derive_key(recover.EPOCH_IDENTITY, next_key)
    recovery = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, secret))
    signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x85]) * 32)
    device = signer.public_key().public_bytes_raw()
    genesis = build._sign_segment(signer, 1, vault_id, epoch, epoch_key, [
        (bytes_field(16, b""), 100),
        (bytes_field(17, build._member_record_wire(
            device, device, recovery.public, max_format=1, epoch=epoch)), 100),
    ], 100, carries_authority=True, nonce=bytes([1]) * 24)
    genesis_hash = recover.blake3_hash(genesis)

    # A rotation signed by the recovery key confirms the vault identity.
    chain = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch + b"\x12\x20" + epoch_key,
        recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
        + recover.epoch_context(vault_id, next_epoch),
        bytes([2]) * 24, recover.derive_key(recover.EPOCH_CHAIN_KEY, next_key))
    rotation_signer = recover.Ed25519PrivateKey.from_private_bytes(
        recover.derive_key(recover.RECOVERY_SIGNING_KEY, secret))
    verifier = rotation_signer.public_key().public_bytes_raw()
    signature = rotation_signer.sign(recover.recovery_rotation_message(
        (vault_id, device, genesis_hash), recovery.public, verifier, next_epoch))
    epoch_records = [bytes_field(32, (
        bytes_field(1, recover._digest_wire(next_epoch)) + bytes_field(2, recover._digest_wire(epoch))
        + bytes_field(4, uint_field(1, 1) + bytes_field(2, bytes([2]) * 24) + bytes_field(3, chain))
        + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery.public))
        + bytes_field(17, uint_field(1, 1) + bytes_field(2, verifier))
        + bytes_field(19, uint_field(1, 1) + bytes_field(2, signature))))]
    records = []

    packs, pack_wires, objects = {}, {}, []

    def unit(plaintext):
        unit_id = recover.keyed_hash(recover.unit_names(epoch_key, bytes(16)), plaintext)
        if plaintext not in packs:
            slot = len(packs) + 1
            nonce = struct.pack(">Q", slot) * 3
            stored = nonce + recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                plaintext, recover.unit_aad(vault_id, bytes(16), epoch, unit_id), nonce,
                recover.unit_key(epoch_key, bytes(16), unit_id))
            identity = recover.blake3_hash(stored)
            group = (uint_field(1, 1) + bytes_field(2, recover._digest_wire(epoch))
                     + bytes_field(4, bytes_field(1, recover._digest_wire(unit_id))
                                   + uint_field(3, len(stored))))
            records.append(bytes_field(2, (
                uint_field(1, slot) + bytes_field(2, recover._digest_wire(identity))
                + uint_field(3, len(stored)) + bytes_field(4, group))))
            packs[plaintext] = recover.sharded_object_name("p", device, slot, identity, len(stored), 13)
            pack_wires[packs[plaintext]] = stored
        return bytes_field(1, recover._digest_wire(unit_id)) + uint_field(2, len(plaintext))

    for number, (path, content_type, plaintexts) in enumerate(entries, 1):
        units = [unit(plaintext) for plaintext in plaintexts]
        if not units:
            reference = bytes_field(16, b"")
        elif len(units) == 1:
            reference = bytes_field(17, units[0])
        else:
            leaf = b"".join(bytes_field(1, wire) for wire in units)
            records.append(bytes_field(3, leaf))
            reference = bytes_field(18, recover._digest_wire(
                recover.derive_key(recover.MANIFEST_LEAF, leaf)))
        object_key = struct.pack(">QQ", 0x86, number)
        body = uint_field(1, 1 if path is not None else 2) + bytes_field(2, object_key)
        if path is not None:
            body += bytes_field(4, path.encode())
        else:
            objects.append(recover.base32(recover.object_file_id(epoch_key, 2, 1, object_key)))
        if content_type == "inode/symlink":
            content = uint_field(6, 1) + reference
        else:
            content = bytes_field(4, content_type.encode()) + reference
        records.append(bytes_field(1, body + bytes_field(16, content)))

    second = build._sign_segment(
        signer, 2, vault_id, epoch, epoch_key, [(record, 200) for record in epoch_records], 200,
        prev=genesis_hash, auth_prev=(device, 1, 1, genesis_hash), carries_authority=True,
        nonce=bytes([3]) * 24)
    second_hash = recover.blake3_hash(second)
    segments = [genesis, second]
    if records:
        third = build._sign_segment(
            signer, 3, vault_id, epoch, epoch_key, [(record, 201) for record in records], 201,
            prev=second_hash, auth_prev=(device, 2, 2, second_hash), carries_authority=False,
            nonce=bytes([4]) * 24)
        segments.append(third)
    container = recover.CONTAINER_HEADER + b"".join(
        struct.pack(">I", len(wire)) + wire for wire in segments)
    first = "%016x" % 1
    shared = {
        "cipherfs-store.json": json.dumps({
            "format": "cipherfs-store", "version": 1, "vault_id": recover.base32(vault_id),
            "name_encoding": "base32-crockford", "sequence_shard_chars": 13,
            "hash_shard_chars": 1}).encode(),
        "s/" + recover.base32(bytes([0x87]) * 16): b"",
        "i/%s/%s/%s-%016x-b3-%s-%08x" % (
            recover.base32(device), first[:13], first, len(segments),
            recover.base32(recover.blake3_hash(container)), len(container)): container,
    }
    name, wire = build._sign_recovery_envelope(
        signer, 1, vault_id, device, genesis_hash, next_epoch, recovery,
        {epoch: epoch_key, next_epoch: next_key})
    shared[name] = wire
    for index, volume in enumerate(volumes):
        dealt = dict(list(pack_wires.items())[index::len(volumes)])
        for relative, content in dict(shared, **dealt).items():
            path = Path(volume) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    return recover.recovery_key_text(secret), packs, objects


class SymlinkTargetTests(unittest.TestCase):
    """FORMAT.md 7.1: a link target is checked on the decrypted content, by one
    rule and within one bound for both exporters."""

    LIMIT = 12_288

    @staticmethod
    def version(size):
        from types import SimpleNamespace
        return SimpleNamespace(content=SimpleNamespace(size=size, is_symlink=True, content_type=""))

    def read(self, *chunks):
        return recover.read_symlink_target(self.version(sum(map(len, chunks))), iter(chunks))

    def test_accepts_the_shortest_and_longest_targets(self):
        for chunks in ((b"a",), (b"x" * self.LIMIT,), (b"x" * (self.LIMIT - 1), b"y"),
                       (b"caf\xc3", b"\xa9")):
            with self.subTest(lengths=[len(chunk) for chunk in chunks]):
                self.assertEqual(self.read(*chunks), b"".join(chunks))

    def test_rejects_targets_outside_the_rule(self):
        for reason, chunks in (("1..=12288 bytes", ()),
                               ("1..=12288 bytes", (b"x" * (self.LIMIT + 1),)),
                               ("1..=12288 bytes", (b"x" * self.LIMIT, b"y")),
                               ("not valid UTF-8", (b"\xff\xfe",)),
                               ("not valid UTF-8", (b"caf\xc3", b"x")),
                               ("not valid UTF-8", (b"\xed\xa0\x80",)),
                               ("not valid UTF-8", (b"\xc0\x80",)),
                               ("a NUL byte", (b"foo\0bar",)),
                               ("a NUL byte", (b"foo", b"\0"))):
            with self.subTest(reason=reason, lengths=[len(chunk) for chunk in chunks]):
                with self.assertRaisesRegex(recover.InvalidSymlinkTarget, reason):
                    self.read(*chunks)

    def test_reads_no_content_past_the_bound(self):
        def unread():
            self.fail("content of an oversized target was read")
            yield b""

        with self.assertRaises(recover.InvalidSymlinkTarget):
            recover.read_symlink_target(self.version(1 << 40), unread())

        taken = []

        def endless():
            while True:
                taken.append(1)
                yield b"x" * self.LIMIT

        with self.assertRaises(recover.InvalidSymlinkTarget):
            recover.read_symlink_target(self.version(1), endless())
        self.assertLessEqual(len(taken), 2)

    def test_unavailable_content_stays_missing_rather_than_invalid(self):
        def absent():
            raise recover.MissingExportContent()
            yield b""

        with self.assertRaises(recover.MissingExportContent):
            recover.read_symlink_target(self.version(1), absent())

        class Unlisted:
            @property
            def size(self):
                raise recover.MissingManifestPage("manifest page is not held")

        version = self.version(1)
        version.content = Unlisted()
        with self.assertRaises(recover.MissingExportContent):
            recover.read_symlink_target(version, iter(()))


class BatchAndVaultPrefixIsolationTests(unittest.TestCase):
    """Targeted regression tests for BatchPart count >= 2, cross-segment class
    isolation, and prefix vault_id checking before UnsupportedVersion."""

    def test_rejects_single_part_batch_and_cross_segment_class_mixing(self):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x41]) * 32)
        device = signer.public_key().public_bytes_raw()
        vault_id = bytes([0x11]) * 16
        epoch_key = bytes([0x22]) * 32
        epoch = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key)
        index_keys = {epoch: recover.derive_key(recover.INDEX_KEY, epoch_key)}
        rx = recover.XWingPrivateKey(bytes([0x33]) * 32)

        gen_wire = Format1FreezeReviewTests._sign_segment(
            signer, 1, vault_id, epoch, epoch_key,
            [(bytes_field(16, b""), 10),
             (bytes_field(17, Format1FreezeReviewTests._member_record_wire(
                 device, device, rx.public, epoch=epoch)), 10)],
            10, carries_authority=True, nonce=bytes([1]) * 24)
        gen_hash = recover.blake3_hash(gen_wire)
        recover.register_genesis_anchor(gen_hash, device)

        # 1. BatchPart with count == 1 must be rejected as BatchFormatError.
        single_batch = Format1FreezeReviewTests._sign_segment(
            signer, 2, vault_id, epoch, epoch_key,
            [(bytes_field(96, b""), 20)], 20,
            prev=gen_hash, batch=(1, 1), base_anchor=gen_hash,
            auth_prev=(device, 1, 1, gen_hash), carries_authority=False,
            nonce=bytes([2]) * 24)
        with self.assertRaises(recover.BatchFormatError):
            recover.open_core_segment(single_batch, index_keys)

        # 2. 2-part BatchPart mixing ordinary part 1 and authority part 2 must be
        # rejected by anchored suffix replay as well as sparse authority verification.
        part1 = Format1FreezeReviewTests._sign_segment(
            signer, 2, vault_id, epoch, epoch_key,
            [(bytes_field(96, b""), 20)], 20,
            prev=gen_hash, batch=(1, 2), base_anchor=gen_hash,
            auth_prev=(device, 1, 1, gen_hash), carries_authority=False,
            nonce=bytes([3]) * 24)
        hash1 = recover.blake3_hash(part1)
        policy = uint_field(2, recover.DAY_MS)
        part2 = Format1FreezeReviewTests._sign_segment(
            signer, 3, vault_id, epoch, epoch_key,
            [(bytes_field(64, policy), 20)], 20,
            prev=hash1, batch=(2, 2), base_anchor=gen_hash,
            auth_prev=(device, 1, 1, gen_hash), carries_authority=True,
            nonce=bytes([4]) * 24)
        seg1 = recover.open_core_segment(part1, index_keys)
        seg2 = recover.open_core_segment(part2, index_keys)
        with self.assertRaises(recover.FormatError):
            recover.replay_anchored_suffix(
                {(device, 2): seg1, (device, 3): seg2},
                [(device, 1, gen_hash)],
                {device: (device, 1, 1, gen_hash)},
            )
        with self.assertRaises(recover.FormatError):
            recover.verify_sparse_authority(
                [gen_wire, part1, part2], index_keys, vault_id, device, gen_hash, epoch_key)

    def test_foreign_vault_prefix_is_rejected_before_unsupported_version(self):
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x52]) * 32)
        device = signer.public_key().public_bytes_raw()
        own_vault = bytes([0x11]) * 16
        foreign_vault = bytes([0x99]) * 16
        # Format 2 + unknown signature_algorithm = 2, but carrying foreign_vault in [12..28].
        prefix = (recover.SEGMENT_MAGIC + struct.pack(">I", 2) + foreign_vault
                  + struct.pack(">I", 1) + device + struct.pack(">QII", 1, 2, 40)
                  + bytes(40) + bytes(24) + bytes(16))
        foreign_seg = prefix + bytes(64)
        with self.assertRaises(recover.FormatError) as cm:
            recover.authenticate_segment_header(foreign_seg, expected_vault_id=own_vault)
        self.assertNotIsInstance(cm.exception, recover.UnsupportedVersion)

        container = recover.CONTAINER_HEADER + struct.pack(">I", len(foreign_seg)) + foreign_seg
        with self.assertRaises(recover.FormatError) as cm2:
            recover.container_segments(container, sealed=True, expected_vault_id=own_vault)
        self.assertNotIsInstance(cm2.exception, recover.UnsupportedVersion)

        manifest_wire = b"CFSCMAN\n" + foreign_seg[8:]
        with self.assertRaises(recover.FormatError) as cm3:
            recover.open_checkpoint_manifest(manifest_wire, bytes(32), expected_vault=own_vault)
        self.assertNotIsInstance(cm3.exception, recover.UnsupportedVersion)

        rcvr_wire = (recover.RECOVERY_MAGIC + struct.pack(">I", 2) + foreign_vault
                     + struct.pack(">I", 1) + device + struct.pack(">QII", 1, 2, 0) + bytes(64))
        with self.assertRaises(recover.FormatError) as cm4:
            recover.parse_recovery_envelope(rcvr_wire, expected_vault_id=own_vault)
        self.assertNotIsInstance(cm4.exception, recover.UnsupportedVersion)

    def test_oversized_future_page_and_short_future_manifest_report_unsupported(self):
        import tempfile
        vault_id = bytes([0x41]) * 16
        store_id = bytes([0x42]) * 16
        recovery_secret = bytes([0x43]) * 32
        rx = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, recovery_secret))
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
        device = signer.public_key().public_bytes_raw()
        epoch_key = bytes([0x45]) * 32
        epoch = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key)

        # Build minimal genesis + recovery object so Store reaches manifest scanning.
        gen_wire = Format1FreezeReviewTests._sign_segment(
            signer, 1, vault_id, epoch, epoch_key,
            [(bytes_field(16, b""), 10),
             (bytes_field(17, Format1FreezeReviewTests._member_record_wire(
                 device, device, rx.public, epoch=epoch)), 10)],
            10, carries_authority=True, nonce=bytes([1]) * 24)
        gen_hash = recover.blake3_hash(gen_wire)
        recover.register_genesis_anchor(gen_hash, device)
        container = recover.CONTAINER_HEADER + struct.pack(">I", len(gen_wire)) + gen_wire
        c_hash = recover.blake3_hash(container)
        c_name = (f"i/{recover.base32(device)}/{'0' * 13}/"
                  f"{'0' * 15}1-{'0' * 15}1-b3-{recover.base32(c_hash)}-{len(container):08x}")

        r_name, rcvr_wire = Format1FreezeReviewTests._sign_recovery_envelope(
            signer, 1, vault_id, device, gen_hash, epoch, rx,
            {epoch: epoch_key}, nonce=bytes([2]) * 24)
        trust_anchor = (vault_id, device, gen_hash)

        # 1. Oversized CFSPAGE\n version 2 (> 8 MiB) must report UnsupportedVersion (not ResourceLimitError).
        v2_page = recover.PAGE_MAGIC + struct.pack(">I", 2) + vault_id + bytes(8 * 1024 * 1024)
        v2_hash = recover.blake3_hash(v2_page)
        v2_name = f"k/{recover.base32(v2_hash)[0]}/b3-{recover.base32(v2_hash)}-{len(v2_page):08x}"

        # 2. Oversized CFSPAGE\n version 1 (> 8 MiB) must still raise ResourceLimitError.
        v1_page = recover.PAGE_MAGIC + struct.pack(">I", 1) + vault_id + bytes(8 * 1024 * 1024)
        v1_hash = recover.blake3_hash(v1_page)
        v1_name = f"k/{recover.base32(v1_hash)[0]}/b3-{recover.base32(v1_hash)}-{len(v1_page):08x}"

        # 3. Short (< 224 B) signed CFSCMAN\n with format = 2 must report UnsupportedVersion.
        short_m_body = (b"CFSCMAN\n" + struct.pack(">I", 2) + vault_id
                        + struct.pack(">I", 1) + device + struct.pack(">QII", 1, 1, 0) + b"v2")
        short_m = short_m_body + signer.sign(short_m_body)
        self.assertLess(len(short_m), recover.MIN_SIGNED_OBJECT_BYTES)
        m_hash = recover.blake3_hash(short_m)
        m_name = (f"c/{recover.base32(device)}/{'0' * 13}/"
                  f"{'0' * 15}1-b3-{recover.base32(m_hash)}-{len(short_m):08x}")

        def write_base_store(root):
            (root / "cipherfs-store.json").write_bytes(store_descriptor_wire(vault_id=recover.base32(vault_id)))
            (root / "s").mkdir(parents=True, exist_ok=True)
            (root / "s" / recover.base32(store_id)).write_bytes(b"")
            for rel, raw in ((c_name, container), (r_name, rcvr_wire)):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(raw)

        with tempfile.TemporaryDirectory() as tmp:
            root1 = Path(tmp) / "v2_page"
            root1.mkdir()
            write_base_store(root1)
            p = root1 / v2_name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(v2_page)
            with self.assertRaises(recover.UnsupportedVersion):
                recover.Store(str(root1), recovery_secret, trust_anchor=trust_anchor, verify_store=True)
            store1 = recover.Store(str(root1), recovery_secret, trust_anchor=trust_anchor, verify_store=False)
            self.assertTrue(any("unsupported page version 2" in reason for reason in store1.partial_reasons))

            root2 = Path(tmp) / "v1_page"
            root2.mkdir()
            write_base_store(root2)
            p2 = root2 / v1_name
            p2.parent.mkdir(parents=True, exist_ok=True)
            p2.write_bytes(v1_page)
            with self.assertRaises(recover.ResourceLimitError):
                recover.Store(str(root2), recovery_secret, trust_anchor=trust_anchor, verify_store=False)

            root3 = Path(tmp) / "short_manifest"
            root3.mkdir()
            write_base_store(root3)
            p3 = root3 / m_name
            p3.parent.mkdir(parents=True, exist_ok=True)
            p3.write_bytes(short_m)
            with self.assertRaises(recover.UnsupportedVersion):
                recover.Store(str(root3), recovery_secret, trust_anchor=trust_anchor, verify_store=True)
            store3 = recover.Store(str(root3), recovery_secret, trust_anchor=trust_anchor, verify_store=False)
            self.assertTrue(any("checkpoint manifest format" in reason for reason in store3.partial_reasons))

            # 4. Oversized CFSCMAN\n format 2 (> 32 MiB) must report UnsupportedVersion (not ResourceLimitError).
            big_m = b"CFSCMAN\n" + struct.pack(">I", 2) + vault_id + bytes(32 * 1024 * 1024)
            big_m_hash = recover.blake3_hash(big_m)
            big_m_name = (f"c/{recover.base32(device)}/{'0' * 13}/"
                          f"{'0' * 15}1-b3-{recover.base32(big_m_hash)}-{len(big_m):08x}")
            root4 = Path(tmp) / "big_manifest"
            root4.mkdir()
            write_base_store(root4)
            p4 = root4 / big_m_name
            p4.parent.mkdir(parents=True, exist_ok=True)
            p4.write_bytes(big_m)
            with self.assertRaises(recover.UnsupportedVersion):
                recover.Store(str(root4), recovery_secret, trust_anchor=trust_anchor, verify_store=True)
            store4 = recover.Store(str(root4), recovery_secret, trust_anchor=trust_anchor, verify_store=False)
            self.assertTrue(any("unsupported checkpoint manifest format 2" in reason for reason in store4.partial_reasons))


if __name__ == "__main__":
    unittest.main()
