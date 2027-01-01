"""Format 1 algorithm inventory. Only a new format can change fixed encodings."""
import ast
from collections import Counter
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "src/core/format/algorithm_sources.tsv"

# Container version controls raw slots. Embedded complete objects keep their own tags.
CONTAINERS = {
    "CFSSEGM": "80 B signed prefix + 40 B epoch header + AEAD + Ed25519 signature",
    "CFSCMAN": "80 B signed prefix + 40 B epoch header + AEAD + Ed25519 signature",
    "CFSAUDT": "80 B signed prefix + 40 B epoch header + AEAD + Ed25519 signature",
    "CFSRCVR": "80 B signed prefix (h=0) + canonical RecoveryPayload + Ed25519 signature",
    "CFSSTOP": "80 B signed prefix + 40 B stop header + 64 B Ed25519 signature",
    "CFSSCTR": "12 B container header + length-prefixed CFSSEGM entries",
    "CFSPAGE": "32 B prefix + 44 B header (epoch_hash_alg, key_epoch, aead_alg, kind) + AEAD",
    "CFSFRAG": "v1 artifact and fragment checksums BLAKE3",
}

# Message -> (native source, independent verifier, key lookup and scope).
# Device names resolve to their original Ed25519 keys forever for v1.
KEYS = {
    "container": ("index/segment", "container_segments", "each embedded segment author / index sequence"),
    "segment": ("index/segment", "authenticate_segment_header", "author / index sequence"),
    "checkpoint": ("index/checkpoint_manifest", "open_checkpoint_manifest", "publisher / publication sequence"),
    "audit": ("audit/segment", "open_audit_segment", "author / independent audit sequence"),
    "stop": ("vault/sync/notice", "parse_stop_notice", "old author key at predecessor only"),
    "AnchorVote.signature": ("index/finality/format_vote", "authenticate_anchor_vote",
                             "voter at predecessor"),
    "AnchorVoteProof.signature": ("index/finality/format_vote", "verify_anchor_vote",
                                  "voter at predecessor in AnchorArchive"),
    "EpochKeys.recovery_rotation": ("index/recovery_binding", "recovery_rotation_signed",
                                    "new recovery verifier proves possession; enclosing manager authorizes"),
    "MemberRecord.recovery_proof": ("index/membership", "self_admission",
                                    "epoch recovery verifier must match SignedBytes signer"),
    "RecoveryPayload": ("vault/recovery/wire", "parse_recovery_envelope",
                        "CFSRCVR prefix publisher bound to genesis/authority history"),
    "EnrollmentRequest.request": ("vault/devices/wire", None,
                                  "joining device proves possession; admission needs separate authority"),
    "CheckpointAttestationProof": ("index/segment", None,
                                   "manifest publisher and each signed source author in own sequence"),
    "SignedBytes.signature": ("wire/bytes", None, "check exact body with signer; callers bind role above"),
}


def inventory():
    for path in sorted((ROOT / "proto").glob("*.proto")):
        for line in path.read_text().splitlines():
            words = line.split("//")[0].split()
            if words[:1] == ["message"]:
                message = words[1]
            if "=" not in words or len(words) < 4:
                continue
            i = words.index("=")
            kind, name = words[i-2:i] if i >= 2 else ("", "")
            kind = kind.split(".")[-1]
            if kind in {"Digest", "Signature", "PublicKey", "SignedBytes", "bytes"}:
                yield f"{path.stem}:{message}.{name}", words[i+1].strip(";"), kind


class AlgorithmSources(unittest.TestCase):
    def test_inventory(self):
        rows = [line.split("\t") for line in TABLE.read_text().splitlines()[1:]]
        self.assertEqual([tuple(row[:3]) for row in rows], list(inventory()))
        for field, _, kind, source in rows:
            self.assertIn(source.split()[0], {"value", "v1", "local", "embedded", "opaque"}, field)
            if kind in {"Digest", "Signature", "PublicKey"}:
                self.assertTrue(source.startswith("value "), field)
            if kind in {"Signature", "SignedBytes"}:
                self.assertIn(field.split(":")[1], KEYS)
            if kind == "PublicKey":
                kem = field.endswith((".key_exchange_public_key", ".recovery_public_key", ".recipient_public_key"))
                self.assertEqual(source, "value X-Wing" if kem else "value Ed25519")
            if kind in {"Digest", "Signature"}:
                self.assertEqual(source, "value BLAKE3" if kind == "Digest" else "value Ed25519")
        spec = (ROOT / "docs/FORMAT.md").read_text()
        self.assertEqual(set(re.findall(r"CFS[A-Z]{4}", spec)), set(CONTAINERS.keys()))

    def test_kem_roles(self):
        # Cross-check each documented X-Wing role, including the local unlock key.
        kem = set()
        for path in sorted((ROOT / "proto").glob("*.proto")):
            lines = path.read_text().splitlines()
            for i, line in enumerate(lines):
                if line.startswith("message "):
                    message = line.split()[1]
                if line.strip().startswith("PublicKey ") and "X-Wing" in lines[i - 1]:
                    kem.add(f"{path.stem}:{message}.{line.split()[1]}")
        self.assertEqual(kem, {row.split("\t")[0] for row in TABLE.read_text().splitlines()
                               if row.endswith("value X-Wing")})

    def test_label_sources(self):
        spec = (ROOT / "docs/FORMAT.md").read_text()
        local_spec = (ROOT / "docs/LOCAL-FORMAT.md").read_text()
        shared_labels = re.findall(r"^\| `(cipherfs [^`]+)` \| ", spec, re.M)
        local_labels = re.findall(r"^\| `(cipherfs [^`]+)` \| ", local_spec, re.M)
        rows = TABLE.with_name("algorithm_domains.tsv").read_text().splitlines()[1:]
        row_labels = [row.split("\t")[0] for row in rows]
        self.assertEqual(row_labels[:len(shared_labels)], shared_labels)
        self.assertEqual(set(row_labels), set(shared_labels) | set(local_labels))
        for row in rows:
            self.assertIn(row.split("\t")[1], {"v1 BLAKE3", "v1 signature domain", "v1 context"})

    def test_compact_encodings(self):
        # The first three carry a value tag. The remaining preimages, keys
        # and checksums are selected by their enclosing format/profile.
        formats = {
            "b3-": "value BLAKE3 object and digest names",
            "ed25519-": "value device names and signing keys",
            "x-wing-": "value KEM keys",
            "cipherfs recovery key checksum v1": "v1 BLAKE3 truncated to two bytes",
            "DeviceId": "v1 raw Ed25519 in local keys, vote preimages and frontiers",
            "PackId": "v1 BLAKE3 pack names, units, manifest references and locators",
            "VersionId": "v1 BLAKE3 version references, retirement and checkpoint keys",
            "LtHash": "v1 checkpoint aggregate over contribution hashes",
        }
        spec = (ROOT / "docs/FORMAT.md").read_text()
        for token, source in formats.items():
            self.assertIn(token, spec, source)

    def test_signed_messages(self):
        tree = ast.parse((ROOT / "tools/recover.py").read_text())
        calls = Counter()
        operands = {
            "authenticate_segment_header": "device", "container_segments": "segment[32:64]",
            "open_checkpoint_manifest": "publisher", "open_audit_segment": "device",
            "parse_stop_notice": "signer", "authenticate_anchor_vote": "author",
            "verify_anchor_vote": "author",
            "recovery_rotation_signed": "verifier", "self_admission": "verifier",
            "parse_recovery_envelope": "publisher",
        }
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and not fn.name.startswith("check_"):
                for call in ast.walk(fn):
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "ed25519_verify":
                        calls[fn.name] += 1
                        self.assertEqual(ast.unparse(call.args[0]), operands[fn.name])
        self.assertEqual(calls, Counter(reader for _, reader, _ in KEYS.values() if reader))
        for native, _, scope in KEYS.values():
            code = (ROOT / f"src/core/{native}.rs").read_text()
            self.assertRegex(code, r"verify_device_signature\(|verify_signature(?:_with_domain)?\(|proof\.signer\(")
            self.assertTrue(scope)


if __name__ == "__main__":
    unittest.main()
