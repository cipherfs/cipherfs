#!/usr/bin/env python3
"""Cross-language standard-library Protobuf interop test for cipherfs.v1.

Compiles `spores/cipherfs/proto/cipherfs.proto` with `protoc --python_out`,
decodes every canonical Rust `prost`-encoded vector with `google.protobuf`,
re-encodes deterministically, asserts 100% byte-for-byte identity, and checks
`recover.py`'s `validate_protobuf_profile` accepts every vector.

Usage:
    python3 spores/cipherfs/tools/test_protobuf_interop.py [VECTORS_DIR]

If VECTORS_DIR is omitted, reads `CIPHERFS_PROTO_INTEROP_DIR` from env.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


DEFAULT_FILE_MAP = {
    "SegmentContext.bin": "SegmentContext",
    "VersionBody.bin": "VersionBody",
    "IndexRecordBody_version.bin": "IndexRecordBody",
    "IndexRecordBody_locator.bin": "IndexRecordBody",
    "IndexRecordBody_attestation.bin": "IndexRecordBody",
    "IndexRecordBody_candidate.bin": "IndexRecordBody",
    "IndexRecordBody_vote.bin": "IndexRecordBody",
    "IndexRecordBody_reclamation_plan.bin": "IndexRecordBody",
    "CheckpointManifest.bin": "CheckpointManifest",
    "AnchorCandidate.bin": "AnchorCandidate",
    "AnchorVote.bin": "AnchorVote",
    "CheckpointAttestation.bin": "CheckpointAttestation",
    "EpochKeys.bin": "EpochKeys",
    "RecoveryPayload.bin": "RecoveryPayload",
    "ReclamationPlan.bin": "ReclamationPlan",
    "AnchorCandidate_upgrade.bin": "AnchorCandidate",
    "RetirementBody_open_reason.bin": "RetirementBody",
    "IndexRecordBody_retire_open_reason.bin": "IndexRecordBody",
}


def load_recover_module(recover_path: Path):
    spec = importlib.util.spec_from_file_location("cipherfs_recover", recover_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load recover module from {recover_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compile_proto(proto_path: Path, out_dir: Path):
    cmd = [
        "protoc",
        f"-I{proto_path.parent}",
        f"--python_out={out_dir}",
        str(proto_path),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"protoc failed (exit {result.returncode}):\n{result.stderr}\n{result.stdout}"
        )
    pb2_path = out_dir / "cipherfs_pb2.py"
    if not pb2_path.is_file():
        raise RuntimeError(f"Expected generated file {pb2_path} not found")
    spec = importlib.util.spec_from_file_location("cipherfs_pb2", pb2_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load generated module {pb2_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_vector_entries(vectors_dir: Path) -> list[tuple[Path, str]]:
    manifest_path = vectors_dir / "manifest.json"
    if manifest_path.is_file():
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = [
            (vectors_dir / item["file"], item["message"])
            for item in data.get("vectors", [])
        ]
        if not entries:
            raise RuntimeError(f"manifest.json in {vectors_dir} listed no vectors")
        return entries

    entries = []
    for path in sorted(vectors_dir.glob("*.bin")):
        msg_name = DEFAULT_FILE_MAP.get(path.name)
        if msg_name is None:
            raise RuntimeError(
                f"Unknown vector file {path.name} and no manifest.json present"
            )
        entries.append((path, msg_name))
    if not entries:
        raise RuntimeError(f"No .bin vector files found in {vectors_dir}")
    return entries


def verify_vector(pb2, recover, message_name: str, raw: bytes, label: str) -> None:
    # 1. Verify recover.py unified Format-1 protobuf wire profile accepts the vector.
    recover.validate_protobuf_profile(message_name, raw)

    # 2. Decode with standard google.protobuf.
    cls = getattr(pb2, message_name, None)
    if cls is None:
        raise RuntimeError(f"Message {message_name!r} not found in cipherfs_pb2")
    msg = cls()
    consumed = msg.ParseFromString(raw)
    if consumed is not None and consumed != len(raw):
        raise AssertionError(
            f"{label}: google.protobuf consumed {consumed} of {len(raw)} bytes"
        )
    # Strip any unknown fields recursively; byte-for-byte identity below proves
    # zero unknown fields were present at any nesting depth.
    msg.DiscardUnknownFields()

    # 3. Deterministic re-encode must match Rust prost byte-for-byte.
    reencoded = msg.SerializeToString(deterministic=True)
    if reencoded != raw:
        raise AssertionError(
            f"{label} ({message_name}): byte mismatch after google.protobuf round-trip!\n"
            f"  rust prost ({len(raw)} B): {raw.hex()}\n"
            f"  python pb2 ({len(reencoded)} B): {reencoded.hex()}"
        )

    # Both preimages are bytes fields, opaque to the outer round trip.
    if message_name == "IndexRecordBody":
        kind = msg.WhichOneof("kind")
        body = {"version": "VersionBody", "retirement": "RetirementBody"}.get(kind)
        if body:
            verify_vector(pb2, recover, body, getattr(msg, kind), f"{label}->{kind}")


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print(f"Usage: {argv[0]} [VECTORS_DIR]", file=sys.stderr)
        return 2
    vectors_arg = argv[1] if len(argv) == 2 else os.environ.get("CIPHERFS_PROTO_INTEROP_DIR")
    if not vectors_arg:
        print(
            "Error: provide VECTORS_DIR argument or set CIPHERFS_PROTO_INTEROP_DIR",
            file=sys.stderr,
        )
        return 2

    vectors_dir = Path(vectors_arg).resolve()
    if not vectors_dir.is_dir():
        print(f"Error: vectors directory does not exist: {vectors_dir}", file=sys.stderr)
        return 2

    tools_dir = Path(__file__).resolve().parent
    proto_path = tools_dir.parent / "proto" / "cipherfs.proto"
    recover_path = tools_dir / "recover.py"

    recover = load_recover_module(recover_path)
    entries = load_vector_entries(vectors_dir)

    with tempfile.TemporaryDirectory(prefix="cipherfs-proto-interop-") as tmp:
        pb2 = compile_proto(proto_path, Path(tmp))
        for path, message_name in entries:
            raw = path.read_bytes()
            verify_vector(pb2, recover, message_name, raw, path.name)
            print(f"OK  {path.name:40s} ({message_name}, {len(raw)} bytes)")

    print(f"Verified {len(entries)} protobuf interop vectors byte-for-byte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
