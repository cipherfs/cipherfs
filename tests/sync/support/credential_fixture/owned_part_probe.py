"""Actual independent signed HTTP fixture with bounded public control receipts."""
from __future__ import annotations
import json
import os
import pathlib
import sys
import threading
import tempfile
from sigv4_fixture import SigV4Fixture, FixtureError, _Handler


def atomic_record(path: pathlib.Path, record: dict) -> None:
    payload = json.dumps(record, separators=(",", ":")).encode()
    if len(payload) > 2048:
        raise FixtureError("probe_record_limit")
    temporary = path.with_name(path.name + ".owned-new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    if len(sys.argv) != 3 or any(name in os.environ for name in (
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"
    )):
        return 21
    ready_path, receipt_path = map(pathlib.Path, sys.argv[1:])
    if ready_path.parent != receipt_path.parent or ready_path.exists() or receipt_path.exists():
        return 22
    # Child-private tempfile setting keeps every fixture allocation inside the
    # retained parent scope, including exact-child forced termination cleanup.
    tempfile.tempdir = str(ready_path.parent)
    lock = threading.Lock()
    owned_part_puts_count = 0
    owned_part_http1_only = True
    original_put = _Handler._put

    def observed_put(handler, key, payload):
        nonlocal owned_part_puts_count, owned_part_http1_only
        # Only aggregate counters/booleans are retained. No request names,
        # headers, signed values, credential values or bodies are logged.
        if "/f/" in key and len(key.rsplit("/f/", 1)[1].split("/")) == 3:
            with lock:
                owned_part_puts_count += 1
                owned_part_http1_only &= handler.request_version == "HTTP/1.1"
        return original_put(handler, key, payload)

    _Handler._put = observed_put
    gate = None
    try:
        with SigV4Fixture() as fixture:
            atomic_record(ready_path, {"endpoint_url": fixture.endpoint_url})
            sequence = 0
            for _ in range(32):
                command = sys.stdin.buffer.readline(65)
                if not command:
                    break
                if len(command) > 64 or command not in {b"arm\n", b"entered\n", b"release\n", b"stats\n", b"stop\n"}:
                    raise FixtureError("invalid_probe_command")
                sequence += 1
                entered = False
                if command == b"arm\n":
                    if gate is not None:
                        raise FixtureError("probe_gate_busy")
                    gate = fixture.hold_next_authenticated_request("PUT")
                elif command == b"entered\n":
                    if gate is None:
                        raise FixtureError("probe_gate_missing")
                    entered = gate.wait_entered(2)
                elif command in {b"release\n", b"stop\n"} and gate is not None:
                    gate.release()
                with lock:
                    record = {
                        "control_sequence_id": sequence,
                        "gate_entered": entered,
                        "owned_part_puts_count": owned_part_puts_count,
                        "owned_part_http1_only": owned_part_http1_only,
                        "stats": fixture.stats().as_dict(),
                    }
                atomic_record(receipt_path, record)
                if command == b"stop\n":
                    break
            if gate is not None:
                gate.release()
        return 0
    except BaseException:
        # No raw exception text or request data may cross this child boundary.
        return 23
    finally:
        if gate is not None:
            gate.release()
        _Handler._put = original_put


if __name__ == "__main__":
    raise SystemExit(main())
