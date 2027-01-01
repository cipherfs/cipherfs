"""Finite child-process harness; credentials never cross argv or environment.

Child stdout/stderr are forwarded with a size bound so the complete gate can
inspect compiler warnings, assertions and test summaries. Account inputs and
ambient HTTP tracing are removed; fixture credentials come from test constants.
The HTTP service itself never logs request headers or bodies.
The host test drivers import run_with_fixture; the CLI is for the compiled C test.
"""
from __future__ import annotations

import contextlib
import json
import os
import pathlib
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Sequence

from sigv4_fixture import FixtureError, FixtureLimits, SigV4Fixture
from test_credentials import AWS_CREDENTIAL_ENV_NAMES

MAX_CHILD_OUTPUT_SIZE_BYTES = 64 * 1024 * 1024
# The host matrix needs 10,800 s when it shares the machine with other lanes.
MAX_CHILD_TIMEOUT_S = 10800
CHILD_TERMINATE_GRACE_S = 2


def _child_finished_without_reaping(child: subprocess.Popen) -> bool:
    # Keep the session leader's PID reserved until all group signals are sent.
    # Popen.poll/wait would reap it early and could allow unrelated PID reuse.
    try:
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        raise FixtureError("child_ownership_lost") from None


def _signal_owned_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        if sys.platform != "darwin":
            raise
        # Darwin returns EPERM for a group containing only zombies. The
        # unreaped leader still reserves the ID; do not ignore live members.
        groups = subprocess.run(["ps", "-axo", "pgid=,state="],
                                capture_output=True, text=True, timeout=2, check=True)
        for row in groups.stdout.splitlines():
            group, state = row.split()
            if int(group) == pid and not state.startswith("Z"):
                raise


def _terminate_owned_group(child: subprocess.Popen) -> None:
    if getattr(child, "_cipherfs_group_closed", False):
        return
    if child.returncode is not None:
        raise FixtureError("child_ownership_lost")
    _signal_owned_group(child.pid, signal.SIGTERM)
    deadline = time.monotonic() + CHILD_TERMINATE_GRACE_S
    while not _child_finished_without_reaping(child) and time.monotonic() < deadline:
        time.sleep(0.02)
    # Kill owned descendants before reaping the leader, including on normal exit.
    _signal_owned_group(child.pid, signal.SIGKILL)
    try:
        child.wait(timeout=CHILD_TERMINATE_GRACE_S)
    except subprocess.TimeoutExpired:
        raise FixtureError("child_cleanup_failed") from None
    child._cipherfs_group_closed = True


def _assert_environment_absent(environment: Mapping[str, str]) -> None:
    if any(name in environment for name in AWS_CREDENTIAL_ENV_NAMES):
        raise FixtureError("aws_environment_present")


def run_with_fixture(
    arguments: Sequence[str | pathlib.Path], *, cwd: pathlib.Path,
    env: Mapping[str, str], timeout_s: int = 240,
    require_objects: bool = True, require_s3_evidence: bool = True,
    large_artifact_fixture: bool = False,
) -> dict[str, int]:
    """Run one complete binding suite, return public counters on success only.

    Native tests independently assert AWS variables absent, read ready JSON,
    call AddStore -> facade set_s3_credentials -> EnableSync, poll a finite status
    deadline and verify payload reads. This harness asserts signature/object
    evidence; it cannot substitute that evidence for native lifecycle assertions.
    """
    windows = sys.platform == "win32"
    if (
        not (windows or all(hasattr(os, name) for name in ("waitid", "WNOWAIT", "killpg")))
        or not arguments or not 0 < timeout_s <= MAX_CHILD_TIMEOUT_S
    ):
        raise FixtureError("invalid_child_configuration")
    if type(large_artifact_fixture) is not bool:
        raise FixtureError("invalid_child_configuration")
    environment = dict(env)
    environment.pop("CIPHERFS_MULTIPART_S3_FIXTURE_READY_PATH", None)
    for name in AWS_CREDENTIAL_ENV_NAMES:
        environment.pop(name, None)
    # No ambient proxy or metadata/profile fallback may redirect loopback to cloud.
    for name in (
        "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_ROLE_ARN",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
        "CIPHERFS_PASSWORD_SECRET", "CIPHERFS_NEW_PASSWORD_SECRET", "CIPHERFS_RECOVERY_KEY_SECRET", "RUST_LOG",
    ):
        environment.pop(name, None)
    environment["AWS_EC2_METADATA_DISABLED"] = "true"
    environment["NO_PROXY"] = "127.0.0.1,localhost"
    environment["no_proxy"] = "127.0.0.1,localhost"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    _assert_environment_absent(environment)
    child = None
    output_size_bytes = 0
    selector = selectors.DefaultSelector()
    streams = []

    def drain_once():
        nonlocal output_size_bytes
        for event, _ in selector.select(timeout=0.02):
            stream = event.fileobj
            try:
                block = os.read(stream.fileno(), 64 * 1024)
            except BlockingIOError:
                continue
            if not block:
                selector.unregister(stream)
                stream.close()
                continue
            output_size_bytes += len(block)
            if output_size_bytes > MAX_CHILD_OUTPUT_SIZE_BYTES:
                raise FixtureError("child_output_limit")
            destination = sys.stdout.buffer if stream is child.stdout else sys.stderr.buffer
            destination.write(block)
            destination.flush()

    try:
        # Without long paths every extra character under TEMP counts against
        # the tests' own folders, so on Windows the tests keep the TEMP the
        # caller chose instead of one nested in this or an outer fixture.
        child_temp = environment.get("CIPHERFS_FIXTURE_TEMP_BASE") if windows else None
        scratch_root = child_temp if windows else "/tmp" if sys.platform == "darwin" else None
        with tempfile.TemporaryDirectory(prefix="cfs-s3-", dir=scratch_root) as scratch_name:
            scratch = pathlib.Path(scratch_name)
            scratch.chmod(0o700)
            if not windows or child_temp is None:
                child_temp = str(scratch)
            environment["TMPDIR"] = child_temp
            environment["TMP"] = child_temp
            environment["TEMP"] = child_temp
            with contextlib.ExitStack() as fixtures:
                fixture = fixtures.enter_context(SigV4Fixture())
                fixture.deny_deletes_below("vault/writer-no-delete/")
                large_fixture = None
                if large_artifact_fixture:
                    # A separate owned service for the new actual large-proof
                    # test. Existing default service capacity is unchanged.
                    large_fixture = fixtures.enter_context(SigV4Fixture(limits=FixtureLimits(
                        max_objects_count=16384, max_stored_size_bytes=512 * 1024 * 1024,
                    )))
                    large_ready_path = scratch / "multipart-ready.json"
                    large_fixture.write_ready(large_ready_path)
                    environment["CIPHERFS_MULTIPART_S3_FIXTURE_READY_PATH"] = str(large_ready_path)
                ready_path = scratch / "ready.json"
                fixture.write_ready(ready_path)
                environment["CIPHERFS_S3_FIXTURE_READY_PATH"] = str(ready_path)
                _assert_environment_absent(environment)
                if windows:
                    # A job object owns the child and every descendant instead
                    # of a process group.
                    from owned_job import OwnedChildError, run_owned
                    try:
                        returncode = run_owned(
                            arguments, cwd=cwd, env=environment, timeout_s=timeout_s,
                            max_output_size_bytes=MAX_CHILD_OUTPUT_SIZE_BYTES,
                        )
                    except OwnedChildError as error:
                        raise FixtureError(error.code) from None
                    if returncode != 0:
                        raise FixtureError("child_failed")
                    return _evidence(fixture, large_fixture, require_objects, require_s3_evidence)
                try:
                    child = subprocess.Popen(
                        [str(argument) for argument in arguments], cwd=cwd, env=environment,
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True, close_fds=True,
                    )
                    for stream in (child.stdout, child.stderr):
                        streams.append(stream)
                        os.set_blocking(stream.fileno(), False)
                        selector.register(stream, selectors.EVENT_READ)
                    deadline = time.monotonic() + timeout_s
                    while not _child_finished_without_reaping(child):
                        drain_once()
                        if time.monotonic() >= deadline:
                            raise FixtureError("child_timeout")
                    _terminate_owned_group(child)
                    output_deadline = time.monotonic() + CHILD_TERMINATE_GRACE_S
                    while selector.get_map():
                        if time.monotonic() >= output_deadline:
                            raise FixtureError("child_output_cleanup_failed")
                        drain_once()
                    if child.returncode != 0:
                        raise FixtureError("child_failed")
                    return _evidence(fixture, large_fixture, require_objects, require_s3_evidence)
                finally:
                    # Stop child/descendants before the fixture and scratch exit.
                    if child is not None:
                        _terminate_owned_group(child)
    except FixtureError:
        raise
    except BaseException:
        raise FixtureError("fixture_runner_failed") from None
    finally:
        selector.close()
        for stream in streams:
            stream.close()


def _evidence(fixture, large_fixture, require_objects: bool, require_s3_evidence: bool) -> dict[str, int]:
    stats = fixture.stats()
    if require_s3_evidence and (
        stats.accepted_requests_count == 0 or (require_objects and stats.objects_count == 0)
    ):
        raise FixtureError("missing_s3_evidence")
    if large_fixture is not None:
        large_stats = large_fixture.stats()
        if large_stats.accepted_requests_count == 0 or large_stats.objects_count == 0:
            raise FixtureError("missing_large_artifact_evidence")
    return stats.as_dict()


def main() -> int:
    # Fixed positional shape for existing C script. No credential arguments exist.
    if len(sys.argv) != 3:
        print(json.dumps({"error_code": "invalid_child_configuration"}), file=sys.stderr)
        return 2
    try:
        stats = run_with_fixture([pathlib.Path(sys.argv[2])], cwd=pathlib.Path(sys.argv[1]), env=os.environ)
    except FixtureError as error:
        print(json.dumps({"error_code": error.code}), file=sys.stderr)
        return 1
    print(json.dumps(stats, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
