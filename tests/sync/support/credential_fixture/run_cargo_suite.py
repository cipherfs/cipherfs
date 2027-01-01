"""Host component fixture runner, preserving the former component scope and total timeout."""
import json
import os
import pathlib
import sys
import time

from runner import FixtureError, run_with_fixture

SUITES = {
    # Feature selections preserve the former component suites.
    "api-webdav": (["cargo", "test", "--locked", "-p", "cipherfs", "--no-default-features", "--features", "api,s3", "--features", "webdav"], False),
    "web-webdav": (["cargo", "test", "--locked", "-p", "cipherfs", "--no-default-features", "--features", "serve", "--features", "sync,s3,iroh-p2p,webdav"], False),
    "sync": (["cargo", "test", "--locked", "-p", "cipherfs", "--all-features"], True),
    "api": (["cargo", "test", "--locked", "-p", "cipherfs", "--no-default-features", "--features", "api,s3"], False),
    "cli": (["cargo", "test", "--locked", "-p", "cipherfs", "--all-features", "--", "--test-threads=2"], False),
    "web": (["cargo", "test", "--locked", "-p", "cipherfs", "--no-default-features", "--features", "serve", "--features", "sync,s3,iroh-p2p"], False),
}
if len(sys.argv) != 2 or sys.argv[1] not in SUITES:
    print(json.dumps({"error_code": "invalid_cargo_suite"}), file=sys.stderr)
    raise SystemExit(2)
arguments, require_s3_evidence = SUITES[sys.argv[1]]
workspace = pathlib.Path(__file__).resolve().parents[4]
component = {"api-webdav": "api", "web-webdav": "serve", "web": "serve"}.get(sys.argv[1], sys.argv[1])
# Preserve the former per-crate scope after the package merge: one filtered unit
# invocation and the exact component's integration targets, under one deadline.
if "--" in arguments:
    separator = arguments.index("--")
    arguments, test_arguments = arguments[:separator], arguments[separator + 1:]
else:
    test_arguments = []
unit = arguments + (["--bin", "cipherfs"] if component == "cli" else ["--lib"])
unit_filters = [] if component == "cli" else [component + "::"]
if component == "serve":
    unit_filters.append("client::")
unit += ["--"] + unit_filters + test_arguments
integration = list(arguments)
for path in sorted((workspace / "tests" / component).glob("*.rs")):
    integration += ["--test", component + "_" + path.stem]
integration += ["--"] + test_arguments
budget_s = 7200 if component == "sync" else 1800
deadline = time.monotonic() + budget_s
try:
    stats = {}
    for phase, command in (("unit", unit), ("integration", integration)):
        remaining_s = int(deadline - time.monotonic())
        if remaining_s <= 0:
            raise FixtureError("cargo_suite_deadline_expired")
        stats[phase] = run_with_fixture(
            command, cwd=workspace, env=os.environ,
            timeout_s=remaining_s,
            require_s3_evidence=require_s3_evidence and phase == "integration",
            large_artifact_fixture=component == "sync",
        )
except FixtureError as error:
    print(json.dumps({"error_code": error.code}), file=sys.stderr)
    raise SystemExit(1) from None
print(json.dumps(stats, separators=(",", ":")))
