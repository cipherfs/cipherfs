"""Independent SigV4 fixture regressions. All HTTP traffic stays on the owned loopback fixture.

The signer here is test-only; production binding tests use the Rust S3 signer.
Assertions use fixed messages instead of displaying requests, keys or payloads.
"""
from __future__ import annotations

from contextlib import closing
import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import select
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET

from sigv4_fixture import (
    MAX_BODY_SIZE_BYTES, MAX_REQUEST_TIMEOUT_S, FixtureError, SigV4Fixture,
)
from test_credentials import (
    AWS_CREDENTIAL_ENV_NAMES, INITIAL_CREDENTIALS, ROTATED_CREDENTIALS,
    SyntheticCredentials, TEST_BUCKET, TEST_REGION, WRONG_SECRET_KEY_SECRET,
    WRONG_SESSION_TOKEN_SECRET,
)


def signed_headers(
    endpoint_url: str, method: str, target: str, payload: bytes = b"", *,
    credentials: SyntheticCredentials = INITIAL_CREDENTIALS,
    token_secret: bytes | None = None, omit_token: bool = False,
    unsigned_token: bool = False, extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Separate test signer with RFC3986 URI encoding and independently built scope."""
    origin = urllib.parse.urlsplit(endpoint_url)
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {
        "host": origin.netloc,
        "x-amz-date": timestamp,
        "x-amz-content-sha256": hashlib.sha256(payload).hexdigest(),
    }
    if not omit_token:
        token = credentials.session_token_secret if token_secret is None else token_secret
        headers["x-amz-security-token"] = token.decode("ascii")
    headers.update(extra_headers or {})
    names = sorted(name for name in headers if not (unsigned_token and name == "x-amz-security-token"))
    split = urllib.parse.urlsplit(target)
    canonical_uri = urllib.parse.quote(urllib.parse.unquote(split.path), safe="/-_.~")
    pairs = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    canonical_query = "&".join(
        key + "=" + value for key, value in sorted(
            (urllib.parse.quote(key, safe="-_.~"), urllib.parse.quote(value, safe="-_.~"))
            for key, value in pairs
        )
    )
    canonical_headers = "".join(name + ":" + " ".join(headers[name].strip().split()) + "\n" for name in names)
    name_list = ";".join(names)
    canonical_request = (
        method + "\n" + canonical_uri + "\n" + canonical_query + "\n" + canonical_headers
        + "\n" + name_list + "\n" + headers["x-amz-content-sha256"]
    )
    date = timestamp[:8]
    scope = f"{date}/{TEST_REGION}/s3/aws4_request"
    to_sign = (
        "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n"
        + hashlib.sha256(canonical_request.encode()).hexdigest()
    )
    key_secret = b"AWS4" + credentials.secret_key_secret
    for component in (date.encode(), TEST_REGION.encode(), b"s3", b"aws4_request"):
        key_secret = hmac.new(key_secret, component, hashlib.sha256).digest()
    signature = hmac.new(key_secret, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        "AWS4-HMAC-SHA256 Credential=" + credentials.access_key_secret.decode()
        + "/" + scope + ",SignedHeaders=" + name_list + ",Signature=" + signature
    )
    return headers


def request(
    fixture: SigV4Fixture, method: str, target: str, payload: bytes = b"", *,
    signed_target: str | None = None, signed_payload: bytes | None = None,
    signed_method: str | None = None, credentials=INITIAL_CREDENTIALS,
    token_secret=None, omit_token=False, unsigned_token=False, extra_headers=None,
):
    headers = signed_headers(
        fixture.endpoint_url, signed_method or method, signed_target or target,
        payload if signed_payload is None else signed_payload,
        credentials=credentials, token_secret=token_secret, omit_token=omit_token,
        unsigned_token=unsigned_token, extra_headers=extra_headers,
    )
    origin = urllib.parse.urlsplit(fixture.endpoint_url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=3)
    try:
        connection.request(method, target, body=payload, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_BODY_SIZE_BYTES + 1)
        if len(body) > MAX_BODY_SIZE_BYTES:
            raise FixtureError("response_limit")
        return response.status, dict(response.getheaders()), body
    except (OSError, http.client.HTTPException):
        raise FixtureError("test_request_failed") from None
    finally:
        connection.close()


def object_target(key: str) -> str:
    return f"/{TEST_BUCKET}/" + urllib.parse.quote(key, safe="/-_.~")


def list_target(prefix: str, limit: int, **arguments: str) -> str:
    query = {"list-type": "2", "prefix": prefix, "max-keys": str(limit), **arguments}
    return f"/{TEST_BUCKET}/?" + urllib.parse.urlencode(query)


def listing(body: bytes) -> tuple[list[str], bool, str | None]:
    root = ET.fromstring(body)
    namespace = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
    return (
        [row.findtext("s3:Key", namespaces=namespace) for row in root.findall("s3:Contents", namespace)],
        root.findtext("s3:IsTruncated", namespaces=namespace) == "true",
        root.findtext("s3:NextContinuationToken", namespaces=namespace),
    )


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.assertFalse(any(name in os.environ for name in AWS_CREDENTIAL_ENV_NAMES), "AWS environment must be absent")
        self.fixture = SigV4Fixture().__enter__()
        self.addCleanup(self.fixture.close)

    def test_ready_contains_only_public_endpoint(self):
        with tempfile.TemporaryDirectory(prefix="cipherfs-ready-test-") as directory:
            path = pathlib.Path(directory) / "ready.json"
            self.fixture.write_ready(path)
            value = json.loads(path.read_bytes())
            self.assertTrue(set(value) == {"endpoint_url"}, "ready schema mismatch")
            self.assertTrue(value["endpoint_url"] == self.fixture.endpoint_url, "endpoint mismatch")
            self.assertTrue(stat.S_IMODE(path.stat().st_mode) == 0o600, "ready must be private")
        self.assertTrue(set(self.fixture.stats().as_dict()) == {
            "accepted_requests_count", "objects_count", "authentication_failures_count",
        }, "stats schema mismatch")

    def test_real_payload_head_get_range_and_delete(self):
        target = object_target("vault/p/real-payload")
        payload = bytes(range(256)) * 4
        self.assertTrue(request(self.fixture, "PUT", target, payload)[0] == 200, "put failed")
        status, headers, body = request(self.fixture, "HEAD", target)
        self.assertTrue(status == 200 and headers["Content-Length"] == str(len(payload)) and not body, "head failed")
        status, headers, body = request(self.fixture, "GET", target, extra_headers={"range": "bytes=7-19"})
        self.assertTrue(status == 206 and headers["Content-Range"] == "bytes 7-19/1024", "range metadata failed")
        self.assertTrue(headers["Content-Length"] == "13" and hmac.compare_digest(body, payload[7:20]), "range payload failed")
        self.assertTrue(request(self.fixture, "GET", target, extra_headers={"range": "bytes=1024-"})[0] == 416, "invalid range accepted")
        status, _, body = request(self.fixture, "GET", target)
        self.assertTrue(status == 200 and hmac.compare_digest(body, payload), "full get failed")
        self.assertTrue(request(self.fixture, "DELETE", target)[0] == 204, "delete failed")
        self.assertTrue(request(self.fixture, "GET", target)[0] == 404, "delete did not remove")
        self.assertTrue(request(self.fixture, "DELETE", target)[0] == 204, "delete not idempotent")

    def test_same_key_is_immutable_and_identical_put_is_idempotent(self):
        target = object_target("vault/immutable")
        first = b"original-test-payload"
        self.assertTrue(request(self.fixture, "PUT", target, first)[0] == 200, "first put failed")
        self.assertTrue(request(self.fixture, "PUT", target, first)[0] == 200, "idempotent put failed")
        self.assertTrue(request(self.fixture, "PUT", target, b"different-test-payload")[0] == 409, "overwrite accepted")
        self.assertTrue(hmac.compare_digest(request(self.fixture, "GET", target)[2], first), "original payload changed")
        self.assertTrue(self.fixture.stats().objects_count == 1, "immutable count changed")

    def test_list_pages_prefix_start_after_and_bound_continuation(self):
        keys = ["vault/a", "vault/a b", "vault/c&d", "vault/z", "vault/é", "other/isolated"]
        for key in keys:
            self.assertTrue(request(self.fixture, "PUT", object_target(key), b"payload")[0] == 200, "seed put failed")
        first = request(self.fixture, "GET", list_target("vault/", 2))
        rows, truncated, continuation = listing(first[2])
        self.assertTrue(first[0] == 200 and rows == sorted(keys[:-1])[:2] and truncated, "first list mismatch")
        seen = list(rows)
        pages_count = 1
        while truncated:
            pages_count += 1
            self.assertTrue(pages_count <= len(keys), "list continuation exceeded finite page bound")
            status, _, body = request(self.fixture, "GET", list_target("vault/", 2, **{"continuation-token": continuation}))
            rows, truncated, continuation = listing(body)
            self.assertTrue(status == 200 and len(rows) <= 2 and rows, "continuation did not progress")
            self.assertTrue(rows[0] > seen[-1], "continuation repeated rows")
            seen.extend(rows)
        self.assertTrue(seen == sorted(keys[:-1]), "page rows duplicate or missing")
        status, _, body = request(self.fixture, "GET", list_target("vault/", 2, **{"start-after": sorted(keys[:-1])[1]}))
        self.assertTrue(status == 200 and listing(body)[0] == sorted(keys[:-1])[2:4], "start-after mismatch")
        first_token = listing(first[2])[2]
        self.assertTrue(request(self.fixture, "GET", list_target("other/", 2, **{"continuation-token": first_token}))[0] == 400, "cross-prefix token accepted")
        tampered = first_token[:-2] + ("AA" if not first_token.endswith("AA") else "BB")
        self.assertTrue(request(self.fixture, "GET", list_target("vault/", 2, **{"continuation-token": tampered}))[0] == 400, "tampered token accepted")

    def test_keys_never_become_filesystem_paths(self):
        for key in ("a/shared", "b/shared", "../escape", "a/../../outside"):
            self.assertTrue(request(self.fixture, "PUT", object_target(key), key.encode())[0] == 200, "isolated put failed")
            self.assertTrue(hmac.compare_digest(request(self.fixture, "GET", object_target(key))[2], key.encode()), "namespace crossed")
        with self.fixture._state.lock:
            directory = self.fixture._state.directory
            paths = [row.path for row in self.fixture._state.objects.values()]
        self.assertTrue(len(set(paths)) == 4 and all(path.parent == directory for path in paths), "storage escaped root")
        self.assertTrue(all(len(path.name) == 64 and path.name.isalnum() for path in paths), "storage names invalid")
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in paths), "object files not private")
        self.assertTrue(stat.S_IMODE(directory.stat().st_mode) == 0o700, "object root not private")

    def test_authentication_rejects_wrong_secret_token_and_unsigned_token(self):
        target = object_target("vault/authentication")
        wrong = SyntheticCredentials(INITIAL_CREDENTIALS.access_key_secret, WRONG_SECRET_KEY_SECRET, INITIAL_CREDENTIALS.session_token_secret)
        attempts = [
            {"credentials": wrong}, {"token_secret": WRONG_SESSION_TOKEN_SECRET},
            {"omit_token": True}, {"unsigned_token": True},
        ]
        for options in attempts:
            self.assertTrue(request(self.fixture, "PUT", target, b"payload", **options)[0] == 403, "invalid credential accepted")
        stats = self.fixture.stats()
        self.assertTrue(stats.authentication_failures_count == 4 and stats.objects_count == 0, "failed auth mutated objects")
        self.assertTrue(request(self.fixture, "PUT", target, b"payload")[0] == 200, "correct STS credentials rejected")

    def test_signature_covers_method_path_query_range_and_payload(self):
        target = object_target("vault/signed")
        attempts = [
            request(self.fixture, "PUT", target, b"wire", signed_payload=b"signed"),
            request(self.fixture, "PUT", target, b"wire", signed_target=object_target("vault/other")),
            request(self.fixture, "PUT", target, b"wire", signed_method="GET"),
            request(self.fixture, "GET", list_target("vault/", 3), signed_target=list_target("vault/", 2)),
        ]
        self.assertTrue(all(status == 403 for status, _, _ in attempts), "unsigned mutation accepted")
        self.assertTrue(self.fixture.stats().objects_count == 0, "invalid signature created object")
        self.assertTrue(request(self.fixture, "PUT", target, b"wire")[0] == 200, "valid signature rejected")
        headers = signed_headers(self.fixture.endpoint_url, "GET", target, extra_headers={"range": "bytes=0-1"})
        headers["range"] = "bytes=1-2"
        origin = urllib.parse.urlsplit(self.fixture.endpoint_url)
        with closing(http.client.HTTPConnection(origin.hostname, origin.port, timeout=3)) as connection:
            connection.request("GET", target, headers=headers)
            response = connection.getresponse()
            self.assertTrue(response.status == 403, "unsigned range mutation accepted")
            response.read(4096)

    def test_rotation_preserves_objects_and_rejects_previous_credentials(self):
        target = object_target("vault/rotation")
        self.assertTrue(request(self.fixture, "PUT", target, b"retained")[0] == 200, "seed failed")
        self.fixture.rotate_credentials(ROTATED_CREDENTIALS)
        self.assertTrue(request(self.fixture, "GET", target)[0] == 403, "previous credentials survived rotation")
        status, _, body = request(self.fixture, "GET", target, credentials=ROTATED_CREDENTIALS)
        self.assertTrue(status == 200 and hmac.compare_digest(body, b"retained"), "rotation lost object")

    def test_owned_gate_is_finite_and_shutdown_joins_workers(self):
        gate = self.fixture.hold_next_authenticated_request("PUT", timeout_s=1)
        result = []
        worker = threading.Thread(target=lambda: result.append(request(self.fixture, "PUT", object_target("vault/gated"), b"payload")), daemon=False)
        worker.start()
        self.assertTrue(gate.wait_entered(timeout_s=2), "authenticated request did not reach gate")
        self.assertTrue(worker.is_alive(), "gate did not hold response")
        gate.release()
        worker.join(timeout=3)
        self.assertTrue(not worker.is_alive() and result[0][0] == 200, "gate failed to release")
        directory = self.fixture._state.directory
        self.fixture.close()
        self.assertFalse(directory.exists(), "owned object directory remained")
        self.assertFalse(self.fixture._thread.is_alive(), "owned listener remained")
        self.fixture.close()

    def test_body_and_list_limits_reject_before_unbounded_work(self):
        origin = urllib.parse.urlsplit(self.fixture.endpoint_url)
        with closing(http.client.HTTPConnection(origin.hostname, origin.port, timeout=3)) as connection:
            connection.request("PUT", object_target("vault/too-big"), headers={"Content-Length": str(MAX_BODY_SIZE_BYTES + 1)})
            response = connection.getresponse()
            self.assertTrue(response.status == 413, "body limit ignored")
            response.read(4096)
        for limit in (0, 1001):
            self.assertTrue(request(self.fixture, "GET", list_target("vault/", limit))[0] == 400, "list limit ignored")
        self.assertTrue(self.fixture.stats().objects_count == 0, "invalid request persisted data")

    def test_slow_partial_body_has_absolute_deadline(self):
        origin = urllib.parse.urlsplit(self.fixture.endpoint_url)
        connection = socket.create_connection((origin.hostname, origin.port), timeout=3)
        connection.settimeout(1)
        try:
            connection.sendall((
                "PUT /test-bucket/vault/partial HTTP/1.1\r\nHost: " + origin.netloc
                + "\r\nContent-Length: 64\r\n\r\npartial"
            ).encode())
            started = time.monotonic()
            next_send = started + 2
            finished = False
            while time.monotonic() - started < MAX_REQUEST_TIMEOUT_S + 2:
                readable, _, _ = select.select([connection], [], [], 0.1)
                if readable:
                    response = connection.recv(4096)
                    self.assertTrue(not response or response.startswith(b"HTTP/1.1"), "unexpected partial request response")
                    finished = True
                    break
                if time.monotonic() >= next_send:
                    # Each interval is less than the idle timeout, but the complete
                    # request never arrives before the absolute connection deadline.
                    try:
                        connection.sendall(b"x")
                    except OSError:
                        finished = True
                        break
                    next_send += 2
            self.assertTrue(finished, "absolute request deadline did not finish")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
