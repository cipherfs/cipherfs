"""Owned, bounded loopback S3 fixture. This module never emits diagnostics.

The HTTP verifier uses Python's HMAC implementation rather than the production
Rust signer. Runtime responses and local statistics contain no credentials.
This bounded test fixture implements the S3 operations exercised by CipherFS.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import socket
import socketserver
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Mapping

from test_credentials import (
    INITIAL_CREDENTIALS, SyntheticCredentials, TEST_BUCKET, TEST_REGION,
)

MAX_BODY_SIZE_BYTES = 32 * 1024 * 1024
MAX_STORED_SIZE_BYTES = 128 * 1024 * 1024
MAX_OBJECTS_COUNT = 4096
MAX_HEADER_SIZE_BYTES = 16 * 1024
MAX_REQUEST_TARGET_SIZE_BYTES = 8192
MAX_KEY_SIZE_BYTES = 1024
MAX_LIST_KEYS_COUNT = 1000
MAX_CONNECTIONS_COUNT = 16
SOCKET_TIMEOUT_S = 3
MAX_REQUEST_TIMEOUT_S = 10
MAX_GATE_TIMEOUT_S = 5
MAX_DATE_SKEW_S = 15 * 60
S3_NAMESPACE_URL = "http://s3.amazonaws.com/doc/2006-03-01/"
_AUTHORIZATION = re.compile(
    r"AWS4-HMAC-SHA256 Credential=([!-~]+)/([0-9]{8})/([a-z0-9-]+)/s3/aws4_request,"
    r" ?SignedHeaders=([a-z0-9;-]+), ?Signature=([0-9a-f]{64})"
)
_HEADER_NAME = re.compile(r"[a-z0-9-]+")
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class FixtureLimits:
    """Local test capacity. Defaults and physical request bounds stay unchanged."""
    max_objects_count: int = MAX_OBJECTS_COUNT
    max_stored_size_bytes: int = MAX_STORED_SIZE_BYTES

    def __post_init__(self):
        if (
            type(self.max_objects_count) is not int
            or type(self.max_stored_size_bytes) is not int
            or not 0 < self.max_objects_count <= 16384
            or not 0 < self.max_stored_size_bytes <= 512 * 1024 * 1024
        ):
            raise FixtureError("invalid_fixture_capacity")


class FixtureError(Exception):
    """Only fixed codes are permitted; never wrap transport exception text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PublicStats:
    accepted_requests_count: int
    objects_count: int
    authentication_failures_count: int

    def as_dict(self) -> dict[str, int]:
        return {
            "accepted_requests_count": self.accepted_requests_count,
            "objects_count": self.objects_count,
            "authentication_failures_count": self.authentication_failures_count,
        }


@dataclass(frozen=True, repr=False)
class _Object:
    path: pathlib.Path
    size_bytes: int
    etag: str


class ResponseGate:
    """Finite pause after authentication; owned parent handle only."""

    def __init__(self, method: str, timeout_s: float):
        if method not in {"GET", "HEAD", "PUT", "DELETE"}:
            raise FixtureError("invalid_gate")
        if not 0 < timeout_s <= MAX_GATE_TIMEOUT_S:
            raise FixtureError("invalid_gate")
        self._method = method
        self._timeout_s = timeout_s
        self._entered = threading.Event()
        self._release = threading.Event()

    def wait_entered(self, timeout_s: float = MAX_GATE_TIMEOUT_S) -> bool:
        if not 0 < timeout_s <= MAX_GATE_TIMEOUT_S:
            raise FixtureError("invalid_gate")
        return self._entered.wait(timeout_s)

    def release(self) -> None:
        self._release.set()

    def _hold(self) -> None:
        self._entered.set()
        self._release.wait(self._timeout_s)


class _State:
    def __init__(self, directory: pathlib.Path, limits: FixtureLimits):
        self.limits = limits
        self.lock = threading.Lock()
        self.directory = directory
        self.credentials = INITIAL_CREDENTIALS
        self.objects: dict[str, _Object] = {}
        self.stored_size_bytes = 0
        self.accepted_requests_count = 0
        self.authentication_failures_count = 0
        self.continuation_key_secret = os.urandom(32)
        self.next_gate: ResponseGate | None = None
        self.delete_denied_prefixes: set[str] = set()

    def authenticate(
        self, method: str, target: str, headers: Mapping[str, str],
        body: bytes, expected_host: str,
    ) -> bool:
        with self.lock:
            credentials = self.credentials
        try:
            good = _verify_signature(
                method, target, headers, body, expected_host, credentials,
            )
        except (ValueError, UnicodeError, OverflowError):
            good = False
        with self.lock:
            if good:
                self.accepted_requests_count += 1
            else:
                self.authentication_failures_count += 1
        return good

    def gate_for(self, method: str) -> ResponseGate | None:
        with self.lock:
            gate = self.next_gate
            if gate is not None and gate._method == method:
                self.next_gate = None
                return gate
        return None


def _verify_signature(
    method: str, target: str, headers: Mapping[str, str], body: bytes,
    expected_host: str, credentials: SyntheticCredentials,
) -> bool:
    authorization = headers.get("authorization", "")
    match = _AUTHORIZATION.fullmatch(authorization)
    if match is None:
        return False
    access, date, region, signed_names_text, supplied_signature = match.groups()
    if region != TEST_REGION or not hmac.compare_digest(
        access.encode("ascii"), credentials.access_key_secret,
    ):
        return False
    signed_names = signed_names_text.split(";")
    if (
        signed_names != sorted(set(signed_names))
        or not all(_HEADER_NAME.fullmatch(name) for name in signed_names)
        or not {"host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"}
        .issubset(signed_names)
        or "authorization" in signed_names
    ):
        return False
    if any(name not in headers for name in signed_names):
        return False
    if any(name.startswith("x-amz-") and name not in signed_names for name in headers):
        return False
    if headers["host"] != expected_host:
        return False
    token = headers["x-amz-security-token"].encode("ascii")
    if not hmac.compare_digest(token, credentials.session_token_secret):
        return False
    timestamp = headers["x-amz-date"]
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", timestamp) or timestamp[:8] != date:
        return False
    instant = dt.datetime.strptime(timestamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    if abs(time.time() - instant.timestamp()) > MAX_DATE_SKEW_S:
        return False
    payload_hash = hashlib.sha256(body).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", headers["x-amz-content-sha256"]):
        return False
    if not hmac.compare_digest(headers["x-amz-content-sha256"], payload_hash):
        return False
    if "content-md5" in headers:
        content_md5 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
        if not hmac.compare_digest(headers["content-md5"].encode("ascii"), content_md5.encode("ascii")):
            return False
    path, query = _canonical_target(target)
    canonical_headers = "\n".join(
        name + ":" + " ".join(headers[name].strip().split()) for name in signed_names
    )
    canonical = "\n".join((
        method, path, query, canonical_headers + "\n", signed_names_text, payload_hash,
    ))
    scope = f"{date}/{region}/s3/aws4_request"
    string_to_sign = "\n".join((
        "AWS4-HMAC-SHA256", timestamp, scope,
        hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    ))
    signing_key_secret = hmac.digest(b"AWS4" + credentials.secret_key_secret, date.encode(), "sha256")
    for component in (region.encode(), b"s3", b"aws4_request"):
        signing_key_secret = hmac.digest(signing_key_secret, component, "sha256")
    calculated_signature = hmac.new(
        signing_key_secret, string_to_sign.encode("utf-8"), hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(calculated_signature, supplied_signature)


def _canonical_target(target: str) -> tuple[str, str]:
    if not target.startswith("/") or target.startswith("//") or _BAD_PERCENT.search(target):
        raise ValueError("invalid_target")
    split = urllib.parse.urlsplit(target)
    if split.scheme or split.netloc or split.fragment:
        raise ValueError("invalid_target")
    path = urllib.parse.unquote_to_bytes(split.path).decode("utf-8", "strict")
    canonical_path = urllib.parse.quote(path, safe="/-_.~", encoding="utf-8", errors="strict")
    pairs = urllib.parse.parse_qsl(
        split.query, keep_blank_values=True, strict_parsing=True,
        encoding="utf-8", errors="strict", max_num_fields=16,
    )
    # Sort URI-encoded pairs, preserving duplicate pairs in the signed representation.
    encoded_pairs = sorted((
        urllib.parse.quote(key, safe="-_.~"), urllib.parse.quote(value, safe="-_.~"),
    ) for key, value in pairs)
    canonical_query = "&".join(key + "=" + value for key, value in encoded_pairs)
    return canonical_path, canonical_query


def _xml_error(code: str) -> bytes:
    root = ET.Element("Error")
    ET.SubElement(root, "Code").text = code
    ET.SubElement(root, "Message").text = "Fixture request rejected"
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class _OwnedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = False
    request_queue_size = MAX_CONNECTIONS_COUNT

    def __init__(self, state: _State):
        self.state = state
        self._connections_lock = threading.Lock()
        self._connections: dict[socket.socket, threading.Timer] = {}
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS_COUNT)
        super().__init__(("127.0.0.1", 0), _Handler)
        self.expected_host = f"127.0.0.1:{self.server_port}"

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(SOCKET_TIMEOUT_S)
        return connection, address

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        def expire_connection():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            request.close()
        deadline = threading.Timer(MAX_REQUEST_TIMEOUT_S, expire_connection)
        deadline.daemon = True
        with self._connections_lock:
            self._connections[request] = deadline
        deadline.start()
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._connections_lock:
                deadline = self._connections.pop(request, None)
            if deadline is not None:
                deadline.cancel()
            self._slots.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._connections_lock:
                deadline = self._connections.pop(request, None)
            if deadline is not None:
                deadline.cancel()
            self._slots.release()

    def handle_error(self, request, client_address):
        # socketserver's default traceback could include request data.
        pass

    def close_connections(self):
        with self._connections_lock:
            connections = tuple(self._connections.items())
        for connection, deadline in connections:
            deadline.cancel()
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CipherfsFixture"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def log_error(self, format, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        # Never copy a request target or parser exception into error XML/logging.
        self._respond(code, _xml_error("InvalidRequest"))

    def handle_expect_100(self):
        # The current Rust client doesn't use Expect; rejecting it keeps admission bounded.
        self._respond(417, _xml_error("InvalidRequest"))
        return False

    def do_GET(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def _respond(self, status: int, body: bytes = b"", extra=None, representation_size_bytes=None):
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Content-Length", str(
            len(body) if representation_size_bytes is None else representation_size_bytes
        ))
        self.send_header("Connection", "close")
        self.send_header("Content-Type", "application/xml" if body.startswith(b"<?xml") else "application/octet-stream")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _dispatch(self):
        try:
            self._dispatch_checked()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True
        except (ValueError, UnicodeError, OverflowError):
            self._respond(400, _xml_error("InvalidRequest"))
        except OSError:
            self._respond(500, _xml_error("FixtureUnavailable"))

    def _dispatch_checked(self):
        self.close_connection = True
        if len(self.path.encode("utf-8", "strict")) > MAX_REQUEST_TARGET_SIZE_BYTES:
            self._respond(414, _xml_error("InvalidRequest"))
            return
        if len(self.headers) > 64 or sum(
            len(key) + len(value) + 4 for key, value in self.headers.items()
        ) > MAX_HEADER_SIZE_BYTES:
            self._respond(431, _xml_error("InvalidRequest"))
            return
        headers: dict[str, str] = {}
        for name, value in self.headers.items():
            name = name.lower()
            if name in headers:
                self._respond(400, _xml_error("InvalidRequest"))
                return
            headers[name] = value
        length_text = headers.get("content-length", "0")
        if "transfer-encoding" in headers or not re.fullmatch(r"[0-9]{1,10}", length_text):
            self._respond(400, _xml_error("InvalidRequest"))
            return
        size_bytes = int(length_text)
        if size_bytes > MAX_BODY_SIZE_BYTES:
            self._respond(413, _xml_error("EntityTooLarge"))
            return
        if self.command != "PUT" and size_bytes != 0:
            self._respond(400, _xml_error("InvalidRequest"))
            return
        body = bytearray()
        while len(body) < size_bytes:
            chunk = self.rfile.read(min(64 * 1024, size_bytes - len(body)))
            if not chunk:
                self._respond(400, _xml_error("InvalidRequest"))
                return
            body.extend(chunk)
        payload = bytes(body)
        state = self.server.state
        if not state.authenticate(self.command, self.path, headers, payload, self.server.expected_host):
            self._respond(403, _xml_error("AccessDenied"))
            return
        gate = state.gate_for(self.command)
        if gate is not None:
            gate._hold()
        split = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote_to_bytes(split.path).decode("utf-8", "strict")
        if path not in {f"/{TEST_BUCKET}", f"/{TEST_BUCKET}/"} and not path.startswith(f"/{TEST_BUCKET}/"):
            self._respond(404, _xml_error("NoSuchBucket"))
            return
        query_pairs = urllib.parse.parse_qsl(
            split.query, keep_blank_values=True, strict_parsing=True,
            encoding="utf-8", errors="strict", max_num_fields=16,
        )
        query = dict(query_pairs)
        if len(query) != len(query_pairs):
            raise ValueError("duplicate_query")
        key = path[len(TEST_BUCKET) + 2:]
        if query.get("list-type") == "2" and self.command == "GET" and not key:
            self._list(query)
            return
        if query or not key or len(key.encode("utf-8")) > MAX_KEY_SIZE_BYTES or any(
            ord(character) < 32 or ord(character) == 127 for character in key
        ):
            raise ValueError("invalid_key")
        if self.command == "PUT":
            self._put(key, payload)
        elif self.command == "DELETE":
            with state.lock:
                denied = any(key.startswith(prefix) for prefix in state.delete_denied_prefixes)
            if denied:
                self._respond(403, _xml_error("AccessDenied"))
                return
            with state.lock:
                row = state.objects.pop(key, None)
                if row is not None:
                    row.path.unlink()
                    state.stored_size_bytes -= row.size_bytes
            self._respond(204)
        else:
            self._get(key, headers)

    def _put(self, key: str, payload: bytes):
        state = self.server.state
        digest = hashlib.sha256(payload).hexdigest()
        with state.lock:
            existing = state.objects.get(key)
            if existing is not None:
                same = existing.size_bytes == len(payload) and hmac.compare_digest(existing.etag, digest)
                status = 200 if same else 409
            elif (
                len(state.objects) >= state.limits.max_objects_count
                or state.stored_size_bytes + len(payload) > state.limits.max_stored_size_bytes
            ):
                status = 507
            else:
                # Never use an object key as a filesystem path.
                path = state.directory / hashlib.sha256(key.encode("utf-8")).hexdigest()
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                descriptor = os.open(path, flags, 0o600)
                try:
                    with os.fdopen(descriptor, "wb") as output:
                        output.write(payload)
                        output.flush()
                    state.objects[key] = _Object(path, len(payload), digest)
                    state.stored_size_bytes += len(payload)
                except BaseException:
                    path.unlink(missing_ok=True)
                    raise
                status = 200
        self._respond(
            status, b"" if status == 200 else _xml_error("ObjectConflict" if status == 409 else "FixtureCapacity"),
            {"ETag": '"' + digest + '"'} if status == 200 else None,
        )

    def _get(self, key: str, headers: Mapping[str, str]):
        state = self.server.state
        with state.lock:
            row = state.objects.get(key)
            if row is None:
                self._respond(404, _xml_error("NoSuchKey"))
                return
            size_bytes = row.size_bytes
            etag = row.etag
            range_text = headers.get("range") if self.command == "GET" else None
            start_bytes, end_bytes = 0, size_bytes - 1
            if range_text is not None:
                match = re.fullmatch(r"bytes=([0-9]{1,10})-([0-9]{0,10})", range_text)
                if match is None:
                    self._respond(416, extra={"Content-Range": f"bytes */{size_bytes}"})
                    return
                start_bytes = int(match.group(1))
                end_bytes = min(int(match.group(2)), size_bytes - 1) if match.group(2) else size_bytes - 1
                if start_bytes > end_bytes or start_bytes >= size_bytes:
                    self._respond(416, extra={"Content-Range": f"bytes */{size_bytes}"})
                    return
            length_bytes = max(0, end_bytes - start_bytes + 1)
            if self.command == "HEAD":
                payload = b""
            else:
                with row.path.open("rb") as source:
                    source.seek(start_bytes)
                    payload = source.read(length_bytes)
                if len(payload) != length_bytes:
                    raise OSError("fixture_storage")
        extra = {"ETag": '"' + etag + '"', "Accept-Ranges": "bytes"}
        if range_text is not None:
            extra["Content-Range"] = f"bytes {start_bytes}-{end_bytes}/{size_bytes}"
        self._respond(206 if range_text else 200, payload, extra, length_bytes)

    def _list(self, query: Mapping[str, str]):
        allowed = {"list-type", "prefix", "max-keys", "start-after", "continuation-token"}
        if not set(query).issubset(allowed) or "max-keys" not in query:
            raise ValueError("invalid_list")
        size_text = query["max-keys"]
        if not re.fullmatch(r"[0-9]{1,4}", size_text):
            raise ValueError("invalid_list")
        limit = int(size_text)
        if not 1 <= limit <= MAX_LIST_KEYS_COUNT:
            raise ValueError("invalid_list")
        prefix = query.get("prefix", "")
        after = query.get("start-after", "")
        if len(prefix.encode("utf-8")) > MAX_KEY_SIZE_BYTES or len(after.encode("utf-8")) > MAX_KEY_SIZE_BYTES:
            raise ValueError("invalid_list")
        state = self.server.state
        if "continuation-token" in query:
            if "start-after" in query:
                raise ValueError("invalid_list")
            after = self._decode_continuation(query["continuation-token"], prefix)
        with state.lock:
            keys = sorted(key for key in state.objects if key.startswith(prefix) and key > after)
            selected = [(key, state.objects[key]) for key in keys[:limit]]
        truncated = len(keys) > limit
        root = ET.Element("ListBucketResult", xmlns=S3_NAMESPACE_URL)
        for name, value in (
            ("Name", TEST_BUCKET), ("Prefix", prefix), ("KeyCount", str(len(selected))),
            ("MaxKeys", str(limit)), ("IsTruncated", "true" if truncated else "false"),
        ):
            ET.SubElement(root, name).text = value
        for key, row in selected:
            content = ET.SubElement(root, "Contents")
            for name, value in (
                ("Key", key), ("LastModified", "2026-10-15T00:00:00Z"),
                ("ETag", '"' + row.etag + '"'), ("Size", str(row.size_bytes)), ("StorageClass", "STANDARD"),
            ):
                ET.SubElement(content, name).text = value
        if truncated:
            record = json.dumps([TEST_BUCKET, prefix, selected[-1][0]], separators=(",", ":")).encode()
            signature = hmac.digest(state.continuation_key_secret, record, "sha256")
            ET.SubElement(root, "NextContinuationToken").text = base64.urlsafe_b64encode(signature + record).decode()
        self._respond(200, ET.tostring(root, encoding="utf-8", xml_declaration=True))

    def _decode_continuation(self, token: str, prefix: str) -> str:
        if len(token) > 4096:
            raise ValueError("invalid_continuation")
        raw = base64.b64decode(token, altchars=b"-_", validate=True)
        signature, record = raw[:32], raw[32:]
        expected = hmac.digest(self.server.state.continuation_key_secret, record, "sha256")
        if not hmac.compare_digest(signature, expected):
            raise ValueError("invalid_continuation")
        values = json.loads(record)
        if (
            not isinstance(values, list) or len(values) != 3
            or values[:2] != [TEST_BUCKET, prefix] or not isinstance(values[2], str)
            or len(values[2].encode("utf-8")) > MAX_KEY_SIZE_BYTES
        ):
            raise ValueError("invalid_continuation")
        return values[2]


class SigV4Fixture:
    """Owns the listener, request workers and exclusively created temp directory."""

    def __init__(self, *, limits: FixtureLimits = FixtureLimits()):
        if not isinstance(limits, FixtureLimits):
            raise FixtureError("invalid_fixture_capacity")
        self._limits = limits
        self._temporary: tempfile.TemporaryDirectory | None = None
        self._server: _OwnedServer | None = None
        self._thread: threading.Thread | None = None
        self._state: _State | None = None
        self._closed = False

    def __enter__(self) -> SigV4Fixture:
        if self._closed or self._server is not None:
            raise FixtureError("fixture_lifecycle")
        self._temporary = tempfile.TemporaryDirectory(prefix="cipherfs-sigv4-")
        directory = pathlib.Path(self._temporary.name)
        directory.chmod(0o700)
        try:
            self._state = _State(directory, self._limits)
            self._server = _OwnedServer(self._state)
            self._thread = threading.Thread(
                target=self._server.serve_forever, kwargs={"poll_interval": 0.05},
                name="cipherfs-sigv4-owned", daemon=False,
            )
            self._thread.start()
            return self
        except BaseException:
            self.close()
            raise FixtureError("fixture_start_failed") from None

    @property
    def endpoint_url(self) -> str:
        if self._server is None or self._closed:
            raise FixtureError("fixture_closed")
        return "http://" + self._server.expected_host

    def write_ready(self, ready_path: pathlib.Path) -> None:
        record = json.dumps({"endpoint_url": self.endpoint_url}, separators=(",", ":")).encode()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(ready_path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(record)

    def stats(self) -> PublicStats:
        if self._state is None:
            raise FixtureError("fixture_not_started")
        with self._state.lock:
            return PublicStats(
                self._state.accepted_requests_count, len(self._state.objects),
                self._state.authentication_failures_count,
            )

    def rotate_credentials(self, credentials: SyntheticCredentials) -> None:
        if self._closed or self._state is None:
            raise FixtureError("fixture_closed")
        if not isinstance(credentials, SyntheticCredentials):
            raise FixtureError("invalid_fixture_credentials")
        for value in (credentials.access_key_secret, credentials.secret_key_secret, credentials.session_token_secret):
            if not isinstance(value, bytes) or not value or len(value) > 65536 or any(byte < 33 or byte > 126 for byte in value):
                raise FixtureError("invalid_fixture_credentials")
        with self._state.lock:
            self._state.credentials = credentials

    def deny_deletes_below(self, prefix: str) -> None:
        """Opt-in writer policy applied only after actual signature validation."""
        if self._closed or self._state is None:
            raise FixtureError("fixture_closed")
        if not prefix or not prefix.endswith("/") or len(prefix.encode("utf-8")) > MAX_KEY_SIZE_BYTES:
            raise FixtureError("invalid_delete_policy")
        with self._state.lock:
            self._state.delete_denied_prefixes.add(prefix)

    def hold_next_authenticated_request(self, method: str, timeout_s: float = MAX_GATE_TIMEOUT_S) -> ResponseGate:
        if self._closed or self._state is None:
            raise FixtureError("fixture_closed")
        gate = ResponseGate(method, timeout_s)
        with self._state.lock:
            if self._state.next_gate is not None:
                raise FixtureError("fixture_gate_busy")
            self._state.next_gate = gate
        return gate

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        server, thread = self._server, self._thread
        if self._state is not None:
            with self._state.lock:
                gate = self._state.next_gate
                self._state.next_gate = None
            if gate is not None:
                gate.release()
        try:
            if server is not None:
                if thread is not None and thread.is_alive():
                    server.shutdown()
                server.close_connections()
                # Finite socket and gate bounds ensure non-daemon worker joins end.
                server.server_close()
            if thread is not None:
                thread.join(timeout=MAX_GATE_TIMEOUT_S + SOCKET_TIMEOUT_S + 1)
                if thread.is_alive():
                    raise FixtureError("fixture_shutdown_failed")
        finally:
            if self._temporary is not None:
                self._temporary.cleanup()

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
