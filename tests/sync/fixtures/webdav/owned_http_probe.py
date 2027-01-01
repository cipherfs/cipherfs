#!/usr/bin/env python3
"""Owned HTTP fault forwarder to the real Apache DAV fixture; no mock store.
No request/header/object-name/body logging. All public observations are counts.
"""
import http.client
import http.server
import json
import os
import pathlib
import queue
import socket
import sys
import tempfile
import threading
import time
import urllib.parse

MAX_BODY_SIZE_BYTES = 32 * 1024 * 1024
MAX_CONTROL_SIZE_BYTES = 4096
MAX_HEADER_SIZE_BYTES = 32768
MAX_OBJECT_NAME_SIZE_BYTES = 256
COLLECTION_PATH = '/dav/store-contract/'
OBJECT_PATH_CHARACTERS = frozenset('0123456789abcdefghijklmnopqrstuvwxyz.-/')
CONTROL_QUEUE_CAPACITY_COUNT = 4
CONTROL_IDLE_TIMEOUT_S = 120
MAX_PROBE_LIFETIME_S = 1800
THREAD_JOIN_TIMEOUT_S = 5


def read_json(path, limit):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise RuntimeError('bounded probe input exceeded')
    return json.loads(raw)


def atomic_json(path, value):
    temporary = path.with_name(path.name + '.partial')
    with temporary.open('w') as stream:
        json.dump(value, stream, separators=(',', ':'))
        stream.write('\n')
    temporary.replace(path)


class State:
    def __init__(self, upstream, receipt):
        self.upstream = upstream
        self.receipt = receipt
        self.condition = threading.Condition()
        self.release = threading.Event()
        self.last_activity = time.monotonic()
        self.active_requests_count = 0
        self.mode = None
        self.gate_entered = False
        self.late_part_committed = False
        self.failed = False
        self.control_sequence_id = 0
        self.parts_count = 0
        self.roots_count = 0
        self.deletes_count = 0
        self.negative_gets_count = 0
        self.positive_gets_count = 0
        self.authentication_failures_count = 0
        self.target_puts_http1_only = True
        self.target_puts_conditional = True

    def touch(self):
        with self.condition:
            self.last_activity = time.monotonic()

    def request_started(self):
        with self.condition:
            self.active_requests_count += 1
            self.last_activity = time.monotonic()

    def request_finished(self):
        with self.condition:
            self.active_requests_count -= 1
            self.last_activity = time.monotonic()

    def idle_expired(self):
        with self.condition:
            return (self.active_requests_count == 0
                    and time.monotonic() - self.last_activity >= CONTROL_IDLE_TIMEOUT_S)

    def snapshot(self):
        with self.condition:
            return dict(control_sequence_id=self.control_sequence_id,
                        gate_entered=self.gate_entered,
                        late_part_committed=self.late_part_committed,
                        probe_failed=self.failed,
                        owned_part_puts_count=self.parts_count,
                        root_puts_count=self.roots_count,
                        owned_part_deletes_count=self.deletes_count,
                        negative_owned_gets_count=self.negative_gets_count,
                        positive_owned_gets_count=self.positive_gets_count,
                        authentication_failures_count=self.authentication_failures_count,
                        target_puts_http1_only=self.target_puts_http1_only,
                        target_puts_conditional=self.target_puts_conditional)

    def wait(self, predicate):
        with self.condition:
            if not self.condition.wait_for(lambda: self.failed or predicate(), timeout=10):
                raise RuntimeError('probe control deadline expired')
            if self.failed:
                raise RuntimeError('probe forwarding failed')


def kind(path):
    # The adapter's path below the collection is the typed object name.
    name = path[len(COLLECTION_PATH):] if path.startswith(COLLECTION_PATH) else ''
    if (not name or len(name) > MAX_OBJECT_NAME_SIZE_BYTES
            or any(c not in OBJECT_PATH_CHARACTERS for c in name)):
        return None
    if name.startswith('m/') and name.count('/') == 1:
        return 'root'
    if name.startswith('f/') and name.count('/') == 3:
        return 'part'
    return None


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    request_queue_size = 16


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *_):
        pass

    def handle_one_request(self):
        self.connection.settimeout(5)
        return super().handle_one_request()

    def forward(self):
        self.server.state.request_started()
        try:
            return self.forward_request()
        finally:
            self.server.state.request_finished()

    def forward_request(self):
        state = self.server.state
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or not parsed.path.startswith('/dav/store-contract/'):
            self.send_error(400)
            return
        if sum(len(k) + len(v) + 4 for k, v in self.headers.items()) > MAX_HEADER_SIZE_BYTES:
            self.send_error(431)
            return
        try:
            size_bytes = int(self.headers.get('Content-Length', '0'))
            if not 0 <= size_bytes <= MAX_BODY_SIZE_BYTES or self.headers.get('Transfer-Encoding'):
                raise ValueError('invalid body framing')
        except ValueError:
            self.send_error(400)
            return
        target = kind(parsed.path)
        held = False
        lost = False
        with state.condition:
            if self.command == 'PUT' and target:
                state.target_puts_http1_only &= self.request_version == 'HTTP/1.1'
                state.target_puts_conditional &= self.headers.get('If-None-Match') == '*'
                if target == 'part':
                    state.parts_count += 1
                else:
                    state.roots_count += 1
                if state.mode == 'part' and target == 'part':
                    held = True
                    state.mode = None
                elif state.mode == 'root' and target == 'root':
                    lost = True
                    state.mode = None
            if self.command == 'DELETE' and target == 'part':
                state.deletes_count += 1
        try:
            # Bounded physical body staged on an owned, anonymous local file.
            # Holding a part before forwarding makes its later creation real.
            with tempfile.TemporaryFile(dir=self.server.scratch) as body:
                remaining = size_bytes
                while remaining:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        raise RuntimeError('short probe input')
                    body.write(chunk)
                    remaining -= len(chunk)
                    state.touch()
                body.seek(0)
                if held:
                    with state.condition:
                        state.gate_entered = True
                        state.condition.notify_all()
                    if not state.release.wait(timeout=20):
                        raise RuntimeError('late part release deadline expired')
                upstream = http.client.HTTPConnection(state.upstream.hostname, state.upstream.port, timeout=5)
                try:
                    upstream.putrequest(self.command, parsed.path, skip_accept_encoding=True)
                    for key, value in self.headers.items():
                        if key.lower() not in ('host', 'connection', 'transfer-encoding', 'expect'):
                            upstream.putheader(key, value)
                    upstream.putheader('Connection', 'close')
                    upstream.endheaders()
                    while True:
                        chunk = body.read(65536)
                        if not chunk:
                            break
                        upstream.send(chunk)
                        state.touch()
                    response = upstream.getresponse()
                    state.touch()
                    code = response.status
                    with state.condition:
                        if code in (401, 403):
                            state.authentication_failures_count += 1
                        if target and self.command == 'GET':
                            state.negative_gets_count += code == 404
                            state.positive_gets_count += code == 200
                        if held:
                            if code != 201:
                                raise RuntimeError('late Apache part was not freshly created')
                            state.late_part_committed = True
                            state.condition.notify_all()
                        if lost:
                            if code != 201:
                                raise RuntimeError('lost root was not created by Apache')
                            state.gate_entered = True
                            state.condition.notify_all()
                    if held or lost:
                        # Apache has actually accepted the one target PUT. The
                        # downstream response is intentionally lost, not retried.
                        remaining_response = MAX_BODY_SIZE_BYTES
                        while True:
                            chunk = response.read(min(65536, remaining_response + 1))
                            if not chunk:
                                break
                            if len(chunk) > remaining_response:
                                raise RuntimeError('upstream response exceeded physical ceiling')
                            remaining_response -= len(chunk)
                            state.touch()
                        self.close_connection = True
                        try:
                            self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        return
                    self.send_response_only(code)
                    for key, value in response.getheaders():
                        if key.lower() not in ('connection', 'transfer-encoding'):
                            self.send_header(key, value)
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    if self.command != 'HEAD':
                        remaining_response = MAX_BODY_SIZE_BYTES
                        while True:
                            chunk = response.read(min(65536, remaining_response + 1))
                            if not chunk:
                                break
                            if len(chunk) > remaining_response:
                                raise RuntimeError('upstream response exceeded physical ceiling')
                            remaining_response -= len(chunk)
                            self.wfile.write(chunk)
                            state.touch()
                    self.close_connection = True
                finally:
                    upstream.close()
        except (OSError, RuntimeError, http.client.HTTPException):
            # A normal client disconnect is expected after cancellation; the
            # controlled gate still proves the upstream acceptance separately.
            with state.condition:
                if not (held and state.late_part_committed):
                    state.failed = True
                state.condition.notify_all()
            self.close_connection = True

    do_GET = forward
    do_HEAD = forward
    do_PUT = forward
    do_DELETE = forward
    do_MKCOL = forward
    do_PROPFIND = forward


def control_reader(commands, stopping):
    # Python select() accepts sockets only on Windows. This owned reader has
    # bounded line and queue capacities, and exits on stop or stdin EOF. EOF is
    # also sent by the Rust owner's Drop before its bounded wait/kill fallback.
    # Daemon status is only a process-exit fallback if a broken parent never
    # closes its pipe; normal cleanup requires the explicit join below.
    try:
        while not stopping.is_set():
            command = sys.stdin.buffer.readline(MAX_CONTROL_SIZE_BYTES + 1)
            if not command:
                item = None
            elif len(command) > MAX_CONTROL_SIZE_BYTES or not command.endswith(b'\n'):
                item = b'invalid-control'
            else:
                item = command.strip()
            while not stopping.is_set():
                try:
                    commands.put(item, timeout=0.1)
                    break
                except queue.Full:
                    continue
            if item in (None, b'stop', b'invalid-control'):
                return
    except (OSError, ValueError):
        while not stopping.is_set():
            try:
                commands.put(b'invalid-control', timeout=0.1)
                return
            except queue.Full:
                continue


def main():
    if len(sys.argv) != 3:
        raise RuntimeError('probe expects owned ready and receipt paths')
    ready, receipt = (pathlib.Path(value) for value in sys.argv[1:])
    if ready.parent != receipt.parent or not ready.parent.is_dir():
        raise RuntimeError('probe paths must share an existing owned directory')
    configured = read_json(pathlib.Path(os.environ['CIPHERFS_WEBDAV_FIXTURE_READY_PATH']), 4096)
    if set(configured) != {'endpoint_url'}:
        raise RuntimeError('invalid Apache fixture readiness')
    upstream = urllib.parse.urlsplit(configured['endpoint_url'])
    if upstream.scheme != 'http' or upstream.hostname != '127.0.0.1' or upstream.path != '/dav/' or not upstream.port or upstream.username or upstream.query or upstream.fragment:
        raise RuntimeError('upstream must be the owned loopback Apache fixture')
    state = State(upstream, receipt)
    server = Server(('127.0.0.1', 0), Handler)
    server.state = state
    server.scratch = ready.parent
    commands = queue.Queue(maxsize=CONTROL_QUEUE_CAPACITY_COUNT)
    stopping = threading.Event()
    reader = threading.Thread(target=control_reader, args=(commands, stopping), daemon=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
    thread.start()
    reader.start()
    try:
        atomic_json(ready, {'endpoint_url': 'http://127.0.0.1:' + str(server.server_port) + '/dav/store-contract/'})
        absolute_deadline = time.monotonic() + MAX_PROBE_LIFETIME_S
        while time.monotonic() < absolute_deadline:
            try:
                command = commands.get(timeout=1)
            except queue.Empty:
                # Healthy multipart HTTP activity must not expire a quiet
                # control pipe. Request socket deadlines and the absolute
                # process deadline still bound this fixture's lifetime.
                if state.idle_expired():
                    raise RuntimeError('owned probe control idle deadline expired')
                continue
            if command is None:
                return
            state.touch()
            if command in (b'arm-part', b'arm-root'):
                with state.condition:
                    state.mode = 'part' if command == b'arm-part' else 'root'
                    state.gate_entered = False
                    state.late_part_committed = False
                    state.release.clear()
            elif command == b'entered':
                state.wait(lambda: state.gate_entered)
            elif command == b'release':
                state.release.set()
                state.wait(lambda: state.late_part_committed)
            elif command not in (b'stats', b'stop'):
                raise RuntimeError('invalid probe control')
            state.control_sequence_id += 1
            atomic_json(receipt, state.snapshot())
            if command == b'stop':
                return
        raise RuntimeError('owned probe absolute deadline expired')
    except BaseException:
        with state.condition:
            state.failed = True
        atomic_json(receipt, state.snapshot())
        raise
    finally:
        stopping.set()
        state.release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=THREAD_JOIN_TIMEOUT_S)
        reader.join(timeout=THREAD_JOIN_TIMEOUT_S)
        if thread.is_alive() or reader.is_alive():
            with state.condition:
                state.failed = True
            atomic_json(receipt, state.snapshot())
            raise RuntimeError('owned probe threads failed to drain')


if __name__ == '__main__':
    main()
