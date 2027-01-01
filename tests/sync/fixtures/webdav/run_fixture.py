#!/usr/bin/env python3
"""Run host-built tests against a private Apache DAV service."""
import argparse
import base64
import contextlib
import hashlib
import json
import os
import pathlib
import select
import shutil
import platform
import plistlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import threading
import uuid

IMAGE = "httpd@sha256:f9b88f3f093d925525ec272bbe28e72967ffe1a40da813fe84df9fcb2fad3f30"
USERNAME_SECRET = b"synthetic-webdav-user"
PASSWORD_SECRET = b"synthetic-webdav-password"
RECLAIMER_USERNAME_SECRET = b"synthetic-webdav-reclaimer"
RECLAIMER_PASSWORD_SECRET = b"synthetic-reclaimer-password"
MAX_OUTPUT_SIZE_BYTES = 64 * 1024 * 1024
COLLECTIONS = ("store-contract", "sync-contract", "closure-api", "closure-web",
               "closure-c", "closure-go", "closure-python", "closure-recovery",
               "closure-cli", "closure-cancel")
# Same rule as httpd.conf: only the reclaimer deletes or moves outside tmp/.
RECLAIM_ONLY_PATH = re.compile(r"^/dav/reclaim-contract/(?!tmp/)")


def command(args, timeout_s=30):
    completed = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout_s, check=False)
    if completed.returncode != 0 or len(completed.stdout) + len(completed.stderr) > 256 * 1024:
        raise RuntimeError("fixture control command failed")
    return completed.stdout


def owned_inspect(cid, task_id):
    info = json.loads(command(["docker", "inspect", cid]))
    if len(info) != 1 or info[0]["Id"] != cid or info[0]["Config"]["Labels"].get("cipherfs.webdav.task") != task_id:
        raise RuntimeError("fixture container identity mismatch")
    return info[0]


def wait_ready(endpoint_url, deadline):
    auth = "Basic " + base64.b64encode(USERNAME_SECRET + b":" + PASSWORD_SECRET).decode("ascii")
    request = urllib.request.Request(endpoint_url + "store-contract/", method="PROPFIND", headers={"Authorization": auth, "Depth": "0"}, data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>')
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(request, timeout=1) as response:
                if response.status == 207 and len(response.read(65537)) <= 65536:
                    return
        except (OSError, urllib.error.HTTPError):
            pass
        time.sleep(0.05)
    raise RuntimeError("owned DAV fixture did not become ready")


def child(argv, ready, timeout_s, alive, task_root):
    environment = dict(os.environ)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        environment.pop(name, None)
    # A private short temporary path also fits macOS Unix socket addresses.
    environment.update(TMPDIR=str(task_root), TMP=str(task_root), TEMP=str(task_root))
    environment["CIPHERFS_WEBDAV_FIXTURE_READY_PATH"] = str(ready)
    environment["CIPHERFS_WEBDAV_TEST_ROOT_PATH"] = str(task_root)
    if sys.platform == "win32":
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "support/credential_fixture"))
        from owned_job import OwnedChildError, run_owned
        try:
            returncode = run_owned(argv, env=environment, timeout_s=timeout_s,
                                   max_output_size_bytes=MAX_OUTPUT_SIZE_BYTES,
                                   merge_stderr=True, alive=alive)
        except OwnedChildError as error:
            raise RuntimeError("WebDAV test child failed: " + error.code) from None
        if returncode != 0:
            raise RuntimeError("WebDAV contract tests failed")
        return
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment, start_new_session=True)
    length_bytes = 0
    deadline = time.monotonic() + timeout_s
    next_heartbeat = time.monotonic()
    try:
        fd = process.stdout.fileno()
        os.set_blocking(fd, False)
        while process.poll() is None:
            if time.monotonic() >= deadline:
                raise RuntimeError("WebDAV test child deadline expired")
            if time.monotonic() >= next_heartbeat:
                if not alive():
                    raise RuntimeError("owned DAV fixture stopped")
                next_heartbeat = time.monotonic() + 3
            readable, _, _ = select.select([fd], [], [], 0.2)
            if readable:
                data = os.read(fd, 65536)
                length_bytes += len(data)
                if length_bytes > MAX_OUTPUT_SIZE_BYTES:
                    raise RuntimeError("WebDAV test child output budget exceeded")
                # Only bounded Rust test status, never HTTP/header/service logs.
                os.write(1, data)
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            length_bytes += len(data)
            if length_bytes > MAX_OUTPUT_SIZE_BYTES:
                raise RuntimeError("WebDAV test child output budget exceeded")
            os.write(1, data)
        if process.wait() != 0:
            raise RuntimeError("WebDAV contract tests failed")
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=10)
        process.stdout.close()


def run_ready(argv, owned, port, timeout_s, alive):
    endpoint_url = "http://127.0.0.1:" + str(port) + "/dav/"
    wait_ready(endpoint_url, time.monotonic() + 30)
    ready = owned / "ready.json"
    ready.write_text(json.dumps({"endpoint_url": endpoint_url}) + "\n")
    ready.chmod(0o600)
    task_root = owned / "test-task"
    task_root.mkdir(mode=0o700)
    child(argv, ready, timeout_s, alive, task_root)


@contextlib.contextmanager
def dav_data_directory(root, name):
    """Keep the alias contract on a case-sensitive filesystem on macOS."""
    data = root / name
    data.mkdir()
    if platform.system() != "Darwin":
        yield data
        return
    image = root / (name + ".sparseimage")
    command(["hdiutil", "create", "-size", "512m", "-fs", "Case-sensitive APFS",
             "-type", "SPARSE", "-volname", "CipherFS DAV fixture", str(image)])
    try:
        mounts = plistlib.loads(command(["hdiutil", "attach", "-nobrowse", "-owners", "off",
                                      "-mountpoint", str(data), "-plist", str(image)]))
        if not any(pathlib.Path(item["mount-point"]).resolve() == data.resolve()
                   for item in mounts["system-entities"] if "mount-point" in item):
            raise RuntimeError("private DAV data volume was not mounted")
        yield data
    finally:
        if os.path.ismount(data):
            command(["hdiutil", "detach", str(data)])


def native_apache(argv, owned, timeout_s, httpd, modules):
    if os.geteuid() == 0:
        raise RuntimeError("native Apache fixture must run as an unprivileged user")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    for name in COLLECTIONS:
        (owned / "htdocs/dav" / name).mkdir(parents=True)
    (owned / "var").mkdir()
    config = owned / "httpd.conf"
    source = config.read_text()
    source = source.replace('"/usr/local/apache2"', f'"{owned}"')
    source = source.replace('/usr/local/apache2/', str(owned) + '/')
    source = source.replace('Listen 80', f'Listen 127.0.0.1:{port}')
    source = source.replace(' modules/', f' "{modules}/').replace('.so\n', '.so"\n')
    source = source.replace('User daemon\nGroup daemon\n', '')
    source = source.replace('"/tmp/httpd.pid"', f'"{owned}/httpd.pid"')
    source = source.replace(str(owned / 'conf/webdav-users'), str(owned / 'test.users'))
    builtins = subprocess.check_output([httpd, '-l'], text=True)
    for module in ('unixd', 'log_config'):
        if 'mod_' + module + '.c' in builtins:
            source = '\n'.join(line for line in source.split('\n')
                               if not line.startswith('LoadModule ' + module + '_module '))
    config.write_text(source)
    subprocess.run([httpd, '-t', '-f', str(config)], check=True, timeout=10)
    process = subprocess.Popen([httpd, '-X', '-f', str(config)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, start_new_session=True)
    try:
        run_ready(argv, owned, port, timeout_s, lambda: process.poll() is None)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


def apache_compatible(app):
    """Behave like the Apache fixture where WsgiDAV differs.

    DELETE and MOVE are refused for any user but the reclaimer, as in
    httpd.conf. A HEAD error response carries no body: WsgiDAV sends its
    HTML error page, and a keep-alive client then misreads the next
    response on that connection.
    """
    reclaimer = RECLAIMER_USERNAME_SECRET.decode("ascii")

    def guarded(environ, start_response):
        path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
        if environ.get("REQUEST_METHOD") in ("DELETE", "MOVE") and RECLAIM_ONLY_PATH.match(path):
            user = None
            header = environ.get("HTTP_AUTHORIZATION", "")
            if header.startswith("Basic "):
                try:
                    user = base64.b64decode(header[6:], validate=True).split(b":", 1)[0].decode("ascii")
                except ValueError:
                    user = None
            if user != reclaimer:
                start_response("403 Forbidden", [("Content-Length", "0")])
                return [b""]
        if environ.get("REQUEST_METHOD") != "HEAD":
            return app(environ, start_response)

        def head_start_response(status, headers, exc_info=None):
            if int(status.split(" ", 1)[0]) >= 400:
                headers = [(name, value) for name, value in headers if name.lower() != "content-length"]
                headers.append(("Content-Length", "0"))
            return start_response(status, headers, exc_info)

        body = app(environ, head_start_response)
        try:
            for _ in body:
                pass
        finally:
            if hasattr(body, "close"):
                body.close()
        return [b""]

    return guarded


def case_sensitive_directory(path):
    """Keep the alias contract on Windows where the directory allows it."""
    result = subprocess.run(["fsutil.exe", "file", "setCaseSensitiveInfo", str(path), "enable"],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    print(json.dumps({"kind": "progress", "progress": {
        "code": "dav_case_sensitive_directory", "enabled": result.returncode == 0}, "trace": {}}), flush=True)


def wsgidav_runtime(argv, owned, timeout_s):
    """Serve the same collections and accounts as Apache from WsgiDAV."""
    from cheroot.wsgi import Server
    from wsgidav.wsgidav_app import WsgiDAVApp

    data = owned / "htdocs" / "dav"
    data.mkdir(parents=True)
    if sys.platform == "win32":
        case_sensitive_directory(data)
    for name in COLLECTIONS:
        (data / name).mkdir()
    users = {
        USERNAME_SECRET.decode("ascii"): {"password": PASSWORD_SECRET.decode("ascii")},
        RECLAIMER_USERNAME_SECRET.decode("ascii"): {"password": RECLAIMER_PASSWORD_SECRET.decode("ascii")},
    }
    # The default 260-character path limit applies on Windows; the extended
    # form lets object names at their length ceiling reach the disk.
    root = "\\\\?\\" + str(data.resolve()) if sys.platform == "win32" else str(data)
    app = WsgiDAVApp({
        "provider_mapping": {"/dav": root},
        "http_authenticator": {"accept_basic": True, "accept_digest": False, "default_to_digest": False},
        "simple_dc": {"user_mapping": {"*": users}},
        "dir_browser": {"enable": False},
        "logging": {"enable": False},
        "verbose": 0,
    })
    # Parallel tests keep more keep-alive connections open than the default
    # ten worker threads.
    server = Server(("127.0.0.1", 0), apache_compatible(app), numthreads=64)
    server.prepare()
    port = server.socket.getsockname()[1]
    worker = threading.Thread(target=server.serve, daemon=True)
    worker.start()
    try:
        run_ready(argv, owned, port, timeout_s, worker.is_alive)
    finally:
        server.stop()
        worker.join(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    default_runtime = {"Darwin": "native", "Windows": "wsgidav"}.get(platform.system(), "docker")
    parser.add_argument("--runtime", choices=("native", "docker", "wsgidav"),
                        default=os.environ.get("CIPHERFS_WEBDAV_RUNTIME", default_runtime))
    parser.add_argument("--httpd", default=os.environ.get("CIPHERFS_WEBDAV_HTTPD", "/usr/sbin/httpd"))
    parser.add_argument("--modules", default=os.environ.get("CIPHERFS_WEBDAV_MODULES", "/usr/libexec/apache2"))
    entries = parser.add_mutually_exclusive_group(required=True)
    entries.add_argument("--test-binary", type=pathlib.Path)
    entries.add_argument("--command", nargs=argparse.REMAINDER, help="Existing test executable and public arguments; no build or secret argv")
    parser.add_argument("--timeout-s", type=int, default=600)
    args = parser.parse_args()
    if not 1 <= args.timeout_s <= 14400:
        raise RuntimeError("invalid owned DAV fixture input")
    if args.test_binary is not None:
        if not args.test_binary.is_file():
            raise RuntimeError("existing test binary missing")
        argv = [str(args.test_binary.resolve()), "--test-threads=1"]
    else:
        argv = args.command
        if not argv or len(argv) > 64 or sum(len(arg) for arg in argv) > 16384:
            raise RuntimeError("invalid bounded public test command")
        executable = shutil.which(argv[0])
        if executable is None:
            raise RuntimeError("existing test executable missing")
        argv[0] = executable
    task_id = uuid.uuid4().hex
    cid = None
    cleanup_verified = False
    with tempfile.TemporaryDirectory(prefix="cfs-dav-", dir="/tmp" if platform.system() == "Darwin" else None) as directory:
        owned = pathlib.Path(directory)
        os.chmod(owned, 0o700)
        here = pathlib.Path(__file__).resolve().parent
        for name in ("httpd.conf", "bootstrap.sh"):
            (owned / name).write_bytes((here / name).read_bytes())
        digest = base64.b64encode(hashlib.sha1(PASSWORD_SECRET).digest())
        users = owned / "test.users"
        reclaimer_digest = base64.b64encode(hashlib.sha1(RECLAIMER_PASSWORD_SECRET).digest())
        users.write_bytes(
            USERNAME_SECRET + b":{SHA}" + digest + b"\n"
            + RECLAIMER_USERNAME_SECRET + b":{SHA}" + reclaimer_digest + b"\n"
        )
        os.chmod(users, 0o600)
        if args.runtime == "wsgidav":
            # WsgiDAV comes from the caller's venv (wsgidav-requirements.txt).
            wsgidav_runtime(argv, owned, args.timeout_s)
            print(json.dumps({"kind": "result", "result": {"wsgidav_stopped": True}, "trace": {}}))
            return
        if args.runtime == "native":
            with dav_data_directory(owned, "htdocs"):
                native_apache(argv, owned, args.timeout_s, args.httpd, args.modules)
            print(json.dumps({"kind": "result", "result": {"native_apache_stopped": True}, "trace": {}}))
            return
        try:
            # Refuse implicit image installation in the owned test runtime.
            command(["docker", "image", "inspect", IMAGE])
            # Immutable official image; fresh tmpfs, no global mutable volume/cache.
            cid = command(["docker", "create", "--cidfile", str(owned / "container.cid"), "--label", "cipherfs.webdav.task=" + task_id,
                           "--publish", "127.0.0.1::80", "--tmpfs", "/usr/local/apache2/htdocs:rw,size=512m",
                           "--mount", "type=bind,source=" + str(owned) + ",target=/fixture,readonly",
                           "--entrypoint", "/bin/sh", IMAGE, "/fixture/bootstrap.sh"]).decode("ascii").strip()
            if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
                raise RuntimeError("invalid created container identity")
            command(["docker", "start", cid])
            info = owned_inspect(cid, task_id)
            bindings = info["NetworkSettings"]["Ports"]["80/tcp"]
            if len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
                raise RuntimeError("fixture port is not owned loopback")
            port = int(bindings[0]["HostPort"])
            if not 1 <= port <= 65535:
                raise RuntimeError("invalid fixture loopback port")
            run_ready(argv, owned, port, args.timeout_s,
                      lambda: owned_inspect(cid, task_id)["State"]["Running"])
        finally:
            cidfile = owned / "container.cid"
            if cid is None and cidfile.is_file():
                cid = cidfile.read_text().strip()
                if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
                    raise RuntimeError("invalid retained created container identity")
            if cid is not None:
                owned_inspect(cid, task_id)
                command(["docker", "rm", "--force", cid])
                remaining = command(["docker", "ps", "--all", "--quiet", "--no-trunc", "--filter", "label=cipherfs.webdav.task=" + task_id]).decode("ascii").splitlines()
                if cid in remaining or remaining:
                    raise RuntimeError("owned DAV fixture cleanup failed")
                cleanup_verified = True
            shutil.rmtree(owned)
            print(json.dumps({"kind": "progress", "progress": {"code": "owned_fixture_cleanup_verified", "fixture_container_removed": cleanup_verified, "owned_local_scratch_removed": not owned.exists()}, "trace": {}}))
    print(json.dumps({"kind": "result", "result": {"fixture_container_removed": cleanup_verified, "owned_local_scratch_removed": True}, "trace": {}}))


if __name__ == "__main__":
    main()
