#!/usr/bin/env python3
"""Run the unchanged store contract against an independent real WsgiDAV server.

Isolated host dependencies, synthetic authentication, loopback-only sockets and
an owned temporary filesystem. No imitation ObjectStore or production account.
"""
import argparse
import json
import os
import pathlib
import subprocess
import tempfile
import threading
from cheroot.wsgi import Server

from wsgidav.wsgidav_app import WsgiDAVApp
from run_fixture import dav_data_directory


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cargo-artifacts', required=True, type=pathlib.Path)
    args = parser.parse_args()
    binaries = []
    for line in args.cargo_artifacts.read_text().splitlines():
        event = json.loads(line)
        if event.get('reason') == 'compiler-artifact' and event.get('executable') and event['target']['name'] == 'sync_webdav_contract_test':
            binaries.append(event['executable'])
    if len(binaries) != 1:
        raise RuntimeError('Expected exactly one WebDAV contract executable')
    with tempfile.TemporaryDirectory(prefix='cfs-wsgi-', dir='/tmp') as scratch, \
         dav_data_directory(pathlib.Path(scratch), 'data') as data:
        root = pathlib.Path(scratch)
        (data / 'store-contract').mkdir(parents=True)
        config = {
            'provider_mapping': {'/dav': str(data)},
            'http_authenticator': {'accept_basic': True, 'accept_digest': False, 'default_to_digest': False},
            'simple_dc': {'user_mapping': {'*': {'synthetic-webdav-user': {'password': 'synthetic-webdav-password'}}}},
            'dir_browser': {'enable': False},
            'logging': {'enable': False},
            'verbose': 0,
        }
        app = WsgiDAVApp(config)
        server = Server(('127.0.0.1', 0), app)
        server.prepare()
        port = server.socket.getsockname()[1]
        worker = threading.Thread(target=server.serve, daemon=True)
        worker.start()
        ready = root / 'ready.json'
        ready.write_text(json.dumps({'endpoint_url': f'http://127.0.0.1:{port}/dav/'}))
        env = dict(os.environ, CIPHERFS_WEBDAV_FIXTURE_READY_PATH=str(ready), TMPDIR=scratch)
        for key in ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN']:
            env.pop(key, None)
        try:
            result = subprocess.run(
                [binaries[0], '--test-threads=1', '--nocapture', '--skip',
                 'real_dav_reclaimer_credentials_are_separate_from_the_writer'],
                env=env, timeout=600, check=False,
            )
        finally:
            server.stop()
            worker.join(timeout=5)
        if result.returncode:
            raise SystemExit(result.returncode)
    print('WsgiDAV 4.3.5 store contract and owned filesystem cleanup passed')


if __name__ == '__main__':
    main()
