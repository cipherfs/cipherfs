"""Private, loopback-only TLS secret service for native provider contracts."""
import base64
import http.server
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
certificate = root / 'certificate.pem'
key = root / 'private-key.pem'
ca_certificate = root / 'ca.pem'
ca_key = root / 'ca-key.pem'
request = root / 'server.csr'
extensions = root / 'server.ext'
extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n')
# Windows has no openssl on PATH by default; Git for Windows carries one.
openssl = shutil.which('openssl')
if openssl is None and sys.platform == 'win32':
    bundled = pathlib.Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Git/usr/bin/openssl.exe'
    openssl = str(bundled) if bundled.is_file() else None
if openssl is None:
    raise SystemExit('the TLS source fixture needs the openssl tool')
commands = [
    [openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
     '-subj', '/CN=CipherFS Source Fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE',
     '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', str(ca_key), '-out', str(ca_certificate)],
    [openssl, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
     '-keyout', str(key), '-out', str(request)],
    [openssl, 'x509', '-req', '-in', str(request), '-CA', str(ca_certificate), '-CAkey', str(ca_key),
     '-CAcreateserial', '-days', '1', '-extfile', str(extensions), '-out', str(certificate)],
]
# An MSYS build such as Git's would turn `-subj /CN=...` into a file path.
environment = dict(os.environ, MSYS2_ARG_CONV_EXCL='*', MSYS_NO_PATHCONV='1')
for command in commands:
    subprocess.run(command, check=True, capture_output=True, env=environment)



class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_arguments):
        pass

    def do_GET(self):
        config = json.loads((root / 'fixture.json').read_text())
        allowed = self.headers.get('Authorization') == 'Bearer ' + config['token_secret']
        with (root / 'requests.jsonl').open('a') as log:
            log.write(json.dumps({'path': self.path, 'authenticated': allowed}) + '\n')
        body = b''
        if not allowed:
            self.send_response(401)
        elif self.path == '/secrets/redirect':
            self.send_response(302)
            self.send_header('Location', '/secrets/trap')
        elif self.path == '/secrets/oversized':
            self.send_response(200)
            body = b'x' * (256 * 1024 + 1)
        elif self.path.startswith('/secrets/') and self.path.removeprefix('/secrets/') in config['records']:
            self.send_response(200)
            body = base64.b64decode(config['records'][self.path.removeprefix('/secrets/')])
        else:
            self.send_response(404)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(certificate, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
print(json.dumps({'endpoint_url': 'https://127.0.0.1:' + str(server.server_port) + '/secrets',
                  'certificate_path': str(ca_certificate)}), flush=True)
server.serve_forever()
