"""Opt-in WebDAV qualification in a local container. See CONTRIBUTING.md#repeat-the-apache-check."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import os
import secrets
import ssl
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
from cli_https import BINARY, CIPHERS, command, make_certificates, roundtrip, vault_prompts, workspace

HOST = "127.0.0.1"
USER = "tester"
PASSWORD = secrets.token_hex(24)
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def configure(root, workers):
    # Mount only the server files. Keep the signing key outside the container.
    config = root / "config"
    config.mkdir()
    for name in ("server.pem", "server.key"):
        (config / name).write_bytes((root / name).read_bytes())
    hashed = subprocess.check_output(["openssl", "passwd", "-apr1", "-stdin"], input=PASSWORD.encode())
    (config / "users").write_bytes(USER.encode() + b":" + hashed)
    modules = "mpm_prefork unixd authn_core authn_file authz_core authz_user auth_basic ssl dav dav_fs"
    loads = "".join(f"LoadModule {m}_module modules/mod_{m}.so\n" for m in modules.split())
    (config / "apache.conf").write_text(loads + f"""
ServerName localhost
Listen 8443
DefaultRuntimeDir /tmp
PidFile /tmp/httpd.pid
ErrorLog /proc/self/fd/2
StartServers {workers}
ServerLimit {workers}
MaxRequestWorkers {workers}
MinSpareServers 1
MaxSpareServers {max(workers, 2)}
KeepAlive Off
SSLEngine On
SSLCertificateFile /config/server.pem
SSLCertificateKeyFile /config/server.key
DavLockDB /tmp/locks
DocumentRoot /boxes
FileETag Digest
<Directory /boxes>
    Dav On
    Options None
    AuthType Basic
    AuthName disposable
    AuthUserFile /config/users
    Require valid-user
</Directory>
""")
    return config


@contextmanager
def apache(root, workers):
    config = configure(root, workers)
    boxes = root / "boxes"
    boxes.mkdir()
    container = docker(
        "run", "--pull=never", "--detach", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
        "--pids-limit=64", "--tmpfs", "/tmp:nosuid,nodev,noexec,size=16m",
        "-v", f"{config}:/config:ro,Z", "-v", f"{boxes}:/boxes:Z", "-p", f"{HOST}::8443",
        "--entrypoint", "httpd", "httpd:2.4", "-DFOREGROUND", "-f", "/config/apache.conf")
    try:
        print(docker("exec", container, "httpd", "-v"))
        port = int(docker("port", container, "8443/tcp").rsplit(":", 1)[1])
        trust = ssl.create_default_context(cafile=str(root / "ca.pem"))

        def connect():
            return http.client.HTTPSConnection(HOST, port, timeout=10, context=trust)

        for _ in range(60):
            try:
                with closing(connect()) as client:
                    client.request("GET", "/missing", headers={"Authorization": AUTH})
                    assert client.getresponse().status == 404
                break
            except ssl.SSLCertVerificationError:
                raise
            except (OSError, http.client.HTTPException):
                time.sleep(0.05)
        else:
            raise RuntimeError("Apache did not become ready")
        yield boxes, port, connect
    finally:
        docker("rm", "--force", container)


def race(connect, workers, pool, path, old_tag):
    # Synchronize actual conditional requests. Two clients can otherwise
    # conflict at preflight without exercising simultaneous writes.
    barrier = threading.Barrier(2, timeout=10)
    condition = {"If-Match": old_tag} if old_tag else {"If-None-Match": "*"}

    def put(data):
        with closing(connect()) as client:
            # A single worker cannot complete two TLS handshakes in parallel.
            if workers > 1:
                client.connect()
            barrier.wait()
            client.request("PUT", path, data, {"Authorization": AUTH, **condition})
            with client.getresponse() as reply:
                return reply.status

    payloads = [secrets.token_bytes(512) for _ in range(2)]
    codes = list(pool.map(put, payloads))
    with closing(connect()) as client:
        client.request("GET", path, headers={"Authorization": AUTH})
        response = client.getresponse()
        tag = response.getheader("ETag", "")
        assert response.status == 200 and tag.startswith('"') and tag != old_tag
        body = response.read()
    accepted = 204 if old_tag else 201
    passed = sorted(codes) == [accepted, 412] and body == payloads[codes.index(accepted)]
    return passed, tag


def qualify(root, workers):
    make_certificates(root)
    with apache(root, workers) as (boxes, port, connect):
        creates = updates = 0
        count = 12
        with ThreadPoolExecutor(max_workers=2) as pool:
            for i in range(count):
                path = f"/pair-{i}"
                passed, tag = race(connect, workers, pool, path, None)
                creates += passed
                passed, _ = race(connect, workers, pool, path, tag)
                updates += passed
        print(f"{workers} worker(s), one winner for {creates}/{count} creates, {updates}/{count} updates")
        if creates != count or updates != count:
            raise SystemExit("Read-only. Conditional writes failed under contention.")

        for cipher in CIPHERS:
            (boxes / cipher).mkdir()
            location = f"https://{HOST}:{port}/{cipher}/"

            def cli(cmd, *args, fields=(), flags=(), ok=True, writes=True):
                prompts = vault_prompts(cmd) + [("WebDAV username", USER),
                                               ("WebDAV account password: ", PASSWORD)]
                mode = ["--allow-writes"] if writes else []
                argv = ["--ca", root / "ca.pem", *mode, *flags, cmd, location, *args]
                return command(BINARY, argv, prompts + list(fields), ok)

            with workspace() as files:
                roundtrip(files, cli, cipher)
                assert b"Verified 0 file" in cli("verify", writes=False)
                denied = command(BINARY, ["add", location, files / "input"], [], False)
                assert b"--allow-writes" in denied
                assert b"Verified 0 file" in cli("verify", writes=False)
            print(f"Passed Apache CLI ({cipher})")


if __name__ == "__main__":
    with workspace() as root:
        qualify(root, 4 if "--concurrent" in sys.argv else 1)
