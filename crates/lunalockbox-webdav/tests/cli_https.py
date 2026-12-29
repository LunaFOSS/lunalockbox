"""Exercise the WebDAV CLI against a disposable loopback HTTPS collection.

Run after cargo build --locked -p lunalockbox-webdav. Pass --release for a release build.
Requires Unix, Python 3 and OpenSSL.
The temporary CA is used only by this test.
"""
import base64
import hashlib
import http.server
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
from unittest.mock import patch


sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from cli import (CIPHERS, CONTENT, FILE, NEW_PASSWORD, PASSWORD, PROFILE, TAG, TARGET,
                 check_cipher_options, command, roundtrip, vault_prompts, workspace)


BINARY = TARGET / PROFILE / "lunalockbox-webdav"
USER = "demo"
CREDENTIAL = "test account secret"
PROBE = ".llb-conditions"


class Collection(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body=b"", tag=None):
        self.send_response(status)
        if tag:
            self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self, put):
        self.server.requests += 1
        token = base64.b64encode(f"{USER}:{CREDENTIAL}".encode()).decode()
        if self.headers.get("Authorization") != f"Basic {token}":
            return self.answer(401)
        assert self.path.startswith("/dav/Test%20Vault/")
        if self.command == "PROPFIND":
            assert self.path == "/dav/Test%20Vault/" and self.headers.get("Depth") == "1"
            request = self.rfile.read(int(self.headers["Content-Length"]))
            for prop in (b"resourcetype", b"getetag", b"getcontentlength"):
                assert prop in request
            xml = ['<multistatus xmlns="DAV:">']
            for name, data in [("", None), *self.server.objects.items()]:
                if data is None:
                    props = "<resourcetype><collection/></resourcetype>"
                else:
                    digest = hashlib.sha256(data).hexdigest()
                    props = (f"<resourcetype/><getcontentlength>{len(data)}</getcontentlength>"
                             f"<getetag>&quot;{digest}&quot;</getetag>")
                xml.append(f"<response><href>{self.path}{name}</href>"
                           f"<propstat><prop>{props}</prop><status>HTTP/1.1 200 OK</status>"
                           "</propstat></response>")
            xml.append("</multistatus>")
            return self.answer(207, "".join(xml).encode())
        name = self.path.rsplit("/", 1)[1]
        assert name in ("head.llb", PROBE) or (len(name) == 64 and int(name, 16) >= 0)
        data = self.server.objects.get(name)
        etag = '"' + hashlib.sha256(data).hexdigest() + '"' if data is not None else None
        if self.command == "DELETE":
            assert name != "head.llb" and self.headers.get("If-Match") not in (None, "*")
            if name == PROBE:
                self.server.delete_probes += 1
            if not etag or self.headers.get("If-Match") != etag:
                return self.answer(412)
            assert self.server.delete_probes == 1 and name != PROBE
            del self.server.objects[name]
            return self.answer(204)
        if not put:
            if data is None:
                return self.answer(404)
            if name == "head.llb" and self.server.weak_head:
                etag = "W/" + etag
            return self.answer(200, data, etag)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if name == PROBE:
            assert body == b"LunaLockbox conditional PUT check\n"
            if data is not None:
                self.server.probes += 1
        for secret in [PASSWORD.encode(), NEW_PASSWORD.encode(), FILE.encode(), TAG.encode(), CONTENT[:20]]:
            assert secret not in body
        if self.headers.get("If-None-Match") == "*":
            if data is not None:
                return self.answer(412)
        elif not etag or self.headers.get("If-Match") != etag:
            return self.answer(412)
        self.server.objects[name] = body
        if name == "head.llb":
            self.server.commits += 1
            if self.server.drop_reply:
                self.server.drop_reply = False
                self.connection.shutdown(socket.SHUT_RDWR)
                return
        self.answer(201 if data is None else 204)

    def do_GET(self):
        self.dispatch(False)

    def do_PUT(self):
        self.dispatch(True)

    def do_PROPFIND(self):
        self.dispatch(False)

    def do_DELETE(self):
        self.dispatch(False)


def make_certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, stderr=subprocess.PIPE)

    for name in ("ca", "other"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
                "-out", f"{name}.pem", "-days", "1", "-subj", "/CN=Disposable Test CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key",
            "-out", "server.csr", "-subj", "/CN=localhost")
    (root / "ext").write_text("subjectAltName=IP:127.0.0.1\n"
                             "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid:always\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", "server.pem")


def exercise(root, location, server, cipher):
    def cli(cmd, *args, fields=(), flags=(), ca="ca.pem", endpoint=location,
            credential=CREDENTIAL, password=PASSWORD, ok=True, writes=True):
        options = list(flags)
        if writes:
            options.append("--allow-writes")
        if ca:
            options += ["--ca", root / ca]
        answers = vault_prompts(cmd, password)
        answers += [("WebDAV username", USER), ("WebDAV account password: ", credential)]
        # Commit the tag edit and close the connection before replying.
        if cmd == "tag" and writes:
            server.drop_reply = True
            ok = False
        before = set(server.objects)
        committed = server.commits
        reply = command(BINARY, [*options, cmd, endpoint, *args], answers + list(fields), ok)
        assert credential.encode() not in reply
        if cmd == "create" and ok:
            assert set(server.objects) == {"head.llb", PROBE}
        if cmd == "tag" and writes:
            assert b"commit outcome unknown" in reply and server.commits == 3
        added = set(server.objects) - before - {"head.llb", PROBE}
        if server.commits == committed:
            assert not added
        else:
            assert server.commits == committed + 1
            # All files fit on one file page. The tag dictionary changes only
            # when a spelling is added or its final assignment disappears.
            chunks = {"add": 1, "import-tree": 3}.get(cmd, 0)
            pages = {"add": 2, "import-tree": 2, "tag": 2, "move": 1, "move-many": 1,
                     "tag-many": 1 if "remove" in args else 2}.get(cmd, 0)
            assert len(added) == chunks + pages, (cmd, len(added))
            assert sum(hashlib.sha256(server.objects[name]).hexdigest() == name
                       for name in added) == pages
        return reply

    check_cipher_options(BINARY, location)
    usage = command(BINARY, ["--help"], [])
    assert b"--allow-writes" in usage and b"prune" in usage
    command(BINARY, ["--allow-writes", "prune", location, "--apply"], [], False)
    command(BINARY, ["--expect", root / "pin", "prune", location, "--apply"], [], False)
    for invalid in [
        location.replace("https://", "http://"),
        location.replace("https://", "https://demo:example-secret@"),
        location + "?token=example-secret",
        location + "#example-secret",
    ]:
        reply = command(BINARY, ["list", invalid], [], expect_success=False)
        assert b"example-secret" not in reply
    reply = command(BINARY, ["list", location, "--example-secret"], [], expect_success=False)
    assert b"--help" in reply and b"example-secret" not in reply
    pem = root / "ca.pem"
    repeated = command(BINARY, ["--ca", pem, "list", location, f"--ca={pem}"], [], False)
    assert b"only once" in repeated and str(pem).encode() not in repeated
    pipe = root / "pipe"
    os.mkfifo(pipe)
    command(BINARY, ["--ca", pipe, "list", location], [], False)
    cli("create", credential=PASSWORD, ok=False)
    cli("change-password", credential=NEW_PASSWORD, ok=False)
    for username in (PASSWORD, NEW_PASSWORD):
        command(BINARY, ["--allow-writes", "change-password", location],
                vault_prompts("change-password") + [("WebDAV username", username)], False)
    # A platform CA override must affect neither the bundled roots nor an
    # explicit, unrelated CA with the same subject as the server's issuer.
    with patch.dict(os.environ, SSL_CERT_FILE=str(pem)):
        cli("create", ca=None, ok=False)
        cli("create", ca="other.pem", ok=False)
    cli("create", endpoint=location.replace("127.0.0.1", "localhost"), ok=False)
    assert b"--allow-writes" in command(BINARY, ["create", location], [], False)
    if cipher == "chacha":
        manifest = root / "private-manifest.jsonl"
        reply = command(BINARY, ["import-tree", location, root, "--manifest", manifest], [], False)
        assert b"--allow-writes" in reply
        assert manifest.name.encode() not in reply and location.encode() not in reply
    assert server.requests == 0
    cli("create", credential="wrong account secret", ok=False)
    assert server.requests == 1 and server.commits == 0
    roundtrip(root, cli, cipher)
    # Each writer checks both conditions once, even when staging several objects.
    assert server.probes == 2 * server.commits
    # The round trip left an empty catalog with old chunks and pages. Add
    # a live file, then ensure only that fixed set of old names is removed.
    unused = set(server.objects) - {"head.llb", PROBE}
    assert unused
    cli("add", root / "input", fields=[("Vault path (blank", FILE), ("Tags (space", TAG)])
    pin = root / "before-cleanup"
    cli("checkpoint", "--save", pin, writes=False)
    original = server.objects.copy()
    preview = cli("prune", writes=False)
    assert b"Preview only" in preview and f"{len(unused)} unreferenced".encode() in preview
    cli("prune", "--apply", flags=["--expect", root / "checkpoint"], ok=False)
    assert server.objects == original and not server.delete_probes
    reply = cli("prune", "--apply", flags=["--expect", pin],
                fields=[("Type 'prune ", f"prune {len(unused)}")])
    assert b"Pruning complete" in reply and server.delete_probes == 1
    assert set(server.objects) == set(original) - unused
    assert server.objects["head.llb"] != original["head.llb"]
    assert all(data == original[name] for name, data in server.objects.items() if name != "head.llb")
    assert b"Verified 1 file" in cli("verify", writes=False)
    cli("remove", fields=[("Vault path to remove: ", FILE), ("Type 'remove 1'", "remove 1")])
    original = server.objects.copy()
    assert b"destination exists" in cli("create", ok=False)
    assert b"Verified 0 file" in cli("verify", writes=False)
    before = server.requests
    reply = command(BINARY, ["add", location, root / "input"], [], False)
    assert b"--allow-writes" in reply and server.requests == before
    assert original == server.objects
    server.weak_head = True
    assert b"Verified 0 file" in cli("verify")
    reply = cli("add", root / "input", fields=[("Vault path (blank", FILE), ("Tags (space", TAG)],
                ok=False)
    assert b"backend cannot safely publish" in reply
    assert original == server.objects
    if cipher == "chacha":
        server.weak_head = False
        cli("change-password")
        cli("verify", ok=False)
        assert b"Verified 0 file" in cli("verify", password=NEW_PASSWORD)
    print(f"Passed HTTPS ({cipher}) including certificate rejection, lost reply and conditional cleanup")


def exercise_suite(cipher):
    with workspace() as root:
        make_certificates(root)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(root / "server.pem", root / "server.key")
        with http.server.HTTPServer(("127.0.0.1", 0), Collection) as server:
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            server.objects = {}
            server.requests = 0
            server.commits = 0
            server.probes = 0
            server.delete_probes = 0
            server.drop_reply = False
            server.weak_head = False
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                location = f"https://127.0.0.1:{server.server_port}/dav/Test%20Vault/"
                exercise(root, location, server, cipher)
            finally:
                server.shutdown()


if __name__ == "__main__":
    for cipher in CIPHERS:
        exercise_suite(cipher)
