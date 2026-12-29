"""Exercise the local CLI on Unix after cargo build --locked.

Pass --release for a release build. All files and credentials are disposable.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pty
import re
import resource
import select
import signal
import sys
import tempfile
import termios
import time

if not __debug__:
    raise RuntimeError("The terminal tests require Python assertions")

PROFILE = "release" if "--release" in sys.argv else "debug"
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).resolve().parents[1] / "target")).resolve()
BINARY = TARGET / PROFILE / "lunalockbox"
PASSWORD = "test vault secret 483"
NEW_PASSWORD = "new test vault secret 729"
FILE = "private/field_notes.txt"
TAG = "subject:confidential"
CONTENT = b"unpublished example body\0" * 83
CIPHERS = {"chacha": b"XChaCha20-Poly1305", "aes": b"AES-256-GCM-SIV", "cascade": b"Cascade"}
TTY_FLAGS = termios.ECHO | termios.ICANON | termios.ISIG


@contextmanager
def workspace():
    with tempfile.TemporaryDirectory() as directory:
        yield Path(directory)


def command(binary, args, answers, expect_success=True, *, file_limit=None, cwd=None, broken_pipe=False):
    pid, terminal = pty.fork()
    if pid == 0:
        if cwd is not None:
            os.chdir(cwd)
        if broken_pipe:
            reader, writer = os.pipe()
            os.close(reader)
            os.dup2(writer, 1)
            os.close(writer)
        if file_limit is not None:
            # Force a real short file write in the child. Receive EFBIG on
            # the next write instead of terminating on SIGXFSZ.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
            if "LLVM_PROFILE_FILE" in os.environ:
                os.environ["LLVM_PROFILE_FILE"] = os.devnull
        os.execv(binary, [binary, *args])
    transcript = b""
    unseen = b""
    deadline = time.monotonic() + 30
    try:
        while True:
            if not select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0]:
                raise TimeoutError(transcript)
            try:
                chunk = os.read(terminal, 8192)
            except OSError as error:
                if error.errno != 5:  # Linux PTY EOF
                    raise
                break
            if not chunk:
                break
            transcript += chunk
            unseen += chunk
            if not answers and b"Vault password: " in unseen:
                raise AssertionError("Unexpected password prompt")
            if answers and answers[0][0].encode() in unseen:
                label, answer = answers.pop(0)
                unseen = unseen.split(label.encode(), 1)[1]
                assert termios.tcgetattr(terminal)[3] & TTY_FLAGS == 0, label
                os.write(terminal, answer.encode() + b"\n")
        assert termios.tcgetattr(terminal)[3] & TTY_FLAGS == TTY_FLAGS
    finally:
        os.close(terminal)
        _, status = os.waitpid(pid, 0)
    assert not answers, transcript
    assert os.WIFEXITED(status) and (os.WEXITSTATUS(status) == 0) == expect_success, transcript
    assert PASSWORD.encode() not in transcript and NEW_PASSWORD.encode() not in transcript
    return transcript


def vault_prompts(cmd, password=PASSWORD):
    answers = [("Vault password: ", password)]
    if cmd == "create":
        answers.append(("Confirm vault password: ", password))
    elif cmd == "change-password":
        answers += [("New vault password: ", NEW_PASSWORD),
                    ("Confirm new vault password: ", NEW_PASSWORD)]
    return answers


def check_cipher_options(binary, location):
    usage = command(binary, ["create", "--help"], [])
    assert b"--cipher" in usage and all(name.encode() in usage for name in CIPHERS)
    assert b"--format" not in usage
    for args in [
        ["create", location, "--cipher", TAG],
        ["create", location, "--cipher"],
        ["create", location, "--cipher", "chacha", "--cipher", "aes"],
        ["verify", location, "--cipher", "aes"],
        ["create", location, "--format", TAG],
        ["create", location, "--format", "v1", "--format", "v2"],
        ["verify", location, "--format", "v2"],
    ]:
        error = command(binary, args, [], expect_success=False)
        assert b"--help" in error and TAG.encode() not in error


def roundtrip(root, cli, cipher, *, local=None):
    cli("create", "--cipher", cipher)
    source = root / "input"
    source.write_bytes(CONTENT)
    literal = 'tag="character:Renée_(夏) | OR"'
    added = cli("add", source, fields=[
        ("Vault path (blank", FILE), ("Tags (space", f"{TAG} draft display:\u202e {literal}")])
    assert FILE.encode() not in added and TAG.encode() not in added and b"Ren" not in added
    pin = root / "checkpoint"
    token = cli("checkpoint").splitlines()[-1]
    assert len(token) == 80
    saved = cli("checkpoint", "--save", pin)
    assert token not in saved and pin.read_bytes().strip() == token
    assert pin.stat().st_mode & 0o777 == 0o600
    matches = cli("search", fields=[("Search: ", f"({TAG} OR missing) -reviewed ext:txt {literal}")])
    assert FILE.encode() in matches and TAG.encode() in matches
    assert '"character:Renée_(夏) | OR"'.encode() in matches
    assert b"missing" not in matches
    assert b"display:\\u{202e}" in matches and "\u202e".encode() not in matches
    assert TAG.encode() in cli("tags", fields=[("Tag prefix", "subject:")])
    edited = cli("tag", fields=[("Vault path: ", FILE),
                                ("Replacement tags", r'reviewed tag="A \"quote\" \\ path"')])
    assert b"quote" not in edited
    listing = cli("list", flags=["--expect", pin])
    assert b"reviewed" in listing and rb'"A \"quote\" \\ path"' in listing and TAG.encode() not in listing
    new = "moved.txt"
    cli("move", fields=[("Vault path: ", FILE), ("New vault path: ", new)])
    verified = cli("verify")
    assert b"Verified 1 file" in verified and CIPHERS[cipher] in verified and b"format v1" in verified
    out = root / "output.txt"
    cli("extract", out, fields=[("Vault path: ", new)])
    assert out.read_bytes() == CONTENT
    remove = [("Vault path to remove: ", new)]
    if cipher == "chacha":
        cli("remove", fields=remove + [("Lockbox cannot undo removal.", "cancel")], ok=False)
        assert b"Verified 1 file" in cli("verify")
    cli("remove", fields=remove + [("Type 'remove 1'", "remove 1")])
    assert b"Verified 0 file" in cli("verify")
    if cipher == "chacha":
        failed = cli("checkpoint", "--save", pin, ok=False)
        assert token not in failed and pin.read_bytes().strip() == token
        check_bulk(root, cli)
        check_manifest(root, cli, local)


def check_manifest(root, cli, local):
    source = root / "photos"
    (source / "private").mkdir(parents=True)
    manifest = root / "private-tags.jsonl"
    prefix = "collection"
    # Paths are relative to the source, independent of the vault prefix and row order.
    files = {"été.jpg": ["artist:Renée", "character:空_(series)", "favorite", "private label"],
             FILE: [TAG], ".notes": []}
    for name in files:
        (source / name).write_bytes(name.encode())
    rows = [json.dumps({"path": name, "tags": tags}, ensure_ascii=False) for name, tags in files.items()]

    def load(path, lines, ok):
        path.write_text("\r\n".join(lines), encoding="utf-8")
        reply = cli("import-tree", source, "--manifest", path, "--strict",
                    fields=[("Vault folder", prefix)], ok=ok)
        for secret in (*files, TAG, prefix, path.name, "artist:Ren", "private label", "空"):
            assert secret.encode() not in reply
        return reply

    if local is not None:
        # Even a final invalid row must fail before staging any encrypted objects.
        before = {p: p.read_bytes() for p in local.iterdir()}
        for bad in (rows[:-1], rows + [rows[0]], rows + ['{"path":"extra","tags":[]}'],
                    rows[:-1] + [r'{"path":".notes","tags":["private label\n"]}']):
            load(manifest, bad, False)
        malformed = rows + ['{"private label":']
        assert b"manifest line 4" in load(manifest, malformed, False)
        assert b"manifest line 1" in load(manifest, [" " * (1024 * 1024 + 1)], False)
        inside = source / manifest.name
        load(inside, rows + [json.dumps({"path": inside.name, "tags": []})], False)
        inside.unlink()
        reply = cli("import-tree", source, "--manifest", local / "head.llb", ok=False)
        assert b"outside the vault" in reply
        link = root / "manifest-link"
        link.symlink_to(manifest)
        reply = cli("import-tree", source, "--manifest", link, fields=[("Vault folder", prefix)],
                    ok=False)
        assert b"regular manifest file" in reply
        assert before == {p: p.read_bytes() for p in local.iterdir()}

    def generation():
        token = bytes.fromhex(cli("checkpoint").splitlines()[-1].decode())
        return int.from_bytes(token[:8], "little")

    previous = generation()
    assert b"Imported 3 file" in load(manifest, rows, True)
    assert generation() == previous + 1
    listing = cli("list").splitlines()
    for name, tags in files.items():
        expected = [f'"{prefix}/{name}"', str(len(name.encode())), *(f'"{tag}"' for tag in tags)]
        assert "\t".join(expected).encode() in listing
    matching = cli("search", fields=[("Search: ", 'tag="character:空_(series)" tag="private label"')])
    assert "été.jpg".encode() in matching and FILE.encode() not in matching
    assert b'"private label"\t1' in cli("tags", fields=[("Tag prefix", "private l")])
    cli("remove-many", fields=[("Search: ", "size:>=0"), ("Type 'remove 3'", "remove 3")])


def check_bulk(root, cli):
    source = root / "bundle"
    (source / "private").mkdir(parents=True)
    (source / FILE).write_bytes(CONTENT)
    (source / "second.txt").write_bytes(b"second")
    (source / "other.json").write_bytes(b"{}")
    prefix, folder, tag = "inbox", "archive/old", "status:ready (final)"
    query = f'tag="{tag}"'

    def run(cmd, *args, fields, ok=True):
        reply = cli(cmd, *args, fields=fields, ok=ok)
        for secret in (FILE, "second.txt", "other.json", TAG, prefix, folder, tag, "ext:txt", "for review"):
            assert secret.encode() not in reply
        return reply

    imported = run("import-tree", source, fields=[
        ("Vault folder", prefix), ("Tags (space", f'{TAG} tag="for review"')])
    assert b"Imported 3 file" in imported
    selected = [("Search: ", f'{TAG} tag="for review" ext:txt')]
    previous = cli("checkpoint").splitlines()[-1]
    run("remove-many", fields=[("Search: ", "")], ok=False)
    assert b"Matched 0 file" in run("tag-many", fields=[("Search: ", "unassigned")])
    run("remove-many", fields=selected + [("Type 'remove 2'", "remove 3")], ok=False)
    for invalid in ["", "../invalid"]:
        run("move-many", fields=selected + [("New vault folder", invalid)], ok=False)
    assert cli("checkpoint").splitlines()[-1] == previous

    tagged = run("tag-many", fields=selected + [("Tags to add", query), ("Type 'tag 2'", "tag 2")])
    assert b"Matched 2 file" in tagged
    assert cli("list").count(TAG.encode()) == 3
    run("tag-many", "--mode", "remove", fields=selected + [
        ("Tags to remove", f'{TAG} tag="for review"'), ("Type 'untag 2'", "untag 2")])
    listing = cli("list")
    assert listing.count(TAG.encode()) == 1 and listing.count(b'"for review"') == 1
    run("move-many", fields=[("Search: ", query), ("New vault folder", folder),
                             ("Type 'move 2'", "move 2")])
    out = root / "tree"
    extracted = run("extract-tree", out, fields=[("Vault folder", "")])
    assert b"Extracted 3 file" in extracted
    assert (out / folder / prefix / FILE).read_bytes() == CONTENT
    assert (out / folder / prefix / "second.txt").read_bytes() == b"second"
    assert (out / prefix / "other.json").read_bytes() == b"{}"
    run("tag-many", "--mode", "replace", fields=[
        ("Search: ", query), ("Replacement tags", ""), ("Type 'clear 2'", "clear 2")])
    listing = cli("list")
    assert tag.encode() not in listing and listing.count(TAG.encode()) == 1
    run("remove-many", fields=[("Search: ", "size:>=0"), ("Type 'remove 3'", "remove 3")])
    assert b"Verified 0 file" in cli("verify")


def check_imports(root):
    vault = root / "interop"
    folder = root / "incoming"
    folder.mkdir()
    (folder / ".private").write_bytes(b"hidden")
    (folder / "other").write_bytes(b"other")
    name = "photo 13:37.jpg"
    (folder / name).write_bytes(b"light")
    manifest = root / "tags.json"
    labels = [" leading ", "cat, dog", "x::y", "cat, dog", "月" * 1200]
    manifest.write_text(json.dumps({name: labels, "stale": []}))

    def run(cmd, *args, fields=(), ok=True):
        return command(BINARY, [cmd, vault, *args], vault_prompts(cmd) + list(fields), ok)

    run("create")
    target = [("Vault folder", "album")]
    tree = (folder, "--manifest", manifest, "--exclude-hidden")
    preview = run("import-tree", *tree, "--dry-run", fields=target)
    assert b"Would change 2" in preview and b"missing 1" in preview and b"duplicate tags removed 1" in preview
    assert b"Verified 0 file" in run("verify")
    assert b"Imported 1" in run("import-tree", *tree, "--listed-only", fields=target)
    initial = run("checkpoint").splitlines()[-1]
    csv = root / "tags.csv"
    csv.write_text(f'path,tags\n{name},"dog, cat","tag ""one"""\nmissing,draft\n')
    dry = run("import-tags", csv, "--dry-run", fields=target)
    assert b"Would change 1" in dry and b"missing 1" in dry
    run("import-tags", csv, "--strict", fields=target, ok=False)
    assert initial == run("checkpoint").splitlines()[-1]
    assert b"Updated 1" in run("import-tags", csv, fields=target)
    exported = root / "roundtrip.jsonl"
    run("export-tags", exported)
    assert exported.stat().st_mode & 0o777 == 0o600
    run("export-tags", exported, ok=False)
    record = json.loads(exported.read_bytes())
    assert record == {"path":"album/"+name, "tags": sorted(set(labels+["dog, cat",'tag "one"']))}
    nested = vault / "sub" / "dir"
    nested.mkdir(parents=True)
    alias = root / "alias"
    alias.symlink_to(nested.parent)
    out = alias / "dir"
    run("export-tags", out / "tags.jsonl", ok=False)
    run("checkpoint", "--save", out / "pin", ok=False)
    run("extract", out / "photo", fields=[("Vault path: ", "album/" + name)], ok=False)
    run("extract-tree", out / "tree", fields=target, ok=False)
    assert not list(nested.iterdir())
    txt = root / "tags.txt"
    txt.write_text(f'{name}\ttag="a new label" moon\n')
    run("import-tags", txt, "--mode", "replace", fields=target)
    tsv = root / "tags.tsv"
    tsv.write_text(f"{name}\tmoon\n")
    run("import-tags", tsv, "--mode", "remove", fields=target)
    assert b'moon' not in run("list") and b'a new label' in run("list")
    run("import-tags", exported, "--mode","replace", fields=[("Vault folder","")])
    query = 'folder="album" tag="cat, dog"'
    assert b'"x::y"\t1' in run("tags","--filtered",fields=[("Tag prefix","x"),("Search: ", query)])
    run("move-many","--flatten","--tags","add",fields=[
        ("Search: ",query),("New vault folder","sunset"),("Tags (space","renamed"),("Type 'move 1'","move 1")])
    listing = run("list")
    assert f'"sunset/{name}"'.encode() in listing and b'"renamed"' in listing


def exercise(root, cipher):
    location = root / "box"

    def cli(cmd, *args, fields=(), flags=(), ok=True):
        return command(BINARY, [*flags, cmd, location, *args], vault_prompts(cmd) + list(fields), ok)

    if cipher != "chacha":
        roundtrip(root, cli, cipher)
        return
    check_cipher_options(BINARY, location)
    check_imports(root)
    command(BINARY, ["list", "https://example.invalid/box"], [], expect_success=False)
    error = command(BINARY, ["--ca", root / "ca.pem", "list", location], [], expect_success=False)
    assert b"--help" in error
    error = command(BINARY, ["search", location, TAG], [], expect_success=False)
    assert b"--help" in error and TAG.encode() not in error
    assert b"Usage:" in command(BINARY, ["--help"], [])
    assert b"lunalockbox " in command(BINARY, ["--version"], [])
    for secret in ["", "cancelled\x03", "x" * 4097, "\x1b[200~one\n\x03cancelled\x1b[201~"]:
        reply = command(BINARY, ["create", location], [("Vault password: ", secret)], False)
        assert b"cancelled" not in reply and b"Confirm" not in reply
        assert not location.exists()
    reply = command(BINARY, ["create", location], [
        ("Vault password: ", PASSWORD), ("Confirm vault password: ", "mismatch")
    ], False)
    assert b"mismatch" not in reply and not location.exists()

    default = root / "default"
    command(BINARY, ["create", default], vault_prompts("create"))
    verified = command(BINARY, ["verify", default], vault_prompts("verify"))
    assert CIPHERS["chacha"] in verified and b"format v1" in verified
    roundtrip(root, cli, cipher, local=location)
    pin = root / "checkpoint"
    duplicate = command(BINARY, ["--expect", pin, "list", location, f"--expect={pin}"], [], False)
    assert b"only once" in duplicate and str(pin).encode() not in duplicate
    verified = command(BINARY.resolve(), ["verify", ".", "--expect", pin], vault_prompts("verify"),
                       cwd=location)
    assert b"Verified 0 file" in verified
    pipe = root / "pipe"
    os.mkfifo(pipe)
    command(BINARY, ["--expect", pipe, "list", location], [], False)
    command(BINARY, ["add", location, pipe], vault_prompts("add"), False)
    command(BINARY, ["add", location, root], vault_prompts("add"), False)
    cli("add", root / "input", fields=[("Vault path (blank", ""), ("Tags (space", "")])
    assert b'"input"' in cli("list")
    reply = cli("tag", fields=[("Vault path: ", "input"),
                                ("Replacement tags", 'tag="private unfinished')], ok=False)
    assert b"invalid input" in reply and b"private unfinished" not in reply
    # The invalid trailing operator must survive the terminal's canonical line limit.
    invalid = "hidden-query" + " " * 4096 + "OR"
    reply = command(BINARY, ["search", location],
                    vault_prompts("search") + [("Search: ", invalid)], False)
    assert b"invalid input" in reply and b"hidden-query" not in reply
    malformed = root / "invalid-checkpoint"
    malformed.write_bytes(b"a" * 83)
    command(BINARY, ["--expect", malformed, "list", location], [], False)
    command(BINARY, ["--expect", root / "checkpoint", "create", root / "new"], [], False)
    assert not (root / "new").exists()
    check_short_writes(root, location)
    # A lost confirmation cannot undo publication. Printing a token itself must still fail.
    saved = root / "saved"
    command(BINARY, ["checkpoint", location, "--save", saved], vault_prompts("checkpoint"),
            broken_pipe=True)
    assert saved.read_bytes().strip() == cli("checkpoint").splitlines()[-1]
    command(BINARY, ["checkpoint", location], vault_prompts("checkpoint"), False, broken_pipe=True)
    exported = root / "exported"
    command(BINARY, ["extract-tree", location, exported],
            vault_prompts("extract-tree") + [("Vault folder", "")], broken_pipe=True)
    assert (exported / "input").read_bytes() == CONTENT
    check_maintenance(root, location, cli)


def check_maintenance(root, location, cli):
    command(BINARY, ["prune", location, "--apply"], [], False)
    command(BINARY, ["prune", location, "--keep", "1"], [], False)
    current = root / "current"
    cli("checkpoint", "--save", current)
    token = current.read_bytes().strip()
    head = location / "head.llb"
    original = head.read_bytes()
    objects = set(location.iterdir())
    preview = cli("prune")
    assert b"Preview only" in preview and token not in preview
    count = int(re.search(rb"delete (\d+) unreferenced object", preview).group(1))
    records = {p for p in objects if re.fullmatch("[0-9a-f]{64}", p.name)}
    # One file page and one live chunk remain. No tags need a dictionary.
    assert count == len(records) - 2 > 0 and set(location.iterdir()) == objects
    args = ["--apply", "--expect"]
    cli("prune", *args, root / "checkpoint", ok=False)
    label = f"Type 'prune {count}'"
    cli("prune", *args, current, fields=[(label, "cancel")], ok=False)
    assert head.read_bytes() == original and set(location.iterdir()) == objects
    reply = cli("prune", *args, current, fields=[(label, f"prune {count}")])
    assert b"permanently" in reply and token not in reply
    assert head.read_bytes() == original and len(objects - set(location.iterdir())) == count
    assert b"delete 0 unreferenced object" in cli("prune")
    assert b"Verified 1 file" in cli("verify", flags=["--expect", current])
    assert b"Verified 1 file" in cli("verify", flags=["--expect", root / "checkpoint"])

    for invalid in ["", PASSWORD, "x" * 4097]:
        command(BINARY, ["change-password", location],
                [("Vault password: ", PASSWORD), ("New vault password: ", invalid)], False)
    answers = vault_prompts("change-password")
    answers[-1] = ("Confirm new vault password: ", "mismatch")
    assert b"mismatch" not in command(BINARY, ["change-password", location], answers, False)
    assert head.read_bytes() == original
    cli("change-password")
    cli("verify", ok=False)
    verified = command(BINARY, ["verify", location, "--expect", current],
                       vault_prompts("verify", NEW_PASSWORD))
    assert b"Verified 1 file" in verified and token not in verified


def check_short_writes(root, location):
    snapshot = (location / "head.llb").read_bytes()
    before = set(location.iterdir())
    source = root / "large"
    source.write_bytes(CONTENT)
    # Interrupt the first ciphertext chunk and a plaintext export after 64 bytes.
    command(BINARY, ["add", location, source],
            vault_prompts("add") + [("Vault path (blank", "new"), ("Tags (space", "")],
            False, file_limit=64)
    out = root / "partial"
    command(BINARY, ["extract", location, out],
            vault_prompts("extract") + [("Vault path: ", "input")], False, file_limit=64)
    assert not out.exists() and not list(root.glob(".export-*"))
    assert set(location.iterdir()) == before
    # A 32-byte limit interrupts even the smallest encrypted metadata page.
    def edit(limit):
        command(BINARY, ["tag", location], vault_prompts("tag") + [
            ("Vault path: ", "input"), ("Replacement tags", "extra")], False, file_limit=limit)

    edit(32)
    assert set(location.iterdir()) == before and (location / "head.llb").read_bytes() == snapshot
    # Both small pages fit. A short head write leaves only immutable orphans.
    assert len(snapshot) > 256
    edit(256)
    pages = set(location.iterdir()) - before
    assert len(pages) == 2 and all(re.fullmatch("[0-9a-f]{64}", p.name) for p in pages)
    assert (location / "head.llb").read_bytes() == snapshot
    before.update(pages)
    # A tiny chunk fits in 64 bytes, but the new file page does not.
    source.write_bytes(b"x")
    command(BINARY, ["add", location, source],
            vault_prompts("add") + [("Vault path (blank", "tiny"), ("Tags (space", "")],
            False, file_limit=64)
    orphan, = set(location.iterdir()) - before
    assert re.fullmatch("[0-9a-f]{64}", orphan.name)
    assert (location / "head.llb").read_bytes() == snapshot
    assert not list(location.glob(".tmp-*"))
    assert b"Verified 1 file" in command(BINARY, ["verify", location], vault_prompts("verify"))


if __name__ == "__main__":
    for cipher in CIPHERS:
        with workspace() as root:
            exercise(root, cipher)
            print(f"Passed local CLI ({cipher})")
