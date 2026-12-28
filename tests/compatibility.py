"""Exercise v1 fixtures with the local CLI after cargo build --locked.

Pass --release for a release build. All edits use disposable copies.
"""
from hashlib import sha256
from pathlib import Path
from shutil import copytree

from cli import BINARY, CIPHERS, NEW_PASSWORD, command, vault_prompts, workspace


FIXTURES = Path("crates/lunalockbox/tests/fixtures/v1")


def check_vault(root, cipher):
    prefix = "" if cipher == "chacha" else cipher + "-"
    vault = copytree(FIXTURES / (prefix + "tagged"), root / "box")
    before, after = root / "before", root / "after"
    source, output = root / "input", root / "output"
    path = "photos/été.bin"
    original = b"LunaLockbox v1\n\x00\xff"
    # Four full chunks and a short final chunk, including embedded zero bytes.
    source.write_bytes(bytes(range(256)) * 16384 + b"last bytes")

    def checkpoint(generation):
        digest = sha256((vault / "head.llb").read_bytes()).digest()
        return (generation.to_bytes(8, "little") + digest).hex().encode()

    def invoke(operation, *args, fields=(), pin=before, password="public v1 test vector"):
        return command(BINARY, ["--expect", pin, operation, vault, *args],
                       vault_prompts(operation, password) + list(fields))

    before.write_bytes(checkpoint(2))
    assert CIPHERS[cipher] in invoke("verify")
    invoke("add", source, fields=[("Vault path", path), ("Tags (space", "favorite summer")])
    assert (vault / "head.llb").read_bytes()[6] == 1
    invoke("change-password")
    assert (vault / "head.llb").read_bytes()[6] == 1
    invoke("checkpoint", "--save", after, password=NEW_PASSWORD)
    assert after.read_bytes().strip() == checkpoint(4)
    assert CIPHERS[cipher] in invoke("verify", pin=after, password=NEW_PASSWORD)
    listing = invoke("list", password=NEW_PASSWORD).splitlines()
    assert f'"notes/été.txt"\t{len(original)}\t"favorite"\t"place:Ísland"'.encode() in listing
    assert f'"{path}"\t{source.stat().st_size}\t"favorite"\t"summer"'.encode() in listing
    invoke("extract-tree", output, fields=[("Vault folder", "")], pin=after, password=NEW_PASSWORD)
    assert (output / "notes/été.txt").read_bytes() == original
    assert (output / path).read_bytes() == source.read_bytes()


if __name__ == "__main__":
    for suite in CIPHERS:
        with workspace() as directory:
            check_vault(directory, suite)
        print(f"Passed v1 fixture update and extraction ({suite})")
