"""Exercise opt-in SMB writes on a disposable Samba share in private namespaces."""
import re
import secrets

from samba import (CIPHERS, CONTENT, FILE, HOST, LOCAL, PASSWORD, SMB, TAG,
                   command, run_isolated, server, vault_prompts)
from cli import NEW_PASSWORD, check_cipher_options, roundtrip


def exercise(root):
    share = root / "share"
    base = share / "probe" / "nested"
    base.mkdir(parents=True)
    account = secrets.token_hex(24)
    with server(root, share, account, write_probe=True) as (port, _):
        for cipher in CIPHERS:
            work = root / cipher
            work.mkdir()
            vault = base / f"Test Vault {cipher}"
            if cipher == "chacha":
                vault.mkdir()  # Other cases create the missing final directory.
            url = f"smb://root@{HOST}:{port}/probe/nested/Test%20Vault%20{cipher}/"

            def cli(cmd, *args, fields=(), flags=(), password=PASSWORD, login=account,
                    ok=True, endpoint=url):
                answers = vault_prompts(cmd, password) + [("SMB account password: ", login)]
                result = command(SMB, [*flags, "--allow-writes", cmd, endpoint, *args],
                                 answers + list(fields), ok)
                assert login.encode() not in result and HOST.encode() not in result
                return result

            if cipher == "chacha":
                check_cipher_options(SMB, url)
                # Reject the write before reading local inputs or prompting for credentials.
                manifest = work / "private-manifest.jsonl"
                reply = command(SMB, ["import-tree", url, work, "--manifest", manifest], [], False)
                assert b"--allow-writes" in reply
                assert manifest.name.encode() not in reply and HOST.encode() not in reply
                assert b"invalid input" in cli("create", login=PASSWORD, ok=False)
                assert b"invalid input" in cli("change-password", login=NEW_PASSWORD, ok=False)
                assert not list(vault.iterdir())

            roundtrip(work, cli, cipher)
            head = vault / "head.llb"
            saved = head.read_bytes()
            cli("create", ok=False)
            readonly = url.replace("/probe/", "/disposable/probe/")
            cli("change-password", endpoint=readonly, ok=False)
            assert head.read_bytes() == saved

            source = work / "large"
            source.write_bytes(CONTENT * 512)
            cli("add", source, fields=[("Vault path (blank", FILE), ("Tags (space", TAG)])
            cli("change-password")
            assert b"incorrect vault password" in cli("verify", ok=False)
            pin = work / "current"
            cli("checkpoint", "--save", pin, password=NEW_PASSWORD)
            # Independently check the encrypted objects with the local provider.
            output = work / "recovered"
            command(LOCAL, ["--expect", pin, "extract", vault, output],
                    vault_prompts("extract", NEW_PASSWORD) + [("Vault path: ", FILE)])
            assert output.read_bytes() == source.read_bytes()
            for path in vault.iterdir():
                data = path.read_bytes()
                for secret in (PASSWORD, NEW_PASSWORD, account, FILE, TAG):
                    assert secret.encode() not in data
                assert CONTENT[:32] not in data
            before = set(vault.iterdir())
            saved = head.read_bytes()
            preview = cli("prune", password=NEW_PASSWORD)
            count = int(re.search(rb"Plan to delete (\d+) unreferenced", preview)[1])
            assert count > 0 and b"Preview only" in preview
            assert head.read_bytes() == saved and set(vault.iterdir()) == before
            flags = ["--expect", pin]
            reply = cli("prune", "--apply", flags=flags, password=NEW_PASSWORD,
                        fields=[("Type 'prune", f"prune {count}")])
            assert b"Pruning complete" in reply and head.read_bytes() != saved
            assert len(before - set(vault.iterdir())) == count
            assert b"0 unreferenced" in cli("prune", password=NEW_PASSWORD)
            # An ancestor suffices for recovery, but applying cleanup needs the exact head.
            cli("prune", "--apply", flags=flags, password=NEW_PASSWORD, ok=False)
            assert b"Verified 1 file" in cli("verify", flags=flags, password=NEW_PASSWORD)
            print(f"Passed opt-in SMB writes and checkpointed local recovery ({cipher})")


if __name__ == "__main__":
    run_isolated(exercise)
