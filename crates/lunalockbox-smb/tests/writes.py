"""Race and interrupt production writers on disposable Samba and verify recovery."""
import re
import secrets
import shutil
import subprocess

from interrupt import cut
from samba import (CONTENT, FILE, HOST, LOCAL, PROFILE, SMB, TAG, TARGET, command,
                   run_isolated, running, server, vault_prompts)


def exercise(root):
    share = root / "share"
    share.mkdir()
    vault = share / "probe"
    account = secrets.token_hex(24)
    source = root / "source"
    source.write_bytes(CONTENT * 512)
    pin = root / "original"
    command(LOCAL, ["create", vault, "--cipher", "cascade"], vault_prompts("create"))
    command(LOCAL, ["add", vault, source],
            vault_prompts("add") + [("Vault path (blank", FILE), ("Tags (space", TAG)])
    command(LOCAL, ["checkpoint", vault, "--save", pin], vault_prompts("checkpoint"))
    head, stage = vault / "head.llb", vault / ".llb-publish"
    base = head.read_bytes()

    def client(port, cmd, *args, folder="probe", fields=(), expect=pin, ok=True):
        url = f"smb://root@{HOST}:{port}/probe/" if folder == "probe" else (
            f"smb://root@{HOST}:{port}/disposable/{folder}/")
        answers = vault_prompts(cmd) + [("SMB account password: ", account)]
        result = command(SMB, ["--allow-writes", "--expect", expect, cmd, url, *args],
                         answers + list(fields), ok)
        assert account.encode() not in result and HOST.encode() not in result
        return result

    def edit(port, ok=False):
        return client(port, "tag", ok=ok,
                      fields=[("Vault path:", FILE), ("Replacement tags", "changed")])

    with server(root, share, account, write_probe=True) as (port, config):
        folders = [vault / name for name in ("races", "vault")]
        for folder in folders:
            folder.mkdir()
        probe = TARGET / PROFILE / "examples" / "write_probe"
        subprocess.run([probe, str(port)], input=account.encode(), timeout=90, check=True)
        for folder in folders:
            assert (folder / "head.llb").is_file()
            assert not (folder / ".llb-publish").exists()
            # Keep synthetic races out of the backup of the real vault.
            folder.rename(root / folder.name)

        # Lose a reply while staging an immutable chunk. No live changes.
        objects = set(vault.iterdir())
        with cut(port, after=lambda: any(p.stat().st_size for p in set(vault.iterdir()) - objects)) as proxy:
            result = client(proxy, "add", source, ok=False,
                            fields=[("Vault path (blank", "second"), ("Tags (space", TAG)])
            assert b"unavailable" in result, result
        assert head.read_bytes() == base and not stage.exists()

        # Drop the link after writing the candidate but before the rename.
        with cut(port, after=lambda: stage.exists() and stage.stat().st_size > 0) as proxy:
            assert b"unavailable" in edit(proxy)
        stranded = stage.read_bytes()
        assert stranded and stranded != base and head.read_bytes() == base
        assert b"revision changed" in edit(port)
        assert head.read_bytes() == base and stage.read_bytes() == stranded
        assert TAG.encode() in client(port, "list")
        assert b"Verified 1 file" in client(port, "verify")

    # With the service stopped and every writer offline, quarantine only
    # the stranded candidate. Never promote its bytes to the live head.
    stage.rename(root / "quarantined")
    with running(config, port):
        # Lose the reply after the server installed the new encrypted head.
        with cut(port, after=lambda: head.read_bytes() != base) as proxy:
            result = edit(proxy)
            assert b"commit outcome unknown" in result, result
        assert head.read_bytes() != base and not stage.exists()
        assert b"changed" in client(port, "list")
        latest = root / "latest"
        client(port, "checkpoint", "--save", latest)
        assert int.from_bytes(bytes.fromhex(latest.read_text())[:8], "little") == 3
        assert latest.read_bytes() != pin.read_bytes()

    shutil.copytree(vault, share / "restored")
    with running(config, port):
        for folder in ("probe", "restored"):
            assert b"Verified 1 file" in client(port, "verify", folder=folder, expect=latest)
            assert b"changed" in client(port, "list", folder=folder, expect=latest)
            output = root / f"output-{folder}"
            client(port, "extract", output, fields=[("Vault path:", FILE)],
                   folder=folder, expect=latest)
            assert output.read_bytes() == source.read_bytes()
        # Simulate losing confirmation during deletion. The new head must be
        # readable even when cleanup stopped after just one obsolete object.
        orphan = vault / ("0" * 64)
        with orphan.open("xb") as f:
            f.write(b"x" * 64)
        preview = client(port, "prune", expect=latest)
        count = int(re.search(rb"Plan to delete (\d+) unreferenced", preview)[1])
        assert count > 0
        old = head.read_bytes()
        with cut(port, after=lambda: not orphan.exists()) as proxy:
            result = client(proxy, "prune", "--apply", expect=latest, ok=False,
                            fields=[("Type 'prune", f"prune {count}")])
            assert b"cleanup incomplete" in result, result
        assert not orphan.exists() and old != head.read_bytes()
        assert b"Verified 1 file" in client(port, "verify", expect=latest)
        print("Passed interrupted SMB cleanup and recovery from the previous checkpoint")
    print("Passed interrupted upload, stranded stage, offline recovery, lost rename reply and restore")


if __name__ == "__main__":
    run_isolated(exercise)
