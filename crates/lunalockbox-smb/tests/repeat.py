"""Exercise fresh CLI processes on one isolated share. Enable lunalockbox-smb/diagnostics."""
from collections import Counter
import re
import secrets

from samba import (CONTENT, FILE, HOST, LOCAL, SMB, TAG, command, run_isolated,
                   server, vault_prompts)


def exercise(root):
    share = root / "share"
    vault = share / "chacha" / "Test Vault"
    vault.parent.mkdir(parents=True)
    source = root / "source"
    source.write_bytes(CONTENT * 512)
    pin = root / "trusted"
    command(LOCAL, ["create", vault], vault_prompts("create"))
    command(LOCAL, ["add", vault, source], vault_prompts("add") +
            [("Vault path (blank", FILE), ("Tags (space", TAG)])
    command(LOCAL, ["checkpoint", vault, "--save", pin], vault_prompts("checkpoint"))
    # These two cases exercise connection, open, length and EOF checks without
    # spending most of the trial deriving keys for deliberately invalid inputs.
    for folder, size in [("short", 7), ("oversized", 4 * 1024 * 1024)]:
        (share / folder).mkdir()
        with (share / folder / "head.llb").open("wb") as f:
            f.truncate(size)

    account = secrets.token_hex(24)
    failures = Counter()
    with server(root, share, account) as (port, _):
        base = f"smb://root@{HOST}:{port}/disposable/"
        invalid = [
            ("short", base + "short/", b"incomplete or invalid"),
            ("oversized", base + "oversized/", b"resource limit"),
        ]
        valid = [
            ("root", f"smb://root@{HOST}/rootbox/", b"Verified 1 file"),
            ("nested", base + "chacha/Test%20Vault/", b"Verified 1 file"),
        ]
        # 1,000 short, 1,000 oversized, 100 root and 100 nested verifications.
        for case, url, expected in (invalid * 10 + valid) * 100:
            answers = vault_prompts("verify") + [("SMB account password: ", account)]
            try:
                out = command(SMB, ["--expect", pin, "verify", url], answers,
                              expect_success=expected.startswith(b"Verified"))
            except AssertionError as error:
                if not error.args or not isinstance(error.args[0], bytes):
                    raise
                out = error.args[0]
            else:
                if expected in out:
                    continue
            # Discard arbitrary terminal and server text, including on failure.
            labels = re.findall(rb"^SMB ([a-z]+ [a-z]+)\r?$", out, re.MULTILINE)
            failures[case, labels[0].decode() if labels else "unexpected result"] += 1
    print(f"Fresh sessions passed {2200 - failures.total()}/2200", dict(failures))
    assert not failures


if __name__ == "__main__":
    run_isolated(exercise)
