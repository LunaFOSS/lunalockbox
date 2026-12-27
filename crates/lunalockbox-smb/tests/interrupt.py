"""Linux-only direct SMB interruption and restart checks on isolated loopback."""
from contextlib import contextmanager
from hashlib import sha256
from multiprocessing import get_context
import secrets
from select import select
import socket

from samba import (CONTENT, FILE, HOST, LOCAL, SMB, TAG, command, run_isolated,
                   running, server, vault_prompts)

MIB = 1024 * 1024


def relay(listener, port, budget, after, check):
    # Forward opaque bytes from a single client. Drop the connection at the
    # specified transfer boundary, or withhold the next reply after a signal.
    with listener.accept()[0] as client, socket.create_connection((HOST, port), 10) as peer:
        listener.close()  # Do not let a reconnect bypass the interruption.
        client.settimeout(10)
        while True:
            ready, _, _ = select([client, peer], [], [], 10)
            if not ready:
                raise TimeoutError("SMB test relay stalled before cutoff")
            for sender in ready:
                data = sender.recv(65536)
                if not data:
                    raise EOFError("SMB connection ended before cutoff")
                if sender is client:
                    peer.sendall(data)
                elif after is not None:
                    if after():
                        return
                    client.sendall(data)
                else:
                    part = data[:budget]
                    client.sendall(part)
                    budget -= len(part)
                    if budget == 0:
                        if check is not None:
                            check()
                        return


@contextmanager
def cut(port, budget=None, *, after=None, check=None):
    """Drop a single loopback transfer and prove the relay reached its cutoff."""
    assert (budget is None) != (after is None)
    with socket.create_server((HOST, 0), backlog=1) as listener:
        listener.settimeout(10)
        endpoint = listener.getsockname()[1]
        process = get_context("fork").Process(
            target=relay, args=(listener, port, budget, after, check))
        process.start()
    try:
        yield endpoint
        process.join(12)
        assert process.exitcode == 0, "The SMB interruption was not exercised"
    finally:
        if process.is_alive():
            process.kill()
            process.join()


def exercise(root):
    account = secrets.token_hex(24)
    share, source, exports = root / "share", root / "source", root / "exports"
    for folder in share, source, exports:
        folder.mkdir()
    pin = root / "trusted.pin"
    (source / "first.txt").write_bytes(CONTENT)
    (source / FILE).parent.mkdir()
    (source / FILE).write_bytes(CONTENT * 1300)
    # Make the tag dictionary exceed 32 KiB for a mid-unlock cutoff.
    tags = " ".join(f"{TAG}{i:03}{'x' * 160}" for i in range(200))
    vault = share / "box"
    command(LOCAL, ["create", vault, "--cipher", "cascade"], vault_prompts("create"))
    command(LOCAL, ["import-tree", vault, source],
            vault_prompts("import-tree") + [("Vault folder", ""), ("Tags (space", tags)])
    command(LOCAL, ["checkpoint", vault, "--save", pin], vault_prompts("checkpoint"))

    def inventory():
        return {p.name: sha256(p.read_bytes()).digest() for p in vault.iterdir()}

    def remote(port, cmd, ok=True):
        url = f"smb://root@{HOST}:{port}/disposable/box/"
        args = ["--expect", pin, cmd, url]
        answers = vault_prompts(cmd) + [("SMB account password: ", account)]
        if cmd in ("extract", "extract-tree"):
            args.append(exports / cmd)
            answers.append(("Vault path: ", FILE) if cmd == "extract" else ("Vault folder", ""))
        result = command(SMB, args, answers, ok)
        assert account.encode() not in result and HOST.encode() not in result
        if not ok:
            assert b"unavailable" in result and b"Verified" not in result
            assert TAG.encode() not in result and FILE.encode() not in result
            assert not any(exports.iterdir()), "Interrupted extraction left plaintext behind"
        return result

    def check_stage():
        # The second chunk cannot finish until the relay forwards its suffix.
        stage, = exports.glob(".export-*")
        assert (stage / "first.txt").read_bytes() == CONTENT
        assert (stage / FILE).stat().st_size == MIB

    original = inventory()
    with server(root, share, account) as (port, config):
        assert b"Verified 2 file" in remote(port, "verify")
        with cut(port, 16 * 1024) as proxy:
            remote(proxy, "list", ok=False)
        for cmd in ("verify", "extract", "extract-tree"):
            check = check_stage if cmd == "extract-tree" else None
            with cut(port, MIB + MIB // 2, check=check) as proxy:
                remote(proxy, cmd, ok=False)
        assert original == inventory()

    remote(port, "checkpoint", ok=False)
    with running(config, port):
        assert remote(port, "checkpoint").splitlines()[-1] == pin.read_bytes().strip()
        assert b"Verified 2 file" in remote(port, "verify")
        remote(port, "extract")
        assert (exports / "extract").read_bytes() == (source / FILE).read_bytes()
        remote(port, "extract-tree")
        for name in ("first.txt", FILE):
            assert (exports / "extract-tree" / name).read_bytes() == (source / name).read_bytes()
    assert original == inventory()
    print("Passed SMB interruption during unlock, verify, file and tree export, then restart and recovery")


if __name__ == "__main__":
    run_isolated(exercise)
