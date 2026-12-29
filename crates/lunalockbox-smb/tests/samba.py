"""Linux integration test. Run as an unprivileged user after building both CLIs."""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from cli import (BINARY as LOCAL, CIPHERS, CONTENT, FILE, PASSWORD, PROFILE,
                 TAG, TARGET, command, vault_prompts, workspace)

SMB = TARGET / PROFILE / "lunalockbox-smb"
HOST = "127.0.0.1"


@contextmanager
def server(root, share, account, *, write_probe=False):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    config = root / "smb.conf"
    # All Samba state, including the account database, is disposable.
    for name in ("private", "cache", "state", "lock", "rpc", "pid"):
        (root / name).mkdir()
    config.write_text(f"""
[global]
    server role = standalone server
    interfaces = {HOST} ::1
    bind interfaces only = yes
    smb ports = 445 {port}
    server smb encrypt = required
    server min protocol = SMB3_11
    server signing = mandatory
    private dir = {root}/private
    cache directory = {root}/cache
    state directory = {root}/state
    lock directory = {root}/lock
    ncalrpc dir = {root}/rpc
    pid directory = {root}/pid
    log file = {root}/server.log
    load printers = no
    disable spoolss = yes
    map to guest = never
[disposable]
    path = {share}
    read only = yes
    valid users = root
[rootbox]
    path = {share}/chacha/Test Vault
    read only = yes
    valid users = root
""")
    if write_probe:
        with config.open("a") as f:
            f.write(f"""
[probe]
    path = {share}/probe
    read only = no
    valid users = root
    strict sync = yes
""")
    subprocess.run(["smbpasswd", "-c", config, "-sa", "root"], input=(account + "\n") * 2,
                   text=True, check=True, capture_output=True)
    with running(config, port):
        yield port, config


@contextmanager
def running(config, port):
    # Foreground smbd exits on EOF when a test runner closes its own stdin.
    with subprocess.Popen(["smbd", "-F", "-s", config, "--no-process-group", "--debug-stdout"],
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          start_new_session=True) as daemon:
        try:
            for _ in range(100):
                if daemon.poll() is not None:
                    raise RuntimeError("Temporary Samba server exited")
                try:
                    with socket.create_connection((HOST, port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Temporary Samba server did not start")
            yield daemon
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()


def exercise(root, share, port, config, account, cipher):
    work = root / cipher
    work.mkdir()
    vault = share / cipher / "Test Vault"
    vault.parent.mkdir()
    source = work / "source"
    source.write_bytes(CONTENT * 512)
    pin = work / "pin"

    def local(cmd, *args, fields=()):
        return command(LOCAL, [cmd, vault, *args], vault_prompts(cmd) + list(fields))

    local("create", "--cipher", cipher)
    head = vault / "head.llb"
    initial = head.read_bytes()
    local("add", source, fields=[("Vault path (blank", FILE), ("Tags (space", TAG + " draft")])
    local("checkpoint", "--save", pin)
    expected = head.read_bytes()
    raw = subprocess.check_output(
        ["smbclient", "-s", config, "-p", str(port), "--client-protection=encrypt",
         "-A", "/dev/stdin", f"//{HOST}/disposable", "-E", "-d", "0", "-c",
         f'get "{cipher}/Test Vault/head.llb" -'],
        input=f"username = root\npassword = {account}\n".encode(), timeout=10)
    assert raw == expected

    url = f"smb://root@{HOST}:{port}/disposable/{cipher}/Test%20Vault/"

    def remote(cmd, *args, fields=(), login=account, password=PASSWORD, ok=True, location=url):
        answers = vault_prompts(cmd, password)
        if "@" not in location:
            answers.append(("SMB username: ", "root"))
        answers.append(("SMB account password: ", login))
        result = command(SMB, ["--expect", pin, cmd, location, *args], answers + list(fields), ok)
        assert login.encode() not in result and password.encode() not in result
        assert HOST.encode() not in result
        return result

    verified = remote("verify")
    assert b"Verified 1 file" in verified and CIPHERS[cipher] in verified
    assert remote("checkpoint").splitlines()[-1] == pin.read_bytes().strip()
    if cipher == "chacha":
        at_root = remote("verify", location=f"smb://root@{HOST}/rootbox/")
        assert b"Verified 1 file" in at_root
        if socket.has_ipv6 and b"inet6 ::1/" in subprocess.check_output(["ip", "-6", "addr", "show", "dev", "lo"]):
            for address in ("smb://root@[::1]/rootbox/", url.replace(HOST, "[::1]")):
                checked = remote("verify", location=address)
                assert b"Verified 1 file" in checked and b"::1" not in checked
            print("Passed IPv6 loopback at the default and custom ports")
        else:
            print("Skipped IPv6 because the namespace has no IPv6 loopback")
        saved = work / "saved"
        remote("checkpoint", "--save", saved)
        assert saved.read_bytes() == pin.read_bytes()
        usage = command(SMB, ["--help"], [])
        assert b"--allow-writes" in usage and b"prune" in usage
        # A read-only preview streams multiple directory batches and ignores
        # noncanonical names, including uppercase hex and control files.
        for i in range(300):
            (vault / f"{i:064x}").write_bytes(b"x" * 64)
        (vault / ("F" * 64)).write_bytes(b"x" * 64)
        preview = remote("prune")
        assert b"300 unreferenced" in preview and b"Preview only" in preview
        assert head.read_bytes() == expected
        reserved = vault / ("a" * 64)
        reserved.mkdir()
        remote("prune", ok=False)
        reserved.rmdir()
        # Reject mutations without opt-in before any prompt or connection.
        for cmd in ("create", "add", "import-tree", "tag", "tag-many", "move", "move-many",
                    "remove", "remove-many", "change-password"):
            args = [cmd, url]
            if cmd in ("add", "import-tree"):
                args.append(source)
            refused = command(SMB, args, [], expect_success=False)
            assert b"--allow-writes" in refused and HOST.encode() not in refused
        # Reject bad options and URLs before a password prompt or connection.
        for args in [
            ["--expect", pin, "prune", url, "--apply"],
            ["--allow-writes", "prune", url, "--apply"],
            ["--expect", pin, "list", url, "--expect", pin],
            ["verify", url.replace("root@", "root:forbidden@")],
            ["create", url.replace("root@", "root:forbidden@"), "--allow-writes"],
        ]:
            refused = command(SMB, args, [], expect_success=False)
            assert HOST.encode() not in refused and b"forbidden" not in refused
    listing = remote("list", location=url.replace("root@", ""))
    assert FILE.encode() in listing and TAG.encode() in listing
    assert FILE.encode() in remote("search", fields=[("Search: ", f"{TAG} -missing ext:txt")])
    assert TAG.encode() in remote("tags", fields=[("Tag prefix", "subject:")])
    output = work / "output"
    remote("extract", output, fields=[("Vault path: ", FILE)])
    assert output.read_bytes() == source.read_bytes()
    remote("extract-tree", work / "tree", fields=[("Vault folder", "")])
    assert (work / "tree" / FILE).read_bytes() == source.read_bytes()

    assert b"invalid input" in remote("verify", login=PASSWORD, ok=False)
    assert b"unavailable" in remote("verify", login="invalid disposable account", ok=False)
    assert b"incorrect vault password" in remote("verify", password="invalid disposable vault", ok=False)
    assert head.read_bytes() == expected
    head.write_bytes(initial)
    assert b"trusted checkpoint" in remote("verify", ok=False)
    with head.open("wb") as oversized:
        oversized.truncate(4 * 1024 * 1024)
    oversized_error = remote("verify", ok=False)
    assert b"resource limit" in oversized_error, oversized_error
    head.write_bytes(expected)
    # The final chunk has a smaller bound than the head.
    last, = (p for p in vault.iterdir() if 4096 < p.stat().st_size < 1024 * 1024)
    data = bytearray(last.read_bytes())
    last.write_bytes(data + b"x")
    assert b"resource limit" in remote("verify", ok=False)
    # Damage the final chunk and check that extraction never publishes a prefix.
    data[-1] ^= 1
    last.write_bytes(data)
    assert b"damaged encrypted data" in remote("verify", ok=False)
    partial = work / "incomplete"
    failed = remote("extract", partial, fields=[("Vault path: ", FILE)], ok=False)
    assert b"damaged encrypted data" in failed and not partial.exists()
    print(f"Passed encrypted SMB read, authentication, rollback and corruption checks ({cipher})")


def isolated(root):
    share = root / "share"
    share.mkdir()
    account = secrets.token_hex(24)
    with server(root, share, account) as (port, config):
        for cipher in CIPHERS:
            exercise(root, share, port, config, account, cipher)


def run_isolated(test):
    """Run one test in a private temporary directory with loopback as its only interface."""
    if "--isolated" in sys.argv:
        sys.argv.remove("--isolated")
        if (os.getpid() != 1 or os.geteuid() != 0 or socket.if_nameindex() != [(1, "lo")]
                or int(Path("/proc/self/uid_map").read_text().split()[1]) == 0):
            raise RuntimeError("Expected a private PID, user and loopback network namespace")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        test(Path.cwd())
    else:
        # The parent removes temporary files after all namespace processes exit.
        with workspace() as temp:
            subprocess.run(["unshare", "--map-root-user", "--map-auto", "--mount-proc",
                            "--net", "--pid", "--fork", "--kill-child", "--", sys.executable,
                            "-Bu", Path(sys.argv[0]).resolve(), "--isolated", *sys.argv[1:]],
                           check=True, cwd=temp,
                           env={**os.environ, "CARGO_TARGET_DIR": str(TARGET.resolve())})


if __name__ == "__main__":
    run_isolated(isolated)
