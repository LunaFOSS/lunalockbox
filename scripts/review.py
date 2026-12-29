"""Repeatable offline Linux checks. Run from the LunaLockbox workspace root."""
import os
from pathlib import Path
import shutil
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory


def objects(root):
    return {p.name: p.read_bytes() for p in root.iterdir()}


def check_vectors():
    fixture = Path("crates/lunalockbox/tests/fixtures/v1")
    with TemporaryDirectory() as tmp:
        script = shutil.copy(fixture / "generate.py", tmp)
        run([sys.executable, script], check=True)
        for name in ("empty", "tagged", "aes-empty", "aes-tagged", "cascade-empty", "cascade-tagged"):
            if objects(fixture / name) != objects(Path(tmp) / name):
                raise SystemExit(f"Independent v1 vector mismatch in {name}")


def check_wiping(selection):
    # Inspect the features actually resolved for each production package.
    # A dev dependency or a second version must not mask a missing feature.
    tree = check_output(["cargo", "tree", *selection, "--edges", "normal", "--prefix", "none",
                         "--no-dedupe", "--format", "{p}|{f}"], text=True)
    required = {"aes", "aes-gcm-siv", "argon2", "blake2", "block-buffer", "chacha20",
                "chacha20poly1305", "digest", "hmac", "poly1305", "polyval", "sha2"}
    seen = set()
    for line in set(tree.splitlines()) - {""}:
        package, features = line.rsplit("|", 1)
        name = package.split()[0]
        if name in {"reqwest", "smb-rs", "tokio"}:
            raise SystemExit(f"Network dependency in the local build: {package}")
        if name in required:
            if "zeroize" not in features.split(","):
                raise SystemExit(f"Missing zeroize feature on {package}")
            seen.add(name)
    if missing := required - seen:
        raise SystemExit(f"Missing packages in zeroize check: {sorted(missing)}")


def review():
    os.environ.update(CARGO_NET_OFFLINE="true", RUSTDOCFLAGS="-D warnings")
    run(["cargo", "fmt", "--all", "--", "--check"], check=True)
    # Keep the offline vault checks independent of protocol clients and servers.
    local = ["--locked", "-p", "lunalockbox", "-p", "lunalockbox-cli", "--all-features"]
    library = ["--locked", "-p", "lunalockbox", "--no-default-features"]
    check_vectors()
    for selection in (local, library):
        check_wiping(selection)
        run(["cargo", "clippy", *selection, "--all-targets", "--", "-D", "warnings"], check=True)
        run(["cargo", "doc", *selection, "--no-deps"], check=True)
        run(["cargo", "test", *selection, "--", "--test-threads=2", "--nocapture"], check=True)
    run(["cargo", "test", *local, "--release", "--", "--test-threads=2"], check=True)
    for flags in ([], ["--release"]):
        run(["cargo", "build", *local, *flags], check=True)
        run([sys.executable, "tests/cli.py", *flags], check=True)
    run([sys.executable, "tests/compatibility.py", "--release"], check=True)


if __name__ == "__main__":
    review()
