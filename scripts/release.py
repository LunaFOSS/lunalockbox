"""Build the Linux clients and an offline source archive from a clean checkout."""
import os
from pathlib import Path
from shutil import copyfile
from subprocess import check_output, run
from tempfile import TemporaryDirectory
import tomllib

from notices import TARGET, collect


def output(*command, **kwargs):
    return check_output(command, text=True, **kwargs).strip()


def archive(folder, timestamp):
    path = folder.with_name(folder.name + ".tar.gz")
    run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner",
         "--mode=u+rwX,go+rX,go-w", f"--mtime=@{timestamp}", "-czf", path.name,
         folder.name], cwd=folder.parent, check=True)
    return path


def release():
    if output("git", "status", "--porcelain"):
        raise SystemExit("Commit all changes before packaging")
    if f"host: {TARGET}" not in output("rustc", "-vV").splitlines():
        raise SystemExit(f"Build the release on {TARGET}")

    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    name = f"lunalockbox-{version}"
    commit, timestamp = output("git", "show", "-s", "--format=%H %ct", "HEAD").split()
    target = Path("target/candidate").resolve()
    os.environ.update(CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(target),
                      RUSTFLAGS=f"--remap-path-prefix={Path.home()}=/build")
    # Keep Cargo's local feature set independent of the optional transports.
    build = ["cargo", "build", "--locked", "--release", "--bins"]
    run(build, check=True)
    run([*build, "-p", "lunalockbox-smb", "-p", "lunalockbox-webdav"], check=True)

    dist = Path("dist")
    dist.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dist) as directory:
        root = Path(directory)
        bundle = root / f"{name}-linux-x86_64"
        source = bundle / "source"
        source.mkdir(parents=True)
        run(["tar", "-xf", "-", "-C", source], check=True,
            input=check_output(["git", "archive", commit]))
        copyfile(source / "LICENSE", bundle / "LICENSE")
        (bundle / "bin").mkdir()
        for command in ("lunalockbox", "lunalockbox-smb", "lunalockbox-webdav"):
            exe = bundle / "bin" / command
            copyfile(target / "release" / command, exe)
            exe.chmod(0o755)
            if output(exe, "--version") != f"{command} {version}":
                raise SystemExit(f"Wrong version in {command}")
            if os.fsencode(str(Path.home()) + "/") in exe.read_bytes():
                raise SystemExit(f"Local build path in {command}")
        collect(bundle / "third-party")
        (bundle / "README.md").write_text(f"""# LunaLockbox {version}

<img src="source/assets/Logo-Full.png" alt="LunaLockbox logo" width="460">

Linux x86-64 release. LunaLockbox has had no independent security audit. Keep independent backups.
Start with `./bin/lunalockbox --help` and the [quick start](source/README.md#try-a-local-vault).
The optional SMB and WebDAV clients default to read-only.
Read [Security](source/SECURITY.md) and [Backup and recovery](source/README.md#backup-and-recovery) before use.

Built from `{commit}` with `{output('rustc', '-V')}`.
See [release notes](source/RELEASE_NOTES.md), [GPLv3](LICENSE) and [dependency notices](third-party/README.txt).
The matching `{name}-source.tar.gz` adds offline Cargo dependencies.
""", encoding="utf-8")
        linux = archive(bundle, timestamp)

        offline = source.rename(root / f"{name}-source")
        (offline / ".cargo").mkdir()
        config = output("cargo", "vendor", "--locked", "--versioned-dirs", "vendor", cwd=offline)
        if 'directory = "vendor"' not in config:
            raise SystemExit("Missing offline Cargo configuration")
        (offline / ".cargo/config.toml").write_text(config + "\n", encoding="utf-8")
        sources = archive(offline, timestamp)
        sums = root / f"{name}-SHA256SUMS"
        sums.write_bytes(check_output(["sha256sum", linux.name, sources.name], cwd=root))
        for path in (linux, sources, sums):
            print(path.replace(dist / path.name))


if __name__ == "__main__":
    release()
