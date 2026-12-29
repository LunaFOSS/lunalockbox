"""Collect Linux release dependency notices offline, from the workspace root."""
import argparse
import json
from pathlib import Path
import re
from subprocess import check_output


TARGET = "x86_64-unknown-linux-gnu"
SUPPLEMENTS = Path(__file__).parent / "licenses"
NOTICE = re.compile(r"licen[sc]e|unlicense|copying|copyright|notice|acknowledgements|patents", re.I)
GRANT = re.compile(rb"permission is hereby granted|permission to use, copy|redistribution and use", re.I)
COMMENTS = re.compile(rb"(?m)^/\*[\s\S]*?\*/|(?:^//[^\n]*\n)+")


def packages():
    # Metadata supplies paths and licenses but includes development dependencies.
    meta = json.loads(check_output(["cargo", "metadata", "--locked", "--offline",
                                    "--format-version", "1", "--filter-platform", TARGET]))
    tree = check_output(["cargo", "tree", "--locked", "--offline", "--workspace",
                         "--target", TARGET, "--edges", "normal,build", "--prefix", "none",
                         "--format", "{p}"], text=True)
    used = {tuple(row.split()[:2]) for row in tree.splitlines() if row.strip()}
    selected = {}
    for pkg in meta["packages"]:
        key = pkg["name"], "v" + pkg["version"]
        if key in used:
            used.remove(key)
            if pkg["id"] not in meta["workspace_members"]:
                selected[f"{pkg['name']}-{pkg['version']}"] = pkg
    if used:
        raise SystemExit(f"Missing Cargo metadata for {sorted(used)}")
    return selected


def source(pkg):
    return Path(pkg["manifest_path"]).parent


def notices(root):
    files = {}
    inline = set()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if NOTICE.match(path.name):
            files[path.relative_to(root)] = path.read_bytes()
        elif path.suffix in (".rs", ".c", ".h"):
            # Some crates embed separate third-party terms in source comments.
            data = path.read_bytes()
            if GRANT.search(data):
                inline.update(c.split(b"/// # Examples")[0].strip()
                              for c in COMMENTS.findall(data) if GRANT.search(c))
    if inline:
        files[Path("SOURCE-NOTICES.txt")] = b"\n\n".join(sorted(inline)) + b"\n"
    return files


def collect(destination):
    crates = packages()
    index = [f"LunaLockbox third-party notices for {TARGET}", "",
             "Each directory contains the license texts and notices for the named package.",
             "The list covers normal and build dependencies and gives Cargo license expressions.",
             "The binrw and smb-rs families include their upstream repository licenses.",
             "modular-bitfield-impl shares its parent package's licenses.",
             "kbkdf uses the Apache-2.0 option with the standard text from RustCrypto/KDFs.", ""]
    destination.mkdir(parents=True, exist_ok=True)
    if any(destination.iterdir()):
        raise SystemExit("Choose an empty destination for third-party notices")
    for key, pkg in sorted(crates.items()):
        files = notices(source(pkg))
        # These crate archives omit license files from their repository roots.
        if pkg["repository"] in ("https://github.com/jam1garner/binrw",
                                 "https://github.com/JayTsu-sh/smb-rs"):
            repo = pkg["repository"].split("/")[-1]
            folder = SUPPLEMENTS / f"{repo}-{pkg['version']}"
            for name in ("LICENSE", "LICENSE.md") if repo == "smb-rs" else ("LICENSE",):
                files[Path(name)] = (folder / name).read_bytes()
        elif key == "modular-bitfield-impl-0.11.2":
            files.update(notices(source(crates["modular-bitfield-0.11.2"])))
        elif key == "kbkdf-0.1.0-rc.1":
            files[Path("LICENSE-APACHE")] = (source(crates["hkdf-0.13.0"]) / "LICENSE-APACHE").read_bytes()
        if not pkg["license"] or not any(p.name.upper().startswith("LICENSE") for p in files) \
                or not all(files.values()):
            raise SystemExit(f"Missing license for {key}")
        for relative, data in files.items():
            path = destination / key / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        index.append(f"{key}    {pkg['license']}")
    (destination / "README.txt").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"Collected notices for {len(crates)} third-party packages")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    collect(parser.parse_args().destination)
