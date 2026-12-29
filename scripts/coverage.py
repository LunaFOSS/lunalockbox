"""Measure executable lines in the library and CLI, excluding inline tests.

Run from the workspace root. Uses Rust's coverage instrumentation and matching
llvm-profdata and llvm-cov executables. All credentials in these tests are public.
"""
import json
import os
from pathlib import Path
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory


def report(objects, profiles):
    data = profiles / "results.profdata"
    run(["llvm-profdata", "merge", "-sparse", *profiles.glob("*.profraw"), "-o", data], check=True)
    command = ["llvm-cov", "export", "-format=lcov", "-instr-profile", data]
    for binary in sorted(objects):
        command.extend(["-object", binary])
    sources = {p.resolve() for crate in ("lunalockbox", "lunalockbox-cli")
               for p in (Path("crates") / crate / "src").rglob("*.rs")}
    coverage = {}
    path = None
    for line in check_output(command, text=True).splitlines():
        if line.startswith("SF:"):
            path = Path(line[3:]).resolve()
        elif path in sources and line.startswith("DA:"):
            number, count, *_ = line[3:].split(",")
            coverage.setdefault(path, {})[int(number)] = int(count)
    if missing := sources - coverage.keys():
        raise SystemExit(f"Missing source coverage: {missing}")

    seen = total = 0
    for path, hits in sorted(coverage.items()):
        # Each source keeps its unit tests in a trailing cfg(test) section.
        lines = path.read_text().splitlines()
        end = next((i for i, line in enumerate(lines)
                    if line.startswith("#[cfg(") and "test" in line), len(lines))
        production = {i: n for i, n in hits.items() if i <= end}
        missed = [i for i, n in production.items() if not n]
        print(f"{path.relative_to(Path.cwd())}   {len(production)-len(missed)}/{len(production)}",
              "uncovered", *missed)
        total += len(production)
        seen += len(production) - len(missed)
    print(f"Production line coverage {seen}/{total} ({100 * seen / total:.1f}%)")


def measure():
    target = Path("target/coverage").resolve()
    target.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=target) as tmp:
        os.environ.update(CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C instrument-coverage",
                          LLVM_PROFILE_FILE=f"{tmp}/%p-%m.profraw")
        args = ["--locked", "--offline", "-p", "lunalockbox", "-p", "lunalockbox-cli", "--all-features"]
        run(["cargo", "test", *args, "--", "--test-threads=2"], check=True)
        run(["cargo", "build", *args], check=True)
        run([sys.executable, "tests/cli.py"], check=True)
        artifacts = check_output(["cargo", "test", *args, "--no-run", "--message-format=json"],
                                 text=True)
        objects = {target / "debug/lunalockbox"}
        for event in map(json.loads, artifacts.splitlines()):
            if event.get("executable") and event["profile"]["test"]:
                objects.add(Path(event["executable"]))
        report(objects, Path(tmp))


if __name__ == "__main__":
    measure()
