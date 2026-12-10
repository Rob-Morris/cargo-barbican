#!/usr/bin/env python3
"""Qualify each independently provisioned Rust evaluator on the current native host."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def select_releases(rows, shard):
    releases = [row["release"] for row in rows]
    if not releases or len(releases) != len(set(releases)):
        raise SystemExit("expected a nonempty table of unique native evaluator releases")
    if shard is None:
        return releases
    selected = releases[shard - 1::2]
    if not selected:
        raise SystemExit(f"no native evaluator releases selected for shard {shard}")
    return selected


def record(host, release, route, outcome):
    line = f"{host} Rust {release} {route}: {outcome}"
    print(line, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            print(f"- {line}", file=stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=int, choices=(1, 2),
                        help="run one of two alternating table subsets (default: all releases)")
    args = parser.parse_args()
    rows = json.loads((ROOT / "crates/cargo-barbican/src/native_rust_evaluators.json").read_text())
    releases = select_releases(rows, args.shard)
    host = f"{platform.system()} {platform.machine()}"
    triple = {"Darwin arm64": "aarch64-apple-darwin", "Linux x86_64": "x86_64-unknown-linux-gnu"}[host]
    print(f"Qualifying {host} releases: {', '.join(releases)}", flush=True)
    subprocess.run(["sh", "scripts/check_vendored_source.sh"], cwd=ROOT, check=True)
    build = subprocess.run(["cargo", "build", "--locked", "--bin", "cargo-barbican", "--message-format=json"],
                           cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    executables = [Path(event["executable"]) for event in map(json.loads, build.stdout.splitlines())
                   if event.get("reason") == "compiler-artifact" and event.get("executable")
                   and event["target"]["name"] == "cargo-barbican" and "bin" in event["target"]["kind"]]
    if len(executables) != 1:
        raise SystemExit("build did not report exactly one cargo-barbican executable")
    binary, = executables
    failures = []
    for release in releases:
        with tempfile.TemporaryDirectory(prefix="barbican-evaluator-") as scratch:
            slot = f"{release}-{triple}"
            rustup_home = Path(scratch).resolve() / "rustup"
            prefix = rustup_home / "toolchains" / slot
            prefix.parent.mkdir(parents=True)
            print(f"Provisioning Rust {release} for {host}", flush=True)
            provision = subprocess.run(
                ["sh", "scripts/provision-native-rust-evaluator.sh", release, prefix],
                cwd=ROOT, stdout=subprocess.PIPE, text=True,
            )
            if provision.returncode:
                record(host, release, "provision", "FAIL (no routes ran)")
                failures.append((release, "provision"))
                continue
            if Path(provision.stdout.strip()) != prefix / "bin":
                raise SystemExit("unexpected native evaluator installation path")
            environment = {**os.environ, "BARBICAN_TEST_EVALUATOR_RELEASE": release,
                           "BARBICAN_TEST_EVALUATOR_BIN": str(prefix / "bin")}
            for route, command in [
                ("ordinary inventory", ["python3", "-B", "scripts/verify-inventory-probe.py", binary, rustup_home, slot, "--newly-provisioned"]),
                ("comparison", ["python3", "-B", "scripts/verify-native-comparison.py"]),
                ("Cargo tools", ["sh", "scripts/verify-cargo-tools.sh"]),
            ]:
                result = subprocess.run(command, cwd=ROOT, env=environment)
                status = "FAIL" if result.returncode else "PASS"
                record(host, release, route, status)
                if result.returncode:
                    failures.append((release, route))
    if failures:
        raise SystemExit(f"native evaluator qualification failed: {failures}")


if __name__ == "__main__":
    main()
