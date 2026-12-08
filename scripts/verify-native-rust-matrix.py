#!/usr/bin/env python3
"""Qualify each independently provisioned Rust evaluator on the current native host."""

import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def main():
    rows = json.loads((ROOT / "crates/cargo-barbican/src/native_rust_evaluators.json").read_text())
    failures = []
    for row in rows:
        release = row["release"]
        host = f"{platform.system()} {platform.machine()}"
        with tempfile.TemporaryDirectory(prefix="barbican-evaluator-") as scratch:
            prefix = Path(scratch).resolve() / "toolchain"
            print(f"Provisioning Rust {release} for {host}", flush=True)
            provision = subprocess.run(
                ["sh", "scripts/provision-native-rust-evaluator.sh", release, prefix],
                cwd=ROOT, stdout=subprocess.PIPE, text=True,
            )
            if provision.returncode:
                failures.append((release, "provision"))
                continue
            if Path(provision.stdout.strip()) != prefix / "bin":
                raise SystemExit("unexpected native evaluator installation path")
            environment = {**os.environ, "BARBICAN_TEST_EVALUATOR_RELEASE": release,
                           "BARBICAN_TEST_EVALUATOR_BIN": str(prefix / "bin")}
            for route, command in [
                ("comparison", ["python3", "-B", "scripts/verify-native-comparison.py"]),
                ("Cargo tools", ["sh", "scripts/verify-cargo-tools.sh"]),
            ]:
                result = subprocess.run(command, cwd=ROOT, env=environment)
                status = "FAIL" if result.returncode else "PASS"
                record = f"{host} Rust {release} {route}: {status}"
                print(record, flush=True)
                if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
                    with open(summary, "a", encoding="utf-8") as stream:
                        print(f"- {record}", file=stream)
                if result.returncode:
                    failures.append((release, route))
    if failures:
        raise SystemExit(f"native evaluator qualification failed: {failures}")


if __name__ == "__main__":
    main()
