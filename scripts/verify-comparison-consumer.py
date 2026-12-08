#!/usr/bin/env python3
"""Exercise a consumer's real Barbican launcher and compare-before-build wiring."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import time


def commit_id(value):
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value):
        raise argparse.ArgumentTypeError("baseline must be a full lowercase Git commit ID")
    return value


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def run_adapter(args, install, version, workspace, base, interrupt_in=None):
    environment = dict(os.environ)
    environment["BARBICAN_TEST_INSTALL_DIR"] = str(install)
    environment["BARBICAN_TEST_EXPECTED_VERSION"] = version
    if interrupt_in is not None:
        environment["TMPDIR"] = str(interrupt_in)
    with subprocess.Popen(
        [args.adapter, workspace, base],
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as child:
        try:
            deadline = time.monotonic() + args.timeout
            if interrupt_in is not None:
                while not any(interrupt_in.glob("cargo-barbican-compare-*")):
                    require(child.poll() is None, "adapter exited before comparison started")
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(child.args, args.timeout)
                    time.sleep(0.05)
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError as error:
                    raise SystemExit("adapter exited before cancellation could be exercised") from error
            output, _ = child.communicate(timeout=max(0, deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.communicate(timeout=5)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if isinstance(error, subprocess.TimeoutExpired):
                raise SystemExit(f"adapter exceeded the {args.timeout}s case limit") from error
            raise
        return subprocess.CompletedProcess(child.args, child.returncode, output)


def require_report(result, baseline, outcome, version):
    require((result.returncode == 0) == (outcome == "passed"),
            f"unexpected wrapper exit status for {outcome}: {result.returncode}")
    try:
        report = json.loads(result.stdout)
    except ValueError as error:
        raise SystemExit(f"wrapper did not return one JSON comparison report: {error}") from error
    require(isinstance(report, dict) and report.get("schema_version") == 1
            and report.get("operation") == "gatehouse-compare",
            "wrapper did not return comparison schema 1")
    require(report.get("outcome") == outcome, f"expected {outcome}, got {report.get('outcome')}")
    reported_base = report.get("baseline")
    require(isinstance(reported_base, dict) and reported_base.get("requested_commit") == baseline,
            "report does not identify the requested baseline")
    if outcome == "passed":
        require(reported_base.get("commit") == baseline,
                "passing comparison did not resolve the exact requested commit")
    stages = report.get("stages")
    require(isinstance(stages, list) and all(isinstance(stage, dict) for stage in stages),
            "comparison stages must be an array of objects")
    statuses = {stage.get("id"): stage.get("status") for stage in stages}
    require(len(stages) == len(statuses), "comparison stage IDs must be unique")
    coverage = report.get("coverage")
    require(isinstance(coverage, dict) and coverage.get("execution_authorized") is False,
            "comparison must identify its execution boundary")
    legacy = tuple(map(int, version.split("."))) <= (0, 49, 1)
    require(coverage.get("installed_tool_admission") == "not_performed"
            or (legacy and "installed_tool_admission" not in coverage),
            "comparison cannot establish installed tool admission")
    return statuses


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", required=True, type=Path)
    parser.add_argument("--install-dir", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--allowed-workspace", required=True, type=Path)
    parser.add_argument("--allowed-base", required=True, type=commit_id)
    parser.add_argument("--young-workspace", required=True, type=Path)
    parser.add_argument("--young-base", required=True, type=commit_id)
    parser.add_argument("--timeout", type=int, default=600, help="seconds allowed per adapter case")
    parser.add_argument("--check-cancellation", action="store_true",
                        help="interrupt a local adapter that passes TMPDIR through to the checker")
    args = parser.parse_args()
    require(args.timeout > 0, "timeout must be positive")
    args.adapter = args.adapter.resolve(strict=True)
    args.install_dir = args.install_dir.resolve(strict=True)
    args.allowed_workspace = args.allowed_workspace.resolve(strict=True)
    args.young_workspace = args.young_workspace.resolve(strict=True)
    require(args.allowed_workspace != args.young_workspace, "use two fresh disposable workspaces")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version) and args.version != "0.0.0",
            "use the version of the verified eligible installation")
    allowed_marker = args.allowed_workspace / "build-ran"
    young_marker = args.young_workspace / "build-ran"
    require(not os.path.lexists(allowed_marker) and not os.path.lexists(young_marker),
            "fixture build markers must be absent before running the suite")

    wrong = run_adapter(args, args.install_dir, "0.0.0", args.allowed_workspace, args.allowed_base)
    require(wrong.returncode != 0 and not wrong.stdout.strip() and not os.path.lexists(allowed_marker),
            "wrong version must be refused before comparison or build")

    with tempfile.TemporaryDirectory(prefix="barbican-consumer-") as scratch:
        root = Path(scratch).resolve()
        altered = root / "installation"
        shutil.copytree(args.install_dir, altered, symlinks=True)
        binary = altered / "bin" / "cargo-barbican"
        require(not binary.parent.is_symlink() and binary.is_file() and not binary.is_symlink(),
                "use a verified installer tree with a regular bin/cargo-barbican")
        mode = stat.S_IMODE(binary.stat().st_mode)
        launched = root / "altered-checker-ran"
        binary.unlink()
        binary.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(launched))}\nexit 1\n", encoding="utf-8")
        binary.chmod(mode)
        tampered = run_adapter(args, altered, args.version, args.allowed_workspace, args.allowed_base)
        require(tampered.returncode != 0 and not tampered.stdout.strip()
                and not launched.exists() and not os.path.lexists(allowed_marker),
                "altered installation must be refused before the checker is launched")

    absent_base = "0" * len(args.allowed_base)
    missing = run_adapter(args, args.install_dir, args.version, args.allowed_workspace, absent_base)
    stages = require_report(missing, absent_base, "unavailable", args.version)
    require(stages.get("baseline") == "unavailable" and not os.path.lexists(allowed_marker),
            "an unavailable baseline must prevent build")

    young = run_adapter(args, args.install_dir, args.version, args.young_workspace, args.young_base)
    stages = require_report(young, args.young_base, "rejected", args.version)
    require(stages.get("age") == "rejected" and any(
        stages.get(stage) == "passed" for stage in ("inventory", "audit", "assess", "pins")
    ) and not os.path.lexists(young_marker),
            "independent checks must preserve age rejection and prevent build")

    if args.check_cancellation:
        with tempfile.TemporaryDirectory(prefix="barbican-cancel-") as scratch:
            cancelled = run_adapter(args, args.install_dir, args.version, args.allowed_workspace,
                                    args.allowed_base, interrupt_in=Path(scratch).resolve())
        require(cancelled.returncode != 0 and not os.path.lexists(allowed_marker),
                "a cancelled comparison must prevent build")
        if cancelled.stdout.strip():
            stages = require_report(cancelled, args.allowed_base, "cancelled", args.version)
            require(stages.get("verify") == "skipped", "cancelled comparison must skip verification")

    allowed = run_adapter(args, args.install_dir, args.version, args.allowed_workspace, args.allowed_base)
    stages = require_report(allowed, args.allowed_base, "passed", args.version)
    require(all(stages.get(stage) == "passed" for stage in
                ("root", "baseline", "policy", "evaluator", "metadata", "age", "inventory",
                 "audit", "assess", "pins", "custody")),
            "positive fixture must pass every required comparison stage")
    require(allowed_marker.is_file() and not allowed_marker.is_symlink(),
            "positive fixture must witness build in the consumer runner")
    print("Barbican consumer comparison conformance: PASS")


if __name__ == "__main__":
    main()
