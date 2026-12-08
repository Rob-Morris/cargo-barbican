"""Execute the rendered controller shell against inert checkouts and a protocol fixture."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

workflow = Path(sys.argv[1]).read_text()


def step(name):
    section = workflow.split("      - id: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    return "\n".join(line[10:] for line in section.split("        run: |\n", 1)[1].splitlines())


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "-C", repo, *args],
        env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
        text=True,
    ).strip()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    for name in ("candidate", "approved"):
        repo = root / name
        repo.mkdir()
        git(repo, "init", "--quiet")
        (repo / "source").write_text(name)
        (repo / "rust-toolchain.toml").write_text("[toolchain]\nchannel='1.97.1'\n")
        git(repo, "add", "source", "rust-toolchain.toml")
        git(repo, "commit", "--quiet", "-m", "fixture")
    candidate = root / "candidate"
    base = git(candidate, "rev-parse", "HEAD")
    (candidate / "source").write_text("head")
    git(candidate, "commit", "--quiet", "-am", "head")
    head = git(candidate, "rev-parse", "HEAD")
    approved = git(root / "approved", "rev-parse", "HEAD")
    tools = root / "setup" / "bin"
    tools.mkdir(parents=True)
    # Native Git controls have their own qualification. Older system Git still
    # exercises real object resolution and worktree status in this shell test.
    git_wrapper = tools / "git"
    git_wrapper.write_text('#!/bin/sh\n[ "$1" = --no-replace-objects ] && [ "$2" = --no-lazy-fetch ] || exit 2\nshift 2\nexec git --no-replace-objects "$@"\n')
    git_wrapper.chmod(0o700)
    checker = tools / "cargo-barbican"
    checker.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/argv"\n'
        'cat "$RUNNER_TEMP/reply"\n'
        'case "$MODE" in dirty) touch "$GITHUB_WORKSPACE/candidate/extra";; '
        'signal) kill -TERM "$PPID";; esac\nexit "$NATIVE_STATUS"\n'
    )
    checker.chmod(0o700)
    digest = hashlib.sha256(checker.read_bytes()).hexdigest()
    for mode in ("ioc_on", "ioc_off", "legacy", "missing_tool_scope", "wrong_tool_scope", "mutable_ref", "absent_base", "mismatch_head",
                 "wrong_policy", "tampered_binary", "native_failure", "rejected",
                 "wrong_evaluator", "wrong_pin", "bad_schema", "wrong_base", "wrong_checker", "skipped_ioc",
                 "unavailable_ioc", "malformed", "dirty", "signal"):
        scratch = root / mode
        scratch.mkdir()
        ioc = mode != "ioc_off"
        env = {
            **os.environ, "RUNNER_TEMP": str(scratch), "BARBICAN_SETUP": str(tools.parent),
            "GITHUB_WORKSPACE": str(root), "GITHUB_STEP_SUMMARY": str(scratch / "summary"),
            "CONTROLLER_REF": "refs/tags/barbican-compare-v1", "PROTECTED_REF": "true",
            "GITHUB_SHA": "d" * 40, "CONTROLLER_SHA": "d" * 40, "PROVIDER_SHA": "a" * 40,
            "BASE_SHA": base, "CANDIDATE_SHA": head, "APPROVED_SHA": approved,
            "REQUIRE_IOC": str(ioc).lower(), "CHECKER_SHA256": digest, "CHECKER_VERSION": "1.2.3",
            "MODE": mode, "NATIVE_STATUS": "19" if mode == "native_failure" else "0",
        }
        if mode == "legacy":
            env["CHECKER_VERSION"] = "0.49.1"
        stages = dict.fromkeys("root baseline policy evaluator metadata age inventory audit assess pins custody".split(), "passed")
        stages.update(ioc="passed" if ioc else "skipped", verify="skipped")
        if mode in ("skipped_ioc", "unavailable_ioc"):
            stages["ioc"] = mode.split("_")[0]
        report = {
            "schema_version": 2 if mode == "bad_schema" else 1,
            "operation": "gatehouse-compare", "outcome": "rejected" if mode == "rejected" else "passed",
            "baseline": {"commit": head if mode == "wrong_base" else base, "requested_commit": base},
            "checker": {"sha256": "f" * 64 if mode == "wrong_checker" else digest, "version": env["CHECKER_VERSION"]},
            "candidate": {"lock_sha256": digest, "manifests_sha256": digest},
            "policy": {"source": "external_policy_directory", "sha256": digest},
            "evaluator": dict(host="x86_64-unknown-linux-gnu", version="1.95.0" if mode == "wrong_evaluator" else "1.97.1", **dict.fromkeys(
                ("cargo_sha256", "rustc_sha256", "rustdoc_sha256", "cargo_deny_sha256"), digest)),
            "coverage": {"ioc_requested": ioc, "execution_authorized": False, "build": "not_performed"},
            "stages": [{"id": key, "status": val} for key, val in stages.items()],
        }
        if mode not in ("legacy", "missing_tool_scope"):
            report["coverage"]["installed_tool_admission"] = "passed" if mode == "wrong_tool_scope" else "not_performed"
        (scratch / "reply").write_text("" if mode == "malformed" else json.dumps(report))
        replacements = {"absent_base": ("BASE_SHA", "0" * 40), "mismatch_head": ("CANDIDATE_SHA", base),
                        "wrong_policy": ("APPROVED_SHA", head), "tampered_binary": ("CHECKER_SHA256", "0" * 64),
                        "mutable_ref": ("CONTROLLER_REF", "refs/heads/main")}
        if mode in replacements:
            key, value = replacements[mode]
            env[key] = value
        if mode == "wrong_pin":
            policy = root / "approved"
            (policy / "rust-toolchain.toml").write_text("[toolchain]\nchannel='1.95.0'\n")
            git(policy, "commit", "--quiet", "-am", "different approved pin")
            env["APPROVED_SHA"] = git(policy, "rev-parse", "HEAD")
        script = step("controller") if mode == "mutable_ref" else step("comparison")
        result = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", script], cwd=root,
                                env=env, capture_output=True, timeout=15)
        if mode == "wrong_pin":
            git(policy, "checkout", "--quiet", approved)
        passed = mode in ("ioc_on", "ioc_off", "legacy")
        assert (result.returncode == 0) == passed, (mode, result.returncode, result.stderr)
        assert (scratch / "summary").exists() == passed, mode
        assert (scratch / "argv").exists() == (mode not in replacements and mode != "wrong_pin"), mode
        if (scratch / "argv").exists():
            args = (scratch / "argv").read_text().splitlines()
            assert ("--ioc" in args) == ioc and "compare" in args, mode
        if mode == "native_failure":
            assert result.returncode == 19
        if mode == "signal":
            assert result.returncode == 143
        if mode == "dirty":
            (candidate / "extra").unlink()
