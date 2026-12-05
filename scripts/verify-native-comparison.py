#!/usr/bin/env python3
"""Qualify dependency comparison with real tools and authored, disposable fixtures."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
HOSTS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
}
CRATES = {
    "1.0.17": "92ecc6618181def0457392ccd0ee51198e065e016d1d527a7ac1b6dc7c1f09d2",
    "1.0.18": "8f42a60cbdf9a97f5d2305f08a87dc4e09308d1276d28c869c684d7777685682",
}
POLICY = """[delegates.advisories]
lockfile_scanner = "both"
"""
DENY = """[graph]
all-features = true
targets = ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]

[licenses]
allow = ["Apache-2.0", "MIT"]
"""
ADAPTER = """#!/bin/sh
set -eu
fixture=$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)
. "$fixture/setup"
workspace=$1
baseline=$2
bin=$(PATH=/usr/bin:/bin /bin/sh "$installer" --check-installed \\
  --version "$BARBICAN_TEST_EXPECTED_VERSION" --install-dir "$BARBICAN_TEST_INSTALL_DIR" \\
  --source "$source" --asset-sha256 "$asset" --licenses-sha256 "$notice")
report=$(mktemp "$fixture/report.XXXXXXXX")
trap 'rm -f "$report"' EXIT
status=0
set -- --format json
if [ "${BARBICAN_TEST_REQUIRE_IOC:-0}" = 1 ]; then set -- "$@" --ioc; fi
"$bin/cargo-barbican" --repo "$workspace" --data-dir "$fixture/data" --cache-dir "$fixture/cache" gatehouse compare \\
  --base-ref "$baseline" --git "$git" --policy-dir "$workspace-approved" \\
  --toolchain-bin "$toolchain" --cargo-home "$cargo_home" \\
  --cargo-deny "$deny" --cargo-audit "$audit" "$@" > "$report" || status=$?
cat "$report"
test "$status" = 0 || exit "$status"
"$python" - "$report" "$baseline" "$asset" "${BARBICAN_TEST_REQUIRE_IOC:-0}" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
ioc = sys.argv[4] == "1"
required = dict.fromkeys("root baseline policy evaluator metadata age inventory audit assess pins custody".split(), "passed")
required.update(ioc="passed" if ioc else "skipped", verify="skipped")
stages = report["stages"]
if (report.get("schema_version") != 1 or report.get("operation") != "gatehouse-compare"
        or report.get("outcome") != "passed" or report["baseline"]["commit"] != sys.argv[2]
        or report["checker"]["sha256"] != sys.argv[3]
        or report["coverage"]["ioc_requested"] is not ioc
        or report["coverage"]["execution_authorized"] is not False
        or report["coverage"]["metadata"] != dict(locked=True, frozen=True, features="all", target_filter=None)
        or report["coverage"]["scanner"]["all-features"] is not True
        or report["coverage"]["scanner"]["targets"] != [
            "aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]
        or len(stages) != len(required) or {s["id"]: s["status"] for s in stages} != required):
    raise SystemExit("comparison evidence does not match the approved request")
PY
cd "$workspace"
export CARGO_HOME="$cargo_home" RUSTC="$toolchain/rustc" RUSTDOC="$toolchain/rustdoc"
export CARGO_TARGET_DIR="$fixture/build"
"$toolchain/cargo" build --frozen >&2
"""


def run(args, cwd, env=None, capture=False):
    try:
        return subprocess.run(args, cwd=cwd, env=env, check=True, text=True,
                              stdout=subprocess.PIPE if capture else None).stdout
    except subprocess.CalledProcessError as error:
        if error.stdout:
            print(error.stdout, file=sys.stderr, end="")
        raise


def trusted_program(name):
    found = shutil.which(name)
    if not found:
        raise SystemExit(f"required reviewed executable unavailable: {name}")
    return Path(found).resolve(strict=True)


def write_dependency(workspace, version):
    (workspace / "Cargo.lock").write_text(f"""version = 4

[[package]]
name = "comparison-fixture"
version = "0.1.0"
dependencies = ["itoa"]

[[package]]
name = "itoa"
version = "{version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CRATES[version]}"
""", encoding="utf-8")


def write_fixture(root, label, minimum_days, git, env):
    workspace = root / label
    approved = root / f"{label}-approved"
    (workspace / "src").mkdir(parents=True)
    (workspace / ".cargo").mkdir()
    approved.mkdir()
    (workspace / "Cargo.toml").write_text("""[package]
name = "comparison-fixture"
version = "0.1.0"
edition = "2024"
license = "MIT"

[dependencies]
itoa = "^1.0.17"
""", encoding="utf-8")
    (workspace / "src/lib.rs").write_text("pub fn fixture() -> bool { true }\n", encoding="utf-8")
    (workspace / "build.rs").write_text(
        'fn main() { std::fs::write("build-ran", b"fixture").unwrap(); }\n', encoding="utf-8"
    )
    policy_files = {
        "barbican.toml": f"[release_age]\nminimum_days = {minimum_days}\n\n{POLICY}",
        "deny.toml": DENY,
        "rust-toolchain.toml": '[toolchain]\nchannel = "1.95.0"\nprofile = "minimal"\n',
        ".cargo/config.toml": '[env]\nMACOSX_DEPLOYMENT_TARGET = { value = "11.0", force = false }\n',
    }
    (approved / ".cargo").mkdir()
    for path, data in policy_files.items():
        (workspace / path).write_text(data, encoding="utf-8")
        (approved / path).write_text(data, encoding="utf-8")
    write_dependency(workspace, "1.0.17")
    run([git, "init", "--quiet"], workspace, env)
    run([git, "add", "."], workspace, env)
    run([git, "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Fixture baseline"], workspace, env)
    base = run([git, "rev-parse", "HEAD"], workspace, env, capture=True).strip()
    write_dependency(workspace, "1.0.18")
    review = f"""[[rust.families]]
name = "fixture"
review_record = "review.md"

[rust.families.resolved]
itoa = {{ version = "1.0.18", checksum_sha256 = "{CRATES['1.0.18']}" }}
"""
    for path in (workspace, approved):
        (path / "reviewed-targets.toml").write_text(review, encoding="utf-8")
        (path / "review.md").write_text("# Fixture review\n\nExact inert itoa fixture.\n", encoding="utf-8")
    return workspace, base


def prepare_installation(root, binary, version, host):
    install = root / "installation"
    (install / "bin").mkdir(mode=0o700, parents=True)
    install.chmod(0o700)
    payload = install / "bin/cargo-barbican"
    shutil.copyfile(binary, payload)
    payload.chmod(0o500)
    notices = install / "LICENSES.txt"
    notices.write_bytes(b"Disposable test-installation fixture notice\n")
    notices.chmod(0o400)
    source = "1" * 40  # An inert receipt identity for the locally built fixture binary.
    asset = hashlib.sha256(payload.read_bytes()).hexdigest()
    notice = hashlib.sha256(notices.read_bytes()).hexdigest()
    receipt = install / "installation"
    receipt.write_text(f"barbican-install-v1 {version} {host} {source} {asset} {notice}\n", encoding="utf-8")
    receipt.chmod(0o400)
    return install, {"source": source, "asset": asset, "notice": notice}


def run_fixture_adapter(adapter, workspace, base, environment, expected_outcome, ioc=False):
    result = subprocess.run([adapter, workspace, base], cwd=adapter.parent, text=True,
                            stdout=subprocess.PIPE, check=False,
                            env={**environment, "BARBICAN_TEST_REQUIRE_IOC": str(int(ioc))},
                            timeout=600)
    report = json.loads(result.stdout)
    if report["outcome"] != expected_outcome or (result.returncode == 0) != (expected_outcome == "passed"):
        raise SystemExit(f"fixture expected {expected_outcome}, got {report['outcome']} and exit {result.returncode}")
    return {item["id"]: item["status"] for item in report["stages"]}


def check_unsupported_configuration(adapter, workspace, base, environment):
    configs = [root / ".cargo/config.toml" for root in (workspace, workspace.parent / f"{workspace.name}-approved")]
    original = [path.read_bytes() for path in configs]
    try:
        for path in configs:
            path.write_text("[net]\noffline = true\n", encoding="utf-8")
        statuses = run_fixture_adapter(adapter, workspace, base, environment, "unavailable")
        if statuses.get("evaluator") != "unavailable" or statuses.get("metadata") != "skipped":
            raise SystemExit("unsupported Cargo configuration must stop before metadata")
        if (workspace / "build-ran").exists():
            raise SystemExit("unsupported Cargo configuration reached build")
    finally:
        for path, data in zip(configs, original):
            path.write_bytes(data)


def check_policy_mismatch(adapter, workspace, base, environment):
    review = workspace / "review.md"
    original = review.read_bytes()
    try:
        review.write_bytes(original + b"\nUnapproved fixture changes.\n")
        stages = run_fixture_adapter(adapter, workspace, base, environment, "rejected")
        if stages.get("policy") != "rejected" or stages.get("evaluator") != "skipped":
            raise SystemExit("policy mismatch must stop before evaluator setup")
        if (workspace / "build-ran").exists():
            raise SystemExit("policy mismatch reached build")
    finally:
        review.write_bytes(original)


def check_unavailable_ioc(adapter, workspace, base, environment):
    cache = adapter.parent / "cache"
    cache.mkdir()
    cache.chmod(0o755)
    try:
        stages = run_fixture_adapter(adapter, workspace, base, environment, "unavailable", ioc=True)
        if stages.get("ioc") != "unavailable" or stages.get("assess") != "passed":
            raise SystemExit("a blocked IOC operation must report unavailable after core checks")
        if (workspace / "build-ran").exists():
            raise SystemExit("unavailable IOC evidence reached build")
    finally:
        cache.rmdir()


def main():
    host = HOSTS.get((platform.system(), platform.machine()))
    if not host:
        raise SystemExit("comparison qualification requires macOS ARM64 or GNU Linux x86-64")
    # Hosted PATH may prefer a Git installed under a group-writable prefix.
    git = Path(os.environ.get("BARBICAN_COMPARE_GIT") or "/usr/bin/git").resolve(strict=True)
    run([git, "--no-lazy-fetch", "--version"], ROOT)
    deny, audit = trusted_program("cargo-deny"), trusted_program("cargo-audit")
    run(["sh", "scripts/check_vendored_source.sh"], ROOT)
    cargo = Path(run(["rustup", "which", "--toolchain", "1.95.0", "cargo"], ROOT, capture=True).strip())
    toolchain = cargo.parent.resolve(strict=True)
    # Physical Cargo still searches PATH for its compiler unless told explicitly.
    build_environment = {
        **os.environ,
        "RUSTC": str(toolchain / "rustc"),
        "RUSTDOC": str(toolchain / "rustdoc"),
        "RUSTC_WRAPPER": "",
        "RUSTC_WORKSPACE_WRAPPER": "",
        "BARBICAN_COMPARE_GIT": str(git),
    }
    metadata = json.loads(run([cargo, "metadata", "--locked", "--no-deps", "--format-version=1"],
                              ROOT, build_environment, capture=True))
    # Exercise the distributed build profile within the checker executable size limit.
    run([cargo, "build", "--locked", "--release", "--bin", "cargo-barbican"], ROOT, build_environment)
    git_test = run([cargo, "test", "--locked", "--release", "-p", "cargo-barbican", "--test", "cli",
                    "compare::exact_git_keeps_removed_members_and_ignores_replacement_commits",
                    "--", "--exact", "--ignored"], ROOT, build_environment, capture=True)
    print(git_test, flush=True)
    if not re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", git_test, re.MULTILINE):
        raise SystemExit("expected the native exact-Git baseline test to run")
    binary = Path(metadata["target_directory"]) / "release/cargo-barbican"
    brand, version = run([binary, "--version"], ROOT, capture=True).strip().split()
    if brand != "cargo-barbican":
        raise SystemExit("unexpected checker version banner")

    with tempfile.TemporaryDirectory(prefix="barbican-native-compare-") as scratch:
        root = Path(scratch).resolve()
        home, cargo_home = root / "home", root / "cargo-home"
        home.mkdir(mode=0o700)
        cargo_home.mkdir(mode=0o700)
        env = {
            "HOME": str(home), "CARGO_HOME": str(cargo_home), "RUSTC": str(toolchain / "rustc"),
            "PATH": os.pathsep.join(map(str, (toolchain, git.parent, "/usr/bin", "/bin"))),
            "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Comparison Fixture", "GIT_COMMITTER_NAME": "Comparison Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
        allowed, allowed_base = write_fixture(root, "allowed", 0, git, env)
        young, young_base = write_fixture(root, "young", 99_999, git, env)
        run([cargo, "fetch", "--locked", "--manifest-path", allowed / "Cargo.toml"], root, env)
        run([deny, "--manifest-path", allowed / "Cargo.toml", "fetch", "db"], root, env)
        run([audit, "audit", "--file", allowed / "Cargo.lock", "--db", cargo_home / "advisory-db"], root, env)
        install, identities = prepare_installation(root, binary, version, host)
        adapter = root / "adapter"
        adapter.write_text(ADAPTER, encoding="utf-8")
        adapter.chmod(0o700)
        variables = {"installer": ROOT / "scripts/install-barbican.sh", "git": git,
                     "toolchain": toolchain, "cargo_home": cargo_home, "deny": deny,
                     "audit": audit, "python": sys.executable, **identities}
        (root / "setup").write_text("".join(f"{name}={shlex.quote(str(value))}\n"
                                            for name, value in variables.items()), encoding="utf-8")
        adapter_environment = {**env, "BARBICAN_TEST_INSTALL_DIR": str(install),
                               "BARBICAN_TEST_EXPECTED_VERSION": version}
        check_policy_mismatch(adapter, allowed, allowed_base, adapter_environment)
        check_unsupported_configuration(adapter, allowed, allowed_base, adapter_environment)
        check_unavailable_ioc(adapter, allowed, allowed_base, adapter_environment)
        run([sys.executable, "-B", ROOT / "scripts/verify-comparison-consumer.py", "--adapter", adapter,
             "--install-dir", install, "--version", version, "--check-cancellation",
             "--allowed-workspace", allowed, "--allowed-base", allowed_base,
             "--young-workspace", young, "--young-base", young_base], root, env)
        stages = run_fixture_adapter(adapter, allowed, allowed_base, adapter_environment, "passed", ioc=True)
        if stages.get("ioc") != "passed":
            raise SystemExit("explicit IOC must pass on the clean exact-source fixture")
    print(f"Native comparison qualification: PASS ({host})")


if __name__ == "__main__":
    main()
