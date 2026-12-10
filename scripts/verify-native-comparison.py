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

[tools]
admission_scope = "fixture/comparison"
exception_records = ["tool-exception.json"]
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
"$python" - "$report" "$baseline" "$asset" "${BARBICAN_TEST_REQUIRE_IOC:-0}" "$release" "$host" "$toolchain" <<'PY'
import json
import sys
import hashlib
from pathlib import Path
with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
ioc = sys.argv[4] == "1"
evaluator = report["evaluator"]
if evaluator["version"] != sys.argv[5] or evaluator["host"] != sys.argv[6]:
    raise SystemExit("comparison evaluator release or host differs from selected fixture")
for name in ("cargo", "rustc", "rustdoc"):
    binary = Path(sys.argv[7]) / name
    if evaluator[name + "_sha256"] != hashlib.sha256(binary.read_bytes()).hexdigest():
        raise SystemExit(f"comparison evaluator digest differs for {name}")
required = dict.fromkeys("root baseline policy evaluator metadata age inventory audit assess pins custody".split(), "passed")
required.update(ioc="passed" if ioc else "skipped", verify="skipped")
stages = report["stages"]
if (report.get("schema_version") != 1 or report.get("operation") != "gatehouse-compare"
        or report.get("outcome") != "passed" or report["baseline"]["commit"] != sys.argv[2]
        or report["checker"]["sha256"] != sys.argv[3]
        or report["coverage"]["ioc_requested"] is not ioc
        or report["coverage"]["execution_authorized"] is not False
        or report["coverage"]["installed_tool_admission"] != "not_performed"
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


def write_fixture(root, label, minimum_days, git, env, release):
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
        "rust-toolchain.toml": f'[toolchain]\nchannel = "{release}"\nprofile = "minimal"\n',
        ".cargo/config.toml": '[env]\nMACOSX_DEPLOYMENT_TARGET = { value = "11.0", force = false }\n',
    }
    if label == "allowed":
        # The same checkout must also support independent installed-tool admission.
        del policy_files[".cargo/config.toml"]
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
    # Comparison binds this opaque bundle by digest. Only tool admission interprets it.
    bundle = b'{"fixture":"inert tool bundle, no installed executable"}'
    subject = hashlib.sha256(b"authored fixture tool").hexdigest()
    review += f"""
[[rust.tools]]
subject_id = "cargo-tool:subject:v1:{subject}"
record = "tool-bundle.json"
record_sha256 = "{hashlib.sha256(bundle).hexdigest()}"
"""
    prose = "Reviewed the authored fixture only and recorded the exact bounded release-age exception."
    exception = {
        "subject_id": {"kind": "subject", "schema_version": 1, "sha256": subject},
        "package": {"name": "fixture-tool", "version": "1.0.0",
                    "source": {"kind": "crates-io", "archive_sha256": subject}},
        "policy_sha256": hashlib.sha256(b"fixture origin policy").hexdigest(),
        "exception": {"kind": "release-age"}, "reviewed_at_utc": 1700000000,
        "expires_at_utc": 1700003600, "reviewer": "Fixture reviewer",
        "review_record": prose, "review_record_sha256": hashlib.sha256(prose.encode()).hexdigest(),
    }
    for path in (workspace, approved):
        (path / "tool-exception.json").write_text(json.dumps(exception), encoding="utf-8")
        (path / "tool-bundle.json").write_bytes(bundle)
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


def check_unsupported_registry(adapter, workspace, base, environment):
    cases = [
        ("Cargo.lock", b"registry+https://github.com/rust-lang/crates.io-index",
         b"registry+https://alternate.invalid/index"),
        ("Cargo.toml", b'itoa = "^1.0.17"',
         b'itoa = { version = "^1.0.17", registry = "alternate" }'),
    ]
    for filename, supported, unsupported in cases:
        path = workspace / filename
        original = path.read_bytes()
        if original.count(supported) != 1:
            raise SystemExit(f"missing or ambiguous supported source in fixture {filename}")
        try:
            path.write_bytes(original.replace(supported, unsupported))
            stages = run_fixture_adapter(adapter, workspace, base, environment, "unavailable")
            if (stages.get("root") != "unavailable" or stages.get("evaluator") != "skipped"
                    or stages.get("metadata") != "skipped" or (workspace / "build-ran").exists()):
                raise SystemExit(f"unsupported {filename} registry reached the evaluator or build")
        finally:
            path.write_bytes(original)


def check_unsupported_configuration(adapter, workspace, base, environment, configuration):
    configs = [root / ".cargo/config.toml" for root in (workspace, workspace.parent / f"{workspace.name}-approved")]
    original = [path.read_bytes() for path in configs]
    try:
        for path in configs:
            path.write_text(configuration, encoding="utf-8")
        statuses = run_fixture_adapter(adapter, workspace, base, environment, "unavailable")
        if statuses.get("evaluator") != "unavailable" or statuses.get("metadata") != "skipped":
            raise SystemExit("unsupported Cargo configuration must stop before metadata")
        if (workspace / "build-ran").exists():
            raise SystemExit("unsupported Cargo configuration reached build")
    finally:
        for path, data in zip(configs, original):
            path.write_bytes(data)


def check_policy_mismatch(adapter, workspace, base, environment):
    review = workspace / "tool-exception.json"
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


def check_required_compiler_admission(adapter, workspace, base, environment):
    configs = [root / "barbican.toml" for root in (workspace, workspace.parent / f"{workspace.name}-approved")]
    original = [path.read_bytes() for path in configs]
    try:
        for path, content in zip(configs, original):
            path.write_bytes(content + b"\n[toolchain]\nrequire_admission = true\nadmission_scope = 'fixture'\n")
        stages = run_fixture_adapter(adapter, workspace, base, environment, "unavailable")
        if stages.get("policy") != "unavailable" or stages.get("evaluator") != "skipped":
            raise SystemExit("required compiler admission must stop comparison before evaluator setup")
    finally:
        for path, content in zip(configs, original):
            path.write_bytes(content)


def check_unqualified_pin(adapter, workspace, base, environment):
    result = subprocess.run([adapter, workspace, base], cwd=adapter.parent, text=True,
                            capture_output=True, check=False, env=environment, timeout=600)
    report = json.loads(result.stdout)
    stages = {item["id"]: item for item in report["stages"]}
    if (result.returncode != 1 or report["outcome"] != "unavailable"
            or stages["policy"]["reason"] != "toolchain_pin_unqualified"
            or stages["evaluator"]["status"] != "skipped"
            or "toolchain evaluator-versions" not in result.stderr
            or "1.97.0" not in result.stderr
            or (workspace / "build-ran").exists()):
        raise SystemExit(f"unqualified pin did not refuse with discovery guidance: {result.stderr}\n{result.stdout}")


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


def check_update_preview(binary, root, env, setup):
    git = setup["git"]
    marker = root / "preview-build-ran"

    def commit(workspace):
        (workspace / "build.rs").write_text(
            f'fn main() {{ std::fs::write({json.dumps(str(marker))}, b"fixture").unwrap(); }}\n',
            encoding="utf-8",
        )
        run([git, "add", "."], workspace, env)
        run([git, "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Preview baseline"], workspace, env)
        return run([git, "rev-parse", "HEAD"], workspace, env, capture=True).strip()

    def preview(workspace, baseline, target, expected, *options, advisory_home=None):
        before = (workspace / "Cargo.lock").read_bytes()
        status = run([git, "status", "--porcelain"], workspace, env, capture=True)
        result = subprocess.run([
            binary, "--repo", workspace, "--data-dir", root / "data", "--cache-dir", root / "cache",
            "gatehouse", "update-preview", target, "--base-ref", baseline, "--format", "json",
            "--policy-dir", workspace.with_name(workspace.name + "-approved"),
            "--git", git, "--toolchain-bin", setup["toolchain"], "--cargo-home", advisory_home or setup["cargo_home"],
            "--cargo-deny", setup["deny"], "--cargo-audit", setup["audit"], *options,
        ], cwd=root, env={**env, "TMPDIR": str(workspace)}, capture_output=True, text=True, timeout=190)
        report = json.loads(result.stdout)
        if (report["operation"] != "gatehouse-update-preview" or report["outcome"] != expected
                or result.returncode != (0 if expected == "passed" else 1)
                or report["coverage"]["execution_authorized"] is not False
                or (workspace / "Cargo.lock").read_bytes() != before
                or run([git, "status", "--porcelain"], workspace, env, capture=True) != status
                or marker.exists() or (workspace / "target").exists()):
            raise SystemExit(f"unexpected update-preview contract: {result.stdout}\n{result.stderr}")
        return report, {stage["id"]: stage["status"] for stage in report["stages"]}

    allowed, _ = write_fixture(root, "preview-allowed", 0, git, env, setup["release"])
    write_dependency(allowed, "1.0.17")
    baseline = commit(allowed)
    # Working-tree changes are not preview inputs.
    (allowed / "Cargo.toml").write_text("uncommitted fixture text\n", encoding="utf-8")
    report, stages = preview(allowed, baseline, "itoa@1.0.18", "passed", "--from", "1.0.17", "--ioc")
    diff = report["preview"]["lockfile_diff"]
    if ('-version = "1.0.17"' not in diff or '+version = "1.0.18"' not in diff
            or report["preview"]["lockfile_changed"] is not True or report["baseline"]["commit"] != baseline
            or report["candidate"]["lock_sha256"] == report["baseline"]["inputs"]["lock_sha256"]
            or report["coverage"]["cargo_cache_source_bytes"] != "verified_locked_archive_digests"
            or any(stages[stage] != "passed" for stage in ("resolution", "archives", "metadata", "ioc", "custody"))):
        raise SystemExit(f"preview did not compare exact resolved bytes: {report}")

    unchanged, stages = preview(allowed, baseline, "itoa@1.0.17", "rejected")
    if (unchanged["preview"]["lockfile_changed"] is not False or unchanged["preview"]["lockfile_diff"] != ""
            or stages["resolution"] != "passed" or stages["pins"] != "rejected"):
        raise SystemExit(f"expected no change with an independent pin rejection: {unchanged}")
    _, missing = preview(allowed, "0" * 40, "itoa@1.0.18", "unavailable")
    if missing["baseline"] != "unavailable" or missing["evaluator"] != "skipped":
        raise SystemExit("preview requires the exact available baseline before evaluator setup")

    audit_only, _ = write_fixture(root, "preview-audit-only", 0, git, env, setup["release"])
    for folder in (audit_only, audit_only.with_name(audit_only.name + "-approved")):
        policy = folder / "barbican.toml"
        policy.write_text(policy.read_text(encoding="utf-8").replace('lockfile_scanner = "both"', 'lockfile_scanner = "cargo-audit"')
                          + '\n[delegates.cargo_deny]\nchecks = ["bans", "sources", "licenses"]\n', encoding="utf-8")
    write_dependency(audit_only, "1.0.17")
    audit_home = root / "audit-only-home"
    shutil.copytree(setup["cargo_home"] / "advisory-db", audit_home / "advisory-db")
    _, stages = preview(audit_only, commit(audit_only), "itoa@1.0.18", "passed", advisory_home=audit_home)
    if stages["audit"] != "passed" or (audit_home / "advisory-dbs").exists():
        raise SystemExit("preview unexpectedly required a cargo-deny advisory database")

    young, _ = write_fixture(root, "preview-young", 99_999, git, env, setup["release"])
    manifest = young / "Cargo.toml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('itoa = "^1.0.17"', 'cc = "1.2"'), encoding="utf-8")
    (young / "Cargo.lock").write_text("""version = 4

[[package]]
name = "cc"
version = "1.2.30"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deec109607ca693028562ed836a5f1c4b8bd77755c4e132fc5ce11b0b6211ae7"
dependencies = ["shlex"]

[[package]]
name = "comparison-fixture"
version = "0.1.0"
dependencies = ["cc"]

[[package]]
name = "shlex"
version = "1.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0fda2ff0d084019ba4d7c6f371c95d8fd75ce3524c3cb8fb653a3023f6323e64"
""", encoding="utf-8")
    transitive, rejected = preview(young, commit(young), "cc@1.2.62", "rejected")
    if (rejected["archives"] != "passed" or rejected["age"] != "rejected"
            or '+name = "find-msvc-tools"' not in transitive["preview"]["lockfile_diff"]):
        raise SystemExit("preview lost the required transitive change or an ordinary policy rejection")

    confined, _ = write_fixture(root, "preview-confined", 0, git, env, setup["release"])
    config = "[net]\noffline = true\n"
    for path in [confined, confined.with_name(confined.name + "-approved")]:
        (path / ".cargo/config.toml").write_text(config, encoding="utf-8")
    _, refused = preview(confined, commit(confined), "itoa@1.0.18", "unavailable")
    if refused["policy"] != "passed" or refused["evaluator"] != "unavailable" or refused["resolution"] != "skipped":
        raise SystemExit("preview accepted an unsupported Cargo configuration")

    locked = confined / "Cargo.lock"
    locked.write_text(locked.read_text(encoding="utf-8").replace('dependencies = ["itoa"]', 'dependencies = ["itoa 1.0.18"]'), encoding="utf-8")
    with locked.open("a", encoding="utf-8") as stream:
        stream.write(f'\n[[package]]\nname = "itoa"\nversion = "1.0.17"\n'
                     'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                     f'checksum = "{CRATES["1.0.17"]}"\n')
    duplicate = commit(confined)
    _, refused = preview(confined, duplicate, "itoa@1.0.18", "unavailable")
    if refused["resolution"] != "unavailable" or refused["evaluator"] != "skipped":
        raise SystemExit(f"preview did not refuse an ambiguous locked version before evaluator setup: {refused}")
    selected, refused = preview(confined, duplicate, "itoa@1.0.18", "unavailable", "--from", "1.0.17")
    if selected["preview"]["selected_from"] != "itoa@1.0.17" or refused["evaluator"] != "unavailable":
        raise SystemExit("--from did not select the exact prior locked version")

    with (confined / "Cargo.toml").open("a", encoding="utf-8") as stream:
        stream.write('external = { path = "../outside" }\n')
    _, refused = preview(confined, commit(confined), "itoa@1.0.18", "unavailable")
    if refused["root"] != "unavailable" or refused["evaluator"] != "skipped":
        raise SystemExit("preview accepted an out-of-tree manifest path")
    print("Native update-preview qualification: PASS")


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

    release = os.environ.get("BARBICAN_TEST_EVALUATOR_RELEASE", "1.95.0")
    rows = json.loads((ROOT / "crates/cargo-barbican/src/native_rust_evaluators.json").read_text())
    row = next((row for row in rows if row["release"] == release), None)
    if row is None:
        raise SystemExit(f"unlisted fixture evaluator {release}")
    selected = os.environ.get("BARBICAN_TEST_EVALUATOR_BIN")
    if selected:
        toolchain = Path(selected)
        if not toolchain.is_absolute():
            raise SystemExit("fixture evaluator bin directory must be absolute")
    else:
        toolchain = Path(run(["rustup", "which", "--toolchain", release, "cargo"],
                             ROOT, capture=True).strip()).parent
    cargo = toolchain / "cargo"
    for name in ("cargo", "rustc", "rustdoc"):
        observed = run([toolchain / name, "-vV"], ROOT, capture=True)
        commit = row["cargo_commit" if name == "cargo" else "rustc_commit"]
        if not {f"release: {release}", f"host: {host}", f"commit-hash: {commit}"} <= set(observed.splitlines()):
            raise SystemExit(f"unexpected {name} identity: {observed}")
        print(observed, flush=True)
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
        allowed, allowed_base = write_fixture(root, "allowed", 0, git, env, release)
        young, young_base = write_fixture(root, "young", 99_999, git, env, release)
        unqualified, unqualified_base = write_fixture(root, "unqualified", 0, git, env, "1.97.0")
        run([cargo, "fetch", "--locked", "--manifest-path", allowed / "Cargo.toml"], root, env)
        run([deny, "--manifest-path", allowed / "Cargo.toml", "fetch", "db"], root, env)
        run([audit, "audit", "--file", allowed / "Cargo.lock", "--db", cargo_home / "advisory-db"], root, env)
        install, identities = prepare_installation(root, binary, version, host)
        adapter = root / "adapter"
        adapter.write_text(ADAPTER, encoding="utf-8")
        adapter.chmod(0o700)
        variables = {"installer": ROOT / "scripts/install-barbican.sh", "git": git,
                     "toolchain": toolchain, "cargo_home": cargo_home, "deny": deny,
                     "audit": audit, "python": sys.executable, "host": host, "release": release, **identities}
        preview_root = root / "update-preview"
        preview_root.mkdir(mode=0o700)
        check_update_preview(install / "bin/cargo-barbican", preview_root, env, variables)
        (root / "setup").write_text("".join(f"{name}={shlex.quote(str(value))}\n"
                                            for name, value in variables.items()), encoding="utf-8")
        adapter_environment = {**env, "BARBICAN_TEST_INSTALL_DIR": str(install),
                               "BARBICAN_TEST_EXPECTED_VERSION": version}
        check_unsupported_registry(adapter, allowed, allowed_base, adapter_environment)
        check_policy_mismatch(adapter, allowed, allowed_base, adapter_environment)
        check_required_compiler_admission(adapter, allowed, allowed_base, adapter_environment)
        check_unqualified_pin(adapter, unqualified, unqualified_base, adapter_environment)
        check_unsupported_configuration(adapter, young, young_base, adapter_environment,
                                        "[net]\noffline = true\n")
        if release.startswith("1.100."):
            check_unsupported_configuration(adapter, young, young_base, adapter_environment,
                                            '[registry]\nglobal-min-publish-age = "7 days"\n')
        check_unavailable_ioc(adapter, allowed, allowed_base, adapter_environment)
        run([sys.executable, "-B", ROOT / "scripts/verify-comparison-consumer.py", "--adapter", adapter,
             "--install-dir", install, "--version", version, "--check-cancellation",
             "--allowed-workspace", allowed, "--allowed-base", allowed_base,
             "--young-workspace", young, "--young-base", young_base], root, env)
        # A missing installation stays unadmitted after the allowed fixture passes.
        missing = "cargo-tool:installed-binding:v1:" + "a" * 64
        selector = root / "fixture-tool"
        selector.write_text("inert fixture output\n", encoding="utf-8")
        selector.chmod(0o500)
        admission_env = {k: v for k, v in env.items() if k != "RUSTC"}
        absent = subprocess.run([binary, "--repo", allowed, "--data-dir", root / "data",
                                 "--cache-dir", root / "cache", "tool", "admission-check", missing,
                                 "--bin", "fixture-tool", "--executable", selector,
                                 "--cached-admission", "--cache-reason", "Fixture checks an absent installation"],
                                cwd=allowed, env=admission_env, capture_output=True)
        binding_path = "cargo-tools/v1/records/installed-binding/" + "a" * 64 + ".json"
        if absent.returncode != 1 or f"read local record {binding_path}".encode() not in absent.stdout:
            raise SystemExit(f"expected an unadmitted installation refusal: {absent.stdout!r} {absent.stderr!r}")
        stages = run_fixture_adapter(adapter, allowed, allowed_base, adapter_environment, "passed", ioc=True)
        if stages.get("ioc") != "passed":
            raise SystemExit("explicit IOC must pass on the clean exact-source fixture")
    print(f"Native comparison qualification: PASS ({release} {host})")


if __name__ == "__main__":
    main()
