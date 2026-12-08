#!/bin/sh
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
cd "$REPO_ROOT"
sh scripts/check_vendored_source.sh

# The ordinary suite remains offline. This required native journey deliberately
# fetches current advisory data and exercises the installed reviewed scanners.
work=$(mktemp -d)
tool_policy_log="$work/output"
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
builder=$(rustup which --toolchain 1.95.0 cargo)
RUSTC="${builder%/*}/rustc" RUSTDOC="${builder%/*}/rustdoc" \
  "$builder" test --no-run --release --locked -p cargo-barbican --lib \
  --message-format=json-render-diagnostics > "$work/artifacts.jsonl"
test_binary=$(python3 -I -B - "$work/artifacts.jsonl" <<'PYTHON'
import json
from pathlib import Path
import sys

artifacts = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
tests = [a["executable"] for a in artifacts if a["reason"] == "compiler-artifact"
         and a.get("executable") and a["target"]["kind"] == ["lib"] and a["profile"]["test"]]
if len(tests) != 1:
    raise SystemExit("expected one checker library test executable")
print(tests[0])
PYTHON
)
mkdir "$work/cargo-home"
export CARGO_HOME="$work/cargo-home"
run_native_test() {
  if BARBICAN_TOOL_POLICY_NATIVE=1 BARBICAN_TOOL_APPLY_NATIVE=1 \
    "$test_binary" "$1" --exact "${2:---ignored}" --nocapture > "$tool_policy_log" 2>&1; then
    cat "$tool_policy_log"
  else
    cat "$tool_policy_log" >&2
    exit 1
  fi
  if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;' "$tool_policy_log"; then
    printf >&2 '%s\n' "verify-cargo-tools: expected required native journey to execute: $1"
    exit 1
  fi
}

run_native_test tool_intake::policy::tests::native_policy_scanners_preserve_review_identity_and_reject_root_license
run_native_test tool_intake::policy::native_tests::native_policy_matrix_preserves_sources_closure_advisories_and_refuses_bad_coverage
run_native_test tool_intake::apply_tests::lifecycle::native_application_owners_accept_install_check_admit_and_retain_failure_effects

run_native_test tool_intake::graph::tests::native_production_graph_matches_rustc_resolver2 --include-ignored
run_native_test tool_intake::graph::tests::native_production_graph_matches_rustc_resolver3_edition2024 --include-ignored
run_native_test tool_intake::apply_tests::real_native_reviewed_two_bin_publication_matches_artifacts_and_survives_stage_deletion --include-ignored
run_native_test tool_intake::consumer::tests::actual_first_path_cargo_must_match_trusted_native_bytes_without_execution --include-ignored
