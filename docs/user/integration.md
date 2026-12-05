# Integration

How a consumer repo adopts cargo-barbican.

> The core Rust reviewed-target flow now exists end-to-end.


## Pin the same Barbican release locally and in CI

Use the [pinned verified installer](verified-releases.md#standalone-installer)
for both the initial installation and local `--bin-dir` activation.
Install the exact release into a version directory under a protected,
operator-owned installation root. A common root is
`$HOME/.local/barbican`. The directory for a release is
`<install-root>/<version>`. Use a fresh root when migrating an existing
install that predates installation evidence.

Run the trusted installed checker with
`self init --barbican-version <version>` to create `barbican-version`.
Commit the pin with the reviewed integration. The file contains one stable
`N.N.N` version followed by a newline. With an opt-in pin, `self init --ci github`
generates ordinary CI that reads that exact pin. `policy init` remains
compatible with older integrations.

For a repository that already has a runner such as `./check`, put this
activation at the start of that runner, from the workspace root. Configure
`BARBICAN_INSTALLER` once in trusted local setup as the absolute path to the
reviewed installer. Set `BARBICAN_INSTALL_ROOT` when using a custom install root.

```sh
: "${BARBICAN_INSTALLER:?set the absolute path to the reviewed installer}"
case "$BARBICAN_INSTALLER" in /*) ;; *) exit 1 ;; esac
barbican_bin=$(PATH=/usr/bin:/bin /bin/sh "$BARBICAN_INSTALLER" --bin-dir \
  barbican-version "${BARBICAN_INSTALL_ROOT:-$HOME/.local/barbican}") || exit 1
export PATH="$barbican_bin:$PATH"
hash -r
test "$(command -v cargo-barbican)" = "$barbican_bin/cargo-barbican" || exit 1
```

Every step can now invoke `cargo-barbican` by name. `--bin-dir` is local and
read-only. It checks trusted installation evidence and hashes the installed
bytes before returning a directory. Setup must succeed before the runner
dispatches its Barbican steps. The GitHub setup action verifies installation
and exports its exact `bin-dir` and `executable`. In an existing CI job, give
the action the checkout-root pin directly and check that the plain command
resolves to its returned path before running the checks.

```yaml
- uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
  id: barbican
  with:
    version-file: barbican-version
```

Run `cargo-barbican self status` for installation and integration diagnostics.
Then observe the normal runner locally and in CI to confirm that both reach
the pinned executable. An independently trusted workflow that checks an
untrusted candidate supplies the effective pin from reviewed authority using
`--approved-barbican-pin /absolute/approved/barbican-version`. Keep actual
checker dispatch under that workflow's authority. Ordinary CI that the
candidate can edit provides local/CI version parity for reviewed code.

Use `cargo-barbican self upgrade <version>` to fetch, verify and install an
explicitly reviewed release, then update the repo pin. Put an independently
reviewed `gh` with protected ownership and permissions on your setup PATH when
your existing `gh` is installed under a shared writable directory. The next runner
invocation activates the new version in its own PATH. Review the pin diff as
part of the upgrade and qualify the proposed version separately when the
gate still uses an older approved pin.
If the active checker predates `self upgrade`, follow the
[manual migration path](verified-releases.md#upgrading-from-an-older-release).


## Prerequisites

The default checker setup is the [verified exact-release installer](verified-releases.md)
or its thin pinned GitHub action. Supply a trusted compatible `gh` (first tested
baseline 2.100.0), read-only auth, network access and ordinary Unix utilities.
No compiler/Python/jq is needed to install/start the checker. Core binary hosts
are macOS15+ ARM64 and GNU Linux x86-64 glibc2.35+ with libgcc_s.so.1.

```yaml
- uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
  id: barbican
  with:
    version: 0.48.0
```

Use job `permissions: contents: read` and the exact `executable` output.
Compiler/scanner provisioning remains separate. Cargo-scoped commands need
already trusted rustup-managed `cargo`, `rustc` and `rustdoc` on PATH; select the
consumer's exact accepted compiler independently. An explicit source installation
(`cargo +1.95.0 install --git ... --locked`) compiles the locked graph with
the already trusted stable compiler and requires build time and disk. Setup never falls back to that route.

For admission-enabled CI, provision Barbican with an already trusted compiler
and use the [maintainer-dispatched bootstrap](ci.md#maintainer-dispatched-admission)
before installing or launching the candidate compiler. Its reviewed provider
and protected-input comparison establish that earlier boundary; the ordinary
install instructions here do not establish candidate admission.

Review the release, source, build options and install identity of each tool,
including Barbican itself, before installing it. Tool-install records are
separate from graph-family records. First-principles review is the default;
inherit only matching, explicitly trusted prior evidence.

Once a trusted checker and its required evaluators are available, use the
[Cargo-tool lifecycle](cargo-tools.md) for new scanner/tool versions and Barbican
self-updates. It reviews exact sources and the real install graph before native
build code runs, then checks all published outputs and actual consumer selection.
It cannot bootstrap trust by first installing the candidate scanner or checker;
the initial trusted-tool bootstrap remains a separate explicit review.

Install only what `[delegates]` in `barbican.toml` selects. For the default
cargo-deny scanner/checks:

```bash
cargo install --locked cargo-deny@0.19.6
```

When cargo-audit is selected as scanner (or both scanners are selected):

```bash
cargo install --locked cargo-audit@0.22.1
```

Cargo-deny remains required for its configured check groups even when
cargo-audit supplies the lockfile advisory scan.
These are this release's reviewed examples; an adopter owns its tool trust
choices. Optional nextest has its own setup below; the advisory hook requires
none of these scanners or a hook framework.

If a required delegate is missing from `PATH`, `cargo barbican audit` detects
this for all selected tools before the first scan and fails closed, naming the tool and the exact install
command — for example `FAIL cargo-deny: not found on PATH; install with
cargo install --locked cargo-deny@0.19.6` — then exits non-zero rather than silently
skipping the check. `cargo-audit` is only required when it is the configured
lockfile scanner, so a `cargo-deny`-only setup does not force it to be
installed. If a delegate is installed but its run fails, `audit` surfaces the
delegate's exit status and a stderr excerpt instead of a confusing JSON-parse
error.

## Optional nextest runner

To use process-isolated tests, first review and install the consumer's exact
cargo-nextest version, then set both `[verify] test_runner = "nextest"` and
`nextest_version` in `barbican.toml`. Keep the tool's install feature set in
its review record and bootstrap. Barbican's dated CI/fixture example uses
minimal features:

```bash
cargo install --locked --no-default-features cargo-nextest@0.9.146
```

The [current qualification](../dependency-reviews/2026-11-08-nextest-qualification.md)
is limited to version/ordinary-run proof, with the review deadline recorded
there. The shared [`verify-nextest.sh`](../../scripts/verify-nextest.sh) script
sets `NEXTEST_USER_CONFIG_FILE=none` and `NEXTEST_EXPERIMENTAL_RECORD=0` before
the first probe and throughout its fixtures. This CI acceptance does not
approve unrestricted consumer use. Product `verify` does not set those
environment controls; consumers own review of their runner and native
configuration.

`verify` checks the selected nextest installation and exact version after
trusted toolchain conformance and reviewed pins, before its locked build.
Missing or mismatched tools fail with install guidance. A version check does
not prove binary provenance. Gate-time verification never
installs or updates tools. Check custom-harness compatibility, shared resources
and default-member doctest policy before switching. See
[configuration](configuration.md#verify) for the mixed-doctest restriction.
Generated scaffolds retain cargo-test; add the reviewed nextest bootstrap to an
existing CI workflow explicitly when opting in.

## Policy checks without build/test

Run fresh policy independently of expensive Rust execution:

```bash
cargo barbican gatehouse policy-check
```

This checks toolchain conformance, direct inventory coverage, audit and strict
reviewed pins, including completed records and exact Git identities. It requires
an active reviewed family, even where standalone `pin check` would skip. Valid
selected-runner configuration still applies, but this route does not require
nextest installed. Actual `verify` still checks and executes its selected runner.

A consumer may then run `cargo barbican verify`, or reuse independently valid
locked verification results. That reuse must bind Rust sources, resources and
fixtures, toolchain, dependencies, configuration and the pinned Barbican binary.
Policy PASS does not certify cached artefacts. Rerun policy for current advisory
and exception decisions; no stored PASS or cache protocol is supplied here.
Scratch, tool caches and advisory databases may update; workspace manifests,
lockfile and review policy remain unchanged. This is not an executable sandbox.

`gatehouse pre-release` remains the full release gate and generated CI default.
See [the command contract](../functional/cli.md) for exact scope and tokens.

## Custom comparison runner

For a runner that needs a machine-readable dependency comparison before any
build decision, see the [dedicated comparison workflow](comparison.md). The
opt-in GitHub controller takes the same protected inputs and records evidence
on a maintainer-selected ref. The recipe below describes the ordinary
integration with separate commands. [Protected comparison setup](ci.md#maintainer-dispatched-comparison)

Provision scanners before checking out the candidate, or in a separate trusted
setup job. In a protected working directory use an independently reviewed host
compiler, Cargo configuration and Cargo home. For the generated two-scanner
configuration, install the reviewed versions into a fresh protected tools root.
Adapt the scanner list to your configured delegates.

```sh
set -eu
cargo install --locked --root "$SCANNER_ROOT" cargo-deny@0.19.6
cargo install --locked --root "$SCANNER_ROOT" cargo-audit@0.22.1
```

Run the following Bash block from the workspace root in the normal comparison
job. Supply the reviewed installer and installation root from operator setup,
an absolute protected scanner directory and trusted compiler tools on PATH.
Supply the full comparison commit from the event or maintainer and fetch its
history. This example uses the repository pin for ordinary reviewed code.
For independently governed candidates use the admission controller's protected
pin, verified provider and fresh admission steps instead.

```bash
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM
case "$BARBICAN_INSTALLER" in /*) ;; *) exit 2 ;; esac
case "$SCANNER_ROOT" in /*) ;; *) exit 2 ;; esac
bin=$(PATH=/usr/bin:/bin /bin/sh "$BARBICAN_INSTALLER" --bin-dir barbican-version "$BARBICAN_INSTALL_ROOT")
checker="$bin/cargo-barbican"
export PATH="$SCANNER_ROOT/bin:$PATH"
for scanner in cargo-deny cargo-audit; do
  test "$(command -v "$scanner")" = "$SCANNER_ROOT/bin/$scanner"
done
printf 'Running verified Barbican: %s\n' "$checker"
"$checker" toolchain check
cargo fetch --locked
[[ "$BASE_SHA" =~ ^[0-9a-f]{40}$ ]]
git cat-file -e "$BASE_SHA^{commit}"
status=0
record_failure() {
  case "$1" in 130|143) exit "$1" ;; esac
  status=$1
}
"$checker" gatehouse policy-check || record_failure "$?"
"$checker" age-lock --base-ref "$BASE_SHA" || record_failure "$?"
if (( status == 0 )); then
  "$checker" verify || record_failure "$?"
fi
"$checker" toolchain check
"$checker" assess --base-ref "$BASE_SHA" || record_failure "$?"
exit "$status"
```

The log records the exact executable used by the gate. A missing base stops
the run. A normal policy, age or build rejection keeps the result red and
still permits assessment after a fresh conformance check.

## Consumer flow

Follow [Adoption](adoption.md) for the ordered new/existing project journey.
Install this release using its immutable identity:

```bash
cargo +1.95.0 install --locked --git https://github.com/Rob-Morris/cargo-barbican --tag v0.48.0 cargo-barbican
```

Init preserves regular policy/process/template files and completed records.
Optional hook copying and CI generation remain separate choices. See
[CI](ci.md) for activation, required checks and scheduled audit.

## Manual template adoption

From any consumer repository, obtain the source matching the installed
release into a scratch area. This does not assume an upstream checkout:

```sh
barbican_source=$(mktemp -d)
git clone --depth 1 --branch v0.48.0 \
  https://github.com/Rob-Morris/cargo-barbican "$barbican_source/upstream"
# Review templates in "$barbican_source/upstream/templates" before copying.
```

Create the missing files only: `barbican.toml`, `deny.toml`,
`reviewed-targets.toml`, `docs/dependency-reviews/README.md`, and
`docs/dependency-reviews/record-template.md` from the corresponding template
paths. Use exclusive creation (for example shell `set -C` plus redirection)
for an absent destination. Compare any existing files and merge desired changes
manually. Never copy over local policy, completed records or custom process.
The shipped deny template includes `[advisories]`; Barbican forces disclosure
and neutralises native ignores at runtime. Choose `rust-toolchain.toml`
explicitly; templates cannot decide a compiler for the consumer.

The independent [manual hook recipe](ci.md#pre-commit-hook) uses this same
matching-tag scratch checkout. Remove the scratch directory after reviewing
and copying desired files.

## Versioning and re-sync

Every shipped template carries `Synced from cargo-barbican v0.48.0` provenance.
The process README and record template are consumer-owned and may be tailored.
On upgrade, install the reviewed immutable release, obtain its templates in a
scratch checkout as above, and review diffs before merging desired changes.
Rerun init to add missing outputs; it preserves existing regular files and
modes, so presence is not a claim of completeness or current upstream parity.
Update the tool-install review with the actual version/build decision. Existing
completed dependency reviews are not invalidated by a template upgrade.

Generated documentation references use the compiled package version's tag.
They are navigation, not binary attestation. An unpublished ordinary-version
candidate may have no tag yet: use those paths in its matching local source
checkout. A prerelease prints a labelled development/main link which may
differ from the build. There is no runtime URL probe or silent fallback, and
release install/CI pins remain immutable.

## Exact Git sources

Exact reviewed Git dependencies use the existing `pin add` / `pin check`,
inventory, audit and verification workflow. See the
[Git source guide](git-sources.md) for the tagged policy
schema, full-commit requirement, per-package review, source-bound allowances,
manual intake and advisory/build-input limitations. Registry age/advisory
exceptions never authorise Git targets; cargo-deny permission remains separate.


### Migrating PR evidence after gate failure

Upgrade to v0.33.0 or later before adding `toolchain check` to a consumer workflow.
Generate the intended workflow in a disposable consumer directory, or use
the legacy non-admission `policy init --ci github`'s existing-file refusal/reprint;
it never overwrites your workflow. Review the complete gate job in [CI](ci.md), preserving custom
steps, reviewed pins, permissions and the separate scheduled audit.

Replace the old combined `Age-lock and assess` step with both independent steps
and their complete readiness predicates. Check the exact base and enforce age-lock
before the build-capable gate. Recheck conformance before independent assessment
after a normal rejection. Preserve setup IDs and the outcome summary. Copying only
`!cancelled()` is insufficient: it would allow evidence after unusable setup or
rejected executable controls. Keep the authoritative gate and every evidence
command blocking. Branch protection remains operator-owned.
