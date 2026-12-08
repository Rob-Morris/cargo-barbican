# Continuous Integration

How to wire `cargo barbican` gates into GitHub Actions. This is a worked
example, not the only valid layout — adapt it to your existing workflow files.

See [commands.md](commands.md#glossary) for term definitions (gate, family,
reviewed target, and so on) used below.

For repositories opting into Rust toolchain admission, use the
[maintainer-dispatched admission workflow](#maintainer-dispatched-admission).
It starts with independently trusted prerequisites and approved review inputs,
then establishes fresh local acceptance before installing or probing the target.
The ordinary workflow installs Rust before conformance checks, after verified
checker setup. Native admission has a narrower qualified host/evaluator
matrix than the existing general gate.

For a pre-build assessment of an exact PR head and base, use the opt-in
[maintainer-dispatched comparison](#maintainer-dispatched-comparison).

## Why pull-request and scheduled runs differ

`cargo barbican pin check` evaluates checked-in reviewed-target policy.
`cargo barbican verify` additionally proves that the active Rust toolchain conforms
to the checked-in exact toolchain pin and runs locked build/test execution.
Run both on every pull request; use clean, reproducible runners so the machine
toolchain facts do not drift around the repo policy.

`cargo barbican audit` is not deterministic in that sense. Its verdict also
depends on the advisory landscape at the moment it runs — a new RustSec
advisory against an already-merged dependency can flip `audit` from PASS to
FAIL with no repo change at all. Running `audit` only on pull requests misses
advisories published after merge. Run it on every pull request **and** on a
schedule (nightly is a reasonable default) so newly published advisories
against crates already in the lockfile are caught even when nobody opens a
PR.

## Prerequisites

New ordinary workflows use the exact verified checker download. Supply trusted
compatible gh and its built-in read-only token; the action needs no PAT, OIDC,
write token, Rust compiler or persistent checker-build cache:

```yaml
permissions:
  contents: read
steps:
  - id: barbican
    uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
    with:
      version: 0.50.0
```

Use the exact `steps.barbican.outputs.executable` for checker commands. Pin and
provision scanners and the already accepted compiler separately. Source setup
remains an explicit alternative. Use the already trusted stable Rust 1.95.0
compiler:

```sh
cargo +1.95.0 install --locked --git https://github.com/Rob-Morris/cargo-barbican --tag v0.50.0
cargo install --locked cargo-deny@0.19.6 cargo-audit@0.22.1
```

For an existing job, update its exact release input or pass
`version-file: barbican-version` to the reviewed setup action above. Review
the setup action SHA separately. See the
[migration instructions](verified-releases.md#upgrading-from-an-older-release).

See [integration.md](integration.md#prerequisites) for the review-then-pin
rationale for `cargo-deny` and `cargo-audit`, and what it looks like when
`audit` cannot find them.

## Generating the workflow

The fastest way to get a working gate is to let cargo-barbican emit it:

```bash
cargo barbican self init --toolchain 1.95.0 --ci github
```

This writes `.github/workflows/barbican.yml` — a single fail-closed gate job
that runs on pull requests and pushes to `main` on Ubuntu24.04, sets up the
checker through its pinned verified-download action, installs separate reviewed
scanner delegates with `--locked`, pins actions by full commit SHA, and fetches
the locked dependency graph for all targets so frozen Cargo metadata can inspect
the whole graph. On a pull request, `age-lock` must pass against the exact PR
base before `gatehouse pre-release` can compile or test workspace code. `assess`
uses the same base after a normal age or gate rejection, provided setup and
fresh toolchain conformance succeed. The PR summary reports each outcome and
explains unavailable evidence. Failures keep the job red and recognised
cancellation stops further evidence. When the workflow file already exists,
init prints the intended contents so you can reconcile the difference by hand.

Configure required CI status checks, branch protection and policy/workflow
review separately; the generated file alone cannot prevent bypass.

Choose the exact channel for the consumer repo; `1.95.0` is only an example.
If a valid exact `rust-toolchain.toml` already exists, omit `--toolchain`.
Workflow generation is blocked while the pin is absent or invalid. At runtime,
Gatehouse requires `rustup`, Cargo, rustc, and rustdoc on `PATH` and checks
their conformance before inventory, audit, build, or test work begins.

The generated workflow deliberately has no scheduled job. `audit`'s verdict can
change with no repo change (see above), so add a nightly `audit` run as shown in
the worked example below. Everything else in the worked example mirrors the
generated gate; treat it as the version to adapt when your repo already has
workflow files.

A generated workflow for a declared `barbican-version` uses that pin. An
admission-enabled provider for this route must vendor the reviewed installer
with installation evidence at `vendor/install-barbican.sh` and produce the
verified version root at `$tools_root/barbican`. Provision the exact release
approved by the protected checkout. The generated controller checks the
installation before invoking that checker and supplies the approved pin to
the gates. The existing provider route remains available for unpinned repos.

## Maintainer-dispatched comparison

Use this profile to collect pre-build evidence for an exact PR head and base.
A trusted maintainer chooses the controller, provider and approved policy
before evaluating candidate files. The run belongs to the controller ref.
Automatic required checks on the PR head and control of other workflows
require separate platform integration.

From a trusted workspace root, use the direct, independently verified binary.
Run `toolchain evaluator-versions` with the exact verified checker selected
for CI. If the generator is a different Barbican binary, check its
eligibility too. The approved repository pin and provider's trusted Cargo,
rustc and rustdoc must all select the same eligible release. The published
Barbican v0.48.0 requires Rust 1.95.0 for comparison and has no version-list
command.

```sh
"$BARBICAN" self init --ci github --ci-comparison /reviewed/comparison.json
```

The generator writes `.github/workflows/barbican-comparison.yml`. Review it
before activating it. An existing file at that path blocks generation and the
command prints the proposed workflow for manual reconciliation. Existing
ordinary and compiler-admission workflows stay under the consumer's control.
The generator refuses required compiler admission. Installed-tool policy can
accompany dependency comparison. After comparison passes, consumers must run
an independent `tool admission-check` before invoking each governed tool.

The configuration has the following shape. Replace every example identity
with independently reviewed values. The digest covers the actual native
checker executable for the selected host. This profile requires v0.48.0
or a later release that supports `gatehouse compare` for repositories without
installed-tool governance. Versions through v0.49.1 refuse tool governance in
both the generator and checker. For a governed repository, select a newer
generator and a verified checker that reports `coverage.installed_tool_admission`.
Independently verify
the chosen version and approve its exact digest before enabling the profile.

```json
{
  "schema_version": 1,
  "controller_tag": "barbican-compare-v1",
  "provider_repository": "example/trusted-tools",
  "provider_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "approved_repository": "example/approved-policy",
  "approved_revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "runner": "macos-26",
  "checker_version": "1.2.3",
  "checker_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "ioc": false
}
```

Select `macos-26` for macOS ARM64 or `ubuntu-24.04` for Linux x86-64.
Use a fresh hosted runner with trusted Python 3.11 or newer on PATH. The
controller reads the approved Rust pin with Python's standard TOML parser.
Source repositories must be readable with the
dispatch job's read-only repository token. A public provider can serve private
consumers. Cross-repository private access needs separate operator setup
outside this profile.

**Provider contract.** At the pinned provider commit, the regular file
`provision-comparison.sh` receives one argument, a new private directory.
It runs from the provider checkout before the approved and candidate
checkouts. Provision the following physical paths within that directory,
using only the provider's reviewed tool identities and source snapshots.

| Path | Provider responsibility |
| --- | --- |
| `bin/cargo-barbican` | Install and independently verify the exact compare-capable checker. For a binary release, use the reviewed installer and its offline identity check. The controller checks the approved executable SHA-256 before launch. |
| `bin/git` | Supply a reviewed native Git supporting `--no-replace-objects`, `--no-lazy-fetch` and literal object resolution. |
| `rust/` | Supply the native Rust distribution for the exact approved repository pin including physical Cargo, rustc and rustdoc binaries in `rust/bin` and matching sysroot libraries. |
| `bin/cargo-deny`, optional `bin/cargo-audit` | Provision reviewed cargo-deny 0.19.6 and, when approved policy requires it, cargo-audit 0.22.1. |
| `cargo-home/` | Supply a protected Cargo home with the required locked inputs and advisory databases, including the approved database revision and freshness. Frozen metadata and offline scanner evaluation refuse missing cache inputs. |
| `data/`, `cache/` | Independent private IOC stores when IOC is enabled. The checker may create missing stores. Use the approved cache and source custody rules for the exact locked external sources. |

Place the complete approved policy and its referenced records at the root of
the pinned approval checkout. Where the consumer has a `barbican-version`
file, include the matching approved pin. The protected profile always checks
its own checker version and digest. Set `ioc` in the reviewed profile. A
value of `true` requires a passing `ioc` stage and blocks on unavailable
coverage or an unreviewed finding. Changing a dispatch input cannot turn
this requirement off.

**Dispatch.** Review the generated workflow, its action pins, and the provider
and approval revisions. Ensure the workflow exists on the default branch.
Create the reviewed controller tag at its exact commit and enforce tag
creation, update and deletion restrictions externally. Limit dispatch to
trusted maintainers. Verify the PR head and intended comparison base directly
against the forge, and check that both Git objects will be available in the
candidate checkout. Dispatch from the reviewed, protected immutable tag.

```sh
gh workflow run barbican-comparison.yml --ref barbican-compare-v1 \
  -f candidate_sha="$VERIFIED_PR_HEAD" -f base_sha="$VERIFIED_PR_BASE"
```

The controller checks the exact checkout heads, clean worktrees, local base
object and checker digest before and after a successful comparison. It
requires native exit zero and a single passing schema 1 report with the
expected baseline, checker, evaluator, stage coverage and IOC choice. It
retains checker output for diagnosis. A failure, missing evidence or
cancellation stops any handoff.

**Build handoff.** The separately protected isolated runner must obtain fresh
authority for the same candidate, base, policy revision, provider and
checker/evaluator identities. Run the comparison immediately before the
isolated build, or establish equivalent trusted custody across the handoff.
Require both native success and matching complete evidence. Recheck the
current PR head and intended base before acting on them. Separately approve
workspace code, feature and target selection, the test runner and other
inputs outside comparison coverage. Apply the runner's isolation to the
first execution. Downloading a diagnostic artifact cannot grant build
authority. Qualify the actual consumer runner on each intended host before
using it for execution. [Comparison setup and runner conformance](comparison.md)

## Maintainer-dispatched admission

With `[toolchain].require_admission = true`, `policy init --ci github`
refuses to emit the legacy install-first workflow. Supply a strict JSON
bootstrap configuration to generate `.github/workflows/barbican-admission.yml`:

```sh
cargo-barbican policy init --ci github --ci-bootstrap ci-bootstrap.json
```

Use the already trusted direct Barbican executable. Existing workflow files
are preserved; a conflicting admission workflow is printed for manual
reconciliation. Generation does not approve inputs, provision tools, configure
GitHub protections or activate a compiler pin.
Review and disable or migrate any existing install-first workflows when
adopting pre-execution admission; generating this separate file does not
change their behaviour.

Admission-enabled `--ci` and explicit `--ci-bootstrap` resolve governance
statically before Cargo workspace discovery or compiler probes. Run at the
actual governance root, or supply `--repo <root>`; ambiguous nested roots and
malformed governance refuse before Cargo. Legacy non-admission generation
retains its ordinary workspace discovery.
Relative bootstrap configuration paths resolve from the selected governance root.

The configuration has exactly these fields. Replace the example identities
with reviewed immutable commits and the completed review ID:

```json
{
  "schema_version": 1,
  "controller_tag": "barbican-ci-v1",
  "provider_repository": "your-owner/your-repository",
  "provider_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "provider_script": "ci/provision-barbican.sh",
  "approved_repository": "your-owner/your-repository",
  "approved_revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "review_id": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
}
```

The provider is an existing maintainer-controlled prerequisite script at the
exact configured commit. It receives one fresh destination directory and
must populate its `bin/` with trusted `cargo-barbican`, the exact qualified
`rustup`, Rustup's `cargo`/`rustc`/`rustdoc` launchers, and reviewed
`cargo-deny`/`cargo-audit` delegates. Provision an exact reviewed nextest too
if the consumer selects it. The script and all its downloads/build inputs
need independent review before approving the controller. It may compile an
already-reviewed Barbican using an already-trusted host compiler, or supply
an independently trusted existing binary. It must not install or probe the
candidate compiler. Once its signed public release completes acceptance, the
[verified binary installer](verified-releases.md#consumer-owned-admission-provider)
can supply the checker portion without compiling it. The provider still owns
all remaining trusted prerequisites; setup does not install them.

The three Rustup launchers must select the newly admitted private toolchain;
do not supply fixed Cargo/rustc/rustdoc binaries from the bootstrap compiler.
Candidate-stage shells remove an inherited `RUSTUP_TOOLCHAIN` override, use
the fresh private Rustup home, and check actual conformance before fetching
dependencies. A wrong-version launcher fails that check.

The generated controller checks out and runs that provider before checking
out the candidate. The separate approved checkout supplies a complete
governance root: exact pin, admission-enabled toolchain policy, selected
`rust.toolchains` entry, completed review, evidence, original distribution
manifest/signature/certificate, and every referenced source and exception
record. The repositories may be the consumer itself; a separate repository
is not required. Cross-repository inputs must be publicly readable with the
workflow's read-only token. Do not add privileged tokens or secrets to make
private cross-repository inputs work.

Before running the workflow:

1. Review the emitted controller and its exact provider/approved-input
   revisions. Commit the workflow and ensure it also exists on the default
   branch, as required for dispatch.
2. Create the configured controller tag at that exact reviewed commit.
   Configure Active tag rules restricting creation, updates and deletion to
   the authorised maintainer set; keep the tag immutable.
3. A trusted maintainer deliberately dispatches from the approved controller
   tag, with exact candidate and comparison-base commits. Never select the
   candidate branch as the workflow's source ref.

Where available, an Active Actions execution policy restricting this workflow
to authorised maintainers and `workflow_dispatch` adds defence in depth.
It is optional: neither that policy nor its plan entitlement is a prerequisite
for this maintainer-dispatched route. The protected immutable controller tag
and the trusted maintainer's deliberate selection of it establish the approval
boundary.

For example, after replacing the commit placeholders:

```sh
gh workflow run barbican-admission.yml --ref barbican-ci-v1 \
  -f candidate_sha=<exact-candidate-commit> -f base_sha=<exact-base-commit>
```

The maintainer's reviewed tag selection and external platform protections
provide approval origin. A check inside an arbitrary PR-defined workflow
cannot authenticate itself. The generated guard catches a wrong or
unprotected selected tag, but does not inspect or certify the repository's
GitHub settings. See GitHub's [execution policy documentation](https://docs.github.com/en/enterprise-cloud@latest/actions/how-tos/administer/control-workflow-execution),
[tag rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
and [dispatch instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

The run uses qualified macOS ARM64, pinned checkout actions without retained
credentials, no referenced secrets, no privileged PR event and no restored
approval state. It creates fresh private data/cache/Cargo/Rustup roots.
`toolchain accept --approved-repo <approved-root>` first compares the
candidate's toolchain governance, exact pin and complete selected review
inputs with the protected checkout. It allows unrelated dependency review
edits. This option checks bytes and policy; the applying controller remains
responsible for authenticating the approved checkout's origin. Acceptance
occurs in the candidate's actual root, since local bindings cannot be copied
from another checkout.

Ordinary fresh-evidence requirements remain active. Changed current evidence
or an unapproved candidate refuses before installation; the generator does
not emit a cached-admission fallback. The workflow then installs through the
qualified evaluator, verifies installed correspondence and admission,
checks conformance, fetches dependencies, checks the exact base and enforces
release age before running the build-capable gate. The candidate pin stays in
place. After an ordinary age or gate failure, assessment still runs when fresh
eligibility and the explicit base are available. Failures keep the run red and
recognised workflow cancellation stops subsequent evidence. The comparative
`age-lock` and `assess` commands run from the candidate directory with the
explicit base. Toolchain authority/cache flags remain on the preceding
eligibility check and other commands that consume those stores; they are not
arguments to the dependency comparison commands. Existing generated workflows
need this invocation correction applied manually.
Shell-observed SIGINT/SIGTERM and conventional 130/143 exits also mark the
stage cancelled, block later independent evidence and keep the summary red.
This does not infer a signal sent only to a child which reports an ordinary
failure; process and hosted-run cancellation remain distinct observations.

The summary identifies controller, provider, approved inputs, review,
candidate and comparison base. A dispatch run belongs to the controller ref:
**it is not an automatic required check on the candidate SHA**, and does not
govern other repository workflows. An optional path-scoped execution policy
cannot stop a PR adding another workflow. Optional repository-wide actor/event
restrictions cover that wider boundary but also disable ordinary automatic
workflows; configure them deliberately. Automatic PR enforcement through
organisation-required workflows is a separate deployment with its own plan
and ruleset requirements.

Local tests exercise input comparison, fresh-state admission, refusal and
generated ordering. Hosted assurance also requires verifying the actual
GitHub protections and trusted provider in the consumer repository. The
[bounded hosted rehearsal](../dependency-reviews/2026-11-13-hosted-admission-rehearsal.md)
records a real positive run, controller/pin refusals and independent evidence
after a test-gate failure; consumers still need their own deployment review.

## Worked example

```yaml
# Synced from cargo-barbican v0.50.0
#
# cargo-barbican CI enforcement gate.
#
# This workflow is the real gate for what enters the dependency graph. The
# shipped client-side pre-commit hook (templates/hooks/pre-commit) runs a cheap
# subset and is advisory and skippable (git commit --no-verify). Enforce CI
# with required status checks, branch protection and review of policy/workflow
# changes configured by the repository owner. Workflow presence alone does not
# prevent bypass; keep a scheduled audit for newly published advisories too.
#
# Checker setup verifies the exact signed release before activation; scanners
# and compiler are separate reviewed prerequisites. Actions use full-SHA pins.
# Ordinary compiler installation here is not pre-execution admission; use the
# separate maintainer-dispatched workflow when admission is required.
name: barbican

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '0 0 * * *'

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

env:
  CARGO_TERM_COLOR: always

jobs:
  gate:
    if: github.event_name != 'schedule'
    name: cargo-barbican gate
    runs-on: ubuntu-24.04
    steps:
      - id: checkout
        uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6.0.3
        with:
          # Full history so age-lock and assess can diff against the PR base commit.
          fetch-depth: 0
          persist-credentials: false
      - id: barbican
        name: Set up the exact verified Barbican release
        uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
        with:
          version: 0.50.0
      - id: toolchain
        name: Install the independently reviewed Rust toolchain
        # Select this release in trusted runner setup and keep the repository pin in agreement.
        run: |
          rustup toolchain install 1.95.0 --component rustfmt --component clippy
          rustup default 1.95.0
      - uses: Swatinem/rust-cache@c19371144df3bb44fab255c43d04cbc2ab54d1c4 # v2.9.1
      - id: scanners
        name: Install the reviewed scanner delegates
        run: |
          cargo install --locked cargo-deny@0.19.6
          cargo install --locked cargo-audit@0.22.1
      - id: fetch
        name: Fetch dependencies for every target platform
        # The gate resolves frozen cross-platform cargo metadata, which needs
        # every platform's crates in the local cache — including ones a build
        # on this runner never downloads (e.g. Windows-only crates). Plain
        # `cargo fetch` with no --target populates them all.
        run: cargo fetch --locked
      - id: age_toolchain
        name: Check toolchain before the PR age gate
        if: >-
          ${{ !cancelled() && github.event_name == 'pull_request' &&
              steps.checkout.outcome == 'success' && steps.toolchain.outcome == 'success' &&
              steps.barbican.outcome == 'success' && steps.scanners.outcome == 'success' && steps.fetch.outcome == 'success' }}
        env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
        run: '"$BARBICAN" toolchain check'
      - id: pr_base
        name: Check explicit PR base availability
        if: >-
          ${{ !cancelled() && github.event_name == 'pull_request' &&
              steps.checkout.outcome == 'success' && steps.toolchain.outcome == 'success' &&
              steps.barbican.outcome == 'success' && steps.scanners.outcome == 'success' && steps.fetch.outcome == 'success' }}
        shell: bash
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          if [[ ! "$BASE_SHA" =~ ^[0-9a-fA-F]{40}$ ]]; then
            printf '%s\n' 'FAIL PR evidence unavailable: invalid or missing PR base SHA' >&2
            exit 1
          fi
          if ! git cat-file -e "$BASE_SHA^{commit}"; then
            printf '%s\n' 'FAIL PR evidence unavailable: PR base commit is not available locally' >&2
            exit 1
          fi
      - id: age_lock
        name: Check release age against the PR base
        if: >-
          ${{ !cancelled() && github.event_name == 'pull_request' &&
              steps.checkout.outcome == 'success' && steps.toolchain.outcome == 'success' &&
              steps.barbican.outcome == 'success' && steps.scanners.outcome == 'success' && steps.fetch.outcome == 'success' &&
              steps.age_toolchain.outcome == 'success' && steps.pr_base.outcome == 'success' }}
        env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: '"$BARBICAN" age-lock --base-ref "$BASE_SHA"'
      - id: pre_release
        name: Pre-release supply-chain gate
        if: ${{ success() && (github.event_name == 'push' || steps.age_lock.outcome == 'success') }}
        env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
        run: '"$BARBICAN" gatehouse pre-release'
      - id: evidence_toolchain
        name: Check toolchain before PR evidence
        if: >-
          ${{ !cancelled() && github.event_name == 'pull_request' &&
              steps.checkout.outcome == 'success' && steps.toolchain.outcome == 'success' &&
              steps.barbican.outcome == 'success' && steps.scanners.outcome == 'success' && steps.fetch.outcome == 'success' }}
        env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
        run: '"$BARBICAN" toolchain check'
      - id: assess
        name: Assess against the PR base
        if: >-
          ${{ !cancelled() && github.event_name == 'pull_request' &&
              steps.checkout.outcome == 'success' && steps.toolchain.outcome == 'success' &&
              steps.barbican.outcome == 'success' && steps.scanners.outcome == 'success' && steps.fetch.outcome == 'success' &&
              steps.evidence_toolchain.outcome == 'success' && steps.pr_base.outcome == 'success' }}
        env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: '"$BARBICAN" assess --base-ref "$BASE_SHA"'
      - name: Summarise PR evidence
        if: ${{ !cancelled() && github.event_name == 'pull_request' }}
        shell: bash
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          CHECKOUT_OUTCOME: ${{ steps.checkout.outcome }}
          TOOLCHAIN_OUTCOME: ${{ steps.toolchain.outcome }}
          BARBICAN_OUTCOME: ${{ steps.barbican.outcome }}
          SCANNERS_OUTCOME: ${{ steps.scanners.outcome }}
          FETCH_OUTCOME: ${{ steps.fetch.outcome }}
          GATE_OUTCOME: ${{ steps.pre_release.outcome }}
          AGE_TOOLCHAIN_OUTCOME: ${{ steps.age_toolchain.outcome }}
          ELIGIBILITY_OUTCOME: ${{ steps.evidence_toolchain.outcome }}
          BASE_OUTCOME: ${{ steps.pr_base.outcome }}
          AGE_OUTCOME: ${{ steps.age_lock.outcome }}
          ASSESS_OUTCOME: ${{ steps.assess.outcome }}
        run: |
          native_outcome() {
            case "$1" in
              success|failure|skipped|cancelled) printf '%s' "$1" ;;
              *) printf '%s' 'unavailable' ;;
            esac
          }
          setup_missing=
          for prerequisite in "checkout:$CHECKOUT_OUTCOME" "toolchain:$TOOLCHAIN_OUTCOME" "barbican:$BARBICAN_OUTCOME" "scanners:$SCANNERS_OUTCOME" "fetch:$FETCH_OUTCOME"; do
            if [[ "$prerequisite" != *:success ]]; then
              setup_missing="${setup_missing}${setup_missing:+, }${prerequisite%%:*}"
            fi
          done
          unavailable=
          if [[ -n "$setup_missing" ]]; then
            unavailable="setup incomplete: $setup_missing"
          fi
          if [[ "$BASE_OUTCOME" != success ]]; then
            unavailable="${unavailable}${unavailable:+; }PR base $(native_outcome "$BASE_OUTCOME")"
          fi
          evidence_outcome() {
            local reason="$unavailable"
            if [[ "$2" != success ]]; then
              reason="${reason}${reason:+; }toolchain conformance $(native_outcome "$2")"
            fi
            case "$1" in
              success|failure) native_outcome "$1" ;;
              *) printf 'unavailable — %s' "${reason:-did not run}" ;;
            esac
          }
          if [[ "$BASE_SHA" =~ ^[0-9a-fA-F]{40}$ ]]; then
            base_label=$BASE_SHA
          else
            base_label='unavailable (invalid event SHA)'
          fi
          if current_revision=$(git rev-parse --verify HEAD 2>/dev/null) && [[ "$current_revision" =~ ^[0-9a-fA-F]{40}$ ]]; then
            current_label=$current_revision
          else
            current_label=unavailable
          fi
          {
            printf '%s\n' '## PR dependency evidence' '' '| Check | Native outcome / availability |' '| --- | --- |'
            printf '| Requested PR base | %s |\n' "$base_label"
            printf '| Checked-out revision | %s |\n' "$current_label"
            printf '| Checkout | %s |\n' "$(native_outcome "$CHECKOUT_OUTCOME")"
            printf '| Toolchain installation | %s |\n' "$(native_outcome "$TOOLCHAIN_OUTCOME")"
            printf '| Barbican setup | %s |\n' "$(native_outcome "$BARBICAN_OUTCOME")"
            printf '| Scanner installation | %s |\n' "$(native_outcome "$SCANNERS_OUTCOME")"
            printf '| Dependency fetch | %s |\n' "$(native_outcome "$FETCH_OUTCOME")"
            printf '| Pre-release gate | %s |\n' "$(native_outcome "$GATE_OUTCOME")"
            printf '| Pre-build toolchain conformance | %s |\n' "$(native_outcome "$AGE_TOOLCHAIN_OUTCOME")"
            printf '| Evidence toolchain conformance | %s |\n' "$(native_outcome "$ELIGIBILITY_OUTCOME")"
            printf '| PR base availability | %s |\n' "$(native_outcome "$BASE_OUTCOME")"
            printf '| age-lock | %s |\n' "$(evidence_outcome "$AGE_OUTCOME" "$AGE_TOOLCHAIN_OUTCOME")"
            printf '| assess | %s |\n' "$(evidence_outcome "$ASSESS_OUTCOME" "$ELIGIBILITY_OUTCOME")"
            printf '\n%s\n' 'Failures retain their command logs and keep the job red. Unavailable evidence is not a passing policy verdict.'
          } | tee -a "$GITHUB_STEP_SUMMARY"

  nightly-audit:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6.0.3
        with:
          persist-credentials: false
      - id: barbican
        uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
        with:
          version: 0.50.0
      - run: |
          rustup toolchain install 1.95.0 --component rustfmt --component clippy
          rustup default 1.95.0
      - run: cargo install --locked cargo-deny@0.19.6 cargo-audit@0.22.1
      - run: cargo fetch --locked
      - env:
          BARBICAN: ${{ steps.barbican.outputs.executable }}
        run: '"$BARBICAN" audit'
```

Notes on this layout:

- `gatehouse pre-release` proves exact toolchain conformance, enforces the
  inventory coverage floor, then runs blocking `audit` and blocking `verify`;
  `verify` includes the reviewed-target `pin check` before its build/test steps.
  The scheduled job still runs
  standalone `audit` because the advisory landscape can change without a repo
  change.
- The Gatehouse inventory step fails closed
  (`Inventory: FAIL`) when a direct dependency has entered the graph without an
  active reviewed family — the shape a raw `cargo add` of an unreviewed crate
  takes. Optional, development, build, and target-specific declarations are
  included because they can execute on developer or CI hosts. Declared
  execution-surface enforcement is a documented follow-up. The floor is
  deterministic, so it belongs in the pull-request Gatehouse job, not the
  nightly audit-only job.
- `age-lock` and `assess` run against the pull-request base — `fetch-depth: 0`
  gives the checkout enough history to diff against it — so a lockfile-only
  change that pulled unreviewed transitive crates into `Cargo.lock` is caught
  rather than slipping past the deterministic gates. `age-lock` catches
  too-fresh selections a raw `cargo update` introduced; `assess` classifies the
  whole dependency diff (new sources, execution surfaces, yanked or unreviewed
  crates). They only have a base to diff against on pull requests, so both are
  guarded with `if: github.event_name == 'pull_request'`.
- The pull-request job does not need `--locked` reinstalls to be cached
  identically to the scheduled job, but pinning both jobs to the same install
  lines keeps the two runs comparable.
- Treat `audit` failures from the scheduled job the same as a pull-request
  failure: something in the current dependency graph now has an unreviewed or
  expired advisory finding, and it blocks the same way a pull request would.

For existing ordinary workflows, choose the reviewed exact Rust release in maintainer-controlled setup, install it on the trusted runner and set its Rustup default or a workspace directory override. Keep the repository pin in agreement. A copied pin from candidate source does not establish operator selection. Regenerate or update installed workflow copies explicitly when adopting this change. A generated ordinary workflow assumes a trusted checkout. Protected admission and comparison retain their own entry points.

## Pre-commit hook

The stock hook keeps its `cargo barbican inventory --enforce` command. For an installed pin that differs from the operator default, record the workspace directory override described in [ordinary inventory selection](toolchains.md#ordinary-inventory-selection). Verify the hook's working directory, Rustup settings and selected Cargo in the shell or GUI that launches Git. For a governed repository, use its trusted direct-entry admission setup. Existing hook copies stay under maintainer control.


The optional helper runs only `cargo barbican pin check`, then
`cargo barbican inventory --enforce`. It provides fast advisory feedback; no
build/test, audit, tool installation or fetch command is run by the helper.
It can be skipped with `git commit --no-verify`. CI needs separately configured
required checks, branch protection and policy/workflow review; a workflow file
alone cannot make checks unskippable. Keep the scheduled audit too.

### Prerequisites and working directory

Complete adoption before activation. Git and POSIX `sh`, `cargo-barbican` and
the usable selected Rust/Cargo toolchain must be on the hook's PATH, including
in GUI Git clients. Preinstall that exact toolchain; ordinary rustup bootstrap
semantics still apply. Policy, completed records and a consistent lockfile must
exist, together with cached inputs for frozen inventory metadata. A cold but
consistent graph may require explicit reviewed `cargo fetch --locked` without
`--target`; a stale manifest/lock requires Barbican resolve/review instead.
Missing tools/facts fail visibly. No hook framework, cargo-deny, cargo-audit or
nextest is needed for these two checks.

Native Git pre-commit runs from the **Git worktree root**, which may differ
from the intended Cargo workspace root. A nested hooksPath does not change
that working directory. Relative hooksPath values resolve against Git's hook
invocation context, not the shell directory where you set the configuration.

### Optional disabled copy

From the intended Cargo workspace:

```sh
cargo barbican self init --pre-commit-hook
```

Init copies `.barbican/hooks/pre-commit` only when absent, without executable
bits even under permissive umask. Existing regular bytes/modes are preserved;
that can include an already-enabled custom hook. Check the per-item report.
No Git configuration, chmod, activation or execution occurs. Plain init creates
no hook directory and directs you here for manual installation/integration.

### Manual installation without an upstream checkout

Use the same immutable release as your installed binary. From the intended
Cargo workspace, retrieve into a scratch directory, inspect the script, and
copy only to an absent destination:

```sh
barbican_source=$(mktemp -d) &&
git clone --depth 1 --branch v0.50.0 \
  https://github.com/Rob-Morris/cargo-barbican "$barbican_source/upstream" &&
cat "$barbican_source/upstream/templates/hooks/pre-commit"
```

Stop on any retrieval error. Review the displayed script before the next step.
Preserve an existing destination and merge manually. This copy stage verifies
and reads the source before opening an absent destination; failure stays visible
and retains the scratch source for inspection:

```sh
(
  set -eu
  hook_source="${barbican_source:?}/upstream/templates/hooks/pre-commit"
  test -s "$hook_source" &&
  test ! -e .barbican/hooks/pre-commit &&
  test ! -L .barbican/hooks/pre-commit &&
  hook_contents=$(cat "$hook_source") &&
  mkdir -p .barbican/hooks &&
  (set -C; umask 077; printf '%s\n' "$hook_contents" > .barbican/hooks/pre-commit)
) && rm -rf "$barbican_source"
```

The new copy is non-executable. These commands assume trusted static scaffold
directories without symlinks; init performs the supported path checks itself.
An unpublished candidate uses its matching source checkout; do not silently
replace a missing tag with main. Review upstream diffs on upgrades and retain
consumer-owned changes.

### Integrate an existing hook or hook manager

First inspect `git config --get core.hooksPath` and the current hooks/manager.
Preserve their paths and steps, including other hook types. From the intended
Cargo workspace root, a consumer-owned POSIX shell hook can include:

```sh
# Existing steps remain before/after this check.
sh .barbican/hooks/pre-commit || exit $?
```

Adding this invocation is explicit activation; the copied helper can remain
non-executable. Keep failure propagation. Hook managers use their existing
local-command facility and PATH; install no new framework for Barbican.

For a Cargo workspace in `app/` inside the Git repository, integrate this
wrapper into the existing hook, which Git starts at its own worktree root:

```sh
(cd app && sh .barbican/hooks/pre-commit) || exit $?
```

The subshell preserves the parent hook's cwd for subsequent existing steps.
Use the actual relative workspace path; do not guess `.git/hooks` (worktrees,
submodules and configured managers need their existing route).

### Direct activation for coincident Git and Cargo roots

Only when the Git worktree root **is** the intended Cargo workspace root, and
after inspecting/preserving existing hooks and any manager, an operator can
choose the dedicated directory:

```sh
chmod u+x .barbican/hooks/pre-commit
git config core.hooksPath .barbican/hooks
```

Setting core.hooksPath redirects **all hook types**, not just pre-commit.
Choose existing-hook integration above if that would displace another hook or
manager. An already-selected hooksPath does not execute the newly copied
non-executable file; chmod here is the explicit activation. For nested Cargo
workspaces, use the wrapper route rather than pointing Git directly at the
nested helper. After any route, test both a passing commit and an intentional
policy failure with the actual CLI/GUI environment.

## Policy-only consumers

`gatehouse policy-check` supports consumers that independently own locked
execution and its reuse. It does not certify cached execution artefacts and
does not replace the generated `gatehouse pre-release` release gate. Existing
consumer workflows are not rewritten. See the [integration recipe](integration.md#policy-checks-without-buildtest).


## PR evidence availability and migration

The complete gate job above replaces the old default-success-gated combined
age/assessment step. Both comparisons require successful named setup steps and
the exact event-base commit. The PR job enforces `age-lock` before the
build-capable gate and checks toolchain conformance again before assessment,
including after ordinary age or gate failure. A valid base missing a required
file remains a native command failure. A newly added
manifest absent from that base remains an intentional dependency addition.

Use `!cancelled()` rather than unconditional `always()`: once cancellation is
recognised no new evidence is scheduled. Cancellation of an already-running
process follows GitHub's ordinary runner semantics. Main pushes still run the
whole gate and skip PR-only eligibility, baseline, evidence and summary steps.

A summary is diagnostic presentation of native outcomes, not another policy
verdict. Setup/toolchain/base failures make evidence unavailable, not passing.
Every failed setup/gate/evidence step retains its failure; no `continue-on-error`
or weaker assessment mode is used. Keep full predicates during [manual
migration](integration.md#migrating-pr-evidence-after-gate-failure), including
step IDs and the new minimum tool version; existing consumer files are not
rewritten by an upgrade.

These checks share the ordinary runner/worktree. Prior builds/tests may have
changed inputs; assess uses ordinary metadata and can update Cargo state. Fresh
conformance protects continuation through rejected executable controls, not
binary provenance or isolation from prior execution. Earlier Cargo install/fetch
configuration exposure remains the existing bootstrap trust boundary. Action
SHAs select commits; Barbican version-tag installation relies on the project's
immutable-tag release discipline, and `--locked` selects dependency lockfiles.
