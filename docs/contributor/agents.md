# Contributing — Agent Instructions

Read [../CONTRIBUTING.md](../CONTRIBUTING.md) first for the repo-level
documentation structure and maintenance rules.

For commit-time workflow, also read
[`process.md`](process.md) and
[`../standards/canary.md`](../standards/canary.md).

Route-map for agents working in this repo. Read
[`../architecture/overview.md`](../architecture/overview.md) for the
authoritative design, then
[`specification.md`](specification.md) for the current contributor-facing
constraints.

## What you are building

A Cargo subcommand for Rust supply-chain hardening. Pure Rust. A portable,
policy-first tool that gives a Rust repo one dependency-intake gate — extracted
from the Rust scripts in `undertask` (a private predecessor project) as its
origin and reference, but a product in its own right, not a 1:1 port.

The full current design, behaviour, and contributor constraints are in the
architecture, functional, and contributor docs. This file is a route-map.

## Hard stops — request user input before any of these

- Adding a dependency that does not appear in undertask's reviewed set,
  unless you have completed a first-principles review and written a record
  in `docs/dependency-reviews/`.
- Changing the subcommand surface from what `docs/functional/cli.md` specifies.
- Adding a second HTTP client (`ureq` is the chosen boundary).
- Wrapping libgit2 or cargo-as-a-library instead of shelling out to `git`
  and `cargo`.
- Coupling the library crate to subprocess concerns. The library uses a
  trait for HTTP; subprocesses live in the binary.
- Publishing to crates.io. Publication is a deliberate future distribution
  decision, not foreclosed; the current release line uses verified binary downloads or explicit local/git
  source installation. Get explicit sign-off before publishing.

## Invariants

- The library (`crates/barbican/`) is testable without network access.
- The binary (`crates/cargo-barbican/`) is the only crate that shells out.
- Every dependency in `Cargo.toml` has a corresponding review record in
  `docs/dependency-reviews/` written **before** the dependency is added.
- Where the surface overlaps undertask, behaviour matches its proven workflow;
  cargo-barbican also extends beyond undertask, and both deviations and
  extensions are documented in `docs/functional/cli.md` and
  `docs/architecture/overview.md`.
- Shipped repo versions are tracked in `docs/CHANGELOG.md` and
  `docs/changelog/`, and the two crate manifest versions move together.
- Commit subjects follow `docs/standards/commit-messages.md`, and versioned
  commits reuse the canonical changelog `Summary`.
- The pre-commit canary receipt in `.canary--pre-commit` is transient local
  state; it must stay unstaged and untracked.

## Layout

```
Cargo.toml              workspace
rust-toolchain.toml     pinned to 1.95.0
crates/
  barbican/             library: types + pure functions, network behind trait
  cargo-barbican/       binary: clap dispatch, subprocesses, HTTP impl
templates/              shipped to consumers (deny.toml, policy doc, review template)
docs/
  user/                 user-facing adoption docs
  functional/           CLI and behaviour contracts
  architecture/         goals, boundaries, and design-decision routing
  dependency-reviews/   review records (written before each dep is added)
  contributor/          route-map, specification, and contributor docs
  standards/            adopted documentation standards
```

## Current state

Cargo-installed binary intake lives in pure `cargo_tool` and binary
`tool_intake`. Keep exact source/selection/effective-lock identity, personal
acceptance, separate repository authority, installed outputs and actual
consumer selection distinct. Reuse the inspection/audit policy owners through
explicit candidate inputs; never read candidate policy as origin policy.
See [the workflow](../user/cargo-tools.md) and
[DD-006](../architecture/decisions/dd-006-reviewed-cargo-tools.md).

Rust distribution intake lives in the pure `rust_distribution` and
`toolchain_admission` modules and the binary's `toolchain_intake` effects
boundary. Direct static dispatch and opted-in gate admission run before any
Cargo workspace discovery. Personal approval, repository policy, portable
evidence, download cache and current installed correspondence must stay
separate; do not bypass current eligibility through a cached receipt. Native
handoff is limited to explicitly qualified host/evaluator/encoding routes.
The maintained
`vendor/rpgpie` workspace member has exact source custody; run
`sh scripts/check_vendored_source.sh` before direct Cargo build/test/lint work.
Canonical verification and CI run it automatically. See the
[Phase0 dependency records](../dependency-reviews/README.md#rust-distribution-phase0-qualification)
and [verification process](process.md#verification-expectations).

The repo has now moved beyond scaffolding and the dependency baseline. The
current implemented surface is:

- `cargo barbican age`
- `cargo barbican age-lock`
- `cargo barbican pick`
- `cargo barbican resolve`
- `cargo barbican update`
- `cargo barbican assess`
- `cargo barbican inspect`
- `cargo barbican gatehouse candidate`
- `cargo barbican gatehouse pre-release`
- `cargo barbican gatehouse policy-check`
- `cargo barbican gatehouse compare`
- Direct trusted `cargo-barbican gatehouse update-preview` for a committed baseline and one exact crates.io version
- `cargo barbican toolchain check`
- Direct trusted `cargo-barbican toolchain review`, `accept`, `install`,
  `adopt`, `installation-check`, `admission-check`, `activate` and
  `trust show` / `refresh` / `approve`
- `cargo barbican self init`
- `cargo barbican inventory`
- `cargo barbican pin list`
- `cargo barbican pin show`
- `cargo barbican pin add`
- `cargo barbican pin refresh`
- `cargo barbican gatehouse re-pin`
- `cargo barbican pin exception`
- `cargo barbican pin check`
- `cargo barbican review`
- `cargo barbican audit`
- `cargo barbican verify`

The checked-in `barbican.toml` shape exists with `[release_age]`,
`[high_scrutiny]`, and `[delegates]`. The library owns pure policy and parsing
logic, while the binary owns subprocesses and the concrete `ureq` HTTP
boundary.

The current comparative baseline behaviour is:

- `age-lock` defaults to `HEAD` but can compare against an explicit baseline
  lockfile with `--base-lockfile`
- `assess` defaults to `HEAD` but can compare against an explicit baseline
  directory with `--base-dir`
- `review` keeps the git-backed default path but can compare against an
  explicit baseline directory with `--base-dir`
- `resolve` generates `Cargo.lock` for the current manifests and rechecks newly
  selected crates.io versions against an internal pre-resolve `Cargo.lock`
  snapshot; genuine first creation checks every registry selection. Its shared
  update guard captures every mutation, restores original bytes/permissions or
  prior absence on supported failures, and preserves detected external changes
- `update` rechecks against an internal pre-update `Cargo.lock` snapshot
  rather than a git ref
- `update --dry-run` now previews the would-be `Cargo.lock` diff without
  mutating the working tree
  - the copied workspace preserves relative symlinks only when their resolved
    target stays inside the source workspace and outside skipped `.git` /
    `target` paths; unsupported symlinks fail closed

The current intake layer now includes the first pre-add deep-review slice:

- `cargo barbican pick` exists as the read-only crates.io semver-range version
  discovery surface
- `cargo barbican inspect` exists as the first Rust-only, crates.io-only
  pre-add deep-review surface
- `cargo barbican gatehouse candidate` exists as the first workflow
  convenience surface for isolated exact-candidate intake dossiers
- `cargo barbican gatehouse pre-release` composes exact Rust toolchain
  conformance, the blocking direct-dependency inventory floor, blocking audit,
  and blocking verify as the blessed whole-repo release gate
- `cargo barbican self init` exists as the deterministic policy scaffold
  command for consumer adoption; it creates a missing `rust-toolchain.toml`
  only from an explicit exact `--toolchain` choice, reports its generated
  rustup `minimal` profile, creates the other missing policy files, and does
  not review or certify existing dependencies
- `cargo barbican inventory` exists as the first read-only dependency
  inventory and policy-coverage audit; it now combines offline manifest /
  lockfile facts with read-only frozen cargo metadata for live execution
  surfaces
- `cargo barbican pin check` now exists as the first reviewed-target
  enforcement surface over repo-root `reviewed-targets.toml`; its Cargo source
  override check covers effective config at the workspace root, ancestors, and
  Cargo home
- `pin check` now validates that every active reviewed family points at a real
  checked-in review record path before it trusts that reviewed-target entry
- the first gate trusts exact `Cargo.lock` parity plus optional exact direct
  manifest requirements; stronger build-input parity remains deferred
- for structured crates.io `resolved` entries, `pin check` also reconciles the
  reviewed `checksum_sha256` against the resolved `Cargo.lock` checksum chain
- reviewed families can now declare exact `allowed_surfaces` for reviewed
  `build-rs`, `proc-macro`, and `native-sys` execution surfaces
- `assess` renders matched reviewed execution-surface allowances separately and
  excludes them from elevated-risk classification, but fails closed if the
  matching family review record is missing
- reviewed families can now declare exact `allowed_age_exceptions` for
  checksum-bound too-fresh crates already present in the same family `resolved`
  map
- release-age-aware commands honour those reviewed release-age exceptions at
  the shared release-age seam, while yanked releases and exception checksum
  mismatches remain blocking
- `cargo barbican verify` now reuses the default `pin check` gate before
  running locked build/test verification; it fails closed when
  `reviewed-targets.toml` configures no active reviewed family and confirms
  each passing step with a final `Verify: PASS`
- `cargo barbican pin add` exists as the offline reviewed-family scaffolder:
  it composes the `reviewed-targets.toml` family stub and the review-record
  stub from resolved `Cargo.lock` facts, and fails closed on any conflict
- `cargo barbican pin exception` exists as the audit-side governed
  advisory-exception scaffolder paralleling `pin add`: it composes a
  checksum-bound family stub with bounded `allowed_advisories` entries and a
  pre-filled review-record stub, refuses to rewrite existing family blocks
  (printing the exact fragment instead), and audit points at it from each
  unreviewed RustSec finding
- `cargo barbican audit` now surfaces remediation facts on findings: advisory
  title, risk label, patched-version ranges, and — when frozen cargo metadata
  is available — the shortest dependency path from a workspace member to the
  affected package
- `cargo barbican audit --format json` emits a stable `schema_version`ed JSON
  report for CI and tooling, defined in the CLI output-stability contract
- failing findings with patched releases carry a conservative read-only
  remediation hint (`direct-pinned-edit`, `direct-update`,
  `transitive-update`, or `transitive-bump`); a manifest requirement
  classifies a finding as direct only when it can admit the finding's
  resolved version, and dependency-path and remediation enrichment degrade
  with explicit stderr notes instead of suppressing the report
- remediation classification is metadata-first: workspace-member resolve
  edges decide the direct case, and the declared requirement edges
  (`packages[].dependencies[].req`) across all resolved parents feed an
  exact semver-interval overlap analysis that names provable blocking
  parents ("capped by plist@1.9.0 (requires ^0.39)"), proves when the
  vulnerable crate can move alone, and hedges on anything indeterminate

## Source material to read before implementing

In undertask:

- `scripts/check-crate-release-age.py`
- `scripts/check-cargo-lock-release-age.py`
- `scripts/select-cargo-package-id.py`
- `scripts/assess-dependency-update.py`
- `scripts/deps-rust-routine-update.sh`
- `docs/dependency-management.md`
- `deny.toml`
- `docs/dependency-reviews/` (samples — the format we adopt)

These are the reference. Re-implement their proven behaviour faithfully where
surfaces overlap; extensions beyond undertask are expected as the policy
product grows.

## Conventions

- Locale: Australian English in prose.
- No comments explaining what code does. Comment only non-obvious *why*.
- Tests for the library go in the library. Integration tests for the
  binary go under `crates/cargo-barbican/tests/`.

## Before committing

Follow [`.canaries/pre-commit.md`](../../.canaries/pre-commit.md), write
`.canary--pre-commit`, and leave it unstaged. The canary brief is the
canonical before-commit checklist; see [`process.md`](process.md) for the
supporting workflow and local hook details.

The default verification command is `sh scripts/verify.sh` with no flags. Do
not manually substitute the raw cargo/audit/deny sequence for that dogfooded
gate. Off `main`, use `--vanilla` or `--skip REASON` only for a known
intermediate state, and record the reason in `.canary--pre-commit`.
`VERIFY_BRANCH_OVERRIDE` exists only for tests and controlled local validation
of the branch guard; do not use it for normal commit verification.

## Verification test runner

The optional `[verify]` section selects the closed cargo-test/nextest runner.
Nextest requires an exact stable `nextest_version`; policy validation and
metadata-to-doctest scope selection remain pure library logic. Subprocesses
stay in the binary's existing CommandRunner/prepared-Cargo boundary. The
functional CLI contract and user configuration describe coverage and mixed
library doctest limitations. Default scaffolds and self-hosting retain
cargo-test. No gate installs or updates a runner.

For runner changes, also run `sh scripts/verify-nextest.sh` with the reviewed
minimal-feature cargo-nextest 0.9.146 on PATH. This required real-process proof
fails if the tool is absent or wrong; CI runs it on macOS and Linux. Keep
`scripts/verify.sh` as the ordinary dogfooded gate.


`toolchain check` exposes the existing canonical conformance owner for diagnosis,
the generated pre-build age check and the independent PR assessment. Gatehouse
and verify continue to call that owner directly. Generated evidence keeps
independent strict commands, the exact base and native failures, with fresh
eligibility and recognised-cancellation checks. See the functional CLI contract
and user CI migration guidance.


For adoption changes, run `sh scripts/verify-adoption.sh` in addition to the
ordinary gate. It requires the reviewed cargo-deny scanner and executes the
network/scanner journey explicitly on both verify CI platforms. Ordinary cargo
test covers the hermetic native hook/scaffold subset only.
