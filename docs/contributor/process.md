# Contributor Process

Shared contributor workflow for this repo.

## Hook Package

This repo ships opt-in distributed Git hooks:

- brief: [`.canaries/pre-commit.md`](../../.canaries/pre-commit.md)
- pre-commit checker: [`tools/git-hooks/pre-commit`](../../tools/git-hooks/pre-commit)
- commit-message checker: [`tools/git-hooks/commit-msg`](../../tools/git-hooks/commit-msg)
- reusable shell checks:
  - [`scripts/verify.sh`](../../scripts/verify.sh)
  - [`scripts/check_pre_commit_canary.sh`](../../scripts/check_pre_commit_canary.sh)
  - [`scripts/check_commit_msg.sh`](../../scripts/check_commit_msg.sh)
  - [`scripts/check_release_tag.sh`](../../scripts/check_release_tag.sh)
- behaviour tests for the shell checks:
  - [`scripts/tests/check_commit_msg_test.sh`](../../scripts/tests/check_commit_msg_test.sh)
  - [`scripts/tests/check_release_tag_test.sh`](../../scripts/tests/check_release_tag_test.sh)
  - [`scripts/tests/verify_branch_guard_test.sh`](../../scripts/tests/verify_branch_guard_test.sh)

Enable them locally with:

```bash
git config core.hooksPath tools/git-hooks
```

When enabled:

- `tools/git-hooks/pre-commit` runs `git diff --cached --check`, then enforces a complete local `.canary--pre-commit` receipt against the canary brief and deletes the receipt on success
- `tools/git-hooks/commit-msg` enforces the documented commit-subject policy, including version-bundle coherence for versioned commits and `WIP:` branch rules
- no tracked files are auto-edited by the hooks

## Canary Workflow

Before committing:

1. read [`.canaries/pre-commit.md`](../../.canaries/pre-commit.md)
2. perform each task
3. write `.canary--pre-commit` at the repo root
4. leave the receipt unstaged and untracked
5. let the hook validate and delete it on success

Receipt format:

```text
[1] Verification: done, sh scripts/verify.sh passed
[2] Dependency provenance: done
```

See [Canary](../standards/canary.md) for the full rules.

## Commit, Changelog, And Version Bundle

Follow:

- [Commit Messages](../standards/commit-messages.md)
- [Changelog](../standards/changelog.md)
- [CHANGELOG.md](../CHANGELOG.md)

The `commit-msg` hook enforces:

- support-only subjects: `docs:`, `test:`, `chore:`
- branch-local work: `WIP: ...` and never on `main`
- versioned subjects: `<Summary> (vX.Y.Z)` with the exact canonical changelog `Summary`
- no amend exception for versioned commits on `main`
- version-bundle coherence for versioned commits across:
  - `crates/barbican/Cargo.toml`
  - `crates/cargo-barbican/Cargo.toml`
  - `docs/changelog/vX.Y.Z.md`
  - the matching `docs/CHANGELOG.md` row

Repo branch policy is simple:

- `main` is stable and keeps the stricter rules above
- `dev` is the default working branch for ongoing implementation

For an immutable-tag release, commit the complete version bundle and pass
the [pre-tag rehearsal](releases.md#pre-tag-rehearsal) on that exact commit
before creating the tag. Then prove that the manifest-derived tag resolves
to the intended release commit:

```bash
git tag vX.Y.Z <release-commit>
sh scripts/check_release_tag.sh <release-commit>
```

Only after that check passes should the tag be pushed. Finish with
a clean install from the published tag; that remote install is the deployment
proof that the release identity advertised in user documentation is usable.

```bash
cargo +1.95.0 install --locked \
  --git https://github.com/Rob-Morris/cargo-barbican --tag vX.Y.Z \
  --root /tmp/barbican-install-proof cargo-barbican
```

`--root` keeps the proof out of `~/.cargo/bin` until you actually want the
binary installed.

Confirm the commit hash reported by Cargo matches the protected tag.
Use a new version if a protected tag's source needs correction.

## Verification Expectations

Native inventory and Gatehouse tests use the same operator-controlled tool selection as the CLI. When your Rustup default differs from the repository's independently reviewed 1.95.0 release, run a direct native test target from the repository root with the maintained verification wrapper:

```sh
sh scripts/check_vendored_source.sh
sh scripts/with-reviewed-rust.sh cargo test --locked -p cargo-barbican --test scanner_dispatch
```

The wrapper requires the exact native slot to be installed. It reuses a matching default or creates a temporary private Rustup home with a physical copy of the installed slot, then removes it on exit. It leaves your operator settings unchanged. For both verification jobs in the same temporary home, use `sh scripts/with-reviewed-rust.sh sh -c 'sh scripts/verify.sh && sh scripts/verify-adoption.sh'`. Hosted runners select the reviewed release in trusted setup before running Cargo.


The standalone release-installer contract tests require existing trusted
`python3`, `jq` and the native C compiler. They compile only a small authored
inert fixture, use jq to exercise the verified-result query subset, and fake
the gh/network boundary. They require no downloaded candidate and do not prove
cryptographic verification or hosted token access. Canonical verification runs
these cases; run them alone with `python3 scripts/tests/install_barbican_test.py`.
Consumer installation uses gh's built-in query engine and requires none of
these test-only tools. The release protocol/state suite also runs in the canonical
gate (`python3 -B scripts/tests/release_protocol_test.py`). Its producer helpers
support Python 3.10+ on the core hosted builders. The canonical gate and
`cargo test` exercise the generated comparison controller, so put a trusted
Python 3.11 or newer on `PATH` as `python3` for those checks.
See [release operations](releases.md).

On macOS ARM64, both ordinary `cargo test` and the canonical gate require
`BARBICAN_TEST_RUSTUP` to name the absolute path of the exact reviewed native
fixture evaluator. Set it to an existing qualified executable, or provision
the reviewed bottle into a new private directory:

```bash
BARBICAN_TEST_RUSTUP=$(sh scripts/provision-native-test-evaluator.sh "${TMPDIR:-/tmp}/barbican-native-evaluator") || exit 1
export BARBICAN_TEST_RUSTUP
```

The destination must not already exist. Check the provisioning command's
exit status before continuing. It verifies both the archive and extracted
executable without running downloaded code or changing normal Rustup homes.
The variable selects only test fixtures; production native identity checks
are unchanged. Missing or mismatched evaluators fail the tests with setup
guidance; native tests are never skipped for an absent prerequisite. CI
provisions it before tests and verification on the explicit ARM64 macOS
runner. See the [provenance record](../dependency-reviews/2026-11-08-native-fixture-evaluator-ci.md).
Linux retains unsupported-host refusal coverage and does not claim native
installation qualification.

Cargo-tool tests exercise the exact selected native Cargo/rustc pair on macOS ARM64
and Linux x86-64. The ordinary hermetic suite includes an explicitly authored,
reviewed inert two-binary fixture: it may compile/install only into its owned
temporary roots and statically inspect outputs, never execute installed fixture
binaries. `sh scripts/verify-cargo-tools.sh` additionally requires the existing
reviewed cargo-deny0.19.6 and cargo-audit0.22.1 and working network access. It
runs the scanner and application journeys in the release profile, matching shipped code
and avoiding repeated debug-build hashing costs. It freshly fetches advisory
data before frozen scanner evaluation, proves stable
review identity across unchanged refreshes and checks an explicit root-licence
rejection. A separate authored-source journey drives the application owners
through explicit acceptance, cached input handoff, native install, correspondence,
consumer admission and controlled native failure/cancellation/late publication.
Installed fixture programs are never invoked; deliberately authored build
fixtures run only after their completed assessment. CI invokes these journeys
on both native runners after scanner provisioning. The stored-review lifecycle
exercises an authored Git package through installation and admission. Its
synthetic Git origin and the scanner fixtures do
not establish publisher authentication; authenticated registry and Git journeys
require separate qualification. Ordinary tests also compare production graph
binding to independent native rustc observations for resolver2 and resolver3.
Missing native prerequisites are failures, not silently skipped required proof.

Run `python3 -B scripts/verify-native-comparison.py` for native dependency
comparison qualification. It builds the checker with repository Rust 1.95.0
and uses the independently selected fixture evaluator. It requires the same reviewed
cargo-deny and cargo-audit, network access for its prepared fixture cache, and
a protected Git executable with `--no-lazy-fetch` support. The harness uses
`/usr/bin/git` by default. If it lacks that option, set `BARBICAN_COMPARE_GIT`
to the absolute path of an independently reviewed Git. The exact Git test
checks baseline commit custody. The comparison fixture resolves a crates.io
package from its prepared cache and exercises the installer check and guarded
build. Separate cases reject alternate registries declared in the candidate
manifest or lockfile before evaluator setup. On the 1.100 line, the fixture
also checks that Cargo's `registry.global-min-publish-age` setting stops
comparison before metadata. Barbican evaluates release age under its approved
policy. The harness checks cancellation and explicitly required IOC. The local
installation receipt is fixture data. CI runs the journey on
macOS ARM64 and Linux x86-64 to collect separate evidence for those routes.
The same native harness exercises update preview from an empty dependency
cache. It checks an exact allowed update, transitive lockfile movement, early
refusals, advisory scanner selection and an authored build marker outside the
private staging tree.

Run `python3 -B scripts/verify-native-rust-matrix.py` on macOS ARM64 and GNU
Linux x86-64 to qualify every exact row in the
[evaluator table](../../crates/cargo-barbican/src/native_rust_evaluators.json).
The driver authenticates and installs each official Cargo, rustc and target
standard library into a temporary prefix, then runs ordinary inventory, comparison
and Cargo-tool qualification with those physical executables. CI and pre-tag
rehearsal split alternating table rows between two independent runners per host
(`--shard 1` and `--shard 2`). The first also runs the dogfooded gate and
adoption journey. All lanes on both hosts must pass native verification. A tag
build runs one lane per host with the default Cargo-tool journey after exact-source
rehearsal. The job log records the host, release, component and executable
digests, version probes and route outcome.
The checker, test executables and scanners use the repository compiler.
For a quick scanner check of one row, provision the evaluator under an owned
scratch directory and run the comparison and Cargo-tool journeys:

```sh
export BARBICAN_TEST_EVALUATOR_RELEASE=1.97.1
scratch=$(mktemp -d)
bin=$(sh scripts/provision-native-rust-evaluator.sh "$BARBICAN_TEST_EVALUATOR_RELEASE" "$scratch/toolchain") || exit 1
export BARBICAN_TEST_EVALUATOR_BIN="$bin"
python3 -B scripts/verify-native-comparison.py && sh scripts/verify-cargo-tools.sh
```

The two variables select the evaluator only in the qualification harness.
Without them, standalone journeys use the installed 1.95.0 fixture. Before
releasing a new row, use the full matrix to verify ordinary inventory,
comparison and Cargo tools on both native hosts. Rust distribution intake
and upstream security support have independent scopes.

The real nextest journey uses `sh scripts/verify-nextest.sh`, which pins the
reviewed minimal-feature 0.9.146 route and exports
`NEXTEST_USER_CONFIG_FILE=none` and `NEXTEST_EXPERIMENTAL_RECORD=0` before its
first version probe. Those bounds remain inherited by the fixtures: user
configuration and experimental recording are outside this qualification.
See the [fresh nextest qualification](../dependency-reviews/2026-11-08-nextest-qualification.md).

The repo-level verification entry point is:

```bash
sh scripts/verify.sh
```

The default path dogfoods cargo-barbican by running:

```bash
cargo run --locked --bin cargo-barbican -- gatehouse pre-release
```

Outside `--skip`, it first checks the complete maintained `vendor/rpgpie` tree
against the fixed reviewed SHA256 inventory with
[`check_vendored_source.sh`](../../scripts/check_vendored_source.sh). Missing,
changed or extra files (including build scripts), symlinks and unsupported
file types refuse before Cargo execution. The receipt is reviewed source
custody, not registry checksum enforcement, and is never regenerated by
verification. This is a static checkout check under the one-writer contract;
it does not defend against a hostile same-user writer racing a build. CI runs
the same offline guard before invoking Cargo.

Owned product formatting is checked with `cargo fmt -p barbican -p cargo-barbican
-- --check`. The maintained vendor retains upstream formatting; avoid a
whole-workspace formatting rewrite that obscures its bounded reviewed patch.
Canonical workspace clippy still checks all targets without relaxed flags.

It then runs the policy-script behaviour tests under
[`scripts/tests/`](../../scripts/tests/) so the commit-subject gate stays
covered.

Because `verify` is the CI enforcement gate, it fails closed when the repo has
not adopted `reviewed-targets.toml`. Off `main` only, contributors may use one
of the explicit escape hatches and must record the reason in
`.canary--pre-commit`:

```bash
sh scripts/verify.sh --vanilla
sh scripts/verify.sh --skip "known breaking refactor: <reason>"
```

`--vanilla` runs the raw underlying checks:

```bash
cargo audit
cargo deny check advisories bans sources
cargo build --locked
cargo test --locked
```

`--vanilla` and `--skip` are rejected on `main`.

## Local Invocation Notes

When dogfooding cargo-barbican inside this repo:

- non-mutating commands may be run through Cargo, for example:
  - `cargo run --locked --bin cargo-barbican -- inspect ...`
  - `cargo run --locked --bin cargo-barbican -- assess ...`
- mutating commands that intentionally change the repo `Cargo.lock` should be
  run through the built binary directly, for example:
  - `target/debug/cargo-barbican resolve`
  - `target/debug/cargo-barbican update serde@1.0.228`

Reason:

- `cargo run --locked ...` asks Cargo itself to keep the workspace lockfile
  unchanged while it builds and launches the binary
- that is the wrong launcher contract for commands such as `resolve` and
  `update` that are supposed to mutate `Cargo.lock`

For changes to runner selection or execution, additionally run:

```bash
sh scripts/verify-nextest.sh
```

This mandatory real-tool check uses the reviewed minimal-feature nextest pin
from [the tool review](../dependency-reviews/2026-10-14-cargo-nextest-0.9.146.md).
It does not change the ordinary self-hosted runner. The default Cargo suite
labels these external-tool tests as ignored; the explicit entry point runs
all of them and fails if the tool is absent or the pin differs. It also requires
a nonzero executed test count with no ignored or filtered tests; Cargo success
with an empty fixture target is not runner proof. CI executes both paths on
macOS and Linux.

Normal pre-commit expectations still include checked-in dependency review
records for direct dependency and `deny.toml` changes.

Those expectations are recorded in the canary brief and contributor docs even
when the hook cannot prove every one of them mechanically from the staged
diff alone.
