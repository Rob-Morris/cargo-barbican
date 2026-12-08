# cargo-barbican

[![CI](https://github.com/Rob-Morris/cargo-barbican/actions/workflows/ci.yml/badge.svg)](https://github.com/Rob-Morris/cargo-barbican/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) [![Version](https://img.shields.io/badge/version-0.49.1-blue)](docs/CHANGELOG.md) [![Docs](https://img.shields.io/badge/docs-repo-brightgreen.svg)](docs/README.md) [![Rust](https://img.shields.io/badge/Rust-1.95.0-fc8d62?logo=rust&logoColor=white)](https://blog.rust-lang.org/2026/04/16/Rust-1.95.0/) [![Install](https://img.shields.io/badge/install-verified%20binary-B7410E?logo=rust&logoColor=white)](docs/user/integration.md)

`cargo barbican` is a Cargo subcommand that makes it easier for Rust projects to
manage dependency risk and defend against supply-chain attacks. It gives a Rust
repository one policy gate for deciding what can enter the dependency graph,
what needs human review, and what must be blocked before build/test execution.

> [!WARNING]
> **Early insiders release — use at your own risk.** cargo-barbican is
> pre-1.0 and distributed as an early-adopter build for maintainers who can
> review the policy and CI changes it generates. Command surfaces, output
> contracts, and config keys may change between releases without a
> deprecation period. It is a policy checkpoint, not a security guarantee: a
> passing gate does not certify a dependency is safe. Provided as-is with no
> warranty of any kind — see [LICENSE](LICENSE). macOS and Linux are the
> supported platforms; the current binary requires Unix APIs. Read
> [Insiders Release Scope](#insiders-release-scope) before adopting it.

Use it to:

- block too-new or yanked crate versions before they enter the lockfile
- generate a [new project's first lockfile](docs/user/adoption.md#starting-a-new-project) under the same policy
- inspect exact crates.io candidates before adding them
- classify dependency diffs as `routine-safe`, `elevated-risk`, or `policy-violating`
- enforce checked-in reviewed-target policy before build/test execution
- [compare a resolved dependency change](docs/user/comparison.md) against
  an exact baseline and collect evidence before running build or test code
- [review and explicitly accept Rust toolchains](docs/user/toolchains.md) before
  installation or execution on qualified native routes
- [review Cargo-installed tools](docs/user/cargo-tools.md), explicitly accept
  their exact build inputs, check installed outputs and consumer selection,
  and follow long reviews and installs with bounded [progress diagnostics](docs/user/cargo-tools.md#progress-diagnostics)
- author exact, reviewed [tool policy exceptions](docs/user/cargo-tools.md)
  with explicit expiry for release-age and assigned-advisory findings
- run the delegated advisory and deny checks through one workflow
- produce review-focused output for humans deciding whether to trust a dependency

## Approach

cargo-barbican is not a replacement for `cargo-audit`, `cargo-deny`, or human
review. It is the policy checkpoint that coordinates them and fills the gaps
between "known bad" and "not yet trusted": minimum release age, higher-risk Rust
execution surfaces, reviewed-target records, lockfile integrity, and repeatable
operator workflows.

The default stance is fail-closed. When cargo-barbican cannot establish the
policy facts it needs, it blocks and explains what needs review instead of
silently treating uncertainty as safe.

cargo-barbican is complementary to, not competing with, `cargo-vet` and
`cargo-crev`: those tools build shared crate-level trust attestations across
the ecosystem. cargo-barbican is the per-repo policy checkpoint that
coordinates specialist tools (`cargo-deny` and `cargo-audit` today) and fills
the gaps none of them own outright: a minimum release-age gate,
execution-surface policy for `build.rs`/proc-macro/native-sys code,
checked-in reviewed-target records bound to exact checksums, and one intake
workflow that ties evidence gathering, review, and enforcement together.

## Insiders Release Scope

The current release is an early, Rust-only insiders build distributed as
verified attested binaries and an explicit immutable-tag source install. It is intended for maintainers who can review the generated
policy and CI changes and report workflow friction.

The current boundary is deliberately narrower than universal supply-chain
certification:

- `inventory --enforce` holds exact direct-dependency coverage; uncovered
  routine transitive crates and undeclared execution surfaces remain clearly
  labelled review backlog
- exact Git dependencies have a positive reviewed-target model: every locked
  Git package needs explicit completed review before execution, including
  repository children; see [Git admission](docs/user/git-sources.md)
- path-outside-workspace and alternate-registry direct dependencies remain
  unsupported and fail the coverage floor
- crates.io publication and Windows support are not part of this release
- repository policy/manifest reads confine intermediate paths; race-free
  filesystem guarantees and a general hostile-checkout sandbox remain deferred
- `gatehouse candidate` gathers crates.io candidate evidence; it does not prove
  a Cargo tool-install workflow or execute the candidate
- `tool` supplies the separate exact tool lifecycle; ordinary accepted builds
  remain native execution, and static correspondence is not a sandbox or proof
  of binary benignness

## Platform Support

cargo-barbican is developed and tested on macOS and Linux. The current binary
requires Unix APIs and does not support Windows. Prebuilt checker downloads
support macOS15+ ARM64 and GNU Linux x86-64 glibc2.35+ with libgcc_s.so.1;
other architectures and musl/Alpine are not included. These checker runtime
floors do not expand the feature-specific native evaluator qualifications below.

**Protected comparison and reviewed Cargo tools** use exact qualified native
evaluators on macOS ARM64 and Linux x86-64. Run
`cargo-barbican toolchain evaluator-versions` with the verified checker to
list eligible Rust versions. Cargo tools default to Rust 1.95.0. See the
[comparison guide](docs/user/comparison.md) and
[reviewed Cargo tools](docs/user/cargo-tools.md) for trusted tool and scanner
requirements.

**Rust toolchain installation/adoption has narrower support:** native macOS
ARM64 only, using exact qualified official Rustup 1.29.3 or existing reviewed
Homebrew 1.29.0_1 bytes, minimal/default Rust profiles, and supported host
docs/Clippy/rustfmt or target-independent rust-src selections. Explicit
`toolchain install --add-components` handles reviewed additions to existing slots.
Broader distribution metadata support does not qualify native installation. See the
[toolchain guide](docs/user/toolchains.md#installation-edges-and-recovery) for
the exact evaluator identity, archive route and refusal boundaries.

## Quickstart

Install the exact reviewed checker release without compiling it. Supply an
already trusted compatible GitHub CLI (`gh`; first tested baseline 2.100.0),
read-only GitHub authentication and ordinary Unix utilities. No Python, jq or
Rust compiler is needed to install/start the checker. Review the pinned
installer before running its local copy; do not pipe a fetched script to a shell.

```sh
bootstrap=$(mktemp -d)
gh api --hostname github.com -H 'Accept: application/vnd.github.raw+json' \
  'repos/Rob-Morris/cargo-barbican/contents/scripts/install-barbican.sh?ref=383f8442e2e8e22c95c6a43094680f5dd13d9057' \
  > "$bootstrap/install-barbican.sh"
# Review the downloaded pinned source before continuing.
version=0.49.1
mkdir -p "$HOME/.local/barbican"
sh "$bootstrap/install-barbican.sh" --version "$version" --install-dir "$HOME/.local/barbican/$version"
"$HOME/.local/barbican/$version/bin/cargo-barbican" --version
```

The [complete installation guide](docs/user/verified-releases.md) explains
verification, auth/runtime prerequisites, retained notices and manual PATH
selection. Installation never overwrites a shared Cargo bin directory or its
ledgers. Provenance establishes distribution identity/integrity, not benignness
or policy admission. Review the release before use.

For a repository that [pins Barbican](docs/user/integration.md#pin-the-same-barbican-release-locally-and-in-ci),
use `cargo-barbican self upgrade <exact-version>` once it has a release that
supports the command. If your current checker predates `self upgrade`, use the
[verified installer to migrate](docs/user/verified-releases.md#upgrading-from-an-older-release).

For new ordinary GitHub CI, pin the setup source and the release separately:

```yaml
permissions:
  contents: read
steps:
  - uses: Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057
    id: barbican
    with:
      version: 0.49.1
```

Use `steps.barbican.outputs.executable` for checker commands. The action also
adds its bin directory to subsequent steps' PATH. Scanners and trusted Rust
remain separate prerequisites. Existing workflows/providers migrate deliberately.
If you check in `barbican-version`, use `version-file: barbican-version` as the
setup input to share that pin with local runners.

Source compilation is an explicit option. Use already trusted stable Rust
1.95.0 with its default compiler settings, from a directory that cannot select
an unaccepted repository compiler:

```sh
cargo +1.95.0 install --locked --git https://github.com/Rob-Morris/cargo-barbican --tag v0.49.1
```

Neither route bootstraps trust in its own verifier/compiler. Keep exact pins;
there is no floating latest or silent source fallback.

Start with the [adoption guide](docs/user/adoption.md). Before launching Cargo
in a consumer workspace that pins a new compiler, review and explicitly accept it
through the direct trusted [toolchain workflow](docs/user/toolchains.md).
Use an already trusted, explicitly selected compiler for Cargo-based
scaffolding, so the repository cannot auto-select an unaccepted compiler:

```bash
cargo barbican self init --toolchain <exact-channel>
```

With a trusted selected compiler, run `cargo barbican toolchain check`, then
prepare the graph and complete dependency review before enforcing it. Init
creates policy and a reusable pending review template; it does not approve the
graph. Optional `--pre-commit-hook` copies a disabled local helper. Plain init
also links the [manual installation/integration guide](docs/user/ci.md#pre-commit-hook).

Runtime `toolchain check` establishes conformance to the pin; it does not
replace review, acceptance or the separate admission opt-in.

Install only the scanners selected by `barbican.toml`; see
[prerequisites](docs/user/integration.md#prerequisites). After review:

```bash
cargo barbican gatehouse policy-check
cargo barbican gatehouse pre-release
```

`gatehouse pre-release` first proves that the repo has an exact
`rust-toolchain.toml` pin and that the active rustup, Cargo, rustc, and rustdoc versions
conform to it. `policy init` creates that file with rustup's `minimal` profile
and reports the profile choice. It then applies the direct-dependency coverage floor, runs the
blocking advisory/source-policy `audit`, and runs the blocking `verify`
sequence: reviewed-target policy plus locked build/test verification.

`cargo barbican audit` and `cargo barbican verify` together are the
enforcement gate: they stay two separate commands because their verdicts
depend on different things. `verify` first confirms that the active compiler
toolchain conforms to the repo's exact pin, then applies deterministic repo
policy and locked build/test steps. `audit`'s
verdict also depends on the advisory landscape at the moment it runs — a new
RustSec advisory can flip `audit` from PASS to FAIL with no repo change at
all. Keeping them separate as primitives lets CI schedule `audit`
independently; the Gatehouse command is the blessed pre-release composition.
See [docs/user/ci.md](docs/user/ci.md) for a worked example.

See [docs/user/adoption.md](docs/user/adoption.md) for the full adoption flow,
[docs/user/integration.md](docs/user/integration.md) for install/template
integration notes, [docs/user/ci.md](docs/user/ci.md) for a CI workflow
example, and [docs/user/commands.md](docs/user/commands.md) for command
workflows and per-command usage.

## High-Level Usage

### Check a candidate before adding it

Use `pick` when you need cargo-barbican to discover the newest version that
matches a range and satisfies release-age policy:

```bash
cargo barbican pick serde@^1
```

Use `inspect` when you want the policy verdict for an exact crates.io release:

```bash
cargo barbican inspect serde@1.0.228
```

Use `gatehouse candidate` when you want a fuller human-review dossier without
mutating the current repo:

```bash
cargo barbican gatehouse candidate serde@1.0.228
```

The dossier combines crate inspection, an isolated exact-pin Cargo sandbox,
`cargo tree`, and `cargo audit`. It does not build, test, or execute the
candidate package.

### Perform a routine update

Use `update` to age-check exact candidates, run `cargo update --precise`, and
then recheck any newly selected transitive crates:

```bash
cargo barbican update serde@1.0.228
```

Preview the lockfile result without mutating the working tree:

```bash
cargo barbican update --dry-run serde@1.0.228
```

After editing manifests, use `resolve` to regenerate `Cargo.lock` for the
current workspace and apply the same release-age gate to newly selected
crates.io versions:

```bash
cargo barbican resolve
```

### Scaffold a reviewed family

Use `pin add` to scaffold the reviewed-target policy entry and review-record
stub for a crate already resolved in `Cargo.lock`, fully offline:

```bash
cargo barbican pin add serde
```

It reads the resolved version and checksum from `Cargo.lock`, appends a
reviewed family to `reviewed-targets.toml`, and creates a review-record stub
under `docs/dependency-reviews/`. The scaffold is not a completed review:
finish the record, then run `pin check`.

For an existing registry family after a lockfile move, `pin refresh serde`
copies the new facts, withdraws old grants and reopens review as PENDING.
`gatehouse re-pin --base-ref <pre-move-commit>` checks age and assessment first.
Neither completes human review; see the [operations guide](docs/user/operations.md).

### Review the dependency diff

Classify the current dependency state against the default git baseline:

```bash
cargo barbican assess
```

Accept elevated-risk findings for an explicitly reviewed invocation while still
failing policy violations:

```bash
cargo barbican assess --policy-mode elevated-risk
```

Render the policy-relevant review diff:

```bash
cargo barbican review
```

For non-git baselines, `age-lock`, `assess`, and `review` also support explicit
baseline files or directories. See [docs/functional/cli.md](docs/functional/cli.md)
for the exact flags.

### Enforce the final gate

The standard pre-release gate composes toolchain conformance, the blocking
inventory coverage floor, `audit`, and `verify`:

```bash
cargo barbican gatehouse pre-release
```

The toolchain step requires an exact stable release, numbered beta prerelease, or
dated nightly in `rust-toolchain.toml`; rejects legacy `rust-toolchain`,
Cargo toolchain-executable controls, and unverifiable tool state; and proves the
active rustup, Cargo, rustc, and rustdoc releases agree. This is an executable-identity
gate, not binary-provenance attestation or a sandbox for Cargo's wider build
execution surface. The inventory step applies the same direct-dependency floor as standalone
`inventory --enforce`. `audit` runs the delegated advisory and deny checks and owns their combined
pass/fail verdict. `verify` requires a repo-root `reviewed-targets.toml` with
at least one active reviewed family, runs the default reviewed-target policy
check, then runs locked build and test verification and confirms each passing
step. When run standalone, `verify` prints a note pointing at `audit`
immediately before its final `Verify: PASS` line, because a passing `verify`
says nothing about the advisory landscape on its own. Gatehouse suppresses
that note only after `audit` has passed and ends with
`Gatehouse pre-release: PASS`. Standalone `pin check` remains a diagnostic
command and skips successfully when no reviewed-target policy or no active
family is configured; `verify` fails closed in both cases.

## Configuration and Policy Files

The main files, all documented in the
[configuration reference](docs/user/configuration.md):

- [`barbican.toml`](docs/user/configuration.md) — release-age, high-scrutiny, and delegate settings
- [`reviewed-targets.toml`](docs/user/configuration.md) — active reviewed dependency families, exact resolved targets and separate compiler/Cargo-tool admissions
- [`docs/dependency-reviews/`](docs/user/configuration.md) — checked-in human review records
- [`deny.toml`](docs/user/configuration.md) — native `cargo-deny` policy, delegated rather than redefined
- `rust-toolchain.toml` — exact Rust toolchain input required by `verify` and
  `gatehouse pre-release`

The current tool is Rust-only. It intentionally stays above specialist Rust
tools instead of becoming a cross-ecosystem package-management framework.

## Repo Shape

- `crates/barbican/` — policy logic, domain types, and testable core behaviour
- `crates/cargo-barbican/` — CLI dispatch, subprocesses, and concrete I/O boundaries
- `docs/` — user, functional, architectural, and contributor documentation
- `templates/` — shipped repo content for consumer adoption

## Documentation

- [docs/user/adoption.md](docs/user/adoption.md) — start here: staged adoption and recovery
- [docs/README.md](docs/README.md) — documentation index
- [docs/user/commands.md](docs/user/commands.md) — command workflows and usage reference
- [docs/user/configuration.md](docs/user/configuration.md) — `barbican.toml` and `reviewed-targets.toml` reference
- [docs/user/integration.md](docs/user/integration.md) — install and template integration
- [docs/user/toolchains.md](docs/user/toolchains.md) — compiler review, acceptance and qualified installation
- [docs/user/cargo-tools.md](docs/user/cargo-tools.md) — tool review, acceptance, native installation and consumer checks
- [docs/user/ci.md](docs/user/ci.md) — GitHub Actions CI workflow example
- [docs/user/operations.md](docs/user/operations.md) — day-2 operations: failing audits, updates, family lifecycle
- [docs/user/hardening.md](docs/user/hardening.md) — making the gate hard to bypass
- [docs/functional/cli.md](docs/functional/cli.md) — command contract
- [docs/architecture/overview.md](docs/architecture/overview.md) — goals and boundaries
- [docs/contributor/specification.md](docs/contributor/specification.md) — contributor constraints
- [docs/CHANGELOG.md](docs/CHANGELOG.md) — shipped version history
- [AGENTS.md](AGENTS.md) — route-map for agents working in this repo

## Security

Report suspected vulnerabilities privately — please do not open a public
issue. [SECURITY.md](SECURITY.md) names the reporting channels, the response
windows you can expect, and which release lines receive fixes.

## Contributing

Contributions are welcome, and the bar for dependency changes is deliberately
high — this repo runs its own gate on itself. Start with
[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for the contributor workflow, then
[docs/contributor/process.md](docs/contributor/process.md) for the commit-time
checks and [docs/contributor/specification.md](docs/contributor/specification.md)
for the constraints on new work.

Every direct dependency change, dependency-tool install, and `deny.toml` policy
change needs a checked-in review record under
[docs/dependency-reviews/](docs/dependency-reviews/README.md) before it lands.

## Licence

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Rob Morris.
