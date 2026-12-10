# Compare a dependency update before building

Use `gatehouse compare` to check an already-resolved candidate against its
exact Git baseline. Run the verified checker directly from operator-controlled
setup. A comparison reports evidence for this invocation. It never compiles or
tests the candidate. The caller owns any later execution and isolation.

A GitHub consumer can generate a protected maintainer-dispatched controller
with explicit checker, provider, policy and IOC selection. [GitHub setup](ci.md#maintainer-dispatched-comparison)

Repositories governing installed Cargo tools can run dependency comparison before
checking tool admission. Include every declared tool bundle and exception record
in the approved policy directory, including underlying IOC review files.
Protected comparison in v0.48.0 through v0.49.1 refuses repositories with
installed-tool governance. For these repositories, select a newer verified
checker that reports the installed-tool admission coverage field.
A passing comparison reports `coverage.installed_tool_admission` as
`not_performed`. Before invoking a governed tool, run `tool admission-check`
for the exact installation and consumer selection. Required compiler admission
still blocks protected comparison. [Cargo tool admission](cargo-tools.md#check-installation-and-actual-consumer-selection)

## Prepare the inputs

From a trusted launcher, list the exact Rust versions eligible for comparison
with the checker you plan to run:

```sh
cargo-barbican toolchain evaluator-versions
```

The command prints one version per line and works without a Rust installation
or workspace. Choose an eligible version for the approved repository pin and
provision matching trusted Cargo, rustc and rustdoc. Ordinary repository
conformance checks use the repository's own toolchain requirements.
For an older checker without the query, use its release documentation.
The published Barbican v0.48.0 qualifies only Rust 1.95.0 for comparison.

- Use a disposable candidate workspace with its `Cargo.lock` already resolved.
  Take the proposed lockfile from the change under review, or resolve it in a
  separately isolated preparation step. Obtain the exact comparison commit
  from the event or operator and make its objects available in the local Git
  repository before starting the checker.
  Use the Git checkout root as the candidate workspace root. The default Git
  executable is `/usr/bin/git`. If it lacks `--no-lazy-fetch`, supply a reviewed
  compatible executable outside the candidate with `--git`.
- Prepare a separately reviewed policy directory outside the candidate.
  Supply the exact policy, reviewed records, and applicable scanner and
  toolchain configuration that the candidate is allowed to use. Have a
  maintainer or protected workflow approve intentional changes to these files.
- Use independently provisioned native binaries for the exact eligible Rust
  release in the approved repository pin.
  Supply an absolute physical toolchain `bin` directory, reviewed cargo-deny
  0.19.6 and a prepared Cargo home with the locked inputs and advisory database
  available. Supply
  `--cargo-audit` with reviewed cargo-audit 0.22.1 if the approved policy uses
  it. That route refuses a repository `.cargo/audit.toml`. Prepare the
  advisory database and dependency cache as part of trusted setup. Comparison uses
  those supplied data without establishing freshness. Keep the disposable
  checkout, approval files and evaluator setup under exclusive operator or runner
  control throughout the invocation. The checker validates captured source bytes
  before Cargo reads the same checkout and rechecks input custody before passing.
  Use crates.io and confined, exact source declarations. Legacy `[project]`
  and `[replace]` tables and lockfile replacement records stop comparison
  before Cargo.
  An explicitly excluded fixture stays outside source validation when the
  captured workspace and lockfile leave it unused and membership is
  unambiguous. Comparison captures intervening manifests for workspace
  inheritance. Use an isolated checkout with no enclosing `Cargo.toml`; Cargo
  member discovery must stay within the captured tree.
- Resolve the checker from a trusted launcher. Consumers with independent
  release approvals can use `--check-installed` with the reviewed source,
  native binary and licence digests before launching it.
  See [verified release identities](verified-releases.md#independently-reviewed-release-identities).

```sh
"$BARBICAN" --repo "$CANDIDATE" gatehouse compare \
  --base-ref "$BASE_SHA" \
  --policy-dir "$APPROVED_POLICY" \
  --toolchain-bin "$TRUSTED_TOOLCHAIN_BIN" \
  --cargo-home "$PREPARED_CARGO_HOME" \
  --cargo-deny "$TRUSTED_CARGO_DENY" \
  --format json
```

Run the same command without `--format json` for human diagnostics. Set up the
scanner required by the approved policy. `--ioc` additionally checks the exact
external sources identified by `Cargo.lock`. A comparison covers the evidence
identified in its report, including changed locked source identities in the
examined graph. Previously locked code reached through new feature activation
and mutable workspace source need their own review. A failed prerequisite
means later checks that depend on it cannot run. After an ordinary rejection,
any independent checks that run add evidence while the overall result stays
rejected. Missing, failed or cancelled comparison means a consumer's build
stage must stay blocked.

Use the result immediately for the same stable candidate, tool and policy
inputs. Before building, the runner also needs independent approval for the
parts of the candidate outside comparison's reported coverage. Run an approved
first build in a disposable environment with no developer files or credentials
and with restricted network access. Keep the launcher and build decision in
trust-controlled workflow code outside the candidate. A saved report records
the checks that ran at that time.

## Preview an exact update

Use `gatehouse update-preview` when you know the desired crates.io version
and want Barbican to resolve it before reviewing the resulting graph. Supply
the same verified checker, exact local Git commit, external policy and
qualified evaluator as above. The approved policy and records must match that
commit. Provide a protected Cargo home with the advisory data required by the
approved policy. Cargo-deny uses `advisory-dbs`, and cargo-audit uses
`advisory-db`. Barbican
copies the advisory data and prepares the dependency cache in private storage,
so the operator needs no preloaded crate archives for this route.

```sh
"$BARBICAN" --repo "$CHECKOUT" gatehouse update-preview itoa@1.0.18 \
  --base-ref "$BASE_SHA" --policy-dir "$APPROVED_POLICY" \
  --toolchain-bin "$TRUSTED_TOOLCHAIN_BIN" \
  --cargo-home "$ADVISORY_CARGO_HOME" --cargo-deny "$TRUSTED_CARGO_DENY"
```

Include `--cargo-audit` when the policy requires it. Use `--from VERSION` to
select the prior locked version when a package appears more than once. The
requested version must work with the committed manifest requirements.

Preview reads committed files and leaves the checkout, uncommitted edits and
its Cargo cache intact. It supports crates.io and captured in-tree path
dependencies. Baselines with tracked links or submodules, Git dependencies,
alternative registries, source overrides or unqualified Cargo configuration
are outside this route. The staging area uses the comparison configuration
rules. Cargo uses the public sparse index and verifies the resolved archives
before frozen comparison. The comparison still uses the supplied advisory
data without establishing its freshness. This is controlled process setup.
Enforce any network or operating-system sandbox separately.

The result names the baseline and proposed lockfile digest, shows the full
lockfile diff including transitive changes, and reports the comparison verdict.
An unchanged lockfile is explicit. JSON uses `operation: gatehouse-update-preview`.
Preview has no build, install or apply step. Use `--ioc` to request the same
additional locked-source inspection available in comparison.

## Qualify a consumer runner

The source distribution includes `scripts/verify-comparison-consumer.py` for
Python 3. Run it on each supported runner to exercise your real installation
check, executable selection, comparison and build decision together. Use two
new, inert fixture workspaces. Each fixture's build script should create an
otherwise absent `build-ran` file in its workspace root. The allowed fixture
should pass all approved policy checks. The young fixture should add an exact
locked release below the approved minimum age while leaving at least one
independent policy check able to pass. Prepare each fixture's exact base, policy
and caches ahead of time.

The adapter is a trusted executable that accepts `WORKSPACE BASE_SHA`. Configure
your actual runner with `BARBICAN_TEST_INSTALL_DIR` and
`BARBICAN_TEST_EXPECTED_VERSION` from the harness. Retain its ordinary
verification and invocation paths. Look up fixture policy and evaluator inputs
in trusted setup. Have the adapter relay the comparison JSON on stdout, send
progress and build output to stderr, and build the fixture only after a
successful comparison. An installation refusal exits nonzero before emitting
any comparison report. The harness checks wrong-version refusal, refusal of a
tampered disposable copy, absence of the build marker for unavailable baseline
and age rejection, and presence of the marker for the allowed fixture.
For a local adapter that propagates `TMPDIR` to the checker, add
`--check-cancellation` to interrupt an active comparison and check that the
build stays blocked. For a remote adapter, exercise cancellation in the remote
runner as part of its qualification.

```sh
python3 scripts/verify-comparison-consumer.py \
  --adapter "$TRUSTED_ADAPTER" --install-dir "$VERIFIED_INSTALL" --version "$VERSION" \
  --allowed-workspace "$ALLOWED_WORKSPACE" --allowed-base "$ALLOWED_BASE" \
  --young-workspace "$YOUNG_WORKSPACE" --young-base "$YOUNG_BASE"
```
