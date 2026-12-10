# CLI Contract

Current `cargo barbican` surface. This document describes the intended
behaviour of the implemented command set. Parser help and usage diagnostics use
`cargo-barbican` as the executable name. Direct invocation and Cargo's normalized
`barbican` subcommand argument use the same parser and exit conventions.

## Workspace-root anchoring

Legacy subcommands resolve the workspace root before their normal work, so
commands behave identically from any directory inside a consumer repo. Toolchain
intake commands and opted-in admission preflight use the filesystem-only route
described below before Cargo discovery or runtime probes.
For a readable, parseable nearest manifest, discovery delegates to `cargo
locate-project --workspace`, so Cargo owns membership, `[workspace].exclude`,
glob, explicit workspace-pointer, and path-normalisation semantics. A Cargo
spawn/IO failure fails closed. For `audit` only, a non-zero Cargo lookup uses
the malformed-manifest fallback so the advisory verdict still renders with
unavailable remediation context and no reviewed exceptions bound. Wherever
this contract says "repo-root", it means that discovered workspace root.

All root-anchored inputs and outputs — `barbican.toml`,
`reviewed-targets.toml`, `Cargo.lock`, `deny.toml`, workspace manifests,
review records under `docs/dependency-reviews/`, and `policy init` /
`pin add` / `pin exception` scaffold writes — resolve against the discovered
root, as do relative path arguments such as `--lockfile`, `--base-dir`, and
`--base-lockfile`.

When no `Cargo.toml` exists in the invocation directory or any parent, every
legacy repository command fails closed with a `FAIL workspace root not found: ...` line on
stderr naming the discovery rule, and exits `1`, after the configuration guard
below passes. A nearest manifest that
cannot be read or parsed still anchors discovery to its own directory (or to
an enclosing `[workspace]` root); the command that actually consumes that
manifest then reports the failure through its own error or degradation path.

## Cargo lockfile identity

Ordinary repository commands require Cargo's default workspace `Cargo.lock`.
Before their first Cargo workspace-discovery call, they inspect effective Cargo
configuration in the invocation directory, its ancestors and Cargo home. If
discovery selects a different execution directory, that directory's effective
configuration is also checked. `locate-project` establishes workspace membership;
it does not build the workspace or resolve its dependency graph.

The presence of `resolver.lockfile-path`, `[env].CARGO_RESOLVER_LOCKFILE_PATH`,
or `include` fails closed with an actionable diagnostic naming the configuration
file and key, without echoing its value. Explicit default/same-root paths, empty
values and dormant selections are also unsupported. Cargo's stable resolver
selection and its earlier unstable feature gate use the same resolver key;
an unstable enable flag alone does not select a lockfile. Configured `[env]`
selection is refused as unsupported child-Cargo re-entry, not treated as a
direct override of the current Cargo process. Direct inherited
`CARGO_RESOLVER_*` variables remain removed at the prepared subprocess boundary.

The check uses Cargo's effective legacy `config` before `config.toml` precedence
at each directory. Member-only configuration is inspected when invoking Cargo
from that member, but not when invoking from the workspace root. Repository and
ancestor config symlinks are refused; the existing Cargo-home exception permits
a config symlink only when both Cargo home and its resolved target stay outside
the inspected workspace. Unreadable or malformed configuration fails closed.

This guard applies before command-specific policy, including graph readers,
adoption scaffolds and optional `pin check` with absent or empty reviewed
families. It also checks the actual temporary execution roots of candidate
intake and update previews before their Cargo graph operations. Verification
and Gatehouse reuse the same rule on the toolchain preflight's captured config.
Static toolchain intake retains its separate dispatch before Cargo and does
not acquire this graph constraint. Explicit reader/baseline `--lockfile` options
do not authorise alternate Cargo selection. Concurrent filesystem changes and
general build-script/test subprocess containment remain outside this guarantee.

## Cargo-tool lifecycle

The direct trusted `cargo-barbican tool` family dispatches before Cargo workspace
discovery. `--repo ROOT` chooses filesystem governance; `--standalone` is
explicitly separate. Global `--data-dir` and `--cache-dir` retain private-store
ownership/type/containment checks. Candidate configuration never becomes the
origin policy or chooses an evaluator. The [tool guide](../user/cargo-tools.md)
owns prerequisites, human assessment and recovery guidance.

```text
cargo-barbican [--repo ROOT] tool review CRATE@VERSION [review options]
cargo-barbican [--repo ROOT] tool review --git HTTPS-URL --rev FULL-COMMIT
    --package NAME [review options]
cargo-barbican [--repo ROOT] tool accept REVIEW-ID --record COMPLETED-PATH
    [--approve-repo --repo-record REPOSITORY-COMPLETED-PATH] [operation options]
cargo-barbican [--repo ROOT] tool install REVIEW-ID
    [--root ROOT] [--replace-existing] [operation options]
cargo-barbican tool installation-check INSTALLATION-ID [--format text|json]
cargo-barbican [--repo ROOT] tool admission-check INSTALLATION-ID --bin NAME
    (--executable ABSOLUTE-PATH | --lookup-path | --cargo-subcommand NAME)
    [operation options]
```

Review options are repeated `--bin NAME`, `--features A,B`,
`--no-default-features`, `--all-features`, `--profile release|dev`, native-only
`--target HOST`, `--from INSTALLATION-ID`, `--cargo TRUSTED-PATH`,
`--rustc TRUSTED-PATH`, `--standalone` and `--format text|json`.
`--all-features` conflicts with `--features` and `--no-default-features`.
Operation options are `--standalone`, `--cached-admission --cache-reason REASON`
and `--format text|json`. Cached mode is opt-in for that operation, never a
fallback or stored default. `installation-check` has no freshness mode.

Schema-1 record IDs are domain-separated `cargo-tool:KIND:v1:SHA256`; a review
excludes mutable PENDING prose, while its completed assessment separately binds
the exact prose/reviewer and review. Evidence content excludes collection times
and generated freshness deadlines; observations separately bind fresh checks.
Material source/security/policy/evaluator changes invalidate old authority.

The native frozen graph protocol is qualified for the [listed native Cargo/rustc releases and commits](../../crates/cargo-barbican/src/native_rust_evaluators.json)
and resolver2/3. It retains real selected binary targets, features,
normal/build parentage and host/proc-macro context. Ambiguous/unbound/truncated
output refuses; it cannot fall back to the all-metadata graph. `declared_targets`
on an edge preserves Cargo metadata declaration alternatives (including inactive
or overlapping declarations), not a claim about the active predicate. Only the
native tree determines selected edges, contexts and features; declarations never
add units to scanner scope. Both original lock provenance and an explicitly
derived effective lock remain recorded.

Review verifies source and policy evidence without candidate build/execution.
Acceptance refreshes it and requires completed exact human assessment. Optional
repository publication is separate from local personal authority. Install
rechecks both and consumes unchanged verified sources through public native
`--path` staging with offline/frozen Cargo, ordinary roots and honest path-backed
tracking. Compiler artifacts must correspond to all selected installed outputs.
Temporary build artifacts may retain Cargo's hard links while their identity and
bytes are checked; installed outputs and native tracking files must remain
singly linked protected files.
Relative install roots resolve from the original invocation directory before
private staging; the captured absolute destination is passed to native Cargo.
No private Cargo ledger/cache editing, native source-identity substitution,
automatic source-mode fallback or implicit rollback is permitted.

Installation-check is all-output local static correspondence, including scoped
native tracking. Admission-check additionally proves the actual first consumer
selection, local authority, current originating policy, adverse knowledge and
any required repository approval. It cannot skip an unsupported first match or
certify interactive shell state. Unchanged continuing use has its own bound
context; it does not erase current policy, expiry or known-adverse checks.
Cargo external lookup prepends Cargo-home `bin` only when that path is absent
from process PATH; otherwise its existing position is preserved. Actual first
PATH Cargo and external executable identity are both checked independently.

JSON results have `schema_version: 1` and operation-scoped statuses:
`evidence-complete-pending-human`, `evidence-complete-blocked`,
`locally-accepted`, `installed-complete`, `local-correspondence`,
`consumer-admission`, `blocked-or-unavailable` or `invalid-input`.
Exit0 means scoped success, exit1 means blocked/unavailable/correspondence
failure, and exit2 means invalid command input. Complete blocked review returns
its evidence but fails. Existing commands retain their exit mappings.

The executable sends best-effort progress for `tool review` and `tool install`
to stderr in text and JSON modes. Each line contains a fixed phase label or
limit notice, elapsed seconds and optional inspection counts. Phases may
coalesce. Automation consumes the stdout result and exit code. Diagnostic
wording and timing are outside the parsing contract. The [Cargo-tool
guide](../user/cargo-tools.md#progress-diagnostics) describes terminal and
redirected output.

Collection bounds and one-writer/native-build limits are documented in the tool
guide. Native installer success never certifies benignness, reproducible builds,
general confinement or future consumer selection.

## IOC source inspection and reviewed findings

```text
cargo barbican ioc check <crate@version>... [--format text|json] [--output PATH]
cargo barbican ioc check --git URL --rev FULL_40_HEX_COMMIT --package NAME [--format text|json] [--output PATH]
cargo barbican ioc check --lockfile PATH [--format text|json] [--output PATH]
cargo barbican ioc review --inspection REPORT --review-record PATH [--package NAME[@VERSION]] [--source-id SOURCE_ID] [--path RELATIVE_PATH]... [--rule RULE_ID]...
cargo barbican pin exception [NAME[@VERSION]] --ioc --inspection REPORT (--review-record PATH | --record PATH) [--source-id SOURCE_ID] [--review-by YYYY-MM-DD] [--path RELATIVE_PATH]... [--rule RULE_ID]...
cargo-barbican tool exception REVIEW_ID (--ioc | --age | --advisory RUSTSEC-ID) (--review-record PATH | --record PATH) [--package NAME[@VERSION]] [--source-id SOURCE_ID] [--review-by YYYY-MM-DD] [--path RELATIVE_PATH]... [--rule RULE_ID]... [--standalone] [--format text|json]
cargo barbican gatehouse policy-check [--ioc]
cargo barbican gatehouse pre-release [--ioc]
```

IOC check, review and IOC pin-exception dispatch statically before Cargo
workspace discovery. They require no Cargo/rustc/scanner probes. Exactly one
explicit check selector is required; registry specs, Git tuples and lockfile
selection conflict. Git requires a canonical supported URL, full immutable
revision and uniquely resolved package. `--format` defaults to text. `--output`
always exclusively creates bounded canonical schema-1 JSON, independently of
stdout format, without replacing a file or following an unsafe path. Progress
and path notes use stderr.

Global `--repo` selects the filesystem-only originating policy directory.
Otherwise ancestor policy-marker discovery must be unambiguous. Unreadable,
malformed or ambiguous authority refuses; the inspected file's directory cannot
select policy. Without an origin, check uses labelled no-repository/no-allowance
policy, portable review works, and pin authority publication requires `--repo`.
No authoring command automatically initialises repository policy.

The lockfile is a captured read-only source set: every exact externally
identified registry/Git entry is inspected, including inactive/dev/optional
versions. Source-less local/path entries are explicitly outside this scope.
There is no metadata, resolution, feature or target selection and no lock
repair. Alternative registries, unbound source identities and unsupported
required inputs produce incomplete requested coverage. Complete-empty is valid
only for the named external-source scope, never an assertion about mutable
workspace code or the compilation graph.

A finding binds exact original source identity, canonical file path/hash, stable
built-in rule, scope semantics and its complete sorted occurrence set. Literal
matching can include comments and strings. Input and scanned counters are
separate. Partial occurrence sets remain visible and unapprovable; limits are
enforced before accumulating unbounded findings, snippets or report output.
Registry and Git use the same pure detector over verified original bytes;
rewritten Cargo transport inputs are not source authority.

`ioc review` writes only portable PENDING rationale. Exception authoring requires
exactly one explicit mode: `--review-record` creates PENDING content plus a grant
fragment without policy mutation; `--record` validates existing completed
content and current original source/finding evidence before publishing a
reference. There is no guessed record filename or implicit approval. Package,
source-ID, path and rule selectors match exactly, must be nonempty when supplied,
and never guess same-name registry/Git provenance. Review records are bounded
Markdown with one versioned JSON block; approved conclusions are
`expected-behaviour` and `false-positive`, with completed reviewer, UTC timestamp
and rationale. No human-authorship attestation is imposed.

Repository records are safe relative paths under the captured origin. They are
referenced by `[[rust.ioc_records]]` rows (`record`, `record_sha256`) independently
of active families. This supports pre-add review without adoption, pinning,
source allowlisting or an execution-surface grant. Tool records are relative to
the originating repository or standalone private data-store root, never cwd or
policy.toml. Tool references additionally bind exact Subject/base policy;
scaffolding may use a blocked stored review without first accepting it.
Completed record bytes are re-read at policy capture, current/cached/continuing
eligibility and final publication guards. Mutated, removed, unsafe or expired
records cannot retain old authority. IOC deadlines are optional; an explicit
`--review-by` is the end of that UTC date and must match completed content.
Existing advisory/age deadline rules are unchanged.

For `tool exception --age` and `--advisory RUSTSEC-ID`, select exactly one
registry finding from the stored typed dossier, including blocked dossiers.
`--package NAME[@VERSION]` and `--source-id` disambiguate; omitted selectors are
permitted only for one eligible finding. `--path` and `--rule` are IOC-only.
Age selects release-age findings, never yanks. Advisory selection requires an
assigned canonical RustSec ID; provisional/body-only identities and Git are
ineligible. Authoring invokes no evaluator, scanner, network or candidate code.

New age/advisory scaffolds require explicit finite `--review-by YYYY-MM-DD`,
covering that entire UTC date. They exclusively create PENDING `ToolException`
JSON with exact derived subject/package/checksum/base-policy bindings (and
advisory body digest). Complete `reviewer` and embedded `review_record` prose;
leave `reviewed_at_utc=0` and its digest as scaffolded. `--record` checks the
selected binding and derives completion time and prose digest only for this
unreferenced sentinel draft. Valid finalised metadata is preserved on retry;
future metadata, incomplete reviewer/prose and expired records refuse.

Publication finalises the same bounded authority-relative JSON file, then adds
its path to `[tools].exception_records`, preserving unrelated TOML/comments.
It rejects duplicate configured exception values. Referenced files are live
authority and are never normalised or renewed: only unchanged valid idempotent
publication succeeds. To change an active record, explicitly remove its
reference, review and re-add. Byte, policy, expiry and cancellation guards run
before mutation; a failed second write can retain completed unreferenced JSON
at the reported path. This is not a cross-file transaction or protection from
a hostile same-user writer. Recollect tool review under the changed full policy,
then complete assessment and accept. No installation or repository admission
follows from exception authoring; other findings and hard blockers remain.

The narrow IOC exit is 0 only for complete source/custody/IOC coverage with every
finding absent or currently reviewed-allowed; 1 denotes unresolved policy,
source integrity, unavailable/incomplete evidence or current authority failure;
2 denotes invalid selector/argument usage. Independent age, yank, advisory and
general execution-risk policy are not silently added to this verdict. Their
observations remain retained and their owning tool/general gates still block.
Existing inspect/candidate share IOC disposition but preserve broad non-IOC
risk and exit semantics. `--ioc` explicitly composes locked-source checking
after Gatehouse conformance and before build/test; default workflows and verify
remain unchanged.

The canonical public check result has `schema_version: 1`, `operation:
"ioc-check"`, `status`, optional `origin`, `checker_sha256`,
`detector_semantics`, `authority_records`, captured `input`, a nested
`inspection` and aligned `decisions`. Inspection contains scope, exact source reports, explicit excluded
entries and errors. Each decision exposes complete, allowed, blocked and errors;
reviewed matches remain raw findings. Incomplete source acquisition can emit an
explicit incomplete result, while a fatal command-context error emits a
schema-1 diagnostic with `blocked-or-unavailable` (or `invalid-input`) status.
Neither form is a benignness proof. Untrusted reports are revalidated against
original source before any applicable authority publication.

`input` binds the requested source set, including requests that could not be
inspected. It contains `lockfile` (null or `{path, sha256}`),
`requested_source_count`, `source_set_sha256`, and sorted, deduplicated
`requested_sources`. Each row contains `source` and `coverage`. Source variants
are `crates-io` (`name`, `version`, optional `checksum`), `git` (`url`, full
`rev`, `package`, optional `version`), or `unsupported` (`name`, `version`,
`source_sha256`). Coverage is `inspected` with the exact `source_id`,
`unavailable` with a reason, or `uninspected` after collection failed before
that request. An inspected row must bind matching evidence; unavailable or
uninspected rows cannot accompany a complete collection.

The source-set digest covers the canonical requested identities, independently
of acquisition progress. A `locked-external-source-set` inspection requires
the captured lock path and SHA-256 of the original bytes; an
`explicit-exact-source-set` inspection has no lock descriptor. Unknown or
mismatched scopes, removed descriptors, changed request counts/digests, and
unbound or duplicate inspected sources are rejected. Missing or unreadable
lock input produces a diagnostic rather than an invented lock hash or a clean
empty report. The lock descriptor identifies the inspected input; it does not
select policy authority or establish the active compilation graph.

Source knowledge is shared with the tool lifecycle. New unmatched IOC findings,
conflicts and interrupted collection affect older relevant cached evidence.
Allowances never clear raw adverse facts or forgive missing coverage. Rechecking
saved immutable findings does not renew their observation time or prior review
completion time. See [the workflow](../user/ioc.md) and
[DD-002](../architecture/decisions/dd-002-ioc-reviewed-findings.md).

## Toolchain intake and early admission

Use the direct already trusted `cargo-barbican` executable to review a candidate.
`cargo +<already-trusted-toolchain> barbican …` is also a launcher option for
static review; ordinary Cargo dispatch can select a repository's candidate
before Barbican starts. Neither launcher selection nor static review grants
candidate execution authority.

Global `--repo <root>`, `--data-dir <private-root>` and `--cache-dir <private-root>`
are available for intake and applicable early gates; static admission CI
scaffolding also accepts `--repo`. These global paths resolve from the invocation
directory. Other legacy commands reject these intake options. Default data is
per-user Application Support on macOS or XDG data on
Linux, separate from disposable cache. Explicit storage paths do not waive
ownership, containment, file-type or applicable Cargo environment checks.

```text
cargo-barbican [--repo ROOT] toolchain review EXACT-STABLE
    [--standalone] [--host HOST] [--profile minimal|default]
    [--component COMPONENT,...] [--target TARGET,...]
    [--min-age-days DAYS] [--format text|json]
cargo-barbican [--repo ROOT] toolchain accept REVIEW-ID --record COMPLETED-PATH
    [--approved-repo APPROVED-ROOT] [operation options]
cargo-barbican [--repo ROOT] toolchain admission-check [REVIEW-ID]
    [operation options]
cargo-barbican [--repo ROOT] toolchain install REVIEW-ID
    --rustup-executable EXACT-TRUSTED-PATH [--allow-initial-default | --add-components]
    [operation options]
cargo-barbican [--repo ROOT] toolchain adopt REVIEW-ID [operation options]
cargo-barbican [--repo ROOT] toolchain installation-check REVIEW-ID [operation options]
cargo-barbican --repo ROOT toolchain activate REVIEW-ID [operation options]
cargo-barbican toolchain trust show [--format text|json]
cargo-barbican toolchain trust refresh
    [--public-key PATH --fingerprint FULL-FINGERPRINT] [--format text|json]
cargo-barbican toolchain trust approve PROPOSAL-ID [--format text|json]
```

Operation options are `--standalone`, `--cached-admission --cache-reason REASON`,
`--rustup-home PATH`, `--min-age-days DAYS`, and `--format text|json`. `--repo` and `--standalone` cannot
be combined. Repository admission and activation require repository context.
A standalone `--min-age-days` override must be explicitly repeated on every
acceptance, install, adoption or inspection operation; omission recomputes the
default seven-day policy. Even an explicit value of seven records distinct
operator provenance and must be repeated. Stored review policy never supplies
an implicit waiver. Repository review and operation overrides are rejected;
configure checked-in `release_age.minimum_days` or an exact scoped age exception.
Installation inspection accepts standalone context; it verifies current accepted
bytes and known facts without creating an installation, execution or admission
grant. `installation-check` is static inspection: omit `--cached-admission`
and `--cache-reason`; fresh-admission modes do not apply and are refused.
Cached admission is an explicit per-operation request, bounded by the
oldest required mutable-source check (at most 24 hours) and any earlier expiry.
It is never an automatic fallback or a saved operating mode. Continuing admitted
use in the same repository checks current policy, deadlines, adverse facts and
installed bytes without imposing that fresh-operation 24-hour limit.

Review returns an exact review ID, selected archive identities, source coverage
and findings, a concrete dossier/source directory and a human template path.
Acceptance requires completed exact prose, explicit residual-uncertainty and
finding assessments, and a separate current local personal acceptance. With
`--repo`, it publishes portable evidence before the repository admission
reference. An empty local store can explicitly accept the existing portable
review: online collection reconstructs and checks current facts; explicit cached
import requires checked-in original authenticated inputs, source snapshots and
independently verified archive cache bytes. It preserves the repository author's
assessment and repository bytes while recording the new local acceptance time.
A changed source identity produces a new review requiring assessment.

Toolchain RustSec crates-corpus intake accepts the exact declared placeholder
`RUSTSEC-0000-0000` only at `RUSTSEC-0000-0000.md` or
`RUSTSEC-0000-0000.<slug>.md`, where the non-empty slug consists of lowercase
ASCII letters/digits in segments separated by single hyphens. Assigned
RustSec records retain exact filename/ID parity; the Rust corpus retains its
assigned CVE rule. Unsupported input refuses with its source path, including
when first parsed inside the bounded archive.

Provisional findings use `rustsec-provisional:<source-record-digest>` followed
by the existing category/package@version/component scope. The domain-separated
source identity binds the authoritative crates namespace, full corpus-relative
path and SHA256 of the exact UTF-8 record bytes. Assigned finding IDs remain
unchanged. Only semantically identical repeated rows consolidate; conflicting
values for one finding identity refuse. No schema migration or assigned-ID
exception grant follows from a provisional reference.

Generated templates retain the exact `Assessed-Finding: <id>` grammar and one
overall `Rationale:` field, with a separate `Finding context:` line carrying
bounded rationale. Provisional context includes the declared placeholder,
source path, exact commit and affected status. Every individual finding remains
required in completed prose. Provisional status neither weakens the known
applicable adverse-finding refusal nor adds a wait-for-assignment gate.
Assignment or material path/body changes on fresh collection cannot reuse a
prior assessment. Exact retained historical evidence remains unchanged for
otherwise permitted cached/continuing operations; newer retained facts,
conflicts, source expiry and exact consumer bindings still apply. There is no
background upstream polling or automatic assignment discovery.

`accept --approved-repo APPROVED-ROOT` additionally requires an independent
governance checkout whose origin the caller has already authenticated. Before
opening local data/cache stores, it compares the candidate's admission-enabled
toolchain and release-age policy, exact pin, selected toolchain admission and
complete referenced review/evidence/original-input/source/exception bytes with
that checkout. Unrelated dependency review edits are allowed. `--record` must
name the exact review path in the approved checkout. Both roots and their bound
inputs are rechecked before acceptance publication. This option compares inputs;
it does not authenticate GitHub approval origin or turn prose into authority.
Fresh acceptance is established in the candidate's actual repository root;
local bindings cannot be copied from an approved checkout. Normal fresh-evidence
requirements still apply. See the [maintainer-dispatched CI contract](../user/ci.md#maintainer-dispatched-admission).

Current review evidence uses nested `evidence.schema_version: 2` and a
`component_sources` row for every exact selected archive. Each row binds source
commit/tree/package provenance, the represented Rust-root/std/Cargo inventory,
its source snapshot, coverage limits and, for docs, static asset counts/digest.
Missing or mismatched required relationships refuse; residual unknowns still need
explicit assessment. Legacy schema-1 evidence retains its original identity only
for the previously supported macOS ARM64 minimal closure with optional host
Clippy/rustfmt. Generic default/docs reviews require new collection and assessment,
including on an otherwise fresh `--cached-admission` route.

`install FINAL-REVIEW-ID --add-components` explicitly extends an occupied
exact-release slot. The final accepted subject supplies every existing and new
archive; claimed installed component names are only a subset hypothesis until
the full base is verified against those authenticated inputs. Require minimal
compiler closure, same original manifest/release/host, no unknown extra files,
and only the missing selected components. Preserve old payload identities,
bytes, ownership and modes; allow only the exact aggregate bookkeeping delta.
An absent slot or `--allow-initial-default` conflict refuses. Full final
correspondence is a verified no-op before evaluator/creation-mode checks.
Ordinary install never silently switches to additive repair. Failed/cancelled
addition preserves observed state. No binding is published before complete
final verification; cancellation observed after completed publication reports
and retains that binding.
No prior execution or other repository admission is inferred.

Addition output and retained operation intent use `operation: "add-components"`.
Eligibility includes optional `component_addition` with exact
`installed_components` and `added_components` arrays of `[package, target]`
pairs; the subject binds the complete final selection. Intent is retained
before effects, and verified base/delta scope before even isolated evaluator
help. A no-op has an empty added array and `already_present: true`. Ordinary
operation receipts omit the new optional field, preserving their encoding.

`admission-check [REVIEW-ID]` checks continuing repository admission and requires
a matching existing installation. It does not replace accept/install's pre-install
eligibility decision. Install/adopt/installation-check/activate continue to take
the review ID; personal acceptance is a separate internal record.

Trust show displays approved material, retained adverse observations and pending
bundled proposals. Refresh displays exact proposed material, its base and the
private proposal path; approve requires that exact proposal ID and unchanged
base. Unchanged refresh updates check time without fabricating approval time.
Authenticated adverse observations are retained before refusal. Trust records,
personal acceptance and installation correspondence are distinct local facts.

Successful intake output is text by default. `--format json` emits one JSON
object with `schema_version: 1`, `operation`, `status`, and operation-specific
fields. Review includes `subject`, `evidence`, `policy`, `review_template`,
`dossier_directory` and `source_directory`. Acceptance/install/adopt/activation
include `eligibility`, with the evaluated operation, exact identities, time and
mode; explicit cached mode records its reason, oldest check and expiry.
Success exits 0; operational/policy refusal exits 1 with a terminal-escaped
`FAIL toolchain intake: …` diagnostic on stderr; parser usage errors exit 2.
Failures do not promise a JSON result. During installation, observed SIGINT/TERM
cancellation in static verification prevents an installed-success result and a
new continuing-use binding. Prior bindings and operation intent/history remain.
Diagnostics distinguish retained installed data/default effects and any binding
already published before cancellation was observed; no deletion rollback is implied.
Static review, acceptance and activation
never claim compatibility success; activation directs the operator to the
existing explicit verify or pre-release gate.

When `[toolchain].require_admission = true`, `verify`, `gatehouse policy-check`,
`gatehouse pre-release` and legacy `toolchain check` perform canonical admission
and installed-correspondence checks before any Cargo delegate. Explicit nested
package roots cannot evade ancestor governance; a positively declared independent
`[workspace]` root can anchor itself. Ambiguous membership and `package.workspace`
require explicit correction/root selection, without asking Cargo to resolve them.
The guard allows an exported `RUSTUP_TOOLCHAIN` only when it exactly equals the
fully qualified pinned and accepted release-host slot; aliases, bare releases
and paths fail closed. It rejects other ambient Rustup source/fallback controls, relative
inherited root controls, exact-root Rustup directory overrides, and effective
Cargo environment/executable controls from the target root, ancestors and Cargo
home. These checks apply even with explicit storage paths and run again before
delegation. Existing trusted launchers remain the trust assumption; no arbitrary
PATH attestation is implied. Opt-in false preserves legacy behavior.

Native installation/adoption/activation qualification is narrower than manifest
metadata support: see [toolchain workflows](../user/toolchains.md), the
[original native qualification](../dependency-reviews/2026-11-04-native-toolchain-qualification.md)
and [default/docs qualification](../dependency-reviews/2026-11-10-native-default-docs-qualification.md).
The qualified macOS ARM64 route covers minimal/default profiles and supported
host docs/Clippy/rustfmt and target-independent rust-src additions, including
explicit existing-slot additions. Exact qualified evaluator identities and
regular-file invocation constraints are listed in the linked guide; every selected release still needs its own
current admission evidence and acceptance.
Unsupported native evaluator cases fail closed before candidate execution.
Fresh installation also checks that private file/directory creation yields
`0644`/`0755` before the first evaluator process. Unsupported creation modes
refuse with command-local `umask 022` guidance, without changing the umask,
repairing payload modes or changing a default. Existing-slot verification does
not require this creation-mode preflight.

## Repository integration and the Barbican release pin

`self init --barbican-version <N.N.N>` creates a missing `barbican-version`
file. Existing pin conflicts block scaffolding that consumes the pin. The
exact stable version is a single ASCII line with a trailing LF. A shipped
`policy init` invocation continues to use the same scaffolding implementation.

`self status` uses a filesystem-only repository root and reports installation,
version and integration evidence. Explicit violations make its status nonzero.
Optional capabilities and unresolved custom runner wiring are informational.

`self upgrade <N.N.N>` installs and verifies the requested exact release
through the attested installer, then atomically changes the existing repository
pin. Installation and pin publication coordinate across cooperating writers.
Subsequent runner setup chooses the pin's version directory. Release
activation is scoped to the runner's environment.

Repository gates diagnose a mismatch with the opted-in pin. A trusted
controller may supply an absolute `--approved-barbican-pin` outside the
candidate checkout as the effective release. That option takes its authority
from the independent controller. Suggested changes in candidate policy do
not change the effective pin. Help, version, status and upgrade remain
available for recovery.


## Subcommands

```text
cargo barbican --version
    Print the shipped cargo-barbican version.

cargo-barbican toolchain evaluator-versions
    List exact Rust releases for protected comparison and reviewed Cargo tools
    on macOS ARM64 and Linux x86-64. Print one release per stdout line in
    ascending version order. Read this binary's embedded table without
    repository discovery, storage, network requests, or tool execution.
    Success exits 0. All other prerequisites of the selected workflow apply.

cargo barbican toolchain check
    Check exact Rust toolchain conformance over the discovered current workspace.
    Validate rust-toolchain.toml, active rustup/Cargo/rustc/rustdoc release/host
    agreement, executable environment overrides and effective Cargo controls.
    Validate ordinary config and selected-nextest alias controls without probing
    nextest installation/version. No additional options or format modes.
    Reuse the canonical Gatehouse/verify owner and its Toolchain check: PASS/FAIL
    tokens, stdout evidence/stderr diagnostics and 0/1/2 success/failure/usage
    convention. Config/operational errors may have only central stderr FAIL.
    No inventory/audit/pins, metadata, dependency resolution, build/test or policy
    rewriting. Version probes and workspace discovery remain evidence subprocesses;
    this is not binary provenance, a sandbox or a persistent eligibility receipt.
    Use for diagnosis or fresh eligibility before separate evidence. Pre-release,
    policy-check and verify keep their own internal conformance checks and reuse;
    users need not run this separately before those gates.

cargo barbican age [--min-age-days N] <crate@version>...
    Check that each crate@version was published at least N days ago
    (default 7). The default comes from `barbican.toml`
    `[release_age].minimum_days`, falling back to 7 when the file or key is
    absent. `--min-age-days` overrides the config for the current command.
    A matching reviewed release-age exception in `reviewed-targets.toml` can
    allow a too-fresh exact version when its review record is completed and its
    reviewed checksum matches the fetched crates.io artefact. Completed means a
    regular, non-symlink, non-empty record without the scaffold pending marker.
    Pure HTTP GET to the crates.io API.

cargo barbican age-lock [--base-ref REF | --base-lockfile PATH] [--lockfile Cargo.lock] [--min-age-days N]
    Diff Cargo.lock against a baseline lockfile. By default the baseline is
    the requested workspace file at captured `HEAD`. Blob paths are mapped
    into the Git worktree even for nested Cargo workspaces. `--base-lockfile`
    provides an explicit non-git baseline
    file instead. For every newly selected crates.io version, verify release
    age. Catches too-fresh transitive selections.
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    Reviewed release-age exceptions are honoured through the same shared
    release-age policy path as `age`.

cargo barbican pick [--min-age-days N] <crate|crate@range>
    Discover the newest crates.io version matching a Cargo semver requirement
    while applying release-age policy. When no range is supplied, all stable
    versions are candidates. The command drops yanked versions, pre-releases,
    semver-incompatible versions, and versions below the minimum release age,
    then prints the selected exact `crate@version`.
    The excluded-candidate list itemises the policy-driven exclusions (yanked,
    pre-release, too-fresh, and malformed versions) one per line, but collapses
    the plain out-of-range versions into a single
    `N versions excluded: outside requested range` summary line, so a wide range
    such as `serde@^1` does not bury the policy-relevant exclusions under one
    line per non-matching version.
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    Reviewed release-age exceptions are honoured through the same shared
    release-age policy path as `age`.
    Pure HTTP GET to the crates.io API.

cargo barbican resolve [--min-age-days N]
    1. Capture valid regular `Cargo.lock` bytes/permissions or genuine absence.
    2. Run `cargo generate-lockfile` against the current manifests.
    3. Recheck newly selected crates.io versions against the pre-resolve
       graph. First creation checks every selected crates.io version.
    4. On supported returned failures restore original bytes/permissions or
       prior absence when the last safely observed output still matches.
       Detected external changes are preserved and fail; no stale success.
    Existing invalid/unreadable, symlinked, nonregular or multiply-linked
    lockfiles cannot become bootstrap. Generation is in place; no build/test
    is requested and ordinary Cargo executable/configuration trust applies.
    First-resolution provenance is explicit; this prepares review facts, not
    dependency approval or an empty historical baseline.
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    The post-resolution lockfile recheck honours the same reviewed release-age
    exceptions as `age`.

cargo barbican update [--dry-run] [--min-age-days N] <crate@version>...
    1. Run `age` on each spec.
    2. Use `cargo metadata` to disambiguate package IDs when a crate name
       appears at multiple versions in the lockfile.
    3. Run `cargo update --workspace -p <package-id> --precise <version>`
       for each spec.
    4. Recheck newly selected crates.io versions against the pre-update
       `Cargo.lock` snapshot.
    Update requires a valid existing lockfile before HTTP/mutating-delegate work.
    Metadata and every precise update have separate before/after checkpoints,
    including write-then-error. Later failures restore the original graph and
    original permissions, never an intermediate graph. Both mutation commands
    explicitly finalise delegate, parse, policy, HTTP and output failures.
    They require one writer; observable conflicts are preserved. This does not
    close hostile check/write races or transact across manifests/config/caches.
    Drop recovery is conditional best effort after safe output capture; no
    guarantee applies during unobserved delegate panic, abort or power loss.
    With `--dry-run`, perform the update in an internal temp workspace and
    print a summary/diff preview of the would-be `Cargo.lock` change instead
    of mutating the repo.
    Dry-run preview honours Cargo configuration at or below the copied
    workspace root and in `$CARGO_HOME`. Ancestor `.cargo/config.toml` files
    between the workspace root and `$HOME` are not copied into the preview
    workspace, so they can make dry-run resolution differ from an in-place run.
    The dry-run workspace copy preserves relative symlinks only after proving
    their fully resolved target remains inside the source workspace and does
    not point into skipped `.git` or `target` paths. Absolute, broken,
    looping, escaping, or skipped-target symlinks fail the dry-run setup rather
    than being dereferenced or silently skipped.
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    The initial candidate age check and the post-update lockfile recheck both
    honour the same reviewed release-age exceptions. They are printed as two
    distinctly labelled phases so the pre-update candidate check and the
    post-update recheck read as two phases rather than a repeated line.

cargo barbican assess [--base-ref REF | --base-dir PATH] [--policy-mode strict|elevated-risk] [--lockfile Cargo.lock] [--min-age-days N]
    Diff the current Rust dependency state against a baseline dependency
    state and classify the change as `routine-safe`, `elevated-risk`, or
    `policy-violating`. By default the baseline is the current workspace
    state at `HEAD`. `--base-dir` provides an explicit non-git baseline
    directory containing the comparison `Cargo.lock` and workspace manifests.
    Git lockfile/manifests share one captured commit and workspace prefix.
    Absolute current paths inside the workspace map to their logical relative
    file under the selected baseline; outside absolute paths have no implicit
    parallel layout. Explicit filesystem routes do not require Git. Missing
    refs, object-read failures and parse corruption remain distinct failures;
    there is no empty-baseline or alternative-ref fallback.
    The first slice is post-add Rust assessment only. It checks:
    - new direct dependencies across workspace Cargo.toml files
    - new non-crates.io direct dependency specs
    - newly selected crates.io versions below the minimum age
    - newly selected yanked crates.io versions
    - non-crates.io source changes in Cargo.lock
    - newly introduced native `-sys` crates
    - new or changed `build.rs` and `proc-macro` surfaces in newly selected packages
    - failed inspection of dependency surfaces required by the first slice
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    Matching reviewed release-age exceptions are rendered in
    `Allowed policy exceptions:` and do not contribute to age-violation
    findings. Yanked crates and exception checksum mismatches remain blocking.
    Matching reviewed execution-surface allowances are rendered in the same
    `Allowed policy exceptions:` section and do not contribute to the
    `elevated-risk` classification by themselves. The matching family
    `review_record` must exist before `assess` trusts the allowance.
    Enabled `[high_scrutiny]` keys decide which elevated-risk findings are
    active. The default `--policy-mode strict` path is fail-closed: any
    blocking finding, including a required inspection failure, or any enabled
    elevated-risk finding returns exit 1. `--policy-mode elevated-risk`
    accepts elevated-risk findings with exit 0 while still printing the
    elevated-risk classification and still failing any `policy-violating`
    result.

cargo barbican inspect [--min-age-days N] <crate@version>...
    Pre-add deep review for one or more exact crates.io candidates.
    The first slice is Rust-only and crates.io-only. For each exact spec it:
    - checks the version against the same release-age policy used by `age`
    - fetches crates.io version metadata and the published `.crate` tarball
    - computes the tarball SHA-256 locally and cross-checks it against the
      published checksum
    - inspects `.cargo_vcs_info.json` when present for upstream provenance hints
    - enumerates `build.rs`, `proc-macro`, and native `-sys` / FFI surfaces
    - runs a fixed high-scrutiny IOC scan over build-time and proc-macro-relevant sources
    - prints a structured report suitable for a checked-in dependency review record
    The command classifies each candidate as `routine-safe`,
    `elevated-risk`, or `policy-violating`.
    IOC hits, checksum mismatches, and required-inspection failures are
    `policy-violating`. `build.rs`, `proc-macro`, and native `-sys` / FFI
    surfaces are `elevated-risk`.
    The first slice is fail-closed for routine intake: any non-routine result
    returns exit 1.
    On a `policy-violating` verdict the report adds a `verdict basis:` line
    naming which evidence drove it — the release-age gate, a checksum mismatch,
    the IOC hits, or inspection failures. When IOC hits drove it, it also prints
    reviewed-family remediation: review the flagged execution surface in the
    crate source and, if it is acceptable, record the crate in a reviewed family
    with an `allowed_surfaces` allowance so the repo intake gate (`assess`,
    `pin check`, `verify`) admits the surface. Recording does not change what
    `inspect` reports, which stays fail-closed and never consults allowances.
    The remediation points at `cargo barbican pin add`, at
    `docs/user/configuration.md` for the `allowed_surfaces` mechanism, and at
    `gatehouse candidate` for a fuller dossier. A checksum mismatch, yanked or
    too-fresh release, or inspection failure prints the `verdict basis:` line
    without that remediation, since `allowed_surfaces` cannot address them.
    When `--min-age-days` is absent, the command uses the same
    `barbican.toml` release-age default as `age`.
    Matching reviewed release-age exceptions are rendered visibly in the
    release-age line. They can only allow too-fresh releases; yanked releases
    and checksum mismatches remain `policy-violating`.
    Unlike `assess`, `inspect` does not consult reviewed execution-surface
    allowances: its verdict is fail-closed and never suppressed by an
    `allowed_surfaces` entry.

cargo barbican gatehouse re-pin (--base-ref REF | --base-dir DIR)
    Discover drifted reviewed registry targets, prove every previous reviewed
    identity against a nonempty matching baseline set, and require every
    current identity to be newly selected relative to that baseline. A Git
    reference is resolved once to an immutable commit. A baseline directory
    supplies both manifests and Cargo.lock. There is no HEAD default.
    Run canonical age-lock then strict assess; only after both pass publish
    one aggregate pin refresh. An unrelated addition cannot explain another
    target's drift. Missing targets, source transitions, ambiguous siblings
    and same-version checksum changes/backfill require deliberate manual
    recovery rather than automatic re-pin. Unchanged Git entries are retained.
    The two evidence stages share an invocation-local exact-release cache and
    captured time while keeping their own output and verdicts. Any evidence
    failure leaves policy and records untouched. No-drift success still runs
    evidence and reports only that no refresh is needed. Success never completes
    human review, renews grants, runs inspect/audit/verify, or builds/tests.

cargo barbican gatehouse policy-check
    Check the current Rust workspace without building or testing workspace code.
    Runs four blocking stages, in order: exact toolchain conformance,
    inventory --enforce for direct-dependency coverage, audit, and strict
    reviewed pin enforcement. Normal workspace discovery includes member
    invocation. No baseline, stage selection, bypass, new config or JSON mode.
    Requires reviewed-targets.toml with at least one active Rust family;
    standalone pin check retains its optional-policy skip behaviour.
    Pins retain completed-record, exact version/checksum/direct/source and exact
    Git coverage checks. Audit retains configured licence/source/ban checks,
    advisory disclosure, source-bound exceptions and expiry at invocation time.
    Inventory's transitive/surface backlog remains observational. This does not
    add release-age, comparative assess or archive/IOC checks.
    Valid nextest configuration and applicable alias controls are retained,
    without requiring or probing the test executable. Canonical conformance
    runs once and its captured Cargo configuration is reused for pins.
    Fails fast. Returned stage failures print Gatehouse policy-check: FAIL
    (toolchain|inventory|audit|pins). Operational errors use the ordinary
    stderr FAIL diagnostic and may have no aggregate stdout failure token.
    Exit codes remain 0 success, 1 policy/operational failure, 2 usage error.
    Success prints Policy checks only; build/test not run. followed by
    Gatehouse policy-check: PASS. No Verify, pre-release or execution OK token.
    Manifests, Cargo.lock, reviewed policy and records are not rewritten.
    Version probes, frozen metadata and intended scanners are permitted;
    scratch files, advisory databases and caches may update. There is no
    sandbox, binary-attestation, cached-build certification or persistent PASS.
    Consumers own execution-cache identity. Use gatehouse pre-release for the
    full release gate; generated CI keeps that default.

cargo-barbican --repo ROOT gatehouse compare --base-ref COMMIT --policy-dir DIR
    --toolchain-bin DIR --cargo-home DIR --cargo-deny FILE [--cargo-audit FILE]
    [--git FILE] [--ioc] [--format text|json]
    Produce pre-build comparative evidence for an already-resolved workspace.
    Start the already verified direct checker. Governance and exact baseline
    checks precede ordinary Cargo discovery. `COMMIT` is the full, available
    Git commit ID. The baseline lockfile and manifests come from that commit.
    The protected external `--policy-dir` supplies the comparison authority.
    The applicable candidate inputs must match its approved policy and review
    bytes. The evaluator, cache and scanner flags refer to pre-provisioned
    trusted local inputs. Unsupported or unavailable prerequisites fail closed.
    The workflow reuses the age, inventory, audit, strict assessment and pin
    owners. Explicit `--ioc` additionally checks the exact external lock
    sources. After an ordinary rejection, safe independent checks can add
    evidence while the rejection remains binding. Observed cancellation stops
    later work. The workflow dispatches no builds or tests. See the
    [consumer guide](../user/comparison.md) for setup and scope.

    JSON writes one schema 1 report to stdout for a parsed invocation.
    Its `operation` is `gatehouse-compare`. `outcome` is `passed`, `rejected`,
    `unavailable`, `error` or `cancelled`. `stages` contains ordered `id`,
    `status` and `reason` fields, with `skipped` for stages that did not run.
    `baseline`, `candidate`, `policy`, `checker`, `evaluator` and `coverage`
    describe this invocation. `baseline` carries `requested_commit`, the
    resolved `commit` and input identities. Their unavailable observations
    are null.
    Coverage identifies limits including previously locked feature activation,
    mutable workspace source and build/test. Do not consume human diagnostics
    as structured evidence. Both exit 0 and `passed` are needed for a consumer
    to proceed under its own execution policy. Observed cancellation exits 130
    when the process can report it. It can arrive after the JSON has been
    written. A missing report is failed evidence.

cargo-barbican --repo ROOT gatehouse update-preview CRATE@VERSION [--from VERSION]
    --base-ref COMMIT --policy-dir DIR --toolchain-bin DIR --cargo-home DIR
    --cargo-deny FILE [--cargo-audit FILE] [--git FILE] [--ioc] [--format text|json]
    Stage the exact committed workspace, validate its inputs before Cargo,
    resolve one crates.io update under existing manifest requirements, and
    compare the resulting graph with the captured baseline. Supply a protected
    advisory database in the selected Cargo home. Registry resolution and
    archive acquisition use separate private storage, followed by frozen
    metadata and the existing protected comparison. Ambiguous selection,
    unsupported inputs and incomplete archive evidence fail closed. The
    caller's worktree and Cargo home stay untouched. The report includes the
    full proposed lockfile diff. The workflow performs no build or apply.

cargo barbican gatehouse pre-release
    Run the standard pre-release supply-chain workflow over the current Rust
    workspace. The workflow is fail-fast and runs, in order:
    - exact `rust-toolchain.toml` and active toolchain conformance
    - `inventory --enforce`, as the blocking direct-dependency coverage floor
    - `audit`, as a blocking advisory and source-policy gate
    - `verify`, as the blocking reviewed-target, locked-build, and locked-test gate
    Missing or floating toolchain policy, higher-precedence toolchain
    executable controls, unverifiable rustup/Cargo/rustc/rustdoc facts, uncovered direct
    dependencies, external direct sources, unavailable exact
    graph facts, or missing reviewed policy stop before audit. Uncovered
    transitive packages and undeclared execution surfaces remain labelled
    observational backlog. `verify` includes the default `pin check`, so the
    workflow does not run a duplicate pin-check step. The base commands retain
    their existing policy semantics and output. The workflow adds no exceptions
    or policy configuration. Success ends with `Gatehouse pre-release: PASS`.

cargo barbican gatehouse candidate [--preserve-sandbox] <crate@version>
    Assemble a human-readable candidate-intake dossier for one exact crates.io
    dependency candidate without mutating the current repo. This is a workflow
    convenience layer over the base evidence commands, not a separate policy
    engine. The first slice:
    - runs the same exact-candidate inspection used by `inspect`
    - creates a disposable minimal Cargo project pinned to `=version`
    - generates the sandbox `Cargo.lock` with Cargo
    - runs `cargo tree --edges normal` in the sandbox
    - runs `cargo audit` in the sandbox
    - renders one dossier on stdout
    The command does not build, test, or execute the candidate package. It
    resolves metadata and lockfile state, runs static inspection of the
    published crate tarball, renders Cargo's dependency graph, and audits the
    generated lockfile.
    Because the dossier uses the same inspection path as `inspect`, reviewed
    release-age exceptions are rendered visibly in the inspect evidence and
    checksum mismatches remain blocking. A `policy-violating` inspect verdict
    carries the same `verdict basis:` line and reviewed-family remediation into
    the dossier, minus the self-referential pointer back to `gatehouse
    candidate`.
    The sandbox is removed by default. `--preserve-sandbox` keeps it for
    manual inspection and prints the sandbox path. Any failed required evidence
    step returns exit 1 after rendering the failure in the dossier.

cargo barbican self init [--toolchain <exact-channel>] [--ci <system>]
  [--barbican-version <exact-version>]
    [--ci-bootstrap CONFIG.json | --ci-comparison CONFIG.json] [--pre-commit-hook]
    Create the explicit policy scaffold for adopting cargo-barbican in a repo.
    It creates missing:
    - `barbican.toml`
    - `deny.toml`
    - `reviewed-targets.toml`
    - `docs/dependency-reviews/`
    - `docs/dependency-reviews/README.md`
    - `docs/dependency-reviews/record-template.md` — reusable PENDING starting point
    - `rust-toolchain.toml`, only when absent and `--toolchain` supplies an
      exact full release, numbered beta prerelease, or dated nightly; the
      generated file uses rustup's `minimal` profile and reports that choice
    `deny.toml` carries a normal `[advisories]` table for direct cargo-deny use
    plus the preserved bans and sources posture. `cargo barbican audit` still
    owns advisory disclosure at runtime: it forces maximum disclosure when
    invoking cargo-deny and treats native ignores only as compatibility input,
    never as authorisation.
    It does not create active reviewed families, dependency review records, or
    inventory reports.
    Existing regular files are preserved. Existing `barbican.toml` is read
    and validated. Existing `rust-toolchain.toml` is validated and preserved;
    missing, floating, path-based, legacy-shadowed, or conflicting toolchain
    policy blocks that item and blocks CI workflow creation. Malformed config fails before dependent scaffold files are
    created. Symlinks, directories, and other wrong-type paths at scaffold
    locations or existing scaffold ancestors fail closed rather than being
    followed or overwritten.
    `--ci <system>` additionally emits a CI workflow. The only supported value
    is `github`. With default selection and toolchain admission disabled, it writes
    `.github/workflows/barbican.yml`: a workflow that downloads the exact
    verified Barbican release, installs cargo-deny and cargo-audit with
    `--locked`, pins its actions by full commit SHA, fetches the locked
    dependency graph for every target platform (`cargo fetch --locked` with no `--target`, because the gate
    resolves frozen cross-platform cargo metadata and would otherwise fail on
    a runner cache missing other platforms' crates), and runs the gate —
    `cargo barbican gatehouse pre-release`, plus `cargo barbican age-lock` and
    `cargo barbican assess` against the pull-request base. Workflow generation
    requires valid toolchain/configuration inputs.
    Unlike the idempotent base scaffold, an existing
    `.github/workflows/barbican.yml` is not overwritten: the command fails
    closed (exit 1), reports the path as blocked, and re-prints the intended
    workflow contents so the difference can be reconciled by hand. Wrong-type
    paths at the workflow location fail closed the same way as other scaffold
    paths.
    With `[toolchain].require_admission = true`, `--ci github` requires
    `--ci-bootstrap CONFIG.json` and an admission scope; it never emits the
    install-first legacy workflow. The strict JSON schema binds the protected
    controller tag, immutable provider and approved-input repository commits,
    provider script and completed review ID. It writes the separate
    `.github/workflows/barbican-admission.yml`, preserving any legacy workflow.
    Existing admission workflows are likewise refused and the intended contents
    reprinted. The admission mode requires a supported exact stable pin;
    bootstrap configuration never silently enables admission.
    Invoke the already trusted direct `cargo-barbican` executable. Explicit
    `--ci-bootstrap` and admission-enabled `--ci` resolve the governance root
    statically before Cargo discovery or compiler probes, at the current root
    or explicit global `--repo ROOT`. Malformed or ambiguous governance refuses
    before Cargo. Relative bootstrap paths resolve from that governance root.
    Legacy non-admission init retains ordinary workspace discovery.
    Generation does not provision tools, approve inputs or configure GitHub.
    A trusted maintainer dispatches from the reviewed immutable protected tag;
    actor/event execution policies are optional defence in depth, and this run
    is not an automatic required check on the candidate SHA. Follow the exact
    provider and approval setup in `docs/user/ci.md#maintainer-dispatched-admission`.
    Explicit `--ci-comparison CONFIG.json` selects a separate evidence-only
    controller at `.github/workflows/barbican-comparison.yml`. It requires
    `--ci github` and conflicts with `--ci-bootstrap`. Direct dispatch resolves
    the root and relative profile path before Cargo. Run
    `cargo-barbican toolchain evaluator-versions` to list exact Rust releases
    eligible for this profile. Comparison-compatible governance is also
    required. Existing workflow
    files are preserved. An existing comparison workflow causes exit 1 and
    the intended contents are printed. The strict schema 1 config binds the
    controller tag, provider and policy repositories and full commits, runner
    (macos-26 or ubuntu-24.04), stable checker version, native SHA-256 and
    explicit IOC boolean. A protected maintainer dispatches full head and base
    commits. The controller verifies exact inputs, native exit and matching
    schema 1 evidence. An independent protected runner authorises any build.
    See `docs/user/ci.md#maintainer-dispatched-comparison`.
    For Windows, see the project-level Platform Support posture in
    `docs/architecture/overview.md`; until full Windows support lands, run
    from trusted checkouts without junctions in scaffold paths.
    `--pre-commit-hook` optionally copies the embedded advisory helper to
    `.barbican/hooks/pre-commit` at the discovered Cargo workspace root without
    executable bits. Plain init creates no hook directory. Both routes link the
    version-matched manual-install/existing-hook integration guide. No chmod,
    Git configuration, hook execution or additional metadata/scanner/fetch work
    is added inside init after ordinary workspace discovery.
    The template follows usable config/review-directory gating; a separately
    blocked toolchain does not suppress review docs. Requested hook copying is
    independent of report-level config/toolchain blocks, which still return
    non-zero. Fatal discovery/I/O failures can stop later work.
    Both new outputs use exclusive creation: late existing leaves fail without
    overwrite. Existing regular bytes/modes remain, unsafe initial types fail.
    Write failure after creation identifies a potentially partial file for
    manual inspection/removal before rerun; presence is not completeness.
    Static single-writer containment remains; no hostile-race guarantee.
    Process/template files are consumer-owned; completed records are untouched.
    The pure composer remains canonical; Markdown headings are not parsed as
    policy. The actual pending marker keeps copied templates unapproved.
    The report names created/preserved/blocked paths and conditional next steps.
    Stable package versions link to matching vX.Y.Z docs; prereleases label a
    development/main fallback. These references are not binary attestation;
    unpublished candidates use matching checkout docs if no tag exists. No
    runtime URL probe/fallback occurs. Hook activation needs Cargo-root cwd,
    usable preinstalled tooling/PATH/cache and explicit consumer integration.
    CI requires owner-configured required checks/protection; hooks are advisory.

cargo barbican inventory [--enforce]
    Print a read-only, whole-repo dependency inventory and policy-coverage
    audit. It:
    - reads `Cargo.lock` as the resolved inventory source; Cargo lockfile
      formats V2 through V4 are supported, while legacy V1 `[root]` lockfiles
      or V1 `[metadata]` checksum tables and unknown newer format versions
      fail closed
    - reads workspace `Cargo.toml` manifests, including root
      `[workspace.dependencies]` used by `{ workspace = true }` member
      dependencies
    - runs `cargo metadata --format-version 1 --frozen` once to collect Cargo's
      parsed direct-dependency declarations and live graph execution surfaces;
      direct declarations are resolved through the workspace packages' exact
      `Cargo.lock` dependency edges without rewriting the lockfile
    - reports direct dependency exact-pin status and whether a requirement was
      inherited from the workspace root
    - buckets non-crates.io sources separately from ordinary uncovered
      crates.io packages
    - reads `reviewed-targets.toml` when present and reports reviewed-family
      coverage, declared allowed execution surfaces, and incomplete review records
      as policy coverage gaps
    - reports live graph execution surfaces as declared or undeclared against
      the checked-in `allowed_surfaces` policy
    - reports reviewed advisory exceptions with status active, soon-to-expire,
      expired, or stale, and separately reports each exception's binding state
      against the current lockfile (`resolved-target` matched or not matched)
      and review record (completed or not completed)
    - reports advisory delegation config: selected lockfile scanner, the
      resolved `cargo-deny` check set with its source (an explicit
      `delegates.cargo_deny.checks` list, or the presence-driven default),
      the licences posture (enforced, skipped, or disabled, with the reason),
      unmanaged delegated-ignore policy, native advisory ignores in
      `deny.toml` / `.cargo/audit.toml`, and whether `cargo-deny` would use a
      checked-in `deny.toml` or Barbican's generated default base for
      non-advisory posture
    Missing `reviewed-targets.toml` is not an error; the report states that no
    reviewed-target policy is configured yet. Malformed `reviewed-targets.toml`,
    malformed workspace manifests, and missing or malformed `Cargo.lock` fail
    closed because inventory facts cannot be established.
    If frozen cargo metadata cannot be collected, the command still renders the
    offline inventory sections and marks live graph surfaces and exact direct
    package identities as not collected. Uncovered crates.io packages and
    non-crates.io sources are then labelled unclassified rather than asserted
    to be direct, transitive, enforced, or observational.
    If a Cargo package name cannot be represented as an exact Barbican policy
    identity, inventory may still report observations. The selected lockfile
    must be structurally valid and unchanged, and frozen Cargo metadata must
    agree with it. Both modes then show observed dependency execution surfaces,
    unresolved manifest dependency declarations, and whether
    `reviewed-targets.toml` is present. Coverage and exact direct classification
    are unavailable, so the report omits coverage counts, allowance verdicts,
    family bindings, and pin suggestions. Plain inventory returns 0 for this
    report. `--enforce` reports the same observations and returns 1, so both
    Gatehouse workflows stop at inventory. Unavailable or contradictory
    frozen metadata in this case prevents the observation report. The
    observation path refuses Cargo compiler executable overrides and nonempty
    Cargo `[env]` or `[host]` configuration before collection. The unfiltered
    frozen metadata call excludes user Rust flags and disables Cargo's
    experimental JSON target specifications for compiler probes.
    The summary labels the direct-dependency coverage-floor readiness,
    uncovered direct and external direct blockers, observational uncovered
    transitive backlog, observational undeclared execution surfaces, and other
    findings separately. The detailed reviewed-policy section explains which
    sibling gate owns each category. In the default mode (no `--enforce`), the
    report is informational and returns exit 0 whenever it can render; this is
    an audit view, not an enforcement gate.
    `--enforce` applies a coverage-floor gate on top of the same report. The
    coverage floor is the minimum bar for adoption: every direct dependency
    must be covered by an active reviewed family — the shape a raw
    `cargo add <crate>` breaks, since it pulls an unreviewed crate straight
    into the graph. The gate fails closed (exit 1) when any of the following
    hold:
    - no `reviewed-targets.toml` policy is configured (nothing can be covered);
    - exact direct-package facts could not be collected;
    - a crates.io direct dependency has entered the graph without an active
      reviewed family covering its exact resolved crate;
    - a direct dependency resolves through an unreviewed/unsupported external
      source. Exact reviewed Git targets can cover their matching Git package;
      alternate registries and external paths remain unsupported. First-party
      workspace-member path dependencies are not flagged.
    On a failure the appended coverage-floor section names each offending crate:
    an uncovered crates.io crate points at `cargo barbican pin add <crate>`; a
    external direct dependency is named with a safe source diagnostic and
    points to exact Git review/scaffolding, crates.io adoption or removal.
    Cargo's parsed declarations plus exact lockfile edges make this
    version-precise and immune to manifest renames: optional dependencies and
    normal, development, build, and target-specific declarations are gated,
    while an uncovered same-name transitive version remains observational.
    Declared execution
    surfaces (build.rs / proc-macro / native-sys) are not gated — undeclared
    live surfaces remain observationally reported above.
    Reviewed-record completeness is not part of this floor either; `pin check`
    owns that gate, and the shipped CI and pre-commit templates run both
    `pin check` and `inventory --enforce`. `--enforce` does not change any of
    the report body above it, so the default output is unchanged when the flag
    is absent.

cargo barbican pin refresh <crate>[@version]...
    Offline after workspace discovery. Copy changed registry version/checksum
    facts from Cargo.lock into existing uniquely covering reviewed families.
    Both previous reviewed and selected current sources must be crates.io;
    current checksums are mandatory and an explicit version cannot hide
    conflicting same-name source/version/checksum siblings. Reject duplicate,
    absent, ambiguous or clean requests before any writes. No family members
    are added or removed. Update an existing direct pin only when every active
    declaration, including aliases/workspace inheritance, is the new exact
    registry pin; otherwise retain it and report the remaining mismatch.
    Withdraw changed targets' allowed_surfaces, allowed_age_exceptions and
    allowed_advisories for version changes, checksum changes and backfill;
    preserve untouched targets and record withdrawn grants in review history.
    Reopen existing nonempty confined regular review records as PENDING.
    Group shared records into one append, naming every family they reopen.
    Reject symlinks, protected input/record collisions and ambiguous filesystem
    aliases. Preserve source comments with bounded TOML edits, requiring the
    reparsed result to equal independently planned policy changes. Unsupported
    layouts fail without writes and print proposed facts for manual review.
    Validate the entire batch before writing. Atomically replace all PENDING
    records first, then publish exactly one complete policy replacement.
    Temporary files are exclusively created private before content is written;
    replacement preserves existing destination permissions. Detect changed
    inputs before publication. On a later I/O failure, previous record appends
    may remain PENDING; the command returns nonzero with recovery paths and
    never publishes only some pin changes or rolls markers back. This is not
    a multi-file transaction, power-loss durability or race-free sandbox.
    Success exits 0 for prepared facts; pin check/verify remain blocked until
    explicit review completion. This command does not assess, audit, move the
    lockfile, grant source permission, build or test.

cargo barbican pin list
cargo barbican pin show <family>
    Browse exact configured families without a new enforcement verdict. List
    shows direct/resolved counts, review-record content state, shared review
    scope and available manifest/lock parity. Show includes exact registry/Git
    identities, direct-only intent and declared grants/deadlines; declarations
    do not imply those grants are currently honoured.
    Valid policy remains browsable with missing/malformed/unsafe optional lock
    facts or incomplete records. Confine optional lock/record reads before
    opening; refuse symlinks/ancestors/special files and protected aliases.
    Render optional facts unavailable rather than follow unsafe paths or open
    a FIFO. Missing/empty policy gives explanatory empty list0; unknown show,
    invalid/unreadable required policy/config fails1; usage fails2.
    Exit0 means diagnostics rendered, not reviewed/adopted/enforced. No added
    metadata, HTTP/scanner, resolve, build or test after ordinary Cargo/rustup
    workspace discovery. Full source override/audit/toolchain checks remain
    with existing owners. Exact names with spaces/metacharacters are supported;
    option-looking names use `pin show -- <quoted-family>`.

cargo barbican pin add --family <existing-family> <crate>[@version]...
    Extend one existing family with an explicit nonempty batch. Family names
    are exact and case-sensitive; unknown selection never creates a family.
    Multiple specs without --family are usage error2. For option-looking names
    use --family=<quoted-family>; shell quoting and option parsing are distinct.
    Validate the entire batch before writing: checksum-bound crates.io or exact
    admitted Git identities, all same-name lock siblings, no repeated names,
    no foreign-family ownership or existing identity replacement. New direct
    intent follows the existing uniformly-exact registry / exact Git rule;
    preserve compatible direct-only keys, reject incompatible intent and never
    edit manifests. New members gain no grants or source permissions; old
    facts, grants/deadlines and unrelated families stay unchanged.
    Full matching selected-family members are already-present no-ops. Mixed
    batches add only new members; all-present succeeds without writes or review
    completion and skips editor/writability/nonempty-record mutation preflight.
    Required source/lock/coverage/direct-compatibility checks still apply.
    Actual additions require an existing confined nonempty readable/writable
    record and writable policy. Append unfinished source-aware facts, preserve
    history and existing markers, insert PENDING only when absent. Normalised
    shared records append once and reopen every citing family visibly. Distinct
    physical aliases/protected collisions, .git paths, wrong types and unsafe
    ancestors refuse. Never split, repair or retarget evidence automatically.
    Support normal explicit family tables, parent maps and generated registry/
    Git member subtables (including implicit parents), existing/absent direct
    tables and repeated extensions. Preserve unrelated bytes and reparse to the
    independently expected typed policy. Valid unsupported layouts print a
    non-applying proposal and fail1 before any write.
    Reuse captured-input and PENDING-first publication protection with refresh:
    observe exact persisted evidence before one whole-policy replacement.
    Changed inputs/config/manifest inventory refuse. Partial failure can retain
    PENDING evidence and uncertain policy publication; never delete shared
    history or markers as rollback. Inspect diff/show/check before retrying.
    Successful preparation/no-op is not approval and does not weaken any gate.

cargo barbican pin add <crate>[@version]
    Scaffold a reviewed-target family and review-record stub for one crate
    already resolved in `Cargo.lock`, fully offline. It:
    - reads the resolved version and `checksum_sha256` from `Cargo.lock`
      (no crates.io fetch)
    - appends a `[[rust.families]]` stub to the repo-root
      `reviewed-targets.toml`: family name, review-record path, and a
      `[rust.families.resolved]` entry with the resolved version and, when
      present in `Cargo.lock`, the checksum
    - includes a `[rust.families.direct]` entry only when the crate is a
      direct dependency and every observed manifest requirement is already the
      exact `=version` pin from a source kind the direct gate enforces —
      exactly the condition under which the scaffolded direct check passes;
      otherwise a note reports why no direct entry was scaffolded
    - creates a review-record markdown stub under `docs/dependency-reviews/`
      pre-filled with the resolved facts and the required record sections
    - prints next steps (complete the record, then run `pin check`)
    The family name and record filename derive from the crate name and the
    current UTC date, matching the record naming convention.
    The version component may be omitted when the crate resolves to exactly
    one version; multiple resolved versions require an exact `crate@version`.
    Fail-closed: exits 1 without mutating anything when the crate or requested
    version is not in `Cargo.lock`, when `reviewed-targets.toml` is absent
    (adopters run `policy init` first), when the crate is already covered by
    an existing reviewed family, when the scaffold family name already exists,
    or when the review-record path already exists. Scaffold writes follow the
    same wrong-type/symlink containment posture as `policy init`, and the
    appended policy text is re-parsed before it is written.
    The scaffold registers the family in `reviewed-targets.toml` and writes a
    review-record stub carrying the `BARBICAN-REVIEW-PENDING` marker.
    Registering the family is not passing the gate: `pin check` fails this
    family until a human reviewer completes the record and deletes the marker
    line, so scaffolding cannot silently satisfy its own gate.

cargo barbican pin exception <crate>[@version] <advisory-id>... [--review-by YYYY-MM-DD]
    Scaffold the governed acceptance of one or more RustSec advisories for a
    crate already resolved in `Cargo.lock`, fully offline. This is the
    audit-side parallel to `pin add`: the governed way to accept an advisory
    finding should be at least as easy as an ungoverned `deny.toml` ignore,
    while staying bounded and evidence-backed. It:
    - validates each advisory id against the RUSTSEC-YYYY-NNNN form
    - reads the resolved version and `checksum_sha256` from `Cargo.lock`;
      advisory exceptions require the checksum-bound resolved form, so a
      lockfile entry without a crates.io checksum fails closed
    - appends a `[[rust.families]]` stub exactly like `pin add`, plus a
      `[rust.families.allowed_advisories]` entry binding each advisory with a
      `review_by` re-review deadline — 30 days from today by default,
      overridable with `--review-by`
    - creates a review-record markdown stub pre-filled with the accepted
      advisories alongside the resolved facts
    - prints next steps: complete the record, prefer remediation over keeping
      the exception, then run `gatehouse pre-release`
    The version component may be omitted when the crate resolves to exactly
    one version. When the crate is already covered by an active reviewed
    family, the command refuses to rewrite the existing family block and
    instead prints the exact `allowed_advisories` fragment to add manually
    plus the family's review record to update — appending TOML text cannot
    attach a sub-table to a mid-file family, and a mechanical rewrite would
    clobber policy comments.
    Fail-closed: exits 1 without mutating anything on an invalid advisory id
    or `--review-by` date, a crate or version missing from `Cargo.lock`, a
    checksumless lockfile entry, an advisory already allowed by a reviewed
    family, a covered family whose resolved version drifts from `Cargo.lock`,
    a covered version-only entry without a checksum, a family-name or
    record-path collision, or when `reviewed-targets.toml` is absent
    (adopters run `policy init` first). Scaffold writes follow the same
    wrong-type/symlink containment posture as `pin add`, and the appended
    policy text is re-parsed before it is written.
    The scaffolded review-record stub carries the `BARBICAN-REVIEW-PENDING`
    marker, and both `pin check` and `audit` reject the family — audit
    reporting the finding as unreviewed — until a human reviewer completes the
    record and deletes the marker line. Even once completed, `audit` fails the
    exception again after `review_by` passes.

cargo barbican pin check [--config reviewed-targets.toml]
    Check active reviewed Rust families against the current workspace manifests
    and `Cargo.lock`.
    The first slice is local-only and read-only. It:
    - reads the repo-root `reviewed-targets.toml` manifest by default
    - skips successfully when that file is absent
    - skips successfully when no active Rust families are configured
    - checks that each active `review_record` path resolves to a completed
      review: a regular non-symlink file that is non-empty and no longer
      carries the scaffold marker `BARBICAN-REVIEW-PENDING`. A missing,
      empty/whitespace-only, or still-marked scaffold record fails closed,
      naming the family, the record file, and — for a scaffold stub — the
      marker, so an unfinished `pin add` / `pin exception` scaffold cannot
      satisfy the gate it was written to prepare
    - checks optional exact direct manifest requirements, including the leading `=`
    - checks exact resolved `Cargo.lock` versions for every active reviewed family
    - for every `Cargo.lock` entry whose name matches a reviewed family's
      resolved crate, requires a crates.io source; a git, path, alternate-registry,
      or sourceless (workspace/path member) entry is a blocking mismatch, even
      when another entry for the same name and version carries the expected
      crates.io source and checksum — this closes a doppelgaenger hole where a
      second, non-crates.io locked entry for a reviewed crate name previously
      went unnoticed
    - for structured crates.io `resolved` entries, also checks the reviewed
      `checksum_sha256` against the resolved `Cargo.lock` checksum chain; a
      matching-version `Cargo.lock` entry with no checksum is a distinct
      mismatching observation, not an absent one, and fails the check even if
      another entry for the same name and version carries the expected checksum
    - validates any `allowed_surfaces` entries point at crates in the same
      family `resolved` map
    - validates any `allowed_age_exceptions` entries point at crates in the
      same family `resolved` map and that the referenced resolved target
      carries `checksum_sha256`
    - fails closed when any workspace manifest `[patch]` table (under any
      registry key, for example `[patch.crates-io]`) targets a crate name
      covered by an active reviewed family's `resolved` or `direct` map, since
      a patch repoints an already-reviewed crate at a different source without
      touching `Cargo.lock`
    - fails closed when any effective `.cargo/config` or `.cargo/config.toml`
      from the workspace root, its ancestors, or Cargo home includes indirect
      configuration, declares a
      `[source]` table, a config-defined `[patch]` table (stable since Rust
      1.56, works exactly like a manifest `[patch]`), or a top-level `paths`
      dependency override, while any reviewed family is active, since each of
      these can or may repoint a reviewed crate name away from
      crates.io — or substitute local source code for it, with `Cargo.lock`
      keeping its crates.io source and checksum — without any change to
      `Cargo.toml` or `Cargo.lock`; repository and ancestor config symlinks are
      refused, while a Cargo-home config symlink is inspected when Cargo home
      and its target both resolve outside the workspace, and the target is a
      readable regular file
    The first slice treats exact `Cargo.lock` parity as the load-bearing
    execution gate. It does not yet verify installed-tree or stronger
    build-input parity.
    Structured crates.io reviewed-artefact form:
    - `serde = { version = "1.0.228", checksum_sha256 = "..." }`
    - legacy string entries such as `serde = "1.0.228"` remain accepted; both
      forms now require every matching `Cargo.lock` entry to be crates.io
      sourced, but only the structured form binds the resolved artefact
      checksum — the structured form is the stronger guarantee and is
      recommended
    - execution-surface allowances are declared separately, for example:
      `serde = ["build-rs", "proc-macro"]` under
      `[rust.families.allowed_surfaces]`
    - release-age exceptions are declared separately, for example:
      `serde = "1.0.228"` under `[rust.families.allowed_age_exceptions]`;
      they require the same family's structured `resolved` entry to carry
      `checksum_sha256`
    - stronger installed-tree or broader non-crates.io artefact parity remains
      out of scope for this slice; unsupported `[replace]` manifest tables
      fail explicitly in shared dependency-policy parsing

cargo barbican review [--base-dir PATH]
    Print a diff of policy-relevant files with a checklist printed above.
    By default the command uses the existing git-backed path.
    `--base-dir` switches to an explicit non-git baseline directory and
    renders the same review file set without relying on `git`.
    This includes:
    - repo-root `Cargo.toml`, `Cargo.lock`, `barbican.toml`, `deny.toml`,
      and `reviewed-targets.toml` when present
    - workspace member `Cargo.toml` files
    - checked-in dependency review records under `docs/dependency-reviews/`
    On the default git-backed path, `review` also lists any untracked
    policy-relevant files that git is not tracking yet — for example a freshly
    scaffolded `barbican.toml`, `reviewed-targets.toml`, or new review record
    during adoption — so files absent from the tracked diff stay visible. This
    is a visibility note only: it does not change what `review` counts as a
    tracked change or the command's exit code. The `--base-dir` path does not
    emit the note, since a new file there already appears as an added-file diff.

cargo barbican audit [--format text|json]
    Enumerate the complete advisory finding set from the configured
    scanner(s) (`cargo-deny` and/or `cargo-audit`) with native advisory
    ignores neutralised, reconcile each finding against reviewed advisory
    exceptions, and compute a Barbican-owned verdict. Fail on any unreviewed
    or expired advisory finding, any non-advisory scanner error
    (`cargo-deny` bans/sources/licenses), incomplete enumeration, or — when
    `delegates.unmanaged_delegated_policy = "deny"` — any unmanaged native
    delegated advisory ignore. A native ID is rendered as governed only when
    every current occurrence is accepted by active Barbican governance;
    accepted exceptions and all native delegated ignores remain visible.

    Native ignores are compatibility input, never authorisation: for an
    unchanged graph and Barbican policy, adding an ID to a native ignore list
    cannot change the Barbican verdict from failure to success.

    When `delegates.cargo_deny.checks` is unset, the `cargo-deny` check set
    is presence-driven: `advisories`, `bans`, and `sources` always run, and
    `licenses` joins them whenever the checked-in `deny.toml` declares a
    `[licenses]` policy — a checked-in licence policy is expressed intent to
    enforce it. An explicit `checks` list is authoritative in both
    directions. Both report formats always state the resulting licences
    posture (`enforced`, `skipped`, or `disabled`, with the reason), so the
    effective state is never invisible.

    Scanners run through their `cargo-deny` / `cargo-audit` executables
    directly, so Cargo `deny` and `audit` aliases cannot replace the scanner.
    The executables on `PATH` remain trusted tools. `cargo-deny` runs with
    `--locked` to refuse lockfile changes while retaining normal advisory
    fetching; `cargo-audit` reads the explicit lockfile from an isolated
    working directory. Candidate audit evidence also invokes `cargo-audit`
    directly in its candidate sandbox.
    A parsed report does not override abnormal scanner termination. Nonzero
    status must be explained by cargo-deny's error-summary bitset or
    cargo-audit's findings status; reviewed advisory exceptions still apply.

    Before the first scan, `audit` checks that every required scanner binary is on
    `PATH` (`cargo-deny` always; `cargo-audit` only when it is the configured
    lockfile scanner or both scanners are selected). A missing binary fails closed with an actionable
    `FAIL <tool>: not found on PATH; install with <install command>` line on
    stderr and no report body, in both text and JSON mode. If a delegate is
    present but its run fails, `audit` surfaces the delegate's exit status and
    a stderr excerpt (`FAIL <tool>: exited with status <code>; stderr: ...`)
    rather than a JSON-parse error. These `FAIL` diagnostics are fail-closed
    messages on stderr, not stable parse targets.

    The default `--format text` report is human-oriented. When scanner output
    carries advisory metadata, finding lines include the advisory title, risk
    label, and patched-version ranges. When frozen Cargo metadata can be
    collected, unaccepted findings also include the shortest dependency path
    from a workspace member to the affected package. Unreviewed and expired
    findings with patched-version ranges also include a read-only remediation
    hint. A manifest requirement only classifies a finding as direct when it
    can admit the finding's resolved version, so a vulnerable duplicate
    version capped by a parent is treated as transitive rather than pointed
    at the safe direct copy.
    When frozen Cargo metadata is available, classification is
    metadata-first: a workspace-member edge onto the exact vulnerable package
    in the resolve graph decides the direct case, which is version-precise
    and immune to manifest rename and duplicate-version blindness.
    Direct non-exact dependencies get a `cargo barbican update <crate>@<version>`
    template plus a `pick` pointer for selecting a patched release; direct
    exact `=` pins are reported as manifest edits because lockfile-only
    updates cannot move them.
    For transitive findings, `audit` reads the declared requirement edges
    from cargo metadata (`packages[].dependencies[].req`) across all resolved
    parents — not only the shortest-path parent — and decides by exact
    semver-interval overlap whether any parent provably caps the patched
    range:
    - provably capped findings name each blocking parent and its requirement
      ("capped by plist@1.9.0 (requires ^0.39)") and direct the fix at the
      blocker — a manifest edit when the blocker is exact-pinned, an `update`
      otherwise;
    - provably uncapped findings report that the vulnerable crate itself can
      move with a lockfile-only `cargo barbican update`;
    - anything indeterminate (pre-release comparators, unparseable
      requirements, resolve edges without a matching declaration, or missing
      metadata) keeps the conservative nearest-parent hedge rather than
      guessing.
    These hints do not mutate the repo and must be verified with `--dry-run`.
    Remediation hints are best-effort enrichment: when workspace manifests
    cannot be read or parsed, the hints are omitted, a `note:` diagnostic is
    written to stderr, and the report and verdict still render.
    Unreviewed findings with RustSec-form ids also carry a
    `governed exception:` pointer to `cargo barbican pin exception`, rendered
    after the remediation hint so the governed acceptance path is as
    discoverable as a native `deny.toml` ignore without outranking the fix.

    `--format json` emits a stable JSON report on stdout with
    `schema_version`, `status`, `success`, structured advisory `findings`,
    scanner completeness failures, delegated scanner diagnostics, native
    delegated ignores, patched-version ranges, optional dependency paths, and
    per-finding remediation objects when a read-only suggestion is available.

cargo barbican verify
    Validate barbican.toml before the local execution gates, then:
    1. exact `rust-toolchain.toml` and active toolchain conformance
    2. `pin check` with the default repo-root `reviewed-targets.toml`
    3. opt-in `[verify] test_runner = "nextest"`: check `cargo nextest --version`
       against the required exact `nextest_version` (stable X.Y.Z, >= 0.9.128)
    4. `cargo build --locked`
    5. default: `cargo test --locked`; nextest runs
       `cargo nextest run --locked --retries 0 --profile default
       --ignore-default-filter --no-tests pass --fail-fast`
    6. nextest only: frozen Cargo metadata selects the default-member doctest
       scope. When libraries enable docs, `cargo test --doc --locked` receives
       every default member via exact --package IDs, retaining feature
       activation. If no libraries enable docs, report the skip explicitly.
       Mixed enabled/disabled doctest libraries fail closed: --doc overrides
       doctest=false, and removing members can drop feature-dependent tests.
       Missing or inconsistent scope metadata also fails closed.
    Unknown/contradictory runner policy fails before toolchain preflight;
    workspace discovery may already have invoked Cargo. Missing, malformed,
    failing or mismatching nextest blocks before the locked build with install
    guidance. This probe runs once, only after toolchain and reviewed-pin checks
    pass; cargo-test and `gatehouse policy-check` never probe nextest.
    With nextest selected, CARGO_ALIAS_NEXTEST or alias.nextest in effective
    Cargo config fails toolchain preflight before builds or delegate probes;
    an alias can otherwise replace an installed external subcommand.
    No tool install/update or cargo-test fallback occurs. Native harness
    configuration is trusted; custom harnesses require nextest compatibility.
    Ignored tests stay ignored, and empty nextest suites succeed.
    The standalone `pin check` command skips successfully when no
    reviewed-target manifest is present or no active Rust families are
    configured. `verify` fails closed in both cases: build/test execution
    requires an explicit reviewed-target policy with at least one active
    reviewed family.
    The toolchain step establishes Rust toolchain executable identity, not
    binary provenance or a sandbox for Cargo's wider execution surface.
    `RUSTUP_HOME` may select the rustup installation tree, and target runners,
    linkers, rustflags, and Cargo `[env]` settings other than the lockfile-selection
    control above remain ordinary inputs to
    the subsequent build/test delegates.
    On success, `verify` confirms each executed step explicitly
    (`OK   cargo build --locked`, `OK   cargo test --locked` by default;
    `OK   cargo nextest run --locked` and `OK   cargo test --doc --locked`
    for executed nextest/doctest steps) and ends with
    `Verify: PASS`, so a passing gate is distinguishable from a skipped one.
    The build and test delegates stream their output to the terminal while
    they run, with stdout inherited directly and each stderr line carrying a
    `delegate stderr: ` prefix. That output is delegate evidence, not part of
    the report body, and is not a stable parse target. Delegate stdin is
    closed. When a delegate fails, the terminal failure line on stderr
    carries only the delegate's exit status — the delegate's own output has
    already streamed above it.
```

`<crate@version>` candidate specs are exact crates.io package specs. A single
optional leading `=` on the version is accepted for CLI ergonomics:
`crate@=1.2.3` is normalised to `crate@1.2.3`. Version ranges such as
`crate@^1`, `crate@>=1`, `crate@=^1`, and wildcard specs remain invalid.

## Exit codes

- `0` — success
- `1` — blocking policy failure, such as an age-gate failure, advisory finding, disallowed source, or fail-closed inspection failure
- `2` — usage error

## Policy provenance and environment inputs

Two ways of overriding release-age policy announce themselves on stdout so a
CI log records that the configured policy was not the one actually applied:

- When `--min-age-days N` sets an effective minimum that differs from the
  configured value (or the built-in default of 7 when `barbican.toml` is
  absent), the release-age-aware commands (`age`, `age-lock`, `pick`,
  `resolve`, `update`, `inspect`) print
  `note: release-age minimum overridden to N days via --min-age-days (configured M)`.
  No note is printed when there is no override or the override matches the
  configured value.
- The `CARGO_BARBICAN_CRATES_IO_BASE_URL` environment variable redirects the
  crates.io endpoint the release-age evidence is fetched from (it must be an
  `https://` URL or a loopback `http://` URL; it exists primarily as a test
  seam). HTTPS endpoints remain HTTPS-only across redirects; the loopback HTTP
  test seam is the only mode that permits plain-HTTP transport. When it is set
  to anything other than the default endpoint, the tool
  prints `note: crates.io source overridden to <url> via CARGO_BARBICAN_CRATES_IO_BASE_URL`
  before running the command.

Both notes are diagnostic and non-stable (see below); match on the stable
tokens and exit codes, not on this text.

## Output-stability contract

Exit codes (above) and the following terminal tokens on stdout are stable
parse targets. A script or CI step may match on these literal strings; a
future change to the wording of any of them is a breaking change to the CLI
contract, not a routine rewording.

- `Pin check: PASS` / `Pin check: FAIL` — printed by `pin check` (and reused
  by `verify`, which calls the same reviewed-target check before its build
  and test steps)
- `Audit: PASS` / `Audit: FAIL` — printed by `audit`
  when `--format text` is selected
- `Inventory: PASS (direct-dependency coverage floor)` / `Inventory: FAIL
  (direct-dependency coverage floor)` — printed whenever inventory coverage
  enforcement produces a verdict. This applies to standalone
  `inventory --enforce` and to the inventory stage after toolchain
  conformance in `gatehouse policy-check` and `gatehouse pre-release`.
  Plain `inventory` omits the verdict and exits 0 when it can produce a
  report. Operational errors exit nonzero.
- `cargo barbican audit --format json` emits a stable JSON report on stdout.
  Its top-level `schema_version` identifies the JSON contract version. Adding,
  removing, or renaming fields, changing field meaning, or changing existing
  field types requires a new `schema_version`. In schema version `6`,
  consumers may rely on the top-level `schema_version`, `status` (`"pass"` or
  `"fail"`), `success`, `dependency_paths_available`,
  `remediations_available`, `findings`, `completeness_failures`,
  `cargo_deny`, `cargo_audit`, and `native_delegated_ignores` fields, plus
  each finding's advisory id, package object, disposition (`"accepted"`,
  `"expired"`, or `"unreviewed"`), title/risk/severity metadata, nullable
  `cvss` and `informational` strings, patched ranges, dependency path,
  reviewed-exception object, remediation object, and `governed_exception` —
  `null`, or an object with a `command_hint` string for the `pin exception`
  scaffolder on unreviewed findings with RustSec-form ids.
  Each `native_delegated_ignores` entry carries its original `advisory_ids`
  plus `governed_advisory_ids` and `unmanaged_advisory_ids`; only the latter
  are subject to the reported `policy`. Schema version `4` added
  `cargo_deny.licenses`: an object with `posture`
  (`"enforced"`, `"skipped"`, or `"disabled"`) and `reason`
  (`"deny-toml-policy"`, `"explicit-checks"`, or `"no-deny-toml-policy"`)
  reporting whether the `cargo-deny` licenses check ran and why.
  `remediation` is either `null` or an object with `kind`, `patched`,
  `target_crate`, `nearest_parent`, `command_hint`, and `blockers`.
  `target_crate` is the crate the suggested action applies to: the vulnerable
  crate itself for the direct kinds and for `transitive-update`, the blocking
  parent for capped transitive findings, or the nearest parent for hedged
  transitive hints. The stable remediation kinds are `direct-pinned-edit`,
  `direct-update`, `transitive-update`, and `transitive-bump`.
  `blockers` is `null` when the requirement-edge analysis could not run or
  was indeterminate, `[]` when it proved no parent caps the patched range,
  and otherwise a list of `{crate, version, requirement}` objects naming each
  resolved parent whose declared requirement provably excludes every patched
  range. `command_hint` is a template with `<version>` when an update target
  is known; it is `null` for exact-pin manifest edits (including exact-pinned
  blockers) and for generic transitive hints where no parent dependency path
  was available.
- `Toolchain check: PASS` / `Toolchain check: FAIL` — printed by the
  toolchain preflight used by standalone `verify` and `gatehouse pre-release`.
- `Gatehouse policy-check: PASS` / `Gatehouse policy-check: FAIL (toolchain)` /
  `Gatehouse policy-check: FAIL (inventory)` / `Gatehouse policy-check: FAIL (audit)` /
  `Gatehouse policy-check: FAIL (pins)` — printed after the fixed policy stages
  pass or return a blocking verdict. Propagated operational errors use the
  ordinary stderr `FAIL` contract and need not print an aggregate stdout token.
  PASS covers policy only; build/test execution is separate.
- `Gatehouse pre-release: PASS` / `Gatehouse pre-release: FAIL (toolchain)` / `Gatehouse pre-release: FAIL (inventory)` /
  `Gatehouse pre-release: FAIL (audit)` / `Gatehouse pre-release: FAIL (verify)` — printed by `gatehouse pre-release`
  after its blocking primitives pass or fail. Operational errors that prevent
  a primitive from producing a verdict use the ordinary stderr `FAIL` contract.
- `OK   cargo build --locked`, `OK   cargo test --locked`,
  `OK   cargo nextest run --locked`, `OK   cargo test --doc --locked` — confirm
  the corresponding verification delegate succeeded. Doctest success represents
  the full default-member scope; a no-eligible-library note is not an OK token.
- `Verify: PASS` — printed by `verify` on success; there is no matching
  `Verify: FAIL` token. A failing `verify` run stops at the failing step
  (policy load, toolchain, pins, runner conformance, build, tests or doctest
  scope/execution), reports the
  failure through that step's own output — `Toolchain check: FAIL` or `Pin
  check: FAIL` on stdout for a
  reviewed-target failure, or a build/test error on stderr — and exits `1`
  without printing a `Verify:` line at all.

During `verify`'s build and test steps, dependency-controlled delegate output
shares stdout with the stable tokens. Consumers must therefore accept a token
as a verdict only together with the command's exit code; stdout text alone is
not authoritative.

All other output — evidence reports, dossiers, inventory findings, review
diffs, and human-oriented notes such as `verify`'s scope-honesty pointer to
`audit`, `inspect`'s `verdict basis:` line and reviewed-family remediation
guidance, and the release-age override and `CARGO_BARBICAN_CRATES_IO_BASE_URL`
provenance notes — is not a stable parse target and may change wording or
formatting between versions. Match on the tokens and JSON schema above and the
exit code, not on other output text.

### Gatehouse comparison schema 1

`gatehouse compare --format json` emits a single object with `schema_version`
equal to `1`, `operation` equal to `gatehouse-compare`, and `outcome` equal to
`passed`, `rejected`, `unavailable`, `error`, or `cancelled`. `stages` contains
the following IDs in order, including skipped stages.

| Stage IDs | What the stages establish |
| --- | --- |
| `root`, `baseline` | Candidate inputs and the exact local baseline commit and inputs. |
| `policy`, `evaluator`, `metadata` | Independent policy correspondence, evaluator identity and admissible resolved graph. |
| `age`, `inventory`, `audit`, `assess`, `pins` | Applicable policy evidence and verdicts. |
| `ioc` | Optional additional exact locked-source inspection. |
| `custody`, `verify` | Final identity recheck and the explicit omission of build and test. |

Each stage has `id`, `status` and `reason` strings. Stage status may also be
`skipped`. The shared reasons are `ok`, `policy_rejected`,
`evidence_unavailable`, `cancelled`, `budget_exhausted`, `not_requested`,
`evidence_only` and `prerequisite_failed`. Prerequisite-specific reasons include
`invalid_root`, `candidate_inputs_unavailable`, `exact_baseline_unavailable`,
`policy_mismatch`, `policy_unavailable`, `registry_not_qualified`,
`installed_admission_unqualified`, `required_scanner_missing`,
`scanner_config_unqualified`, `candidate_checker`, `checker_pin_mismatch`,
`toolchain_pin_unqualified`, `evaluator_unqualified`, `metadata_unavailable`,
`inputs_changed` and `signal_setup_failed`. A consumer can use `status` and
exit status to handle a reason it does not recognise. Ordinary failures retain
the first blocking status even when independent stages complete. Cancellation
stops further work.

### Gatehouse update preview schema 1

`gatehouse update-preview --format json` uses the comparison fields and exit
contract with `operation` equal to `gatehouse-update-preview`. It inserts
`resolution` and `archives` before `metadata`. The `preview` object carries
`requested`, `selected_from`, `lockfile_changed` and `lockfile_diff`. The
diff is empty for an unchanged result. Unavailable observations are null.
`candidate.lock_sha256` binds the proposed bytes checked by comparison.
`coverage.cargo_cache_source_bytes` becomes `verified_locked_archive_digests`
after every resolved registry archive matches its lockfile checksum. The
result never grants execution authorization.

| Field | Values |
| --- | --- |
| `baseline` | `requested_commit`, `commit` and `inputs`. Each is null until available. |
| `candidate`, `baseline.inputs` | Null or `lock_sha256`, `manifests_sha256` and integer `manifest_count`. |
| `policy` | Null or `source` and `sha256` for the checked policy input set. |
| `checker` | Running `version` and optional `sha256`, `configured_version` and `pin_source`. |
| `evaluator` | Null or `host`, `version`, `cargo_sha256`, `rustc_sha256`, `rustdoc_sha256`, `cargo_deny_version`, `cargo_deny_sha256`, `cargo_audit_version` and `cargo_audit_sha256`. Audit identity fields are null when absent. |
| `coverage` | Nullable `metadata` and `scanner` scope, boolean `ioc_requested`, `registry`, `build`, boolean `execution_authorized`, `installed_tool_admission`, `assessment`, `advisory_database`, `cargo_cache_source_bytes`, `previously_locked_feature_activation` and `mutable_workspace_source`. |

Observed `metadata` records `locked` and `frozen` booleans, `features` and
`target_filter`. `scanner` carries the evaluated cargo-deny scope with
`all-features`, `no-default-features`, `features` and `targets`.
`advisory_database` describes its `source` and `freshness`. The SHA-256 fields
use lowercase hexadecimal. `execution_authorized` is false and
`installed_tool_admission` is always `not_performed`, including on failure.
Checkers through v0.49.1 omit the latter field. Treat a missing
or malformed document, unsupported schema, nonzero process status, or
non-passing outcome as failed evidence.

## Stream discipline

Every command follows one rule for where output goes:

- **stdout** carries reports and evidence: structured findings, dossiers, and
  every per-finding detail line that is part of a report body, including
  lines that themselves start with `FAIL` or `OK` — for example, the
  per-finding lines inside `audit`, `pin check`, and `gatehouse candidate`
  reports, and the per-candidate release-age lines `age`, `age-lock`,
  `inspect`, and `assess` print for each spec or finding they evaluate. These
  lines are evidence, not the terminal failure signal, and are covered by the
  output-stability contract above only where explicitly listed.
- **stderr** also carries non-failure `note:` diagnostics when best-effort
  report enrichment degrades — for example `audit`'s dependency-path and
  remediation context notes — so a missing enrichment stays visible without
  entering the stdout report body or changing the verdict.
- **Streaming delegates are the one exception to captured execution:**
  `verify`'s build, cargo-test, nextest and doctest steps inherit
  terminal stdout and relay each stderr line with a `delegate stderr: `
  prefix while they run. Stdin is closed so a delegate cannot block on or
  consume operator input. Streamed output is non-stable delegate evidence;
  the distinguishing stderr prefix reserves line-leading `FAIL ` for the
  terminal failure rendered by cargo-barbican, which carries the delegate's
  exit status.
- **stderr** carries the terminal failure line and every propagated error.
  Any `CommandError` that reaches the top of a command — a missing or
  malformed input file, a failed `git`/`cargo` subprocess, an invalid
  environment variable, or any other internal failure a command does not
  render itself — is rendered by one central renderer as a single
  `FAIL <detail>` line on stderr. Commands that choose to report a blocking
  condition directly, without a stdout report body (invalid candidate specs,
  release-age gate failures reported outside a report, fetch failures), also
  write their `FAIL` line to stderr, matching the same stream.

Operational errors funnel through that renderer (or a direct diagnostic with
the same `FAIL` prefix). Returned policy rejections can instead carry a stdout
verdict with empty stderr, so consumers must check exit status; grepping stderr
alone does not identify every failed check. The renderer escapes the detail
through the same terminal-injection guard used for evidence fields — untrusted
crate names, requirements, network-sourced strings, and policy file paths
cannot inject ANSI or bidi control sequences into the terminal — and never
changes the exit code: a propagated error still exits `1`.

## Behavioural boundaries

- `crates/barbican/` owns pure policy logic and remains testable without network access.
- `crates/cargo-barbican/` owns CLI parsing, subprocess calls, and the concrete HTTP implementation.
- The command surface is a single versioned contract in its own right; this document is authoritative for its behaviour.
- The deeper intake path is now shaped as a separate `inspect` command rather than additional scope hidden inside `assess`.
- `gatehouse candidate` and `gatehouse pre-release` are workflow-convenience
  layers. They compose existing policy/evidence primitives and delegated Cargo
  checks; they do not define new policy semantics.
- Reviewed-target enforcement has a dedicated `pin check` surface, and `verify`
  now reuses that same gate before code-executing build/test steps. The
  foundation for that work is checked-in review records plus a repo-root
  `reviewed-targets.toml` manifest for active Rust families.
- The current reviewed-target hardening step includes crates.io
  artefact-digest reconciliation in `reviewed-targets.toml`, not a direct port
  of the JS installed-tree gate.

## Exact Git reviewed-source admission

The [Git source guide](../user/git-sources.md) defines the supported URL/revision
profile, review workflow and limits. `resolved` accepts the strict tagged form
`{ source = "git", version = "0.1.0", url = "https://example.org/repo.git", rev = "0123456789abcdef0123456789abcdef01234567" }`.
Optional `direct` entries accept the same source/URL/revision fields without
`version`. Every effective direct Git declaration requires full immutable
intent even when the optional direct table is absent. Each locked Git package,
including an in-repository path child, requires its own matching reviewed entry
before verification executes. Same-name sources/revisions cannot coexist.
Existing registry string/checksum forms and release-age rules remain supported.

`pin add` remains offline: without --family it creates one package/family;
explicit --family batches extend one existing family. It refuses ambiguous
same-version sources and unsupported/floating identities, emits a pending
source-aware review and never grants cargo-deny permissions. `pin check` stays
local/offline; `inventory --enforce` additionally requires exact frozen Cargo
graph facts and retains its direct-only floor. Review completion and transitive
Git coverage belong to pin/verify. Source changes remain visible elevated-risk
assessment findings. Surface allowances match the full resolved source.
Git advisory and release-age exceptions are rejected explicitly.

Registry-only `update` checks locked and selected metadata source before
mutation, in both normal and dry-run modes. Other registry pre-add commands
reject recognisable Git URL input with manual-review guidance. No new command
namespace or Git resolution/inspection engine is introduced.

### Audit schema 6 source fields

Schema 6 retains schema 5 fields and adds `source_context_available` (boolean),
`source_policy_context` (object), and `git_sources` (array). Source-policy
context has `status` (`clear`, `overrides-detected`, or `unavailable`) and a
safe `diagnostic` (string or null). Detected overrides or unavailable evidence
disable reviewed advisory exceptions; they remain distinguishable in text
and JSON output. Each Git entry has `spec`, `name`, `version`,
`source_identity`, a safe `diagnostic` string, and
`advisory_visibility: "not-established-for-git"`. Git context appears even with
zero findings or no reviewed family. Unavailable context cannot authorise an
exception.

Each finding's `package` additionally has `source_identity` (object or null),
`source_candidates` (array of objects/null), and `source_status` (`resolved`,
`ambiguous`, `unavailable`). Identity objects use either
`{ source: "crates-io", source_string: <Cargo crates.io source> }`,
`{ source: "git", url: <canonical URL>, rev: <full commit> }`, or
`{ source: "unsupported", diagnostic: <safe label> }`.
Only a resolved, unambiguous registry occurrence with matching checksum,
completed review and live expiry can inherit registry advisory governance.
Source-ambiguous/unavailable findings remain unaccepted and produce a
completeness failure. Git/ambiguous findings have null `remediation` and
`governed_exception`; registry patched ranges do not certify a Git fix.

Source text in rejected/unsupported URLs, malformed policy/lock/manifest
syntax and source-bearing delegate failures is omitted rather than echoed.
Ordinary terminal control escaping still applies to safe diagnostic text.


## Generated PR evidence after gate failure

The legacy non-admission `policy init --ci github` workflow keeps the
authoritative pre-release gate fail-fast.
PR evidence has two independent steps: `age-lock` and strict `assess`, each with
`!cancelled()` plus explicit successful checkout/toolchain-install/grouped-tool/
fetch outcomes and explicit PR-base commit availability. The PR age gate
requires fresh conformance and succeeds before the build-capable pre-release
gate runs. Assessment rechecks conformance after ordinary age or gate rejection. No command
failure is converted to success. Base SHA passes through a quoted environment
variable; commit validation never falls back to HEAD, a merge-base or an empty
lockfile. Missing baseline files remain each command's own failure.

The noncancelled PR summary shows native outcomes and unavailable prerequisites;
a skipped report is never PASS. Cancellation stops scheduling new evidence once
recognised, subject to ordinary asynchronous runner cancellation. Main pushes
keep the normal gate and skip PR-only work. Existing workflow files are refused
and the intended content reprinted for manual migration; see [CI](../user/ci.md).

This is same-runner diagnostic evidence. Earlier build/test may have modified
inputs; assess retains ordinary metadata semantics. Fresh conformance prevents
continuation through rejected executable controls, but does not attest binaries,
isolate prior executed code or secure the earlier Cargo install/fetch bootstrap.


## Explicitly reviewed sibling versions

`pin check` reconciles the complete set of locked identities for each governed
crate name against all active families. Distinct versions need distinct family
declarations; the schema remains one target per crate name per family. Every
expected target must be present, and every observed sibling must match its own
source/version/checksum tuple. Unreviewed versions, source substitutions,
checksumless siblings, swapped checksums, duplicate locked identities and
conflicting checksum declarations fail closed. A legacy version-only declaration
cannot dilute a checksum-bound declaration for the same identity. Direct
manifest requirements retain their existing exact requirement semantics.

Advisory bindings reuse this complete reconciliation and additionally require
completed review records for all families governing that crate name. A pending
sibling family cannot make a new identity eligible. Grants remain specific to
their declared target: no advisory, age or execution-surface allowance transfers
to another version. Pre-add age/inspection/assessment retain their existing
source-specific checks; they do not become a substitute for the execution gate.
