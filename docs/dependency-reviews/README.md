# Dependency Review Records

This directory contains checked-in review records for every deliberate
dependency change in this repo and every dependency-tool install used by
its workflow.

A review record is a short, dated Markdown file that captures why one exact
crate version (or dependency tool) was accepted: its classification, the
release-age check, the advisory and source review, the commands run, and the
outcome. Each record is the durable evidence behind a single intake decision.

A first-principles review — evaluating the target on its own merits — is the
norm, and the default for any repo adopting cargo-barbican fresh. A record may
instead **inherit** from a matching prior review when the source, exact
version, and trust model all line up: it then cites that prior record and skips
repeating the first-principles work. This repo's own records inherit some
entries from undertask, the private predecessor project cargo-barbican grew out
of; a repo with no such predecessor simply records first-principles reviews and
leaves the inheritance fields empty.

For later checked-pin enforcement, the machine-readable companion file is
`reviewed-targets.toml` at the repo root. Active Rust families there carry:

- `name` — stable family label used by the review record and later tooling
- `review_record` — checked-in Markdown record that activated the family
- optional `direct` — exact manifest requirements for direct crates, including
  the leading `=`
- `resolved` — exact `Cargo.lock` targets; for crates.io reviewed artefacts the
  preferred form is `{ version = "...", checksum_sha256 = "..." }`
- optional `allowed_surfaces` — reviewed `build-rs`, `proc-macro`, or
  `native-sys` execution surfaces for crates already present in the same
  `resolved` map
- optional `allowed_age_exceptions` — reviewed release-age exceptions for
  exact crates already present in the same `resolved` map with a checksum
- optional `allowed_advisories` — reviewed advisory exceptions for crates
  already present in the same `resolved` map, recorded as `{ id, review_by }`
  entries with a `RUSTSEC-*` id and a re-review deadline

When a crates.io family carries `checksum_sha256`, `pin check` reconciles that
digest against the resolved `Cargo.lock` checksum chain as part of the local
execution gate.

When a reviewed family carries `allowed_surfaces`, `assess` can suppress the
matching execution-surface elevated-risk signal while still rendering the
reviewed exception in an `Allowed policy exceptions:` section. The family
`review_record` is the evidence path for those allowances.

When a reviewed family carries `allowed_age_exceptions`, release-age-aware
commands can accept that exact version while its checksum still matches the
reviewed target. The exception becomes inert once the release reaches the
configured minimum age.

When a reviewed family carries `allowed_advisories`, `audit` can accept the
matching advisory finding only while the resolved crate/version/checksum still
matches, the family review record is a completed review (non-empty and no
longer carrying the `BARBICAN-REVIEW-PENDING` scaffold marker), and `review_by`
has not expired. Once the deadline is past, `audit` fails the exception and
requires re-review.

`inspect` can supply evidence for a review record, but it does not by itself
activate an entry in `reviewed-targets.toml`.

## Native Rust evaluators

- [Exact stable Rust evaluator review](2026-12-08-native-rust-evaluators.md).

## Rust distribution Phase0 qualification

- [Embedded public verifier](2026-11-04-embedded-public-verifier.md) and
  [selected-host graph](2026-11-04-embedded-public-verifier-graph.json).
- [Bounded distribution decoder](2026-11-04-rust-distribution-decoder.md).
- [Preserving toolchain edits](2026-11-04-rust-toolchain-preserving-edit.md).
- [Zlib permissive licence refinement](2026-11-04-zlib-licence-refinement.md).
- [Actual product integration and source custody](2026-11-04-phase0-product-integration.md),
  [product graph](2026-11-04-phase0-product-graph.json),
  and [4 November maintained source patch](2026-11-04-rpgpie.patch).
- [18 November maintained verifier revision](2026-11-18-rpgpie-presentation-removal.md)
  and [18 November cumulative source patch](2026-11-18-rpgpie.patch).
- [PGP 0.21.1 source review and isolated native qualification](2026-11-19-pgp-0.21.1.md),
  [qualification receipt](2026-11-19-pgp-0.21.1-qualification.json),
  [candidate reconstruction patch](2026-11-19-pgp-0.21.1-candidate.patch) and
  [additional armour-boundary test](2026-11-19-pgp-0.21.1-armour.patch).
- [19 November dependency update decision](2026-11-19-crypto-update-decision.md),
  [actual v0.44.1 integration receipt](2026-11-19-crypto-update-integration.json),
  [current cumulative maintained patch](2026-11-19-rpgpie-pgp.patch) and
  [current source inventory](rpgpie-0.12.0-tree.sha256).

These records qualify bounded foundation work; they do not enable trust,
admission, installation or activation commands.

## Toolchain admission implementation

- [Pure admission identities, policy and source qualification](2026-11-04-rust-toolchain-admission-foundation.md).
- [Official public distribution baseline seed](2026-11-04-rust-distribution-public-seed.md).
- [Existing exact serde direct edge for strict records](2026-11-04-toolchain-record-serde.md).
- [Scoped native cancellation dependencies](2026-11-04-toolchain-cancellation.md).
- [Native toolchain scope and connected qualification](2026-11-04-native-toolchain-qualification.md).
- [Exact native fixture evaluator CI provisioning](2026-11-08-native-fixture-evaluator-ci.md).
- [Authentic default/docs machinery and public admission qualification](2026-11-10-native-default-docs-qualification.md)
  and [component, correspondence and execution receipt](2026-11-10-native-default-docs-qualification.json)
  — already-trusted Rust 1.95 baseline, separately scoped from new compiler acceptance.
- [Target-independent rust-src and reviewed component additions](2026-11-12-rust-src-additive-qualification.md)
  and [assessment/native evidence summary](2026-11-12-rust-src-additive-qualification.json)
  — exact source/native scope, retained-state semantics and qualification results.
- [Hosted protected-controller admission rehearsal](2026-11-13-hosted-admission-rehearsal.md)
  and [exact inputs, runs and evidence hashes](2026-11-13-hosted-admission-rehearsal.json)
  — real ARM64 positive/refusal/post-gate evidence, with bounded assurance.
- [Exact official Rustup 1.29.3 evaluator](2026-11-12-official-rustup-evaluator.md)
  and [static assessment/native result](2026-11-12-official-rustup-evaluator.json)
  — scoped ARM64 qualification with supplier-build uncertainty retained.
- [Cargo-only qualification and native lockfile fixture](2026-11-09-cargo-lockfile-fixture.md)
  and [authentication, advisory and execution receipt](2026-11-09-cargo-lockfile-fixture.json).

These records accompany the runtime integration. Foundation qualification,
explicit approval, current repository policy and independent installed
correspondence remain separate requirements; a dependency review grants no
consumer toolchain acceptance.

## Attested binary release inputs

- [Hosted read-only token qualification](2026-11-25-release-consumer-token-qualification.md) —
  actual public/fork/Dependabot/private context witnesses before the new default.

- [Binary distribution notices](2026-11-25-binary-distribution-notices.md) —
  complete locked graph, reviewed missing-text supplements and Rust library texts.

- [Exact gh and Actions source qualification](2026-11-25-attested-release-inputs.md)
  and [inspected file custody](2026-11-25-attested-release-inputs-files.json).
  Hosted token/runtime acceptance remains separate from this source review.

## Recent security remediation

- [serde_json 1.0.157 advisory remediation](2026-12-08-serde-json-remediation.md).

- [WebPKI distrust remediation](2026-10-21-webpki-distrust-remediation.md) —
  transitive certificate validation/root store; fixes RUSTSEC-2026-0381/0382.

- [rustls 0.23.46](2026-10-20-rustls-advisory-remediation.md) — transitive
  HTTPS dependency; remediates four October 2026 advisories.

## Verification runner tool

- [cargo-nextest 0.9.146](2026-10-14-cargo-nextest-0.9.146.md) — external CI
  test tool, installed with `--locked --no-default-features`; scoped advisory
  and execution-surface review, with no product manifest dependency.
- [8 November nextest qualification refresh](2026-11-08-nextest-qualification.md)
  and [exact graph/advisory/execution receipt](2026-11-08-nextest-qualification.json)
  — current bounded macOS/Linux verification-script acceptance through 14 November.
  [Prerequisite follow-up installation](2026-11-08-nextest-prerequisite-followup.md)
  recreates the same qualified tool in a new isolated scratch root.

## When to add a record

- Adding any direct dependency to a workspace `Cargo.toml`.
- Updating a direct dependency version.
- Installing a dependency-tool (`cargo-audit`, `cargo-deny`).
- Changes to `deny.toml`.

## Naming

```
YYYY-MM-DD-short-subject.md
```

## Required sections

1. `Summary`
2. `Classification` (routine / elevated-risk)
3. `Targets`
4. `Inheritance` (cite upstream record, or "first-principles")
5. `Reviewed Target Set` when the review activates or changes a family in
   `reviewed-targets.toml`
6. `Release Age`
7. `Advisory Review`
8. `Source / Upstream Review`
9. `Commands Run`
10. `Outcome`
11. `Follow-ups`

## Template

```md
# Dependency Review: <subject>

## Summary

- Date:
- Reviewer:
- Scope:

## Classification

- Routine or elevated-risk:
- Reason:

## Targets

- `<crate>` -> `<exact-version>` (from `crates.io`)

## Inheritance

- Upstream record:
- Trust model match:
- Deltas from upstream:

## Reviewed Target Set

- Active family name:
- `reviewed-targets.toml` updated:
- Direct reviewed set:
- Resolved reviewed set:
  For crates.io families, record the reviewed tarball `checksum_sha256` when
  activating or changing the machine gate.
- Allowed execution surfaces:
  List any reviewed `build-rs`, `proc-macro`, or `native-sys` allowances added
  under `[rust.families.allowed_surfaces]`.
- Allowed release-age exceptions:
  List exact versions added under `[rust.families.allowed_age_exceptions]` and
  why accepting the fresh release is safer than waiting for quarantine.
- Allowed advisory exceptions:
  List any reviewed advisory acceptances added under
  `[rust.families.allowed_advisories]`, including the `RUSTSEC-*` id, the
  affected exact crate already present in `resolved`, and the `review_by`
  re-review deadline.

## Release Age

- Minimum policy: 7 days
- Observed publish date / age:
- Pass / fail:

## Advisory Review

- Sources checked:
- Findings:

## Source / Upstream Review

- Release notes reviewed:
- `build.rs` / `proc-macro` / `-sys` surfaces:
- Additional notes:

## Commands Run

```bash
# commands
```

## Outcome

- Installed / updated:
- Verification:

## Follow-ups

- Remaining risks or next actions:
```


Consumer projects receive a separate reusable
[record template](../../templates/dependency-reviews/record-template.md) with a
pending marker. Our local conventions above remain deliberate repo policy;
never cite a template as completed evidence or remove its marker before review.
