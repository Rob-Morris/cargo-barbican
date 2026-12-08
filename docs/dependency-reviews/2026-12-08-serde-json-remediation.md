# Dependency review for serde_json 1.0.157

## Summary

On 8 December 2026, two new RustSec entries stopped Barbican's audit gate.
Move both direct pins to the first fixed release, `serde_json 1.0.157`, with
one exact release-age exception.

## Classification

Elevated risk. Barbican parses JSON from Cargo, scanners, registries and
evidence records. The target release is inside the seven-day age window.

## Targets

Both direct declarations of `serde_json` move from `1.0.149` to `1.0.157`.
The exact archive SHA-256 is
`debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`.

## Inheritance

The [original review](2026-05-25-rust-bootstrap-inherited-core-set.md)
covers the prior exact source and Barbican's JSON usage. This review
independently verified the cumulative published source change.

## Reviewed Target Set

Move the new direct pin and resolved checksum to the
`serde-json-advisory-remediation-2026-12-08` family. Allow
`serde_json = ["build-rs"]` for its reviewed deterministic build script.
Allow the new exact version under `allowed_age_exceptions`. The original
bootstrap family continues to own the other unchanged dependencies.

## Release Age

The [official index](https://index.crates.io/se/rd/serde_json) records
publication at 03:08:15 UTC on 7 December. The fixed release reaches the
repository's seven-day minimum at 03:08:15 UTC on 14 December. The
checksum-bound exception allows the reviewed fix while it ages.

## Advisory Review

[RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html)
affects `RawValue` validation.
[RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html)
affects `Value` deserialization when `raw_value` is enabled. The previous
locked workspace graph compiled only `alloc,default,std`, including across
both supported targets and with all workspace features. The affected
`RawValue` paths were absent from that build. Cargo features can change
without changing the package checksum and Barbican's advisory exceptions
are checksum-bound. The fixed release closes both findings without advisory
exceptions.

## Source / Upstream Review

The archive matched the official registry digest. All 88 source-controlled
archive files matched upstream commit
[`fb0e0849a5f3`](https://github.com/serde-rs/json/tree/fb0e0849a5f39efdf2847519d762fd130ec9f290).
The three other files are Cargo's normalized manifest, packaged lockfile
and VCS metadata. The cumulative source review covered runtime deserialization,
formatting and error handling, feature edges and the build script.
The script writes deterministic Rust source into Cargo's `OUT_DIR` and
does not run processes or use the network. The optional `preserve_order`
changes remain disabled. Normal dependency edges and the serialization
implementation used by canonical records remain unchanged. MSRV 1.71 fits
the existing Rust 1.95.0 checker builder.

## Commands Run

Verified the archive checksum independently of Cargo. Checked the lockfile
diff, queried the locked all-target features, and ran canonical verification:

```sh
cargo tree --locked --offline --workspace --all-features --target all \
  --invert serde_json --depth 0 --format '{p} [{f}]' --prefix none
sh scripts/verify.sh
```

## Outcome

Accept the exact fixed archive for both existing direct owners with the
bounded age exception and the existing build-script surface explicitly
reviewed. Cargo resolved only the expected lock entry change and selected
the same `alloc,default,std` feature set. Canonical verification passed
on macOS ARM64 and Linux x86-64 in the
[exact-source rehearsal](https://github.com/Rob-Morris/barbican-release-consumer-proof-private/actions/runs/47839476018).

## Follow-ups

Remove the now-inert age entry at the next family review after 14 December.
