# Native Rust evaluator review

Reviewed 8 December 2026 for the protected comparison and reviewed Cargo-tool
routes on macOS ARM64 and GNU Linux x86-64. The comparison uses the exact
approved repository channel and records the actual evaluator. The Cargo-tool
workflow retains its independently selected exact toolchain and exact reviewed
evaluator identities. The repository's own build compiler, Rust installation
admission, and ordinary repository compiler conformance have separate checks.

## Stable release screen

| Line | Releases reviewed | Qualification candidate and reason |
| --- | --- | --- |
| 1.96 | 1.96.0, 1.96.1 | 1.96.1 adds Cargo HTTP reliability, MIR correctness and bundled libssh2 fixes. |
| 1.97 | 1.97.0, 1.97.1 | 1.97.1 fixes an LLVM miscompilation. This is the recommended pin for the reported Saudade compatibility need. |
| 1.98 | 1.98.0, 1.98.1 | 1.98.1 fixes vtable miscompilation. |
| 1.99 | 1.99.0, 1.99.1 | 1.99.1 fixes x86-64 FFI miscompilation and direct macOS linker library lookup, both relevant to physical-toolchain routes. |
| 1.100 | 1.100.0, 1.100.1 | 1.100.1 fixes an iterator inference regression. Exercise the new line's build directory layout and Cargo minimum publish-age configuration. |

[Official release index](https://blog.rust-lang.org/releases/) ·
[Detailed release changes](https://doc.rust-lang.org/releases.html) ·
[Rust 1.96.1 and bundled libssh2 fixes](https://blog.rust-lang.org/2026/06/30/Rust-1.96.1/) ·
[Rust upstream security support](https://rust-lang.org/security)

The checked-in [evaluator table](../../crates/cargo-barbican/src/native_rust_evaluators.json)
records full Rust and Cargo source commits. Cross-check the Rust release tag,
its `src/tools/cargo` gitlink and each official manifest. The Cargo package's
`git_commit_hash` field in the distribution manifest identifies the Rust
distribution commit. Use the Cargo gitlink and actual Cargo `-vV` for the
Cargo source identity.

Authenticated the six official `channel-rust-<release>.toml` manifests with
`gpgv` against Barbican's [reviewed Rust publisher certificate](../../crates/cargo-barbican/src/toolchain_intake/rust-release-key.asc).
Each detached signature verified. The observed manifest digests were:

| Release | SHA-256 |
| --- | --- |
| 1.95.0 | `821ff14e4c4a1cbe1e8915f35aff0a3fbbdf8d293ad48ab8f31e3b0440c581f9` |
| 1.96.1 | `87eb76c53073e72b766083bed5530820694253b832a762d8385bda5759f03975` |
| 1.97.1 | `03569b1886ceb5c05276b50c8431ab111de944cd6140fe1fa7d821dd8e0f29cf` |
| 1.98.1 | `a7c8774a5fd8441c997d94c029776cbc5eb111e9d72ab5d256fa69866644347e` |
| 1.99.1 | `fb152be80975c194aa5fc684b2aec3a6e14e2b855efe2faa4e5f8ae6e590f463` |
| 1.100.1 | `5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273` |

The [native fixture provisioner](../../scripts/provision-native-rust-evaluator.sh)
authenticates the selected release manifest and verifies the official native
Cargo, rustc and standard-library archives before unpacking or running their
installers. The fixture keeps its physical executables and sysroot together in
a disposable directory. The native journeys observe the actual tool identities
and graphs. Distribution evidence and a version test establish distinct facts.

## Rust 1.95.0 by route

The upstream Cargo advisories [CVE-2026-5222](https://blog.rust-lang.org/2026/05/25/cve-2026-5222/)
and [CVE-2026-5223](https://blog.rust-lang.org/2026/05/25/cve-2026-5223/)
involve third-party registries. Rust 1.96.1 also reports libssh2 advisories
CVE-2025-15661, CVE-2026-55199 and CVE-2026-55200. The previous
[distribution intake review](2026-11-10-native-default-docs-qualification.md)
covered a static proof. These route-specific controls are the basis for
retaining existing 1.95.0 evaluator compatibility:

- **Protected comparison.** The metadata step uses frozen/offline Cargo,
  restricted effective configuration and pre-approved cache inputs. Early
  source checks apply to the captured bytes. Keep the disposable checkout
  under exclusive operator or runner control while Cargo reads the files and
  Barbican rechecks custody. This rejects alternate registries before metadata
  in the supported setup and preserves exact Git and later graph validation.
  Prepare the cache independently with reviewed source identities. Registry
  authentication and network Git fetches are outside this evaluator step.
- **Cargo-tool review, refresh and install.** The tool pipeline rejects
  unsupported sources, fetches supported evidence through its dedicated
  collectors, and gives native Cargo verified staged inputs. The native install
  is frozen and offline. The independent Git route uses the separately
  trusted Git executable. Review and installation paths remain tied to the
  exact evaluated subject.
- **Ordinary Cargo, CI bootstrap and release builds.** These can fetch online.
  This repository's locked registry sources are crates.io, and release and CI
  use reviewed scanner versions and controlled hosted setup. The above
  dispositions provide no assurance for an arbitrary online Cargo workflow.
  Retain review of registry configuration, credentials, Git transport and cache
  custody as separate prerequisites. Expansion of the supported online source
  scope or changing the build compiler requires its own review. The latter
  includes release notices and the Linux Dalek backend receipt.

## Native results

The [two-host rehearsal](https://github.com/Rob-Morris/barbican-release-consumer-proof-private/actions/runs/47839476018)
ran checker snapshot `e1789ee81ae18f2fa2d944d497d965b0226039c4` on Apple
Silicon macOS 26 and Ubuntu 24.04 x86-64. Canonical verification and the
adoption smoke journey passed on both. Comparison passed for all six releases.
Cargo-tool qualification passed through 1.99.1. On 1.100.1 the scanners and
native installation lifecycle passed, then the independent graph witness
stopped on an omitted compiler filename suffix. [Cargo build cache layout](https://doc.rust-lang.org/cargo/reference/build-cache.html)

The corrected witness matches each observed compiler external artifact to
exactly one unit by its compiler-reported output directory, basename and
artifact type. Cargo's omitted suffix uses rustc's empty default. The local
Apple Silicon rerun confirmed both resolver witnesses on Rust 1.95.0 and
1.100.1. The [focused two-host rerun](https://github.com/Rob-Morris/barbican-release-consumer-proof-private/actions/runs/47846634087)
passed the earlier graph witnesses and both 1.100.1 workflows on both hosts.
The checker source is identical across runs. The follow-up snapshot,
`1261282e2b16ee5e9db8a5135301b1660b2278d3`, changes the graph test and
selects focused CI commands in the private rehearsal.

| Exact Rust release | macOS ARM64 comparison / Cargo tools | Linux x86-64 comparison / Cargo tools |
| --- | --- | --- |
| 1.95.0 | Pass / Pass | Pass / Pass |
| 1.96.1 | Pass / Pass | Pass / Pass |
| 1.97.1 | Pass / Pass | Pass / Pass |
| 1.98.1 | Pass / Pass | Pass / Pass |
| 1.99.1 | Pass / Pass | Pass / Pass |
| 1.100.1 | Pass / Pass | Pass / Pass |
