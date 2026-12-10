# Verified release installation

Install an exact attested release using one standalone installer or the thin
full-SHA setup action. A release is ready for adoption after its signed-public
acceptance gates complete. Source compilation remains an explicit option in
[integration](integration.md); there is no floating release or silent fallback.

## Standalone installer

Fetch the pinned installer with your already trusted gh, review its source,
then run that local copy. These are explicit separate steps, with no fetched
script piped to a shell:

```sh
bootstrap=$(mktemp -d)
gh api --hostname github.com -H 'Accept: application/vnd.github.raw+json' \
  'repos/Rob-Morris/cargo-barbican/contents/scripts/install-barbican.sh?ref=383f8442e2e8e22c95c6a43094680f5dd13d9057' \
  > "$bootstrap/install-barbican.sh"
# Review the downloaded pinned source before continuing.
version=0.51.0
mkdir -p "$HOME/.local/barbican"
sh "$bootstrap/install-barbican.sh" --version "$version" --install-dir "$HOME/.local/barbican/$version"
"$HOME/.local/barbican/$version/bin/cargo-barbican" --version
```

Select an explicitly reviewed published version. Create the parent first and
keep it owned by you without group/other write access. The version directory
holds the executable, notices and installation evidence. Invoke the reported
exact executable or use [scoped PATH activation](integration.md#pin-the-same-barbican-release-locally-and-in-ci)
with this reviewed installer. Setup does not modify shell profiles, Cargo
installation ledgers, toolchains or scanner installations.

Supply an already trusted compatible GitHub CLI and read-only GitHub auth.
2.100.0 is the first tested verifier baseline; a version string is not tool
provenance. Required verification commands, flags and verified-result schema
must work; unsupported behaviour refuses. No jq, Python, Rust or compiler is
required to install/start the checker. Cargo-scoped commands still require
trusted Cargo; scanners and compiler selection remain separate.

The core hosts are macOS 15+ ARM64 and GNU Linux x86-64 with glibc 2.35+,
libgcc_s.so.1 and the GNU loader. Other architectures, musl/Alpine, Windows,
GHES and self-hosted Actions runners are not qualified. Online verification
also needs access to GitHub's attestation blobs and Sigstore/TUF trust services.

Setup verifies the canonical signed release, exact signed filenames/digests,
and the source payload provenance's exact workflow/ref/source/certificate
identities. It then checks the native header, rehashes copied bytes, and runs
only the verified staged binary's version probe, with an empty environment
apart from private scratch homes and the system PATH. It publishes the whole
installation only after that probe succeeds. This is ordinary native execution
after verification, not a sandbox or proof that signed code is harmless.

Identical complete installations require fresh online verification and exact
bytes, ownership, permissions and entries. Unknown files, symlinks, partial or
conflicting installations refuse without replacement. Choose a new owned root;
there is no automatic repair/removal. The filesystem contract assumes a single
trusted writer; it does not defeat hostile concurrent same-user mutation.
Cancellation cleans only the owned stage; interruption after publication can
leave a complete install and reports that effect.

## GitHub Actions adapter

The root composite `action.yml` calls this same installer. Consumers pin its
full reviewed commit SHA and supply either an exact `version` or
`version-file: barbican-version`. The second option reads the canonical pin in
the checkout root using the installer's pin reader. Configure the caller job
with `permissions: contents: read`; the adapter cannot
reduce a more privileged caller token. It uses the built-in job token only
during setup, installs
into a fresh job-local root, returns `executable` and `bin-dir`, and adds that
bin directory to PATH for subsequent steps. Consumers need no PAT, OIDC token,
write permissions, persistent cache or source compilation for checker setup.
Inputs pass through environment variables, never executable shell expressions.

Existing consumer workflows and specialised admission providers are never
rewritten automatically. [CI integration](ci.md) shows the reviewed setup
commit and exact release for new ordinary CI. Admission-enabled providers
install before candidate checkout, retain their own reviewed identity, and
invoke the exact checker path.

A successful download/provenance check establishes distribution identity and
integrity. It is not a tool/compiler admission receipt or approval of a release.
A validly signed functional defect requires normal incident handling and a
corrected new version; a failed post-publication job does not revoke signatures.

## Upgrading from an older release

Barbican v0.45.3 and earlier use the existing explicit install workflow.
Install the reviewed new release into a fresh version directory using the
[standalone installer above](#standalone-installer), or update the exact version
input of a reviewed setup action in CI. Older installs may lack the evidence
needed for scoped activation. If you need to activate such a version by pin,
verify and reinstall it into a fresh protected root with the current installer.
Keep the old executable available until the new setup works.
The [v0.45.3 install guide](https://github.com/Rob-Morris/cargo-barbican/blob/v0.45.3/docs/user/verified-releases.md)
has the instructions for keeping a legacy setup on that release.

For a repository with no `barbican-version`, run
`self init --barbican-version <exact-version>` with the newly installed
explicit executable and an already trusted Cargo from the repository root.
Supply `--toolchain <exact-channel>` if the repository has no exact Rust
toolchain pin yet. Init fills in any missing policy scaffold. If the repository
already has a Barbican pin, update it to the newly verified version and review the diff. Update
the installer called by the local runner and review any CI action SHA change
separately. Run `cargo-barbican self status` and the normal local and CI checks
after activating the new release.

For subsequent changes, run `cargo-barbican self upgrade <exact-version>`
from the repository root using its active trusted version. The next invocation
of the configured runner selects the changed pin. To roll back, restore the
reviewed previous pin and rerun the runner. Its installation must still be
available in the selected install root, or be verified and reinstalled first.
An independently approved CI pin changes through that workflow's own review.

## Consumer-owned admission provider

The provider/controller/approved-input revisions remain exact reviewed choices.
Existing files are never rewritten automatically. Vendor the reviewed installer
from the [immutable revision above](#standalone-installer) into the provider
and review that source. Hard-code the chosen exact accepted release in its script. Do not fetch
and execute an unpinned remote shell script. The initial signed-public-release
acceptance gate must complete before adopting this recipe.

For a controller generated with a repository release pin, vendor a reviewed
installer revision with `--read-pin`, `--check-installed`, and installation
evidence at `vendor/install-barbican.sh`. Select the exact approved release
with a checker that supports `--approved-barbican-pin`. Keep the complete
verified `$tools_root/barbican` directory as well as the provider's existing
`$tools_root/bin` contract. The controller checks that directory before
running the checker.

The controller passes a fresh private `tools_root`. Add the checker to the
provider's complete `tools_root/bin` contract while retaining notices:

```sh
set -eu
umask 077
tools_root=$1
provider_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
sh "$provider_dir/vendor/install-barbican.sh" \
  --version N.N.N --install-dir "$tools_root/barbican"
mkdir -p "$tools_root/bin"
[ ! -e "$tools_root/bin/cargo-barbican" ] && [ ! -L "$tools_root/bin/cargo-barbican" ]
cp "$tools_root/barbican/bin/cargo-barbican" "$tools_root/bin/cargo-barbican"
cmp -s "$tools_root/barbican/bin/cargo-barbican" "$tools_root/bin/cargo-barbican"
chmod 500 "$tools_root/bin/cargo-barbican"
```

Replace N.N.N with a literal reviewed release before approving the provider.
Its already reviewed provisioning must still supply the qualified Rustup,
its Cargo/rustc/rustdoc launchers, selected scanners and optional nextest. This
fragment alone is deliberately insufficient for the complete controller.
Keep `barbican/LICENSES.txt`; copied checker bytes must match the verified
installation. The filesystem contract assumes the same trusted single writer.

The provider's setup step needs `GH_TOKEN: ${{ github.token }}` with job
`permissions: contents: read`, before any candidate checkout. New controller
templates scope that environment binding to `provision` only. An existing
controller needs a separately reviewed source/pin update; adding the provider
alone cannot supply missing authentication. Do not put the token in GITHUB_ENV
or pass it to candidate-stage commands. Use the exact resulting checker path
for admission before probing/installing the candidate compiler. Copying the
checker does not produce an admission receipt or weaken any existing guard.

## Independently reviewed release identities

The installer accepts an optional complete set of reviewed identities
with both online install and offline `--check-installed`. Supply `--source`
with the 40-character source commit, `--asset-sha256` with the 64-character
digest of the binary for the runner target, and `--licenses-sha256` with the
64-character digest of the release licences. Use lowercase hexadecimal from
independent review. Online installation compares the signed release fields
before downloading or executing the binary. Offline verification checks the
installed bytes and receipt against the same reviewed values. Take these
expected identities from independently reviewed inputs, including in CI.
