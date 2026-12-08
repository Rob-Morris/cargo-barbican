use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod admission_ci;
mod ci_bootstrap;
mod comparison_ci;

use barbican::{BarbicanConfig, ExactRustToolchainChannel, parse_reviewed_targets_toml};

use crate::cli::{CiSystem, PolicyInitArgs, REVIEWED_TARGETS_CONFIG_FILE};

use super::scaffold_fs::{
    ScaffoldState, confined_scaffold_state, create_dir_all, create_scaffold_file, write_new_file,
};
use super::toolchain::{
    GENERATED_RUSTUP_PROFILE, RUST_TOOLCHAIN_TOML, ToolchainPinState, inspect_toolchain_pin,
    render_toolchain_toml,
};
use super::{
    CommandError, REVIEW_RECORDS_DIR, escape_diagnostic_for_terminal,
    exit_code_from_policy_failures,
};

pub(crate) const DEFAULT_BARBICAN_CONFIG: &str =
    include_str!("../../../../templates/barbican.toml");
pub(crate) const DEFAULT_DENY_TOML: &str = include_str!("../../../../templates/deny.toml");
const DEFAULT_REVIEWED_TARGETS: &str = include_str!("../../../../templates/reviewed-targets.toml");
const DEFAULT_DEPENDENCY_REVIEWS_README: &str =
    include_str!("../../../../templates/dependency-reviews/README.md");

const DEFAULT_REVIEW_RECORD_TEMPLATE: &str =
    include_str!("../../../../templates/dependency-reviews/record-template.md");
const DEFAULT_PRE_COMMIT_HOOK: &str = include_str!("../../../../templates/hooks/pre-commit");
const PRE_COMMIT_HOOK_PATH: &str = ".barbican/hooks/pre-commit";

fn versioned_guide(version: &str, path: &str) -> String {
    let release = version.split('+').next().expect("package version");
    if release.contains('-') {
        format!(
            "development/main (may differ from this build): https://github.com/Rob-Morris/cargo-barbican/blob/main/{path}"
        )
    } else {
        format!("https://github.com/Rob-Morris/cargo-barbican/blob/v{release}/{path}")
    }
}

const GITHUB_WORKFLOW_PATH: &str = ".github/workflows/barbican.yml";

/// The ready-to-run GitHub Actions enforcement gate emitted by
/// `self init --ci github`. Kept as a plain string literal (not `format!`)
/// so the workflow's own `${{ ... }}` expressions pass through verbatim rather
/// than colliding with Rust's format braces. Third-party actions are pinned by
/// full commit SHA to match the repo's own dogfooded `ci.yml`.
const GITHUB_CI_WORKFLOW: &str = r#"# Synced from cargo-barbican v0.50.0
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

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

env:
  CARGO_TERM_COLOR: always

jobs:
  gate:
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
"#;

fn pinned_ci_workflow() -> String {
    GITHUB_CI_WORKFLOW
        .replacen(
            concat!("          version: ", env!("CARGO_PKG_VERSION"), "\n"),
            "          version-file: barbican-version\n",
            1,
        )
        .replace(
            r#"run: '"$BARBICAN" "#,
            r#"run: 'export PATH="${BARBICAN%/*}:$PATH"; test "$(command -v cargo-barbican)" = "$BARBICAN" && cargo-barbican "#,
        )
}

fn pinned_admission_ci(workflow: &str) -> String {
    const VERIFY: &str = r#"      - id: verify_barbican_pin
        name: Bind the independently provisioned Barbican to the approved release
        run: |
          installer="$GITHUB_WORKSPACE/provider/vendor/install-barbican.sh"
          test -f "$installer"
          test ! -L "$GITHUB_WORKSPACE/provider/vendor"
          test ! -L "$installer"
          version=$(PATH=/usr/bin:/bin /bin/sh "$installer" --read-pin "$GITHUB_WORKSPACE/approved/barbican-version")
          bin=$(PATH=/usr/bin:/bin /bin/sh "$installer" --check-installed --version "$version" --install-dir "$BARBICAN_TOOLS/barbican")
          test "$bin" = "$BARBICAN_TOOLS/barbican/bin"
"#;
    let workflow = workflow
        .replacen(
            "      - id: candidate_checkout\n",
            &format!("{VERIFY}      - id: candidate_checkout\n"),
            1,
        )
        .replace(
            r#""$BARBICAN_TOOLS/bin/cargo-barbican""#,
            r#""$BARBICAN_TOOLS/barbican/bin/cargo-barbican""#,
        );
    let mut pinned = String::new();
    for line in workflow.lines() {
        if line.contains(r#""$BARBICAN_TOOLS/barbican/bin/cargo-barbican""#)
            && [
                " gatehouse pre-release",
                " toolchain check",
                " age-lock ",
                " assess ",
            ]
            .iter()
            .any(|command| line.contains(command))
        {
            pinned.push_str(&line.replacen(
                r#""$BARBICAN_TOOLS/barbican/bin/cargo-barbican" "#,
                r#""$BARBICAN_TOOLS/barbican/bin/cargo-barbican" --approved-barbican-pin "$GITHUB_WORKSPACE/approved/barbican-version" "#,
                1,
            ));
        } else {
            pinned.push_str(line);
        }
        pinned.push('\n');
    }
    pinned
}

pub(super) fn run_policy_init(
    args: &PolicyInitArgs,
    current_dir: &Path,
    stdout: &mut dyn Write,
) -> Result<ExitCode, CommandError> {
    let requested_toolchain = args.toolchain.as_ref();
    let ci_bootstrap = args.ci_bootstrap.as_deref();
    let mut report = InitReport::default();

    let config_path = Path::new("barbican.toml");
    let config_ok = ensure_config(current_dir, config_path, &mut report)?;
    let toolchain_ok = ensure_toolchain_pin(current_dir, requested_toolchain, &mut report)?;
    let barbican_pin =
        ensure_barbican_pin(current_dir, args.barbican_version.as_deref(), &mut report)?;

    if config_ok {
        ensure_file(
            current_dir,
            Path::new("deny.toml"),
            DEFAULT_DENY_TOML,
            &mut report,
        )?;
        ensure_reviewed_targets(
            current_dir,
            Path::new(REVIEWED_TARGETS_CONFIG_FILE),
            &mut report,
        )?;
        let review_directory_ok =
            ensure_directory(current_dir, Path::new(REVIEW_RECORDS_DIR), &mut report)?;
        if review_directory_ok {
            ensure_file(
                current_dir,
                &Path::new(REVIEW_RECORDS_DIR).join("README.md"),
                DEFAULT_DEPENDENCY_REVIEWS_README,
                &mut report,
            )?;
            ensure_copied_file(
                current_dir,
                &Path::new(REVIEW_RECORDS_DIR).join("record-template.md"),
                DEFAULT_REVIEW_RECORD_TEMPLATE,
                &mut report,
            )?;
        }
    }

    if args.pre_commit_hook && barbican_pin.is_err() {
        report.blocked(
            Path::new(PRE_COMMIT_HOOK_PATH),
            "requires a valid Barbican release pin",
        );
    } else if args.pre_commit_hook {
        let pinned_hook;
        let hook = if matches!(barbican_pin, Ok(true)) {
            pinned_hook = DEFAULT_PRE_COMMIT_HOOK.replace(
                "\nset -eu\n",
                r#"
set -eu
: "${BARBICAN_INSTALLER:?set to your independently reviewed installer}"
case "$BARBICAN_INSTALLER" in /*) ;; *) echo 'use an absolute reviewed installer path' >&2; exit 1 ;; esac
barbican_bin=$(PATH=/usr/bin:/bin /bin/sh "$BARBICAN_INSTALLER" --bin-dir barbican-version "${BARBICAN_INSTALL_ROOT:-$HOME/.local/barbican}")
export PATH="$barbican_bin:$PATH"
test "$(command -v cargo-barbican)" = "$barbican_bin/cargo-barbican"
"#,
            ).replace("\ncargo barbican ", "\ncargo-barbican ");
            &pinned_hook
        } else {
            DEFAULT_PRE_COMMIT_HOOK
        };
        ensure_copied_file(
            current_dir,
            Path::new(PRE_COMMIT_HOOK_PATH),
            hook,
            &mut report,
        )?;
    }

    let config = if config_ok {
        let text = fs::read_to_string(current_dir.join(config_path)).map_err(CommandError::Io)?;
        Some(BarbicanConfig::from_toml_str(&text).map_err(CommandError::Config)?)
    } else {
        None
    };
    let admission_enabled = config
        .as_ref()
        .is_some_and(|config| config.toolchain.require_admission);
    let mut existing_workflow = None;
    if args.ci.is_some() {
        let path = Path::new(if args.ci_comparison.is_some() {
            comparison_ci::WORKFLOW_PATH
        } else if admission_enabled || ci_bootstrap.is_some() {
            admission_ci::WORKFLOW_PATH
        } else {
            GITHUB_WORKFLOW_PATH
        });
        let workflow = if !toolchain_ok && args.ci_comparison.is_some() {
            Err(format!(
                "requires an eligible exact {RUST_TOOLCHAIN_TOML} pin for protected comparison. {}",
                crate::controlled_process::NATIVE_EVALUATOR_VERSIONS_HINT
            ))
        } else if !toolchain_ok {
            Err(format!("requires a valid exact {RUST_TOOLCHAIN_TOML} pin"))
        } else if barbican_pin.is_err() {
            Err("requires a valid Barbican release pin".into())
        } else if !config_ok {
            Err("requires valid barbican.toml before selecting a CI profile".into())
        } else if let Some(profile) = &args.ci_comparison {
            comparison_ci::render(
                current_dir,
                &current_dir.join(profile),
                config.as_ref().expect("validated config"),
            )
        } else if admission_enabled
            && config
                .as_ref()
                .is_none_or(|config| config.toolchain.admission_scope.is_none())
        {
            Err("admission CI requires explicit [toolchain].admission_scope governance".into())
        } else if admission_enabled {
            let pin = fs::read_to_string(current_dir.join(RUST_TOOLCHAIN_TOML))
                .map_err(CommandError::Io)?;
            barbican::rust_distribution::parse_repository_selection(&pin, "aarch64-apple-darwin", barbican::rust_distribution::Encoding::Xz)
                .map_err(|error| format!("admission CI requires a supported exact-stable selection: {error}"))
                .and_then(|_| match ci_bootstrap {
                    Some(config) => admission_ci::render(&current_dir.join(config)).map(|workflow| {
                        if matches!(barbican_pin, Ok(true)) {
                            pinned_admission_ci(&workflow)
                        } else {
                            workflow
                        }
                    }),
                    None => Err("admission is enabled; supply --ci-bootstrap <config.json> with independently trusted provider and approved review revisions; see docs/user/ci.md#maintainer-dispatched-admission".into()),
                })
        } else if ci_bootstrap.is_some() {
            Err("--ci-bootstrap requires explicit [toolchain].require_admission = true and an admission scope".into())
        } else {
            Ok(if matches!(barbican_pin, Ok(true)) {
                pinned_ci_workflow()
            } else {
                GITHUB_CI_WORKFLOW.to_owned()
            })
        };
        match workflow {
            Ok(workflow) => {
                if ensure_ci_workflow(current_dir, path, &workflow, &mut report)? {
                    existing_workflow = Some((path, workflow));
                }
            }
            Err(reason) => report.blocked(path, reason),
        }
    }

    report.render(args, admission_enabled, stdout)?;

    if let Some((path, workflow)) = existing_workflow {
        writeln!(stdout, "\nThe {} workflow was not written because a file already exists there. Its intended contents are:\n\n{workflow}", path.display()).map_err(CommandError::Io)?;
    }

    Ok(exit_code_from_policy_failures(report.has_blocked()))
}

fn ensure_barbican_pin(
    root: &Path,
    requested: Option<&str>,
    report: &mut InitReport,
) -> Result<Result<bool, ()>, CommandError> {
    let path = Path::new(super::self_management::PIN_FILE);
    match super::self_management::read_pin(&root.join(path)) {
        Ok(Some(existing)) if requested.is_some_and(|requested| requested != existing) => {
            report.blocked(
                path,
                format!("already pins {existing}; use cargo-barbican self upgrade"),
            );
            Ok(Err(()))
        }
        Ok(Some(existing)) => {
            report.items.push(InitReportItem {
                path: path.to_path_buf(),
                status: InitStatus::AlreadyPresentWithDetail(format!(
                    "exact Barbican release {existing}"
                )),
            });
            Ok(Ok(true))
        }
        Ok(None) => match requested {
            None => Ok(Ok(false)),
            Some(version) => {
                create_scaffold_file(root, path, &format!("{version}\n"))?;
                report.created_with_detail(path, format!("exact Barbican release {version}"));
                Ok(Ok(true))
            }
        },
        Err(error) => {
            report.blocked(path, error.to_string());
            Ok(Err(()))
        }
    }
}

fn ensure_toolchain_pin(
    current_dir: &Path,
    requested: Option<&ExactRustToolchainChannel>,
    report: &mut InitReport,
) -> Result<bool, CommandError> {
    let path = Path::new(RUST_TOOLCHAIN_TOML);
    match inspect_toolchain_pin(current_dir) {
        ToolchainPinState::Missing => match requested {
            Some(pin) => {
                write_new_file(current_dir, path, &render_toolchain_toml(pin))?;
                report.created_with_detail(
                    path,
                    format!(
                        "exact channel {}; rustup profile {GENERATED_RUSTUP_PROFILE}",
                        pin.as_str()
                    ),
                );
                Ok(true)
            }
            None => {
                report.blocked(
                    path,
                    "missing; rerun with --toolchain <exact-channel> to make the compiler pin an explicit operator decision",
                );
                Ok(false)
            }
        },
        ToolchainPinState::Valid(existing) => {
            if let Some(requested) = requested
                && requested != &existing
            {
                report.blocked(
                    path,
                    format!("pins {existing}; refusing requested conflicting pin {requested}"),
                );
                return Ok(false);
            }
            report.already_present(path);
            Ok(true)
        }
        ToolchainPinState::Invalid(detail) => {
            report.blocked(path, detail);
            Ok(false)
        }
    }
}

/// Emits the CI enforcement workflow, failing closed rather than overwriting.
/// Unlike the idempotent base scaffold, an existing regular workflow file is a
/// blocking condition: the caller re-prints the intended contents so the
/// difference can be reconciled by hand. Returns `true` when the workflow was
/// blocked specifically by an existing regular file.
fn ensure_ci_workflow(
    current_dir: &Path,
    relative_path: &Path,
    contents: &str,
    report: &mut InitReport,
) -> Result<bool, CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            create_scaffold_file(current_dir, relative_path, contents)?;
            report.created(relative_path);
            Ok(false)
        }
        ScaffoldState::RegularFile => {
            report.blocked(
                relative_path,
                "already exists; refusing to overwrite the CI workflow",
            );
            Ok(true)
        }
        state => {
            report.blocked(relative_path, block_reason(state, ExpectedScaffold::File));
            Ok(false)
        }
    }
}

fn ensure_config(
    current_dir: &Path,
    relative_path: &Path,
    report: &mut InitReport,
) -> Result<bool, CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            write_new_file(current_dir, relative_path, DEFAULT_BARBICAN_CONFIG)?;
            report.created(relative_path);
            Ok(true)
        }
        ScaffoldState::RegularFile => {
            let text = fs::read_to_string(current_dir.join(relative_path)).map_err(|source| {
                CommandError::ConfigRead {
                    path: relative_path.display().to_string(),
                    source,
                }
            })?;
            match BarbicanConfig::from_toml_str(&text) {
                Ok(_) => {
                    report.already_present(relative_path);
                    Ok(true)
                }
                Err(error) => {
                    report.blocked(relative_path, format!("invalid config: {error}"));
                    Ok(false)
                }
            }
        }
        state => {
            report.blocked(relative_path, block_reason(state, ExpectedScaffold::File));
            Ok(false)
        }
    }
}

fn ensure_file(
    current_dir: &Path,
    relative_path: &Path,
    contents: &str,
    report: &mut InitReport,
) -> Result<(), CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            write_new_file(current_dir, relative_path, contents)?;
            report.created(relative_path);
        }
        ScaffoldState::RegularFile => report.already_present(relative_path),
        state => report.blocked(relative_path, block_reason(state, ExpectedScaffold::File)),
    }

    Ok(())
}

fn ensure_copied_file(
    current_dir: &Path,
    relative_path: &Path,
    contents: &str,
    report: &mut InitReport,
) -> Result<(), CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            create_scaffold_file(current_dir, relative_path, contents)?;
            report.created(relative_path);
        }
        ScaffoldState::RegularFile => report.already_present(relative_path),
        state => report.blocked(relative_path, block_reason(state, ExpectedScaffold::File)),
    }
    Ok(())
}

fn ensure_reviewed_targets(
    current_dir: &Path,
    relative_path: &Path,
    report: &mut InitReport,
) -> Result<(), CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            write_new_file(current_dir, relative_path, DEFAULT_REVIEWED_TARGETS)?;
            report.created(relative_path);
        }
        ScaffoldState::RegularFile => {
            let text = fs::read_to_string(current_dir.join(relative_path)).map_err(|source| {
                CommandError::ReviewedTargetsRead {
                    path: relative_path.display().to_string(),
                    source,
                }
            })?;
            match parse_reviewed_targets_toml(&text) {
                Ok(_) => report.already_present(relative_path),
                Err(error) => report.blocked(relative_path, format!("invalid policy: {error}")),
            }
        }
        state => report.blocked(relative_path, block_reason(state, ExpectedScaffold::File)),
    }

    Ok(())
}

fn ensure_directory(
    current_dir: &Path,
    relative_path: &Path,
    report: &mut InitReport,
) -> Result<bool, CommandError> {
    match confined_scaffold_state(current_dir, relative_path)? {
        ScaffoldState::Missing => {
            create_dir_all(current_dir, relative_path)?;
            report.created(relative_path);
            Ok(true)
        }
        ScaffoldState::RegularDirectory => {
            report.already_present(relative_path);
            Ok(true)
        }
        state => {
            report.blocked(
                relative_path,
                block_reason(state, ExpectedScaffold::Directory),
            );
            Ok(false)
        }
    }
}

fn block_reason(state: ScaffoldState, expected: ExpectedScaffold) -> String {
    match state {
        ScaffoldState::RegularDirectory => format!("expected {}, found directory", expected.name()),
        ScaffoldState::RegularFile => format!("expected {}, found regular file", expected.name()),
        ScaffoldState::WrongType(kind) => format!("expected {}, found {kind}", expected.name()),
        ScaffoldState::BlockedAncestor { path } => {
            format!("ancestor {} is not a regular directory", path.display())
        }
        ScaffoldState::Missing => {
            unreachable!("missing scaffold paths are handled before blocking")
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ExpectedScaffold {
    File,
    Directory,
}

impl ExpectedScaffold {
    fn name(self) -> &'static str {
        match self {
            Self::File => "regular file",
            Self::Directory => "directory",
        }
    }
}

#[derive(Default)]
struct InitReport {
    items: Vec<InitReportItem>,
}

impl InitReport {
    fn created(&mut self, path: &Path) {
        self.items.push(InitReportItem {
            path: path.to_path_buf(),
            status: InitStatus::Created,
        });
    }

    fn created_with_detail(&mut self, path: &Path, detail: impl Into<String>) {
        self.items.push(InitReportItem {
            path: path.to_path_buf(),
            status: InitStatus::CreatedWithDetail(detail.into()),
        });
    }

    fn already_present(&mut self, path: &Path) {
        self.items.push(InitReportItem {
            path: path.to_path_buf(),
            status: InitStatus::AlreadyPresent,
        });
    }

    fn blocked(&mut self, path: &Path, detail: impl Into<String>) {
        self.items.push(InitReportItem {
            path: path.to_path_buf(),
            status: InitStatus::Blocked(detail.into()),
        });
    }

    fn has_blocked(&self) -> bool {
        self.items
            .iter()
            .any(|item| matches!(item.status, InitStatus::Blocked(_)))
    }

    fn render(
        &self,
        args: &PolicyInitArgs,
        admission_enabled: bool,
        stdout: &mut dyn Write,
    ) -> Result<(), CommandError> {
        writeln!(stdout, "Policy init:").map_err(CommandError::Io)?;
        for item in &self.items {
            match &item.status {
                InitStatus::Blocked(detail)
                | InitStatus::CreatedWithDetail(detail)
                | InitStatus::AlreadyPresentWithDetail(detail) => writeln!(
                    stdout,
                    "- {}: {} ({})",
                    item.path.display(),
                    item.status.as_str(),
                    escape_diagnostic_for_terminal(detail),
                )
                .map_err(CommandError::Io)?,
                InitStatus::Created | InitStatus::AlreadyPresent => writeln!(
                    stdout,
                    "- {}: {}",
                    item.path.display(),
                    item.status.as_str()
                )
                .map_err(CommandError::Io)?,
            }
        }

        if self.has_blocked() {
            writeln!(
                stdout,
                "\nResolve the blocked scaffold item(s), then rerun `cargo barbican self init`."
            )
            .map_err(CommandError::Io)?;
        } else if args.ci_comparison.is_some() {
            writeln!(stdout, "\nReview {} and protect the immutable controller tag before dispatch. A maintainer supplies the independently verified PR head and base. The isolated runner owns build approval.", comparison_ci::WORKFLOW_PATH).map_err(CommandError::Io)?;
        } else if admission_enabled {
            writeln!(stdout, "\nNext steps:\n- Use an already trusted direct cargo-barbican executable for review and explicit local acceptance before installing or probing the target compiler.\n- Review the generated admission workflow and its immutable provider/approved-input revisions, then configure protected controller tags and maintainer execution policy before dispatch.\n- A maintainer-dispatched run is not an automatic candidate-SHA required check. Existing workflows remain consumer-owned.")
                .map_err(CommandError::Io)?;
        } else {
            let ci_step = match args.ci {
                Some(CiSystem::Github) => format!(
                    "- Review {GITHUB_WORKFLOW_PATH}, then configure required CI checks and branch protection; review policy/workflow changes."
                ),
                None => {
                    "- Add a CI enforcement gate: rerun with `cargo barbican self init --ci github` to emit .github/workflows/barbican.yml.".to_owned()
                }
            };
            writeln!(
                stdout,
                "\nNext steps:\n- Install the deliberately selected toolchain if needed, then run `cargo barbican toolchain check`.\n- No Cargo.lock? Run `cargo barbican resolve`; otherwise start with `cargo barbican inventory`.\n- Review current dependencies: `cargo barbican pin add <crate>` scaffolds uncovered targets only; complete the evidence and deliberate decision before removing the pending marker.\n- Install the scanners selected in barbican.toml, then run `cargo barbican gatehouse policy-check` and `cargo barbican gatehouse pre-release`.\n{ci_step}"
            )
            .map_err(CommandError::Io)?;
        }

        let version = env!("CARGO_PKG_VERSION");
        if args.ci_comparison.is_none() {
            writeln!(stdout, "For a custom runner, use self status to check the configured pin and installation. Provision trusted scanners and run exact-base age-lock before compiling. Witness the checker path inside the normal runner. {}", versioned_guide(version, "docs/user/integration.md#custom-comparison-runner")).map_err(CommandError::Io)?;
        }
        if args.ci_comparison.is_some() {
            writeln!(
                stdout,
                "Protected comparison and isolated runner handoff: {}",
                versioned_guide(version, "docs/user/ci.md#maintainer-dispatched-comparison")
            )
            .map_err(CommandError::Io)?;
        } else if args.ci.is_some() {
            writeln!(
                stdout,
                "\nCI setup and admission bootstrap: {}",
                versioned_guide(version, "docs/user/ci.md#maintainer-dispatched-admission")
            )
            .map_err(CommandError::Io)?;
        }
        writeln!(
            stdout,
            "\nAdoption guide: {}",
            versioned_guide(version, "docs/user/adoption.md")
        )
        .map_err(CommandError::Io)?;
        if args.pre_commit_hook {
            writeln!(stdout, "Hook outcome is listed above. Any new {PRE_COMMIT_HOOK_PATH} is non-executable; review before explicit activation after adoption. Existing regular files are preserved, not certified complete or disabled.")
                .map_err(CommandError::Io)?;
        } else {
            writeln!(stdout, "Optional hook: rerun with --pre-commit-hook for a disabled local copy, or install/integrate manually using the guide below.")
                .map_err(CommandError::Io)?;
        }
        writeln!(stdout, "Manual hook installation and existing-hook integration: {}\nFor an unpublished local build, use these same paths in its matching source checkout if the versioned reference is unavailable.", versioned_guide(version, "docs/user/ci.md#pre-commit-hook"))
            .map_err(CommandError::Io)?;

        Ok(())
    }
}

struct InitReportItem {
    path: PathBuf,
    status: InitStatus,
}

enum InitStatus {
    Created,
    CreatedWithDetail(String),
    AlreadyPresent,
    AlreadyPresentWithDetail(String),
    Blocked(String),
}

impl InitStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::CreatedWithDetail(_) => "created",
            Self::AlreadyPresent | Self::AlreadyPresentWithDetail(_) => "already present",
            Self::Blocked(_) => "blocked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_BARBICAN_CONFIG, DEFAULT_DENY_TOML, GITHUB_CI_WORKFLOW};

    #[test]
    fn guidance_distinguishes_release_build_metadata_and_development() {
        for version in ["3.2.1", "3.2.1+local-build"] {
            assert_eq!(
                super::versioned_guide(version, "docs/user/ci.md#pre-commit-hook"),
                "https://github.com/Rob-Morris/cargo-barbican/blob/v3.2.1/docs/user/ci.md#pre-commit-hook"
            );
        }
        for version in ["3.2.1-rc.1", "3.2.1-rc.1+local"] {
            let guide = super::versioned_guide(version, "docs/user/adoption.md");
            assert!(guide.starts_with("development/main (may differ from this build): "));
            assert!(guide.ends_with("blob/main/docs/user/adoption.md"));
        }
    }

    #[test]
    fn github_ci_workflow_runs_the_enforcement_gate_with_pinned_actions() {
        for gate_command in [
            // Fetching without --target pre-populates every platform's crates,
            // so the gate's frozen cross-platform metadata resolves offline
            // even on a cold runner cache.
            "cargo fetch --locked",
            "\"$BARBICAN\" gatehouse pre-release",
            "\"$BARBICAN\" toolchain check",
            "\"$BARBICAN\" age-lock --base-ref",
            "\"$BARBICAN\" assess --base-ref",
        ] {
            assert!(
                GITHUB_CI_WORKFLOW.contains(gate_command),
                "emitted workflow should run `{gate_command}`"
            );
        }
        assert_eq!(
            GITHUB_CI_WORKFLOW
                .matches("\"$BARBICAN\" gatehouse pre-release")
                .count(),
            1
        );
        assert!(!GITHUB_CI_WORKFLOW.contains("cargo barbican inventory --enforce"));
        assert!(GITHUB_CI_WORKFLOW.contains("cargo install --locked"));
        assert!(GITHUB_CI_WORKFLOW.contains("version: 0.50.0"));
        assert!(
            GITHUB_CI_WORKFLOW
                .contains("Rob-Morris/cargo-barbican@383f8442e2e8e22c95c6a43094680f5dd13d9057")
        );
        assert!(!GITHUB_CI_WORKFLOW.contains("cargo install --locked --git"));
        assert!(GITHUB_CI_WORKFLOW.contains("cargo-deny@0.19.6"));
        assert!(GITHUB_CI_WORKFLOW.contains("cargo-audit@0.22.1"));
        // Third-party actions must stay pinned by full commit SHA with a
        // version comment rather than a mutable tag.
        assert!(
            GITHUB_CI_WORKFLOW
                .contains("actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6.0.3")
        );
        assert!(
            GITHUB_CI_WORKFLOW
                .contains("Swatinem/rust-cache@c19371144df3bb44fab255c43d04cbc2ab54d1c4 # v2.9.1")
        );
    }

    #[test]
    fn embedded_default_config_matches_template() {
        let template_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/barbican.toml");
        let template =
            std::fs::read_to_string(template_path).expect("template config should be readable");

        assert_eq!(DEFAULT_BARBICAN_CONFIG, template);
    }

    #[test]
    fn embedded_default_deny_toml_matches_template() {
        let template_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/deny.toml");
        let template =
            std::fs::read_to_string(template_path).expect("deny template should be readable");

        assert_eq!(DEFAULT_DENY_TOML, template);
    }

    #[test]
    fn embedded_default_deny_toml_preserves_advisory_coexistence_boundary() {
        assert!(DEFAULT_DENY_TOML.contains("never authorise a Barbican pass"));
        assert!(DEFAULT_DENY_TOML.contains("GOVERNED"));
        assert!(DEFAULT_DENY_TOML.contains("ignore = []"));
    }

    #[test]
    fn embedded_default_config_parses() {
        barbican::BarbicanConfig::from_toml_str(DEFAULT_BARBICAN_CONFIG)
            .expect("embedded default config should parse");
    }
    fn workflow_step(id: &str) -> &str {
        GITHUB_CI_WORKFLOW
            .split_once(&format!("      - id: {id}\n"))
            .unwrap()
            .1
            .split("      - ")
            .next()
            .unwrap()
    }

    #[test]
    fn pr_evidence_steps_are_independent_and_require_complete_eligibility() {
        for id in [
            "age_toolchain",
            "evidence_toolchain",
            "pr_base",
            "age_lock",
            "assess",
        ] {
            let step = workflow_step(id);
            assert!(step.contains("!cancelled()"), "{id}");
            assert!(step.contains("github.event_name == 'pull_request'"), "{id}");
            for prerequisite in ["checkout", "barbican", "toolchain", "scanners", "fetch"] {
                assert!(
                    step.contains(&format!("steps.{prerequisite}.outcome == 'success'")),
                    "{id}/{prerequisite}"
                );
            }
            assert!(!step.contains("steps.pre_release.outcome"), "{id}");
            assert!(!step.contains("steps.age_lock.outcome"), "{id}");
            assert!(!step.contains("steps.assess.outcome"), "{id}");
        }
        for id in ["age_lock", "assess"] {
            let step = workflow_step(id);
            let conformance = if id == "age_lock" {
                "age_toolchain"
            } else {
                "evidence_toolchain"
            };
            for prerequisite in [conformance, "pr_base"] {
                assert!(step.contains(&format!("steps.{prerequisite}.outcome == 'success'")));
            }
            assert!(step.contains("BASE_SHA: ${{ github.event.pull_request.base.sha }}"));
            assert!(step.contains("--base-ref \"$BASE_SHA\""));
        }
        let age = GITHUB_CI_WORKFLOW.find("      - id: age_lock").unwrap();
        let gate = GITHUB_CI_WORKFLOW.find("      - id: pre_release").unwrap();
        let assess = GITHUB_CI_WORKFLOW.find("      - id: assess").unwrap();
        assert!(age < gate && gate < assess);
        assert!(workflow_step("pre_release").contains(
            "success() && (github.event_name == 'push' || steps.age_lock.outcome == 'success')"
        ));
        for forbidden in [
            "continue-on-error",
            "always()",
            "|| true",
            "--policy-mode",
            "pull_request_target",
        ] {
            assert!(!GITHUB_CI_WORKFLOW.contains(forbidden), "{forbidden}");
        }
        assert!(workflow_step("pr_base").contains("git cat-file -e \"$BASE_SHA^{commit}\""));
    }

    #[test]
    fn generated_pr_summary_reports_native_failures_and_unavailable_evidence() {
        use std::fs;
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let summary = GITHUB_CI_WORKFLOW
            .split_once("      - name: Summarise PR evidence\n")
            .unwrap()
            .1;
        let script = summary
            .split_once("        run: |\n")
            .unwrap()
            .1
            .lines()
            .map(|line| line.strip_prefix("          ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[], "| assess | success |"),
            (
                &[("GATE_OUTCOME", "failure"), ("AGE_OUTCOME", "failure")],
                "| assess | success |",
            ),
            (
                &[
                    ("CHECKOUT_OUTCOME", "failure"),
                    ("SCANNERS_OUTCOME", "skipped"),
                    ("AGE_OUTCOME", "skipped"),
                    ("ASSESS_OUTCOME", "skipped"),
                ],
                "setup incomplete: checkout, scanners",
            ),
            (
                &[
                    ("AGE_TOOLCHAIN_OUTCOME", "failure"),
                    ("BASE_OUTCOME", "failure"),
                    ("AGE_OUTCOME", "skipped"),
                ],
                "PR base failure; toolchain conformance failure",
            ),
            (
                &[("BARBICAN_OUTCOME", "failure"), ("AGE_OUTCOME", "skipped")],
                "setup incomplete: barbican",
            ),
            (
                &[("BASE_OUTCOME", "failure"), ("ASSESS_OUTCOME", "skipped")],
                "unavailable — PR base failure",
            ),
            (&[("AGE_OUTCOME", "skipped")], "unavailable — did not run"),
            (
                &[
                    ("BASE_SHA", "unsafe|\n\u{1b}[31mINJECTED"),
                    ("GATE_OUTCOME", "INJECTED"),
                ],
                "unavailable (invalid event SHA)",
            ),
        ];
        for (overrides, expected) in cases {
            let root = std::env::temp_dir().join(format!(
                "barbican-pr-summary-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let path = root.join("summary.md");
            let mut command = Command::new("bash");
            command
                .args(["-e", "-o", "pipefail", "-c", &script])
                .current_dir(&root)
                .env("GITHUB_STEP_SUMMARY", &path)
                .env("BASE_SHA", "1".repeat(40));
            for name in [
                "CHECKOUT_OUTCOME",
                "TOOLCHAIN_OUTCOME",
                "BARBICAN_OUTCOME",
                "SCANNERS_OUTCOME",
                "FETCH_OUTCOME",
                "GATE_OUTCOME",
                "AGE_TOOLCHAIN_OUTCOME",
                "ELIGIBILITY_OUTCOME",
                "BASE_OUTCOME",
                "AGE_OUTCOME",
                "ASSESS_OUTCOME",
            ] {
                command.env(name, "success");
            }
            for (name, value) in *overrides {
                command.env(name, value);
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = fs::read_to_string(&path).unwrap();
            assert_eq!(output.stdout, text.as_bytes());
            assert!(text.contains(expected), "{expected}: {text}");
            assert!(!text.contains("INJECTED"));
            if overrides.contains(&("GATE_OUTCOME", "failure")) {
                assert!(text.contains("| Pre-release gate | failure |"));
                assert!(text.contains("| age-lock | failure |"));
            }
            let failed = command.env("GITHUB_STEP_SUMMARY", &root).output().unwrap();
            assert!(
                !failed.status.success(),
                "summary write errors must stay visible"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
}
