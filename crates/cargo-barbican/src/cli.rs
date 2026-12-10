use std::path::PathBuf;

use barbican::{ExactRustToolchainChannel, MAXIMUM_RELEASE_AGE_MINIMUM_DAYS};
use clap::builder::RangedU64ValueParser;
use clap::{Args, Parser, Subcommand, ValueEnum};

pub(crate) const REVIEWED_TARGETS_CONFIG_FILE: &str = "reviewed-targets.toml";

const MIN_AGE_DAYS_HELP: &str = "Override the configured release-age minimum for this invocation \
    (defaults to [release_age].minimum_days in barbican.toml, or 7 when unset)";

#[derive(Debug, Parser)]
#[command(
    name = "cargo-barbican",
    bin_name = "cargo-barbican",
    version,
    about = "Supply-chain policy gate for a Rust repo's dependency intake",
    long_about = "cargo-barbican is a policy-first Cargo subcommand for Rust supply-chain \
        hardening. It gives a repo one gate for what enters its dependency graph: release-age \
        evidence, pre-add candidate inspection, reviewed-target enforcement, and delegated \
        advisory auditing. The default stance is fail-closed — when a policy fact cannot be \
        established, the command blocks and explains rather than passing silently."
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        help = "Explicit governance root for self status/upgrade, admission scaffolding, IOC policy, tool/toolchain admission and opted-in gates"
    )]
    pub(crate) repo: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        help = "Explicit private per-user authority directory; never a repository/cache approval"
    )]
    pub(crate) data_dir: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        help = "Explicit disposable verified-source and tool/toolchain download cache directory"
    )]
    pub(crate) cache_dir: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        help = "Absolute reviewed Barbican version file supplied by the trusted gate runner"
    )]
    pub(crate) approved_barbican_pin: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[command(
        about = "Check release age for exact crates.io versions",
        long_about = "Checks that each exact crate@version was published at least the \
            configured minimum number of days ago. A matching reviewed release-age exception in \
            reviewed-targets.toml can allow an otherwise too-fresh version when its review \
            record is completed and its checksum matches the fetched crates.io artefact."
    )]
    Age {
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(
            required = true,
            help = "Exact crates.io candidate specs, crate@version"
        )]
        specs: Vec<String>,
    },
    #[command(
        about = "Check new lockfile selections against a baseline",
        long_about = "Diffs Cargo.lock against a baseline lockfile and checks release age for \
            every newly selected crates.io version, catching too-fresh transitive selections \
            that age alone cannot see."
    )]
    AgeLock {
        #[arg(
            long,
            conflicts_with = "base_lockfile",
            help = "Git ref to diff the current lockfile against (default: HEAD)"
        )]
        base_ref: Option<String>,
        #[arg(
            long,
            conflicts_with = "base_ref",
            help = "Explicit non-git baseline lockfile path instead of a git ref"
        )]
        base_lockfile: Option<PathBuf>,
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(
            long,
            default_value = "Cargo.lock",
            help = "Current lockfile path to check"
        )]
        lockfile: PathBuf,
    },
    #[command(
        about = "Update existing locked dependencies to exact versions",
        long_about = "Checks release age for each requested exact version, then runs cargo \
            update --workspace -p <package-id> --precise <version> and rechecks newly selected \
            crates.io versions against the pre-update Cargo.lock snapshot. --dry-run previews \
            the change in a temporary workspace instead of mutating the repo."
    )]
    Update {
        #[arg(
            long,
            help = "Preview the update in a temporary workspace instead of mutating the repo"
        )]
        dry_run: bool,
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(
            required = true,
            help = "Exact crates.io candidate specs, crate@version"
        )]
        specs: Vec<String>,
    },
    #[command(
        about = "Generate Cargo.lock for current manifests under release-age policy",
        long_about = "Generates Cargo.lock for current manifests, including its first creation. \
            Checks every selected crates.io version on first resolution, or newly selected \
            versions against the pre-resolve snapshot. Supported returned failures restore \
            original bytes/permissions or prior absence when the observed output is unchanged. \
            Use one writer; detected external changes are preserved and fail. This prepares \
            a graph for review, not approval to build, and creates no historical baseline."
    )]
    Resolve {
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
    },
    #[command(
        about = "Classify a dependency diff",
        long_about = "Classifies the current Rust dependency state against a baseline as \
            routine-safe, elevated-risk, or policy-violating: new direct dependencies, \
            non-crates.io sources, release-age and yanked-version findings, checksum drift, new \
            native -sys crates, and new or changed build.rs / proc-macro surfaces. \
            --policy-mode elevated-risk accepts elevated-risk findings with exit 0 while still \
            failing policy-violating results."
    )]
    Assess {
        #[arg(
            long,
            conflicts_with = "base_dir",
            help = "Git ref to diff the current dependency state against (default: HEAD)"
        )]
        base_ref: Option<String>,
        #[arg(
            long,
            conflicts_with = "base_ref",
            help = "Explicit non-git baseline directory holding the comparison Cargo.lock and manifests"
        )]
        base_dir: Option<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value = "strict",
            help = "Accept elevated-risk findings with exit 0 while still failing policy-violating results"
        )]
        policy_mode: AssessPolicyMode,
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(
            long,
            default_value = "Cargo.lock",
            help = "Current lockfile path to assess"
        )]
        lockfile: PathBuf,
    },
    #[command(
        about = "Inspect exact crates.io candidates before adding them",
        long_about = "Performs pre-add static review for exact crates.io candidates: release \
            age, published tarball checksum, .cargo_vcs_info.json provenance hints, build.rs, \
            proc-macro, and native -sys / FFI surfaces. Classifies each candidate as \
            routine-safe, elevated-risk, or policy-violating and exits 0 only when every \
            candidate is routine-safe."
    )]
    Inspect {
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(
            required = true,
            help = "Exact crates.io candidate specs, crate@version"
        )]
        specs: Vec<String>,
    },
    #[command(
        about = "Inspect exact original sources for governed indicators without executing candidates"
    )]
    Ioc {
        #[command(subcommand)]
        command: IocCommand,
    },
    #[command(
        about = "Discover a policy-compliant exact crates.io version from a semver range",
        long_about = "Fetches the crates.io version list for one crate, applies Cargo-compatible \
            semver matching, drops yanked versions, pre-releases, semver-incompatible versions, \
            and versions below release-age policy, then prints the selected exact crate@version. \
            Read-only: it does not edit manifests or Cargo.lock."
    )]
    Pick {
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(help = "Crate name, or crate@range using a Cargo semver requirement")]
        spec: String,
    },
    #[command(
        about = "Run supported gatehouse workflows over the base commands",
        long_about = "gatehouse is a workflow namespace: its subcommands coordinate existing \
            policy and evidence primitives with delegated Cargo checks rather than defining \
            separate policy semantics."
    )]
    Gatehouse {
        #[command(subcommand)]
        command: GatehouseCommand,
    },
    #[command(
        name = "self",
        about = "Set up, inspect and upgrade Barbican for this repository"
    )]
    SelfManagement {
        #[command(subcommand)]
        command: SelfCommand,
    },
    #[command(about = "Compatibility entry point for self init")]
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    #[command(about = "Review exact Cargo tool inputs, explicitly accept, install and check them")]
    Tool {
        #[command(subcommand)]
        command: ToolCommand,
    },
    #[command(
        about = "Review, accept and govern Rust toolchains without executing unaccepted candidates"
    )]
    Toolchain {
        #[command(subcommand)]
        command: ToolchainCommand,
    },
    #[command(
        about = "Report dependency inventory and reviewed-policy coverage",
        long_about = "Prints a read-only dependency inventory and reviewed-policy coverage \
            audit: direct dependency exact-pin status, resolved crates.io packages and \
            checksums, non-crates.io sources, reviewed-family coverage, declared allowed \
            execution surfaces, incomplete review records, and live graph execution surfaces from \
            cargo metadata --frozen. Without --enforce this is an audit view, not an \
            enforcement gate. With --enforce it also applies a coverage-floor gate that fails \
            closed when a direct dependency has entered the graph without an active reviewed \
            family covering it."
    )]
    Inventory {
        #[arg(
            long,
            help = "Apply the coverage-floor gate and fail closed (exit 1) when a direct dependency lacks active reviewed-family coverage"
        )]
        enforce: bool,
    },
    #[command(
        about = "Manage reviewed-target policy",
        long_about = "pin manages reviewed-target policy: the reviewed families in \
            reviewed-targets.toml and their checked-in review records that gate which crates \
            may enter the dependency graph. add scaffolds a reviewed family and review-record \
            stub for a crate already resolved in Cargo.lock; exception scaffolds a bounded, \
            checksum-pinned acceptance of specific RustSec advisories for such a crate; refresh \
            copies changed registry facts into existing families, withdraws old grants and \
            reopens review as PENDING; and \
            check enforces the active reviewed families against the current workspace manifests \
            and Cargo.lock. Use add and exception to grow the policy, and check to enforce it."
    )]
    Pin {
        #[command(subcommand)]
        command: PinCommand,
    },
    #[command(
        about = "Print a policy-focused review diff",
        long_about = "Prints a diff of policy-relevant files (Cargo.toml, Cargo.lock, \
            barbican.toml, deny.toml, reviewed-targets.toml, workspace manifests, and checked-in \
            dependency review records) with a review checklist. Does not itself decide whether a \
            change is acceptable."
    )]
    Review {
        #[arg(
            long,
            help = "Explicit non-git baseline directory instead of the default git-backed HEAD diff"
        )]
        base_dir: Option<PathBuf>,
    },
    #[command(
        about = "Run delegated advisory and source-policy checks",
        long_about = "Runs the configured scanner(s) (cargo-deny and/or cargo-audit) with native \
            advisory ignores neutralised, reconciles every finding against reviewed advisory \
            exceptions, and computes a Barbican-owned pass/fail verdict rather than inheriting \
            the scanner's own exit code."
    )]
    Audit {
        #[arg(
            long,
            value_enum,
            default_value = "text",
            help = "Output format for the audit report"
        )]
        format: AuditOutputFormat,
    },
    #[command(
        about = "Run the final local execution gate",
        long_about = "Validates barbican.toml, proves exact Rust toolchain conformance, then runs \
            pin check with reviewed-targets.toml and cargo build --locked. Tests default to cargo \
            test --locked. Checked-in [verify] policy may select an exactly pinned cargo-nextest \
            with retries disabled, followed by Cargo doctests. Mixed enabled/disabled doctest \
            libraries in the default package scope fail closed. Reviewed-targets.toml must \
            configure an active reviewed family. Ends with Verify: PASS on success."
    )]
    Verify,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ToolCommand {
    #[command(
        about = "Collect an exact tool source and install graph for review before candidate execution"
    )]
    Review(ToolReviewArgs),
    #[command(
        about = "Explicitly accept a completed local assessment; optionally grant separate repository admission"
    )]
    Accept(ToolAcceptArgs),
    #[command(about = "Build an accepted exact review into an ordinary native Cargo install root")]
    Install(ToolInstallArgs),
    #[command(
        about = "Statically check all recorded outputs and their scoped native installation owner"
    )]
    InstallationCheck {
        installation_id: String,
        #[arg(long, value_enum, default_value = "text")]
        format: AuditOutputFormat,
    },
    #[command(about = "Check current evidence and the executable selected by an actual consumer")]
    AdmissionCheck(ToolAdmissionArgs),
    #[command(
        about = "Scaffold or publish an exact age, assigned-advisory or IOC exception for this tool subject"
    )]
    Exception(ToolIocExceptionArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ToolReviewArgs {
    #[arg(
        required_unless_present = "git",
        conflicts_with = "git",
        help = "Exact crates.io source, NAME@VERSION"
    )]
    pub spec: Option<String>,
    #[arg(long, requires_all = ["rev", "package"])]
    pub git: Option<String>,
    #[arg(
        long,
        requires = "git",
        help = "Full immutable 40-character Git commit"
    )]
    pub rev: Option<String>,
    #[arg(long, requires = "git")]
    pub package: Option<String>,
    #[arg(
        long = "bin",
        help = "Select a binary; repeat to select several (default: all eligible binaries)"
    )]
    pub bins: Vec<String>,
    #[arg(long, value_delimiter = ',', conflicts_with = "all_features")]
    pub features: Vec<String>,
    #[arg(long, conflicts_with = "all_features")]
    pub no_default_features: bool,
    #[arg(long)]
    pub all_features: bool,
    #[arg(long, default_value = "release", value_parser = ["release", "dev"])]
    pub profile: String,
    #[arg(
        long,
        help = "Native host target only; cross-compilation is not qualified"
    )]
    pub target: Option<String>,
    #[arg(
        long,
        help = "Compare against a verified prior installation ID; unavailable baselines require full review"
    )]
    pub from: Option<String>,
    #[arg(long, conflicts_with = "repo")]
    pub standalone: bool,
    #[arg(
        long,
        help = "Absolute path to an already trusted and installed qualified Cargo executable"
    )]
    pub cargo: Option<PathBuf>,
    #[arg(
        long,
        help = "Absolute path to an already trusted and installed qualified rustc executable"
    )]
    pub rustc: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "text")]
    pub format: AuditOutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ToolFreshnessArgs {
    #[arg(
        long,
        requires = "cache_reason",
        help = "Explicitly request eligible cached evidence instead of the default fresh collection"
    )]
    pub cached_admission: bool,
    #[arg(
        long,
        requires = "cached_admission",
        help = "Record why eligible cached evidence is being used; does not bypass adverse facts or expiry"
    )]
    pub cache_reason: Option<String>,
    #[arg(long, conflicts_with = "repo")]
    pub standalone: bool,
    #[arg(long, value_enum, default_value = "text")]
    pub format: AuditOutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ToolAcceptArgs {
    pub review_id: String,
    #[arg(long, help = "Completed assessment file bound to this exact review ID")]
    pub record: PathBuf,
    #[arg(long, requires = "repo_record", conflicts_with = "standalone")]
    pub approve_repo: bool,
    #[arg(long, requires = "approve_repo", conflicts_with = "standalone")]
    pub repo_record: Option<PathBuf>,
    #[command(flatten)]
    pub options: ToolFreshnessArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ToolInstallArgs {
    pub review_id: String,
    #[arg(
        long,
        help = "Ordinary native Cargo install root; otherwise use original install-root configuration"
    )]
    pub root: Option<PathBuf>,
    #[arg(
        long,
        help = "Explicitly authorize replacing every selected colliding binary"
    )]
    pub replace_existing: bool,
    #[command(flatten)]
    pub options: ToolFreshnessArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ToolAdmissionArgs {
    pub installation_id: String,
    #[arg(long)]
    pub bin: String,
    #[arg(long, required_unless_present_any = ["lookup_path", "cargo_subcommand"], conflicts_with_all = ["lookup_path", "cargo_subcommand"], help = "Explicit actual executable path; checked without executing it")]
    pub executable: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "cargo_subcommand",
        help = "Resolve the first matching binary on the current process PATH"
    )]
    pub lookup_path: bool,
    #[arg(
        long,
        help = "Check the actual trusted Cargo and its external subcommand selection in this directory"
    )]
    pub cargo_subcommand: Option<String>,
    #[command(flatten)]
    pub options: ToolFreshnessArgs,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ToolchainCommand {
    #[command(
        about = "List eligible exact Rust versions for protected comparison and reviewed Cargo tools",
        long_about = "Prints one exact Rust version per line in ascending version order. The list comes from this Barbican binary and covers protected comparison and reviewed Cargo tools on macOS ARM64 and Linux x86-64. Runs without a workspace, network or Rust toolchain. For this read-only query, invoke cargo-barbican directly."
    )]
    EvaluatorVersions,
    #[command(
        about = "Collect authenticated exact-stable distribution and scoped source evidence without candidate execution"
    )]
    Review {
        release: String,
        #[arg(long)]
        standalone: bool,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, value_enum)]
        profile: Option<ToolchainProfile>,
        #[arg(long = "component", value_delimiter = ',')]
        components: Vec<String>,
        #[arg(long = "target", value_delimiter = ',')]
        targets: Vec<String>,
        #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
        min_age_days: Option<u64>,
        #[arg(long, value_enum, default_value = "text")]
        format: AuditOutputFormat,
    },
    #[command(
        about = "Explicitly accept one completed exact review; optionally publish current repository admission"
    )]
    Accept {
        review_id: String,
        #[arg(long)]
        record: PathBuf,
        #[arg(
            long,
            value_name = "ROOT",
            help = "Require exact toolchain inputs to match an independently approved repository checkout before local acceptance; the caller authenticates its origin"
        )]
        approved_repo: Option<PathBuf>,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Check applicable exact repository admission and local installed correspondence"
    )]
    AdmissionCheck {
        review_id: Option<String>,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Install only accepted private snapshots through the qualified trusted Rustup evaluator"
    )]
    Install {
        review_id: String,
        #[arg(long)]
        rustup_executable: PathBuf,
        #[arg(long)]
        allow_initial_default: bool,
        #[arg(
            long,
            conflicts_with = "allow_initial_default",
            help = "Add missing accepted components to an existing verified slot; a complete slot is a verified no-op"
        )]
        add_components: bool,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Establish current static correspondence for an existing accepted installation"
    )]
    Adopt {
        review_id: String,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Independently verify accepted installed bytes, types and generated metadata"
    )]
    InstallationCheck {
        review_id: String,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Activate an admitted verified installation by preserving the repository TOML pin"
    )]
    Activate {
        review_id: String,
        #[command(flatten)]
        options: ToolchainOperationArgs,
    },
    #[command(
        about = "Inspect and explicitly approve changes to the per-user public distribution trust baseline"
    )]
    Trust {
        #[command(subcommand)]
        command: ToolchainTrustCommand,
        #[arg(long, value_enum, default_value = "text", global = true)]
        format: AuditOutputFormat,
    },

    #[command(
        about = "Check exact Rust toolchain conformance without workspace execution",
        long_about = "Checks rust-toolchain.toml, active rustup/Cargo/rustc/rustdoc release and host \
            conformance, and prohibited executable overrides and Cargo configuration. Uses the same \
            preflight as Gatehouse and verify. Validates selected-runner policy and nextest aliases \
            without probing nextest. Does not run metadata, dependency checks, builds or tests, or \
            certify binary provenance. Use for diagnosis or fresh eligibility before separate \
            evidence commands; full gates retain their own preflight."
    )]
    Check,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GatehouseCommand {
    #[command(
        about = "Compare a resolved candidate against an exact commit using protected policy and installed tools, without building or testing",
        after_help = "Run the verified Barbican binary with 'toolchain evaluator-versions' to list exact Rust versions eligible for protected comparison."
    )]
    Compare(CompareArgs),
    /// Preview one exact crates.io update against a committed baseline without building
    UpdatePreview(UpdatePreviewArgs),
    #[command(
        about = "Assess an explicit baseline, then refresh drifted registry pins without approving review"
    )]
    RePin {
        #[arg(
            long,
            required_unless_present = "base_dir",
            conflicts_with = "base_dir",
            help = "Explicit pre-move Git reference"
        )]
        base_ref: Option<String>,
        #[arg(
            long,
            required_unless_present = "base_ref",
            conflicts_with = "base_ref",
            help = "Explicit baseline directory containing manifests and Cargo.lock"
        )]
        base_dir: Option<PathBuf>,
    },
    #[command(
        about = "Run the standard pre-release supply-chain gate",
        long_about = "Runs the standard pre-release workflow over the current Rust workspace: \
            toolchain conformance, inventory --enforce for the direct-dependency coverage floor, audit for advisory and \
            source-policy enforcement, then verify for reviewed-target, locked-build, and \
            locked-test enforcement. The command fails fast at each gate. The base commands \
            remain the canonical policy primitives; this command composes them without adding \
            policy exceptions or changing their verdicts."
    )]
    PreRelease {
        #[arg(
            long,
            help = "Also check every external locked source for governed IOC findings before execution"
        )]
        ioc: bool,
    },
    #[command(
        about = "Check toolchain, dependency coverage, audit and reviewed pins without build/test",
        long_about = "Runs the fixed policy-only workflow over the current Rust workspace: \
            toolchain conformance, inventory --enforce, audit, then strict reviewed pin enforcement. \
            Requires reviewed-targets.toml with at least one active Rust family. Fails fast, \
            without building or testing workspace code or rewriting dependencies or review policy. \
            Advisory databases and caches may update. PASS covers these policy checks only; \
            gatehouse pre-release remains the full build/test gate."
    )]
    PolicyCheck {
        #[arg(
            long,
            help = "Also check every external locked source for governed IOC findings"
        )]
        ioc: bool,
    },
    #[command(
        about = "Build a pre-add intake dossier for one exact crates.io candidate",
        long_about = "Builds a human-readable pre-add intake dossier combining exact candidate \
            inspection, an isolated disposable Cargo project pinned to =version, a generated \
            sandbox Cargo.lock, cargo tree --edges normal, and cargo audit. Packages a common \
            pre-add evidence workflow; it does not replace the base commands or define new \
            policy semantics."
    )]
    Candidate(GatehouseCandidateArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum SelfCommand {
    #[command(about = "Scaffold Barbican for this repository")]
    Init(PolicyInitArgs),
    #[command(about = "Report this repository's Barbican setup and release selection")]
    Status {
        #[arg(
            long,
            value_name = "DIRECTORY",
            help = "Inspect an explicit trusted version installation, such as the CI setup output"
        )]
        install_dir: Option<PathBuf>,
    },
    #[command(about = "Install a verified Barbican release and pin this repository to it")]
    Upgrade {
        #[arg(value_name = "VERSION", value_parser = crate::commands::parse_barbican_version)]
        version: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCommand {
    #[command(about = "Scaffold Barbican for this repository (see self init)")]
    Init(PolicyInitArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PolicyInitArgs {
    #[arg(
        long,
        value_name = "EXACT_CHANNEL",
        help = "Create a missing exact Rust toolchain pin"
    )]
    pub toolchain: Option<ExactRustToolchainChannel>,
    #[arg(
        long,
        value_enum,
        help = "Generate a CI workflow without replacing an existing file"
    )]
    pub ci: Option<CiSystem>,
    #[arg(
        long,
        value_name = "CONFIG",
        requires = "ci",
        help = "Use reviewed provider and approval inputs for admission CI"
    )]
    pub ci_bootstrap: Option<PathBuf>,
    #[arg(
        long,
        value_name = "CONFIG",
        requires = "ci",
        conflicts_with = "ci_bootstrap",
        help = "Generate a protected maintainer-dispatched comparison using reviewed inputs"
    )]
    pub ci_comparison: Option<PathBuf>,
    #[arg(
        long,
        help = "Copy a disabled pre-commit hook for deliberate activation"
    )]
    pub pre_commit_hook: bool,
    #[arg(long, value_name = "VERSION", value_parser = crate::commands::parse_barbican_version,
        help = "Create a repository pin for an explicitly selected Barbican release")]
    pub barbican_version: Option<String>,
}

impl Cli {
    pub(crate) fn uses_ordinary_inventory(&self) -> bool {
        matches!(
            self.command,
            Command::Inventory { .. }
                | Command::Gatehouse {
                    command: GatehouseCommand::PreRelease { .. }
                        | GatehouseCommand::PolicyCheck { .. }
                }
        )
    }

    pub(crate) fn policy_init_args(&self) -> Option<&PolicyInitArgs> {
        match &self.command {
            Command::SelfManagement {
                command: SelfCommand::Init(args),
            }
            | Command::Policy {
                command: PolicyCommand::Init(args),
            } => Some(args),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CiSystem {
    Github,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PinCommand {
    #[command(about = "List reviewed families and their declared review scope")]
    List,
    #[command(about = "Show one exact family's declarations, evidence state and scoped parity")]
    Show { family: String },

    #[command(
        about = "Refresh existing registry pin facts and reopen their review records",
        long_about = "Copies changed registry versions/checksums from Cargo.lock into existing reviewed families, withdraws grants for changed targets, and reopens their existing records as PENDING. Fully offline after workspace discovery. Does not complete review, move the lockfile, assess, audit, build or test."
    )]
    Refresh {
        #[arg(
            required = true,
            help = "Resolved registry crate names, optionally with @version"
        )]
        specs: Vec<String>,
    },
    #[command(
        about = "Add reviewed coverage from Cargo.lock; optionally extend an existing family",
        long_about = "Without --family, scaffolds a new family and PENDING review record for one resolved crate. With --family <exact-existing-name>, adds a batch of checksum-bound registry or exact Git members to that family and reopens its existing shared review record. Exact existing members are no-ops; conflicts reject the batch. Neither mode completes review, grants permissions, resolves, builds or tests. Fully offline after ordinary Cargo workspace discovery."
    )]
    Add {
        #[arg(
            required = true,
            help = "Resolved crate names, optionally with @version; several require --family"
        )]
        specs: Vec<String>,
        #[arg(
            long,
            help = "Add members to this exact existing family; never creates a family"
        )]
        family: Option<String>,
    },
    #[command(
        about = "Scaffold a bounded reviewed advisory exception from Cargo.lock",
        long_about = "Scaffolds the governed acceptance of one or more RustSec advisories for a \
            crate already resolved in Cargo.lock, fully offline: a reviewed-targets.toml family \
            stub carrying checksum-bound allowed_advisories entries with a re-review deadline, \
            plus a review-record markdown stub pre-filled with the accepted advisories. The \
            scaffold is not a completed review. When the crate is already covered by a reviewed \
            family, the command prints the exact policy fragment to add and refuses to rewrite \
            the existing family block."
    )]
    #[command(group = clap::ArgGroup::new("ioc_record_mode").args(["review_record", "record"]).multiple(false))]
    Exception {
        #[arg(
            required_unless_present = "ioc",
            help = "Crate name, optionally with @version; optional for an unambiguous IOC report"
        )]
        spec: Option<String>,
        #[arg(
            required_unless_present = "ioc",
            conflicts_with = "ioc",
            help = "RustSec advisory ids to accept, e.g. RUSTSEC-2026-0001"
        )]
        advisories: Vec<String>,
        #[arg(long, requires_all = ["inspection", "ioc_record_mode"], help = "Use exact source IOC review mode; does not adopt or pin a dependency")]
        ioc: bool,
        #[arg(long, requires = "ioc")]
        inspection: Option<PathBuf>,
        #[arg(long, requires = "ioc", conflicts_with = "record")]
        review_record: Option<PathBuf>,
        #[arg(long, requires = "ioc", conflicts_with = "review_record")]
        record: Option<PathBuf>,
        #[arg(long, requires = "ioc")]
        source_id: Option<String>,
        #[arg(long = "path", requires = "ioc")]
        paths: Vec<String>,
        #[arg(long = "rule", requires = "ioc")]
        rules: Vec<String>,
        #[arg(
            long,
            help = "Re-review deadline as YYYY-MM-DD; defaults to 30 days from today"
        )]
        review_by: Option<String>,
    },
    #[command(
        about = "Enforce reviewed-target policy",
        long_about = "Checks active reviewed Rust families in reviewed-targets.toml against the \
            current workspace manifests and Cargo.lock: review records exist, direct \
            requirements and resolved source identities match, every Git package is reviewed, and no patch table or cargo \
            config source override bypasses an active reviewed family. Skips successfully when \
            no reviewed-target manifest is present or no active Rust families are configured."
    )]
    Check {
        #[arg(
            long,
            default_value = REVIEWED_TARGETS_CONFIG_FILE,
            help = "Path to the reviewed-targets.toml manifest to enforce"
        )]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum IocCommand {
    #[command(
        about = "Check exact registry, exact Git, or all external locked sources without Cargo discovery"
    )]
    Check(IocCheckArgs),
    #[command(about = "Create a portable PENDING review; never publish policy authority")]
    Review(IocReviewArgs),
}

#[derive(Debug, Args)]
pub(crate) struct IocCheckArgs {
    #[arg(required_unless_present_any = ["git", "lockfile"], conflicts_with_all = ["git", "lockfile"], help = "Exact crates.io source specs, NAME@VERSION")]
    pub specs: Vec<String>,
    #[arg(long, requires_all = ["rev", "package"], conflicts_with = "lockfile")]
    pub git: Option<String>,
    #[arg(
        long,
        requires = "git",
        help = "Full immutable 40-character Git revision"
    )]
    pub rev: Option<String>,
    #[arg(long, requires = "git")]
    pub package: Option<String>,
    #[arg(
        long,
        help = "Inspect every external source in this existing lock; source-less local entries remain outside scope"
    )]
    pub lockfile: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "text")]
    pub format: AuditOutputFormat,
    #[arg(
        long,
        help = "Exclusively create a bounded canonical JSON report, independently of stdout format"
    )]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args)]
pub(crate) struct IocSelectionArgs {
    #[arg(
        long,
        help = "Exact package name, optionally @version; must be unambiguous"
    )]
    pub package: Option<String>,
    #[arg(
        long,
        help = "Exact source ID already present in the report; generated commands provide it"
    )]
    pub source_id: Option<String>,
    #[arg(
        long = "path",
        help = "Select this exact original relative path; repeat for multiple paths"
    )]
    pub paths: Vec<String>,
    #[arg(
        long = "rule",
        help = "Select this exact built-in rule; repeat for multiple rules"
    )]
    pub rules: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct IocReviewArgs {
    #[arg(long)]
    pub inspection: PathBuf,
    #[arg(long, help = "Exclusively create this PENDING review record")]
    pub review_record: PathBuf,
    #[command(flatten)]
    pub selection: IocSelectionArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ToolIocExceptionArgs {
    pub review_id: String,
    #[arg(
        long,
        required_unless_present_any = ["age", "advisory"],
        conflicts_with_all = ["age", "advisory"],
        help = "Attach only exact IOC disposition; independent tool checks remain required"
    )]
    pub ioc: bool,
    #[arg(
        long,
        conflicts_with_all = ["ioc", "advisory"],
        help = "Author one exact registry release-age exception"
    )]
    pub age: bool,
    #[arg(
        long,
        value_name = "RUSTSEC_ID",
        conflicts_with_all = ["ioc", "age"],
        help = "Author one exact assigned-advisory exception"
    )]
    pub advisory: Option<String>,
    #[arg(
        long,
        required_unless_present = "record",
        conflicts_with = "record",
        help = "Exclusively create a PENDING record without publishing authority"
    )]
    pub review_record: Option<PathBuf>,
    #[arg(
        long,
        required_unless_present = "review_record",
        conflicts_with = "review_record",
        help = "Validate this existing completed authority-relative record, then publish its reference"
    )]
    pub record: Option<PathBuf>,
    #[arg(
        long,
        help = "UTC review deadline YYYY-MM-DD; required for new age/advisory records"
    )]
    pub review_by: Option<String>,
    #[command(flatten)]
    pub selection: IocSelectionArgs,
    #[arg(long, conflicts_with = "repo")]
    pub standalone: bool,
    #[arg(long, value_enum, default_value = "text")]
    pub format: AuditOutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AuditOutputFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
pub(crate) struct CompareArgs {
    /// Full lower-case Git commit ID, available in the operator-controlled local object store
    #[arg(long)]
    pub base_ref: String,
    /// Absolute operator-provisioned Git executable with --no-lazy-fetch support
    #[arg(long, default_value = "/usr/bin/git")]
    pub git: PathBuf,
    /// Absolute directory containing the independently approved policy and review records
    #[arg(long)]
    pub policy_dir: PathBuf,
    /// Absolute bin directory of the physical, preinstalled toolchain matching the approved exact pin
    #[arg(long)]
    pub toolchain_bin: PathBuf,
    /// Absolute protected Cargo home with advisory data and, for compare, cached dependencies
    #[arg(long)]
    pub cargo_home: PathBuf,
    /// Absolute path to the reviewed preinstalled cargo-deny executable
    #[arg(long)]
    pub cargo_deny: PathBuf,
    /// Absolute path to the reviewed cargo-audit executable when required by policy
    #[arg(long)]
    pub cargo_audit: Option<PathBuf>,
    /// Also require the locked external source IOC check
    #[arg(long)]
    pub ioc: bool,
    #[arg(long, value_enum, default_value = "text")]
    pub format: AuditOutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct UpdatePreviewArgs {
    /// Exact requested crates.io version, as CRATE@VERSION
    pub dependency: String,
    /// Current locked version when CRATE appears at more than one version
    #[arg(long)]
    pub from: Option<String>,
    #[command(flatten)]
    pub comparison: CompareArgs,
}

#[derive(Debug, Args)]
pub(crate) struct GatehouseCandidateArgs {
    #[arg(
        long,
        help = "Keep the generated sandbox project on disk instead of removing it"
    )]
    pub(crate) preserve_sandbox: bool,
    #[arg(help = "Exact crates.io candidate spec, crate@version")]
    pub(crate) spec: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AssessPolicyMode {
    Strict,
    ElevatedRisk,
}

fn min_age_days_parser() -> RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(0..=MAXIMUM_RELEASE_AGE_MINIMUM_DAYS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ToolchainProfile {
    Minimal,
    Default,
}

#[derive(Debug, Args)]
pub(crate) struct ToolchainOperationArgs {
    #[arg(long, value_parser = min_age_days_parser(), help = MIN_AGE_DAYS_HELP)]
    pub(crate) min_age_days: Option<u64>,
    #[arg(long)]
    pub(crate) standalone: bool,
    #[arg(long, requires = "cache_reason")]
    pub(crate) cached_admission: bool,
    #[arg(long, requires = "cached_admission")]
    pub(crate) cache_reason: Option<String>,
    #[arg(long)]
    pub(crate) rustup_home: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) format: AuditOutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ToolchainTrustCommand {
    Show,
    Refresh {
        #[arg(long, requires = "fingerprint")]
        public_key: Option<PathBuf>,
        #[arg(long, requires = "public_key")]
        fingerprint: Option<String>,
    },
    Approve {
        proposal_id: String,
    },
}

#[cfg(test)]
mod additive_install_tests {
    use super::*;

    #[test]
    fn addition_is_explicit_and_conflicts_with_initial_default_intent() {
        let args = [
            "cargo-barbican",
            "toolchain",
            "install",
            "review",
            "--rustup-executable",
            "/trusted/rustup",
            "--add-components",
        ];
        assert!(Cli::try_parse_from(args).is_ok());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--allow-initial-default"])).is_err());
    }
}

#[cfg(test)]
mod cargo_tool_cli_tests {
    use super::*;
    #[test]
    fn tool_selectors_do_not_conflict_with_governance_or_output_options() {
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "review",
                "sample@1.0.0",
                "--standalone",
                "--bin",
                "sample",
                "--format",
                "json"
            ])
            .is_ok()
        );
        for selector in [
            vec!["--lookup-path"],
            vec!["--executable", "/trusted/sample"],
            vec!["--cargo-subcommand", "sample"],
        ] {
            let mut args = vec![
                "cargo-barbican",
                "tool",
                "admission-check",
                "id",
                "--bin",
                "sample",
                "--standalone",
                "--format",
                "json",
            ];
            args.extend(selector);
            assert!(Cli::try_parse_from(args).is_ok());
        }
    }
    #[test]
    fn exact_tool_source_forms_are_mutually_exclusive() {
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "review",
                "sample@1.0.0",
                "--standalone"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "review",
                "--git",
                "https://example.test/tool",
                "--rev",
                "0000000000000000000000000000000000000000",
                "--package",
                "tool",
                "--standalone"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["cargo-barbican", "tool", "review"]).is_err());
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "review",
                "sample@1.0.0",
                "--git",
                "https://example.test/tool",
                "--rev",
                "0000000000000000000000000000000000000000",
                "--package",
                "tool"
            ])
            .is_err()
        );
    }
    #[test]
    fn tool_feature_and_cached_scope_are_explicit() {
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "review",
                "sample@1.0.0",
                "--all-features",
                "--features",
                "extra"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "install",
                "id",
                "--cached-admission"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "accept",
                "id",
                "--record",
                "done.md",
                "--approve-repo"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "cargo-barbican",
                "tool",
                "admission-check",
                "id",
                "--bin",
                "tool",
                "--lookup-path",
                "--executable",
                "/bin/tool"
            ])
            .is_err()
        );
    }
}
