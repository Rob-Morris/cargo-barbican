use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use barbican::{
    AdvisoryAuditCompletenessFailure, AdvisoryAuditOutcome, AdvisoryDisposition, AdvisoryFinding,
    AdvisoryFindingId, AdvisoryRemediation, AdvisoryRemediationBlocker, AdvisoryRemediationKind,
    CargoDenyLicensesPosture, CargoDenyNoAdvisoryDiagnostic, ExactCrateSpec,
    LockfileAdvisoryScanner, MetadataDependencyPath, MetadataRequirementEdge, OffsetDateTime,
    ReviewRecordFact, ReviewedAdvisoryException, ReviewedTargets, RustReviewedTargetsReport,
    UnmanagedDelegatedPolicyMode, advisory_remediation, check_reviewed_rust_targets,
    deny_toml_declares_licenses_policy, evaluate_advisory_audit,
    generate_cargo_deny_runtime_config, parse_cargo_audit_json, parse_cargo_deny_json_lines,
    parse_cargo_metadata, requirement_edges_onto, shortest_workspace_dependency_path,
};
use serde_json::json;

#[derive(Clone, Copy)]
enum SourcePolicyContext {
    Clear,
    OverridesDetected,
    Unavailable,
}

impl SourcePolicyContext {
    fn status(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::OverridesDetected => "overrides-detected",
            Self::Unavailable => "unavailable",
        }
    }

    fn diagnostic(self) -> Option<&'static str> {
        match self {
            Self::Clear => None,
            Self::OverridesDetected => {
                Some("Cargo source overrides detected; reviewed advisory exceptions disabled")
            }
            Self::Unavailable => Some(
                "Cargo source-policy context unavailable: effective Cargo configuration or manifest patch evidence could not be established; reviewed advisory exceptions disabled",
            ),
        }
    }
}

use crate::cli::AuditOutputFormat;
use crate::command_runner::{CommandOutput, CommandRunner, Delegate};

use super::scratch_dir::ScratchDir;
use super::{
    CommandError, NativeDelegatedIgnore, check_review_record_paths, escape_diagnostic_for_terminal,
    escape_render_field, fail, load_config, load_current_lockfile, load_native_delegated_ignores,
    load_reviewed_targets, read_optional_text_no_symlink, render_allowed_policy_exceptions,
};

pub(crate) struct ExplicitAuditPolicy {
    pub checks: Vec<barbican::CargoDenyCheck>,
    pub licenses_posture: CargoDenyLicensesPosture,
    pub scanner: LockfileAdvisoryScanner,
}

impl ExplicitAuditPolicy {
    pub fn tool_runtime_config(&self, deny_toml: Option<&str>) -> Result<String, String> {
        barbican::deny_config::generate_cargo_tool_deny_runtime_config(deny_toml, &self.checks)
            .map_err(|error| error.to_string())
    }
    pub fn runtime_config(&self, deny_toml: Option<&str>) -> Result<String, String> {
        generate_cargo_deny_runtime_config(deny_toml, &self.checks)
            .map_err(|error| error.to_string())
    }
    pub fn uses_cargo_audit(&self) -> bool {
        matches!(
            self.scanner,
            LockfileAdvisoryScanner::CargoAudit | LockfileAdvisoryScanner::Both
        )
    }
}

pub(crate) fn prepare_explicit_audit_policy(
    config: &barbican::BarbicanConfig,
    deny_toml: Option<&str>,
) -> Result<ExplicitAuditPolicy, String> {
    let declared = deny_toml
        .map(deny_toml_declares_licenses_policy)
        .transpose()
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    let checks = config.delegates.cargo_deny.resolved_checks(declared);
    let licenses_posture = config.delegates.cargo_deny.licenses_posture(declared);
    Ok(ExplicitAuditPolicy {
        checks,
        licenses_posture,
        scanner: config.delegates.advisories.lockfile_scanner,
    })
}

pub(crate) fn parse_deny_evidence(
    output: &CommandOutput,
) -> Result<barbican::CargoDenyAdvisoryReport, String> {
    let report = parse_cargo_deny_json_lines(&output.stderr).map_err(|error| error.to_string())?;
    let findings_status = report
        .summary_counts()
        .iter()
        .filter(|count| count.errors() > 0)
        .fold(0, |status, count| {
            status
                | match count.check() {
                    "advisories" => 0x1,
                    "bans" => 0x2,
                    "licenses" => 0x4,
                    "sources" => 0x8,
                    _ => 0,
                }
        });
    if output.exit_code != Some(0)
        && (findings_status == 0 || output.exit_code != Some(findings_status))
    {
        return Err("exit status does not match structured findings".into());
    }
    Ok(report)
}

pub(crate) fn parse_audit_evidence(
    output: &CommandOutput,
) -> Result<barbican::CargoAuditAdvisoryReport, String> {
    let report = parse_cargo_audit_json(&output.stdout).map_err(|error| error.to_string())?;
    let has_findings = !report.findings().is_empty() || report.idless_warnings() > 0;
    if output.exit_code != Some(0) && !(output.exit_code == Some(1) && has_findings) {
        return Err("exit status does not match structured findings".into());
    }
    Ok(report)
}

pub(crate) fn evaluate_explicit_audit(
    policy: &ExplicitAuditPolicy,
    source_lockfile: Option<&barbican::Lockfile>,
    cargo_deny_report: &mut barbican::CargoDenyAdvisoryReport,
    mut cargo_audit_report: Option<&mut barbican::CargoAuditAdvisoryReport>,
    bound_exceptions: &[&ReviewedAdvisoryException],
    now: OffsetDateTime,
) -> AdvisoryAuditOutcome {
    if let Some(lockfile) = source_lockfile {
        cargo_deny_report.attribute_sources(lockfile);
        if let Some(report) = &mut cargo_audit_report {
            report.attribute_sources(lockfile);
        }
    }
    evaluate_advisory_audit(
        policy.scanner,
        &policy.checks,
        Some(cargo_deny_report),
        cargo_audit_report.as_deref(),
        bound_exceptions,
        now,
    )
}

pub(super) fn run_audit<R>(
    output_format: AuditOutputFormat,
    current_dir: &Path,
    workspace_degradation_reason: Option<&str>,
    runner: &R,
    now: OffsetDateTime,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CommandError>
where
    R: CommandRunner + ?Sized,
{
    Ok(run_audit_outcome(
        output_format,
        current_dir,
        workspace_degradation_reason,
        super::loaders::ManifestSource::Checkout,
        runner,
        None,
        now,
        stdout,
        stderr,
    )?
    .exit_code())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_audit_outcome<R>(
    output_format: AuditOutputFormat,
    current_dir: &Path,
    workspace_degradation_reason: Option<&str>,
    manifests: super::loaders::ManifestSource<'_>,
    runner: &R,
    scratch_parent: Option<&Path>,
    now: OffsetDateTime,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<super::CheckOutcome, CommandError>
where
    R: CommandRunner + ?Sized,
{
    let config = load_config(current_dir)?;
    let reviewed_targets = load_reviewed_targets(current_dir, Path::new("reviewed-targets.toml"))?;
    let (pin_report, review_record_checks) = if workspace_degradation_reason.is_some() {
        // A malformed manifest makes reviewed-family binding indeterminate.
        // Bind no exceptions (fail closed) but keep the delegated advisory
        // verdict renderable, matching audit's best-effort context contract.
        (None, Vec::new())
    } else {
        load_review_evidence(current_dir, manifests, reviewed_targets.as_ref())?
    };
    let source_context = load_current_lockfile(current_dir, Path::new("Cargo.lock"));
    let source_lockfile = source_context.as_ref().ok();
    let source_policy_context = match (|| {
        let home = crate::command_runner::cargo_home_for_process(current_dir, |name| {
            runner.environment_variable(name)
        })
        .ok_or(CommandError::CargoHomeUnresolved)?;
        let configs = super::load_effective_cargo_configs(current_dir, &home)?;
        let config_override = super::source_replacement_finding(&configs)?.is_some();
        let patched = manifests.patched_crates(current_dir)?;
        let manifest_override = reviewed_targets.as_ref().is_some_and(|targets| {
            !barbican::patched_reviewed_crates(targets, &patched).is_empty()
        });
        Ok::<_, CommandError>(!config_override && !manifest_override)
    })() {
        Ok(true) => SourcePolicyContext::Clear,
        Ok(false) => SourcePolicyContext::OverridesDetected,
        Err(_) => SourcePolicyContext::Unavailable,
    };
    let bound_exceptions = if matches!(source_policy_context, SourcePolicyContext::Clear)
        && source_lockfile.is_some()
    {
        bound_advisory_exceptions(&pin_report, &review_record_checks)
    } else {
        Vec::new()
    };

    let user_deny_toml = read_optional_text_no_symlink(current_dir, Path::new("deny.toml"))
        .map_err(CommandError::Io)?;
    let explicit_policy = prepare_explicit_audit_policy(&config, user_deny_toml.as_deref())
        .map_err(|error| CommandError::Io(io::Error::other(error)))?;
    let cargo_deny_checks = explicit_policy.checks.clone();
    let licenses_posture = explicit_policy.licenses_posture;
    let native_ignores = load_native_delegated_ignores(current_dir)?;
    let uses_cargo_audit = explicit_policy.uses_cargo_audit();
    let scratch = match scratch_parent {
        Some(parent) => ScratchDir::create_in(parent, "cargo-barbican-audit", false),
        None => ScratchDir::create("cargo-barbican-audit", false),
    }
    .map_err(CommandError::Io)?;
    if ensure_delegate_available(
        runner,
        Delegate::CargoDeny,
        current_dir,
        current_dir,
        stderr,
    )?
    .is_some()
    {
        return Ok(super::CheckOutcome::Unavailable);
    }

    if uses_cargo_audit
        && ensure_delegate_available(
            runner,
            Delegate::CargoAudit,
            current_dir,
            scratch.path(),
            stderr,
        )?
        .is_some()
    {
        return Ok(super::CheckOutcome::Unavailable);
    }

    let generated_config = explicit_policy
        .runtime_config(user_deny_toml.as_deref())
        .map_err(|error| CommandError::Io(io::Error::other(error)))?;
    let generated_config_path = scratch.path().join("deny.toml");
    fs::write(&generated_config_path, generated_config).map_err(CommandError::Io)?;

    let mut cargo_deny_report =
        match runner.cargo_deny_json(current_dir, &generated_config_path, &cargo_deny_checks) {
            Ok(output) => match parse_deny_evidence(&output) {
                Ok(report) => report,
                Err(reason) => {
                    return fail(
                        stderr,
                        delegate_output_failure(Delegate::CargoDeny, &output, &reason),
                    )
                    .map(|_| super::CheckOutcome::Unavailable);
                }
            },
            Err(error) => {
                return fail(stderr, format!("{}: {error}", Delegate::CargoDeny.binary()))
                    .map(|_| super::CheckOutcome::Unavailable);
            }
        };
    let mut cargo_audit_report = if uses_cargo_audit {
        match runner.cargo_audit_json(scratch.path(), &current_dir.join("Cargo.lock")) {
            Ok(output) => match parse_audit_evidence(&output) {
                Ok(report) => Some(report),
                Err(reason) => {
                    return fail(
                        stderr,
                        delegate_output_failure(Delegate::CargoAudit, &output, &reason),
                    )
                    .map(|_| super::CheckOutcome::Unavailable);
                }
            },
            Err(error) => {
                return fail(
                    stderr,
                    format!("{}: {error}", Delegate::CargoAudit.binary()),
                )
                .map(|_| super::CheckOutcome::Unavailable);
            }
        }
    } else {
        None
    };
    let outcome = evaluate_explicit_audit(
        &explicit_policy,
        source_lockfile,
        &mut cargo_deny_report,
        cargo_audit_report.as_mut(),
        &bound_exceptions,
        now,
    );
    let reconciled_native_ignores = reconcile_native_ignores(&native_ignores, &outcome);
    let native_ignores_fail = unmanaged_native_ignores_fail(
        &reconciled_native_ignores,
        config.delegates.unmanaged_delegated_policy,
    );
    let passed = outcome.is_success() && !native_ignores_fail;
    let dependency_paths = collect_dependency_paths(current_dir, runner, &outcome, output_format);
    let remediations = collect_remediations(
        current_dir,
        manifests,
        workspace_degradation_reason,
        &outcome,
        &dependency_paths,
    );
    if let Some(reason) = remediations.unavailable_reason() {
        writeln!(
            stderr,
            "note: remediation context unavailable: {}",
            escape_diagnostic_for_terminal(reason)
        )
        .map_err(CommandError::Io)?;
    }

    match output_format {
        AuditOutputFormat::Text => {
            if let Some(reason) = dependency_paths.unavailable_reason() {
                writeln!(
                    stderr,
                    "note: dependency path context unavailable: {}",
                    escape_diagnostic_for_terminal(reason)
                )
                .map_err(CommandError::Io)?;
            }
            render_audit_report(
                stdout,
                passed,
                &outcome,
                &dependency_paths,
                &remediations,
                &reconciled_native_ignores,
                config.delegates.unmanaged_delegated_policy,
                licenses_posture,
                source_lockfile,
                source_policy_context,
            )?;
        }
        AuditOutputFormat::Json => render_audit_json_report(
            stdout,
            passed,
            &outcome,
            &dependency_paths,
            &remediations,
            &reconciled_native_ignores,
            config.delegates.unmanaged_delegated_policy,
            licenses_posture,
            source_lockfile,
            source_policy_context,
        )?,
    }

    Ok(if !outcome.completeness_failures().is_empty() {
        super::CheckOutcome::Unavailable
    } else if passed {
        super::CheckOutcome::Passed
    } else {
        super::CheckOutcome::Rejected
    })
}

/// Fail closed before delegating when the scanner binary cannot be run: a
/// clean ENOENT names the tool and its install command, any other probe error
/// surfaces the underlying failure. `Ok(None)` means the delegate is present
/// and the caller may proceed; `Ok(Some(exit))` means a `FAIL` line has
/// already been written and the caller must return that exit code.
fn ensure_delegate_available<R>(
    runner: &R,
    delegate: Delegate,
    workspace: &Path,
    cwd: &Path,
    stderr: &mut dyn Write,
) -> Result<Option<ExitCode>, CommandError>
where
    R: CommandRunner + ?Sized,
{
    match runner.delegate_available(delegate, workspace, cwd) {
        Ok(true) => Ok(None),
        Ok(false) => fail(
            stderr,
            format!(
                "{}: not found on PATH; install with `{}`",
                delegate.binary(),
                delegate.install_command()
            ),
        )
        .map(Some),
        Err(error) => fail(
            stderr,
            format!(
                "{}: unable to probe availability: {error}",
                delegate.binary()
            ),
        )
        .map(Some),
    }
}

/// A delegate legitimately exits non-zero when it reports findings, but by the
/// time this is reached its output failed parsing or its exit status was not
/// explained by the parsed findings. Surface status and a stderr excerpt; only a
/// clean exit with unparseable output is a genuine structured-output contract
/// violation worth reporting as a parse error.
fn delegate_output_failure(
    delegate: Delegate,
    output: &CommandOutput,
    parse_error: &str,
) -> String {
    match output.exit_code {
        Some(0) => format!(
            "{} structured output: {}",
            delegate.binary(),
            escape_diagnostic_for_terminal(parse_error)
        ),
        Some(code) => format!(
            "{}: exited with status {code}{}",
            delegate.binary(),
            delegate_stderr_excerpt(&output.stderr)
        ),
        None => format!(
            "{}: terminated without an exit code{}",
            delegate.binary(),
            delegate_stderr_excerpt(&output.stderr)
        ),
    }
}

fn delegate_stderr_excerpt(stderr: &str) -> String {
    if stderr.contains("://") || stderr.contains("git+") {
        return "; source-bearing delegate output omitted".to_owned();
    }
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    const MAX_CHARS: usize = 500;
    let excerpt = if trimmed.chars().count() > MAX_CHARS {
        let head = trimmed.chars().take(MAX_CHARS).collect::<String>();
        format!("{head}...")
    } else {
        trimmed.to_owned()
    };

    format!("; stderr: {}", escape_diagnostic_for_terminal(&excerpt))
}

fn collect_dependency_paths<R>(
    current_dir: &Path,
    runner: &R,
    outcome: &AdvisoryAuditOutcome,
    output_format: AuditOutputFormat,
) -> DependencyPathReport
where
    R: CommandRunner + ?Sized,
{
    let mut targets = Vec::new();
    for disposition in outcome.reconciliation().dispositions() {
        if matches!(output_format, AuditOutputFormat::Text)
            && matches!(disposition, AdvisoryDisposition::Accepted { .. })
        {
            continue;
        }
        let finding = disposition.finding();
        if !finding.is_registry_finding() || finding.source_candidates().len() != 1 {
            continue;
        }
        let package = finding.package();
        if !targets.contains(package) {
            targets.push(package.clone());
        }
    }
    if targets.is_empty() {
        return DependencyPathReport::available(BTreeMap::new(), BTreeMap::new());
    }

    let metadata_text = match runner.cargo_metadata_frozen(current_dir) {
        Ok(text) => text,
        Err(error) => {
            return DependencyPathReport::unavailable(format!("cargo metadata --frozen: {error}"));
        }
    };
    let metadata = match parse_cargo_metadata(&metadata_text) {
        Ok(metadata) => metadata,
        Err(error) => {
            return DependencyPathReport::unavailable(format!(
                "cargo metadata --frozen output: {error}"
            ));
        }
    };

    let mut paths = BTreeMap::new();
    let mut requirement_edges = BTreeMap::new();
    for target in targets {
        match shortest_workspace_dependency_path(&metadata, &target) {
            Ok(Some(path)) => {
                paths.insert(target.clone(), path);
            }
            Ok(None) => {}
            Err(error) => return DependencyPathReport::unavailable(format!("{target}: {error}")),
        }
        match requirement_edges_onto(&metadata, &target) {
            Ok(edges) => {
                requirement_edges.insert(target, edges);
            }
            Err(error) => return DependencyPathReport::unavailable(format!("{target}: {error}")),
        }
    }

    DependencyPathReport::available(paths, requirement_edges)
}

/// Remediation hints are best-effort guidance, so a manifest that barbican
/// cannot read or parse degrades to hint-less findings with an explicit
/// note instead of suppressing the whole report — the verdict stays driven
/// solely by advisory disposition, matching the dependency-path posture.
fn collect_remediations(
    current_dir: &Path,
    manifests: super::loaders::ManifestSource<'_>,
    workspace_degradation_reason: Option<&str>,
    outcome: &AdvisoryAuditOutcome,
    dependency_paths: &DependencyPathReport,
) -> AdvisoryRemediationReport {
    let remediation_candidates = outcome
        .reconciliation()
        .dispositions()
        .iter()
        .filter_map(|disposition| match disposition {
            AdvisoryDisposition::Accepted { .. } => None,
            AdvisoryDisposition::Expired { finding, .. }
            | AdvisoryDisposition::Unreviewed { finding } => (finding.is_registry_finding()
                && finding.source_candidates().len() == 1
                && !finding.details().patched_versions().is_empty())
            .then_some(finding),
        })
        .collect::<Vec<_>>();

    if remediation_candidates.is_empty() {
        return AdvisoryRemediationReport::default();
    }

    if let Some(reason) = workspace_degradation_reason {
        return AdvisoryRemediationReport::unavailable(reason.to_owned());
    }

    let (manifest_requirements, workspace_requirements) = match manifests.declarations(current_dir)
    {
        Ok(requirements) => requirements,
        Err(error) => return AdvisoryRemediationReport::unavailable(error.to_string()),
    };
    let remediations = remediation_candidates
        .into_iter()
        .filter_map(|finding| {
            advisory_remediation(
                finding,
                &manifest_requirements,
                &workspace_requirements,
                dependency_paths.paths.get(finding.package()),
                dependency_paths
                    .requirement_edges
                    .get(finding.package())
                    .map(Vec::as_slice),
            )
            .map(|remediation| (AdvisoryRemediationKey::from(finding), remediation))
        })
        .collect();

    AdvisoryRemediationReport {
        remediations,
        unavailable_reason: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AdvisoryRemediationKey {
    advisory_id: String,
    package: ExactCrateSpec,
}

impl From<&AdvisoryFinding> for AdvisoryRemediationKey {
    fn from(finding: &AdvisoryFinding) -> Self {
        Self {
            advisory_id: finding.advisory_id().to_string(),
            package: finding.package().clone(),
        }
    }
}

#[derive(Default)]
struct AdvisoryRemediationReport {
    remediations: BTreeMap<AdvisoryRemediationKey, AdvisoryRemediation>,
    unavailable_reason: Option<String>,
}

impl AdvisoryRemediationReport {
    fn unavailable(reason: String) -> Self {
        Self {
            remediations: BTreeMap::new(),
            unavailable_reason: Some(reason),
        }
    }

    fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable_reason.as_deref()
    }

    fn get(&self, finding: &AdvisoryFinding) -> Option<&AdvisoryRemediation> {
        self.remediations
            .get(&AdvisoryRemediationKey::from(finding))
    }
}

struct DependencyPathReport {
    paths: BTreeMap<ExactCrateSpec, MetadataDependencyPath>,
    requirement_edges: BTreeMap<ExactCrateSpec, Vec<MetadataRequirementEdge>>,
    available: bool,
    unavailable_reason: Option<String>,
}

impl DependencyPathReport {
    fn available(
        paths: BTreeMap<ExactCrateSpec, MetadataDependencyPath>,
        requirement_edges: BTreeMap<ExactCrateSpec, Vec<MetadataRequirementEdge>>,
    ) -> Self {
        Self {
            paths,
            requirement_edges,
            available: true,
            unavailable_reason: None,
        }
    }

    fn unavailable(reason: String) -> Self {
        Self {
            paths: BTreeMap::new(),
            requirement_edges: BTreeMap::new(),
            available: false,
            unavailable_reason: Some(reason),
        }
    }

    fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable_reason.as_deref()
    }
}

fn load_review_evidence(
    current_dir: &Path,
    manifests: super::loaders::ManifestSource<'_>,
    reviewed_targets: Option<&ReviewedTargets>,
) -> Result<(Option<RustReviewedTargetsReport>, Vec<ReviewRecordFact>), CommandError> {
    let Some(reviewed_targets) = reviewed_targets else {
        return Ok((None, Vec::new()));
    };

    let manifest_requirements = manifests.direct_requirements(current_dir)?;
    let lockfile = load_current_lockfile(current_dir, Path::new("Cargo.lock"))?;
    let pin_report =
        check_reviewed_rust_targets(reviewed_targets, &manifest_requirements, &lockfile);
    let review_record_checks = check_review_record_paths(current_dir, reviewed_targets);

    Ok((Some(pin_report), review_record_checks))
}

fn bound_advisory_exceptions<'a>(
    pin_report: &'a Option<RustReviewedTargetsReport>,
    review_record_checks: &[ReviewRecordFact],
) -> Vec<&'a ReviewedAdvisoryException> {
    let Some(pin_report) = pin_report else {
        return Vec::new();
    };

    pin_report.advisory_exceptions_bound_to_reviewed_records(review_record_checks)
}

fn render_audit_report(
    stdout: &mut dyn Write,
    passed: bool,
    outcome: &AdvisoryAuditOutcome,
    dependency_paths: &DependencyPathReport,
    remediations: &AdvisoryRemediationReport,
    native_ignores: &[ReconciledNativeIgnore],
    unmanaged_policy: UnmanagedDelegatedPolicyMode,
    licenses_posture: CargoDenyLicensesPosture,
    source_lockfile: Option<&barbican::Lockfile>,
    source_policy_context: SourcePolicyContext,
) -> Result<(), CommandError> {
    writeln!(stdout, "Audit: {}", if passed { "PASS" } else { "FAIL" })
        .map_err(CommandError::Io)?;
    if let Some(diagnostic) = source_policy_context.diagnostic() {
        writeln!(stdout, "  {diagnostic}").map_err(CommandError::Io)?;
    }
    if source_lockfile.is_none() {
        writeln!(
            stdout,
            "  source context unavailable; no reviewed advisory exceptions can be authorised"
        )
        .map_err(CommandError::Io)?;
    }
    for package in source_lockfile
        .into_iter()
        .flat_map(barbican::Lockfile::packages)
        .filter(|package| {
            package
                .source
                .as_deref()
                .is_some_and(|source| source.starts_with("git+"))
        })
    {
        writeln!(stdout, "  Git source {}: {}; advisory coverage is not established for Git; source/native review remains required", package.exact_spec(), barbican::source_diagnostic(package.source.as_deref())).map_err(CommandError::Io)?;
    }
    writeln!(
        stdout,
        "cargo-deny licenses check: {} ({})",
        licenses_posture.status(),
        licenses_posture.reason()
    )
    .map_err(CommandError::Io)?;

    render_allowed_policy_exceptions(stdout, outcome.accepted_exceptions())?;
    render_native_ignores(stdout, native_ignores, unmanaged_policy)?;

    for disposition in outcome.reconciliation().dispositions() {
        match disposition {
            AdvisoryDisposition::Accepted { .. } => {}
            AdvisoryDisposition::Expired { finding, exception } => {
                writeln!(
                    stdout,
                    "{}",
                    render_finding_failure(
                        finding,
                        &format!(
                            "reviewed advisory exception expired for reviewed family {} ({}), review by {}",
                            escape_render_field(exception.family()),
                            escape_render_field(exception.review_record()),
                            exception.review_by(),
                        ),
                    ),
                )
                .map_err(CommandError::Io)?;
                render_dependency_path(stdout, finding, dependency_paths)?;
                render_remediation(stdout, finding, remediations)?;
            }
            AdvisoryDisposition::Unreviewed { finding } => {
                writeln!(
                    stdout,
                    "{}",
                    render_finding_failure(finding, "unreviewed advisory finding")
                )
                .map_err(CommandError::Io)?;
                render_dependency_path(stdout, finding, dependency_paths)?;
                render_remediation(stdout, finding, remediations)?;
                render_governed_exception_pointer(stdout, finding)?;
            }
        }
    }
    for failure in outcome.completeness_failures() {
        writeln!(
            stdout,
            "FAIL advisory scan incomplete: {}",
            render_completeness_failure(failure)
        )
        .map_err(CommandError::Io)?;
    }
    for diagnostic in outcome.cargo_deny_no_advisory_errors() {
        writeln!(
            stdout,
            "FAIL cargo-deny diagnostic without advisory id: {}",
            render_no_advisory_diagnostic(diagnostic)
        )
        .map_err(CommandError::Io)?;
    }
    for count in outcome.cargo_deny_non_advisory_errors() {
        writeln!(
            stdout,
            "FAIL cargo-deny {} check reported {} error(s)",
            escape_render_field(count.check()),
            count.errors()
        )
        .map_err(CommandError::Io)?;
    }
    for ignored in outcome.cargo_audit_settings_ignore() {
        writeln!(
            stdout,
            "FAIL cargo-audit runtime settings.ignore still contains {}",
            escape_render_field(ignored)
        )
        .map_err(CommandError::Io)?;
    }
    if outcome.cargo_audit_idless_warnings() > 0 {
        writeln!(
            stdout,
            "FAIL cargo-audit reported {} warning(s) without advisory ids",
            outcome.cargo_audit_idless_warnings()
        )
        .map_err(CommandError::Io)?;
    }

    Ok(())
}

fn render_audit_json_report(
    stdout: &mut dyn Write,
    passed: bool,
    outcome: &AdvisoryAuditOutcome,
    dependency_paths: &DependencyPathReport,
    remediations: &AdvisoryRemediationReport,
    native_ignores: &[ReconciledNativeIgnore],
    unmanaged_policy: UnmanagedDelegatedPolicyMode,
    licenses_posture: CargoDenyLicensesPosture,
    source_lockfile: Option<&barbican::Lockfile>,
    source_policy_context: SourcePolicyContext,
) -> Result<(), CommandError> {
    let findings = outcome
        .reconciliation()
        .dispositions()
        .iter()
        .map(|disposition| finding_json(disposition, dependency_paths, remediations))
        .collect::<Vec<_>>();
    let report = json!({
        "schema_version": 6,
        "source_context_available": source_lockfile.is_some(),
        "source_policy_context": { "status": source_policy_context.status(), "diagnostic": source_policy_context.diagnostic() },
        "git_sources": source_lockfile.into_iter().flat_map(barbican::Lockfile::packages)
            .filter(|package| package.source.as_deref().is_some_and(|source| source.starts_with("git+")))
            .map(|package| json!({ "spec": package.exact_spec().to_string(), "name": package.name, "version": package.version,
                "source_identity": source_identity_json(package.source.as_deref()),
                "diagnostic": barbican::source_diagnostic(package.source.as_deref()),
                "advisory_visibility": "not-established-for-git" })).collect::<Vec<_>>(),
        "status": if passed { "pass" } else { "fail" },
        "success": passed,
        "dependency_paths_available": dependency_paths.available,
        "remediations_available": remediations.unavailable_reason().is_none(),
        "findings": findings,
        "completeness_failures": outcome
            .completeness_failures()
            .iter()
            .map(render_completeness_failure)
            .collect::<Vec<_>>(),
        "cargo_deny": {
            "licenses": {
                "posture": licenses_posture.status(),
                "reason": licenses_posture.reason_token(),
            },
            "no_advisory_errors": outcome
                .cargo_deny_no_advisory_errors()
                .iter()
                .map(no_advisory_diagnostic_json)
                .collect::<Vec<_>>(),
            "non_advisory_errors": outcome
                .cargo_deny_non_advisory_errors()
                .iter()
                .map(|count| json!({
                    "check": count.check(),
                    "errors": count.errors(),
                }))
                .collect::<Vec<_>>(),
        },
        "cargo_audit": {
            "settings_ignore": outcome.cargo_audit_settings_ignore(),
            "idless_warnings": outcome.cargo_audit_idless_warnings(),
        },
        "native_delegated_ignores": native_ignores
            .iter()
            .map(|entry| json!({
                "source": entry.source(),
                "advisory_ids": entry.advisory_ids(),
                "governed_advisory_ids": entry.governed_advisory_ids(),
                "unmanaged_advisory_ids": entry.unmanaged_advisory_ids(),
                "policy": unmanaged_policy_json(unmanaged_policy),
            }))
            .collect::<Vec<_>>(),
    });

    serde_json::to_writer_pretty(&mut *stdout, &report)
        .map_err(|error| CommandError::Io(io::Error::other(error)))?;
    writeln!(stdout).map_err(CommandError::Io)
}

fn source_identity_json(source: Option<&str>) -> serde_json::Value {
    match source {
        Some(barbican::CRATES_IO_SOURCE) => {
            json!({ "source": "crates-io", "source_string": barbican::CRATES_IO_SOURCE })
        }
        Some(source) => match barbican::GitSourceIdentity::from_locked_source(source) {
            Ok(git) => json!({ "source": "git", "url": git.url(), "rev": git.rev() }),
            Err(_) => {
                json!({ "source": "unsupported", "diagnostic": barbican::source_diagnostic(Some(source)) })
            }
        },
        None => serde_json::Value::Null,
    }
}

fn finding_json(
    disposition: &AdvisoryDisposition,
    dependency_paths: &DependencyPathReport,
    remediations: &AdvisoryRemediationReport,
) -> serde_json::Value {
    let finding = disposition.finding();
    let details = finding.details();
    json!({
        "advisory_id": finding.advisory_id().to_string(),
        "package": {
            "spec": finding.package().to_string(),
            "name": finding.package().crate_name(),
            "version": finding.package().version(),
            "source_identity": if finding.source_status() == barbican::AdvisorySourceStatus::Resolved { source_identity_json(finding.source()) } else { serde_json::Value::Null },
            "source_candidates": finding.source_candidates().iter().map(|source| source_identity_json(source.as_deref())).collect::<Vec<_>>(),
            "source_status": finding.source_status().as_str(),
        },
        "disposition": disposition_json(disposition),
        "title": details.title(),
        "risk": details.risk_label(),
        "severity": details.severity(),
        "cvss": details.cvss(),
        "informational": details.informational(),
        "patched": details.patched_versions(),
        "dependency_path": dependency_paths
            .paths
            .get(finding.package())
            .map(|path| {
                path.packages()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
        }),
        "exception": exception_json(disposition),
        "remediation": remediations.get(finding).map(remediation_json),
        "governed_exception": governed_exception_json(disposition),
    })
}

fn remediation_json(remediation: &AdvisoryRemediation) -> serde_json::Value {
    json!({
        "kind": remediation.kind().as_str(),
        "patched": remediation.patched_versions(),
        "target_crate": remediation.target_crate(),
        "nearest_parent": remediation.nearest_parent(),
        "command_hint": remediation.command_hint(),
        "blockers": remediation.blockers().map(|blockers| {
            blockers
                .iter()
                .map(|blocker| json!({
                    "crate": blocker.parent().crate_name(),
                    "version": blocker.parent().version(),
                    "requirement": blocker.requirement(),
                }))
                .collect::<Vec<_>>()
        }),
    })
}

fn governed_exception_json(disposition: &AdvisoryDisposition) -> Option<serde_json::Value> {
    let AdvisoryDisposition::Unreviewed { finding } = disposition else {
        return None;
    };
    if !finding.is_registry_finding() || finding.source_candidates().len() != 1 {
        return None;
    }
    let AdvisoryFindingId::RustSec(advisory_id) = finding.advisory_id() else {
        return None;
    };

    Some(json!({
        "command_hint": format!(
            "cargo barbican pin exception {} {}",
            finding.package(),
            advisory_id
        ),
    }))
}

fn disposition_json(disposition: &AdvisoryDisposition) -> &'static str {
    match disposition {
        AdvisoryDisposition::Accepted { .. } => "accepted",
        AdvisoryDisposition::Expired { .. } => "expired",
        AdvisoryDisposition::Unreviewed { .. } => "unreviewed",
    }
}

fn exception_json(disposition: &AdvisoryDisposition) -> Option<serde_json::Value> {
    match disposition {
        AdvisoryDisposition::Accepted { exception, .. }
        | AdvisoryDisposition::Expired { exception, .. } => Some(json!({
            "family": exception.family(),
            "review_record": exception.review_record(),
            "review_by": exception.review_by().to_string(),
        })),
        AdvisoryDisposition::Unreviewed { .. } => None,
    }
}

fn no_advisory_diagnostic_json(diagnostic: &CargoDenyNoAdvisoryDiagnostic) -> serde_json::Value {
    json!({
        "line": diagnostic.line(),
        "severity": diagnostic.severity(),
        "code": diagnostic.code(),
    })
}

fn unmanaged_policy_json(policy: UnmanagedDelegatedPolicyMode) -> &'static str {
    match policy {
        UnmanagedDelegatedPolicyMode::Warn => "warn",
        UnmanagedDelegatedPolicyMode::Deny => "deny",
        UnmanagedDelegatedPolicyMode::Allow => "allow",
    }
}

fn render_finding_failure(finding: &AdvisoryFinding, reason: &str) -> String {
    let mut rendered = format!("FAIL {}", render_finding(finding));
    if let Some(risk) = finding.details().risk_label() {
        write!(&mut rendered, " ({})", escape_render_field(risk))
            .expect("writing to a String cannot fail");
    }
    write!(&mut rendered, ": {reason}").expect("writing to a String cannot fail");
    if let Some(title) = finding.details().title() {
        write!(&mut rendered, "; title: {}", escape_render_field(title))
            .expect("writing to a String cannot fail");
    }
    if !finding.details().patched_versions().is_empty() {
        write!(
            &mut rendered,
            "; {} {}",
            if finding.is_registry_finding() {
                "fixed in"
            } else {
                "registry advisory patched range (not Git fix proof):"
            },
            finding
                .details()
                .patched_versions()
                .iter()
                .map(|version| escape_render_field(version))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .expect("writing to a String cannot fail");
    }
    rendered
}

fn render_dependency_path(
    stdout: &mut dyn Write,
    finding: &AdvisoryFinding,
    dependency_paths: &DependencyPathReport,
) -> Result<(), CommandError> {
    let Some(path) = dependency_paths.paths.get(finding.package()) else {
        return Ok(());
    };
    writeln!(
        stdout,
        "  dependency path: {}",
        path.packages()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" -> ")
    )
    .map_err(CommandError::Io)
}

fn render_remediation(
    stdout: &mut dyn Write,
    finding: &AdvisoryFinding,
    remediations: &AdvisoryRemediationReport,
) -> Result<(), CommandError> {
    let Some(remediation) = remediations.get(finding) else {
        return Ok(());
    };

    writeln!(
        stdout,
        "  remediation: {}",
        render_remediation_advice(remediation)
    )
    .map_err(CommandError::Io)
}

/// Rendered after the remediation hint so the remediate-first incentive
/// order is preserved: the governed acceptance path is offered, but never
/// ahead of the fix. Only RustSec-form ids are offered — `pin exception`
/// cannot accept unnormalised scanner ids.
fn render_governed_exception_pointer(
    stdout: &mut dyn Write,
    finding: &AdvisoryFinding,
) -> Result<(), CommandError> {
    if !finding.is_registry_finding() || finding.source_candidates().len() != 1 {
        writeln!(stdout, "  source review required; Git/ambiguous findings have no governed exception or registry update path").map_err(CommandError::Io)?;
        return Ok(());
    }
    let AdvisoryFindingId::RustSec(advisory_id) = finding.advisory_id() else {
        return Ok(());
    };
    writeln!(
        stdout,
        "  governed exception: cargo barbican pin exception {} {} (scaffolds a bounded reviewed exception; prefer remediation)",
        finding.package(),
        advisory_id
    )
    .map_err(CommandError::Io)
}

fn render_remediation_advice(remediation: &AdvisoryRemediation) -> String {
    match remediation.kind() {
        AdvisoryRemediationKind::DirectPinnedEdit => format!(
            "edit the pinned {} manifest requirement to a patched release ({}); a lockfile-only update cannot move an exact = pin",
            escape_render_field(remediation.target_crate()),
            render_patched_ranges(remediation.patched_versions()),
        ),
        AdvisoryRemediationKind::DirectUpdate => {
            let command_hint = remediation
                .command_hint()
                .expect("direct update remediation has a command hint");
            format!(
                "run {}; choose a patched release ({}) with {}; verify with {} --dry-run",
                escape_render_field(command_hint),
                render_patched_ranges(remediation.patched_versions()),
                render_pick_hint(remediation.target_crate(), remediation.patched_versions()),
                escape_render_field(command_hint),
            )
        }
        AdvisoryRemediationKind::TransitiveUpdate => {
            let command_hint = remediation
                .command_hint()
                .expect("transitive update remediation has a command hint");
            format!(
                "no requiring parent caps the patched range ({}); run {}; choose a patched release with {}; verify with {} --dry-run",
                render_patched_ranges(remediation.patched_versions()),
                escape_render_field(command_hint),
                render_pick_hint(remediation.target_crate(), remediation.patched_versions()),
                escape_render_field(command_hint),
            )
        }
        AdvisoryRemediationKind::TransitiveBump => match remediation.blockers() {
            Some(blockers) if !blockers.is_empty() => {
                let capped_by = blockers
                    .iter()
                    .map(render_blocker)
                    .collect::<Vec<_>>()
                    .join(", ");
                match remediation.command_hint() {
                    Some(command_hint) => format!(
                        "capped by {capped_by}; bump {} with {}; no pinned-parent manifest edit needed; verify with {} --dry-run",
                        escape_render_field(remediation.target_crate()),
                        escape_render_field(command_hint),
                        escape_render_field(command_hint),
                    ),
                    None => format!(
                        "capped by {capped_by}; edit the pinned {} manifest requirement to allow a patched release ({}); a lockfile-only update cannot move an exact = pin",
                        escape_render_field(remediation.target_crate()),
                        render_patched_ranges(remediation.patched_versions()),
                    ),
                }
            }
            _ => match remediation.command_hint() {
                Some(command_hint) => format!(
                    "bump nearest parent {} with {}; the vulnerable crate often cannot be bumped alone if a parent caps its version; confirm with {} --dry-run",
                    escape_render_field(remediation.target_crate()),
                    escape_render_field(command_hint),
                    escape_render_field(command_hint),
                ),
                None => format!(
                    "bump a parent dependency that allows {} to resolve to a patched release ({}); the vulnerable crate often cannot be bumped alone if a parent caps its version; confirm candidate changes with --dry-run",
                    escape_render_field(remediation.target_crate()),
                    render_patched_ranges(remediation.patched_versions()),
                ),
            },
        },
    }
}

fn render_blocker(blocker: &AdvisoryRemediationBlocker) -> String {
    format!(
        "{} (requires {})",
        escape_render_field(&blocker.parent().to_string()),
        escape_render_field(blocker.requirement()),
    )
}

fn render_pick_hint(crate_name: &str, patched_versions: &[String]) -> String {
    let range = patched_versions
        .first()
        .expect("remediation requires at least one patched range");

    format!(
        "cargo barbican pick {}@'{}'",
        escape_render_field(crate_name),
        escape_render_field(range)
    )
}

fn render_patched_ranges(patched_versions: &[String]) -> String {
    patched_versions
        .iter()
        .map(|range| escape_render_field(range))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_native_ignores(
    stdout: &mut dyn Write,
    native_ignores: &[ReconciledNativeIgnore],
    unmanaged_policy: UnmanagedDelegatedPolicyMode,
) -> Result<(), CommandError> {
    if native_ignores.is_empty() {
        return Ok(());
    }

    let prefix = match unmanaged_policy {
        UnmanagedDelegatedPolicyMode::Warn => "WARN",
        UnmanagedDelegatedPolicyMode::Deny => "FAIL",
        UnmanagedDelegatedPolicyMode::Allow => "ALLOW",
    };
    writeln!(stdout, "Native delegated advisory ignores:").map_err(CommandError::Io)?;
    for entry in native_ignores {
        if !entry.governed_advisory_ids().is_empty() {
            writeln!(
                stdout,
                "  - GOVERNED {} ignores {} (matched active Barbican governance)",
                entry.source(),
                render_native_ignore_ids(entry.governed_advisory_ids()),
            )
            .map_err(CommandError::Io)?;
        }
        if !entry.unmanaged_advisory_ids().is_empty() {
            writeln!(
                stdout,
                "  - {prefix} {} ignores {} (no active Barbican governance)",
                entry.source(),
                render_native_ignore_ids(entry.unmanaged_advisory_ids()),
            )
            .map_err(CommandError::Io)?;
        }
    }

    Ok(())
}

fn render_native_ignore_ids(ids: &[String]) -> String {
    ids.iter()
        .map(|id| escape_render_field(id))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconciledNativeIgnore {
    source: &'static str,
    advisory_ids: Vec<String>,
    governed_advisory_ids: Vec<String>,
    unmanaged_advisory_ids: Vec<String>,
}

impl ReconciledNativeIgnore {
    pub(crate) fn source(&self) -> &'static str {
        self.source
    }

    pub(crate) fn advisory_ids(&self) -> &[String] {
        &self.advisory_ids
    }

    pub(crate) fn governed_advisory_ids(&self) -> &[String] {
        &self.governed_advisory_ids
    }

    pub(crate) fn unmanaged_advisory_ids(&self) -> &[String] {
        &self.unmanaged_advisory_ids
    }

    fn has_unmanaged_ids(&self) -> bool {
        !self.unmanaged_advisory_ids.is_empty()
    }
}

pub(crate) fn reconcile_native_ignores(
    native_ignores: &[NativeDelegatedIgnore],
    outcome: &AdvisoryAuditOutcome,
) -> Vec<ReconciledNativeIgnore> {
    native_ignores
        .iter()
        .map(|entry| {
            let (governed_advisory_ids, unmanaged_advisory_ids) = entry
                .advisory_ids()
                .iter()
                .cloned()
                .partition(|advisory_id| outcome.governs_native_advisory_ignore(advisory_id));

            ReconciledNativeIgnore {
                source: entry.source(),
                advisory_ids: entry.advisory_ids().to_vec(),
                governed_advisory_ids,
                unmanaged_advisory_ids,
            }
        })
        .collect()
}

pub(crate) fn unmanaged_native_ignores_fail(
    native_ignores: &[ReconciledNativeIgnore],
    mode: UnmanagedDelegatedPolicyMode,
) -> bool {
    matches!(mode, UnmanagedDelegatedPolicyMode::Deny)
        && native_ignores
            .iter()
            .any(ReconciledNativeIgnore::has_unmanaged_ids)
}

fn render_finding(finding: &AdvisoryFinding) -> String {
    format!(
        "{} {}",
        render_finding_id(finding.advisory_id()),
        finding.package()
    )
}

fn render_finding_id(id: &AdvisoryFindingId) -> String {
    match id {
        AdvisoryFindingId::RustSec(_) => id.to_string(),
        AdvisoryFindingId::Unnormalised(raw) => escape_render_field(raw),
    }
}

fn render_completeness_failure(failure: &AdvisoryAuditCompletenessFailure) -> String {
    match failure {
        AdvisoryAuditCompletenessFailure::FindingSourceUnavailable { package } => format!(
            "source attribution unavailable or ambiguous for {package}; no advisory exception can be applied"
        ),
        AdvisoryAuditCompletenessFailure::MissingCargoDenyReport => {
            "missing cargo-deny structured report".to_owned()
        }
        AdvisoryAuditCompletenessFailure::MissingCargoAuditReport => {
            "missing cargo-audit structured report".to_owned()
        }
        AdvisoryAuditCompletenessFailure::MissingCargoDenySummaryCheck { check } => {
            format!("cargo-deny summary missing {} check", check.as_str())
        }
        AdvisoryAuditCompletenessFailure::CargoDenyAdvisoryErrorsUnenumerated => {
            "cargo-deny advisories summary reported errors but no advisory findings were enumerated"
                .to_owned()
        }
    }
}

fn render_no_advisory_diagnostic(diagnostic: &CargoDenyNoAdvisoryDiagnostic) -> String {
    format!(
        "line {}, severity {}, code {}",
        diagnostic.line(),
        diagnostic
            .severity()
            .map(escape_render_field)
            .unwrap_or_else(|| "(missing)".to_owned()),
        diagnostic
            .code()
            .map(escape_render_field)
            .unwrap_or_else(|| "(missing)".to_owned())
    )
}
