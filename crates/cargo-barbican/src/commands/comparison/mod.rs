//! Evidence-only comparison. Cargo discovery and delegates start after independent policy binding.
mod evaluator;
mod inputs;
mod policy;
mod releases;
mod report;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use barbican::OffsetDateTime;
use serde_json::json;

use super::{
    CheckOutcome, CommandError, assess, audit, inventory, ioc, pin_check, scratch_dir::ScratchDir,
};
use crate::cli::{AssessPolicyMode, AuditOutputFormat, Cli, CompareArgs};
use crate::command_runner::CommandRunner;
use crate::controlled_process::{Budget, err};
use crate::crates_io_http::DEFAULT_CRATES_IO_BASE_URL;
use evaluator::{Evaluation, ExactGit};
use inputs::Inputs;
use releases::Releases;
use report::{Failure, Report, Status};

/// A closed human log must not suppress the machine result or change a check decision.
struct Diagnostics<'a>(Option<&'a mut dyn Write>);
impl Write for Diagnostics<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(writer) = &mut self.0
            && writer.write_all(bytes).is_err()
        {
            self.0 = None;
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = &mut self.0
            && writer.flush().is_err()
        {
            self.0 = None;
        }
        Ok(())
    }
}

pub(super) fn run(
    cli: &Cli,
    args: &CompareArgs,
    current: &Path,
    now: OffsetDateTime,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<ExitCode, CommandError> {
    let mut diagnostics = Diagnostics(Some(stderr));
    let stderr = &mut diagnostics;
    let mut report = Report::new(args);
    let budget = match Budget::new(true) {
        Ok(budget) => Arc::new(budget),
        Err(detail) => {
            report.fail(
                Failure::new("root", Status::Error, "signal_setup_failed", detail),
                stderr,
            )?;
            return report.write(args.format, stdout);
        }
    };
    let result = compare(cli, args, current, now, &budget, &mut report, stderr);
    if let Err(failure) = result {
        let failure = report
            .check_budget(failure.id, &budget)
            .err()
            .unwrap_or(failure);
        report.fail(failure, stderr)?;
    } else if let Err(failure) = report.check_budget("custody", &budget) {
        report.fail(failure, stderr)?;
    }
    report.publish(args.format, stdout, &budget)
}

fn compare(
    cli: &Cli,
    args: &CompareArgs,
    current: &Path,
    now: OffsetDateTime,
    budget: &Arc<Budget>,
    report: &mut Report,
    log: &mut dyn Write,
) -> Result<(), Failure> {
    let root = crate::toolchain_intake::scaffold_root(
        &current.join(cli.repo.as_deref().unwrap_or(current)),
    )
    .map_err(|e| Failure::new("root", Status::Unavailable, "invalid_root", e))?;
    let candidate = Inputs::candidate(&root, budget).map_err(|e| {
        Failure::new(
            "root",
            Status::Unavailable,
            "candidate_inputs_unavailable",
            e,
        )
    })?;
    report.candidate = json!(candidate.identity);
    report.passed("root");

    let baseline_error = |e: String| {
        Failure::new(
            "baseline",
            Status::Unavailable,
            "exact_baseline_unavailable",
            e,
        )
    };
    let git = ExactGit::capture(&root, &args.git, budget).map_err(baseline_error)?;
    let commit = git.resolve(&args.base_ref).map_err(baseline_error)?;
    report.baseline["commit"] = json!(commit);
    let base = Inputs::base(&git, &commit).map_err(baseline_error)?;
    report.baseline["inputs"] = json!(base.identity);
    report.passed("baseline");

    let policy = policy::Authority::capture(cli, args, &root, budget, report)?;
    report.passed("policy");

    let evaluator_error =
        |e: String| Failure::new("evaluator", Status::Unavailable, "evaluator_unqualified", e);
    let scratch =
        ScratchDir::create("cargo-barbican-compare", false).map_err(|e| evaluator_error(err(e)))?;
    let evaluation = Evaluation::capture(
        &root,
        &candidate,
        policy.release,
        &args.toolchain_bin,
        &args.cargo_home,
        &args.cargo_deny,
        args.cargo_audit.as_deref(),
        scratch.path(),
        budget,
    )
    .map_err(evaluator_error)?;
    report.evaluator = evaluation.identity();
    report.passed("evaluator");

    let metadata_error =
        |e: String| Failure::new("metadata", Status::Unavailable, "metadata_unavailable", e);
    let metadata_text = evaluation
        .cargo_metadata_frozen(&root)
        .map_err(|e| metadata_error(err(e)))?;
    let metadata =
        barbican::parse_cargo_metadata(&metadata_text).map_err(|e| metadata_error(err(e)))?;
    let graph = barbican::build_inventory_graph_facts(&metadata, &candidate.lock)
        .map_err(|e| metadata_error(err(e)))?;
    if let Some(detail) = graph.direct_dependency_error() {
        return Err(metadata_error(detail.to_owned()));
    }
    report.coverage["metadata"] =
        json!({"locked":true, "frozen":true, "features":"all","target_filter":null});
    report.passed("metadata");

    report.check_budget("age", budget)?;
    let client = crate::crates_io_http::UreqCratesIoClient::new(DEFAULT_CRATES_IO_BASE_URL.into());
    let releases = Releases::collect(
        |spec| {
            client
                .fetch_release_observed(spec, || budget.check())
                .map(|(release, _)| release)
        },
        &candidate.lock,
        &base.lock,
        budget,
    )
    .map_err(|e| Failure::new("age", Status::Unavailable, "evidence_unavailable", e))?;
    report.owner("age", budget, log, |out, errors| {
        releases.age(
            &root,
            &candidate.lock,
            &base.lock,
            &commit,
            now,
            out,
            errors,
        )
    })?;
    let manifests = super::loaders::ManifestSource::Captured(&candidate.texts);
    report.owner("inventory", budget, log, |out, _| {
        evaluation
            .require_root(&root)
            .and_then(|()| evaluation.recheck())
            .map_err(|reason| CommandError::Io(std::io::Error::other(reason)))?;
        inventory::run_inventory::<evaluator::Evaluation>(
            &root,
            manifests,
            inventory::InventoryGraphSource::Captured(graph),
            now,
            true,
            out,
        )
        .map(CheckOutcome::from_policy_exit)
    })?;
    report.owner("audit", budget, log, |out, errors| {
        audit::run_audit_outcome(
            AuditOutputFormat::Text,
            &root,
            None,
            manifests,
            &evaluation,
            now,
            out,
            errors,
        )
    })?;
    if report.has_verdict("audit") {
        report.coverage["scanner"] = evaluation.scanner_scope();
    }
    report.owner("assess", budget, log, |out, errors| {
        assess::assess_inputs(
            &releases,
            assess::AssessmentPolicy::capture(&policy.root, None)?,
            &candidate.lock,
            &base.lock,
            &candidate.manifests,
            &base.manifests,
            &metadata,
            AssessPolicyMode::Strict,
            true,
            now,
            out,
            errors,
        )
    })?;
    report.owner("pins", budget, log, |out, errors| {
        let configs = super::load_effective_cargo_configs(&root, &args.cargo_home)?;
        pin_check::enforce_required_reviewed_targets(
            &root,
            manifests,
            &configs,
            "gatehouse compare",
            out,
            errors,
        )
        .map(CheckOutcome::from_policy_exit)
    })?;
    if args.ioc {
        report.owner("ioc", budget, log, |out, errors| {
            let ctx = crate::ioc_intake::Context::capture_with_budget(
                &root,
                Some(&root),
                cli.data_dir.as_deref(),
                cli.cache_dir.as_deref(),
                Arc::clone(budget),
            )
            .map_err(|e| CommandError::Io(std::io::Error::other(e)))?;
            ioc::gate_outcome(&ctx, now, out, errors)
                .map_err(|e| CommandError::Io(std::io::Error::other(e)))
        })?;
    }

    let custody_error =
        |e: String| Failure::new("custody", Status::Unavailable, "inputs_changed", e);
    if candidate.identity
        != Inputs::candidate(&root, budget)
            .map_err(custody_error)?
            .identity
    {
        return Err(custody_error(
            "candidate lock or manifests changed during comparison".into(),
        ));
    }
    policy.recheck(cli, &root, budget).map_err(custody_error)?;
    evaluation.recheck().map_err(custody_error)?;

    report.passed("custody");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbican::{CrateRelease, CratesIoClient, CratesIoClientError, ExactCrateSpec};
    use std::fs;
    use std::sync::atomic::Ordering;

    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct Recent;
    impl CratesIoClient for Recent {
        fn fetch_release(&self, _: &ExactCrateSpec) -> Result<CrateRelease, CratesIoClientError> {
            Ok(CrateRelease {
                published_at_raw: "2026-01-01T00:00:00Z".to_owned(),
                published_at: OffsetDateTime::UNIX_EPOCH,
                checksum_sha256_hex: DIGEST.try_into().unwrap(),
                yanked: false,
            })
        }
    }

    fn args() -> CompareArgs {
        CompareArgs {
            base_ref: "a".repeat(40),
            git: "/usr/bin/git".into(),
            policy_dir: "/policy".into(),
            toolchain_bin: "/bin".into(),
            cargo_home: "/cache".into(),
            cargo_deny: "/cargo-deny".into(),
            cargo_audit: None,
            ioc: false,
            format: AuditOutputFormat::Json,
        }
    }

    #[test]
    fn age_rejection_survives_passing_diagnostics_and_verify_stays_skipped() {
        let root = ScratchDir::create("barbican-compare-age", false).unwrap();
        let base = barbican::parse_lockfile("version=4\n[[package]]\nname='app'\nversion='1.0.0'")
            .unwrap();
        let lock = barbican::parse_lockfile(&format!("version=4\n[[package]]\nname='app'\nversion='1.0.0'\n[[package]]\nname='new'\nversion='2.0.0'\nsource='{}'\nchecksum='{DIGEST}'",barbican::CRATES_IO_SOURCE)).unwrap();
        let budget = Budget::new(false).unwrap();
        let facts =
            Releases::collect(|spec| Recent.fetch_release(spec), &lock, &base, &budget).unwrap();
        let mut report = Report::new(&args());
        let mut log = Vec::new();
        report
            .owner("age", &budget, &mut log, |out, errors| {
                facts.age(
                    root.path(),
                    &lock,
                    &base,
                    "exact-base",
                    OffsetDateTime::UNIX_EPOCH,
                    out,
                    errors,
                )
            })
            .unwrap();
        report
            .owner("inventory", &budget, &mut log, |_, _| {
                Ok(CheckOutcome::Passed)
            })
            .unwrap();
        let mut out = Vec::new();
        assert_eq!(
            report.write(AuditOutputFormat::Json, &mut out).unwrap(),
            ExitCode::FAILURE
        );
        let body: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(body["outcome"], "rejected");
        assert_eq!(body["stages"][5]["status"], "rejected");
        assert_eq!(body["stages"][6]["status"], "passed");
        assert_eq!(
            body["stages"].as_array().unwrap().last().unwrap()["reason"],
            "evidence_only"
        );
        assert_eq!(body["coverage"]["execution_authorized"], false);
    }

    #[test]
    fn changed_transitive_build_script_requires_review_even_when_ordinary_assess_disables_it() {
        let temp = ScratchDir::create("barbican-compare-surface", false).unwrap();
        fs::write(
            temp.path().join("barbican.toml"),
            "[high_scrutiny]\nbuild_rs_changes=false\n",
        )
        .unwrap();
        let locked = |version: &str| {
            barbican::parse_lockfile(&format!(
            "version=4\n[[package]]\nname='helper'\nversion='{version}'\nsource='{}'\nchecksum='{DIGEST}'",barbican::CRATES_IO_SOURCE)).unwrap()
        };
        let metadata = barbican::parse_cargo_metadata(
            &json!({"packages":[{"name":"helper","id":"helper@2.0.0","version":"2.0.0",
            "source":barbican::CRATES_IO_SOURCE,"targets":[{"kind":["custom-build"]}]}]})
            .to_string(),
        )
        .unwrap();
        for (require_surface, expected) in [
            (false, CheckOutcome::Passed),
            (true, CheckOutcome::Rejected),
        ] {
            let outcome = assess::assess_inputs(
                &Recent,
                assess::AssessmentPolicy::capture(temp.path(), Some(0)).unwrap(),
                &locked("2.0.0"),
                &locked("1.0.0"),
                &[],
                &[],
                &metadata,
                AssessPolicyMode::Strict,
                require_surface,
                OffsetDateTime::UNIX_EPOCH,
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(outcome, expected);
        }
    }

    #[test]
    fn observed_cancellation_skips_next_owner_and_has_its_own_exit() {
        let mut report = Report::new(&args());
        let budget = Budget::new(false).unwrap();
        budget.cancelled.store(true, Ordering::SeqCst);
        let mut log = Vec::new();
        let failure = report
            .owner("audit", &budget, &mut log, |_, _| {
                panic!("must not schedule after cancellation")
            })
            .unwrap_err();
        report.fail(failure, &mut log).unwrap();
        let mut out = Vec::new();
        assert_eq!(
            report.write(AuditOutputFormat::Json, &mut out).unwrap(),
            ExitCode::from(130)
        );
        let body: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(body["outcome"], "cancelled");
        assert_eq!(body["stages"][7]["reason"], "cancelled");
        assert_eq!(body["stages"][8]["reason"], "prerequisite_failed");
    }

    #[test]
    fn cancellation_during_report_publication_blocks_success_exit() {
        struct CancelOnFlush<'a>(&'a Budget);
        impl Write for CancelOnFlush<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.cancelled.store(true, Ordering::SeqCst);
                Ok(())
            }
        }
        let budget = Budget::new(false).unwrap();
        assert_eq!(
            Report::new(&args())
                .publish(
                    AuditOutputFormat::Json,
                    &mut CancelOnFlush(&budget),
                    &budget
                )
                .unwrap(),
            ExitCode::from(130)
        );
    }

    #[test]
    fn candidate_manifest_search_observes_the_entry_budget() {
        let temp = ScratchDir::create("barbican-compare-tree", false).unwrap();
        fs::write(temp.path().join("Cargo.toml"), "[workspace]\nmembers=[]\n").unwrap();
        fs::create_dir(temp.path().join("crates")).unwrap();
        for name in ["one", "two"] {
            fs::write(temp.path().join("crates").join(name), "").unwrap();
        }
        let budget = Budget::with_entry_limit(1).unwrap();
        assert!(
            matches!(Inputs::candidate(temp.path(),&budget),Err(detail) if detail.contains("entry count"))
        );
    }

    #[test]
    fn tool_bundle_requires_declared_bytes_in_both_policy_trees() {
        let scratch = ScratchDir::create("barbican-compare-tool-bundle", false).unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let policy = root.join("approved");
        let candidate = root.join("candidate");
        let bundle = b"inert tool admission bundle";
        let checksum = barbican::cargo_tool::sha256(bundle);
        for dir in [&policy, &candidate] {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("reviewed-targets.toml"), format!(
                "[[rust.tools]]\nsubject_id='cargo-tool:subject:v1:{DIGEST}'\nrecord='bundle.json'\nrecord_sha256='{checksum}'\n"
            )).unwrap();
        }
        let budget = Budget::new(false).unwrap();
        let digest = || policy::policy_digest(&policy, &candidate, true, &budget);
        assert!(
            matches!(digest(), Err(policy::PolicyError::Unavailable(detail)) if detail.contains("missing protected policy record: bundle.json"))
        );
        for dir in [&policy, &candidate] {
            fs::write(dir.join("bundle.json"), bundle).unwrap();
        }
        digest().unwrap();
        fs::write(candidate.join("bundle.json"), "revised").unwrap();
        assert!(
            matches!(digest(), Err(policy::PolicyError::Mismatch(path)) if path == "bundle.json")
        );
        fs::write(policy.join("bundle.json"), "revised").unwrap();
        assert!(
            matches!(digest(), Err(policy::PolicyError::Unavailable(detail)) if detail.contains("tool admission bundle digest differs"))
        );
    }

    #[test]
    fn tool_ioc_grants_bind_the_underlying_review_bytes_on_every_capture() {
        use barbican::ioc;
        let scratch = ScratchDir::create("barbican-compare-tool-ioc", false).unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let policy = root.join("approved");
        let candidate = root.join("candidate");
        let source = ioc::Source {
            name: "fixture".into(),
            version: "1.0.0".into(),
            origin: ioc::Origin::CratesIo {
                archive_sha256: ioc::digest(b"fixture archive"),
            },
        };
        let mut scan = ioc::ScanAccumulator::new(source).unwrap();
        let scope = ioc::Scope {
            build_script_paths: std::collections::BTreeSet::from(["build.rs".into()]),
            ..Default::default()
        };
        scan.scan_file(
            "build.rs",
            b"// Example documentation mentions Command::new(",
            &scope,
            &mut ioc::ScanBudget::default(),
        )
        .unwrap();
        let inspection = scan.finish(None);
        let mut record = ioc::parse_review(&ioc::scaffold_review(&inspection).unwrap()).unwrap();
        record.reviewer = "Fixture reviewer".into();
        record.reviewed_at_utc = Some(100);
        record.conclusion = ioc::Conclusion::FalsePositive;
        record.rationale = "The inert comment documents a method name.".into();
        let review = ioc::render_review(&record).unwrap();
        let grant = json!({
            "record_kind":"ioc", "schema_version":1,
            "subject_id":{"kind":"subject","schema_version":1,"sha256":DIGEST},
            "policy_sha256": DIGEST, "record":"review.md", "record_sha256":ioc::digest(review.as_bytes())
        });
        for dir in [&policy, &candidate] {
            fs::create_dir(dir).unwrap();
            fs::write(
                dir.join("barbican.toml"),
                "[tools]\nadmission_scope='fixture'\nexception_records=['grant.json']\n",
            )
            .unwrap();
            fs::write(dir.join("grant.json"), grant.to_string()).unwrap();
            fs::write(dir.join("review.md"), &review).unwrap();
        }
        let budget = Budget::new(false).unwrap();
        let digest = || policy::policy_digest(&policy, &candidate, true, &budget);
        let original = digest().unwrap();
        fs::write(candidate.join("review.md"), "different bytes").unwrap();
        assert!(
            matches!(digest(), Err(policy::PolicyError::Mismatch(path)) if path == "review.md")
        );
        for dir in [&policy, &candidate] {
            fs::remove_file(dir.join("review.md")).unwrap();
        }
        assert!(
            matches!(digest(), Err(policy::PolicyError::Unavailable(detail)) if detail.contains("review.md"))
        );
        let revised = format!("{review}\nAdditional fixture reviewer context.");
        let mut revised_grant = grant;
        revised_grant["record_sha256"] = json!(ioc::digest(revised.as_bytes()));
        for dir in [&policy, &candidate] {
            fs::write(dir.join("review.md"), &revised).unwrap();
            fs::write(dir.join("grant.json"), revised_grant.to_string()).unwrap();
        }
        assert_ne!(digest().unwrap(), original);
    }

    #[test]
    fn policy_compares_referenced_review_bytes_and_optional_presence() {
        let temp = ScratchDir::create("barbican-compare-policy", false).unwrap();
        let root = temp.path().canonicalize().unwrap();
        let policy = root.join("policy");
        let candidate = root.join("candidate");
        let record = "docs/approved.md";
        for dir in [&policy, &candidate] {
            fs::create_dir_all(dir.join("docs")).unwrap();
            fs::write(dir.join("reviewed-targets.toml"),format!("[[rust.families]]\nname='example'\nreview_record='{record}'\n[rust.families.resolved]\nexample='1.0.0'")).unwrap();
            fs::write(dir.join(record), "reviewed").unwrap();
        }
        let budget = Budget::new(false).unwrap();
        policy::policy_digest(&policy, &candidate, true, &budget).unwrap();
        fs::write(policy.join("barbican-version"), "0.47.1\n").unwrap();
        assert!(policy::policy_digest(&policy, &candidate, false, &budget).is_ok());
        assert!(
            matches!(policy::policy_digest(&policy,&candidate,true,&budget),Err(policy::PolicyError::Mismatch(p)) if p=="barbican-version")
        );
        fs::remove_file(policy.join("barbican-version")).unwrap();
        fs::write(candidate.join(record), "different").unwrap();
        assert!(
            matches!(policy::policy_digest(&policy,&candidate,true,&budget),Err(policy::PolicyError::Mismatch(p)) if p == record)
        );
        fs::write(candidate.join(record), "reviewed").unwrap();
        fs::write(candidate.join("deny.toml"), "").unwrap();
        assert!(
            matches!(policy::policy_digest(&policy,&candidate,true,&budget),Err(policy::PolicyError::Mismatch(p)) if p == "deny.toml")
        );
        assert!(policy::external_policy_root(&candidate, &candidate).is_err());
        let alias = candidate.join("select-policy");
        std::os::unix::fs::symlink(&policy, &alias).unwrap();
        assert!(policy::external_policy_root(&alias, &candidate).is_err());
        let alias = root.join("external-alias");
        std::os::unix::fs::symlink(&policy, &alias).unwrap();
        assert!(policy::external_policy_root(&alias, &candidate).is_err());
    }
}
