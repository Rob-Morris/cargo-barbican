use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::Ordering;

use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::{AuditOutputFormat, CompareArgs};
use crate::commands::{CheckOutcome, CommandError, escape_diagnostic_for_terminal};
use crate::controlled_process::Budget;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Passed,
    Rejected,
    Unavailable,
    Error,
    Cancelled,
    Skipped,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Rejected => "rejected",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Stage {
    id: &'static str,
    status: Status,
    reason: &'static str,
}

#[derive(Serialize)]
pub(super) struct Report {
    schema_version: u8,
    operation: &'static str,
    outcome: Status,
    stages: Vec<Stage>,
    pub baseline: Value,
    pub candidate: Value,
    pub policy: Value,
    pub checker: Value,
    pub evaluator: Value,
    pub coverage: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<Preview>,
}

#[derive(Serialize)]
pub(super) struct Preview {
    pub requested: String,
    pub selected_from: Option<String>,
    pub lockfile_changed: Option<bool>,
    pub lockfile_diff: Option<String>,
}

#[derive(Debug)]
pub(super) struct Failure {
    pub id: &'static str,
    pub status: Status,
    pub reason: &'static str,
    pub detail: String,
}
impl Failure {
    pub fn new(
        id: &'static str,
        status: Status,
        reason: &'static str,
        detail: impl std::fmt::Display,
    ) -> Self {
        Self {
            id,
            status,
            reason,
            detail: detail.to_string(),
        }
    }
}

impl Report {
    pub fn new(args: &CompareArgs) -> Self {
        let stages = [
            "root",
            "baseline",
            "policy",
            "evaluator",
            "metadata",
            "age",
            "inventory",
            "audit",
            "assess",
            "pins",
            "ioc",
            "custody",
            "verify",
        ]
        .into_iter()
        .map(|id| Stage {
            id,
            status: Status::Skipped,
            reason: match id {
                "ioc" if !args.ioc => "not_requested",
                "verify" => "evidence_only",
                _ => "prerequisite_failed",
            },
        })
        .collect();
        Self {
            schema_version: 1,
            operation: "gatehouse-compare",
            outcome: Status::Passed,
            stages,
            baseline: json!({"requested_commit":super::evaluator::full_object_id(&args.base_ref).then_some(&args.base_ref),"commit":null, "inputs":null}),
            candidate: Value::Null,
            policy: Value::Null,
            checker: json!({"version":env!("CARGO_PKG_VERSION"), "sha256":null, "configured_version":null,"pin_source":null}),
            evaluator: Value::Null,
            preview: None,
            coverage: json!({"metadata":null, "scanner":null, "ioc_requested": args.ioc,
                "registry":"crates.io", "build": "not_performed", "installed_tool_admission":"not_performed", "execution_authorized":false, "assessment":"new_or_changed_locked_identity",
                "advisory_database":{"source":"operator_provisioned_cache","freshness":"not_established"},
                "cargo_cache_source_bytes":"operator_provisioned_not_independently_verified",
                "previously_locked_feature_activation":"not_assessed","mutable_workspace_source":"not_assessed"}),
        }
    }

    pub fn update_preview(args: &CompareArgs, requested: &str) -> Self {
        let mut report = Self::new(args);
        report.operation = "gatehouse-update-preview";
        report.stages.splice(
            4..4,
            ["resolution", "archives"].map(|id| Stage {
                id,
                status: Status::Skipped,
                reason: "prerequisite_failed",
            }),
        );
        report.coverage["cargo_cache_source_bytes"] = json!("not_verified");
        report.preview = Some(Preview {
            requested: requested.to_owned(),
            selected_from: None,
            lockfile_changed: None,
            lockfile_diff: None,
        });
        report
    }
    fn record(&mut self, id: &str, status: Status, reason: &'static str) {
        let stage = self
            .stages
            .iter_mut()
            .find(|s| s.id == id)
            .expect("known comparison stage");
        stage.status = status;
        stage.reason = reason;
        if status == Status::Cancelled
            || (self.outcome == Status::Passed
                && !matches!(status, Status::Passed | Status::Skipped))
        {
            self.outcome = status;
        }
    }
    pub fn has_verdict(&self, id: &str) -> bool {
        self.stages
            .iter()
            .any(|s| s.id == id && matches!(s.status, Status::Passed | Status::Rejected))
    }
    pub fn passed(&mut self, id: &str) {
        self.record(id, Status::Passed, "ok");
    }
    pub fn fail(&mut self, failure: Failure, log: &mut dyn Write) -> Result<(), CommandError> {
        self.record(failure.id, failure.status, failure.reason);
        writeln!(
            log,
            "{}: {}",
            failure.id,
            escape_diagnostic_for_terminal(&failure.detail)
        )
        .map_err(CommandError::Io)
    }
    pub fn check_budget(&self, id: &'static str, budget: &Budget) -> Result<(), Failure> {
        budget.check().map_err(|detail| {
            if budget.cancelled.load(Ordering::SeqCst) {
                Failure::new(id, Status::Cancelled, "cancelled", detail)
            } else {
                Failure::new(id, Status::Unavailable, "budget_exhausted", detail)
            }
        })
    }
    pub fn owner(
        &mut self,
        id: &'static str,
        budget: &Budget,
        log: &mut dyn Write,
        call: impl FnOnce(&mut dyn Write, &mut dyn Write) -> Result<CheckOutcome, CommandError>,
    ) -> Result<(), Failure> {
        self.check_budget(id, budget)?;
        let mut diagnostics = Vec::new();
        let result = call(log, &mut diagnostics);
        self.check_budget(id, budget)?;
        log.write_all(&diagnostics)
            .map_err(|e| Failure::new(id, Status::Error, "output_error", e))?;
        match result {
            Ok(CheckOutcome::Passed) => self.passed(id),
            Ok(CheckOutcome::Rejected) => self.record(id, Status::Rejected, "policy_rejected"),
            Ok(CheckOutcome::Unavailable) => {
                self.record(id, Status::Unavailable, "evidence_unavailable")
            }
            Err(e) => self
                .fail(
                    Failure::new(id, Status::Unavailable, "evidence_unavailable", e),
                    log,
                )
                .map_err(|e| Failure::new(id, Status::Error, "output_error", e))?,
        }
        Ok(())
    }
    pub fn publish(
        self,
        format: AuditOutputFormat,
        out: &mut dyn Write,
        budget: &Budget,
    ) -> Result<ExitCode, CommandError> {
        let exit = self.write(format, out)?;
        out.flush().map_err(CommandError::Io)?;
        Ok(if budget.cancelled.load(Ordering::SeqCst) {
            ExitCode::from(130)
        } else {
            exit
        })
    }
    pub fn write(
        self,
        format: AuditOutputFormat,
        out: &mut dyn Write,
    ) -> Result<ExitCode, CommandError> {
        match format {
            AuditOutputFormat::Json => {
                serde_json::to_writer(&mut *out, &self)
                    .map_err(|e| CommandError::Io(std::io::Error::other(e)))?;
                writeln!(out).map_err(CommandError::Io)?;
            }
            AuditOutputFormat::Text => {
                if let Some(preview) = &self.preview {
                    writeln!(
                        out,
                        "Requested: {}",
                        escape_diagnostic_for_terminal(&preview.requested)
                    )
                    .map_err(CommandError::Io)?;
                    if let Some(commit) = self.baseline["commit"].as_str() {
                        writeln!(out, "Baseline commit: {commit}").map_err(CommandError::Io)?;
                    }
                    if let Some(digest) = self.candidate["lock_sha256"].as_str() {
                        writeln!(out, "Proposed Cargo.lock SHA-256: {digest}")
                            .map_err(CommandError::Io)?;
                    }
                    if let Some(diff) = &preview.lockfile_diff {
                        if diff.is_empty() {
                            writeln!(out, "Cargo.lock would be unchanged.")
                                .map_err(CommandError::Io)?;
                        } else {
                            writeln!(out, "{}", escape_diagnostic_for_terminal(diff))
                                .map_err(CommandError::Io)?;
                        }
                    }
                }
                for stage in &self.stages {
                    writeln!(
                        out,
                        "{}: {} ({})",
                        stage.id,
                        stage.status.label(),
                        stage.reason
                    )
                    .map_err(CommandError::Io)?;
                }
                let label = if self.preview.is_some() {
                    "update-preview"
                } else {
                    "compare"
                };
                writeln!(out, "Gatehouse {label}: {}", self.outcome.label())
                    .map_err(CommandError::Io)?;
            }
        }
        Ok(match self.outcome {
            Status::Passed => ExitCode::SUCCESS,
            Status::Cancelled => ExitCode::from(130),
            _ => ExitCode::FAILURE,
        })
    }
}
