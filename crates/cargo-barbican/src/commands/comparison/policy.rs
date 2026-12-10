use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use barbican::{Sha256Digest, cargo_tool::sha256};
use serde_json::json;

use super::report::{Failure, Report, Status};
use crate::cli::{Cli, CompareArgs};
use crate::commands::{
    audit, load_config, read_optional_text_no_symlink, self_management, toolchain,
};
use crate::controlled_process::{Budget, Executable, err, protected_ancestors};
use crate::crates_io_http::DEFAULT_CRATES_IO_BASE_URL;
use crate::verified_source::read_optional;

type Result<T> = std::result::Result<T, String>;

fn protected_selector(path: &Path, candidate: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.starts_with(candidate)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err("select a physical absolute protected path outside the candidate".into());
    }
    protected_ancestors(path)
        .map_err(|e| format!("protected selection requires a physical path without aliases: {e}"))
}

fn check_ioc_stores(cli: &Cli, candidate: &Path, policy: &Path) -> Result<()> {
    let (data, cache) = crate::intake_store::Stores::paths(
        candidate,
        cli.data_dir.as_deref(),
        cli.cache_dir.as_deref(),
    )?;
    if data.starts_with(&cache) || cache.starts_with(&data) {
        return Err("IOC cache and data directories must be disjoint".into());
    }
    for path in [&data, &cache] {
        if !path.is_absolute()
            || path.components().any(|c| matches!(c, Component::ParentDir))
            || [candidate, policy]
                .iter()
                .any(|other| path.starts_with(other) || other.starts_with(path))
        {
            return Err(
                "IOC data and cache must be outside both candidate and policy roots".into(),
            );
        }
        // The IOC owner may create a missing private store. Bind its nearest existing parent before that effect.
        for parent in path.ancestors() {
            match std::fs::symlink_metadata(parent) {
                Ok(_) => {
                    protected_selector(parent, candidate)?;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(err(e)),
            }
        }
    }
    Ok(())
}

pub(super) fn external_policy_root(path: &Path, candidate: &Path) -> Result<PathBuf> {
    protected_selector(path, candidate)?;
    let root = path.canonicalize().map_err(err)?;
    if !root.is_dir() || root.starts_with(candidate) || candidate.starts_with(&root) {
        return Err("policy and candidate must be disjoint directories".into());
    }
    Ok(root)
}

#[derive(Debug)]
pub(super) enum PolicyError {
    Mismatch(String),
    Unavailable(String),
}
impl From<String> for PolicyError {
    fn from(value: String) -> Self {
        Self::Unavailable(value)
    }
}

pub(super) fn policy_digest(
    root: &Path,
    candidate: &Path,
    use_repo_pin: bool,
    budget: &Budget,
) -> std::result::Result<Sha256Digest, PolicyError> {
    let mut facts = BTreeMap::new();
    let mut capture = |relative: &str| {
        budget.check()?;
        let path = Path::new(relative);
        let expected = read_optional(root, path, budget)?;
        if let Some(bytes) = &expected {
            budget.materialise(bytes.len() as u64)?;
            protected_ancestors(&root.join(path))?;
            if std::fs::symlink_metadata(root.join(path))
                .map_err(err)?
                .nlink()
                != 1
            {
                return Err(PolicyError::Unavailable(format!(
                    "protected policy file has multiple links: {relative}"
                )));
            }
        }
        if read_optional(candidate, path, budget)? != expected {
            return Err(PolicyError::Mismatch(relative.to_owned()));
        }
        facts.insert(relative.to_owned(), expected.as_deref().map(sha256));
        Ok(expected)
    };
    for path in [
        "rust-toolchain.toml",
        "rust-toolchain",
        "deny.toml",
        ".cargo/audit.toml",
        ".cargo/config",
        ".cargo/config.toml",
    ] {
        capture(path)?;
    }
    if use_repo_pin {
        capture(self_management::PIN_FILE)?;
    }
    let configuration = capture("barbican.toml")?;
    let declarations = capture("reviewed-targets.toml")?;
    let required = |path: &str, bytes: Option<Vec<u8>>| {
        bytes.ok_or_else(|| {
            PolicyError::Unavailable(format!("missing protected policy record: {path}"))
        })
    };
    if let Some(bytes) = configuration {
        let config =
            barbican::BarbicanConfig::from_toml_str(std::str::from_utf8(&bytes).map_err(err)?)
                .map_err(err)?;
        for path in config.tools.exception_records {
            let bytes = required(&path, capture(&path)?)?;
            crate::tool_intake::decode_exception(&bytes, |path| required(path, capture(path)?))?;
        }
    }
    if let Some(bytes) = declarations {
        let targets =
            barbican::parse_reviewed_targets_toml(std::str::from_utf8(&bytes).map_err(err)?)
                .map_err(err)?;
        let records: BTreeSet<_> = targets
            .rust_families()
            .iter()
            .map(|family| family.review_record())
            .chain(targets.ioc_records().iter().map(|row| row.record.as_str()))
            .collect();
        for path in records {
            capture(path)?;
        }
        for row in targets.rust_tools() {
            let bytes = required(&row.record, capture(&row.record)?)?;
            if sha256(&bytes) != row.record_sha256 {
                return Err(PolicyError::Unavailable(format!(
                    "tool admission bundle digest differs: {}",
                    row.record
                )));
            }
        }
    }
    Ok(sha256(&serde_json::to_vec(&facts).map_err(err)?))
}

pub(super) struct Authority {
    pub root: PathBuf,
    pub release: &'static str,
    pub advisory_directories: Vec<&'static str>,
    digest: Sha256Digest,
    checker: Executable,
    pin: Option<String>,
}

impl Authority {
    pub(super) fn capture(
        cli: &Cli,
        args: &CompareArgs,
        root: &Path,
        origin: &Path,
        budget: &Budget,
        report: &mut Report,
    ) -> std::result::Result<Self, Failure> {
        let policy_error =
            |e: String| Failure::new("policy", Status::Unavailable, "policy_unavailable", e);
        if !matches!(
            crate::commands::crates_io_base_url().as_deref(),
            Ok(DEFAULT_CRATES_IO_BASE_URL)
        ) {
            return Err(Failure::new(
                "policy",
                Status::Unavailable,
                "registry_not_qualified",
                "comparison requires the standard crates.io API",
            ));
        }
        let policy = external_policy_root(&args.policy_dir, origin).map_err(policy_error)?;
        external_policy_root(&policy, root).map_err(policy_error)?;
        if args.ioc {
            check_ioc_stores(cli, origin, &policy).map_err(policy_error)?;
            if root != origin {
                check_ioc_stores(cli, root, &policy).map_err(policy_error)?;
            }
        }
        let policy_digest =
            policy_digest(&policy, root, cli.approved_barbican_pin.is_none(), budget).map_err(
                |e| match e {
                    PolicyError::Mismatch(path) => Failure::new(
                        "policy",
                        Status::Rejected,
                        "policy_mismatch",
                        format!("protected input differs: {path}"),
                    ),
                    PolicyError::Unavailable(detail) => policy_error(detail),
                },
            )?;
        report.policy = json!({"source":"external_policy_directory", "sha256":policy_digest});
        let config = load_config(&policy).map_err(|e| policy_error(err(e)))?;
        if config.toolchain.require_admission {
            return Err(Failure::new(
                "policy",
                Status::Unavailable,
                "installed_admission_unqualified",
                "comparison cannot establish required compiler admission",
            ));
        }
        let deny = read_optional_text_no_symlink(&policy, Path::new("deny.toml"))
            .map_err(|e| policy_error(err(e)))?;
        let audit_policy =
            audit::prepare_explicit_audit_policy(&config, deny.as_deref()).map_err(policy_error)?;
        if audit_policy.uses_cargo_audit() && args.cargo_audit.is_none() {
            return Err(Failure::new(
                "policy",
                Status::Unavailable,
                "required_scanner_missing",
                "protected policy requires an explicit --cargo-audit executable",
            ));
        }
        if audit_policy.uses_cargo_audit()
            && read_optional(&policy, Path::new(".cargo/audit.toml"), budget)
                .map_err(policy_error)?
                .is_some()
        {
            return Err(Failure::new(
                "policy",
                Status::Unavailable,
                "scanner_config_unqualified",
                "the controlled cargo-audit route requires an absent repository .cargo/audit.toml",
            ));
        }
        let (pin, source) = if let Some(path) = &cli.approved_barbican_pin {
            protected_selector(path, origin).map_err(policy_error)?;
            protected_selector(path, root).map_err(policy_error)?;
            (
                Some(self_management::approved_pin(path, root).map_err(|e| policy_error(err(e)))?),
                "external_pin",
            )
        } else {
            (
                self_management::read_pin(&policy.join(self_management::PIN_FILE))
                    .map_err(|e| policy_error(err(e)))?,
                "external_policy_directory",
            )
        };
        let checker = Executable::capture(
            &std::env::current_exe().map_err(|e| policy_error(err(e)))?,
            budget,
        )
        .map_err(policy_error)?;
        if checker.path.starts_with(origin) || checker.path.starts_with(root) {
            return Err(Failure::new(
                "policy",
                Status::Rejected,
                "candidate_checker",
                "start the verified checker from outside the candidate",
            ));
        }
        report.checker["sha256"] = json!(checker.sha256);
        report.checker["configured_version"] = json!(pin);
        if pin.is_some() {
            report.checker["pin_source"] = json!(source);
        }
        if pin
            .as_deref()
            .is_some_and(|version| version != env!("CARGO_PKG_VERSION"))
        {
            return Err(Failure::new(
                "policy",
                Status::Rejected,
                "checker_pin_mismatch",
                "running checker version differs from the approved pin",
            ));
        }
        use crate::controlled_process::{NATIVE_EVALUATOR_VERSIONS_HINT, native_release};
        let release = match toolchain::inspect_toolchain_pin(&policy) {
            toolchain::ToolchainPinState::Valid(channel) => native_release(channel.as_str()),
            _ => Err(NATIVE_EVALUATOR_VERSIONS_HINT.into()),
        }
        .map_err(|detail| {
            Failure::new(
                "policy",
                Status::Unavailable,
                "toolchain_pin_unqualified",
                format!("Protected comparison needs an eligible exact channel in the approved rust-toolchain.toml and matching trusted executables selected with --toolchain-bin. {detail}"),
            )
        })?
        .release;
        let mut advisory_directories = Vec::new();
        if audit_policy
            .checks
            .contains(&barbican::CargoDenyCheck::Advisories)
        {
            advisory_directories.push("advisory-dbs");
        }
        if audit_policy.uses_cargo_audit() {
            advisory_directories.push("advisory-db");
        }
        Ok(Self {
            release,
            root: policy,
            advisory_directories,
            digest: policy_digest,
            checker,
            pin,
        })
    }

    pub fn recheck(&self, cli: &Cli, candidate: &Path, budget: &Budget) -> Result<()> {
        if policy_digest(
            &self.root,
            candidate,
            cli.approved_barbican_pin.is_none(),
            budget,
        )
        .map_err(|_| "protected policy no longer corresponds")?
            != self.digest
        {
            return Err("protected policy changed".into());
        }
        if let Some(path) = &cli.approved_barbican_pin {
            protected_selector(path, candidate)?;
            if Some(self_management::approved_pin(path, candidate).map_err(err)?) != self.pin {
                return Err("approved checker pin changed".into());
            }
        }
        self.checker.recheck(budget)
    }
}
