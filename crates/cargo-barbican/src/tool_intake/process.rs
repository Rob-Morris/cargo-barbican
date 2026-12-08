pub(crate) use crate::controlled_process::*;
use barbican::Sha256Digest;
use barbican::cargo_tool::{BuildEvaluator, OriginPolicy};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[derive(Debug, Clone)]
pub(crate) struct Evaluator {
    pub inspector: Executable,
    pub cargo: Executable,
    pub rustc: Executable,
    pub deny: Executable,
    pub audit: Option<Executable>,
    pub host: String,
    pub cargo_version: String,
    pub rustc_version: String,
}
impl Evaluator {
    #[cfg(test)]
    pub fn capture(
        cargo: Option<&Path>,
        rustc: Option<&Path>,
        scratch: &Path,
        budget: &Budget,
        uses_audit: bool,
    ) -> Result<Self> {
        Self::capture_bound(cargo, rustc, scratch, budget, uses_audit, None)
    }

    pub fn capture_bound(
        cargo: Option<&Path>,
        rustc: Option<&Path>,
        scratch: &Path,
        budget: &Budget,
        uses_audit: bool,
        approved: Option<(&BuildEvaluator, &OriginPolicy)>,
    ) -> Result<Self> {
        let uses_default = cargo.is_none() || rustc.is_none();
        let host = native_host()?;
        let toolchain = match std::env::var_os("RUSTUP_HOME") {
            Some(value) => PathBuf::from(value),
            None => absolute_home()?.join(".rustup"),
        }
        .join("toolchains")
        .join(format!("1.95.0-{host}"));
        let capture = |selected: Option<&Path>, program: &str| {
            let default = toolchain.join("bin").join(program);
            capture_native_evaluator(selected.unwrap_or(&default), budget).map_err(|e| {
                format!("trusted {program} unavailable: {e}; supply --cargo /absolute/already-installed/cargo and --rustc /absolute/already-installed/rustc")
            })
        };
        let cargo = capture(cargo, "cargo")?;
        let rustc = capture(rustc, "rustc")?;
        if let Some((approved, _)) = approved
            && (cargo.sha256 != approved.cargo.sha256 || rustc.sha256 != approved.rustc.sha256)
        {
            return Err(
                "physical Cargo or rustc bytes differ from the approved review subject".into(),
            );
        }
        let inspector = Executable::capture(&std::env::current_exe().map_err(err)?, budget)?;
        let deny = capture_native_evaluator(&lookup_trusted("cargo-deny")?, budget)?;
        let audit = if uses_audit {
            Some(capture_native_evaluator(
                &lookup_trusted("cargo-audit")?,
                budget,
            )?)
        } else {
            None
        };
        if let Some((_, policy)) = approved
            && policy_digests(&inspector, &cargo, &rustc, &deny, audit.as_ref())
                != policy.evaluator_sha256
        {
            return Err(
                "origin policy or trusted scanners changed; fresh assessment required".into(),
            );
        }
        let environment = base_environment(scratch, scratch, &rustc.path);
        let cargo_version = evaluator_version(&cargo, &["-vV"], scratch, &environment, budget)?;
        let rustc_version = evaluator_version(&rustc, &["-vV"], scratch, &environment, budget)?;
        qualify_pair(&cargo_version, &rustc_version, &host, uses_default)?;
        let deny_version = evaluator_version(&deny, &["--version"], scratch, &environment, budget)?;
        if deny_version.split_whitespace().take(2).collect::<Vec<_>>() != ["cargo-deny", "0.19.6"] {
            return Err("unqualified cargo-deny; trusted 0.19.6 required".into());
        }
        if let Some(audit) = &audit {
            let audit_version =
                evaluator_version(audit, &["--version"], scratch, &environment, budget)?;
            if audit_version.split_whitespace().take(2).collect::<Vec<_>>()
                != ["cargo-audit", "0.22.1"]
            {
                return Err("unqualified cargo-audit; trusted 0.22.1 required".into());
            }
        }
        let evaluator = Self {
            inspector,
            cargo,
            rustc,
            deny,
            audit,
            host,
            cargo_version,
            rustc_version,
        };
        if let Some((approved, _)) = approved
            && super::graph::build_evaluator(&evaluator)? != *approved
        {
            return Err("current evaluator differs from the approved review subject".into());
        }
        Ok(evaluator)
    }
    pub fn recheck(&self, budget: &Budget) -> Result<()> {
        for executable in [&self.inspector, &self.cargo, &self.rustc, &self.deny]
            .into_iter()
            .chain(self.audit.iter())
        {
            executable.recheck(budget)?;
        }
        Ok(())
    }
}
pub(super) fn policy_digests(
    inspector: &Executable,
    cargo: &Executable,
    rustc: &Executable,
    deny: &Executable,
    audit: Option<&Executable>,
) -> BTreeSet<Sha256Digest> {
    [inspector, cargo, rustc, deny]
        .into_iter()
        .chain(audit)
        .map(|executable| executable.sha256.clone())
        .collect()
}

fn qualify_pair(
    cargo_version: &str,
    rustc_version: &str,
    host: &str,
    uses_default: bool,
) -> Result<()> {
    let cargo_row = qualify_native_version(cargo_version, "cargo", host)?;
    let rustc_row = qualify_native_version(rustc_version, "rustc", host)?;
    if cargo_row.release != rustc_row.release {
        return Err(format!(
            "Cargo {} and rustc {} must match one eligible release. Select a matching trusted pair with --cargo and --rustc. {NATIVE_EVALUATOR_VERSIONS_HINT}",
            cargo_row.release, rustc_row.release
        ));
    }
    if uses_default && cargo_row.release != "1.95.0" {
        return Err(format!(
            "Rust {} requires explicit --cargo and --rustc paths for the matching trusted pair.",
            cargo_row.release
        ));
    }
    Ok(())
}
fn lookup_trusted(name: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").ok_or("PATH unavailable for trusted scanner discovery")?;
    for directory in std::env::split_paths(&path) {
        if !directory.is_absolute() {
            return Err("trusted scanner PATH contains empty or relative directory".into());
        }
        let candidate = directory.join(name);
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "trusted {name} unavailable; provision the evaluator separately before tool review"
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::Ordering;
    #[test]
    fn explicit_qualified_pairs_and_legacy_defaults_are_distinct() {
        let host = "x86_64-unknown-linux-gnu";
        let cargo = format!(
            "cargo 1.97.1 (c980f4866)\nrelease: 1.97.1\ncommit-hash: c980f4866141969fab6254a680546a277789d6f0\nhost: {host}"
        );
        let rustc = format!(
            "rustc 1.97.1 (8bab26f4f)\nrelease: 1.97.1\ncommit-hash: 8bab26f4f68e0e26f0bb7960be334d5b520ea452\nhost: {host}"
        );
        assert!(qualify_pair(&cargo, &rustc, host, false).is_ok());
        assert!(qualify_pair(&cargo, &rustc, host, true).is_err());
        let legacy = rustc.replace("1.97.1", "1.95.0").replace(
            "8bab26f4f68e0e26f0bb7960be334d5b520ea452",
            "59807616e1fa2540724bfbac14d7976d7e4a3860",
        );
        assert!(qualify_pair(&cargo, &legacy, host, false).is_err());
        for wrong in [
            rustc.replace("1.97.1", "1.97.0"),
            rustc.replace("release: 1.97.1", "release: 1.95.0"),
            rustc.replace("452", "453"),
            rustc.replace(host, "aarch64-apple-darwin"),
            format!("{rustc}\nrelease: 1.97.1"),
        ] {
            assert!(qualify_pair(&cargo, &wrong, host, false).is_err());
        }
    }

    #[test]
    fn stored_selection_rejects_unapproved_native_bytes_before_probing() {
        use barbican::cargo_tool::{BuildEvaluator, ExecutableIdentity, sha256};
        let stage = super::super::source::Stage::new().unwrap();
        let physical = stage.root.join("inert-evaluator");
        fs::write(&physical, b"\x7fELFauthored inert header, cannot execute").unwrap();
        fs::set_permissions(&physical, fs::Permissions::from_mode(0o700)).unwrap();
        let identity = ExecutableIdentity {
            sha256: sha256(b"approved executable"),
            version: "1.95.0".into(),
            commit: "a".repeat(40),
            host: native_host().unwrap(),
        };
        let approved = BuildEvaluator {
            cargo: identity.clone(),
            rustc: identity,
            qualification_sha256: sha256(b"approved tuple"),
        };
        let policy = OriginPolicy {
            schema_version: 1,
            scope: barbican::cargo_tool::PolicyScope::Standalone,
            policy_sha256: sha256(b"fixture policy"),
            required_checks: BTreeSet::from(["cargo-deny".into()]),
            evaluator_sha256: BTreeSet::from([sha256(b"approved scanner")]),
            tool_exceptions: BTreeSet::new(),
            ioc_exceptions: BTreeSet::new(),
        };
        let error = Evaluator::capture_bound(
            Some(&physical),
            Some(&physical),
            &stage.root,
            &Budget::new(false).unwrap(),
            false,
            Some((&approved, &policy)),
        )
        .unwrap_err();
        assert!(
            error.contains("bytes differ from the approved review subject"),
            "{error}"
        );
    }
    #[test]
    fn aggregate_materialisation_budget_is_not_per_package() {
        let budget = Budget::new(false).unwrap();
        for _ in 0..8 {
            budget.materialise(FILE_LIMIT).unwrap();
        }
        assert!(budget.materialise(1).is_err());
    }
    #[test]
    fn cancellation_applies_to_native_and_collection_budgets() {
        let collection = Budget::new(false).unwrap();
        let native = Budget::native(collection.cancelled.clone());
        collection.cancelled.store(true, Ordering::SeqCst);
        assert!(collection.check().is_err());
        assert!(native.check().is_err());
    }
    #[test]
    fn controlled_child_environment_omits_wrappers_and_aliases() {
        let environment = base_environment(
            Path::new("/home/private"),
            Path::new("/cache/private"),
            Path::new("/trusted/rustc"),
        );
        assert!(!environment.contains_key(OsStr::new("RUSTC_WRAPPER")));
        assert!(!environment.contains_key(OsStr::new("CARGO_ALIAS_INSTALL")));
        assert_eq!(
            environment.get(OsStr::new("RUSTC")).unwrap(),
            "/trusted/rustc"
        );
    }
    #[test]
    fn captured_evaluator_copy_mutation_is_rejected_with_native_budget() {
        use std::os::unix::fs::PermissionsExt;
        let stage = super::super::source::Stage::new().unwrap();
        let path = stage.root.join("trusted-owned-fixture");
        fs::write(&path, b"authored inert executable bytes").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let collection = Budget::new(false).unwrap();
        let executable = Executable::capture(&path, &collection).unwrap();
        let native = Budget::native(collection.cancelled.clone());
        executable.recheck(&native).unwrap();
        fs::write(&path, b"changed after native build").unwrap();
        assert!(executable.recheck(&native).is_err());
    }
    #[test]
    fn evaluator_refuses_script_compiler_before_any_version_probe() {
        let stage = super::super::source::Stage::new().unwrap();
        let wrapper = stage.root.join("cargo-wrapper");
        fs::write(&wrapper, b"#!/bin/sh\nprintf executed > wrapper-probed\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let budget = Budget::new(false).unwrap();
        let failure =
            Evaluator::capture(Some(&wrapper), None, &stage.root, &budget, false).unwrap_err();
        assert!(failure.contains("unqualified shim"), "{failure}");
        assert!(!stage.root.join("wrapper-probed").exists());
    }
    #[test]
    fn evaluator_refuses_symlink_to_native_program_before_version_discovery() {
        let stage = super::super::source::Stage::new().unwrap();
        let proxy = stage.root.join("cargo-proxy");
        std::os::unix::fs::symlink("/bin/sh", &proxy).unwrap();
        let budget = Budget::new(false).unwrap();
        let failure =
            Evaluator::capture(Some(&proxy), None, &stage.root, &budget, false).unwrap_err();
        assert!(
            failure.contains("cannot be a symlink or rustup proxy"),
            "{failure}"
        );
        assert!(!stage.root.join("wrapper-probed").exists());
    }
}
