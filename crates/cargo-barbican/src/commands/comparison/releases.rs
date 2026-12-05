use crate::commands::{CheckOutcome, CommandError, age_lock, load_release_age_context};
use crate::controlled_process::Budget;
use barbican::{
    CrateRelease, CratesIoClient, CratesIoClientError, ExactCrateSpec, Lockfile, OffsetDateTime,
    added_crates_io_specs, changed_crates_io_checksums,
};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

/// Age and assessment must see the same release observation, including a failed lookup.
pub(super) struct Releases {
    facts: HashMap<ExactCrateSpec, Result<CrateRelease, CratesIoClientError>>,
}
impl Releases {
    pub fn collect(
        mut fetch: impl FnMut(&ExactCrateSpec) -> Result<CrateRelease, CratesIoClientError>,
        lock: &Lockfile,
        base: &Lockfile,
        budget: &Budget,
    ) -> Result<Self, String> {
        let mut facts = HashMap::new();
        for spec in added_crates_io_specs(lock, base).map_err(|e| e.to_string())? {
            budget.check()?;
            let fact = fetch(&spec);
            facts.insert(spec, fact);
        }
        Ok(Self { facts })
    }
    pub fn age(
        &self,
        root: &Path,
        lock: &Lockfile,
        base: &Lockfile,
        commit: &str,
        now: OffsetDateTime,
        log: &mut dyn Write,
        errors: &mut dyn Write,
    ) -> Result<CheckOutcome, CommandError> {
        let (minimum, exceptions) = load_release_age_context(root, None)?;
        let exit = age_lock::recheck_lockfile_age_against_lockfiles(
            lock,
            base,
            "Cargo.lock",
            commit,
            minimum,
            &exceptions,
            self,
            now,
            log,
            errors,
        )?;
        let mut mismatch = false;
        for package in lock.packages().iter().filter(|p| p.is_crates_io()) {
            if let Some(Ok(fact)) = self.facts.get(package.exact_spec())
                && Some(&fact.checksum_sha256_hex) != package.checksum()
            {
                writeln!(
                    errors,
                    "FAIL locked checksum differs from the published release for {}",
                    package.exact_spec()
                )
                .map_err(CommandError::Io)?;
                mismatch = true;
            }
        }
        for drift in changed_crates_io_checksums(lock, base) {
            writeln!(errors, "FAIL locked checksum changed for {}", drift.spec())
                .map_err(CommandError::Io)?;
            mismatch = true;
        }
        Ok(if mismatch {
            CheckOutcome::Rejected
        } else if self.facts.values().any(Result::is_err) {
            CheckOutcome::Unavailable
        } else {
            CheckOutcome::from_policy_exit(exit)
        })
    }
}
impl CratesIoClient for Releases {
    fn fetch_release(&self, spec: &ExactCrateSpec) -> Result<CrateRelease, CratesIoClientError> {
        self.facts
            .get(spec)
            .cloned()
            .unwrap_or(Err(CratesIoClientError::NotSupported))
    }
}
