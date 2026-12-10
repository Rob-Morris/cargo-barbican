use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use barbican::{ExactCrateSpec, Lockfile, cargo_tool::sha256};

use super::evaluator::{ExactGit, external_directory, require_physical_selection};
use crate::cli::{CompareArgs, UpdatePreviewArgs};
use crate::commands::scratch_dir::ScratchDir;
use crate::controlled_process::{Budget, Result, err};

pub(super) struct Workspace {
    pub root: PathBuf,
    pub cargo_home: PathBuf,
    pub evaluator: PathBuf,
    _scratch: ScratchDir,
}

impl Workspace {
    pub fn capture(
        origin: &Path,
        git: &ExactGit<'_>,
        commit: &str,
        args: &CompareArgs,
    ) -> Result<Self> {
        // Check operator-selected locations against the real checkout before using them from the copy.
        for path in [&args.toolchain_bin, &args.cargo_home, &args.cargo_deny]
            .into_iter()
            .chain(args.cargo_audit.as_ref())
        {
            require_physical_selection(path, origin)?;
        }
        let parent = Path::new("/tmp").canonicalize().map_err(err)?;
        if parent.starts_with(origin) {
            return Err(
                "update preview requires a temporary directory outside the checkout".into(),
            );
        }
        let scratch =
            ScratchDir::create_in(&parent, "barbican-update-preview", false).map_err(err)?;
        let root = scratch.path().join("workspace");
        let cargo_home = scratch.path().join("cargo-home");
        let evaluator = scratch.path().join("evaluator");
        for directory in [&root, &cargo_home, &evaluator] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(directory)
                .map_err(err)?;
        }
        git.materialise(commit, &root)?;
        Ok(Self {
            root,
            cargo_home,
            evaluator,
            _scratch: scratch,
        })
    }

    pub fn prepare_advisories(
        &self,
        origin: &Path,
        cargo_home: &Path,
        directories: &[&str],
        budget: &Budget,
    ) -> Result<()> {
        // Frozen scanners can take database locks, so give them a private copy too.
        for name in directories {
            let advisory_db = cargo_home.join(name);
            let source = external_directory(&advisory_db, origin).map_err(|detail| {
                format!("supply a Cargo home with a real {name} directory: {detail}")
            })?;
            if source != advisory_db {
                return Err(format!(
                    "supply a Cargo home with a real {name} directory without symlink aliases"
                ));
            }
            copy_advisories(&source, &self.cargo_home.join(name), budget)?;
        }
        Ok(())
    }

    pub fn verify_archives(&self, lock: &Lockfile, budget: &Budget) -> Result<()> {
        let cache = self.cargo_home.join("registry/cache");
        let mut directories = fs::read_dir(&cache).map_err(err)?;
        let registry = directories
            .next()
            .transpose()
            .map_err(err)?
            .ok_or("Cargo did not produce a registry archive cache")?;
        if directories.next().is_some()
            || !registry
                .file_name()
                .to_string_lossy()
                .starts_with("index.crates.io-")
            || !registry.file_type().map_err(err)?.is_dir()
        {
            return Err(
                "expected one physical crates.io archive cache in the private Cargo home".into(),
            );
        }
        for package in lock.packages().iter().filter(|p| p.is_crates_io()) {
            let name = format!("{}-{}.crate", package.name, package.version);
            let path = registry.path().join(name);
            crate::controlled_process::protected_ancestors(&path).map_err(|detail| {
                format!("archive unavailable for {}: {detail}", package.exact_spec())
            })?;
            let bytes = crate::controlled_process::read_bounded(
                &path,
                crate::controlled_process::FILE_LIMIT,
                budget,
            )?;
            budget.materialise(bytes.len() as u64)?;
            if Some(&sha256(&bytes)) != package.checksum() {
                return Err(format!(
                    "archive digest differs from locked checksum for {}",
                    package.exact_spec()
                ));
            }
        }
        Ok(())
    }
}

fn copy_advisories(source: &Path, destination: &Path, budget: &Budget) -> Result<()> {
    fs::create_dir(destination).map_err(err)?;
    let mut directories = vec![PathBuf::new()];
    while let Some(directory) = directories.pop() {
        budget.check()?;
        for entry in fs::read_dir(source.join(&directory)).map_err(err)? {
            let entry = entry.map_err(err)?;
            let relative = directory.join(entry.file_name());
            crate::verified_source::safe_relative(
                relative.to_str().ok_or("advisory data path is not UTF-8")?,
            )?;
            let kind = entry.file_type().map_err(err)?;
            let target = destination.join(&relative);
            if kind.is_dir() {
                budget.materialise(0)?;
                fs::create_dir(target).map_err(err)?;
                directories.push(relative);
            } else if kind.is_file() {
                let modified = entry
                    .metadata()
                    .and_then(|metadata| metadata.modified())
                    .map_err(err)?;
                let bytes = crate::controlled_process::read_bounded(
                    &entry.path(),
                    crate::controlled_process::FILE_LIMIT,
                    budget,
                )?;
                budget.materialise(bytes.len() as u64)?;
                use std::io::Write;
                let mut file = fs::File::create_new(target).map_err(err)?;
                file.write_all(&bytes).map_err(err)?;
                file.set_times(fs::FileTimes::new().set_modified(modified))
                    .map_err(err)?;
            } else {
                return Err("advisory database contains a link or special file".into());
            }
        }
    }
    Ok(())
}

pub(super) fn select(
    lock: &Lockfile,
    args: &UpdatePreviewArgs,
) -> Result<(ExactCrateSpec, ExactCrateSpec)> {
    let requested: ExactCrateSpec = args.dependency.parse().map_err(err)?;
    let previous = args
        .from
        .as_ref()
        .map(|version| ExactCrateSpec::from_parts(requested.crate_name(), version))
        .transpose()
        .map_err(err)?;
    let mut matches = lock.packages().iter().filter(|package| {
        package.is_crates_io()
            && package.name == requested.crate_name()
            && previous
                .as_ref()
                .is_none_or(|spec| package.exact_spec() == spec)
    });
    let current = matches.next().ok_or_else(|| {
        format!(
            "{} is not an existing locked crates.io package matching the request",
            requested.crate_name()
        )
    })?;
    if matches.next().is_some() {
        return Err(format!(
            "{} has several locked versions; select the current version with --from",
            requested.crate_name()
        ));
    }
    Ok((current.exact_spec().clone(), requested))
}

pub(super) fn check_resolution(
    lock: &Lockfile,
    current: &ExactCrateSpec,
    requested: &ExactCrateSpec,
) -> Result<()> {
    let selected = |spec: &ExactCrateSpec| {
        lock.packages()
            .iter()
            .any(|p| p.is_crates_io() && p.exact_spec() == spec)
    };
    if !selected(requested) || (current != requested && selected(current)) {
        return Err(format!(
            "Cargo did not unambiguously move {current} to {requested}; the selected package was not replaced"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn every_locked_registry_archive_must_be_present_and_match() {
        let scratch = ScratchDir::create_in(
            &Path::new("/tmp").canonicalize().unwrap(),
            "barbican-preview-test",
            false,
        )
        .unwrap();
        let root = scratch.path().to_owned();
        let workspace = Workspace {
            root: root.clone(),
            cargo_home: root.clone(),
            evaluator: root.clone(),
            _scratch: scratch,
        };
        let cache = root.join("registry/cache/index.crates.io-fixture");
        fs::create_dir_all(&cache).unwrap();
        let locked = barbican::parse_lockfile(&format!(
            "version = 4\n[[package]]\nname = \"fixture\"\nversion = \"1.0.0\"\nsource = \"{}\"\nchecksum = \"{}\"\n",
            barbican::CRATES_IO_SOURCE, sha256(b"archive bytes")
        )).unwrap();
        let budget = Budget::new(false).unwrap();
        assert!(
            workspace
                .verify_archives(&locked, &budget)
                .unwrap_err()
                .contains("archive unavailable for fixture@1.0.0")
        );
        let archive = cache.join("fixture-1.0.0.crate");
        fs::write(&archive, b"different archive").unwrap();
        assert!(
            workspace
                .verify_archives(&locked, &budget)
                .unwrap_err()
                .contains("archive digest differs")
        );
        fs::write(&archive, b"archive bytes").unwrap();
        workspace.verify_archives(&locked, &budget).unwrap();
        budget.cancelled.store(true, Ordering::SeqCst);
        assert!(
            workspace
                .verify_archives(&locked, &budget)
                .unwrap_err()
                .contains("cancelled")
        );
    }
}
