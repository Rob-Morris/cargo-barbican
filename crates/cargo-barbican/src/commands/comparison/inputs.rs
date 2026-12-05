use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use barbican::{CargoManifestDependency, Lockfile, Sha256Digest, cargo_tool::sha256};
use serde::Serialize;

use super::evaluator::ExactGit;
use crate::commands::{
    loaders::parse_manifest_dependency_text, workspace::workspace_manifest_paths_checked,
};
use crate::controlled_process::{Budget, err};
use crate::verified_source::read_optional;

type Result<T> = std::result::Result<T, String>;

pub(super) struct Inputs {
    pub lock: Lockfile,
    pub manifests: Vec<CargoManifestDependency>,
    pub identity: Identity,
    pub texts: Vec<(String, String)>,
    pub paths: BTreeSet<PathBuf>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub lock_sha256: Sha256Digest,
    pub manifests_sha256: Sha256Digest,
    pub manifest_count: usize,
}

impl Inputs {
    pub fn candidate(root: &Path, budget: &Budget) -> Result<Self> {
        let manifest = read_optional(root, Path::new("Cargo.toml"), budget)?
            .ok_or("candidate manifest missing")?;
        let paths = workspace_manifest_paths_checked(
            root,
            std::str::from_utf8(&manifest).map_err(err)?,
            &mut |_, depth| {
                if depth > 128 {
                    return Err(std::io::Error::other(
                        "workspace manifest traversal exceeds depth limit",
                    ));
                }
                budget.materialise(0).map_err(std::io::Error::other)
            },
        )
        .map_err(err)?;
        Self::read(paths.into_iter().collect(), |path| {
            let bytes = read_optional(root, path, budget)?;
            if let Some(bytes) = &bytes {
                budget.materialise(bytes.len() as u64)?;
            }
            Ok(bytes)
        })
    }

    pub fn base(git: &ExactGit<'_>, commit: &str) -> Result<Self> {
        let root = git
            .file(commit, Path::new("Cargo.toml"))?
            .ok_or("missing required baseline Cargo.toml")?;
        let (mut paths, search_roots) = crate::commands::workspace::workspace_manifest_selection(
            std::str::from_utf8(&root).map_err(err)?,
        )
        .map_err(err)?;
        paths.extend(git.manifest_paths(commit, &search_roots)?);
        Self::read(paths, |path| git.file(commit, path))
    }

    fn read(
        paths: BTreeSet<PathBuf>,
        mut read: impl FnMut(&Path) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        let lock_bytes = read(Path::new("Cargo.lock"))?.ok_or("missing required Cargo.lock")?;
        let lock = barbican::parse_lockfile(std::str::from_utf8(&lock_bytes).map_err(err)?)
            .map_err(err)?;
        if lock.packages().is_empty()
            || lock
                .packages()
                .iter()
                .any(|p| p.is_crates_io() && p.checksum().is_none())
        {
            return Err(
                "comparison requires a nonempty lockfile and exact registry checksums".into(),
            );
        }
        let mut identities = BTreeSet::new();
        if !lock
            .packages()
            .iter()
            .all(|p| identities.insert((&p.name, &p.version, &p.source)))
        {
            return Err("comparison requires unambiguous locked package identities".into());
        }
        let mut manifests = Vec::new();
        let mut texts = Vec::new();
        let mut digests = BTreeMap::new();
        let root = Path::new("Cargo.toml");
        let mut workspace_version = None;
        let mut local_packages = BTreeMap::<(String, String), usize>::new();
        for path in
            std::iter::once(root).chain(paths.iter().map(PathBuf::as_path).filter(|p| *p != root))
        {
            let bytes =
                read(path)?.ok_or_else(|| format!("missing required {}", path.display()))?;
            let name = path.to_str().ok_or("manifest path is not UTF-8")?;
            let text = std::str::from_utf8(&bytes).map_err(err)?;
            if path == root {
                workspace_version =
                    barbican::parse_workspace_package_version(name, text).map_err(err)?;
            }
            if let Some(package) =
                barbican::parse_manifest_package_identity(name, text, workspace_version.as_deref())
                    .map_err(err)?
            {
                *local_packages
                    .entry((package.name().to_owned(), package.version().to_owned()))
                    .or_default() += 1;
            }
            manifests.extend(parse_manifest_dependency_text(name, text).map_err(err)?);
            digests.insert(name, sha256(&bytes));
            texts.push((name.to_owned(), String::from_utf8(bytes).map_err(err)?));
        }
        for package in lock.packages().iter().filter(|p| p.source.is_none()) {
            if local_packages.get(&(package.name.clone(), package.version.clone())) != Some(&1) {
                return Err(format!(
                    "expected one captured manifest for local locked package {}",
                    package.exact_spec()
                ));
            }
        }
        let identity = Identity {
            lock_sha256: sha256(&lock_bytes),
            manifests_sha256: sha256(&serde_json::to_vec(&digests).map_err(err)?),
            manifest_count: digests.len(),
        };
        Ok(Self {
            lock,
            manifests,
            identity,
            texts,
            paths,
        })
    }
}
