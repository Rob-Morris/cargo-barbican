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
        Self::candidate_with_scope(root, budget, false)
    }

    pub fn preview(root: &Path, budget: &Budget) -> Result<Self> {
        Self::candidate_with_scope(root, budget, true)
    }

    fn candidate_with_scope(root: &Path, budget: &Budget, preview: bool) -> Result<Self> {
        for ancestor in root.ancestors().skip(1) {
            budget.check()?;
            match std::fs::symlink_metadata(ancestor.join("Cargo.toml")) {
                Ok(_) => return Err("protected comparison requires an isolated checkout with no enclosing Cargo.toml".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(err(error)),
            }
        }
        let manifest = read_optional(root, Path::new("Cargo.toml"), budget)?
            .ok_or("candidate manifest missing")?;
        let paths = workspace_manifest_paths_checked(
            root,
            std::str::from_utf8(&manifest).map_err(err)?,
            false,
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
        Self::read(paths.into_iter().collect(), preview, |path| {
            let bytes = read_optional(root, path, budget)?;
            if let Some(bytes) = &bytes {
                budget.materialise(bytes.len() as u64)?;
            }
            Ok(bytes)
        })
    }

    pub(super) fn recheck_bytes(&self, root: &Path, budget: &Budget) -> Result<()> {
        let lock = read_optional(root, Path::new("Cargo.lock"), budget)?
            .ok_or("candidate lock disappeared")?;
        if sha256(&lock) != self.identity.lock_sha256 {
            return Err("candidate lock changed during comparison".into());
        }
        for (name, text) in &self.texts {
            if read_optional(root, Path::new(name), budget)?.as_deref() != Some(text.as_bytes()) {
                return Err(format!(
                    "candidate manifest {name} changed during comparison"
                ));
            }
        }
        Ok(())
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
        Self::read(paths, false, |path| git.file(commit, path))
    }

    fn read(
        mut paths: BTreeSet<PathBuf>,
        preview: bool,
        mut read: impl FnMut(&Path) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        let lock_bytes = read(Path::new("Cargo.lock"))?.ok_or("missing required Cargo.lock")?;
        let lock = barbican::parse_lockfile(std::str::from_utf8(&lock_bytes).map_err(err)?)
            .map_err(err)?;
        if lock.has_replacements() {
            return Err("Cargo.lock contains unsupported legacy package replacements".into());
        }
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
        for package in lock.packages() {
            if preview && package.source.is_some() && !package.is_crates_io() {
                return Err(format!(
                    "update preview supports only crates.io and in-tree local packages; unsupported source for {}",
                    package.exact_spec()
                ));
            }
            if let Some(source) = &package.source
                && !package.is_crates_io()
                && barbican::GitSourceIdentity::from_locked_source(source).is_err()
            {
                return Err(
                    "comparison supports only crates.io and exact Git lockfile sources".into(),
                );
            }
        }
        let mut identities = BTreeSet::new();
        if !lock
            .packages()
            .iter()
            .all(|p| identities.insert((&p.name, &p.version, &p.source)))
        {
            return Err("comparison requires unambiguous locked package identities".into());
        }
        let ancestors: BTreeSet<_> = paths
            .iter()
            .flat_map(|path| path.ancestors().skip(2))
            .map(|dir| dir.join("Cargo.toml"))
            .collect();
        let mut additional = BTreeMap::new();
        for path in ancestors.difference(&paths) {
            if let Some(bytes) = read(path)? {
                additional.insert(path.clone(), bytes);
            }
        }
        paths.extend(additional.keys().cloned());
        let mut manifests = Vec::new();
        let mut texts = Vec::new();
        let mut digests = BTreeMap::new();
        let root = Path::new("Cargo.toml");
        let mut workspace_version = None;
        let mut excluded = BTreeSet::new();
        let locked_local: BTreeSet<_> = lock
            .packages()
            .iter()
            .filter(|package| package.source.is_none())
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        let mut local_packages = BTreeMap::<(String, String), usize>::new();
        let mut pending = Vec::new();
        for path in
            std::iter::once(root).chain(paths.iter().map(PathBuf::as_path).filter(|p| *p != root))
        {
            if path.file_name().is_none_or(|name| name != "Cargo.toml") {
                return Err(format!(
                    "protected comparison requires the exact Cargo.toml spelling: {}",
                    path.display()
                ));
            }
            if path.components().any(|part| matches!(part, std::path::Component::Normal(name) if name == "target" || name == ".git")) {
                return Err(format!("manifest {} is inside a reserved comparison directory", path.display()));
            }
            let bytes = match additional.remove(path) {
                Some(bytes) => bytes,
                None => {
                    read(path)?.ok_or_else(|| format!("missing required {}", path.display()))?
                }
            };
            let name = path.to_str().ok_or("manifest path is not UTF-8")?;
            let text = std::str::from_utf8(&bytes).map_err(err)?;
            if path == root {
                workspace_version =
                    barbican::parse_workspace_package_version(name, text).map_err(err)?;
                excluded.extend(
                    barbican::parse_workspace_excluded_manifest_paths(name, text).map_err(err)?,
                );
            }
            let package =
                barbican::parse_manifest_package_identity(name, text, workspace_version.as_deref())
                    .map_err(err)?;
            if preview
                || !excluded.contains(path)
                || package.is_none()
                || package.as_ref().is_some_and(|package| {
                    locked_local.contains(&(package.name(), package.version()))
                })
            {
                pending.push(path);
            }
            if let Some(package) = package {
                *local_packages
                    .entry((package.name().to_owned(), package.version().to_owned()))
                    .or_default() += 1;
            }
            manifests.extend(parse_manifest_dependency_text(name, text).map_err(err)?);
            digests.insert(name, sha256(&bytes));
            texts.push((name.to_owned(), String::from_utf8(bytes).map_err(err)?));
        }
        let indexed: BTreeMap<_, _> = texts
            .iter()
            .map(|(name, text)| (Path::new(name), text.as_str()))
            .collect();
        let mut checked = BTreeSet::new();
        while let Some(path) = pending.pop() {
            if checked.insert(path) {
                let text = indexed
                    .get(path)
                    .ok_or("source manifest was not captured")?;
                // Cargo can find an inherited workspace in an ancestor without
                // an explicit package.workspace declaration.
                pending.extend(
                    path.ancestors()
                        .skip(2)
                        .filter_map(|dir| paths.get(&dir.join("Cargo.toml")))
                        .map(PathBuf::as_path),
                );
                pending.extend(check_manifest_sources(path, text, &paths, preview)?);
            }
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

/// Check declarations in the captured workspace of the isolated, stable candidate.
/// Installed external sources remain under the protected Cargo-home contract.
fn check_manifest_sources<'a>(
    path: &Path,
    text: &str,
    captured: &'a BTreeSet<PathBuf>,
    preview: bool,
) -> Result<Vec<&'a Path>> {
    use serde_json::Value;

    let root = barbican::tool_inputs::source_manifest(text)?;
    if root.get("project").is_some() {
        return Err(format!(
            "legacy [project] declarations in {} are outside protected comparison scope",
            path.display()
        ));
    }
    let confined_path = |value: &str| {
        let mut resolved = path.parent().unwrap_or(Path::new("")).to_owned();
        let mut descended = false;
        for component in Path::new(value).components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir if !descended && resolved.pop() => {}
                std::path::Component::Normal(part) => {
                    descended = true;
                    resolved.push(part);
                }
                _ => {
                    return Err(format!(
                        "unconfined Cargo manifest path {value:?} in {}",
                        path.display()
                    ));
                }
            }
        }
        Ok(resolved)
    };
    let check_path = |value: &str| {
        let resolved = confined_path(value)?;
        captured
            .get(&resolved.join("Cargo.toml"))
            .map(PathBuf::as_path)
            .ok_or_else(|| {
                format!(
                    "Cargo manifest path {value:?} in {} is outside captured inputs",
                    path.display()
                )
            })
    };
    if preview {
        if root.get("patch").is_some() {
            return Err(format!(
                "manifest patches in {} are outside update preview scope",
                path.display()
            ));
        }
        let package_paths = ["build", "readme", "license-file"]
            .into_iter()
            .flat_map(|key| {
                [root.get("package"), root.pointer("/workspace/package")]
                    .into_iter()
                    .flatten()
                    .filter_map(move |owner| owner.get(key))
            });
        let target_paths = root
            .get("lib")
            .into_iter()
            .chain(
                ["bin", "example", "test", "bench"]
                    .into_iter()
                    .filter_map(|key| root.get(key).and_then(Value::as_array))
                    .flatten(),
            )
            .filter_map(|target| target.get("path"));
        for value in package_paths.chain(target_paths).filter_map(Value::as_str) {
            confined_path(value)?;
        }
    }
    let mut referenced = Vec::new();
    if let Some(workspace) = root.pointer("/package/workspace").and_then(Value::as_str) {
        referenced.push(check_path(workspace)?);
    }
    let targets = root
        .get("target")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|map| map.values());
    let scopes = std::iter::once(&root)
        .chain(root.get("workspace"))
        .chain(targets);
    let dependencies = scopes.flat_map(|scope| {
        [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ]
        .into_iter()
        .filter_map(move |section| scope.get(section))
    });
    let patches = root
        .get("patch")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|map| map.values());
    for entries in dependencies.chain(patches).filter_map(Value::as_object) {
        for entry in entries.values() {
            if entry.get("registry").is_some() || entry.get("registry-index").is_some() {
                return Err(format!(
                    "alternate registry in {} is outside protected comparison scope",
                    path.display()
                ));
            }
            if entry.get("base").is_some() {
                return Err("named Cargo path bases are outside protected comparison scope".into());
            }
            if let Some(local) = entry.get("path").and_then(Value::as_str) {
                referenced.push(check_path(local)?);
            }
            if let Some(git) = entry.get("git").and_then(Value::as_str) {
                if preview {
                    return Err(format!(
                        "Git dependency in {} is outside update preview scope",
                        path.display()
                    ));
                }
                let rev = entry
                    .get("rev")
                    .and_then(Value::as_str)
                    .ok_or("comparison requires exact Git manifest revisions")?;
                barbican::GitSourceIdentity::new(git, rev).map_err(err)?;
            }
        }
    }
    Ok(referenced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_refuses_legacy_replacement_records() {
        let package = "[package]\nname='fixture'\nversion='1.0.0'\n";
        let lock = "version=4\n[[package]]\nname='fixture'\nversion='1.0.0'\n";
        for (manifest, lock, diagnostic) in [
            (
                format!("{package}[replace]\n"),
                lock.to_owned(),
                "[replace]",
            ),
            (
                package.to_owned(),
                format!("{lock}replace='fixture 1.0.0'\n"),
                "legacy package replacements",
            ),
            (
                package.replace("[package]", "[project]"),
                lock.to_owned(),
                "legacy [project]",
            ),
        ] {
            let result = Inputs::read(
                BTreeSet::from([PathBuf::from("Cargo.toml")]),
                false,
                |path| {
                    Ok(Some(
                        if path == Path::new("Cargo.lock") {
                            &lock
                        } else {
                            &manifest
                        }
                        .as_bytes()
                        .to_vec(),
                    ))
                },
            );
            assert!(result.err().unwrap().contains(diagnostic));
        }
    }

    #[test]
    fn comparison_skips_source_checks_only_for_unused_explicit_exclusions() {
        let root = "[workspace]\nmembers=['crates/*']\nexclude=['crates/fixture']\n";
        let app = "[package]\nname='app'\nversion='1.0.0'\n";
        let fixture = "[package]\nname='fixture'\nversion='1.0.0'\n[dependencies]\nexample={version='1', registry='fixture-only'}";
        let lock = "version=4\n[[package]]\nname='app'\nversion='1.0.0'\n";
        let app_manifest = format!("{app}[dependencies]\nfixture={{path='../fixture'}}\n");
        let explicit_member = root.replace("'crates/*'", "'crates/app', 'crates/fixture'");
        let locked_fixture = format!("{lock}\n[[package]]\nname='fixture'\nversion='1.0.0'\n");
        let read = |root: &str, app: &str, lock: &str| {
            let captured = BTreeMap::from([
                (PathBuf::from("Cargo.toml"), root),
                (PathBuf::from("crates/app/Cargo.toml"), app),
                (PathBuf::from("crates/fixture/Cargo.toml"), fixture),
            ]);
            Inputs::read(captured.keys().cloned().collect(), false, |path| {
                let text = if path == Path::new("Cargo.lock") {
                    Some(lock)
                } else {
                    captured.get(path).copied()
                };
                Ok(text.map(|value| value.as_bytes().to_vec()))
            })
        };
        assert!(read(root, app, lock).is_ok());
        for result in [
            read(root, &app_manifest, lock),
            read(&explicit_member, app, lock),
            read(root, app, &locked_fixture),
        ] {
            assert!(result.err().unwrap().contains("alternate registry"));
        }
    }

    #[test]
    fn comparison_validates_existing_ancestors_of_literal_members() {
        let stage =
            crate::commands::scratch_dir::ScratchDir::create("comparison-member-ancestors", false)
                .unwrap();
        let root = stage.path();
        std::fs::create_dir_all(root.join("examples/inner/member")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['examples/inner/member']\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Cargo.lock"),
            "version=4\n[[package]]\nname='member'\nversion='1.0.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("examples/inner/member/Cargo.toml"),
            "[package]\nname='member'\nversion='1.0.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("examples/Cargo.toml"),
            "[workspace.dependencies]\nexample={version='1', registry='fixture-only'}\n",
        )
        .unwrap();
        let result = Inputs::candidate(root, &Budget::new(false).unwrap());
        assert!(
            result
                .err()
                .unwrap()
                .contains("alternate registry in examples/Cargo.toml")
        );
    }

    #[test]
    fn comparison_refuses_member_discovery_outside_reviewed_layout() {
        let stage =
            crate::commands::scratch_dir::ScratchDir::create("comparison-member-discovery", false)
                .unwrap();
        let root = stage.path().join("checkout");
        std::fs::create_dir_all(root.join("crates/target")).unwrap();
        let manifest = root.join("Cargo.toml");
        std::fs::write(&manifest, "[workspace]\nmembers=['crates/*']\n").unwrap();
        std::fs::write(
            root.join("Cargo.lock"),
            "version=4\n[[package]]\nname='fixture'\nversion='1.0.0'\n",
        )
        .unwrap();
        let member = root.join("crates/target/Cargo.toml");
        std::fs::write(&member, "[package]\nname='fixture'\nversion='1.0.0'\n").unwrap();
        let check = |diagnostic| {
            let detail = Inputs::candidate(&root, &Budget::new(false).unwrap())
                .err()
                .expect("unsafe layout should be rejected");
            assert!(detail.contains(diagnostic), "{detail}");
        };
        check("reserved comparison directory");
        std::fs::remove_file(member).unwrap();
        std::fs::write(manifest, "[workspace]\nmembers=['crates/.*']\n").unwrap();
        check("workspace member path must stay inside the workspace");
        std::fs::write(stage.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        check("no enclosing Cargo.toml");
    }

    #[test]
    fn comparison_inputs_preserve_captured_workspace_paths_and_exact_git() {
        let rev = "a".repeat(40);
        let root = format!(
            "[workspace]\nmembers=['crates/member']\n[workspace.dependencies]\nmember={{path='crates/member'}}\nfixture={{git='https://example.invalid/fixture',rev='{rev}'}}"
        );
        let member = "[package]\nname='member'\nversion='1.0.0'\nworkspace='../..'\n[dependencies]\nfixture.workspace=true";
        let lock = format!(
            "version=4\n[[package]]\nname='member'\nversion='1.0.0'\n[[package]]\nname='fixture'\nversion='1.0.0'\nsource='git+https://example.invalid/fixture?rev={rev}#{rev}'"
        );
        let stage =
            crate::commands::scratch_dir::ScratchDir::create("comparison-workspace-sources", false)
                .unwrap();
        let repo = stage.path();
        std::fs::create_dir_all(repo.join("crates/member")).unwrap();
        std::fs::write(repo.join("Cargo.toml"), root).unwrap();
        std::fs::write(repo.join("crates/member/Cargo.toml"), member).unwrap();
        std::fs::write(repo.join("Cargo.lock"), lock).unwrap();
        let budget = Budget::new(false).unwrap();
        let captured = Inputs::candidate(repo, &budget).unwrap();
        captured.recheck_bytes(repo, &budget).unwrap();
        std::fs::write(
            repo.join("crates/member/Cargo.toml"),
            format!("{member}\n# edit"),
        )
        .unwrap();
        assert!(
            captured
                .recheck_bytes(repo, &budget)
                .unwrap_err()
                .contains("candidate manifest")
        );
    }

    #[test]
    fn comparison_inputs_reject_alternate_registries_before_native_metadata() {
        let package = "[package]\nname='root'\nversion='1.0.0'\n";
        let lock = "version=4\n[[package]]\nname='root'\nversion='1.0.0'\n";
        let read = |manifest: &str, lock: &str| {
            Inputs::read(
                BTreeSet::from([PathBuf::from("Cargo.toml")]),
                false,
                |path| {
                    Ok(Some(
                        if path == Path::new("Cargo.lock") {
                            lock
                        } else {
                            manifest
                        }
                        .as_bytes()
                        .to_vec(),
                    ))
                },
            )
        };
        for section in [
            "dependencies",
            "workspace.dependencies",
            "target.'cfg(unix)'.build-dependencies",
            "patch.crates-io",
        ] {
            let manifest =
                format!("{package}[{section}]\nfixture={{version='1', registry='alternate'}}");
            assert!(
                read(&manifest, lock)
                    .err()
                    .unwrap()
                    .contains("alternate registry")
            );
        }
        for local in ["omitted", "../outside", "linked/../crates/member"] {
            let manifest = format!("{package}[dependencies]\nfixture={{path='{local}'}}");
            assert!(read(&manifest, lock).is_err());
        }
        let locked = |source: &str| {
            format!("{lock}[[package]]\nname='fixture'\nversion='1.0.0'\nsource='{source}'")
        };
        assert!(
            read(package, &locked("registry+https://example.invalid/index"))
                .err()
                .unwrap()
                .contains("exact Git lockfile sources")
        );
        let rev = "a".repeat(40);
        assert!(
            read(
                package,
                &locked(&format!(
                    "git+https://example.invalid/fixture?rev={rev}#{rev}"
                ))
            )
            .is_ok()
        );
    }
}
