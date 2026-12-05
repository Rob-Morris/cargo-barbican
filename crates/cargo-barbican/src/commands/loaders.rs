use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use barbican::{
    BarbicanConfig, ExactCrateSpec, ReviewRecordFact, ReviewRecordStatus,
    ReviewedReleaseAgeException, ReviewedTargets, advisory_ignores_from_toml,
    classify_review_record, parse_lockfile, parse_manifest_dependencies,
    parse_manifest_direct_requirements, parse_reviewed_targets_toml,
    parse_workspace_dependency_requirements,
};

use crate::cli::REVIEWED_TARGETS_CONFIG_FILE;
use crate::command_runner::{CommandRunner, RunnerError};
use crate::crates_io_http::{CRATES_IO_BASE_URL_ENV, DEFAULT_CRATES_IO_BASE_URL};

use super::CommandError;

const CONFIG_FILE_NAME: &str = "barbican.toml";
const CARGO_CONFIG_FILE_NAMES: [&str; 2] = ["config", "config.toml"];

pub(crate) fn load_config(current_dir: &Path) -> Result<BarbicanConfig, CommandError> {
    match read_optional_text_no_symlink(current_dir, Path::new(CONFIG_FILE_NAME)) {
        Ok(Some(text)) => BarbicanConfig::from_toml_str(&text).map_err(CommandError::Config),
        Ok(None) => Ok(BarbicanConfig::default()),
        Err(source) => Err(CommandError::ConfigRead {
            path: CONFIG_FILE_NAME.to_owned(),
            source,
        }),
    }
}

pub(crate) fn read_optional_text_no_symlink(
    root_dir: &Path,
    relative_path: &Path,
) -> io::Result<Option<String>> {
    read_optional_text_path_no_symlink(&confined_read_path(root_dir, relative_path)?)
}

/// Resolve existing parents inside the authority root, retaining leaf no-follow checks.
pub(super) fn confined_read_path(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(io::Error::other(
            "policy input path must stay inside its root",
        ));
    }
    let root = root.canonicalize()?;
    let mut parent = root.clone();
    if let Some(relative_parent) = relative.parent() {
        for part in relative_parent.components() {
            parent.push(part);
            match fs::symlink_metadata(&parent) {
                Ok(_) => {
                    parent = parent.canonicalize()?;
                    if !parent.starts_with(&root) || !parent.is_dir() {
                        return Err(io::Error::other(
                            "policy input parent resolves outside its root or is not a directory",
                        ));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(relative
        .file_name()
        .map_or(parent.clone(), |leaf| parent.join(leaf)))
}

pub(super) fn confined_directory(root: &Path, relative: &Path) -> io::Result<Option<PathBuf>> {
    let path = confined_read_path(root, relative)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        Ok(_) => {
            let resolved = path.canonicalize()?;
            if !resolved.starts_with(root.canonicalize()?) || !resolved.is_dir() {
                return Err(io::Error::other(
                    "search directory resolves outside its root or is not a directory",
                ));
            }
            Ok(Some(resolved))
        }
    }
}

pub(crate) fn read_optional_text_path_no_symlink(path: &Path) -> io::Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::other(format!(
            "{} is a symlink; refusing to read optional policy text",
            path.display()
        ))),
        Ok(metadata) if metadata.is_file() => fs::read_to_string(path).map(Some),
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn effective_cargo_config_path(config_dir: &Path) -> io::Result<Option<PathBuf>> {
    for file_name in CARGO_CONFIG_FILE_NAMES {
        let path = config_dir.join(file_name);
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

#[derive(Debug)]
pub(crate) struct EffectiveCargoConfig {
    pub(crate) display_path: String,
    pub(crate) text: String,
}

/// Loads the same effective hierarchical config files Cargo sees from the
/// workspace root through its ancestors, followed by Cargo home. Repository
/// policy files retain the no-symlink rule; a Cargo-home file may be a symlink
/// only when Cargo home and the resolved file both stay outside the workspace
/// trust boundary.
pub(crate) fn load_effective_cargo_configs(
    current_dir: &Path,
    cargo_home: &Path,
) -> Result<Vec<EffectiveCargoConfig>, CommandError> {
    let mut config_dirs = current_dir
        .ancestors()
        .map(|ancestor| ancestor.join(".cargo"))
        .collect::<Vec<_>>();
    let cargo_home = if cargo_home.is_absolute() {
        cargo_home.to_path_buf()
    } else {
        current_dir.join(cargo_home)
    };
    if !config_dirs.contains(&cargo_home) {
        config_dirs.push(cargo_home.clone());
    }

    let mut configs = Vec::new();
    for config_dir in config_dirs {
        let Some(path) = effective_cargo_config_path(&config_dir).map_err(|source| {
            CommandError::CargoConfigRead {
                path: config_dir.display().to_string(),
                source,
            }
        })?
        else {
            continue;
        };
        let display_path = path
            .strip_prefix(current_dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        let is_operator_owned_cargo_home = config_dir == cargo_home
            && cargo_home_is_outside_workspace(current_dir, &config_dir).map_err(|source| {
                CommandError::CargoConfigRead {
                    path: display_path.clone(),
                    source,
                }
            })?;
        let text_result = if is_operator_owned_cargo_home {
            read_external_cargo_home_config_text(current_dir, &path)
        } else {
            let text = if let Ok(relative) = path.strip_prefix(current_dir) {
                read_optional_text_no_symlink(current_dir, relative)
            } else {
                read_optional_text_path_no_symlink(&path)
            };
            text.and_then(|text| {
                text.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "effective Cargo config disappeared",
                    )
                })
            })
        };
        let text = text_result.map_err(|source| CommandError::CargoConfigRead {
            path: display_path.clone(),
            source,
        })?;
        configs.push(EffectiveCargoConfig { display_path, text });
    }
    Ok(configs)
}

fn cargo_home_is_outside_workspace(current_dir: &Path, cargo_home: &Path) -> io::Result<bool> {
    let workspace = fs::canonicalize(current_dir)?;
    let cargo_home = fs::canonicalize(cargo_home)?;
    Ok(!cargo_home.starts_with(workspace))
}

fn read_external_cargo_home_config_text(current_dir: &Path, path: &Path) -> io::Result<String> {
    let workspace = fs::canonicalize(current_dir)?;
    let resolved_path = fs::canonicalize(path)?;
    if resolved_path.starts_with(workspace) {
        return Err(io::Error::other(format!(
            "{} resolves inside the workspace; refusing to follow Cargo-home config symlink",
            path.display()
        )));
    }
    let metadata = fs::metadata(&resolved_path)?;
    if !metadata.is_file() {
        return Err(io::Error::other(format!(
            "{} does not resolve to a regular file",
            path.display()
        )));
    }
    fs::read_to_string(resolved_path)
}

pub(crate) fn crates_io_base_url() -> Result<String, CommandError> {
    match env::var(CRATES_IO_BASE_URL_ENV) {
        Ok(value) => {
            validate_crates_io_base_url(&value)?;
            Ok(value)
        }
        Err(env::VarError::NotPresent) => Ok(DEFAULT_CRATES_IO_BASE_URL.to_owned()),
        Err(env::VarError::NotUnicode(_)) => Err(CommandError::InvalidEnvironment {
            name: CRATES_IO_BASE_URL_ENV,
        }),
    }
}

fn validate_crates_io_base_url(value: &str) -> Result<(), CommandError> {
    let lowercase = value.to_ascii_lowercase();

    if lowercase.starts_with("https://") {
        return Ok(());
    }

    let Some(authority_and_path) = lowercase.strip_prefix("http://") else {
        return Err(CommandError::InvalidCratesIoBaseUrl {
            value: value.to_owned(),
        });
    };

    if is_loopback_http_authority(authority_and_path) {
        Ok(())
    } else {
        Err(CommandError::InvalidCratesIoBaseUrl {
            value: value.to_owned(),
        })
    }
}

fn is_loopback_http_authority(authority_and_path: &str) -> bool {
    let authority = authority_and_path
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') {
        return false;
    }

    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, remainder)) = rest.split_once(']') else {
            return false;
        };
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return false;
        }
        host
    } else {
        authority.split(':').next().unwrap_or_default()
    };

    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

pub(crate) fn load_current_lockfile(
    current_dir: &Path,
    lockfile: &Path,
) -> Result<barbican::Lockfile, CommandError> {
    let display = lockfile.display().to_string();
    load_lockfile_from_path(&current_dir.join(lockfile), &display)
}

pub(crate) fn load_lockfile_text_from_path(
    path: &Path,
    display: &str,
) -> Result<String, CommandError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(CommandError::LockfileMissing {
                path: display.to_owned(),
            })
        }
        Err(source) => Err(CommandError::LockfileRead {
            path: display.to_owned(),
            source,
        }),
    }
}

pub(crate) fn load_lockfile_from_path(
    path: &Path,
    display: &str,
) -> Result<barbican::Lockfile, CommandError> {
    let (lockfile, _) = load_lockfile_with_text_from_path(path, display)?;

    Ok(lockfile)
}

fn load_lockfile_with_text_from_path(
    path: &Path,
    display: &str,
) -> Result<(barbican::Lockfile, String), CommandError> {
    let text = load_lockfile_text_from_path(path, display)?;

    let lockfile = parse_lockfile(&text).map_err(|source| CommandError::LockfileParse {
        path: display.to_owned(),
        source,
    })?;

    Ok((lockfile, text))
}

pub(crate) fn load_git_base_lockfile<R>(
    current_dir: &Path,
    runner: &R,
    baseline: &super::baseline::GitBaseline,
    lockfile: &Path,
) -> Result<barbican::Lockfile, CommandError>
where
    R: CommandRunner + ?Sized,
{
    let base_object = baseline.object(current_dir, lockfile)?;
    let base_lockfile_text = runner
        .git_show(current_dir, &base_object)
        .map_err(|source| CommandError::GitRead {
            object: baseline.describe(&base_object),
            source,
            guidance: baseline.alternatives.clone(),
        })?;

    parse_lockfile(&base_lockfile_text).map_err(|source| CommandError::LockfileParse {
        path: baseline.describe(&base_object),
        source,
    })
}

pub(crate) fn load_manifest_dependencies_from_root(
    root_dir: &Path,
) -> Result<Vec<barbican::CargoManifestDependency>, CommandError> {
    let mut dependencies = Vec::new();

    for (relative_display, text) in load_manifest_texts_from_root(root_dir)? {
        dependencies.extend(parse_manifest_dependency_text(&relative_display, &text)?);
    }

    Ok(dependencies)
}

pub(crate) fn load_current_manifest_direct_requirements(
    current_dir: &Path,
) -> Result<Vec<barbican::CargoManifestDirectRequirement>, CommandError> {
    ManifestSource::Checkout.direct_requirements(current_dir)
}

#[derive(Clone, Copy)]
pub(super) enum ManifestSource<'a> {
    Checkout,
    Captured(&'a [(String, String)]),
}
impl<'a> ManifestSource<'a> {
    pub(super) fn texts(
        self,
        root: &Path,
    ) -> Result<std::borrow::Cow<'a, [(String, String)]>, CommandError> {
        match self {
            Self::Checkout => load_manifest_texts_from_root(root).map(std::borrow::Cow::Owned),
            Self::Captured(texts) => Ok(std::borrow::Cow::Borrowed(texts)),
        }
    }
    pub(super) fn direct_requirements(
        self,
        current_dir: &Path,
    ) -> Result<Vec<barbican::CargoManifestDirectRequirement>, CommandError> {
        let texts = self.texts(current_dir)?;
        barbican::resolve_workspace_requirements(
            &parse_manifest_requirements(&texts)?,
            &parse_workspace_requirements(&texts)?,
        )
        .map_err(|source| CommandError::ManifestParse {
            path: "Cargo.toml".to_owned(),
            source,
        })
    }

    pub(super) fn declarations(
        self,
        current_dir: &Path,
    ) -> Result<
        (
            Vec<barbican::CargoManifestDirectRequirement>,
            Vec<barbican::CargoManifestDirectRequirement>,
        ),
        CommandError,
    > {
        let manifest_texts = self.texts(current_dir)?;
        let direct = parse_manifest_requirements(&manifest_texts)?;
        let workspace = parse_workspace_requirements(&manifest_texts)?;

        Ok((direct, workspace))
    }
}

pub(crate) fn parse_manifest_requirements(
    manifest_texts: &[(String, String)],
) -> Result<Vec<barbican::CargoManifestDirectRequirement>, CommandError> {
    let mut dependencies = Vec::new();

    for (relative_display, text) in manifest_texts {
        dependencies.extend(parse_manifest_direct_requirement_text(
            relative_display,
            text,
        )?);
    }

    Ok(dependencies)
}

pub(crate) fn parse_workspace_requirements(
    manifest_texts: &[(String, String)],
) -> Result<Vec<barbican::CargoManifestDirectRequirement>, CommandError> {
    let root_text = manifest_texts
        .iter()
        .find_map(|(path, text)| (path == "Cargo.toml").then_some(text.as_str()))
        .unwrap_or("");
    let parsed =
        parse_workspace_dependency_requirements("Cargo.toml", root_text).map_err(|source| {
            CommandError::ManifestParse {
                path: "Cargo.toml".to_owned(),
                source,
            }
        })?;

    Ok(parsed.into_iter().collect())
}

pub(crate) fn load_manifest_texts_from_root(
    root_dir: &Path,
) -> Result<Vec<(String, String)>, CommandError> {
    let manifest_paths = super::workspace_manifest_paths(root_dir)?;
    let mut manifests = Vec::new();

    for manifest_path in manifest_paths {
        let relative_display = manifest_path.display().to_string();
        let text = read_optional_text_no_symlink(root_dir, &manifest_path)
            .and_then(|text| {
                text.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "manifest missing"))
            })
            .map_err(|source| CommandError::ManifestRead {
                path: relative_display.clone(),
                source,
            })?;
        manifests.push((relative_display, text));
    }

    Ok(manifests)
}

pub(crate) fn load_base_manifest_dependencies<R>(
    current_dir: &Path,
    runner: &R,
    baseline: &super::baseline::GitBaseline,
) -> Result<Vec<barbican::CargoManifestDependency>, CommandError>
where
    R: CommandRunner + ?Sized,
{
    let manifest_paths = super::workspace_manifest_paths(current_dir)?;
    let mut dependencies = Vec::new();

    for manifest_path in manifest_paths {
        let relative_display = manifest_path.display().to_string();
        let text = match read_base_manifest_text(current_dir, runner, baseline, &relative_display)?
        {
            Some(text) => text,
            None => continue,
        };
        dependencies.extend(parse_manifest_dependency_text(&relative_display, &text)?);
    }

    Ok(dependencies)
}

fn read_base_manifest_text<R>(
    current_dir: &Path,
    runner: &R,
    baseline: &super::baseline::GitBaseline,
    relative_path: &str,
) -> Result<Option<String>, CommandError>
where
    R: CommandRunner + ?Sized,
{
    let object = baseline.object(current_dir, Path::new(relative_path))?;
    let actual_path = object
        .split_once(':')
        .expect("captured object has commit separator")
        .1;

    match runner.git_show(current_dir, &object) {
        Ok(text) => Ok(Some(text)),
        Err(error)
            if git_show_reports_missing_path_at_ref(
                &error,
                actual_path,
                &baseline.identity.commit,
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(CommandError::GitRead {
            object: baseline.describe(&object),
            source,
            guidance: baseline.alternatives.clone(),
        }),
    }
}

fn git_show_reports_missing_path_at_ref(error: &RunnerError, path: &str, base_ref: &str) -> bool {
    let missing_messages = [
        format!("path '{path}' does not exist in '{base_ref}'"),
        format!("path '{path}' exists on disk, but not in '{base_ref}'"),
    ];

    match error {
        RunnerError::Exited { stderr, .. } => missing_messages
            .iter()
            .any(|message| stderr.contains(message)),
        RunnerError::Spawn(_) => false,
    }
}

pub(crate) fn parse_manifest_dependency_text(
    path: &str,
    text: &str,
) -> Result<Vec<barbican::CargoManifestDependency>, CommandError> {
    let parsed =
        parse_manifest_dependencies(path, text).map_err(|source| CommandError::ManifestParse {
            path: path.to_owned(),
            source,
        })?;

    Ok(parsed.into_iter().collect())
}

pub(crate) fn parse_manifest_direct_requirement_text(
    path: &str,
    text: &str,
) -> Result<Vec<barbican::CargoManifestDirectRequirement>, CommandError> {
    let parsed = parse_manifest_direct_requirements(path, text).map_err(|source| {
        CommandError::ManifestParse {
            path: path.to_owned(),
            source,
        }
    })?;

    Ok(parsed.into_iter().collect())
}

impl ManifestSource<'_> {
    pub(super) fn patched_crates(
        self,
        current_dir: &Path,
    ) -> Result<BTreeSet<String>, CommandError> {
        let mut patched = BTreeSet::new();

        for (relative_display, text) in self.texts(current_dir)?.iter() {
            let manifest_patched =
                barbican::parse_manifest_patched_crate_names(relative_display, text).map_err(
                    |source| CommandError::ManifestParse {
                        path: relative_display.clone(),
                        source,
                    },
                )?;
            patched.extend(manifest_patched);
        }

        Ok(patched)
    }
}

/// Detects `include`, `source`, `patch`, or `paths` keys across Cargo's
/// already-loaded effective hierarchical configuration. Cargo source replacement,
/// config-defined patching, and path overrides can each silently repoint a
/// reviewed crate name at a non-crates.io source without touching
/// `Cargo.toml` or `Cargo.lock`; an include makes that source effect unknown.
/// The mere presence of any of these keys is reported as a fail-closed finding
/// while any reviewed family is active.
pub(crate) fn source_replacement_finding(
    configs: &[EffectiveCargoConfig],
) -> Result<Option<String>, CommandError> {
    for config in configs {
        let override_key =
            barbican::cargo_config_source_override_key(&config.text).map_err(|source| {
                CommandError::CargoConfigRead {
                    path: config.display_path.clone(),
                    source: io::Error::other(source),
                }
            })?;

        if let Some(override_key) = override_key {
            return Ok(Some(format!(
                "{} declares a top-level `{override_key}` key; this can repoint reviewed crates away from crates.io undetected",
                config.display_path
            )));
        }
    }

    Ok(None)
}

pub(crate) fn load_reviewed_targets(
    current_dir: &Path,
    path: &Path,
) -> Result<Option<ReviewedTargets>, CommandError> {
    let text = match read_optional_text_no_symlink(current_dir, path) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(None),
        Err(source) => {
            return Err(CommandError::ReviewedTargetsRead {
                path: path.display().to_string(),
                source,
            });
        }
    };
    let reviewed_targets = parse_reviewed_targets_toml(&text).map_err(|source| {
        CommandError::ReviewedTargetsParse {
            path: path.display().to_string(),
            source: Box::new(source),
        }
    })?;

    Ok(Some(reviewed_targets))
}

/// Collapses the release-age preamble ("what minimum age applies, and which
/// reviewed exceptions are honoured") repeated at the top of every
/// release-age-aware command. `min_age_days` overrides the configured
/// minimum when set, matching each of those commands' existing `--min-age`
/// behaviour.
pub(crate) fn load_release_age_context(
    current_dir: &Path,
    min_age_days: Option<u64>,
) -> Result<(u64, ReviewedReleaseAgeExceptions), CommandError> {
    let minimum_days = min_age_days.unwrap_or(load_config(current_dir)?.release_age.minimum_days);
    let reviewed_release_age_exceptions =
        load_reviewed_release_age_exceptions(current_dir, Path::new(REVIEWED_TARGETS_CONFIG_FILE))?;

    Ok((minimum_days, reviewed_release_age_exceptions))
}

/// A stdout provenance note when the release-age minimum was set on the command
/// line and differs from the configured value (or the built-in default when
/// `barbican.toml` is absent), so a CI log records that configured policy was
/// overridden for this invocation. Returns `None` when there is no override or
/// the override matches the configured value, so the common path stays silent.
pub(crate) fn release_age_override_note(
    current_dir: &Path,
    min_age_days: Option<u64>,
) -> Result<Option<String>, CommandError> {
    let Some(effective) = min_age_days else {
        return Ok(None);
    };
    let configured = load_config(current_dir)?.release_age.minimum_days;
    if effective == configured {
        return Ok(None);
    }

    Ok(Some(format!(
        "note: release-age minimum overridden to {effective} days via --min-age-days (configured {configured})"
    )))
}

pub(crate) fn load_reviewed_release_age_exceptions(
    current_dir: &Path,
    path: &Path,
) -> Result<ReviewedReleaseAgeExceptions, CommandError> {
    let Some(reviewed_targets) = load_reviewed_targets(current_dir, path)? else {
        return Ok(ReviewedReleaseAgeExceptions::default());
    };

    let mut review_record_statuses = ReviewRecordStatusCache::new(current_dir);
    Ok(collect_reviewed_release_age_exceptions(
        &reviewed_targets,
        &mut review_record_statuses,
    ))
}

pub(crate) fn collect_reviewed_release_age_exceptions(
    reviewed_targets: &ReviewedTargets,
    review_record_statuses: &mut ReviewRecordStatusCache<'_>,
) -> ReviewedReleaseAgeExceptions {
    let mut exceptions = ReviewedReleaseAgeExceptions::default();

    for exception in reviewed_targets.release_age_exceptions() {
        let status = review_record_statuses.status(exception.review_record());
        if status.is_satisfied() {
            exceptions.honoured.push(exception);
        } else {
            exceptions.unsatisfied_review_records.push(exception);
        }
    }

    exceptions
}

pub(crate) struct ReviewRecordStatusCache<'a> {
    current_dir: &'a Path,
    statuses: BTreeMap<String, ReviewRecordStatus>,
}

impl<'a> ReviewRecordStatusCache<'a> {
    pub(crate) fn new(current_dir: &'a Path) -> Self {
        Self {
            current_dir,
            statuses: BTreeMap::new(),
        }
    }

    pub(crate) fn status(&mut self, review_record: &str) -> ReviewRecordStatus {
        *self
            .statuses
            .entry(review_record.to_owned())
            .or_insert_with(|| review_record_status(self.current_dir, review_record))
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReviewedReleaseAgeExceptions {
    honoured: Vec<ReviewedReleaseAgeException>,
    unsatisfied_review_records: Vec<ReviewedReleaseAgeException>,
}

impl ReviewedReleaseAgeExceptions {
    pub(crate) fn honoured(&self) -> &[ReviewedReleaseAgeException] {
        &self.honoured
    }

    pub(crate) fn unsatisfied_for_spec(
        &self,
        spec: &ExactCrateSpec,
    ) -> Option<&ReviewedReleaseAgeException> {
        self.unsatisfied_review_records
            .iter()
            .find(|exception| exception.spec() == spec)
    }
}

pub(crate) fn check_review_record_paths(
    current_dir: &Path,
    reviewed_targets: &ReviewedTargets,
) -> Vec<ReviewRecordFact> {
    let mut statuses = ReviewRecordStatusCache::new(current_dir);
    reviewed_targets
        .rust_families()
        .iter()
        .map(|family| {
            let review_record = family.review_record().to_owned();
            let status = statuses.status(&review_record);

            ReviewRecordFact::new(family.name().to_owned(), review_record, status)
        })
        .collect()
}

/// Reads a family's review record and classifies it for the reviewed-target
/// gate. A symlink, non-regular file, missing path, or read error all map to a
/// [`ReviewRecordStatus::Missing`] fail-closed status, so a swapped symlink or
/// blank stub can never satisfy the gate. The content read stays in the shell;
/// the classification itself lives in the library.
pub(crate) fn review_record_status(current_dir: &Path, review_record: &str) -> ReviewRecordStatus {
    let content = read_optional_text_no_symlink(current_dir, Path::new(review_record))
        .ok()
        .flatten();
    classify_review_record(content.as_deref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeDelegatedIgnore {
    source: &'static str,
    advisory_ids: Vec<String>,
}

impl NativeDelegatedIgnore {
    pub(crate) fn source(&self) -> &'static str {
        self.source
    }

    pub(crate) fn advisory_ids(&self) -> &[String] {
        &self.advisory_ids
    }
}

pub(crate) fn load_native_delegated_ignores(
    current_dir: &Path,
) -> Result<Vec<NativeDelegatedIgnore>, CommandError> {
    let deny_toml = read_optional_text_no_symlink(current_dir, Path::new("deny.toml"))
        .map_err(CommandError::Io)?;
    let audit_toml = read_optional_text_no_symlink(current_dir, Path::new(".cargo/audit.toml"))
        .map_err(CommandError::Io)?;
    let mut ignores = Vec::new();
    if let Some(entry) = native_ignore_entry("deny.toml", deny_toml.as_deref())? {
        ignores.push(entry);
    }
    if let Some(entry) = native_ignore_entry(".cargo/audit.toml", audit_toml.as_deref())? {
        ignores.push(entry);
    }

    Ok(ignores)
}

pub(crate) fn native_ignore_entry(
    source: &'static str,
    text: Option<&str>,
) -> Result<Option<NativeDelegatedIgnore>, CommandError> {
    let Some(text) = text else {
        return Ok(None);
    };
    let advisory_ids = advisory_ignores_from_toml(text)
        .map_err(|error| CommandError::Io(io::Error::other(error)))?;

    Ok((!advisory_ids.is_empty()).then_some(NativeDelegatedIgnore {
        source,
        advisory_ids,
    }))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::scratch_dir::ScratchDir;
    use super::{
        load_effective_cargo_configs, release_age_override_note, review_record_status,
        source_replacement_finding, validate_crates_io_base_url,
    };

    #[cfg(unix)]
    #[test]
    fn review_authority_confines_intermediate_links_and_preserves_in_root_links() {
        use std::os::unix::fs::symlink;
        use std::path::Path;
        let scratch = ScratchDir::create("barbican-confined-read", false).unwrap();
        let root = scratch.path().join("root");
        let outside = scratch.path().join("outside");
        fs::create_dir_all(root.join("records")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("records/review.md"), "completed review").unwrap();
        fs::write(outside.join("review.md"), "outside authority").unwrap();
        symlink("records", root.join("inside")).unwrap();
        symlink(&outside, root.join("escape")).unwrap();
        symlink("missing", root.join("dangling")).unwrap();
        assert!(review_record_status(&root, "inside/review.md").is_satisfied());
        for path in [
            "escape/review.md",
            "dangling/review.md",
            "../outside/review.md",
        ] {
            assert!(!review_record_status(&root, path).is_satisfied());
            assert!(super::read_optional_text_no_symlink(&root, Path::new(path)).is_err());
        }
        assert_eq!(
            super::read_optional_text_no_symlink(&root, Path::new("absent/review.md")).unwrap(),
            None
        );
        symlink("records/review.md", root.join("leaf.md")).unwrap();
        assert!(super::read_optional_text_no_symlink(&root, Path::new("leaf.md")).is_err());
    }

    #[test]
    fn effective_cargo_config_evidence_is_an_invocation_snapshot() {
        let scratch = ScratchDir::create("cargo-barbican-config-snapshot-test", false)
            .expect("scratch dir should create");
        let workspace = scratch.path().join("workspace");
        let config_dir = workspace.join(".cargo");
        fs::create_dir_all(&config_dir).expect("config dir should create");
        let config_path = config_dir.join("config.toml");
        fs::write(
            &config_path,
            "[source.crates-io]\nreplace-with = 'internal'\n",
        )
        .expect("source config should write");

        let configs = load_effective_cargo_configs(&workspace, &scratch.path().join("cargo-home"))
            .expect("effective config should load");
        fs::write(&config_path, "[build]\njobs = 2\n").expect("config mutation should write");

        let finding = source_replacement_finding(&configs)
            .expect("captured source policy should remain parseable");
        assert!(
            finding
                .as_deref()
                .is_some_and(|detail| detail.contains("top-level `source` key")),
            "downstream checks must consume the preflight snapshot, not reread mutable config"
        );
    }

    #[test]
    fn release_age_override_note_flags_only_a_real_override() {
        let scratch = ScratchDir::create("cargo-barbican-override-note-test", false)
            .expect("scratch dir should create");
        let dir = scratch.path();

        assert_eq!(
            release_age_override_note(dir, None).expect("no override should succeed"),
            None,
            "absent override must stay silent"
        );
        assert_eq!(
            release_age_override_note(dir, Some(7)).expect("matching override should succeed"),
            None,
            "an override equal to the default must stay silent"
        );
        assert_eq!(
            release_age_override_note(dir, Some(0)).expect("differing override should succeed"),
            Some(
                "note: release-age minimum overridden to 0 days via --min-age-days (configured 7)"
                    .to_owned()
            ),
            "an override differing from the default must be reported against the default"
        );

        fs::write(
            dir.join("barbican.toml"),
            "[release_age]\nminimum_days = 14\n",
        )
        .expect("barbican.toml should write");
        assert_eq!(
            release_age_override_note(dir, Some(3)).expect("differing override should succeed"),
            Some(
                "note: release-age minimum overridden to 3 days via --min-age-days (configured 14)"
                    .to_owned()
            ),
            "the note must report the configured value, not the default"
        );
        assert_eq!(
            release_age_override_note(dir, Some(14)).expect("matching override should succeed"),
            None,
            "an override equal to the configured value must stay silent"
        );
    }

    #[test]
    fn accepts_https_crates_io_base_urls() {
        validate_crates_io_base_url("https://crates.io").expect("https should be accepted");
        validate_crates_io_base_url("https://example.invalid:8443/api")
            .expect("https with host and path should be accepted");
    }

    #[test]
    fn accepts_loopback_http_crates_io_base_urls() {
        for url in [
            "http://127.0.0.1:8080",
            "http://localhost:8080/api",
            "http://[::1]:8080",
        ] {
            validate_crates_io_base_url(url).expect("loopback HTTP should be accepted");
        }
    }

    #[test]
    fn rejects_non_loopback_or_non_http_crates_io_base_urls() {
        for url in [
            "http://example.com",
            "http://localhost.evil",
            "http://localhost@evil.com",
            "http://127.0.0.1@evil.com",
            "http://127.0.0.1:80@evil.com",
            "http://192.168.0.1",
            "http://[::1]:80@evil.com",
            "http://[::1]evil",
            "ftp://crates.io",
            "file:///tmp/crates",
        ] {
            validate_crates_io_base_url(url).expect_err("base URL should fail");
        }
    }

    #[cfg(unix)]
    #[test]
    fn review_record_symlinks_do_not_satisfy_gates() {
        let scratch = ScratchDir::create("cargo-barbican-review-record-test", false)
            .expect("scratch dir should create");
        let real_record = scratch.path().join("real.md");
        fs::write(&real_record, "review").expect("real review record should write");
        let review_dir = scratch.path().join("docs/dependency-reviews");
        fs::create_dir_all(&review_dir).expect("review dir should create");
        std::os::unix::fs::symlink(&real_record, review_dir.join("linked.md"))
            .expect("review record symlink should create");

        assert!(
            !review_record_status(scratch.path(), "docs/dependency-reviews/linked.md")
                .is_satisfied()
        );
    }
}
