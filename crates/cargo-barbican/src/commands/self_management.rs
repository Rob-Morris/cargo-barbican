use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use barbican::BarbicanConfig;

use crate::cli::{Cli, Command, GatehouseCommand, PinCommand, SelfCommand, ToolchainCommand};
use crate::controlled_process::{self, Budget, Executable};

use super::scratch_dir::ScratchDir;
use super::{CommandError, escape_render_field, lockfile_ops::write_file_atomically};

pub(super) const PIN_FILE: &str = "barbican-version";
const MAX_VERSION_BYTES: usize = 64;
const INSTALLER: &str = include_str!("../../../../scripts/install-barbican.sh");

fn self_error(message: impl std::fmt::Display) -> CommandError {
    CommandError::Io(io::Error::other(message.to_string()))
}

pub(crate) fn parse_barbican_version(value: &str) -> Result<String, String> {
    let parts: Vec<_> = value.split('.').collect();
    if value.len() <= MAX_VERSION_BYTES
        && parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
    {
        Ok(value.to_owned())
    } else {
        Err("expected one canonical stable N.N.N version (at most 64 bytes)".into())
    }
}

#[derive(PartialEq, Eq)]
struct PinSnapshot {
    version: String,
    identity: (u64, u64, i64, i64),
}

fn snapshot_pin(path: &Path) -> Result<Option<PinSnapshot>, CommandError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(self_error(format!("{}: {error}", path.display()))),
    };
    if metadata.nlink() != 1 {
        return Err(self_error(format!(
            "{} must be a single-link regular file",
            path.display()
        )));
    }
    let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
    let budget = Budget::new(false).map_err(self_error)?;
    let bytes = controlled_process::read_bounded(path, (MAX_VERSION_BYTES + 1) as u64, &budget)
        .map_err(|error| self_error(format!("{}: {error}", path.display())))?;
    let version = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .ok_or_else(|| {
            self_error(format!(
                "{} must contain a version and one newline",
                path.display()
            ))
        })?;
    let version = parse_barbican_version(version)
        .map_err(|error| self_error(format!("{}: {error}", path.display())))?;
    if identity(&metadata) != identity(&fs::symlink_metadata(path).map_err(CommandError::Io)?) {
        return Err(self_error("Barbican pin changed while being read"));
    }
    Ok(Some(PinSnapshot {
        version,
        identity: identity(&metadata),
    }))
}

pub(super) fn read_pin(path: &Path) -> Result<Option<String>, CommandError> {
    Ok(snapshot_pin(path)?.map(|pin| pin.version))
}

fn is_gate(command: &Command) -> bool {
    matches!(
        command,
        Command::Verify
            | Command::Audit { .. }
            | Command::AgeLock { .. }
            | Command::Assess { .. }
            | Command::Inventory { enforce: true }
            | Command::Pin {
                command: PinCommand::Check { .. }
            }
            | Command::Toolchain {
                command: ToolchainCommand::Check
            }
            | Command::Gatehouse {
                command: GatehouseCommand::Compare(_)
                    | GatehouseCommand::UpdatePreview(_)
                    | GatehouseCommand::PolicyCheck { .. }
                    | GatehouseCommand::PreRelease { .. }
            }
    )
}

pub(super) fn approved_pin(path: &Path, root: &Path) -> Result<String, CommandError> {
    if !path.is_absolute() || path.file_name().is_none_or(|name| name != PIN_FILE) {
        return Err(self_error(
            "--approved-barbican-pin requires an absolute reviewed barbican-version file",
        ));
    }
    let actual = path.canonicalize().map_err(CommandError::Io)?;
    let candidate = root.canonicalize().map_err(CommandError::Io)?;
    if actual.starts_with(candidate) {
        return Err(self_error(
            "approved Barbican pin must be outside the candidate checkout",
        ));
    }
    read_pin(path)?.ok_or_else(|| self_error("approved Barbican pin disappeared"))
}

pub(super) fn validate_pin_option(cli: &Cli) -> Result<(), CommandError> {
    if cli.approved_barbican_pin.is_some()
        && !is_gate(&cli.command)
        && !matches!(
            cli.command,
            Command::SelfManagement {
                command: SelfCommand::Status { .. }
            }
        )
    {
        return Err(self_error(
            "--approved-barbican-pin applies to repository gates and self status",
        ));
    }
    Ok(())
}

pub(super) fn check_before_discovery(cli: &Cli, current: &Path) -> Result<(), CommandError> {
    if !is_gate(&cli.command) {
        return Ok(());
    }
    if cli.approved_barbican_pin.is_some() || cli.repo.is_some() {
        let root = cli
            .repo
            .as_ref()
            .map_or_else(|| current.to_path_buf(), |path| current.join(path));
        return check_gate_release(cli, &root);
    }
    if let Some(root) = current
        .ancestors()
        .find(|path| path.join("Cargo.toml").is_file())
        && fs::symlink_metadata(root.join(PIN_FILE)).is_ok()
    {
        let manifest = root.join("Cargo.toml");
        let budget = Budget::new(false).map_err(self_error)?;
        let bytes = controlled_process::read_bounded(&manifest, 1024 * 1024, &budget)
            .map_err(self_error)?;
        let directive = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| barbican::parse_workspace_root_directive("Cargo.toml", text).ok());
        if matches!(
            directive,
            Some(barbican::WorkspaceRootDirective::WorkspaceRoot)
        ) || (matches!(
            directive,
            Some(barbican::WorkspaceRootDirective::Standalone)
        ) && root
            .ancestors()
            .skip(1)
            .all(|dir| !dir.join("Cargo.toml").exists()))
        {
            check_gate_release(cli, root)?;
        }
    }
    Ok(())
}

pub(super) fn check_gate_release(cli: &Cli, root: &Path) -> Result<(), CommandError> {
    if !is_gate(&cli.command) {
        return Ok(());
    }
    let expected = match &cli.approved_barbican_pin {
        Some(path) => Some(approved_pin(path, root)?),
        None => read_pin(&root.join(PIN_FILE))?,
    };
    if let Some(expected) = expected
        && expected != env!("CARGO_PKG_VERSION")
    {
        return Err(self_error(format!(
            "this repository expects cargo-barbican {expected}, running {}; activate the verified pinned installation",
            env!("CARGO_PKG_VERSION")
        )));
    }
    Ok(())
}

pub(super) fn dispatch(
    cli: &Cli,
    current: &Path,
    stdout: &mut dyn Write,
) -> Option<Result<ExitCode, CommandError>> {
    let Command::SelfManagement { command } = &cli.command else {
        return None;
    };
    if matches!(command, SelfCommand::Init(_)) {
        return None;
    }
    Some((|| {
        if cli.data_dir.is_some() || cli.cache_dir.is_some() {
            return Err(self_error(
                "tool and toolchain storage options do not apply to Barbican releases",
            ));
        }
        let root = current
            .join(cli.repo.as_deref().unwrap_or(current))
            .canonicalize()
            .map_err(CommandError::Io)?;
        if !fs::symlink_metadata(root.join("Cargo.toml")).is_ok_and(|metadata| metadata.is_file()) {
            return Err(self_error(
                "select the policy root with a regular Cargo.toml using --repo, or run from that root",
            ));
        }
        match command {
            SelfCommand::Status { install_dir } => status(
                &root,
                cli.approved_barbican_pin.as_deref(),
                install_dir.as_deref(),
                stdout,
            ),
            SelfCommand::Upgrade { version } => upgrade(&root, version, stdout),
            SelfCommand::Init(_) => unreachable!(),
        }
    })())
}

fn install_root(repo: &Path) -> Result<PathBuf, CommandError> {
    let root = match env::var_os("BARBICAN_INSTALL_ROOT") {
        Some(path) => PathBuf::from(path),
        None => controlled_process::absolute_home()
            .map_err(self_error)?
            .join(".local/barbican"),
    };
    if !root.is_absolute() || root.components().any(|c| c == Component::ParentDir) {
        return Err(self_error(
            "BARBICAN_INSTALL_ROOT must be absolute and contain no parent traversal",
        ));
    }
    let ancestor = root
        .ancestors()
        .find(|path| fs::symlink_metadata(path).is_ok())
        .ok_or_else(|| self_error("cannot establish the installation root's parent"))?;
    let actual = ancestor
        .canonicalize()
        .map_err(CommandError::Io)?
        .join(root.strip_prefix(ancestor).expect("ancestor prefix"));
    if actual.starts_with(repo) || repo.starts_with(&actual) {
        return Err(self_error(
            "Barbican installations must be outside and separate from the repository",
        ));
    }
    if actual
        .to_str()
        .is_none_or(|path| path.contains(':') || path.chars().any(char::is_control))
    {
        return Err(self_error(
            "the installation root must be representable as one PATH entry",
        ));
    }
    Ok(actual)
}

fn trusted_gh(repo: &Path, budget: &Budget) -> Result<Executable, CommandError> {
    let path =
        env::var_os("PATH").ok_or_else(|| self_error("PATH is unavailable for trusted gh"))?;
    let gh = env::split_paths(&path)
        .map(|dir| {
            if dir.is_absolute() {
                dir.join("gh")
            } else {
                repo.join(dir).join("gh")
            }
        })
        .find(|candidate| {
            fs::metadata(candidate).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
        })
        .ok_or_else(|| self_error("install trusted gh for verified Barbican release setup"))?;
    if gh.starts_with(repo)
        || gh
            .canonicalize()
            .map_err(CommandError::Io)?
            .starts_with(repo)
    {
        return Err(self_error(
            "gh for Barbican release verification must be outside the repository",
        ));
    }
    Executable::capture(&gh, budget).map_err(|error| {
        self_error(format!(
            "use a reviewed gh in a protected installation outside the repository: {error}"
        ))
    })
}

fn installer(
    repo: &Path,
    destination: &Path,
    version: &str,
    check_only: bool,
    budget: &Budget,
) -> Result<String, CommandError> {
    let mut args: Vec<OsString> = ["-c", INSTALLER, "install-barbican"]
        .into_iter()
        .map(Into::into)
        .collect();
    if check_only {
        args.push("--check-installed".into());
    }
    args.extend([
        "--version".into(),
        version.into(),
        "--install-dir".into(),
        destination.as_os_str().to_owned(),
    ]);
    if check_only {
        let output = std::process::Command::new("/bin/sh")
            .args(&args)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(CommandError::Io)?;
        return installer_output(output.status, output.stdout, &output.stderr);
    }

    let scratch = ScratchDir::create("barbican-self-install", false).map_err(CommandError::Io)?;
    let cwd = scratch.path().canonicalize().map_err(CommandError::Io)?;
    if cwd.starts_with(repo) {
        return Err(self_error(
            "Barbican release setup needs a private temporary directory outside the repository",
        ));
    }
    let shell = Executable::capture(Path::new("/bin/sh"), budget).map_err(self_error)?;
    let gh = trusted_gh(repo, budget)?;
    let home = controlled_process::absolute_home()
        .map_err(self_error)?
        .canonicalize()
        .map_err(CommandError::Io)?;
    if home.starts_with(repo) {
        return Err(self_error(
            "gh authentication home must be outside the repository",
        ));
    }
    std::os::unix::fs::symlink(&gh.path, cwd.join("gh")).map_err(CommandError::Io)?;
    let path = env::join_paths([cwd.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
        .map_err(self_error)?;
    let mut environment = BTreeMap::from([
        ("PATH".into(), path),
        ("HOME".into(), home.into_os_string()),
    ]);
    if let Some(config) = env::var_os("GH_CONFIG_DIR") {
        let config = PathBuf::from(config);
        if !config.is_absolute()
            || config
                .canonicalize()
                .map_err(CommandError::Io)?
                .starts_with(repo)
        {
            return Err(self_error(
                "GH_CONFIG_DIR must be absolute and outside the repository",
            ));
        }
        environment.insert("GH_CONFIG_DIR".into(), config.into_os_string());
    }
    for name in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if let Some(value) = env::var_os(name) {
            environment.insert(name.into(), value);
        }
    }
    gh.recheck(budget).map_err(self_error)?;
    let output =
        controlled_process::run(&shell, &args, &cwd, &environment, budget).map_err(self_error)?;
    installer_output(output.status, output.stdout, &output.stderr)
}

fn installer_output(
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: &[u8],
) -> Result<String, CommandError> {
    if !status.success() {
        return Err(self_error(format!(
            "verified Barbican setup failed: {}",
            String::from_utf8_lossy(stderr).trim()
        )));
    }
    String::from_utf8(stdout).map_err(self_error)
}

struct PinLock(PathBuf);

impl Drop for PinLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn upgrade(repo: &Path, version: &str, stdout: &mut dyn Write) -> Result<ExitCode, CommandError> {
    let path = repo.join(PIN_FILE);
    let previous = snapshot_pin(&path)?.ok_or_else(|| self_error(
        "no Barbican release pin; run cargo-barbican self init --barbican-version <version> first"
    ))?;
    let budget = Budget::new(true).map_err(self_error)?;
    let root = install_root(repo)?;
    if !root.exists() {
        crate::private_store::PrivateStore::open(&root, &[repo]).map_err(self_error)?;
    }
    let before_install = fs::symlink_metadata(&root).map_err(CommandError::Io)?;
    let destination = root.join(version);
    installer(repo, &destination, version, false, &budget)?;
    let bin = installer(repo, &destination, version, true, &budget)?;

    let lock = repo.join(".barbican-version.lock");
    fs::create_dir(&lock).map_err(|error| self_error(format!(
        "could not lock the Barbican pin: {error}; after interruption, confirm no upgrade is active before removing the empty .barbican-version.lock"
    )))?;
    let _guard = PinLock(lock);
    budget.check().map_err(self_error)?;
    let after_install = fs::symlink_metadata(&root).map_err(CommandError::Io)?;
    if (
        before_install.dev(),
        before_install.ino(),
        before_install.mode(),
        before_install.uid(),
    ) != (
        after_install.dev(),
        after_install.ino(),
        after_install.mode(),
        after_install.uid(),
    ) {
        return Err(self_error(
            "the installation root changed before publication of the pin",
        ));
    }
    if snapshot_pin(&path)?.as_ref() != Some(&previous) {
        return Err(self_error(
            "repository pin changed during installation; review it before retrying",
        ));
    }
    budget.check().map_err(self_error)?;
    if previous.version != version {
        write_file_atomically(&path, &format!("{version}\n")).map_err(CommandError::Io)?;
    }
    writeln!(stdout, "Barbican pin: {} → {version}", previous.version).map_err(CommandError::Io)?;
    writeln!(
        stdout,
        "Verified executable: {}/cargo-barbican",
        escape_render_field(bin.trim_end())
    )
    .map_err(CommandError::Io)?;
    writeln!(
        stdout,
        "The next check runner activates the pinned release on its scoped PATH."
    )
    .map_err(CommandError::Io)?;
    Ok(ExitCode::SUCCESS)
}

fn status(
    repo: &Path,
    approved: Option<&Path>,
    install_dir: Option<&Path>,
    stdout: &mut dyn Write,
) -> Result<ExitCode, CommandError> {
    let candidate = read_pin(&repo.join(PIN_FILE))?;
    let effective = approved.map(|path| approved_pin(path, repo)).transpose()?;
    let expected = effective.as_ref().or(candidate.as_ref());
    let running = env!("CARGO_PKG_VERSION");
    let running_path = env::current_exe().and_then(fs::canonicalize).ok();
    let mut blocked = false;
    writeln!(
        stdout,
        "Barbican setup\n  Repository pin: {}\n  Running release: {running}",
        candidate.as_deref().unwrap_or("unset")
    )
    .map_err(CommandError::Io)?;
    writeln!(
        stdout,
        "  This process executable: {}",
        running_path.as_ref().map_or_else(
            || "unknown".to_owned(),
            |path| escape_render_field(&path.display().to_string())
        )
    )
    .map_err(CommandError::Io)?;
    if let Some(effective) = &effective {
        writeln!(stdout, "  Approved effective pin: {effective}").map_err(CommandError::Io)?;
        if candidate.as_ref() != Some(effective) {
            writeln!(
                stdout,
                "  Candidate pin differs from the approved pin; review it as a proposal."
            )
            .map_err(CommandError::Io)?;
        }
    }
    if let Some(expected) = expected {
        if expected != running {
            blocked = true;
            writeln!(stdout, "  ERROR running release is not {expected}; activate the verified pinned installation").map_err(CommandError::Io)?;
        }
        let destination = match install_dir {
            Some(path) => {
                if !path.is_absolute()
                    || fs::symlink_metadata(path)
                        .is_ok_and(|metadata| metadata.file_type().is_symlink())
                {
                    return Err(self_error(
                        "--install-dir requires an absolute protected version directory",
                    ));
                }
                let actual = path.canonicalize().map_err(CommandError::Io)?;
                if actual.starts_with(repo) || repo.starts_with(&actual) {
                    return Err(self_error(
                        "--install-dir must be outside and separate from the repository",
                    ));
                }
                actual
            }
            None => install_root(repo)?.join(expected),
        };
        let budget = Budget::new(false).map_err(self_error)?;
        match installer(repo, &destination, expected, true, &budget) {
            Ok(bin) => {
                let executable = Path::new(bin.trim_end_matches('\n')).join("cargo-barbican");
                let selection = match &running_path {
                    Some(path) if path == &executable => "matches",
                    Some(_) => "differs",
                    None => "unknown",
                };
                writeln!(stdout, "  Verified installation: {}\n  Verified path comparison for this invocation: {selection}.", escape_render_field(&executable.display().to_string()))
            }
            Err(error) => {
                blocked = true;
                writeln!(
                    stdout,
                    "  ERROR {}. Install the pinned release with verified setup.",
                    escape_render_field(&error.to_string())
                )
            }
        }
        .map_err(CommandError::Io)?;
    } else {
        writeln!(
            stdout,
            "  Suggestion: use self init --barbican-version <version> to opt in to release pinning."
        )
        .map_err(CommandError::Io)?;
    }
    let config_path = repo.join("barbican.toml");
    let config = match fs::symlink_metadata(&config_path) {
        Ok(_) => {
            let budget = Budget::new(false).map_err(self_error)?;
            let bytes = controlled_process::read_bounded(&config_path, 1024 * 1024, &budget)
                .map_err(self_error)?;
            BarbicanConfig::from_toml_str(std::str::from_utf8(&bytes).map_err(self_error)?)
                .map_err(CommandError::Config)?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            writeln!(
                stdout,
                "  Warning: barbican.toml is missing; run self init for the scaffold."
            )
            .map_err(CommandError::Io)?;
            BarbicanConfig::default()
        }
        Err(error) => return Err(CommandError::Io(error)),
    };
    writeln!(stdout, "  Runner prerequisites: trusted rustup, cargo, rustc, rustdoc and scanner delegates from barbican.toml (lockfile scanner: {}).", config.delegates.advisories.lockfile_scanner.as_str()).map_err(CommandError::Io)?;
    for file in ["rust-toolchain.toml", "reviewed-targets.toml"] {
        if !fs::symlink_metadata(repo.join(file)).is_ok_and(|metadata| metadata.is_file()) {
            writeln!(
                stdout,
                "  Warning: {file} must be a regular file for the normal gate."
            )
            .map_err(CommandError::Io)?;
        }
    }
    if config.verify.test_runner == barbican::TestRunner::Nextest {
        writeln!(
            stdout,
            "  Runner prerequisite: cargo-nextest (configured version: {}).",
            config
                .verify
                .nextest_version
                .as_ref()
                .map_or("unset", |version| version.as_str())
        )
        .map_err(CommandError::Io)?;
    }
    for file in [
        "check",
        ".github/workflows/barbican.yml",
        ".github/workflows/barbican-admission.yml",
    ] {
        let Ok(path) = super::loaders::confined_read_path(repo, Path::new(file)) else {
            continue;
        };
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let budget = Budget::new(false).map_err(self_error)?;
        if let Ok(bytes) = controlled_process::read_bounded(&path, 128 * 1024, &budget) {
            let text = String::from_utf8_lossy(&bytes);
            let setup = if text.contains("--bin-dir")
                || text.contains("steps.barbican_pin.outputs.version")
                || text.contains("approved/barbican-version")
                || text.contains("version-file: barbican-version")
            {
                "pinned setup reference found"
            } else {
                "no supported pinned setup identified"
            };
            writeln!(stdout, "  {file}: {setup}. Execution unconfirmed.")
                .map_err(CommandError::Io)?;
        }
    }
    writeln!(stdout, "  Warning: runner selection is unconfirmed by static inspection. In the normal local and CI runner, log the verified absolute executable and use that same path for the gate. Run self status through that path to witness this invocation.").map_err(CommandError::Io)?;
    if config.tools.admission_scope.is_none() {
        writeln!(
            stdout,
            "  Suggestion: see cargo-barbican tool review for reviewed Cargo tools."
        )
        .map_err(CommandError::Io)?;
    }
    if !config.toolchain.require_admission {
        writeln!(
            stdout,
            "  Suggestion: see cargo-barbican toolchain review for optional compiler admission."
        )
        .map_err(CommandError::Io)?;
    }
    if config.verify.nextest_version.is_none() {
        writeln!(
            stdout,
            "  Suggestion: the verify configuration supports an optional exact nextest version."
        )
        .map_err(CommandError::Io)?;
    }
    writeln!(
        stdout,
        "  Suggestion: gatehouse policy-check --ioc can include locked-source IOC review."
    )
    .map_err(CommandError::Io)?;
    Ok(super::exit_code_from_policy_failures(blocked))
}
