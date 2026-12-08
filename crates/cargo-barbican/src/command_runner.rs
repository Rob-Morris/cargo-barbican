use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Output, Stdio};
use std::{
    env,
    ffi::{OsStr, OsString},
    thread,
};

/// A delegated scanner binary cargo-barbican shells out to. Each variant is a
/// cargo subcommand — an executable named `cargo-<name>` on `PATH` — which is
/// why availability is probed by spawning that binary directly rather than
/// through `cargo <name>`: only a direct spawn surfaces a true ENOENT when the
/// binary is absent (spawning `cargo` instead just makes cargo exit non-zero
/// with a "no such command" message, indistinguishable from a runtime error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delegate {
    CargoDeny,
    CargoAudit,
}

impl Delegate {
    pub fn binary(self) -> &'static str {
        match self {
            Self::CargoDeny => "cargo-deny",
            Self::CargoAudit => "cargo-audit",
        }
    }

    pub fn install_command(self) -> &'static str {
        match self {
            Self::CargoDeny => "cargo install --locked cargo-deny@0.19.6",
            Self::CargoAudit => "cargo install --locked cargo-audit@0.22.1",
        }
    }
}

pub trait CommandRunner {
    /// Real process runners return a runner bound to an independently selected installation.
    /// In-memory runners can keep their own simulated toolchain and process boundary.
    fn bind_inventory_tools(
        &self,
        _directory: &Path,
        _admitted_bin: Option<&Path>,
    ) -> Result<Option<RealCommandRunner>, String> {
        Err("runner cannot establish installed inventory tools".into())
    }
    fn git_resolve_commit(
        &self,
        current_dir: &Path,
        reference: &str,
    ) -> Result<String, RunnerError>;
    fn git_show(&self, current_dir: &Path, object: &str) -> Result<String, RunnerError>;
    fn git_workspace_prefix(&self, current_dir: &Path) -> Result<String, RunnerError>;
    /// Runtime command policy reads environment through this boundary so test
    /// runners never inherit unrelated toolchain controls from the test host.
    fn environment_variable(&self, name: &str) -> Option<OsString>;
    /// Whether the delegate binary can be found on `PATH`. `Ok(false)` means a
    /// clean ENOENT (not installed); an `Err` is any other spawn failure and
    /// stays fail-closed. No default impl on purpose: a defaulted `Ok(true)`
    /// would silently fail open if an implementor forgot to override it.
    fn delegate_available(
        &self,
        delegate: Delegate,
        workspace: &Path,
        cwd: &Path,
    ) -> Result<bool, RunnerError>;
    fn rustup_active_toolchain(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn rustc_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn rustdoc_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_metadata(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_metadata_frozen(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_metadata_frozen_for_inventory(
        &self,
        current_dir: &Path,
        targets: &[String],
    ) -> Result<String, String>;
    fn cargo_locate_project_workspace(
        &self,
        current_dir: &Path,
        manifest_path: &Path,
    ) -> Result<String, RunnerError>;
    fn cargo_update_precise(
        &self,
        current_dir: &Path,
        package_id: &str,
        version: &str,
    ) -> Result<(), RunnerError>;
    fn cargo_generate_lockfile(&self, current_dir: &Path) -> Result<(), RunnerError>;
    fn cargo_tree(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn git_diff(
        &self,
        current_dir: &Path,
        commit: &str,
        paths: &[PathBuf],
    ) -> Result<String, RunnerError>;
    fn git_untracked(&self, current_dir: &Path, paths: &[PathBuf]) -> Result<String, RunnerError>;
    fn cargo_audit(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_audit_json(
        &self,
        controlled_cwd: &Path,
        lockfile_path: &Path,
    ) -> Result<CommandOutput, RunnerError>;
    fn cargo_deny_json(
        &self,
        current_dir: &Path,
        config_path: &Path,
        checks: &[barbican::CargoDenyCheck],
    ) -> Result<CommandOutput, RunnerError>;
    fn cargo_build_locked(&self, current_dir: &Path) -> Result<(), RunnerError>;
    fn cargo_test_locked(&self, current_dir: &Path) -> Result<(), RunnerError>;
    fn cargo_nextest_version(&self, current_dir: &Path) -> Result<String, RunnerError>;
    fn cargo_nextest_run_locked(&self, current_dir: &Path) -> Result<(), RunnerError>;
    fn cargo_doctest_locked(
        &self,
        current_dir: &Path,
        packages: &[String],
    ) -> Result<(), RunnerError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    /// The delegate's exit code, or `None` if it was terminated by a signal.
    /// A delegate legitimately exits non-zero when it finds advisories, so
    /// this is consulted only once the structured output has failed to parse:
    /// a non-zero exit there means the delegate itself failed, not that it
    /// reported findings.
    pub exit_code: Option<i32>,
}

#[derive(Debug)]
pub enum RunnerError {
    Spawn(io::Error),
    Exited {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
}

/// The single `RunnerError` renderer: every failed subprocess call renders
/// through here, so the exit code is never silently dropped just because
/// stdout or stderr happened to carry text — the two former sibling
/// renderers (this one and gatehouse's now-removed `render_runner_error`)
/// disagreed on exactly that, one keeping the code and one dropping it
/// whenever output was present.
impl fmt::Display for RunnerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(formatter, "unable to start command: {error}"),
            Self::Exited {
                code,
                stdout,
                stderr,
            } => {
                match code {
                    Some(code) => write!(formatter, "command exited with status {code}")?,
                    None => write!(formatter, "command terminated without an exit code")?,
                }
                if stdout.contains("://")
                    || stderr.contains("://")
                    || stdout.contains("git+")
                    || stderr.contains("git+")
                {
                    return write!(formatter, "; source-bearing command output omitted");
                }
                if !stdout.is_empty() {
                    write!(formatter, "; stdout: {stdout}")?;
                }
                if !stderr.is_empty() {
                    write!(formatter, "; stderr: {stderr}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for RunnerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(error) => Some(error),
            Self::Exited { .. } => None,
        }
    }
}

#[derive(Default)]
pub struct RealCommandRunner {
    selected: Option<crate::inventory_launch::InstalledTools>,
}

impl CommandRunner for RealCommandRunner {
    fn bind_inventory_tools(
        &self,
        directory: &Path,
        admitted_bin: Option<&Path>,
    ) -> Result<Option<Self>, String> {
        Ok(Some(Self {
            selected: Some(crate::inventory_launch::InstalledTools::select(
                directory,
                admitted_bin,
            )?),
        }))
    }

    fn git_resolve_commit(
        &self,
        current_dir: &Path,
        reference: &str,
    ) -> Result<String, RunnerError> {
        run_command(
            current_dir,
            "git",
            [
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{reference}^{{commit}}"),
            ],
        )
    }
    fn git_show(&self, current_dir: &Path, object: &str) -> Result<String, RunnerError> {
        run_command(current_dir, "git", ["show", object])
    }

    fn git_workspace_prefix(&self, current_dir: &Path) -> Result<String, RunnerError> {
        run_command(current_dir, "git", ["rev-parse", "--show-prefix"])
    }

    fn environment_variable(&self, name: &str) -> Option<OsString> {
        env::var_os(name)
    }

    fn delegate_available(
        &self,
        delegate: Delegate,
        workspace: &Path,
        cwd: &Path,
    ) -> Result<bool, RunnerError> {
        let command = if self.selected.is_some() {
            self.delegate_command(delegate, workspace, cwd)
        } else {
            Ok(ProcessCommand::new(delegate.binary()))
        };
        classify_probe_spawn(command.and_then(|mut command| command.arg("--version").output()))
    }

    fn rustup_active_toolchain(&self, current_dir: &Path) -> Result<String, RunnerError> {
        if let Some(tools) = &self.selected {
            return Ok(tools.slot.clone());
        }
        run_command(current_dir, "rustup", ["show", "active-toolchain"])
    }

    fn cargo_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError> {
        self.run_cargo_command(current_dir, ["--version", "--verbose"])
    }

    fn rustc_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError> {
        if self.selected.is_none() {
            return run_command(current_dir, "rustc", ["--version", "--verbose"]);
        }
        let mut command = self.prepared_cargo_tool_command(current_dir, "rustc");
        command.args(["--version", "--verbose"]);
        stdout_from_output(run_prepared_command(command)?)
    }

    fn rustdoc_verbose_version(&self, current_dir: &Path) -> Result<String, RunnerError> {
        if self.selected.is_none() {
            return run_command(current_dir, "rustdoc", ["--version", "--verbose"]);
        }
        let mut command = self.prepared_cargo_tool_command(current_dir, "rustdoc");
        command.args(["--version", "--verbose"]);
        stdout_from_output(run_prepared_command(command)?)
    }

    fn cargo_metadata(&self, current_dir: &Path) -> Result<String, RunnerError> {
        self.run_cargo_command(current_dir, ["metadata", "--format-version", "1"])
    }

    fn cargo_metadata_frozen(&self, current_dir: &Path) -> Result<String, RunnerError> {
        stdout_from_output(run_prepared_command(
            self.frozen_metadata_command(current_dir),
        )?)
    }

    fn cargo_metadata_frozen_for_inventory(
        &self,
        current_dir: &Path,
        targets: &[String],
    ) -> Result<String, String> {
        let tools = self
            .selected
            .as_ref()
            .ok_or_else(|| "inventory requires a bound installed toolchain".to_owned())?;
        tools.check_targets(targets)?;
        let mut command = self.frozen_metadata_command(current_dir);
        // Cargo treats an explicitly empty value as the highest-priority flag
        // source. The unfiltered graph does not depend on compiler flags.
        command
            .env("CARGO_ENCODED_RUSTFLAGS", "")
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .args(["--config", "unstable.json-target-spec=false"]);
        run_prepared_command(command)
            .and_then(stdout_from_output)
            .map_err(|_| {
                "frozen Cargo metadata failed; inspect the cached dependency inputs and retry"
                    .to_owned()
            })
    }

    fn cargo_locate_project_workspace(
        &self,
        current_dir: &Path,
        manifest_path: &Path,
    ) -> Result<String, RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        if let Some(tools) = &self.selected {
            tools.bind_probe_compiler(&mut command);
        }
        command.args([
            "locate-project",
            "--workspace",
            "--message-format",
            "plain",
            "--manifest-path",
        ]);
        command.arg(manifest_path);
        stdout_from_output(run_prepared_command(command)?)
    }

    fn cargo_update_precise(
        &self,
        current_dir: &Path,
        package_id: &str,
        version: &str,
    ) -> Result<(), RunnerError> {
        self.run_cargo_command_status(
            current_dir,
            [
                "update",
                "--workspace",
                "-p",
                package_id,
                "--precise",
                version,
            ],
        )
    }

    fn git_diff(
        &self,
        current_dir: &Path,
        commit: &str,
        paths: &[PathBuf],
    ) -> Result<String, RunnerError> {
        let mut command = ProcessCommand::new("git");
        command
            .current_dir(current_dir)
            .args(["diff", commit, "--"]);
        for path in paths {
            command.arg(path);
        }

        stdout_from_output(run_prepared_command(command)?)
    }

    fn git_untracked(&self, current_dir: &Path, paths: &[PathBuf]) -> Result<String, RunnerError> {
        let mut command = ProcessCommand::new("git");
        command.current_dir(current_dir).args([
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ]);
        for path in paths {
            command.arg(path);
        }

        stdout_from_output(run_prepared_command(command)?)
    }

    fn cargo_generate_lockfile(&self, current_dir: &Path) -> Result<(), RunnerError> {
        self.run_cargo_command_status(current_dir, ["generate-lockfile"])
    }

    fn cargo_tree(&self, current_dir: &Path) -> Result<String, RunnerError> {
        self.run_cargo_command(current_dir, ["tree", "--edges", "normal"])
    }

    fn cargo_audit(&self, current_dir: &Path) -> Result<String, RunnerError> {
        let mut command =
            self.prepared_cargo_tool_command(current_dir, Delegate::CargoAudit.binary());
        command.arg("audit");
        stdout_from_output(run_prepared_command(command)?)
    }

    fn cargo_audit_json(
        &self,
        controlled_cwd: &Path,
        lockfile_path: &Path,
    ) -> Result<CommandOutput, RunnerError> {
        let workspace = lockfile_path.parent().unwrap_or(controlled_cwd);
        let mut command = self
            .delegate_command(Delegate::CargoAudit, workspace, controlled_cwd)
            .map_err(RunnerError::Spawn)?;
        command
            .args(["audit", "--json", "-f"])
            .arg(lockfile_path)
            .arg("-d");
        let database = self
            .selected
            .as_ref()
            .and_then(|_| cargo_home_for_process(workspace, |n| env::var_os(n)))
            .map(|home| home.join("advisory-db"))
            .unwrap_or_else(advisory_database_path);
        command.arg(database);

        output_from_prepared_command(command)
    }

    fn cargo_deny_json(
        &self,
        current_dir: &Path,
        config_path: &Path,
        checks: &[barbican::CargoDenyCheck],
    ) -> Result<CommandOutput, RunnerError> {
        let mut command = self
            .delegate_command(Delegate::CargoDeny, current_dir, current_dir)
            .map_err(RunnerError::Spawn)?;
        command.args(["--locked", "-f", "json", "check", "-c"]);
        command.arg(config_path);
        for check in checks {
            command.arg(check.as_str());
        }

        output_from_prepared_command(command)
    }

    fn cargo_build_locked(&self, current_dir: &Path) -> Result<(), RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args(["build", "--locked"]);

        streamed_command_status(command)
    }

    fn cargo_test_locked(&self, current_dir: &Path) -> Result<(), RunnerError> {
        self.run_cargo_test_locked(current_dir)
    }

    fn cargo_nextest_version(&self, current_dir: &Path) -> Result<String, RunnerError> {
        self.run_cargo_command(current_dir, ["nextest", "--version"])
    }

    fn cargo_nextest_run_locked(&self, current_dir: &Path) -> Result<(), RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args([
            "nextest",
            "run",
            "--locked",
            "--retries",
            "0",
            "--profile",
            "default",
            "--ignore-default-filter",
            "--no-tests",
            "pass",
            "--fail-fast",
        ]);
        streamed_command_status(command)
    }

    fn cargo_doctest_locked(
        &self,
        current_dir: &Path,
        packages: &[String],
    ) -> Result<(), RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args(["test", "--doc", "--locked"]);
        for package in packages {
            command.args(["--package", package]);
        }
        streamed_command_status(command)
    }
}

fn run_command<const N: usize>(
    current_dir: &Path,
    program: &str,
    args: [&str; N],
) -> Result<String, RunnerError> {
    let mut command = ProcessCommand::new(program);
    command.current_dir(current_dir).args(args);

    stdout_from_output(run_prepared_command(command)?)
}

/// The build/test delegates stream to the caller's terminal instead of being
/// captured: their output is never parsed, and a long `cargo test` run with
/// nothing on screen reads as a hang. Delegate stderr is distinguished from
/// cargo-barbican's reserved `FAIL ` lines, and stdin stays closed so delegates
/// cannot block on or consume operator input. The `Exited` output fields stay
/// empty because nothing was captured.
fn streamed_command_status(mut command: ProcessCommand) -> Result<(), RunnerError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped());

    let mut child = command.spawn().map_err(RunnerError::Spawn)?;
    let child_stderr = child
        .stderr
        .take()
        .expect("piped delegate stderr should be available");
    let stderr_forwarder = thread::spawn(move || {
        let stderr = io::stderr();
        forward_delegate_stderr(child_stderr, stderr.lock())
    });

    let status = child.wait().map_err(RunnerError::Spawn)?;
    stderr_forwarder
        .join()
        .map_err(|_| RunnerError::Spawn(io::Error::other("delegate stderr forwarder panicked")))?
        .map_err(RunnerError::Spawn)?;

    if status.success() {
        Ok(())
    } else {
        Err(RunnerError::Exited {
            code: status.code(),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

fn forward_delegate_stderr(mut source: impl Read, mut destination: impl Write) -> io::Result<()> {
    const PREFIX: &[u8] = b"delegate stderr: ";
    let mut buffer = [0_u8; 8 * 1024];
    let mut line_start = true;

    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }

        let mut offset = 0;
        while offset < read {
            if line_start {
                destination.write_all(PREFIX)?;
            }

            let end = buffer[offset..read]
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(read, |position| offset + position + 1);
            destination.write_all(&buffer[offset..end])?;
            line_start = buffer[end - 1] == b'\n';
            offset = end;
        }
        destination.flush()?;
    }

    Ok(())
}

impl RealCommandRunner {
    fn delegate_command(
        &self,
        delegate: Delegate,
        workspace: &Path,
        cwd: &Path,
    ) -> io::Result<ProcessCommand> {
        use std::os::unix::fs::PermissionsExt;
        if self.selected.is_none() {
            return Ok(self.prepared_cargo_tool_command(cwd, delegate.binary()));
        }
        let original =
            env::var_os("PATH").ok_or_else(|| io::Error::other("scanner PATH unavailable"))?;
        let mut unavailable = io::ErrorKind::NotFound;
        for directory in env::split_paths(&original) {
            let candidate = cwd.join(directory).join(delegate.binary());
            match std::fs::metadata(&candidate) {
                Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => {
                    let mut command = self.prepared_cargo_tool_command(cwd, &candidate);
                    if let Some(tools) = &self.selected {
                        tools.bind_probe_compiler(&mut command);
                    }
                    let home =
                        cargo_home_for_process(workspace, |n| env::var_os(n)).ok_or_else(|| {
                            io::Error::other("set CARGO_HOME before scanner dispatch")
                        })?;
                    command.env("CARGO_HOME", home);
                    return Ok(command);
                }
                Ok(_) => unavailable = io::ErrorKind::PermissionDenied,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::from(unavailable))
    }

    fn run_cargo_command<const N: usize>(
        &self,
        current_dir: &Path,
        args: [&str; N],
    ) -> Result<String, RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args(args);

        stdout_from_output(run_prepared_command(command)?)
    }

    fn run_cargo_command_status<const N: usize>(
        &self,
        current_dir: &Path,
        args: [&str; N],
    ) -> Result<(), RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args(args);

        stdout_from_output(run_prepared_command(command)?).map(|_| ())
    }

    fn frozen_metadata_command(&self, current_dir: &Path) -> ProcessCommand {
        let mut command = self.prepared_cargo_command(current_dir);
        if let Some(tools) = &self.selected {
            tools.bind_probe_compiler(&mut command);
        }
        command.args(["metadata", "--format-version", "1", "--frozen"]);
        command
    }

    fn run_cargo_test_locked(&self, current_dir: &Path) -> Result<(), RunnerError> {
        let mut command = self.prepared_cargo_command(current_dir);
        command.args(["test", "--locked"]);

        if should_force_serial_nested_tests() {
            command.env("RUST_TEST_THREADS", "1");
        }

        streamed_command_status(command)
    }

    fn prepared_cargo_command(&self, current_dir: &Path) -> ProcessCommand {
        self.prepared_cargo_tool_command(current_dir, "cargo")
    }

    fn prepared_cargo_tool_command(
        &self,
        current_dir: &Path,
        program: impl AsRef<Path>,
    ) -> ProcessCommand {
        let program = program.as_ref();
        let mut command = match &self.selected {
            Some(tools) => tools.command(program, current_dir),
            None => ProcessCommand::new(program),
        };
        command.current_dir(current_dir);

        for (name, _) in env::vars_os() {
            if should_strip_from_nested_cargo_env(&name) {
                command.env_remove(name);
            }
        }

        command
    }
}

fn should_strip_from_nested_cargo_env(name: &OsStr) -> bool {
    let name = name.to_string_lossy();

    if matches!(
        name.as_ref(),
        "CARGO_MAKEFLAGS"
            | "CARGO_TARGET_TMPDIR"
            | "DYLD_FALLBACK_LIBRARY_PATH"
            | "DYLD_LIBRARY_PATH"
            | "LD_LIBRARY_PATH"
            | "MAKEFLAGS"
            | "MFLAGS"
            | "NUM_JOBS"
            | "OUT_DIR"
            | "RUST_RECURSION_COUNT"
    ) {
        return true;
    }

    if !name.starts_with("CARGO_") {
        return false;
    }

    !should_preserve_cargo_env(name.as_ref())
}

fn should_preserve_cargo_env(name: &str) -> bool {
    matches!(name, "CARGO_HOME" | "CARGO_TARGET_DIR")
        || name.starts_with("CARGO_ALIAS_")
        || name.starts_with("CARGO_BUILD_")
        || name.starts_with("CARGO_HTTP_")
        || name.starts_with("CARGO_INSTALL_")
        || name.starts_with("CARGO_NET_")
        || name.starts_with("CARGO_PROFILE_")
        || name.starts_with("CARGO_REGISTRIES_")
        || name.starts_with("CARGO_REGISTRY_")
        || name.starts_with("CARGO_TARGET_")
        || name.starts_with("CARGO_TERM_")
        || name.starts_with("CARGO_UNSTABLE_")
}

fn should_force_serial_nested_tests() -> bool {
    should_force_serial_nested_tests_with_env(
        env::var_os("RUST_TEST_THREADS").is_some(),
        env::var_os("CARGO_MANIFEST_DIR").is_some(),
    )
}

fn should_force_serial_nested_tests_with_env(
    has_rust_test_threads_override: bool,
    running_inside_cargo: bool,
) -> bool {
    running_inside_cargo && !has_rust_test_threads_override
}

fn run_prepared_command(mut command: ProcessCommand) -> Result<Output, RunnerError> {
    command.output().map_err(RunnerError::Spawn)
}

fn output_from_prepared_command(command: ProcessCommand) -> Result<CommandOutput, RunnerError> {
    let output = run_prepared_command(command)?;
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        exit_code: output.status.code(),
    })
}

/// A `NotFound` spawn error is the one benign outcome — the binary simply is
/// not installed — and resolves to `Ok(false)`. Every other spawn error stays
/// fail-closed as `Err`. A spawned process that exits (even non-zero) proves
/// the binary exists, so any `Ok(_)` output means available.
fn classify_probe_spawn(spawn: io::Result<Output>) -> Result<bool, RunnerError> {
    match spawn {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(RunnerError::Spawn(error)),
    }
}

fn stdout_from_output(output: Output) -> Result<String, RunnerError> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(RunnerError::Exited {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

pub(crate) fn cargo_home_from_environment(
    mut lookup: impl FnMut(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    lookup("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| lookup("HOME").map(|home| PathBuf::from(home).join(".cargo")))
}

pub(crate) fn cargo_home_for_process(
    cwd: &Path,
    mut lookup: impl FnMut(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    if let Some(home) = lookup("CARGO_HOME").filter(|value| !value.is_empty()) {
        return Some(cwd.join(home));
    }
    lookup("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join(".cargo"))
}

fn advisory_database_path() -> PathBuf {
    cargo_home_from_environment(|name| env::var_os(name))
        .unwrap_or_else(|| PathBuf::from(".cargo"))
        .join("advisory-db")
}

#[cfg(test)]
mod tests {
    #[test]
    fn direct_resolver_environment_is_removed_from_nested_cargo() {
        assert!(super::should_strip_from_nested_cargo_env(
            std::ffi::OsStr::new("CARGO_RESOLVER_LOCKFILE_PATH")
        ));
        assert!(super::should_strip_from_nested_cargo_env(
            std::ffi::OsStr::new("CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS")
        ));
    }

    use std::env;
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::process::{Command as ProcessCommand, Stdio};

    use super::{
        RunnerError, cargo_home_from_environment, classify_probe_spawn, forward_delegate_stderr,
        should_force_serial_nested_tests_with_env, should_strip_from_nested_cargo_env,
        streamed_command_status,
    };

    #[test]
    fn cargo_process_home_follows_the_actual_child_directory() {
        use std::path::Path;
        for (value, expected) in [
            (None, "/operator/.cargo"),
            (Some(""), "/operator/.cargo"),
            (Some("relative"), "/workspace/member/relative"),
            (Some("/cache"), "/cache"),
        ] {
            let home =
                super::cargo_home_for_process(Path::new("/workspace/member"), |name| match name {
                    "CARGO_HOME" => value.map(Into::into),
                    "HOME" => Some("/operator".into()),
                    _ => None,
                });
            assert_eq!(home.as_deref(), Some(Path::new(expected)));
        }
    }

    #[test]
    fn cargo_home_prefers_cargo_home_then_falls_back_to_home() {
        let cargo_home = cargo_home_from_environment(|name| match name {
            "CARGO_HOME" => Some("/cargo-home".into()),
            "HOME" => Some("/home".into()),
            _ => None,
        });
        assert_eq!(cargo_home, Some("/cargo-home".into()));

        let home_fallback =
            cargo_home_from_environment(|name| (name == "HOME").then(|| "/home".into()));
        assert_eq!(home_fallback, Some("/home/.cargo".into()));
    }

    #[test]
    fn probe_treats_missing_binary_as_unavailable_not_an_error() {
        let outcome = classify_probe_spawn(Err(io::Error::from(io::ErrorKind::NotFound)));
        assert!(!outcome.expect("ENOENT should be a clean unavailable"));
    }

    #[test]
    fn probe_keeps_other_spawn_failures_fail_closed() {
        let outcome = classify_probe_spawn(Err(io::Error::from(io::ErrorKind::PermissionDenied)));
        assert!(matches!(outcome, Err(RunnerError::Spawn(_))));
    }

    #[test]
    fn strips_cargo_run_metadata_from_nested_cargo_commands() {
        for name in [
            "CARGO_BIN_NAME",
            "CARGO_BIN_EXE_cargo_barbican",
            "CARGO_CRATE_NAME",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_MAKEFLAGS",
            "CARGO_MANIFEST_DIR",
            "CARGO_MANIFEST_PATH",
            "CARGO_PKG_NAME",
            "CARGO_PRIMARY_PACKAGE",
            "CARGO_TARGET_TMPDIR",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "MAKEFLAGS",
            "MFLAGS",
            "NUM_JOBS",
            "OUT_DIR",
            "RUST_RECURSION_COUNT",
        ] {
            assert!(should_strip_from_nested_cargo_env(OsStr::new(name)));
        }
    }

    #[test]
    fn preserves_user_level_cargo_configuration_env() {
        for name in [
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "CARGO_TERM_COLOR",
            "CARGO_HTTP_TIMEOUT",
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "PATH",
            "HOME",
        ] {
            assert!(!should_strip_from_nested_cargo_env(OsStr::new(name)));
        }
    }

    #[test]
    fn exited_error_with_no_captured_output_renders_status_only() {
        let error = RunnerError::Exited {
            code: Some(101),
            stdout: String::new(),
            stderr: String::new(),
        };
        assert_eq!(error.to_string(), "command exited with status 101");
    }

    #[test]
    fn delegate_stderr_lines_receive_a_distinguishing_prefix() {
        let mut forwarded = Vec::new();

        forward_delegate_stderr(
            &b"FAIL counterfeit failure\nwarning from delegate\nFAIL without newline"[..],
            &mut forwarded,
        )
        .expect("delegate stderr should forward");

        let rendered = String::from_utf8(forwarded).expect("forwarded stderr should be utf8");
        assert_eq!(
            rendered,
            "delegate stderr: FAIL counterfeit failure\ndelegate stderr: warning from delegate\ndelegate stderr: FAIL without newline"
        );
        assert!(rendered.lines().all(|line| !line.starts_with("FAIL ")));
    }

    #[cfg(unix)]
    #[test]
    fn streamed_commands_override_configured_stdin_with_null() {
        let input_path = env::temp_dir().join(format!(
            "cargo-barbican-streamed-stdin-{}",
            std::process::id()
        ));
        fs::write(&input_path, b"operator input\n").expect("test stdin should write");
        let input = fs::File::open(&input_path).expect("test stdin should open");

        let mut command = ProcessCommand::new("sh");
        command
            .args(["-c", "if IFS= read -r _; then exit 42; fi"])
            .stdin(Stdio::from(input));
        let result = streamed_command_status(command);

        fs::remove_file(input_path).expect("test stdin should clean up");
        assert!(result.is_ok(), "streamed command inherited readable stdin");
    }

    #[test]
    fn forces_serial_nested_tests_only_for_self_hosted_cargo_without_override() {
        assert!(should_force_serial_nested_tests_with_env(false, true));
        assert!(!should_force_serial_nested_tests_with_env(true, true));
        assert!(!should_force_serial_nested_tests_with_env(false, false));
    }
}
