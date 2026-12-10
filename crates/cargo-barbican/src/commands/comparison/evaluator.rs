//! Native processes available during evidence collection. Every permitted child
//! starts in checker-controlled storage with an explicit environment.
use super::inputs::Inputs;
use crate::command_runner::{CommandOutput, CommandRunner, Delegate, RunnerError};
use crate::controlled_process::{
    self as process, Budget, Executable, ProcessOutput, Result, base_environment,
    capture_native_evaluator, evaluator_version, native_host, protected_ancestors,
    qualify_native_version, read_bounded,
};
use serde_json::{Value, json};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Seek, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

type Environment = BTreeMap<OsString, OsString>;
type RunnerResult<T> = std::result::Result<T, RunnerError>;

fn runner_error(message: impl Into<String>) -> RunnerError {
    RunnerError::Spawn(io::Error::other(message.into()))
}

fn success(output: ProcessOutput, operation: &str) -> Result<Vec<u8>> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!("{operation} failed ({})", output.status))
    }
}

pub(super) fn full_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) struct ExactGit<'a> {
    root: PathBuf,
    git: Executable,
    budget: &'a Budget,
}

impl<'a> ExactGit<'a> {
    pub(super) fn capture(repo: &Path, git_path: &Path, budget: &'a Budget) -> Result<Self> {
        let root = fs::canonicalize(repo).map_err(process::err)?;
        require_physical_selection(git_path, &root)?;
        let executable = Executable::capture(git_path, budget)?;
        // Apple's platform Git launcher is a system-managed universal binary.
        if !(cfg!(target_os = "macos") && executable.path == Path::new("/usr/bin/git")) {
            process::require_native_executable(&executable.path)?;
        }
        let git = Self {
            root,
            git: executable,
            budget,
        };
        let version = git.read(&["--version"]).map_err(|_| {
            "comparison requires Git with --no-lazy-fetch; supply a protected Git 2.45+ executable using --git"
        })?;
        if !version.starts_with(b"git version ") {
            return Err("comparison Git did not identify itself".into());
        }
        let top = git.read(&["rev-parse", "--show-toplevel"])?;
        if top.strip_suffix(b"\n") != Some(git.root.as_os_str().as_encoded_bytes()) {
            return Err("comparison requires the actual Git checkout root".into());
        }
        Ok(git)
    }

    fn read(&self, args: &[&str]) -> Result<Vec<u8>> {
        self.read_with_input(args, Stdio::null())
    }

    fn read_with_input(&self, args: &[&str], input: Stdio) -> Result<Vec<u8>> {
        let mut argv: Vec<OsString> = [
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--literal-pathspecs",
            "-C",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        argv.push(self.root.as_os_str().to_owned());
        argv.extend(args.iter().map(Into::into));
        let env = [
            ("PATH", "/usr/bin:/bin"),
            ("LC_ALL", "C"),
            ("HOME", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_ALLOW_PROTOCOL", ""),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_OPTIONAL_LOCKS", "0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
        let output =
            process::run_with_input(&self.git, &argv, Path::new("/"), &env, self.budget, input)?;
        success(output, "reading the local Git baseline")
    }

    pub(super) fn resolve(&self, requested: &str) -> Result<String> {
        if !full_object_id(requested) {
            return Err("baseline must be a full lowercase Git commit ID".into());
        }
        let resolved = self.read(&[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{requested}^{{commit}}"),
        ])?;
        if resolved.strip_suffix(b"\n") != Some(requested.as_bytes()) {
            return Err("Git baseline did not resolve to the exact requested commit".into());
        }
        Ok(requested.to_owned())
    }

    pub(super) fn manifest_paths(
        &self,
        commit: &str,
        search_roots: &[PathBuf],
    ) -> Result<Vec<PathBuf>> {
        if !full_object_id(commit) {
            return Err("baseline must be a full lowercase Git commit ID".into());
        }
        if search_roots.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["ls-tree", "-rz", "--full-tree", commit, "--"];
        let mut checked = std::collections::BTreeSet::new();
        for root in search_roots {
            if root == Path::new(".") {
                args.push(".");
                continue;
            }
            // A filesystem walk started inside an excluded directory can see
            // descendants that a recursive Git scan would omit.
            if root.components().any(|part| {
                matches!(part, Component::Normal(name) if name == "target" || name == ".git")
            }) {
                return Err("baseline workspace glob starts inside an excluded directory".into());
            }
            let mut prefix = PathBuf::new();
            for component in root.components() {
                let Component::Normal(name) = component else {
                    return Err("invalid baseline workspace search root".into());
                };
                prefix.push(name);
                if !checked.insert(prefix.clone()) {
                    continue;
                }
                let name = prefix
                    .to_str()
                    .ok_or("baseline workspace path is not UTF-8")?;
                let entry = self.read(&["ls-tree", "-z", "--full-tree", commit, "--", name])?;
                if entry.is_empty() && prefix == Path::new("crates") && root == &prefix {
                    continue;
                }
                if !entry.starts_with(b"040000 tree ") {
                    return Err("baseline workspace search root or ancestor is missing or not a regular tree".into());
                }
            }
            if prefix.as_os_str().is_empty() {
                return Err("empty baseline workspace search root".into());
            }
            args.push(
                root.to_str()
                    .ok_or("baseline workspace path is not UTF-8")?,
            );
        }
        baseline_manifest_paths(&self.read(&args)?)
    }

    pub(super) fn file(&self, commit: &str, path: &Path) -> Result<Option<Vec<u8>>> {
        if !full_object_id(commit)
            || !path.components().all(|p| matches!(p, Component::Normal(_)))
            || path.as_os_str().is_empty()
        {
            return Err("invalid Git baseline file selector".into());
        }
        let path = path.to_str().ok_or("baseline file name is not UTF-8")?;
        let entry = self.read(&["ls-tree", "-z", "--full-tree", commit, "--", path])?;
        if entry.is_empty() {
            return Ok(None);
        }
        let entry = std::str::from_utf8(&entry).map_err(process::err)?;
        let (header, name) = entry.split_once('\t').ok_or("invalid Git tree entry")?;
        let fields: Vec<_> = header.split(' ').collect();
        if name.strip_suffix('\0') != Some(path)
            || fields.len() != 3
            || !matches!(fields[0], "100644" | "100755")
            || fields[1] != "blob"
            || !full_object_id(fields[2])
        {
            return Err("baseline file is not a regular blob at the exact requested path".into());
        }
        self.read(&["cat-file", "blob", fields[2]]).map(Some)
    }

    pub(super) fn materialise(&self, commit: &str, destination: &Path) -> Result<()> {
        let tree = self.read(&["ls-tree", "-rlz", "--full-tree", commit])?;
        let mut directories = BTreeSet::new();
        let mut batch = Vec::new();
        let mut batch_bytes = 0;
        let input_path = destination
            .parent()
            .ok_or("preview workspace lacks private parent")?
            .join("git-objects");
        for entry in tree
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
        {
            let entry = std::str::from_utf8(entry).map_err(process::err)?;
            let (header, name) = entry.split_once('\t').ok_or("invalid Git tree entry")?;
            let fields: Vec<_> = header.split_ascii_whitespace().collect();
            let ["100644" | "100755", "blob", object, size] = fields.as_slice() else {
                return Err(format!(
                    "update preview requires regular tracked files; unsupported Git entry {name:?}"
                ));
            };
            if !full_object_id(object) {
                return Err("invalid Git blob identity".into());
            }
            let size: u64 = size.parse().map_err(process::err)?;
            // Include the batch header and separator in the controlled subprocess stream limit.
            let encoded = size
                .checked_add(128)
                .filter(|size| *size <= process::STREAM_LIMIT)
                .ok_or_else(|| {
                    format!("tracked update preview file exceeds the Git capture limit: {name:?}")
                })?;
            if batch_bytes + encoded > process::STREAM_LIMIT {
                self.write_blob_batch(&batch, destination, &input_path)?;
                batch.clear();
                batch_bytes = 0;
            }

            let relative = crate::verified_source::safe_relative(name)?;
            if name
                .split('/')
                .any(|part| part.eq_ignore_ascii_case(".git"))
            {
                return Err(format!("invalid update preview path {name:?}"));
            }
            let mut parent = PathBuf::new();
            for component in relative
                .parent()
                .expect("relative file has a parent")
                .components()
            {
                parent.push(component);
                if directories.insert(parent.clone()) {
                    self.budget.materialise(0)?;
                    // Native file systems may equate distinct Git spellings.
                    fs::create_dir(destination.join(&parent)).map_err(|e| {
                        format!("cannot materialise exact Git directory {:?}: {e}", parent)
                    })?;
                }
            }
            batch.push((name, *object, size));
            batch_bytes += encoded;
        }
        if !batch.is_empty() {
            self.write_blob_batch(&batch, destination, &input_path)?;
        }
        Ok(())
    }

    fn write_blob_batch(
        &self,
        entries: &[(&str, &str, u64)],
        destination: &Path,
        input_path: &Path,
    ) -> Result<()> {
        let mut input = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(input_path)
            .map_err(process::err)?;
        for (_, object, _) in entries {
            writeln!(input, "{object}").map_err(process::err)?;
        }
        input.rewind().map_err(process::err)?;
        // The open file supplies stdin without leaving a path for later consumers.
        fs::remove_file(input_path).map_err(process::err)?;
        let output = self.read_with_input(&["cat-file", "--batch"], Stdio::from(input))?;
        let mut remainder = output.as_slice();
        for (name, object, size) in entries {
            let header = format!("{object} blob {size}\n");
            let bytes = remainder
                .strip_prefix(header.as_bytes())
                .ok_or("unexpected Git blob response")?;
            let (contents, tail) = bytes
                .split_at_checked(*size as usize)
                .ok_or("truncated Git blob response")?;
            remainder = tail
                .strip_prefix(b"\n")
                .ok_or("missing Git blob separator")?;
            crate::verified_source::write_source(destination, name, 0o600, contents, self.budget)?;
        }
        if !remainder.is_empty() {
            return Err("unexpected trailing Git blob response".into());
        }
        Ok(())
    }
}

fn baseline_manifest_paths(tree: &[u8]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in tree.split(|b| *b == 0).filter(|entry| !entry.is_empty()) {
        if !entry.starts_with(b"100644 blob ") && !entry.starts_with(b"100755 blob ") {
            return Err(
                "baseline manifest search encountered an unsupported link or tree entry".into(),
            );
        }
        let sep = entry
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("invalid baseline tree entry")?;
        let name = &entry[sep + 1..];
        if name != b"Cargo.toml" && !name.ends_with(b"/Cargo.toml") {
            continue;
        }
        if name
            .split(|b| *b == b'/')
            .any(|part| part == b".git" || part == b"target")
        {
            return Err("tracked baseline manifest inside an excluded workspace directory".into());
        }
        paths.push(PathBuf::from(
            std::str::from_utf8(name).map_err(process::err)?,
        ));
    }
    Ok(paths)
}

pub(super) fn require_physical_selection(path: &Path, repo: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.starts_with(repo)
        || fs::canonicalize(path).map_err(process::err)? != path
    {
        return Err("supply an absolute physical evaluator or cache path outside the candidate, without symlink aliases".into());
    }
    Ok(())
}

pub(super) fn external_directory(path: &Path, repo: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.starts_with(repo)
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err(
            "comparison requires absolute operator-provisioned directories outside the checkout"
                .into(),
        );
    }
    let path = fs::canonicalize(path).map_err(process::err)?;
    if !path.is_dir() || path.starts_with(repo) || repo.starts_with(&path) {
        return Err("comparison requires independent directories outside the checkout".into());
    }
    protected_ancestors(&path)?;
    Ok(path)
}

fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.to_string()),
    }
}

// Cargo is launched from scratch with --manifest-path. Qualify the original
// checkout too, so ignoring an unrecognised control cannot manufacture parity.
fn check_configuration(repo: &Path, cargo_home: &Path) -> Result<bool> {
    let mut deployment_target = false;
    for dir in repo.ancestors() {
        let dot_cargo = dir.join(".cargo");
        if !absent(&dot_cargo)?
            && !fs::symlink_metadata(&dot_cargo)
                .map_err(process::err)?
                .is_dir()
        {
            return Err("comparison requires a real .cargo configuration directory".into());
        }
        for relative in [".cargo/config", ".cargo/config.toml"] {
            let path = dir.join(relative);
            if absent(&path)? {
                continue;
            }
            if dir != repo || relative != ".cargo/config.toml" || !literal_deployment_target(&path)?
            {
                return Err(
                    "unqualified effective Cargo configuration in the checkout or an ancestor"
                        .into(),
                );
            }
            deployment_target = true;
        }
        for relative in [
            "deny.exceptions.toml",
            ".deny.exceptions.toml",
            ".cargo/deny.exceptions.toml",
        ] {
            if !absent(&dir.join(relative))? {
                return Err("cargo-deny local exception files require separate authority".into());
            }
        }
    }
    for name in ["config", "config.toml", "audit.toml"] {
        if !absent(&cargo_home.join(name))? {
            return Err("unqualified configuration in the supplied Cargo home".into());
        }
    }
    Ok(deployment_target)
}

fn literal_deployment_target(path: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(path).map_err(process::err)?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Ok(false);
    }
    barbican::cargo_config::comparison_deployment_target(
        &fs::read_to_string(path).map_err(process::err)?,
    )
    .map_err(process::err)
}

pub(super) struct Evaluation<'a> {
    repo: PathBuf,
    candidate: &'a Inputs,
    cargo_home: PathBuf,
    scratch: PathBuf,
    cargo: Executable,
    rustc: Executable,
    rustdoc: Executable,
    deny: Executable,
    audit: Option<Executable>,
    host: String,
    release: &'static str,
    environment: Environment,
    metadata: OnceCell<String>,
    scanner_graph: OnceCell<Value>,
    budget: &'a Budget,
}

impl<'a> Evaluation<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture(
        repo: &Path,
        candidate: &'a Inputs,
        release: &'static str,
        toolchain_bin: &Path,
        cargo_home: &Path,
        cargo_deny: &Path,
        cargo_audit: Option<&Path>,
        scratch: &Path,
        budget: &'a Budget,
    ) -> Result<Self> {
        let repo = fs::canonicalize(repo).map_err(process::err)?;
        require_physical_selection(toolchain_bin, &repo)?;
        require_physical_selection(cargo_home, &repo)?;
        let toolchain_bin = external_directory(toolchain_bin, &repo)?;
        let cargo_home = external_directory(cargo_home, &repo)?;
        let scratch = external_directory(scratch, &repo)?;
        let scratch_metadata = scratch.metadata().map_err(process::err)?;
        if scratch_metadata.uid() != crate::private_store::effective_owner()?
            || scratch_metadata.permissions().mode() & 0o077 != 0
            || fs::read_dir(&scratch)
                .map_err(process::err)?
                .next()
                .is_some()
        {
            return Err("comparison requires a new private empty evaluator directory".into());
        }
        let deployment_target = check_configuration(&repo, &cargo_home)?;
        let host = native_host()?;
        let sysroot = toolchain_bin
            .parent()
            .ok_or("toolchain bin has no parent")?;
        if toolchain_bin.file_name() != Some(OsStr::new("bin"))
            || !sysroot.join("lib/rustlib").join(&host).join("lib").is_dir()
        {
            return Err(
                "select the direct bin directory of a provisioned native Rust distribution".into(),
            );
        }
        let capture = |path: &Path| -> Result<Executable> {
            require_physical_selection(path, &repo)?;
            capture_native_evaluator(path, budget)
        };
        let cargo = capture(&toolchain_bin.join("cargo"))?;
        let rustc = capture(&toolchain_bin.join("rustc"))?;
        let rustdoc = capture(&toolchain_bin.join("rustdoc"))?;
        if cargo.sha256 == rustc.sha256
            || cargo.sha256 == rustdoc.sha256
            || rustc.sha256 == rustdoc.sha256
        {
            return Err("proxy executables cannot identify a direct Rust distribution".into());
        }
        let deny = capture(cargo_deny)?;
        let audit = cargo_audit.map(capture).transpose()?;
        let mut environment = base_environment(&scratch, &cargo_home, &rustc.path);
        environment.insert("CARGO".into(), cargo.path.as_os_str().to_owned());
        environment.insert("RUSTDOC".into(), rustdoc.path.as_os_str().to_owned());
        environment.insert("CARGO_ENCODED_RUSTFLAGS".into(), "".into());
        environment.insert("CARGO_NET_OFFLINE".into(), "true".into());
        environment.insert(
            "CARGO_TARGET_DIR".into(),
            scratch.join("target").into_os_string(),
        );
        environment.insert("RUSTUP_AUTO_INSTALL".into(), "0".into());
        environment.insert("TMPDIR".into(), scratch.as_os_str().to_owned());
        environment.insert("GIT_NO_LAZY_FETCH".into(), "1".into());
        environment.insert("GIT_ALLOW_PROTOCOL".into(), "".into());
        environment.insert(
            "PATH".into(),
            std::env::join_paths([
                toolchain_bin.as_path(),
                Path::new("/usr/bin"),
                Path::new("/bin"),
            ])
            .map_err(process::err)?,
        );
        if deployment_target {
            environment.insert("MACOSX_DEPLOYMENT_TARGET".into(), "11.0".into());
        }
        for (executable, name) in [(&cargo, "cargo"), (&rustc, "rustc"), (&rustdoc, "rustdoc")] {
            let observed = evaluator_version(executable, &["-vV"], &scratch, &environment, budget)?;
            let required = || {
                format!(
                    "physical {name} must match approved Rust {release} for {host}. Supply its trusted toolchain directory with --toolchain-bin."
                )
            };
            let actual = qualify_native_version(&observed, name, &host)
                .map_err(|detail| format!("{} {detail}", required()))?;
            if actual.release != release {
                return Err(format!("{} Found Rust {}.", required(), actual.release));
            }
        }
        for (executable, expected) in [
            Some((&deny, "cargo-deny 0.19.6")),
            audit.as_ref().map(|a| (a, "cargo-audit 0.22.1")),
        ]
        .into_iter()
        .flatten()
        {
            let observed =
                evaluator_version(executable, &["--version"], &scratch, &environment, budget)?;
            if observed
                .split_ascii_whitespace()
                .take(2)
                .ne(expected.split(' '))
            {
                return Err(format!("trusted scanner must be the reviewed {expected}"));
            }
        }
        Ok(Self {
            repo,
            candidate,
            cargo_home,
            scratch,
            cargo,
            rustc,
            rustdoc,
            deny,
            audit,
            host,
            release,
            environment,
            metadata: OnceCell::new(),
            scanner_graph: OnceCell::new(),
            budget,
        })
    }

    fn check_dispatch_inputs(&self) -> Result<()> {
        self.candidate.recheck_bytes(&self.repo, self.budget)?;
        if check_configuration(&self.repo, &self.cargo_home)?
            != self
                .environment
                .contains_key(OsStr::new("MACOSX_DEPLOYMENT_TARGET"))
        {
            return Err("effective Cargo configuration changed".into());
        }
        Ok(())
    }

    pub(super) fn recheck(&self) -> Result<()> {
        self.check_dispatch_inputs()?;
        for executable in [&self.cargo, &self.rustc, &self.rustdoc, &self.deny]
            .into_iter()
            .chain(self.audit.iter())
        {
            executable.recheck(self.budget)?;
        }
        Ok(())
    }

    pub(super) fn scanner_scope(&self) -> Value {
        self.scanner_graph.get().cloned().unwrap_or(Value::Null)
    }

    pub(super) fn identity(&self) -> Value {
        json!({"host":self.host,"version":self.release,"cargo_sha256":self.cargo.sha256,
            "rustc_sha256":self.rustc.sha256,"rustdoc_sha256":self.rustdoc.sha256,"cargo_deny_version":"0.19.6",
            "cargo_deny_sha256":self.deny.sha256,"cargo_audit_sha256":self.audit.as_ref().map(|a| &a.sha256),
            "cargo_audit_version":self.audit.as_ref().map(|_| "0.22.1")})
    }

    pub(super) fn require_root(&self, cwd: &Path) -> Result<()> {
        self.budget.check()?;
        if cwd != self.repo {
            return Err("comparison runner received a different workspace root".into());
        }
        Ok(())
    }

    pub(super) fn resolve_preview(
        &self,
        current: &barbican::ExactCrateSpec,
        version: &str,
    ) -> Result<()> {
        let package_id = format!("{}#{current}", barbican::CRATES_IO_SOURCE);
        self.run_preview_cargo(&[
            "update",
            "--workspace",
            "-p",
            &package_id,
            "--precise",
            version,
        ])
    }

    pub(super) fn fetch_preview(&self) -> Result<()> {
        self.run_preview_cargo(&["fetch", "--locked"])
    }

    pub(super) fn bind_candidate(mut self, candidate: &'a Inputs) -> Self {
        self.candidate = candidate;
        self
    }

    fn run_preview_cargo(&self, command: &[&str]) -> Result<()> {
        self.check_dispatch_inputs()?;
        self.rustc.recheck(self.budget)?;
        let mut environment = self.environment.clone();
        environment.insert("CARGO_NET_OFFLINE".into(), "false".into());
        environment.insert(
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL".into(),
            "sparse".into(),
        );
        let mut args: Vec<OsString> = command.iter().map(Into::into).collect();
        args.extend(
            [
                "--config",
                "unstable.json-target-spec=false",
                "--manifest-path",
            ]
            .map(OsString::from),
        );
        args.push(self.repo.join("Cargo.toml").into_os_string());
        let output = process::run(&self.cargo, &args, &self.scratch, &environment, self.budget)?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Cargo {} failed ({}): {}",
                command[0],
                output.status,
                &detail[..detail.floor_char_boundary(4096)]
            ));
        }
        Ok(())
    }

    fn metadata_for(&self, scope: &[String]) -> Result<String> {
        self.check_dispatch_inputs()?;
        self.rustc.recheck(self.budget)?;
        let mut args: Vec<OsString> = [
            "metadata",
            "--frozen",
            "--format-version",
            "1",
            "--config",
            "unstable.json-target-spec=false",
            "--manifest-path",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        args.push(self.repo.join("Cargo.toml").into_os_string());
        args.extend(scope.iter().map(Into::into));
        let output = process::run(
            &self.cargo,
            &args,
            &self.scratch,
            &self.environment,
            self.budget,
        )?;
        let metadata =
            String::from_utf8(success(output, "frozen Cargo metadata")?).map_err(process::err)?;
        let parsed = barbican::parse_cargo_metadata(&metadata).map_err(process::err)?;
        if parsed.workspace_root() != Some(self.repo.as_path()) {
            return Err("frozen metadata reported a different workspace root".into());
        }
        barbican::validate_comparison_graph(&parsed, &self.candidate.lock, &self.candidate.paths)
            .map_err(process::err)?;
        Ok(metadata)
    }

    fn unfiltered_metadata(&self, cwd: &Path) -> Result<String> {
        self.require_root(cwd)?;
        if let Some(observed) = self.metadata.get() {
            return Ok(observed.clone());
        }
        let observed = self.metadata_for(&["--all-features".to_owned()])?;
        Ok(self.metadata.get_or_init(|| observed).clone())
    }
}

fn scanner_output(output: ProcessOutput) -> Result<CommandOutput> {
    Ok(CommandOutput {
        stdout: String::from_utf8(output.stdout).map_err(process::err)?,
        stderr: String::from_utf8(output.stderr).map_err(process::err)?,
        exit_code: output.status.code(),
    })
}

impl Evaluation<'_> {
    fn deny_check(
        &self,
        cwd: &Path,
        config: &Path,
        checks: &[barbican::CargoDenyCheck],
    ) -> Result<CommandOutput> {
        self.require_root(cwd)?;
        if !config.is_absolute()
            || fs::canonicalize(config)
                .map_err(process::err)?
                .starts_with(&self.repo)
        {
            return Err(
                "cargo-deny requires an independently generated runtime configuration".into(),
            );
        }
        let bytes = read_bounded(config, 1024 * 1024, self.budget)?;
        let graph = barbican::deny_config::ComparisonScannerGraph::read(
            std::str::from_utf8(&bytes).map_err(process::err)?,
        )?;
        let scope = graph.metadata_flags();
        let metadata = if scope == ["--all-features"] {
            self.unfiltered_metadata(cwd)?
        } else {
            self.metadata_for(&scope)?
        };
        let metadata_path = self.scratch.join("scanner-metadata.json");
        fs::write(&metadata_path, metadata).map_err(process::err)?;
        let config_path = self.scratch.join("deny.toml");
        fs::write(&config_path, bytes).map_err(process::err)?;
        let mut args: Vec<OsString> = ["--frozen", "--offline", "--workspace", "--manifest-path"]
            .into_iter()
            .map(Into::into)
            .collect();
        args.push(self.repo.join("Cargo.toml").into_os_string());
        args.extend(
            ["-f", "json", "check", "--disable-fetch", "--metadata-path"].map(OsString::from),
        );
        args.push(metadata_path.into_os_string());
        args.push("--config".into());
        args.push(config_path.into_os_string());
        args.extend(checks.iter().map(|c| c.as_str().into()));
        // cargo-deny 0.19.6 launches an unconditional frozen Cargo fetch even
        // when its graph comes from --metadata-path.
        self.check_dispatch_inputs()?;
        self.cargo.recheck(self.budget)?;
        self.rustc.recheck(self.budget)?;
        let output = scanner_output(process::run(
            &self.deny,
            &args,
            &self.scratch,
            &self.environment,
            self.budget,
        )?)?;
        // cargo-deny logs failed frozen fetch and index coverage as errors but
        // can still return a successful findings summary.
        for line in output.stderr.lines().filter(|line| !line.trim().is_empty()) {
            let record: Value =
                serde_json::from_str(line).map_err(|_| "unrecognised cargo-deny diagnostic")?;
            if record["type"] == "log"
                && record
                    .pointer("/fields/level")
                    .and_then(Value::as_str)
                    .is_some_and(|level| level.eq_ignore_ascii_case("error"))
            {
                let detail = record
                    .pointer("/fields/message")
                    .and_then(Value::as_str)
                    .or_else(|| record.get("message").and_then(Value::as_str))
                    .unwrap_or("no diagnostic message");
                return Err(format!(
                    "cargo-deny reported an operational error; scanner coverage is unavailable: {}",
                    &detail[..detail.floor_char_boundary(4096)]
                ));
            }
        }
        let _ = self.scanner_graph.set(json!(graph));
        Ok(output)
    }
}

impl CommandRunner for Evaluation<'_> {
    fn environment_variable(&self, name: &str) -> Option<OsString> {
        self.environment.get(OsStr::new(name)).cloned()
    }
    fn delegate_available(&self, delegate: Delegate, _: &Path, _: &Path) -> RunnerResult<bool> {
        self.budget.check().map_err(runner_error)?;
        Ok(match delegate {
            Delegate::CargoDeny => true,
            Delegate::CargoAudit => self.audit.is_some(),
        })
    }
    fn cargo_metadata(&self, cwd: &Path) -> RunnerResult<String> {
        self.unfiltered_metadata(cwd).map_err(runner_error)
    }
    fn cargo_metadata_frozen(&self, cwd: &Path) -> RunnerResult<String> {
        self.cargo_metadata(cwd)
    }
    fn cargo_metadata_frozen_for_inventory(&self, _: &Path, _: &[String]) -> Result<String> {
        Err("comparison inventory consumes captured graph facts".into())
    }
    fn cargo_deny_json(
        &self,
        cwd: &Path,
        config: &Path,
        checks: &[barbican::CargoDenyCheck],
    ) -> RunnerResult<CommandOutput> {
        self.deny_check(cwd, config, checks).map_err(runner_error)
    }
    fn cargo_audit_json(&self, _cwd: &Path, lock: &Path) -> RunnerResult<CommandOutput> {
        self.check_dispatch_inputs().map_err(runner_error)?;
        if lock != self.repo.join("Cargo.lock") {
            return Err(runner_error(
                "cargo-audit lockfile must be the selected workspace lockfile",
            ));
        }
        let audit = self
            .audit
            .as_ref()
            .ok_or_else(|| runner_error("reviewed cargo-audit unavailable"))?;
        let database = self.cargo_home.join("advisory-db");
        let args = [
            OsStr::new("audit"),
            OsStr::new("--no-fetch"),
            OsStr::new("--json"),
            OsStr::new("--file"),
            lock.as_os_str(),
            OsStr::new("--db"),
            database.as_os_str(),
        ];
        process::run(audit, &args, &self.scratch, &self.environment, self.budget)
            .and_then(scanner_output)
            .map_err(runner_error)
    }
    fn git_resolve_commit(&self, _current_dir: &Path, _reference: &str) -> RunnerResult<String> {
        Err(runner_error(
            "git_resolve_commit is unavailable during comparison evidence collection",
        ))
    }
    fn git_show(&self, _current_dir: &Path, _object: &str) -> RunnerResult<String> {
        Err(runner_error(
            "git_show is unavailable during comparison evidence collection",
        ))
    }
    fn git_workspace_prefix(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "git_workspace_prefix is unavailable during comparison evidence collection",
        ))
    }
    fn rustup_active_toolchain(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "rustup_active_toolchain is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_verbose_version(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "cargo_verbose_version is unavailable during comparison evidence collection",
        ))
    }
    fn rustc_verbose_version(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "rustc_verbose_version is unavailable during comparison evidence collection",
        ))
    }
    fn rustdoc_verbose_version(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "rustdoc_verbose_version is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_locate_project_workspace(
        &self,
        _current_dir: &Path,
        _manifest_path: &Path,
    ) -> RunnerResult<String> {
        Err(runner_error(
            "cargo_locate_project_workspace is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_update_precise(
        &self,
        _current_dir: &Path,
        _package_id: &str,
        _version: &str,
    ) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_update_precise is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_generate_lockfile(&self, _current_dir: &Path) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_generate_lockfile is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_tree(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "cargo_tree is unavailable during comparison evidence collection",
        ))
    }
    fn git_diff(
        &self,
        _current_dir: &Path,
        _commit: &str,
        _paths: &[PathBuf],
    ) -> RunnerResult<String> {
        Err(runner_error(
            "git_diff is unavailable during comparison evidence collection",
        ))
    }
    fn git_untracked(&self, _current_dir: &Path, _paths: &[PathBuf]) -> RunnerResult<String> {
        Err(runner_error(
            "git_untracked is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_audit(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "cargo_audit is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_build_locked(&self, _current_dir: &Path) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_build_locked is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_test_locked(&self, _current_dir: &Path) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_test_locked is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_nextest_version(&self, _current_dir: &Path) -> RunnerResult<String> {
        Err(runner_error(
            "cargo_nextest_version is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_nextest_run_locked(&self, _current_dir: &Path) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_nextest_run_locked is unavailable during comparison evidence collection",
        ))
    }
    fn cargo_doctest_locked(&self, _current_dir: &Path, _packages: &[String]) -> RunnerResult<()> {
        Err(runner_error(
            "cargo_doctest_locked is unavailable during comparison evidence collection",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scratch_dir::ScratchDir;
    use std::os::unix::fs::symlink;

    #[test]
    fn implicit_globs_refuse_tracked_manifests_or_links_under_excluded_directories() {
        for entry in [
            "100644 blob abc\tcrates/target/pkg/Cargo.toml\0",
            "100755 blob abc\t.git/worktree/Cargo.toml\0",
            "120000 blob abc\tcrates/target/pkg/link\0",
            "160000 commit abc\tcrates/target/pkg/submodule\0",
        ] {
            assert!(
                baseline_manifest_paths(entry.as_bytes()).is_err(),
                "{entry}"
            );
        }
        let tree =
            b"100644 blob abc\tcrates/target/output\x00100644 blob def\tcrates/lib/Cargo.toml\0";
        assert_eq!(
            baseline_manifest_paths(tree).unwrap(),
            [PathBuf::from("crates/lib/Cargo.toml")]
        );
    }

    #[test]
    fn operator_paths_must_be_physical_and_outside_the_candidate() {
        let temp = ScratchDir::create("barbican-compare-selection", false).unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = root.join("repo");
        let trusted = root.join("trusted");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&trusted).unwrap();
        symlink(&trusted, repo.join("selector")).unwrap();
        symlink(&trusted, root.join("indirect")).unwrap();
        assert!(require_physical_selection(&trusted, &repo).is_ok());
        for alias in [repo.join("selector"), root.join("indirect"), repo.clone()] {
            assert!(require_physical_selection(&alias, &repo).is_err());
        }
    }

    #[test]
    fn config_checks_include_the_actual_cargo_cache_and_both_config_names() {
        let temp = ScratchDir::create("barbican-compare-config", false).unwrap();
        let repo = temp.path().join("candidate");
        let home = temp.path().join("cache");
        fs::create_dir_all(repo.join(".cargo")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            repo.join(".cargo/config.toml"),
            "[env]\nMACOSX_DEPLOYMENT_TARGET = { value = '11.0', force = false }",
        )
        .unwrap();
        assert_eq!(check_configuration(&repo, &home), Ok(true));
        for name in ["config", "config.toml", "audit.toml"] {
            fs::write(home.join(name), "").unwrap();
            assert!(check_configuration(&repo, &home).is_err());
            fs::remove_file(home.join(name)).unwrap();
        }
        let cache_config = home.join("config.toml");
        symlink("missing-target", &cache_config).unwrap();
        assert!(check_configuration(&repo, &home).is_err());
        fs::remove_file(cache_config).unwrap();
        fs::write(repo.join(".cargo/config"), "").unwrap();
        assert!(check_configuration(&repo, &home).is_err());
    }

    #[test]
    fn native_cache_policy_is_checked_before_reading_any_evaluator() {
        let temp = ScratchDir::create("barbican-compare-preflight", false).unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = root.join("candidate");
        let home = root.join("cargo-home");
        let bin = root.join("bin");
        let private = root.join("scratch");
        for path in [&repo, &home, &bin, &private] {
            fs::create_dir(path).unwrap();
        }
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(home.join("config.toml"), "[net]\noffline = true\n").unwrap();
        let budget = Budget::new(false).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::write(
            repo.join("Cargo.lock"),
            "version=4\n[[package]]\nname='fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        let candidate = Inputs::candidate(&repo, &budget).unwrap();
        let failure = Evaluation::capture(
            &repo,
            &candidate,
            "1.95.0",
            &bin,
            &home,
            &root.join("missing-deny"),
            None,
            &private,
            &budget,
        )
        .err()
        .unwrap();
        assert!(failure.contains("supplied Cargo home"), "{failure}");
    }
}
