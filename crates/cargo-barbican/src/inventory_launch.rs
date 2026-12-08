//! Ordinary inventory uses the operator's installed Rustup selection without starting a proxy.
use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::command_runner::cargo_home_for_process;
use crate::commands::{load_effective_cargo_configs, read_optional_text_no_symlink};
use crate::controlled_process::{
    native_host, protected_ancestors, qualify_native_version, require_native_executable,
};
use barbican::cargo_config::{
    CARGO_TOOLCHAIN_EXECUTABLE_CONTROLS, cargo_config_defines_environment,
    cargo_config_toolchain_executable_control_key,
};
use barbican::rust_distribution::{
    rustup_configured_host, rustup_default, rustup_directory_overrides,
};

const SELECT: &str = "cannot establish the installed inventory toolchain; select an already-reviewed exact release with an operator-owned Rustup directory override or default";
const AUTHORITY: &[&str] = &[
    "HOME",
    "PATH",
    "CARGO",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_OVERRIDE_HOST_TRIPLE",
    "RUSTUP_FORCE_ARG0",
    "RUSTUP_OVERRIDE_UNIX_FALLBACK_SETTINGS",
];

pub(crate) struct InstalledTools {
    bin: PathBuf,
    path: std::ffi::OsString,
    pub slot: String,
}

impl InstalledTools {
    pub fn select(directory: &Path, admitted_bin: Option<&Path>) -> Result<Self, String> {
        let directory = directory.canonicalize().map_err(|_| SELECT)?;
        let cargo_home = cargo_home_for_process(&directory, |name| env::var_os(name))
            .ok_or("set an absolute CARGO_HOME so inventory can inspect its configuration")?;
        if let Some(name) = CARGO_TOOLCHAIN_EXECUTABLE_CONTROLS
            .iter()
            .flat_map(|control| control.environment_names.iter().copied())
            .find(|name| env::var_os(name).is_some())
        {
            return Err(format!(
                "{name} controls Cargo's Rust toolchain executable selection; unset it before inventory"
            ));
        }
        for config in load_effective_cargo_configs(&directory, &cargo_home)
            .map_err(|error| error.to_string())?
        {
            if let Some(key) =
                cargo_config_toolchain_executable_control_key(&config.text).map_err(|_| SELECT)?
            {
                return Err(format!(
                    "{} sets {key}; remove this executable or indirect configuration before inventory",
                    config.display_path
                ));
            }
            if cargo_config_defines_environment(&config.text, AUTHORITY).map_err(|_| SELECT)? {
                return Err(format!(
                    "{} sets toolchain selection or storage through [env]; remove that control before inventory",
                    config.display_path
                ));
            }
        }
        let host = native_host()?;
        let bin = match admitted_bin {
            Some(bin) => bin.to_owned(),
            None => {
                let home = env::var_os("RUSTUP_HOME")
                    .map(PathBuf::from)
                    .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".rustup")))
                    .ok_or(SELECT)?;
                if !home.is_absolute() || home.canonicalize().map_err(|_| SELECT)? != home {
                    return Err(SELECT.into());
                }
                external_to_checkout(&home, &directory)?;
                let settings = home.join("settings.toml");
                protected_ancestors(&settings).map_err(|_| SELECT)?;
                let settings = read_optional_text_no_symlink(&home, Path::new("settings.toml"))
                    .map_err(|_| SELECT)?
                    .ok_or(SELECT)?;
                let settings = Some(settings.as_bytes());
                if rustup_configured_host(settings)
                    .map_err(|_| SELECT)?
                    .is_some_and(|configured| configured != host)
                {
                    return Err(SELECT.into());
                }
                let overrides = rustup_directory_overrides(settings).map_err(|_| SELECT)?;
                let mut selected = rustup_default(settings).map_err(|_| SELECT)?;
                for (path, _) in &overrides {
                    let path = Path::new(path);
                    if !path.is_absolute()
                        || path
                            .components()
                            .any(|part| part == std::path::Component::ParentDir)
                        || path.canonicalize().is_ok_and(|resolved| {
                            directory.starts_with(&resolved) && resolved != path
                        })
                    {
                        return Err("ambiguous operator Rustup directory override; record a canonical workspace path".into());
                    }
                }
                for ancestor in directory.ancestors() {
                    if let Some((_, slot)) = overrides
                        .iter()
                        .find(|(path, _)| Path::new(path) == ancestor)
                    {
                        selected = Some(slot.clone());
                        break;
                    }
                }
                let slot = selected.ok_or(SELECT)?;
                let release = slot.strip_suffix(&format!("-{host}")).unwrap_or(&slot);
                if release != "stable" {
                    crate::controlled_process::native_release(release).map_err(|_| SELECT)?;
                }
                home.join("toolchains")
                    .join(format!("{release}-{host}"))
                    .join("bin")
            }
        };
        let slot = bin
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .ok_or(SELECT)?
            .to_owned();
        let release = slot.strip_suffix(&format!("-{host}")).ok_or(SELECT)?;
        if !bin.is_absolute() || bin.canonicalize().map_err(|_| SELECT)? != bin {
            return Err(SELECT.into());
        }
        external_to_checkout(&bin, &directory)?;
        for program in ["cargo", "rustc", "rustdoc"] {
            let path = bin.join(program);
            protected_ancestors(&path).map_err(|_| SELECT)?;
            require_native_executable(&path).map_err(|_| SELECT)?;
        }
        if let Some(outer) = env::var_os("CARGO") {
            let outer = Path::new(&outer);
            if !outer.is_absolute()
                || outer.canonicalize().ok().as_deref() != Some(&bin.join("cargo"))
            {
                return Err("outer Cargo differs from the independently selected installed Cargo; check the operator override or start the trusted Barbican binary directly".into());
            }
        }
        if env::var_os("RUSTUP_TOOLCHAIN")
            .is_some_and(|value| value != OsStr::new(&slot) && value != OsStr::new(release))
        {
            return Err(
                "inherited Rustup selection disagrees with the installed inventory pair".into(),
            );
        }
        for ancestor in directory.ancestors() {
            if read_optional_text_no_symlink(ancestor, Path::new("rust-toolchain"))
                .map_err(|_| SELECT)?
                .is_some()
            {
                return Err(
                    "legacy Rustup pin requires an independently qualified selection".into(),
                );
            }
            if let Some(pin) =
                read_optional_text_no_symlink(ancestor, Path::new("rust-toolchain.toml"))
                    .map_err(|_| SELECT)?
            {
                if barbican::parse_rust_toolchain_toml(&pin)
                    .map_err(|_| SELECT)?
                    .as_str()
                    != release
                {
                    return Err(SELECT.into());
                }
                break;
            }
        }
        // Only operator-owned installed binaries run version queries, from their own directory.
        let mut observed_release = None;
        for program in ["cargo", "rustc"] {
            let output = Command::new(bin.join(program))
                .current_dir(&bin)
                .env_clear()
                .env("PATH", &bin)
                .env("RUSTUP_AUTO_INSTALL", "0")
                .args(["--version", "--verbose"])
                .output()
                .map_err(|_| SELECT)?;
            if !output.status.success() {
                return Err(
                    "installed tool version query failed; verify the selected installation".into(),
                );
            }
            let observed = qualify_native_version(
                std::str::from_utf8(&output.stdout).map_err(|_| SELECT)?,
                program,
                &host,
            )
            .map_err(
                |_| "inventory requires a qualified Cargo and compiler release, commit and host",
            )?
            .release;
            if (release != "stable" && observed != release)
                || observed_release.is_some_and(|earlier| earlier != observed)
            {
                return Err(
                    "installed Cargo/compiler identity disagrees with the selected release".into(),
                );
            }
            observed_release = Some(observed);
        }
        let inherited = env::var_os("PATH").unwrap_or_default();
        let path =
            env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&inherited)))
                .map_err(|_| "installed toolchain directory cannot be represented in PATH")?;
        Ok(Self { bin, slot, path })
    }

    pub fn check_targets(&self, configured: &[String]) -> Result<(), String> {
        if env::var_os("RUST_TARGET_PATH").is_some()
            || env::vars_os().any(|(key, _)| {
                let name = key.to_string_lossy();
                name.starts_with("CARGO_HOST_")
                    || name.starts_with("CARGO_UNSTABLE_")
                        && name != "CARGO_UNSTABLE_JSON_TARGET_SPEC"
            })
        {
            return Err("remove unqualified Cargo host, unstable or custom target controls before inventory".into());
        }
        let inherited = env::var("CARGO_BUILD_TARGET")
            .map(Some)
            .or_else(|error| match error {
                env::VarError::NotPresent => Ok(None),
                _ => Err("invalid inherited Cargo build target"),
            })?;
        if configured.is_empty() && inherited.is_none() {
            return Ok(());
        }
        let output = Command::new(self.bin.join("rustc"))
            .args(["--print", "target-list"])
            .current_dir(&self.bin)
            .env_clear()
            .env("PATH", &self.bin)
            .output()
            .map_err(|_| "cannot establish built-in compiler targets")?;
        let builtins =
            std::str::from_utf8(&output.stdout).map_err(|_| "invalid built-in target list")?;
        if !output.status.success()
            || configured
                .iter()
                .chain(inherited.iter())
                .any(|target| !builtins.lines().any(|name| name == target))
        {
            return Err(
                "inventory requires built-in compiler targets; remove custom target selection"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn bind_probe_compiler(&self, command: &mut Command) {
        command
            .env("RUSTC", self.bin.join("rustc"))
            .env("RUSTDOC", self.bin.join("rustdoc"));
    }

    pub fn command(&self, program: &Path, cwd: &Path) -> Command {
        let mut cmd = if matches!(program.to_str(), Some("cargo" | "rustc" | "rustdoc")) {
            Command::new(self.bin.join(program))
        } else {
            Command::new(program)
        };
        cmd.env("PATH", &self.path)
            .env("RUSTUP_TOOLCHAIN", &self.slot)
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("CARGO", self.bin.join("cargo"));
        if let Some(home) = cargo_home_for_process(cwd, |name| env::var_os(name)) {
            cmd.env("CARGO_HOME", home);
        }
        cmd
    }
}

fn external_to_checkout(path: &Path, directory: &Path) -> Result<(), String> {
    if path.starts_with(directory)
        || directory.ancestors().any(|p| {
            (p.join("Cargo.toml").exists() || p.join(".git").exists()) && path.starts_with(p)
        })
    {
        return Err("inventory tools and Rustup settings must be outside the checkout".into());
    }
    Ok(())
}
