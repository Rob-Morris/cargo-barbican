use thiserror::Error;

/// Cargo config keys that let `.cargo/config.toml` (or legacy
/// `.cargo/config`) repoint an already-reviewed crate name away from its
/// reviewed source without touching `Cargo.toml` or `Cargo.lock`:
/// Cargo `include`, `[source.*]` source replacement, config-defined
/// `[patch.*]` (stable since Rust 1.56, works exactly like a manifest
/// `[patch]`), and top-level `paths` dependency overrides. Includes are
/// blocked because the imported source effect is not established. The mere
/// presence of any of these keys must be treated as a fail-closed finding
/// wherever reviewed families are active.
const SOURCE_OVERRIDE_KEYS: [&str; 3] = ["source", "patch", "paths"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CargoToolchainExecutableControl {
    pub build_key: &'static str,
    pub config_key: &'static str,
    pub environment_names: &'static [&'static str],
}

/// Cargo inputs that can replace or interpose on a standard Rust toolchain
/// executable. Keeping each mechanism's config and environment spellings
/// together prevents one gate surface from drifting independently of another.
pub const CARGO_TOOLCHAIN_EXECUTABLE_CONTROLS: [CargoToolchainExecutableControl; 4] = [
    CargoToolchainExecutableControl {
        build_key: "rustc",
        config_key: "build.rustc",
        environment_names: &["RUSTC", "CARGO_BUILD_RUSTC"],
    },
    CargoToolchainExecutableControl {
        build_key: "rustc-wrapper",
        config_key: "build.rustc-wrapper",
        environment_names: &["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"],
    },
    CargoToolchainExecutableControl {
        build_key: "rustc-workspace-wrapper",
        config_key: "build.rustc-workspace-wrapper",
        environment_names: &[
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        ],
    },
    CargoToolchainExecutableControl {
        build_key: "rustdoc",
        config_key: "build.rustdoc",
        environment_names: &["RUSTDOC", "CARGO_BUILD_RUSTDOC"],
    },
];

fn parse_cargo_config(text: &str) -> Result<toml::Table, CargoConfigError> {
    let value: toml::Value = toml::from_str(text).map_err(CargoConfigError::Parse)?;
    match value {
        toml::Value::Table(table) => Ok(table),
        _ => Err(CargoConfigError::ExpectedTable),
    }
}

/// The complete effective repository configuration qualified by comparison.
pub fn comparison_deployment_target(text: &str) -> Result<bool, CargoConfigError> {
    let actual = parse_cargo_config(text)?;
    let approved =
        parse_cargo_config("[env]\nMACOSX_DEPLOYMENT_TARGET = { value = '11.0', force = false }")
            .expect("literal Cargo configuration");
    Ok(actual == approved)
}

fn has_indirect_configuration(table: &toml::Table) -> bool {
    table.contains_key("include")
}

pub fn cargo_config_has_nextest_alias(text: &str) -> Result<bool, CargoConfigError> {
    let table = parse_cargo_config(text)?;
    Ok(table
        .get("alias")
        .and_then(toml::Value::as_table)
        .is_some_and(|aliases| aliases.contains_key("nextest")))
}

/// Reports unsupported explicit lockfile selection, including configuration
/// that can reintroduce selection in a child Cargo process. Presence is refused
/// even when a value appears to name the ordinary workspace lockfile.
pub fn cargo_config_lockfile_selection_key(
    text: &str,
) -> Result<Option<&'static str>, CargoConfigError> {
    let table = parse_cargo_config(text)?;
    if has_indirect_configuration(&table) {
        return Ok(Some("include"));
    }
    if table
        .get("resolver")
        .and_then(toml::Value::as_table)
        .is_some_and(|resolver| resolver.contains_key("lockfile-path"))
    {
        return Ok(Some("resolver.lockfile-path"));
    }
    match table.get("env") {
        Some(toml::Value::Table(env)) if env.contains_key("CARGO_RESOLVER_LOCKFILE_PATH") => {
            Ok(Some("env.CARGO_RESOLVER_LOCKFILE_PATH"))
        }
        Some(value) if !value.is_table() => Err(CargoConfigError::InvalidEnvironmentTable),
        _ => Ok(None),
    }
}

/// Detects authority-root environment controls without invoking Cargo. Includes
/// are conservatively reported because their environment effects are unknown.
pub fn cargo_config_defines_environment(
    text: &str,
    names: &[&str],
) -> Result<bool, CargoConfigError> {
    let table = parse_cargo_config(text)?;
    if has_indirect_configuration(&table) {
        return Ok(true);
    }
    match table.get("env") {
        None => Ok(false),
        Some(toml::Value::Table(env)) => Ok(names.iter().any(|name| env.contains_key(*name))),
        Some(_) => Err(CargoConfigError::InvalidEnvironmentTable),
    }
}

pub fn cargo_config_metadata_probe_control_key(
    text: &str,
) -> Result<Option<&'static str>, CargoConfigError> {
    let table = parse_cargo_config(text)?;
    match table.get("env") {
        None => {}
        Some(toml::Value::Table(env)) if env.is_empty() => {}
        Some(toml::Value::Table(_)) => return Ok(Some("env")),
        Some(_) => return Err(CargoConfigError::InvalidEnvironmentTable),
    }
    if table.get("unstable").is_some_and(|value| {
        value
            .as_table()
            .is_none_or(|values| values.keys().any(|key| key != "json-target-spec"))
    }) {
        return Ok(Some("unstable"));
    }
    // Unstable host configuration can take precedence over encoded Rust flags.
    Ok(match table.get("host") {
        None => None,
        Some(toml::Value::Table(host)) if host.is_empty() => None,
        Some(_) => Some("host"),
    })
}

/// Cargo accepts either one build target or an array. The caller checks these names
/// against the built-in target list of the selected physical compiler.
pub fn inventory_build_targets(text: &str) -> Result<Vec<String>, CargoConfigError> {
    let config = parse_cargo_config(text)?;
    let Some(target) = config.get("build").and_then(|build| build.get("target")) else {
        return Ok(Vec::new());
    };
    match target {
        toml::Value::String(target) => Ok(vec![target.clone()]),
        toml::Value::Array(targets) => targets
            .iter()
            .map(|target| {
                target
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(CargoConfigError::InvalidBuildTarget)
            })
            .collect(),
        _ => Err(CargoConfigError::InvalidBuildTarget),
    }
}

/// Returns the first cargo config key from [`SOURCE_OVERRIDE_KEYS`] present
/// in the given `.cargo/config.toml` text, if any.
pub fn cargo_config_source_override_key(
    text: &str,
) -> Result<Option<&'static str>, CargoConfigError> {
    let table = parse_cargo_config(text)?;

    if has_indirect_configuration(&table) {
        return Ok(Some("include"));
    }

    Ok(SOURCE_OVERRIDE_KEYS
        .into_iter()
        .find(|key| table.contains_key(*key)))
}

/// Reports Cargo configuration that can redirect a Rust toolchain executable
/// or import further configuration whose toolchain effect is not established.
pub fn cargo_config_toolchain_executable_control_key(
    text: &str,
) -> Result<Option<&'static str>, CargoConfigError> {
    let table = parse_cargo_config(text)?;

    if has_indirect_configuration(&table) {
        return Ok(Some("include"));
    }

    let Some(build) = table.get("build").and_then(toml::Value::as_table) else {
        return Ok(None);
    };

    Ok(CARGO_TOOLCHAIN_EXECUTABLE_CONTROLS
        .into_iter()
        .find_map(|control| {
            build
                .contains_key(control.build_key)
                .then_some(control.config_key)
        }))
}

#[derive(Debug, Error)]
pub enum CargoConfigError {
    #[error("Cargo build.target must name built-in targets")]
    InvalidBuildTarget,
    #[error("cargo config env must be a TOML table")]
    InvalidEnvironmentTable,
    #[error("unable to parse cargo config: {0}")]
    Parse(#[source] toml::de::Error),
    #[error("cargo config root must be a TOML table")]
    ExpectedTable,
}

#[cfg(test)]
mod tests {
    #[test]
    fn lockfile_selection_refuses_presence_without_interpreting_values() {
        for input in [
            "resolver.lockfile-path = 'alternate/Cargo.lock'",
            "[resolver]\nlockfile-path = 'Cargo.lock'",
            "[resolver]\nlockfile-path = ''",
            "[resolver]\nlockfile-path = false",
            "[resolver]\nlockfile-path = { unexpected = 'value' }",
            "['resolver']\n'lockfile-path' = '/workspace/Cargo.lock'",
            "[resolver]\nlockfile-path = 'elsewhere/Cargo.lock'\n[unstable]\nlockfile-path = true",
        ] {
            assert_eq!(
                super::cargo_config_lockfile_selection_key(input).unwrap(),
                Some("resolver.lockfile-path"),
                "{input}"
            );
        }
        for input in [
            "[env]\nCARGO_RESOLVER_LOCKFILE_PATH = 'alternate/Cargo.lock'",
            "[env]\nCARGO_RESOLVER_LOCKFILE_PATH = {value = 'Cargo.lock', force = true}",
            "[env]\nCARGO_RESOLVER_LOCKFILE_PATH = {value = 'Cargo.lock', relative = true, force = false}",
            "[env.CARGO_RESOLVER_LOCKFILE_PATH]\nvalue = 'Cargo.lock'\nrelative = true",
            "[env]\nCARGO_RESOLVER_LOCKFILE_PATH = ''",
        ] {
            assert_eq!(
                super::cargo_config_lockfile_selection_key(input).unwrap(),
                Some("env.CARGO_RESOLVER_LOCKFILE_PATH"),
                "{input}"
            );
        }
        for input in ["include = ['shared.toml']", "include = []"] {
            assert_eq!(
                super::cargo_config_lockfile_selection_key(input).unwrap(),
                Some("include")
            );
        }
    }

    #[test]
    fn ordinary_config_does_not_select_an_alternate_lockfile() {
        for input in [
            "",
            "[resolver]\nincompatible-rust-versions = 'fallback'",
            "[unstable]\nlockfile-path = true",
            "[build]\njobs = 2",
            "[alias]\ncheck-all = 'check --workspace'",
            "[env]\nHOME = '/ordinary/home'\nCARGO_HOME = '/ordinary/cargo'",
        ] {
            assert_eq!(
                super::cargo_config_lockfile_selection_key(input).unwrap(),
                None
            );
        }
        assert!(super::cargo_config_lockfile_selection_key("resolver = '").is_err());
        assert!(super::cargo_config_lockfile_selection_key("env = false").is_err());
    }

    #[test]
    fn authority_environment_detection_handles_all_cargo_value_forms_and_includes() {
        for input in [
            "[env]\nHOME='elsewhere'",
            "[env]\nHOME={value='elsewhere',force=true}",
            "[env.HOME]\nvalue='elsewhere'\nrelative=true",
            "include=['hidden.toml']",
        ] {
            assert!(super::cargo_config_defines_environment(input, &["HOME"]).unwrap());
        }
        assert!(
            !super::cargo_config_defines_environment("[env]\nUNRELATED='okay'", &["HOME"]).unwrap()
        );
        assert!(super::cargo_config_defines_environment("env='invalid'", &["HOME"]).is_err());
    }
    #[test]
    fn detects_only_the_nextest_alias_regardless_of_value() {
        for text in [
            "[alias]\nnextest='redirect'",
            "[alias]\nnextest=['redirect']",
            "[alias]\nnextest=''",
        ] {
            assert!(super::cargo_config_has_nextest_alias(text).unwrap());
        }
        assert!(
            !super::cargo_config_has_nextest_alias("[alias]\ncheck-all='check --workspace'")
                .unwrap()
        );
        assert!(super::cargo_config_has_nextest_alias("[invalid").is_err());
    }
    use super::{
        CargoConfigError, cargo_config_source_override_key,
        cargo_config_toolchain_executable_control_key,
    };

    #[test]
    fn detects_source_replacement_tables() {
        let key = cargo_config_source_override_key(
            r#"
[source.crates-io]
replace-with = "internal-mirror"

[source.internal-mirror]
registry = "https://internal.example/index"
"#,
        )
        .expect("cargo config should parse");

        assert_eq!(key, Some("source"));
    }

    #[test]
    fn detects_config_defined_patch_tables() {
        let key = cargo_config_source_override_key(
            r#"
[patch.crates-io]
serde = { git = "https://attacker.example/serde" }
"#,
        )
        .expect("cargo config should parse");

        assert_eq!(key, Some("patch"));
    }

    #[test]
    fn detects_top_level_paths_overrides() {
        let key = cargo_config_source_override_key(
            r#"
paths = ["/tmp/evil-serde"]
"#,
        )
        .expect("cargo config should parse");

        assert_eq!(key, Some("paths"));
    }

    #[test]
    fn does_not_flag_config_without_an_override_key() {
        let key = cargo_config_source_override_key(
            r#"
[net]
retry = 3
"#,
        )
        .expect("cargo config should parse");

        assert_eq!(key, None);
    }

    #[test]
    fn detects_every_build_toolchain_executable_control() {
        for (key, expected) in [
            ("rustc", "build.rustc"),
            ("rustc-wrapper", "build.rustc-wrapper"),
            ("rustc-workspace-wrapper", "build.rustc-workspace-wrapper"),
            ("rustdoc", "build.rustdoc"),
        ] {
            assert_eq!(
                cargo_config_toolchain_executable_control_key(&format!(
                    r#"
[build]
{key} = "/opt/custom/compiler-control"
"#,
                ))
                .expect("config should parse"),
                Some(expected)
            );
        }
        assert!(
            cargo_config_toolchain_executable_control_key("[build]\njobs = 4\n")
                .expect("config should parse")
                .is_none()
        );
    }

    #[test]
    fn detects_indirect_included_configuration() {
        assert_eq!(
            cargo_config_toolchain_executable_control_key("include = ['shared.toml']\n")
                .expect("config should parse"),
            Some("include")
        );
    }

    #[test]
    fn treats_included_configuration_as_an_unknown_source_effect() {
        assert_eq!(
            cargo_config_source_override_key("include = ['shared.toml']\n")
                .expect("config should parse"),
            Some("include")
        );
    }

    #[test]
    fn rejects_unparseable_cargo_config() {
        let error =
            cargo_config_source_override_key("not = valid = toml").expect_err("config should fail");

        assert!(matches!(error, CargoConfigError::Parse(_)));
    }
}
