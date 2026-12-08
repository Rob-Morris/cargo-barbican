use std::path::Path;

use barbican::BarbicanConfig;
use serde::Deserialize;

use super::ci_bootstrap;
use crate::cli::REVIEWED_TARGETS_CONFIG_FILE;
use crate::commands::toolchain::{ToolchainPinState, inspect_toolchain_pin};

pub(super) const WORKFLOW_PATH: &str = ".github/workflows/barbican-comparison.yml";
const TEMPLATE: &str = include_str!("../../../../../templates/ci/github-comparison.yml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema_version: u32,
    controller_tag: String,
    provider_repository: String,
    provider_revision: String,
    approved_repository: String,
    approved_revision: String,
    runner: Runner,
    checker_version: String,
    checker_sha256: String,
    ioc: bool,
}

#[derive(Deserialize)]
enum Runner {
    #[serde(rename = "macos-26")]
    Macos,
    #[serde(rename = "ubuntu-24.04")]
    Ubuntu,
}

pub(super) fn render(root: &Path, path: &Path, config: &BarbicanConfig) -> Result<String, String> {
    use crate::controlled_process::{NATIVE_EVALUATOR_VERSIONS_HINT, native_release};
    let release = match inspect_toolchain_pin(root) {
        ToolchainPinState::Valid(pin) => native_release(pin.as_str()),
        _ => Err(NATIVE_EVALUATOR_VERSIONS_HINT.into()),
    }
    .map_err(|detail| {
        format!("Comparison CI requires an eligible exact channel in the repository rust-toolchain.toml. {detail}")
    })?
    .release;

    let targets =
        crate::commands::load_reviewed_targets(root, Path::new(REVIEWED_TARGETS_CONFIG_FILE))
            .map_err(|error| error.to_string())?;
    if config.toolchain.require_admission {
        return Err("comparison CI cannot establish required compiler admission".into());
    }
    let tool_governance = config.tools.admission_scope.is_some()
        || !config.tools.exception_records.is_empty()
        || targets.is_some_and(|targets| !targets.rust_tools().is_empty());
    render_text(&ci_bootstrap::read(path)?, release, tool_governance)
}

fn render_text(text: &str, release: &str, tool_governance: bool) -> Result<String, String> {
    let config: Profile =
        serde_json::from_str(text).map_err(|e| format!("invalid comparison profile: {e}"))?;
    ci_bootstrap::validate_controller(
        config.schema_version,
        &config.controller_tag,
        &config.provider_repository,
        &config.provider_revision,
        &config.approved_repository,
        &config.approved_revision,
    )?;
    crate::commands::parse_barbican_version(&config.checker_version)?;
    let version = config
        .checker_version
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(u64::MAX));
    if tool_governance && version.cmp([0, 49, 1]) != std::cmp::Ordering::Greater {
        return Err("comparison CI with installed-tool governance requires a verified checker newer than v0.49.1".into());
    }
    if !ci_bootstrap::hex(&config.checker_sha256, 64) {
        return Err(
            "comparison checker_sha256 must be a full lowercase native executable SHA256".into(),
        );
    }
    let (runner, machine, host) = match config.runner {
        Runner::Macos => ("macos-26", "Darwin-arm64", "aarch64-apple-darwin"),
        Runner::Ubuntu => ("ubuntu-24.04", "Linux-x86_64", "x86_64-unknown-linux-gnu"),
    };
    let mut workflow = TEMPLATE.to_owned();
    for (key, value) in [
        ("CONTROLLER_TAG", config.controller_tag.as_str()),
        ("PROVIDER_REPOSITORY", &config.provider_repository),
        ("PROVIDER_REVISION", &config.provider_revision),
        ("APPROVED_REPOSITORY", &config.approved_repository),
        ("APPROVED_REVISION", &config.approved_revision),
        ("CHECKER_VERSION", &config.checker_version),
        ("CHECKER_SHA256", &config.checker_sha256),
        ("RUNNER", runner),
        ("MACHINE", machine),
        ("HOST", host),
        ("RUST_RELEASE", release),
        ("IOC", if config.ioc { "true" } else { "false" }),
    ] {
        workflow = workflow.replace(&format!("@@{key}@@"), value);
    }
    Ok(workflow)
}
