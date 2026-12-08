use super::common::*;
use barbican::CRATES_IO_SOURCE;

const SERDE_ID: &str = "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.228";
const SERDE_CORE_ID: &str =
    "registry+https://github.com/rust-lang/crates.io-index#serde_core@1.0.228";

fn serde_metadata_dependency() -> InventoryMetadataDependency {
    InventoryMetadataDependency {
        dependency_name: "serde".to_owned(),
        package_name: "serde".to_owned(),
        package_id: SERDE_ID.to_owned(),
        requirement: "=1.0.228".to_owned(),
        kind: None,
        optional: false,
        source: Some(CRATES_IO_SOURCE.to_owned()),
        path: None,
        declared: true,
        resolved: true,
    }
}

fn enforce_metadata_with_extra(
    package: (&str, &str, &str, Option<&str>),
    dependency: InventoryMetadataDependency,
) -> String {
    inventory_direct_metadata_json(
        &[
            ("serde", SERDE_ID, "1.0.228", Some(CRATES_IO_SOURCE)),
            (
                "serde_core",
                SERDE_CORE_ID,
                "1.0.228",
                Some(CRATES_IO_SOURCE),
            ),
            package,
        ],
        &[serde_metadata_dependency(), dependency],
    )
}

fn covered_enforce_metadata(
    extra_packages: &[(&str, &str, &str, Option<&str>)],
    extra_direct_dependencies: &[(&str, &str)],
) -> String {
    let mut packages = vec![
        ("serde", SERDE_ID, "1.0.228", Some(CRATES_IO_SOURCE)),
        (
            "serde_core",
            SERDE_CORE_ID,
            "1.0.228",
            Some(CRATES_IO_SOURCE),
        ),
    ];
    packages.extend_from_slice(extra_packages);
    let mut direct_dependencies = vec![serde_metadata_dependency()];
    direct_dependencies.extend(
        extra_direct_dependencies
            .iter()
            .map(|(dependency_name, id)| {
                let (package_name, _, version, source) = packages
                    .iter()
                    .find(|(_, package_id, _, _)| package_id == id)
                    .expect("direct package should be present");
                InventoryMetadataDependency {
                    dependency_name: (*dependency_name).to_owned(),
                    package_name: (*package_name).to_owned(),
                    package_id: (*id).to_owned(),
                    requirement: format!("={version}"),
                    kind: None,
                    optional: false,
                    source: source.map(str::to_owned),
                    path: source.is_none().then(|| "/outside/workspace".to_owned()),
                    declared: true,
                    resolved: true,
                }
            }),
    );
    inventory_direct_metadata_json(&packages, &direct_dependencies)
}

#[test]
fn inventory_reports_policy_coverage_and_gaps() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::write(
        temp_dir.join("reviewed-targets.toml"),
        r#"
[rust]

[[rust.families]]
name = "serde-family"
review_record = "docs/dependency-reviews/serde.md"

[rust.families.direct]
serde = "=1.0.228"

[rust.families.resolved]
serde = { version = "1.0.228", checksum_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }

[rust.families.allowed_surfaces]
serde = ["proc-macro"]
"#,
    )
    .expect("reviewed targets should write");

    let runner = FakeCommandRunner::default().with_frozen_metadata(surface_metadata_json());
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("Dependency inventory:"));
    assert!(stdout.contains("reviewed-targets.toml: configured"));
    assert!(stdout.contains("serde crates/app/Cargo.toml:dependencies =1.0.228 [exact inherited; source=workspace; effective-source=registry]"));
    assert!(stdout.contains("alt crates/app/Cargo.toml:dependencies 1 [not exact; source=alternate-registry; effective-source=alternate-registry]"));
    assert!(stdout.contains("local crates/app/Cargo.toml:dependencies (no version) [not applicable; source=path; effective-source=path]"));
    assert!(stdout.contains("live graph surface status: collected via cargo metadata --frozen"));
    assert!(stdout.contains("serde@1.0.228 proc-macro (declared)"));
    assert!(stdout.contains("loose@0.1.0 build-rs (undeclared)"));
    assert!(stdout.contains("local@0.1.0 native-sys (undeclared)"));
    assert!(!stdout.contains("app@0.1.0 build-rs"));
    assert!(stdout.contains("serde@1.0.228 proc-macro allowed by serde-family"));
    assert!(stdout.contains(
        "serde-family: 1 direct, 1 resolved, docs/dependency-reviews/serde.md (record not completed)"
    ));
    let observational = section_between(
        &stdout,
        "Observational findings:",
        "Reviewed-policy findings:",
    );
    let policy = section_between(
        &stdout,
        "Reviewed-policy findings:",
        "Suggested next actions:",
    );
    assert!(observational.contains(
        "direct dependency loose at crates/app/Cargo.toml:dev-dependencies is not exact: 0.1"
    ));
    assert!(observational.contains("non-crates.io dependency source for local@0.1.0"));
    assert!(!observational.contains("non-crates.io dependency source for app@0.1.0: (none)"));
    assert!(observational.contains("non-crates.io dependency source for app@0.2.0"));
    assert!(
        observational.contains(
            "non-crates.io dependency source for git-crate@0.1.0: (unsupported Git source)"
        )
    );
    assert!(
        observational
            .contains("non-crates.io dependency source for app@0.1.0: (unsupported Git source)")
    );
    assert!(!observational.contains("non-crates.io dependency source for explicit-app@0.1.0"));
    assert!(!observational.contains("review record not completed for family serde-family"));
    assert!(!observational.contains("resolved crates.io package is not covered"));
    assert!(!observational.contains("live execution surface is not declared"));
    assert!(policy.contains(
        "review record not completed for family serde-family: docs/dependency-reviews/serde.md"
    ));
    assert!(
        policy.contains(
            "resolved crates.io package is not covered by any reviewed family: loose@0.1.0"
        )
    );
    assert!(policy.contains(
        "live execution surface is not declared in reviewed policy: loose@0.1.0 build-rs"
    ));
    assert!(policy.contains(
        "live execution surface is not declared in reviewed policy: local@0.1.0 native-sys"
    ));
    assert!(!policy.contains(
        "live execution surface is not declared in reviewed policy: serde@1.0.228 proc-macro"
    ));
    assert!(
        !policy.contains(
            "live execution surface is not declared in reviewed policy: app@0.1.0 build-rs"
        )
    );
    assert!(!policy.contains("direct dependency loose"));
    assert!(!policy.contains("non-crates.io dependency source for local@0.1.0"));
    assert!(
        stdout.contains("Review the labelled backlog, update reviewed-targets.toml and review records, then run `cargo barbican gatehouse pre-release`.")
    );
    assert!(stdout.contains("enforced incomplete review records (pin check/verify): 1"));
    assert!(stdout.contains("observational undeclared execution surfaces: 2"));
    assert!(stdout.contains("other observational manifest/source findings:"));
}

#[test]
fn plain_inventory_reports_pass_ready_for_a_covered_floor() {
    let temp_dir = fresh_temp_dir();
    write_covered_enforce_fixture(&temp_dir);

    let runner =
        FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(&[], &[]));
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("direct-dependency coverage floor: PASS-ready (informational run)"));
    assert!(!stdout.contains("Coverage floor enforcement:"));
    assert!(!stdout.contains("Inventory: PASS"));
}

#[test]
fn inventory_enforce_passes_on_fully_covered_direct_dependencies() {
    let temp_dir = fresh_temp_dir();
    write_covered_enforce_fixture(&temp_dir);

    let runner =
        FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(&[], &[]));
    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("Coverage floor enforcement:"));
    assert!(stdout.contains("every direct dependency is covered by an active reviewed family"));
    assert!(stdout.contains("direct-dependency coverage floor: PASS (enforced in this run)"));
    assert!(stdout.contains("enforced uncovered direct crates.io dependencies: 0"));
    assert!(stdout.contains("enforced external direct dependencies: 0"));
    assert!(
        stdout.contains("observational uncovered transitive crates.io packages: 1"),
        "{stdout}"
    );
    assert!(stdout.contains("enforced incomplete review records (pin check/verify): 0"));
    assert!(stdout.contains("other observational manifest/source findings: 0"));
    assert!(stdout.contains("Inventory: PASS (direct-dependency coverage floor)"));
    assert!(!stdout.contains("Inventory: FAIL"));
    assert!(stdout.contains(
        "resolved crates.io package is not covered by any reviewed family: serde_core@1.0.228"
    ));
}

#[test]
fn inventory_enforce_fails_and_names_uncovered_direct_dependency() {
    let temp_dir = fresh_temp_dir();
    write_uncovered_direct_enforce_fixture(&temp_dir);

    let sneaky_id = "registry+https://github.com/rust-lang/crates.io-index#sneaky@3.0.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[("sneaky", sneaky_id, "3.0.0", Some(CRATES_IO_SOURCE))],
        &[("sneaky", sneaky_id)],
    ));
    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("Coverage floor enforcement:"));
    assert!(stdout.contains(
        "sneaky@3.0.0 is not covered by any reviewed family; run `cargo barbican pin add sneaky` to scaffold coverage"
    ));
    assert!(stdout.contains("direct-dependency coverage floor: FAIL (enforced in this run)"));
    assert!(stdout.contains("enforced uncovered direct crates.io dependencies: 1"));
    assert!(stdout.contains("enforced external direct dependencies: 0"));
    assert!(stdout.contains("Inventory: FAIL (direct-dependency coverage floor)"));
    assert!(!stdout.contains("Inventory: PASS"));
}

#[test]
fn inventory_enforce_fails_on_external_git_direct_dependency() {
    let temp_dir = fresh_temp_dir();
    write_git_direct_enforce_fixture(&temp_dir);

    let evilgit_id = "git+https://example.invalid/evil.git#evilgit@9.9.9";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[(
            "evilgit",
            evilgit_id,
            "9.9.9",
            Some("git+https://example.invalid/evil.git#0000000000000000000000000000000000000000"),
        )],
        &[("evilgit", evilgit_id)],
    ));
    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("unreviewed or unsupported external source"));
    assert!(stdout.contains("evilgit@9.9.9 resolves via (unsupported Git source)"));
    assert!(stdout.contains("enforced external direct dependencies: 1"));
    assert!(stdout.contains("other observational manifest/source findings: 0"));
    assert!(stdout.contains("Inventory: FAIL"));
    assert!(!stdout.contains("Inventory: PASS"));
}

#[test]
fn inventory_enforce_fails_on_external_path_direct_dependency() {
    let temp_dir = fresh_temp_dir();
    write_external_path_direct_enforce_fixture(&temp_dir);

    let outsider_id = "path+file:///outside/workspace#outsider@0.1.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[("outsider", outsider_id, "0.1.0", None)],
        &[("outsider", outsider_id)],
    ));
    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("outsider@0.1.0 resolves via (no source: path or workspace member)"));
    assert!(stdout.contains("Inventory: FAIL"));
    assert!(!stdout.contains("Inventory: PASS"));
}

#[test]
fn inventory_enforce_fails_on_disabled_optional_direct_dependency() {
    let temp_dir = fresh_temp_dir();
    write_serde_enforce_fixture_with(
        &temp_dir,
        "sneaky = { version = \"=3.0.0\", optional = true }",
        "sneaky",
        r#"[[package]]
name = "sneaky"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222""#,
    );
    let sneaky_id = "registry+https://github.com/rust-lang/crates.io-index#sneaky@3.0.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(enforce_metadata_with_extra(
        ("sneaky", sneaky_id, "3.0.0", Some(CRATES_IO_SOURCE)),
        InventoryMetadataDependency {
            dependency_name: "sneaky".to_owned(),
            package_name: "sneaky".to_owned(),
            package_id: sneaky_id.to_owned(),
            requirement: "=3.0.0".to_owned(),
            kind: None,
            optional: true,
            source: Some(CRATES_IO_SOURCE.to_owned()),
            path: None,
            declared: true,
            resolved: false,
        },
    ));

    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("sneaky@3.0.0 is not covered by any reviewed family"));
    assert!(stdout.contains("Inventory: FAIL"));
}

#[test]
fn inventory_enforce_gates_external_dev_and_build_dependencies() {
    for (section, kind) in [("dev-dependencies", "dev"), ("build-dependencies", "build")] {
        let temp_dir = fresh_temp_dir();
        write_serde_enforce_fixture_with(
            &temp_dir,
            "helper = { git = \"https://example.invalid/helper.git\" }",
            "helper",
            r#"[[package]]
name = "helper"
version = "1.0.0"
source = "git+https://example.invalid/helper.git#0000000000000000000000000000000000000000""#,
        );
        fs::write(
            temp_dir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[dependencies]\nserde = \"=1.0.228\"\n\n[{section}]\nhelper = {{ git = \"https://example.invalid/helper.git\" }}\n"
            ),
        )
        .expect("manifest should write");
        let helper_id = "git+https://example.invalid/helper.git#helper@1.0.0";
        let runner = FakeCommandRunner::default().with_frozen_metadata(
            enforce_metadata_with_extra(
                (
                    "helper",
                    helper_id,
                    "1.0.0",
                    Some(
                        "git+https://example.invalid/helper.git#0000000000000000000000000000000000000000",
                    ),
                ),
                InventoryMetadataDependency {
                    dependency_name: "helper".to_owned(),
                    package_name: "helper".to_owned(),
                    package_id: helper_id.to_owned(),
                    requirement: "*".to_owned(),
                    kind: Some(kind.to_owned()),
                    optional: false,
                    source: Some(
                        "git+https://example.invalid/helper.git#0000000000000000000000000000000000000000"
                            .to_owned(),
                    ),
                    path: None,
                    declared: true,
                    resolved: true,
                },
            ),
        );

        let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

        assert_eq!(exit_code, ExitCode::from(1), "{section}: {stdout}");
        assert!(stderr.is_empty());
        assert!(stdout.contains("helper@1.0.0 resolves via (unsupported Git source)"));
        assert!(stdout.contains("Inventory: FAIL"));
    }
}

#[test]
fn inventory_enforce_names_crates_io_dependency_patched_to_git() {
    let temp_dir = fresh_temp_dir();
    write_serde_enforce_fixture_with(
        &temp_dir,
        "patched = \"=1.0.0\"",
        "patched",
        r#"[[package]]
name = "patched"
version = "1.0.0"
source = "git+https://example.invalid/patched#0000000000000000000000000000000000000000""#,
    );
    let mut manifest =
        fs::read_to_string(temp_dir.join("Cargo.toml")).expect("manifest should read");
    manifest
        .push_str("\n[patch.crates-io]\npatched = { git = \"https://example.invalid/patched\" }\n");
    fs::write(temp_dir.join("Cargo.toml"), manifest).expect("patched manifest should write");
    let patched_id = "git+https://example.invalid/patched#patched@1.0.0";
    let resolved_source =
        "git+https://example.invalid/patched#0000000000000000000000000000000000000000";
    let runner = FakeCommandRunner::default().with_frozen_metadata(enforce_metadata_with_extra(
        ("patched", patched_id, "1.0.0", Some(resolved_source)),
        InventoryMetadataDependency {
            dependency_name: "patched".to_owned(),
            package_name: "patched".to_owned(),
            package_id: patched_id.to_owned(),
            requirement: "=1.0.0".to_owned(),
            kind: None,
            optional: false,
            source: Some(CRATES_IO_SOURCE.to_owned()),
            path: None,
            declared: true,
            resolved: true,
        },
    ));

    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("patched@1.0.0 resolves via (unsupported Git source)"));
    assert!(!stdout.contains("exact direct-dependency facts were not collected"));
    assert!(stdout.contains("Inventory: FAIL"));
}

#[test]
fn inventory_enforce_matches_renamed_crates_io_dependency_by_resolved_package() {
    let temp_dir = fresh_temp_dir();
    write_serde_enforce_fixture_with(
        &temp_dir,
        "alias = { package = \"sneaky\", version = \"=3.0.0\" }",
        "sneaky",
        r#"[[package]]
name = "sneaky"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222""#,
    );
    let sneaky_id = "registry+https://github.com/rust-lang/crates.io-index#sneaky@3.0.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[("sneaky", sneaky_id, "3.0.0", Some(CRATES_IO_SOURCE))],
        &[("alias", sneaky_id)],
    ));

    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("sneaky@3.0.0 is not covered by any reviewed family"));
    assert!(stdout.contains("Inventory: FAIL"));
}

#[test]
fn inventory_enforce_rejects_renamed_external_sources() {
    let cases = [
        (
            "alias = { package = \"evilgit\", git = \"https://example.invalid/evil.git\" }",
            r#"[[package]]
name = "evilgit"
version = "9.9.9"
source = "git+https://example.invalid/evil.git#0000000000000000000000000000000000000000""#,
            (
                "evilgit",
                "git+https://example.invalid/evil.git#evilgit@9.9.9",
                "9.9.9",
                Some(
                    "git+https://example.invalid/evil.git#0000000000000000000000000000000000000000",
                ),
            ),
            "evilgit@9.9.9 resolves via (unsupported Git source)",
        ),
        (
            "alias = { package = \"outsider\", path = \"../outsider\" }",
            r#"[[package]]
name = "outsider"
version = "0.1.0""#,
            (
                "outsider",
                "path+file:///outside/workspace#outsider@0.1.0",
                "0.1.0",
                None,
            ),
            "outsider@0.1.0 resolves via (no source: path or workspace member)",
        ),
        (
            "alias = { package = \"private-crate\", registry = \"private\", version = \"=2.0.0\" }",
            r#"[[package]]
name = "private-crate"
version = "2.0.0"
source = "registry+https://example.invalid/index"
checksum = "3333333333333333333333333333333333333333333333333333333333333333""#,
            (
                "private-crate",
                "registry+https://example.invalid/index#private-crate@2.0.0",
                "2.0.0",
                Some("registry+https://example.invalid/index"),
            ),
            "private-crate@2.0.0 resolves via (unsupported external source)",
        ),
    ];

    for (dependency, locked_package, package, expected) in cases {
        let temp_dir = fresh_temp_dir();
        write_serde_enforce_fixture_with(&temp_dir, dependency, package.0, locked_package);
        let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
            &[package],
            &[("alias", package.1)],
        ));

        let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

        assert_eq!(exit_code, ExitCode::from(1));
        assert!(stderr.is_empty());
        assert!(stdout.contains(expected));
        assert!(stdout.contains("Inventory: FAIL"));
    }
}

#[test]
fn inventory_enforce_ignores_uncovered_same_name_transitive_version() {
    let temp_dir = fresh_temp_dir();
    fs::write(
        temp_dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\n\n[dependencies]\nserde = \"=1.0.228\"\nfoo = \"=1.0.0\"\n",
    )
    .expect("manifest should write");
    fs::write(
        temp_dir.join("Cargo.lock"),
        format!(
            r#"version = 4

[[package]]
name = "fixture"
version = "0.0.0"
dependencies = ["serde", "foo 1.0.0"]

[[package]]
name = "serde"
version = "1.0.228"
source = "{CRATES_IO_SOURCE}"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[[package]]
name = "foo"
version = "1.0.0"
source = "{CRATES_IO_SOURCE}"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "foo"
version = "2.0.0"
source = "{CRATES_IO_SOURCE}"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
"#
        ),
    )
    .expect("lockfile should write");
    fs::write(
        temp_dir.join("reviewed-targets.toml"),
        r#"[rust]

[[rust.families]]
name = "covered-family"
review_record = "docs/dependency-reviews/covered.md"

[rust.families.direct]
serde = "=1.0.228"
foo = "=1.0.0"

[rust.families.resolved]
serde = { version = "1.0.228", checksum_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }
foo = { version = "1.0.0", checksum_sha256 = "1111111111111111111111111111111111111111111111111111111111111111" }
"#,
    )
    .expect("policy should write");
    write_review_record(&temp_dir, "docs/dependency-reviews/covered.md");
    let foo_one_id = "registry+https://github.com/rust-lang/crates.io-index#foo@1.0.0";
    let foo_two_id = "registry+https://github.com/rust-lang/crates.io-index#foo@2.0.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[
            ("foo", foo_one_id, "1.0.0", Some(CRATES_IO_SOURCE)),
            ("foo", foo_two_id, "2.0.0", Some(CRATES_IO_SOURCE)),
        ],
        &[("foo", foo_one_id)],
    ));

    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(
        stdout.contains(
            "resolved crates.io package is not covered by any reviewed family: foo@2.0.0"
        )
    );
    assert!(stdout.contains("Inventory: PASS"));
}

#[test]
fn inventory_enforce_fails_closed_without_exact_graph_facts() {
    let temp_dir = fresh_temp_dir();
    write_covered_enforce_fixture(&temp_dir);
    let runner = FakeCommandRunner::default()
        .with_frozen_metadata_error("Cargo.lock needs to be updated but --frozen was passed");

    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("exact direct-dependency facts were not collected"));
    assert!(stdout.contains("frozen Cargo metadata failed"));
    assert!(!stdout.contains("Cargo.lock needs to be updated"));
    assert!(!stdout.contains("no direct-dependency diagnostic was recorded"));
    assert!(stdout.contains(
        "direct-dependency coverage floor: NOT READY (exact direct-dependency graph facts were not collected)"
    ));
    assert!(stdout.contains("unclassified uncovered crates.io packages: 1"));
    assert!(
        stdout.contains(
            "unclassified non-crates.io sources: 0 (direct/transitive split unavailable)"
        )
    );
    assert!(stdout.contains("Inventory: FAIL"));
}

#[test]
fn inventory_offline_external_source_is_unclassified_not_observational() {
    let temp_dir = fresh_temp_dir();
    write_git_direct_enforce_fixture(&temp_dir);
    let runner = FakeCommandRunner::default()
        .with_frozen_metadata_error("Cargo.lock needs to be updated but --frozen was passed");

    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(
        stdout.contains(
            "unclassified non-crates.io sources: 1 (direct/transitive split unavailable)"
        )
    );
    assert!(stdout.contains("other observational manifest/source findings: 0"));
    assert!(
        stdout.contains(
            "non-crates.io dependency source for evilgit@9.9.9: (unsupported Git source)"
        )
    );
}

#[test]
fn inventory_enforce_fails_closed_when_no_policy_is_configured() {
    let temp_dir = fresh_temp_dir();
    write_workspace_only_fixture(&temp_dir);

    let runner =
        FakeCommandRunner::default().with_frozen_metadata(inventory_direct_metadata_json(&[], &[]));
    let (exit_code, stdout, stderr) = run_inventory_enforce_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stderr.is_empty());
    assert!(stdout.contains("no reviewed-targets.toml policy is configured"));
    assert!(stdout.contains(
        "direct-dependency coverage floor: NOT READY (reviewed-targets.toml is not configured)"
    ));
    assert!(stdout.contains("enforced incomplete review records (pin check/verify): 0"));
    assert!(stdout.contains("Inventory: FAIL"));
}

#[test]
fn plain_inventory_stays_informational_on_uncovered_direct_dependency() {
    let temp_dir = fresh_temp_dir();
    write_uncovered_direct_enforce_fixture(&temp_dir);

    let sneaky_id = "registry+https://github.com/rust-lang/crates.io-index#sneaky@3.0.0";
    let runner = FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(
        &[("sneaky", sneaky_id, "3.0.0", Some(CRATES_IO_SOURCE))],
        &[("sneaky", sneaky_id)],
    ));
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(!stdout.contains("Coverage floor enforcement:"));
    assert!(!stdout.contains("Inventory: PASS"));
    assert!(!stdout.contains("Inventory: FAIL"));
    assert!(stdout.contains(
        "direct-dependency coverage floor: NOT READY (informational run; enforcement would fail)"
    ));
    assert!(stdout.contains("enforced uncovered direct crates.io dependencies: 1"));
    assert!(
        stdout.contains("observational uncovered transitive crates.io packages: 0"),
        "{stdout}"
    );
    assert!(stdout.contains("cargo barbican pin add sneaky@3.0.0"));
    // The uncovered direct dependency is still visible as a policy gap.
    assert!(stdout.contains(
        "resolved crates.io package is not covered by any reviewed family: sneaky@3.0.0"
    ));
}

#[test]
fn inventory_reports_advisory_exception_and_delegation_state() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::create_dir_all(temp_dir.join("docs/dependency-reviews"))
        .expect("review record dir should create");
    fs::write(
        temp_dir.join("docs/dependency-reviews/serde.md"),
        "reviewed serde advisory exception\n",
    )
    .expect("review record should write");
    fs::write(
        temp_dir.join("barbican.toml"),
        r#"
[delegates]
unmanaged_delegated_policy = "deny"

[delegates.advisories]
lockfile_scanner = "both"

[delegates.cargo_deny]
checks = ["advisories", "bans"]
"#,
    )
    .expect("config should write");
    fs::write(
        temp_dir.join("deny.toml"),
        r#"
[advisories]
ignore = [{ id = "RUSTSEC-2026-0001", reason = "native reviewed elsewhere" }]
"#,
    )
    .expect("deny config should write");
    fs::create_dir_all(temp_dir.join(".cargo")).expect("cargo config dir should create");
    fs::write(
        temp_dir.join(".cargo/audit.toml"),
        r#"
[advisories]
ignore = ["RUSTSEC-2026-0002"]
"#,
    )
    .expect("audit config should write");
    fs::write(
        temp_dir.join("reviewed-targets.toml"),
        r#"
[rust]

[[rust.families]]
name = "serde-family"
review_record = "docs/dependency-reviews/serde.md"

[rust.families.direct]
serde = "=1.0.228"

[rust.families.resolved]
serde = { version = "1.0.228", checksum_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }

[rust.families.allowed_advisories]
serde = [{ id = "RUSTSEC-2099-0001", review_by = "2099-01-01" }]

[[rust.families]]
name = "loose-family"
review_record = "docs/dependency-reviews/loose.md"

[rust.families.resolved]
loose = { version = "0.1.0", checksum_sha256 = "1111111111111111111111111111111111111111111111111111111111111111" }

[rust.families.allowed_advisories]
loose = [{ id = "RUSTSEC-2099-0002", review_by = "2099-01-01" }]

[[rust.families]]
name = "stale-family"
review_record = "docs/dependency-reviews/stale.md"

[rust.families.resolved]
stale = { version = "1.0.0", checksum_sha256 = "2222222222222222222222222222222222222222222222222222222222222222" }

[rust.families.allowed_advisories]
stale = [{ id = "RUSTSEC-2000-0001", review_by = "2000-01-01" }]
"#,
    )
    .expect("reviewed targets should write");

    let runner = FakeCommandRunner::default();
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains(
        "deny.toml: configured; cargo-deny non-advisory posture would use checked-in deny.toml"
    ));
    assert!(stdout.contains("Reviewed advisory exceptions:"));
    assert!(stdout.contains("expiry window: soon-to-expire means review_by within 30 day(s)"));
    assert!(stdout.contains("stale means the exception's crate@version is not present"));
    assert!(stdout.contains("serde@1.0.228 RUSTSEC-2099-0001 family=serde-family review_record=docs/dependency-reviews/serde.md review_by=2099-01-01 status=active resolved-target=matched review-record=completed"));
    assert!(stdout.contains("loose@0.1.0 RUSTSEC-2099-0002 family=loose-family review_record=docs/dependency-reviews/loose.md review_by=2099-01-01 status=active resolved-target=matched review-record=not-completed"));
    assert!(stdout.contains("stale@1.0.0 RUSTSEC-2000-0001 family=stale-family review_record=docs/dependency-reviews/stale.md review_by=2000-01-01 status=stale resolved-target=not matched review-record=not-completed"));
    assert!(stdout.contains("Advisory delegation:"));
    assert!(stdout.contains("lockfile scanner: both"));
    assert!(stdout.contains("cargo-deny checks: advisories, bans (delegates.cargo_deny.checks)"));
    assert!(stdout.contains(
        "cargo-deny licenses check: disabled (delegates.cargo_deny.checks omits licenses)"
    ));
    assert!(stdout.contains("unmanaged delegated policy: deny"));
    assert!(stdout.contains("native delegated advisory ignores:"));
    assert!(stdout.contains("deny.toml ignores RUSTSEC-2026-0001"));
    assert!(stdout.contains(".cargo/audit.toml ignores RUSTSEC-2026-0002"));
}

#[test]
fn inventory_renders_expired_and_soon_to_expire_advisory_exception_statuses() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::create_dir_all(temp_dir.join("docs/dependency-reviews"))
        .expect("review record dir should create");
    fs::write(
        temp_dir.join("docs/dependency-reviews/serde.md"),
        "# serde\n",
    )
    .expect("serde review should write");
    fs::write(
        temp_dir.join("docs/dependency-reviews/loose.md"),
        "# loose\n",
    )
    .expect("loose review should write");
    fs::write(
        temp_dir.join("reviewed-targets.toml"),
        r#"
[rust]

[[rust.families]]
name = "serde-family"
review_record = "docs/dependency-reviews/serde.md"

[rust.families.resolved]
serde = { version = "1.0.228", checksum_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }

[rust.families.allowed_advisories]
serde = [{ id = "RUSTSEC-2027-0001", review_by = "2027-09-13" }]

[[rust.families]]
name = "loose-family"
review_record = "docs/dependency-reviews/loose.md"

[rust.families.resolved]
loose = { version = "0.1.0", checksum_sha256 = "1111111111111111111111111111111111111111111111111111111111111111" }

[rust.families.allowed_advisories]
loose = [{ id = "RUSTSEC-2027-0002", review_by = "2027-10-01" }]
"#,
    )
    .expect("reviewed targets should write");

    let runner = FakeCommandRunner::default();
    let now = OffsetDateTime::from_unix_timestamp(1_820_908_800)
        .expect("fixed timestamp should be valid");
    let (exit_code, stdout, stderr) = run_inventory_with_runner_at(&temp_dir, &runner, now);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("serde@1.0.228 RUSTSEC-2027-0001 family=serde-family review_record=docs/dependency-reviews/serde.md review_by=2027-09-13 status=expired resolved-target=matched review-record=completed"));
    assert!(stdout.contains("loose@0.1.0 RUSTSEC-2027-0002 family=loose-family review_record=docs/dependency-reviews/loose.md review_by=2027-10-01 status=soon-to-expire resolved-target=matched review-record=completed"));
}

#[test]
fn inventory_reports_auto_included_licenses_check_from_deny_toml_policy() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::write(
        temp_dir.join("deny.toml"),
        "[licenses]\nallow = [\"MIT\"]\n",
    )
    .expect("deny config should write");

    let runner = FakeCommandRunner::default();
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("cargo-deny checks: advisories, bans, sources, licenses (default)"));
    assert!(
        stdout.contains(
            "cargo-deny licenses check: enforced (deny.toml declares a [licenses] policy)"
        )
    );
}

#[test]
fn inventory_without_reviewed_targets_reports_no_policy() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);

    let runner = FakeCommandRunner::default().with_frozen_metadata(surface_metadata_json());
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("reviewed-targets.toml: not configured"));
    assert!(stdout.contains(
        "direct-dependency coverage floor: NOT READY (reviewed-targets.toml is not configured)"
    ));
    assert!(stdout.contains(
        "deny.toml: not configured; cargo-deny non-advisory posture would use Barbican's generated default base"
    ));
    assert!(stdout.contains("Reviewed advisory exceptions:"));
    assert!(stdout.contains("exceptions: none"));
    assert!(stdout.contains("Advisory delegation:"));
    assert!(stdout.contains("lockfile scanner: cargo-deny"));
    assert!(stdout.contains("cargo-deny checks: advisories, bans, sources (default)"));
    assert!(
        stdout.contains("cargo-deny licenses check: skipped (no [licenses] policy in deny.toml)")
    );
    assert!(stdout.contains("unmanaged delegated policy: warn"));
    assert!(stdout.contains("native delegated advisory ignores: none"));
    assert!(stdout.contains("live graph surface status: collected via cargo metadata --frozen"));
    assert!(stdout.contains("no policy configured yet; resolved crates are not classified as slipped-through policy gaps"));
    let observational = section_between(
        &stdout,
        "Observational findings:",
        "Reviewed-policy findings:",
    );
    assert!(observational.contains(
        "direct dependency loose at crates/app/Cargo.toml:dev-dependencies is not exact: 0.1"
    ));
    assert!(observational.contains("non-crates.io dependency source for local@0.1.0"));
    assert!(!observational.contains("non-crates.io dependency source for app@0.1.0: (none)"));
    assert!(observational.contains("non-crates.io dependency source for app@0.2.0"));
    assert!(
        observational.contains(
            "non-crates.io dependency source for git-crate@0.1.0: (unsupported Git source)"
        )
    );
    assert!(
        observational
            .contains("non-crates.io dependency source for app@0.1.0: (unsupported Git source)")
    );
    assert!(observational.contains(
        "live execution surface is not declared in reviewed policy: serde@1.0.228 proc-macro"
    ));
    assert!(observational.contains(
        "live execution surface is not declared in reviewed policy: loose@0.1.0 build-rs"
    ));
    assert!(observational.contains(
        "live execution surface is not declared in reviewed policy: local@0.1.0 native-sys"
    ));
    assert!(
        !observational.contains(
            "live execution surface is not declared in reviewed policy: app@0.1.0 build-rs"
        )
    );
    assert!(!observational.contains("non-crates.io dependency source for explicit-app@0.1.0"));
    assert!(stdout.contains("Reviewed-policy findings:"));
}

#[test]
fn inventory_reports_configured_empty_policy_without_gaps() {
    let temp_dir = fresh_temp_dir();
    write_workspace_only_fixture(&temp_dir);
    fs::write(temp_dir.join("reviewed-targets.toml"), "[rust]\n").expect("policy should write");

    let (exit_code, stdout, stderr) = run_inventory(&temp_dir);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("reviewed-targets.toml: configured"));
    assert!(stdout.contains("reviewed-targets.toml has no active Rust families"));
    assert!(stdout.contains("declared allowed surfaces: none"));
    assert!(stdout.contains("live graph surface status: collected via cargo metadata --frozen"));
    assert!(stdout.contains("live graph surfaces: collected"));
    assert!(stdout.contains(
        "live graph surface findings: no undeclared build.rs / proc-macro / native-sys surfaces detected"
    ));
    assert!(stdout.contains("Observational findings:\n  none\n"));
    assert!(stdout.contains("Reviewed-policy findings:"));
    assert!(
        stdout
            .contains("Run `cargo barbican gatehouse pre-release` for the complete release gate.")
    );
}

#[test]
fn inventory_discovers_workspace_members_from_non_crates_globs() {
    let temp_dir = fresh_temp_dir();
    write_libs_glob_fixture(&temp_dir);

    let (exit_code, stdout, stderr) = run_inventory(&temp_dir);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("glob-member libs/glob-member/Cargo.toml:dependencies =0.1.0"));
    assert!(!stdout.contains("non-crates.io dependency source for glob-member@0.1.0: (none)"));
}

#[test]
fn inventory_prunes_git_and_target_dirs_during_workspace_discovery() {
    let temp_dir = fresh_temp_dir();
    write_pruned_dirs_fixture(&temp_dir);

    let (exit_code, stdout, stderr) = run_inventory(&temp_dir);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("real-member crates/real-member/Cargo.toml:dependencies =0.1.0"));
    assert!(!stdout.contains("target-phantom crates/real-member/target/phantom/Cargo.toml"));
    assert!(!stdout.contains("git-phantom crates/real-member/.git/phantom/Cargo.toml"));
    assert!(stdout.contains("non-crates.io dependency source for target-phantom@0.1.0: (no source: path or workspace member)"));
    assert!(stdout.contains("non-crates.io dependency source for git-phantom@0.1.0: (no source: path or workspace member)"));
}

#[test]
fn inventory_currently_discovers_nested_non_member_manifests_under_walked_roots() {
    let temp_dir = fresh_temp_dir();
    write_nested_non_member_fixture(&temp_dir);

    let (exit_code, stdout, stderr) = run_inventory(&temp_dir);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains(
        "nested-fixture crates/member/examples/nested-fixture/Cargo.toml:dependencies 0.1 [not exact; source=registry; effective-source=registry]"
    ));
    assert!(stdout.contains(
        "direct dependency nested-fixture at crates/member/examples/nested-fixture/Cargo.toml:dependencies is not exact: 0.1"
    ));
}

#[test]
fn inventory_escapes_control_characters_in_rendered_fields() {
    let temp_dir = fresh_temp_dir();
    write_control_character_fixture(&temp_dir);

    let (exit_code, stdout, stderr) = run_inventory(&temp_dir);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(!stdout.contains('\u{1b}'));
    assert!(
        stdout.contains(
            "control_dep crates/app/Cargo.toml:dependencies 0.1\\n  none [not exact; source=registry; effective-source=registry]"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "non-crates.io dependency source for control-source@0.1.0: (unsupported Git source)"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("policy-family: 1 direct, 1 resolved"),
        "{stdout}"
    );
}

#[test]
fn inventory_renders_offline_report_when_frozen_metadata_fails() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    let cli = Cli::parse_from(["cargo-barbican", "inventory"]);
    let client = FakeCratesIoClient::default();
    let runner = FakeCommandRunner::default().with_frozen_metadata_error(
        "the lock file needs to be updated but --frozen was passed\u{9b}[2K",
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let exit_code = run_cli_with_runner(cli, &temp_dir, &client, &runner, &mut stdout, &mut stderr)
        .expect("command should run");
    let stdout = String::from_utf8(stdout).expect("stdout should be utf8");
    let stderr = String::from_utf8(stderr).expect("stderr should be utf8");

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert_eq!(runner.frozen_metadata_calls(), 1);
    assert!(stderr.is_empty());
    assert!(stdout.contains("Dependency inventory:"));
    assert!(
        stdout.contains(
            "live graph surfaces: NOT COLLECTED - investigate before trusting this report"
        )
    );
    assert!(stdout.contains(
        "live graph surface status: not collected; live graph surface collection failed: frozen Cargo metadata failed; inspect the cached dependency inputs and retry"
    ));
    assert!(stdout.contains(
        "live graph surface remediation: resolve the reported graph or metadata issue, then rerun inventory"
    ));
    assert!(stdout.contains("Direct dependencies:"));
    assert!(stdout.contains("Reviewed-policy findings:"));
    assert!(stdout.contains("unclassified non-crates.io sources:"));
    assert!(
        stdout.contains(
            "Resolve live graph surface collection before trusting this inventory report."
        )
    );
}

#[test]
fn inventory_not_collected_state_prevents_clean_next_action() {
    let temp_dir = fresh_temp_dir();
    write_workspace_only_fixture(&temp_dir);
    fs::write(temp_dir.join("reviewed-targets.toml"), "[rust]\n").expect("policy should write");

    let runner =
        FakeCommandRunner::default().with_frozen_metadata_error("invalid metadata package: évil");
    let (exit_code, stdout, stderr) = run_inventory_with_runner(&temp_dir, &runner);

    assert_eq!(exit_code, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    assert!(stdout.contains("reviewed-targets.toml: configured"));
    assert!(stdout.contains("Observational findings:\n  none\n"));
    assert!(stdout.contains("Reviewed-policy findings:"));
    assert!(stdout.contains("unclassified uncovered crates.io packages: 0"));
    assert!(
        stdout.contains(
            "unclassified non-crates.io sources: 0 (direct/transitive split unavailable)"
        )
    );
    assert!(
        stdout.contains(
            "live graph surfaces: NOT COLLECTED - investigate before trusting this report"
        )
    );
    assert!(stdout.contains(
        "live graph surface status: not collected; live graph surface collection failed: frozen Cargo metadata failed; inspect the cached dependency inputs and retry"
    ));
    assert!(
        stdout.contains(
            "Resolve live graph surface collection before trusting this inventory report."
        )
    );
    assert!(
        !stdout.contains(
            "Run `cargo barbican pin check` or `cargo barbican verify` to enforce policy."
        )
    );
}

#[test]
fn inventory_fails_on_malformed_reviewed_targets() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::write(temp_dir.join("reviewed-targets.toml"), "not toml").expect("policy should write");

    let cli = Cli::parse_from(["cargo-barbican", "inventory"]);
    let client = FakeCratesIoClient::default();
    let runner = FakeCommandRunner::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let exit_code = run_cli_with_runner(cli, &temp_dir, &client, &runner, &mut stdout, &mut stderr)
        .expect("command should run");

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stdout.is_empty());
    let rendered = String::from_utf8(stderr).expect("stderr should be utf8");
    assert!(rendered.starts_with("FAIL "));
    assert!(rendered.contains("reviewed-targets.toml"));
}

#[test]
fn inventory_escapes_malformed_reviewed_targets_parse_diagnostics() {
    let temp_dir = fresh_temp_dir();
    write_inventory_fixture(&temp_dir);
    fs::write(
        temp_dir.join("reviewed-targets.toml"),
        "[rust]\n\u{001b} = \"pwned\"\n",
    )
    .expect("policy should write");

    let cli = Cli::parse_from(["cargo-barbican", "inventory"]);
    let client = FakeCratesIoClient::default();
    let runner = FakeCommandRunner::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let exit_code = run_cli_with_runner(cli, &temp_dir, &client, &runner, &mut stdout, &mut stderr)
        .expect("command should run");

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stdout.is_empty());
    let rendered = String::from_utf8(stderr).expect("stderr should be utf8");
    assert!(rendered.starts_with("FAIL "));
    assert!(rendered.contains("reviewed-targets.toml"));
    assert!(!rendered.contains('\u{001b}'));
    assert!(rendered.contains("source text omitted"));
    assert!(rendered.contains('\n'));
}

#[test]
fn inventory_fails_when_lockfile_is_missing() {
    let temp_dir = fresh_temp_dir();
    fs::write(
        temp_dir.join("Cargo.toml"),
        "[workspace]\nmembers = []\nresolver = \"3\"\n",
    )
    .expect("manifest should write");

    let cli = Cli::parse_from(["cargo-barbican", "inventory"]);
    let client = FakeCratesIoClient::default();
    let runner = FakeCommandRunner::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let exit_code = run_cli_with_runner(cli, &temp_dir, &client, &runner, &mut stdout, &mut stderr)
        .expect("command should run");

    assert_eq!(exit_code, ExitCode::from(1));
    assert!(stdout.is_empty());
    assert_eq!(
        String::from_utf8(stderr).expect("stderr should be utf8"),
        "FAIL Cargo.lock: lockfile not found\n"
    );
}

#[test]
fn informational_next_actions_distinguish_registry_version_and_checksum_drift_from_source_conflicts()
 {
    for change in ["version", "checksum", "git-source"] {
        let root = fresh_temp_dir();
        write_covered_enforce_fixture(&root);
        let path = root.join("reviewed-targets.toml");
        let mut policy = fs::read_to_string(&path).unwrap();
        match change {
            "version" => policy = policy.replace("1.0.228", "1.0.227"),
            "checksum" => policy = policy.replace("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "git-source" => policy = policy.replace(r#"{ version = "1.0.228", checksum_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }"#, r#"{ source = "git", version = "1.0.228", url = "https://example.invalid/serde.git", rev = "0123456789abcdef0123456789abcdef01234567" }"#),
            _ => unreachable!(),
        }
        fs::write(path, policy).unwrap();
        let runner =
            FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(&[], &[]));
        let (exit, output, stderr) = run_inventory_with_runner(&root, &runner);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let actions = output.split("Suggested next actions:").nth(1).unwrap();
        assert!(!actions.contains("pin add serde@"), "{change}: {actions}");
        if change == "git-source" {
            assert!(
                actions.contains("review source/target policy manually"),
                "{actions}"
            );
            assert!(!actions.contains("use `pin refresh`"));
        } else {
            assert!(
                actions.contains("serde: existing-family drift"),
                "{change}: {actions}"
            );
            assert!(actions.contains("use `pin refresh`"));
        }
    }
}

#[test]
fn pending_records_and_degraded_graphs_do_not_suggest_duplicate_pin_add() {
    let root = fresh_temp_dir();
    write_covered_enforce_fixture(&root);
    fs::write(
        root.join("docs/dependency-reviews/serde.md"),
        "BARBICAN-REVIEW-PENDING",
    )
    .unwrap();
    let runner =
        FakeCommandRunner::default().with_frozen_metadata(covered_enforce_metadata(&[], &[]));
    let (_, output, _) = run_inventory_with_runner(&root, &runner);
    let actions = output.split("Suggested next actions:").nth(1).unwrap();
    assert!(actions.contains("Complete the existing review for family serde-family"));
    assert!(!actions.contains("pin add serde@"));
    let runner = FakeCommandRunner::default().with_frozen_metadata_error("cold frozen inputs");
    let (_, output, _) = run_inventory_with_runner(&root, &runner);
    let actions = output.split("Suggested next actions:").nth(1).unwrap();
    assert!(actions.contains("Resolve live graph surface collection"));
    assert!(!actions.contains("pin add"));
    assert!(!actions.contains("use `pin refresh`"));
}

#[test]
fn inventory_observes_cargo_packages_without_a_strict_policy_identity() {
    let temp_dir = fresh_temp_dir();
    let root = temp_dir.canonicalize().expect("canonical fixture root");
    for (path, manifest) in [
        (
            "",
            r#"
[package]
name = "inventory-root"
version = "0.1.0"
edition = "2024"
[workspace]
exclude = ["cafe", "plain"]
[dependencies]
"café-sys" = { path = "cafe" }
plain = { path = "plain" }
"#,
        ),
        (
            "cafe",
            "[package]\nname = \"café-sys\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "plain",
            "[package]\nname = \"plain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nproc-macro = true\n",
        ),
    ] {
        let package = root.join(path);
        fs::create_dir_all(package.join("src")).unwrap();
        fs::write(package.join("Cargo.toml"), manifest).unwrap();
        fs::write(
            package.join("src/lib.rs"),
            "compile_error!(\"inventory must not compile fixture packages\");",
        )
        .unwrap();
    }
    for path in ["build.rs", "cafe/build.rs"] {
        fs::write(
            root.join(path),
            "compile_error!(\"inventory must not compile fixture build scripts\");",
        )
        .unwrap();
    }
    write_toolchain_pin(&root);
    let generated = std::process::Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let lock_path = root.join("Cargo.lock");
    let lock = fs::read(&lock_path).unwrap();
    fs::create_dir(root.join(".cargo")).unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "unstable.json-target-spec = true\n[build]\nrustflags = ['--barbican-inventory-invalid-test-flag']\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new("sh")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/with-reviewed-rust.sh"))
            .arg(env!("CARGO_BIN_EXE_cargo-barbican"))
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap()
    };

    let plain = run(&["inventory"]);
    assert!(plain.status.success(), "{plain:?}");
    assert!(plain.stderr.is_empty(), "{plain:?}");
    let report = String::from_utf8(plain.stdout).unwrap();
    assert!(report.contains("Reviewed-targets file: absent"), "{report}");

    fs::write(root.join("reviewed-targets.toml"), "[rust]\n").unwrap();
    let plain = run(&["inventory"]);
    assert!(plain.status.success(), "{plain:?}");
    assert!(plain.stderr.is_empty(), "{plain:?}");
    let report = String::from_utf8(plain.stdout).unwrap();
    for expected in [
        "Policy coverage: unavailable",
        "Exact direct-dependency classification: unavailable",
        "Reviewed-targets file: present",
        "Manifest dependency declarations (unresolved):",
        "café-sys Cargo.toml:dependencies (path dependency)",
        "plain Cargo.toml:dependencies (path dependency)",
        "café-sys@0.1.0 — build-rs [source: local path]",
        "café-sys@0.1.0 — native-sys [source: local path]",
        "plain@0.1.0 — proc-macro [source: local path]",
    ] {
        assert!(report.contains(expected), "missing {expected}:\n{report}");
    }
    for unexpected in [
        "inventory-root@",
        "declared allowed surfaces:",
        "Reviewed-policy findings:",
        "uncovered transitive",
        "pin add",
        "Inventory:",
        "file://",
        root.to_str().unwrap(),
    ] {
        assert!(
            !report.contains(unexpected),
            "unexpected {unexpected}:\n{report}"
        );
    }

    let enforced = run(&["inventory", "--enforce"]);
    assert_eq!(enforced.status.code(), Some(1), "{enforced:?}");
    assert!(enforced.stderr.is_empty(), "{enforced:?}");
    let enforced = String::from_utf8(enforced.stdout).unwrap();
    assert_eq!(
        enforced.strip_suffix("Inventory: FAIL (direct-dependency coverage floor)\n"),
        Some(report.as_str()),
    );

    for command in ["policy-check", "pre-release"] {
        let gated = run(&["gatehouse", command]);
        assert_eq!(gated.status.code(), Some(1), "{gated:?}");
        assert!(gated.stderr.is_empty(), "{gated:?}");
        let stdout = String::from_utf8(gated.stdout).unwrap();
        assert!(stdout.contains(&enforced), "{stdout}");
        assert!(
            stdout.contains(&format!("Gatehouse {command}: FAIL (inventory)")),
            "{stdout}"
        );
        assert!(!stdout.contains("Step 3/4"), "{stdout}");
    }
    assert_eq!(fs::read(lock_path).unwrap(), lock);
    assert!(!root.join("target").exists());
}

const OBSERVATION_LOCK: &str = r#"
version = 4
[[package]]
name = "inventory-root"
version = "0.1.0"
dependencies = ["café"]
[[package]]
name = "café"
version = "0.1.0"
"#;

fn write_observation_fixture(root: &Path, lock: &str) {
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"inventory-root\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), lock).unwrap();
}

fn observation_metadata(root: &Path) -> serde_json::Value {
    serde_json::json!({
        "workspace_root": root,
        "workspace_members": ["root"],
        "packages": [
            {"name": "inventory-root", "version": "0.1.0", "id": "root", "targets": [{"kind": ["lib"]}]},
            {"name": "café", "version": "0.1.0", "id": "cafe", "targets": [{"kind": ["custom-build"]}]}
        ],
        "resolve": {"nodes": [
            {"id": "root", "deps": [{"name": "café", "pkg": "cafe"}]},
            {"id": "cafe", "deps": []}
        ]}
    })
}

#[test]
fn inventory_refuses_observations_when_lock_evidence_is_invalid() {
    for (lock, expected) in [
        (
            format!("{OBSERVATION_LOCK}\nchecksum = \"not-a-checksum\"\n"),
            "invalid Cargo.lock checksum",
        ),
        (
            OBSERVATION_LOCK.replace("\"café\"]", "\"missing\"]"),
            "matches no package",
        ),
        (
            format!("{OBSERVATION_LOCK}\ndependencies = [\"missing\"]\n"),
            "matches no package",
        ),
        (
            OBSERVATION_LOCK.replace("version = 4", "version = 5"),
            "version 5 is unsupported",
        ),
    ] {
        let temp_dir = fresh_temp_dir();
        let root = temp_dir.canonicalize().unwrap();
        write_observation_fixture(&root, &lock);
        let runner = FakeCommandRunner::default()
            .with_frozen_metadata(observation_metadata(&root).to_string());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_cli_with_runner(
            Cli::parse_from(["cargo-barbican", "inventory"]),
            &root,
            &FakeCratesIoClient::default(),
            &runner,
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        assert_eq!(exit, ExitCode::from(1));
        assert!(stdout.is_empty());
        assert_eq!(runner.frozen_metadata_calls(), 0);
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[test]
fn inventory_refuses_observations_when_frozen_metadata_cannot_corroborate_lock() {
    let temp_dir = fresh_temp_dir();
    let root = temp_dir.canonicalize().unwrap();
    write_observation_fixture(&root, OBSERVATION_LOCK);
    let metadata = observation_metadata(&root);
    let mut wrong_source = metadata.clone();
    wrong_source["packages"][1]["source"] = "git+https://user:secret@example.invalid/repo".into();
    let mut wrong_edge = metadata.clone();
    wrong_edge["resolve"]["nodes"][0]["deps"][0]["pkg"] = "root".into();
    let mut wrong_root = metadata.clone();
    wrong_root["workspace_root"] = "/other/workspace".into();
    let mut missing_edge = metadata.clone();
    missing_edge["resolve"]["nodes"][0]["deps"] = serde_json::json!([]);
    let mut missing_targets = metadata.clone();
    missing_targets["packages"][1]["targets"] = serde_json::json!([]);
    let mut missing_graph = metadata;
    missing_graph["resolve"] = serde_json::Value::Null;

    for (runner, expected) in [
        (
            FakeCommandRunner::default().with_frozen_metadata_error("private delegate detail"),
            "frozen Cargo metadata failed",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(wrong_source.to_string()),
            "does not match the selected Cargo.lock graph",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(wrong_edge.to_string()),
            "does not match the selected Cargo.lock graph",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(missing_edge.to_string()),
            "does not match the selected Cargo.lock graph",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(missing_targets.to_string()),
            "does not match the selected Cargo.lock graph",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(wrong_root.to_string()),
            "different workspace root",
        ),
        (
            FakeCommandRunner::default().with_frozen_metadata(missing_graph.to_string()),
            "did not include a resolve graph",
        ),
    ] {
        let (exit, stdout, stderr) = run_inventory_with_runner(&root, &runner);
        assert_eq!(exit, ExitCode::from(1));
        assert!(stdout.is_empty());
        assert!(stderr.contains(expected), "{stderr}");
        for hidden in ["private delegate detail", "user:secret", "other/workspace"] {
            assert!(!stderr.contains(hidden), "{stderr}");
        }
    }
}

#[test]
fn inventory_observation_keeps_distinct_ids_and_renders_safe_fields() {
    let temp_dir = fresh_temp_dir();
    let root = temp_dir.canonicalize().unwrap();
    let mut lock = OBSERVATION_LOCK.replace(
        "dependencies = [\"café\"]",
        "dependencies = [\"café 0.1.0 (git+https://user:one@example.invalid/repo)\", \"café 0.1.0 (git+https://user:two@example.invalid/repo)\"]",
    );
    lock.push_str(
        r#"
source = "git+https://user:one@example.invalid/repo"
[[package]]
name = "café"
version = "0.1.0"
source = "git+https://user:two@example.invalid/repo"
"#,
    );
    write_observation_fixture(&root, &lock);
    fs::write(
        root.join("Cargo.toml"),
        r#"
[package]
name = "inventory-root"
version = "0.1.0"
[dependencies]
"renamed\u202Elabel" = { package = "café", git = "https://user:manifest-secret@example.invalid/repo" }
"#,
    )
    .unwrap();
    let metadata = serde_json::json!({
        "workspace_root": root,
        "workspace_members": ["root"],
        "packages": [
            {"name": "inventory-root", "version": "0.1.0", "id": "root", "targets": [{"kind": ["lib"]}]},
            {"name": "café", "version": "0.1.0", "id": "private-id-one",
                "source": "git+https://user:one@example.invalid/repo", "links": "native", "targets": [{"kind": ["custom-build"]}]},
            {"name": "café", "version": "0.1.0", "id": "private-id-two",
                "source": "git+https://user:two@example.invalid/repo", "links": "native", "targets": [{"kind": ["custom-build"]}]}
        ],
        "resolve": {"nodes": [
            {"id": "root", "deps": [
                {"name": "left", "pkg": "private-id-one"}, {"name": "right", "pkg": "private-id-two"}
            ]},
            {"id": "private-id-one", "deps": []},
            {"id": "private-id-two", "deps": []}
        ]}
    });
    let mut false_member = metadata.clone();
    false_member["workspace_members"] = serde_json::json!(["root", "private-id-one"]);
    let runner = FakeCommandRunner::default().with_frozen_metadata(false_member.to_string());
    let (exit, stdout, stderr) = run_inventory_with_runner(&root, &runner);
    assert_eq!(exit, ExitCode::from(1));
    assert!(stdout.is_empty());
    assert!(stderr.contains("does not match the selected Cargo.lock graph"));

    let runner = FakeCommandRunner::default().with_frozen_metadata(metadata.to_string());
    let (exit, stdout, stderr) = run_inventory_with_runner(&root, &runner);
    assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
    assert_eq!(
        stdout
            .lines()
            .filter(
                |line| line.contains("café@0.1.0 — native-sys [source: (unsupported Git source)]")
            )
            .count(),
        2,
        "{stdout}"
    );
    assert!(
        stdout.contains(r"renamed\x202elabel (package café)"),
        "{stdout}"
    );
    for hidden in [
        "user:",
        "manifest-secret",
        "private-id",
        "\u{202e}",
        "https://",
    ] {
        assert!(!stdout.contains(hidden), "{stdout}");
    }
}

#[test]
fn inventory_observation_refuses_compiler_and_process_environment_overrides() {
    for (runner, config, expected) in [
        (
            FakeCommandRunner::default().with_environment("RUSTC_WRAPPER", "/not-invoked"),
            None,
            "RUSTC_WRAPPER controls Cargo's Rust toolchain executable selection",
        ),
        (
            FakeCommandRunner::default(),
            Some("[build]\nrustc-workspace-wrapper = '/not-invoked'\n"),
            "build.rustc-workspace-wrapper controls Cargo's Rust toolchain executable selection",
        ),
        (
            FakeCommandRunner::default(),
            Some("[env]\nPATH = { value = '/not-invoked', force = true }\n"),
            "sets Cargo's [env] probe configuration",
        ),
        (
            FakeCommandRunner::default(),
            Some(
                "[host]
rustflags = ['--barbican-inventory-invalid-test-flag']
",
            ),
            "sets Cargo's [host] probe configuration",
        ),
    ] {
        let temp_dir = fresh_temp_dir();
        let root = temp_dir.canonicalize().unwrap();
        write_observation_fixture(&root, OBSERVATION_LOCK);
        if let Some(config) = config {
            fs::create_dir(root.join(".cargo")).unwrap();
            fs::write(root.join(".cargo/config.toml"), config).unwrap();
        }
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_cli_with_runner(
            Cli::parse_from(["cargo-barbican", "inventory"]),
            &root,
            &FakeCratesIoClient::default(),
            &runner,
            &mut stdout,
            &mut stderr,
        )
        .unwrap();

        assert_eq!(exit, ExitCode::from(1));
        assert_eq!(runner.frozen_metadata_calls(), 0);
        assert!(stdout.is_empty());
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("/not-invoked"), "{stderr}");
    }
}

#[test]
fn inventory_workspace_governance_is_established_before_collecting() {
    let temp = fresh_temp_dir();
    let candidate = temp.join("candidate");
    let governed = temp.join("governed");
    fs::create_dir(&candidate).unwrap();
    fs::create_dir(&governed).unwrap();
    for root in [&candidate, &governed] {
        fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
    }
    fs::write(
        governed.join("barbican.toml"),
        "[toolchain]\nrequire_admission=true\nadmission_scope='fixture'\n",
    )
    .unwrap();
    for (manifest, first_cargo_count, message) in [
        (
            "[project]\nname='member'\nversion='1.0.0'\nworkspace='../governed'\n",
            0,
            "legacy [project]",
        ),
        (
            "[package]\nname='member'\nversion='1.0.0'\nworkspace='../governed'\n",
            0,
            "external workspace requires admission",
        ),
        (
            "[workspace]\n",
            1,
            "discovered workspace requires admission",
        ),
    ] {
        fs::write(candidate.join("Cargo.toml"), manifest).unwrap();
        let runner =
            FakeCommandRunner::default().with_workspace_manifest(&governed.join("Cargo.toml"));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run_cli_with_runner(
            Cli::parse_from(["cargo-barbican", "inventory"]),
            &candidate,
            &FakeCratesIoClient::default(),
            &runner,
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        let (stdout, stderr) = (
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        );
        assert_eq!(code, ExitCode::from(1), "{stdout} {stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(stdout.is_empty());
        assert_eq!(
            runner.cargo_locate_project_calls.borrow().len(),
            first_cargo_count
        );
        assert_eq!(runner.frozen_metadata_calls(), 0);
    }
}

#[test]
fn inventory_launch_refusal_cannot_select_an_ambiguous_or_empty_manifest() {
    for (manifest, plain_exit) in [
        ("[workspace]\n", ExitCode::SUCCESS),
        (
            "[package]\nname='member'\nversion='1.0.0'\n",
            ExitCode::SUCCESS,
        ),
        ("[dependencies]\n", ExitCode::from(1)),
    ] {
        let root = fresh_temp_dir();
        write_covered_enforce_fixture(&root);
        fs::write(root.join("Cargo.toml"), manifest).unwrap();
        let runner = FakeCommandRunner {
            inventory_launch_refusal: Some("no independently selected toolchain".into()),
            ..FakeCommandRunner::default()
        };
        for (args, expected) in [
            (vec!["cargo-barbican", "inventory"], plain_exit),
            (
                vec!["cargo-barbican", "inventory", "--enforce"],
                ExitCode::from(1),
            ),
        ] {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let code = run_cli_with_runner(
                Cli::parse_from(args),
                &root,
                &FakeCratesIoClient::default(),
                &runner,
                &mut stdout,
                &mut stderr,
            )
            .unwrap();
            assert_eq!(code, expected, "{}", String::from_utf8_lossy(&stderr));
            assert!(runner.cargo_locate_project_calls.borrow().is_empty());
            assert_eq!(runner.frozen_metadata_calls(), 0);
        }
    }
}
