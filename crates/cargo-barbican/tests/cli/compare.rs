use super::common::*;

#[test]
fn missing_exact_base_reports_once_before_cargo_or_scanners() {
    let root = fresh_temp_dir();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='1.0.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "version=4\n[[package]]\nname='fixture'\nversion='1.0.0'\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("/usr/bin/git")
            .current_dir(&root)
            .args(["init", "--quiet"])
            .status()
            .unwrap()
            .success()
    );
    let missing = "f".repeat(40);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cargo-barbican"))
        .current_dir(&root)
        .env("PATH", "/nonexistent")
        .args([
            "gatehouse",
            "compare",
            "--base-ref",
            &missing,
            "--policy-dir",
            "/missing/policy",
            "--toolchain-bin",
            "/missing/toolchain",
            "--cargo-home",
            "/missing/cargo-home",
            "--cargo-deny",
            "/missing/cargo-deny",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["outcome"], "unavailable");
    assert_eq!(result["baseline"]["requested_commit"], missing);
    assert!(result["baseline"]["commit"].is_null());
    let stages = result["stages"].as_array().unwrap();
    assert!(
        stages
            .iter()
            .any(|s| s["id"] == "baseline" && s["reason"] == "exact_baseline_unavailable")
    );
    assert!(
        stages
            .iter()
            .any(|s| s["id"] == "evaluator" && s["status"] == "skipped")
    );
    assert_eq!(result["coverage"]["execution_authorized"], false);
}

#[test]
#[ignore = "native Git baseline qualification requires Git with --no-lazy-fetch"]
fn exact_git_keeps_removed_members_and_ignores_replacement_commits() {
    let root = fresh_temp_dir();
    let git = std::env::var_os("BARBICAN_COMPARE_GIT")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/usr/bin/git".into());
    let git_run = |args: &[&str]| {
        let output = std::process::Command::new(&git)
            .current_dir(&root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git_run(&["init", "--quiet"]);
    fs::create_dir_all(root.join("old")).unwrap();
    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=['old']\n").unwrap();
    fs::write(
        root.join("old/Cargo.toml"),
        "[package]\nname='old'\nversion='1.0.0'\n",
    )
    .unwrap();
    let lock = b"version=4\n[[package]]\nname='old'\nversion='1.0.0'\n";
    fs::write(root.join("Cargo.lock"), lock).unwrap();
    git_run(&["add", "Cargo.lock", "Cargo.toml", "old/Cargo.toml"]);
    git_run(&["commit", "--quiet", "-m", "baseline"]);
    let baseline = git_run(&["rev-parse", "HEAD"]);
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='app'\nversion='1.0.0'\n",
    )
    .unwrap();
    git_run(&["rm", "-q", "old/Cargo.toml", "Cargo.lock"]);
    git_run(&["add", "Cargo.toml"]);
    git_run(&["commit", "--quiet", "-m", "missing baseline lock"]);
    let missing_lock = git_run(&["rev-parse", "HEAD"]);
    git_run(&["replace", &baseline, &missing_lock]);
    fs::write(
        root.join("Cargo.lock"),
        b"version=4\n[[package]]\nname='undiscovered'\nversion='1.0.0'\n",
    )
    .unwrap();
    git_run(&["add", "Cargo.lock"]);
    git_run(&["commit", "--quiet", "-m", "unaccounted local package"]);
    let missing_manifest = git_run(&["rev-parse", "HEAD"]);
    fs::write(
        root.join("Cargo.lock"),
        b"version=4\n[[package]]\nname='app'\nversion='1.0.0'\n",
    )
    .unwrap();
    let run = |base: &str| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_cargo-barbican"))
            .current_dir(&root)
            .args(["gatehouse", "compare", "--git"])
            .arg(&git)
            .args([
                "--base-ref",
                base,
                "--policy-dir",
                "/missing/policy",
                "--toolchain-bin",
                "/missing/bin",
                "--cargo-home",
                "/missing/home",
                "--cargo-deny",
                "/missing/deny",
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let report = run(&baseline);
    assert_eq!(report["baseline"]["inputs"]["manifest_count"], 2);
    assert_eq!(
        report["baseline"]["inputs"]["lock_sha256"],
        barbican::cargo_tool::sha256(lock).to_string()
    );
    assert_eq!(report["candidate"]["manifest_count"], 1);
    assert!(
        run(&missing_lock)["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "baseline" && s["status"] == "unavailable")
    );
    assert!(
        run(&missing_manifest)["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "baseline" && s["status"] == "unavailable")
    );
    assert!(run("HEAD")["baseline"]["commit"].is_null());
}

#[test]
fn broken_diagnostics_preserve_machine_report_and_native_refusal() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let dir = fresh_temp_dir();
    let mut stdout = Vec::new();
    let cli = Cli::parse_from([
        "cargo-barbican",
        "gatehouse",
        "compare",
        "--base-ref",
        "HEAD",
        "--policy-dir",
        "/missing/policy",
        "--toolchain-bin",
        "/missing/bin",
        "--cargo-home",
        "/missing/cache",
        "--cargo-deny",
        "/missing/deny",
        "--format",
        "json",
    ]);
    let exit = run_cli_with_runner(
        cli,
        &dir,
        &FakeCratesIoClient::default(),
        &FakeCommandRunner::default(),
        &mut stdout,
        &mut Closed,
    )
    .unwrap();
    assert_eq!(exit, ExitCode::FAILURE);
    let body: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(body["outcome"], "unavailable");
    assert_eq!(body["stages"][0]["reason"], "invalid_root");
}
