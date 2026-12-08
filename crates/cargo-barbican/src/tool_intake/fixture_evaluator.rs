use super::process;
use std::path::{Path, PathBuf};

pub(super) fn release() -> String {
    std::env::var("BARBICAN_TEST_EVALUATOR_RELEASE").unwrap_or_else(|_| "1.95.0".into())
}

pub(super) fn bin(host: &str) -> PathBuf {
    if let Some(path) = std::env::var_os("BARBICAN_TEST_EVALUATOR_BIN") {
        let path = PathBuf::from(path);
        assert!(path.is_absolute());
        return path;
    }
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| process::absolute_home().unwrap().join(".rustup"))
        .join("toolchains")
        .join(format!("{}-{host}", release()))
        .join("bin")
}

pub(super) fn capture(scratch: &Path, budget: &process::Budget) -> process::Evaluator {
    let host = process::native_host().unwrap();
    let bin = bin(&host);
    let evaluator = process::Evaluator::capture(
        Some(&bin.join("cargo")),
        Some(&bin.join("rustc")),
        scratch,
        budget,
        true,
    )
    .unwrap();
    for (program, output) in [
        ("cargo", &evaluator.cargo_version),
        ("rustc", &evaluator.rustc_version),
    ] {
        assert_eq!(
            process::qualify_native_version(output, program, &host)
                .unwrap()
                .release,
            release()
        );
    }
    evaluator
}
