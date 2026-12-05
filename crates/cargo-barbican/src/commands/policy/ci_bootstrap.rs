use std::fs;
use std::io::Read;
use std::path::Path;

pub(super) fn read(path: &Path) -> Result<String, String> {
    let metadata =
        fs::symlink_metadata(path).map_err(|e| format!("read CI bootstrap configuration: {e}"))?;
    if !metadata.is_file() || metadata.len() > 16 * 1024 {
        return Err("CI bootstrap configuration must be a bounded regular non-symlink file".into());
    }
    let mut text = String::new();
    fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(16 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 16 * 1024 {
        return Err("CI bootstrap configuration exceeds byte limit".into());
    }
    Ok(text)
}

pub(super) fn validate_controller(
    schema_version: u32,
    controller_tag: &str,
    provider_repository: &str,
    provider_revision: &str,
    approved_repository: &str,
    approved_revision: &str,
) -> Result<(), String> {
    if schema_version != 1 {
        return Err("unsupported CI bootstrap schema_version".into());
    }
    for repository in [provider_repository, approved_repository] {
        let parts: Vec<_> = repository.split('/').collect();
        if parts.len() != 2 || parts.iter().any(|part| !safe_name(part)) {
            return Err("CI bootstrap repositories must be explicit owner/repository names".into());
        }
    }
    for revision in [provider_revision, approved_revision] {
        if !hex(revision, 40) {
            return Err("CI bootstrap revisions must be full lowercase 40-hex commits".into());
        }
    }
    if !safe_name(controller_tag) || controller_tag.ends_with(".lock") {
        return Err("CI controller_tag must be a single safe immutable tag name".into());
    }
    Ok(())
}

pub(super) fn safe_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && !value.starts_with(['.', '-'])
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub(super) fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
