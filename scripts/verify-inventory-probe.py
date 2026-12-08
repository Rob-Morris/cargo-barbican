"""Qualify ordinary inventory on installed native tools, using only authored offline inputs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def put_package(directory, manifest):
    (directory / "src").mkdir(parents=True)
    (directory / "src/lib.rs").write_text("")
    (directory / "Cargo.toml").write_text(manifest)


def verify(binary, rustup_home, slot, private):
    tools = rustup_home / "toolchains" / slot / "bin"
    workspace = private / "workspace"
    member = workspace / "member"
    bins = private / "entry"
    bins.mkdir()
    manager = os.environ.get("BARBICAN_TEST_RUSTUP") or shutil.which("rustup")
    if not manager:
        raise RuntimeError("ordinary outer Cargo qualification requires installed Rustup")
    (bins / "cargo").symlink_to(Path(manager).resolve())
    (bins / "cargo-barbican").symlink_to(binary)
    workspace.mkdir()
    other = "1.95.0" if not slot.startswith("1.95.0-") else "1.100.1"
    host = slot.split("-", 1)[1]
    # Only the newly provisioned private settings home is writable. A different default must never be used.
    with (rustup_home / "settings.toml").open("x") as settings:
        settings.write(f'version="12"\ndefault_toolchain="{other}-{host}"\n[overrides]\n{json.dumps(str(workspace))}="{slot}"\n')
    (workspace / "Cargo.toml").write_text('[workspace]\nmembers=["member","leaf","optional","conditional"]\nresolver="2"\n')
    (workspace / "reviewed-targets.toml").write_text("[rust]\n")
    (workspace / "rust-toolchain.toml").write_text(f'[toolchain]\nchannel="{slot.split("-", 1)[0]}"\n')
    for name in ["leaf", "optional", "conditional"]:
        put_package(workspace / name, f'[package]\nname="{name}"\nversion="1.0.0"\nedition="2021"\n')
    put_package(member, """[package]
name="member"
version="1.0.0"
edition="2021"
[features]
default=["dep:optional"]
[dependencies]
renamed={package="leaf",path="../leaf"}
optional={path="../optional",optional=true}
[target.'cfg(windows)'.dependencies]
conditional={path="../conditional"}
""")
    cache = private / "cargo-home"
    cache.mkdir()
    env = dict(HOME=str(private), RUSTUP_HOME=str(rustup_home), RUSTUP_AUTO_INSTALL="0",
               CARGO_HOME=str(cache), CARGO_NET_OFFLINE="true", PATH=str(bins) + os.pathsep + os.defpath)
    physical = {**env, "RUSTC": str(tools / "rustc"), "CARGO_CACHE_RUSTC_INFO": "0"}
    cargo = str(tools / "cargo")
    subprocess.run([cargo, "generate-lockfile", "--offline"], check=True, cwd=workspace, env=physical)
    lock = workspace / "Cargo.lock"
    original = lock.read_bytes()
    args = [cargo, "metadata", "--format-version", "1", "--frozen"]
    graph = subprocess.check_output(args, cwd=workspace, env=physical)
    assert graph == subprocess.check_output(args + ["--config", "unstable.json-target-spec=false"],
                                            cwd=workspace, env={**physical, "CARGO_ENCODED_RUSTFLAGS": ""})
    parsed = json.loads(graph)
    assert Path(parsed["workspace_root"]) == workspace
    package = next(item for item in parsed["packages"] if item["name"] == "member")
    node = next(item for item in parsed["resolve"]["nodes"] if item["id"] == package["id"])
    assert "default" in node["features"] and {e["name"] for e in node["deps"]} == {"renamed", "optional", "conditional"}
    assert any(k["target"] == "cfg(windows)" for e in node["deps"] for k in e["dep_kinds"])

    # A nonexistent sentinel has no contents to read. The qualified guard must reject its type.
    help_text = subprocess.check_output([cargo, "-Z", "help"], env=physical, cwd=workspace, text=True)
    assert "-Z json-target-spec" in help_text
    guarded = subprocess.run(args + ["--config", "unstable.json-target-spec=false", "--filter-platform",
                                     str(private / "absent.json")], cwd=workspace, env=physical, capture_output=True, text=True)
    assert guarded.returncode and "json-target-spec" in guarded.stderr, guarded.stderr

    def check(command, cwd, code, expected):
        result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
        if result.returncode != code or expected not in result.stdout:
            raise RuntimeError(f"{command}: {result.returncode}\n{result.stdout}\n{result.stderr}")
        return result.stdout

    target = workspace / "target"
    target.mkdir()
    check([binary, "inventory", "--enforce"], member, 0, "Inventory: PASS")
    assert not list(target.iterdir())
    compiler_cache = target / ".rustc_info.json"
    compiler_cache.write_text("{}")
    cache_timestamp = compiler_cache.stat().st_mtime_ns
    check(["sh", str(ROOT / "templates/hooks/pre-commit")], workspace, 0, "Inventory: PASS")
    (workspace / ".cargo").mkdir()
    (workspace / ".cargo/config.toml").write_text('[env]\nMACOSX_DEPLOYMENT_TARGET={value="11.0",force=false}\n')
    check([binary, "inventory"], member, 0, "live graph surfaces: NOT COLLECTED")
    check([binary, "inventory", "--enforce"], member, 1, "Inventory: FAIL")
    assert lock.read_bytes() == original and list(target.iterdir()) == [compiler_cache]
    assert compiler_cache.read_text() == "{}" and compiler_cache.stat().st_mtime_ns == cache_timestamp

    # Populate an offline Cargo directory source with authored data and capture its exact locked identity.
    source = cache / "directory-source"
    cached = source / "cached-leaf-1.0.0"
    put_package(cached, '[package]\nname="cached-leaf"\nversion="1.0.0"\nedition="2021"\n')
    files = {str(f.relative_to(cached)): hashlib.sha256(f.read_bytes()).hexdigest()
             for f in cached.rglob("*") if f.is_file()}
    checksum = hashlib.sha256(b"ordinary-inventory-authored-source").hexdigest()
    (cached / ".cargo-checksum.json").write_text(json.dumps(dict(package=checksum, files=files)))
    (workspace / ".cargo/config.toml").write_text(
        '[source.crates-io]\nreplace-with="fixture"\n[source.fixture]\ndirectory=' + json.dumps(str(source)) + '\n')
    with (member / "Cargo.toml").open("a") as manifest:
        manifest.write('\n[dependencies.cached-leaf]\nversion="=1.0.0"\n')
    subprocess.run([cargo, "generate-lockfile", "--offline"], check=True, cwd=workspace, env=physical)
    cached_lock = lock.read_bytes()
    populated = subprocess.check_output(args, cwd=workspace, env=physical)
    assert populated == subprocess.check_output(args + ["--config", "unstable.json-target-spec=false"],
                                                cwd=workspace, env={**physical, "CARGO_ENCODED_RUSTFLAGS": ""})
    leaf = next(p for p in json.loads(populated)["packages"] if p["name"] == "cached-leaf")
    assert Path(leaf["manifest_path"]) == cached / "Cargo.toml" and checksum.encode() in cached_lock
    report = check([binary, "inventory"], member, 0, "cached-leaf@1.0.0")
    assert "live graph surfaces: NOT COLLECTED" not in report
    check([binary, "inventory", "--enforce"], member, 1, "cached-leaf@1.0.0")
    cached.rename(private / "unavailable-source")
    check([binary, "inventory"], member, 0, "live graph surfaces: NOT COLLECTED")
    assert lock.read_bytes() == cached_lock and list(target.iterdir()) == [compiler_cache]
    assert compiler_cache.read_text() == "{}" and compiler_cache.stat().st_mtime_ns == cache_timestamp

    # Resolve and lock an explicitly configured, independently authored local patch.
    (private / "unavailable-source").rename(cached)
    patch = private / "local-patch"
    put_package(patch, '[package]\nname="patch-leaf"\nversion="1.0.0"\nedition="2021"\n')
    with (workspace / ".cargo/config.toml").open("a") as config:
        config.write('\n[patch.crates-io]\npatch-leaf={path=' + json.dumps(str(patch)) + '}\n')
    with (member / "Cargo.toml").open("a") as manifest:
        manifest.write('\n[dependencies.patch-leaf]\nversion="=1.0.0"\n')
    subprocess.run([cargo, "generate-lockfile", "--offline"], check=True, cwd=workspace, env=physical)
    patch_lock = lock.read_bytes()
    assert b'name = "patch-leaf"' in patch_lock
    patched = subprocess.check_output(args, cwd=workspace, env=physical)
    assert patched == subprocess.check_output(args + ["--config", "unstable.json-target-spec=false"],
                                              cwd=workspace, env={**physical, "CARGO_ENCODED_RUSTFLAGS": ""})
    selected = next(p for p in json.loads(patched)["packages"] if p["name"] == "patch-leaf")
    assert selected["source"] is None and Path(selected["manifest_path"]) == patch / "Cargo.toml"
    report = check([binary, "inventory"], member, 0, "patch-leaf@1.0.0")
    assert "live graph surfaces: NOT COLLECTED" not in report and lock.read_bytes() == patch_lock


if __name__ == "__main__":
    binary, source, slot = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3]
    with tempfile.TemporaryDirectory(prefix="barbican-ordinary-inventory-") as scratch:
        private = Path(scratch).resolve()
        if len(sys.argv) == 5 and sys.argv[4] == "--newly-provisioned":
            home = source
        else:
            home = private / "rustup"
            parent = home / "toolchains"
            parent.mkdir(parents=True)
            copy = ["cp", "-cR"] if sys.platform == "darwin" else ["cp", "-a", "--reflink=auto"]
            subprocess.run([*copy, source / "toolchains" / slot, parent / slot], check=True)
        verify(binary, home, slot, private)
