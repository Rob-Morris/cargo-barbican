#!/bin/sh
set -eu
umask 077

fail() { printf >&2 'provision-native-rust-evaluator: %s\n' "$*"; exit 1; }
[ "$#" -eq 2 ] || fail 'usage: sh scripts/provision-native-rust-evaluator.sh RELEASE /absolute/new/prefix'
release=$1
prefix=$2
case "$release" in *[!0-9.]*) fail 'exact stable Rust release required' ;; esac
printf '%s\n' "$release" | grep -Eq '^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || fail 'exact stable Rust release required'
case "$prefix" in
  *[[:cntrl:]]*) fail 'destination contains a control character' ;;
  /*) ;;
  *) fail 'an absolute destination is required' ;;
esac
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'destination must be unused'

case "$(uname -s):$(uname -m)" in
  Darwin:arm64) host=aarch64-apple-darwin ;;
  Linux:x86_64) host=x86_64-unknown-linux-gnu ;;
  *) fail 'native macOS ARM64 or Linux x86-64 is required' ;;
esac

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
key="$repo/crates/cargo-barbican/src/toolchain_intake/rust-release-key.asc"
work=$(mktemp -d "${TMPDIR:-/tmp}/barbican-rust-evaluator.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/gnupg" "$work/home"

download() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --retry 2 \
    --connect-timeout 20 --max-time 420 -o "$2" "$1"
}

manifest="https://static.rust-lang.org/dist/channel-rust-$release.toml"
download "$manifest" "$work/manifest.toml"
download "$manifest.asc" "$work/manifest.asc"
gpg --batch --homedir "$work/gnupg" --dearmor --output "$work/release-key.gpg" "$key"
gpgv --homedir "$work/gnupg" --keyring "$work/release-key.gpg" "$work/manifest.asc" "$work/manifest.toml" >&2
shasum -a 256 "$work/manifest.toml" >&2

python3 -I -B - "$work/manifest.toml" "$release" "$host" > "$work/components" <<'PY'
import re
import sys
from pathlib import Path

manifest, release, host = sys.argv[1:]
sections = Path(manifest).read_text(encoding="utf-8").split("\n[")
for component in ("cargo", "rustc", "rust-std"):
    heading = f"pkg.{component}.target.{host}]\n"
    entries = [section for section in sections if section.startswith(heading)]
    if len(entries) != 1 or "available = true" not in entries[0].splitlines():
        sys.exit(f"missing exact native {component} component")
    entry = entries[0]
    filename = re.escape(f"{component}-{release}-{host}.tar.xz")
    urls = re.findall(r'^xz_url = "(https://static\.rust-lang\.org/dist/[0-9-]+/' + filename + r')"$', entry, re.M)
    digests = re.findall(r'^xz_hash = "([0-9a-f]{64})"$', entry, re.M)
    if len(urls) != 1 or len(digests) != 1:
        sys.exit(f"invalid exact native {component} archive metadata")
    print(component, urls[0], digests[0], sep="\t")
PY

mkdir "$prefix"
prefix=$(CDPATH='' cd -- "$prefix" && pwd -P)
while IFS="$(printf '\t')" read -r component url expected; do
  archive="$work/$component.tar.xz"
  download "$url" "$archive"
  actual=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
  [ "$actual" = "$expected" ] || fail "signed component digest does not match for $component"
  printf >&2 'Verified %s %s %s\n' "$component" "$release" "$actual"
  tar -xJf "$archive" -C "$work"
  env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work" \
    /bin/sh "$work/$component-$release-$host/install.sh" --prefix="$prefix" --disable-ldconfig >&2
  rm "$archive"
  rm -rf "$work/$component-$release-$host"
done < "$work/components"

for tool in cargo rustc rustdoc; do
  path="$prefix/bin/$tool"
  [ -f "$path" ] && [ -x "$path" ] && [ ! -L "$path" ] || fail "missing physical $tool"
  shasum -a 256 "$path" >&2
done
[ -d "$prefix/lib/rustlib/$host/lib" ] || fail 'missing matching native Rust sysroot'
printf '%s\n' "$prefix/bin"
