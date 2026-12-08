#!/bin/sh
# Run trusted repository verification against the independently reviewed, already-installed release.
set -eu
case "$(uname -s):$(uname -m)" in
  Darwin:arm64) host=aarch64-apple-darwin ;;
  Linux:x86_64) host=x86_64-unknown-linux-gnu ;;
  *) echo >&2 "verification requires a qualified native Rust host"; exit 1 ;;
esac
slot=1.95.0-$host
installations=$(CDPATH='' cd -- "${RUSTUP_HOME:-$HOME/.rustup}/toolchains" && pwd -P)
if [ ! -x "$installations/$slot/bin/cargo" ] || [ ! -x "$installations/$slot/bin/rustc" ]; then
  echo >&2 "verification needs the independently reviewed, already-installed $slot toolchain"
  exit 1
fi
# Hosted jobs and nested verifications already have the independently selected default.
if [ "$(RUSTUP_AUTO_INSTALL=0 rustup default)" = "$slot (default)" ]; then
  export RUSTUP_TOOLCHAIN="$slot" RUSTUP_AUTO_INSTALL=0
  exec "$@"
fi
private=$(mktemp -d "${TMPDIR:-/tmp}/barbican-reviewed-rust.XXXXXXXX")
trap 'rm -rf "$private"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
RUSTUP_HOME=$(CDPATH='' cd -- "$private" && pwd -P)
mkdir "$RUSTUP_HOME/toolchains"
case "$host" in
  aarch64-apple-darwin) cp -cR "$installations/$slot" "$RUSTUP_HOME/toolchains/$slot" ;;
  x86_64-unknown-linux-gnu) cp -a --reflink=auto "$installations/$slot" "$RUSTUP_HOME/toolchains/$slot" ;;
esac
CARGO="$RUSTUP_HOME/toolchains/$slot/bin/cargo"
export CARGO
printf 'version = "12"\ndefault_toolchain = "%s"\n' "$slot" > "$RUSTUP_HOME/settings.toml"
export RUSTUP_HOME RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN="$slot"
"$@"
