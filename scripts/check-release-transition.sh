#!/bin/sh
set -eu
umask 077

fail() { printf >&2 'release-transition: %s\n' "$*"; exit 1; }
[ "$#" -eq 4 ] || fail 'usage: check-release-transition.sh rehearsal|published CHECKER VERSION PREDECESSOR'
mode=$1
checker=$2
published_checker=$checker
version=$3
predecessor=$4
case "$mode" in rehearsal|published) ;; *) fail 'unknown transition mode' ;; esac
case "$checker" in /*) ;; *) fail 'checker must be an absolute path' ;; esac
[ "$version" != "$predecessor" ] || fail 'expected two distinct versions'

source_root=$(pwd -P)
installer="$source_root/scripts/install-barbican.sh"
legacy_bootstrap=false
if [ "$mode" = published ] && [ "$predecessor" = 0.45.3 ]; then
  legacy_bootstrap=true
  # Read the installed compiler from the trusted release checkout before entering the fixture.
  cargo=$(env -u GH_TOKEN -u GITHUB_TOKEN rustup which cargo)
fi
scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/barbican-release-transition.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
scratch=$(cd "$scratch" && pwd -P)
mkdir "$scratch/repo" "$scratch/versions"
cd "$scratch/repo"
printf '[package]\nname = "barbican-release-proof"\nversion = "0.0.0"\nedition = "2021"\n' > Cargo.toml
mkdir src
: > src/lib.rs
install_root=$scratch/versions
from=$version
to=$predecessor

if [ "$mode" = published ]; then
  from=$predecessor
  to=$version
fi

if [ "$legacy_bootstrap" = true ]; then
  # The documented first install was done by the pinned standalone installer.
  install_root=${checker%/*/*/*}
  cp "$source_root/rust-toolchain.toml" .
  env -i PATH="${cargo%/*}:/usr/bin:/bin" HOME="$scratch" CARGO_NET_OFFLINE=true \
    "$checker" self init --barbican-version "$to"
else
  if [ "$mode" = published ]; then
    sh "$installer" --version "$from" --install-dir "$install_root/$from"
    checker=$install_root/$from/bin/cargo-barbican
  fi
  [ "$(env -i PATH=/usr/bin:/bin HOME="$scratch" "$checker" --version)" = "cargo-barbican $from" ] ||
    fail "starting checker must be v$from"
  printf '%s\n' "$from" > barbican-version
  test ! -e "$install_root/$to"
  # The hosted gh can live under a group-writable package manager directory.
  gh=$(command -v gh)
  case "$gh" in /*) ;; *) fail 'expected an already trusted hosted gh executable' ;; esac
  mkdir "$scratch/tools"
  cp "$gh" "$scratch/tools/gh"
  chmod 500 "$scratch/tools/gh"
  cmp -s "$gh" "$scratch/tools/gh"
  PATH="$scratch/tools:/usr/bin:/bin" BARBICAN_INSTALL_ROOT="$install_root" \
    "$checker" self upgrade "$to"
fi

printf '%s\n' "$to" | cmp -s - barbican-version || fail 'unexpected repository pin after setup'
bin=$(PATH=/usr/bin:/bin /bin/sh "$installer" --bin-dir barbican-version "$install_root")
[ "$bin" = "$install_root/$to/bin" ] || fail 'wrong verified version directory'

# A fresh runner resolves the plain command using the consumer's scoped PATH.
# shellcheck disable=SC2016
env -i PATH="$bin:/usr/bin:/bin" HOME="$scratch" /bin/sh -eu -c '
  test "$(command -v cargo-barbican)" = "$1/cargo-barbican"
  test "$(cargo-barbican --version)" = "cargo-barbican $2"
' check-release-transition "$bin" "$to"
if [ "$mode" = published ]; then
  cmp -s "$published_checker" "$bin/cargo-barbican" || fail 'activated bytes differ from the verified standalone install'
  env -i PATH="$bin:/usr/bin:/bin" HOME="$scratch" BARBICAN_INSTALL_ROOT="$install_root" \
    cargo-barbican self status
  if [ "$legacy_bootstrap" = false ]; then
    printf '%s\n' "$from" > barbican-version
    restored=$(PATH=/usr/bin:/bin /bin/sh "$installer" --bin-dir barbican-version "$install_root")
    [ "$restored/cargo-barbican" = "$checker" ] || fail 'restoring the previous pin did not select the previous installation'
    printf 'release-transition: rollback selected v%s\n' "$from"
  fi
fi
printf 'release-transition: %s v%s → v%s selected %s\n' "$mode" "$from" "$to" "$bin/cargo-barbican"
