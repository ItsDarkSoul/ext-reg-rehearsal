#!/usr/bin/env bash
# Resolve the previous commit's registry directory for immutability checks.
#
# Usage: resolve-base-registry.sh <checkout_dir> <expected_sha>
#
# The checkout MUST be a real checkout of <expected_sha> (verified via
# `git rev-parse HEAD`); anything else is a hard error, never a silent skip.
# Prints (and appends to $GITHUB_OUTPUT when set):
#   has_base_registry=true|false
#   base_registry_dir=<absolute path>|<empty>
#
# has_base_registry=false ONLY when the verified checkout genuinely has no
# registry/ entry (e.g. the placeholder initial commit). An existing but
# non-directory registry/ entry is an error.
set -euo pipefail

checkout_dir="${1:?usage: resolve-base-registry.sh <checkout_dir> <expected_sha>}"
expected_sha="${2:?usage: resolve-base-registry.sh <checkout_dir> <expected_sha>}"

if [ ! -d "$checkout_dir" ]; then
  echo "::error::base checkout directory '$checkout_dir' does not exist" >&2
  exit 1
fi

actual_sha="$(git -C "$checkout_dir" rev-parse HEAD 2>/dev/null || true)"
if [ -z "$actual_sha" ]; then
  echo "::error::'$checkout_dir' is not a git checkout (cannot verify HEAD)" >&2
  exit 1
fi
if [ "$actual_sha" != "$expected_sha" ]; then
  echo "::error::base checkout HEAD mismatch: expected $expected_sha, got $actual_sha" >&2
  exit 1
fi

candidate="$checkout_dir/registry"
has_base_registry=false
base_registry_dir=""
if [ -d "$candidate" ]; then
  has_base_registry=true
  base_registry_dir="$(cd "$candidate" && pwd -P)"
elif [ -e "$candidate" ]; then
  echo "::error::'registry' exists in $expected_sha but is not a directory; refusing to skip immutability comparison" >&2
  exit 1
fi

printf 'has_base_registry=%s\n' "$has_base_registry"
printf 'base_registry_dir=%s\n' "$base_registry_dir"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'has_base_registry=%s\n' "$has_base_registry" >> "$GITHUB_OUTPUT"
  printf 'base_registry_dir=%s\n' "$base_registry_dir" >> "$GITHUB_OUTPUT"
fi
