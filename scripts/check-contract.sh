#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that this SDK carries the contract of the Permguard PERMGUARD_CONTRACT names, a release
# tag or a commit (BUG-0077): its copy of `pdp.proto`, byte for byte once the language's own
# `option` lines are left out, and its copies of the shared vectors the conformance tests read,
# `contracts/vectors/identifiers.json`, `selectors.json` and `dpop.json`, and of the registry of stable codes,
# `contracts/codes.json`, byte for byte.
# Usage: scripts/check-contract.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
ref="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
raw="https://raw.githubusercontent.com/permguard/permguard/${ref}"
pinned="$(mktemp)"
trap 'rm -f "$pinned"' EXIT
failed=0

proto="$root/sdk/src/main/proto/permguard/data/v1/pdp.proto"
curl -fsSL "$raw/contracts/proto/permguard/data/v1/pdp.proto" -o "$pinned"
if grep -v '^option ' "$proto" | diff -u "$pinned" -; then
  echo "pdp.proto is the one of Permguard ${ref}"
else
  echo "pdp.proto is not the one of Permguard ${ref}: copy it again and regenerate" >&2
  failed=1
fi

for vectors in identifiers.json selectors.json dpop.json; do
  curl -fsSL "$raw/contracts/vectors/${vectors}" -o "$pinned"
  if diff -u "$pinned" "$root/sdk/src/test/resources/vectors/${vectors}"; then
    echo "${vectors} is the one of Permguard ${ref}"
  else
    echo "${vectors} is not the one of Permguard ${ref}: copy it again" >&2
    failed=1
  fi
done
curl -fsSL "$raw/contracts/codes.json" -o "$pinned"
if diff -u "$pinned" "$root/sdk/src/test/resources/contracts/codes.json"; then
  echo "codes.json is the one of Permguard ${ref}"
else
  echo "codes.json is not the one of Permguard ${ref}: copy it again" >&2
  failed=1
fi
exit "$failed"
