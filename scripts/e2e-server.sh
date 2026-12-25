#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Runs the Permguard this SDK pins (PERMGUARD_CONTRACT: a release tag or a commit) as two all-in-one
# processes on loopback, in development: one whose Planes listen over TLS (config.local-tls.yml), where
# a certificate's token is DPoP-bound, and one over mutual TLS (config.local-mtls.yml), where it is
# bound to the certificate. Every port moves by E2E_PORT_OFFSET when another server holds the usual
# ones; the mutual-TLS server's are 200 above.
#
#   scripts/e2e-server.sh prepare <dir>   the binaries and both configurations
#   scripts/e2e-server.sh serve <dir>     both servers, in the foreground
#   scripts/e2e-server.sh setup <dir>     once they answer, in each: a ledger `e2e/policies` of the tenant
#                                         `application` that permits `User:alice` to `read` and nothing
#                                         else, the workload `sdk` of that tenant, proved by a certificate
#                                         of the server's development CA (the Identity Source `local`) and
#                                         given `evaluator` on every data plane; then `<dir>/e2e.env`, the
#                                         variables DataPlaneE2E reads
#
# The binaries come from PERMGUARD_BIN when it names a directory holding `permguard-all-in-one` and
# `permguard`; otherwise from the release PERMGUARD_CONTRACT names, when it is a tag; otherwise they
# are built from that commit's source with cargo.
set -euo pipefail

step="${1:?prepare, serve or setup}"
work="${2:?the directory the servers work in}"
root="$(cd "$(dirname "$0")/.." && pwd)"
ref="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
mkdir -p "$work/bin"
work="$(cd "$work" && pwd)"
offset="${E2E_PORT_OFFSET:-0}"
servers=(tls mtls)
# The ports of the server `$1` are moved by this.
shift_of() { if [[ "$1" == mtls ]]; then echo $((offset + 200)); else echo "$offset"; fi; }

if [[ "$step" == serve ]]; then
  trap 'kill $(jobs -p) 2>/dev/null || true' EXIT INT TERM
  for name in "${servers[@]}"; do
    (cd "$work/$name" && exec "$work/bin/permguard-all-in-one" "$work/$name/config.yml" > "$work/$name/server.log" 2>&1) &
  done
  wait
  exit 0
fi

if [[ "$step" == prepare ]]; then
  if [[ -n "${PERMGUARD_BIN:-}" ]]; then
    cp "$PERMGUARD_BIN/permguard-all-in-one" "$PERMGUARD_BIN/permguard" "$work/bin/"
  elif [[ "$ref" == v* ]]; then
    case "$(uname -s)-$(uname -m)" in
      Linux-x86_64) platform="Linux_x86_64" ;;
      Linux-aarch64) platform="Linux_arm64" ;;
      Darwin-arm64) platform="Darwin_arm64" ;;
      Darwin-x86_64) platform="Darwin_x86_64" ;;
      *) echo "no Permguard release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
    esac
    for package in all_in_one cli; do
      curl -fsSL "https://github.com/permguard/permguard/releases/download/${ref}/permguard_${package}_${platform}.tar.gz" \
        | tar -xz -C "$work/bin"
    done
  else
    git init -q "$work/src"
    git -C "$work/src" fetch -q --depth 1 https://github.com/permguard/permguard.git "$ref"
    git -C "$work/src" checkout -q FETCH_HEAD
    (cd "$work/src" && cargo build --locked -p permguard-all-in-one -p permguard-cli >&2)
    cp "$work/src/target/debug/permguard-all-in-one" "$work/src/target/debug/permguard" "$work/bin/"
  fi

  # Each server from its development configuration as the pinned Permguard ships it: its ports moved
  # and its volume `volume` in its own directory.
  for name in "${servers[@]}"; do
    mkdir -p "$work/$name/ws" "$work/$name/home"
    config="crates/permguard-all-in-one/config.local-${name}.yml"
    if [[ -d "$work/src" ]]; then
      cp "$work/src/$config" "$work/$name/config.yml"
    else
      curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${ref}/$config" -o "$work/$name/config.yml"
    fi
    SHIFT="$(shift_of "$name")" perl -pi -e '
      s/(127\.0\.0\.1|localhost):(5443|5444|5445|6443|7443|8443|9443|10443|11443)\b/$1.":".($2+$ENV{SHIFT})/ge;
      s/^working_dir: .*$/working_dir: volume/;
    ' "$work/$name/config.yml"
  done
  exit 0
fi

[[ "$step" == setup ]] || { echo "prepare, serve or setup, not $step" >&2; exit 2; }

id="permguard://cluster.local/global/default"
cat > "$work/request.json" <<'JSON'
{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}
JSON
echo "E2E_RESOURCE=$id/data-plane/local" > "$work/e2e.env"

for name in "${servers[@]}"; do
  shift="$(shift_of "$name")"
  dir="$work/$name"
  tls="$dir/volume/tls"
  platform="https://localhost:$((11443 + shift))"
  control="https://localhost:$((6443 + shift))"
  data="localhost:$((7443 + shift))"
  (
    export HOME="$dir/home" PERMGUARD_CONFIG="$dir/home/cli.yml"
    export PERMGUARD_PLATFORM_ENDPOINT="$platform" PERMGUARD_PLATFORM="$id/platform-plane"
    export PERMGUARD_CONTROL_PLANE="$id/control-plane/local" PERMGUARD_CONTROL_PLANE_ENDPOINT="$control"
    pg() { "$work/bin/permguard" --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" "$@" < /dev/null; }
    as() { local who="$1"; shift; pg --credential-cert "$tls/$who.pem" --credential-key "$tls/$who.key" "$@"; }

    ready=""
    for _ in $(seq 1 180); do
      if [[ -f "$tls/ca.pem" ]] \
        && curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 \
        && as developer zones list > /dev/null 2>&1; then
        ready=yes
        break
      fi
      sleep 1
    done
    [[ -n "$ready" ]] || { echo "the ${name} server never answered; its log is $dir/server.log" >&2; exit 1; }

    # The administrator creates the zone, the developer the ledger and its policies, as the
    # specification's development people do (What goes away); the administrator makes the workload
    # `sdk` and its permission.
    as administrator authority identities permissions attach administrator --tenant administration \
      --resource "$id/control-plane/local" --permission "zone-manager@plane/control/*" > /dev/null
    rm -rf "$dir/home/.permguard/cli/tokens" "$dir/home/tokens"
    as administrator zones create e2e > /dev/null
    as developer ledgers create policies --zone e2e > /dev/null
    (
      # A workspace reaches its Control Plane through its remote.
      unset PERMGUARD_CONTROL_PLANE PERMGUARD_CONTROL_PLANE_ENDPOINT
      cd "$dir/ws"
      as developer init policies --language cedar > /dev/null
      cat > cedar/policies.cedar <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
      as developer remote add origin "$id/control-plane/local" --url "$control" > /dev/null
      identity="$(as developer checkout origin/tenants/application/profile/native/zones/e2e/ledgers/policies 2>&1 \
        | grep -o 'accept-identity sha256:[0-9a-f]*' | head -1 | cut -d' ' -f2 || true)"
      as developer checkout origin/tenants/application/profile/native/zones/e2e/ledgers/policies \
        --accept-identity "$identity" > /dev/null
      as developer apply -m "e2e policies" > /dev/null
    )
    # The workload's certificate, signed by the development CA the Identity Source `local` holds: its
    # one SAN URI the workload's Permguard ID, its key P-256 PKCS#8 and its owner's alone.
    workload="$id/authority-plane/tenants/application/workload/sdk"
    (
      umask 077
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/sdk.key" 2> /dev/null
    )
    openssl req -new -key "$dir/sdk.key" -subj "/CN=sdk" -out "$dir/sdk.csr" 2> /dev/null
    printf 'subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
      "$workload" > "$dir/sdk.ext"
    openssl x509 -req -in "$dir/sdk.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 1 \
      -extfile "$dir/sdk.ext" -out "$dir/sdk.pem" 2> /dev/null
    as administrator authority identities create sdk --tenant application --source local --subject "$workload" > /dev/null
    as administrator authority identities permissions attach sdk --tenant application \
      --resource "$id/data-plane/" --permission "evaluator@plane/data/tenant/application/profile/native/*" > /dev/null

    # Served once the data plane mirrored the ledger: alice's read is permitted to the developer, whose
    # certificate the mutual-TLS listener asks.
    for _ in $(seq 1 120); do
      if as developer --data-plane "$id/data-plane/local" --data-endpoint "https://$data" \
        check --ignore-workspace -f "$work/request.json" 2>/dev/null | grep -q "Permitted"; then
        exit 0
      fi
      sleep 1
    done
    echo "the ${name} data plane never served the e2e ledger; its log is $dir/server.log" >&2
    exit 1
  )
  prefix="$(echo "$name" | tr '[:lower:]' '[:upper:]')"
  cat >> "$work/e2e.env" <<ENV
E2E_${prefix}_DATA=$data
E2E_${prefix}_PLATFORM=$platform
E2E_${prefix}_CA=$tls/ca.pem
E2E_${prefix}_CERT=$tls/developer.pem
E2E_${prefix}_KEY=$tls/developer.key
E2E_${prefix}_WORKLOAD_CERT=$dir/sdk.pem
E2E_${prefix}_WORKLOAD_KEY=$dir/sdk.key
ENV
done
