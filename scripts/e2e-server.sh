#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Runs the Permguard this SDK pins (PERMGUARD_CONTRACT: a release tag or a commit) as one all-in-one
# process on loopback, in development, with the data plane's listeners on TLS: HTTP on 7443 runs TLS
# (a DPoP-bound token), gRPC on 7444 runs mutual TLS (a certificate-bound token). Every port moves
# by E2E_PORT_OFFSET when another server holds the usual ones.
#
#   scripts/e2e-server.sh prepare <dir>   the binaries and the configuration
#   scripts/e2e-server.sh serve <dir>     the server, in the foreground
#   scripts/e2e-server.sh setup <dir>     once it answers: a ledger `e2e/policies` of the tenant
#                                         `application` that permits `User:alice` to `read` and nothing
#                                         else, the workload `sdk` of that tenant, proved by a certificate
#                                         of the development CA (the Identity Source `local`) and given
#                                         `evaluator` on every data plane, and `<dir>/e2e.env`, the
#                                         variables DataPlaneE2E reads
#
# The binaries come from PERMGUARD_BIN when it names a directory holding `permguard-all-in-one` and
# `permguard`; otherwise from the release PERMGUARD_CONTRACT names, when it is a tag; otherwise they
# are built from that commit's source with cargo.
set -euo pipefail

step="${1:?prepare, serve or setup}"
work="${2:?the directory the server works in}"
root="$(cd "$(dirname "$0")/.." && pwd)"
ref="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
mkdir -p "$work/bin" "$work/ws" "$work/home"
work="$(cd "$work" && pwd)"
raw="https://raw.githubusercontent.com/permguard/permguard/${ref}"
offset="${E2E_PORT_OFFSET:-0}"

if [[ "$step" == serve ]]; then
  cd "$work"
  exec "$work/bin/permguard-all-in-one" "$work/config.yml"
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

curl -fsSL "$raw/crates/permguard-all-in-one/config.local.yml" -o "$work/config.yml"
python3 - "$work/config.yml" "$offset" <<'PY'
import re, sys
path, offset = sys.argv[1], int(sys.argv[2])
text = open(path).read()
# The data plane on TLS: HTTP asks no client certificate, gRPC on a port of its own asks one.
# The control plane on TLS too, where the CLI's administrator and developer send their tokens.
# Each serves its own credential, which the CLI and a client expecting the identifier prove by its
# URI SAN.
listeners = {
    "controlPlane": ("6443", "6443", "", "control-plane"),
    "dataPlane": ("7443", "7444", "\n        client_auth: credential", "data-plane"),
}
for section, (http, grpc, grpc_auth, credential) in listeners.items():
    plain = (f"{section}:\n  public:\n    http:\n      enabled: true\n      addr: 127.0.0.1:{http}\n"
             f"    grpc:\n      enabled: true\n      addr: 127.0.0.1:{http}\n")
    secure = (f"{section}:\n  public:\n    http:\n      enabled: true\n      addr: 127.0.0.1:{http}\n"
              f"      public_url: \"https://localhost:{http}\"\n"
              f"      tls:\n        cert: tls/{credential}.pem\n        key: tls/{credential}.key\n"
              f"    grpc:\n      enabled: true\n      addr: 127.0.0.1:{grpc}\n"
              f"      public_url: \"https://localhost:{grpc}\"\n"
              f"      tls:\n        cert: tls/{credential}.pem\n        key: tls/{credential}.key{grpc_auth}\n")
    if plain not in text:
        sys.exit(f"config.local.yml no longer has the {section} listeners this script rewrites")
    text = text.replace(plain, secure)
text = re.sub(r"((?:127\.0\.0\.1|localhost):)(\d{4,5})\b", lambda m: m.group(1) + str(int(m.group(2)) + offset), text)
open(path, "w").write(text)
PY
exit 0
fi

[[ "$step" == setup ]] || { echo "prepare, serve or setup, not $step" >&2; exit 2; }

port() { echo $(($1 + offset)); }
tls="$work/.volume/all-in-one/tls"
id="permguard://localhost/global/local"
export HOME="$work/home" PERMGUARD_CONFIG="$work/home/cli.yml"
export PERMGUARD_PLATFORM_ENDPOINT="https://localhost:$(port 11443)" PERMGUARD_PLATFORM="$id/platform-plane"
export PERMGUARD_CONTROL_PLANE="$id/control-plane/local" PERMGUARD_CONTROL_PLANE_ENDPOINT="https://localhost:$(port 6443)"
pg() { "$work/bin/permguard" --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" "$@" < /dev/null; }
as() { local who="$1"; shift; pg --credential-cert "$tls/$who.pem" --credential-key "$tls/$who.key" "$@"; }

for _ in $(seq 1 180); do
  if [[ -f "$tls/ca.pem" ]] \
    && curl -fsS --cacert "$tls/ca.pem" "$PERMGUARD_PLATFORM_ENDPOINT/.well-known/permguard-platform" > /dev/null 2>&1 \
    && curl -fsS --cacert "$tls/ca.pem" "https://localhost:$(port 7443)/.well-known/permguard-pdp-v1-configuration" > /dev/null 2>&1 \
    && pg zones list > /dev/null 2>&1; then
    break
  fi
  sleep 1
done

# The administrator creates the zone, the developer the ledger and its policies, as the specification's
# development people do (What goes away); the administrator makes the workload `sdk` and its permission.
as administrator authority identities permissions attach administrator --tenant administration \
  --resource "$id/control-plane/local" --permission "zone-manager@plane/control/*" > /dev/null
rm -rf "$work/home/.permguard/cli/tokens" "$work/home/tokens"
as administrator zones create e2e > /dev/null
as developer ledgers create policies --zone e2e > /dev/null
(
  # A workspace reaches its Control Plane through its remote.
  unset PERMGUARD_CONTROL_PLANE PERMGUARD_CONTROL_PLANE_ENDPOINT
  cd "$work/ws"
  as developer init policies --language cedar > /dev/null
  cat > cedar/policies.cedar <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
  as developer remote add origin "$id/control-plane/local" --url "https://localhost:$(port 6443)" > /dev/null
  identity="$(as developer checkout origin/tenants/application/profile/native/zones/e2e/ledgers/policies 2>&1 \
    | grep -o 'accept-identity sha256:[0-9a-f]*' | head -1 | cut -d' ' -f2 || true)"
  as developer checkout origin/tenants/application/profile/native/zones/e2e/ledgers/policies \
    --accept-identity "$identity" > /dev/null
  as developer apply -m "e2e policies" > /dev/null
)
# The workload's certificate, signed by the development CA the Identity Source `local` holds: its one
# SAN URI the workload's Permguard ID, its key P-256 PKCS#8 and its owner's alone.
workload="$id/authority-plane/tenants/application/workload/sdk"
(
  umask 077
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/sdk.key" 2> /dev/null
)
openssl req -new -key "$work/sdk.key" -subj "/CN=sdk" -out "$work/sdk.csr" 2> /dev/null
printf 'subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
  "$workload" > "$work/sdk.ext"
openssl x509 -req -in "$work/sdk.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 1 \
  -extfile "$work/sdk.ext" -out "$work/sdk.pem" 2> /dev/null
as administrator authority identities create sdk --tenant application --source local --subject "$workload" > /dev/null
as administrator authority identities permissions attach sdk --tenant application \
  --resource "$id/data-plane/" --permission "evaluator@plane/data/tenant/application/profile/native/*" > /dev/null

cat > "$work/e2e.env" <<ENV
E2E_CA=$tls/ca.pem
E2E_PLATFORM=https://localhost:$(port 11443)
E2E_RESOURCE=$id/data-plane/local
E2E_HTTPS=https://localhost:$(port 7443)
E2E_GRPCS_MTLS=grpcs://localhost:$(port 7444)
E2E_CERT=$tls/developer.pem
E2E_KEY=$tls/developer.key
E2E_WORKLOAD_CERT=$work/sdk.pem
E2E_WORKLOAD_KEY=$work/sdk.key
ENV

# Served once the data plane mirrored the ledger: alice's read is permitted.
request='{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}'
for _ in $(seq 1 120); do
  if curl -fsS --cacert "$tls/ca.pem" -X POST "https://localhost:$(port 7443)/access/v1/evaluation" \
    -H 'content-type: application/json' -d "$request" 2>/dev/null | grep -q '"decision":true'; then
    exit 0
  fi
  sleep 1
done
echo "the data plane never served the e2e ledger" >&2
exit 1
