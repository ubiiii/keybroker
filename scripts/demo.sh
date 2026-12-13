#!/usr/bin/env bash
# Local end-to-end demo. Runs entirely on 127.0.0.1; no cloud, no network
# access beyond loopback.
#
#   1. starts cmd/fakeissuer (a DEMO-ONLY stand-in for GitHub's OIDC issuer)
#   2. starts keybroker with examples/demo-config.yaml
#   3. gets a "GitHub-like" OIDC token and exchanges it for a scoped token
#   4. shows replay rejection, a policy denial with explanation, the JWKS,
#      and the audit log
#
# Requires: go, curl. Uses jq or python3 for pretty-printing if present.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK=.demo
ISSUER=http://127.0.0.1:9000
BROKER=http://127.0.0.1:8080

pp() {
  if command -v jq >/dev/null; then jq .
  elif command -v python3 >/dev/null; then python3 -m json.tool
  else cat; echo; fi
}
b64url_decode() {
  local s
  s=$(printf '%s' "$1" | tr '_-' '/+')
  case $(( ${#s} % 4 )) in 2) s="$s==" ;; 3) s="$s=" ;; esac
  printf '%s' "$s" | base64 -d
}
jwt_payload() { b64url_decode "$(printf '%s' "$1" | cut -d. -f2)" | pp; }
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

for port in 9000 8080; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is already in use; stop whatever is listening there first" >&2
    exit 1
  fi
done

rm -rf "$WORK" && mkdir -p "$WORK" bin
step "build"
go build -o bin/keybroker ./cmd/keybroker
go build -o bin/fakeissuer ./cmd/fakeissuer
bin/keybroker genkey -out "$WORK/signing-key.pem"

PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

bin/fakeissuer -addr 127.0.0.1:9000 >"$WORK/fakeissuer.log" 2>&1 &
PIDS+=($!)
bin/keybroker serve -config examples/demo-config.yaml \
  -signing-key "$WORK/signing-key.pem" -addr 127.0.0.1:8080 >"$WORK/keybroker.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 50); do
  curl -fsS "$BROKER/healthz" >/dev/null 2>&1 && curl -fsS "$ISSUER/.well-known/jwks" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "$BROKER/healthz" | pp

exchange() { # $1 = JSON body
  curl -sS -X POST "$BROKER/v1/token" -H 'Content-Type: application/json' -d "$1" -w '\nHTTP %{http_code}\n'
}

step "1. workload gets an OIDC token (repo acme/payments, main, environment production)"
TOKEN=$(curl -fsS "$ISSUER/token?repository=acme/payments&ref=refs/heads/main&environment=production")
echo "inbound token claims:"
jwt_payload "$TOKEN"

step "2. exchange it for a short-lived token scoped to deploy:payments"
RESP=$(exchange "{\"subject_token\":\"$TOKEN\",\"scopes\":[\"deploy:payments\"],\"audience\":\"deployer\"}")
echo "$RESP" | head -1 | sed -E 's/("access_token":")([^".]{12})[^"]*/\1\2...<redacted for display>/' | pp
echo "$RESP" | tail -1
ACCESS=$(echo "$RESP" | head -1 | field access_token)
echo "minted token claims:"
jwt_payload "$ACCESS"

step "3. replay the same OIDC token -> rejected"
exchange "{\"subject_token\":\"$TOKEN\"}"

step "4. feature branch asks for deploy scope -> denied, with explanation (expose_deny_reasons: true in demo config)"
BRANCH=$(curl -fsS "$ISSUER/token?repository=acme/payments&ref=refs/heads/feature-x&environment=production")
exchange "{\"subject_token\":\"$BRANCH\",\"scopes\":[\"deploy:payments\"]}"

step "5. same branch asks only for what the read-only rule allows -> allowed"
BRANCH2=$(curl -fsS "$ISSUER/token?repository=acme/payments&ref=refs/heads/feature-x")
exchange "{\"subject_token\":\"$BRANCH2\",\"audience\":\"artifact-store\"}" | head -1 | field scope

step "6. tampered token -> invalid_token (detail only in the audit log)"
exchange "{\"subject_token\":\"${BRANCH2}x\"}"

step "7. JWKS published for downstream verifiers"
curl -fsS "$BROKER/.well-known/jwks.json" | pp

step "8. audit log (JSON, one record per decision, no tokens)"
grep '"event":"token_exchange"' "$WORK/keybroker.log" || true
if grep -q "$TOKEN" "$WORK/keybroker.log" || grep -q "$ACCESS" "$WORK/keybroker.log"; then
  echo "ERROR: a token appeared in the log" >&2; exit 1
fi
echo
echo "OK: no inbound or minted token appears in the log."
