#!/usr/bin/env bash
# A fresh Keycloak with fresh random secrets and the benchmark's realm: one as Keycloak sets it up, a downscoped one, or one
# whose agents sign in with what a platform says they are. For certificates it needs SPIRE to be there: scripts/spire.sh.
# Usage: scripts/keycloak-up.sh [TOKEN_LIFETIME] [downscoped|kubernetes|spiffe|x509|x509-named]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
cd "$ROOT"
lifetime="${1:-60}"
case "${2:-}" in
  "") realm=() what="" ;;
  downscoped) realm=(--downscope) what=", downscoped realm" ;;
  kubernetes | spiffe) realm=(--sign-in "$2") what=", agents sign in with $2" ;;
  x509 | x509-named) realm=(--sign-in "$2" --workload-authority /secrets/workloads.pem) what=", agents sign in with $2" ;;
  *) echo "a realm is downscoped, trusts kubernetes, spiffe, x509 or x509-named, or is left as Keycloak sets it up, not $2" >&2; exit 2 ;;
esac

# The secrets live in this cluster and nowhere else: a private temporary directory, a Secret, and then gone from here.
private="$(mktemp -d)"
trap 'rm -rf "$private"' EXIT
python3 -m agent_identity_bench keycloak secrets > "$private/secrets.json"
python3 - "$private" <<'PY'
import json, pathlib, secrets, sys
private = pathlib.Path(sys.argv[1])
found = json.loads((private / "secrets.json").read_text())
for name in ("records", "billing", "planner", "researcher", "outsider", "handover"):
    (private / name).write_text(found[name])
(private / "admin-password").write_text(secrets.token_urlsafe(24))
PY
# Everything that has a secret of the last realm or remembers its keys goes with it.
kubectl -n "$NS" delete deployment keycloak records billing gateway mcp-gateway mcp-rules-gateway guarded-gateway guarded-mcp-gateway planner researcher outsider \
  --ignore-not-found --wait=true >/dev/null
kubectl -n "$NS" create secret generic aib --from-file="$private" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Certificates are shown over TLS, so for those Keycloak gets one of its own, and SPIRE's authority to check the agents' by.
kubectl -n "$NS" delete secret/keycloak-tls configmap/keycloak-tls --ignore-not-found >/dev/null
case "${2:-}" in x509*)
  mkdir "$private/tls"
  cat > "$private/request" <<'CNF'
[req]
prompt = no
distinguished_name = name
x509_extensions = server
[name]
CN = keycloak.aib.svc
[server]
subjectAltName = DNS:keycloak.aib.svc
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
  openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$private/tls/tls.key"
  openssl req -x509 -new -key "$private/tls/tls.key" -config "$private/request" -days 7 -out "$private/tls/tls.crt"
  kubectl -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' > "$private/tls/workloads.pem"
  [ -s "$private/tls/workloads.pem" ] || { echo "SPIRE has no authority to trust yet: scripts/spire.sh" >&2; exit 1; }
  kubectl -n "$NS" create secret generic keycloak-tls --from-file="$private/tls" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # `request` asks for a certificate and lets through who has none: the portal and the tools have secrets. By default
  # Keycloak would also trust whoever the cluster's own authority signed for.
  kubectl -n "$NS" create configmap keycloak-tls --dry-run=client -o yaml \
    --from-literal=KC_HTTPS_CERTIFICATE_FILE=/run/keycloak-tls/tls.crt --from-literal=KC_HTTPS_CERTIFICATE_KEY_FILE=/run/keycloak-tls/tls.key \
    --from-literal=KC_HTTPS_CLIENT_AUTH=request --from-literal=KC_TRUSTSTORE_PATHS=/run/keycloak-tls/workloads.pem \
    --from-literal=KC_TRUSTSTORE_KUBERNETES_ENABLED=false --from-literal=KC_HTTP_MANAGEMENT_SCHEME=http | kubectl apply -f - >/dev/null
  ;;
esac

render keycloak.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/keycloak --timeout=420s >/dev/null
run_job setup keycloak setup --url "$KEYCLOAK" --secrets /secrets/secrets.json --lifetime "$lifetime" ${realm[@]+"${realm[@]}"}
echo "keycloak ready: ${KEYCLOAK_IMAGE%@*}, tokens live ${lifetime} s$what"
