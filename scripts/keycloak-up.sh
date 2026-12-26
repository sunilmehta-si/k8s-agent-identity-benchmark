#!/usr/bin/env bash
# A fresh Keycloak with fresh random secrets and the benchmark's realm: one as Keycloak sets it up, a downscoped one, or one
# whose agents sign in with what a platform says they are.
# Usage: scripts/keycloak-up.sh [TOKEN_LIFETIME] [downscoped|kubernetes|spiffe]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
cd "$ROOT"
lifetime="${1:-60}"
case "${2:-}" in
  "") realm=() what="" ;;
  downscoped) realm=(--downscope) what=", downscoped realm" ;;
  kubernetes | spiffe) realm=(--sign-in "$2") what=", agents sign in with $2" ;;
  *) echo "a realm is downscoped, trusts kubernetes or spiffe, or is left as Keycloak sets it up, not $2" >&2; exit 2 ;;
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
kubectl -n "$NS" delete deployment keycloak records billing gateway mcp-gateway planner researcher outsider --ignore-not-found --wait=true >/dev/null
kubectl -n "$NS" create secret generic aib --from-file="$private" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

render keycloak.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/keycloak --timeout=420s >/dev/null
run_job setup keycloak setup --url "$KEYCLOAK" --secrets /secrets/secrets.json --lifetime "$lifetime" ${realm[@]+"${realm[@]}"}
echo "keycloak ready: ${KEYCLOAK_IMAGE%@*}, tokens live ${lifetime} s$what"
