#!/usr/bin/env bash
# A fresh Keycloak with fresh random secrets and the benchmark's realm. Usage: scripts/keycloak-up.sh [TOKEN_LIFETIME] [downscoped]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
cd "$ROOT"
lifetime="${1:-60}"
case "${2:-}" in
  "") realm=() ;;
  downscoped) realm=(--downscope) ;;
  *) echo "a realm is downscoped or left as Keycloak sets it up, not $2" >&2; exit 2 ;;
esac

# The secrets live in this cluster and nowhere else: a private temporary directory, a Secret, and then gone from here.
private="$(mktemp -d)"
trap 'rm -rf "$private"' EXIT
python3 -m agent_identity_bench keycloak secrets > "$private/secrets.json"
python3 - "$private" <<'PY'
import json, pathlib, secrets, sys
private = pathlib.Path(sys.argv[1])
found = json.loads((private / "secrets.json").read_text())
for name in ("records", "billing", "planner"):
    (private / name).write_text(found[name])
(private / "admin-password").write_text(secrets.token_urlsafe(24))
PY
kubectl -n "$NS" delete deployment keycloak records billing gateway mcp-gateway --ignore-not-found --wait=true >/dev/null
kubectl -n "$NS" create secret generic aib --from-file="$private" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

render keycloak.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/keycloak --timeout=420s >/dev/null
run_job setup keycloak setup --url "$KEYCLOAK" --secrets /secrets/secrets.json --lifetime "$lifetime" ${realm[@]+"${realm[@]}"}
echo "keycloak ready: ${KEYCLOAK_IMAGE%@*}, tokens live ${lifetime} s${2:+, $2 realm}"
