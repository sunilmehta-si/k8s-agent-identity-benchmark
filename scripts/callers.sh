#!/usr/bin/env bash
# Who may call the gateway: agentgateway asked with one way of asking back, one result file. SPIRE changes its key on the way,
# which this script does when the checks ask for it. It needs a cluster to itself, for that key is everybody's.
# Usage: scripts/callers.sh open|known|matched|strict OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/steps.sh"
require_context
export DOOR="$1" GATEWAY_CACHE_ENTRIES=8192            # which is what it does by default
out="$2" repeat="${3:-1}" lifetime="${4:-60}" release="${AGENTGATEWAY_IMAGE%@*}"
case "$DOOR" in
  open) name=gateway address=http://gateway.aib.svc:3000 ;;
  known | matched | strict) name=guarded-gateway address=https://guarded-gateway.aib.svc:3000 ;;
  *) echo "a gateway asks as open, known, matched or strict, not $DOOR" >&2; exit 2 ;;
esac

"$ROOT/scripts/spire.sh" x509
"$ROOT/scripts/keycloak-up.sh" "$lifetime"
"$ROOT/scripts/tools-up.sh" introspection
"$ROOT/scripts/agents-up.sh" x509
render checks-access.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" delete deployment "$name" --ignore-not-found --wait=true >/dev/null
render "$name.yaml" | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status "deployment/$name" --timeout=120s >/dev/null

# take STEP: what the checks asked for. The log's last lines are enough: they ask right after the call it is about.
take() {
  case "$1" in
    prepare) authority x509 prepare ;;
    activate) authority x509 activate -authorityID "$prepared" ;;
    log) kubectl -n "$NS" logs "deployment/$name" --tail=20 ;;
    *) echo "no step is called $1" >&2; return 1 ;;
  esac
}
start_steps
ACCOUNT=checks measure callers "$out/callers-$DOOR-r$repeat.json" introspection "$lifetime" --door "$DOOR" --gateway "$address" --agents "$AGENTS" \
  --name agentgateway --component "agentgateway=${release##*:}" --component "spire=$spire_release"
