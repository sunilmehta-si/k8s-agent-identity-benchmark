#!/usr/bin/env bash
# Who may call an MCP server: agentgateway in front of the records tool, handing nothing on and asking who is calling in one of
# the ways of deploy/guarded-mcp-gateway.yaml, or not at all. One result file.
# Usage: scripts/mcp-callers.sh open|known|tools|route OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
export DOOR="$1"
out="$2" repeat="${3:-1}" lifetime="${4:-60}" release="${AGENTGATEWAY_IMAGE%@*}"
case "$DOOR" in
  open) name=mcp-gateway endpoint=http://mcp-gateway.aib.svc:3000/nothing/mcp ;;
  known | tools | route) name=guarded-mcp-gateway endpoint=https://guarded-mcp-gateway.aib.svc:3000/mcp ;;
  *) echo "a gateway in front of an MCP server asks as open, known, tools or route, not $DOOR" >&2; exit 2 ;;
esac

"$ROOT/scripts/spire.sh" x509
"$ROOT/scripts/keycloak-up.sh" "$lifetime"
"$ROOT/scripts/tools-up.sh" none                      # there is no token to check, so the server trusts what is in front of it
"$ROOT/scripts/agents-up.sh" x509
# The checks read from the cluster whose certificates to take. No step is taken for them, though they might ask.
render checks-access.yaml | kubectl apply -f - >/dev/null
render steps.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" delete deployment "$name" --ignore-not-found --wait=true >/dev/null
render "$name.yaml" | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status "deployment/$name" --timeout=120s >/dev/null
ACCOUNT=checks measure mcp-callers "$out/mcp-callers-$DOOR-r$repeat.json" none "$lifetime" --door "$DOOR" --endpoint "$endpoint" \
  --agents "$AGENTS" --name agentgateway --component "agentgateway=${release##*:}" --component "spire=$spire_release"
