#!/usr/bin/env bash
# agentgateway in front of the records tool as an MCP server, asked what it leaves of the caller's identity: one file for
# each thing it can hand on. Needs Keycloak, and starts the tools the way each needs them.
# Usage: scripts/mcp.sh nothing|same|exchanged OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
hands_on="$1" out="$2" repeat="${3:-1}" lifetime="${4:-60}" release="${AGENTGATEWAY_IMAGE%@*}"
case "$hands_on" in
  nothing) validation=none ;;                 # there is no token to check, so the server trusts what is in front of it
  same | exchanged) validation=introspection ;;
  *) echo "a gateway hands on nothing, the same token or an exchanged one, not $hands_on" >&2; exit 2 ;;
esac

"$ROOT/scripts/tools-up.sh" "$validation"
kubectl -n "$NS" delete deployment mcp-gateway --ignore-not-found --wait=true >/dev/null
render mcp-gateway.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/mcp-gateway --timeout=120s >/dev/null
measure mcp "$out/mcp-$hands_on-r$repeat.json" "$validation" "$lifetime" --hands-on "$hands_on" \
  --name agentgateway --endpoint "http://mcp-gateway.aib.svc:3000/$hands_on/mcp" --component "agentgateway=${release##*:}"
