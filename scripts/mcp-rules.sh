#!/usr/bin/env bash
# agentgateway in front of the records tool as an MCP server, asked what its rules reach: tools, prompts, resources and tasks.
# One file for each set of rules. Needs Keycloak, and starts the tools the way each needs them.
# Usage: scripts/mcp-rules.sh tools|deny|kinds|owner OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
rules="$1" out="$2" repeat="${3:-1}" lifetime="${4:-60}" release="${AGENTGATEWAY_IMAGE%@*}"
case "$rules" in
  tools | deny | kinds) validation=none ;;    # the token stays at the gateway, so the server trusts what is in front of it
  owner) validation=introspection ;;
  *) echo "the sets of rules are tools, deny, kinds and owner, not $rules" >&2; exit 2 ;;
esac

"$ROOT/scripts/tools-up.sh" "$validation"
kubectl -n "$NS" delete deployment mcp-rules-gateway --ignore-not-found --wait=true >/dev/null
render mcp-rules-gateway.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/mcp-rules-gateway --timeout=120s >/dev/null
measure mcp-rules "$out/mcp-rules-$rules-r$repeat.json" "$validation" "$lifetime" --rules "$rules" \
  --name agentgateway --endpoint "http://mcp-rules-gateway.aib.svc:3000/$rules/mcp" --component "agentgateway=${release##*:}"
