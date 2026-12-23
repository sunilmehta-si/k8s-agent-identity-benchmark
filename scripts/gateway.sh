#!/usr/bin/env bash
# agentgateway making the exchange itself, asked the five questions with its cache on or off, one result file.
# Needs Keycloak and the tools. Usage: scripts/gateway.sh on|off VALIDATION OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
cache="$1" validation="$2" out="$3" repeat="${4:-1}" lifetime="${5:-60}" release="${AGENTGATEWAY_IMAGE%@*}"
case "$cache" in
  on) export GATEWAY_CACHE_ENTRIES=8192 ;;
  off) export GATEWAY_CACHE_ENTRIES=0 ;;
  *) echo "the cache is on or off, not $cache" >&2; exit 2 ;;
esac

kubectl -n "$NS" delete deployment gateway --ignore-not-found --wait=true >/dev/null
render gateway.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/gateway --timeout=120s >/dev/null
measure gateway "$out/gateway-$cache-$validation-r$repeat.json" "$validation" "$lifetime" --cache "$cache" \
  --name agentgateway --gateway http://gateway.aib.svc:3000 --component "agentgateway=${release##*:}"
