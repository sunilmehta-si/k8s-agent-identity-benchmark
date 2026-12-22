#!/usr/bin/env bash
# agentgateway doing the exchange: does a call through it reach the tool with the user and the agent still named?
# A smoke test and not a result: the checks do not go through the gateway yet. Needs Keycloak and the tools.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context

kubectl -n "$NS" delete deployment gateway --ignore-not-found --wait=true >/dev/null
render gateway.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/gateway --timeout=120s >/dev/null
run_job gateway keycloak gateway --url "$KEYCLOAK" --secrets /secrets/secrets.json --gateway http://gateway.aib.svc:3000
