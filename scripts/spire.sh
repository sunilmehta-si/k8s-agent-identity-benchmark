#!/usr/bin/env bash
# SPIRE: a pod that was given no credential gets a token saying which workload it is. Shown and not yet used: the
# agents still sign in to Keycloak with a client secret (docs/methodology.md, "What is not covered").
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context

render spire-server.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status deployment/spire-server --timeout=180s >/dev/null
for _ in $(seq 30); do                              # the agent will not start from an empty bundle
  [ -n "$(kubectl -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}')" ] && break
  sleep 2
done
render spire-agent.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status daemonset/spire-agent --timeout=180s >/dev/null

entry() {
  kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server entry create "$@" >/dev/null
}
entry -node -spiffeID spiffe://aib.local/node -selector k8s_psat:cluster:aib \
  -selector k8s_psat:agent_ns:spire -selector k8s_psat:agent_sa:spire-agent
entry -parentID spiffe://aib.local/node -spiffeID spiffe://aib.local/ns/aib/sa/planner \
  -selector k8s:ns:aib -selector k8s:sa:planner -jwtSVIDTTL 300

kubectl -n "$NS" delete job svid --ignore-not-found --wait=true >/dev/null
render svid.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" wait --for=condition=complete job/svid --timeout=200s >/dev/null
# The log holds the token itself, so only what it says is printed.
kubectl -n "$NS" logs job/svid | python3 -c '
import json, sys
answers = json.loads(sys.stdin.read().strip().splitlines()[-1])
print(next(a["svids"][0]["svid"] for a in answers if a.get("svids")))' | python3 -m agent_identity_bench inspect | tee /dev/stderr \
  | grep '"sub": "spiffe://aib.local/ns/aib/sa/planner"' >/dev/null      # not -q, which leaves before tee is done
