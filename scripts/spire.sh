#!/usr/bin/env bash
# SPIRE: a server, an agent on every node, its keys over HTTP for Keycloak, and an entry for each of the benchmark's agents.
# From then on a pod that was given no credential can get a token saying which workload it is.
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

# entry ID OPTION...: register a workload, unless an earlier run has.
entry() {
  local id="spiffe://aib.local/$1"
  shift
  if ! kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server entry show -spiffeID "$id" | grep "^SPIFFE ID" >/dev/null; then
    kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server entry create -spiffeID "$id" "$@" >/dev/null
  fi
}
workload() {
  local ns="$1" account="$2"
  shift 2
  entry "ns/$ns/sa/$account" -parentID spiffe://aib.local/node -selector "k8s:ns:$ns" -selector "k8s:sa:$account" "$@"
}
entry node -node -selector k8s_psat:cluster:aib -selector k8s_psat:agent_ns:spire -selector k8s_psat:agent_sa:spire-agent
workload spire spire-keys
workload "$NS" planner                              # 5 minutes, as SPIRE does unless told otherwise
workload "$NS" outsider
workload "$NS" researcher -jwtSVIDTTL 900           # longer than Keycloak takes a JWT-SVID for: docs/facts.md

render spire-keys.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status deployment/spire-keys --timeout=120s >/dev/null
echo "spire ready: ${SPIRE_SERVER_IMAGE%@*}, three agents registered"
