#!/usr/bin/env bash
# SPIRE: a server, an agent on every node, its keys over HTTP for Keycloak, and an entry for each of the benchmark's agents.
# From then on a pod that was given no credential can get a token, or a certificate, saying which workload it is.
# Usage: scripts/spire.sh [x509-named], which gives each agent's certificate a DNS name as well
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

named="${1:-}"
server() { kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server "$@"; }

# entry ID OPTION...: register a workload, unless an earlier run has. One with a DNS name replaces one without, and the reverse.
entry() {
  local id="spiffe://aib.local/$1" known had=no wants=no
  shift
  known="$(server entry show -spiffeID "$id")"
  case "$known" in *"DNS name"*) had=yes ;; esac
  case " $* " in *" -dns "*) wants=yes ;; esac
  case "$known" in *"SPIFFE ID"*)
    [ "$had" != "$wants" ] || return 0
    server entry delete -entryID "$(sed -n 's/^Entry ID *: //p' <<< "$known")" >/dev/null ;;
  esac
  server entry create -spiffeID "$id" "$@" >/dev/null
}
workload() {
  local ns="$1" account="$2"
  shift 2
  entry "ns/$ns/sa/$account" -parentID spiffe://aib.local/node -selector "k8s:ns:$ns" -selector "k8s:sa:$account" "$@"
}
entry node -node -selector k8s_psat:cluster:aib -selector k8s_psat:agent_ns:spire -selector k8s_psat:agent_sa:spire-agent
workload spire spire-keys
agent() {
  local name="$1"
  shift
  [ "$named" != x509-named ] || set -- "$@" -dns "$name.$NS.svc"
  workload "$NS" "$name" "$@"
}
# Five minutes: a token of SPIRE's has that anyway, and a certificate an hour, which is longer than a run can wait.
agent planner -x509SVIDTTL 300
agent outsider -x509SVIDTTL 300
agent researcher -x509SVIDTTL 900 -jwtSVIDTTL 900   # longer than Keycloak takes a JWT-SVID for: docs/facts.md

render spire-keys.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status deployment/spire-keys --timeout=120s >/dev/null
echo "spire ready: ${SPIRE_SERVER_IMAGE%@*}, three agents registered"
