#!/usr/bin/env bash
# The three agents as workloads, each in a pod with a service account of its own. With `spiffe`, `x509` or `x509-named` it
# waits until SPIRE knows them, and shows who it says they are. Usage: scripts/agents-up.sh [WAY]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context

kubectl -n "$NS" delete deployment planner researcher outsider --ignore-not-found --wait=true >/dev/null
for AGENT in planner researcher outsider; do
  TOKEN_SECONDS=600                                 # Kubernetes issues none for less
  [ "$AGENT" != researcher ] || TOKEN_SECONDS=900   # the one whose credential is watched as it ages
  export AGENT TOKEN_SECONDS
  render agent.yaml | kubectl apply -f - >/dev/null
done

# identity AGENT: whom SPIRE takes its pod for. For an audience of its own, so that no token the checks will get is older for it.
identity() {
  kubectl -n "$NS" exec "deployment/$1" -- /opt/spire/bin/spire-agent api fetch jwt -audience readiness \
    -socketPath /run/spire/sockets/agent.sock -timeout 5s -output json | python3 -c '
import json, sys
print(next(a["svids"][0]["svid"] for a in json.load(sys.stdin) if a.get("svids")))' | python3 -m agent_identity_bench inspect \
    | sed -n 's/^    "sub": "\(.*\)".*/\1/p'
}
# subject AGENT: the name in its certificate that Keycloak will look at. The key that comes with it is dropped at once.
subject() {
  kubectl -n "$NS" exec "deployment/$1" -- /opt/spire/bin/spire-agent api fetch x509 \
    -socketPath /run/spire/sockets/agent.sock -timeout 5s -output json | python3 -c '
import json, ssl, sys, base64
print(ssl.DER_cert_to_PEM_cert(base64.b64decode(json.load(sys.stdin)["svids"][0]["x509_svid"])))' | python3 -m agent_identity_bench inspect \
    | sed -n 's/^  "subject": "\(.*\)".*/\1/p'
}
# wait_for WANTED COMMAND...: the agent on the node hears of an entry a few seconds late, new or changed.
wait_for() {
  local wanted="$1" got=""
  shift
  for _ in $(seq 30); do
    got="$("$@" 2>/dev/null || true)"
    [ "$got" != "$wanted" ] || return 0
    sleep 2
  done
  echo "SPIRE takes $2 for '$got', expected '$wanted'" >&2
  return 1
}
for agent in planner researcher outsider; do
  kubectl -n "$NS" rollout status "deployment/$agent" --timeout=120s >/dev/null
  case "${1:-}" in spiffe | x509 | x509-named) ;; *) continue ;; esac
  who="spiffe://aib.local/ns/$NS/sa/$agent"
  wait_for "$who" identity "$agent"
  case "$1" in x509*)
    name="O=SPIRE,C=US"
    [ "$1" = x509 ] || name="CN=$agent.$NS.svc,$name"
    wait_for "$name" subject "$agent"
    who="$who, with a certificate for $name" ;;
  esac
  echo "$agent is $who"
done
echo "agents ready: planner, researcher and outsider"
