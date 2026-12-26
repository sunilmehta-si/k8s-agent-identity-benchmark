#!/usr/bin/env bash
# The three agents as workloads, each in a pod with a service account of its own. With `spiffe` it waits until SPIRE knows
# them, and shows who it says they are. Usage: scripts/agents-up.sh [spiffe]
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
for agent in planner researcher outsider; do
  kubectl -n "$NS" rollout status "deployment/$agent" --timeout=120s >/dev/null
  [ "${1:-}" = spiffe ] || continue
  for _ in $(seq 30); do                            # the agent on the node hears of a new entry a few seconds late
    who="$(identity "$agent" 2>/dev/null || true)"
    [ -z "$who" ] || break
    sleep 2
  done
  [ "$who" = "spiffe://aib.local/ns/$NS/sa/$agent" ] || { echo "SPIRE takes $agent for '$who'" >&2; exit 1; }
  echo "$agent is $who"
done
echo "agents ready: planner, researcher and outsider"
