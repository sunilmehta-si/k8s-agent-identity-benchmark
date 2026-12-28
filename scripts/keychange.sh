#!/usr/bin/env bash
# SPIRE changes the key it signs with while the planner goes on signing in: one result file. The checks ask for each step, and
# this script takes it, because it may act on SPIRE and Keycloak and they may not. It makes a realm and agents of its own.
# Usage: scripts/keychange.sh spiffe|x509-named OUT_DIR [REPEAT] [TOKEN_LIFETIME] [above]
#   above: an authority over SPIRE's own, which Keycloak is told of instead. For certificates only.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
sign_in="$1" out="$2" repeat="${3:-1}" lifetime="${4:-60}" above="${5:-}"
case "$sign_in-$above" in
  spiffe-) kind=jwt ;;
  x509-named- | x509-named-above) kind=x509 ;;
  *) echo "a key change is watched with spiffe, x509-named, or x509-named and an authority above, not $sign_in $above" >&2; exit 2 ;;
esac

"$ROOT/scripts/spire.sh" "$sign_in" ${above:+"$above"}
"$ROOT/scripts/keycloak-up.sh" "$lifetime" "$sign_in"
"$ROOT/scripts/tools-up.sh" introspection
"$ROOT/scripts/agents-up.sh" "$sign_in"
render checks-access.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" delete configmap key-change --ignore-not-found >/dev/null      # what an earlier run asked for
render key-change.yaml | kubectl apply -f - >/dev/null

# authority ARG...: one of SPIRE's own commands on the keys it signs with; the name of the key it was about.
authority() {
  kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server localauthority "$kind" "$@" -output json | python3 -c '
import json, sys
print(next(part["authority_id"] for part in json.load(sys.stdin).values() if isinstance(part, dict) and part.get("authority_id")))'
}
keycloak_pod() { kubectl -n "$NS" get pods -l app=keycloak -o jsonpath="{.items[0].status.containerStatuses[0].$1}"; }
# until_true COMMAND...: within three minutes, or not at all. The kubelet takes up to one and a half to renew a file.
until_true() {
  for _ in $(seq 90); do
    ! "$@" || return 0
    sleep 2
  done
  return 1
}
file_is_there() { [ "$(kubectl -n "$NS" exec deployment/keycloak -- bash -c 'echo "$(< /run/keycloak-tls/workloads.pem)"')" = "$bundle" ]; }
started_again() { [ "$(keycloak_pod restartCount)" -gt "$before" ] && [ "$(keycloak_pod ready)" = true ]; }

# take STEP: what the checks asked for. Says the new key's name where there is one.
take() {
  local bundle before
  case "$1" in
    prepare) authority prepare ;;
    activate) authority activate -authorityID "$prepared" ;;
    trust)                            # whom to take certificates from, as SPIRE has it now: the old authority and the new one
      bundle="$(kubectl -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}')" && [ -n "$bundle" ] || return 1
      kubectl -n "$NS" patch secret keycloak-tls --type merge -p "$(python3 -c '
import base64, json, sys
print(json.dumps({"data": {"workloads.pem": base64.b64encode(sys.argv[1].encode()).decode()}}))' "$bundle")" >/dev/null || return 1
      until_true file_is_there ;;
    restart)                          # the process and not the pod, whose database would go with it
      before="$(keycloak_pod restartCount)" || return 1
      kubectl -n "$NS" exec deployment/keycloak -- bash -c 'kill 1' >/dev/null || true       # it may well take the connection along
      until_true started_again && sleep 5 ;;                          # and its Service hears of that a moment later
    *) echo "no step is called $1" >&2; return 1 ;;
  esac
}
# answer STEP WHAT TEXT: WHAT is `said` or `failed`. With the time it was done: this machine's clock is the cluster's. A step is
# taken once and its answer may take more than one try, or the checks would wait for one that never comes.
answer() {
  local data
  data="$(python3 -c '
import json, sys, time
print(json.dumps({"data": {"answered": sys.argv[1], "at": str(time.time()), sys.argv[2]: sys.argv[3]}}))' "$@")"
  until_true kubectl -n "$NS" patch configmap key-change --type merge -p "$data" >/dev/null
}
serve_steps() {
  local asked done="" said prepared=""
  while :; do
    asked="$(kubectl -n "$NS" get configmap key-change -o jsonpath='{.data.asked}' 2>/dev/null || true)"
    if [ -n "$asked" ] && [ "$asked" != "$done" ]; then
      if said="$(take "$asked")"; then
        [ "$asked" != prepare ] || prepared="$said"
        answer "$asked" said "$said"
        echo "step taken: $asked${said:+ ($said)}" >&2
      else
        answer "$asked" failed "scripts/keychange.sh could not take it: see its output"
        echo "step failed: $asked" >&2
      fi
      done="$asked"
    fi
    sleep 0.5
  done
}
serve_steps &
steps=$!
trap 'kill "$steps" 2>/dev/null || true' EXIT

signs_in "$sign_in"
ACCOUNT=checks measure keychange "$out/keychange-$sign_in${above:+-$above}-r$repeat.json" introspection "$lifetime" "${way[@]}" ${above:+--authority-above}
