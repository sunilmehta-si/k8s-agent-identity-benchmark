# Sourced by the scripts whose checks have steps taken for them (deploy/steps.yaml). Such a script says what each step is, in a
# function `take STEP` that prints what there is to say about it, and then calls `start_steps`.
# shellcheck shell=bash

# authority KIND ARG...: one of SPIRE's own commands on the keys it signs jwt or x509 with; the name of the key it was about.
authority() {
  kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server localauthority "$@" -output json | python3 -c '
import json, sys
print(next(part["authority_id"] for part in json.load(sys.stdin).values() if isinstance(part, dict) and part.get("authority_id")))'
}
# until_true COMMAND...: within three minutes, or not at all. The kubelet takes up to one and a half to renew a file.
until_true() {
  for _ in $(seq 90); do
    ! "$@" || return 0
    sleep 2
  done
  return 1
}
# answer STEP WHAT TEXT: WHAT is `said` or `failed`. With the time it was done: this machine's clock is the cluster's. A step is
# taken once and its answer may take more than one try, or the checks would wait for one that never comes. A null takes the
# answer to the step before out of the way, or every step after one that failed would have failed too.
answer() {
  local data
  data="$(python3 -c '
import json, sys, time
print(json.dumps({"data": {"said": None, "failed": None, "answered": sys.argv[1], "at": str(time.time()), sys.argv[2]: sys.argv[3]}}))' "$@")"
  until_true kubectl -n "$NS" patch configmap steps --type merge -p "$data" >/dev/null
}
# serve_steps: the name of the key that was prepared is kept, for the step that activates it.
serve_steps() {
  local asked done="" said prepared=""
  while :; do
    asked="$(kubectl -n "$NS" get configmap steps -o jsonpath='{.data.asked}' 2>/dev/null || true)"
    if [ -n "$asked" ] && [ "$asked" != "$done" ]; then
      if said="$(take "$asked")"; then
        [ "$asked" != prepare ] || prepared="$said"
        answer "$asked" said "$said"
        echo "step taken: $asked${said:+ (${said:0:80})}" >&2
      else
        answer "$asked" failed "scripts/${0##*/} could not take it: see its output"
        echo "step failed: $asked" >&2
      fi
      done="$asked"
    fi
    sleep 0.5
  done
}
# start_steps: from now on, until the script ends. What an earlier run asked for is not asked for any more.
start_steps() {
  kubectl -n "$NS" delete configmap steps --ignore-not-found >/dev/null
  render steps.yaml | kubectl apply -f - >/dev/null
  serve_steps &
  steps=$!
  trap 'kill "$steps" 2>/dev/null || true' EXIT
}
