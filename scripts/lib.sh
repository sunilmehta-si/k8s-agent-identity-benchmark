# Sourced by every cluster script: the pinned versions, a refusal to touch any cluster but the benchmark's, and the two
# things they all do, filling in a manifest and running one `aib` command as a Job.
# shellcheck shell=bash
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
set -a
# shellcheck source=../deploy/versions.env
. "$ROOT/deploy/versions.env"
set +a
export PYTHONPATH="$ROOT"          # `python3 -m agent_identity_bench` from any directory; it needs nothing installed
NS=aib
KEYCLOAK=http://keycloak.aib.svc:8080

require_context() {
  local current
  current="$(kubectl config current-context 2>/dev/null || true)"
  if [ "$current" != "$KIND_CONTEXT" ]; then
    echo "refusing to run: kubectl context is '$current', not '$KIND_CONTEXT' (scripts/cluster-up.sh creates it)" >&2
    exit 1
  fi
}

# render FILE: the manifest with its placeholders filled in. Only these names, so a $ in a configuration stays one.
render() {
  # shellcheck disable=SC2016
  envsubst '${KEYCLOAK_IMAGE} ${AGENTGATEWAY_IMAGE} ${SPIRE_SERVER_IMAGE} ${SPIRE_AGENT_IMAGE} ${VALIDATION} ${JOB} ${ARGS}' \
    < "$ROOT/deploy/$1"
}

# run_job NAME ARG...: run `aib ARG...` in the cluster and print what it printed. Fails when the command did.
run_job() {
  local JOB="$1" ARGS state=""
  shift
  ARGS="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@")"
  export JOB ARGS
  kubectl -n "$NS" delete job "$JOB" --ignore-not-found --wait=true >/dev/null
  render job.yaml | kubectl apply -f - >/dev/null
  # Not `kubectl wait --for=condition=complete`: a Job that failed never completes, and it would wait out its timeout.
  for _ in $(seq 460); do
    state="$(kubectl -n "$NS" get job "$JOB" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}')"
    case "$state" in *Complete* | *Failed*) break ;; esac
    sleep 2
  done
  kubectl -n "$NS" logs "job/$JOB"
  case "$state" in *Complete*) ;; *) echo "job $JOB: ${state:-did not finish}" >&2; return 1 ;; esac
}
