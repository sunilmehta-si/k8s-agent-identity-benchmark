# Sourced by every cluster script: the pinned versions, a refusal to touch any cluster but the benchmark's, and the
# things they all do: filling in a manifest, running one `aib` command as a Job, and keeping what it measured.
# shellcheck shell=bash
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
set -a
# shellcheck source=../deploy/versions.env
. "$ROOT/deploy/versions.env"
set +a
export PYTHONPATH="$ROOT"          # `python3 -m agent_identity_bench` from any directory; it needs nothing installed
NS=aib
KEYCLOAK=http://keycloak.aib.svc:8080
KEYCLOAK_TLS=https://keycloak.aib.svc:8443
RECORDS=http://records.aib.svc:8080
BILLING=http://billing.aib.svc:8080
spire_release="${SPIRE_SERVER_IMAGE%@*}" spire_release="${spire_release##*:}"
AGENTS=http://NAME.aib.svc:8080      # aib puts each agent's name there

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
  envsubst '${KEYCLOAK_IMAGE} ${AGENTGATEWAY_IMAGE} ${SPIRE_SERVER_IMAGE} ${SPIRE_AGENT_IMAGE} ${SPIRE_KEYS_IMAGE} ${SPIRE_ABOVE} ${SPIRE_AUTHORITY} ${VALIDATION} ${GATEWAY_CACHE_ENTRIES} ${DOOR} ${AGENT} ${TOKEN_SECONDS} ${JOB} ${ARGS} ${ACCOUNT} ${AUTOMOUNT}' \
    < "$ROOT/deploy/$1"
}

# run_job NAME ARG...: run `aib ARG...` in the cluster and print what it printed. Fails when the command did.
# With ACCOUNT set it runs as that service account and may use the Kubernetes API; otherwise it has no token for it.
run_job() {
  local JOB="$1" ARGS AUTOMOUNT=false state=""
  [ -z "${ACCOUNT:-}" ] || AUTOMOUNT=true
  local ACCOUNT="${ACCOUNT:-default}"
  shift
  ARGS="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@")"
  export JOB ARGS ACCOUNT AUTOMOUNT
  kubectl -n "$NS" delete job "$JOB" --ignore-not-found --wait=true >/dev/null
  render job.yaml | kubectl apply -f - >/dev/null
  # Not `kubectl wait --for=condition=complete`: a Job that failed never completes, and it would wait out its timeout.
  for _ in $(seq 770); do
    state="$(kubectl -n "$NS" get job "$JOB" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}')"
    case "$state" in *Complete* | *Failed*) break ;; esac
    sleep 2
  done
  kubectl -n "$NS" logs "job/$JOB"
  case "$state" in *Complete*) ;; *) echo "job $JOB: ${state:-did not finish}" >&2; return 1 ;; esac
}

# signs_in WAY: into `way`, what `aib` has to be told where the agents sign in like that.
signs_in() {
  way=(--sign-in "$1" --agents "$AGENTS")
  case "$1" in spiffe | x509 | x509-named) way+=(--component "spire=$spire_release") ;; esac
  case "$1" in x509 | x509-named) way+=(--tls-url "$KEYCLOAK_TLS" --tls-authority /secrets/keycloak.pem) ;; esac
}

# measure COMMAND FILE VALIDATION LIFETIME [OPTION...]: `aib keycloak COMMAND` against this cluster, into FILE.
measure() {
  local command="$1" file="$2" validation="$3" lifetime="$4" serving kubernetes release="${KEYCLOAK_IMAGE%@*}"
  shift 4
  serving="$(kubectl -n "$NS" get deployment records -o jsonpath='{.spec.template.spec.containers[0].args}')"
  case "$serving" in
    *"\"$validation\""*) ;;
    *) echo "the tools do not run with $validation: scripts/tools-up.sh $validation" >&2; return 1 ;;
  esac
  kubernetes="$(kubectl version -o json | python3 -c 'import json, sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
  if [ -n "${GITHUB_RUN_ID:-}" ]; then
    set -- "$@" --run-url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  fi
  mkdir -p "$(dirname "$file")"
  # Written under another name first: a run that broke off must not leave something that looks like a result.
  if ! run_job checks keycloak "$command" --url "$KEYCLOAK" --secrets /secrets/secrets.json --lifetime "$lifetime" \
      --records "$RECORDS" --validation "$validation" --component "keycloak=${release##*:}" \
      --component "kubernetes=$kubernetes" "$@" -o - > "$file.partial"; then
    cat "$file.partial" >&2
    return 1
  fi
  mv "$file.partial" "$file"
  python3 -m agent_identity_bench report "$file"
}
