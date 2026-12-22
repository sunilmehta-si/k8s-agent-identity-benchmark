#!/usr/bin/env bash
# Every check against the Keycloak in the cluster, one result file.
# Usage: scripts/run.sh MODE HOPS VALIDATION OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
mode="$1" hops="$2" validation="$3" out="$4" repeat="${5:-1}" lifetime="${6:-60}"

serving="$(kubectl -n "$NS" get deployment records -o jsonpath='{.spec.template.spec.containers[0].args}')"
case "$serving" in
  *"\"$validation\""*) ;;
  *) echo "the tools do not run with $validation: scripts/tools-up.sh $validation" >&2; exit 1 ;;
esac

release="${KEYCLOAK_IMAGE%@*}"
extra=()
if [ -n "${GITHUB_RUN_ID:-}" ]; then
  extra=(--run-url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID")
fi
mkdir -p "$out"
file="$out/$mode-$hops-$validation-r$repeat.json"
# Written under another name first: a run that broke off must not leave something that looks like a result.
if ! run_job checks keycloak run --url "$KEYCLOAK" --secrets /secrets/secrets.json --lifetime "$lifetime" \
    --records http://records.aib.svc:8080 --billing http://billing.aib.svc:8080 \
    --mode "$mode" --hops "$hops" --validation "$validation" --component "keycloak=${release##*:}" \
    --component "kubernetes=$(kubectl version -o json | python3 -c 'import json, sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')" \
    ${extra[@]+"${extra[@]}"} -o - > "$file.partial"; then
  cat "$file.partial" >&2
  exit 1
fi
mv "$file.partial" "$file"
python3 -m agent_identity_bench report "$file"
