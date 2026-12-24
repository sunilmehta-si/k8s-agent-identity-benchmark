#!/usr/bin/env bash
# The two tools with empty logs. Usage: scripts/tools-up.sh introspection|offline|none
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context

export VALIDATION="${1:?introspection, offline or none}"
kubectl -n "$NS" delete deployment records billing --ignore-not-found --wait=true >/dev/null
render tools.yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" rollout status deployment/records --timeout=120s >/dev/null
kubectl -n "$NS" rollout status deployment/billing --timeout=120s >/dev/null
echo "tools ready: records and billing, $VALIDATION"
