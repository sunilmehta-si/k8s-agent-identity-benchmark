#!/usr/bin/env bash
# What the pods say, after something failed. It goes on whatever cannot be read.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
set +e

for ns in "$NS" spire; do
  kubectl -n "$ns" get pods -o wide
  kubectl -n "$ns" get events --sort-by=.lastTimestamp | tail -40
  for pod in $(kubectl -n "$ns" get pods -o name); do
    echo "=== $pod"
    case "$pod" in pod/svid-*) continue ;; esac      # that log is a token
    kubectl -n "$ns" logs "$pod" --all-containers --tail=80
    kubectl -n "$ns" logs "$pod" --all-containers --previous --tail=40 2>/dev/null
  done
done
exit 0
