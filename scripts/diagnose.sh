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
    kubectl -n "$ns" logs "$pod" --all-containers --tail=80
    kubectl -n "$ns" logs "$pod" --all-containers --previous --tail=40 2>/dev/null
  done
done
echo "=== the steps the checks had taken for them: the one asked for last, the one answered last, and SPIRE's keys"
kubectl -n "$NS" get configmap steps --ignore-not-found -o jsonpath='{.data}{"\n"}'
for kind in jwt x509; do kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server localauthority "$kind" show; done
echo "=== what SPIRE knows, and how Keycloak takes certificates"
kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server entry show
kubectl -n "$NS" get configmap keycloak-tls -o jsonpath='{.data}{"\n"}'
exit 0
