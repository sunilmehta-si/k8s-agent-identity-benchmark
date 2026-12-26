#!/usr/bin/env bash
# Create the kind cluster (unless it exists), and build and load the image the checks, the tools and the agents run from.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
cd "$ROOT"

name="${KIND_CONTEXT#kind-}"
if ! kind get clusters 2>/dev/null | grep -qx "$name"; then
  kind create cluster --name "$name" --image "$KIND_NODE_IMAGE" --wait 120s
fi
kubectl config use-context "$KIND_CONTEXT" >/dev/null
require_context

docker build -q --build-arg "PYTHON_IMAGE=${PYTHON_IMAGE}" --build-arg "SPIRE_AGENT_IMAGE=${SPIRE_AGENT_IMAGE}" -t aib:dev . >/dev/null
kind load docker-image aib:dev --name "$name" >/dev/null
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "cluster ready: ${KIND_CONTEXT}, image aib:dev"
