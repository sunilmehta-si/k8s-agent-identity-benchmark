#!/usr/bin/env bash
# The pinned kind for a Linux runner, checked before it can run. Usage: scripts/install-kind.sh DIRECTORY
set -euo pipefail
. "$(dirname "$0")/lib.sh"

target="${1:?a directory on PATH}/kind"
curl -sSfL -o "$target" "https://kind.sigs.k8s.io/dl/${KIND_VERSION}/kind-linux-amd64"
echo "${KIND_SHA256_LINUX_AMD64}  $target" | sha256sum -c - || { rm -f "$target"; exit 1; }
chmod +x "$target"
