#!/usr/bin/env bash
# Every check against the Keycloak in the cluster, one result file.
# Usage: scripts/run.sh MODE HOPS VALIDATION OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
mode="$1" hops="$2" validation="$3" out="$4" repeat="${5:-1}" lifetime="${6:-60}"

measure run "$out/$mode-$hops-$validation-r$repeat.json" "$validation" "$lifetime" --billing "$BILLING" --mode "$mode" --hops "$hops"
