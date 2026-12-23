#!/usr/bin/env bash
# A request withdrawn in every way Keycloak has, one after the other, one result file. One agent: Keycloak 26.8 has no more.
# Usage: scripts/withdraw.sh MODE VALIDATION OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
mode="$1" validation="$2" out="$3" repeat="${4:-1}" lifetime="${5:-60}"

measure withdraw "$out/withdrawals-$mode-$validation-r$repeat.json" "$validation" "$lifetime" --billing "$BILLING" --mode "$mode" --hops 1
