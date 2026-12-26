#!/usr/bin/env bash
# Every check against the Keycloak in the cluster, one result file.
# Usage: scripts/run.sh MODE HOPS VALIDATION OUT_DIR [REPEAT] [TOKEN_LIFETIME] [kubernetes|spiffe]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
mode="$1" hops="$2" validation="$3" out="$4" repeat="${5:-1}" lifetime="${6:-60}" sign_in="${7:-}"

set -- --billing "$BILLING" --mode "$mode" --hops "$hops"
if [ -n "$sign_in" ]; then               # the realm has to have been made for it, and the agents to be there: scripts/agents-up.sh
  set -- "$@" --sign-in "$sign_in" --agents "$AGENTS"
fi
[ "$sign_in" != spiffe ] || set -- "$@" --component "spire=$spire_release"
measure run "$out/$mode-$hops-$validation${sign_in:+-$sign_in}-r$repeat.json" "$validation" "$lifetime" "$@"
