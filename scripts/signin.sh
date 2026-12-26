#!/usr/bin/env bash
# How the agents sign in at Keycloak, and who else could: one result file for each way. It needs the tools, and makes a realm
# and agents of its own, because it takes the planner away at the end.
# Usage: scripts/signin.sh secret|kubernetes|spiffe OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
sign_in="$1" out="$2" repeat="${3:-1}" lifetime="${4:-60}" realm="$1" release="${SPIRE_SERVER_IMAGE%@*}"
set --
case "$sign_in" in
  secret) realm="" ;;
  kubernetes) ;;
  spiffe) set -- --component "spire=${release##*:}" ;;
  *) echo "an agent signs in with a secret, kubernetes or spiffe, not $sign_in" >&2; exit 2 ;;
esac

[ "$sign_in" != spiffe ] || "$ROOT/scripts/spire.sh"
"$ROOT/scripts/keycloak-up.sh" "$lifetime" "$realm"
"$ROOT/scripts/tools-up.sh" introspection
"$ROOT/scripts/agents-up.sh" "$sign_in"
render checks-access.yaml | kubectl apply -f - >/dev/null
ACCOUNT=checks measure signin "$out/signin-$sign_in-r$repeat.json" introspection "$lifetime" --sign-in "$sign_in" --agents "$AGENTS" "$@"
