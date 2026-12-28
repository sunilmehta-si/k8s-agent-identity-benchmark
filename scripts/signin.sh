#!/usr/bin/env bash
# How the agents sign in at Keycloak, and who else could: one result file for each way. It needs the tools, and makes a realm
# and agents of its own, because it takes the planner away at the end.
# Usage: scripts/signin.sh secret|kubernetes|spiffe|x509|x509-named OUT_DIR [REPEAT] [TOKEN_LIFETIME]
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context
sign_in="$1" out="$2" repeat="${3:-1}" lifetime="${4:-60}" realm="$1"
case "$sign_in" in
  secret) realm="" ;;
  kubernetes) ;;
  spiffe | x509 | x509-named) "$ROOT/scripts/spire.sh" "$sign_in" ;;
  *) echo "an agent signs in with a secret, kubernetes, spiffe, x509 or x509-named, not $sign_in" >&2; exit 2 ;;
esac

"$ROOT/scripts/keycloak-up.sh" "$lifetime" "$realm"
"$ROOT/scripts/tools-up.sh" introspection
"$ROOT/scripts/agents-up.sh" "$sign_in"
render checks-access.yaml | kubectl apply -f - >/dev/null
signs_in "$sign_in"
ACCOUNT=checks measure signin "$out/signin-$sign_in-r$repeat.json" introspection "$lifetime" "${way[@]}"
