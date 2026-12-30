#!/usr/bin/env bash
# SPIRE: a server, an agent on every node, its keys over HTTP for Keycloak, and an entry for each of the benchmark's agents.
# From then on a pod that was given no credential can get a token, or a certificate, saying which workload it is.
# Usage: scripts/spire.sh [x509-named] [above]
#   x509-named gives each agent's certificate a DNS name as well
#   above      puts an authority over SPIRE's own: its certificates then lead up to that one, whatever key SPIRE signs with
set -euo pipefail
. "$(dirname "$0")/lib.sh"
require_context

export SPIRE_AUTHORITY="${2:-spire}" SPIRE_ABOVE=""
case "$SPIRE_AUTHORITY" in spire | above) ;; *) echo "SPIRE is its own authority, or has one above it, not $2" >&2; exit 2 ;; esac
# Everything on the nodes trusts the authority SPIRE started with, and there is no going from one kind to the other.
there="$(kubectl -n spire get deployment spire-server --ignore-not-found -o jsonpath='{.spec.template.metadata.annotations.aib/authority}')"
if [ -n "$there" ] && [ "$there" != "$SPIRE_AUTHORITY" ]; then
  echo "this cluster has a SPIRE of the other kind ($there): start with a new one, kind delete cluster --name aib" >&2
  exit 1
fi
if [ "$SPIRE_AUTHORITY" = above ]; then
  SPIRE_ABOVE='      UpstreamAuthority "disk" {
        plugin_data {
          cert_file_path = "/run/spire/above/tls.crt"
          key_file_path = "/run/spire/above/tls.key"
        }
      }'
  if [ -z "$there" ]; then
    # Its key is in this cluster, where SPIRE has to have it, and nowhere else.
    private="$(mktemp -d)"
    trap 'rm -rf "$private"' EXIT
    cat > "$private/request" <<'CNF'
[req]
prompt = no
distinguished_name = name
x509_extensions = authority
[name]
O = aib
CN = workloads
[authority]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF
    openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$private/tls.key"
    openssl req -x509 -new -key "$private/tls.key" -config "$private/request" -days 7 -out "$private/tls.crt"
    kubectl create namespace spire --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    kubectl -n spire create secret tls spire-above --cert="$private/tls.crt" --key="$private/tls.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  fi
fi

render spire-server.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status deployment/spire-server --timeout=180s >/dev/null
for _ in $(seq 30); do                              # the agent will not start from an empty bundle
  [ -n "$(kubectl -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}')" ] && break
  sleep 2
done
render spire-agent.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status daemonset/spire-agent --timeout=180s >/dev/null

named="${1:-}"
server() { kubectl -n spire exec deployment/spire-server -- /opt/spire/bin/spire-server "$@"; }

# entry ID OPTION...: register a workload, unless an earlier run has. One with a DNS name replaces one without, and the reverse.
entry() {
  local id="spiffe://aib.local/$1" known had=no wants=no
  shift
  known="$(server entry show -spiffeID "$id")"
  case "$known" in *"DNS name"*) had=yes ;; esac
  case " $* " in *" -dns "*) wants=yes ;; esac
  case "$known" in *"SPIFFE ID"*)
    [ "$had" != "$wants" ] || return 0
    server entry delete -entryID "$(sed -n 's/^Entry ID *: //p' <<< "$known")" >/dev/null ;;
  esac
  server entry create -spiffeID "$id" "$@" >/dev/null
}
workload() {
  local ns="$1" account="$2"
  shift 2
  entry "ns/$ns/sa/$account" -parentID spiffe://aib.local/node -selector "k8s:ns:$ns" -selector "k8s:sa:$account" "$@"
}
entry node -node -selector k8s_psat:cluster:aib -selector k8s_psat:agent_ns:spire -selector k8s_psat:agent_sa:spire-agent
workload spire spire-keys
agent() {
  local name="$1"
  shift
  [ "$named" != x509-named ] || set -- "$@" -dns "$name.$NS.svc"
  workload "$NS" "$name" "$@"
}
# Five minutes: a token of SPIRE's has that anyway, and a certificate an hour, which is longer than a run can wait.
agent planner -x509SVIDTTL 300
agent outsider -x509SVIDTTL 300
agent researcher -x509SVIDTTL 900 -jwtSVIDTTL 900   # longer than Keycloak takes a JWT-SVID for: docs/facts.md
# The gateways that ask who is calling show a certificate themselves. Whoever calls one knows it by its address, so that is in there.
workload "$NS" guarded-gateway -x509SVIDTTL 300 -dns "guarded-gateway.$NS.svc"
workload "$NS" guarded-mcp-gateway -x509SVIDTTL 300 -dns "guarded-mcp-gateway.$NS.svc"

render spire-keys.yaml | kubectl apply -f - >/dev/null
kubectl -n spire rollout status deployment/spire-keys --timeout=120s >/dev/null
echo "spire ready: ${SPIRE_SERVER_IMAGE%@*}, three agents and two gateways registered"
