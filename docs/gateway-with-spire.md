# Asking who calls the gateway, with SPIRE's identities

agentgateway v1.8.1 can exchange an agent's tokens for it. Then whoever holds the two tokens an agent sends is that agent, unless the
gateway asks for more. This is what to set so that it does, with the certificates SPIRE 1.16.0 gives every workload. All of it is
in [deploy/guarded-gateway.yaml](../deploy/guarded-gateway.yaml), and what each part changes was
[measured](../README.md#who-may-call-the-gateway).

## Give the gateway an identity

It is a workload like the agents, with an entry of its own. The DNS name is the one it is called by, so that a caller can check it
with any TLS library:

```bash
spire-server entry create -spiffeID spiffe://aib.local/ns/aib/sa/guarded-gateway -parentID spiffe://aib.local/node \
  -selector k8s:ns:aib -selector k8s:sa:guarded-gateway -dns guarded-gateway.aib.svc
```

The gateway needs the socket of the SPIRE agent on its node, as the agents do.

## Ask every caller for a certificate

```yaml
config: {spiffe: {endpoint: "unix:///run/spire/sockets/agent.sock"}}
binds:
  - port: 3000
    listeners:
      - name: default
        protocol: HTTPS
        tls: {spiffe: {}}
```

Now nobody gets in without a certificate of this trust domain. Every workload in it has one, though, and any of them can still use
tokens it got hold of. Stopping here is the easy mistake.

## Compare the caller with the token

The agent's own token says which client it was issued to. The gateway checks that token and compares, before it exchanges anything:

```yaml
jwtAuth:
  mode: strict
  location: {header: {name: x-actor-token}}
  preserveToken: true
  issuer: http://keycloak.aib.svc:8080/realms/aib
  jwks: {url: "http://keycloak.aib.svc:8080/realms/aib/protocol/openid-connect/certs"}
authorization:
  rules:
    - require: 'source.spiffeId == "spiffe://aib.local/ns/aib/sa/" + jwt.azp'
```

`preserveToken` leaves the token where the exchange will look for it. The rule holds where a client has the name of its service
account and the agents share a namespace. Where they do not, it has to be a list. Use `require` and not `deny`: a `deny` rule that
cannot be evaluated [lets the call through](facts.md#who-is-calling).

## In front of an MCP server

Asking for the certificate is the same. The token is checked by `mcpAuthentication`, which leaves its claims for the rule, so there
is no `jwtAuth` to add. The rule belongs beside it, in the route's `authorization`:

```yaml
authorization:
  rules:
    - require: 'source.spiffeId == "spiffe://aib.local/ns/aib/sa/" + jwt.azp'
mcpAuthorization:
  rules:
    - 'mcp.tool.name == "read"'
    - 'mcp.tool.name == "write" && jwt.scope.contains("records.write")'
```

It would fit in `mcpAuthorization` as well, and look right there: another workload can call nothing and is shown an empty list of
tools. But those rules are about tools, and it
[can still open a stream](../README.md#who-may-call-an-mcp-server) with the agent's token and be told when something changes. All of it is in
[deploy/guarded-mcp-gateway.yaml](../deploy/guarded-mcp-gateway.yaml).

These two rules shut out every prompt, resource and task the server may have. [Another guide](mcp-rules.md) has the rules for those.

The limit below does not end a stream. A stream is one answer, and a connection is closed after the answer under way.

## Limit a connection, and log who made it

```yaml
frontendPolicies:
  http: {maxConnectionDuration: 60s}
  accessLog: {add: {caller: source.spiffeId}}
```

A certificate is looked at when a connection is opened, and there is no limit on how long one stays open. With one of
60 seconds each connection gets [54 to 60](facts.md#who-is-calling), and is closed after the answer to the next call. The access log has the
caller's address and not its name.

## See whether it is right

From the agent's pod, with its own certificate and its two tokens:

```bash
spire-agent api fetch x509 -write /tmp
curl --cert /tmp/svid.0.pem --key /tmp/svid.0.key --cacert /tmp/bundle.0.pem -X POST \
  -H "Authorization: Bearer $LOGIN" -H "x-actor-token: $ACTOR" https://guarded-gateway.aib.svc:3000/read
```

Then the same without `--cert` and `--key`, which has to end while the connection is made, and from another workload's pod with that
one's certificate, which has to be a 403. If the last one gets an answer from the tool, the gateway asks who is calling and does
not compare. The directory holds the key as well, so delete it afterwards.

In front of an MCP server a call is not enough to try, for the rule in the wrong place refuses that too. Open a stream from the other
workload's pod, with its own certificate and the agent's token:

```bash
curl --cert /tmp/svid.0.pem --key /tmp/svid.0.key --cacert /tmp/bundle.0.pem -N -X POST https://guarded-mcp-gateway.aib.svc:3000/mcp \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: subscriptions/listen" -d '{"jsonrpc": "2.0", "id": 1,
    "method": "subscriptions/listen", "params": {"notifications": {"toolsListChanged": true}, "_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "curl", "version": "1"}}}}'
```

A 403 is right. A stream that stays open means that the rule is only asked about tools.

## What is left

Whoever copies the certificate and its key as well is the agent, until the certificate ends. So the time it is made for is worth
setting: `-x509SVIDTTL 300` on the agent's entry makes it five minutes. A new key of SPIRE's needs nothing done here, for the
gateway is told of it as every workload is.
