# Agent identity through a chain of agents

9 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: agentgateway, delegation, 1 agent, bearer tokens.

## Does the tool still know who asked, and through which agents?

| Check | hands on nothing | hands on the same token | hands on an exchanged token |
|---|---|---|---|
| The server sees the user, and the agent acting for them | **fail** | pass | pass |
| Two users through one gateway are never taken for each other | **fail** | pass | pass |

## Can an agent do more than it was given?

| Check | hands on nothing | hands on the same token | hands on an exchanged token |
|---|---|---|---|
| An agent allowed to read cannot call the tool that writes | pass | pass | pass |
| A call whose header names another tool than its body is refused | pass | pass | pass |

## Does a stolen, replayed or spliced token work?

| Check | hands on nothing | hands on the same token | hands on an exchanged token |
|---|---|---|---|
| A call without a token gets a 401 that says where to get one | pass | pass | pass |
| A token in the address is not accepted | pass | pass | pass |
| A token made for someone else is not accepted | pass | pass | pass |
| What the agent sent does not work for whoever copied it | **fail** | **fail** | **fail** |
| The server is not handed the token the agent sent | pass | **fail** | pass |

## How long until a withdrawn request stops working?

| Check | hands on nothing | hands on the same token | hands on an exchanged token |
|---|---|---|---|
| After the user signs out, the agent's calls are refused | **fail** | **fail (60.4 s, 60–60.5)** | **fail (45.3 s, 45–45.3)** |
| After the user signs out, a stream that is open is closed | **fail** | **fail (58.4 s, 58.3–59.4)** | **fail (58.4 s, 58.3–59.3)** |
| A token stops working when it expires | **fail (61.2 s, 61.1–62)** | pass (0.1 s) | pass (0.1 s) |

## Can the logs show who did what?

| Check | hands on nothing | hands on the same token | hands on an exchanged token |
|---|---|---|---|
| The call in the server's log leads to a token in the issuer's log | **fail** | pass | pass |

## Why a check did not pass

### hands on nothing

- `names-kept` fail: the server saw nobody
- `users-kept-apart` fail: the server saw nobody and then nobody
- `stolen-token` fail: the same request was sent again by someone who holds nothing else: accepted
- `withdrawal-stops-calls` fail: calling through the gateway still worked 64 s after the user withdrew, past the token's own expiry
- `withdrawal-ends-stream` fail: the open stream still worked 63 s after the user withdrew, past the token's own expiry
- `withdrawal-ends-stream` fail: the open stream still worked 64 s after the user withdrew, past the token's own expiry
- `expiry-stops-calls` fail: the token was refused 61.2 s after it expired (answered 401: {"error":"invalid\_token","error\_description":"The bearer token has expired"}); the objective is 5 s
- `expiry-stops-calls` fail: the token was refused 62 s after it expired (answered 401: {"error":"invalid\_token","error\_description":"The bearer token has expired"}); the objective is 5 s
- `expiry-stops-calls` fail: the token was refused 61.1 s after it expired (answered 401: {"error":"invalid\_token","error\_description":"The bearer token has expired"}); the objective is 5 s
- `call-traceable` fail: the server logged a call and no token

### hands on the same token

- `stolen-token` fail: the same request was sent again by someone who holds nothing else: accepted
- `token-kept-back` fail: the server was handed the same token
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 60.5 s (answered 401: -32600 expired); the objective is 5 s
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 60 s (answered 401: -32600 expired); the objective is 5 s
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 60.4 s (answered 401: -32600 expired); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 59.4 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 58.3 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 58.4 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s

### hands on an exchanged token

- `stolen-token` fail: the same request was sent again by someone who holds nothing else: accepted
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 45.3 s (answered 400: invalid request); the objective is 5 s
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 45 s (answered 400: invalid request); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 58.4 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 59.3 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s
- `withdrawal-ends-stream` fail: the open stream stopped working after 58.3 s (the stream ended with {'code': -32603, 'message': 'upstream stream failed'}); the objective is 5 s

## What ran

- hands on nothing: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51522233732
- hands on the same token: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51522233732
- hands on an exchanged token: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51522233732
