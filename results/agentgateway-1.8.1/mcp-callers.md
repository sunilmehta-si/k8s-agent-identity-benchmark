# Agent identity through a chain of agents

12 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: agentgateway, delegation, 1 agent, bearer tokens.

## Who gets as far as the MCP server?

| Check | asks nobody | any workload | the token's own agent, by a rule about tools | the token's own agent, by a rule about the request |
|---|---|---|---|---|
| The agent lists the tools, calls one and hears of changes | pass | pass | pass | pass |
| Nobody gets in without a certificate | **fail** | pass | pass | pass |
| An agent without a token is told where to get one | pass | pass | pass | pass |

## Can another workload use the agent's token?

| Check | asks nobody | any workload | the token's own agent, by a rule about tools | the token's own agent, by a rule about the request |
|---|---|---|---|---|
| Another workload cannot call a tool with the agent's token | **fail** | **fail** | pass | pass |
| Nor find out which tools there are | **fail** | **fail** | pass | pass |
| Nor open a stream | **fail** | **fail** | **fail** | pass |

## How long does an open stream count?

| Check | asks nobody | any workload | the token's own agent, by a rule about tools | the token's own agent, by a rule about the request |
|---|---|---|---|---|
| An open stream ends with the certificate it was opened with | skipped | **fail** | **fail** | **fail** |

## Why a check did not pass

### asks nobody

- `no-certificate` fail: the agent's token was sent by a caller that showed no certificate: accepted
- `stolen-call` fail: outsider, not asked who it is, called read with the agent's token: accepted
- `stolen-list` fail: outsider, not asked who it is, asked for the list of tools with the agent's token, and was told of read
- `stolen-stream` fail: outsider, not asked who it is, opened a stream with the agent's token, and heard of a change

### any workload

- `stolen-call` fail: outsider, with its own certificate, called read with the agent's token: accepted
- `stolen-list` fail: outsider, with its own certificate, asked for the list of tools with the agent's token, and was told of read
- `stolen-stream` fail: outsider, with its own certificate, opened a stream with the agent's token, and heard of a change
- `stream-ends` fail: one opened 10 s before the certificate's end still delivered 120 s after it

### the token's own agent, by a rule about tools

- `stolen-stream` fail: outsider, with its own certificate, opened a stream with the agent's token, and heard of a change
- `stream-ends` fail: one opened 10 s before the certificate's end still delivered 120 s after it

### the token's own agent, by a rule about the request

- `stream-ends` fail: one opened 10 s before the certificate's end still delivered 120 s after it

## What ran

- asks nobody: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52708973082
- any workload: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52708973082
- the token's own agent, by a rule about tools: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52708973082
- the token's own agent, by a rule about the request: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52708973082
