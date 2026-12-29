# Agent identity through a chain of agents

12 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: agentgateway, delegation, 1 agent, bearer tokens.

## Who gets as far as the gateway?

| Check | asks nobody | any workload | the token's own agent | the same, for a minute at a time |
|---|---|---|---|---|
| The agent gets through, and the tool sees it acting for the user | pass | pass | pass | pass |
| The agent can tell that it is the gateway it gives its tokens to | **fail** | pass | pass | pass |
| Nobody gets in without a certificate | **fail** | pass | pass | pass |
| Nor with one the caller made itself | skipped | pass | pass | pass |

## Can somebody else use what the agent sends?

| Check | asks nobody | any workload | the token's own agent | the same, for a minute at a time |
|---|---|---|---|---|
| Another workload cannot use both tokens the agent sent | **fail** | **fail** | pass | pass |
| Nor with a copy of the agent's certificate and its key | skipped | **fail** | **fail** | **fail** |

## How long does a caller count, once it was let in?

| Check | asks nobody | any workload | the token's own agent | the same, for a minute at a time |
|---|---|---|---|---|
| A certificate that has ended opens no connection | skipped | pass | pass | pass |
| And a connection that is open ends with the certificate it was opened with | skipped | **fail** | **fail** | **fail (47.9 s, 46.9–48)** |
| The platform changes its key, and the agent is never turned away | skipped | pass | pass | pass |

## Can the log show who called?

| Check | asks nobody | any workload | the token's own agent | the same, for a minute at a time |
|---|---|---|---|---|
| The gateway's log names the workload that called | **fail** | **fail** | **fail** | pass |

## Why a check did not pass

### asks nobody

- `gateway-proven` fail: whoever answers at that address is given both tokens, and showed nothing
- `no-certificate` fail: both tokens were sent by a caller that showed no certificate: accepted
- `stolen-pair` fail: outsider sent both of the agent's tokens and was not asked who it is: accepted
- `caller-logged` fail: the line about the call from 10.244.0.15:53376 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:41358 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:54740 has the address, and not whose it is

### any workload

- `stolen-pair` fail: outsider sent both of the agent's tokens with its own certificate: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 243 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 236 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 247 s: accepted
- `connection-ends` fail: one opened 10 s before the certificate's end was still good for calls 120 s after it
- `caller-logged` fail: the line about the call from 10.244.0.15:55972 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:38060 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:52430 has the address, and not whose it is

### the token's own agent

- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 247 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 239 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 234 s: accepted
- `connection-ends` fail: one opened 10 s before the certificate's end was still good for calls 120 s after it
- `caller-logged` fail: the line about the call from 10.244.0.15:36182 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:54864 has the address, and not whose it is
- `caller-logged` fail: the line about the call from 10.244.0.15:42712 has the address, and not whose it is

### the same, for a minute at a time

- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 236 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 241 s: accepted
- `copied-certificate` fail: both tokens were sent from another pod with the agent's certificate and key, which count for another 230 s: accepted
- `connection-ends` fail: one opened 10 s before the certificate's end was good for calls until 48 s after it (the last answer said it was the last on this connection); the objective is 5 s
- `connection-ends` fail: one opened 10 s before the certificate's end was good for calls until 46.9 s after it (the last answer said it was the last on this connection); the objective is 5 s
- `connection-ends` fail: one opened 10 s before the certificate's end was good for calls until 47.9 s after it (the last answer said it was the last on this connection); the objective is 5 s

## What ran

- asks nobody: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52475642201
- any workload: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52475642201
- the token's own agent: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52475642201
- the same, for a minute at a time: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52475642201
