# Agent identity through a chain of agents

6 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | agentgateway, delegation, 1 agent, bearer tokens, cache off | agentgateway, delegation, 1 agent, bearer tokens, cache on |
|---|---|---|
| The tool sees the user, and the agent acting for them | pass | pass |
| Two users through one gateway are never taken for each other | pass | pass |

## Can an agent do more than it was given?

| Check | agentgateway, delegation, 1 agent, bearer tokens, cache off | agentgateway, delegation, 1 agent, bearer tokens, cache on |
|---|---|---|
| An agent allowed to read cannot write | pass | pass |

## Does a stolen, replayed or spliced token work?

| Check | agentgateway, delegation, 1 agent, bearer tokens, cache off | agentgateway, delegation, 1 agent, bearer tokens, cache on |
|---|---|---|
| Another workload cannot use the user's token with its own | pass | pass |
| Nor with no actor token at all | pass | pass |
| Nor with both tokens the agent sent | **fail** | **fail** |

## How long until a withdrawn request stops working?

| Check | agentgateway, delegation, 1 agent, bearer tokens, cache off | agentgateway, delegation, 1 agent, bearer tokens, cache on |
|---|---|---|
| After the user signs out, the agent gets no further through the gateway | pass (0 s) | **fail (44.6 s, 44.3–45.1)** |

## Can the logs show who did what?

| Check | agentgateway, delegation, 1 agent, bearer tokens, cache off | agentgateway, delegation, 1 agent, bearer tokens, cache on |
|---|---|---|
| Every call has an exchange of its own in the issuer's log | pass | **fail** |

## Why a check did not pass

### agentgateway, delegation, 1 agent, bearer tokens, cache off

- `stolen-pair` fail: both tokens were sent again by someone who holds nothing else: accepted

### agentgateway, delegation, 1 agent, bearer tokens, cache on

- `stolen-pair` fail: both tokens were sent again by someone who holds nothing else: accepted
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 45.1 s (the gateway answered 400: invalid request); the objective is 5 s
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 44.6 s (the gateway answered 400: invalid request); the objective is 5 s
- `withdrawal-stops-calls` fail: calling through the gateway stopped working after 44.3 s (the gateway answered 400: invalid request); the objective is 5 s
- `each-call-exchanged` fail: two calls, 1 exchange on record

## What ran

- agentgateway, delegation, 1 agent, bearer tokens, cache off: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257572969
- agentgateway, delegation, 1 agent, bearer tokens, cache on: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257572969
