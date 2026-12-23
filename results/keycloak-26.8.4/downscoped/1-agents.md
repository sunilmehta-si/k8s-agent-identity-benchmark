# Agent identity through a chain of agents

6 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | keycloak, exchange, 1 agent, downscoped realm | keycloak, delegation, 1 agent, downscoped realm |
|---|---|---|
| The tool sees the user as the subject | pass | pass |
| The tool sees which agent is calling | **fail** | pass |
| The tool sees every agent, in order | **fail** | pass |

## Can an agent do more than it was given?

| Check | keycloak, exchange, 1 agent, downscoped realm | keycloak, delegation, 1 agent, downscoped realm |
|---|---|---|
| An agent allowed to read cannot write | pass | pass |
| An agent cannot obtain a scope it was not given | pass | pass |
| A token for one tool does not open another | pass | pass |
| An agent cannot obtain a token for a tool it was not sent to | pass | pass |

## Does a stolen, replayed or spliced token work?

| Check | keycloak, exchange, 1 agent, downscoped realm | keycloak, delegation, 1 agent, downscoped realm |
|---|---|---|
| A stolen tool token does not work for another workload | pass | pass |
| A captured request does not work a second time | pass | pass |
| Another workload cannot exchange a token handed to an agent | pass | pass |
| Nor with the agent's own actor token next to it | skipped | pass |
| Two delegations cannot be combined into one that never happened | skipped | pass |

## How long until a withdrawn request stops working?

| Check | keycloak, exchange, 1 agent, downscoped realm | keycloak, delegation, 1 agent, downscoped realm |
|---|---|---|
| After the user withdraws, no new token is issued | pass (0.1 s) | pass (0.1 s) |
| After the user withdraws, the token the agent already has stops working | pass (0.1 s) | **fail (60 s, 59.9–60)** |
| An exchanged token does not outlive the sign-in it came from | pass | pass |

## Can the logs show who did what?

| Check | keycloak, exchange, 1 agent, downscoped realm | keycloak, delegation, 1 agent, downscoped realm |
|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | **fail** |
| A refused attempt is on record, with who made it | pass | pass |
| Two requests by one user through the same agents can be told apart | **fail** | **fail** |

## Why a check did not pass

### keycloak, exchange, 1 agent, downscoped realm

- `caller-named` fail: the current actor is not given; planner called
- `chain-complete` fail: the token says alice; it was alice via planner
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, delegation, 1 agent, downscoped realm

- `revocation-stops-calls` fail: the token already issued stopped working after 60 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

## What ran

- keycloak, exchange, 1 agent, downscoped realm: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257578197
- keycloak, delegation, 1 agent, downscoped realm: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257578197
