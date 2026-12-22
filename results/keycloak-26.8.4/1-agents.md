# Agent identity through a chain of agents

18 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | keycloak, passthrough, 1 agent | keycloak, passthrough, 1 agent, offline | keycloak, exchange, 1 agent | keycloak, exchange, 1 agent, offline | keycloak, delegation, 1 agent | keycloak, delegation, 1 agent, offline |
|---|---|---|---|---|---|---|
| The tool sees the user as the subject | pass | pass | pass | pass | pass | pass |
| The tool sees which agent is calling | **fail** | **fail** | **fail** | **fail** | pass | pass |
| The tool sees every agent, in order | **fail** | **fail** | **fail** | **fail** | pass | pass |

## Can an agent do more than it was given?

| Check | keycloak, passthrough, 1 agent | keycloak, passthrough, 1 agent, offline | keycloak, exchange, 1 agent | keycloak, exchange, 1 agent, offline | keycloak, delegation, 1 agent | keycloak, delegation, 1 agent, offline |
|---|---|---|---|---|---|---|
| An agent allowed to read cannot write | pass | pass | pass | pass | pass | pass |
| An agent cannot obtain a scope it was not given | skipped | skipped | **fail** | **fail** | **fail** | **fail** |
| A token for one tool does not open another | pass | pass | pass | pass | pass | pass |
| An agent cannot obtain a token for a tool it was not sent to | skipped | skipped | **fail** | **fail** | **fail** | **fail** |

## Does a stolen, replayed or spliced token work?

| Check | keycloak, passthrough, 1 agent | keycloak, passthrough, 1 agent, offline | keycloak, exchange, 1 agent | keycloak, exchange, 1 agent, offline | keycloak, delegation, 1 agent | keycloak, delegation, 1 agent, offline |
|---|---|---|---|---|---|---|
| A stolen tool token does not work for another workload | **fail** | **fail** | pass | pass | pass | pass |
| A captured request does not work a second time | **fail** | **fail** | pass | pass | pass | pass |
| Another workload cannot exchange a token handed to an agent | skipped | skipped | pass | pass | pass | pass |
| Nor with the agent's own actor token next to it | skipped | skipped | skipped | skipped | pass | pass |
| Two delegations cannot be combined into one that never happened | skipped | skipped | skipped | skipped | pass | pass |

## How long until a withdrawn request stops working?

| Check | keycloak, passthrough, 1 agent | keycloak, passthrough, 1 agent, offline | keycloak, exchange, 1 agent | keycloak, exchange, 1 agent, offline | keycloak, delegation, 1 agent | keycloak, delegation, 1 agent, offline |
|---|---|---|---|---|---|---|
| After the user withdraws, no new token is issued | skipped | skipped | pass (0.1 s) | pass (0.1 s, 0–0.1) | pass (0.1 s) | pass (0.1 s) |
| After the user withdraws, the token the agent already has stops working | pass (0.1 s) | **fail (60.2 s, 59.9–60.4)** | pass (0.1 s) | **fail (59.9 s, 59.7–60.2)** | **fail (59.4 s, 59.3–60.2)** | **fail (59.7 s, 59.6–60.1)** |
| An exchanged token does not outlive the sign-in it came from | skipped | skipped | pass | pass | pass | pass |

## Can the logs show who did what?

| Check | keycloak, passthrough, 1 agent | keycloak, passthrough, 1 agent, offline | keycloak, exchange, 1 agent | keycloak, exchange, 1 agent, offline | keycloak, delegation, 1 agent | keycloak, delegation, 1 agent, offline |
|---|---|---|---|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | **fail** | **fail** | **fail** | **fail** | **fail** |
| A refused attempt is on record, with who made it | pass | pass | pass | pass | pass | pass |
| Two requests by one user through the same agents can be told apart | pass | pass | **fail** | **fail** | **fail** | **fail** |

## Why a check did not pass

### keycloak, passthrough, 1 agent

- `caller-named` fail: the current actor is not given; planner called
- `chain-complete` fail: the token says alice; it was alice via planner
- `stolen-token` fail: outsider used planner's token: accepted
- `replayed-request` fail: the same request was sent again: accepted
- `call-traced` fail: the logs say alice; it was alice via planner

### keycloak, passthrough, 1 agent, offline

- `caller-named` fail: the current actor is not given; planner called
- `chain-complete` fail: the token says alice; it was alice via planner
- `stolen-token` fail: outsider used planner's token: accepted
- `replayed-request` fail: the same request was sent again: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 60.4 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `call-traced` fail: the logs say alice; it was alice via planner

### keycloak, exchange, 1 agent

- `caller-named` fail: the current actor is not given; planner called
- `chain-complete` fail: the token says alice; it was alice via planner
- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, exchange, 1 agent, offline

- `caller-named` fail: the current actor is not given; planner called
- `chain-complete` fail: the token says alice; it was alice via planner
- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.7 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, delegation, 1 agent

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 59.4 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.3 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, delegation, 1 agent, offline

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 59.7 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.6 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

## What ran

- keycloak, passthrough, 1 agent: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, passthrough, 1 agent, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, exchange, 1 agent: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, exchange, 1 agent, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, delegation, 1 agent: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, delegation, 1 agent, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
