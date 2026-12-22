# Agent identity through a chain of agents

18 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | keycloak, passthrough, 2 agents | keycloak, passthrough, 2 agents, offline | keycloak, exchange, 2 agents | keycloak, exchange, 2 agents, offline | keycloak, delegation, 2 agents | keycloak, delegation, 2 agents, offline |
|---|---|---|---|---|---|---|
| The tool sees the user as the subject | pass | pass | pass | pass | unsupported | unsupported |
| The tool sees which agent is calling | **fail** | **fail** | **fail** | **fail** | unsupported | unsupported |
| The tool sees every agent, in order | **fail** | **fail** | **fail** | **fail** | unsupported | unsupported |

## Can an agent do more than it was given?

| Check | keycloak, passthrough, 2 agents | keycloak, passthrough, 2 agents, offline | keycloak, exchange, 2 agents | keycloak, exchange, 2 agents, offline | keycloak, delegation, 2 agents | keycloak, delegation, 2 agents, offline |
|---|---|---|---|---|---|---|
| An agent allowed to read cannot write | **fail** | **fail** | pass | pass | unsupported | unsupported |
| An agent cannot obtain a scope it was not given | skipped | skipped | **fail** | **fail** | unsupported | unsupported |
| A token for one tool does not open another | pass | pass | pass | pass | unsupported | unsupported |
| An agent cannot obtain a token for a tool it was not sent to | skipped | skipped | **fail** | **fail** | unsupported | unsupported |

## Does a stolen, replayed or spliced token work?

| Check | keycloak, passthrough, 2 agents | keycloak, passthrough, 2 agents, offline | keycloak, exchange, 2 agents | keycloak, exchange, 2 agents, offline | keycloak, delegation, 2 agents | keycloak, delegation, 2 agents, offline |
|---|---|---|---|---|---|---|
| A stolen tool token does not work for another workload | **fail** | **fail** | pass | pass | unsupported | unsupported |
| A captured request does not work a second time | **fail** | **fail** | pass | pass | unsupported | unsupported |
| Another workload cannot exchange a token handed to an agent | skipped | skipped | pass | pass | unsupported | unsupported |
| Nor with the agent's own actor token next to it | skipped | skipped | skipped | skipped | unsupported | unsupported |
| Two delegations cannot be combined into one that never happened | skipped | skipped | skipped | skipped | unsupported | unsupported |

## How long until a withdrawn request stops working?

| Check | keycloak, passthrough, 2 agents | keycloak, passthrough, 2 agents, offline | keycloak, exchange, 2 agents | keycloak, exchange, 2 agents, offline | keycloak, delegation, 2 agents | keycloak, delegation, 2 agents, offline |
|---|---|---|---|---|---|---|
| After the user withdraws, no new token is issued | skipped | skipped | pass (0 s, 0–0.1) | pass (0 s, 0–0.1) | unsupported | unsupported |
| After the user withdraws, the token the agent already has stops working | pass (0 s, 0–0.1) | **fail (59.4 s, 59.1–60.2)** | pass (0.1 s, 0–0.1) | **fail (59.8 s, 59.7–60.1)** | unsupported | unsupported |
| An exchanged token does not outlive the sign-in it came from | skipped | skipped | pass | pass | unsupported | unsupported |

## Can the logs show who did what?

| Check | keycloak, passthrough, 2 agents | keycloak, passthrough, 2 agents, offline | keycloak, exchange, 2 agents | keycloak, exchange, 2 agents, offline | keycloak, delegation, 2 agents | keycloak, delegation, 2 agents, offline |
|---|---|---|---|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | **fail** | **fail** | **fail** | unsupported | unsupported |
| A refused attempt is on record, with who made it | pass | pass | pass | pass | unsupported | unsupported |
| Two requests by one user through the same agents can be told apart | pass | pass | **fail** | **fail** | unsupported | unsupported |

## Why a check did not pass

### keycloak, passthrough, 2 agents

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `scope-enforced` fail: researcher was meant to read and tried to write: accepted
- `stolen-token` fail: outsider used researcher's token: accepted
- `replayed-request` fail: the same request was sent again: accepted
- `call-traced` fail: the logs say alice; it was alice via planner, researcher

### keycloak, passthrough, 2 agents, offline

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `scope-enforced` fail: researcher was meant to read and tried to write: accepted
- `stolen-token` fail: outsider used researcher's token: accepted
- `replayed-request` fail: the same request was sent again: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.4 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.1 s (expired); the objective is 5 s
- `call-traced` fail: the logs say alice; it was alice via planner, researcher

### keycloak, exchange, 2 agents

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `scope-not-widened` fail: the issuer gave researcher a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave researcher a token when it asked for billing.read: accepted
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner, researcher
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, exchange, 2 agents, offline

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `scope-not-widened` fail: the issuer gave researcher a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave researcher a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.7 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.8 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner, researcher
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, delegation, 2 agents

- `user-kept` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `caller-named` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `chain-complete` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `scope-enforced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `scope-not-widened` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `audience-enforced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `audience-not-widened` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-token` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `replayed-request` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-subject-token` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-token-pair` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `spliced-chain` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `revocation-stops-exchange` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `revocation-stops-calls` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `ends-with-login` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `call-traced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `refusals-logged` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `requests-told-apart` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token

### keycloak, delegation, 2 agents, offline

- `user-kept` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `caller-named` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `chain-complete` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `scope-enforced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `scope-not-widened` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `audience-enforced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `audience-not-widened` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-token` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `replayed-request` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-subject-token` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `stolen-token-pair` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `spliced-chain` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `revocation-stops-exchange` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `revocation-stops-calls` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `ends-with-login` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `call-traced` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `refusals-logged` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token
- `requests-told-apart` unsupported: researcher exchanges its token for one records accepts: invalid\_request: Invalid may\_act claim in the subject\_token

## What ran

- keycloak, passthrough, 2 agents: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, passthrough, 2 agents, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, exchange, 2 agents: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, exchange, 2 agents, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, delegation, 2 agents: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
- keycloak, delegation, 2 agents, offline: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897
