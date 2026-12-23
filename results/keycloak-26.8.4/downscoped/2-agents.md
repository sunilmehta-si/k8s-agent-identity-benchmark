# Agent identity through a chain of agents

6 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | keycloak, exchange, 2 agents, downscoped realm | keycloak, delegation, 2 agents, downscoped realm |
|---|---|---|
| The tool sees the user as the subject | pass | unsupported |
| The tool sees which agent is calling | **fail** | unsupported |
| The tool sees every agent, in order | **fail** | unsupported |

## Can an agent do more than it was given?

| Check | keycloak, exchange, 2 agents, downscoped realm | keycloak, delegation, 2 agents, downscoped realm |
|---|---|---|
| An agent allowed to read cannot write | pass | unsupported |
| An agent cannot obtain a scope it was not given | pass | unsupported |
| A token for one tool does not open another | pass | unsupported |
| An agent cannot obtain a token for a tool it was not sent to | pass | unsupported |

## Does a stolen, replayed or spliced token work?

| Check | keycloak, exchange, 2 agents, downscoped realm | keycloak, delegation, 2 agents, downscoped realm |
|---|---|---|
| A stolen tool token does not work for another workload | pass | unsupported |
| A captured request does not work a second time | pass | unsupported |
| Another workload cannot exchange a token handed to an agent | pass | unsupported |
| Nor with the agent's own actor token next to it | skipped | unsupported |
| Two delegations cannot be combined into one that never happened | skipped | unsupported |

## How long until a withdrawn request stops working?

| Check | keycloak, exchange, 2 agents, downscoped realm | keycloak, delegation, 2 agents, downscoped realm |
|---|---|---|
| After the user withdraws, no new token is issued | pass (0 s, 0–0.1) | unsupported |
| After the user withdraws, the token the agent already has stops working | pass (0.1 s) | unsupported |
| An exchanged token does not outlive the sign-in it came from | pass | unsupported |

## Can the logs show who did what?

| Check | keycloak, exchange, 2 agents, downscoped realm | keycloak, delegation, 2 agents, downscoped realm |
|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | unsupported |
| A refused attempt is on record, with who made it | pass | unsupported |
| Two requests by one user through the same agents can be told apart | **fail** | unsupported |

## Why a check did not pass

### keycloak, exchange, 2 agents, downscoped realm

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner, researcher
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### keycloak, delegation, 2 agents, downscoped realm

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

- keycloak, exchange, 2 agents, downscoped realm: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257578197
- keycloak, delegation, 2 agents, downscoped realm: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257578197
