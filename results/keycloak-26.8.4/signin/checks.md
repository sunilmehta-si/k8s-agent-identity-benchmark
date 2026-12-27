# Agent identity through a chain of agents

12 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: keycloak, delegation, 1 agent.

## Does the tool still know who asked, and through which agents?

| Check | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|
| The tool sees the user as the subject | pass | pass | pass | pass |
| The tool sees which agent is calling | pass | pass | pass | pass |
| The tool sees every agent, in order | pass | pass | pass | pass |

## Can an agent do more than it was given?

| Check | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|
| An agent allowed to read cannot write | pass | pass | pass | pass |
| An agent cannot obtain a scope it was not given | **fail** | **fail** | **fail** | **fail** |
| A token for one tool does not open another | pass | pass | pass | pass |
| An agent cannot obtain a token for a tool it was not sent to | **fail** | **fail** | **fail** | **fail** |

## Does a stolen, replayed or spliced token work?

| Check | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|
| A stolen tool token does not work for another workload | pass | pass | pass | pass |
| A captured request does not work a second time | pass | pass | pass | pass |
| Another workload cannot exchange a token handed to an agent | pass | pass | pass | pass |
| Nor with the agent's own actor token next to it | pass | pass | pass | pass |
| Two delegations cannot be combined into one that never happened | pass | pass | pass | pass |

## How long until a withdrawn request stops working?

| Check | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|
| After the user withdraws, no new token is issued | pass (0 s) | pass (0.1 s) | pass (0.1 s, 0.1–0.2) | pass (0.1 s) |
| After the user withdraws, the token the agent already has stops working | **fail (59.9 s, 59.8–60.1)** | **fail (60 s)** | **fail (60.1 s, 59.9–60.1)** | **fail (60 s, 59.9–60.1)** |
| An exchanged token does not outlive the sign-in it came from | pass | pass | pass | pass |

## Can the logs show who did what?

| Check | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | **fail** | **fail** | **fail** |
| A refused attempt is on record, with who made it | pass | pass | pass | pass |
| Two requests by one user through the same agents can be told apart | **fail** | **fail** | **fail** | **fail** |

## Why a check did not pass

### signs in with a Kubernetes token

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.8 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### signs in with a JWT-SVID

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### signs in with an X509-SVID

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

### signs in with an X509-SVID that has a DNS name

- `scope-not-widened` fail: the issuer gave planner a token when it asked for records.write: accepted
- `audience-not-widened` fail: the issuer gave planner a token when it asked for billing.read: accepted
- `revocation-stops-calls` fail: the token already issued stopped working after 60 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `revocation-stops-calls` fail: the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `call-traced` fail: the issuer did not record which token this one came from; it was alice via planner
- `requests-told-apart` fail: the calls differ, but the logs do not lead back to the sign-ins

## What ran

- signs in with a Kubernetes token: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with a JWT-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with an X509-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with an X509-SVID that has a DNS name: keycloak: 26.8.4; kubernetes: v1.37.0; revocation: the user's session is deleted; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
