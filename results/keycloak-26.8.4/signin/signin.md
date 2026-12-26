# Agent identity through a chain of agents

9 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: keycloak, delegation, 1 agent.

## Can an agent sign in without a stored secret?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID |
|---|---|---|---|
| The agent signs in, and its delegated request goes through | pass | pass | pass |
| What it signs in with ends by itself | **fail** | pass | pass |
| It works for as long as the platform hands it out | skipped | pass | **fail** |

## Can someone else sign in as the agent?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID |
|---|---|---|---|
| Another workload cannot sign in as the agent with its own credential | pass | pass | pass |
| Nor with one it made itself | pass | pass | pass |
| Nor with one the agent was given to show somebody else | skipped | pass | pass |
| Nor with a copy of what the agent signs in with | **fail** | **fail** | **fail** |

## How long until an agent that is gone, or no longer trusted, is shut out?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID |
|---|---|---|---|
| When the realm stops trusting it, it cannot sign in any more | pass (0 s) | pass (0 s) | pass (0 s, 0–0.1) |
| Nor use a token it got before that | **fail (60 s, 59.6–60.1)** | **fail (59.8 s, 59.8–59.9)** | **fail (59.8 s, 59–59.9)** |
| When its pod is deleted, what it signed in with stops working | **fail** | **fail (279.5 s, 279.3–279.5)** | **fail (298.9 s, 298.9–299.8)** |

## Can the log show which workload signed in?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID |
|---|---|---|---|
| A sign-in is on record with the workload it came from | **fail** | pass | pass |
| With which of its credentials, so that a copy could be found | **fail** | pass | **fail** |
| A refused sign-in is on record with the workload that tried | **fail** | pass | pass |

## Why a check did not pass

### signs in with a client secret

- `expires-by-itself` fail: it has no end: whoever has it can sign in until somebody changes it
- `copied-credential` fail: the credential of planner's pod was used once more, from another pod, and has no end: accepted
- `workload-logged` fail: the log names the client planner, as it would for whoever has the secret
- `credential-logged` fail: the credential has nothing that tells it from the one before
- `refusal-logged` fail: the log names planner, who was impersonated, and nobody else
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 60 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 59.6 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential still worked 65 s later

### signs in with a Kubernetes token

- `copied-credential` fail: the credential of planner's pod was used once more, from another pod, with 593 s left: accepted
- `copied-credential` fail: the credential of planner's pod was used once more, from another pod, with 591 s left: accepted
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.8 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 279.5 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 9.3 s; the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 279.3 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 9.4 s; the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 279.5 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 9.4 s; the objective is 5 s

### signs in with a JWT-SVID

- `copied-credential` fail: the credential of planner's pod was used once more, from another pod, with 297 s left: accepted
- `copied-credential` fail: the credential of planner's pod was used once more, from another pod, with 296 s left: accepted
- `credential-logged` fail: the credential was issued without an identifier (jti), so there is none to log
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.8 s (expired); the objective is 5 s
- `whole-life` fail: 320 s into a life of 900 s the platform still handed it out, and it was refused (invalid\_client: Token was issued too far in the past to be used now)
- `gone-workload` fail: after the pod was gone, its credential stopped working after 298.9 s (invalid\_client: Token is not active); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 299.8 s (invalid\_client: Token is not active); the objective is 5 s

## What ran

- signs in with a client secret: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51918416573
- signs in with a Kubernetes token: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51918416573
- signs in with a JWT-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51918416573
