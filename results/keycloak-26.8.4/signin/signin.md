# Agent identity through a chain of agents

15 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: keycloak, delegation, 1 agent.

## Can an agent sign in without a stored secret?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|---|
| The agent signs in, and its delegated request goes through | pass | pass | pass | pass | pass |
| What it signs in with ends by itself | **fail** | pass | pass | pass | pass |
| It works for as long as the platform hands it out | skipped | pass | **fail** | pass | pass |

## Can someone else sign in as the agent?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|---|
| Another workload cannot sign in as the agent with its own credential | pass | pass | pass | **fail** | pass |
| Nor with one it made itself | pass | pass | pass | pass | pass |
| Nor with one the agent was given to show somebody else | skipped | pass | pass | skipped | skipped |
| Nor with what it showed when it signed in | **fail** | **fail** | **fail** | pass | pass |
| Nor with a copy of what the agent signs in with | **fail** | **fail** | **fail** | **fail** | **fail** |

## How long until an agent that is gone, or no longer trusted, is shut out?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|---|
| When Keycloak stops trusting it, it cannot sign in any more | pass (0 s) | pass (0 s) | pass (0 s) | pass (0 s) | pass (0 s) |
| Nor use a token it got before that | **fail (60.1 s, 60–60.2)** | **fail (60.1 s, 59.9–60.3)** | **fail (60.2 s, 59.3–60.2)** | **fail (60.1 s, 59.3–60.2)** | **fail (60.1 s, 59.2–60.3)** |
| When its pod is deleted, what it signed in with stops working | **fail** | **fail (278.1 s, 277.4–279.7)** | **fail (298.9 s, 298.1–299)** | **fail (276 s, 268.9–284.8)** | **fail (276 s, 261.3–281.3)** |

## Can the log show which workload signed in?

| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID | signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |
|---|---|---|---|---|---|
| A sign-in is on record with the workload it came from | **fail** | pass | pass | **fail** | **fail** |
| With which of its credentials, so that a copy could be found | **fail** | pass | **fail** | **fail** | **fail** |
| A refused sign-in is on record with the workload that tried | **fail** | pass | pass | unsupported | **fail** |

## Why a check did not pass

### signs in with a client secret

- `expires-by-itself` fail: it has no end: whoever has it can sign in until somebody changes it
- `seen-credential` fail: what planner had sent to sign in was sent once more: accepted
- `copied-credential` fail: the credential of planner's pod, used once more from another pod and with no end: accepted
- `workload-logged` fail: the log names the client planner, as it would for whoever has the secret
- `credential-logged` fail: the credential has nothing that tells it from the one before
- `refusal-logged` fail: the log names planner, who was impersonated, and nobody else
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 60 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the secret was replaced, the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential still worked 65 s later

### signs in with a Kubernetes token

- `seen-credential` fail: what planner had sent to sign in was sent once more: accepted
- `copied-credential` fail: the credential of planner's pod, used once more from another pod with 592 s left: accepted
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 60.3 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.9 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 279.7 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 9.1 s; the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 278.1 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 8.1 s; the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 277.4 s (invalid\_client: Token is not active). Kubernetes itself, asked with a TokenReview, disowned it after 8.1 s; the objective is 5 s

### signs in with a JWT-SVID

- `seen-credential` fail: what planner had sent to sign in was sent once more: accepted
- `copied-credential` fail: the credential of planner's pod, used once more from another pod with 297 s left: accepted
- `copied-credential` fail: the credential of planner's pod, used once more from another pod with 298 s left: accepted
- `credential-logged` fail: the credential was issued without an identifier (jti), so there is none to log
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the realm stopped trusting the platform, the token already issued stopped working after 59.3 s (expired); the objective is 5 s
- `whole-life` fail: 320 s into a life of 900 s the platform still handed it out, and it was refused (invalid\_client: Token was issued too far in the past to be used now)
- `gone-workload` fail: after the pod was gone, its credential stopped working after 299 s (invalid\_client: Token is not active); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 298.1 s (invalid\_client: Token is not active); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 298.9 s (invalid\_client: Token is not active); the objective is 5 s

### signs in with an X509-SVID

- `other-workload` fail: outsider signed in as planner with its own credential: accepted
- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 238 s left: accepted
- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 243 s left: accepted
- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 235 s left: accepted
- `workload-logged` fail: the log says nothing about the workload
- `credential-logged` fail: the credential has an identifier, and the log does not
- `refusal-logged` unsupported: outsider was let in as planner, so there was no refusal to log
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 59.3 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 60.2 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 276 s (tls: certificate unknown); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 284.8 s (tls: certificate unknown); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 268.9 s (tls: certificate unknown); the objective is 5 s

### signs in with an X509-SVID that has a DNS name

- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 226 s left: accepted
- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 244 s left: accepted
- `copied-credential` fail: the certificate and key of planner's pod, used once more from another pod with 229 s left: accepted
- `workload-logged` fail: the log says nothing about the workload
- `credential-logged` fail: the credential has an identifier, and the log does not
- `refusal-logged` fail: the log names planner, who was impersonated, and nobody else
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 59.2 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 60.1 s (expired); the objective is 5 s
- `distrusted-calls` fail: after the client was given another authority, the token already issued stopped working after 60.3 s (expired); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 276 s (tls: certificate unknown); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 261.3 s (tls: certificate unknown); the objective is 5 s
- `gone-workload` fail: after the pod was gone, its credential stopped working after 281.3 s (tls: certificate unknown); the objective is 5 s

## What ran

- signs in with a client secret: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with a Kubernetes token: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with a JWT-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with an X509-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
- signs in with an X509-SVID that has a DNS name: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133
