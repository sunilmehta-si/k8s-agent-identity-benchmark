# Agent identity through a chain of agents

9 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: keycloak, delegation, 1 agent.

## Is the new key known before it is used?

| Check | signs in with a JWT-SVID | signs in with an X509-SVID that has a DNS name, SPIRE its own authority | signs in with an X509-SVID that has a DNS name, an authority above SPIRE |
|---|---|---|---|
| The new key is published before anything is signed with it | pass (10.8 s, 5.4–10.9) | pass (0.6 s, 0.3–0.7) | skipped |
| Until it is used, the agent signs in as before | pass | pass | pass |

## Do the agents go on signing in while the key changes?

| Check | signs in with a JWT-SVID | signs in with an X509-SVID that has a DNS name, SPIRE its own authority | signs in with an X509-SVID that has a DNS name, an authority above SPIRE |
|---|---|---|---|
| The first credential signed with the new key is taken | pass | **fail** | pass |
| At no moment is the agent turned away | pass | **fail** | pass |
| What the old key signed works until it ends, and no longer | pass | pass | pass |
| Another workload still cannot sign in as the agent | pass | unsupported | pass |

## Where they do not, what does it take?

| Check | signs in with a JWT-SVID | signs in with an X509-SVID that has a DNS name, SPIRE its own authority | signs in with an X509-SVID that has a DNS name, an authority above SPIRE |
|---|---|---|---|
| It is enough to tell its client the new authority's name | skipped | **fail** | skipped |
| Or to put the new authority into Keycloak's file as well | skipped | **fail** | skipped |
| Or to start Keycloak again after both | skipped | pass | skipped |

## Why a check did not pass

### signs in with an X509-SVID that has a DNS name, SPIRE its own authority

- `first-new` fail: the agent was given it 77 s after the new key was activated, and it was refused (tls: certificate unknown)
- `first-new` fail: the agent was given it 76 s after the new key was activated, and it was refused (tls: certificate unknown)
- `first-new` fail: the agent was given it 81 s after the new key was activated, and it was refused (tls: certificate unknown)
- `never-turned-away` fail: 101 sign-ins in 107 s, and 29 were refused, from 77 s after the new key was activated to the last
- `never-turned-away` fail: 100 sign-ins in 106 s, and 29 were refused, from 76 s after the new key was activated to the last
- `never-turned-away` fail: 104 sign-ins in 110 s, and 29 were refused, from 81 s after the new key was activated to the last
- `other-workload-after` unsupported: outsider could not sign in: tls: certificate unknown
- `mended-by-name` fail: after the client was given the name, signing in was refused (tls: certificate unknown)
- `mended-by-file` fail: with the name, and both authorities in the file Keycloak has them from, signing in was refused (tls: certificate unknown)

## What ran

- signs in with a JWT-SVID: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52246522105
- signs in with an X509-SVID that has a DNS name, SPIRE its own authority: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52246522105
- signs in with an X509-SVID that has a DNS name, an authority above SPIRE: keycloak: 26.8.4; kubernetes: v1.37.0; spire: 1.16.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52246522105
