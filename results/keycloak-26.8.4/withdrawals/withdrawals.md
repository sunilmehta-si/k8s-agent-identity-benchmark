# Agent identity through a chain of agents

6 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## After it was withdrawn: obtaining a new token

| Withdrawn by | keycloak, exchange, 1 agent | keycloak, delegation, 1 agent |
|---|---|---|
| `nothing`: nothing is withdrawn: the control | went on until it expired (60.6 s, 60.1–60.6) | went on until it expired (60.8 s, 60.4–60.9) |
| `sign-out`: the user's session is ended | stopped (0 s, 0–0.1) | stopped (0.1 s) |
| `sign-out-everywhere`: an administrator ends all of the user's sessions | stopped (0.1 s, 0–0.1) | stopped (0.1 s) |
| `everywhere-same-second`: the same, in the second in which the token was issued | stopped (0.1 s, 0–0.1) | stopped (0.1 s) |
| `consent`: the user takes back the consent given to the portal | stopped (0.1 s, 0–0.1) | stopped (0.1 s) |
| `login-token`: the portal revokes the token the sign-in gave it (RFC 7009) | stopped (0 s, 0–0.1) | stopped (0.1 s) |
| `tool-token`: the agent revokes the token it shows the tool (RFC 7009) | **went on until it expired (60.9 s, 60.8–60.9)** | **went on until it expired (60.9 s, 60.7–61)** |
| `permission`: an administrator takes away the agents' permission to act for users | **went on until it expired (60.3 s, 59.9–60.6)** | **went on until it expired (60.6 s, 60.1–60.7)** |
| `disable-user`: an administrator disables the user | stopped (0 s, 0–0.1) | stopped (0.1 s) |
| `disable-agent`: an administrator disables the agent's client | stopped (0 s, 0–0.1) | stopped (0.1 s, 0–0.1) |

## After it was withdrawn: using the token in hand

| Withdrawn by | keycloak, exchange, 1 agent | keycloak, delegation, 1 agent |
|---|---|---|
| `nothing`: nothing is withdrawn: the control | went on until it expired (59.5 s, 59–59.6) | went on until it expired (59.8 s, 59.3–59.9) |
| `sign-out`: the user's session is ended | stopped (0.1 s) | **went on until it expired (59.4 s, 59.2–59.4)** |
| `sign-out-everywhere`: an administrator ends all of the user's sessions | stopped (0.1 s) | stopped (0.2 s) |
| `everywhere-same-second`: the same, in the second in which the token was issued | stopped (0.1 s, 0.1–0.2) | **went on until it expired (59.4 s, 59.2–59.4)** |
| `consent`: the user takes back the consent given to the portal | **went on until it expired (59.2 s, 59–59.6)** | **went on until it expired (59.3 s, 59–59.3)** |
| `login-token`: the portal revokes the token the sign-in gave it (RFC 7009) | **went on until it expired (59.3 s, 59.1–59.6)** | **went on until it expired (59.3 s, 59–59.4)** |
| `tool-token`: the agent revokes the token it shows the tool (RFC 7009) | stopped (0.1 s) | stopped (0.1 s) |
| `permission`: an administrator takes away the agents' permission to act for users | **went on until it expired (59.2 s, 58.9–59.6)** | **went on until it expired (59.6 s, 59–59.6)** |
| `disable-user`: an administrator disables the user | stopped (0.1 s) | stopped (0.1 s, 0.1–0.2) |
| `disable-agent`: an administrator disables the agent's client | stopped (0.1 s) | stopped (0.1 s) |

## What ran

- keycloak, exchange, 1 agent: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51255148707
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51256772054
- keycloak, delegation, 1 agent: keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51255148707
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51256772054
