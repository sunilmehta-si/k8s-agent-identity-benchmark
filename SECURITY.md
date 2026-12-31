# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's
[security advisory form](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/security/advisories/new)
rather than in a public issue. You will get an answer within a week.

A check that fails for a product is not automatically a vulnerability in it: most of what the checks ask is a choice
the standards leave open. If a run shows something that looks like one, report it to that project privately first and
do not open an issue here.

## What this project runs

- The attacks are made only against a Keycloak and tools that the scripts started for the purpose. The scripts act on
  the kubectl context `kind-aib` and refuse any other.
- Images are pinned by digest and kind by checksum, in [`deploy/versions.env`](deploy/versions.env). Workflows start
  with a read-only token and pin actions to commits.
- Every secret is random, made for one cluster and kept in it. None is on a command line, in a manifest or in a result.
- Apart from SPIRE's agent, which has to look up processes on the node, everything runs as a non-root user with no
  capabilities.

## What not to reuse

The Keycloak here runs in development mode over plain HTTP, the reference issuer exists to be broken, and
`agent_identity_bench/jose.py` is a small RS256 implementation for these checks, without protection against timing
attacks. None of them belongs in front of real users.

Where a run puts an authority above SPIRE's, its key is made on the spot and kept in a Secret in the same cluster, for a week at
most. Whoever has that key can be any agent. Yours belongs in one of the plugins of SPIRE's that keep it elsewhere.

`aib agent` gives its pod's credential to whoever shows it a key, so that the checks can try it from somewhere else. A real
agent must never do that. With a certificate the private key goes along, over plain HTTP inside the cluster. SPIRE's public
keys are served over plain HTTP here: whoever can change them on the way can sign in as any agent.

The gateway in `deploy/gateway.yaml` takes both tokens of an agent from anybody, over plain HTTP, because what that means is one of
the questions. `deploy/guarded-gateway.yaml` asks who is calling, and still signs in to Keycloak with a secret that is in its pod.

Behind `deploy/guarded-mcp-gateway.yaml` the MCP server is started with `--validation none` and believes whoever reaches it. Nothing
here keeps a pod from going there past the gateway. A server run like that needs a network policy, or a check of its own.

So does the one behind the routes `tools`, `deny` and `kinds` of `deploy/mcp-rules-gateway.yaml`. `deny` and `tools` are there to show what
they leave open or shut, and are not to be copied. With `kinds` a task belongs to whoever has its ID.

`agent_identity_bench/certificate.py` reads a certificate and verifies nothing about it. It also makes forgeries, and key files
that claim a certificate, for the checks to see refused. Neither gets past a TLS library that looks.
