# Results

| Run | System | Runs | With one agent | With two agents |
|---|---|---|---|---|
| [50993973897](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/50993973897), 22 December 2026 | Keycloak 26.8.4 on Kubernetes 1.37.0 | 36, three per configuration | [report](keycloak-26.8.4/1-agents.md) | [report](keycloak-26.8.4/2-agents.md) |
| [51257578197](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257578197), 23 December 2026 | the same, with the downscoping client policy on | 12, three per configuration | [report](keycloak-26.8.4/downscoped/1-agents.md) | [report](keycloak-26.8.4/downscoped/2-agents.md) |

Other questions than the eighteen checks:

| Run | Asked | Runs | Report |
|---|---|---|---|
| [51255148707](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51255148707) and [51256772054](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51256772054), 23 December 2026 | nine ways to withdraw a request at Keycloak 26.8.4 | 6, three per mode | [report](keycloak-26.8.4/withdrawals/withdrawals.md) |
| [51257572969](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51257572969), 23 December 2026 | agentgateway v1.8.1 in front of Keycloak 26.8.4, with its cache on and off | 6, three per setting | [report](agentgateway-1.8.1/gateway.md) |
| [51522233732](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51522233732), 24 December 2026 | the same agentgateway in front of an MCP server, handing on nothing, the same token or an exchanged one | 9, three per arrangement | [report](agentgateway-1.8.1/mcp.md) |
| [52071332133](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52071332133), 27 December 2026 | how agents sign in to Keycloak 26.8.4: with a client secret, a Kubernetes token, or from SPIRE 1.16.0 a JWT-SVID or an X509-SVID, without and with a DNS name | 15, three per way | [report](keycloak-26.8.4/signin/signin.md) |
| the same run | the eighteen checks with agents that sign in in each of these ways but with a secret | 12, three per way | [report](keycloak-26.8.4/signin/checks.md) |
| [52246522105](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52246522105), 28 December 2026 | what agents notice when SPIRE 1.16.0 changes the key it signs with: with a JWT-SVID, and with an X509-SVID where SPIRE is its own authority and where one is above it | 9, three per arrangement | [report](keycloak-26.8.4/keychange/keychange.md) |
| [52475642201](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52475642201), 29 December 2026 | who may call agentgateway v1.8.1: when it asks nobody, takes any workload SPIRE 1.16.0 knows, only the agent whose token it is, or that one for a minute at a time | 12, three per set-up | [report](agentgateway-1.8.1/callers.md) |
| [52708973082](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52708973082), 30 December 2026 | who may call an MCP server behind the same agentgateway: when it asks nobody, takes any workload SPIRE 1.16.0 knows, or compares the caller with the token by a rule about tools or by one about the request | 12, three per set-up | [report](agentgateway-1.8.1/mcp-callers.md) |
| [52917960953](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917960953), 31 December 2026 | what the rules of the same agentgateway reach of an MCP server: a rule for each tool, one that denies a tool, a rule for everything, and the same with the token handed on | 12, three per set | [report](agentgateway-1.8.1/mcp-rules.md) |

The JSON files beside each report are the run's own, each with the link to it, and the reports are made from them with
`aib report`. An earlier run with one repeat gave the same outcome on every check and is not committed. The
[first run of the MCP questions](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51520006936) is
not either: its answer to `other-audience` was wrong, because the token it tried was for the server after all. Nor is the
[first run about signing in](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51916689080): it had
no answer to four questions about the client secret, because the checks did not know how Keycloak words that refusal.

The questions about signing in were thirteen at first, asked about three ways, and
[that run](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/51918416573) of 26 December gave the same
thirteen answers. The [first run with certificates](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52069588545) had no answer wherever a token is exchanged: the checks had
put the wrong address into their DPoP proofs. The key change was gone through
[once in each arrangement](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52245251862) before the
three repeats, with the same outcome on every check.

Of the questions about callers the [first run](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52472255207) is not committed, for its answer to `connection-ends`
was wrong: the tool behind the gateway spoke HTTP/1.0, which ended every connection after one answer, and the check took that for the
gateway's doing. The tools speak HTTP/1.1 since. [Another run](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52473850982) with one repeat then gave the outcomes of the
three that are here. The questions for a [gateway](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52473855238) and for one [in front of an MCP server](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52473860438)
were asked once more with the changed tools, and every outcome was the one committed.

The questions about an MCP server's callers were asked [once of each set-up](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52707633209) before the three repeats, with the same outcome on every check.
So were those about [a gateway's rules](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917491667).

Until 31 December the checks took the message that says a stream is open for one that came through it. The questions for a gateway
[in front of an MCP server](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917540857) and [about its callers](https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917544411) were asked once more without that mistake, and
every outcome was the one committed.

What the in-process reference issuer produces is in [examples/reference](../examples/reference/README.md), and is not
a result.
