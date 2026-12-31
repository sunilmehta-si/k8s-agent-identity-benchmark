# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

First stage, with Keycloak 26.8.4 measured, agents that sign in to it in three ways, SPIRE's identities among them, and
agentgateway v1.8.1 in front of it, with and without asking who is calling.

### Added
- Results for Keycloak 26.8.4: every mode, with one agent and with two, three repeats on clusters of their own.
- Results for nine ways to withdraw a request at Keycloak, three repeats in `exchange` and in `delegation`.
- Results for Keycloak with its downscoping policy on, and for agentgateway v1.8.1 with its cache on and off.
- Results for agents that sign in with a client secret, a Kubernetes token or a JWT-SVID, three repeats each.
- Results for agentgateway v1.8.1 in front of an MCP server, for each of the three things it can hand on.
- Results for a change of SPIRE's signing key, three repeats for tokens, certificates, and certificates with an authority above.
- Results for who may call agentgateway v1.8.1, three repeats for each of four ways to set it up.
- Results for who may call an MCP server behind agentgateway v1.8.1, three repeats for each of four ways to set it up.
- Results for what the rules of agentgateway v1.8.1 reach of an MCP server, three repeats for each of four sets of them.
- Eighteen checks for five questions about a request that goes from a user through one or two agents to a tool, in
  three modes (`passthrough`, `exchange`, `delegation`).
- An in-process reference issuer with nineteen faults, which shows that every check can pass and can fail.
- Keycloak as a system under test: realm set-up through the Admin API, scripted sign-in with consent, standard and
  delegated exchange with DPoP, revocation by ending the session, and its events as the issuer's log.
- The tool as an HTTP server that validates tokens by introspection or offline and logs whom each call named.
- `aib`: `run`, `keycloak`, `tool`, `agent`, `report`, `compare`, `checks`, `faults`, `withdrawals`, `inspect` and `versions`.
- `aib keycloak withdraw`: a request withdrawn in nine ways and once not at all, each timed until neither the exchange nor
  the token in hand works any more.
- `aib keycloak setup --downscope`: a realm whose client policy refuses an exchange for more than the subject token has,
  and `aib compare` to list the checks that come out differently on it.
- `aib keycloak gateway`: eight questions for a gateway that makes the exchange itself, with its cache on or off.
- `aib keycloak mcp`: thirteen questions for a gateway in front of an MCP server (2026-07-28), once for each thing it can
  hand on to the server: nothing, the token it was sent, or an exchanged one. `aib tool` answers MCP beside plain HTTP.
- `aib keycloak signin`: fourteen questions about how an agent signs in at Keycloak and who else could, with a client secret,
  a Kubernetes service account token, a JWT-SVID from SPIRE, or an X509-SVID with and without a DNS name.
- `aib keycloak keychange`: nine questions about what the agents notice when SPIRE changes the key it signs with, for tokens,
  for certificates, and for certificates with an authority above SPIRE.
- `aib keycloak callers`: ten questions for a gateway that asks who is calling, set up to ask nobody, to take any workload with a
  certificate, only the agent whose token it is, or that one for a minute at a time.
- `aib keycloak mcp-callers`: seven questions for a gateway in front of an MCP server that asks who is calling, set up to ask nobody,
  to take any workload with a certificate, or to compare it with the token by a rule about tools or one about the request.
- `aib keycloak mcp-rules`: eleven questions about what a gateway's rules reach of an MCP server, for a rule for each tool, one that
  denies a tool, a rule for everything the server offers, and the same with the token handed on.
- The MCP server has prompts, resources that can be watched, and calls that go on as tasks, each belonging to who started it.
- The tools speak HTTP/1.1 and keep a connection open, so that what ends a caller's connection to a gateway is the gateway.
- `aib inspect` says which authority a certificate leads up to, and whether that one will have another name with its next key.
- `aib agent`: an agent as a workload, in a pod with a service account of its own, and `--sign-in` to run the eighteen
  checks and the withdrawals with agents that hold no secret.
- `aib compare` goes through the kinds of results two directories share, the gateway's answers included.
- A results format that says whether a run is `reference` or `measured`, holds no tokens, and is never mixed in a table.
- Manifests for Keycloak 26.8.4, agentgateway v1.8.1 and SPIRE 1.16.0 on kind, pinned by digest, and the workflows.
- SPIRE's keys over HTTP, by its OIDC discovery provider, and a registration entry for each of the three agents.
- `docs/spire-with-keycloak.md`: what to set so that agents can sign in with SPIRE's identities, and still can the day after.
- `docs/gateway-with-spire.md`: what to set so that agentgateway asks who is calling, and compares that with the token,
  and where that rule belongs in front of an MCP server.
- `docs/mcp-rules.md`: what to write in agentgateway's rules for an MCP server that has prompts, resources and tasks.
- The test modules run at the same time, `python -m tests`, which counts that none was left out.
- What the design rests on, read from the upstream sources and linked, in `docs/facts.md`.
