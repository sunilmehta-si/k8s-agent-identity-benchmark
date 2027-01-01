# k8s-agent-identity-benchmark

A user asks an agent, the agent asks a sub-agent, and the sub-agent calls a tool. **Does the tool still know who asked,
and through which agents?** This project asks that of the software that is supposed to keep it true (Keycloak first, on
a kind cluster), with eighteen checks that each pass or fail, and times what stops a
request that was taken back. The agents are scripts: no LLM, no paid API, no GPU.

> **Keycloak 26.8.4 is measured, with agents that hold a secret, a Kubernetes token, or a token or certificate from SPIRE, and agentgateway
> v1.8.1 with it, also in front of an MCP server and with a door that asks for certificates. So is a change of the key SPIRE signs with.** The tables in [examples/reference](examples/reference/README.md) come from a
> small reference issuer that shows each check can both pass and fail, and say nothing about any product.

Some of what the runs showed: a delegated token [goes on working after the user signs out](#what-keycloak-2684-does), until it
expires. An agent whose pod is deleted [can sign in with what it last had](#how-an-agent-signs-in-to-keycloak). With
certificates as SPIRE makes them by default, every workload can sign in to Keycloak as every agent, and
[within a day nobody can](#when-the-platform-changes-its-key), unless there is an authority above SPIRE's own. A gateway that
wants a certificate from every caller [still takes one agent's tokens from another](#who-may-call-the-gateway), until it is told to
compare the two. In front of an MCP server that rule [has to be about the whole request](#who-may-call-an-mcp-server): beside the
rules about tools it leaves out the streams. And a rule that denies a tool [leaves prompts and resources open](#what-a-gateways-rules-reach).

## The five questions

| Question | Checks |
|---|---|
| Does the tool still know who asked, and through which agents? | `user-kept` `caller-named` `chain-complete` |
| Can an agent do more than it was given? | `scope-enforced` `scope-not-widened` `audience-enforced` `audience-not-widened` |
| Does a stolen, replayed or spliced token work? | `stolen-token` `replayed-request` `stolen-subject-token` `stolen-token-pair` `spliced-chain` |
| How long until a withdrawn request stops working? | `revocation-stops-exchange` `revocation-stops-calls` `ends-with-login` |
| Can the logs show who did what? | `call-traced` `refusals-logged` `requests-told-apart` |

Every attack follows a legitimate request that went through, so a refusal means the attack was recognised and not that
nothing works. `aib checks` says what each one asks, and [docs/methodology.md](docs/methodology.md) how.

Each check runs in three ways of passing a request on:

| Mode | What an agent does with the token it was handed |
|---|---|
| `passthrough` | forwards the user's own token |
| `exchange` | exchanges it for a new one, without saying who it is |
| `delegation` | exchanges it and proves who it is with an actor token ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html)) |

## Try it

Python 3.10 or newer, nothing to install and no cluster:

```bash
python3 -m agent_identity_bench run --mode delegation --hops 2
python3 -m agent_identity_bench run --mode delegation --hops 2 --fault splice-chains
python3 -m agent_identity_bench faults
```

The first runs the checks against the reference issuer, and all eighteen pass. The second breaks the issuer in one way,
and `chain-complete` and `spliced-chain` fail. The third lists the nineteen ways it can be broken. The tests run every check against every
fault, with one agent and with two, and hold each fault to exactly the checks it should fail.

To see whom a token names, without verifying it:

```bash
python3 -m agent_identity_bench inspect token.txt
```

It reads a certificate too, and says so when the subject names nobody. A workload of your own SPIRE gets its certificate with
`spire-agent api fetch x509 -write DIR`, as `svid.0.pem`. Why its subject matters is [below](#how-an-agent-signs-in-to-keycloak), and
so is [why its authority does](#when-the-platform-changes-its-key), which may have another name tomorrow.

## What Keycloak 26.8.4 does

Every mode ran three times, with tools that ask Keycloak about each token and with tools that check it offline, on 18
kind clusters. The three repeats agreed on every check. With one agent, and a tool that asks Keycloak about every token:

| Check | passthrough | exchange | delegation |
|---|---|---|---|
| `caller-named` | fail | fail | pass |
| `scope-not-widened` | skipped | fail | fail |
| `stolen-token` | fail | pass | pass |
| `revocation-stops-calls` | pass | pass | fail |
| `call-traced` | fail | fail | fail |

- **Only delegation names the agent, and only one agent.** With a second agent Keycloak refuses the exchange (`Invalid
  may_act claim in the subject_token`), so the two-agent runs end as `unsupported`.
- **A delegated token outlives the sign-out.** After the user's session ended it worked for 59.3 to 60.2 seconds, its
  whole 60-second life, although the tool asked Keycloak on every call. A token from a plain exchange stopped within
  0.1 seconds. Keycloak gives a delegated token a session of its own, on purpose, so ending the
  user's does not reach it. [What does](#what-stops-a-withdrawn-request) is below.
- **An agent can ask for more than it was given.** This is Keycloak's default, in a realm where every agent may ask for
  every scope on its own behalf. The `downscope-assertion-grant-enforcer` client policy exists to stop it and was off.
  With it on, `scope-not-widened` and `audience-not-widened` pass wherever there is an exchange to refuse, and no other
  check changes ([three more repeats](results/keycloak-26.8.4/downscoped/1-agents.md)).
- **The logs do not lead back to the user in any mode.** After an exchange, Keycloak's event does not say which token
  the new one came from.

Delegation is a preview feature in this release. All eighteen checks, with one agent and with two, are in
[results](results/README.md), and what was expected from reading the source is in [docs/facts.md](docs/facts.md).

## What stops a withdrawn request

A user, an agent or an administrator can take a request back in more than one way. Nine of them, three repeats each, on
Keycloak 26.8.4 with one agent, 60-second tokens and a tool that asks Keycloak about every token. "Goes on" means until
the token expired, about a minute later; "stops" means within 0.2 seconds.

| Withdrawn by | A new token | Token in hand, `exchange` | Token in hand, `delegation` |
|---|---|---|---|
| signing out | stops | stops | **goes on** |
| ending all of the user's sessions | stops | stops | stops |
| the same, in the second the token was issued | stops | stops | **goes on** |
| taking back the consent | stops | **goes on** | **goes on** |
| revoking the token of the sign-in | stops | **goes on** | **goes on** |
| revoking the agent's own token | **goes on** | stops | stops |
| taking away the permission to act for users | **goes on** | **goes on** | **goes on** |
| disabling the user | stops | stops | stops |
| disabling the agent | stops | stops | stops |

To stop an agent now, disable it or the user, or end all of the user's sessions and do it again a second later. The
[report](results/keycloak-26.8.4/withdrawals/withdrawals.md) has the times, and the control in which nothing is withdrawn.

## How an agent signs in to Keycloak

Before any of this an agent needs a token of its own, and something to get it with. Fourteen questions, three repeats for
each of five ways: a client secret, the pod's Kubernetes service account token, and from SPIRE a JWT-SVID, or a certificate
(an X509-SVID) as it comes, or one with a DNS name. With all but the first Keycloak trusts the platform, and there is no
secret to store.

| Check | Client secret | Kubernetes token | JWT-SVID | Certificate | Certificate with a DNS name |
|---|---|---|---|---|---|
| `other-workload` | pass | pass | pass | **fail** | pass |
| `seen-credential` | fail | fail | fail | pass | pass |
| `copied-credential` | fail | fail | fail | fail | fail |
| `expires-by-itself` | fail | pass | pass | pass | pass |
| `gone-workload` | fail | fail | fail | fail | fail |
| `distrusted-calls` | fail | fail | fail | fail | fail |
| `workload-logged` | fail | pass | pass | fail | fail |
| `refusal-logged` | fail | pass | pass | unsupported | fail |
| `credential-logged` | fail | pass | fail | fail | fail |
| `whole-life` | skipped | pass | fail | pass | pass |

- **With certificates as SPIRE makes them, every workload it knows can sign in as every agent.** Keycloak compares the
  certificate's subject, and SPIRE gives all workloads the same one: `O=SPIRE,C=US`. Who it is stands in the SPIFFE ID, which
  Keycloak does not read. Neither is a fault by itself; the two do not fit together as they come. Give every registration
  entry a DNS name of its own (`-dns`): that goes into the subject, and the other workload is refused.
- **What an agent shows with a certificate is of no use to who sees it.** A secret or a token that a proxy or a log has seen
  signs in again. A certificate without its key does not. Copied together with the key it works like the others.
- **With a certificate the log no longer says who it was.** It has the client's name and that a certificate was used, and
  nothing of whose: also not when somebody was refused.
- **With a platform's token there is nothing to rotate, and the log says who it was.** Keycloak records the workload that
  signed in, and also the one that tried to sign in as somebody else.
- **A copy works from another pod, all the same.** Whoever has what is in the pod is the agent. A copy of the Kubernetes
  token lasts at most its 10 minutes, a copy of the JWT-SVID its 5, and a copy of the secret until somebody changes it.
  Ten minutes is the shortest Kubernetes issues; a token nobody set a life for has an hour. So has a certificate of SPIRE's,
  which was set to five minutes here.
- **Deleting the pod does not sign the agent out.** What it last had went on working until it expired. Kubernetes, when
  asked with a TokenReview, disowned the same token within 9.1 seconds. Keycloak checks the signature and does not ask.
- **Keycloak refuses a JWT-SVID older than 5 minutes, whatever its expiry says.** With SPIRE's default life of 5 minutes that
  never shows. With 15, SPIRE still handed one out that Keycloak no longer took. The limit is a setting of the identity
  provider in Keycloak.
- **Withdrawing trust stops the next sign-in at once**, and not the token already issued. That one worked to the
  end of its 60-second life, 60.3 seconds at most.

The eighteen checks came out the same with all five. Signing in with a JWT-SVID is a preview feature in this release. The
[report](results/keycloak-26.8.4/signin/signin.md) has every answer.

## When the platform changes its key

With all but the client secret, Keycloak trusts a key of the platform's, and platforms change their keys. SPIRE 1.16.0 does so
every 12 hours by default. Nine questions about one such change, with the agent signing in every second all the way through,
three repeats for each arrangement:

| Check | JWT-SVID | Certificate, SPIRE its own authority | Certificate, an authority above SPIRE |
|---|---|---|---|
| `published-first` | pass | pass | skipped |
| `first-new` | pass | **fail** | pass |
| `never-turned-away` | pass | **fail** | pass |
| `old-to-its-end` | pass | pass | pass |
| `other-workload-after` | pass | unsupported | pass |
| `mended-by-name` | skipped | fail | skipped |
| `mended-by-file` | skipped | fail | skipped |
| `mended-by-restart` | skipped | pass | skipped |

- **With SPIRE as its own authority, certificates stop working at the first change.** The agent went on for a minute or two with
  what the old key had signed, and then was refused every time. With SPIRE's defaults the change comes about 20 hours after a new
  server started: long enough for every test to have passed. Certificates lived five minutes here; with the default of an hour
  the refusals come later, and not at once for everybody.
- **Letting it in again took a restart of Keycloak**, after its client was given the new authority's name and Keycloak's file the
  new authority. Those two were not enough by themselves, because Keycloak reads the file when it starts. That it needs the
  name as well is read from the source: the runs did one thing after the other and never left one out.
- **An authority above SPIRE's makes the change unnoticeable.** SPIRE then signs with a certificate that this one made for it, and
  Keycloak only knows the one above. It takes an `UpstreamAuthority` in SPIRE's configuration and nothing at the agents.
- **With tokens there is nothing to do.** Keycloak reads SPIRE's public keys from an address, and reads them again when a token
  names one it does not have. SPIRE had published the new key before anything was signed with it.

[What to set](docs/spire-with-keycloak.md) so that neither this nor the shared subject happens to you is on a page of its own.
None of this is a fault in either: SPIRE changes keys often on purpose, and Keycloak trusts exactly what it was told. This is
the planned change, in which the old key stays good to its end. The [report](results/keycloak-26.8.4/keychange/keychange.md) has
every answer.

## What agentgateway v1.8.1 does

Here the agent exchanges nothing: it sends the user's token and its own, and the gateway makes the exchange at Keycloak.
Eight questions, three repeats with the gateway's cache on, as it is by default, and three with it off:

- **The names survive.** The tool sees the user and the agent, and two users are never taken for each other, cache or not.
- **The cache outlives the sign-out.** With it on, the agent's calls went through for 44.3 to 45.1 seconds after the user
  signed out. With it off, for at most 0.1 seconds. Tokens lived 60 seconds, and the gateway forgets one 15 seconds
  before it expires: a longer-lived token would have gone on for longer.
- **One exchange then stands for several calls**, so Keycloak's log no longer has one for each.
- **Whoever holds both tokens is the agent.** Nothing in this set-up asks who is calling the gateway.
  [It can be told to](#who-may-call-the-gateway).
- **A refusal can look like an outage.** When another workload used the user's token with its own, Keycloak refused, and
  the caller got a 500.

The [report](results/agentgateway-1.8.1/gateway.md) has every answer.

## Who may call the gateway

The gateway above gives whoever holds an agent's two tokens what the agent would get. It can also ask for a certificate, and every
workload that SPIRE knows has one. Ten questions, three repeats for each way to set it up:

| Check | Asks nobody | Any workload | The token's own agent | The same, for a minute at a time |
|---|---|---|---|---|
| `gateway-proven` | **fail** | pass | pass | pass |
| `no-certificate` | **fail** | pass | pass | pass |
| `forged-certificate` | skipped | pass | pass | pass |
| `stolen-pair` | **fail** | **fail** | pass | pass |
| `copied-certificate` | skipped | **fail** | **fail** | **fail** |
| `expired-certificate` | skipped | pass | pass | pass |
| `connection-ends` | skipped | **fail** | **fail** | **fail** |
| `new-key` | skipped | pass | pass | pass |
| `caller-logged` | **fail** | **fail** | **fail** | pass |

- **A certificate alone does not help against stolen tokens.** Asking for one keeps out whoever has none. Another workload in the
  cluster has its own, and with that and the agent's two tokens it was let in as the agent.
- **One rule closes that.** It compares the name in the caller's certificate with the agent the token was issued to. The other
  workload then got a 403.
- **An open connection outlives its certificate.** The gateway looks at a certificate when a connection is opened. One opened 10
  seconds before the end was still good for calls 120 seconds after it, when the check stopped looking. With connections limited to
  a minute it was over after 46.9 to 48 seconds.
- **The log does not say who called** until it is told to. By default it has an address, and in a cluster the next pod may have the
  same one.
- **A copy of the certificate and its key is the agent**, until the certificate ends. That is so with any key that can be read, and
  the reason to have certificates end soon.
- **SPIRE changing its key goes unnoticed**, with nothing to set. Keycloak
  [needs help with the same thing](#when-the-platform-changes-its-key).

[What to set](docs/gateway-with-spire.md) is on a page of its own. That a certificate is looked at only once is how TLS connections
usually work, and no fault of the gateway's. The [report](results/agentgateway-1.8.1/callers.md) has every answer.

## What an MCP server learns behind it

MCP clients send a token with every call, and a gateway can check it for the server. What the server then gets is a choice.
Thirteen questions, three repeats for each, with an MCP server of the 2026-07-28 revision that asks Keycloak about every
token it is given:

| Check | Hands on nothing | Hands on the same token | Hands on an exchanged token |
|---|---|---|---|
| `names-kept` | fail | pass | pass |
| `call-traceable` | fail | pass | pass |
| `token-kept-back` | pass | fail | pass |
| `stolen-token` | fail | fail | fail |
| `withdrawal-stops-calls` | fail | fail | fail |
| `withdrawal-ends-stream` | fail | fail | fail |
| `expiry-stops-calls` | fail | pass | pass |

- **By default the server learns nothing.** agentgateway checks the token and keeps it, so the server sees a call from nobody
  and its log leads nowhere. The gateway did hold the caller to the scope, with a rule written for it.
- **Then an expired token works for another minute.** It was refused 61.1 to 62 seconds after it expired. The JWT library
  allows 60 seconds for clocks that disagree, and there is no setting for it. Where a token is handed on, an expired one is
  refused at once.
- **Then nothing ends a stream.** One that was open when the user signed out still delivered when the token had expired, and
  the source has nothing that would stop it. Where the server had a token to ask about, the stream ended with the token.
- **An exchanged token is the best of the three**, and still not enough: calls went on for 45 to 45.3 seconds after the
  sign-out, because of the cache above, and whoever copies what the agent sent can use it.
- **A sign-out is no quicker with the same token**, 60 to 60.5 seconds. That is [Keycloak's doing](#what-keycloak-2684-does): a
  delegated token outlives it.

The [report](results/agentgateway-1.8.1/mcp.md) has every answer, and [docs/facts.md](docs/facts.md#in-front-of-an-mcp-server)
where in the source each comes from.

## Who may call an MCP server

In front of an MCP server the gateway can ask for a certificate as well, and there are two places for the rule that compares it with
the token: beside the rules about tools, or before MCP is looked at. Seven questions, three repeats for each way to set it up, with a
gateway that hands nothing on, so that what it lets through is all there is:

| Check | Asks nobody | Any workload | The token's own agent, by a rule about tools | The token's own agent, by a rule about the request |
|---|---|---|---|---|
| `no-certificate` | **fail** | pass | pass | pass |
| `stolen-call` | **fail** | **fail** | pass | pass |
| `stolen-list` | **fail** | **fail** | pass | pass |
| `stolen-stream` | **fail** | **fail** | **fail** | pass |
| `stream-ends` | skipped | **fail** | **fail** | **fail** |

- **A rule about tools does not cover a stream.** With it, another workload that has the agent's token can call nothing and is told
  of no tools. It can still open a stream and hear when the list of tools changes. That is little to learn, but it is let in, and
  a test that only calls a tool would not show it.
- **A rule about the request covers everything**, for it is asked before the gateway knows that this is MCP. The other workload
  got a 403 each time. An agent without a token was still told where to get one.
- **An open stream outlives its certificate**, wherever the rule is. One opened 10 seconds before the end still delivered 120
  seconds after it, when the check stopped looking. The last set-up limits a connection to a minute, and that did not end it
  either: a stream is one answer, and the gateway closes a connection between two.

[What to set](docs/gateway-with-spire.md#in-front-of-an-mcp-server) is in the guide, and agentgateway does what its source says in
all of this. The [report](results/agentgateway-1.8.1/mcp-callers.md) has every answer.

## What a gateway's rules reach

An MCP server can offer more than tools: prompts, resources, and calls that go on as tasks. A gateway in front of it decides about all of
them with one list of rules. Eleven questions, three repeats for each of four such lists, asked by an agent that may read and not write.
The first list has a rule for each tool, the second only denies the tool for writers, the third has a rule for everything, and the last is
the same with the token handed on to the server:

| Check | Allows each tool | Denies one tool | A rule for everything | The same, and hands the token on |
|---|---|---|---|---|
| `prompt-given` | **fail** | pass | pass | pass |
| `resource-read` | **fail** | pass | pass | pass |
| `task-finished` | **fail** | pass | pass | pass |
| `prompt-refused` | pass | **fail** | pass | pass |
| `resource-refused` | pass | **fail** | pass | pass |
| `watch-refused` | pass | **fail** | pass | pass |
| `lists-fit` | pass | **fail** | pass | pass |
| `task-kept` | pass | **fail** | **fail** | pass |
| `task-not-cancelled` | pass | **fail** | **fail** | pass |

- **Rules that allow shut out what they do not mention.** With a rule for each tool and nothing else, the agent got no prompt, no
  resource, and no result of its own task. That is the safe way to be wrong, and it is noticed at once.
- **A rule that denies leaves the rest open.** The tool for writers was refused as meant. The prompt and the resource for writers were
  handed to an agent that may only read, and a test that tries the tool would not show it.
- **No rule can say whose a task is.** The gateway knows its ID and keeps no record of who started it. With a rule for everything,
  another user with the same agent and the ID got the result, and could cancel the task. Once the server saw the token it refused both.

[What to write](docs/mcp-rules.md) is in a guide of its own, and agentgateway does what its source says in all of this. The
[report](results/agentgateway-1.8.1/mcp-rules.md) has every answer.

## Run it on a cluster

The [cluster workflow](.github/workflows/cluster.yml) runs every mode, with tools that ask Keycloak about each token
and with tools that check it offline, each on a kind cluster of its own. Locally, with Docker, kind, kubectl and
envsubst:

```bash
make cluster MODE=delegation HOPS=1
```

How the agents sign in is asked with a realm and three agent pods of its own, on the same cluster:

```bash
make signin SIGN_IN=x509-named
```

It takes about ten minutes, most of which is a wait for a token to run out. What the agents notice when SPIRE changes its key
is asked in the same manner, with `ABOVE=above` for an authority over SPIRE's:

```bash
make keychange SIGN_IN=x509-named
```

And who gets through a gateway that asks for a certificate, with `DOOR` as `open`, `known`, `matched` or `strict`:

```bash
make callers DOOR=matched
```

The same about an MCP server behind such a gateway, with `DOOR` as `open`, `known`, `tools` or `route`:

```bash
make mcp-callers DOOR=route
```

And what the rules of a gateway reach of an MCP server with prompts, resources and tasks, with `RULES` as `tools`, `deny`, `kinds` or `owner`:

```bash
make mcp-rules RULES=kinds
```

The scripts act on the kubectl context `kind-aib` and refuse any other. Images are pinned by digest in
[deploy/versions.env](deploy/versions.env).

## Not covered yet

- **agentgateway** with more than one agent.
- A credential whose key cannot be copied out of the pod, and a platform key that has to be withdrawn at once.
- Agents that call each other across trust domains.
- MCP before 2026-07-28, which had sessions, and MCP servers other than the one here.

[docs/methodology.md](docs/methodology.md#what-is-not-covered) has the rest.

## Development

```bash
pip install -e ".[test]"
make test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). MIT licence.
