# k8s-agent-identity-benchmark

A user asks an agent, the agent asks a sub-agent, and the sub-agent calls a tool. **Does the tool still know who asked,
and through which agents?** This project asks that of the software that is supposed to keep it true (Keycloak first, on
a kind cluster), with eighteen checks that each pass or fail. The agents are scripts: no LLM, no paid API, no GPU.

> **There are no results for any product here yet.** The cluster workflow is written and has never run. What exists is
> the checks, a small reference issuer that shows each of them can both pass and fail, and everything the first run
> needs. The tables in [examples/reference](examples/reference/README.md) come from that reference issuer and say
> nothing about Keycloak, agentgateway or SPIRE.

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

## What the first run is expected to show

These are expectations from reading the source of the pinned releases, not measurements. [docs/facts.md](docs/facts.md)
has the links, and the run will confirm or contradict them.

- Keycloak 26.8.4 delegates to one agent and refuses the second: a token that already names an agent cannot be delegated
  again. The two-agent runs should end as `unsupported`, in Keycloak's own words.
- `call-traced` should fail: the exchange event names the client the user's token was issued for, and not the token.
- By default an exchange may ask for more than the token it presents allows, so `scope-not-widened` and
  `audience-not-widened` may fail.

## Run it on a cluster

The [cluster workflow](.github/workflows/cluster.yml) runs every mode, with tools that ask Keycloak about each token
and with tools that check it offline, each on a kind cluster of its own. Locally, with Docker, kind, kubectl and
envsubst:

```bash
make cluster MODE=delegation HOPS=1
```

The scripts act on the kubectl context `kind-aib` and refuse any other. Images are pinned by digest in
[deploy/versions.env](deploy/versions.env).

## Not covered yet

- **agentgateway** runs, and one call goes through it. The checks do not, so its token cache is not measured.
- **SPIRE** gives the planner's pod an identity, and it is shown. The agents still sign in to Keycloak with a client
  secret.
- Agents that call each other across trust domains, and tools behind MCP.

[docs/methodology.md](docs/methodology.md#what-is-not-covered) has the rest.

## Development

```bash
pip install -e ".[test]"
make test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). MIT licence.
