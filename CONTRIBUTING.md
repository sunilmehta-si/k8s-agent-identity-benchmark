# Contributing

## Set up

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
make test
```

`make test` runs the modules at the same time and takes about a minute. `python -m tests test_callers` runs one of them, or as
many as are named, and prints what each said as soon as it is done.

The package itself uses the standard library alone. PyYAML is for the tests that read the manifests and workflows.

## Add a check

A check is a function in `agent_identity_bench/checks.py` that makes a legitimate request first and then does the one
thing it asks about. Add at least one fault to `FAULTS` in `reference.py` that makes it fail, and list in `BREAKS` in
`tests/test_checks.py` exactly which checks that fault fails. A check that no fault can fail is not accepted: nobody
could tell it from one that always passes. Then regenerate `examples/reference` and add the check to the README table;
the tests say so when either is behind.

## Add a way to withdraw a request

Add it to `WAYS` in `withdrawal.py`, and to `keycloak_withdrawal.py` with what puts the system back afterwards: the next
way starts from a realm in which nothing is withdrawn. The stand-in in `tests/fake_keycloak.py` has to do what the
source of Keycloak does, with the source linked in `docs/facts.md`.

## Add a question for a gateway

One for a gateway that makes the exchange goes in `gateway.py`, one for a gateway in front of an MCP server in
`mcp_checks.py`. Either starts with `legitimate()` and needs a stand-in that gets it wrong: in `tests/test_gateway.py`, or
as a name in `WRONG` in `tests/fake_mcp_gateway.py` with a line in `tests/test_mcp_checks.py` that says what the check then
answers. An MCP question is asked in every arrangement of `HANDS_ON`, so it has to make sense in each.

## Add a question about signing in

It goes in `signin.py` and starts with `signed_in()`, which shows that the credential works before anything is tried with
another. `tests/test_signin.py` has to show it pass and fail: with a rule of Keycloak's left out (`overlooks`), one it does
not have (`also`), or a platform that behaves differently, in `tests/fake_platform.py`. Put it before `gone-workload`, which
takes the agent away.

## Add a question about a key change

It goes in `keychange.py` and asks about the passage, `ctx.passage()`, which is gone through once: a question that needs another
kind of change needs a passage of its own. A new step is a word in `STEPS`, done in `take()` in `scripts/keychange.sh`, because
the checks have no right to do it (`scripts/steps.sh` has what such scripts share), and by the stand-ins in `tests/fake_platform.py`. `tests/test_keychange.py` has to show the
answer coming out either way.

## Add a question about who may call the gateway

It goes in `callers.py`, is asked of every set-up in `DOORS`, and skips the ones in which it does not arise. It calls through
`attempt()`, which takes a handshake that was ended for a refusal. Another set-up is a file in `deploy/guarded-gateway.yaml`, a
word in `DOORS` and one in the workflow. `tests/test_callers.py` has the answers expected of each; the stand-in is
`GuardedGateway` in `tests/fake_gateway.py`, and what it can get wrong are its attributes.

One about an MCP server behind such a gateway goes in `mcp_callers.py`, which has set-ups and a stand-in of its own:
`deploy/guarded-mcp-gateway.yaml`, and `GuardedMcpGateway` in `tests/fake_mcp_gateway.py`. A call, a list and a stream can be refused
each in another way there, so a new kind of request needs a line about how its refusal looks.

## Add a question about a gateway's rules

It goes in `mcp_rules.py` and is asked of every set in `RULES`, which is a route in `deploy/mcp-rules-gateway.yaml` and a function in
`tests/fake_mcp_gateway.py` that answers as the route's rules do. What the MCP server offers is in `mcp_server.py`, once for whoever
may read and once for whoever may write; anything new there needs a rule in the routes `kinds` and `owner`, and a test says so.
`tests/test_mcp_rules.py` has the answers expected of each set. A task's ID stays out of what a check says, for it is another one in
every run.

## Add a way to sign in

Its name goes into `WAYS` in `credentials.py`, with what a request then carries, and into `sources()` in `workload.py`, which
is how a pod gets the credential. `keycloak.py` sets the client up for it, and `distrust` has to have a way to take that back.
`tests/fake_platform.py` issues the credential as the platform does, and `tests/fake_keycloak.py` judges it by the rules in
Keycloak's source. A table in `docs/facts.md` says what the runs should show, committed before the first of them.

## Add a system

Implement the `System` protocol in `agent_identity_bench/system.py`. The one rule that matters is the difference
between `Refused`, the system said no, and `SystemFailure`, it gave no usable answer. Mixing them up turns an outage
into a passed security check.

## State a result

Take the JSON files from the `comparison` artifact of a cluster run, put them in `results/<name>/` and make the report
with `aib report`. Each file already carries the link to its run. The README states only what a committed result shows
and a test holds, and says how many repeats agreed when not all did.

## Bump a pinned release

`aib versions` says which pins in `deploy/versions.env` have a newer release and from when it can be taken: 14 days
after publication, except to fix a security problem, and then the file says so. Bump in a pull request of its own. For
Keycloak and agentgateway, read `docs/facts.md` again next to the new source: it is where the expectations come from.
Run the cluster workflow on the branch, unpack its `comparison` artifact into `out`, and let `aib compare` say which answers changed:

```bash
python3 -m agent_identity_bench compare results/agentgateway-1.8.1 out/mcp-callers
```

It compares what both sides have and names what it left out.

## Before you open a pull request

- `make test` passes.
- Commits are small and say why, not only what.

Security issues: see [SECURITY.md](SECURITY.md).
