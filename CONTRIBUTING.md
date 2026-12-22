# Contributing

## Set up

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
make test
```

The package itself uses the standard library alone. PyYAML is for the tests that read the manifests and workflows.

## Add a check

A check is a function in `agent_identity_bench/checks.py` that makes a legitimate request first and then does the one
thing it asks about. Add at least one fault to `FAULTS` in `reference.py` that makes it fail, and list in `BREAKS` in
`tests/test_checks.py` exactly which checks that fault fails. A check that no fault can fail is not accepted: nobody
could tell it from one that always passes. Then regenerate `examples/reference` and add the check to the README table;
the tests say so when either is behind.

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

## Before you open a pull request

- `make test` passes.
- Commits are small and say why, not only what.

Security issues: see [SECURITY.md](SECURITY.md).
