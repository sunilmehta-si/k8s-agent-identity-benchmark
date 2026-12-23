# Everyday commands. Python 3.10+; only the tests need a package (pip install -e ".[test]").
PY ?= python3
# MODE: passthrough, exchange or delegation. HOPS: 1 or 2 agents. VALIDATION: introspection or offline.
MODE ?= delegation
HOPS ?= 1
VALIDATION ?= introspection

.PHONY: test reference cluster withdrawals versions clean

test:  ## run the unit tests
	$(PY) -W error::SyntaxWarning -m unittest discover -s tests -t .

reference:  ## run the checks against the in-process reference issuer; no cluster needed
	$(PY) -m agent_identity_bench run --mode $(MODE) --hops $(HOPS)

cluster:  ## run the checks against Keycloak on a local kind cluster (context kind-aib only); results in runs/
	scripts/cluster-up.sh
	scripts/keycloak-up.sh
	scripts/tools-up.sh $(VALIDATION)
	scripts/run.sh $(MODE) $(HOPS) $(VALIDATION) runs

withdrawals:  ## on the cluster `make cluster` left: withdraw a request in every way, and time what goes on working
	scripts/withdraw.sh $(MODE) $(VALIDATION) runs

versions:  ## which pins in deploy/versions.env have a newer release upstream, and from when it can be taken
	$(PY) -m agent_identity_bench versions

clean:
	rm -rf runs
