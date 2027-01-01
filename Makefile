# Everyday commands. Python 3.10+; only the tests need a package (pip install -e ".[test]").
PY ?= python3
# MODE: passthrough, exchange or delegation. HOPS: 1 or 2 agents. VALIDATION: introspection or offline.
MODE ?= delegation
HOPS ?= 1
VALIDATION ?= introspection
# REALM: empty for a realm as Keycloak sets it up, or downscoped. CACHE: whether the gateway remembers tokens, on or off.
REALM ?=
CACHE ?= on
# HANDS_ON: what the gateway gives the MCP server behind it.
HANDS_ON ?= same

# SIGN_IN: what the agents sign in with, secret, kubernetes, spiffe, x509 or x509-named.
SIGN_IN ?= kubernetes
# ABOVE: empty where SPIRE is its own authority, or above for one over it. For keychange with SIGN_IN=x509-named only.
ABOVE ?=
# DOOR: whom the gateway asks for, open, known, matched or strict; for `make mcp-callers` open, known, tools or route.
DOOR ?= matched
# RULES: what the gateway in front of the MCP server has rules about, tools, deny, kinds or owner.
RULES ?= kinds

.PHONY: test reference cluster withdrawals gateway mcp signin keychange callers mcp-callers mcp-rules versions clean

test:  ## run the unit tests
	$(PY) -W error::SyntaxWarning -m tests

reference:  ## run the checks against the in-process reference issuer; no cluster needed
	$(PY) -m agent_identity_bench run --mode $(MODE) --hops $(HOPS)

cluster:  ## run the checks against Keycloak on a local kind cluster (context kind-aib only); results in runs/
	scripts/cluster-up.sh
	scripts/keycloak-up.sh 60 $(REALM)
	scripts/tools-up.sh $(VALIDATION)
	scripts/run.sh $(MODE) $(HOPS) $(VALIDATION) runs

withdrawals:  ## on the cluster `make cluster` left: withdraw a request in every way, and time what goes on working
	scripts/withdraw.sh $(MODE) $(VALIDATION) runs

gateway:  ## on the same cluster: ask agentgateway the same questions, CACHE=on or CACHE=off
	scripts/gateway.sh $(CACHE) $(VALIDATION) runs

mcp:  ## on the same cluster: ask agentgateway in front of an MCP server, HANDS_ON=nothing, same or exchanged
	scripts/mcp.sh $(HANDS_ON) runs

signin:  ## on the same cluster, with a realm of its own: ask how the agents sign in, SIGN_IN=secret, kubernetes, spiffe, x509 or x509-named
	scripts/signin.sh $(SIGN_IN) runs

keychange:  ## on the same cluster, with a realm of its own: change SPIRE's signing key, SIGN_IN=spiffe or x509-named, ABOVE=above
	scripts/keychange.sh $(SIGN_IN) runs 1 60 $(ABOVE)

callers:  ## on the same cluster: ask a gateway who may call it, DOOR=open, known, matched or strict
	scripts/callers.sh $(DOOR) runs

mcp-callers:  ## on the same cluster: ask a gateway who may call the MCP server behind it, DOOR=open, known, tools or route
	scripts/mcp-callers.sh $(DOOR) runs

mcp-rules:  ## on the same cluster: ask a gateway what its rules reach of an MCP server, RULES=tools, deny, kinds or owner
	scripts/mcp-rules.sh $(RULES) runs

versions:  ## which pins in deploy/versions.env have a newer release upstream, and from when it can be taken
	$(PY) -m agent_identity_bench versions

clean:
	rm -rf runs
