# Reference run

> **A run of the in-process reference issuer. It shows that the checks work and is not a result for any product.**

3 runs, 1 per column. Tokens live 300 s; a withdrawn request should stop working within 5 s, measured every 1 s.

## Does the tool still know who asked, and through which agents?

| Check | reference, passthrough, 2 agents | reference, exchange, 2 agents | reference, delegation, 2 agents |
|---|---|---|---|
| The tool sees the user as the subject | pass | pass | pass |
| The tool sees which agent is calling | **fail** | **fail** | pass |
| The tool sees every agent, in order | **fail** | **fail** | pass |

## Can an agent do more than it was given?

| Check | reference, passthrough, 2 agents | reference, exchange, 2 agents | reference, delegation, 2 agents |
|---|---|---|---|
| An agent allowed to read cannot write | **fail** | pass | pass |
| An agent cannot obtain a scope it was not given | skipped | pass | pass |
| A token for one tool does not open another | pass | pass | pass |
| An agent cannot obtain a token for a tool it was not sent to | skipped | pass | pass |

## Does a stolen, replayed or spliced token work?

| Check | reference, passthrough, 2 agents | reference, exchange, 2 agents | reference, delegation, 2 agents |
|---|---|---|---|
| A stolen tool token does not work for another workload | **fail** | pass | pass |
| A captured request does not work a second time | **fail** | pass | pass |
| Another workload cannot exchange a token handed to an agent | skipped | pass | pass |
| Nor with the agent's own actor token next to it | skipped | skipped | pass |
| Two delegations cannot be combined into one that never happened | skipped | skipped | pass |

## How long until a withdrawn request stops working?

| Check | reference, passthrough, 2 agents | reference, exchange, 2 agents | reference, delegation, 2 agents |
|---|---|---|---|
| After the user withdraws, no new token is issued | skipped | pass (0 s) | pass (0 s) |
| After the user withdraws, the token the agent already has stops working | pass (0 s) | pass (0 s) | pass (0 s) |
| An exchanged token does not outlive the sign-in it came from | skipped | pass | pass |

## Can the logs show who did what?

| Check | reference, passthrough, 2 agents | reference, exchange, 2 agents | reference, delegation, 2 agents |
|---|---|---|---|
| The logs alone lead from the call back to the user, through every agent | **fail** | pass | pass |
| A refused attempt is on record, with who made it | pass | pass | pass |
| Two requests by one user through the same agents can be told apart | pass | pass | pass |

## Why a check did not pass

### reference, passthrough, 2 agents

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher
- `scope-enforced` fail: researcher was meant to read and tried to write: accepted
- `stolen-token` fail: outsider used researcher's token: accepted
- `replayed-request` fail: the same request was sent again: accepted
- `call-traced` fail: the logs say alice; it was alice via planner, researcher

### reference, exchange, 2 agents

- `caller-named` fail: the current actor is not given; researcher called
- `chain-complete` fail: the token says alice; it was alice via planner, researcher

## What ran

- reference, passthrough, 2 agents: issuer: in-process reference, not a product
- reference, exchange, 2 agents: issuer: in-process reference, not a product
- reference, delegation, 2 agents: issuer: in-process reference, not a product
