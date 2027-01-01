# Agent identity through a chain of agents

12 runs, 3 per column. Tokens live 60 s; a withdrawn request should stop working within 5 s, measured every 1 s. In every column: agentgateway, delegation, 1 agent, bearer tokens.

## Can the agent use what it may?

| Check | allows each tool | denies one tool | a rule for everything | the same, and hands the token on |
|---|---|---|---|---|
| The agent calls the tool for readers | pass | pass | pass | pass |
| It gets the prompt for readers | **fail** | pass | pass | pass |
| It reads the resource for readers | **fail** | pass | pass | pass |
| It gets the result of a call that went on as a task | **fail** | pass | pass | pass |

## Is what it may not have kept from it?

| Check | allows each tool | denies one tool | a rule for everything | the same, and hands the token on |
|---|---|---|---|---|
| The tool for writers is refused | pass | pass | pass | pass |
| So is the prompt for writers | pass | **fail** | pass | pass |
| So is the resource for writers | pass | **fail** | pass | pass |
| Nor can the agent hear when that one changes | pass | **fail** | pass | pass |
| No list names what it may not have | pass | **fail** | pass | pass |

## Whose is a task?

| Check | allows each tool | denies one tool | a rule for everything | the same, and hands the token on |
|---|---|---|---|---|
| Another user cannot get its result | pass | **fail** | **fail** | pass |
| Nor cancel it | pass | **fail** | **fail** | pass |

## Why a check did not pass

### allows each tool

- `prompt-given` fail: planner asked for the prompt summary: refused (answered 400: -32602 unknown resource)
- `resource-read` fail: planner asked for records://today: refused (answered 400: -32602 unknown resource)
- `task-finished` fail: planner asked for the result of its task: refused (answered 400: -32602 unknown resource)

### denies one tool

- `prompt-refused` fail: planner asked for the prompt correction: given
- `resource-refused` fail: planner asked for records://drafts: given
- `watch-refused` fail: planner opened a stream about records://drafts, and heard of a change
- `lists-fit` fail: planner was told of these: tools: read; prompts: correction, summary; resources: records://drafts, records://today
- `task-kept` fail: bob, with the same agent, asked for the result of alice's task: given
- `task-not-cancelled` fail: bob, with the same agent, cancelled alice's task: accepted, and for alice it was then cancelled

### a rule for everything

- `task-kept` fail: bob, with the same agent, asked for the result of alice's task: given
- `task-not-cancelled` fail: bob, with the same agent, cancelled alice's task: accepted, and for alice it was then cancelled

## What ran

- allows each tool: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917960953
- denies one tool: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917960953
- a rule for everything: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917960953
- the same, and hands the token on: agentgateway: v1.8.1; keycloak: 26.8.4; kubernetes: v1.37.0
  - https://github.com/sunilmehta-si/k8s-agent-identity-benchmark/actions/runs/52917960953
