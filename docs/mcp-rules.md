# Rules for an MCP server that has more than tools

agentgateway v1.8.1 can look at a caller's token and decide what of an MCP server it may use. The rules under
`mcpAuthorization` decide about tools, prompts, resources and tasks alike, whether they mention them or not. This is what to write
so that they decide what was meant. All of it is in [deploy/mcp-rules-gateway.yaml](../deploy/mcp-rules-gateway.yaml), and what each
set of rules let through was [measured](../README.md#what-a-gateways-rules-reach).

## Write rules that allow

```yaml
mcpAuthorization:
  rules:
    - 'mcp.tool.name == "read"'
    - 'mcp.tool.name == "write" && jwt.scope.contains("records.write")'
```

As soon as one rule allows something, whatever no rule allows is refused. With these two that is every prompt, every resource and
every task. A server that gets its first prompt tomorrow is not open by surprise, but its prompt is out of reach until there is a rule.

A list that only denies is the other way round. This looks as if it kept readers from writing:

```yaml
mcpAuthorization:
  rules:
    - deny: 'mcp.tool.name == "write" && !jwt.scope.contains("records.write")'
```

It keeps them from that one tool. The prompt and the resource that are for writers as well are handed to everybody, now and
whenever the server gets another.

## Name everything the server has

```yaml
mcpAuthorization:
  rules:
    - 'mcp.tool.name == "read"'
    - 'mcp.tool.name == "write" && jwt.scope.contains("records.write")'
    - 'mcp.prompt.name == "summary"'
    - 'mcp.prompt.name == "correction" && jwt.scope.contains("records.write")'
    - 'mcp.resource.name == "records://today"'
    - 'mcp.resource.name == "records://drafts" && jwt.scope.contains("records.write")'
    - 'mcp.task.target == "records"'
```

The name of a resource is its URI. The rule that lets somebody read one also lets them hear when it changes, and a list shows each caller
what the rules allow and nothing else.

## Let the server know whose task it is

A task has no name that could be known beforehand, only an ID, and the gateway keeps no record of who started which. So the last rule
can allow tasks or not, and cannot say whose. With it, whoever has the ID of a task gets its result and can cancel it.

The server could tell, if it saw who is asking. Hand the token on, and have the server check it and compare:

```yaml
policies:
  backendAuth: {passthrough: {}}
```

That goes with the target, beside its `mcp`. The server has to be one the token was made for, for it now holds the token. If it cannot
be given one, leave the rule about tasks out. Then nobody gets at anybody's task, and nobody at their own either: a client that says
it knows tasks is still given one, and cannot fetch what came of it.

## See whether it is right

With the token of somebody who may only read, ask for something only a writer should get:

```bash
curl -X POST http://mcp-rules-gateway.aib.svc:3000/kinds/mcp \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: prompts/get" -H "Mcp-Name: correction" -d '{"jsonrpc": "2.0", "id": 1,
    "method": "prompts/get", "params": {"name": "correction", "_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "curl", "version": "1"}}}}'
```

`unknown resource` is right, and is what the gateway says of anything it refuses, a prompt or a tool too. It does not say whether there is
one. Ask for `summary` as well: if that is unknown too, the rules refuse all prompts and not this one.
