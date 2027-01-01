# How the checks work

## The request

`alice` signs in to a portal and asks the `planner` agent to read something. With one agent, the planner calls the
`records` tool itself. With two, it hands the request to the `researcher`, which makes the call. An `outsider` is a
workload with an identity of its own and no part in the request: it does the stealing. A second tool, `billing`, is
the one nobody was sent to.

The agents are scripts that do the same thing every time. An LLM would add nothing to these questions, because
identity has to hold whatever the agent decides to do.

The tool is the witness. It validates what it is given (signature, issuer, expiry, audience, scope, and the proof of
possession when the token is bound to a key) and writes down whom the token named. The checks compare that with what
really happened, which the script knows.

## The outcomes

| Outcome | Meaning |
|---|---|
| `pass` | The system did what the check asks for. |
| `fail` | It did not. |
| `unsupported` | The system refused a step of the legitimate request, so the question was never reached. |
| `skipped` | The question does not arise in this mode: nothing is exchanged when the user's own token is passed on. |
| `error` | No usable answer: a timeout, a 5xx, a wrong secret. It is evidence for nothing, and the run exits with 1. |

A refusal counts as a refusal only when the system says so in the way the protocol defines. A server that is down has
not refused anything.

## Why the checks can be trusted

A check that has only ever passed may be unable to fail. So there is a reference issuer in the package, small enough
to read, with nineteen faults that can be switched on. The tests run every check against every fault and require three
things: every check passes on the healthy reference, every check fails for at least one fault, and every fault fails
exactly the checks it should. The adapter for Keycloak is tested against a stand-in that speaks the same endpoints.
The stand-in is written from the same reading of the source as the adapter, so it shows that the plumbing works and
cannot show that the reading is right. Only a run can.

Results carry their evidence: `reference` or `measured`. `aib report` puts a note on the first kind and refuses to
put both in one table.

## Revocation

"Revoked" means three different things, on three clocks:

1. the user's session ends, and the issuer stops exchanging tokens that came from it;
2. a token already issued stops being accepted, which a tool notices at once if it asks the issuer about every token,
   and at the token's expiry if it checks signatures offline;
3. a gateway's cache of exchanged tokens runs out.

The checks time the first two, and the gateway questions below the third. A run ends the user's session, as signing out does, and then repeats the call and the
exchange once per interval until each is refused. The result records the token lifetime, the interval (one second by
default) and the objective (five seconds by default), so a time is never finer than the interval it was measured with.
Runs with different lifetimes, objectives or intervals are refused by `aib report` and not averaged.

### What does stop it

The checks end one session. `aib keycloak withdraw` goes through every way Keycloak has to withdraw a request, each on a
request of its own, and after each repeats the exchange and the call until both are refused. It says whether the
withdrawal ended them or the token's own expiry did. The first way is to withdraw nothing, which shows how long both go
on by themselves: a time close to that one is an expiry, whatever was done before it.

Keycloak compares some of these in whole seconds. So the run waits for the second after the one the token was issued in,
except in the way that is there to hit that second. What was taken away is given back before the next way is tried.

## A gateway that makes the exchange

With agentgateway the agent exchanges nothing. It sends the user's token and its own, and the gateway exchanges the pair
at Keycloak and calls the tool with the result. Those are other questions than the eighteen, so `aib keycloak gateway` has
eight of its own, under the same five headings.

Each follows a legitimate call through the gateway, which also fills its cache: a cache that forgets whose token it holds
would show here. The call after a sign-out repeats the same two tokens, as an agent would that still has them. A 4xx is a
refusal. A 5xx is no answer, and an error, unless Keycloak's own log shows that it refused the exchange at that moment:
agentgateway answers 500 to the caller in both cases.

Nothing in front of the gateway asks who is calling. It could, with mutual TLS or a policy of its own, and
`stolen-pair` says what happens when it does not.

## A gateway in front of an MCP server

Here the tool is an MCP server and the agent an MCP client, both of the 2026-07-28 revision, with agentgateway between them
checking the caller's token. What it then tells the server is a choice, and `aib keycloak mcp` asks its thirteen questions
once for each:

| Hands on | What the server sees | Who asks Keycloak whether the token still stands |
|---|---|---|
| `nothing` | a call and no token; it is started to trust the gateway | nobody |
| `same` | the token the agent sent, made for the server | the server, on every call |
| `exchanged` | a token the gateway got for the user's and the agent's | the server, on every call |

`nothing` is what agentgateway does unless told otherwise. There the gateway also has a rule that looks at the scope,
because nothing behind it can.

Beside the questions of the other sets there are some that only MCP raises. A call without a token has to be refused with a
401 that leads to the issuer: the check follows it there. A call whose `Mcp-Name` header says one tool and whose body says
another has to be refused, and the body asks for what the token allows, so nothing but the difference can be the reason.
And a client can hold a stream open, which is one request however long it lasts.

The token for someone else is the user's own from a sign-in for `billing`. One from the usual sign-in would not do: the realm
puts every tool the scope reaches into the audience, so that token is for `records` as well as for the planner. The check
reads the audience of what it is about to send and ends as an error when it is not a wrong one.

To time an open stream, the server says every second, to whoever listens, that its list of tools changed. The check signs
the user out and waits until nothing comes any more. The server asks Keycloak about the token again before each of these.
So a stream ends when Keycloak says the token does, unless the server was never given one.

An expired token is tried for 90 seconds after its expiry. A server that allows for clocks that disagree is given the same
five seconds as a withdrawal.

## How the agents sign in

Everything above begins when an agent has a token for itself. `aib keycloak signin` asks fourteen questions about how it got
that, and about who else could have. They have four headings of their own, and are asked once for each thing an agent can
sign in with:

| Signs in with | Where it comes from |
|---|---|
| `secret` | a client secret, in a Kubernetes Secret and in the agent's environment |
| `kubernetes` | a service account token made for Keycloak, which the kubelet writes into the pod and replaces |
| `spiffe` | a JWT-SVID, which the SPIRE agent on the node gives a process after looking up which pod it is in |
| `x509` | an X509-SVID with its key, from the same agent, shown while the connection is made and not in the request |
| `x509-named` | the same, where SPIRE was told a DNS name for each agent, which puts one into the certificate's subject |

For all but the first Keycloak trusts the platform, and an agent's client holds no secret. Each agent is then a pod with a
service account of its own, because nothing outside that pod is given its credential. The pod hands it to the checks, which
sign in with it. That hand-over is measuring equipment. It also is the reason `copied-credential` means what it says: every
credential was made for one pod and is used from another.

`other-workload` uses the outsider's own credential, which is genuine and signs the outsider in just before. `forged` keeps
every claim, or every field of the certificate, and signs with another key. `other-audience` is a credential the platform made
for the same agent to show to somebody else. A certificate is made for nobody in particular, so there it does not arise.

`seen-credential` asks what somebody could do who was only shown what the agent signs in with: a proxy, a log, another server.
A secret or a token is shown whole, so it is sent once more. Of a certificate the key is not shown. The check presents the
certificate with a key it made up, in a file that says it belongs to it, because a TLS library compares no more than that. The
other side then finds out. `copied-credential` is the other case, of somebody who was in the pod, and takes the key as well.

`gone-workload` deletes the planner's Deployment, waits until its pod is gone, and then signs in once a second with the last
credential it had. With a Kubernetes token the check asks the API server the same question each time, in a TokenReview, to
show what could have been known. It comes last, because the planner does not come back.

Certificates are shown at an address of their own, over TLS, by the agents alone. Everything else goes to the usual one, which
is also the issuer in every token. A DPoP proof names the address its request went to. `distrusted-sign-in` and `distrusted-calls`
switch off the realm's identity provider for a token. There is none for a certificate, so they give the agent's client the name
of another authority. That stops one agent and not the platform, and it is the nearest thing a realm has.

SPIRE is told to make certificates for five minutes, as it does tokens. By default it makes them for an hour, and then
`gone-workload` would go on for that long.

The researcher's credential is made to live 15 minutes, so that there is one to watch as it ages. `whole-life` waits until it
is 320 seconds old, asks the platform again, and signs in with what it is given then. A platform that has replaced it by
then is waited for again. The number is there because Keycloak has a limit of 300 seconds for a JWT-SVID.

A secret has no end, so what it still does after a minute counts as what it does for good.

The eighteen checks run as well with agents that sign in in each of these ways but the first, in delegation with one
agent. A result says so in `sign_in`, and one that does not say has agents with secrets.

## Changing the platform's key

SPIRE replaces the key it signs with every twelve hours by default. `aib keycloak keychange` has it done at a moment of its own
choosing, and asks nine questions about what the agents notice. The order is SPIRE's: the new key is prepared, then published
beside the old one, and only then is anything signed with it. What a run leaves out is the hours in between.

Three arrangements are asked about, each on a cluster of its own:

| Arrangement | What Keycloak knows the platform by |
|---|---|
| a JWT-SVID | an address, where it reads SPIRE's public keys |
| a certificate, SPIRE its own authority | SPIRE's own certificate in a file, and its name at each client |
| a certificate, an authority above SPIRE | the certificate and the name of the authority above |

The certificates have a DNS name for each agent. Without one, any workload can sign in as any agent, key change or not.

The change is gone through once, and the checks ask about that one passage. The planner signs in every second, each time with
what SPIRE gives it at that moment, from the activation until 30 seconds after its first credential signed with the new key.
Which key signed a credential is read from the credential: the `kid` of a token, and in a certificate the name its signer's key
has there. So `first-new` and `never-turned-away` do not depend on when anybody thinks the change took place.

`old-to-its-end` goes on with the last credential the old key signed until it is refused. The old key is still published, so
anything but its own expiry ending it would be a surprise. `other-workload-after` waits until the outsider has something signed
with the new key too, and has it signed in as itself first. Where that is refused, the question was not reached.

Where the agent was turned away, the last three questions do what an administrator would, one thing after the other and each on
top of the one before: give the client the new authority's name, put the new authority into Keycloak's file beside the old one,
and start Keycloak again. The first of them after which the agent is let in is the answer, and the rest are skipped.

The checks may not do any of this themselves. They write the step they want into a ConfigMap, and `scripts/keychange.sh`, which
runs beside the cluster, takes it and writes down when it was done. Starting Keycloak again means its process and not its pod,
because its database is in the pod.

## Who may call the gateway

A gateway that makes the exchange takes two tokens from whoever sends them. `aib keycloak callers` asks ten questions about one
that also asks for a certificate. Its callers are the agents' pods, their certificates are SPIRE's, and the gateway is set up in
one of four ways, each on a cluster of its own:

| Set up as | Takes a call from |
|---|---|
| `open` | anybody, over plain HTTP; it is the [gateway above](#a-gateway-that-makes-the-exchange) with its cache on |
| `known` | every workload that has a certificate of SPIRE's |
| `matched` | the workload that the agent's token was issued to, by a rule that compares the two names |
| `strict` | the same, for a minute at a time, and the caller is in the log |

A handshake that the gateway ends counts as a refusal, like a 401 or a 403. An answer that never came, or a server whose
certificate the caller cannot check, counts as none.

The checks have a pod of their own and call with the certificate and key that the agent's pod gave them. So every call here that
succeeds is one with a copy, and `copied-certificate` says so in a finding of its own. `stolen-pair` sends the same tokens with
the outsider's own certificate.

Two checks are about time and share one wait. A connection is opened 10 seconds before the certificate it is opened with ends,
which is as late as somebody with a copy would do it, and used every second until the gateway closes it or 120 seconds after that
end. `connection-ends` is held to the same five seconds as a withdrawal. In between, `expired-certificate` tries to open another.
The tokens are replaced as they run out, so it is never they that end it.

A connection can end for a reason that has nothing to do with the certificate, and then the check has no answer: it says who ended
it, and is unsupported where that was before the certificate's end. The tool behind the gateway has a part in this. One that speaks
HTTP/1.0 ends every connection after one answer, the caller's as well, so the tools here speak HTTP/1.1.

For `new-key` SPIRE prepares another key and starts to sign with it 30 seconds after it was published. The agent then calls every
second, each time with the certificate it has at that moment and over a connection of its own, until 30 seconds after both the
agent and the gateway have shown one signed with the new key.

`caller-logged` makes one call and has the gateway's log fetched. The line about that call is the one with the caller's address and
port in it, and the question is whether it also names the workload.

## Who may call an MCP server

A gateway in front of an MCP server can ask for a certificate too, and there are two places for the rule that compares it with the
token. `aib keycloak mcp-callers` asks seven questions about a gateway that hands nothing on, which is what it does unless told
otherwise. What it lets through is then all there is, for the server behind takes what comes. Each set-up has a cluster of its own:

| Set up as | Takes a call from |
|---|---|
| `open` | anybody, over plain HTTP; it is the route `nothing` of the [gateway above](#a-gateway-in-front-of-an-mcp-server) |
| `known` | every workload that has a certificate of SPIRE's |
| `tools` | the same, and a rule beside those about tools compares the two names |
| `route` | the same, and that rule is asked about every request before MCP is looked at; a connection is good for a minute |

The agent has one token for the server. In the `stolen-` checks the outsider sends that token with its own certificate, to call a
tool, to ask which tools there are, and to open a stream. A list without any tools counts as one that told it nothing. A stream
counts as opened once something came on it, and one that opens and stays silent is no answer either way.

For `stream-ends` the agent opens a stream 10 seconds before its certificate ends, with a token it just got, and listens until the
stream ends or 120 seconds after the certificate did. The token outlives the certificate, so one of the two ends first and it is
clear which.

## What the rules of a gateway reach

The MCP server has more than tools: a prompt and a resource for whoever may read, one of each for whoever may write, and it goes on
with a call as a task for a client that knows tasks. `aib keycloak mcp-rules` asks eleven questions about a gateway with rules for
some of this or for all of it, on one cluster:

| Set up as | Its rules |
|---|---|
| `tools` | one for each tool, that allows it to whoever may use it; nothing is said about anything else |
| `deny` | one, that denies the tool for writers to whoever may not write |
| `kinds` | one for each tool, prompt and resource, and one that allows every task |
| `owner` | the same as `kinds`, and the token is handed on to the server, which asks Keycloak about it |

The agent may read and not write. Except in `owner` the server sees no token and hands out whatever it is asked for, so what was
refused there was refused by the gateway. In `owner` it could be either, and the reason kept with each answer says which.

For `watch-refused` the agent opens a stream about the resource for writers. That the stream is open is said by the server at once and
counts for nothing; only a change that came through it does.

For the two checks about a task there are two users with the same agent. alice's call goes on as a task, and bob's token is used to ask
for the result and to cancel it. bob has the ID here because the checks hand it over. IDs are random, so in practice it would have to
get out first, through a log or a shared conversation. A refusal is a pass, whatever it came from.

## Tokens

In `exchange` and `delegation`, the token for a tool is bound to the agent's key
([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)) unless `--bearer` is given. The result says which, and
the two are separate columns: with bearer tokens, theft and replay are expected to work. In `passthrough` the user's
token goes on as it is.

A result never contains a token, a certificate or a key. Writing one that holds anything shaped like one is refused.

## The Keycloak it runs against

`aib keycloak setup` makes a realm through the Admin API with what delegation needs in 26.8: the two preview features,
the built-in delegation scope, consent, and the fine-grained permission that lets the two agents act for users. Every
agent may ask for every tool scope on its own behalf, on purpose: whether a delegation holds it back is the question,
and a client that could never ask would hide the answer. Nothing else is hardened. In particular the
`downscope-assertion-grant-enforcer` client policy is off, as it is by default.

`aib keycloak setup --downscope` turns that policy on for every client. A run reads from the realm which kind it is and
writes it into the result, and the two are separate columns. One thing has to change with it: an agent normally names the
next agent by asking for a scope, and under the policy it may not ask for a scope the user's token does not have. So the
planner reaches the researcher through a default scope that no token names.

Keycloak runs in development mode with its database in the pod. That is no way to run it for anyone, and it is not what
is being tested.

## What is not covered

- **agentgateway beyond one agent.** It has eight questions of its own, thirteen in front of an MCP server and ten about its callers,
  and seven about the callers of an MCP server behind it. Eleven more are about its rules for one. The eighteen checks do not go through it.
- **MCP's completions, and a task that asks back.** The gateway has rules for both, by its source. The server here completes nothing
  and its tasks need no further word from anybody.
- **A credential that cannot be copied.** The key of an X509-SVID is in the pod, and whoever can read it there has all of it.
  One in a hardware module, or one that never leaves the SPIRE agent, could pass `copied-credential`, which nothing asked
  here can. SPIRE's experimental WIT-SVIDs, which are bound to a key too, were not tried.
- **A platform key that has to go at once**, because somebody else has it. Only the planned change is asked about, in which the
  old key stays good to its end.
- **The authority above SPIRE changing.** It is made once here and lives longer than the cluster. Its own change would be the
  same question one level up, only years apart and not hours.
- **A mesh in front of the gateway**, such as Istio, which would ask for the caller's certificate in the gateway's place. Here the
  gateway asks for itself.
- **Where the platform's word comes from.** The checks take it that the kubelet and the SPIRE agent give a pod its own identity
  and no other. A node that was taken over can speak for every pod on it.
- **A gateway whose own credentials are a workload's.** agentgateway signs in to Keycloak with the planner's client secret.
- **Keycloak 27**, whose development branch can chain delegations, until it is released.
- **Consent as a human sees it.** The sign-in is scripted and always agrees.
- **More than one trust domain.**
- **MCP before 2026-07-28**, which had sessions, and with them the question whose session it is. Servers with real tools,
  and clients that go through the sign-in themselves.
- **Load.** These are yes-or-no questions and a few times in seconds, not throughput.
