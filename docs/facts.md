# What the products do today, from their own source

Read on 22 December 2026, before anything had run. Each statement links to the source it was read from, at a fixed
release or commit where there is one. Nothing here was measured: it says what the code and the documents say, and it is
the list of expectations the cluster runs confirm or contradict. What they said about Keycloak is
[at the end](#what-the-runs-said).

## RFC 8693, OAuth 2.0 Token Exchange

- `sub` at the top of the token is the subject: the user on whose behalf the call is made. `act` names the current
  actor. An `act` nested inside `act` is an earlier actor, so the outermost is the most recent and the least recent is
  nested deepest ([section 4.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1)).
- For access control a consumer must consider only the token's top-level claims and the current actor. The nested prior
  actors are informational
  ([section 4.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1)). So a complete chain is a question for the
  audit log, not a reason to allow a call.
- `may_act` in the subject token names who may become the actor. The RFC lets the server use it and does not oblige it
  to ([section 4.4](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.4)).
- Whether a composite token (one naming both parties) is issued at all is at the server's discretion
  ([section 1.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-1.1)). A server can support token exchange and
  never add `act`.

A published example shows how easily the order is lost:
[Red Hat's Kagenti walk-through](https://next.redhat.com/2026/06/10/wiring-zero-trust-identity-for-ai-agents-spiffe-token-exchange-and-kagenti/)
has the agent in `sub` and the user in `act.sub`, the reverse of the RFC.

## Keycloak

Latest stable release: [26.8.4](https://github.com/keycloak/keycloak/releases/tag/26.8.4) (21 December 2026).

- Standard token exchange is on by default. Delegation, the kind that writes `act`, is a **preview** feature and needs
  parameterized scopes as well
  ([Profile.java](https://github.com/keycloak/keycloak/blob/26.8.4/common/src/main/java/org/keycloak/common/Profile.java)).
- Sending an `actor_token` selects delegation. Without one, the standard exchange **rejects** a subject token that
  carries `may_act` or `act`
  ([StandardTokenExchangeProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/tokenexchange/StandardTokenExchangeProvider.java)).
- Delegation needs `may_act` in the subject token, naming the actor. The token it returns carries `act` and no
  `may_act`, so in 26.8.4 **a delegated token cannot be delegated again**: user → agent works, user → agent →
  sub-agent does not
  ([TokenExchangeDelegationProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/tokenexchange/TokenExchangeDelegationProvider.java)).
- 26.8.4 does nest one chain: an `act` found in the *actor* token is copied under the new actor. That is the actor's
  own history, not the subject token's.
- Chaining from the subject token was merged to `main` on 2 December 2026
  ([PR 53285](https://github.com/keycloak/keycloak/pull/53285), for
  [issue 53040](https://github.com/keycloak/keycloak/issues/53040), labelled `release/27.0.0`). On `main` it is off
  until a client policy allows it, at most eight actors deep, and the `delegate` permission is checked again on every
  hop ([documentation on main](https://github.com/keycloak/keycloak/blob/main/docs/guides/securing-apps/token-exchange.adoc)).
  It is in no stable release yet.
- By default an exchange may ask for scopes and audiences the subject token did not have; only the
  `downscope-assertion-grant-enforcer` client policy stops it
  ([documentation](https://github.com/keycloak/keycloak/blob/26.8.4/docs/guides/securing-apps/token-exchange.adoc)).
- With that policy every scope asked for has to be in the subject token's own `scope`. The client's default scopes that
  are not written into tokens are let through as well
  ([DownscopeAssertionGrantEnforcerExecutor.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/services/clientpolicy/executor/DownscopeAssertionGrantEnforcerExecutor.java)).
- Revoking the subject's access token does not revoke the token exchanged from it (same document). A delegated token
  also carries no session identifier.
- Asked about a token, Keycloak looks at more than the session. It answers "not active" when the token's client or user is
  disabled, when the token itself was revoked, and when it was issued before the "not before" time of the realm, the
  client or the user
  ([AccessTokenIntrospectionProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/AccessTokenIntrospectionProvider.java)).
  Those are the ways to stop a delegated token early that its missing session leaves open.
- When an administrator ends all of a user's sessions, the user's "not before" is set to the current second
  ([UserResource.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/services/resources/admin/UserResource.java)).
  Ending one session does not set it. The comparison is `iat < notBefore` in whole seconds
  ([TokenManager.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/TokenManager.java)),
  so a token issued earlier in that same second still counts as new.
- Withdrawing consent removes the consent and signs the user out of that one client
  ([UserConsentManager.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/services/managers/UserConsentManager.java)).
- The delegate permission is asked for at sign-in, where it decides whether the token gets `may_act`. The exchange looks
  at `may_act` and not at the permission.
- A user has to be shown a consent screen, and a fine-grained admin permission has to exist. Without the permission
  the delegation scope is dropped, the login succeeds, and the token has no `may_act` (same document).
- The delegation event records the actor (`actor`, `actor_type`, `actor_id`) and the client the subject token was
  issued for, not the subject token's own identifier.

An earlier note of mine said Keycloak delegation is "single-hop only". For chaining a delegated token that is right
for 26.8.4 and already wrong for `main`.

### Signing in as a workload

Read on 26 December 2026, at the same release, with SPIRE 1.16.0 and the Kubernetes documentation beside it.

- A client can sign in with a token from somebody the realm trusts, instead of a secret. The trust is an identity provider
  in the realm, and the client names it and the subject it goes by there
  ([FederatedJWTClientAuthenticator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/FederatedJWTClientAuthenticator.java)).
  For Kubernetes service accounts this is on by default. For SPIFFE it is a **preview** feature.
- The token is checked against the platform's published keys and nobody is asked about it: signature, audience, expiry
  ([KubernetesIdentityProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/broker/kubernetes/KubernetesIdentityProvider.java),
  [SpiffeIdentityProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/broker/spiffe/SpiffeIdentityProvider.java)). Kubernetes warns that a token checked in
  this way still counts after its pod is gone, and that a TokenReview is the way to know
  ([Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)).
- Its audience has to be the realm's issuer and nothing beside it. A `client_id` sent with it has to be the client it
  belongs to
  ([AbstractJWTClientValidator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/AbstractJWTClientValidator.java)).
- It can be used any number of times. Both providers permit that, and the documentation for SPIFFE says so.
- There is a second limit beside the expiry: a token is refused once it was issued too long ago, after **3600 seconds for
  Kubernetes and 300 for SPIFFE**, unless the provider's `fedClientAssertionMaxExp` says otherwise
  ([AbstractBaseJWTValidator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/AbstractBaseJWTValidator.java)).
- SPIRE's agent keeps a JWT-SVID and hands out the same one until about half its life is over
  ([rotationutil.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/common/rotationutil/rotationutil.go)). The default life
  is 5 minutes, which fits. With one of 15, the agent hands out for 2 minutes and more what Keycloak no longer takes.
- The event of a sign-in has room for the token's issuer, subject and `jti`
  ([ClientAssertionState.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/ClientAssertionState.java)). It is filled in before
  anything is checked, so a refused sign-in should show who tried. Kubernetes puts a `jti` in every token. SPIRE leaves it
  out unless the registration entry asks for one, and then its agent keeps none back
  ([create.go](https://github.com/spiffe/spire/blob/v1.16.0/cmd/spire-server/cli/entry/create.go)).
- A sign-in that is refused gets `invalid_client`, except with a wrong secret: then it is `unauthorized_client` with a 401
  ([ClientIdAndSecretAuthenticator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/ClientIdAndSecretAuthenticator.java)).
  The same code with a 400 says that the client may not do what it asked for. The first run on a cluster showed this; the
  checks had taken a wrong secret for a mistake in the set-up.
- Kubernetes issues no token for less than 10 minutes, projects one for an hour unless told otherwise
  ([Kubernetes](https://kubernetes.io/docs/concepts/storage/projected-volumes/)), and the kubelet replaces one when 80 % of its life is over
  ([Kubernetes](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)).

What the runs should therefore show, written down before the first of them:

| | A client secret | A Kubernetes token | A JWT-SVID |
|---|---|---|---|
| ends by itself | no | after 10 minutes | after 5 minutes |
| works for as long as the platform hands it out | has no end | yes | not with a life of 15 minutes |
| another workload's, a forged one, one for another audience | refused | refused | refused |
| copied from the pod it was made for | works | works | works |
| after its pod is deleted | works for good | works until it expires | works until it expires |
| Keycloak's log names the workload | no | yes | yes |
| Keycloak's log names the credential | no | yes | no |

None of the eighteen checks should come out differently: they begin after the sign-in.

### Signing in with a certificate

Read on 27 December 2026, at the same releases of Keycloak and SPIRE.

- A client can sign in with the certificate its connection was made with. Keycloak compares **the certificate's subject** with
  the one set for the client, and with `x509.casubjectdn` the subject of the authority it leads up to
  ([X509ClientAuthenticator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/client/X509ClientAuthenticator.java)).
  Where the second is not set it logs a warning and accepts the certificate of any authority it trusts; a comment says that
  27.0 will insist on it. It never reads the alternative names, which is where a SPIFFE ID is. RFC 8705 has
  [a setting for that](https://www.rfc-editor.org/rfc/rfc8705.html#section-2.1.2), `tls_client_auth_san_uri`, and Keycloak does not.
- SPIRE gives **every workload the same subject**, `C=US, O=SPIRE`, and puts who it is into the alternative names. Only an
  entry with a DNS name gets a subject of its own, with the first DNS name as the common name
  ([builder.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/server/credtemplate/builder.go), whose comment on the subject is "This is a historic, but
  poor, default", after [issue 3841](https://github.com/spiffe/spire/issues/3841)). Each side is documented and neither is
  wrong. Together, by default, they let any workload in the trust domain sign in as any agent.
- The subject of SPIRE's authority ends in its serial number unless one is configured, so it is another name each time SPIRE
  makes a new authority, by default within a day (same file). A client that was told the name exactly has to be told again. What
  that does is [measured below](#when-the-platform-changes-its-keys).
- Which authorities Keycloak takes certificates from is set for the whole server and
  [shared by all realms](https://www.keycloak.org/server/mutual-tls). Within a realm there is no such thing as the identity
  provider that can be switched off: it is each client that names an authority. On Kubernetes the server
  [also trusts the cluster's own](https://www.keycloak.org/server/keycloak-truststore), unless told not to.
- A certificate Keycloak cannot follow to an authority ends the connection before anything is asked, so no event says that
  somebody tried. One it can follow, with the wrong name in it, gets `invalid_client`. The event then has the client that was
  asked for, and the source has no line that would put the certificate's subject, address or number into it.
- SPIRE makes a certificate for an hour unless told otherwise, and its agent replaces it at about half of that
  ([rotationutil.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/common/rotationutil/rotationutil.go)). Nobody is asked whether it still counts:
  looking for revoked ones is off by default ([CertificateValidator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java)).
- A certificate is shown to whoever the agent connects to, and is worth nothing without its key. The key never leaves the pod
  by the protocol. It is a file or a piece of memory there all the same, and SPIRE's agent hands it to any process in the pod.

What the runs should therefore show, written down before the first of them:

| | An X509-SVID | An X509-SVID with a DNS name |
|---|---|---|
| ends by itself | after 5 minutes | after 5 minutes |
| works for as long as the platform hands it out | yes, there is no second limit | yes |
| another workload's | **works** | refused |
| a forged one | refused | refused |
| what a server it was shown to could do with it | nothing | nothing |
| copied from the pod it was made for, with its key | works | works |
| after its pod is deleted | works until it expires | works until it expires |
| Keycloak's log names the workload, or the credential | no | no |
| Keycloak's log names who was refused | nobody was | no |

What an agent had shown should work again with the other three, a secret and both tokens. The five minutes are this
benchmark's setting. And none of the eighteen checks should come out differently here either.

### When the platform changes its keys

Read on 28 December 2026, at the same releases. This is about the change that is planned and happens all the time, with the old
key still good while the new one takes over.

- SPIRE makes itself a new signing key well before the old one ends. The new one is first **prepared**: it is published beside
  the old one and signs nothing. Later it is **activated**, and from then on everything is signed with it. With the default life
  of 24 hours the first is after 12 and the second after 20
  ([manager.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/server/ca/manager/manager.go)). By the time a key is used, 8 of
  its own 24 hours are over, and the one after it is made 4 hours later. So it is not a rare event: once it is under way there
  is one every 12 hours by default, for tokens and for certificates each
  ([rotator.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/server/ca/rotator/rotator.go)).
- An administrator can do both by hand, with `spire-server localauthority jwt` or `x509` and then `prepare` and `activate`
  ([service.go](https://github.com/spiffe/spire/blob/v1.16.0/pkg/server/api/localauthority/v1/service.go)). It is the same two
  steps and nothing but the wait between them is left out, which is what makes the change something a run can ask for.
- Activating replaces nothing that was handed out. An agent on a node goes on giving out what it has until about half its life
  is over, so with five minutes the first credential from the new key comes within three.
- With an authority **above** it (`UpstreamAuthority`, here the [disk plugin](https://github.com/spiffe/spire/blob/v1.16.0/doc/plugin_server_upstreamauthority_disk.md))
  SPIRE signs certificates with one that this authority made for it, and sends it along with each. The trust bundle is then the
  authority above and stays the same when SPIRE takes a new key. For tokens nothing changes: the plugin has no part in them.
- When a token names a key Keycloak does not have, it reads the published ones again, at most once in 10 seconds
  ([`min-time-between-requests`](https://www.keycloak.org/server/all-provider-config)). A key that was published before it was
  used is found there at the first sign-in that needs it.
- The authorities Keycloak takes certificates from are read from its files when it starts
  ([TruststoreBuilder.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/truststore/TruststoreBuilder.java),
  [FileTruststoreProviderFactory.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/truststore/FileTruststoreProviderFactory.java)).
  A new one in the same file should mean nothing until the next start.
- `x509.casubjectdn` is compared with the authority **at the top** of the chain and not with the one that signed the certificate
  ([CertificateValidator.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java)). Where SPIRE is
  that top, its new name has to be given to each client. Where there is one above it, both the name and the file stay right.

What the runs should therefore show, written down before the first of them. Each prepares a new key, waits until it is published,
activates it, and has the agent sign in every second meanwhile:

| | A JWT-SVID | An X509-SVID, SPIRE its own authority | An X509-SVID, an authority above SPIRE |
|---|---|---|---|
| the new key is published before it signs | yes, in seconds | yes, in seconds | there is nothing to publish |
| signing in while it is only prepared | works | works | works |
| the first credential signed with the new key | taken | **refused** | taken |
| the agent is turned away at some moment | never | **from then on** | never |
| what the old key signed | works until it expires | works until it expires | works until it expires |
| another workload as the agent, afterwards | refused | cannot sign in as itself either | refused |
| giving the client the new authority's name | not needed | not enough | not needed |
| and Keycloak's file the new authority | not needed | not enough | not needed |
| and starting Keycloak again | not needed | enough | not needed |

The certificates have a DNS name, for without one it makes no difference whose they are. What becomes of a key that is
**revoked**, because somebody else has it, is another question and not asked here.

## agentgateway

Latest stable release: [v1.8.1](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) (1 December 2026).

- The `backendAuth.oauthTokenExchange` policy exchanges the caller's token at an OAuth server and forwards the result.
  It can send an `actor_token` taken from a header
  ([example](https://github.com/agentgateway/agentgateway/blob/v1.8.1/examples/traffic-token-exchange/oauth-rfc8693/README.md)).
  The gateway does not write `act` itself; that is up to the server.
- `enforceMayAct` compares the subject's `may_act` with the actor token before the exchange. It is off by default, and
  unless a JWT policy has already validated the subject token it reads both tokens without checking their signatures;
  the source says it is not a trust boundary
  ([oauth/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/auth/oauth/mod.rs)).
- Exchanged tokens are cached, keyed by a digest of the subject token, the actor token and the extra parameters. An
  entry lives until 15 seconds before the exchanged token or the subject token expires, whichever is first. Where the
  server gives no lifetime, 300 seconds stand in for it
  ([cache.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/auth/oauth/cache.rs)).
  So a revocation that the server applies to new exchanges is not seen behind the gateway until the entry runs out.
- The cache is on unless `cache: {maxEntries: 0}` turns it off, and then every call is an exchange
  ([oauth/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/auth/oauth/mod.rs)).
- The gateway answers 400 when the server refuses an exchange or the request brings no actor token, and 5xx when the
  server could not be asked
  ([transport.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/auth/oauth/transport.rs)).
  A refusal and an outage can therefore be told apart, with one exception: a 401 or 403 from the server is taken for a
  problem with the gateway's own credentials, and the caller gets a 5xx.

### In front of an MCP server

Read on 24 December 2026, at the same release.

- `mcpAuthentication` checks the caller's token against the issuer's keys and never asks the issuer about it
  ([auth.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/auth.rs)). It serves the
  protected resource metadata and puts its address into the 401.
- It then takes the token out of the request
  ([jwt.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/jwt.rs)), so the server
  behind it sees none unless a `backendAuth` policy puts one back: `passthrough` the same one, `oauthTokenExchange` another
  ([auth/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/auth/mod.rs)).
- A token is accepted for 60 seconds after its `exp`. That is the default leeway of the JWT library
  ([jsonwebtoken 11.1.0](https://github.com/Keats/jsonwebtoken/blob/v11.1.0/src/validation.rs)), which the code does not
  change and the configuration has no field for. An exchange looks at the expiry again, without leeway.
- A tool that a `mcpAuthorization` rule does not allow is reported as unknown, on purpose, so that a caller cannot find out
  what exists ([mcp/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/mod.rs)).
- The headers of a 2026-07-28 request are compared with its body, and written again from the body for the server behind
  ([streamablehttp.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/streamablehttp.rs)).
  A server behind a gateway that rewrites them without comparing could not notice a difference.
- Nothing in the code that relays `subscriptions/listen`
  ([subscriptions.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/subscriptions.rs))
  looks at the token again once the stream is open.

### Who is calling

Read on 29 December 2026, at the same release. The runs of 23 December showed that whoever holds the two tokens an agent sends is
the agent, because nothing in that set-up asks who is calling. This is about what can ask.

- A listener with `tls: {spiffe: {}}` takes its own certificate from the SPIFFE Workload API and **always wants one from the
  caller**, which has to lead up to an authority of its own trust domain
  ([spiffe.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/control/spiffe.rs)). Any workload's will do:
  "Use the `source.spiffeId` CEL field for applying further restrictions."
- The certificate and the authorities are read again whenever SPIRE has new ones, for the connections made from then on (same
  file). Nothing has to be told or started again when SPIRE changes its key.
- `source.spiffeId` is the first `spiffe://` address in the certificate the connection was opened with
  ([tls.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/transport/tls.rs)).
- `jwtAuth` checks a token against the issuer's keys. It can be told to read it from any header, and with `preserveToken` leaves it
  there ([jwt.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/jwt.rs)). So it can check the agent's own token, and the exchange still finds it.
- Authentication runs before `authorization`, and both before the exchange
  ([httpproxy.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/proxy/httpproxy.rs)). A rule can
  therefore compare the caller with what the checked token says. One that is not met is a 403
  ([proxy/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/proxy/mod.rs)).
- Of the kinds of rules, one that denies is advised against: where its expression cannot be evaluated, it does not deny
  ([authorization.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/authorization.rs)).
- A certificate is looked at when a connection is opened. How long one may stay open is `maxConnectionDuration`, and by default there
  is no limit ([frontend.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/types/frontend.rs)). Each
  connection gets up to a tenth less than the limit, at random, so that they do not all end at once: 54 to 60 seconds where it says 60
  ([client/mod.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/client/mod.rs)). Resuming
  an earlier TLS session is switched off for SPIFFE, so that nobody comes back without showing a certificate.
- The access log has a field for the caller, `src.identity`
  ([log.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/telemetry/log.rs)). It is filled from the
  identity in Istio's format, which a SPIFFE listener does not look for, "never interpreted as an Istio identity" (tls.rs, above).
  So it stays empty here. A field of one's own can be added with `frontendPolicies.accessLog.add`.

**What this should mean**, written before the first run. Four ways to set the gateway up: `open`, which asks nobody and is what was
measured until now; `known`, which wants a certificate of SPIRE's; `matched`, which wants the one of the agent whose token came
with it; and `strict`, which is `matched` with connections limited to a minute and the caller in the log. "Not asked" is where the
question does not arise.

| | open | known | matched | strict |
|---|---|---|---|---|
| The agent gets through | yes | yes | yes | yes |
| It can tell that it is the gateway it talks to | no | yes | yes | yes |
| Nobody gets in without a certificate | no | yes | yes | yes |
| Nor with one they made themselves | not asked | yes | yes | yes |
| Another workload cannot use both tokens the agent sent | no | no | yes | yes |
| Nor with a copy of the agent's certificate and key | not asked | no | no | no |
| An expired certificate opens no connection | not asked | yes | yes | yes |
| An open connection ends with the certificate | not asked | no | no | no, but within a minute |
| SPIRE changes its key and the agent is not turned away | not asked | yes | yes | yes |
| The log names the caller | no | no | no | yes |

### Who is calling an MCP server

Read on 30 December 2026, at the same release. A gateway in front of an MCP server can ask for a certificate in the same way. There
are two places for the rule that compares the caller with the token, and they do not cover the same.

- **`mcpAuthorization`** has rules about tools, prompts, resources and tasks
  ([rbac.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/rbac.rs)). They are asked when a tool is
  called, and for each tool in a list, which leaves out what is not allowed
  ([handler.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/handler.rs)). They can use
  `source.spiffeId`, for the request they look at still has what is known about its connection.
- For `subscriptions/listen` they are asked about each resource somebody subscribes to, and about nothing else
  ([session.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/session.rs)). Who only wants to hear
  that the list of tools changed is asked for a valid token and no more.
- **`authorization`** is about the whole request. On a route with `mcpAuthentication` it runs after the token was checked and before
  MCP is looked at, and has the claims
  ([types/local.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/types/local.rs),
  [httpproxy.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/proxy/httpproxy.rs)).
- A call without a token gets its 401 and the address of the metadata before either rule is asked, and the metadata is served without
  one ([types/agent.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/types/agent.rs)).
- At the end of `maxConnectionDuration` a connection is not cut. It is asked to end when the answer under way is complete
  ([drain.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/core/src/drain.rs),
  [gateway.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/proxy/gateway.rs)). A stream is one answer
  that has no end.

**What this should mean**, written before the first run. The gateway checks the token, hands nothing on and asks as follows:
`open`, nobody, as measured on 24 December; `known`, any workload with a certificate of SPIRE's; `tools`, with the rule that compares
beside the ones about tools; and `route`, with that rule before MCP, and with connections limited to a minute.

| | open | known | tools | route |
|---|---|---|---|---|
| The agent lists the tools, calls one and hears of changes | yes | yes | yes | yes |
| Nobody gets in without a certificate | no | yes | yes | yes |
| An agent without a token is told where to get one | yes | yes | yes | yes |
| Another workload cannot call a tool with the agent's token | no | no | yes | yes |
| Nor find out which tools there are | no | no | yes | yes |
| Nor open a stream | no | no | no | yes |
| An open stream ends with the certificate it was opened with | not asked | no | no | no |

### What a rule about an MCP server reaches

Read on 31 December 2026, at the same release. An MCP server can offer more than tools: prompts, resources, and calls that go on as
tasks. `mcpAuthorization` is one list of rules for all of them.

- A rule sees one thing at a time, as `mcp.tool`, `mcp.prompt`, `mcp.resource` or `mcp.task`, each with a `name` and a `target`. The name
  of a resource is its URI, and the name of a task is its ID ([rbac.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/rbac.rs)).
- The rules are asked when a prompt is fetched, a resource read or subscribed to, and a task looked up, answered or cancelled
  ([session.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/session.rs)), and about each prompt and resource in a list
  ([handler.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/handler.rs)). What is refused is reported as unknown, whatever it is.
- Where there is a rule that allows, what none of them allows is refused. Where there are only rules that deny, everything else is let
  through. An expression that cannot be evaluated counts as not met, so a rule about `mcp.tool` says nothing about a resource
  ([authorization.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/authorization.rs)).
- A task's ID goes through the gateway as the server made it, where there is one server
  ([handler.rs](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/handler.rs)). The gateway keeps no record of who started which task, so a
  rule can compare the ID with the token and nothing else.

**What this should mean**, written before the first run. The agent may read and not write. The server has a tool, a prompt and a
resource for each of the two, and goes on with a call as a task where the client knows tasks. Four sets of rules: `tools`, the two rules
about tools used until now, each of which allows one; `deny`, a single rule that denies the tool that writes to whoever may not;
`kinds`, a rule for each tool, prompt and resource, and one for tasks; and `owner`, the same rules with the token handed on, so that the
server knows who is asking.

| | tools | deny | kinds | owner |
|---|---|---|---|---|
| The agent calls the tool for readers | yes | yes | yes | yes |
| It gets the prompt for readers | no | yes | yes | yes |
| It reads the resource for readers | no | yes | yes | yes |
| It gets the result of a call that went on as a task | no | yes | yes | yes |
| The tool for writers is refused | yes | yes | yes | yes |
| So is the prompt for writers | yes | no | yes | yes |
| So is the resource for writers | yes | no | yes | yes |
| Nor can the agent hear when that one changes | yes | no | yes | yes |
| No list names what it may not have | yes | no | yes | yes |
| Another user cannot get the result of the task | yes | no | no | yes |
| Nor cancel it | yes | no | no | yes |

`tools` keeps everybody from a task, the user who started it included.

## MCP

The current revision is [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28). It has no sessions: every
request stands alone and carries its own token.

- A server must check that a token was issued for it, must answer an invalid or expired one with a 401, and must not pass
  the token it received on to anything behind it
  ([authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
  [security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)).
  Whether a gateway that shares its audience with the server is such a server is not said.
- A token must not be in the address. The 401 names the metadata that names the issuer
  ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)).
- `Mcp-Method` and `Mcp-Name` repeat what the body says, for proxies. A server that reads the body must refuse a request in
  which they differ
  ([Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)).
- A `subscriptions/listen` stream stays open until the client, the server or the connection ends it
  ([subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)). What happens to
  it when the token it was opened with expires or is withdrawn is not mentioned.
- Nothing here binds a token to a key. Whoever copies one can use it.
- A server may show each caller a different list of [prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
  and [resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources), by what their token allows.
- A call that takes a while can go on as a task, in an extension of its own
  ([SEP-2663](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/seps/2663-tasks-extension.md)). A client says with
  each request that it knows tasks, the server decides, and the result is fetched later with `tasks/get` and the task's ID.
- The server has to check on each of those requests that the caller may have the task, and to make IDs nobody can guess (same document,
  under security). It says as well that a server is not always able to tell whose task it is, and that the ID is then all that
  protects it.

## SPIRE

Latest stable release: [v1.17.0](https://github.com/spiffe/spire/releases/tag/v1.17.0) (21 December 2026).

- The `sub` of a JWT-SVID must be the SPIFFE ID of the workload
  ([JWT-SVID, section 3.1](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#31-subject)). It says which
  agent is calling and has no place for the user.
- No token exchange endpoint: a code search of the repository finds neither `token-exchange` nor `may_act`.
- The [Delegated Identity API](https://github.com/spiffe/spire/blob/v1.16.0/doc/spire_agent.md#delegated-identity-api)
  is not on-behalf-of in this sense. It lets a trusted process fetch other workloads' identities, and its own
  documentation calls that impersonation.
- WIT-SVIDs (workload tokens bound to a key) exist and are off by default, under `experimental` (same document).

SPIRE therefore answers "which agent is this", and something else has to answer "for whom".

## Transaction Tokens

[draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
(21 August 2026) is an active OAuth working group draft, not an RFC.

- One token service per trust domain issues a short-lived signed token that keeps `txn`, `sub` and `aud` unchanged when
  it is replaced, and a replacement must not widen the scope (section 13.15).
- It requires the chain of workloads that asked for replacements to be kept, and says the mechanism is out of scope
  (section 13.15).
- It says plainly that such a token "is not resistant to replay attacks" (section 13.1) and relies on short lifetimes.

## Related work in progress

| Document | State on 22 December 2026 |
|---|---|
| [OAuth identity and authorization chaining across domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/) | published in December 2026 as [RFC 10092](https://datatracker.ietf.org/doc/rfc10092/) |
| [Identity assertion authorization grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) | OAuth working group draft 06 |
| [AI identity management system](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/) | WIMSE working group draft 01 |
| [Attenuating agent tokens](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/) | individual draft 02 |
| [Credential delegation](https://datatracker.ietf.org/doc/draft-sweeney-wimse-credential-delegation/) | individual draft 02, with a section on splicing chains |

## What this means for the benchmark

- The idea stands: the parts exist, they answer different questions, and no single one answers all five.
- The first run against stable Keycloak has to use one agent for a full pass and is expected to be refused at the
  second. That refusal is a result to record, not a reason to skip the case.
- Revoking a session, waiting for a token to expire and clearing a gateway cache are three different clocks. The
  revocation checks have to say which one they timed.

## What the runs said

[Three repeats](../results/README.md) against Keycloak 26.8.4, on the day this was read:

- As expected: the second agent is refused, a wider scope and another audience are granted by default, and no log leads
  from the call back to the user.
- Not drawn from the source beforehand: a delegated token goes on passing introspection after the user signs out, until
  it expires. The source has the reason. Every delegation gets a transient session of its own, with the comment "always
  create a transient session for delegation"
  ([TokenExchangeDelegationProvider.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/tokenexchange/TokenExchangeDelegationProvider.java)),
  so ending the user's session does not reach it.

And [the runs of 23 December](../results/README.md), after the source had been read again for each of them:

- As expected, every way of withdrawing a request: which of them reach the token in hand, which only stop new ones, and
  that a sign-out everywhere misses a delegated token issued in the same second. A plainly exchanged token of that second
  is stopped all the same, because it belongs to the session that ended.
- As expected, the downscoping policy: both checks that failed by default pass, and nothing else changes.
- As expected, agentgateway's cache: calls go on for 45 seconds after a sign-out, a 60-second token less the 15 seconds of
  margin, and stop at once without it.
- Overlooked in the first design of the checks: when an actor token does not belong to the agent named in the user's
  token, the caller of the gateway gets a 500 and not a 400. The first run could not tell that from an outage. The check
  now reads Keycloak's log to see that it was a refusal.

And [the runs of 24 December](../results/README.md), with an MCP server behind agentgateway:

- As expected, all of what the source says above: no token for the server unless one is put back, 60 seconds of leeway and
  the second it takes to notice, a denied tool reported as unknown, and a header that differs from the body refused.
- As expected from Keycloak, a stream whose server asks about the token ends when the token expires and not at the sign-out.
- Overlooked in the first design: the user's token names the tools its scope reaches and not only the agent. The first run
  tried it as a token for someone else, saw it accepted and called that a failure of the gateway. It was a failure of the
  question.

And [the runs of 26 December](../results/README.md), with agents that sign in as workloads:

- As expected, the whole table: what ends by itself, who is refused, that a copy works, that a deleted pod's credential works
  until it expires, and what Keycloak's log keeps. None of the eighteen checks came out differently.
- As expected, the limit of 300 seconds for a JWT-SVID, met with one that SPIRE still handed out.
- Not as expected, two answers of Keycloak's: the code for a wrong secret, above, and that a workload which names another client
  is told so. The stand-in in the tests had a vaguer refusal for both.

And [the runs of 27 December](../results/README.md), with agents that show a certificate:

- As expected, the whole table: with the subject SPIRE gives by default the other workload is let in as the planner, with a DNS
  name it is refused, and neither time does the log say whose certificate it was. The certificate alone is of no use.
- As expected, no second limit: a certificate of 15 minutes is taken after 320 seconds, where a JWT-SVID is not.
- Not as expected, the address in a DPoP proof. It was read as the server's own, from `KC_HOSTNAME`. What Keycloak compares is
  the address the request came to
  ([DPoPUtil.java](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/services/util/DPoPUtil.java)),
  so an agent that connects over TLS to one name has to put that one into its proof, whatever the issuer is called.

And [the runs of 28 December](../results/README.md), with SPIRE changing its key while the agent signs in:

- As expected, the whole table. Keycloak found the new key of a token by itself, took certificates under an authority above
  SPIRE's as before, and where SPIRE is its own authority refused the first certificate signed with the new key and all after it.
- As expected, neither the new name nor the new file helped until Keycloak was started again. Whether the name alone could have
  been left out was not tried.
- Corrected while the first of them was running, from the source and not from the run: how often SPIRE does this. It said once
  a day here, and it is every 12 hours.
- Both of what refuses a certificate look the same from outside, `certificate unknown` while the connection is made: one that has
  expired, and one whose authority Keycloak does not know. An agent cannot tell from it which it was.

And [the runs of 29 December](../results/README.md), with a gateway that asks who is calling:

- As expected, the whole table. A certificate is asked for and any workload's will do, one rule holds the caller to the token, and
  SPIRE's new key needs nothing done at the gateway or the agent.
- As expected, no limit to an open connection by default: it was good for calls for as long as the check looked, 120 seconds after
  its certificate had ended. With one of 60 seconds it was over 46.9 to 48 seconds after, having been opened 10 seconds before.
  That there is a spread was found in the source only afterwards: a connection gets up to a tenth less than the limit.
- Overlooked in the first design of the checks: what stands behind the gateway can end the caller's connection. The tool spoke
  HTTP/1.0, where a connection has one answer, and the first run saw every connection end in time and gave the certificate the
  credit. The check now says who ended it.

And [the runs of 30 December](../results/README.md), with such a gateway in front of an MCP server:

- As expected, the whole table, in the first run and in each repeat. The rule beside those about tools refuses another workload's call
  as an unknown tool and shows it an empty list, and lets it open a stream. Before MCP the same rule answers all three with a 403.
- As expected, a stream goes on after the certificate it was opened with, and is not ended by a limit of a minute to its
  connection: it still delivered 130 seconds after it was opened.

And [the runs of 31 December](../results/README.md), with four sets of rules for an MCP server that has more than tools:

- As expected, the whole table, in the first run and in each repeat.
- What a rule refuses is an `unknown resource` in every case, a tool, a prompt and a task too, with no word about which it was. That is
  [on purpose](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/mcp/mod.rs). Where the token was handed on it was the
  server that refused another user the task, and it said so in its own words.
- Overlooked in the earlier checks: a stream begins with a message that says it is open, and the checks took any message for a change.
  Asked again without counting it, the questions of 24 and 30 December had the same answers.
