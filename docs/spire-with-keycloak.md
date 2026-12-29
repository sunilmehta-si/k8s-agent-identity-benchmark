# Signing in to Keycloak with SPIRE's identities

What to set so that agents can sign in to Keycloak 26.8.4 with what SPIRE 1.16.0 gives them, and go on doing so. All of it is
what the scripts here do, and what happens without it was [measured](../README.md#how-an-agent-signs-in-to-keycloak).

## A token or a certificate

| | A JWT-SVID | An X509-SVID |
|---|---|---|
| Whoever sees what the agent sends can sign in with it | yes, until it expires | no |
| Whoever copies all there is in the pod can sign in with it | yes, until it expires | yes, until it expires |
| Keycloak's log says which workload signed in | yes | no |
| A change of SPIRE's key | needs nothing | needs an authority above SPIRE |
| In Keycloak 26.8.4 | a preview feature | supported |

With a token there is nothing more to it than an identity provider in the realm, with the address of SPIRE's public keys. The
rest of this page is about certificates, which have two traps, and neither shows on the first day.

## Give every agent a DNS name

Keycloak compares the subject of a certificate, and SPIRE gives all workloads the same one. With a DNS name in the registration
entry each gets its own, with that name in it:

```bash
spire-server entry create -spiffeID spiffe://aib.local/ns/aib/sa/planner -parentID spiffe://aib.local/node \
  -selector k8s:ns:aib -selector k8s:sa:planner -dns planner.aib.svc
```

Without it every workload SPIRE knows can sign in as every agent.

## Put an authority above SPIRE's

By itself SPIRE is its own authority, and is another one, with another name, every 12 hours. Keycloak then refuses the agents until
it is told the new one and started again. With an authority above, that one is all Keycloak knows, and it stays. In the
`plugins` of SPIRE's server configuration, before the first agent joins:

```hcl
UpstreamAuthority "disk" {
  plugin_data {
    cert_file_path = "/run/spire/above/tls.crt"
    key_file_path = "/run/spire/above/tls.key"
  }
}
```

The files hold a self-signed authority and its key. That key is worth more than SPIRE's own: whoever has it can be any agent. The
`disk` plugin is the simplest and the one tried here. SPIRE has others that leave the key where it is better kept.

## Tell Keycloak

| Setting of the server | Value |
|---|---|
| `KC_HTTPS_CLIENT_AUTH` | `request`, or `required` where nobody signs in without a certificate |
| `KC_TRUSTSTORE_PATHS` | a file with the certificate of the authority above |
| `KC_TRUSTSTORE_KUBERNETES_ENABLED` | `false`, or everybody the cluster's own authority signed for is trusted as well |

| Attribute of the agent's client | Value |
|---|---|
| `x509.subjectdn` | the subject, as `aib inspect` writes it |
| `x509.casubjectdn` | the subject of the authority above, not of SPIRE's |
| `x509.allow.regex.pattern.comparison` | `false` |

The authenticator of the client is `client-x509`. The file is read when Keycloak starts. The authority above ends one day as
well: make the next one early and under the same name, and have both in the file before SPIRE signs with it.

## See whether it is right

In the agent's pod, write the certificate to a file, and look at it with this project's `aib`:

```bash
spire-agent api fetch x509 -write /tmp
python3 -m agent_identity_bench inspect /tmp/svid.0.pem
```

It says so where the subject names nobody, and where the authority will have another name with its next key. Where it says
neither, both traps are out of the way. The directory then holds the key as well, so delete it.

## The same certificate at a gateway

Where the agents call their tools through agentgateway, it can ask them for the certificate too:
[what to set there](gateway-with-spire.md).
