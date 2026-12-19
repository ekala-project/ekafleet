# SPIFFE & Workload Identity

ekafleet implements the SPIFFE (Secure Production Identity Framework For Everyone) model as a first-class citizen. Every service and node receives an X.509-SVID that cryptographically proves its identity. Workloads can consume identities via the standard SPIFFE Workload API or filesystem.

## SPIFFE IDs

Each entity gets a SPIFFE identity within the fleet's trust domain:

| Entity | SPIFFE ID Format |
|--------|-----------------|
| Service | `spiffe://<domain>/service/<service-name>` |
| Agent node | `spiffe://<domain>/agent/<node-id>` |
| Server | `spiffe://<domain>/server/<server-id>` |

The trust domain defaults to `fleet.internal` and is configurable via `--domain` on the server.

## Certificate Lifecycle

### Proper CSR Flow

The agent generates its own ECDSA P-256 keypair and sends a PKCS#10 Certificate Signing Request to the server. The private key never leaves the agent:

```text
Agent generates keypair + PKCS#10 CSR
    |
Agent sends CertificateRequest (with real CSR)
    |
Server validates: is this service assigned to this node?
    |
Server signs the CSR (using the public key from CSR)
    |
Server returns CertificateResponse (cert PEM only, no private key)
    |
Agent pairs cert with its local private key
    |
Agent installs SVID to filesystem
    |
Background renewal checks every 60s (renews 5min before expiry)
```

### SVID File Layout

Each service gets its identity material at a well-known path:

```text
/var/lib/ekafleet/spiffe/<service-name>/
  svid.pem        -- leaf certificate (PEM)
  svid-key.pem    -- private key (PEM, mode 0400)
  bundle.pem      -- CA trust bundle (PEM)
```

This layout is compatible with:
- Envoy SDS (file-based)
- go-spiffe / rust-spiffe libraries
- Any application that reads PEM cert/key files

### Certificate Properties

| Property | Value |
|----------|-------|
| Key type | ECDSA (P-256) |
| Default TTL | 1 hour |
| SAN | `spiffe://<domain>/service/<name>` |
| Extended Key Usage | ServerAuth, ClientAuth |
| Key Usage | DigitalSignature |

## SPIFFE Workload API

The agent exposes the standard SPIFFE Workload API over a Unix domain socket at `/run/ekafleet/workload-api.sock`. It is wire-compatible with the upstream API definition (no proto package, DER-encoded certificates and PKCS#8 keys, bundles keyed by trust domain ID, mandatory `workload.spiffe.io: true` header), so workloads use standard SPIFFE libraries without any ekafleet-specific code.

### Supported RPCs

| RPC | Status |
|-----|--------|
| `FetchX509SVID` | Implemented (streaming) |
| `FetchX509Bundles` | Implemented (streaming) |
| `FetchJWTSVID` | Implemented (signed by the server, cached by the agent) |
| `ValidateJWTSVID` | Implemented (validated locally against the JWT bundle) |
| `FetchJWTBundles` | Implemented (streaming) |

### Workload Attestation

The Workload API identifies callers via Unix socket peer credentials:

1. Extract the caller's PID from `SO_PEERCRED` (never from request metadata)
2. Map PID to systemd cgroup (`/proc/<pid>/cgroup`) to find `ekafleet-<name>.service`
3. Return the SVID for the identified service; callers outside an ekafleet service cgroup are refused with `PermissionDenied`

There is deliberately no environment-variable fallback: a process's environment is under its own control, its cgroup is not.

This works identically for OCI container services because containers run inside the `ekafleet-<name>.service` cgroup via `systemd-nspawn --keep-unit`. The SPIFFE socket is bind-mounted into the container, and `SO_PEERCRED` reports the host-namespace PID.

### Using the Workload API

The `SPIFFE_ENDPOINT_SOCKET` environment variable is automatically set in all managed service unit files:

```
SPIFFE_ENDPOINT_SOCKET=unix:///run/ekafleet/workload-api.sock
```

#### Go (go-spiffe)

```go
import "github.com/spiffe/go-spiffe/v2/workloadapi"

ctx := context.Background()
source, err := workloadapi.NewX509Source(ctx)
if err != nil {
    log.Fatal(err)
}
defer source.Close()

svid, err := source.GetX509SVID()
// svid.ID = spiffe://fleet.internal/service/my-app
```

#### Rust (rust-spiffe)

```rust
use spiffe::WorkloadApiClient;

let mut client = WorkloadApiClient::default().await?;
let svids = client.fetch_x509_svid().await?;
```

## JWT-SVID

In addition to X.509-SVIDs, ekafleet issues JWT-SVIDs for token-based authentication, e.g. towards HTTP APIs or cloud providers that accept OIDC-style tokens.

### Issuance

1. A workload calls `FetchJWTSVID` with one or more audiences. The agent attests it exactly as for X.509 (`SO_PEERCRED` → cgroup → service). If the request names a `spiffe_id`, it must be the caller's own.
2. The agent forwards a `JwtSvidRequest` over its control stream. The server signs only for services currently assigned to that (mTLS-authenticated) node, and at most 100 tokens per node at once, refilling at 10 per second. Beyond that the workload gets an error and should retry.
3. The token is signed with **ES256** by the CA signer, which holds the signing key next to the X.509 CA keys (`jwt-signing-key.pk8`, sealed at rest like them).
4. The agent caches each token per (service, audience set) and fetches a fresh one once half its lifetime has passed.

Claims:
- `sub` — SPIFFE ID (e.g., `spiffe://fleet.internal/service/my-app`)
- `aud` — requested audience(s), 1–8 entries
- `iat` — issued at (Unix timestamp)
- `exp` — expiration (5 minute TTL; bearer tokens cannot be revoked)

The JOSE header carries `alg: ES256` and a `kid`, the RFC 7638 thumbprint of the signing key.

### Validation and JWT Bundles

The server pushes the trust domain's JWT bundle (a JWKS document) to every agent with the X.509 trust bundle.

- `ValidateJWTSVID` verifies a token locally on the agent: ES256 only (`none`, HMAC and other algorithms are rejected), the `kid` must name a key in the bundle, and `exp`, `aud` and the trust domain of `sub` are checked. The response carries the token's claims.
- `FetchJWTBundles` streams the JWKS keyed by trust domain ID.
- Relying parties outside the fleet fetch the same document, unauthenticated, from the server's REST API at `/.well-known/jwks.json`.

### Filesystem Access

Workloads can also read SVIDs directly from the filesystem:

```nix
services.my-app = {
  environment = {
    TLS_CERT = "/var/lib/ekafleet/spiffe/my-app/svid.pem";
    TLS_KEY = "/var/lib/ekafleet/spiffe/my-app/svid-key.pem";
    TLS_CA = "/var/lib/ekafleet/spiffe/my-app/bundle.pem";
  };
};
```

## Node Attestation

Agents bootstrap their identity using SPIFFE-style node attestation, replacing static bearer tokens.

### Join Token Attestation

The simplest attestation method. An admin generates a one-time join token, and the agent presents it during bootstrap:

```bash
# Admin asks the server for a token bound to the node name (default TTL 1h, max 7d)
ekafleet token create --type agent --node web-1 --ttl 1h
# Output: a0b1c2d3e4f5...

# Agent uses the token to bootstrap (one-time use)
ekafleet agent --join server:7400 --node-name web-1 \
  --join-token-file /etc/ekafleet/join-token --ca-cert /path/to/ca.pem
```

After successful attestation:
1. The token is consumed and cannot be replayed (the server keeps only SHA-256 hashes)
2. The agent receives a 24-hour node SVID (`spiffe://<domain>/agent/<node-name>`) for a key it generated itself
3. The node SVID is persisted to disk (key mode 0400)
4. All subsequent connections use mTLS with the node SVID, which is renewed over the control stream at half-life

A token bound to a different name is refused without being consumed, as are
malformed CSRs; if the CA fails to sign, the token is released for a retry.
Failed attempts are rate-limited per source address.

### Binding a Token to the Host Key

A join token alone works on any machine that holds it. To make it work only
on the intended host, bind it to that host's `ssh-ed25519` host key:

```bash
# The key from the host itself, or from a trusted inventory
ekafleet token create --type agent --node web-1 \
  --host-key /path/to/web-1/ssh_host_ed25519_key.pub
# or inline: --host-key "ssh-ed25519 AAAAC3Nza..."  (an ssh-keyscan line also works)
```

When joining, the agent signs its node name and CSR with
`/etc/ssh/ssh_host_ed25519_key` (`--host-key-file`, module option
`hostKeyFile`). The server checks the signature against the bound key before
it consumes the token. A missing signature, or one from a different key, is
refused and the token is left unused. Because the signature also covers the
CSR, an intercepted signature cannot certify any other key.

Only unencrypted OpenSSH ed25519 keys are read, which is what `sshd`
generates. Where the server and agent run on one host, the module binds the
local agent's token to the host key automatically.

Check the key out of band, the same way you would before trusting an SSH host
key. `ssh-keyscan` over an untrusted network proves nothing.

### Binding a Token to a TPM

On a machine with a TPM 2.0, bind the token to the TPM's endorsement key
(EK). Only that TPM can then redeem it:

```bash
# On the node (or from a trusted inventory): the EK from the TCG default RSA template
tpm2_createek -c ek.ctx -G rsa -u ek.pub
# or as PEM: tpm2_createek -c ek.ctx -G rsa -u ek.pem -f pem

ekafleet token create --type agent --node web-1 --tpm-ek ek.pub
# also accepted: a PEM public key, the EK certificate (PEM or DER),
# or the pin itself: --tpm-ek sha256:<64 hex digits>
```

The server stores the EK's pin (SHA-256 of its public key). When joining,
the agent creates the EK and an attestation key (AK) under it with
`tpm2-tools` and sends both public areas. The server checks the EK against
the pin and seals a random secret to it for the AK's name (TPM2
`MakeCredential`, done in Rust). The agent recovers the secret with
`tpm2_activatecredential`, which the TPM performs only if it holds both
keys. A different EK is refused before anything is sealed, and a wrong
secret is refused; neither consumes the token.

The agent runs the tools as subprocesses in a private temporary directory
that is removed afterwards. Set the TCTI with `--tpm-tcti` (module option
`tpmTcti`, e.g. `device:/dev/tpmrm0`); by default the tools pick the access
broker or the kernel resource manager. The NixOS module puts `tpm2-tools`
on the agent's path.

The pin is the binding: the EK certificate chain to the TPM vendor is not
verified. Take the EK (or its certificate) from the machine through a
channel you trust, as for a host key.

### Cloud Instance Identity

A token can be bound to a cloud instance. The node then proves it is that
instance with the identity document its cloud's metadata service signs:

| Provider | Document | Replay defense |
|----------|----------|----------------|
| AWS | IMDSv2 `instance-identity/rsa2048`: PKCS #7, signed by the region's RSA-2048 key | Bound instance id, single-use token; actuator tokens also require a launch after the token was made |
| GCP | Instance identity token (`format=full`): RS256 JWT signed by Google | Audience `https://<domain>/ekafleet/join/<challenge>`, issued within the last 10 minutes |
| Azure | IMDS attested data: PKCS #7 signed by a `metadata.azure.com` certificate | The challenge's nonce, issued within the last 10 minutes |

The server checks the signature against the provider's trust roots and the
claims against the binding (instance id, and the account, region and zone
when bound) before the token is spent. Instances the
[actuator](cloud-providers.md#agent-bootstrap) creates get such tokens
automatically. To bind one by hand:

```bash
ekafleet token create --type agent --node web-1 \
  --cloud aws --cloud-instance i-0abc123 --cloud-account 123456789012 \
  --cloud-region us-east-1 --cloud-zone us-east-1a
# GCP: --cloud gcp --cloud-instance <numeric id> --cloud-account <project id> --cloud-zone us-central1-a
# Azure: --cloud azure --cloud-instance <vmId> --cloud-account <subscription id>
```

The agent needs nothing more: the server's join challenge names the
provider, and the agent fetches the document from the metadata service. GCP
identity tokens need a service account on the VM (the default compute
service account will do).

Trust roots:

- **AWS**: the RSA-2048 region certificates from AWS's documentation are
  bundled. `--aws-identity-certs` (module option
  `cloudIdentity.awsCertsFile`) replaces them, e.g. for regions added after
  a release, GovCloud or China.
- **GCP**: Google's keys are fetched from
  `https://www.googleapis.com/oauth2/v3/certs` and cached for an hour.
  `--gcp-identity-jwks` (`cloudIdentity.gcpJwksFile`) uses a fixed JWKS
  instead.
- **Azure**: the DigiCert and Microsoft roots and Azure's issuing CAs are
  bundled; an issuing CA that is not bundled is fetched from the
  certificate's AIA URL, only from Microsoft and DigiCert hosts, and must
  still chain to a bundled root. `--azure-identity-ca`
  (`cloudIdentity.azureCaFile`) replaces the bundle.

### Requiring Attestation

By default a join token may be bound to nothing. Start the server with
`--require-join-attestation` (module option `requireJoinAttestation`) to
require that every join proves a host key, TPM or cloud instance:

- creating an unbound join token fails;
- a token that is unbound (one created before the setting was turned on,
  for example) is refused, left unused and audited;
- a failed proof is refused the same way, as always.

The co-located agent's token stays bound to the host key; with the setting
on, the module generates the host key if the host has none. Give every
server of a cluster the same setting.

### Attestation Flow

```text
Admin:     ekafleet token create --type agent --node web-1 [--host-key | --tpm-ek | --cloud]
Agent:     boots, calls FleetBootstrap.Challenge (TLS, no client cert) with token + name
Server:    checks the token; answers with what it is bound to (host key, TPM, cloud provider)
           plus a nonce and audience, or a TPM credential sealed to the bound EK
Agent:     signs with its host key, activates the TPM credential, fetches its cloud identity document
Agent:     calls FleetBootstrap.Attest with token + name + CSR + the proofs
Server:    validates the CSR, the name binding and every bound proof, then consumes the token
Server:    issues a 24h node SVID signed by fleet CA
Agent:     receives node SVID, persists to disk
Agent:     connects via mTLS using node SVID (no bearer token needed)
```

A challenge is valid for two minutes, can be used once, and belongs to one
token and node name. Failed challenges and attestations count toward the
per-source rate limit and are recorded in the audit log.

## mTLS Agent-Server Communication

After attestation, agents authenticate to the server using mutual TLS:

- **Agent presents**: Node SVID as client certificate
- **Server presents**: Server SVID (`spiffe://<domain>/server/<server-id>`)
- **Both verify**: Against the fleet CA trust bundle

The server SVID is short-lived like every other SVID, and the server renews
it two thirds of the way through its lifetime. The gRPC and HTTPS listeners
pick up the renewed certificate on new connections without a restart.

The CLI connects with server-authenticated TLS and a bearer token (no client
certificate). Agents must use a node SVID; bearer-token agents are only
accepted by `ekafleet dev`.

## Trust Bundle

The CA certificate (trust bundle) is distributed to all agents on connection. When the CA rotates, the new bundle is pushed and propagated to all service directories.

Applications use `bundle.pem` to verify peer certificates during mTLS handshakes.

## Authorization (allowedCallers / allowedTargets)

Service identity contracts define who can talk to whom:

```nix
services.api-server = {
  identity = {
    allowedCallers = [ "web-frontend" "api-gateway" ];
    allowedTargets = [ "postgres" "redis" ];
  };
};
```

The `SpiffeAuthorizer` enforces these policies:
- Extracts the caller's SPIFFE ID from the peer certificate
- Checks it against the target service's `allowedCallers` list
- Denies by default if no policy is defined

### Enforcement Layers

| Layer | Mechanism | Level |
|-------|-----------|-------|
| Network | nftables rules | L3/L4 (IP + port) |
| Transport | mTLS certificate validation | L4 (TLS) |
| Application | SPIFFE ID authorization | L7 (identity) |

## Workload Attestation (Certificate Issuance)

Before issuing a certificate, the server validates:

1. **Node assignment** -- The requesting agent must be assigned the service
2. **Service name format** -- Alphanumeric, dashes, dots, underscores (max 253 chars)
3. **CSR validity** -- PKCS#10 signature verified (proves requester holds private key)
4. **Nix store path** -- If provided, must be a valid `/nix/store/` path

## Automatic Renewal

A background task on each agent checks every 60 seconds for SVIDs within 5 minutes of expiry. Expiring SVIDs are automatically re-requested from the server with a fresh CSR and keypair.

Services experience zero downtime during renewal -- the new certificate is written atomically and the old one remains valid until expiry. Connected Workload API clients receive the new SVID via their streaming connection.

## Configurable Trust Domain

The trust domain is configurable via the `--domain` flag on the server (default: `fleet.internal`). The domain flows to all components:

```bash
ekafleet server --domain my-org.internal --token-file /etc/ekafleet/admin-token
```

Agents receive the authoritative trust domain from the server's `TrustBundleUpdate` message.

## Trust Domain Federation

Clusters with their own CAs and trust domains can federate. Each cluster then trusts the other's SVIDs and can discover the services the other exports. No CA is shared, and no keys leave a cluster.

### 1. Name the peers

Each side lists the other in its fleet configuration, with the peer's root CA certificate. A cluster's root CA is its CA signer's `ca-cert.pem` (by default `/var/lib/ekafleet-ca/ca-cert.pem`).

```nix
# In cluster "west" (domain west.internal)
federation = {
  exportServices = [ "api" ];            # default-namespace services peers may discover
  peers.east = {
    endpoint = "east-server.example.com:7404";
    trustDomain = "east.internal";
    caCert = builtins.readFile ./east-ca.pem;
  };
};
```

### 2. Enable the federation listener

Each server runs a federation listener (`--federation-listen`, or `services.ekafleet.server.federationListen` in the NixOS module). It must be reachable from the peer's servers.

### How syncing works

Every 30 seconds, each server fetches every peer's federation document over mutual TLS. Both sides check each other:

| Side | It presents | It is accepted only if |
|------|-------------|------------------------|
| Peer's server | Its certificate | The certificate chains to the configured `caCert` and has a `spiffe://<peer trust domain>/server/*` ID |
| This server | Its own server SVID | The peer listed this trust domain, with a CA it chains to |

The trust domain of the client certificate selects which CA it is checked against. A CA that claims another peer's trust domain is therefore refused. So are agent and workload SVIDs.

The document carries:

- the peer's X.509 and JWT bundles;
- for each exported service, the WireGuard underlay address of every node serving a healthy replica, along with the declared ports.

### What clusters get from a peer

**Trust bundles.** Agents receive every peer's bundles along with the local one. The Workload API serves them, keyed by `spiffe://<trust domain>`, in:

- `FetchX509SVID` (`federated_bundles`);
- `FetchX509Bundles`;
- `FetchJWTBundles`.

Workloads using a SPIFFE library can then verify SVIDs from both trust domains.

**Services.** Exported services resolve as `<svc>.<peer>.federation.<domain>`; see [DNS](dns.md#federated-services). Clients connect to the serving nodes' underlay addresses, so the service's ports must be reachable from the other cluster.

**Peer events.** An unreachable peer is recorded as a `federation.peer.unreachable` event, and `federation.peer.synced` marks its recovery.

**Outages.** If a peer has not answered for 5 minutes, its services leave DNS. Its last bundles stay trusted for as long as the peer remains in the configuration.

### Not covered

- `ValidateJWTSVID` validates only local JWT-SVIDs.
- The mesh proxy does not accept SVIDs from federated trust domains.

## PKI for Arbitrary Domains

In addition to SPIFFE SVIDs, the CA can issue TLS certificates for arbitrary domain names (e.g., public-facing HTTPS endpoints):

- Specify the domain name and optional Subject Alternative Names (SANs)
- The certificate is signed by the fleet CA with a configurable TTL
- Useful for services that need HTTPS certificates for public domain names, not just SPIFFE identity

## Secret Key Bootstrapping

The fleet encryption key (AES-256-GCM, 32 bytes) is automatically generated and persisted by the server. When agents connect, the key is distributed over the mTLS-encrypted channel via a `FleetKeyUpdate` message. The agent uses this key for decrypting secrets received from the server.
