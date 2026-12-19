# NixOS Module

ekafleet provides a NixOS module at `nix/module.nix` for declarative deployment on EkaOS and NixOS machines.

The module always deploys the **process-isolated topology**: security-sensitive subsystems (CA signer, proxy) run as separate systemd services with maximum hardening. There is no toggle for monolithic mode — the NixOS module is the production deployment path.

## Server Node

Enable `services.ekafleet.server` to deploy the control plane. This creates two systemd services:

- **ekafleet-ca-signer** — holds the CA private key in an isolated process with `PrivateNetwork=true`, no capabilities, and restricted syscalls
- **ekafleet-server** — the control plane (Raft, scheduler, API), connecting to the CA signer via Unix socket

```nix
{ inputs, ... }:
{
  imports = [ inputs.ekaos-fleet.nixosModules.default ];

  services.ekafleet.server = {
    enable = true;
    tokenFile = "/run/keys/ekafleet-admin-token"; # e.g. from sops-nix/agenix
    domain = "fleet.internal";
    peers = [ "10.0.0.2:7400" "10.0.0.3:7400" ];
  };
}
```

### Server Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enable` | bool | `false` | Enable the control plane |
| `tokenFile` | string | *(required)* | File holding the initial admin bearer token; delivered via `LoadCredential` (may be root-only, never in the Nix store or argv) |
| `dataDir` | path | `/var/lib/ekafleet-server` | Control-plane state directory (must be under `/var/lib/`) |
| `sealPassphraseFile` | null or string | `null` | Passphrase file that seals key material at rest, delivered to both units via `LoadCredential` (may be root-only) |
| `raftAddr` | null or string | `null` | The gRPC `host:port` other servers and agents reach this server on (default: its `peers` entry, else `grpcListen` with the hostname for `0.0.0.0`) |
| `nodeId` | positive int | `1` | This server's Raft node id, unique among the servers |
| `peers` | attrs of string | `{}` | The servers of a new HA cluster by node id, this one included (`{ "1" = "10.0.0.1:7400"; ... }`); first boot only |
| `keyBundleFile` | null or string | `null` | Sealed bundle from `ekafleet keys export`, imported before each start of the server and CA signer; set on every server added to a cluster |
| `keyBundlePassphraseFile` | null or string | `null` | Passphrase of the key bundle; required with `keyBundleFile` (both via `LoadCredential`) |
| `grpcListen` | string | `0.0.0.0:7400` | gRPC listen address |
| `httpListen` | string | `0.0.0.0:7402` | HTTP API listen address |
| `federationListen` | null or string | `null` | Federation listener for peer clusters, e.g. `0.0.0.0:7404` |
| `httpTls.enable` | bool | `true` | Serve the HTTP API over HTTPS |
| `httpTls.certFile` | path or null | `null` | Certificate chain (PEM) for the HTTP API instead of the server SVID; read in place, reloaded when it changes, readable by `ekafleet` |
| `httpTls.keyFile` | path or null | `null` | Private key (PEM) of `httpTls.certFile` |
| `nodeEvictionTimeout` | int (30–86400) | `300` | Seconds without a heartbeat before a node is evicted and its services rescheduled |
| `flakeWebhookSecretFile` | null or path | `null` | Shared secret for GitHub/GitLab push webhooks to `POST /v1/flake-watch/check` (via `LoadCredential`) |
| `domain` | string | `fleet.internal` | SPIFFE trust domain |
| `caSocketPath` | string | `/run/ekafleet-ca/ca.sock` | Unix socket for CA signer (group `ekafleet-ca`, mode 0660) |
| `oidc.issuer` | null or string | `null` | OpenID Connect issuer URL (`https://`); enables single sign-on with `ekafleet login` |
| `oidc.clientId` | null or string | `null` | Public OAuth client `ekafleet login` signs in as (device grant and/or code flow with PKCE); required with `oidc.issuer` |
| `oidc.audiences` | list of string | `[]` | Audiences an ID token may be for; empty means the client ID |
| `oidc.scopes` | list of string | `[]` | Scopes `ekafleet login` asks for; empty means `openid profile email` |
| `oidc.tokenTtl` | string | `"8h"` | Lifetime of the ACL token a login mints (1m to 7d) |
| `oidc.caCertFile` | null or path | `null` | Extra CA certificates (PEM) to trust for the identity provider, via `LoadCredential` |
| `oidc.roleMappings` | list of `{ claim, value, role, namespace }` | `[]` | Claim to role rules, first match wins; `role` is `admin`, `operator` or `viewer`, `namespace = null` is fleet-wide. At least one is required with `oidc.issuer` |

### Single Sign-On

With `oidc.issuer` set, operators sign in with `ekafleet login` instead of
sharing bearer tokens. The server verifies each ID token against the
provider's published keys and mints a short-lived ACL token from the first
matching rule:

```nix
services.ekafleet.server.oidc = {
  issuer = "https://idp.example.org/realms/fleet";
  clientId = "ekafleet";
  scopes = [ "openid" "email" "groups" ];
  tokenTtl = "8h";
  roleMappings = [
    { claim = "groups"; value = "fleet-admins"; role = "admin"; }
    { claim = "groups"; value = "team-a"; role = "operator"; namespace = "team-a"; }
  ];
};
```

A login no rule matches is refused. See
[Single sign-on](cli.md#single-sign-on-oidc) for the flows and the checks
the server makes.

The two server units run as separate static users with disjoint state:

| Unit | User | State | Notes |
|------|------|-------|-------|
| `ekafleet-ca-signer` | `ekafleet-ca` | `/var/lib/ekafleet-ca` (0700) | Holds the CA keys; no network |
| `ekafleet-server` | `ekafleet` (+ group `ekafleet-ca`) | `dataDir` (0700) | Reaches the CA only via `caSocketPath` |

The agent runs as root and owns `/var/lib/ekafleet` and `/run/ekafleet`, so a combined server+agent node never shares key material between users.

## Agent Node

Enable `services.ekafleet.agent` to deploy the data plane. This creates two systemd services:

- **ekafleet-agent** — the data plane (systemd unit management, WireGuard, nftables, secrets), runs as root. It also serves the SPIFFE Workload API at `/run/ekafleet/workload-api.sock`; the socket is world-connectable and every call is attested from the caller's `SO_PEERCRED` PID and systemd cgroup.
- **ekafleet-proxy** — service mesh proxy, unprivileged with only `CAP_NET_BIND_SERVICE`

```nix
{ inputs, ... }:
{
  imports = [ inputs.ekaos-fleet.nixosModules.default ];

  services.ekafleet.agent = {
    enable = true;
    serverAddr = "10.0.0.1:7400";
    caCert = "/etc/ekafleet/ca.pem";
    joinTokenFile = "/run/keys/ekafleet-join-token";
  };
}
```

The join token comes from `ekafleet token create --type agent --node <nodeName>`
(one-time, bound to the name, default TTL 1h, max 7d). On first start the agent
exchanges it for a 24-hour node SVID stored in `dataDir` and connects with mTLS
from then on, renewing the SVID over the control stream at half-life. The token
file may be deleted after the first successful start; a node offline for more
than 24 hours needs a new token.

### Agent Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enable` | bool | `false` | Enable the data plane |
| `serverAddr` | string | *(required)* | Server address to join |
| `nodeName` | string | `networking.hostName` | Fleet node name; the `<name>` in `spiffe://<domain>/agent/<name>` |
| `joinTokenFile` | null or string | `null` | One-time join token file, used only while the agent has no valid node SVID (requires `caCert`) |
| `hostKeyFile` | string | `/etc/ssh/ssh_host_ed25519_key` | Host key that signs the join, for tokens bound with `token create --host-key` |
| `dataDir` | path | `/var/lib/ekafleet` | Data directory for persistent state |
| `domain` | string | `fleet.internal` | SPIFFE trust domain |
| `caCert` | path or null | `null` | CA certificate PEM for TLS verification |
| `proxyListen` | string | `0.0.0.0:8080` | Ingress proxy listen address |
| `proxyOpenFirewall` | bool | `false` | Open the ingress proxy's port in the firewall (for nodes serving `ingress` routes) |
| `mesh.trustInterface` | bool | `true` | Trust `wg-fleet` in the firewall, so nodes reach each other's service ports over the mesh |

## Combined Node (Server + Agent)

A server that also runs workloads enables both:

```nix
services.ekafleet.server = {
  enable = true;
  tokenFile = "/run/keys/ekafleet-admin-token";
};
services.ekafleet.agent = {
  enable = true;
  serverAddr = "127.0.0.1:7400";
  caCert = "/var/lib/ekafleet-ca/ca-cert.pem";
  joinTokenFile = "/run/keys/ekafleet-join-token";
};
```

This creates all five systemd services on the same machine.

## Systemd Services

### Server-Side

| Service | User | Hardening |
|---------|------|-----------|
| `ekafleet-ca-signer` | DynamicUser | `PrivateNetwork`, no capabilities, `MemoryDenyWriteExecute`, `IPAddressDeny=any` |
| `ekafleet-server` | DynamicUser | `ProtectSystem=strict`, `MemoryDenyWriteExecute`, `NoNewPrivileges` |

### Agent-Side

| Service | User | Hardening |
|---------|------|-----------|
| `ekafleet-agent` | root | `ProtectHome`, `PrivateTmp` (needs root for systemd, WireGuard, nftables) |
| `ekafleet-proxy` | DynamicUser | `CAP_NET_BIND_SERVICE` only, `ProtectSystem=strict`, `NoNewPrivileges` |

## Integration with Flakes

```nix
{
  inputs.ekaos-fleet.url = "github:your-org/ekaos-fleet";

  outputs = { self, nixpkgs, ekaos-fleet, ... }: {
    nixosConfigurations.server-1 = nixpkgs.lib.nixosSystem {
      modules = [
        ekaos-fleet.nixosModules.default
        {
          services.ekafleet.server = {
            enable = true;
            tokenFile = "/run/secrets/ekafleet-admin-token";
          };
        }
      ];
    };

    nixosConfigurations.app-1 = nixpkgs.lib.nixosSystem {
      modules = [
        ekaos-fleet.nixosModules.default
        {
          services.ekafleet.agent = {
            enable = true;
            serverAddr = "server-1.fleet.internal:7400";
            caCert = ./fleet-ca.pem;
            joinTokenFile = "/run/secrets/ekafleet-join-token";
          };
        }
      ];
    };
  };
}
```
