# CLI Reference

## Global Options

| Option | Default | Description |
|--------|---------|-------------|
| `--output` / `-o` | `text` | Output format: `text` or `json` for machine-readable output |
| `--context` | current context | Context from the client config file (env `EKAFLEET_CONTEXT`) |
| `--server` | `127.0.0.1:7400` | Server gRPC address (env `EKAFLEET_SERVER`) |
| `--token` | — | Bearer token (env `EKAFLEET_TOKEN`) |
| `--ca-cert` | — | CA bundle for the server certificate (env `EKAFLEET_CA_CERT`) |
| `--namespace` | — | Namespace for namespaced commands (env `EKAFLEET_NAMESPACE`) |

Use `--output json` with any command for structured JSON output suitable for scripting and CI/CD pipelines.

Each setting comes from, lowest to highest: the built-in default, the current
context, the `EKAFLEET_*` environment variable, then the flag.

### `ekafleet context`

Named connection settings, kept in `$EKAFLEET_CONFIG`, else
`$XDG_CONFIG_HOME/ekafleet/config.json`, else `~/.config/ekafleet/config.json`.
The file is written with mode `0600` because it may hold tokens.

| Subcommand | Description |
|------------|-------------|
| `context show` | The settings in effect, after env vars and flags |
| `context list` | All contexts; `*` marks the current one |
| `context set <NAME> [--server X] [--token X \| --token-file F] [--ca-cert F] [--namespace X] [--use]` | Create a context, or update only the fields given. `--use` makes it current |
| `context use <NAME>` | Make a context current |
| `context delete <NAME>` | Remove a context |

```bash
ekafleet context set prod --server fleet.example.com:7400 \
  --ca-cert ./fleet-ca.pem --token-file ./prod-token --use
ekafleet status                      # uses prod
ekafleet --context staging status    # one-off
```

## Daemon Modes

ekafleet is a single binary with multiple subcommands. In production, the NixOS module deploys the process-isolated topology (separate `ca-signer`, `server`, `agent`, and `proxy` processes). For development and quick bootstrapping, convenience modes (`dev`, `server`, `agent`) embed everything in a single process.

### `ekafleet dev`

Start in single-process development mode. Runs server + agent without TLS, WireGuard, or multi-machine setup. Ideal for testing fleet configurations locally.

```
ekafleet dev [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--data-dir` | `/tmp/ekafleet-dev` | Data directory |
| `--http-listen` | `127.0.0.1:7402` | HTTP API listen address |
| `--listen` | `127.0.0.1:7400` | gRPC listen address |

A dev token (`dev-token`) is automatically generated and printed at startup.

### `ekafleet server`

Start in server mode (control plane). By default embeds the CA in-process; use `--ca-socket` to connect to an external `ca-signer` daemon for process isolation.

```
ekafleet server [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--data-dir` | `/var/lib/ekafleet` | Data directory for persistent state |
| `--node-id` | `1` | This server's Raft node id, unique among the servers (`EKAFLEET_NODE_ID`) |
| `--raft-addr` | | The gRPC `host:port` other servers and agents reach this server on (`EKAFLEET_RAFT_ADDR`); defaults to its `--peers` entry, else `--listen` with `0.0.0.0` replaced by the hostname |
| `--peers` | | The servers of a new HA cluster, this one included: `<id>=<host:port>,...` (`EKAFLEET_PEERS`); first boot only, see [High Availability](../operations/high-availability.md) |
| `--listen` | `0.0.0.0:7400` | gRPC listen address |
| `--http-listen` | `0.0.0.0:7402` | HTTP API listen address |
| `--federation-listen` | | Federation listener for peer clusters (`EKAFLEET_FEDERATION_LISTEN`); off unless set |
| `--http-tls` | `true` | Serve the HTTP API over HTTPS (`EKAFLEET_HTTP_TLS`). `false` serves plain HTTP, with bearer tokens in the clear |
| `--http-tls-cert` | — | Certificate chain (PEM) for the HTTP API instead of the server SVID, reloaded when it changes (`EKAFLEET_HTTP_TLS_CERT`); needs `--http-tls-key` |
| `--http-tls-key` | — | Private key (PEM) of `--http-tls-cert` (`EKAFLEET_HTTP_TLS_KEY`) |
| `--node-eviction-timeout` | `300` | Seconds without a heartbeat before a node is evicted and its services rescheduled (`EKAFLEET_NODE_EVICTION_TIMEOUT`); at least 30, same value on every server |
| `--flake-webhook-secret-file` | | Shared secret GitHub and GitLab push webhooks use with `POST /v1/flake-watch/check` (`EKAFLEET_FLAKE_WEBHOOK_SECRET_FILE`); see [Watching a Flake](../operations/deployments.md#watching-a-flake) |
| `--require-join-attestation` | `false` | Refuse join tokens bound to nothing: unbound tokens can be neither created nor redeemed (`EKAFLEET_REQUIRE_JOIN_ATTESTATION`); see [Requiring Attestation](../operations/spiffe.md#requiring-attestation) |
| `--aws-identity-certs` | bundled | PEM region certificates for AWS instance identity documents, replacing the bundled ones (`EKAFLEET_AWS_IDENTITY_CERTS`) |
| `--gcp-identity-jwks` | fetched from Google | JWKS for GCP instance identity tokens, instead of fetching Google's keys (`EKAFLEET_GCP_IDENTITY_JWKS`) |
| `--azure-identity-ca` | bundled | PEM roots and issuing CAs for Azure attested data, replacing the bundled ones (`EKAFLEET_AZURE_IDENTITY_CA`) |
| `--token` | | Initial admin bearer token (`EKAFLEET_TOKEN`); prefer `--token-file` |
| `--token-file` | | File holding the admin token (`EKAFLEET_TOKEN_FILE`); one of `--token`/`--token-file` is required |
| `--domain` | `fleet.internal` | SPIFFE trust domain for fleet identities |
| `--ca-socket` | | Path to CA signer Unix socket (uses external ca-signer daemon) |

### `ekafleet agent`

Start in agent mode (data plane). Embeds the Workload API and proxy in-process by default.

```
ekafleet agent [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--join` | *(required)* | Server address to join (host:port) |
| `--node-name` | hostname | Fleet node name; the SVID is `spiffe://<domain>/agent/<name>` |
| `--join-token` | | One-time join token (`EKAFLEET_JOIN_TOKEN`); prefer `--join-token-file` |
| `--join-token-file` | | File holding the join token (`EKAFLEET_JOIN_TOKEN_FILE`); a missing file is ignored once the node has an SVID |
| `--host-key-file` | `/etc/ssh/ssh_host_ed25519_key` | Host key that signs the join, for tokens bound with `token create --host-key` (`EKAFLEET_HOST_KEY_FILE`) |
| `--tpm-tcti` | tools' default | TCTI for `tpm2-tools`, for tokens bound with `token create --tpm-ek`, e.g. `device:/dev/tpmrm0` (`EKAFLEET_TPM_TCTI`) |
| `--token` / `--token-file` | | Bearer token; only accepted by `ekafleet dev` |
| `--data-dir` | `/var/lib/ekafleet` | Data directory for local state |
| `--ca-cert` | | Path to CA certificate PEM for TLS verification (required to join) |

With no valid node SVID in `--data-dir`, the agent generates a key, asks
`FleetBootstrap.Challenge` what the token is bound to, gathers the proofs
(host key signature, TPM credential activation, cloud identity document),
exchanges the token for a 24-hour node SVID via `FleetBootstrap.Attest`, and
then connects with mTLS. The SVID is renewed over the control stream at half-life
and reused across restarts.

### `ekafleet ca-signer`

Standalone CA signing daemon. Holds the CA private key in an isolated process with no network access, communicating only via a Unix socket. Used by the NixOS module for production deployments.

```
ekafleet ca-signer [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--data-dir` | `/var/lib/ekafleet-ca` | Data directory for CA key and certificate |
| `--domain` | `fleet.internal` | SPIFFE trust domain |
| `--socket` | `/run/ekafleet-ca/ca.sock` | Unix socket path for signing requests (mode 0660) |

### `ekafleet proxy`

Ingress proxy daemon. Serves the node's [ingress routes](../operations/proxy.md), with retries, backend ejection and circuit breaking. Runs unprivileged with only `CAP_NET_BIND_SERVICE`.

```
ekafleet proxy [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--listen` | `0.0.0.0:8080` | HTTP listen address for proxied traffic |
| `--trust-domain` | `fleet.internal` | SPIFFE trust domain for mTLS authorization |
| `--data-dir` | `/var/lib/ekafleet` | Data directory (for SVID material) |
| `--routes-file` | `/run/ekafleet/ingress-routes.json` | Ingress routes written by the agent; polled for changes |

## Deployment

### `ekafleet plan`

Evaluate a flake on the server and show what applying it would change, without changing anything.

```
ekafleet plan [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--flake` (alias `--config`) | `.` | Flake reference; the attribute defaults to `fleet`. Local paths are made absolute |

### `ekafleet apply`

Show the plan, ask for confirmation, then have the server lock and evaluate the flake and record the result as a new configuration revision in Raft. The server reconciles toward the current revision on its own: every 30 seconds, on fleet events (node join/leave, eviction, service failure) and after restarts, including running the cloud scaling actuator for pools with a cloud provider. The command returns after the first reconcile of the new revision and exits non-zero if it failed.

```
ekafleet apply [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--flake` (alias `--config`) | `.` | Flake reference evaluated by the server |
| `--auto-approve` | `false` | Skip the plan and confirmation prompt (required when stdin is not a terminal) |
| `--follow` (alias `--watch`) | `false` | Keep streaming later reconciles that change something or fail |
| `--watch-flake [INTERVAL]` | off (`5m` when given without a value) | Keep watching the flake: the leader re-locks it every INTERVAL (30s to 24h) and applies each new revision. Any other apply or rollback ends the watch |

### `ekafleet flake-watch`

Inspect or control the watch started by `apply --watch-flake` (see [Watching a Flake](../operations/deployments.md#watching-a-flake)).

| Subcommand | Description |
|------------|-------------|
| `show` | The watched flake, its interval, who started it, and the leader's last check (locked reference, error). Supports `--output json` |
| `stop` | Stop watching; the current revision stays applied (Deploy) |
| `check` | Check the flake now instead of at the next interval (Deploy) |

### `ekafleet history`

List the retained configuration revisions (the last 10), newest first: revision, age, who applied it, the locked flake reference, and which revision a rollback re-applied. `*` marks the current revision. Supports `--output json`.

### `ekafleet rollback`

Re-apply an earlier configuration revision (its whole evaluated configuration) as a new revision, then wait for its first reconcile.

```
ekafleet rollback [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--to` | previous revision | Revision to re-apply (see `ekafleet history`) |

To roll back a machine's operating system, use `ekafleet generation switch`.

## Operations

### `ekafleet status`

Fleet health overview. Displays all nodes with health status, pool membership, resources, node pool summaries, and all services with instance details.

```
ekafleet status
```

### `ekafleet drift`

Detect state divergence. Reports unhealthy nodes and services with unhealthy instances.

```
ekafleet drift
```

### `ekafleet capacity`

Resource utilization report. Shows aggregate available CPU, memory, and disk across all nodes, with per-pool breakdown when node pools are configured.

```
ekafleet capacity
```

### `ekafleet services`

Service placement listing. Shows every service instance with its state and health per node.

```
ekafleet services
```

### `ekafleet drain <machine>`

Drain a node — marks it unschedulable and reschedules services to other nodes.

```
ekafleet drain <MACHINE> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--deadline` | `0` | Deadline in seconds for drain to complete (0 = no deadline) |

Output lists the services drained from the node.

### `ekafleet scale <service> <count>`

Scale a service to a desired replica count. Displays previous and new instance counts.

```
ekafleet scale <SERVICE> <COUNT>
```

### `ekafleet rebalance`

Show the moves that would put stateful instances back on the nodes the scheduler prefers, or make them with `--apply`. Each move migrates the instance's volumes. Moves respect disruption budgets, and at most `--max-moves` instances move per run. See [Rebalancing](../operations/scaling.md#rebalancing).

```
ekafleet rebalance [--apply] [--max-moves 1] [--service <SERVICE>]...
```

### `ekafleet logs <service>`

Stream logs from service replicas. Replaces the old hint-only behavior with actual log streaming via gRPC.

```
ekafleet logs <SERVICE> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--follow` / `-f` | `false` | Stream logs continuously |
| `--tail` | `100` | Number of lines to show |
| `--node` | | Target a specific node |

### `ekafleet dispatch`

Dispatch a parameterized batch job with arguments.

```
ekafleet dispatch <SERVICE> [PARAMS...] [OPTIONS]
```

Parameters are passed as `KEY=VALUE` pairs and injected as `DISPATCH_<KEY>` environment variables.

| Option | Default | Description |
|--------|---------|-------------|

### `ekafleet upgrade`

Orchestrate a rolling upgrade of ekafleet across the fleet. Takes a pre-upgrade snapshot, queries fleet status, and prints step-by-step instructions.

```
ekafleet upgrade <STORE_PATH> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|

### `ekafleet ssh <machine>`

SSH to a fleet machine. Queries fleet status for the machine's address and opens an SSH session.

```
ekafleet ssh <MACHINE>
```

## Disaster Recovery

### `ekafleet snapshot`

Take a Raft state snapshot for backup and disaster recovery.

```
ekafleet snapshot [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--output` | `ekafleet-snapshot.bin` | Path to save the snapshot |

### `ekafleet restore`

Restore Raft state from a previously saved snapshot.

```
ekafleet restore <INPUT> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|

## High Availability

See [High Availability](../operations/high-availability.md).

### `ekafleet raft`

```
ekafleet raft status      # any server answers
ekafleet raft add <ID> <HOST:PORT>   # learner first, then voter
ekafleet raft remove <ID>
```

`add` and `remove` need the `admin` role. Start a new server with `--node-id <ID>` and the cluster's key bundle before adding it.

### `ekafleet keys`

```
ekafleet keys export --passphrase-file <FILE> --out <FILE> [--data-dir ...] [--ca-dir ...] [--domain ...]
ekafleet keys import --bundle <FILE> --passphrase-file <FILE> [--data-dir ...] [--scope all|server|ca] [--domain ...]
```

`export` seals the keys every server of a cluster shares (fleet key, binary cache key, root CA, JWT-SVID key) under a passphrase of at least 12 characters. `import` installs them before a new server's first start; `--scope server` and `--scope ca` split them between a server and its `ekafleet ca-signer`.

### `ekafleet validate`

Validate fleet configuration offline without connecting to a server. Runs `nix eval` and checks for consistency errors.

```
ekafleet validate [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--config` | `fleet.nix` | Path to fleet configuration |

### `ekafleet events`

Query fleet events with filtering.

```
ekafleet events [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--category` | | Filter by category (deployment, scaling, health, drain, etc.) |
| `--service` | | Filter by service name |
| `--node` | | Filter by node ID |
| `--limit` | `50` | Maximum events to show |

### `ekafleet exec`

Execute a command in a running service's context (systemd-run scope with cgroup inheritance).

```
ekafleet exec <SERVICE> [OPTIONS] -- <COMMAND...>
```

| Option | Default | Description |
|--------|---------|-------------|
| `--node` | | Target a specific node |
| `--timeout` | `30` | Execution timeout in seconds |

### `ekafleet node`

Node management subcommands.

| Subcommand | Description |
|------------|-------------|
| `node list` | List all nodes with health, pool, scheduling status |
| `node status <NODE>` | Detailed node info (resources, services, heartbeat) |
| `node cordon <NODE>` | Mark node as unschedulable |
| `node uncordon <NODE>` | Mark node as schedulable |

### `ekafleet top`

Real-time resource usage.

| Subcommand | Description |
|------------|-------------|
| `top nodes` | CPU/memory usage per node with utilization percentages |
| `top services` | Resource requests per service with instance counts |

### `ekafleet deployment`

Deployment management subcommands.

| Subcommand | Description |
|------------|-------------|
| `deployment list [--service X]` | List recent deployments |
| `deployment status <SERVICE>` | Deployment history for a service |
| `deployment promote <SERVICE>` | Promote a canary deployment to full rollout; for blue-green, switch to a healthy green now or retire a warm blue |
| `deployment fail <SERVICE>` | Mark deployment as failed (triggers rollback); for blue-green, switch traffic back to blue and stop green |

### `ekafleet acl`

ACL token management.

| Subcommand | Description |
|------------|-------------|
| `acl token create --role <ROLE>` | Create a token (admin, operator, viewer) |
| `acl token revoke <TOKEN>` | Revoke a token |
| `acl token list` | List registered tokens |

### `ekafleet secret`

Manage static secret values. Values are read from stdin (or `--file`), never from the command line, and are never printed.

```
ekafleet secret set <SERVICE> <NAME> [--file PATH]   # store a new version
ekafleet secret list [SERVICE]                      # names, versions, declared or not
ekafleet secret delete <SERVICE> <NAME>             # delete, with earlier versions
ekafleet secret versions <SERVICE> <NAME>           # current and kept earlier versions
ekafleet secret rollback <SERVICE> <NAME> <VERSION> # restore an earlier version
ekafleet secret leases [SERVICE]                    # dynamic secrets' database users
ekafleet secret revoke <SERVICE> <NAME>             # drop a dynamic user, issue a new one
```

Dynamic secrets (database credentials from a secret engine) are issued and renewed by the server; `set`, `delete` and `rollback` refuse them.

Fleet-level secrets (such as event webhook signing keys) use the reserved service name `_fleet`.

### `ekafleet transit`

Encrypt and decrypt with keys held by the server (see [Secrets](../operations/secrets.md#transit-encryption)). Plaintext is read from stdin (or `--file`).

```
ekafleet transit key create <NAME>          # in --namespace (or the token's, or "default")
ekafleet transit key rotate <NAME>          # add a version
ekafleet transit key list                   # names, namespaces, latest versions
ekafleet transit key delete <NAME> --yes    # values encrypted with it are lost
ekafleet transit encrypt <KEY> [--file PATH] [--cert PEM --key-file PEM]
ekafleet transit decrypt <KEY> [--file PATH] [--cert PEM --key-file PEM]
```

`--cert`/`--key-file` present a client certificate, such as a service SVID, over mTLS (needs `--ca-cert`).

### `ekafleet service`

Service introspection (systemd-specific).

| Subcommand | Description |
|------------|-------------|
| `service inspect <SERVICE>` | Show systemd unit file, cgroup accounting, resource usage |

### `ekafleet closure`

Nix store closure analysis (runs locally, no server needed).

| Subcommand | Description |
|------------|-------------|
| `closure diff <A> <B>` | Diff two store paths (package changes) |
| `closure deps <PATH>` | Show dependency list (add `--tree` for tree view) |
| `closure size <PATH>` | Calculate total closure size |

### `ekafleet generation`

NixOS generation management.

| Subcommand | Description |
|------------|-------------|
| `generation list <MACHINE>` | List NixOS generations |
| `generation switch <MACHINE> <GEN>` | Activate + set boot default |
| `generation boot <MACHINE> <GEN>` | Set boot default only |
| `generation test <MACHINE> <GEN>` | Activate in current session (reverts on reboot) |
| `generation diff <MACHINE> <A> <B>` | Diff two generations |

### `ekafleet system`

System-wide fleet operations.

| Subcommand | Description |
|------------|-------------|
| `system gc [--dry-run]` | Nix store garbage collection across fleet |
| `system reboot [--pool X] [--max-parallel N]` | Coordinated rolling reboot |
| `system rebuild <MACHINE> [--all]` | Trigger NixOS rebuild |

## Shell Completions

### `ekafleet completions`

Generate shell completions for your shell. Supports `bash`, `zsh`, `fish`, `elvish`, and `powershell`.

```bash
# Bash
ekafleet completions bash > /etc/bash_completion.d/ekafleet

# Zsh
ekafleet completions zsh > ~/.zfunc/_ekafleet

# Fish
ekafleet completions fish > ~/.config/fish/completions/ekafleet.fish
```

## Authentication & RBAC

ekafleet uses role-based access control (RBAC). Each bearer token maps to a role that determines what operations are permitted.

### Roles

| Role | Permissions |
|------|-------------|
| `admin` | Full access: deploy, drain, scale, manage tokens, read everything |
| `operator` | Operational access: deploy, drain, scale, agent connections, read everything |
| `viewer` | Read-only: status, services, capacity, logs, drift, events |

The token passed at server startup (`--token` or `--token-file`) is registered as an `admin` token. Additional tokens with specific roles can be registered via the token store.

### `ekafleet token create`

Generate a token (256-bit, hex-encoded) and print it to stdout.

```
ekafleet token create [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--type` | `server` | `server`: a random admin bearer token, generated locally. `agent`: a join token created by the server |
| `--node` | | Node name the join token is bound to (required with `--type agent`) |
| `--ttl` | `1h` | Join token lifetime (`30m`, `12h`, `7d`; max `7d`) |
| `--host-key` | | Bind the join token to the node's `ssh-ed25519` host key (a `.pub` file or the key itself); the agent must sign with it |
| `--tpm-ek` | | Bind the join token to a TPM endorsement key: a `TPM2B_PUBLIC` file (`tpm2_createek -u`), a PEM public key, an EK certificate, or a pin (`sha256:<hex>`); the node must activate a credential sealed to it |
| `--cloud` | | Bind the join token to a cloud instance: `aws`, `gcp` or `azure`; needs `--cloud-instance`. The node must present its signed instance identity document |
| `--cloud-instance` | | The EC2 instance id, GCE numeric instance id, or Azure vmId |
| `--cloud-account` | | Also bind the AWS account, GCP project id or Azure subscription id |
| `--cloud-region` | | Also bind the region (AWS, GCP) |
| `--cloud-zone` | | Also bind the availability zone (AWS) or zone (GCP) |

Join tokens need the `admin` role, can be used once, and only by an agent
joining under the bound name. The server stores only their SHA-256 hashes.
Bindings can be combined; the node must prove each of them. A server started
with `--require-join-attestation` refuses to create a join token without
one. See [Node Attestation](../operations/spiffe.md#node-attestation).

### REST API Authentication

All `/v1/` REST endpoints require a bearer token:

```bash
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/status
```

The token is validated against the RBAC token store. `GET` requests need the `Read` permission (viewer, operator, admin); every other method (KV writes and deletes, alert silences) needs `Deploy` (operator, admin) and otherwise returns `403`.

## REST API

All endpoints are served on the HTTP listen address (default `0.0.0.0:7402`). All `/v1/` endpoints require a bearer token (see [REST API Authentication](#rest-api-authentication)).

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check (no auth required) |
| `GET /v1/status` | Fleet status |
| `GET /v1/services` | Service listing |
| `GET /v1/capacity` | Resource utilization |
| `GET /v1/events` | Fleet event timeline |
| `GET /v1/deployments` | Deployment history |
| `GET /v1/deployments/:service` | Per-service deployment history |
| `GET /v1/cloud/instances` | Cloud-provisioned VM instances |
| `GET /v1/watch` | SSE event stream |
| `GET /v1/query` | Metric query (params: `metric`, `service`, `node`) |
| `GET /v1/kv/:key` | Read a key from the KV store |
| `PUT /v1/kv/:key` | Write a key to the KV store |
| `DELETE /v1/kv/:key` | Delete a key from the KV store |
| `GET /v1/kv?prefix=...` | List keys by prefix |
| `GET /v1/metrics/services/:name` | Service-level metrics for HPA |
| `GET /v1/alerts/silences` | List alert silences |
| `POST /v1/alerts/silences` | Create an alert silence |
| `DELETE /v1/alerts/silences/:id` | Remove an alert silence |
| `POST /v1/flake-watch/check` | Check the watched flake now: a Deploy bearer token, or a GitHub/GitLab push webhook signed with `--flake-webhook-secret-file`. `202` when a check starts, `409` when nothing is watched |
| `GET /metrics` | Prometheus exposition format |
| `GET /ui/` | Web dashboard (embedded SPA) |

### Filtering and Paging Lists

The list endpoints (`/v1/services`, the `pools` of `/v1/capacity`,
`/v1/events`, `/v1/deployments`, `/v1/deployments/:service`, `/v1/alerts`,
`/v1/alerts/silences` and `/v1/cloud/instances`) take the same query
parameters:

| Parameter | Description |
|-----------|-------------|
| `<field>=<value>` | Keep items whose field equals the value. Dotted names reach into objects (`labels.alertname=HighCpu`); through arrays an item matches when any element does (`instances.node_id=web-1`). Several filters must all match |
| `fields=a,b` | Return only these fields of each item |
| `offset`, `limit` | The window of matching items to return; `limit` defaults to 50 for events and deployments, 1000 otherwise, and is capped at 1000 |

```sh
curl -H "Authorization: Bearer $TOKEN" \
  'https://server:7402/v1/services?instances.node_id=web-1&fields=name,healthy_count'
curl -H "Authorization: Bearer $TOKEN" \
  'https://server:7402/v1/events?service=api&level=error&limit=20'
```

A non-numeric `offset` or `limit` is refused with `400`.
