# ekafleet Roadmap

> Prioritized gap analysis for reaching Kubernetes/HashiCorp-grade orchestration
> that is deeply Nix-native and SPIFFE-native, with optional OCI support.
>
> Every item below was re-verified against source. Pointers use `file:line` or
> `file` + symbol name. Line numbers drift, so the symbol is authoritative. Items
> are ranked by severity. Earlier editions of this file are in git history.

Severity legend: **P0** = blocks production / security hole · **P1** = ship-blocker
for the stated goal · **P2** = correctness/UX gap · **P3** = polish.

Status legend: **Done** = implemented, wired into the runtime, and tested ·
**Partial** = real code exists, but part of the item is missing or not wired end to end ·
**Open** = not implemented.

## Status at a glance

| Item | Status | One-line summary |
|------|--------|------------------|
| P0.1 gRPC auth bypass | Done | Peer-cert SPIFFE ID, header stripping, RBAC on every handler |
| P0.2 Plaintext CA / fleet keys | Done | `seal.rs` envelope + `Zeroizing` |
| P0.3 GC roots for closures | Done | Supervisor adds and removes indirect roots |
| P0.4 Multi-node Raft | Done | openraft over the encrypted store; leader-only control plane; `ekafleet raft` membership |
| P1.1 Event-driven reconcile | Done | Server-owned controller on the leader, configurable eviction, `apply --watch-flake` + push webhooks |
| P1.2 Workload attestation env var | Done | Cgroup-only attestation |
| P1.3 Node attestation is TOFU | **Partial** | Name-bound join tokens, optionally bound to the SSH host key; no TPM or cloud instance identity |
| P1.4 WireGuard keys / gossip | Done | SVID-signed adverts distributed over the control channel; gossip removed |
| P1.5 Non-NixOS support | Done | Example + unit file + `nix profile` fallback; `standalone-host` VM test without the module |
| P1.6 Generation retention | Done | `GenerationRetention` + module options; both bounds can be combined |
| P2.1 Promote/fail RPCs | Done | Pending-canary registry, real promote/fail |
| P2.2 Blue-green | Done | Green on other nodes, health gate, DNS + ingress switch, warm blue for `keepBlue` |
| P2.3 Migration failure handling | Done | Destination pre-flight, health gate with revert to the source, Raft-queued discard of left-over copies |
| P2.4 cgroup enforcement | Done | `to_cgroup_controls` → systemd directives |
| P2.5 Agent re-adopts units | Done | `adopt_existing_units` at agent startup |
| P2.6 Nix invocation flexibility | Done | `NixOptions` timeouts + `--option` passthrough + module options |
| P2.7 fleet.nix module system | Done | Typed module (`evalFleet`) documented; raw `#fleet` errors name the field path |
| P2.8 CLI context file | Done | `context set/use/delete`; one global `--server`; trimmed nix stderr |
| P2.9 REST TLS + pagination | Done | HTTPS by default (operator cert or SVID), module options; offset/limit + field filters and projection |
| P2.10 Intermediate CA | Done | 90-day intermediate signs all leaves |
| P2.11 Fleet self-upgrade | Done | `ekafleet upgrade`: signed closure, agents then servers, leader last after a handover; per-host gate + rollback |
| P3 polish | Done | See list |

---

## P0 — Security & correctness show-stoppers

### ~~P0.1 gRPC auth is bypassable via client-set metadata~~ (Done)

The gRPC interceptor (`src/server/api.rs`, around line 1957):
- Strips client-supplied `x-ekafleet-mtls` / `x-ekafleet-attest` headers at entry.
- Derives mTLS identity from the rustls-verified peer certificate chain via
  `req.peer_certs()` and extracts the SPIFFE ID from the leaf cert URI SAN.
- Maps SPIFFE ID paths to roles (`src/server/rbac.rs`): `/server/*` → Admin,
  `/agent/*` → Operator, others → Viewer.
- Every gRPC handler calls `require_permission()` before doing any work.
- Audit logs record the full SPIFFE URI for mTLS peers.

Tests: `tests/server_agent.rs` (`grpc_rejects_unauthenticated_client`,
`grpc_rejects_wrong_token`), unit tests in `src/server/rbac.rs`.

### ~~P0.2 CA private key and fleet master key stored in plaintext~~ (Done)

At-rest sealing in `src/server/seal.rs` (PBKDF2-HMAC-SHA256 + AES-256-GCM
envelope) encrypts the root and intermediate CA keys and the fleet master key
when `EKAFLEET_SEAL_PASSPHRASE` is set. In-memory key material is wrapped in
`zeroize::Zeroizing<T>`.

### ~~P0.3 Deployed service closures are not GC-rooted~~ (Done)

`src/agent/supervisor.rs`: `add_gc_root` (line 414) creates indirect roots at
`{data_dir}/gcroots/{service}` via `nix-store --add-root ... --realise`, and
`remove_gc_root` (line 447) removes them on teardown. `adopt_existing_units`
recovers state from those roots after an agent restart (see P2.5).

### ~~P0.4 No multi-node Raft consensus~~ (Done)

Fleet state writes commit through openraft (`src/raft/consensus.rs`), with the
AES-256-GCM encrypted store as its log and snapshot storage. Raft RPCs run between
servers over the gRPC mTLS listener (`src/server/raft_rpc.rs`). Only the leader
serves the control plane, and followers forward to it (`src/server/leadership.rs`).
Clusters form from `--peers` once a majority is reachable. `ekafleet raft` adds and
removes members (`src/server/membership.rs`). ACL and join tokens are replicated
through Raft, new servers receive shared keys in a sealed key bundle
(`src/server/keybundle.rs`), and a rotated fleet key is staged on a majority
before it is committed (`src/server/fleetkey.rs`). `tests/workflow_ha.rs` covers
3-server failover through the production server path.

---

## P1 — Foundational gaps for the stated goal

### ~~P1.1 Reconciliation is timer/`apply`-driven, not event-driven~~ (Done)

**Exists**: the leader runs a server-owned controller (`src/server/controller.rs`)
that reconciles the current config revision periodically and on every
`ReconcileTrigger`: agent disconnect, heartbeat-timeout eviction (after
`--node-eviction-timeout`, 300s by default), a service
newly reporting `ServiceFailed`, or a new revision from `apply`. `apply --follow`
only subscribes to its results. `apply --watch-flake` makes the leader re-lock
the flake on an interval and apply each new revision through the apply
pipeline (`src/server/flake_watch.rs`); `POST /v1/flake-watch/check` (Deploy
token, GitHub HMAC or GitLab token) or `ekafleet flake-watch check` triggers a
check at once.

### ~~P1.2 Workload attestation trusts a spoofable env var~~ (Done)

`src/spiffe/workload_attestor.rs` is cgroup-only. The service name comes from
`/proc/<pid>/cgroup` (`attest_from_cgroup_content`). `EKAFLEET_SERVICE` is still
set in units for the service's own use but is never trusted. There are unit tests
in the same file.

### P1.3 Node attestation is pure TOFU — **Partial**

**Exists**: `ekafleet token create --node <name>` registers a one-time join token
bound to a node name on the server. The agent exchanges it on the
`FleetBootstrap` service (`src/server/bootstrap.rs`, `src/agent/bootstrap.rs`)
for a node SVID, and its key never leaves the agent. Tokens are persisted,
replicated through Raft, rate-limited and replay-audited
(`src/attestation/join_token.rs`). `tests/workflow_join.rs` and the VM tests cover
the join.

A token can also be bound to the node's `ssh-ed25519` host key
(`token create --host-key`, `src/attestation/host_key.rs`). The agent signs its
node name and CSR with `/etc/ssh/ssh_host_ed25519_key`, and the server verifies
the signature before it consumes the token. A wrong or missing signature
leaves the token unused. The binding is replicated with the token. The
co-located module agent binds its token to the host key automatically. Tests:
unit tests in `host_key.rs` and `join_token.rs`,
`a_host_key_bound_token_joins_only_with_that_host_key` in
`tests/workflow_join.rs`, and the `server-agent` VM test.

**Remaining**:
- There is no hardware or cloud binding: no TPM quote and no cloud
  instance-identity document. Cloud VMs the actuator creates get unbound
  tokens, because their host keys are generated on first boot.
- Binding is opt-in per token. There is no server setting that requires it.

### ~~P1.4 WireGuard peer keys are not identity-bound; gossip is plaintext~~ (Done)

Agents sign their WireGuard adverts with their node SVID (`src/mesh/peers.rs`).
The server distributes signed peers over the mTLS control channel
(`src/server/mesh.rs`), and agents drop unsigned or forged adverts
(`src/mesh/advert.rs`). Departed nodes are removed from the mesh. The unused
gossip layer was removed in favour of the control channel. The `mesh` VM test
covers it.

### ~~P1.5 Non-NixOS-with-Nix support is claimed but does not exist~~ (Done)

- `examples/standalone-nonnixos/` (README, `fleet.nix`, `ekafleet-agent.service`)
  documents per-service systemd supervision on a foreign distro with no NixOS
  module.
- `set_system_profile` (`src/agent/activation.rs`) falls back to
  `nix profile install --profile` when `nix-env` is absent. It is unit-tested by
  `run_profile_set_reports_missing_binary_as_notfound` and
  `run_profile_set_reports_nonzero_exit_as_profile_failed`.
- The `standalone-host` VM test (`nix/tests/standalone-host.nix`) runs the agent on
  a host that does not import the ekafleet module:
  - ekafleet is installed with `nix profile install`.
  - The agent runs from the example's unit file, with tools from `/usr/local/bin`
    and no `nix-env`.
  - It joins, fetches a closure from the server's cache, runs the service, and
    keeps its identity across a restart.
  - The userland underneath is still NixOS. That was a deliberate choice: a pinned
    foreign-distro image would make CI slow and brittle.

### ~~P1.6 Old system generations accumulate unbounded~~ (Done)

**Exists** (commit e16375d), in `src/agent/activation.rs`:
- `GenerationRetention` defaults to keeping the last 10 generations.
- `GenerationRetention::from_env` reads `EKAFLEET_KEEP_GENERATIONS` /
  `EKAFLEET_KEEP_GENERATIONS_DAYS`.
- `activate_system` calls `prune_generations` after a successful activation. A
  pruning failure is non-fatal.
- `prune_generations` lists the `system-N-link` generations itself
  (`list_generations`), selects the ones outside *every* configured bound
  (`generations_to_delete`), and passes them to `nix-env --delete-generations`
  as explicit numbers. Combining both bounds works: a generation is removed only
  if it is outside the last-N window *and* older than the age cutoff, as the
  `keepGenerationsDays` option documents. (Previously both selectors were passed
  together, `nix-env` rejected them with `invalid generation number '10d'`, and
  pruning silently did nothing.) The current generation is never deleted.
- `nix profile wipe-history --older-than` is the fallback when `nix-env` is
  absent, used only for an age-only policy.

Wiring: `src/agent/handlers.rs:60`. NixOS module options
`services.ekafleet.agent.keepGenerations` / `keepGenerationsDays`
(`nix/module.nix:156,166`). Unit tests are in `activation.rs`, including the
argument construction and the combined-bound selection.

**Remaining**:
- On flakes-only hosts (no `nix-env`), a policy with a count bound is skipped
  with a warning, because `nix profile wipe-history` cannot express it.
- There is no VM test of pruning.

---

## P2 — Correctness & UX gaps

### ~~P2.1 `promote_deployment` / `fail_deployment` RPCs are stubs~~ (Done)

Implemented in commit 06ec91a:
- When a canary is healthy and `autoPromote = false`, `execute_canary` records a
  `PendingCanary` in `PendingCanaryStore` (`src/server/deployer.rs:44`), held on
  `FleetState`.
- `promote_deployment` (`src/server/api.rs:1557`) calls `deployer::promote_canary`
  (`deployer.rs:472`). If promotion fails, the entry is re-registered so the
  operator can retry or fail it.
- `fail_deployment` (`api.rs:1612`) calls `deployer::fail_canary` (`deployer.rs:540`)
  to roll the canary back.
- CLI: `ekafleet deployment promote|fail <service>` (`src/main.rs`).
- Unit tests in `deployer.rs`: `pending_store_insert_take_is_one_shot`, the
  `promote_*` tests, and `fail_canary_does_not_panic_without_previous_path`.

Follow-ups:
- Pending canaries are in memory only and are lost on server restart.
- `fail` only acts on a canary awaiting promotion, although the CLI help says
  "Fail a stuck deployment".
- There is no RPC-level or VM test.

### P2.2 Blue-green deployment — **Done**

`src/server/bluegreen.rs` keeps a per-service record in Raft (KV
`blue-green/<service>`): blue's configuration and nodes, and the cutover in
progress. When an applied configuration changes a `blue-green` service (anything
but its `scheduling`), the reconciler schedules a full green set with a
`name not_in <blue nodes>` constraint and runs both versions, each node with its
own spec. DNS and ingress leave the idle side out (`FleetState` hidden replicas,
filtered in `DnsInputs::gather`). The leader's `bluegreen::Driver` switches
traffic once every green replica has been healthy for `minHealthyTime`, keeps
blue running for `update.keepBlue` seconds (switching back on `autoRevert` if
green turns unhealthy), then records green as the deployment and retires blue.
Green missing `healthyDeadline` fails and stops, and blue keeps serving until the
configuration changes. `deployment promote` switches early or retires blue, and
`deployment fail` switches back. Between deployments a heavy `name in` affinity
keeps the service on its nodes. The first deployment is made in place.
Validation requires `type = "service"` and no volumes.

Tests: `blue_green_stages_green_on_other_nodes_then_switches_and_retires_blue`,
`a_failed_green_stops_and_blue_keeps_serving_until_the_config_changes`
(reconciler), the `bluegreen` unit tests, `blue_green_needs_a_service_without_volumes`.
Scheduler affinities now evaluate `in`/`not_in`, which they ignored before.

**Remaining**: no VM test of a cutover. While both versions run, the scheduler
does not count blue's resources on its nodes.

### ~~P2.3 Reschedule volume-migration failure handling is thin~~ (Done)

A reschedule is all-or-nothing (`summarize_migration_failure` in
`src/server/reconciler.rs`), and `src/server/moves.rs` guards each move:

- **Pre-flight**: before the source stops anything, each destination must be
  connected, schedulable, not draining, heartbeating, and have room for the
  declared volume sizes when it reports free disk.
- **Health gate + revert**: the service must pass `migrate.minHealthyTime` within
  `migrate.healthyDeadline` on its destinations. Otherwise it moves back to the
  source, which keeps its copy (`ExportVolumesCommand.keep_seconds`), and a
  `migration-revert/<service>` Raft KV record pins it there for 15 minutes.
- **Cleanup**: partial copies and the destinations of a revert are queued under
  `volume-discard/<service>/<node>` and deleted with `DiscardVolumesCommand`.
  Agents refuse while the service is assigned to them, and snapshots are kept.

Tests: `a_move_that_does_not_come_up_moves_back` and
`a_move_to_a_draining_node_does_not_start` (`reconciler.rs`) and the
`moves.rs` and agent unit tests. The `volumes` VM test drains a node and moves
real data.

### ~~P2.4 No cgroup resource enforcement~~ (Done)

`ResourceConfig::to_cgroup_controls` (`src/config/mod.rs:539`) is called while
building `ServiceSpec` (`src/server/reconciler.rs:528`). Full `DesiredState` is sent
before `DeployCommand`. The supervisor renders `CPUQuota`, `MemoryMax`, `CPUWeight`,
`MemoryHigh`, `IOWeight`, `TasksMax`, and `OOMPolicy` directives
(`src/agent/supervisor.rs`, around line 599).

### ~~P2.5 Agent does not re-adopt services on restart~~ (Done)

`Supervisor::adopt_existing_units` (`src/agent/supervisor.rs:67`) is called at agent
startup (`src/agent/mod.rs:140`). It scans the unit dir for `ekafleet-*.service`,
recovers the version key from the GC root (falling back to `ExecStart`), and queries
the live unit state. The next `DesiredState` can then tear down true orphans. Unit
tests: `adopt_existing_units_recovers_state_from_gc_root`,
`adopt_existing_units_falls_back_to_exec_start`,
`adopt_existing_units_ignores_foreign_and_missing_dir`. There is no VM test that
restarts the agent.

### ~~P2.6 Nix invocation is inflexible~~ (Done)

`NixOptions` (`src/server/nix.rs`) adds:
- configurable eval/build/copy timeouts (`EKAFLEET_NIX_{EVAL,BUILD,COPY}_TIMEOUT`),
- `--option name value` passthrough (`EKAFLEET_NIX_OPTIONS`), installed at server
  start (`src/server/mod.rs:65`).

The NixOS module exposes `services.ekafleet.server.nixEvalTimeout` /
`nixBuildTimeout` / `nixCopyTimeout` / `nixOptions` (`nix/module.nix:63-90,256`).
There are unit tests in `nix.rs`.

### ~~P2.7 No fleet.nix module system~~ (Done)

- `nix/lib/fleet-module.nix` is a NixOS-style typed options module mirroring
  `FleetConfig`, with `nix/lib/eval-fleet.nix` (`lib.evalModules`) as the eval
  helper. The flake exports `lib.fleetModule` / `lib.evalFleet`.
- `nix/tests/fleet-module.nix` evaluates every example through it and asserts
  that unknown fields and type mismatches are rejected. Rust test
  `module_shaped_json_deserializes` (`src/config/mod.rs`) keeps the serde and
  Nix schemas in lockstep.
- The book documents `evalFleet` (`docs-src/reference/fleet-config.md`,
  "Checking a configuration").
- A configuration that does not go through the module is still checked:
  `FleetConfig` rejects unknown fields, and `parse_fleet_json`
  (`src/server/nix.rs`) names the failing field by its path
  (``invalid fleet configuration at `services.web.scheduling.replica`: ...``)
  instead of a column in one-line JSON. Covered by a unit test and
  `tests/workflow_apply.rs` (`a_misspelt_field_is_named_by_its_path`).

Running the module on every `plan`/`apply` was considered and not done: pure
flake evaluation cannot import a module from outside the flake, so it would need
the module and nixpkgs `lib` shipped as a locked flake in the package.

Follow-up: there is no generated options reference.

### ~~P2.8 No CLI context/config file~~ (Done)

- `src/client_config.rs` keeps a kubeconfig-style JSON file of named contexts
  (`server`, `token`, `caCert`, `namespace`) with `currentContext`. It is found
  via `EKAFLEET_CONFIG`, `$XDG_CONFIG_HOME/ekafleet/config.json`, or
  `~/.config/ekafleet/config.json`, and written atomically with mode `0600`.
- Precedence, lowest to highest: built-in defaults, then the file, then
  `EKAFLEET_*` env vars, then the global flags `--context` / `--server` / `--token`
  / `--namespace` / `--ca-cert` (`src/main.rs`).
- `ekafleet context show|list|set|use|delete`. `set` merges only the fields
  given, takes `--token-file`, stores the CA path absolute, and `--use` makes the
  context current.
- `--server` is a single global flag. The per-subcommand `--server` defaults that
  used to shadow the context are gone.
- `nix eval` / `build` / `copy` failures report `nix_stderr` (`src/server/nix.rs`):
  from the first `error:` line, with long traces cut in the middle.

Tests: unit tests in `client_config.rs` and `server/nix.rs`; `tests/cli.rs`
(`contexts_are_set_used_and_deleted`, `context_set_takes_a_token_or_a_token_file`).

### ~~P2.9 REST/HTTP TLS and pagination~~ (Done)

**Exists**:
- HTTPS by default (`src/server/http_tls.rs`). The API presents an operator
  certificate (`--http-tls-cert`/`--http-tls-key`), reloaded when its files
  change and kept when a changed one fails to load, or else the server SVID,
  which verifies against the fleet CA under the name `ekafleet`.
  `--http-tls false` serves plain HTTP with a warning; `ekafleet dev` does so.
- NixOS module options `services.ekafleet.server.httpTls.{enable,certFile,keyFile}`,
  documented in the book (`architecture/communication.md`, Prometheus scraping in
  `operations/observability.md`).
- Tests: unit tests in `http_tls.rs` and `rest.rs`; `tests/workflow_state.rs`
  (SVID, plain HTTP, operator certificate, pagination through the binary); the
  `rest-api` VM test (plain HTTP refused, SVID name check, operator certificate
  renewed without a restart). The VM tests reach the API over verified HTTPS.
- Shared `ListQuery` on every list endpoint (`src/server/rest.rs`): field
  filters (`name=value`, dotted paths, any-of through arrays), `fields=`
  projection, and offset/limit paging capped at 1000, applied after the
  filters. Unit tests plus `list_endpoints_filter_page_and_project`
  (`tests/workflow_state.rs`).

### ~~P2.10 No intermediate CA~~ (Done)

`RootCa::initialize_with_intermediate` (`src/ca/root.rs:80`) mints or loads a 90-day,
path-length-0 intermediate that signs all leaves. It is re-minted when it has
fewer than 7 days of validity left, at boot and by an hourly check on a running
server (`spawn_intermediate_renewal`, `src/ca/persist.rs`). Its key is sealed at rest
(`src/server/mod.rs:77-133`). Tests are in `src/ca/root_tests.rs`.

Follow-ups:
- There is no revocation (CRL/OCSP).

### ~~P2.11 `ekafleet upgrade` only printed manual steps~~ (Done)

**Exists**:
- `ekafleet upgrade <store-path | flake-ref>` (`cmd_upgrade`,
  `src/commands.rs`; `handle_upgrade` and `Driver`, `src/server/upgrade.rs`).
  The leader realises the target, checks its `bin/ekafleet --version`, and
  serves it from the signed binary cache while the upgrade runs. Agent-only
  hosts go first in batches (`--max-parallel`), then follower servers' hosts
  one at a time, then the leader's host after `transfer` moved leadership to
  an upgraded follower (openraft has no transfer: the leader disables its
  election timer and asks the follower to stand, `RaftInternal.Elect`).
- Hosts (`Upgrader`, `src/agent/upgrade.rs`) verify the narinfo signature and
  NAR hash, arm a transient rollback timer (`ekafleet upgrade-guard`,
  `run_guard` in `src/upgrade/mod.rs`), add a generation to
  `/nix/var/nix/profiles/ekafleet` and restart their units. The server
  confirms a host once it reports the new binary (heartbeat `binary`, and
  `RaftStatus.binary` for its server); otherwise the host rolls back and the
  upgrade halts. The record is in the Raft KV store, so a new leader resumes
  it; `ekafleet upgrade status` and `--dry-run` read and plan it.
- The NixOS module runs every unit from the profile when it exists; the
  standalone example's unit always did.
- Tests: `src/server/upgrade/tests.rs` (plan ordering, gate, rollback,
  handover over an in-process Raft cluster), `src/agent/upgrade.rs`,
  `src/upgrade/mod.rs`; `tests/workflow_upgrade.rs`; the `fleet-upgrade` VM
  test (upgrade of three hosts, then a broken build rolled back and halted).

Follow-ups:
- Hosts disconnected when the upgrade is planned are skipped, not waited for.
- Agents from before this feature report no upgrade capability; the first
  move onto a build with `ekafleet upgrade` is a `nixos-rebuild`.

---

## P3 — Polish (Done)

- [x] OCI: keyless (Fulcio/Rekor) signature verification; custom registry CA
  bundle; fleet-wide (not per-service) image signature policy; per-layer pull
  timeouts. Per-layer timeouts come from the per-request deadline that
  `RegistryClient::with_timeout` (`src/agent/oci/registry.rs`) applies to every
  manifest, blob, and token fetch.
- [x] CLI: flag-name consistency (`--follow` vs `--watch`); add `ekafleet
  version`. `apply` now uses `--follow`, with `--watch` as a visible alias, matching
  `logs`/`events`.
- [x] Audit log records *which* token performed each action, via the non-secret
  `TokenIdentity` (`src/server/rbac.rs`) derived server-side from the verified
  bearer token.
- [x] `top` RPC populates service cpu/mem request fields from the
  `service_requests` map (`src/server/state.rs`).
- [x] Constant-time comparison for bearer tokens: the ACL token store is keyed
  by SHA-256 digest, so lookups compare fixed-length digest bytes, and the
  persisted `tokens.json` no longer stores raw secrets.

---

## Corrections to prior/agent-reported findings (do not re-file)

- **OCI parse panics** (`src/agent/oci/manifest.rs`) are inside `#[cfg(test)]`
  (from line 208), so they are not a runtime crash. Ignore.
- **"Volume migrations never execute"** is false; see P2.3. They run for reschedules.
- **`Completions` / shell completion** is already implemented (`Command::Completions`
  in `src/main.rs`, `cmd_completions` in `src/commands.rs`). Not a gap.
- **"P1.3/P1.5/P1.6/P2.1/P2.2/P2.5/P2.7/P2.8 are open"** (previous edition of this
  file) was stale. See the per-item status above. Several are only Partial.

---

## Suggested sequencing

1. ~~**P0.1**, **P0.2**, **P0.3**~~: done.
2. ~~**P0.4**, **P1.4**~~: done.
3. ~~**P1.1** configurable dead-node eviction and flake watching~~: done.
4. **P1.3**: hardware/instance attestation (TPM, cloud instance identity).
5. Remaining Partial P1/P2 items (~~P2.2 true blue-green~~, ~~P2.7
   default to `evalFleet`~~, ~~P2.8/P2.9 UX~~), then tests for each.
