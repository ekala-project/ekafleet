# Deployments

ekafleet orchestrates deployments with dependency ordering, health gates, and automatic rollback. All deployment strategies work identically for both native Nix services and OCI container services.

## Deployment Flow

1. **Evaluate** — `nix eval` produces the desired fleet state
2. **Schedule** — Placement engine assigns services to machines
3. **Order** — Services are sorted into dependency tiers (data → app → web)
4. **Deploy** — Each tier is deployed according to its update strategy
5. **Verify** — Health checks gate progression between batches

## Watching a Flake

`ekafleet apply --watch-flake [INTERVAL]` applies the flake and then keeps
watching it: the leader re-locks the flake every INTERVAL (5 minutes by
default; 30 seconds to 24 hours), bypassing Nix's cache of remote flakes, and
applies each new locked revision through the same steps as `apply`
(evaluation, validation, admission, image pinning, closure builds, audit).
Revisions it records are applied by `flake-watch (<who started the watch>)`.

```sh
ekafleet apply --flake github:example/fleet --auto-approve --watch-flake 2m
ekafleet flake-watch show     # flake, interval, last check and any error
ekafleet flake-watch check    # check now
ekafleet flake-watch stop     # stop; the current revision stays applied
```

The watch is stored in Raft with the revision, so it survives restarts and
failover. It never overrides an operator: any other `apply`, a `rollback`, or
`flake-watch stop` ends it, and a revision already building when the watch
ends or changes is discarded. A commit that fails to evaluate, validate, or
pass admission is reported (`config.watch.failed` event, `flake-watch show`)
and not retried until the flake moves again; the fleet keeps the last good
revision.

### Applying on Push

Instead of waiting for the interval, a CI job or a git forge webhook can ask
for a check with `POST /v1/flake-watch/check`, authenticated by one of:

- a Deploy bearer token (`Authorization: Bearer <token>`), e.g. from CI after
  a merge;
- a GitHub webhook whose secret matches `--flake-webhook-secret-file`
  (`X-Hub-Signature-256`, an HMAC-SHA256 of the body);
- a GitLab webhook whose secret token matches it (`X-Gitlab-Token`).

```nix
services.ekafleet.server.flakeWebhookSecretFile = "/run/secrets/flake-webhook";
```

Point the forge's push webhook at `https://<server>:7402/v1/flake-watch/check`.
Only the leader serves it; followers answer `503` with the leader in the
`x-ekafleet-leader` header, so give the webhook an address that reaches the
leader (for example a load balancer that health-checks it). The request only
triggers a check: the leader still locks the flake itself, so a webhook can't
choose what gets applied.

## Update Strategies

A rollout starts when an applied configuration changes a service's version
(its `command`) and the service already has a deployed version. The first
deployment of a service, with nothing to roll back to, is made in place on
every node. Rolling and canary rollouts are recorded in Raft (see
[Rollouts in Progress](#rollouts-in-progress)).

### Rolling

Updates instances in batches of `maxParallel`. Each batch is recorded, sent the new version, and must pass the health gate before the next batch begins. Nodes not yet updated keep running the last good version.

```nix
update = {
  strategy = "rolling";
  maxParallel = 1;
  minHealthyTime = 10;
  healthyDeadline = 300;
  autoRevert = true;
};
```

### Canary

Deploys to `canary` instances first (at least one). Once they pass the health gate, the rollout waits for `ekafleet deployment promote <service>`; the canaries run the new version and every other instance the last good one. A promoted canary updates the remaining instances in batches of `maxParallel`, as a rolling deployment does.

```nix
update = {
  strategy = "canary";
  canary = 1;
  minHealthyTime = 30;
  autoRevert = true;
};
```

A canary awaiting promotion survives server restarts and leader changes:
the new leader still holds it, and `deployment promote` and `deployment
fail` work there.

### Blue-Green

Starts a full set of the new version (green) on nodes the running version (blue) does not use, while blue keeps serving. Traffic moves only once green is healthy, and blue stays warm for a while so a switch back is instant.

1. **Staging.** Green is placed with every replica on a node blue does not use. DNS and ingress keep answering with blue only. If the fleet has too few other nodes for a full green set, blue keeps serving and the cutover is retried each reconcile.
2. **Switch.** Once every green replica has been running, and healthy if it is probed, for `minHealthyTime`, DNS and ingress switch to green. Blue keeps running idle.
3. **Retire.** After `keepBlue` seconds blue stops, and green becomes the service's version.

If green is not healthy within `healthyDeadline` of being staged, the cutover fails. Green stops and blue keeps serving, and nothing is retried until the service's configuration changes again (including back to blue's). With `autoRevert`, a green that turns unhealthy during the `keepBlue` window switches traffic back to blue.

Only a change to the service itself starts a cutover. Changing its `scheduling` (replicas, constraints) moves replicas as usual. Between deployments a blue-green service stays on its nodes and moves only when one can no longer run it. The first deployment, which has no blue to keep, is made in place.

```nix
update = {
  strategy = "blue-green";
  minHealthyTime = 10;
  healthyDeadline = 300;
  keepBlue = 300;   # seconds blue stays warm after the switch (default: 300)
  autoRevert = true;
};
```

Blue-green needs `type = "service"` and no volumes, because green starts on other nodes. Each node runs only one version of a service, so the fleet needs room for two full sets of replicas during a cutover.

`ekafleet deployment promote <service>` switches to a healthy green now, or retires a warm blue now. `ekafleet deployment fail <service>` switches traffic back to blue and stops green. Each step is recorded as a `deploy.bluegreen.staged`, `.switched`, `.failed` or `.retired` event.

### Auto-promote

Canary deployments can auto-promote when the canaries are healthy, without waiting for `deployment promote`:

```nix
update = {
  strategy = "canary";
  canary = 1;
  autoPromote = true;
  autoRevert = true;
};
```

## Health Gates

Between deployment batches, ekafleet waits for:

1. **minHealthyTime** — Instances must run the new version, healthy, for at least this duration
2. **healthyDeadline** — Maximum time to wait for a batch to become healthy
3. **progressDeadline** — How long each phase of a rollout may take (optional): from its start to the canaries' promotion, and from the promotion to the end. A phase that runs past it fails as a batch missing `healthyDeadline` does. Time spent awaiting promotion does not count.

An instance passes when its node reports it running the new version and, if
the service declares a health check, healthy. Without a health check a
running instance passes.

Health check modes (`update.healthCheck`; parsed, but not applied yet: the
gate behaves as above whatever the mode):
- `checks` (default) — Health check endpoints must pass
- `taskStates` — Only requires the process to be running
- `manual` — Operator marks healthy via API

If the deadline expires before instances are healthy, the rollout fails and
stops; the instances already updated keep the new version. With `autoRevert =
true`, they are rolled back to the last good version instead. Either way the
version is not tried again until the service's configuration changes.

## Rollouts in Progress

Each rolling or canary rollout is a Raft record: the version and the one it
replaces, the nodes already updated, and its phase. The leader carries it on,
and a new leader (or a restarted server) picks it up where it stopped,
checking the updated nodes again first. The desired state each node is sent
follows the record, so an updated node keeps the new version and the others
the last good one.

| Status | Meaning |
|--------|---------|
| `in_progress` | Updating batches (a canary: its canaries) |
| `awaiting_promotion` | Canaries healthy; waiting for `deployment promote` |
| `promoting` | Promoted; updating the remaining batches |
| `failed` | Missed its deadline without `autoRevert`; updated nodes keep the new version |
| `rolled_back` | Failed by an operator, or missed its deadline with `autoRevert`; every node runs the last good version |
| `succeeded` | The service's current deployment |
| `superseded` | An earlier deployment |

`ekafleet deployment status <service>` and `ekafleet deployment list` show
rollouts in progress and stopped, blue-green cutovers (`staging`, `switched`,
`failed`), then each service's deployment history, newest first.

`ekafleet deployment fail <service>` stops a rolling or canary rollout in any
phase, even mid-batch, and rolls every updated node back to the last good
version (a `failed` rollout too). It works on whichever server leads, and is
recorded as a `deploy.rolled_back` event, webhook delivery and audit entry.
For a blue-green service it switches traffic back to blue and stops green. An
`apply` waiting for a rollout that is failed reports that it stopped.

## Disruption Budgets

Disruption budgets guarantee minimum availability during voluntary disruptions (rolling updates, drains). The deployer limits batch sizes to respect the budget:

```nix
scheduling = {
  replicas = 6;
  disruptionBudget = {
    minAvailable = 4;          # At least 4 instances must stay up
    # OR
    # maxUnavailable = 2;      # At most 2 can be down simultaneously
    # OR
    # maxUnavailable = "25%";  # Percentage of replicas
  };
};
```

If `maxParallel` exceeds the disruption budget's allowance, the effective batch size is reduced automatically. If the budget allows 0 disruptions (e.g., `minAvailable` equals the total replica count), the deployment is rejected.

## Deployment History

Raft keeps each service's current deployment and the versions it replaced,
which `deployment status` and `deployment list` show with the rollouts in
progress. The server also keeps a log of deployment events since it started,
including start time, completion time, strategy, instance count, store path,
and outcome (succeeded, failed, rolled back). Query it via the REST API:

```bash
# All deployments
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/deployments

# Per-service history
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/deployments/api-server
```

## Dependency Ordering

Services are deployed in topological order based on their `identity.allowedTargets`. Services that call other services are deployed after their dependencies:

```text
Tier 1: postgres, redis        (no dependencies)
Tier 2: api-server              (depends on postgres)
Tier 3: web-frontend            (depends on api-server)
```

## Event Webhooks

The server POSTs fleet events to webhooks as JSON. It never runs commands
from the fleet configuration.

```nix
webhooks = [
  {
    name = "deploys";
    url = "https://hooks.example.com/ekafleet";
    events = [ "deploy.*" "config.*" "drain.completed" ];
    secret = "hook-key";   # ekafleet secret set _fleet hook-key
  }
];
```

Event types:

| Type | When |
|------|------|
| `config.applied`, `config.rolled_back`, `config.failed` | A new revision is first reconciled |
| `config.rejected` | Admission rejects an apply |
| `deploy.started`, `deploy.succeeded`, `deploy.failed`, `deploy.rolled_back` | Per-service rollouts |
| `deploy.awaiting_promotion`, `deploy.promoted` | A canary rollout waits for, or gets, its promotion |
| `deploy.bluegreen.staged`, `.switched`, `.failed`, `.retired` | Blue-green cutover steps |
| `drain.started`, `drain.completed` | A node is drained, and later has no instances left |
| `node.connected`, `node.left` | Agents connect, or are evicted after missing heartbeats |

Each body is the event (`id`, `type`, `timestamp`, `fleet`, `level`,
`category`, `service`, `node`, `message`). Headers include
`X-Ekafleet-Event` and `X-Ekafleet-Delivery` (the `id`). With `secret` set,
`X-Ekafleet-Signature: sha256=<hex>` carries the HMAC-SHA256 of the raw
body, keyed by that fleet-level secret. Receivers should check it. While
the secret has no value, no events are sent to that webhook. Failed
deliveries are retried with backoff (5 attempts).

## Admission

Plan and apply admit a configuration after validating it and before
building anything. A rejected apply never becomes a revision, and it is
recorded in the audit log. Admission checks, in order:

1. **Policies**: an `enforce` violation rejects; `warn` only warns.
2. **Namespace quotas**: each namespace's total requests, with every
   service counted at its most instances.
3. **Admission webhooks**, which see the change:

```nix
admissionWebhooks = [
  {
    name = "security-review";
    url = "https://policy.example.com/validate";
    failPolicy = "fail";     # or "ignore": failures only warn
    timeoutSeconds = 10;
  }
];
```

Each webhook receives a POST of an `AdmissionReview`:

```json
{
  "apiVersion": "ekafleet/v1", "kind": "AdmissionReview",
  "dryRun": false, "actor": "token:3f2a… (ci)", "flakeRef": "github:org/fleet/abc123",
  "fleet": "prod", "previousRevision": 41,
  "changes": {"created": ["web"], "updated": ["api"], "deleted": []},
  "services": { "...": "every service's configuration" },
  "namespaces": {"shop": {"cpu": 600, "memory": 256, "disk": 0, "instances": 4, "services": 2}}
}
```

It must answer 2xx with `{"allowed": true}`, or with `{"allowed": false,
"message": "reason"}` to reject. Any other answer, or no answer, rejects
the change unless `failPolicy = "ignore"`. Plan sends the same review with
`"dryRun": true`. Rollbacks restore an already-admitted revision and are
not reviewed again.

## Dispatch Jobs

Parameterized batch jobs can be triggered with arguments:

```bash
ekafleet dispatch backup db=production table=users limit=1000
```

Parameters are injected as `DISPATCH_<KEY>` environment variables (e.g., `DISPATCH_DB=production`). Only `batch` and `sysbatch` job types support dispatch.

Configure parameterized jobs in the fleet config:

```nix
services.backup = {
  scheduling = {
    type = "batch";
    parameterized = {
      requiredParams = [ "db" "table" ];
      optionalParams = [ "limit" ];
    };
  };
};
```

## Manual Operations

```bash
# Preview changes (the server evaluates the flake's `fleet` output)
ekafleet plan --flake github:my-org/my-fleet

# Apply with confirmation
ekafleet apply --flake github:my-org/my-fleet

# Apply without confirmation
ekafleet apply --flake github:my-org/my-fleet --auto-approve

# Apply and keep streaming the server's later reconciles
ekafleet apply --flake github:my-org/my-fleet --auto-approve --follow

# List configuration revisions
ekafleet history

# Re-apply the previous revision
ekafleet rollback

# Re-apply revision 5
ekafleet rollback --to 5
```

Each apply records a configuration revision in Raft: the locked flake
reference and the evaluated configuration. The server reconciles toward the
current revision on its own (every 30 seconds, on fleet events, and after
restarts), so the CLI does not need to stay connected. A rollback re-applies
an earlier revision's whole configuration as a new revision; the last 10 are
kept.
