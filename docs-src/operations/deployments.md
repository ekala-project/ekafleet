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

### Rolling

Updates instances in batches of `maxParallel`. Each batch must pass the health gate before the next batch begins.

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

Deploys to a single instance first. After the canary passes health checks, the remaining instances are updated via rolling deployment.

```nix
update = {
  strategy = "canary";
  canary = 1;
  minHealthyTime = 30;
  autoRevert = true;
};
```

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

Canary deployments can auto-promote when the canary is healthy:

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

1. **minHealthyTime** — Instances must be healthy for at least this duration
2. **healthyDeadline** — Maximum time to wait for instances to become healthy
3. **progressDeadline** — Overall deployment timeout (if set, the entire deployment fails if not complete within this window)

Health check modes:
- `checks` (default) — Health check endpoints must pass
- `taskStates` — Only requires the process to be running
- `manual` — Operator marks healthy via API

If the deadline expires before instances are healthy, the deployment fails. With `autoRevert = true`, ekafleet automatically rolls back to the previous version.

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

ekafleet tracks per-service deployment history including start time, completion time, strategy, instance count, store path, and outcome (succeeded, failed, rolled back). Query via the REST API:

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
| `deploy.started`, `deploy.succeeded`, `deploy.failed`, `deploy.rolled_back` | Per-service deployments |
| `drain.started`, `drain.completed` | A node is drained, and later has no instances left |
| `node.connected`, `node.left` | Agents connect, or are evicted after missing heartbeats |
| `job.created`, `job.dispatched`, `job.started` | Batch job runs are created (apply, periodic tick), dispatched, or start on their node |
| `job.succeeded`, `job.failed`, `job.cancelled` | A run ends; `cancelled` when its job changed or was removed first |
| `job.skipped` | A periodic tick is skipped (`prohibitOverlap`, or no eligible node) |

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

## Batch Jobs

Services with `scheduling.type = "batch"` or `"sysbatch"` run to completion.
Each execution is a **run**, recorded in Raft with its trigger, node, state,
attempts and exit status:

- A plain batch job gets `replicas` runs for each version of its
  configuration and closure. Applying the same configuration again runs
  nothing; a new version cancels the old version's unfinished runs and runs
  again.
- A sysbatch job runs once on every eligible node, including nodes that
  join or become eligible later.
- A periodic job (`periodic.cron`) runs at each tick, evaluated on the Raft
  leader in `periodic.timeZone`. Each tick's runs are placed by the
  scheduler. Ticks missed during a failover are not caught up, and with
  `prohibitOverlap` (the default) a tick is skipped while an earlier run is
  unfinished.
- A parameterized job runs only when dispatched (below).

The agent runs each run as a systemd oneshot unit, `ekafleet-<job>.service`.
A failed run is restarted up to `restartAttempts` times (default 3), five
seconds apart, then recorded as failed. A run starts once: an agent restart
adopts the running unit rather than starting it again. Once a run ends it
leaves the node's desired state, which removes its unit and releases its
resources; finished runs never count as unhealthy and are not rescheduled.
Runs on a node that stays disconnected for five minutes fail, and so does a
run interrupted by a reboot; neither is retried.

```bash
ekafleet job list --service migrate   # Runs, newest first
ekafleet job status <run-or-dispatch-id>
ekafleet events --category job        # Run events (also sent to webhooks)
```

`ekafleet status` shows each job's latest run, `ekafleet services` the
unfinished ones, and `ekafleet plan` the batch jobs an apply would run. Runs
are also listed by `GET /v1/jobs` (filter with `?service=` and `?state=`).

Finished runs are kept per job: 10 apply runs of earlier versions, the last
20 dispatches, and the `successfulJobsHistoryLimit` / `failedJobsHistoryLimit`
latest periodic runs. At most 2000 runs are kept in all.

## Dispatch Jobs

A parameterized job is a template: it runs only when dispatched, once per
dispatch (one run on every eligible node for a sysbatch job).

```bash
ekafleet job dispatch backup db=production table=users limit=1000
ekafleet job dispatch backup db=production table=users \
  --payload-file ./filter.json --follow
ekafleet dispatch backup db=production table=users   # shorthand
```

Parameters are checked against the declaration: every required parameter
must be given, and no undeclared one. Values are at most 4 KiB with no
control characters. The run gets them as `DISPATCH_<KEY>` environment
variables (e.g., `DISPATCH_DB=production`), along with
`DISPATCH_INSTANCE_ID` (the dispatch's id) and `DISPATCH_PARENT_JOB` (the
job's name). With `--payload-file` (at most 16 KiB), the payload is
readable by the run at the path in `DISPATCH_PAYLOAD`
(`/run/dispatch/payload`). The payload is never returned by the API and is
dropped once the run finishes. `--follow` waits for the dispatch's runs to
finish and exits non-zero unless every run succeeded.

Dispatching needs the `Deploy` permission in the job's namespace and is
recorded in the audit log.

Configure parameterized jobs in the fleet config:

```nix
services.backup = {
  scheduling = {
    type = "batch";
    restartAttempts = 0;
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
