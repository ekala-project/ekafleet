# Scaling

ekafleet supports manual scaling, metric-based autoscaling, and pool-level scaling.

## Manual Scaling

```bash
ekafleet scale api-server 5
```

This records a replica override that the reconciler schedules. The
override lasts until an apply changes the service's configured `replicas`,
or removes the service. Autoscaled services cannot be scaled by hand:
change their `min` and `max` instead.

## Service Autoscaling

```nix
services.api.scheduling.autoscale = {
  min = 2;
  max = 20;
  rules = [
    { metric = "cpu"; target = 0.7; }            # 70% of resources.cpu.request
    { metric = "queue_depth"; target = 100; }    # per instance, scraped
  ];
  scaleDownDelaySeconds = 300;                   # default
};
```

Every 15 seconds each agent reports each service's CPU and memory use,
read from the unit's cgroup (`service_cpu_millicores`,
`service_memory_bytes`), along with the metrics the service exports (see
`metrics` in the service config). The server then works out a
recommendation for each rule:

- `cpu` and `memory` target utilization of the request. They need
  `resources.cpu.request` or `resources.memory.request`.
- Any other metric is one the service exports. The target is a
  per-instance value, and the service needs a `metrics` endpoint.

Each rule recommends `ceil(replicas × average / target)`, using the average
over the instances that report the metric. A rule within 10% of its target
recommends no change. The largest recommendation wins, clamped to
`[min, max]`. Scale-ups apply at once. A scale-down waits until every
recommendation over the last `scaleDownDelaySeconds` was at most that low.
Each change emits a `service.scaled` event.

Namespace quotas count an autoscaled service at its `max`. Removing
`autoscale` from a service returns it to its configured `replicas`.

## Pool-Level Scaling

Node pools can define scaling policies that monitor aggregate pool utilization:

```nix
nodePools.compute = {
  scaling = {
    minCount = 2;
    maxCount = 10;
    rules = [{
      metricName = "pool_cpu_utilization";
      targetValue = 0.7;
      scaleUpThreshold = 1.3;
      scaleDownThreshold = 0.5;
    }];
  };
};
```

Pool scaling decisions can be advisory (logged recommendations) or automated via cloud provider integration. When a pool has a `cloud` configuration, ekafleet provisions and destroys cloud VMs directly in response to scaling decisions.

## Cloud Provider Autoscaling

When a node pool has a `cloud` block, the scaling actuator automatically provisions and destroys cloud VMs based on pool utilization. This is supported on AWS, Azure, and GCP.

### Configuration

```nix
nodePools.workers = {
  labels = { role = "worker"; };
  scaling = {
    minCount = 2;
    maxCount = 10;
    rules = [{
      metricName = "cpu_utilization";
      targetValue = 0.7;
      scaleUpThreshold = 1.2;
      scaleDownThreshold = 0.5;
    }];
  };
  cloud = {
    provider = "aws";              # "aws", "azure", or "gcp"
    region = "us-east-1";
    instanceType = "c6i.xlarge";
    imageId = "ami-0123456789abcdef0";  # NixOS image with ekafleet agent
    subnetId = "subnet-abc123";
    securityGroupIds = [ "sg-xyz789" ];
    sshKeyName = "fleet-key";
    diskSizeGb = 50;
    machineCapacity = {            # Expected capacity for scheduling
      cpu = 4000;
      memory = 8192;
      disk = 100000;
    };
  };
};
```

Azure requires `resourceGroup`, GCP requires `project`:

```nix
# Azure
cloud = {
  provider = "azure";
  region = "eastus";
  instanceType = "Standard_D4s_v3";
  imageId = "nixos-ekafleet";
  resourceGroup = "my-rg";
  machineCapacity = { cpu = 4000; memory = 16384; disk = 100000; };
};

# GCP
cloud = {
  provider = "gcp";
  region = "us-central1";
  instanceType = "n2-standard-4";
  imageId = "nixos-ekafleet";
  project = "my-project";
  zone = "us-central1-a";
  machineCapacity = { cpu = 4000; memory = 16384; disk = 100000; };
};
```

### How It Works

**Scale-up:**

1. The pool scaling engine detects utilization above the threshold
2. The actuator generates a one-time join token for the new instance
3. A cloud-init user-data script is generated with the server address, join token, and CA certificate
4. The cloud provider CLI (`aws`/`az`/`gcloud`) provisions the VM with the user-data
5. The VM boots, runs the ekafleet agent, and joins the fleet automatically
6. The instance is tracked in Raft state and correlated with the agent by IP address
7. The scheduler begins placing services on the new machine

**Scale-down:**

1. The pool scaling engine detects utilization below the threshold
2. The actuator selects a victim (prefers un-joined instances, then newest)
3. The victim node is marked unschedulable (drained)
4. After a 30-second grace period for the reconciler to move services, the VM is terminated
5. The instance is removed from tracking

**Safety features:**

- Maximum 3 instances created per pool per scaling cycle
- 60-second cooldown between scaling actions (from `PoolScalingEngine`)
- `maxCount` in scaling config enforces a hard ceiling
- Graceful drain before termination preserves service availability
- Orphan reconciliation periodically detects and terminates cloud instances that are tagged but not tracked

### NixOS Image Requirements

Cloud-provisioned VMs must run a NixOS image that includes the ekafleet agent binary. Build images using `nixos-generators`:

| Cloud | Format | Command |
|-------|--------|---------|
| AWS | AMI | `nixos-generators -f amazon` then `aws ec2 import-image` |
| Azure | VHD | `nixos-generators -f azure` then upload to storage account |
| GCP | GCE | `nixos-generators -f gce` then upload to GCS |

Community NixOS AMIs on AWS can also be used if the ekafleet binary is installed via user-data (slower boot).

### CLI Requirements

The ekafleet server must have the relevant cloud CLI installed:

- AWS: `aws` CLI
- Azure: `az` CLI
- GCP: `gcloud` CLI

Authentication is handled by the CLI's native credential chain (environment variables, instance profiles, etc.).

### Monitoring Cloud Instances

List all tracked cloud instances:

```bash
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/cloud/instances
```

Scale-up and scale-down actions emit events visible in `/v1/events` with the `scaling` category.

## Node Drain

To remove a machine from the fleet (e.g., for maintenance):

```bash
ekafleet drain app-1 --deadline 300
```

This marks the node as unschedulable and reschedules all services to other nodes. The optional `--deadline` flag (in seconds) sets a time limit for the drain operation. The migration policy on each service controls the pacing:

```nix
scheduling.migrate = {
  maxParallel = 1;       # Migrate one instance at a time
  minHealthyTime = 10;   # New instance must be healthy for 10s
  healthyDeadline = 300;  # 5 minute deadline for migration
};
```

## Node Maintenance Windows

To prevent new workloads from being placed on a node without draining existing services (e.g., scheduled maintenance in the future):

```bash
# Mark node as ineligible for scheduling
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://server:7402/v1/nodes/app-1/schedulable?enabled=false

# Re-enable scheduling
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://server:7402/v1/nodes/app-1/schedulable?enabled=true
```

An ineligible node continues running its existing services but does not receive new placements. This is less disruptive than a full drain — existing workloads are undisturbed until the maintenance window begins.

## Data Migration on Reschedule

When a `stateful` service is rescheduled to a different machine, its volume data is migrated automatically:

1. **Pre-flight.** Each destination must be connected, schedulable, not draining, heartbeating (within 30s) and, when it reports free disk, have room for the service's declared `local` volume sizes. For `zfs` volumes it must have a usable zfs parent dataset with room for their quotas. Otherwise nothing is stopped: the service stays where it is and a `migration.preflight_failed` event says why.
2. **Copy.** The source stops the service and grants the destination one pull (`ExportVolumesCommand`); the destination pulls over the mesh, authenticated with node SVIDs (`MigrateVolumeCommand`): a tar stream of the `local` volumes and a `zfs send` stream of each `zfs` volume, incremental when both nodes still share the last move's snapshot. The copy is made, not moved: the source keeps its data.
3. **Gate.** The service starts on the destination and must be healthy (running, without probes) for `minHealthyTime` within `healthyDeadline`.
4. **Revert.** If it does not come up, it moves back to its source nodes, which still hold their copy, and a `migration.reverted` event is recorded. It stays there for 15 minutes before the scheduler may move it again. The source keeps its copy for `healthyDeadline + minHealthyTime` plus 15 minutes after the export, so it is still there to move back to.

Copies a move leaves behind are deleted with a `DiscardVolumesCommand`: a partial copy when one of several pulls fails, or the destination's copy after a revert. The queue lives in Raft, so it survives a leader change. A node deletes a copy only when it is connected and no longer assigned the service. Snapshots of `local` volumes are kept; a discarded `zfs` copy is destroyed with its snapshots.

Migration respects the service's `migrate` config for pacing and health gates (`maxParallel`, `minHealthyTime`, `healthyDeadline`). Disable automatic migration by setting `migrateOnReschedule = false` in the service's `migrate` block.

NFS volumes are never migrated: every node mounts the same directory of the export, so a service with only NFS volumes starts on its new node at once. See [Storage & Volumes](./storage.md).

> **Note:** Only services with `type = "stateful"` trigger automatic migration. Services with `type = "service"` are treated as stateless and do not migrate volume data on reschedule.

## Rebalancing

Stateless services (`type = "service"`) are placed from scratch on every reconciliation, so they always run where the scheduler wants them: when a failed node comes back or a new one joins, they spread onto it on the next pass.

Stateful instances stay on the node that holds their data (the +200 data-locality bonus), so after drift they can stay on crowded or smaller nodes. `ekafleet rebalance` compares their placement with the one the scheduler would choose from scratch:

```bash
ekafleet rebalance                       # show the moves
ekafleet rebalance --apply               # make one move
ekafleet rebalance --apply --max-moves 3 --service db
```

```
Would move:
  db (db-1): small-a -> big-b
Not moved:
  db: limited by --max-moves
Run with --apply to make these moves.
```

Applied moves are recorded in Raft; the reconciler then reschedules the instance to its new node, migrating its volumes first as it does for a drain. A move is reported as a `rebalance.started` event, then `rebalance.completed`, or `rebalance.failed` if the migration fails, the service does not come up on the destination, or the destination no longer fits. In that case the instance stays where it was.

A service is only rebalanced when:

- it can take its data along: `migrate.migrateOnReschedule` (the default) and ReadWriteOnce volumes;
- its disruption budget allows it: no more instances move in one round than `disruptionBudget` lets stop;
- no earlier move for it is still in progress, and the reconciler isn't already placing it;
- the move would not push another stateful instance off its node (each move is checked against the scheduler first).

Dry runs need the `Read` permission and applying needs `Scale`. Namespace-scoped tokens only see and move their namespace's services. Nothing rebalances on its own.

## Capacity Planning

View resource utilization across the fleet:

```bash
ekafleet capacity
```

Output includes per-pool breakdown when node pools are configured.

View service placement:

```bash
ekafleet services
```
