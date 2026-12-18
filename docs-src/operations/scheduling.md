# Scheduling

ekafleet uses a Nomad-inspired placement engine to decide which services run on which machines. Services are scheduled in priority order using a three-phase algorithm: filter, score, select.

## Priority

Services have a `priority` field (1–100, default 50). Higher priority services are scheduled first and get first pick of resources. When combined with preemption (future), higher priority services can evict lower priority ones (delta >= 10 required).

```nix
scheduling.priority = 80;  # high priority — scheduled before default (50)
```

## Eligible Machines

The scheduler places services on the fleet configuration's machines (and cloud-provisioned ones) whose agent has joined, minus nodes being drained.

**Counts as joined:** a machine that connected since the server started, holds a mesh address, or has services recorded on it.

**Effects:**

- A machine declared before its agent joins gets nothing until it joins. Joining triggers a reconcile.
- A node that disconnects keeps its services.
- After a server restart, nodes that have not reconnected yet keep their services too.

## Phase 1: Filter

Machines that don't satisfy hard requirements are eliminated. A machine must:

- Match all constraint expressions
- Have sufficient available CPU, memory, and disk
- Not have any `NoSchedule` taints that the service doesn't tolerate

### Constraint Operators

```nix
constraints = [
  # Equality
  { attribute = "labels.role"; op = "="; value = "app"; }
  { attribute = "labels.env"; op = "!="; value = "staging"; }

  # Set membership
  { attribute = "labels.zone"; op = "in"; value = "us-east-1a, us-east-1b"; }

  # Numeric comparison
  { attribute = "capacity.cpu"; op = ">="; value = "4000"; }

  # Regular expression
  { attribute = "labels.hostname"; op = "regexp"; value = "^web-.*"; }

  # Existence checks
  { attribute = "labels.gpu"; op = "is_set"; value = ""; }
  { attribute = "labels.deprecated"; op = "is_not_set"; value = ""; }

  # Set contains (attribute is comma-separated list)
  { attribute = "labels.features"; op = "set_contains"; value = "avx2,sse4"; }
  { attribute = "labels.features"; op = "set_contains_any"; value = "gpu,tpu"; }

  # Semantic version
  { attribute = "labels.kernel"; op = "version"; value = ">= 5.15"; }
];
```

### Supported Attributes

| Attribute | Example |
|-----------|---------|
| `labels.<key>` | `labels.role`, `labels.zone` (includes pool-inherited labels) |
| `pool` | Node pool name |
| `capacity.cpu` | Total CPU millicores |
| `capacity.memory` | Total memory MB |
| `capacity.disk` | Total disk MB |
| `schedulable.cpu` | CPU after reserved subtracted |
| `schedulable.memory` | Memory after reserved subtracted |
| `available.cpu` | Currently unallocated CPU |
| `available.memory` | Currently unallocated memory |
| `name` | Machine name |

### Taints and Tolerations

Machines can have taints that repel services unless the service explicitly tolerates them:

```nix
# Machine with a taint
machines.gpu-1 = {
  targetHost = "10.0.3.1";
  capacity = { cpu = 8000; memory = 32768; };
  taints = [
    { key = "hardware"; value = "gpu"; effect = "noSchedule"; }
  ];
};

# Service that tolerates the taint
services.ml-training = {
  scheduling.tolerations = [
    { key = "hardware"; op = "equal"; value = "gpu"; effect = "noSchedule"; }
  ];
};
```

**Taint effects:**

| Effect | Behavior |
|--------|----------|
| `noSchedule` | Hard: don't place non-tolerating services |
| `preferNoSchedule` | Soft: scoring penalty (-50) for non-tolerating services |
| `noExecute` | Hard: evict running non-tolerating services |

### Extended Resources (GPU, FPGA)

Machines can declare extended resources for device scheduling:

```nix
machines.gpu-1 = {
  capacity = { cpu = 8000; memory = 32768; };
  extendedResources = { gpu = 4; fpga = 2; };
};
```

Services request extended resources:

```nix
resources = {
  cpu = { request = 1000; };
  extended = { gpu = 1; };
};
```

The scheduler filters machines that lack sufficient extended resources and deducts allocated amounts during placement. A replica that asks for extended resources is placed at most once per node.

A machine can declare device nodes instead of a bare count. The instance
count is then its capacity, and each replica gets instances of its own:

```nix
machines.gpu-1.devices.gpu = {
  instances = [ "/dev/nvidia0" "/dev/nvidia1" "/dev/nvidia2" "/dev/nvidia3" ];
  shared = [ "/dev/nvidiactl" ];
};
```

The assignment is stable across reconciliations and recorded in Raft. A
service that cannot get all the instances it asks for on a node does not
run there. The agent confines each unit to the instances it holds. See
[Sidecars & Devices](./sidecars-and-devices.md#device-instances).

## Phase 2: Score

Remaining candidates are ranked by a weighted scoring function:

### Bin-packing (weight: 30)

Prefer machines that are already partially utilized to consolidate workloads. The direction depends on the node pool's `schedulerAlgorithm`:

- `binpack` (default): higher utilization = higher score
- `spread`: lower utilization = higher score

### Spread (configurable weight, default: 50)

Distribute instances across distinct values of an attribute. Multiple spread blocks can be specified simultaneously:

```nix
scheduling.spread = [
  { attribute = "labels.zone"; weight = 50; }
  { attribute = "labels.rack"; weight = 30; }
];
```

Spread targets allow percentage-based distribution:

```nix
scheduling.spread = [{
  attribute = "labels.zone";
  weight = 50;
  targets = [
    { value = "us-east-1a"; percent = 50; }
    { value = "us-east-1b"; percent = 30; }
    { value = "us-east-1c"; percent = 20; }
  ];
}];
```

### Affinity (configurable weight)

Soft preference for machines matching an expression. Supports all constraint operators:

```nix
affinity = [
  { attribute = "labels.tier"; op = "="; value = "fast"; weight = 30; }
  { attribute = "labels.generation"; op = ">="; value = "3"; weight = 20; }
];
```

Negative weights create anti-affinities.

### Service Affinity

Co-locate or separate services based on topology:

```nix
scheduling.serviceAffinity = [
  # Prefer same zone as cache service
  { targetService = "redis"; topologyKey = "labels.zone"; weight = 30; }
  # Avoid same node as another CPU-heavy service
  { targetService = "encoder"; topologyKey = "name"; weight = -50; }
];
```

### Pool Preference

```nix
scheduling.pool = "compute";  # soft preference (weight 50 affinity)
```

### Distinct Hosts (penalty: -100)

Placing multiple replicas of the same service on the same machine is penalized heavily.

## Phase 3: Select

The highest-scoring candidate is selected; equal scores go to the machine whose name sorts first, so the same inputs always give the same placement. Resources are allocated, and the next replica is scheduled with updated availability.

## Job Types

| Type | Scheduling Behavior |
|------|-------------------|
| `service` | Placed on best N machines (N = `replicas`). Long-running. |
| `stateful` | Like service, with data-locality scoring (+200 bonus for previous node) and automatic volume migration on reschedule |
| `system` | Runs on **every** machine matching constraints (ignores `replicas`) |
| `batch` | Same as service but exits on completion |
| `sysbatch` | Runs once on every matching machine, then completes |

Services are scheduled in priority order (highest first), then by type: system, sysbatch, service, stateful, batch, then by name.

Stateful instances keep their node until it is drained or no longer fits them; see [Rebalancing](scaling.md#rebalancing) to move them to better nodes after drift.

## Lifecycle Policies

### Restart (Local)

```nix
scheduling.restart = {
  attempts = 2;         # max restarts within interval
  intervalSecs = 1800;  # 30 minute window
  delaySecs = 15;       # wait before each restart
  mode = "fail";        # "fail" or "delay"
};
```

### Reschedule (Cross-Node)

```nix
scheduling.reschedule = {
  delaySecs = 30;
  delayFunction = "exponential";  # constant | exponential | fibonacci
  maxDelaySecs = 3600;
  attempts = null;                # null = unlimited
};
```

### Migration (Node Drain)

```nix
scheduling.migrate = {
  maxParallel = 1;
  minHealthyTime = 10;
  healthyDeadline = 300;
};
```

## Disruption Budgets

Disruption budgets limit how many instances of a service can be unavailable during voluntary disruptions (rolling updates, node drains):

```nix
scheduling.disruptionBudget = {
  # Specify one of:
  minAvailable = 4;           # Absolute count
  # minAvailable = "80%";     # Or percentage
  # maxUnavailable = 1;       # Absolute count
  # maxUnavailable = "25%";   # Or percentage
};
```

The deployer enforces disruption budgets by limiting rolling update batch sizes. If `maxParallel` is larger than what the budget allows, the effective batch size is reduced.

## Lifecycle Hooks

Services can declare lifecycle hooks for graceful shutdown and initialization:

```nix
lifecycle = {
  preStop  = [ "/usr/bin/drain-connections" "--timeout" "15" ];  # Run before stop signal
  postStart = [ "/usr/bin/warm-cache" ];                         # Run after service starts
  stopSignal = "SIGTERM";                        # Signal for graceful shutdown (default: SIGTERM)
  terminationGracePeriodSeconds = 30;            # Seconds before force-kill (default: 30)
};
```

These map to systemd unit directives:

| Field | systemd Directive |
|-------|------------------|
| `preStop` | `ExecStop=` (runs before KillSignal) |
| `postStart` | `ExecStartPost=` |
| `stopSignal` | `KillSignal=` |
| `terminationGracePeriodSeconds` | `TimeoutStopSec=` |

## Periodic Jobs

Batch and sysbatch jobs can run on a cron schedule:

```nix
services.backup = {
  command = "${pkgs.backup}/bin/run";
  scheduling = {
    type = "batch";
    periodic = {
      cron = "0 3 * * *";        # daily at 3 AM
      timeZone = "UTC";
      concurrencyPolicy = "forbid"; # allow | forbid | replace
    };
  };
};
```
