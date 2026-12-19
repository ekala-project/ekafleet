# NixOS-style option module describing the fleet configuration schema.
#
# This mirrors the serde schema in `src/config/` (FleetConfig and friends).
# Evaluating a user config through this module turns a raw attrset into a
# typed, defaulted, self-documenting structure and surfaces mistakes as Nix
# option errors at eval time rather than as opaque serde failures at
# `nix eval --json .#fleet` time.
#
# The field names here are the camelCase JSON names the server expects, so the
# checked `config.fleet` attrset can be serialized straight to the JSON that
# `serde` consumes.
{ lib }:

let
  inherit (lib) types mkOption mkEnableOption;

  # A submodule whose options are exactly enumerated (no free-form extras),
  # matching `#[serde(deny_unknown_fields)]`.
  strictSubmodule = options: types.submodule { inherit options; };

  # ── Leaf value types ────────────────────────────────────────────────

  # request/limit resource pair (`ResourceValue`). `limit` is optional.
  resourceValue = strictSubmodule {
    request = mkOption {
      type = types.ints.unsigned;
      default = 0;
      description = "Requested amount (drives scheduling).";
    };
    limit = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "Hard limit (drives enforcement). null leaves it uncapped.";
    };
  };

  # `CgroupControlsConfig`.
  cgroupControls = strictSubmodule {
    cpuWeight = mkOption {
      type = types.ints.unsigned;
      default = 100;
      description = "CPU scheduling weight (1-10000).";
    };
    memoryHigh = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "Soft memory limit in MB.";
    };
    memoryMax = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "Hard memory limit in MB.";
    };
    ioWeight = mkOption {
      type = types.ints.unsigned;
      default = 100;
      description = "IO scheduling weight (1-10000).";
    };
    tasksMax = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "Maximum number of tasks (threads + processes).";
    };
    oomPolicy = mkOption {
      type = types.enum [
        "stop"
        "kill"
        "continue"
      ];
      default = "stop";
      description = "OOM policy.";
    };
  };

  # `ResourceConfig`.
  resources = strictSubmodule {
    cpu = mkOption {
      type = types.nullOr resourceValue;
      default = null;
      description = "CPU resources in millicores.";
    };
    memory = mkOption {
      type = types.nullOr resourceValue;
      default = null;
      description = "Memory resources in MB.";
    };
    disk = mkOption {
      type = types.nullOr resourceValue;
      default = null;
      description = "Disk resources in MB.";
    };
    extended = mkOption {
      type = types.attrsOf types.ints.unsigned;
      default = { };
      description = "Extended/device resources (e.g. { gpu = 1; }).";
    };
    cgroupControls = mkOption {
      type = types.nullOr cgroupControls;
      default = null;
      description = "Explicit systemd cgroup v2 resource controls.";
    };
  };

  # `HealthCheckConfig`. NOTE: this struct has no `rename_all`, so its JSON
  # keys are snake_case (`healthy_threshold` / `unhealthy_threshold`), unlike
  # most other structs in the schema.
  healthCheck = strictSubmodule {
    path = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "HTTP path to probe.";
    };
    interval = mkOption {
      type = types.ints.unsigned;
      default = 10;
      description = "Seconds between probes.";
    };
    timeout = mkOption {
      type = types.ints.unsigned;
      default = 5;
      description = "Per-probe timeout in seconds.";
    };
    healthy_threshold = mkOption {
      type = types.ints.unsigned;
      default = 3;
      description = "Consecutive successes to be considered healthy.";
    };
    unhealthy_threshold = mkOption {
      type = types.ints.unsigned;
      default = 3;
      description = "Consecutive failures to be considered unhealthy.";
    };
  };

  # `PortConfig`.
  port = strictSubmodule {
    port = mkOption {
      type = types.port;
      description = "Port number.";
    };
    protocol = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Protocol (e.g. tcp, http).";
    };
    hostname = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Virtual hostname for routing.";
    };
    healthCheck = mkOption {
      type = types.nullOr healthCheck;
      default = null;
      description = "Unified health check.";
    };
    liveness = mkOption {
      type = types.nullOr healthCheck;
      default = null;
      description = "Liveness probe (failures restart the service).";
    };
    readiness = mkOption {
      type = types.nullOr healthCheck;
      default = null;
      description = "Readiness probe (failures remove from load balancing).";
    };
    startup = mkOption {
      type = types.nullOr healthCheck;
      default = null;
      description = "Startup probe (suppresses liveness during init).";
    };
  };

  # `SecretConfig` (note: JSON key is `type`).
  secret = strictSubmodule {
    type = mkOption {
      type = types.enum [
        "static"
        "dynamic"
      ];
      default = "static";
      description = ''
        `static`: a value set with `ekafleet secret set <service> <name>`,
        readable by the service at `/run/secrets/<name>`. The service starts
        once every static secret it declares has a value. `dynamic`: database
        credentials issued by `engine`, delivered at the same path as JSON
        (`username`, `password`, `url`) and replaced before `ttl` runs out.
      '';
    };
    engine = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Dynamic secrets: the `secretEngines` entry issuing them.";
    };
    role = mkOption {
      type = types.nullOr (
        types.enum [
          "readonly"
          "readwrite"
          "admin"
        ]
      );
      default = null;
      description = "Dynamic secrets: privileges on the engine's database.";
    };
    ttl = mkOption {
      type = types.nullOr types.ints.positive;
      default = null;
      description = ''
        Dynamic secrets: lease length in seconds (default 86400, at least
        300). A new user is issued two thirds of the way through, and the
        service restarts to pick it up.
      '';
    };
  };

  # `IdentityConfig`.
  identity = strictSubmodule {
    allowedCallers = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        Services allowed to call this service. When set, other nodes reach
        its ports over the mesh only from nodes running one of them or
        serving an ingress route to it (in a namespace: only from the
        callers' replicas). Empty leaves it open.
      '';
    };
    allowedTargets = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Services this service calls (orders deployments).";
    };
    egressRules = mkOption {
      type = types.listOf egressRule;
      default = [ ];
      description = ''
        Outbound traffic this service's processes may send. The first
        matching rule decides; when any are set, unmatched traffic is
        dropped (loopback and replies stay allowed).
      '';
    };
  };

  # `EgressRuleConfig`.
  egressRule = strictSubmodule {
    destCidr = mkOption {
      type = types.str;
      example = "10.0.0.0/8";
      description = "IPv4 address or CIDR (`0.0.0.0/0` for anywhere).";
    };
    destPorts = mkOption {
      type = types.listOf types.port;
      default = [ ];
      description = "TCP and UDP destination ports; empty for all.";
    };
    action = mkOption {
      type = types.enum [
        "allow"
        "deny"
      ];
      default = "allow";
      description = "Whether matching traffic is sent or dropped.";
    };
  };

  # `ContainerConfig`.
  container = strictSubmodule {
    image = mkOption {
      type = types.str;
      description = "OCI image reference.";
    };
    pullPolicy = mkOption {
      type = types.enum [
        "Always"
        "IfNotPresent"
        "Never"
      ];
      default = "Always";
      description = ''
        How the server pins the image to a digest at apply time (agents
        always run the pinned digest, so a moved tag never changes a running
        service; rollbacks run the digest the earlier revision pinned).
        `Always` resolves the tag at every apply; `IfNotPresent` keeps the
        previous revision's digest while the image reference is unchanged;
        `Never` asks no registry and requires an image pinned with
        `@sha256:...`.
      '';
    };
    entrypoint = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = "Override the image entrypoint.";
    };
    args = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = "Override the image CMD.";
    };
    workingDir = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Working directory inside the container.";
    };
    bindMounts = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Additional bind mounts (host:container[:ro]).";
    };
    registryAuthSecret = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Name of a secret holding registry credentials.";
    };
  };

  # `TemplateConfig`.
  template = strictSubmodule {
    source = mkOption {
      type = types.str;
      description = "Template source with {{ }} placeholders.";
    };
    destPath = mkOption {
      type = types.str;
      description = "Destination path for the rendered file.";
    };
    perms = mkOption {
      type = types.str;
      default = "0644";
      description = "Octal file permissions.";
    };
    changeSignal = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Signal to send the service after rendering.";
    };
  };

  # `VolumeConfig`.
  volume = strictSubmodule {
    name = mkOption {
      type = types.str;
      description = "Volume name (unique within the service).";
    };
    mountPath = mkOption {
      type = types.str;
      description = "Mount path inside the service.";
    };
    sizeMb = mkOption {
      type = types.ints.unsigned;
      default = 1024;
      description = ''
        Requested size in MB. For `local` volumes it is advisory: counted
        against the node's disk capacity when scheduling, not enforced on
        disk. For `zfs` volumes it is the dataset's quota, and counted
        against the node's zfs capacity.
      '';
    };
    storageClass = mkOption {
      type = types.str;
      default = "local";
      description = ''
        Storage class. `local`: a directory on the node. `zfs`: a dataset
        under the node's `services.ekafleet.agent.zfs.parentDataset`, with
        snapshots and moves by `zfs send`. Both are bind-mounted at
        `mountPath` and moved along when the service is rescheduled
        (stateful services with `migrate.migrateOnReschedule`). Any other
        value names a `storageClasses` entry (NFS), shared by every node
        and never moved.
      '';
    };
    accessMode = mkOption {
      type = types.enum [
        "ReadWriteOnce"
        "ReadWriteMany"
      ];
      default = "ReadWriteOnce";
      description = ''
        `ReadWriteOnce`: for `local` and `zfs`, at most one replica of the
        service per node (each node has its own copy); for NFS, a single
        replica in the fleet. `ReadWriteMany`: replicas share the volume (on
        one node, or anywhere for NFS).
      '';
    };
    reclaimRetain = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Keep the volume's data on a node the service no longer runs on.
        When false, the data and its snapshots are deleted there. NFS
        volumes are never deleted and must keep this true.
      '';
    };
  };

  # `StorageClassConfig`.
  storageClass = strictSubmodule {
    type = mkOption {
      type = types.enum [ "nfs" ];
      description = "`nfs`: a directory on an NFS export, mounted by the agent.";
    };
    server = mkOption {
      type = types.str;
      example = "nfs.example.com";
      description = "NFS server: a hostname or an IP address.";
    };
    path = mkOption {
      type = types.str;
      example = "/export/fleet";
      description = ''
        Exported directory. Each volume lives in `<path>/<service>/<volume>`;
        agents create that directory, so the export must let root on the
        nodes create directories (e.g. `no_root_squash`) or have them
        created in advance.
      '';
    };
    options = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [
        "vers=4.2"
        "hard"
      ];
      description = "Extra mount options. `nosuid` and `nodev` are always added.";
    };
  };

  # `SidecarConfig`.
  sidecar = strictSubmodule {
    name = mkOption {
      type = types.str;
      description = "Sidecar name (unique within the service).";
    };
    command = mkOption {
      type = types.str;
      description = "Command to run for this sidecar.";
    };
    environment = mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "Environment variables for the sidecar.";
    };
  };

  # `LifecycleConfig`.
  lifecycle = strictSubmodule {
    preStop = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = "Pre-stop hook command.";
    };
    postStart = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = "Post-start hook command.";
    };
    stopSignal = mkOption {
      type = types.str;
      default = "SIGTERM";
      description = "Signal for graceful shutdown.";
    };
    terminationGracePeriodSeconds = mkOption {
      type = types.ints.unsigned;
      default = 30;
      description = "Seconds to wait before force-killing.";
    };
  };

  # ── Scheduling sub-types ────────────────────────────────────────────

  constraint = strictSubmodule {
    attribute = mkOption { type = types.str; };
    op = mkOption { type = types.str; };
    value = mkOption { type = types.str; };
  };

  spreadTarget = strictSubmodule {
    value = mkOption { type = types.str; };
    percent = mkOption { type = types.ints.unsigned; };
  };

  spread = strictSubmodule {
    attribute = mkOption { type = types.str; };
    weight = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    targets = mkOption {
      type = types.listOf spreadTarget;
      default = [ ];
    };
    maxSkew = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    minDomains = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    required = mkOption {
      type = types.bool;
      default = false;
    };
  };

  affinity = strictSubmodule {
    attribute = mkOption { type = types.str; };
    op = mkOption { type = types.str; };
    value = mkOption { type = types.str; };
    weight = mkOption {
      type = types.int;
      default = 50;
    };
  };

  update = strictSubmodule {
    strategy = mkOption {
      type = types.enum [
        "rolling"
        "canary"
        "blue-green"
      ];
      default = "rolling";
    };
    maxParallel = mkOption {
      type = types.ints.unsigned;
      default = 1;
    };
    canary = mkOption {
      type = types.ints.unsigned;
      default = 0;
    };
    minHealthyTime = mkOption {
      type = types.ints.unsigned;
      default = 10;
    };
    healthyDeadline = mkOption {
      type = types.ints.unsigned;
      default = 300;
    };
    autoRevert = mkOption {
      type = types.bool;
      default = false;
    };
    autoPromote = mkOption {
      type = types.bool;
      default = false;
    };
    progressDeadline = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    healthCheck = mkOption {
      type = types.enum [
        "checks"
        "taskStates"
        "manual"
      ];
      default = "checks";
    };
    keepBlue = mkOption {
      type = types.ints.unsigned;
      default = 300;
      description = "blue-green: seconds blue keeps running after traffic switches to green, ready to switch back.";
    };
  };

  toleration = strictSubmodule {
    key = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    op = mkOption {
      type = types.enum [
        "equal"
        "exists"
      ];
      default = "equal";
    };
    value = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    effect = mkOption {
      type = types.nullOr (
        types.enum [
          "noSchedule"
          "preferNoSchedule"
          "noExecute"
        ]
      );
      default = null;
    };
    tolerationSeconds = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
  };

  restart = strictSubmodule {
    attempts = mkOption {
      type = types.ints.unsigned;
      default = 2;
    };
    intervalSecs = mkOption {
      type = types.ints.unsigned;
      default = 1800;
    };
    delaySecs = mkOption {
      type = types.ints.unsigned;
      default = 15;
    };
    mode = mkOption {
      type = types.enum [
        "fail"
        "delay"
      ];
      default = "fail";
    };
  };

  reschedule = strictSubmodule {
    delaySecs = mkOption {
      type = types.ints.unsigned;
      default = 30;
    };
    delayFunction = mkOption {
      type = types.enum [
        "constant"
        "exponential"
        "fibonacci"
      ];
      default = "exponential";
    };
    maxDelaySecs = mkOption {
      type = types.ints.unsigned;
      default = 3600;
    };
    attempts = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    intervalSecs = mkOption {
      type = types.ints.unsigned;
      default = 86400;
    };
  };

  migrate = strictSubmodule {
    maxParallel = mkOption {
      type = types.ints.unsigned;
      default = 1;
    };
    minHealthyTime = mkOption {
      type = types.ints.unsigned;
      default = 10;
    };
    healthyDeadline = mkOption {
      type = types.ints.unsigned;
      default = 300;
    };
    migrateOnReschedule = mkOption {
      type = types.bool;
      default = true;
    };
  };

  periodic = strictSubmodule {
    cron = mkOption { type = types.str; };
    timeZone = mkOption {
      type = types.str;
      default = "UTC";
    };
    concurrencyPolicy = mkOption {
      type = types.enum [
        "allow"
        "forbid"
        "replace"
      ];
      default = "allow";
    };
    successfulJobsHistoryLimit = mkOption {
      type = types.ints.unsigned;
      default = 3;
    };
    failedJobsHistoryLimit = mkOption {
      type = types.ints.unsigned;
      default = 1;
    };
  };

  serviceAffinity = strictSubmodule {
    targetService = mkOption { type = types.str; };
    topologyKey = mkOption { type = types.str; };
    weight = mkOption {
      type = types.int;
      default = 50;
    };
  };

  # min_available / max_unavailable accept either an integer count or a
  # percentage string ("50%"), matching `DisruptionValue` (untagged).
  disruptionValue = types.either types.ints.unsigned types.str;

  # `AutoscaleConfig`.
  autoscale = strictSubmodule {
    min = mkOption { type = types.ints.positive; };
    max = mkOption { type = types.ints.positive; };
    rules = mkOption {
      type = types.listOf (strictSubmodule {
        metric = mkOption {
          type = types.str;
          description = ''
            `cpu` or `memory` (utilization of the request), or a metric the
            service exports (a per-instance value).
          '';
        };
        target = mkOption {
          type = types.either types.ints.positive types.float;
          description = "Target utilization (`0.7`) or per-instance value.";
        };
      });
    };
    scaleDownDelaySeconds = mkOption {
      type = types.ints.positive;
      default = 300;
      description = "How long recommendations must stay lower before scaling down.";
    };
  };

  disruptionBudget = strictSubmodule {
    minAvailable = mkOption {
      type = types.nullOr disruptionValue;
      default = null;
    };
    maxUnavailable = mkOption {
      type = types.nullOr disruptionValue;
      default = null;
    };
  };

  parameterized = strictSubmodule {
    requiredParams = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    optionalParams = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
  };

  # `SchedulingConfig` (JSON key for job_type is `type`).
  scheduling = strictSubmodule {
    replicas = mkOption {
      type = types.ints.unsigned;
      default = 1;
    };
    type = mkOption {
      type = types.enum [
        "service"
        "stateful"
        "system"
        "batch"
        "sysbatch"
      ];
      default = "service";
    };
    constraints = mkOption {
      type = types.listOf constraint;
      default = [ ];
    };
    spread = mkOption {
      type = types.listOf spread;
      default = [ ];
    };
    affinity = mkOption {
      type = types.listOf affinity;
      default = [ ];
    };
    update = mkOption {
      type = update;
      default = { };
    };
    pool = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    priority = mkOption {
      type = types.ints.unsigned;
      default = 50;
    };
    tolerations = mkOption {
      type = types.listOf toleration;
      default = [ ];
    };
    restart = mkOption {
      type = restart;
      default = { };
    };
    reschedule = mkOption {
      type = reschedule;
      default = { };
    };
    migrate = mkOption {
      type = migrate;
      default = { };
    };
    periodic = mkOption {
      type = types.nullOr periodic;
      default = null;
    };
    serviceAffinity = mkOption {
      type = types.listOf serviceAffinity;
      default = [ ];
    };
    disruptionBudget = mkOption {
      type = types.nullOr disruptionBudget;
      default = null;
    };
    parameterized = mkOption {
      type = types.nullOr parameterized;
      default = null;
    };
    autoscale = mkOption {
      type = types.nullOr autoscale;
      default = null;
      description = "Scale `replicas` between `min` and `max` on metrics (service jobs only).";
    };
  };

  # `MetricsEndpoint`.
  metricsEndpoint = strictSubmodule {
    port = mkOption {
      type = types.port;
      description = "Port of the metrics endpoint on the service's loopback.";
    };
    path = mkOption {
      type = types.str;
      default = "/metrics";
    };
  };

  # `AlertRuleConfig`.
  alertRule = strictSubmodule {
    name = mkOption {
      type = types.str;
      description = "Unique rule name (the `alertname` label).";
    };
    metric = mkOption {
      type = types.str;
      description = ''
        Metric to evaluate. `node_*` metrics are evaluated per node; others
        come from service metrics endpoints and are evaluated per instance.
      '';
    };
    op = mkOption {
      type = types.enum [
        "gt"
        "gte"
        "lt"
        "lte"
        "eq"
      ];
      default = "gt";
    };
    threshold = mkOption { type = types.number; };
    forSeconds = mkOption {
      type = types.ints.unsigned;
      default = 60;
      description = "How long a series must breach before it fires.";
    };
    service = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Only evaluate instances of this service.";
    };
    node = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Only evaluate this node.";
    };
    severity = mkOption {
      type = types.enum [
        "info"
        "warning"
        "critical"
      ];
      default = "warning";
    };
    labels = mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "Extra alert labels, for routing and silences.";
    };
    summary = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    webhookUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Alertmanager-compatible webhook receiving firing and resolved alerts.";
    };
  };

  # ── Service ─────────────────────────────────────────────────────────

  service = strictSubmodule {
    command = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Command for native (Nix) process services.";
    };
    container = mkOption {
      type = types.nullOr container;
      default = null;
      description = "OCI container configuration.";
    };
    ports = mkOption {
      type = types.attrsOf port;
      default = { };
    };
    secrets = mkOption {
      type = types.attrsOf secret;
      default = { };
    };
    identity = mkOption {
      type = identity;
      default = { };
    };
    resources = mkOption {
      type = resources;
      default = { };
    };
    scheduling = mkOption {
      type = scheduling;
      default = { };
    };
    environment = mkOption {
      type = types.attrsOf types.str;
      default = { };
    };
    templates = mkOption {
      type = types.attrsOf template;
      default = { };
    };
    lifecycle = mkOption {
      type = lifecycle;
      default = { };
    };
    volumes = mkOption {
      type = types.listOf volume;
      default = [ ];
    };
    sidecars = mkOption {
      type = types.listOf sidecar;
      default = [ ];
    };
    transitKeys = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        Transit keys (`ekafleet transit key create`) this service's workloads
        may encrypt and decrypt with, authenticating to the server with their
        service SVID. Each key must be in the service's namespace.
      '';
    };
    metrics = mkOption {
      type = types.nullOr metricsEndpoint;
      default = null;
      description = ''
        Prometheus endpoint the hosting agent scrapes every 15 seconds on the
        service's loopback (inside its network namespace). Series are summed
        by metric name per instance; `up` reports whether the scrape worked.
      '';
    };
  };

  # ── Machines / node pools ───────────────────────────────────────────

  capacity = strictSubmodule {
    cpu = mkOption {
      type = types.ints.unsigned;
      default = 0;
    };
    memory = mkOption {
      type = types.ints.unsigned;
      default = 0;
    };
    disk = mkOption {
      type = types.ints.unsigned;
      default = 0;
      description = ''
        Disk available for volumes, in MB. Volume `sizeMb` counts against
        it; 0 means disk is not tracked on this machine.
      '';
    };
  };

  taint = strictSubmodule {
    key = mkOption { type = types.str; };
    value = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    effect = mkOption {
      type = types.enum [
        "noSchedule"
        "preferNoSchedule"
        "noExecute"
      ];
    };
  };

  machine = strictSubmodule {
    targetHost = mkOption {
      type = types.str;
      description = "SSH host used for deployments.";
    };
    labels = mkOption {
      type = types.attrsOf types.str;
      default = { };
    };
    capacity = mkOption {
      type = capacity;
      default = { };
    };
    pool = mkOption {
      type = types.str;
      default = "default";
    };
    reserved = mkOption {
      type = capacity;
      default = { };
    };
    taints = mkOption {
      type = types.listOf taint;
      default = [ ];
    };
    extendedResources = mkOption {
      type = types.attrsOf types.ints.unsigned;
      default = { };
    };
  };

  poolScalingRule = strictSubmodule {
    metricName = mkOption { type = types.str; };
    targetValue = mkOption { type = types.float; };
    scaleUpThreshold = mkOption { type = types.float; };
    scaleDownThreshold = mkOption { type = types.float; };
  };

  poolScaling = strictSubmodule {
    minCount = mkOption { type = types.ints.unsigned; };
    maxCount = mkOption { type = types.ints.unsigned; };
    rules = mkOption {
      type = types.listOf poolScalingRule;
      default = [ ];
    };
  };

  spot = strictSubmodule {
    enabled = mkOption {
      type = types.bool;
      default = false;
    };
    maxPrice = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    fallbackToOnDemand = mkOption {
      type = types.bool;
      default = true;
    };
  };

  cloudImage = strictSubmodule {
    nixosConfig = mkOption { type = types.str; };
    diskImageAttr = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    namePrefix = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    s3Bucket = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    gcsBucket = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    storageAccount = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    storageContainer = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    retainCount = mkOption {
      type = types.ints.unsigned;
      default = 2;
    };
    maxAgeSeconds = mkOption {
      type = types.ints.unsigned;
      default = 604800;
    };
  };

  cloud = strictSubmodule {
    provider = mkOption {
      type = types.enum [
        "aws"
        "azure"
        "gcp"
      ];
    };
    region = mkOption { type = types.str; };
    instanceType = mkOption { type = types.str; };
    imageId = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    image = mkOption {
      type = types.nullOr cloudImage;
      default = null;
    };
    subnetId = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    securityGroupIds = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    sshKeyName = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    zone = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    diskSizeGb = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
    };
    resourceGroup = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    project = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    machineCapacity = mkOption { type = capacity; };
    iamInstanceProfile = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    spot = mkOption {
      type = types.nullOr spot;
      default = null;
    };
    launchTimeoutSeconds = mkOption {
      type = types.ints.unsigned;
      default = 300;
    };
    joinTimeoutSeconds = mkOption {
      type = types.ints.unsigned;
      default = 600;
    };
    drainWaitSeconds = mkOption {
      type = types.ints.unsigned;
      default = 30;
    };
  };

  nodePool = strictSubmodule {
    labels = mkOption {
      type = types.attrsOf types.str;
      default = { };
    };
    scaling = mkOption {
      type = types.nullOr poolScaling;
      default = null;
    };
    schedulerAlgorithm = mkOption {
      type = types.nullOr (
        types.enum [
          "binpack"
          "spread"
        ]
      );
      default = null;
    };
    memoryOversubscription = mkOption {
      type = types.bool;
      default = false;
    };
    cloud = mkOption {
      type = types.nullOr cloud;
      default = null;
    };
  };

  # ── Fleet-level extras ──────────────────────────────────────────────

  # `EventWebhook`.
  eventWebhook = strictSubmodule {
    name = mkOption { type = types.str; };
    url = mkOption { type = types.str; };
    events = mkOption {
      type = types.listOf types.str;
      example = [
        "deploy.failed"
        "drain.*"
      ];
      description = "Event types, `prefix.*` patterns or `*`.";
    };
    secret = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Fleet-level static secret (`ekafleet secret set _fleet <name>`) keying
        the `X-Ekafleet-Signature: sha256=<HMAC-SHA256 of the body>` header.
      '';
    };
  };

  # `SecretEngineConfig`.
  secretEngine = strictSubmodule {
    adminUrlSecret = mkOption {
      type = types.str;
      description = ''
        Fleet secret (`ekafleet secret set _fleet <name>`) holding the admin
        connection URL, e.g. `postgres://admin:pw@db:5432/postgres`.
      '';
    };
    database = mkOption {
      type = types.str;
      description = "Database that issued users get access to.";
    };
  };

  # `ExternalServiceConfig`.
  ingressSplit = strictSubmodule {
    service = mkOption {
      type = types.str;
      description = "Service declaring the route's port.";
    };
    weight = mkOption {
      type = types.ints.between 1 100;
      description = "Percent of the route's traffic sent to this service.";
    };
  };

  ingressRoute = strictSubmodule {
    host = mkOption {
      type = types.str;
      default = "*";
      example = "www.example.com";
      description = "Host header to match (without port), or `*` for any host.";
    };
    path = mkOption {
      type = types.str;
      default = "/";
      description = "Path prefix to match; the longest matching prefix wins.";
    };
    service = mkOption {
      type = types.str;
      description = "Service receiving the traffic.";
    };
    port = mkOption {
      type = types.str;
      example = "http";
      description = "Name of the service's port (`services.<svc>.ports.<name>`).";
    };
    pools = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Serve the route on nodes of these pools.";
    };
    nodes = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Serve the route on these nodes. With neither `pools` nor `nodes`, every node serves it.";
    };
    split = mkOption {
      type = types.listOf ingressSplit;
      default = [ ];
      example = [
        {
          service = "web-v2";
          weight = 10;
        }
      ];
      description = "Shares of the traffic sent to other services; `service` receives the rest.";
    };
    rateLimit = mkOption {
      type = types.nullOr (strictSubmodule {
        requestsPerSecond = mkOption {
          type = types.either types.ints.positive types.float;
          description = "Sustained requests per second per client IP.";
        };
        burst = mkOption {
          type = types.ints.positive;
          description = "Requests a client may make at once.";
        };
      });
      default = null;
      description = "Limit HTTP requests per client IP; over the limit the proxy answers 429.";
    };
    affinity = mkOption {
      type = types.nullOr (types.enum [ "clientIp" ]);
      default = null;
      description = "Send each client IP to the same replica (and split share) while it serves.";
    };
    tcpPort = mkOption {
      type = types.nullOr types.port;
      default = null;
      example = 5432;
      description = "Forward TCP connections on this port of the proxy instead of routing HTTP; `host` and `path` must stay unset.";
    };
    tls = mkOption {
      type = types.nullOr (strictSubmodule {
        certSecret = mkOption {
          type = types.str;
          description = "`_fleet` secret holding the PEM certificate chain, leaf first.";
        };
        keySecret = mkOption {
          type = types.str;
          description = "`_fleet` secret holding the PEM private key.";
        };
      });
      default = null;
      description = "Serve the route over HTTPS on the proxy's TLS listener, choosing the certificate by SNI.";
    };
    allowedCallers = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Accept only clients presenting the X.509-SVID of one of these services (requires `tls`).";
    };
  };

  federationPeer = strictSubmodule {
    endpoint = mkOption {
      type = types.str;
      example = "fleet-east.example.com:7404";
      description = "`host:port` of the peer server's federation listener.";
    };
    trustDomain = mkOption {
      type = types.str;
      example = "east.internal";
      description = "The peer's SPIFFE trust domain.";
    };
    caCert = mkOption {
      type = types.str;
      description = ''
        PEM of the peer's root CA certificate (its CA signer's
        `ca-cert.pem`, by default `/var/lib/ekafleet-ca/ca-cert.pem`). The
        peer's servers must chain to it.
      '';
    };
  };

  federation = strictSubmodule {
    exportServices = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        Default-namespace services that peers may discover, as
        `<svc>.<this fleet's name for the peer>.federation.<domain>` on their side.
      '';
    };
    peers = mkOption {
      type = types.attrsOf federationPeer;
      default = { };
      description = ''
        Peer clusters, keyed by a local name. Their services resolve as
        `<svc>.<name>.federation.<domain>`, and their trust bundles are
        served to workloads.
      '';
    };
  };

  externalService = strictSubmodule {
    addresses = mkOption {
      type = types.nonEmptyListOf types.str;
      example = [ "10.0.0.50:5432" ];
      description = "`ip:port` endpoints (IPv4).";
    };
    healthCheck = mkOption {
      type = types.nullOr (strictSubmodule {
        type = mkOption {
          type = types.enum [
            "tcp"
            "http"
          ];
          description = "`tcp` connects; `http` sends GET `path` and passes on 2xx/3xx.";
        };
        path = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "HTTP request path (default `/`).";
        };
        interval = mkOption {
          type = types.ints.positive;
          default = 10;
          description = "Seconds between checks.";
        };
        timeout = mkOption {
          type = types.ints.positive;
          default = 2;
          description = "Seconds before a check fails.";
        };
      });
      default = null;
      description = ''
        Checked from the server. An address failing two checks in a row is
        left out of DNS until a check passes.
      '';
    };
  };

  # `NamespaceConfig`.
  namespace = strictSubmodule {
    quota = mkOption {
      type = strictSubmodule (
        lib.genAttrs [ "cpu" "memory" "disk" "instances" "services" ] (
          name:
          mkOption {
            type = types.nullOr types.ints.unsigned;
            default = null;
            description =
              {
                cpu = "Total CPU requests, in millicores.";
                memory = "Total memory requests, in MB.";
                disk = "Total disk requests, in MB.";
                instances = "Total instances.";
                services = "Number of services.";
              }
              .${name};
          }
        )
      );
      default = { };
      description = ''
        Limits on what the namespace's services may request in total, checked
        at apply. Each service counts at its most instances. Unset is unlimited.
      '';
    };
  };

  admissionWebhook = strictSubmodule {
    name = mkOption { type = types.str; };
    url = mkOption { type = types.str; };
    failPolicy = mkOption {
      type = types.enum [
        "fail"
        "ignore"
      ];
      default = "fail";
    };
    timeoutSeconds = mkOption {
      type = types.ints.unsigned;
      default = 10;
    };
  };
  # `KeylessIdentityConfig`.
  keylessIdentity = strictSubmodule {
    subject = mkOption {
      type = types.str;
      description = "Signer SAN identity (email or URI), matched exactly.";
    };
    issuer = mkOption {
      type = types.str;
      description = "OIDC issuer that authenticated the signer, matched exactly.";
    };
  };

  # `SignaturePolicyConfig`.
  signaturePolicy = strictSubmodule {
    publicKeyPem = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Cosign public key (ECDSA P-256 or Ed25519 SPKI PEM). Mutually exclusive with `keyless`.";
    };
    keyless = mkOption {
      type = types.nullOr (strictSubmodule {
        fulcioRootsPem = mkOption {
          type = types.str;
          description = "PEM bundle of trusted Fulcio CA certificates.";
        };
        identities = mkOption {
          type = types.listOf keylessIdentity;
          description = "Accepted signer identities.";
        };
        rekorPublicKeyPem = mkOption {
          type = types.str;
          description = "Rekor transparency-log public key (ECDSA P-256 SPKI PEM).";
        };
      });
      default = null;
      description = "Sigstore keyless verification. Mutually exclusive with `publicKeyPem`.";
    };
    enforce = mkOption {
      type = types.bool;
      default = true;
      description = "Refuse unsigned images. When false, failures are only warnings.";
    };
  };

in
{
  options.fleet = {
    name = mkOption {
      type = types.str;
      description = "Fleet name.";
    };
    domain = mkOption {
      type = types.str;
      description = "SPIFFE trust domain for fleet identities.";
    };
    services = mkOption {
      type = types.attrsOf service;
      default = { };
      description = "Services managed by the fleet, keyed by name.";
    };
    machines = mkOption {
      type = types.attrsOf machine;
      default = { };
      description = "Statically declared machines, keyed by name.";
    };
    nodePools = mkOption {
      type = types.attrsOf nodePool;
      default = { };
      description = "Node pools, keyed by name.";
    };
    secretEngines = mkOption {
      type = types.attrsOf secretEngine;
      default = { };
      description = "Database engines issuing `dynamic` secrets, keyed by name.";
    };
    storageClasses = mkOption {
      type = types.attrsOf storageClass;
      default = { };
      description = ''
        Named storage classes for volumes, keyed by name (a DNS label;
        `local` and `zfs` are built in).
      '';
    };
    externalServices = mkOption {
      type = types.attrsOf externalService;
      default = { };
      description = ''
        Services outside the fleet, resolvable on every node as
        `<name>.external.<domain>`.
      '';
    };
    ingress = mkOption {
      type = types.attrsOf ingressRoute;
      default = { };
      description = "HTTP and TCP routes served by the ingress proxy of selected nodes, keyed by name.";
    };
    federation = mkOption {
      type = federation;
      default = { };
      description = "Trust and service discovery shared with peer clusters.";
    };
    webhooks = mkOption {
      type = types.listOf eventWebhook;
      default = [ ];
      description = "Webhooks notified of fleet events.";
    };
    namespaces = mkOption {
      type = types.attrsOf namespace;
      default = { };
      description = "Namespace settings (quotas), keyed by namespace name.";
    };
    admissionWebhooks = mkOption {
      type = types.listOf admissionWebhook;
      default = [ ];
      description = "Admission webhooks validating deployments.";
    };
    policies = mkOption {
      # Policy rules are validated server-side; accept opaque attrsets here.
      type = types.listOf (types.attrsOf types.anything);
      default = [ ];
      description = "Organizational policy rules evaluated during plan/apply.";
    };
    alerts = mkOption {
      type = types.listOf alertRule;
      default = [ ];
      description = "Threshold alert rules on node and service metrics.";
    };
    signaturePolicy = mkOption {
      type = types.nullOr signaturePolicy;
      default = null;
      description = ''
        Cosign signature policy for every container image. The server verifies
        it when pinning image digests at apply, and agents verify it again
        before pulling.
      '';
    };
  };
}
