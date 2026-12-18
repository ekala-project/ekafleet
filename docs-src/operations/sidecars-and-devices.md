# Sidecars & Devices

## Sidecars

A sidecar is a helper process that runs next to a service on every node
the service runs on, such as a log shipper, a metrics exporter or a
local proxy. It runs with the service's identity, network, mounts and
limits.

```nix
services.web = {
  command = "${pkgs.myapp}/bin/web";
  secrets.api-key = { };
  sidecars = [
    {
      name = "log-shipper";
      command = "${pkgs.fluent-bit}/bin/fluent-bit -c /etc/fluent-bit.conf";
      environment.OUTPUT = "stdout";
    }
  ];
};
```

Each sidecar runs as its own systemd unit,
`ekafleet-<service>@<sidecar>.service`, bound to the service's unit:

- **Lifecycle.** The sidecar starts after the service, and restarts and
  stops with it. If it exits on its own, systemd starts it again after 5
  seconds. Removing the sidecar from the config, or removing the
  service, removes the sidecar's unit.
- **What it shares.** The sidecar shares the service's network
  namespace, volumes, `/run/secrets`, rendered templates and device
  instances. It also shares the stop signal and grace period. Its
  environment is the service's, with the sidecar's own `environment`
  on top, plus `EKAFLEET_SERVICE=<service>` and
  `EKAFLEET_SIDECAR=<sidecar>`.
- **Limits.** A service with sidecars runs in a slice of its own,
  `system-ekafleet-<service>.slice`, and the sidecars run there too.
  The service's resource limits (`resources.cpu.limit`,
  `resources.memory.limit`, `cgroupControls`) are set on the slice, so
  they cover the service and its sidecars together. Metrics and
  `egressRules` cover the whole slice.
- **Identity.** A sidecar attests to the SPIFFE Workload API as its
  service: it gets the service's SVIDs and nothing else. No sidecar
  unit can attest as another service, because service names cannot
  contain `@`.
- **Health.** If a sidecar is restarting, the instance reports
  `Starting`. If systemd gives up on it, the instance reports `Failed`.
  Probes still check only the service, and a failing sidecar does not
  restart the service.
- **Logs and templates.** `ekafleet logs <service>` includes the
  sidecars. A template with `changeSignal` signals them too.

Only native (`command`) services have sidecars. A container runs its own
processes, so a container with `sidecars` is rejected at plan and apply.
Sidecar names are DNS labels, each used once within its service.
Commands are a single line.

## Device instances

A machine declares its devices, such as GPUs, by class. Each instance
is a device node that only one service on the machine can hold at a
time. `shared` lists nodes that every holder of the class needs, such as
a driver's control device:

```nix
machines.gpu-1 = {
  targetHost = "10.0.1.20";
  capacity = { cpu = 16000; memory = 65536; };
  devices.gpu = {
    instances = [ "/dev/nvidia0" "/dev/nvidia1" "/dev/nvidia2" "/dev/nvidia3" ];
    shared = [ "/dev/nvidiactl" "/dev/nvidia-uvm" ];
  };
};
```

A service asks for instances with `resources.extended`:

```nix
services.train.resources.extended.gpu = 2;
```

How instances are scheduled and assigned:

- **Capacity.** The instance count is the machine's capacity of that
  extended resource, so the scheduler places a replica only where enough
  instances exist. If `extendedResources` also names the class, the two
  counts must agree. A replica that asks for extended resources runs at
  most once per node.
- **Assignment.** The server picks the instances each replica gets and
  records them in Raft. A service keeps the instances it holds across
  reconciliations, restarts and leader changes. A new request is filled
  in the declared order from what is free. Instances of a service that
  leaves a node are released.
- **Shortage.** If a node cannot give a service every instance it asks
  for, the service does not run there, and the server logs an error.
  A request for more instances than any machine declares is rejected at
  plan and apply.
- **Visibility.** `ekafleet status`, `ekafleet services` and
  `GET /v1/services` show which instances each replica holds.

How the agent confines access:

- **Device policy.** On a machine that declares devices, every unit
  ekafleet runs gets `DevicePolicy=closed`. Units can open only the
  standard pseudo devices and pseudo-terminals, plus a
  `DeviceAllow=` for each instance and shared node the service holds.
  The cgroup checks device numbers, so another service's instance stays
  closed even through a node the service makes itself.
- **Native services.** These see the host's `/dev`, with the machine's
  other device nodes made inaccessible.
- **Containers.** These get their held nodes bound into their private
  `/dev`.
- **Environment.** `EKAFLEET_DEVICES_<CLASS>` lists the instances held,
  comma separated, for example `EKAFLEET_DEVICES_GPU=/dev/nvidia1,/dev/nvidia2`.
  Sidecars hold the same instances as their service.

On machines that declare no devices, nothing changes.

**Limitations:**

- Because the policy is closed, a service on a device machine cannot
  open other devices, such as `/dev/fuse`, `/dev/kvm` or
  `/dev/net/tun`, unless it holds them as instances or shared nodes of a
  class.
- Machines provisioned by pool autoscaling declare no devices.
