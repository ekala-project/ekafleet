# Storage & Volumes

A service's `volumes` hold the data that outlives a restart. Each volume's
`storageClass` says where that data lives:

| Class | Where the data lives | Moves on reschedule | Snapshots | Reclaim (`reclaimRetain = false`) |
|-------|----------------------|---------------------|-----------|-----------------------------------|
| `local` (default) | A directory on the node | Copied as a tar stream | Directory copies | Deleted with its snapshots |
| `zfs` | A ZFS dataset on the node, with a quota | Copied with `zfs send` / `zfs receive` | ZFS snapshots | `zfs destroy -r` |
| A `storageClasses` name (NFS) | A directory of an NFS export | Never moves: every node mounts it | None | Never deleted (must be retained) |

Whatever the class, the agent bind-mounts the volume into the service's unit
at `mountPath`. On the node it sits under a directory only root can enter,
so other services and users never see it.

A class that is not `local`, `zfs` or declared in `storageClasses` fails
validation, and the error names the volume:

```
services.db.volumes[0].storageClass: unknown storage class 'fast' (volume 'data'); use 'local', 'zfs' or a name declared in storageClasses
```

## local

The volume is the directory `<dataDir>/volumes/<service>/<volume>` on the
node running the service. `sizeMb` is advisory: it counts against the
machine's `capacity.disk` when the scheduler places the service, and the
destination's free disk is checked before a move, but nothing enforces it.

## zfs

Each volume is its own dataset `<parent>/<service>/<volume>` under the
node's parent dataset, with a `quota` of the volume's `sizeMb`, mounted at
`<dataDir>/zfs-volumes/<service>/<volume>`. `<parent>/<service>` only
groups them (`canmount=off`). A zfs volume needs a `sizeMb`.

Give a node a parent dataset with the NixOS module (ZFS must be enabled on
the host, and the pool and parent dataset must exist; the agent creates
neither):

```nix
boot.supportedFilesystems = [ "zfs" ];
networking.hostId = "8425e349";
services.ekafleet.agent.zfs.parentDataset = "tank/ekafleet";
```

or with `ekafleet agent --zfs-parent-dataset tank/ekafleet` elsewhere. The
embedded agent of `ekafleet server --embedded-agent` has no parent dataset;
a server that should hold zfs volumes runs a separate agent, as the module
does.

**Placement.** Agents report their storage on every heartbeat. A service with
zfs volumes goes only to nodes with a usable parent dataset whose size (used
plus available) still holds the quotas of the zfs volumes placed there.
Before a move, the destination must also have that much space available.
If no node qualifies, the service is not placed, and the plan, the apply
messages and a `placement.blocked` event say why for each node:

```
warning: service 'db': db-0 cannot be placed: no feasible machines; alpha has no zfs parent dataset; beta has 200 MB of 448 MB zfs capacity left, the zfs volumes need 4096 MB
```

A node that has not reported its storage yet (an agent from before storage
classes, or just after a server restart) keeps the services it runs but
takes no new zfs or NFS volumes.

**Quotas** follow the declaration: changing `sizeMb` changes the quota on the
next deploy. If ZFS refuses (the data no longer fits) the agent logs a
warning and keeps the old quota.

**Snapshots** are ZFS snapshots of the volume's dataset, named like local
ones (`20261217T101500Z`). ZFS rolls back only to a dataset's latest
snapshot, so restoring an older one is refused while newer snapshots exist;
delete those first. Snapshots stay on the node that took them.

**Moves.** When a stateful service moves, the destination asks the source
for each zfs volume over the volume transfer listener (TCP 7403 on the
mesh, both ends authenticated with their node SVIDs, as for local volumes).
The source snapshots the dataset (`move-<stamp>`) and streams `zfs send`
into the connection. When both nodes still hold the snapshot of the last
move between them, the stream is incremental. Otherwise it is a full
stream, received into a staging dataset (`<dataset>:incoming`) that
replaces the volume only once complete. The destination always sets the
received dataset's `mountpoint` itself: a stream cannot choose where
anything is mounted. The pre-flight, health gate,
revert and discard work as for local volumes (see
[Data Migration on Reschedule](./scaling.md#data-migration-on-reschedule)).
A copy that is discarded is destroyed with its snapshots.

**Reclaim.** Volumes declared with `reclaimRetain = false` carry the user
property `ekafleet:reclaim=on`; once their service is no longer assigned to
the node, their dataset is destroyed with `zfs destroy -r`. Datasets with
`reclaimRetain = true` are kept.

## NFS

Declare an NFS storage class once, then use its name as a volume's
`storageClass`:

```nix
storageClasses.shared = {
  type    = "nfs";
  server  = "nfs.internal";   # host name or IP address
  path    = "/export/fleet";  # absolute export path
  options = [ "nfsvers=4.2" "hard" ];
};

services.web.volumes = [
  {
    name          = "media";
    mountPath     = "/srv/media";
    storageClass  = "shared";
    accessMode    = "ReadWriteMany";
    reclaimRetain = true;
  }
];
```

Each volume is the directory `<path>/<service>/<volume>` of the export,
mounted by the agent at `<dataDir>/nfs-volumes/<service>/<volume>`, always
with `nosuid,nodev` (the options `suid` and `dev` are refused). The agent
creates the directory on first use through a short-lived mount of the
export, so the export must let root create directories (`no_root_squash`),
or the directories must exist already. Nodes need NFS client support and
`mount.nfs`, which `services.ekafleet.agent.nfs.enable = true` provides;
services with NFS volumes are placed only on nodes that report it.

If the server cannot be reached, the service waits on that node and the
agent retries the mount every 10 seconds.

**Sharing.** Every node mounts the same directory, so the data never moves:
a stateful service starts on its new node at once, with no transfer. With
`accessMode = "ReadWriteMany"` a service may run any number of replicas, on
any nodes. A `ReadWriteOnce` NFS volume needs a single replica, so
validation refuses one for services with more than one replica, `system`
and `sysbatch` jobs, and autoscaling to more than one.

**No snapshots.** Snapshot the export on the NFS server. `ekafleet volume
snapshot create|restore|delete` refuse NFS volumes.

**Never deleted.** NFS volumes must declare `reclaimRetain = true`: once a
service is no longer assigned to a node, that node only unmounts its
volumes, and the data stays on the export until you remove it there.
