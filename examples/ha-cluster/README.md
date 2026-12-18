# Three-Server HA Cluster

A highly available control plane of three Raft servers, plus two workers
running a small two-tier application. Built with the NixOS module, from
first boot to a deployed fleet. The `ha-example` NixOS VM test
(`nix/tests/ha-example.nix`) runs these exact host modules and `fleet.nix`.

## What this demonstrates

- Three servers forming one Raft cluster with `peers`. server2 and
  server3 start from a key bundle sealed on server1, so all three issue
  identities under the same root CA.
- Agents given every server, following whichever one leads.
- Workers joining with one-time join tokens, exchanged for node SVIDs.
- `web` calling `backend` by its fleet DNS name over the WireGuard mesh,
  with `backend` reachable only from `web`'s nodes (`allowedCallers`).
- `whoami` fetching its X.509-SVID from the SPIFFE Workload API with a
  stock SPIFFE client (`spire-agent api fetch x509`).
- Losing the leader: the other two elect a new one, the agents follow it,
  and the services keep running.

## Layout

| File | What it is |
|------|------------|
| `cluster.nix` | The machines: domain, server ids and addresses, worker names |
| `hosts/server.nix` | NixOS module of a server (`services.ekafleet.server`) |
| `hosts/worker.nix` | NixOS module of a worker (`services.ekafleet.agent`) |
| `fleet.nix` | The services: `backend`, `web`, `whoami` |
| `flake.nix` | Exposes `fleet` (for `ekafleet apply`) and `nixosModules.{server,worker}` |

## 1. Describe the machines

Edit `cluster.nix`: each server's `address` must be an IP address reachable
from the other servers and from the workers on port 7400. Host names don't
work there, because server certificates carry no host names. Host names must match the
keys (`server1`, ..., `worker2`), since the modules pick their entry by
`networking.hostName`.

Add the modules to each machine's NixOS configuration, next to its
hardware configuration:

```nix
# In your machines' flake
{
  inputs.ha-cluster.url = "path:/path/to/examples/ha-cluster";

  outputs = { nixpkgs, ha-cluster, ... }: {
    nixosConfigurations.server1 = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./server1/hardware-configuration.nix
        ha-cluster.nixosModules.server
        { networking.hostName = "server1"; }
      ];
    };
    # server2, server3 alike; worker1 and worker2 with nixosModules.worker
  };
}
```

## 2. Bring up the servers

Every server reads its secrets from `/var/lib/ekafleet-secrets` (root only).
They are passed to the units as systemd credentials. Put the same admin token
on all three:

```sh
# On each server
install -m 0400 /dev/stdin /var/lib/ekafleet-secrets/admin-token <<< "$ADMIN_TOKEN"
```

Deploy server1 first. It creates the cluster's keys (fleet key, root CA,
binary cache key, JWT-SVID key). Seal them into a bundle:

```sh
# On server1
ekafleet keys export --data-dir /var/lib/ekafleet-server --ca-dir /var/lib/ekafleet-ca \
  --domain fleet.internal --passphrase-file ./bundle-pass --out ./key-bundle
```

Copy `key-bundle` and the passphrase (at least 12 characters) to server2 and
server3 as `/var/lib/ekafleet-secrets/key-bundle` and
`/var/lib/ekafleet-secrets/key-bundle-passphrase` (mode 0400). Then deploy
them. The module imports the bundle before every start.

server1 has the lowest id, so it forms the cluster once a majority of the
listed servers answer. Check from any server:

```sh
export EKAFLEET_TOKEN=$ADMIN_TOKEN EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem
export EKAFLEET_SERVER=10.0.0.11:7400,10.0.0.12:7400,10.0.0.13:7400
ekafleet raft status      # one leader, three voters
```

The CLI accepts every server and finds the leader itself.

## 3. Join the workers

For each worker, create a join token bound to its name. Copy it, together with
the fleet CA certificate, into the worker's `/var/lib/ekafleet-secrets`:

```sh
ekafleet token create --type agent --node worker1 > worker1.token
scp worker1.token  root@worker1:/var/lib/ekafleet-secrets/join-token
scp /var/lib/ekafleet-ca/ca-cert.pem root@worker1:/var/lib/ekafleet-secrets/ca.pem
```

Deploy the worker, or restart `ekafleet-agent` if it is already running. It
exchanges the token for a 24-hour node SVID, renews it from then on, and
joins the WireGuard mesh. You can delete the token file afterwards.

```sh
ekafleet status           # worker1 and worker2, healthy
```

## 4. Deploy the services

```sh
ekafleet apply --flake /path/to/examples/ha-cluster
```

The leader evaluates `fleet`, builds the three services, and assigns them.
`backend` is placed first, because `web` lists it in `allowedTargets`. Each
service runs one replica per worker. On a worker:

```sh
curl http://127.0.0.1:8000/
# web on worker1 -> backend on worker2   (or worker1: DNS names both)
```

The workers' firewalls admit service ports only over the mesh. To serve
`web` to the outside, give it an [ingress route](../../docs-src/operations/proxy.md)
or open port 8000.

`web` looks up `backend.service.fleet.internal`. Each agent answers DNS on
127.0.0.1:53 from the records the leader pushes it. The name resolves to the
mesh addresses of the workers serving `backend`.

`whoami` prints its SPIFFE ID every ten minutes:

```sh
journalctl -u ekafleet-whoami -o cat
#   X509v3 Subject Alternative Name: critical
#       URI:spiffe://fleet.internal/service/whoami
```

It gets nothing from ekafleet but `SPIFFE_ENDPOINT_SOCKET`. The agent
identifies it from its systemd cgroup, so no process outside the
`ekafleet-whoami` unit can obtain this SVID.

## 5. Lose a server

Power off the leader. Within seconds the other two elect a new one, which
`ekafleet raft status` shows. The agents reconnect to it. Services keep
running throughout, and DNS keeps answering from the agents' last records.
Tokens and state written before the crash remain valid. When the old leader
comes back, it rejoins as a follower.

Two of three servers must be up for the control plane to accept changes.
To replace a server for good, use `ekafleet raft remove` / `raft add`; see
[High Availability](../../docs-src/operations/high-availability.md).
