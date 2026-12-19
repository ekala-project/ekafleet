# Upgrading ekafleet

`ekafleet upgrade` moves every host in the fleet to another ekafleet build,
one host or batch at a time. The leader builds the target and serves it from
its signed binary cache. Each host fetches it, switches its ekafleet profile
and restarts its ekafleet units. A host that does not come back on the new
build rolls itself back, and the upgrade stops there.

```sh
ekafleet upgrade github:ekala-project/ekafleet/v0.3.0 --dry-run   # the plan
ekafleet upgrade github:ekala-project/ekafleet/v0.3.0              # run it
ekafleet upgrade status                                           # progress, or the last result
```

## What a host needs

- **Its units run ekafleet from `/nix/var/nix/profiles/ekafleet`.** The NixOS
  module starts every unit (`ekafleet-ca-signer`, `ekafleet-server`,
  `ekafleet-agent`, `ekafleet-proxy`) from that profile once it exists, and
  from the configured `package` until then. The standalone unit in
  `examples/standalone-nonnixos` runs from the profile too.
- **An agent that can upgrade.** The agent runs as root under systemd, from the
  Nix store, with `systemctl`, `systemd-run` and `nix-store` on its `PATH`. It
  reports in its heartbeats whether it can upgrade the host, and why not.
  Agents older than this feature report nothing, so the first move to a build
  that has `ekafleet upgrade` is a normal `nixos-rebuild` (or profile switch).
- **Server hosts run an agent too**, which says which Raft server runs on the
  host (`--local-server-id`, set by the module on a combined node) and restarts
  the server's units with its own (`--upgrade-units`). A Raft voter that no
  connected agent claims blocks the upgrade, since nothing could restart it.

`ekafleet upgrade --dry-run` lists every host with what would happen to it.
Hosts that cannot upgrade are `blocked`, with the reason, and the upgrade does
not start while any are.

## The target

The target is a store path or a flake reference. The leader realises it with
`nix build`, so a flake reference is built on the leader, and keeps it rooted
under its data directory while the upgrade runs. The closure must hold an
executable `bin/ekafleet` that prints `ekafleet <version>` for `--version`.

Hosts fetch the closure only from the leader's binary cache, which serves it
only while the upgrade runs. Each host checks the cache's ed25519 signature
on the narinfo, that its copy has the signed NAR hash, and that
`bin/ekafleet` is the binary the leader named and runs, before it switches.

## Order

1. **Agent-only hosts**, `--max-parallel` at a time (default 1).
2. **Hosts of follower servers**, one at a time, so the cluster keeps its
   quorum.
3. **The leader's host**, last.

Before its own host is upgraded, the leader hands leadership to a follower
that already runs the new build. openraft has no leadership transfer, so the
leader steps down by itself: it waits until that follower has every log entry,
turns its own election timer off, and asks the follower (a server-to-server
`Elect` call over mTLS, honoured only for the asking leader's current term) to
stand for election now. Once the follower leads, the old leader turns its
timer back on. If no follower takes over after three tries, the upgrade halts
without touching the leader's host. A single server upgrades its own host
without a handover; agents and the CLI reconnect once it is back.

Hosts that are not connected when the upgrade is planned are `skipped` and
stay on their build; so are hosts that already run the target.

## Health gate and rollback

For each host:

1. The leader sends the closure and a rollback window (`--deadline` + 30 s).
2. The agent fetches and checks the closure, arms a transient systemd timer
   (`ekafleet-upgrade-guard-<id>`) that rolls the profile back when the window
   ends, adds a profile generation, answers, and restarts its units through a
   second transient timer, so the restart outlives the agent's own process.
3. The host passes once its agent, and the server on it, report the new binary
   (the canonical path of `/proc/self/exe`) within `--deadline` seconds
   (default 180).
4. The leader then confirms the host. The agent stops the rollback timer and
   keeps two profile generations.

If the host does not come back in time, or cannot be confirmed, the leader
marks it `failed` and waits for the host's timer to switch the profile back to
the previous generation (or remove it, if there was none) and restart its
units. Once the host reports its previous build, it shows as `rolled-back` and
the upgrade ends `failed`. Hosts upgraded before it stay upgraded; to move
them back, upgrade to the previous build.

## Leader changes and restarts

The upgrade's record lives in Raft, and each step is recorded before it is
taken. When leadership moves, during the handover or after a failure, the new
leader picks the upgrade up where it stopped: it realises the closure again
(rebuilding the target if it is a flake reference it lacks) and carries on
with the host in flight. The CLI follows the upgrade across leader changes
and restarts; `--detach` returns as soon as it has started.

## Status, events and audit

`ekafleet upgrade status` (any token that may read the fleet) shows the
running or last upgrade: the target, the build and version, who started it,
and each host's batch, state and detail. Host states are `pending`,
`upgrading`, `upgraded`, `skipped`, `blocked` (dry run), `failed` and
`rolled-back`. `-o json` gives the same as JSON, or `null` when no upgrade
has run.

Starting an upgrade needs a fleet-wide admin token and is audited
(`ekafleet audit --action upgrade`). Progress is recorded as
`upgrade.started`, `upgrade.node_upgraded`, `upgrade.node_failed`,
`upgrade.succeeded` and `upgrade.failed` events.

## Pre-upgrade snapshot

Before it starts the upgrade, the CLI takes a Raft snapshot and saves it on
the machine it runs on, mode 0600 (`--snapshot <file>`, default
`ekafleet-pre-upgrade-<time>.bin`). The snapshot holds the fleet state in the
clear, so it is not written to the servers' disks, whose Raft state is
encrypted. `ekafleet restore <file>` puts it back.

## Going back to the configured package

Once a host's profile exists, its units run from the profile, whatever the
module's `package` says. To move a host back to the package, upgrade the fleet
to the package's store path, or remove the profile
(`rm /nix/var/nix/profiles/ekafleet`) and restart the ekafleet units.
