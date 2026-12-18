# Standalone Fleet on Non-NixOS Hosts (Nix + systemd)

Run ekafleet on ordinary Linux distributions (Debian, Ubuntu, Fedora, Arch,
...) that have the **Nix package manager** and **systemd**, without NixOS and
without the NixOS module.

## What this demonstrates

- Deploying services on a non-NixOS host using only Nix + systemd
- Per-service supervision as generated systemd units (no full-OS activation)
- Service closures materialized directly from the Nix store
- `nix profile` fallback on flakes-only installs where `nix-env` is absent

## How it differs from the NixOS path

| | NixOS module | Standalone (this example) |
|---|---|---|
| Init system | systemd | systemd |
| Unit management | ekafleet agent | ekafleet agent |
| OS activation | `system.build.toplevel` + `activate` | none — per-service units only |
| Store paths | Nix store | Nix store |
| Host OS | NixOS / EkaOS | any Linux distro with Nix |

The agent supervises each service as an individual systemd unit and realizes
its runtime closure from the Nix store. It never performs a full-OS switch on a
foreign distro, so no `/run/current-system` or NixOS module is required.

## Prerequisites (each host)

- [Nix](https://nixos.org/download) installed (the flakes-enabled `nix` CLI is
  sufficient; `nix-env` is optional)
- `systemd` as the init system (`systemctl` available)
- the `ekafleet` binary:

  ```bash
  nix profile install --profile /nix/var/nix/profiles/ekafleet github:ekala-project/ekaos-fleet
  ```

## Try it locally

`<your-fleet-flake>` is a flake that exposes this `fleet.nix` as its `fleet` output (see the quickstart, step 4); the server evaluates it.

```bash
ekafleet dev
ekafleet plan --flake <your-fleet-flake> --server 127.0.0.1:7400
```

## Deploy for real

```bash
# Start the server on one host (can itself be non-NixOS with Nix + systemd)
ekafleet server --data-dir /var/lib/ekafleet --domain fleet.internal

# On the control host: a one-time join token for each worker (its host
# name), and the server's CA certificate. Copy both to the worker.
ekafleet token create --type agent --node worker-1

# On each worker host: install Nix and ekafleet (above), then join with the
# unit file in this directory
mkdir -p /etc/ekafleet
cp ca.pem /etc/ekafleet/ca.pem
(umask 077; printf '%s' "<token>" > /etc/ekafleet/join-token)
sed 's/SERVER_ADDR/server-ip:7400/' ekafleet-agent.service > /etc/systemd/system/ekafleet-agent.service
systemctl daemon-reload && systemctl enable --now ekafleet-agent

# Apply the configuration from the control host
ekafleet apply --flake <your-fleet-flake>
```

The node name is the host name (`%H` in the unit). The join token is used once:
the node keeps its SVID in `/var/lib/ekafleet-agent` and reconnects with it.

The `standalone-host` NixOS VM test (`nix/tests/standalone-host.nix`) follows
these steps on a host without the ekafleet module or `nix-env`.

## Upgrading ekafleet

The unit runs ekafleet from `/nix/var/nix/profiles/ekafleet`, the profile
`ekafleet upgrade` switches, so these hosts upgrade with the rest of the
fleet. The upgrade adds a generation holding the new ekafleet package itself
(not a `nix profile` environment) and rolls back to the previous generation
if the host does not reconnect on the new build. To pick a build by hand
afterwards, point the profile at it with
`nix build --profile /nix/var/nix/profiles/ekafleet <installable>` and
restart the unit.

## Flakes-only hosts

On installs that ship only the modern `nix` CLI (no `nix-env` on `PATH`), the
agent automatically falls back to `nix profile install --profile ...` when it
needs to update a Nix profile. No extra configuration is required.
