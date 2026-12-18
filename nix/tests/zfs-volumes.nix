{ pkgs, lib }:

# ZFS volumes on two mesh nodes, each with a pool on its own virtual disk:
#
#   a stateful service's `zfs` volume is a dataset under the agent's parent
#   dataset, with the volume's size as its quota; snapshots are ZFS
#   snapshots, restored by rolling back; draining the node moves the
#   service and its data with `zfs send | zfs receive` over the mesh
#   (node-SVID mTLS), and the source destroys its dataset since
#   `reclaimRetain` is off. A service whose zfs volumes fit no node is not
#   placed, and the plan says why.
let
  inherit (pkgs) coreutils;

  mkFlake =
    extra:
    pkgs.writeTextDir "flake.nix" ''
      {
        outputs = _: {
          fleet = {
            name = "zfs-volumes-test";
            domain = "fleet.internal";
            machines.alpha = {
              targetHost = "alpha";
              capacity = { cpu = 2000; memory = 1024; };
            };
            machines.beta = {
              targetHost = "beta";
              capacity = { cpu = 2000; memory = 1024; };
            };
            services.db = {
              command = "${coreutils}/bin/sleep infinity";
              volumes = [
                {
                  name = "data";
                  mountPath = "/var/lib/db";
                  storageClass = "zfs";
                  sizeMb = 64;
                  reclaimRetain = false;
                }
              ];
              resources = { cpu.request = 100; memory.request = 64; };
              scheduling = {
                type = "stateful";
                replicas = 1;
                update = { minHealthyTime = 0; healthyDeadline = 60; };
              };
            };
            ${extra}
          };
        };
      }
    '';
  fleetFlake = mkFlake "";
  # More quota than either pool holds.
  hugeFlake = mkFlake ''
    services.huge = {
      command = "${coreutils}/bin/sleep infinity";
      volumes = [
        {
          name = "blob";
          mountPath = "/var/lib/blob";
          storageClass = "zfs";
          sizeMb = 100000;
        }
      ];
      resources = { cpu.request = 100; memory.request = 64; };
      scheduling.type = "stateful";
    };
  '';
  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );

  agentNode =
    { nodes, ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      boot.supportedFilesystems = [ "zfs" ];
      networking.hostId = "e4a7f0c1";
      virtualisation.emptyDiskImages = [ 512 ];
      virtualisation.memorySize = 1536;

      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
        zfs.parentDataset = "tank/ekafleet";
      };

      environment.systemPackages = [ pkgs.iproute2 ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-zfs-volumes";

  nodes.server =
    { ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "cluster-token";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
      };

      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        flake-registry = "";
      };

      networking.firewall.allowedTCPPorts = [ 7400 ];
      environment.systemPackages = [ pkgs.ekaos-fleet ];
    };

  nodes.alpha = agentNode;
  nodes.beta = agentNode;

  testScript =
    { nodes, ... }:
    ''
      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )
      AGENTS = {"alpha": alpha, "beta": beta}
      DATASET = "tank/ekafleet/db/data"
      VOLUME = "/var/lib/ekafleet/zfs-volumes/db/data"

      def main_pid(machine):
          return machine.succeed(
              "systemctl show -p MainPID --value ekafleet-db.service"
          ).strip()

      def in_service(machine, path):
          """Read a file through the service's own mount namespace."""
          return machine.succeed(f"cat /proc/{main_pid(machine)}/root{path}").strip()

      def zfs_get(machine, prop, dataset=DATASET):
          return machine.succeed(f"zfs get -H -p -o value {prop} {dataset}").strip()

      def running_on():
          for name, machine in AGENTS.items():
              if machine.execute("systemctl is-active ekafleet-db.service")[0] == 0:
                  return name
          return None

      def install_flake(flake, path):
          server.succeed(f"mkdir -p {path}")
          server.succeed(f"cp {flake}/flake.nix ${flakeLock} {path}/")
          server.succeed(f"mv {path}/*-flake.lock {path}/flake.lock")
          server.succeed(f"chmod -R a+rX {path}")

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

      with subtest("each agent has a pool on its own disk"):
          for machine in AGENTS.values():
              machine.wait_for_unit("multi-user.target")
              machine.succeed("zpool create -O mountpoint=none tank /dev/vdb")
              machine.succeed("zfs create tank/ekafleet")

      with subtest("both agents join the mesh"):
          for name, machine in AGENTS.items():
              machine.succeed("mkdir -p /etc/ekafleet")
              machine.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
              token = server.succeed(
                  f"{CLI} token create --type agent --node {name}"
              ).strip()
              machine.succeed(
                  f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)"
              )
              machine.systemctl("restart ekafleet-agent.service")
          for machine in AGENTS.values():
              machine.wait_until_succeeds("ip -4 addr show wg-fleet | grep -q 10.100.", timeout=90)

      with subtest("the service runs on its own dataset, with the volume's quota"):
          install_flake("${fleetFlake}", "/var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve")
          source_name = None
          for _ in range(120):
              source_name = running_on()
              if source_name:
                  break
              alpha.sleep(1)
          assert source_name, "db never started"
          source = AGENTS[source_name]
          dest_name = next(n for n in AGENTS if n != source_name)
          dest = AGENTS[dest_name]

          assert zfs_get(source, "quota") == str(64 * 1024 * 1024)
          assert zfs_get(source, "mountpoint") == VOLUME
          assert zfs_get(source, "ekafleet:reclaim") == "on"
          assert zfs_get(source, "canmount", "tank/ekafleet/db") == "off"
          source.succeed(f"findmnt -n -t zfs {VOLUME}")
          # The service writes through its mount; the data lands in the dataset.
          source.succeed(f"echo v1 > /proc/{main_pid(source)}/root/var/lib/db/state")
          assert source.succeed(f"cat {VOLUME}/state").strip() == "v1"
          # The quota holds inside the service.
          source.fail(
              f"dd if=/dev/urandom of=/proc/{main_pid(source)}/root/var/lib/db/fill bs=1M count=200"
          )
          source.succeed(f"rm {VOLUME}/fill")

      with subtest("snapshots are ZFS snapshots, restored by rolling back"):
          out = server.succeed(f"{CLI} volume snapshot create db data")
          assert f"on {source_name}" in out, out
          first = out.split()[2]
          source.succeed(f"zfs list -H -t snapshot {DATASET}@{first}")

          source.succeed(f"echo v2 > {VOLUME}/state")
          second = server.succeed(f"{CLI} volume snapshot create db data").split()[2]
          listing = server.succeed(f"{CLI} volume snapshot list db")
          assert first in listing and second in listing and source_name in listing, listing

          # ZFS only rolls back to the latest snapshot; newer ones are not
          # destroyed behind the operator's back.
          out = server.fail(f"{CLI} volume snapshot restore db data {first} 2>&1")
          assert "delete the newer snapshots first" in out, out
          server.succeed(f"{CLI} volume snapshot delete db data {second}")
          source.fail(f"zfs list -H -t snapshot {DATASET}@{second}")

          pid_before = main_pid(source)
          server.succeed(f"{CLI} volume snapshot restore db data {first}")
          source.wait_until_succeeds("systemctl is-active ekafleet-db.service", timeout=60)
          assert main_pid(source) != pid_before, "restore did not restart the service"
          assert in_service(source, "/var/lib/db/state") == "v1"

          # Bad ids are refused by the agent, not passed to zfs.
          server.fail(f"{CLI} volume snapshot restore db data ../../../etc")
          server.succeed(f"{CLI} volume snapshot delete db data {first}")
          source.fail(f"zfs list -H -t snapshot {DATASET}@{first}")

      with subtest("draining moves the service and its dataset with zfs send"):
          source.succeed(f"echo moved > {VOLUME}/state")
          source.succeed(f"mkdir -p {VOLUME}/sub && echo nested > {VOLUME}/sub/file")
          server.succeed(f"{CLI} drain {source_name}")

          dest.wait_until_succeeds("systemctl is-active ekafleet-db.service", timeout=180)
          assert in_service(dest, "/var/lib/db/state") == "moved"
          assert in_service(dest, "/var/lib/db/sub/file") == "nested"
          source.wait_until_fails("systemctl is-active ekafleet-db.service", timeout=60)
          source.succeed("journalctl -u ekafleet-agent -o cat | grep -q 'ZFS volume sent'")
          dest.succeed("journalctl -u ekafleet-agent -o cat | grep -q 'ZFS volume received'")

          # The destination's dataset is a proper volume: quota, mountpoint,
          # reclaim, and no staging dataset left over.
          assert zfs_get(dest, "quota") == str(64 * 1024 * 1024)
          assert zfs_get(dest, "mountpoint") == VOLUME
          assert zfs_get(dest, "ekafleet:reclaim") == "on"
          dest.fail("zfs list -H -o name -r tank/ekafleet | grep -q incoming")

      with subtest("the source destroys its dataset"):
          source.wait_until_fails(f"zfs list -H {DATASET}", timeout=90)
          source.succeed(f"test ! -e {VOLUME}")

      with subtest("zfs volumes that fit no node are not placed"):
          install_flake("${hugeFlake}", "/var/lib/fleet-huge")
          out = server.succeed(f"{CLI} plan --flake /var/lib/fleet-huge 2>&1")
          assert "huge" in out and "cannot be placed" in out, out
          assert "zfs capacity" in out, out
    '';
}
