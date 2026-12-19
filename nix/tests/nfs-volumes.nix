{ pkgs, lib }:

# NFS volumes: the server node also exports /export over NFSv4, declared
# as the fleet's storage class `shared`; two agents mount from it.
#
#   `web` runs two replicas, one per node, sharing a ReadWriteMany volume:
#   what one writes the other reads. `db` is stateful with a
#   ReadWriteOnce NFS volume: draining its node starts it on the other
#   node on the same directory, with no volume transfer, and the drained
#   node only unmounts (the data stays on the export). NFS volumes have
#   no snapshots.
let
  inherit (pkgs) coreutils;

  fleetFlake = pkgs.writeTextDir "flake.nix" ''
    {
      outputs = _: {
        fleet = {
          name = "nfs-volumes-test";
          domain = "fleet.internal";
          machines.alpha = {
            targetHost = "alpha";
            capacity = { cpu = 2000; memory = 1024; };
          };
          machines.beta = {
            targetHost = "beta";
            capacity = { cpu = 2000; memory = 1024; };
          };
          storageClasses.shared = {
            type = "nfs";
            server = "server";
            path = "/export";
            options = [ "nfsvers=4.2" ];
          };
          services.web = {
            command = "${coreutils}/bin/sleep infinity";
            volumes = [
              {
                name = "media";
                mountPath = "/srv/media";
                storageClass = "shared";
                accessMode = "ReadWriteMany";
              }
            ];
            resources = { cpu.request = 100; memory.request = 64; };
            scheduling = {
              replicas = 2;
              update = { minHealthyTime = 0; healthyDeadline = 60; };
            };
          };
          services.db = {
            command = "${coreutils}/bin/sleep infinity";
            volumes = [
              {
                name = "data";
                mountPath = "/var/lib/db";
                storageClass = "shared";
              }
            ];
            resources = { cpu.request = 100; memory.request = 64; };
            scheduling = {
              type = "stateful";
              replicas = 1;
              update = { minHealthyTime = 0; healthyDeadline = 60; };
            };
          };
        };
      };
    }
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

      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
        nfs.enable = true;
      };

      environment.systemPackages = [ pkgs.iproute2 ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-nfs-volumes";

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

      # The NFS server: agents create each volume's directory as root.
      services.nfs.server = {
        enable = true;
        exports = ''
          /export *(rw,sync,no_subtree_check,no_root_squash)
        '';
      };
      systemd.tmpfiles.rules = [ "d /export 0755 root root -" ];

      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        flake-registry = "";
      };

      networking.firewall.allowedTCPPorts = [
        7400
        2049
      ];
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
      MOUNTS = "/var/lib/ekafleet/nfs-volumes"

      def main_pid(machine, service):
          return machine.succeed(
              f"systemctl show -p MainPID --value ekafleet-{service}.service"
          ).strip()

      def in_service(machine, service, path):
          """The file's path through the service's own mount namespace."""
          return f"/proc/{main_pid(machine, service)}/root{path}"

      def running_on(service):
          return [
              name
              for name, machine in AGENTS.items()
              if machine.execute(f"systemctl is-active ekafleet-{service}.service")[0] == 0
          ]

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_unit("nfs-server.service")
      server.wait_for_open_port(7400)
      server.wait_for_open_port(2049)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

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

      with subtest("both replicas of web mount the same directory of the export"):
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed("cp ${fleetFlake}/flake.nix ${flakeLock} /var/lib/fleet/")
          server.succeed("mv /var/lib/fleet/*-flake.lock /var/lib/fleet/flake.lock")
          server.succeed("chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve")
          for machine in AGENTS.values():
              machine.wait_for_unit("ekafleet-web.service", timeout=180)

          for machine in AGENTS.values():
              opts = machine.succeed(f"findmnt -n -r -o FSTYPE,SOURCE,OPTIONS {MOUNTS}/web/media")
              assert opts.startswith("nfs4 server:/export/web/media "), opts
              assert "nosuid" in opts and "nodev" in opts, opts
              # Only root (and through it, the unit) reaches the mounts.
              machine.succeed(f"test $(stat -c %a {MOUNTS}) = 700")

          alpha.succeed(f"echo from-alpha > {in_service(alpha, 'web', '/srv/media/hello')}")
          assert beta.succeed(f"cat {in_service(beta, 'web', '/srv/media/hello')}").strip() == "from-alpha"
          assert server.succeed("cat /export/web/media/hello").strip() == "from-alpha"
          # The agent created the directories, the service's one private.
          server.succeed("test $(stat -c %a /export/web) = 700")

      with subtest("NFS volumes have no snapshots"):
          out = server.fail(f"{CLI} volume snapshot create web media 2>&1")
          assert "no snapshots" in out, out

      with subtest("draining moves db onto the same data, without a transfer"):
          names = []
          for _ in range(120):
              names = running_on("db")
              if names:
                  break
              alpha.sleep(1)
          assert len(names) == 1, f"db runs on {names}"
          source_name = names[0]
          source = AGENTS[source_name]
          dest_name = next(n for n in AGENTS if n != source_name)
          dest = AGENTS[dest_name]
          source.succeed(f"echo kept > {in_service(source, 'db', '/var/lib/db/state')}")

          server.succeed(f"{CLI} drain {source_name}")
          dest.wait_until_succeeds("systemctl is-active ekafleet-db.service", timeout=180)
          assert dest.succeed(f"cat {in_service(dest, 'db', '/var/lib/db/state')}").strip() == "kept"
          source.wait_until_fails("systemctl is-active ekafleet-db.service", timeout=60)
          source.wait_until_fails("systemctl is-active ekafleet-web.service", timeout=60)

          # No volume moved: nothing was exported or imported.
          source.fail("journalctl -u ekafleet-agent -o cat | grep -q 'Volumes exported'")
          dest.fail("journalctl -u ekafleet-agent -o cat | grep -q 'Volumes imported'")

          # Both web replicas now run on the remaining node, which still
          # reads what alpha wrote.
          assert running_on("web") == [dest_name]
          assert dest.succeed(f"cat {in_service(dest, 'web', '/srv/media/hello')}").strip() == "from-alpha"

      with subtest("the drained node unmounts, and the data stays on the export"):
          source.wait_until_fails(f"findmnt -n {MOUNTS}/db/data", timeout=60)
          source.wait_until_fails(f"findmnt -n {MOUNTS}/web/media", timeout=60)
          source.succeed("journalctl -u ekafleet-agent -o cat | grep -q 'NFS volume unmounted'")
          assert server.succeed("cat /export/db/data/state").strip() == "kept"
          assert server.succeed("cat /export/web/media/hello").strip() == "from-alpha"
    '';
}
