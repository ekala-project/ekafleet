{ pkgs, lib }:

# A three-server HA control plane, through the NixOS module:
#
#   - the first server makes the cluster's keys; the other two start from
#     a sealed key bundle exported from it, and the three elect a leader;
#   - the CLI and an agent, each given all three addresses, find the
#     leader; the agent joins and runs a service the leader deploys;
#   - the leader crashes: the survivors elect a new one, the agent follows
#     it, tokens made before the crash still work, and an apply through the
#     new leader reaches the agent;
#   - the old leader comes back and rejoins as a follower.
let
  inherit (pkgs) python3;

  mkFleet =
    services:
    pkgs.writeTextDir "flake.nix" ''
      {
        outputs = _: {
          fleet = {
            name = "ha-cluster-test";
            domain = "fleet.internal";
            machines.worker = {
              targetHost = "worker";
              capacity = { cpu = 2000; memory = 1024; };
            };
            services = {
              ${lib.concatMapStrings (
                { name, port }:
                ''
                  ${name} = {
                    command = "${python3}/bin/python3 -m http.server ${toString port} --directory /srv/www";
                    ports.http.port = ${toString port};
                    resources = { cpu.request = 100; memory.request = 64; };
                    scheduling = {
                      replicas = 1;
                      update = { minHealthyTime = 0; healthyDeadline = 60; };
                    };
                  };
                ''
              ) services}
            };
          };
        };
      }
    '';
  fleetV1 = mkFleet [
    {
      name = "web";
      port = 8081;
    }
  ];
  fleetV2 = mkFleet [
    {
      name = "web";
      port = 8081;
    }
    {
      name = "api";
      port = 8082;
    }
  ];
  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );

  serverIds = {
    s1 = 1;
    s2 = 2;
    s3 = 3;
  };

  serverNode =
    name:
    { nodes, ... }:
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
        nodeId = serverIds.${name};
        peers = lib.mapAttrs' (
          peer: id: lib.nameValuePair (toString id) "${nodes.${peer}.networking.primaryIPAddress}:7400"
        ) serverIds;
      }
      // lib.optionalAttrs (name != "s1") {
        keyBundleFile = "/etc/ekafleet/key-bundle";
        keyBundlePassphraseFile = "/etc/ekafleet/key-bundle-passphrase";
      };

      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        flake-registry = "";
      };

      networking.firewall.allowedTCPPorts = [ 7400 ];
      environment.systemPackages = [
        pkgs.ekaos-fleet
        pkgs.jq
      ];
    }
    # The others wait for the first one's key bundle before their first
    # start.
    // lib.optionalAttrs (name != "s1") {
      systemd.services.ekafleet-server.wantedBy = lib.mkForce [ ];
      systemd.services.ekafleet-ca-signer.wantedBy = lib.mkForce [ ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-ha-cluster";

  nodes = lib.genAttrs (lib.attrNames serverIds) serverNode // {
    worker =
      { nodes, ... }:
      {
        imports = [ ../module.nix ];
        nixpkgs.overlays = [ (import ../overlay.nix) ];

        services.ekafleet.agent = {
          enable = true;
          serverAddr = lib.concatMapStringsSep "," (s: "${nodes.${s}.networking.primaryIPAddress}:7400") (
            lib.attrNames serverIds
          );
          caCert = "/etc/ekafleet/ca.pem";
          joinTokenFile = "/etc/ekafleet/join-token";
        };

        systemd.tmpfiles.rules = [
          "d /srv/www 0755 root root -"
          "f /srv/www/index.html 0644 root root - hello from the fleet"
        ];
        environment.systemPackages = [ pkgs.curl ];
      };
  };

  testScript =
    { nodes, ... }:
    let
      addr = s: "${nodes.${s}.networking.primaryIPAddress}:7400";
    in
    ''
      import re
      import time

      SERVERS = {1: s1, 2: s2, 3: s3}
      ADDRS = {${
        lib.concatMapStringsSep ", " (s: "${toString serverIds.${s}}: \"${addr s}\"") (
          lib.attrNames serverIds
        )
      }}
      ALL = ",".join(ADDRS.values())
      CA = "/var/lib/ekafleet-ca/ca-cert.pem"

      def cli(token="cluster-token"):
          return f"EKAFLEET_TOKEN={token} EKAFLEET_CA_CERT={CA} EKAFLEET_SERVER={ALL} ekafleet"

      def raft_status(i):
          # Server i's own view; any server answers. Empty while it starts.
          code, out = SERVERS[i].execute(f"{cli()} raft status --server {ADDRS[i]}")
          return out if code == 0 else ""

      def leader_of(i):
          m = re.search(r"^Leader: (\d+) ", raft_status(i), re.M)
          return int(m.group(1)) if m else 0

      def agreed_leader(ids, not_id=0):
          # Every server in ids names the same leader, other than not_id,
          # with three voters.
          for _ in range(120):
              leaders = {leader_of(i) for i in ids}
              voters = re.findall(r"\s(?:leader|voter)\s", raft_status(ids[0]))
              if len(leaders) == 1 and len(voters) == 3:
                  (leader,) = leaders
                  if leader not in (0, not_id):
                      return leader
              time.sleep(1)
          raise Exception(f"servers {ids} did not agree on a leader")

      def install_flake(src, dst):
          for machine in SERVERS.values():
              machine.succeed(f"mkdir -p {dst}")
              machine.succeed(f"cp {src}/flake.nix {dst}/")
              machine.succeed(f"cp ${flakeLock} {dst}/flake.lock")
              machine.succeed(f"chmod -R a+rX {dst}")

      start_all()

      with subtest("the first server's key bundle starts the other two"):
          s1.wait_for_unit("ekafleet-server.service")
          s1.wait_for_file("/var/lib/ekafleet-server/cache-signing-key.pk8")
          s1.succeed("echo 'bundle passphrase' > /root/bundle-passphrase")
          s1.succeed(
              "ekafleet keys export --data-dir /var/lib/ekafleet-server "
              "--ca-dir /var/lib/ekafleet-ca --domain fleet.internal "
              "--passphrase-file /root/bundle-passphrase --out /root/key-bundle"
          )
          bundle = s1.succeed("base64 -w0 /root/key-bundle").strip()
          for machine in (s2, s3):
              machine.succeed("mkdir -p /etc/ekafleet")
              machine.succeed(f"echo {bundle} | base64 -d > /etc/ekafleet/key-bundle")
              machine.succeed("echo 'bundle passphrase' > /etc/ekafleet/key-bundle-passphrase")
              machine.succeed("chmod 0400 /etc/ekafleet/key-bundle /etc/ekafleet/key-bundle-passphrase")
              machine.succeed("systemctl start ekafleet-server.service")
          leader = agreed_leader([1, 2, 3])
          # Every server issues under the same root.
          ca_pem = s1.succeed(f"cat {CA}")
          for machine in (s2, s3):
              assert machine.succeed(f"cat {CA}") == ca_pem

      with subtest("the CLI and the agent find the leader"):
          # Ask a follower first: the CLI follows it to the leader.
          follower = next(m for i, m in SERVERS.items() if i != leader)
          token = follower.succeed(f"{cli()} token create --type agent --node worker").strip()
          created = re.search(
              r"^Token:\s+(\S+)", follower.succeed(f"{cli()} acl token create --role viewer"), re.M
          )
          assert created, "acl token create printed no token"
          viewer = created.group(1)
          worker.succeed("mkdir -p /etc/ekafleet")
          worker.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
          worker.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          worker.systemctl("restart ekafleet-agent.service")
          follower.wait_until_succeeds(
              f"{cli()} -o json status | grep -q '\"node_id\": \"worker\"'", timeout=90
          )

      with subtest("the leader deploys a service to the agent"):
          # On every server, before any crashes: running a command on a
          # crashed machine boots it again.
          install_flake("${fleetV1}", "/var/lib/fleet-v1")
          install_flake("${fleetV2}", "/var/lib/fleet-v2")
          s1.succeed(f"{cli()} apply --flake /var/lib/fleet-v1 --auto-approve")
          worker.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)
          worker.wait_until_succeeds("curl -sf http://127.0.0.1:8081/ | grep -q 'hello from the fleet'", timeout=60)

      with subtest("the leader crashes and the survivors carry on"):
          old = SERVERS[leader]
          old.crash()
          survivors = [m for i, m in SERVERS.items() if i != leader]
          new_leader = agreed_leader([i for i in SERVERS if i != leader], not_id=leader)
          # A token made through the old leader works on the new one.
          survivors[0].succeed(f"{cli(viewer)} raft status")
          # The agent follows the new leader.
          survivors[0].wait_until_succeeds(
              f"{cli(viewer)} -o json status | grep -q '\"node_id\": \"worker\"'", timeout=120
          )
          survivors[0].wait_until_succeeds(
              f"{cli()} -o json status | jq -e '.nodes[] | select(.node_id == \"worker\") | .healthy'",
              timeout=120,
          )

      with subtest("an apply through the new leader reaches the agent"):
          survivors[0].succeed(f"{cli()} apply --flake /var/lib/fleet-v2 --auto-approve")
          worker.wait_until_succeeds("systemctl is-active ekafleet-api.service", timeout=180)
          worker.succeed("systemctl is-active ekafleet-web.service")
          worker.wait_until_succeeds("curl -sf http://127.0.0.1:8082/ | grep -q 'hello from the fleet'", timeout=60)

      with subtest("the old leader rejoins as a follower"):
          old.start()
          old.wait_for_unit("multi-user.target")
          old.succeed("systemctl start ekafleet-server.service")
          old.wait_until_succeeds(
              f"{cli()} raft status --server {ADDRS[leader]} | grep -q '^Leader: {new_leader} '",
              timeout=120,
          )
          assert agreed_leader([1, 2, 3]) == new_leader
    '';
}
