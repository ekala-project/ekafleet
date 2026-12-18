{ pkgs, lib }:

# Revoking a node:
#
#   `ekafleet node revoke beta` records the revocation in Raft → the leader
#   tells beta and drops its control stream, signs CRLs listing beta's SVIDs
#   and pushes them to every agent, and stops handing beta out as a mesh
#   peer → beta sets its SVID aside and cannot reconnect with it or its old
#   join token → a new join token lets it back in.
let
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
      };

      environment.systemPackages = [
        pkgs.wireguard-tools
        pkgs.openssl
      ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-node-revoke";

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

      networking.firewall.allowedTCPPorts = [ 7400 ];
      environment.systemPackages = [ pkgs.ekaos-fleet ];
    };

  nodes.alpha = agentNode;
  nodes.beta = agentNode;

  testScript =
    { nodes, ... }:
    ''
      import re
      import time

      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )
      AGENTS = {"alpha": alpha, "beta": beta}
      SVID = "/var/lib/ekafleet/node-svid.pem"

      def mesh_ip(machine):
          return machine.succeed(
              "ip -4 -o addr show wg-fleet | awk '{print $4}' | cut -d/ -f1"
          ).strip()

      def give_token(name, machine):
          token = server.succeed(
              f"{CLI} token create --type agent --node {name}"
          ).strip()
          machine.succeed(
              f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)"
          )

      def accepted(name):
          return int(server.succeed(
              "journalctl -u ekafleet-server -o cat "
              "| grep 'Mesh peer advertisement accepted' "
              f"| grep -cE 'node_id=\"?{name}\"?( |$)' || true"
          ).strip())

      def serial(machine, path):
          return machine.succeed(
              f"openssl x509 -noout -serial -in {path} | cut -d= -f2"
          ).strip()

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

      with subtest("both agents join and peer over the mesh"):
          for name, machine in AGENTS.items():
              machine.succeed("mkdir -p /etc/ekafleet")
              machine.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
              give_token(name, machine)
              machine.systemctl("restart ekafleet-agent.service")
          for name in AGENTS:
              server.wait_until_succeeds(
                  "journalctl -u ekafleet-server -o cat "
                  f"| grep 'Mesh peer advertisement accepted' | grep -qE 'node_id=\"?{name}\"?( |$)'",
                  timeout=90,
              )
          ips = {}
          for name, machine in AGENTS.items():
              machine.wait_until_succeeds("ip link show wg-fleet | grep -q UP", timeout=30)
              ips[name] = mesh_ip(machine)
          alpha.wait_until_succeeds(
              f"wg show wg-fleet allowed-ips | grep -q '{ips['beta']}/32'", timeout=60
          )
          alpha.wait_until_succeeds(f"ping -c1 -W2 {ips['beta']}", timeout=60)
          # Every agent holds the fleet's CRLs from the start.
          alpha.wait_until_succeeds("test -s /var/lib/ekafleet/crls.json", timeout=30)
          beta.wait_until_succeeds("test -s /var/lib/ekafleet/crls.json", timeout=30)
          old_serial = serial(beta, SVID)
          crls_before = alpha.succeed("sha256sum /var/lib/ekafleet/crls.json")

      with subtest("only an admin can revoke, and only a valid node name"):
          created = re.search(
              r"^Token:\s+(\S+)",
              server.succeed(f"{CLI} acl token create --role operator"),
              re.M,
          )
          assert created is not None, "no token in the acl token create output"
          operator = created.group(1)
          refused = server.fail(
              f"EKAFLEET_TOKEN={operator} EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
              f"EKAFLEET_SERVER={SERVER} ekafleet node revoke beta 2>&1"
          )
          assert "ermission" in refused, refused
          server.fail(f"{CLI} node revoke 'bad/name'")
          server.succeed(f"{CLI} node list | grep -qw beta")

      with subtest("revoking beta drops its connection and its mesh peering"):
          out = server.succeed(f"{CLI} node revoke beta --reason compromised")
          assert "revoked" in out, out
          server.wait_until_succeeds(
              "journalctl -u ekafleet-server -o cat | grep 'Revoked a node' | grep -q beta",
              timeout=30,
          )
          server.wait_until_succeeds(
              "journalctl -u ekafleet-server -o cat "
              "| grep 'Disconnected a revoked node' | grep -q beta",
              timeout=60,
          )
          server.wait_until_succeeds(f"! {CLI} node list | grep -qw beta", timeout=60)
          # The leader stops handing beta out as a peer.
          alpha.wait_until_succeeds(
              "test \"$(wg show wg-fleet peers | wc -l)\" = 0", timeout=60
          )
          alpha.fail(f"ping -c1 -W2 {ips['beta']}")
          # Alpha has the new CRLs listing beta's certificate.
          alpha.wait_until_succeeds(
              f"! echo '{crls_before}' | sha256sum -c --status", timeout=60
          )
          # Alpha stays connected.
          server.succeed(f"{CLI} node list | grep -qw alpha")
          # Revoking again is reported, not repeated.
          assert "already revoked" in server.succeed(f"{CLI} node revoke beta")

      with subtest("beta sets its SVID aside and cannot get back in"):
          beta.wait_until_succeeds(
              "journalctl -u ekafleet-agent -o cat | grep -q 'This node was revoked'",
              timeout=60,
          )
          beta.wait_until_succeeds(f"test -f {SVID}.revoked", timeout=30)
          beta.succeed(f"test ! -e {SVID}")
          assert serial(beta, f"{SVID}.revoked") == old_serial
          # Its old join token was dropped with the revocation: the agent
          # exits, and systemd's restarts get no further.
          beta.wait_until_succeeds(
              "test $(systemctl show -P NRestarts ekafleet-agent.service) -ge 2",
              timeout=90,
          )
          beta.succeed(f"test ! -e {SVID}")
          server.fail(f"{CLI} node list | grep -qw beta")
          alpha.succeed("test \"$(wg show wg-fleet peers | wc -l)\" = 0")

      with subtest("a new join token lets beta back in"):
          before = accepted("beta")
          give_token("beta", beta)
          beta.systemctl("restart ekafleet-agent.service")
          server.wait_until_succeeds(f"{CLI} node list | grep -qw beta", timeout=90)
          for _ in range(90):
              if accepted("beta") > before:
                  break
              time.sleep(1)
          assert accepted("beta") > before, "beta's mesh advert was not accepted again"
          beta.wait_until_succeeds(f"test -f {SVID}", timeout=30)
          assert serial(beta, SVID) != old_serial
          alpha.wait_until_succeeds(
              f"wg show wg-fleet allowed-ips | grep -q '{ips['beta']}/32'", timeout=60
          )
          alpha.wait_until_succeeds(f"ping -c1 -W2 {ips['beta']}", timeout=60)
    '';
}
