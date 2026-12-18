{ pkgs, lib }:

# IPv6 underlays and clients, on a dual-stack test network:
#
#   - two agents that advertise only their IPv6 address mesh over it: each
#     has the other's IPv6 address as its WireGuard endpoint, and the mesh
#     carries traffic between them;
#   - an external service given by an IPv6 endpoint is health-checked by
#     the server over IPv6 and resolves through the agents' DNS as AAAA
#     while it is healthy, and not when it is down;
#   - the ingress proxy's default `[::]` listener serves an IPv6 client.
let
  inherit (pkgs) python3;

  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );

  mkFleet =
    betaIPv6:
    pkgs.writeText "flake.nix" ''
      {
        outputs = _: {
          fleet = {
            name = "ipv6-test";
            domain = "fleet.internal";
            machines.alpha = {
              targetHost = "alpha";
              capacity = { cpu = 2000; memory = 1024; };
            };
            machines.beta = {
              targetHost = "beta";
              capacity = { cpu = 2000; memory = 1024; };
            };

            externalServices.legacy = {
              addresses = [ "[${betaIPv6}]:8090" ];
              healthCheck = { type = "http"; path = "/"; interval = 2; timeout = 1; };
            };

            services.web = {
              command = "${python3}/bin/python3 -m http.server 8081 --directory /srv/web";
              ports.http.port = 8081;
              resources = { cpu.request = 100; memory.request = 64; };
              scheduling = {
                replicas = 1;
                constraints = [ { attribute = "name"; op = "="; value = "beta"; } ];
                update = { minHealthyTime = 0; healthyDeadline = 60; };
              };
            };

            # Served on alpha, from web on beta over the mesh.
            ingress.site = {
              service = "web";
              port = "http";
              nodes = [ "alpha" ];
            };
          };
        };
      }
    '';

  agentNode =
    { config, nodes, ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
        # Peers reach the mesh port over IPv6 only.
        mesh.advertiseAddr = [ config.networking.primaryIPv6Address ];
        proxyOpenFirewall = true;
      };

      environment.systemPackages = [
        pkgs.dig
        pkgs.jq
        pkgs.wireguard-tools
      ];
      systemd.tmpfiles.rules = [ "d /srv/web 0755 root root -" ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-ipv6";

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

  nodes.beta =
    { ... }:
    {
      imports = [ agentNode ];
      # The external service, outside the fleet's control.
      systemd.services.legacy = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${python3}/bin/python3 -m http.server 8090 --bind :: --directory /srv/web";
      };
      networking.firewall.allowedTCPPorts = [ 8090 ];
    };

  testScript =
    { nodes, ... }:
    let
      betaIPv6 = nodes.beta.networking.primaryIPv6Address;
    in
    ''
      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      ALPHA6 = "${nodes.alpha.networking.primaryIPv6Address}"
      BETA6 = "${betaIPv6}"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )
      AGENTS = {"alpha": alpha, "beta": beta}
      LEGACY = "legacy.external.fleet.internal"

      def mesh_ip(machine):
          return machine.succeed(
              "ip -4 -o addr show wg-fleet | awk '{print $4}' | cut -d/ -f1"
          ).strip()

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

      with subtest("both agents join"):
          for name, machine in AGENTS.items():
              machine.succeed("mkdir -p /etc/ekafleet /srv/web")
              machine.succeed(f"echo 'hello from {name}' > /srv/web/index.html")
              machine.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
              token = server.succeed(f"{CLI} token create --type agent --node {name}").strip()
              machine.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
              machine.systemctl("restart ekafleet-agent.service")
          for machine in AGENTS.values():
              machine.wait_until_succeeds("ip -4 addr show wg-fleet | grep -q 10.100.", timeout=90)

      with subtest("the nodes mesh over their IPv6 underlay"):
          alpha.wait_until_succeeds(f"wg show wg-fleet endpoints | grep -qF '[{BETA6}]:'", timeout=90)
          beta.wait_until_succeeds(f"wg show wg-fleet endpoints | grep -qF '[{ALPHA6}]:'", timeout=90)
          ips = {name: mesh_ip(machine) for name, machine in AGENTS.items()}
          alpha.wait_until_succeeds(f"ping -c1 -W2 {ips['beta']}", timeout=60)
          beta.succeed(f"ping -c1 -W2 {ips['alpha']}")
          alpha.succeed("wg show wg-fleet latest-handshakes | awk '{print $2}' | grep -vq '^0$'")

      with subtest("the fleet is applied"):
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed("cp ${flakeLock} /var/lib/fleet/flake.lock")
          server.succeed("cp ${mkFleet betaIPv6} /var/lib/fleet/flake.nix && chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve 2>&1")
          beta.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)

      with subtest("an IPv6 external service is health-checked and resolves as AAAA"):
          for machine in AGENTS.values():
              machine.wait_until_succeeds(
                  f"dig +short +time=2 +tries=1 @127.0.0.1 {LEGACY} AAAA | grep -qx '{BETA6}'",
                  timeout=60,
              )
          # No IPv4 address, so no A record.
          assert alpha.succeed(f"dig +short +time=2 +tries=1 @127.0.0.1 {LEGACY} A").strip() == ""
          # Down, it leaves DNS; back up, it returns.
          beta.systemctl("stop legacy.service")
          alpha.wait_until_succeeds(
              f"test -z \"$(dig +short +time=2 +tries=1 @127.0.0.1 {LEGACY} AAAA)\"", timeout=60
          )
          beta.systemctl("start legacy.service")
          alpha.wait_until_succeeds(
              f"dig +short +time=2 +tries=1 @127.0.0.1 {LEGACY} AAAA | grep -qx '{BETA6}'",
              timeout=60,
          )

      with subtest("the ingress proxy serves an IPv6 client"):
          alpha.wait_until_succeeds(
              "jq -e '.routes[0].backends | length == 1' /run/ekafleet/ingress-routes.json",
              timeout=60,
          )
          server.wait_until_succeeds(
              f"curl -sf -g 'http://[{ALPHA6}]:8080/' | grep -q 'hello from beta'", timeout=60
          )
          # IPv4 clients reach the same listener.
          server.succeed(
              "curl -sf 'http://${nodes.alpha.networking.primaryIPAddress}:8080/' | grep -q 'hello from beta'"
          )
    '';
}
