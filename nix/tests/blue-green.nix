{ pkgs, lib }:

# Blue-green cutovers across a server and three agents:
#
#   - the first version of a service is deployed in place;
#   - a new version (green) starts on a node blue does not run on, while
#     blue keeps serving;
#   - DNS and ingress switch to green only once its health gate passes;
#   - blue keeps running, idle, for `keepBlue`, and is then retired: the
#     resources it held go to a service that waited for them;
#   - `ekafleet deployment fail` within the keep window switches traffic
#     back to blue and stops green.
#
# web may run on alpha or beta and prefers alpha; gamma serves its ingress
# route and resolves its DNS name.
let
  inherit (pkgs) coreutils python3;

  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );

  # Version `version` of web serves /srv/v<version>: its index.html names
  # the version, and its health check passes once /srv/v<version>/health
  # exists. `extra` adds a service that fits only on alpha.
  mkFleet =
    {
      version,
      keepBlue,
      extra ? false,
    }:
    pkgs.writeText "flake.nix" ''
      {
        outputs = _: {
          fleet = {
            name = "blue-green-test";
            domain = "fleet.internal";
            machines.alpha = {
              targetHost = "alpha";
              capacity = { cpu = 1000; memory = 1024; };
            };
            machines.beta = {
              targetHost = "beta";
              capacity = { cpu = 1000; memory = 1024; };
            };
            machines.gamma = {
              targetHost = "gamma";
              capacity = { cpu = 1000; memory = 1024; };
            };

            services.web = {
              command = "${python3}/bin/python3 -m http.server 8081 --directory /srv/v${toString version}";
              ports.http = {
                port = 8081;
                # Never unhealthy (so never restarted) within the test: a
                # replica without the health file stays not yet healthy.
                healthCheck = {
                  path = "/health";
                  interval = 1;
                  timeout = 1;
                  healthy_threshold = 1;
                  unhealthy_threshold = 100000;
                };
              };
              resources = { cpu.request = 600; memory.request = 64; };
              scheduling = {
                replicas = 1;
                constraints = [ { attribute = "name"; op = "in"; value = "alpha,beta"; } ];
                affinity = [ { attribute = "name"; op = "="; value = "alpha"; weight = 50; } ];
                update = {
                  strategy = "blue-green";
                  minHealthyTime = 3;
                  healthyDeadline = 900;
                  keepBlue = ${toString keepBlue};
                };
              };
            };

            ${lib.optionalString extra ''
              # 600m only alpha could give it.
              services.extra = {
                command = "${coreutils}/bin/sleep infinity";
                resources = { cpu.request = 600; memory.request = 64; };
                scheduling = {
                  replicas = 1;
                  constraints = [ { attribute = "name"; op = "="; value = "alpha"; } ];
                  update = { minHealthyTime = 0; healthyDeadline = 60; };
                };
              };
            ''}

            ingress.site = {
              host = "www.example.com";
              service = "web";
              port = "http";
              nodes = [ "gamma" ];
            };
          };
        };
      }
    '';

  v1 = mkFleet {
    version = 1;
    keepBlue = 45;
  };
  v2 = mkFleet {
    version = 2;
    keepBlue = 45;
    extra = true;
  };
  v3 = mkFleet {
    version = 3;
    keepBlue = 3600;
  };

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
        proxyOpenFirewall = true;
      };

      environment.systemPackages = [
        pkgs.dig
        pkgs.jq
      ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-blue-green";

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
      environment.systemPackages = [
        pkgs.ekaos-fleet
        pkgs.curl
      ];
    };

  nodes.alpha = agentNode;
  nodes.beta = agentNode;
  nodes.gamma = agentNode;

  testScript =
    { nodes, ... }:
    ''
      import time

      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      GAMMA = "${nodes.gamma.networking.primaryIPAddress}"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )
      AGENTS = {"alpha": alpha, "beta": beta, "gamma": gamma}
      ips = {}

      def apply(fleet):
          server.succeed(f"cp {fleet} /var/lib/fleet/flake.nix && chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve 2>&1")

      def publish(version, healthy, on=("alpha", "beta")):
          """Write version `version`'s files on `on`; healthy ones get the health file."""
          for name in on:
              machine = AGENTS[name]
              machine.succeed(f"mkdir -p /srv/v{version} && echo v{version} > /srv/v{version}/index.html")
              if healthy:
                  machine.succeed(f"touch /srv/v{version}/health")

      def active(machine, service="web"):
          return machine.execute(f"systemctl is-active ekafleet-{service}.service")[0] == 0

      def resolved():
          out = gamma.succeed("dig +short +time=2 +tries=1 @127.0.0.1 web.service.fleet.internal")
          return sorted(out.split())

      def served():
          return server.succeed(
              f"curl -s -m 5 -H 'Host: www.example.com' http://{GAMMA}:8080/ || true"
          ).strip()

      def traffic():
          """The nodes web's DNS name resolves to, and what its ingress route serves."""
          names = {ip: name for name, ip in ips.items()}
          return [names.get(ip, ip) for ip in resolved()], served()

      def wait_traffic(node, version, timeout=120):
          retry(lambda _: traffic() == ([node], version), timeout_seconds=timeout)

      def deployments():
          """`deployment status web` as [status, version] pairs, newest first."""
          entries = []
          for line in server.succeed(f"{CLI} deployment status web").splitlines()[1:]:
              if line.startswith("  ") and not line.startswith("    "):
                  entries.append([line.split(" — ")[1].split(" ")[0], ""])
              elif line.strip().startswith("version:") and entries:
                  entries[-1][1] = line.split("version:", 1)[1].strip()
          return entries

      def latest():
          [status, version] = deployments()[0]
          return status, version.rsplit("/", 1)[-1]

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

      with subtest("three agents join the mesh"):
          for name, machine in AGENTS.items():
              machine.succeed("mkdir -p /etc/ekafleet")
              machine.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
              token = server.succeed(f"{CLI} token create --type agent --node {name}").strip()
              machine.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
              machine.systemctl("restart ekafleet-agent.service")
          for name, machine in AGENTS.items():
              machine.wait_until_succeeds("ip -4 addr show wg-fleet | grep -q 10.100.", timeout=90)
              ips[name] = machine.succeed(
                  "ip -4 -o addr show wg-fleet | awk '{print $4}' | cut -d/ -f1"
              ).strip()

      with subtest("the first version is deployed in place"):
          server.succeed("mkdir -p /var/lib/fleet && cp ${flakeLock} /var/lib/fleet/flake.lock")
          publish(1, healthy=True)
          apply("${v1}")
          alpha.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)
          wait_traffic("alpha", "v1")
          assert not active(beta)
          assert latest() == ("succeeded", "v1"), deployments()

      with subtest("green starts on the other node while blue keeps serving"):
          # Not healthy yet: no health file.
          publish(2, healthy=False)
          apply("${v2}")
          beta.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)
          retry(lambda _: latest() == ("staging", "v2"), timeout_seconds=60)
          # Green runs but takes no traffic until it is healthy.
          for _ in range(15):
              assert traffic() == (["alpha"], "v1"), traffic()
              server.sleep(1)
          assert active(alpha) and active(beta)
          assert latest() == ("staging", "v2"), deployments()
          # Blue holds its 600m on alpha: extra cannot start.
          assert not any(active(m, "extra") for m in AGENTS.values())

      with subtest("DNS and ingress switch to green once its health gate passes"):
          beta.succeed("touch /srv/v2/health")
          wait_traffic("beta", "v2")
          switched = time.monotonic()
          assert latest() == ("switched", "v2"), deployments()
          # Blue stays warm, idle, for the keep window.
          assert active(alpha)
          assert not active(alpha, "extra")

      with subtest("blue is retired after keepBlue, and its resources freed"):
          server.sleep(max(0, int(20 - (time.monotonic() - switched))))
          assert active(alpha), "blue was retired before keepBlue passed"
          assert traffic() == (["beta"], "v2"), traffic()
          alpha.wait_until_fails("systemctl is-active ekafleet-web.service", timeout=120)
          # (The switch was seen a little after it happened.)
          assert time.monotonic() - switched >= 30, "blue was retired before keepBlue passed"
          retry(lambda _: latest() == ("succeeded", "v2"), timeout_seconds=60)
          # extra gets the share of alpha blue held.
          alpha.wait_until_succeeds("systemctl is-active ekafleet-extra.service", timeout=120)
          assert active(beta)
          assert traffic() == (["beta"], "v2"), traffic()

      with subtest("failing the deployment in the keep window switches back to blue"):
          publish(3, healthy=True)
          # extra goes: green's 600m on alpha is free again.
          apply("${v3}")
          alpha.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)
          wait_traffic("alpha", "v3")
          assert latest() == ("switched", "v3"), deployments()
          assert active(beta), "blue stops only after the keep window"

          out = server.succeed(f"{CLI} deployment fail web")
          assert "traffic is on blue" in out, out
          wait_traffic("beta", "v2")
          alpha.wait_until_fails("systemctl is-active ekafleet-web.service", timeout=120)
          assert active(beta)
          assert latest() == ("failed", "v3"), deployments()
          # Blue serves until the configuration changes again.
          for _ in range(5):
              assert traffic() == (["beta"], "v2"), traffic()
              server.sleep(1)
          server.fail(f"{CLI} deployment fail web")
    '';
}
