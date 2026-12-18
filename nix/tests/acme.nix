{ pkgs, lib }:

# ACME certificates for `tls.acme` ingress routes, from a pebble test CA:
#
#   - the server opens an account and orders a certificate for the route's
#     host; pebble validates the HTTP-01 challenge against the edge node's
#     ingress proxy on port 80;
#   - the issued certificate reaches the edge node, whose proxy serves the
#     route over HTTPS with it (plain HTTP is redirected);
#   - with pebble's 90-second certificates, the server renews two thirds
#     of the way through, and the proxy serves the renewed one;
#   - `ekafleet certificates`, `GET /v1/certificates` and the event
#     timeline report it, and the managed secrets cannot be set by hand.
let
  inherit (pkgs) python3;

  # The snakeoil CA and certificate of `acme.test` that nixpkgs' own ACME
  # tests serve pebble's directory with.
  pebbleCerts = import "${pkgs.path}/nixos/tests/common/acme/server/snakeoil-certs.nix";
  pebbleConfig = pkgs.writeText "pebble.json" (
    builtins.toJSON {
      pebble = {
        listenAddress = "0.0.0.0:443";
        managementListenAddress = "0.0.0.0:15000";
        certificate = pebbleCerts."acme.test".cert;
        privateKey = pebbleCerts."acme.test".key;
        httpPort = 80;
        tlsPort = 5001;
        ocspResponderURL = "";
        strict = true;
        # Renewed 60 seconds after issue.
        certificateValidityPeriod = 90;
      };
    }
  );

  host = "www.example.test";

  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );

  fleet = pkgs.writeText "flake.nix" ''
    {
      outputs = _: {
        fleet = {
          name = "acme-test";
          domain = "fleet.internal";
          machines.edge = {
            targetHost = "edge";
            capacity = { cpu = 2000; memory = 1024; };
          };

          acme = {
            directory = "https://acme.test/dir";
            email = "ops@example.test";
            termsOfServiceAgreed = true;
            caCert = ${builtins.toJSON (builtins.readFile pebbleCerts.ca.cert)};
          };

          services.web = {
            command = "${python3}/bin/python3 -m http.server 8081 --directory /srv/web";
            ports.http.port = 8081;
            resources = { cpu.request = 100; memory.request = 64; };
            scheduling = {
              replicas = 1;
              update = { minHealthyTime = 0; healthyDeadline = 60; };
            };
          };

          ingress.site = {
            host = "${host}";
            service = "web";
            port = "http";
            tls.acme = true;
          };
        };
      };
    }
  '';
in
pkgs.testers.nixosTest {
  name = "ekafleet-acme";

  nodes.acme =
    { nodes, ... }:
    {
      # `acme.test` resolves to this node on every node.
      networking.hostName = "acme";
      networking.domain = "test";
      # pebble validates the route's host against the edge node.
      networking.hosts.${nodes.edge.networking.primaryIPAddress} = [ host ];
      networking.firewall.allowedTCPPorts = [
        443
        15000
      ];
      systemd.services.pebble = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        environment = {
          PEBBLE_VA_NOSLEEP = "1";
          PEBBLE_WFE_NONCEREJECT = "0";
        };
        serviceConfig = {
          ExecStart = "${pkgs.pebble}/bin/pebble -config ${pebbleConfig}";
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          DynamicUser = true;
        };
      };
    };

  nodes.server =
    { ... }:
    {
      imports = [
        ../module.nix
        (import ./rest-client.nix { inherit pkgs; })
      ];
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
        pkgs.jq
        pkgs.openssl
      ];
    };

  nodes.edge =
    { nodes, ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
        # The certificate authority validates on port 80.
        proxyListen = "[::]:80";
        proxyTlsListen = "[::]:443";
        proxyOpenFirewall = true;
      };

      environment.systemPackages = [ pkgs.jq ];
      systemd.tmpfiles.rules = [ "d /srv/web 0755 root root -" ];
    };

  testScript =
    { nodes, ... }:
    ''
      import json
      import time

      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      EDGE = "${nodes.edge.networking.primaryIPAddress}"
      HOST = "${host}"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )
      AUTH = "-H 'Authorization: Bearer cluster-token'"
      RESOLVE = f"--resolve {HOST}:443:{EDGE} --resolve {HOST}:80:{EDGE}"

      def certificate():
          [cert] = json.loads(server.succeed(f"{CLI} --output json certificates"))
          return cert

      def served_not_after():
          """notAfter of the certificate the edge proxy serves for HOST."""
          return server.succeed(
              f"openssl s_client -connect {EDGE}:443 -servername {HOST} </dev/null 2>/dev/null"
              " | openssl x509 -noout -enddate"
          ).strip()

      start_all()
      acme.wait_for_unit("pebble.service")
      acme.wait_for_open_port(443)
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)

      with subtest("the edge node joins and the fleet is applied"):
          ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")
          edge.succeed("mkdir -p /etc/ekafleet")
          edge.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
          token = server.succeed(f"{CLI} token create --type agent --node edge").strip()
          edge.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          edge.systemctl("restart ekafleet-agent.service")
          edge.wait_until_succeeds("ip -4 addr show wg-fleet | grep -q 10.100.", timeout=90)
          edge.succeed("echo 'hello over acme' > /srv/web/index.html")
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed("cp ${flakeLock} /var/lib/fleet/flake.lock")
          server.succeed("cp ${fleet} /var/lib/fleet/flake.nix && chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve 2>&1")
          edge.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)

      with subtest("the server obtains a certificate over HTTP-01"):
          server.wait_until_succeeds(
              f"{CLI} --output json certificates | jq -e '.[0].state == \"valid\"'",
              timeout=180,
          )
          cert = certificate()
          assert cert["host"] == HOST and cert["routes"] == ["site"], cert
          assert cert["directory"] == "https://acme.test/dir", cert
          assert cert["not_after"] - cert["not_before"] <= 90, cert
          assert cert["last_error"] is None, cert
          edge.succeed("journalctl -u ekafleet-proxy | grep -q 'Answered an ACME challenge'")
          # The challenge is withdrawn once the order is no longer pending.
          edge.wait_until_succeeds(
              "jq -e '.acmeChallenges == null' /run/ekafleet/ingress-routes.json", timeout=60
          )
          listing = server.succeed(f"{CLI} certificates")
          assert HOST in listing and "valid" in listing, listing

      with subtest("the edge proxy serves the route over HTTPS with it"):
          server.succeed("curl -sf --cacert ${pebbleCerts.ca.cert} https://acme.test:15000/roots/0 > /tmp/pebble-root.pem")
          deadline = time.monotonic() + 90
          while True:
              status, out = server.execute(
                  f"curl -fsSv --cacert /tmp/pebble-root.pem {RESOLVE} https://{HOST}/ 2>&1"
              )
              if status == 0 and "hello over acme" in out:
                  break
              if time.monotonic() > deadline:
                  print(out)
                  print(edge.execute("cat /run/ekafleet/ingress-routes.json; ls -l /run/ekafleet/ingress-tls")[1])
                  raise AssertionError("the route is not served over HTTPS")
              time.sleep(2)
          code = server.succeed(
              f"curl -s -o /dev/null -w '%{{http_code}}' {RESOLVE} http://{HOST}/"
          ).strip()
          assert code == "308", code

      with subtest("the certificate is renewed two thirds of the way through"):
          first = certificate()
          served = served_not_after()
          server.wait_until_succeeds(
              f"{CLI} --output json certificates"
              f" | jq -e '.[0].not_after > {first['not_after']} and .[0].state == \"valid\"'",
              timeout=180,
          )
          renewed = certificate()
          assert renewed["issued_at"] > first["issued_at"], (first, renewed)
          assert renewed["issued_at"] >= first["renew_at"], (first, renewed)
          # Served without a gap: every handshake gets a certificate, the
          # old one until the renewed one replaces it.
          deadline = time.monotonic() + 60
          while (now := served_not_after()) == served:
              assert time.monotonic() < deadline, "the renewed certificate is not served"
              time.sleep(0.5)
          assert now.startswith("notAfter="), now
          server.succeed(
              f"curl -sf --cacert /tmp/pebble-root.pem {RESOLVE} https://{HOST}/ | grep -q 'hello over acme'"
          )

      with subtest("status, events and reserved secrets"):
          rest = json.loads(server.succeed(f"curl -sf {AUTH} https://ekafleet:7402/v1/certificates"))
          assert rest["count"] == 1 and rest["certificates"][0]["host"] == HOST, rest
          server.succeed(
              f"curl -sf {AUTH} 'https://ekafleet:7402/v1/events?limit=500'"
              " | jq -e '[.[] | select(.type == \"acme.issued\")] | length >= 2'"
          )
          out = server.fail(
              f"echo forged | {CLI} secret set _fleet acme.{HOST}.crt 2>&1"
          )
          assert "ACME manager" in out, out
    '';
}
