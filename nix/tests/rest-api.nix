{ pkgs, lib }:

let
  # An operator certificate for `custom`, as ACME or a corporate CA would
  # issue it: named for the host, not chained to the fleet CA.
  restCert = pkgs.runCommand "rest-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout $out/key.pem -out $out/cert.pem -days 3650 \
      -subj /CN=rest.test -addext subjectAltName=DNS:rest.test
  '';
in
pkgs.testers.nixosTest {
  name = "ekafleet-rest-api";

  nodes.machine =
    { ... }:
    {
      imports = [
        ../module.nix
        (import ./rest-client.nix { inherit pkgs; })
      ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "rest-api-token";
        mode = "0400";
      };

      environment.etc."ekafleet-flake-webhook" = {
        text = "hook-secret";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
        flakeWebhookSecretFile = "/etc/ekafleet-flake-webhook";
      };

      networking.firewall.allowedTCPPorts = [
        7400
        7402
      ];

      environment.systemPackages = [
        pkgs.jq
        pkgs.openssl
      ];
    };

  nodes.custom =
    { ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "rest-api-token";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
        httpTls = {
          certFile = "/etc/ekafleet/rest/cert.pem";
          keyFile = "/etc/ekafleet/rest/key.pem";
        };
      };

      # Copied, not linked, so the test can renew it in place.
      systemd.tmpfiles.rules = [
        "d /etc/ekafleet/rest 0750 root ekafleet -"
        "C /etc/ekafleet/rest/cert.pem 0640 root ekafleet - ${restCert}/cert.pem"
        "C /etc/ekafleet/rest/key.pem 0640 root ekafleet - ${restCert}/key.pem"
      ];
      networking.hosts."127.0.0.1" = [ "rest.test" ];
      environment.systemPackages = [ pkgs.openssl ];
    };

  testScript = ''
    start_all()
    machine.wait_for_unit("ekafleet-server.service")
    machine.wait_for_open_port(7402)

    AUTH = "-H 'Authorization: Bearer rest-api-token'"

    # ── Public endpoint ──

    result = machine.succeed("curl -sf https://ekafleet:7402/health")
    assert result.strip() == "ok", f"Expected 'ok', got '{result.strip()}'"

    # ── Authentication enforcement ──

    # No auth → 401
    machine.succeed(
        "curl -s -o /dev/null -w '%{http_code}' https://ekafleet:7402/v1/status | grep >/dev/null '401'"
    )

    # Wrong token → 401
    machine.succeed(
        "curl -s -o /dev/null -w '%{http_code}' "
        "-H 'Authorization: Bearer wrong-token' "
        "https://ekafleet:7402/v1/status | grep -q '401'"
    )

    # ── Authenticated endpoints ──

    # /v1/status → 200, valid JSON with fleet_name
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/status | "
        "jq -e '.fleet_name == \"ekafleet\"'"
    )

    # /v1/services → 200, valid JSON
    machine.succeed(f"curl -sf {AUTH} https://ekafleet:7402/v1/services | jq -e '.'")

    # /v1/capacity → 200 with expected fields
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/capacity | "
        "jq -e '.node_count != null and .available_cpu_millicores != null'"
    )

    # /v1/events → 200
    machine.succeed(f"curl -sf {AUTH} https://ekafleet:7402/v1/events")

    # /v1/deployments → 200
    machine.succeed(f"curl -sf {AUTH} https://ekafleet:7402/v1/deployments")

    # ── KV store CRUD ──

    # PUT a key
    machine.succeed(
        f"curl -sf -X PUT {AUTH} -d 'hello-world' https://ekafleet:7402/v1/kv/test-key"
    )

    # GET the key back — verify value is present
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/kv/test-key | grep >/dev/null 'hello-world'"
    )

    # DELETE the key
    machine.succeed(
        f"curl -sf -X DELETE {AUTH} https://ekafleet:7402/v1/kv/test-key"
    )

    # KV list by prefix
    machine.succeed(
        f"curl -sf -X PUT {AUTH} -d 'v1' https://ekafleet:7402/v1/kv/prefix/a"
    )
    machine.succeed(
        f"curl -sf -X PUT {AUTH} -d 'v2' https://ekafleet:7402/v1/kv/prefix/b"
    )
    machine.succeed(
        f"curl -sf {AUTH} 'https://ekafleet:7402/v1/kv?prefix=prefix/' | jq -e 'length == 2'"
    )
    # Clean up
    machine.succeed(
        f"curl -sf -X DELETE {AUTH} https://ekafleet:7402/v1/kv/prefix/a"
    )
    machine.succeed(
        f"curl -sf -X DELETE {AUTH} https://ekafleet:7402/v1/kv/prefix/b"
    )

    # ── Alert silences ──

    # List silences (initially empty)
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/alerts/silences | jq -e '. == []'"
    )

    # Create a silence — write JSON body to a file to avoid shell quoting issues
    machine.succeed(
        "echo '{\"matchers\":{\"severity\":\"warning\"},\"starts_at\":0,\"ends_at\":9999999999,\"comment\":\"maintenance\"}' > /tmp/silence.json"
    )
    machine.succeed(
        f"curl -sf -X POST {AUTH} "
        "-H 'Content-Type: application/json' "
        "-d @/tmp/silence.json "
        "https://ekafleet:7402/v1/alerts/silences | jq -e '.status == \"created\"'"
    )

    # List silences (now has one)
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/alerts/silences | jq -e 'length == 1'"
    )

    # ── Service metrics endpoint ──

    # /v1/metrics/services/{name} returns 200 (even for nonexistent service — empty data)
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/metrics/services/nonexistent | jq -e '.'"
    )

    # ── Cloud instances endpoint ──

    # /v1/cloud/instances returns 200 (empty when no cloud provider configured)
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/v1/cloud/instances | jq -e '.'"
    )

    # ── Web dashboard ──

    # /ui/ returns HTML containing ekafleet
    machine.succeed(
        f"curl -sf {AUTH} https://ekafleet:7402/ui/ | grep -i >/dev/null 'ekafleet'"
    )

    # ── Prometheus metrics ──

    # /metrics returns 200 with correct content type
    machine.succeed(
        f"curl -sf {AUTH} -o /dev/null -w '%{{http_code}}' https://ekafleet:7402/metrics | grep >/dev/null '200'"
    )

    # ── TLS ──

    # Plain HTTP gets no answer from the TLS listener.
    machine.fail("curl -sf --max-time 5 http://localhost:7402/health")
    # The SVID verifies only under its own name.
    machine.fail("curl -sf --max-time 5 https://localhost:7402/health")
    machine.succeed(
        "curl -sf --connect-to ekafleet:7402:127.0.0.1:7402 https://ekafleet:7402/health"
    )

    # An operator certificate verifies by hostname with its own CA.
    custom.wait_for_unit("ekafleet-server.service")
    custom.wait_for_open_port(7402)
    REST = "curl -sf --cacert ${restCert}/cert.pem https://rest.test:7402/health"
    custom.succeed(REST)
    custom.fail("curl -sf --max-time 5 --cacert /var/lib/ekafleet-ca/ca-cert.pem https://rest.test:7402/health")

    # A renewed certificate is picked up without a restart.
    pid = custom.succeed("systemctl show -p MainPID --value ekafleet-server.service").strip()
    custom.succeed(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "-keyout /root/key.pem -out /root/cert.pem -days 30 "
        "-subj /CN=rest.test -addext subjectAltName=DNS:rest.test"
    )
    custom.succeed("install -m 0640 -g ekafleet /root/key.pem /etc/ekafleet/rest/key.pem")
    custom.succeed("install -m 0640 -g ekafleet /root/cert.pem /etc/ekafleet/rest/cert.pem")
    custom.wait_until_succeeds(
        "curl -sf --cacert /root/cert.pem https://rest.test:7402/health", timeout=90
    )
    custom.fail(REST)
    assert custom.succeed("systemctl show -p MainPID --value ekafleet-server.service").strip() == pid

    # ── Flake watch push webhook ──

    def check(headers):
        return machine.succeed(
            f"curl -s -o /dev/null -w '%{{http_code}}' -X POST {headers} "
            "-d '{}' https://ekafleet:7402/v1/flake-watch/check"
        ).strip()

    # The secret from flakeWebhookSecretFile authenticates; nothing is
    # watched yet, so the check is refused with 409.
    assert check("") == "401"
    assert check("-H 'X-Gitlab-Token: guess'") == "401"
    assert check("-H 'X-Gitlab-Token: hook-secret'") == "409"
    signature = machine.succeed(
        "printf '{}' | openssl dgst -sha256 -hmac hook-secret | sed 's/.* //'"
    ).strip()
    assert check(f"-H 'X-Hub-Signature-256: sha256={signature}'") == "409"
    assert check("-H 'X-Hub-Signature-256: sha256=00'") == "401"
    assert check(AUTH) == "409"
  '';
}
