{ pkgs, lib }:

# Attested joins with a TPM, on a server that requires attestation:
#
#   the co-located agent's provisioned token is bound to a host key the
#   module generates (the server has no sshd); creating an unbound token is
#   refused, and so is joining with one issued before the requirement was
#   turned on. The client has an emulated TPM (swtpm): a token bound to
#   another endorsement key is refused before any credential is sealed,
#   and a token bound to its own EK (pinned from tpm2-tools' PEM output)
#   joins by TPM2 credential activation. Every refusal is audited and
#   leaves no node SVID behind.
pkgs.testers.nixosTest {
  name = "ekafleet-tpm-attestation";

  nodes.server =
    { ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "attested-token";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
        requireJoinAttestation = true;
      };
      # Co-located: its token must be bound to something too.
      services.ekafleet.agent.enable = true;

      networking.firewall.allowedTCPPorts = [ 7400 ];

      environment.systemPackages = [ pkgs.ekaos-fleet ];
    };

  nodes.client =
    { nodes, ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      virtualisation.tpm.enable = true;

      # Provisioned by the test script below; until then the agent exits
      # (no node SVID, no join token) and systemd retries it. No sshd, so
      # no host key: the TPM is the only thing a token can be bound to.
      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
        tpmTcti = "device:/dev/tpmrm0";
      };

      environment.systemPackages = [
        pkgs.ekaos-fleet
        pkgs.openssl
        pkgs.tpm2-tools
      ];
    };

  testScript =
    { nodes, ... }:
    let
      serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
    in
    ''
      SERVER = "${serverAddr}"
      CLI = (
          "EKAFLEET_TOKEN=attested-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          "EKAFLEET_SERVER=127.0.0.1:7400 ekafleet"
      )
      DROP_IN = "/run/systemd/system/ekafleet-server.service.d"

      def server_log(pattern):
          return f"journalctl -u ekafleet-server -o cat | grep -E '{pattern}'"

      def join(token, data_dir):
          """A join the server must refuse; returns the agent's output."""
          out = client.fail(
              f"ekafleet agent --join {SERVER} --node-name client --join-token {token} "
              "--ca-cert /etc/ekafleet/ca.pem --tpm-tcti device:/dev/tpmrm0 "
              f"--no-mesh --no-dns --data-dir {data_dir} 2>&1"
          )
          client.fail(f"test -e {data_dir}/node-svid.pem")
          return out

      def restart_server():
          server.succeed("systemctl daemon-reload")
          server.systemctl("restart ekafleet-server.service")
          server.wait_for_open_port(7400)
          server.wait_until_succeeds(f"{CLI} status", timeout=60)

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)

      with subtest("the co-located agent joins with a token bound to its generated host key"):
          server.wait_until_succeeds("test -s /var/lib/ekafleet/node-svid.pem", timeout=120)
          server.succeed("test -s /etc/ssh/ssh_host_ed25519_key.pub")
          server.succeed(server_log("Node attested.*node=server.*host_key=SHA256:"))
          server.wait_until_succeeds(
              server_log("Agent connected.*node_id=server.*mtls=true"), timeout=60
          )

      with subtest("unbound join tokens cannot be created"):
          out = server.fail(f"{CLI} token create --type agent --node client 2>&1")
          assert "requires attested joins" in out, out

      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")
      client.succeed("mkdir -p /etc/ekafleet")
      client.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")

      with subtest("a token issued before attestation was required is refused"):
          server.succeed(f"mkdir -p {DROP_IN}")
          server.succeed(
              "printf '[Service]\\nEnvironment=EKAFLEET_REQUIRE_JOIN_ATTESTATION=false\\n' "
              f"> {DROP_IN}/unattested.conf"
          )
          restart_server()
          unbound = server.wait_until_succeeds(
              f"{CLI} token create --type agent --node client", timeout=60
          ).strip()
          assert len(unbound) == 64, unbound
          server.succeed(f"rm {DROP_IN}/unattested.conf")
          restart_server()
          out = join(unbound, "/tmp/unbound")
          assert "requires attested joins" in out, out
          server.succeed(server_log("AUDIT: .*requires attested joins"))

      client.wait_for_unit("multi-user.target")
      client.succeed("test -c /dev/tpmrm0")

      with subtest("a token bound to another endorsement key is refused"):
          other = "sha256:" + "ab" * 32
          token = server.succeed(
              f"{CLI} token create --type agent --node client --tpm-ek {other}"
          ).strip()
          out = join(token, "/tmp/other-ek")
          assert "not the one the token is bound to" in out, out
          server.succeed(server_log("AUDIT: join challenge refused: the TPM endorsement key is not"))
          client.fail("ls -d /tmp/ekafleet-tpm-*")

      with subtest("a token bound to this node's endorsement key joins"):
          # The EK from the default RSA template, in both forms an operator
          # may have: the TPM2B_PUBLIC and a PEM public key.
          client.succeed(
              "tpm2_createek -T device:/dev/tpmrm0 -c /tmp/ek.ctx -G rsa -u /tmp/ek.pub && "
              "tpm2_createek -T device:/dev/tpmrm0 -c /tmp/ek.ctx -G rsa -u /tmp/ek.pem -f pem"
          )
          for name in ["ek.pub", "ek.pem"]:
              data = client.succeed(f"base64 -w0 /tmp/{name}").strip()
              server.succeed(f"echo {data} | base64 -d > /tmp/client-{name}")
          server.succeed(f"{CLI} token create --type agent --node client --tpm-ek /tmp/client-ek.pub")
          token = server.succeed(
              f"{CLI} token create --type agent --node client --ttl 10m --tpm-ek /tmp/client-ek.pem"
          ).strip()
          # Both forms pin the same key (the other pin is the foreign EK's).
          pins = server.succeed(
              server_log("bound to TPM EK sha256:") + " | grep -oE 'sha256:[0-9a-f]{64}' | sort -u"
          ).split()
          assert len(pins) == 2 and other in pins, pins
          (pin,) = [p for p in pins if p != other]

          client.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          client.systemctl("restart ekafleet-agent.service")
          client.wait_until_succeeds("test -s /var/lib/ekafleet/node-svid.pem", timeout=180)
          client.succeed(
              "openssl x509 -in /var/lib/ekafleet/node-svid.pem -noout -ext subjectAltName "
              "| grep -q 'URI:spiffe://fleet.internal/agent/client'"
          )
          server.succeed(server_log(f"Node attested.*node=client.*tpm_ek={pin}"))
          server.succeed(server_log(f"AUDIT: node SVID issued \\(attested tpm_ek={pin}\\)"))
          server.wait_until_succeeds(
              server_log("Agent connected.*node_id=client.*mtls=true"), timeout=60
          )
          client.succeed(
              "journalctl -u ekafleet-agent -o cat | grep -q 'Activated the join credential with the TPM'"
          )
          # The agent's TPM work files are gone.
          client.fail("ls -d /tmp/ekafleet-tpm-*")

      with subtest("the TPM-bound token is spent"):
          out = join(token, "/tmp/again")
          assert "already used" in out, out
    '';
}
