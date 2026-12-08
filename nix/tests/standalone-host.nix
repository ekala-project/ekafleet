{ pkgs, lib }:

# The agent on a host without NixOS (examples/standalone-nonnixos):
#
#   `host` does not import the ekafleet module. ekafleet is installed into a
#   Nix profile with `nix profile install`, as on a foreign distribution, and
#   runs from the example's hand-written unit file, dropped into systemd's
#   unit directory at runtime. Its tools come from the distribution's
#   /usr/local/bin with Nix but without `nix-env` (a flakes-only install).
#   The agent joins, fetches a service closure from the server's cache and
#   runs it as a unit it generates. No OS activation is involved.
let
  inherit (pkgs) coreutils;

  # A flakes-only Nix: every Nix command but `nix-env`.
  nixWithoutNixEnv = pkgs.runCommand "nix-without-nix-env" { } ''
    mkdir -p $out/bin
    for f in ${pkgs.nix}/bin/*; do
      [ "$(basename "$f")" = nix-env ] || ln -s "$f" $out/bin/
    done
  '';

  fleetFlake = pkgs.writeTextDir "flake.nix" ''
    {
      outputs = _: let
        web = derivation {
          name = "standalone-web";
          system = "${pkgs.stdenv.hostPlatform.system}";
          builder = "/bin/sh";
          args = [ "-c" "echo 'echo standalone-web up; exec ${coreutils}/bin/sleep infinity' > $out" ];
        };
      in {
        fleet = {
          name = "standalone";
          domain = "fleet.internal";
          machines.host = {
            targetHost = "host";
            capacity = { cpu = 2000; memory = 1024; };
          };
          services.web = {
            command = "/bin/sh ''${web}";
            resources = { cpu.request = 100; memory.request = 64; };
            scheduling = {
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
in
pkgs.testers.nixosTest {
  name = "ekafleet-standalone-host";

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

  # No ekafleet module, and ekafleet not in the system closure's PATH: only
  # its store path is present, as if downloaded.
  nodes.host =
    { config, ... }:
    {
      nixpkgs.overlays = [ (import ../overlay.nix) ];
      virtualisation.additionalPaths = [ pkgs.ekaos-fleet ];
      nix.settings.experimental-features = [
        "nix-command"
        "flakes"
      ];
      # The distribution's tools.
      systemd.tmpfiles.rules = [
        "L+ /usr/local/bin - - - - ${
          pkgs.symlinkJoin {
            name = "distro-tools";
            paths = [
              nixWithoutNixEnv
              # systemctl matching the running systemd, as on any distro.
              config.systemd.package
              pkgs.coreutils
              pkgs.bash
              pkgs.gnugrep
              pkgs.gnused
              pkgs.findutils
              pkgs.iproute2
              pkgs.wireguard-tools
              pkgs.nftables
              pkgs.util-linux
            ];
          }
        }/bin"
      ];
      # The agent's mesh listens here.
      networking.firewall.allowedUDPPorts = [ 51820 ];
    };

  testScript =
    { nodes, ... }:
    let
      serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
    in
    ''
      SERVER = "${serverAddr}"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      host.wait_for_unit("multi-user.target")

      with subtest("ekafleet installs into a Nix profile"):
          host.succeed(
              "nix profile install --profile /nix/var/nix/profiles/ekafleet ${pkgs.ekaos-fleet}"
          )
          host.succeed("/nix/var/nix/profiles/ekafleet/bin/ekafleet --version")
          host.fail("PATH=/usr/local/bin command -v nix-env")

      with subtest("the agent joins from the example's unit file"):
          ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")
          host.succeed("mkdir -p /etc/ekafleet")
          host.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
          token = server.succeed(f"{CLI} token create --type agent --node host").strip()
          host.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          # /etc/systemd/system is read-only on the NixOS underneath; the
          # runtime unit directory takes the same file.
          host.succeed(
              "sed 's/SERVER_ADDR/${serverAddr}/' "
              "${../../examples/standalone-nonnixos/ekafleet-agent.service} "
              "> /run/systemd/system/ekafleet-agent.service"
          )
          host.succeed("systemctl daemon-reload && systemctl start ekafleet-agent.service")
          server.wait_until_succeeds(
              "journalctl -u ekafleet-server -o cat | grep 'Agent connected' "
              "| grep -q 'node_id=host'",
              timeout=90,
          )
          host.succeed("test -f /var/lib/ekafleet-agent/node-svid.pem")

      with subtest("a service runs from a closure fetched from the server"):
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed("cp ${fleetFlake}/flake.nix ${flakeLock} /var/lib/fleet/")
          server.succeed("mv /var/lib/fleet/*-flake.lock /var/lib/fleet/flake.lock")
          server.succeed("chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve")
          host.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=180)
          host.wait_until_succeeds(
              "journalctl -u ekafleet-web -o cat | grep -q 'standalone-web up'", timeout=30
          )
          host.succeed("journalctl -u ekafleet-agent -o cat | grep -q 'Service closures fetched'")

      with subtest("the agent restarts and keeps its identity and services"):
          host.succeed("rm /etc/ekafleet/join-token")
          host.succeed("systemctl restart ekafleet-agent.service")
          server.wait_until_succeeds(
              "journalctl -u ekafleet-server -o cat | grep 'Agent connected' "
              "| grep -c 'node_id=host' | grep -qx 2",
              timeout=90,
          )
          host.succeed("systemctl is-active ekafleet-web.service")
          host.fail("journalctl -u ekafleet-agent -o cat | grep -i 'nixos-rebuild\\|switch-to-configuration'")
    '';
}
