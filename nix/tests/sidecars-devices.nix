{ pkgs, lib }:

# Sidecars and device instances on one agent:
#
#   `train` has a sidecar, `helper`: it runs in its own unit bound to the
#   service's, started after it, in the same slice (and limits), with the
#   same secrets, templates and devices; it restarts and stops with the
#   service, is restarted on its own when it exits, and goes away with it.
#
#   alpha declares two fake device instances (char 240:0 and 240:1, a
#   major no driver uses: opening one the cgroup allows fails with ENXIO,
#   one it denies with EPERM). `train` and `infer` ask for one each and get
#   different ones; each opens only its own, `web` (asking for none) opens
#   neither, and `ekafleet services` shows who holds what.
let
  inherit (pkgs) coreutils;

  # Records which instance the unit holds and what opening each device
  # gives — by its declared path, and by a node of the same number made
  # outside the unit (so only the cgroup decides) — then sleeps.
  devCheck = pkgs.writeShellScript "dev-check" ''
    out="/run/devtest/$EKAFLEET_SERVICE''${EKAFLEET_SIDECAR:+-$EKAFLEET_SIDECAR}"
    ${coreutils}/bin/mkdir -p "$out"
    for m in 0 1; do
      ${coreutils}/bin/cat /dev/fake$m > /dev/null 2> "$out/path$m" || true
      ${coreutils}/bin/cat /dev/devtest-node$m > /dev/null 2> "$out/node$m" || true
    done
    echo "''${EKAFLEET_DEVICES_FAKE:-none}" > "$out/holds.tmp"
    ${coreutils}/bin/mv "$out/holds.tmp" "$out/holds"
    exec ${coreutils}/bin/sleep infinity
  '';

  service = extra: {
    command = "${devCheck}";
    resources = {
      cpu.request = 100;
      memory = {
        request = 64;
        limit = 256;
      };
    }
    // extra;
    scheduling = {
      replicas = 1;
      update = {
        minHealthyTime = 0;
        healthyDeadline = 60;
      };
    };
  };

  mkFlake =
    {
      withTrain ? true,
      inferInstances ? 1,
    }:
    pkgs.writeTextDir "flake.nix" ''
      {
        outputs = _: {
          fleet = builtins.fromJSON ${
            builtins.toJSON (
              builtins.toJSON {
                name = "sidecars-devices-test";
                domain = "fleet.internal";
                machines.alpha = {
                  targetHost = "alpha";
                  capacity = {
                    cpu = 2000;
                    memory = 1024;
                  };
                  devices.fake.instances = [
                    "/dev/fake0"
                    "/dev/fake1"
                  ];
                };
                services = {
                  infer = service { extended.fake = inferInstances; };
                  web = service { };
                }
                // lib.optionalAttrs withTrain {
                  train = service { extended.fake = 1; } // {
                    secrets.api-key = { };
                    templates.conf = {
                      destPath = "/etc/train/conf";
                      source = "key={{ secret \"api-key\" }}";
                    };
                    sidecars = [
                      {
                        name = "helper";
                        command = "${devCheck}";
                        environment.ROLE = "helper";
                      }
                    ];
                  };
                };
              }
            )
          };
        };
      }
    '';
  fleetFlake = mkFlake { };
  fleetFlakeGreedy = mkFlake { inferInstances = 3; };
  fleetFlakeWithoutTrain = mkFlake { withTrain = false; };
  flakeLock = pkgs.writeText "flake.lock" (
    builtins.toJSON {
      nodes.root = { };
      root = "root";
      version = 7;
    }
  );
in
pkgs.testers.nixosTest {
  name = "ekafleet-sidecars-devices";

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

  nodes.alpha =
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
    };

  testScript =
    { nodes, ... }:
    ''
      SERVER = "${nodes.server.networking.primaryIPAddress}:7400"
      ENV = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER}"
      )
      CLI = f"{ENV} ekafleet"
      ENXIO = "No such device or address"
      EPERM = "Operation not permitted"
      MAIN = "ekafleet-train.service"
      SIDECAR = "ekafleet-train@helper.service"

      def prop(unit, name):
          return alpha.succeed(f"systemctl show -p {name} --value {unit}").strip()

      def pid(unit):
          return prop(unit, "MainPID")

      def inside(unit, path):
          return alpha.succeed(f"cat /proc/{pid(unit)}/root{path}").strip()

      def environ(unit):
          return alpha.succeed(f"tr '\\0' '\\n' < /proc/{pid(unit)}/environ").splitlines()

      def result(name, f):
          return alpha.succeed(f"cat /run/devtest/{name}/{f}")

      def apply(flake):
          server.succeed(f"cp {flake}/flake.nix /var/lib/fleet/flake.nix")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve 2>&1")

      def services():
          """`ekafleet services`, by service."""
          blocks, name = {}, None
          for line in server.succeed(f"{CLI} services").splitlines():
              if line and not line.startswith(" "):
                  name = line.rstrip(":")
                  blocks[name] = ""
              elif name:
                  blocks[name] += line + "\n"
          return blocks

      def set_secret(value):
          server.succeed(
              f"printf '%s' {value} | {CLI} secret set train api-key --server {SERVER}"
          )

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)
      ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")

      with subtest("the agent joins"):
          alpha.succeed("mkdir -p /etc/ekafleet")
          alpha.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
          token = server.succeed(f"{CLI} token create --type agent --node alpha").strip()
          alpha.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          alpha.systemctl("restart ekafleet-agent.service")
          alpha.wait_until_succeeds("ip -4 addr show wg-fleet | grep -q 10.100.", timeout=90)

      with subtest("the machine has two device instances no driver serves"):
          alpha.succeed("mknod -m 600 /dev/fake0 c 240 0 && mknod -m 600 /dev/fake1 c 240 1")
          # Same numbers under other names (in /dev: /run is mounted nodev).
          alpha.succeed("mknod /dev/devtest-node0 c 240 0 && mknod /dev/devtest-node1 c 240 1")
          # Unconfined, all open as far as the (missing) driver.
          for node in ["/dev/fake0", "/dev/fake1", "/dev/devtest-node0", "/dev/devtest-node1"]:
              out = alpha.fail(f"cat {node} 2>&1")
              assert ENXIO in out, out

      with subtest("services asking for more instances than any machine has are refused"):
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed("cp ${fleetFlakeGreedy}/flake.nix ${flakeLock} /var/lib/fleet/")
          server.succeed("mv /var/lib/fleet/*-flake.lock /var/lib/fleet/flake.lock")
          server.succeed("chmod -R u+w,a+rX /var/lib/fleet")
          out = server.fail(f"{CLI} apply --flake /var/lib/fleet --auto-approve 2>&1")
          assert "service 'infer' requests 3 'fake' devices, but no machine declares more than 2" in out, out

      with subtest("apply runs the services, train once its secret is set"):
          apply("${fleetFlake}")
          set_secret("s3cret")
          for name in ["train", "train-helper", "infer", "web"]:
              alpha.wait_until_succeeds(f"test -e /run/devtest/{name}/holds", timeout=180)

      with subtest("each service opens only its own instance"):
          train, infer = result("train", "holds").strip(), result("infer", "holds").strip()
          assert sorted([train, infer]) == ["/dev/fake0", "/dev/fake1"], (train, infer)
          assert result("web", "holds").strip() == "none"
          # The sidecar holds what its service holds.
          assert result("train-helper", "holds").strip() == train
          for name, held in [("train", train), ("train-helper", train), ("infer", infer)]:
              mine, other = held[-1], "1" if held[-1] == "0" else "0"
              for f in [f"path{mine}", f"node{mine}"]:
                  assert ENXIO in result(name, f), (name, f, result(name, f))
              # Denied by the cgroup, however it is reached.
              assert EPERM in result(name, f"node{other}"), (name, result(name, f"node{other}"))
              assert ENXIO not in result(name, f"path{other}"), (name, result(name, f"path{other}"))
          for m in ["0", "1"]:
              assert EPERM in result("web", f"node{m}"), result("web", f"node{m}")
              assert ENXIO not in result("web", f"path{m}"), result("web", f"path{m}")
          assert prop("ekafleet-web.service", "DevicePolicy") == "closed"
          assert f"EKAFLEET_DEVICES_FAKE={infer}" in environ("ekafleet-infer.service")

      with subtest("ekafleet services shows who holds which instance"):
          listing = services()
          assert f"devices: fake={train}" in listing["train"], listing
          assert f"devices: fake={infer}" in listing["infer"], listing
          assert "devices" not in listing["web"], listing
          status = server.succeed(f"{CLI} status")
          assert f"devices on alpha: fake={train}" in status, status

      with subtest("the sidecar runs with its service"):
          for unit in [MAIN, SIDECAR]:
              assert prop(unit, "Slice") == "system-ekafleet-train.slice", prop(unit, "Slice")
          # The service's limits cover both.
          assert prop("system-ekafleet-train.slice", "MemoryMax") == str(256 * 1024 * 1024)
          assert int(prop(MAIN, "ExecMainStartTimestampMonotonic")) <= int(
              prop(SIDECAR, "ExecMainStartTimestampMonotonic")
          )
          assert inside(SIDECAR, "/run/secrets/api-key") == "s3cret"
          assert inside(SIDECAR, "/etc/train/conf") == "key=s3cret"
          env = environ(SIDECAR)
          for var in [
              "EKAFLEET_SERVICE=train",
              "EKAFLEET_SIDECAR=helper",
              "ROLE=helper",
              f"EKAFLEET_DEVICES_FAKE={train}",
          ]:
              assert var in env, (var, env)
          assert "EKAFLEET_SIDECAR=helper" not in environ(MAIN)

      with subtest("the sidecar restarts with its service"):
          before = pid(SIDECAR)
          alpha.systemctl(f"restart {MAIN}")
          alpha.wait_until_succeeds(
              f"test \"$(systemctl show -p MainPID --value {SIDECAR})\" != {before} "
              f"&& systemctl is-active {SIDECAR}",
              timeout=60,
          )
          # A new secret restarts the service, and the sidecar sees it.
          before = pid(SIDECAR)
          set_secret("rotated")
          alpha.wait_until_succeeds(
              f"p=$(systemctl show -p MainPID --value {SIDECAR}); "
              f"test \"$p\" != {before} && grep -qx rotated /proc/$p/root/run/secrets/api-key",
              timeout=60,
          )

      with subtest("a sidecar that exits is restarted on its own"):
          main, before = pid(MAIN), pid(SIDECAR)
          alpha.succeed(f"kill {before}")
          alpha.wait_until_succeeds(
              f"p=$(systemctl show -p MainPID --value {SIDECAR}); "
              f"test \"$p\" != 0 && test \"$p\" != {before}",
              timeout=30,
          )
          assert pid(MAIN) == main

      with subtest("the sidecar goes away with its service, and so do its instances"):
          apply("${fleetFlakeWithoutTrain}")
          alpha.wait_until_fails(f"systemctl is-active {MAIN}", timeout=120)
          alpha.wait_until_fails(f"systemctl is-active {SIDECAR}", timeout=30)
          alpha.succeed(f"test ! -e /run/systemd/system/{SIDECAR}")
          alpha.succeed("test ! -e /run/systemd/system/system-ekafleet-train.slice")
          server.wait_until_succeeds(f"! {CLI} services | grep -q '^train:'", timeout=60)
          listing = services()
          assert f"devices: fake={infer}" in listing["infer"], listing
          assert f"fake={train}" not in "".join(listing.values()), listing
    '';
}
