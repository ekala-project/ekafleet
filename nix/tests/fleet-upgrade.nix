{ pkgs, lib }:

# `ekafleet upgrade`: one host running the server (and an agent) and two
# agent-only hosts move to another ekafleet build.
#
#   The leader serves the target from its signed binary cache. Each agent
#   fetches it, adds a generation to /nix/var/nix/profiles/ekafleet (which
#   the module's units run from once it exists) and restarts its units: the
#   agent-only hosts first, the server's host last. A host is kept once it
#   reconnects on the new build. A build that does not start is rolled back
#   by the host's own timer, and the upgrade halts there.
let
  inherit (pkgs) ekaos-fleet;

  # The same program at another store path: a different build to the
  # fleet.
  newFleet = pkgs.runCommand "ekafleet-new" { } ''
    mkdir -p $out/bin
    cp ${ekaos-fleet}/bin/ekafleet $out/bin/ekafleet
  '';

  # Passes the leader's checks (it answers `--version`), but exits at once
  # when run.
  brokenFleet = pkgs.writeShellScriptBin "ekafleet" ''
    if [ "''${1-}" = --version ]; then
      exec ${ekaos-fleet}/bin/ekafleet --version
    fi
    echo "broken ekafleet" >&2
    exit 1
  '';

  agentHost =
    { nodes, ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      services.ekafleet.agent = {
        enable = true;
        serverAddr = "${nodes.control.networking.primaryIPAddress}:7400";
        caCert = "/etc/ekafleet/ca.pem";
        joinTokenFile = "/etc/ekafleet/join-token";
      };
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-fleet-upgrade";

  nodes.control =
    { ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "upgrade-token";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
      };
      services.ekafleet.agent.enable = true;

      # The leader realises the targets from its own store (the VMs are
      # offline); the other hosts fetch them from its cache.
      system.extraDependencies = [
        newFleet
        brokenFleet
      ];

      networking.firewall.allowedTCPPorts = [ 7400 ];
      environment.systemPackages = [ ekaos-fleet ];
      virtualisation.memorySize = 2048;
    };

  nodes.worker1 = agentHost;
  nodes.worker2 = agentHost;

  testScript = ''
    import json

    CLI = (
        "EKAFLEET_TOKEN=upgrade-token "
        "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
        "EKAFLEET_SERVER=127.0.0.1:7400 ekafleet"
    )
    OLD = "${ekaos-fleet}/bin/ekafleet"
    NEW = "${newFleet}"
    BROKEN = "${brokenFleet}"
    HOSTS = [control, worker1, worker2]

    def exe(machine, unit):
        return machine.succeed(
            f"readlink -f /proc/$(systemctl show -p MainPID --value {unit})/exe"
        ).strip()

    def profile(machine):
        return machine.succeed("readlink -f /nix/var/nix/profiles/ekafleet").strip()

    def status():
        return json.loads(control.succeed(f"{CLI} upgrade status -o json"))

    def upgrade(target, *args):
        code, out = control.execute(
            f"{CLI} upgrade {target} --auto-approve {' '.join(args)} 2>&1", timeout=900
        )
        print(out)
        return code, out

    start_all()
    control.wait_for_unit("ekafleet-server.service")
    control.wait_for_open_port(7400)

    with subtest("the agents join"):
        ca_pem = control.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")
        for m in (worker1, worker2):
            m.succeed("mkdir -p /etc/ekafleet")
            m.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
            token = control.succeed(f"{CLI} token create --type agent --node {m.name}").strip()
            m.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
            m.systemctl("restart ekafleet-agent.service")
        for m in HOSTS:
            control.wait_until_succeeds(
                "journalctl -u ekafleet-server -o cat | grep 'Agent connected' "
                f"| grep -q 'node_id={m.name}'",
                timeout=120,
            )
            m.fail("test -e /nix/var/nix/profiles/ekafleet")
            assert exe(m, "ekafleet-agent") == OLD
        for m in (worker1, worker2):
            m.fail(f"nix-store --check-validity {NEW}")

    with subtest("the plan takes the agent-only hosts first, the server's host last"):
        plan = json.loads(control.succeed(f"{CLI} upgrade {NEW} --dry-run -o json"))
        assert plan["state"] == "planned", plan
        assert plan["binary"] == f"{NEW}/bin/ekafleet", plan
        nodes = [(n["node"], n["role"], n["batch"], n["state"]) for n in plan["nodes"]]
        assert nodes == [
            ("worker1", "agent", 1, "pending"),
            ("worker2", "agent", 2, "pending"),
            ("control", "server", 3, "pending"),
        ], plan
        assert plan["nodes"][2]["serverId"] == 1, plan
        assert status() is None

    with subtest("every host moves to the new build"):
        code, out = upgrade(
            NEW, "--max-parallel 1", "--deadline 180", "--snapshot /root/pre-upgrade.bin"
        )
        assert code == 0, out
        st = status()
        assert st["state"] == "succeeded", st
        assert all(n["state"] == "upgraded" for n in st["nodes"]), st
        for m in HOSTS:
            assert profile(m) == NEW, m.name
            m.succeed(f"nix-store --verify-path {NEW}")
            m.wait_until_succeeds(
                f"[ \"$(readlink -f /proc/$(systemctl show -p MainPID --value ekafleet-agent)/exe)\" = {NEW}/bin/ekafleet ]",
                timeout=60,
            )
            # Confirmed: the rollback timer is gone.
            m.fail("systemctl list-units --all --plain | grep -q ekafleet-upgrade-guard")
        for unit in ("ekafleet-server", "ekafleet-ca-signer", "ekafleet-proxy"):
            assert exe(control, unit) == f"{NEW}/bin/ekafleet", unit
        assert exe(worker1, "ekafleet-proxy") == f"{NEW}/bin/ekafleet"
        control.succeed("test -s /root/pre-upgrade.bin")
        control.succeed("[ \"$(stat -c %a /root/pre-upgrade.bin)\" = 600 ]")

    with subtest("a build that does not start is rolled back and halts the upgrade"):
        code, out = upgrade(BROKEN, "--max-parallel 1", "--deadline 30")
        assert code != 0, out
        assert "halted" in out, out
        st = status()
        assert st["state"] == "failed", st
        states = {n["node"]: n["state"] for n in st["nodes"]}
        assert states == {
            "worker1": "rolled-back",
            "worker2": "pending",
            "control": "pending",
        }, st
        # worker1 ran the broken build, then its timer switched it back.
        worker1.succeed("journalctl -u ekafleet-agent -o cat | grep -q 'broken ekafleet'")
        assert profile(worker1) == NEW
        worker1.wait_until_succeeds(
            f"[ \"$(readlink -f /proc/$(systemctl show -p MainPID --value ekafleet-agent)/exe)\" = {NEW}/bin/ekafleet ]",
            timeout=60,
        )
        # The others were never touched.
        worker2.fail(f"nix-store --check-validity {BROKEN}")
        for m in (worker2, control):
            assert profile(m) == NEW, m.name
            assert exe(m, "ekafleet-agent") == f"{NEW}/bin/ekafleet", m.name
  '';
}
