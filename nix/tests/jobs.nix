{ pkgs, lib }:

# Batch jobs on a real agent:
#
#   - a batch job runs once per version of its configuration, and not
#     again when the same configuration is applied again;
#   - a failing job is restarted `restartAttempts` times, then fails;
#   - a periodic job (`* * * * *`) fires on its schedule, skips a tick
#     while its previous run is unfinished, and keeps a running run across
#     an agent restart;
#   - a dispatched parameterized job gets its parameters and payload, and
#     `job dispatch --follow` and `job status` report how it went.
let
  binPath = lib.makeBinPath [
    pkgs.coreutils
    pkgs.gnugrep
  ];
  script =
    name: body:
    pkgs.writeShellScript "jobs-test-${name}" ''
      export PATH=${binPath}
      mkdir -p /var/lib/jobs-test
      ${body}
    '';
  once = script "once" ''
    echo "ran $EKAFLEET_JOB_RUN" >> /var/lib/jobs-test/once.log
  '';
  flaky = script "flaky" ''
    echo "attempt $EKAFLEET_JOB_RUN" >> /var/lib/jobs-test/flaky.log
    exit 3
  '';
  tick = script "tick" ''
    echo "start $EKAFLEET_JOB_RUN" >> /var/lib/jobs-test/tick.log
    sleep 75
    echo "end $EKAFLEET_JOB_RUN" >> /var/lib/jobs-test/tick.log
  '';
  report = script "report" ''
    out="/var/lib/jobs-test/report-$DISPATCH_INSTANCE_ID"
    env | grep '^DISPATCH_' | sort > "$out.env"
    if [ -n "''${DISPATCH_PAYLOAD:-}" ]; then
      cat "$DISPATCH_PAYLOAD" > "$out.payload"
    fi
    [ "$DISPATCH_TABLE" != fail ]
  '';

  resources = "resources = { cpu.request = 100; memory.request = 32; };";
  fleet =
    extra:
    pkgs.writeTextDir "flake.nix" ''
      {
        outputs = _: {
          fleet = {
            name = "jobs-test";
            domain = "fleet.internal";
            machines.client = {
              targetHost = "client";
              capacity = { cpu = 2000; memory = 1024; };
            };
            services = {
              once = {
                command = "${once}";
                ${resources}
                scheduling.type = "batch";
              };
              flaky = {
                command = "${flaky}";
                ${resources}
                scheduling = { type = "batch"; restartAttempts = 2; };
              };
              report = {
                command = "${report}";
                ${resources}
                scheduling = {
                  type = "batch";
                  restartAttempts = 0;
                  parameterized = {
                    requiredParams = [ "table" ];
                    optionalParams = [ "note" ];
                  };
                };
              };
              ${extra}
            };
          };
        };
      }
    '';
  firstFleet = fleet "";
  periodicFleet = fleet ''
    tick = {
      command = "${tick}";
      ${resources}
      scheduling = {
        type = "batch";
        periodic.cron = "* * * * *";
      };
    };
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
  name = "ekafleet-jobs";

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
        pkgs.jq
      ];
    };

  nodes.client =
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

      # The jobs' scripts (the fleet names them by store path).
      system.extraDependencies = [
        once
        flaky
        tick
        report
      ];
    };

  testScript =
    { nodes, ... }:
    let
      serverAddr = "${nodes.server.networking.primaryIPAddress}:7400";
    in
    ''
      import json

      SERVER = "${serverAddr}"
      CLI = (
          "EKAFLEET_TOKEN=cluster-token "
          "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
          f"EKAFLEET_SERVER={SERVER} ekafleet"
      )

      def runs(job):
          return json.loads(server.succeed(f"{CLI} -o json job list --service {job}"))

      def lines(path):
          return client.succeed(f"cat {path} 2>/dev/null || true").split()

      def apply(fleet):
          server.succeed("mkdir -p /var/lib/fleet")
          server.succeed(f"cp {fleet}/flake.nix /var/lib/fleet/flake.nix")
          server.succeed("cp ${flakeLock} /var/lib/fleet/flake.lock")
          server.succeed("chmod -R a+rX /var/lib/fleet")
          server.succeed(f"{CLI} apply --flake /var/lib/fleet --auto-approve >&2")

      start_all()
      server.wait_for_unit("ekafleet-server.service")
      server.wait_for_open_port(7400)

      with subtest("the agent joins"):
          ca_pem = server.succeed("cat /var/lib/ekafleet-ca/ca-cert.pem")
          client.succeed("mkdir -p /etc/ekafleet")
          client.succeed(f"cat > /etc/ekafleet/ca.pem <<'EOF'\n{ca_pem}\nEOF")
          token = server.succeed(f"{CLI} token create --type agent --node client").strip()
          client.succeed(f"(umask 077; printf '%s' {token} > /etc/ekafleet/join-token)")
          client.systemctl("restart ekafleet-agent.service")
          server.wait_until_succeeds(
              "journalctl -u ekafleet-server -o cat | grep 'Agent connected' "
              "| grep -q 'node_id=client'",
              timeout=90,
          )

      with subtest("a batch job runs once, and finished runs leave the node"):
          apply("${firstFleet}")
          client.wait_until_succeeds("test -s /var/lib/jobs-test/once.log", timeout=60)
          server.wait_until_succeeds(
              f"{CLI} -o json job list --service once | jq -e '.[0].state == \"succeeded\"'",
              timeout=60,
          )
          [run] = runs("once")
          assert run["trigger"] == "apply" and run["node"] == "client", run
          assert run["attempts"] == 1 and run["exit_code"] == 0, run
          assert lines("/var/lib/jobs-test/once.log") == ["ran", run["id"]]
          # The finished run's unit is removed, and nothing restarts it.
          client.wait_until_fails("test -e /run/systemd/system/ekafleet-once.service", timeout=60)
          client.fail("systemctl is-failed ekafleet-once.service")

      with subtest("a failing job is restarted restartAttempts times, then fails"):
          server.wait_until_succeeds(
              f"{CLI} -o json job list --service flaky | jq -e '.[0].state == \"failed\"'",
              timeout=120,
          )
          [run] = runs("flaky")
          assert run["attempts"] == 3, run
          assert run["exit_code"] == 3, run
          assert "exited with status 3" in run["message"], run
          client.wait_until_fails("test -e /run/systemd/system/ekafleet-flaky.service", timeout=60)
          client.sleep(10)
          assert lines("/var/lib/jobs-test/flaky.log") == ["attempt", run["id"]] * 3
          # No `grep -q`: exiting at the first match would break the CLI's pipe.
          server.succeed(f"{CLI} events --category job --service flaky | grep 'failed on client after 3 attempt' >/dev/null")

      with subtest("applying the same configuration again runs nothing"):
          apply("${firstFleet}")
          client.sleep(10)
          assert len(runs("once")) == 1 and len(runs("flaky")) == 1
          assert len(lines("/var/lib/jobs-test/once.log")) == 2
          assert len(lines("/var/lib/jobs-test/flaky.log")) == 6
          # A parameterized job runs only when dispatched.
          assert runs("report") == []

      with subtest("a periodic job fires every minute and skips overlapping ticks"):
          # Adding a job leaves the others' versions alone.
          apply("${periodicFleet}")
          client.wait_until_succeeds("grep -q start /var/lib/jobs-test/tick.log", timeout=150)
          [first] = runs("tick")
          assert first["trigger"] == "periodic" and first["tick"] % 60 == 0, first
          # The agent restarts while the run runs: it is watched, not rerun.
          client.systemctl("restart ekafleet-agent.service")
          server.wait_until_succeeds(
              f"{CLI} events --category job --service tick | grep 'Skipped the' >/dev/null",
              timeout=150,
          )
          assert len(runs("tick")) == 1
          server.wait_until_succeeds(
              f"{CLI} -o json job list --service tick | jq -e 'length == 2'",
              timeout=150,
          )
          log = lines("/var/lib/jobs-test/tick.log")
          assert log[:4] == ["start", first["id"], "end", first["id"]], log
          assert log[4] == "start", log
          done = [r for r in runs("tick") if r["id"] == first["id"]][0]
          assert done["state"] == "succeeded" and done["attempts"] == 1, done
          assert len(lines("/var/lib/jobs-test/once.log")) == 2

      with subtest("a dispatched job gets its parameters and payload"):
          out = server.fail(f"{CLI} job dispatch report tabel=users 2>&1")
          assert "unknown parameter 'tabel'" in out, out
          assert "missing required parameter 'table'" in out, out
          server.succeed("printf '{\"since\": 42}' > /tmp/payload.json")
          out = server.succeed(
              f"{CLI} job dispatch report table=users 'note=hello world' "
              "--payload-file /tmp/payload.json --follow"
          )
          print(out)
          assert "state:    succeeded" in out, out
          instance = out.split("Dispatched report as ")[1].split()[0]
          env = client.succeed(f"cat /var/lib/jobs-test/report-{instance}.env").splitlines()
          assert "DISPATCH_TABLE=users" in env, env
          assert "DISPATCH_NOTE=hello world" in env, env
          assert f"DISPATCH_INSTANCE_ID={instance}" in env, env
          assert "DISPATCH_PARENT_JOB=report" in env, env
          assert "DISPATCH_PAYLOAD=/run/dispatch/payload" in env, env
          payload = client.succeed(f"cat /var/lib/jobs-test/report-{instance}.payload")
          assert payload == '{"since": 42}', payload
          status = server.succeed(f"{CLI} job status {instance}")
          assert "state:    succeeded" in status and "param:    table=users" in status, status
          # The payload is not kept on the node once the run is done.
          client.wait_until_fails("test -e /run/ekafleet/dispatch/report", timeout=60)

      with subtest("--follow fails when a dispatched run fails"):
          out = server.fail(f"{CLI} job dispatch report table=fail --follow 2>&1")
          assert "1 of 1 run(s) did not succeed" in out, out
          assert "exit status 1" in out, out
          status = server.succeed(f"{CLI} status")
          assert "Jobs (" in status and "report" in status, status
    '';
}
