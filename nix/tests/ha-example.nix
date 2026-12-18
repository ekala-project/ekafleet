{ pkgs, lib }:

# examples/ha-cluster, as written: its cluster.nix, host modules and
# fleet.nix on three servers and two workers, the fleet applied through a
# follower. The VMs take the example's addresses on the test network.
#
#   - server1 makes the cluster's keys; server2 and server3 start from its
#     key bundle and the three elect a leader;
#   - both workers join with join tokens;
#   - web answers on both workers by calling backend over fleet DNS, and
#     whoami gets its SVID from the Workload API;
#   - the leader crashes: the survivors elect another, the agents follow
#     it, and the services keep answering.
let
  example = ../../examples/ha-cluster;
  cluster = import (example + "/cluster.nix");
  # Each VM also takes the example's address of its machine.
  exampleAddress =
    address:
    { ... }:
    {
      networking.interfaces.eth1.ipv4.addresses = [
        {
          inherit address;
          prefixLength = 24;
        }
      ];
    };
  workerAddress = lib.listToAttrs (
    lib.imap1 (i: name: lib.nameValuePair name "10.0.0.${toString (20 + i)}") cluster.workers
  );
  serverNames = lib.attrNames cluster.servers;

  fleet = (import ../lib/eval-fleet.nix { inherit lib; }) {
    userConfig = (import (example + "/fleet.nix") { inherit pkgs; }).fleet;
  };
  # The evaluated fleet, as a flake without inputs: the VMs have no network
  # to fetch nixpkgs. Read back from JSON its store paths carry no string
  # context, so the leader has nothing to build; the workers run the
  # services from the store the VMs share with the test.
  fleetFlake = pkgs.runCommand "ha-example-fleet" { } ''
    mkdir $out
    cp ${pkgs.writeText "fleet.json" (builtins.toJSON fleet)} $out/fleet.json
    cat > $out/flake.nix <<'EOF'
    { outputs = _: { fleet = builtins.fromJSON (builtins.readFile ./fleet.json); }; }
    EOF
    cat > $out/flake.lock <<'EOF'
    {"nodes":{"root":{}},"root":"root","version":7}
    EOF
  '';

  serverNode =
    name:
    { ... }:
    {
      imports = [
        ../module.nix
        (import (example + "/hosts/server.nix") cluster)
        (exampleAddress cluster.servers.${name}.address)
      ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      nix.settings.flake-registry = "";
      environment.systemPackages = [
        pkgs.ekaos-fleet
        pkgs.jq
      ];
    }
    # server1 starts at boot with its admin token in place; the others get
    # theirs from the test script, with server1's key bundle.
    // lib.optionalAttrs (name == "server1") {
      systemd.tmpfiles.rules = [
        "f /var/lib/ekafleet-secrets/admin-token 0400 root root - cluster-token"
      ];
    }
    // lib.optionalAttrs (name != "server1") {
      systemd.services.ekafleet-server.wantedBy = lib.mkForce [ ];
      systemd.services.ekafleet-ca-signer.wantedBy = lib.mkForce [ ];
    };

  workerNode =
    name:
    { ... }:
    {
      imports = [
        ../module.nix
        (import (example + "/hosts/worker.nix") cluster)
        (exampleAddress workerAddress.${name})
      ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];
      environment.systemPackages = [ pkgs.curl ];
    };
in
pkgs.testers.nixosTest {
  name = "ekafleet-ha-example";

  nodes = lib.genAttrs serverNames serverNode // lib.genAttrs cluster.workers workerNode;

  testScript = ''
    import re
    import time

    SERVERS = {${
      lib.concatMapStringsSep ", " (s: "${toString cluster.servers.${s}.id}: ${s}") serverNames
    }}
    ADDRS = {${
      lib.concatMapStringsSep ", " (
        s: "${toString cluster.servers.${s}.id}: \"${cluster.servers.${s}.address}:7400\""
      ) serverNames
    }}
    WORKERS = {"worker1": worker1, "worker2": worker2}
    ALL = ",".join(ADDRS.values())
    CA = "/var/lib/ekafleet-ca/ca-cert.pem"
    SECRETS = "/var/lib/ekafleet-secrets"

    def cli(token="cluster-token"):
        return f"EKAFLEET_TOKEN={token} EKAFLEET_CA_CERT={CA} EKAFLEET_SERVER={ALL} ekafleet"

    def raft_status(i):
        code, out = SERVERS[i].execute(f"{cli()} raft status --server {ADDRS[i]}")
        return out if code == 0 else ""

    def leader_of(i):
        m = re.search(r"^Leader: (\d+) ", raft_status(i), re.M)
        return int(m.group(1)) if m else 0

    def agreed_leader(ids, not_id=0):
        for _ in range(120):
            leaders = {leader_of(i) for i in ids}
            voters = re.findall(r"\s(?:leader|voter)\s", raft_status(ids[0]))
            if len(leaders) == 1 and len(voters) == 3:
                (leader,) = leaders
                if leader not in (0, not_id):
                    return leader
            time.sleep(1)
        raise Exception(f"servers {ids} did not agree on a leader")

    def web_answers(worker):
        out = worker.wait_until_succeeds("curl -sf http://127.0.0.1:8000/", timeout=120)
        assert re.fullmatch(rf"web on {worker.name} -> backend on worker[12]\n", out), out

    start_all()

    with subtest("server1's key bundle starts server2 and server3"):
        server1.wait_for_unit("ekafleet-server.service")
        server1.wait_for_file("/var/lib/ekafleet-server/cache-signing-key.pk8")
        server1.succeed("echo 'bundle passphrase' > /root/bundle-passphrase")
        server1.succeed(
            "ekafleet keys export --data-dir /var/lib/ekafleet-server "
            "--ca-dir /var/lib/ekafleet-ca --domain fleet.internal "
            "--passphrase-file /root/bundle-passphrase --out /root/key-bundle"
        )
        bundle = server1.succeed("base64 -w0 /root/key-bundle").strip()
        for machine in (server2, server3):
            machine.succeed(f"echo {bundle} | base64 -d > {SECRETS}/key-bundle")
            machine.succeed(f"echo 'bundle passphrase' > {SECRETS}/key-bundle-passphrase")
            machine.succeed(f"printf cluster-token > {SECRETS}/admin-token")
            machine.succeed(
                f"chmod 0400 {SECRETS}/key-bundle {SECRETS}/key-bundle-passphrase {SECRETS}/admin-token"
            )
            machine.succeed("systemctl start ekafleet-server.service")
        leader = agreed_leader([1, 2, 3])

    with subtest("the workers join with join tokens"):
        ca_pem = server1.succeed(f"cat {CA}")
        for name, worker in WORKERS.items():
            token = server2.succeed(f"{cli()} token create --type agent --node {name}").strip()
            worker.succeed(f"cat > {SECRETS}/ca.pem <<'EOF'\n{ca_pem}\nEOF")
            worker.succeed(f"(umask 077; printf '%s' {token} > {SECRETS}/join-token)")
            worker.systemctl("restart ekafleet-agent.service")
        for name in WORKERS:
            server3.wait_until_succeeds(
                f"{cli()} -o json status | grep -q '\"node_id\": \"{name}\"'", timeout=120
            )

    with subtest("the fleet is applied through a follower"):
        for machine in SERVERS.values():
            machine.succeed("cp -r ${fleetFlake} /var/lib/fleet && chmod -R u+w,a+rX /var/lib/fleet")
        follower = next(m for i, m in SERVERS.items() if i != leader)
        follower.succeed(f"{cli()} apply --flake /var/lib/fleet --auto-approve")
        for worker in WORKERS.values():
            worker.wait_until_succeeds("systemctl is-active ekafleet-backend.service", timeout=240)
            worker.wait_until_succeeds("systemctl is-active ekafleet-web.service", timeout=240)

    with subtest("web calls backend by its fleet DNS name"):
        for worker in WORKERS.values():
            worker.wait_until_succeeds("getent hosts backend.service.fleet.internal", timeout=60)
            web_answers(worker)

    with subtest("whoami fetches its SVID from the Workload API"):
        def whoami_runs(_):
            return any(
                w.execute("systemctl is-active ekafleet-whoami.service")[0] == 0
                for w in WORKERS.values()
            )
        retry(whoami_runs, 240)
        host = next(
            w for w in WORKERS.values()
            if w.execute("systemctl is-active ekafleet-whoami.service")[0] == 0
        )
        host.wait_until_succeeds(
            "journalctl -u ekafleet-whoami -o cat "
            "| grep -q 'URI:spiffe://fleet.internal/service/whoami'",
            timeout=60,
        )

    with subtest("the leader crashes and the cluster carries on"):
        SERVERS[leader].crash()
        survivors = [i for i in SERVERS if i != leader]
        agreed_leader(survivors, not_id=leader)
        for name in WORKERS:
            SERVERS[survivors[0]].wait_until_succeeds(
                f"{cli()} -o json status "
                f"| jq -e '.nodes[] | select(.node_id == \"{name}\") | .healthy'",
                timeout=120,
            )
        for worker in WORKERS.values():
            web_answers(worker)
  '';
}
