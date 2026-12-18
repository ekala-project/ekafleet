# The services of the HA cluster example.
#
#   backend  answers JSON naming the node it runs on
#   web      calls backend by its fleet DNS name and reports both nodes
#   whoami   fetches its X.509-SVID from the SPIFFE Workload API
#
# Every service is a Nix store path; the leader builds them on apply and the
# agents fetch them from its binary cache.
{ pkgs }:

let
  cluster = import ./cluster.nix;

  backend = pkgs.writers.writePython3 "backend" { } ''
    import json
    import socket
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"node": socket.gethostname()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


    ThreadingHTTPServer(("0.0.0.0", 9000), Backend).serve_forever()
  '';

  web = pkgs.writers.writePython3 "web" { } ''
    import json
    import os
    import socket
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    BACKEND = os.environ["BACKEND_URL"]


    class Web(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/healthz":
                self.reply(200, "ok\n")
                return
            try:
                with urllib.request.urlopen(BACKEND, timeout=5) as r:
                    node = json.load(r)["node"]
            except OSError as e:
                self.reply(502, f"backend unreachable: {e}\n")
                return
            here = socket.gethostname()
            self.reply(200, f"web on {here} -> backend on {node}\n")

        def reply(self, status, text):
            body = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


    ThreadingHTTPServer(("0.0.0.0", 8000), Web).serve_forever()
  '';

  # The Workload API socket is in SPIFFE_ENDPOINT_SOCKET; the agent attests
  # the caller from its systemd cgroup, so the SVID names this service.
  # SVIDs last an hour: fetch a fresh one well before that.
  whoami = pkgs.writeShellScript "whoami" ''
    set -eu
    dir=$(${pkgs.coreutils}/bin/mktemp -d)
    while true; do
      ${pkgs.spire.agent}/bin/spire-agent api fetch x509 \
        -socketPath "''${SPIFFE_ENDPOINT_SOCKET#unix://}" -write "$dir"
      ${pkgs.openssl}/bin/openssl x509 -in "$dir/svid.0.pem" -noout \
        -ext subjectAltName -enddate
      ${pkgs.coreutils}/bin/sleep 600
    done
  '';

  resources = {
    cpu.request = 100;
    memory.request = 64;
  };
in
{
  fleet = {
    name = "ha-cluster-example";
    inherit (cluster) domain;

    machines = pkgs.lib.genAttrs cluster.workers (name: {
      targetHost = name;
      capacity = {
        cpu = 2000;
        memory = 2048;
      };
    });

    services.backend = {
      command = "${backend}";
      ports.http = {
        port = 9000;
        liveness = {
          path = "/";
          interval = 10;
        };
        readiness = {
          path = "/";
          interval = 5;
        };
      };
      inherit resources;
      # Only web's nodes reach backend over the mesh.
      identity.allowedCallers = [ "web" ];
      scheduling = {
        replicas = 2;
        # One replica per worker.
        spread = [
          {
            attribute = "name";
            weight = 100;
          }
        ];
      };
    };

    services.web = {
      command = "${web}";
      environment.BACKEND_URL = "http://backend.service.${cluster.domain}:9000/";
      # Not 8080: the agent's ingress proxy listens there.
      ports.http = {
        port = 8000;
        liveness = {
          path = "/healthz";
          interval = 10;
        };
        readiness = {
          path = "/healthz";
          interval = 5;
        };
      };
      inherit resources;
      # Deployed after backend.
      identity.allowedTargets = [ "backend" ];
      scheduling = {
        replicas = 2;
        spread = [
          {
            attribute = "name";
            weight = 100;
          }
        ];
        update = {
          strategy = "rolling";
          maxParallel = 1;
        };
      };
    };

    services.whoami = {
      command = "${whoami}";
      inherit resources;
    };
  };
}
