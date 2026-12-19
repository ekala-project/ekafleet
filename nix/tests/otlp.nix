{ pkgs, lib }:

# OTLP trace export from the server, agent and proxy units, configured
# through `services.ekafleet.otlp` (http/protobuf, credentials in a headers
# file). A stub collector decodes every export; the test follows one trace
# from an API caller through the server to the agent.
let
  collector =
    pkgs.writers.writePython3 "otlp-collector"
      {
        libraries = [ pkgs.python3Packages.opentelemetry-proto ];
      }
      ''
        import json
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from opentelemetry.proto.collector.trace.v1 import trace_service_pb2 as pb

        OUT = "/var/lib/otlp-collector/spans.jsonl"


        def value(v):
            kind = v.WhichOneof("value")
            return getattr(v, kind) if kind else None


        def attributes(kvs):
            return {kv.key: value(kv.value) for kv in kvs}


        class Collector(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                request = pb.ExportTraceServiceRequest.FromString(body)
                lines = []
                for rs in request.resource_spans:
                    resource = attributes(rs.resource.attributes)
                    for scope in rs.scope_spans:
                        for span in scope.spans:
                            record = {
                                "path": self.path,
                                "authorization": self.headers["Authorization"],
                                "resource": resource,
                                "name": span.name,
                                "trace_id": span.trace_id.hex(),
                                "span_id": span.span_id.hex(),
                                "parent": span.parent_span_id.hex(),
                                "attributes": attributes(span.attributes),
                            }
                            lines.append(json.dumps(record) + "\n")
                with open(OUT, "a") as out:
                    out.writelines(lines)
                reply = pb.ExportTraceServiceResponse().SerializeToString()
                self.send_response(200)
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)


        HTTPServer(("127.0.0.1", 4318), Collector).serve_forever()
      '';
in
pkgs.testers.nixosTest {
  name = "ekafleet-otlp";

  nodes.machine =
    { ... }:
    {
      imports = [ ../module.nix ];
      nixpkgs.overlays = [ (import ../overlay.nix) ];

      environment.etc."ekafleet-admin-token" = {
        text = "otlp-token";
        mode = "0400";
      };
      # Readable by root only: the units get it as a credential.
      environment.etc."otlp-headers" = {
        text = "authorization=Bearer%20collector-secret";
        mode = "0400";
      };

      services.ekafleet.server = {
        enable = true;
        tokenFile = "/etc/ekafleet-admin-token";
      };
      services.ekafleet.agent = {
        enable = true;
        nodeName = "traced";
      };
      services.ekafleet.otlp = {
        endpoint = "http://127.0.0.1:4318";
        protocol = "http/protobuf";
        headersFile = "/etc/otlp-headers";
      };

      systemd.services.otlp-collector = {
        wantedBy = [ "multi-user.target" ];
        before = [
          "ekafleet-server.service"
          "ekafleet-agent.service"
          "ekafleet-proxy.service"
        ];
        serviceConfig = {
          ExecStart = collector;
          StateDirectory = "otlp-collector";
        };
      };

      environment.systemPackages = [
        pkgs.ekaos-fleet
        pkgs.curl
      ];
    };

  testScript = ''
    import json

    CLI = (
        "EKAFLEET_TOKEN=otlp-token "
        "EKAFLEET_CA_CERT=/var/lib/ekafleet-ca/ca-cert.pem "
        "EKAFLEET_SERVER=127.0.0.1:7400 ekafleet"
    )
    CALLER_TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
    CALLER_SPAN = "00f067aa0ba902b7"

    def spans():
        out = machine.succeed("cat /var/lib/otlp-collector/spans.jsonl 2>/dev/null || true")
        return [json.loads(line) for line in out.splitlines() if line]

    def find(pred, what, timeout=60):
        found = []

        def check(_):
            found[:] = [s for s in spans() if pred(s)]
            return bool(found)

        with machine.nested(f"waiting for {what}"):
            retry(check, timeout)
        return found

    machine.wait_for_unit("otlp-collector.service")
    machine.wait_for_unit("ekafleet-server.service")
    machine.wait_until_succeeds(f"{CLI} status | grep -q traced", timeout=120)

    with subtest("the module passes the export settings, headers as a credential"):
        env = machine.succeed("systemctl show -p Environment ekafleet-proxy")
        assert "EKAFLEET_OTLP_ENDPOINT=http://127.0.0.1:4318" in env, env
        assert "EKAFLEET_OTLP_PROTOCOL=http/protobuf" in env, env
        assert "collector-secret" not in env, env

    with subtest("API requests continue the caller's trace"):
        machine.succeed(
            "curl -sk -o /dev/null -H 'Authorization: Bearer otlp-token' "
            f"-H 'traceparent: 00-{CALLER_TRACE}-{CALLER_SPAN}-01' "
            "https://127.0.0.1:7402/v1/status"
        )
        [rest] = find(
            lambda s: s["name"] == "GET /v1/status" and s["trace_id"] == CALLER_TRACE,
            "the REST span",
        )
        assert rest["parent"] == CALLER_SPAN, rest
        assert rest["path"] == "/v1/traces", rest
        assert rest["authorization"] == "Bearer collector-secret", rest
        assert rest["resource"]["service.name"] == "ekafleet-server", rest
        assert rest["resource"]["service.namespace"] == "ekafleet", rest
        assert rest["attributes"]["http.response.status_code"] == 200, rest

    with subtest("the agent handles a command in the trace of the request asking for it"):
        machine.succeed(f"{CLI} generation list traced || true")
        [rpc] = find(
            lambda s: s["name"] == "fleet.FleetControl/ListGenerations",
            "the ListGenerations span",
        )
        [handled] = find(
            lambda s: s["resource"]["service.name"] == "ekafleet-agent"
            and s["parent"] == rpc["span_id"],
            "the agent's span",
        )
        assert handled["trace_id"] == rpc["trace_id"], handled
        assert handled["name"] == "agent ListGenerationsCommand", handled
        assert handled["resource"]["ekafleet.node"] == "traced", handled

    with subtest("proxied requests are spans of the proxy"):
        machine.succeed(
            "curl -s -o /dev/null -H 'Host: nothing.example.com' "
            f"-H 'traceparent: 00-{CALLER_TRACE}-{CALLER_SPAN}-01' "
            "http://127.0.0.1:8080/"
        )
        [proxied] = find(
            lambda s: s["resource"]["service.name"] == "ekafleet-proxy"
            and s["trace_id"] == CALLER_TRACE,
            "the proxy span",
        )
        assert proxied["parent"] == CALLER_SPAN, proxied
        assert proxied["attributes"]["server.address"] == "nothing.example.com", proxied
  '';
}
