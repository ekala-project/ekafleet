# Observability

ekafleet provides built-in metrics collection and aggregation.

## Metrics Collection

### Service Metrics

The agent scrapes Prometheus-format metrics from local services every 15 seconds. Services expose metrics on the port declared in their configuration.

### Node Metrics

The agent collects system-level metrics from `/proc`:

| Metric | Description |
|--------|-------------|
| `node_cpu_usage_ratio` | CPU utilization (0-1) |
| `node_memory_total_bytes` | Total system memory |
| `node_memory_available_bytes` | Available memory |
| `node_memory_usage_ratio` | Memory utilization (0-1) |

### Fleet-Wide Aggregation

The server aggregates metrics from all agents and provides:

- Per-service averages and maximums across instances
- Per-node resource utilization
- Fleet-wide averages for capacity planning

## Prometheus Endpoint

The server exposes a Prometheus-compatible endpoint at:

```
https://<server>:7402/metrics
```

Point Grafana or other monitoring tools at this endpoint for fleet-wide dashboards. It needs a bearer token. Unless the server has an operator certificate, the scraper verifies the server SVID against the fleet CA under the name `ekafleet` (see [HTTP API](../architecture/communication.md#http-api)):

```yaml
scrape_configs:
  - job_name: ekafleet
    scheme: https
    authorization: { credentials_file: /run/secrets/ekafleet-token }
    tls_config: { ca_file: /etc/ekafleet/ca.pem, server_name: ekafleet }
    static_configs: [{ targets: ["server:7402"] }]
```

## Logging

ekafleet uses structured logging via the `tracing` framework. Control log level with the `RUST_LOG` environment variable:

```bash
# Default: info
RUST_LOG=info ekafleet server

# Debug logging for specific subsystems
RUST_LOG=ekafleet::server::scheduler=debug ekafleet server

# Trace everything
RUST_LOG=trace ekafleet server
```

### Aggregated Logs

View logs from all replicas of a service:

```bash
ekafleet logs api-server
```

## Event Timeline

ekafleet records significant fleet events in an in-memory timeline, queryable via the REST API:

```bash
# All recent events
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/events

# Filter by service
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/events?service=api-server&limit=20
```

Event categories: `deployment`, `scheduling`, `health`, `scaling`, `node_join`, `node_leave`, `drain`, `secret_rotation`, `attestation`.

Each event includes a timestamp, severity level (info/warning/error), optional service and node context, and a human-readable message.

Events are queryable via both the REST API (`/v1/events`) and the gRPC `Events` RPC with the same category, service, and limit filters. Both interfaces read from the same in-memory EventStore.

## REST API

The server exposes JSON REST endpoints alongside the gRPC API:

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check (unauthenticated) |
| `GET /.well-known/jwks.json` | JWT-SVID bundle (JWKS, unauthenticated) |
| `GET /metrics` | Prometheus metrics |
| `GET /v1/status` | Fleet health overview (nodes, services, pools) |
| `GET /v1/services` | Service placement listing with instance details |
| `GET /v1/capacity` | Resource utilization with per-pool breakdown |
| `GET /v1/events` | Queryable event timeline (`?service=...&limit=...`) |
| `GET /v1/deployments` | All deployment history |
| `GET /v1/deployments/:service` | Per-service deployment history |
| `GET /v1/query` | Metric query (`?metric=...&service=...` or `?metric=...&node=...`) |
| `GET /v1/kv/:key` | Key-value store read |
| `PUT /v1/kv/:key` | Key-value store write |
| `DELETE /v1/kv/:key` | Key-value store delete |
| `GET /v1/kv?prefix=...` | Key-value store prefix listing |
| `GET /v1/metrics/services/:name` | Per-service metrics for HPA integration |
| `GET /v1/cloud/instances` | List tracked cloud-provisioned VM instances |
| `GET /v1/alerts/silences` | List active alert silences |
| `POST /v1/alerts/silences` | Create an alert silence |
| `DELETE /v1/alerts/silences/:id` | Remove an alert silence |
| `GET /ui/` | Embedded web dashboard |

All `/v1/` endpoints require a bearer token with at least `viewer` role permissions.

## Web Dashboard

ekafleet includes an embedded web dashboard accessible at:

```
https://<server>:7402/ui/
```

The dashboard provides a real-time view of the fleet with five pages:

- **Overview** — Node count, service count, health summary
- **Nodes** — Table of nodes with health status, pool, and resources
- **Services** — Table of services with instance details and health
- **Events** — Live event feed with historical event browsing
- **Deployments** — Deployment history timeline

The dashboard uses the same REST API endpoints as the CLI and requires authentication via bearer token.

## Key-Value Store

ekafleet provides a general-purpose key-value store (similar to Consul KV). Writes are persisted in the server's encrypted Raft log before they are acknowledged, so they survive restarts. Reads need the `viewer` role; writes and deletes need `operator` or `admin`:

```bash
# Write a key
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -d 'my-value' https://server:7402/v1/kv/my-key

# Read a key
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/kv/my-key

# List keys by prefix
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/kv?prefix=config/

# Delete a key
curl -X DELETE -H "Authorization: Bearer $TOKEN" https://server:7402/v1/kv/my-key
```

Use the KV store for feature flags and configuration sharing. There is no compare-and-set yet, so it is not suitable for locks or leader election.

## Metric Queries

Query current metric values for services and nodes:

```bash
# Service metric
curl -H "Authorization: Bearer $TOKEN" \
  "https://server:7402/v1/query?metric=cpu_usage&service=api-server"

# Node metric
curl -H "Authorization: Bearer $TOKEN" \
  "https://server:7402/v1/query?metric=node_cpu_usage_ratio&node=app-1"
```

### HPA Metrics API

External autoscaling tools can query per-service metrics:

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://server:7402/v1/metrics/services/api-server
```

Returns all metrics for the service with per-node breakdowns in JSON format.

### Event Streaming (SSE)

For real-time event notifications without polling, use the Server-Sent Events endpoint:

```bash
curl -N -H "Authorization: Bearer $TOKEN" https://server:7402/v1/watch
```

The stream emits JSON events as they occur (deployments, health transitions, node joins/leaves, scaling actions). Each event is delivered as an SSE `data:` line. A keep-alive is sent every 15 seconds.

## Audit Logging

ekafleet records a structured audit trail of all control-plane actions for compliance (SOC2, HIPAA) and incident investigation.

Each audit entry contains:

| Field | Description |
|-------|-------------|
| `timestamp` | Unix epoch seconds |
| `actor` | Who performed the action (token identity) |
| `action` | What was done (`apply`, `plan`, `drain`, `scale`, `token_create`, `secret_write`, etc.) |
| `resource` | Target resource (service name, node ID, secret name) |
| `detail` | Human-readable description |
| `outcome` | `success`, `denied`, or `failed` |

Audit entries are retained in memory (up to 50,000 entries) and are also emitted via structured logging (`tracing`), so they can be forwarded to external log aggregation systems.

## Alerting Rules

ekafleet evaluates alerting rules against collected metrics and fires alerts when thresholds are breached:

```nix
alerting.rules = [
  {
    name = "high-cpu";
    metric = "node_cpu_usage_ratio";
    threshold = 0.9;
    op = "gt";                      # "gt", "lt", "gte", "lte", "eq"
    forSeconds = 300;               # condition must hold for 5 minutes
    severity = "critical";          # "warning" or "critical"
    webhook_url = "http://alertmanager:9093/api/v1/alerts";
  }
];
```

When an alert fires, ekafleet logs it at `WARN` level and optionally sends a webhook notification to the configured URL.

### Alert Deduplication

Alerts are deduplicated — only state transitions generate notifications:
- **ok → firing**: Alert notification sent
- **firing → ok**: Resolved notification sent (with `resolved: true`)
- **firing → firing**: No duplicate notification

### Alert Silencing

Silence alerts during planned maintenance via the REST API:

```bash
# Create a silence (matches alerts with label service=api-server)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"matchers":[["service","api-server"]],"starts_at":1720000000,"ends_at":1720003600,"comment":"maintenance window"}' \
  https://server:7402/v1/alerts/silences

# List active silences
curl -H "Authorization: Bearer $TOKEN" https://server:7402/v1/alerts/silences

# Remove a silence
curl -X DELETE -H "Authorization: Bearer $TOKEN" https://server:7402/v1/alerts/silences/0
```

Silenced alerts are suppressed during the specified time window. Silencing does not affect metric collection or threshold evaluation — only notification delivery.

## Webhook Notifications

Configure outbound webhooks to integrate with external systems (Slack, PagerDuty, custom dashboards):

```nix
webhooks = [
  {
    name = "slack-deploys";
    url = "http://slack-webhook-proxy:8080/deploy";
    events = [ "deployment" "rollback" ];
    timeout_seconds = 10;
  }
  {
    name = "pagerduty-health";
    url = "http://pd-proxy:8080/alert";
    events = [ "*" ];  # all events
  }
];
```

Webhook payloads are JSON with `event`, `data`, and `timestamp` fields. Delivery failures are logged but don't block the triggering operation.

## Distributed Tracing

The server, agent and ingress proxy can export their traces to an
OpenTelemetry collector over OTLP. Export is off by default: without an
endpoint, no exporter runs and no trace context is added to anything.

On NixOS, one setting covers every ekafleet unit on the host:

```nix
services.ekafleet.otlp = {
  endpoint = "https://otel-collector.internal:4317";
  protocol = "grpc";                     # or "http/protobuf" (port 4318)
  headersFile = "/run/keys/otlp-headers"; # e.g. authorization=Bearer%20...
  caCert = ./collector-ca.pem;           # extra roots for https://
};
```

Elsewhere, pass `--otlp-endpoint` (or `EKAFLEET_OTLP_ENDPOINT`) and the
related flags to `ekafleet server`, `agent`, `proxy` or `dev`; see the
[CLI reference](../reference/cli.md#opentelemetry-export).

- **Endpoint** is the collector's base URL. With `http/protobuf`, spans are
  POSTed to `<endpoint>/v1/traces` (an endpoint already ending in
  `/v1/traces` is used as is). With `grpc`, the URL must not have a path.
  The endpoint is logged, so `user:password@` in it is refused: send
  credentials as headers.
- **Headers** go with every export, typically the collector's credentials.
  The file holds `name=value` pairs, one per line or comma-separated, with
  values percent-encoded as in `OTEL_EXPORTER_OTLP_HEADERS`. Header values
  are never logged.
- **TLS** to an `https://` collector uses the same post-quantum hybrid
  key exchange as every other ekafleet link, trusting the system roots plus
  the optional CA bundle.

Each process reports itself with these resource attributes:

| Attribute | Value |
|-----------|-------|
| `service.name` | `ekafleet-server`, `ekafleet-agent` or `ekafleet-proxy` |
| `service.namespace` | `ekafleet` |
| `service.version` | the ekafleet version |
| `service.instance.id`, `ekafleet.node` | the node name (the agent's `--node-name`, else the hostname) |
| `host.name` | the hostname |

`OTEL_RESOURCE_ATTRIBUTES` adds attributes, and the standard
`OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER_ARG` and `OTEL_BSP_*` batch
settings apply. Export failures are logged (target `opentelemetry_sdk`)
and never block the control plane; spans still buffered when a process is
stopped with SIGTERM are flushed first, for up to 10 seconds.

### What is traced

| Span | Where |
|------|-------|
| `fleet.FleetControl/<Method>`, `fleet.FleetBootstrap/<Method>` | every gRPC request to the server (CLI, agents, federation) |
| `<METHOD> <route>` (e.g. `GET /v1/status`) | every REST API request except `/health` and `/metrics` |
| `apply`, `nix`, `reconcile`, `deploy` | config applies, the Nix evaluations and builds they run, reconciliation passes and deployments |
| `agent <Message>` (e.g. `agent DeployCommand`) | each message the agent handles from the server, including the work it starts |
| `<METHOD> <service>` | each request through the ingress proxy, with its upstream address and response status |

Log lines emitted inside a span are attached to it as span events. Only
ekafleet's own spans at INFO and above are exported, independent of
`RUST_LOG`; log output is unchanged.

### Trace context

Traces cross process boundaries with W3C Trace Context
(`traceparent` / `tracestate`):

- **Callers to the server**: a gRPC or REST request carrying `traceparent`
  is handled in a child span of the caller's.
- **Server to agent**: every message the server sends an agent carries the
  context of the span that sent it, so an agent's work on a command nests
  under the API request or deployment that asked for it.
- **Through the proxy**: a request carrying `traceparent` is a child of the
  caller's span, else the root of a new trace. The upstream request carries
  the proxy span's context in place of the caller's, so the service's own
  spans nest under the proxy's. Without export, the proxy passes the
  headers through untouched.

Raft traffic between servers and health and metrics scrapes are not
traced. Traces only: ekafleet does not export metrics or logs over OTLP
(metrics are on the Prometheus endpoint above).

## Health Status

```bash
# Fleet overview
ekafleet status

# Check for state divergence
ekafleet drift
```
