//! OTLP trace export from the real `ekafleet server` and `ekafleet proxy`
//! binaries to in-process collector stubs:
//!
//! - The server exports over OTLP/gRPC with the configured headers. A gRPC
//!   and a REST request carrying a `traceparent` become spans in the
//!   caller's trace, under the server's resource (service name, node,
//!   version). The command the gRPC request sends an agent carries the
//!   request span's context. Spans still queued when SIGTERM arrives are
//!   exported before the server exits.
//! - The proxy exports over OTLP/HTTP: a proxied request is a span in the
//!   caller's trace, and the upstream sees the proxy span as its parent.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ekafleet::proto::agent_message::Payload;
use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::server_message::Payload as ServerPayload;
use ekafleet::proto::{
    AgentCommandResponse, AgentMessage, CreateJoinTokenRequest, Heartbeat, ListGenerationsRequest,
    ListGenerationsResult, agent_command_response,
};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{KeyValue, any_value};
use prost::Message;
use tonic::transport::{Channel, Endpoint, Identity};

const ADMIN_TOKEN: &str = "otlp-admin-token";
const NODE: &str = "web-1";
/// The caller's trace and span, as a client instrumented with OTel sends.
const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const CALLER_SPAN: &str = "00f067aa0ba902b7";

fn traceparent(trace_id: &str) -> String {
    format!("00-{trace_id}-{CALLER_SPAN}-01")
}

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn attr(attributes: &[KeyValue], key: &str) -> Option<String> {
    let value = attributes.iter().find(|kv| kv.key == key)?.value.as_ref()?;
    match value.value.as_ref()? {
        any_value::Value::StringValue(s) => Some(s.clone()),
        any_value::Value::IntValue(i) => Some(i.to_string()),
        any_value::Value::BoolValue(b) => Some(b.to_string()),
        other => Some(format!("{other:?}")),
    }
}

/// The value of the integer attribute `key`.
fn int_attr(attributes: &[KeyValue], key: &str) -> Option<i64> {
    let value = attributes.iter().find(|kv| kv.key == key)?.value.as_ref()?;
    match value.value.as_ref()? {
        any_value::Value::IntValue(i) => Some(*i),
        _ => None,
    }
}

/// One exported span with the resource it came from.
#[derive(Debug, Clone)]
struct Exported {
    resource: Vec<KeyValue>,
    span: opentelemetry_proto::tonic::trace::v1::Span,
}

/// Everything a collector stub received, and the headers of each export.
#[derive(Clone, Default)]
struct Received {
    spans: Arc<Mutex<Vec<Exported>>>,
    headers: Arc<Mutex<Vec<(String, String)>>>,
}

impl Received {
    fn record(&self, request: ExportTraceServiceRequest, headers: Vec<(String, String)>) {
        let mut spans = self.spans.lock().unwrap();
        for resource_spans in request.resource_spans {
            let resource = resource_spans
                .resource
                .map(|r| r.attributes)
                .unwrap_or_default();
            for scope in resource_spans.scope_spans {
                for span in scope.spans {
                    spans.push(Exported {
                        resource: resource.clone(),
                        span,
                    });
                }
            }
        }
        self.headers.lock().unwrap().extend(headers);
    }

    /// The span named `name` in trace `trace_id`, waiting up to `wait`.
    async fn span(&self, trace_id: &str, name: &str, wait: Duration) -> Option<Exported> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(found) = self
                .spans
                .lock()
                .unwrap()
                .iter()
                .find(|e| hex(&e.span.trace_id) == trace_id && e.span.name == name)
            {
                return Some(found.clone());
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn names(&self) -> Vec<String> {
        let spans = self.spans.lock().unwrap();
        spans.iter().map(|e| e.span.name.clone()).collect()
    }

    fn header(&self, name: &str) -> Option<String> {
        let headers = self.headers.lock().unwrap();
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
}

#[tonic::async_trait]
impl TraceService for Received {
    async fn export(
        &self,
        request: tonic::Request<ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
        let headers = request
            .metadata()
            .clone()
            .into_headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        self.record(request.into_inner(), headers);
        Ok(tonic::Response::new(ExportTraceServiceResponse {
            partial_success: None,
        }))
    }
}

/// An OTLP/gRPC collector on a free port.
async fn grpc_collector() -> (SocketAddr, Received) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Received::default();
    let service = TraceServiceServer::new(received.clone());
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    (addr, received)
}

/// An OTLP/HTTP (protobuf) collector on a free port.
async fn http_collector() -> (SocketAddr, Received) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Received::default();
    let state = received.clone();
    let app = axum::Router::new().route(
        "/v1/traces",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let state = state.clone();
                async move {
                    let headers = headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
                        .collect();
                    match ExportTraceServiceRequest::decode(body) {
                        Ok(request) => {
                            state.record(request, headers);
                            (
                                axum::http::StatusCode::OK,
                                [("content-type", "application/x-protobuf")],
                                ExportTraceServiceResponse {
                                    partial_success: None,
                                }
                                .encode_to_vec(),
                            )
                        }
                        Err(_) => (
                            axum::http::StatusCode::BAD_REQUEST,
                            [("content-type", "text/plain")],
                            Vec::new(),
                        ),
                    }
                }
            },
        ),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, received)
}

struct Server {
    child: Child,
    grpc: SocketAddr,
    http: SocketAddr,
    rest: reqwest::Client,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ca_pem(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("data/ca-cert.pem")).unwrap()
}

async fn channel(server: &Server, dir: &Path, identity: Option<Identity>) -> Channel {
    let mut tls = ekafleet::agent::bootstrap::tls_config(&server.grpc.to_string(), &ca_pem(dir));
    if let Some(identity) = identity {
        tls = tls.identity(identity);
    }
    Endpoint::from_shared(format!("https://{}", server.grpc))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

type Ascii = tonic::metadata::MetadataValue<tonic::metadata::Ascii>;

/// Adds the admin bearer token and, if set, a `traceparent`.
#[derive(Clone)]
struct Admin {
    bearer: Ascii,
    traceparent: Option<Ascii>,
}

impl tonic::service::Interceptor for Admin {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut()
            .insert("authorization", self.bearer.clone());
        if let Some(traceparent) = &self.traceparent {
            req.metadata_mut()
                .insert("traceparent", traceparent.clone());
        }
        Ok(req)
    }
}

type AdminClient =
    FleetControlClient<tonic::service::interceptor::InterceptedService<Channel, Admin>>;

/// An admin client whose requests carry `traceparent`, if given.
async fn admin(server: &Server, dir: &Path, traceparent: Option<String>) -> AdminClient {
    let interceptor = Admin {
        bearer: format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
        traceparent: traceparent.map(|t| t.parse().unwrap()),
    };
    FleetControlClient::with_interceptor(channel(server, dir, None).await, interceptor)
}

async fn start_server(dir: &Path, collector: SocketAddr) -> Server {
    let token_file = dir.join("admin-token");
    std::fs::write(&token_file, ADMIN_TOKEN).unwrap();
    let headers_file = dir.join("otlp-headers");
    std::fs::write(&headers_file, "x-collector-key=secret%3D1\n").unwrap();
    let (grpc, http) = (free_addr(), free_addr());
    let child = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
        .args(["server", "--data-dir"])
        .arg(dir.join("data"))
        .args(["--listen", &grpc.to_string()])
        .args(["--http-listen", &http.to_string()])
        .arg("--token-file")
        .arg(&token_file)
        .args(["--otlp-endpoint", &format!("http://{collector}")])
        .arg("--otlp-headers-file")
        .arg(&headers_file)
        // Queued spans are only exported on a full batch or at exit, so
        // what arrives proves the SIGTERM flush.
        .env("OTEL_BSP_SCHEDULE_DELAY", "600000")
        .env_remove("EKAFLEET_TOKEN")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE_FILE")
        .env_remove("OTEL_EXPORTER_OTLP_HEADERS")
        .env_remove("OTEL_TRACES_SAMPLER")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        grpc,
        http,
        rest: reqwest::Client::new(),
    };
    for _ in 0..300 {
        if let Ok(ca_pem) = std::fs::read_to_string(dir.join("data/ca-cert.pem"))
            && let Ok(ca) = reqwest::Certificate::from_pem(ca_pem.as_bytes())
            && tokio::net::TcpStream::connect(grpc).await.is_ok()
        {
            server.rest = reqwest::Client::builder()
                .add_root_certificate(ca)
                .resolve("ekafleet", http)
                .build()
                .unwrap();
            common::wait_for_leader(grpc, &ca_pem, ADMIN_TOKEN).await;
            return server;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

/// Join `NODE` and answer every `ListGenerationsCommand`, handing over the
/// trace context each one carried.
async fn agent_answering_list_generations(
    server: &Server,
    dir: &Path,
) -> tokio::sync::mpsc::UnboundedReceiver<std::collections::HashMap<String, String>> {
    let token = admin(server, dir, None)
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: NODE.into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;
    let agent_dir = dir.join("agent");
    let mut identity = ekafleet::agent::NodeIdentity::new(&agent_dir);
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &ca_pem(dir),
        NODE,
        &token,
        None,
        &mut identity,
    )
    .await
    .unwrap();
    let identity = Identity::from_pem(
        identity.cert_pem.unwrap().as_bytes(),
        identity.key_pem.unwrap().as_bytes(),
    );

    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tx.send(AgentMessage {
        payload: Some(Payload::Heartbeat(Heartbeat {
            node_id: NODE.into(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut inbound = FleetControlClient::new(channel(server, dir, Some(identity)).await)
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let (contexts_tx, contexts) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(Some(msg)) = inbound.message().await {
            if let Some(ServerPayload::ListGenerationsCommand(cmd)) = msg.payload {
                let _ = contexts_tx.send(msg.trace_context);
                let response = AgentCommandResponse {
                    correlation_id: cmd.correlation_id,
                    success: true,
                    error_message: String::new(),
                    result: Some(agent_command_response::Result::ListGenerationsResult(
                        ListGenerationsResult::default(),
                    )),
                };
                if tx
                    .send(AgentMessage {
                        payload: Some(Payload::CommandResponse(response)),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    contexts
}

#[tokio::test]
async fn server_spans_continue_the_callers_trace_and_reach_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let (collector, received) = grpc_collector().await;
    let mut server = start_server(dir.path(), collector).await;
    let mut contexts = agent_answering_list_generations(&server, dir.path()).await;

    // The node's stream is registered once its heartbeat is processed.
    let mut client = admin(&server, dir.path(), Some(traceparent(TRACE_ID))).await;
    let mut listed = None;
    for _ in 0..100 {
        match client
            .list_generations(ListGenerationsRequest {
                machine: NODE.into(),
            })
            .await
        {
            Ok(response) => {
                listed = Some(response);
                break;
            }
            Err(status) if status.code() == tonic::Code::Unavailable => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(status) => panic!("ListGenerations: {status}"),
        }
    }
    assert!(listed.is_some(), "the agent never connected");
    let sent = tokio::time::timeout(Duration::from_secs(5), contexts.recv())
        .await
        .unwrap()
        .unwrap();

    let rest_trace = "5bf92f3577b34da6a3ce929d0e0e4737";
    let status = server
        .rest
        .get(format!("https://ekafleet:{}/v1/status", server.http.port()))
        .bearer_auth(ADMIN_TOKEN)
        .header("traceparent", traceparent(rest_trace))
        .send()
        .await
        .unwrap()
        .status();
    assert!(status.is_success(), "{status}");

    // Nothing is exported before the batch is due ...
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        received
            .span(
                TRACE_ID,
                "fleet.FleetControl/ListGenerations",
                Duration::ZERO
            )
            .await
            .is_none()
    );
    // ... and everything when SIGTERM stops the server, which still ends
    // as the signal says.
    unsafe {
        libc::kill(server.child.id() as i32, libc::SIGTERM);
    }
    let exit = tokio::task::spawn_blocking(move || {
        let exit = server.child.wait().unwrap();
        (server, exit)
    });
    let (_server, exit) = tokio::time::timeout(Duration::from_secs(20), exit)
        .await
        .expect("the server did not exit on SIGTERM")
        .unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&exit),
        Some(libc::SIGTERM)
    );

    let grpc_span = received
        .span(
            TRACE_ID,
            "fleet.FleetControl/ListGenerations",
            Duration::from_secs(5),
        )
        .await
        .unwrap_or_else(|| panic!("no ListGenerations span in {:?}", received.names()));
    assert_eq!(hex(&grpc_span.span.parent_span_id), CALLER_SPAN);
    let span_attrs = &grpc_span.span.attributes;
    assert_eq!(attr(span_attrs, "rpc.system").as_deref(), Some("grpc"));
    assert_eq!(
        attr(span_attrs, "rpc.method").as_deref(),
        Some("ListGenerations")
    );

    // Who exported it.
    let resource = &grpc_span.resource;
    let hostname = ekafleet::agent::system_hostname().unwrap();
    assert_eq!(
        attr(resource, "service.name").as_deref(),
        Some("ekafleet-server")
    );
    assert_eq!(
        attr(resource, "service.version").as_deref(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(attr(resource, "ekafleet.node"), Some(hostname.clone()));
    assert_eq!(attr(resource, "service.instance.id"), Some(hostname));

    // The agent was told to handle the command in a child of that span.
    assert_eq!(
        sent.get("traceparent"),
        Some(&format!(
            "00-{TRACE_ID}-{}-01",
            hex(&grpc_span.span.span_id)
        ))
    );

    let rest_span = received
        .span(rest_trace, "GET /v1/status", Duration::from_secs(5))
        .await
        .unwrap_or_else(|| panic!("no REST span in {:?}", received.names()));
    assert_eq!(hex(&rest_span.span.parent_span_id), CALLER_SPAN);
    assert_eq!(
        int_attr(&rest_span.span.attributes, "http.response.status_code"),
        Some(200)
    );

    // The configured header went with the exports, percent-decoded.
    assert_eq!(
        received.header("x-collector-key").as_deref(),
        Some("secret=1")
    );
}

#[tokio::test]
async fn proxied_requests_are_spans_between_caller_and_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let (collector, received) = http_collector().await;

    // An upstream that hands over the trace context it was sent.
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = upstream_listener.local_addr().unwrap();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
        let seen_tx = seen_tx.clone();
        async move {
            let _ = seen_tx.send(
                headers
                    .get("traceparent")
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            "hello"
        }
    });
    tokio::spawn(async move { axum::serve(upstream_listener, app).await });

    let routes = dir.path().join("ingress-routes.json");
    ekafleet::proxy::routes::RoutesFile {
        routes: vec![ekafleet::proxy::routes::Route {
            name: "web".into(),
            host: "*".into(),
            path_prefix: "/".into(),
            backends: vec![upstream],
            ..Default::default()
        }],
        client_ca: String::new(),
    }
    .write(&routes)
    .await
    .unwrap();

    let listen = free_addr();
    let headers_file = dir.path().join("otlp-headers");
    std::fs::write(&headers_file, "authorization=Bearer collector-token\n").unwrap();
    let mut proxy = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
        .args(["proxy", "--listen", &listen.to_string()])
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .arg("--routes-file")
        .arg(&routes)
        .arg("--tls-dir")
        .arg(dir.path().join("tls"))
        .args(["--otlp-endpoint", &format!("http://{collector}")])
        .args(["--otlp-protocol", "http/protobuf"])
        .arg("--otlp-headers-file")
        .arg(&headers_file)
        .env("OTEL_BSP_SCHEDULE_DELAY", "100")
        .env_remove("OTEL_EXPORTER_OTLP_HEADERS")
        .env_remove("OTEL_TRACES_SAMPLER")
        .env_remove("EKAFLEET_PROXY_TLS_LISTEN")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    struct Kill<'a>(&'a mut Child);
    impl Drop for Kill<'_> {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _kill = Kill(&mut proxy);

    // Each attempt is its own trace: until the proxy has read the routes
    // file, requests find no route.
    let client = reqwest::Client::new();
    let mut answered = None;
    for attempt in 0..200u32 {
        let trace_id = format!("{:032x}", 0xabc0_0000 + attempt);
        if let Ok(response) = client
            .get(format!("http://{listen}/orders"))
            .header("traceparent", traceparent(&trace_id))
            .send()
            .await
            && response.status().is_success()
        {
            answered = Some(trace_id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let trace_id = answered.expect("the proxy never served the route");

    let span = received
        .span(&trace_id, "GET web", Duration::from_secs(10))
        .await
        .unwrap_or_else(|| panic!("no proxy span in {:?}", received.names()));
    assert_eq!(hex(&span.span.parent_span_id), CALLER_SPAN);
    assert_eq!(
        attr(&span.resource, "service.name").as_deref(),
        Some("ekafleet-proxy")
    );
    assert_eq!(
        int_attr(&span.span.attributes, "http.response.status_code"),
        Some(200)
    );
    assert_eq!(
        attr(&span.span.attributes, "ekafleet.service").as_deref(),
        Some("web")
    );

    // The upstream's parent is the proxy span.
    let mut upstream_parents = Vec::new();
    while let Ok(parent) = seen.try_recv() {
        upstream_parents.push(parent);
    }
    assert_eq!(
        upstream_parents,
        [Some(format!(
            "00-{trace_id}-{}-01",
            hex(&span.span.span_id)
        ))]
    );
    assert_eq!(
        received.header("authorization").as_deref(),
        Some("Bearer collector-token")
    );
}
