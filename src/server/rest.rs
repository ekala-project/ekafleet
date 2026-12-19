use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};

use super::events::EventStore;
use super::rbac::{Permission, TokenStore, extract_bearer_token};
use super::state::FleetState;
use crate::metrics::aggregator::MetricsAggregator;
use crate::metrics::alerting::{AlertEvaluator, AlertSilence};

/// Embedded single-page application HTML/JS/CSS for the fleet dashboard.
const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ekafleet Dashboard</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,monospace;
 background:#0d1117;color:#c9d1d9;min-height:100vh;display:flex}
a{color:#58a6ff;text-decoration:none}
nav{width:200px;background:#161b22;padding:16px;border-right:1px solid #30363d;
 display:flex;flex-direction:column;gap:4px;position:fixed;height:100vh}
nav h1{font-size:16px;color:#58a6ff;margin-bottom:12px;padding-bottom:8px;
 border-bottom:1px solid #30363d}
nav a{display:block;padding:8px 12px;border-radius:6px;color:#c9d1d9;font-size:14px}
nav a:hover,nav a.active{background:#21262d;color:#f0f6fc}
main{margin-left:200px;padding:24px;flex:1;width:calc(100% - 200px)}
h2{font-size:20px;margin-bottom:16px;color:#f0f6fc}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;
 margin-bottom:16px}
.card h3{font-size:14px;color:#8b949e;margin-bottom:8px;text-transform:uppercase;
 letter-spacing:0.5px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}
.stat{text-align:center;padding:12px}
.stat .value{font-size:28px;font-weight:bold;color:#58a6ff}
.stat .label{font-size:12px;color:#8b949e;margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;padding:8px 12px;border-bottom:2px solid #30363d;color:#8b949e;
 font-weight:600}
td{padding:8px 12px;border-bottom:1px solid #21262d}
tr:hover td{background:#161b22}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:12px;
 font-weight:600}
.badge-green{background:#238636;color:#fff}
.badge-red{background:#da3633;color:#fff}
.badge-yellow{background:#9e6a03;color:#fff}
.badge-blue{background:#1f6feb;color:#fff}
.error{color:#f85149;padding:16px;text-align:center}
.loading{color:#8b949e;padding:24px;text-align:center}
.empty{color:#8b949e;padding:24px;text-align:center;font-style:italic}
.event-time{color:#8b949e;font-size:12px;white-space:nowrap}
</style>
</head>
<body>
<nav>
<h1>ekafleet</h1>
<a href="#overview" onclick="navigate('overview')" id="nav-overview">Overview</a>
<a href="#nodes" onclick="navigate('nodes')" id="nav-nodes">Nodes</a>
<a href="#services" onclick="navigate('services')" id="nav-services">Services</a>
<a href="#events" onclick="navigate('events')" id="nav-events">Events</a>
<a href="#deployments" onclick="navigate('deployments')" id="nav-deployments">Deployments</a>
</nav>
<main id="content">
<div class="loading">Loading...</div>
</main>
<script>
let statusData=null,servicesData=null,eventsData=null,deploymentsData=null;
const $=id=>document.getElementById(id);
async function api(path){
 const r=await fetch(path);
 if(!r.ok)throw new Error(r.status+' '+r.statusText);
 return r.json();
}
async function loadAll(){
 try{
  [statusData,servicesData,eventsData,deploymentsData]=await Promise.all([
   api('/v1/status'),api('/v1/services'),api('/v1/events'),api('/v1/deployments')
  ]);
 }catch(e){$('content').innerHTML='<div class="error">Failed to load data: '+e.message+'</div>';}
}
function badge(ok,yes,no){return '<span class="badge badge-'+(ok?'green':'red')+'">'+(ok?yes:no)+'</span>';}
function renderOverview(){
 if(!statusData)return '<div class="loading">Loading...</div>';
 const nodes=statusData.nodes||[];
 const svcs=statusData.services||[];
 const healthy=nodes.filter(n=>n.healthy).length;
 const svcHealthy=svcs.reduce((a,s)=>a+s.healthy_count,0);
 const svcTotal=svcs.reduce((a,s)=>a+s.instance_count,0);
 return '<h2>Fleet Overview</h2><div class="card"><div class="grid">'+
  '<div class="stat"><div class="value">'+nodes.length+'</div><div class="label">Total Nodes</div></div>'+
  '<div class="stat"><div class="value">'+healthy+'</div><div class="label">Healthy Nodes</div></div>'+
  '<div class="stat"><div class="value">'+svcs.length+'</div><div class="label">Services</div></div>'+
  '<div class="stat"><div class="value">'+svcHealthy+'/'+svcTotal+'</div><div class="label">Healthy Instances</div></div>'+
  '</div></div>'+
  '<div class="card"><h3>Nodes</h3><table><tr><th>Node</th><th>Address</th><th>Pool</th><th>Status</th></tr>'+
  nodes.map(n=>'<tr><td>'+n.node_id+'</td><td>'+n.address+'</td><td>'+(n.pool||'-')+'</td><td>'+badge(n.healthy,'healthy','unhealthy')+'</td></tr>').join('')+
  '</table></div>'+
  '<div class="card"><h3>Services</h3><table><tr><th>Service</th><th>Instances</th><th>Healthy</th></tr>'+
  svcs.map(s=>'<tr><td>'+s.name+'</td><td>'+s.instance_count+'</td><td>'+s.healthy_count+'</td></tr>').join('')+
  '</table></div>';
}
function renderNodes(){
 if(!statusData)return '<div class="loading">Loading...</div>';
 const nodes=statusData.nodes||[];
 if(!nodes.length)return '<h2>Nodes</h2><div class="empty">No nodes registered.</div>';
 return '<h2>Nodes</h2><div class="card"><table><tr><th>Node ID</th><th>Address</th><th>Pool</th><th>Last Heartbeat</th><th>Status</th></tr>'+
  nodes.map(n=>'<tr><td>'+n.node_id+'</td><td>'+n.address+'</td><td>'+(n.pool||'-')+'</td><td>'+n.last_heartbeat+'s ago</td><td>'+badge(n.healthy,'healthy','unhealthy')+'</td></tr>').join('')+
  '</table></div>';
}
function renderServices(){
 if(!servicesData)return '<div class="loading">Loading...</div>';
 const svcs=Array.isArray(servicesData)?servicesData:[];
 if(!svcs.length)return '<h2>Services</h2><div class="empty">No services deployed.</div>';
 return '<h2>Services</h2>'+svcs.map(s=>{
  const insts=s.instances||[];
  return '<div class="card"><h3>'+s.name+' ('+s.healthy_count+'/'+s.desired_count+' healthy)</h3>'+
   '<table><tr><th>Instance</th><th>Node</th><th>State</th><th>Health</th></tr>'+
   insts.map(i=>'<tr><td>'+i.instance_id+'</td><td>'+i.node_id+'</td><td><span class="badge badge-blue">'+i.state+'</span></td><td>'+badge(i.health==='healthy'||i.health===1,'healthy','unhealthy')+'</td></tr>').join('')+
   '</table></div>';
 }).join('');
}
function renderEvents(){
 if(!eventsData)return '<div class="loading">Loading...</div>';
 const evts=Array.isArray(eventsData)?eventsData:[];
 if(!evts.length)return '<h2>Events</h2><div class="empty">No events recorded.</div>';
 return '<h2>Events</h2><div class="card"><table><tr><th>Time</th><th>Category</th><th>Service</th><th>Message</th></tr>'+
  evts.map(e=>'<tr><td class="event-time">'+(e.timestamp||'')+'</td><td><span class="badge badge-yellow">'+(e.category||'')+'</span></td><td>'+(e.service||'-')+'</td><td>'+(e.message||'')+'</td></tr>').join('')+
  '</table></div>';
}
function renderDeployments(){
 if(!deploymentsData)return '<div class="loading">Loading...</div>';
 const deps=Array.isArray(deploymentsData)?deploymentsData:[];
 if(!deps.length)return '<h2>Deployments</h2><div class="empty">No deployment history.</div>';
 return '<h2>Deployments</h2><div class="card"><table><tr><th>ID</th><th>Service</th><th>Status</th><th>Time</th></tr>'+
  deps.map(d=>'<tr><td>'+(d.deployment_id||d.id||'-')+'</td><td>'+(d.service_name||d.service||'-')+'</td><td><span class="badge badge-blue">'+(d.status||'-')+'</span></td><td class="event-time">'+(d.timestamp||d.deployed_at||'')+'</td></tr>').join('')+
  '</table></div>';
}
const pages={overview:renderOverview,nodes:renderNodes,services:renderServices,events:renderEvents,deployments:renderDeployments};
let currentPage='overview';
function navigate(page){
 currentPage=page;
 document.querySelectorAll('nav a').forEach(a=>a.classList.remove('active'));
 const el=$('nav-'+page);if(el)el.classList.add('active');
 render();
}
function render(){
 const fn=pages[currentPage]||renderOverview;
 $('content').innerHTML=fn();
}
async function init(){
 await loadAll();render();
 const hash=location.hash.replace('#','');if(hash&&pages[hash])navigate(hash);
 else navigate('overview');
 setInterval(async()=>{await loadAll();render();},10000);
}
init();
</script>
</body>
</html>"##;

/// Shared state for the HTTP REST API.
#[derive(Clone)]
pub struct HttpApiState {
    pub fleet_state: FleetState,
    pub event_store: EventStore,
    pub token_store: TokenStore,
    pub metrics: MetricsAggregator,
    pub alert_evaluator: AlertEvaluator,
    pub audit_log: super::audit::AuditLog,
    /// Durable fleet state; user KV lives under [`USER_KV_PREFIX`].
    pub raft_state: crate::raft::state::FleetStateMachine,
    pub instance_tracker: Option<super::cloud::instance_tracker::InstanceTracker>,
}

/// The REST API's HTTPS configuration: the server SVID, resolved on every
/// handshake so renewals apply without a restart.
fn build_rustls_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<rustls::ServerConfig> {
    // Pin the ring crypto provider to match the gRPC server. When multiple
    // providers are compiled in, rustls cannot pick a process-level default
    // automatically, so we specify it explicitly.
    let provider = crate::tls::provider();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("failed to configure TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    Ok(config)
}

/// Start the HTTP API server with REST endpoints for all operations.
/// The /health endpoint is public; all other endpoints require authentication via RBAC tokens.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http(
    addr: SocketAddr,
    fleet_state: FleetState,
    event_store: EventStore,
    token_store: TokenStore,
    metrics: MetricsAggregator,
    alert_evaluator: AlertEvaluator,
    instance_tracker: Option<super::cloud::instance_tracker::InstanceTracker>,
    raft_state: crate::raft::state::FleetStateMachine,
    jwt_bundle: String,
    tls: Option<Arc<dyn rustls::server::ResolvesServerCert>>,
    audit_log: super::audit::AuditLog,
    leadership: Option<super::leadership::Leadership>,
    flake_hook: FlakeHook,
    oidc: Option<Arc<super::oidc::OidcAuthenticator>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let api_state = HttpApiState {
        fleet_state,
        event_store,
        token_store: token_store.clone(),
        metrics,
        alert_evaluator,
        raft_state,
        instance_tracker,
        audit_log: audit_log.clone(),
    };

    // Authenticated by the handler: forge webhooks sign with a shared
    // secret rather than a bearer token.
    let flake_hook = FlakeHook {
        tokens: token_store.clone(),
        audit: audit_log.clone(),
        ..flake_hook
    };
    let hook_routes = Router::new()
        .route("/v1/flake-watch/check", post(rest_flake_watch_check))
        .with_state(flake_hook)
        .layer(axum::middleware::from_fn_with_state(
            leadership.clone(),
            require_leader,
        ));

    // Authenticated by the handler: the ID token is the credential.
    let sso_routes = Router::new()
        .route("/v1/auth/oidc/config", get(rest_oidc_config))
        .route("/v1/auth/oidc", post(rest_oidc_login))
        .with_state(oidc)
        .layer(axum::middleware::from_fn_with_state(
            leadership.clone(),
            require_leader,
        ));

    let authenticated_routes = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/v1/status", get(rest_status))
        .route("/v1/services", get(rest_services))
        .route("/v1/capacity", get(rest_capacity))
        .route("/v1/events", get(rest_events))
        .route("/v1/deployments", get(rest_deployments))
        .route("/v1/deployments/{service}", get(rest_service_deployments))
        .route("/v1/watch", get(rest_watch))
        .route("/v1/query", get(rest_query))
        .route("/v1/alerts", get(rest_alerts))
        .route("/v1/audit", get(rest_audit))
        .route(
            "/v1/alerts/silences",
            get(rest_list_silences).post(rest_create_silence),
        )
        .route("/v1/alerts/silences/{id}", delete(rest_delete_silence))
        .route(
            "/v1/kv/{*key}",
            get(rest_kv_get).put(rest_kv_put).delete(rest_kv_delete),
        )
        .route("/v1/kv", get(rest_kv_list))
        .route("/v1/metrics/services/{name}", get(rest_service_metrics))
        .route("/v1/cloud/instances", get(rest_cloud_instances))
        .route("/ui/", get(ui_handler))
        .route("/ui/{*path}", get(ui_handler))
        .with_state(api_state)
        .layer(axum::middleware::from_fn_with_state(
            HttpAuth {
                tokens: token_store,
                audit: audit_log,
            },
            authorize_http,
        ))
        .layer(axum::middleware::from_fn_with_state(
            leadership,
            require_leader,
        ));

    // The JWT bundle is public key material: relying parties outside the
    // fleet fetch it to validate JWT-SVIDs, so it needs no authentication.
    let jwks = Arc::new(jwt_bundle);
    let app = Router::new()
        .route("/health", get(health))
        .route(
            "/.well-known/jwks.json",
            get(move || {
                let jwks = jwks.clone();
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/jwk-set+json")],
                        jwks.as_str().to_owned(),
                    )
                }
            }),
        )
        .merge(hook_routes)
        .merge(sso_routes)
        .merge(authenticated_routes);

    let listener = tokio::net::TcpListener::bind(addr).await?;

    let Some(tls) = tls else {
        tracing::info!(%addr, "HTTP server listening");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await?;
        return Ok(());
    };

    tracing::info!(%addr, "HTTPS server listening");
    let rustls_config = build_rustls_config(tls)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_config));

    // Manual accept loop: terminate TLS per-connection, then hand the stream to
    // hyper-util's auto (HTTP/1 + HTTP/2) connection builder driving the axum
    // service. `axum::serve` does not accept a pre-terminated TLS stream, so we
    // drive the connections ourselves.
    let make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut make_service = make_service;
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "HTTPS accept failed");
                    continue;
                }
            },
        };

        let acceptor = acceptor.clone();
        let tower_service = match tower::Service::call(&mut make_service, peer).await {
            Ok(svc) => svc,
            Err(e) => {
                tracing::warn!(error = %e, "failed to build connection service");
                continue;
            }
        };
        let shutdown = shutdown.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "TLS handshake failed");
                    return;
                }
            };

            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let hyper_service = hyper_util::service::TowerToHyperService::new(tower_service);
            let builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(io, hyper_service);
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(e) = res {
                        tracing::debug!(%peer, error = %e, "HTTPS connection error");
                    }
                }
                _ = shutdown.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }

    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

/// GET /ui/ — Serve the embedded single-page dashboard application.
async fn ui_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        DASHBOARD_HTML,
    )
}

/// GET /metrics — Prometheus exposition format metrics.
async fn metrics_handler(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
) -> impl IntoResponse {
    let body = state.metrics.export_prometheus().await;
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

/// GET /v1/status — Fleet health overview (JSON).
async fn rest_status(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
) -> axum::Json<serde_json::Value> {
    let (nodes, services, pools) = state.fleet_state.fleet_status().await;
    axum::Json(serde_json::json!({
        "fleet_name": "ekafleet",
        "nodes": nodes.iter().map(|n| serde_json::json!({
            "node_id": n.node_id,
            "address": n.address,
            "healthy": n.healthy,
            "pool": n.pool,
            "last_heartbeat": n.last_heartbeat,
        })).collect::<Vec<_>>(),
        "services": services.iter().map(|s| serde_json::json!({
            "name": s.name,
            "healthy_count": s.healthy_count,
            "instance_count": s.instances.len(),
        })).collect::<Vec<_>>(),
        "pools": pools.iter().map(|p| serde_json::json!({
            "name": p.name,
            "machine_count": p.machine_count,
        })).collect::<Vec<_>>(),
    }))
}

/// GET /v1/services — Service placement listing (JSON).
async fn rest_services(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let (_, services, _) = state.fleet_state.fleet_status().await;
    let data: Vec<serde_json::Value> = services
        .iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "desired_count": s.desired_count,
                "healthy_count": s.healthy_count,
                "instances": s.instances.iter().map(|i| serde_json::json!({
                    "instance_id": i.instance_id,
                    "node_id": i.node_id,
                    "state": i.state,
                    "health": i.health,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    axum::Json(serde_json::json!(query.apply(data, MAX_PAGE)))
}

/// Query parameters every list endpoint takes:
///
/// - `offset`, `limit`: the window to return (`limit` capped at 1000);
/// - `fields=a,b`: return only these fields of each item;
/// - any other `name=value`: keep items whose field `name` equals `value`.
///   Dotted names reach into objects (`labels.alertname`), and through
///   arrays an item matches when any element does
///   (`instances.node_id=web-1`). Several filters must all match.
///
/// Filters apply before the window, so `offset`/`limit` page through the
/// matching items.
#[derive(Debug, Default)]
struct ListQuery {
    offset: usize,
    limit: Option<usize>,
    fields: Option<Vec<String>>,
    filters: Vec<(String, String)>,
}

/// The most items a list endpoint returns at once.
const MAX_PAGE: usize = 1000;

impl ListQuery {
    fn parse(params: Vec<(String, String)>) -> Result<Self, String> {
        let mut query = Self::default();
        for (name, value) in params {
            let number = || {
                value
                    .parse::<usize>()
                    .map_err(|_| format!("{name} must be a non-negative integer, not '{value}'"))
            };
            match name.as_str() {
                "offset" => query.offset = number()?,
                "limit" => query.limit = Some(number()?),
                "fields" => {
                    query.fields = Some(
                        value
                            .split(',')
                            .map(str::trim)
                            .filter(|f| !f.is_empty())
                            .map(str::to_string)
                            .collect(),
                    )
                }
                _ => query.filters.push((name, value)),
            }
        }
        Ok(query)
    }

    /// Filter `items`, take the window (`default_limit` without `limit`),
    /// then project `fields`.
    fn apply(&self, items: Vec<serde_json::Value>, default_limit: usize) -> Vec<serde_json::Value> {
        let limit = self.limit.unwrap_or(default_limit).min(MAX_PAGE);
        items
            .into_iter()
            .filter(|item| {
                self.filters
                    .iter()
                    .all(|(name, value)| field_matches(item, name.split('.'), value))
            })
            .skip(self.offset)
            .take(limit)
            .map(|item| self.project(item))
            .collect()
    }

    fn project(&self, item: serde_json::Value) -> serde_json::Value {
        match (&self.fields, item) {
            (Some(fields), serde_json::Value::Object(mut object)) => fields
                .iter()
                .filter_map(|f| object.remove_entry(f.as_str()))
                .collect::<serde_json::Map<_, _>>()
                .into(),
            (_, item) => item,
        }
    }
}

/// Whether `value` at `path` equals `want`: strings as themselves, numbers
/// and booleans as written, through arrays when any element matches.
fn field_matches<'a>(
    value: &serde_json::Value,
    mut path: impl Iterator<Item = &'a str> + Clone,
    want: &str,
) -> bool {
    use serde_json::Value;
    match value {
        Value::Array(items) => items
            .iter()
            .any(|item| field_matches(item, path.clone(), want)),
        Value::Object(object) => match path.next() {
            Some(key) => object
                .get(key)
                .is_some_and(|v| field_matches(v, path, want)),
            None => false,
        },
        _ if path.next().is_some() => false,
        Value::String(s) => s == want,
        Value::Number(n) => n.to_string() == want,
        Value::Bool(b) => b.to_string() == want,
        Value::Null => want == "null",
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ListQuery {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let axum::extract::Query(params) =
            axum::extract::Query::<Vec<(String, String)>>::from_request_parts(parts, state)
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.body_text()))?;
        Self::parse(params).map_err(|e| (StatusCode::BAD_REQUEST, e))
    }
}

/// GET /v1/capacity — Resource utilization report (JSON).
async fn rest_capacity(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let (nodes, _, pools) = state.fleet_state.fleet_status().await;
    let mut total_cpu = 0u64;
    let mut total_mem = 0u64;
    let mut total_disk = 0u64;
    for node in &nodes {
        if let Some(res) = &node.available_resources {
            total_cpu += res.cpu_millicores;
            total_mem += res.memory_mb;
            total_disk += res.disk_mb;
        }
    }
    axum::Json(serde_json::json!({
        "node_count": nodes.len(),
        "available_cpu_millicores": total_cpu,
        "available_memory_mb": total_mem,
        "available_disk_mb": total_disk,
        "pools": query.apply(pools.iter().map(|p| {
            let sched = p.total_schedulable.as_ref();
            let alloc = p.total_allocated.as_ref();
            serde_json::json!({
                "name": p.name,
                "machine_count": p.machine_count,
                "schedulable_cpu": sched.map(|r| r.cpu_millicores).unwrap_or(0),
                "schedulable_memory": sched.map(|r| r.memory_mb).unwrap_or(0),
                "allocated_cpu": alloc.map(|r| r.cpu_millicores).unwrap_or(0),
                "allocated_memory": alloc.map(|r| r.memory_mb).unwrap_or(0),
            })
        }).collect(), MAX_PAGE),
    }))
}

/// GET /v1/events — The event timeline, newest first (50 by default).
async fn rest_events(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    // Without filters only the requested window is fetched.
    let fetched = if query.filters.is_empty() {
        query.offset.saturating_add(MAX_PAGE)
    } else {
        usize::MAX
    };
    let events = state.event_store.query(None, None, fetched).await;
    let events = events.iter().map(|e| serde_json::json!(e)).collect();
    axum::Json(serde_json::json!(query.apply(events, 50)))
}

/// GET /v1/deployments — All deployment history, newest first.
async fn rest_deployments(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let fetched = if query.filters.is_empty() {
        query.offset.saturating_add(MAX_PAGE)
    } else {
        usize::MAX
    };
    let history = state.event_store.all_deploy_history(fetched).await;
    let history = history.iter().map(|r| serde_json::json!(r)).collect();
    axum::Json(serde_json::json!(query.apply(history, 50)))
}

/// GET /v1/deployments/:service — Per-service deployment history.
async fn rest_service_deployments(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(service): axum::extract::Path<String>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let fetched = if query.filters.is_empty() {
        query.offset.saturating_add(MAX_PAGE)
    } else {
        usize::MAX
    };
    let history = state.event_store.deploy_history(&service, fetched).await;
    let history = history.iter().map(|r| serde_json::json!(r)).collect();
    axum::Json(serde_json::json!(query.apply(history, 50)))
}

/// GET /v1/watch — Server-Sent Events stream of fleet events.
/// Polls the event store every 2 seconds and sends new events as SSE.
async fn rest_watch(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
) -> axum::response::Sse<
    impl futures_core::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
> {
    use axum::response::sse;

    let mut last_count = 0usize;
    let stream = async_stream::stream! {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let events = state.event_store.query(None, None, 100).await;
            let current_count = events.len();
            if current_count > last_count {
                let new_events = &events[..current_count - last_count];
                for event in new_events {
                    let data = serde_json::to_string(event).unwrap_or_default();
                    yield Ok(sse::Event::default().data(data));
                }
                last_count = current_count;
            }
        }
    };

    axum::response::Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(std::time::Duration::from_secs(15))
            .text("keep-alive"),
    )
}

// --- Feature 20: PromQL / Metric Query API ---

#[derive(serde::Deserialize)]
struct MetricQuery {
    metric: String,
    service: Option<String>,
    node: Option<String>,
}

/// GET /v1/query?metric=<name>&service=<name> or &node=<id>
/// Returns current metric value from MetricsAggregator.
async fn rest_query(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: axum::extract::Query<MetricQuery>,
) -> axum::Json<serde_json::Value> {
    if let Some(ref service) = query.service {
        // Service metric query
        let avg = state
            .metrics
            .service_metric_avg(service, &query.metric)
            .await;
        match avg {
            Some(value) => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": value,
                "labels": { "service": service },
            })),
            None => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": null,
                "labels": { "service": service },
            })),
        }
    } else if let Some(ref node) = query.node {
        // Node metric query
        let value = state.metrics.node_metric(node, &query.metric).await;
        match value {
            Some(v) => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": v,
                "labels": { "node": node },
            })),
            None => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": null,
                "labels": { "node": node },
            })),
        }
    } else {
        // Fleet-wide metric query
        let avg = state.metrics.fleet_metric_avg(&query.metric).await;
        match avg {
            Some(value) => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": value,
                "labels": {},
            })),
            None => axum::Json(serde_json::json!({
                "metric": query.metric,
                "value": null,
                "labels": {},
            })),
        }
    }
}

/// Single sign-on, when configured.
type OidcState = Option<Arc<super::oidc::OidcAuthenticator>>;

#[derive(serde::Deserialize)]
struct OidcConfigQuery {
    #[serde(default)]
    nonce: bool,
}

#[derive(serde::Deserialize)]
struct OidcLoginBody {
    id_token: String,
    #[serde(default)]
    nonce: String,
}

fn json_error(status: StatusCode, error: &str) -> axum::response::Response {
    (status, axum::Json(serde_json::json!({ "error": error }))).into_response()
}

fn sso_not_configured() -> axum::response::Response {
    json_error(
        StatusCode::NOT_FOUND,
        "single sign-on is not configured on this server",
    )
}

/// `GET /v1/auth/oidc/config[?nonce=true]`: how to sign in at the
/// identity provider, with a fresh nonce when asked.
async fn rest_oidc_config(
    axum::extract::State(oidc): axum::extract::State<OidcState>,
    query: Result<axum::extract::Query<OidcConfigQuery>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    let Some(oidc) = oidc else {
        return sso_not_configured();
    };
    let Ok(axum::extract::Query(query)) = query else {
        return json_error(StatusCode::BAD_REQUEST, "nonce must be true or false");
    };
    match oidc.config(query.nonce) {
        Ok(config) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            axum::Json(serde_json::json!({
                "issuer": config.issuer,
                "client_id": config.client_id,
                "scopes": config.scopes,
                "nonce": config.nonce,
            })),
        )
            .into_response(),
        Err(e) => json_error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    }
}

/// `POST /v1/auth/oidc` with `{"id_token": ..., "nonce": ...}`: trade an
/// ID token for an ACL token. Refusals are audited by the authenticator.
async fn rest_oidc_login(
    axum::extract::State(oidc): axum::extract::State<OidcState>,
    axum::extract::ConnectInfo(remote): axum::extract::ConnectInfo<SocketAddr>,
    body: Result<axum::Json<OidcLoginBody>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    let Some(oidc) = oidc else {
        return sso_not_configured();
    };
    let Ok(axum::Json(body)) = body else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "expected a JSON body with an id_token",
        );
    };
    match oidc
        .login(&body.id_token, &body.nonce, Some(remote.ip()))
        .await
    {
        Ok(grant) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            axum::Json(serde_json::json!({
                "token": grant.token,
                "token_id": grant.token_id,
                "role": grant.role.name(),
                "namespace": grant.namespace,
                "expires_at": grant.expires_at,
                "issuer": grant.issuer,
                "subject": grant.subject,
                "name": grant.name,
            })),
        )
            .into_response(),
        Err(e) => {
            let status = if e.is_unavailable() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::UNAUTHORIZED
            };
            json_error(status, &e.to_string())
        }
    }
}

/// Authentication state of the HTTP API.
#[derive(Clone)]
struct HttpAuth {
    tokens: TokenStore,
    audit: super::audit::AuditLog,
}

/// Followers refuse the API with 503 and the leader's gRPC address in the
/// `x-ekafleet-leader` header.
async fn require_leader(
    axum::extract::State(leadership): axum::extract::State<Option<super::leadership::Leadership>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let Some(leadership) = leadership.filter(|l| !l.is_leader()) else {
        return next.run(req).await;
    };
    let leader = leadership.leader_addr();
    let message = match &leader {
        Some(addr) => format!("this server is not the leader; the leader is {addr}\n"),
        None => "this server is not the leader and none is known yet\n".to_string(),
    };
    let mut response = (StatusCode::SERVICE_UNAVAILABLE, message).into_response();
    if let Some(value) = leader.and_then(|a| a.parse().ok()) {
        response
            .headers_mut()
            .insert(super::leadership::LEADER_METADATA, value);
    }
    response
}

/// What `POST /v1/flake-watch/check` needs.
#[derive(Clone)]
pub struct FlakeHook {
    pub watcher: super::flake_watch::FlakeWatcher,
    pub secret: super::flake_watch::WebhookSecret,
    pub raft_state: crate::raft::state::FleetStateMachine,
    /// Filled in by [`serve_http`].
    pub tokens: TokenStore,
    pub audit: super::audit::AuditLog,
}

/// Ask the leader to check the watched flake now: for CI jobs (a Deploy
/// bearer token) and GitHub or GitLab push webhooks (the shared secret).
async fn rest_flake_watch_check(
    axum::extract::State(hook): axum::extract::State<FlakeHook>,
    axum::extract::ConnectInfo(remote): axum::extract::ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use super::flake_watch::{HookCaller, HookError, authorize_hook};
    let remote = Some(remote.ip());
    let caller = match authorize_hook(&headers, &body, &hook.tokens, &hook.secret) {
        Ok(caller) => caller,
        Err(e) => {
            let status = match e {
                HookError::Forbidden => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            };
            if let Some(action) = super::access_audit::classify_http(status) {
                let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
                let actor = super::access_audit::actor(&hook.tokens, authorization, None);
                hook.audit
                    .record(
                        &actor,
                        action,
                        "POST /v1/flake-watch/check",
                        &super::access_audit::detail(&e.to_string(), remote),
                        super::audit::AuditOutcome::Denied,
                    )
                    .await;
            }
            return (status, format!("{e}\n")).into_response();
        }
    };
    let Some(watch) = hook.raft_state.flake_watch().await else {
        return (StatusCode::CONFLICT, "no flake is being watched\n").into_response();
    };
    let actor = match &caller {
        HookCaller::Token(name) => name.clone(),
        HookCaller::GitHub => "github-webhook".to_string(),
        HookCaller::GitLab => "gitlab-webhook".to_string(),
    };
    tracing::info!(%actor, flake_ref = %watch.flake_ref, "Flake watch check requested");
    hook.watcher.check_now();
    (
        StatusCode::ACCEPTED,
        axum::Json(serde_json::json!({ "flake_ref": watch.flake_ref, "checking": true })),
    )
        .into_response()
}

/// Authenticate and authorize an HTTP API request, auditing refusals.
async fn authorize_http(
    axum::extract::State(auth): axum::extract::State<HttpAuth>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, StatusCode> {
    let authorization = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let remote = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let resource = format!("{} {}", req.method(), req.uri().path());

    let refuse = |status: StatusCode, reason: &str| {
        let auth = auth.clone();
        let authorization = authorization.clone();
        let resource = resource.clone();
        let reason = reason.to_string();
        async move {
            if let Some(action) = super::access_audit::classify_http(status) {
                let actor =
                    super::access_audit::actor(&auth.tokens, authorization.as_deref(), None);
                auth.audit
                    .record(
                        &actor,
                        action,
                        &resource,
                        &super::access_audit::detail(&reason, remote),
                        super::audit::AuditOutcome::Denied,
                    )
                    .await;
            }
            Err(status)
        }
    };

    let Some(token) = extract_bearer_token(authorization.as_deref()) else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "missing or invalid authorization header",
        )
        .await;
    };
    let Some((role, identity)) = auth.tokens.authenticate_identity(token) else {
        return refuse(StatusCode::UNAUTHORIZED, "invalid or expired token").await;
    };
    // The HTTP API and dashboard show the whole fleet.
    if let Some(ns) = &identity.namespace {
        return refuse(
            StatusCode::FORBIDDEN,
            &format!("token is scoped to namespace '{ns}'; the HTTP API is fleet-wide"),
        )
        .await;
    }

    // The audit log needs ReadAudit; other reads need Read; anything that
    // changes state (KV writes, alert silences) needs Deploy.
    let needed = if req.uri().path().starts_with("/v1/audit") {
        Permission::ReadAudit
    } else if matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        Permission::Read
    } else {
        Permission::Deploy
    };
    if !role.has_permission(needed) {
        return refuse(
            StatusCode::FORBIDDEN,
            &format!("{role:?} role does not have {needed:?} permission"),
        )
        .await;
    }
    Ok(next.run(req).await)
}

#[derive(serde::Deserialize)]
struct AuditParams {
    actor: Option<String>,
    action: Option<String>,
    outcome: Option<String>,
    limit: Option<usize>,
}

/// GET /v1/audit — Audit log entries, newest first (Admin only).
async fn rest_audit(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    params: axum::extract::Query<AuditParams>,
) -> Result<axum::Json<serde_json::Value>, (StatusCode, String)> {
    let bad = |e: String| (StatusCode::BAD_REQUEST, e);
    let query = super::audit::AuditQuery {
        actor: params.actor.clone(),
        action: params
            .action
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(bad)?,
        outcome: params
            .outcome
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(bad)?,
        limit: params.limit.unwrap_or(100).min(10_000),
    };
    let entries = state.audit_log.query(&query).await;
    Ok(axum::Json(serde_json::json!(entries)))
}

// --- Feature 21: Alerting Pipeline REST endpoints ---

/// GET /v1/alerts — Alerts firing now, one per breaching series.
async fn rest_alerts(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let alerts: Vec<serde_json::Value> = state
        .alert_evaluator
        .active_alerts()
        .await
        .iter()
        .map(|a| {
            serde_json::json!({
                "labels": a.labels,
                "annotations": a.annotations,
                "value": a.value,
                "startsAt": super::alerts::rfc3339(a.starts_at),
                "fingerprint": a.fingerprint(),
            })
        })
        .collect();
    axum::Json(serde_json::json!(query.apply(alerts, MAX_PAGE)))
}

/// GET /v1/alerts/silences — List all active silences.
async fn rest_list_silences(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let silences = state.alert_evaluator.list_silences().await;
    let silences = silences.iter().map(|s| serde_json::json!(s)).collect();
    axum::Json(serde_json::json!(query.apply(silences, MAX_PAGE)))
}

/// POST /v1/alerts/silences — Create a silence (JSON body).
async fn rest_create_silence(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::Json(silence): axum::Json<AlertSilence>,
) -> axum::Json<serde_json::Value> {
    state.alert_evaluator.add_silence(silence).await;
    let silences = state.alert_evaluator.list_silences().await;
    axum::Json(serde_json::json!({
        "status": "created",
        "count": silences.len(),
    }))
}

/// DELETE /v1/alerts/silences/:id — Remove a silence by index.
async fn rest_delete_silence(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(id): axum::extract::Path<usize>,
) -> axum::Json<serde_json::Value> {
    state.alert_evaluator.remove_silence(id).await;
    axum::Json(serde_json::json!({
        "status": "deleted",
    }))
}

// --- Feature 23: Consul KV API ---

/// Raft KV namespace for user keys, kept apart from internal state such as
/// `replica-override/*` so the KV API can neither read nor clobber it.
pub const USER_KV_PREFIX: &str = "user/";

fn kv_write_failed(e: crate::raft::RaftError) -> axum::response::Response {
    tracing::error!(error = %e, "KV write failed");
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(serde_json::json!({"error": "failed to persist KV write"})),
    )
        .into_response()
}

/// GET /v1/kv/:key — Read a key from the durable KV store.
/// Returns the value as a UTF-8 string. Non-UTF-8 bytes are replaced with U+FFFD.
async fn rest_kv_get(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> impl IntoResponse {
    match state
        .raft_state
        .kv_get(&format!("{USER_KV_PREFIX}{key}"))
        .await
    {
        Some(value) => {
            let value_str = String::from_utf8_lossy(&value).into_owned();
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!([{
                    "Key": key,
                    "Value": value_str,
                }])),
            )
        }
        None => (
            axum::http::StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({"error": "key not found"})),
        ),
    }
}

/// PUT /v1/kv/:key — Write a key to the durable KV store.
async fn rest_kv_put(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(key): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let command = crate::raft::state::Command::KvPut {
        key: format!("{USER_KV_PREFIX}{key}"),
        value: body.to_vec(),
    };
    match state.raft_state.apply_next(command).await {
        Ok(_) => axum::Json(serde_json::json!(true)).into_response(),
        Err(e) => kv_write_failed(e),
    }
}

/// DELETE /v1/kv/:key — Delete a key from the durable KV store.
async fn rest_kv_delete(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> axum::response::Response {
    let key = format!("{USER_KV_PREFIX}{key}");
    if state.raft_state.kv_get(&key).await.is_none() {
        return axum::Json(serde_json::json!(false)).into_response();
    }
    match state
        .raft_state
        .apply_next(crate::raft::state::Command::KvDelete { key })
        .await
    {
        Ok(_) => axum::Json(serde_json::json!(true)).into_response(),
        Err(e) => kv_write_failed(e),
    }
}

#[derive(serde::Deserialize)]
struct KvListQuery {
    prefix: Option<String>,
}

/// GET /v1/kv?prefix=... — List keys by prefix.
async fn rest_kv_list(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: axum::extract::Query<KvListQuery>,
) -> axum::Json<serde_json::Value> {
    let prefix = format!("{USER_KV_PREFIX}{}", query.prefix.as_deref().unwrap_or(""));
    let mut keys: Vec<String> = state
        .raft_state
        .kv_list_prefix(&prefix)
        .await
        .into_iter()
        .map(|(k, _)| k[USER_KV_PREFIX.len()..].to_string())
        .collect();
    keys.sort();
    axum::Json(serde_json::json!(keys))
}

// --- Feature 24: HPA Metrics API ---

/// GET /v1/metrics/services/:name — Current metrics for a service.
async fn rest_service_metrics(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> axum::Json<serde_json::Value> {
    let metrics = state.metrics.service_metrics(&name).await;
    axum::Json(serde_json::json!({
        "service": name,
        "metrics": metrics,
    }))
}

/// GET /v1/cloud/instances — List all tracked cloud-provisioned machine instances.
async fn rest_cloud_instances(
    axum::extract::State(state): axum::extract::State<HttpApiState>,
    query: ListQuery,
) -> axum::Json<serde_json::Value> {
    let instances = if let Some(tracker) = &state.instance_tracker {
        let all = tracker.all().await;
        let instances = all
            .values()
            .map(|i| {
                serde_json::json!({
                    "instance_id": i.cloud_instance_id,
                    "provider": i.provider,
                    "pool": i.pool,
                    "private_ip": i.private_ip,
                    "fleet_node_id": i.fleet_node_id,
                    "created_at": i.created_at,
                    "joined_at": i.joined_at,
                })
            })
            .collect();
        query.apply(instances, MAX_PAGE)
    } else {
        vec![]
    };

    axum::Json(serde_json::json!({
        "cloud_instances": instances,
        "count": instances.len(),
    }))
}

#[cfg(test)]
mod list_query_tests {
    use super::*;
    use serde_json::json;

    fn query(params: &[(&str, &str)]) -> ListQuery {
        ListQuery::parse(
            params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
        .unwrap()
    }

    fn services() -> Vec<serde_json::Value> {
        vec![
            json!({"name": "web", "healthy_count": 2, "instances": [
                {"instance_id": "web-0", "node_id": "n1"},
                {"instance_id": "web-1", "node_id": "n2"},
            ]}),
            json!({"name": "api", "healthy_count": 0, "instances": [
                {"instance_id": "api-0", "node_id": "n2"},
            ]}),
            json!({"name": "db", "healthy_count": 1, "instances": [], "labels": {"tier": "data"}}),
        ]
    }

    fn names(items: &[serde_json::Value]) -> Vec<&str> {
        items.iter().map(|i| i["name"].as_str().unwrap()).collect()
    }

    #[test]
    fn filters_match_strings_numbers_nested_fields_and_arrays() {
        let all = services();
        assert_eq!(
            names(&query(&[("name", "api")]).apply(all.clone(), 10)),
            ["api"]
        );
        assert_eq!(
            names(&query(&[("healthy_count", "0")]).apply(all.clone(), 10)),
            ["api"]
        );
        assert_eq!(
            names(&query(&[("instances.node_id", "n2")]).apply(all.clone(), 10)),
            ["web", "api"]
        );
        assert_eq!(
            names(&query(&[("labels.tier", "data")]).apply(all.clone(), 10)),
            ["db"]
        );
        // Every filter must match; unknown fields match nothing.
        assert_eq!(
            names(
                &query(&[("instances.node_id", "n2"), ("healthy_count", "2")])
                    .apply(all.clone(), 10)
            ),
            ["web"]
        );
        assert!(query(&[("nope", "x")]).apply(all.clone(), 10).is_empty());
        assert!(query(&[("name.inner", "web")]).apply(all, 10).is_empty());
    }

    #[test]
    fn windows_apply_to_the_matching_items() {
        let all = services();
        assert_eq!(
            names(&query(&[("limit", "1"), ("offset", "1")]).apply(all.clone(), 10)),
            ["api"]
        );
        assert_eq!(names(&query(&[]).apply(all.clone(), 2)), ["web", "api"]);
        assert_eq!(
            names(&query(&[("instances.node_id", "n2"), ("offset", "1")]).apply(all.clone(), 10)),
            ["api"]
        );
        assert!(query(&[("offset", "9")]).apply(all.clone(), 10).is_empty());
        // `limit` is capped.
        let many: Vec<_> = (0..1500)
            .map(|i| json!({ "name": i.to_string() }))
            .collect();
        assert_eq!(query(&[("limit", "5000")]).apply(many, 10).len(), MAX_PAGE);
    }

    #[test]
    fn fields_project_each_item() {
        let projected =
            query(&[("fields", "name, healthy_count"), ("name", "web")]).apply(services(), 10);
        assert_eq!(projected, [json!({"name": "web", "healthy_count": 2})]);
    }

    #[test]
    fn bad_windows_are_refused() {
        for (name, value) in [("limit", "-1"), ("offset", "x")] {
            let err = ListQuery::parse(vec![(name.into(), value.into())]).unwrap_err();
            assert!(err.contains(name), "{err}");
        }
    }
}
