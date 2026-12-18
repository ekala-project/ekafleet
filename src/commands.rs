use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::{
    DrainRequest, PlanRequest, RollbackRequest, ScaleRequest, SnapshotRequest, StatusRequest,
};
use ekafleet::{agent, server};

use std::path::PathBuf;

use super::OutputFormat;
use super::client_config;

/// The CLI's gRPC client type. A bearer token (when configured) is injected on
/// every request by an interceptor, so the inner service is the intercepted
/// channel rather than a bare [`tonic::transport::Channel`].
pub type FleetClient = FleetControlClient<
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, AuthInterceptor>,
>;

/// Metadata key used to scope every request to a namespace. The proto request
/// messages have no namespace field, so the CLI carries it out-of-band here;
/// this keeps namespace scoping additive and avoids touching 40+ messages.
pub const NAMESPACE_METADATA_KEY: &str = "x-ekafleet-namespace";

/// Injects the configured bearer token (`authorization`) and namespace
/// (`x-ekafleet-namespace`) into the metadata of every outgoing request. The
/// token is omitted when none is configured (e.g. dev mode); the namespace is
/// omitted when it is the default.
#[derive(Clone)]
pub struct AuthInterceptor {
    token: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
    namespace: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
}

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(token) = &self.token {
            req.metadata_mut().insert("authorization", token.clone());
        }
        if let Some(ns) = &self.namespace {
            req.metadata_mut()
                .insert(NAMESPACE_METADATA_KEY, ns.clone());
        }
        Ok(req)
    }
}

/// Connect to the control plane at `server` (as resolved in `main`: global
/// `--server`, `EKAFLEET_SERVER`, then the context), with the context's TLS
/// CA and bearer token.
pub async fn connect_server(server: &str) -> anyhow::Result<FleetClient> {
    connect_server_as(server, None).await
}

/// Like [`connect_server`], presenting a client certificate (e.g. a
/// workload's service SVID, `(cert, key)` PEM paths) over mTLS.
pub async fn connect_server_as(
    server: &str,
    identity: Option<(&std::path::Path, &std::path::Path)>,
) -> anyhow::Result<FleetClient> {
    let ctx = client_config::context();

    let servers = server;

    // `--server` may list several servers: the first that answers is asked
    // who leads, and the client connects there.
    let mut last = None;
    for server in servers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let mut client = match connect_one(ctx, server, identity).await {
            Ok(client) => client,
            Err(e) => {
                last = Some(e.context(format!("connect to {server}")));
                continue;
            }
        };
        // Servers without Raft, and callers without Read permission, get an
        // error here: use the server as given.
        let status = client
            .raft_status(ekafleet::proto::RaftStatusRequest {})
            .await
            .map(tonic::Response::into_inner);
        if let Ok(status) = status
            && status.leader_id != 0
            && status.leader_id != status.node_id
            && !status.leader_addr.is_empty()
        {
            match connect_one(ctx, &status.leader_addr, identity).await {
                Ok(leader) => return Ok(leader),
                Err(e) => {
                    last = Some(e.context(format!(
                        "connect to the leader {} (named by {server})",
                        status.leader_addr
                    )));
                    continue;
                }
            }
        }
        return Ok(client);
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no server address given")))
}

/// Connect to the single `server`.
async fn connect_one(
    ctx: &client_config::ClientContext,
    server: &str,
    identity: Option<(&std::path::Path, &std::path::Path)>,
) -> anyhow::Result<FleetClient> {
    let channel = if let Some(ca_path) = &ctx.ca_cert {
        let ca_pem = std::fs::read(ca_path)
            .map_err(|e| anyhow::anyhow!("failed to read CA cert {}: {e}", ca_path.display()))?;
        let ca_cert = tonic::transport::Certificate::from_pem(ca_pem);
        let mut tls = tonic::transport::ClientTlsConfig::new().ca_certificate(ca_cert);
        if let Some((cert, key)) = identity {
            let read = |path: &std::path::Path| {
                std::fs::read(path)
                    .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))
            };
            let key = zeroize::Zeroizing::new(read(key)?);
            tls = tls.identity(tonic::transport::Identity::from_pem(
                read(cert)?,
                key.as_slice(),
            ));
        }
        // When connecting by IP, the CA validates the chain but SNI/hostname
        // verification needs a name; use the server's canonical identity.
        if server.starts_with(|c: char| c.is_ascii_digit()) {
            tls = tls.domain_name("ekafleet");
        }
        tonic::transport::Endpoint::from_shared(format!("https://{server}"))?
            .tls_config(tls)?
            .connect()
            .await?
    } else if identity.is_some() {
        anyhow::bail!("a client certificate needs TLS; pass --ca-cert");
    } else {
        tonic::transport::Endpoint::from_shared(format!("http://{server}"))?
            .connect()
            .await?
    };

    let token = match &ctx.token {
        Some(t) => Some(
            format!("Bearer {t}")
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid auth token: {e}"))?,
        ),
        None => None,
    };

    // Only send the namespace marker when it differs from the default, so
    // default-namespace traffic is byte-for-byte unchanged.
    let namespace = if ctx.namespace == client_config::DEFAULT_NAMESPACE {
        None
    } else {
        Some(
            ctx.namespace
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid namespace: {e}"))?,
        )
    };

    Ok(FleetControlClient::with_interceptor(
        channel,
        AuthInterceptor { token, namespace },
    ))
}

/// Execute ssh, replacing the current process.
pub fn exec_ssh(target: &str) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    std::process::Command::new("ssh").arg(target).exec()
}

/// Generate a cryptographically random token (64 hex chars = 256 bits).
pub fn generate_token() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("system RNG failure");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `name`, or the short system hostname, checked as a node identity name.
pub fn node_name_or_hostname(name: Option<String>) -> anyhow::Result<String> {
    let name = match name {
        Some(name) => name,
        None => agent::system_hostname()?,
    };
    ekafleet::ca::validate_identity_name(&name)
        .map_err(|e| anyhow::anyhow!("invalid node name: {e} (set --node-name)"))?;
    Ok(name)
}

pub async fn cmd_dev(
    data_dir: PathBuf,
    http_listen: String,
    listen: String,
    embedded_agent: Option<server::EmbeddedAgentConfig>,
) -> anyhow::Result<()> {
    tracing::info!(
        data_dir = %data_dir.display(),
        grpc = %listen,
        http = %http_listen,
        "Starting ekafleet in dev mode (bearer tokens accepted, no WireGuard)"
    );

    let dev_token = "dev-token";
    tracing::info!(token = dev_token, "Dev mode token (use for API access)");

    let config = server::ServerConfig {
        data_dir,
        node_id: server::DEFAULT_NODE_ID,
        peers: Default::default(),
        grpc_listen: listen,
        raft_addr: None,
        http_listen,
        token: dev_token.to_string(),
        domain: "dev.local".to_string(),
        ca_socket: None,
        allow_bearer_agents: true,
        embedded_agent,
        federation_listen: None,
        node_eviction_timeout: server::DEFAULT_NODE_EVICTION_TIMEOUT,
        // A local playground: plain HTTP on the dev token.
        http_tls: server::http_tls::HttpTls::Off,
        flake_webhook_secret_file: None,
    };

    server::run(config).await?;
    Ok(())
}

pub async fn cmd_proxy(config: ekafleet::proxy::standalone::ProxyConfig) -> anyhow::Result<()> {
    ekafleet::proxy::standalone::run_standalone(config).await
}

pub async fn cmd_ca_signer(
    data_dir: PathBuf,
    domain: String,
    socket: PathBuf,
) -> anyhow::Result<()> {
    ekafleet::ca::signer::serve(ekafleet::ca::signer::CaSignerConfig {
        data_dir,
        domain,
        socket_path: socket,
    })
    .await
}

pub async fn cmd_server(config: server::ServerConfig) -> anyhow::Result<()> {
    server::run(config).await
}

/// Read a secret given inline or as a file (trailing whitespace dropped).
/// An empty result is treated as absent.
pub fn secret_arg(
    value: Option<String>,
    file: Option<PathBuf>,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    read_secret(value, file, false)
}

/// Like [`secret_arg`], but a missing file is treated as absent: a join
/// token file is commonly removed once the node has joined.
pub fn join_token_arg(
    value: Option<String>,
    file: Option<PathBuf>,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    read_secret(value, file, true)
}

fn read_secret(
    value: Option<String>,
    file: Option<PathBuf>,
    missing_ok: bool,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    let secret = match (value, file) {
        (Some(value), _) => zeroize::Zeroizing::new(value),
        (None, Some(path)) => {
            let raw = match std::fs::read_to_string(&path) {
                Ok(raw) => zeroize::Zeroizing::new(raw),
                Err(e) if missing_ok && e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!(path = %path.display(), "Secret file absent");
                    return Ok(None);
                }
                Err(e) => anyhow::bail!("read {}: {e}", path.display()),
            };
            zeroize::Zeroizing::new(raw.trim_end().to_string())
        }
        (None, None) => return Ok(None),
    };
    Ok((!secret.is_empty()).then_some(secret))
}

pub struct AgentArgs {
    pub join: String,
    pub token: Option<zeroize::Zeroizing<String>>,
    pub join_token: Option<zeroize::Zeroizing<String>>,
    pub node_name: Option<String>,
    pub data_dir: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub host_key_file: PathBuf,
    pub mesh: ekafleet::mesh::peers::MeshSettings,
    pub dns: ekafleet::dns::agent::DnsSettings,
}

/// Agent DNS settings from `--dns-listen`, `--dns-upstream` (comma-separated
/// `ip` or `ip:port`) and `--no-dns`.
pub fn dns_settings(
    listen: std::net::SocketAddr,
    upstream: Option<String>,
    disabled: bool,
) -> anyhow::Result<ekafleet::dns::agent::DnsSettings> {
    if disabled {
        return Ok(ekafleet::dns::agent::DnsSettings::disabled());
    }
    let upstream = upstream
        .iter()
        .flat_map(|list| list.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .or_else(|_| s.parse::<std::net::IpAddr>().map(|ip| (ip, 53).into()))
                .map_err(|_| anyhow::anyhow!("invalid DNS upstream '{s}'"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(ekafleet::dns::agent::DnsSettings {
        listen: Some(listen),
        upstream,
    })
}

pub async fn cmd_agent(args: AgentArgs) -> anyhow::Result<()> {
    let ca_cert_pem = match &args.ca_cert {
        Some(path) => Some(std::fs::read_to_string(path)?),
        None => None,
    };
    let node_name = node_name_or_hostname(args.node_name)?;

    let config = agent::AgentConfig {
        server_addr: args.join,
        token: args.token,
        join_token: args.join_token,
        node_name,
        data_dir: args.data_dir,
        ca_cert_pem,
        host_key_file: args.host_key_file,
        mesh: args.mesh,
        dns: args.dns,
    };

    agent::run(config).await?;
    Ok(())
}

/// Turn a local flake path into an absolute one so the server (which
/// evaluates the flake) does not resolve it against its own working
/// directory. Other references (`github:…`, `git+https://…`) pass through.
pub fn resolve_flake_ref(flake_ref: &str) -> String {
    let (flake, attr) = match flake_ref.split_once('#') {
        Some((flake, attr)) => (flake, Some(attr)),
        None => (flake_ref, None),
    };
    let is_path = !flake.contains(':') || flake.starts_with("path:");
    let local = flake.strip_prefix("path:").unwrap_or(flake);
    let flake = match std::fs::canonicalize(local) {
        Ok(abs) if is_path => abs.display().to_string(),
        _ => flake.to_string(),
    };
    match attr {
        Some(attr) => format!("{flake}#{attr}"),
        None => flake,
    }
}

pub async fn cmd_plan(flake: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let plan = client
        .plan(PlanRequest {
            flake_ref: resolve_flake_ref(&flake),
        })
        .await?
        .into_inner();
    print_plan(&plan);
    Ok(())
}

fn print_plan(plan: &ekafleet::proto::PlanResponse) {
    for warning in &plan.warnings {
        eprintln!("warning: {warning}");
    }
    if !plan.has_changes {
        println!("No changes detected.");
    } else {
        println!("Planned operations:");
        for op in &plan.operations {
            println!(
                "  {:?} {} on {} — {}",
                ekafleet::proto::OperationType::try_from(op.operation_type)
                    .unwrap_or(ekafleet::proto::OperationType::Create),
                op.service_name,
                op.target_node,
                op.description
            );
        }
    }
}

pub async fn cmd_apply(
    flake: String,
    auto_approve: bool,
    follow: bool,
    watch_flake: Option<String>,
    server: String,
) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    let flake_ref = resolve_flake_ref(&flake);
    let watch_interval_secs = match watch_flake {
        Some(interval) => watch_interval(&interval)?.as_secs(),
        None => 0,
    };
    let mut client = connect_server(&server).await?;

    if !auto_approve {
        let plan = client
            .plan(PlanRequest {
                flake_ref: flake_ref.clone(),
            })
            .await?
            .into_inner();
        print_plan(&plan);
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("Refusing to apply without confirmation; pass --auto-approve");
        }
        eprint!("Apply {flake_ref}? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("Apply cancelled.");
            return Ok(());
        }
    }

    let mut stream = client
        .apply(ekafleet::proto::ApplyRequest {
            flake_ref: flake_ref.clone(),
            follow,
            watch_interval_secs,
        })
        .await?
        .into_inner();

    let mut failed = false;
    while let Some(event) = stream.message().await? {
        let status = ekafleet::proto::ApplyStatus::try_from(event.status)
            .unwrap_or(ekafleet::proto::ApplyStatus::ApplyPending);
        failed = status == ekafleet::proto::ApplyStatus::ApplyFailed;
        let label = match status {
            ekafleet::proto::ApplyStatus::ApplyFailed => "failed",
            ekafleet::proto::ApplyStatus::ApplySucceeded => "done",
            _ => "...",
        };
        println!("[{label}] {}", event.message);
    }
    if failed {
        anyhow::bail!("Apply failed");
    }
    if watch_interval_secs > 0 {
        println!(
            "Watching {flake_ref}: the server checks it every {} and applies each new revision.",
            describe_secs(watch_interval_secs)
        );
    }
    Ok(())
}

/// `--watch-flake` interval, checked here so a bad value fails before
/// connecting.
fn watch_interval(text: &str) -> anyhow::Result<std::time::Duration> {
    let interval = parse_duration(text)?;
    let (min, max) = (
        ekafleet::server::flake_watch::MIN_INTERVAL,
        ekafleet::server::flake_watch::MAX_INTERVAL,
    );
    if !(min..=max).contains(&interval) {
        anyhow::bail!(
            "--watch-flake interval must be between {} and {}",
            describe_secs(min.as_secs()),
            describe_secs(max.as_secs())
        );
    }
    Ok(interval)
}

/// `90` → "1m30s", `3600` → "1h".
fn describe_secs(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let mut out = String::new();
    for (n, unit) in [(h, "h"), (m, "m"), (s, "s")] {
        if n > 0 {
            out.push_str(&format!("{n}{unit}"));
        }
    }
    if out.is_empty() { "0s".into() } else { out }
}

pub async fn cmd_flake_watch_show(server: String, output: &OutputFormat) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let watch = client
        .get_flake_watch(ekafleet::proto::GetFlakeWatchRequest {})
        .await?
        .into_inner();
    if matches!(output, OutputFormat::Json) {
        let json = if watch.watching {
            serde_json::json!({
                "watching": true,
                "flakeRef": watch.flake_ref,
                "intervalSecs": watch.interval_secs,
                "setBy": watch.set_by,
                "setAt": watch.set_at,
                "checkedAt": (watch.checked_at > 0).then_some(watch.checked_at),
                "lockedRef": (!watch.locked_ref.is_empty()).then_some(&watch.locked_ref),
                "error": (!watch.error.is_empty()).then_some(&watch.error),
            })
        } else {
            serde_json::json!({ "watching": false })
        };
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    if !watch.watching {
        println!("No flake is being watched (start one with `ekafleet apply --watch-flake`).");
        return Ok(());
    }
    println!("Flake:     {}", watch.flake_ref);
    println!("Interval:  {}", describe_secs(watch.interval_secs));
    println!("Started:   {} by {}", ago(watch.set_at), watch.set_by);
    if watch.checked_at == 0 {
        println!("Checked:   not yet by this leader");
    } else {
        println!("Checked:   {}", ago(watch.checked_at));
        if !watch.locked_ref.is_empty() {
            println!("Locked:    {}", watch.locked_ref);
        }
    }
    if !watch.error.is_empty() {
        println!("Error:     {}", watch.error);
    }
    Ok(())
}

pub async fn cmd_flake_watch_stop(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let stopped = client
        .stop_flake_watch(ekafleet::proto::StopFlakeWatchRequest {})
        .await?
        .into_inner()
        .stopped;
    println!(
        "{}",
        if stopped {
            "Stopped watching the flake; the current revision stays applied."
        } else {
            "No flake was being watched."
        }
    );
    Ok(())
}

pub async fn cmd_flake_watch_check(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    client
        .check_flake_watch(ekafleet::proto::CheckFlakeWatchRequest {})
        .await?;
    println!("The leader is checking the watched flake (see `ekafleet flake-watch show`).");
    Ok(())
}

pub async fn cmd_status(server: String, output: &OutputFormat) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.status(StatusRequest {}).await?;
    let status = resp.into_inner();
    let job_runs = client
        .list_job_runs(ekafleet::proto::ListJobRunsRequest {
            service_name: String::new(),
            limit: 1000,
        })
        .await?
        .into_inner()
        .runs;
    let jobs = job_summaries(&job_runs);

    if matches!(output, OutputFormat::Json) {
        let json = serde_json::json!({
            "fleet_name": status.fleet_name,
            "nodes": status.nodes.iter().map(|n| serde_json::json!({
                "node_id": n.node_id,
                "address": n.address,
                "healthy": n.healthy,
                "pool": n.pool,
                "last_heartbeat": n.last_heartbeat,
            })).collect::<Vec<_>>(),
            "services": status.services.iter().map(|s| serde_json::json!({
                "name": s.name,
                "healthy_count": s.healthy_count,
                "instances": s.instances.len(),
            })).collect::<Vec<_>>(),
            "jobs": jobs.iter().map(|(job, latest, active)| serde_json::json!({
                "name": job,
                "active_runs": active,
                "latest_run": job_run_json(latest),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }

    println!("Fleet: {}", status.fleet_name);
    println!();
    println!("Nodes ({}):", status.nodes.len());
    for node in &status.nodes {
        let health = if node.healthy { "healthy" } else { "unhealthy" };
        let pool_label = if node.pool.is_empty() {
            String::new()
        } else {
            format!(" [{}]", node.pool)
        };
        println!(
            "  {}{} ({}) — {} — last heartbeat {}s ago",
            node.node_id, pool_label, node.address, health, node.last_heartbeat
        );
        if let Some(res) = &node.available_resources {
            println!(
                "    resources: {}m CPU, {}MB mem, {}MB disk",
                res.cpu_millicores, res.memory_mb, res.disk_mb
            );
        }
    }
    if !status.pools.is_empty() {
        println!();
        println!("Pools ({}):", status.pools.len());
        for pool in &status.pools {
            let sched = pool.total_schedulable.as_ref();
            let alloc = pool.total_allocated.as_ref();
            let sched_cpu = sched.map(|r| r.cpu_millicores).unwrap_or(0);
            let sched_mem = sched.map(|r| r.memory_mb).unwrap_or(0);
            let alloc_cpu = alloc.map(|r| r.cpu_millicores).unwrap_or(0);
            let alloc_mem = alloc.map(|r| r.memory_mb).unwrap_or(0);
            println!(
                "  {} — {} machines — {}m/{}m CPU, {}MB/{}MB mem",
                pool.name, pool.machine_count, alloc_cpu, sched_cpu, alloc_mem, sched_mem
            );
        }
    }
    println!();
    println!("Services ({}):", status.services.len());
    for svc in &status.services {
        println!(
            "  {} — {}/{} healthy — {} instances",
            svc.name,
            svc.healthy_count,
            svc.instances.len(),
            svc.instances.len()
        );
    }
    if !jobs.is_empty() {
        println!();
        println!("Jobs ({}):", jobs.len());
        for (job, latest, active) in &jobs {
            println!(
                "  {job} — {active} unfinished — latest {} ({}, {})",
                job_run_line(latest),
                latest.trigger,
                ago(latest.created_at)
            );
        }
    }
    Ok(())
}

pub async fn cmd_drift(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.status(StatusRequest {}).await?;
    let status = resp.into_inner();

    let mut drifted = false;
    for node in &status.nodes {
        if !node.healthy {
            println!("DRIFT: node {} is unhealthy", node.node_id);
            drifted = true;
        }
    }
    for svc in &status.services {
        let unhealthy = svc.instances.len() as u32 - svc.healthy_count;
        if unhealthy > 0 {
            println!(
                "DRIFT: service {} has {} unhealthy instances",
                svc.name, unhealthy
            );
            drifted = true;
        }
    }
    if !drifted {
        println!("No drift detected.");
    }
    Ok(())
}

pub async fn cmd_rollback(to: Option<u64>, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let result = client
        .rollback(RollbackRequest {
            to_revision: to.unwrap_or(0),
        })
        .await?
        .into_inner();
    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("Rollback failed: {}", result.message);
    }
    Ok(())
}

pub async fn cmd_history(server: String, output: &OutputFormat) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let revisions = client
        .list_config_revisions(ekafleet::proto::ListConfigRevisionsRequest {})
        .await?
        .into_inner()
        .revisions;
    if matches!(output, OutputFormat::Json) {
        let json: Vec<_> = revisions
            .iter()
            .map(|r| {
                serde_json::json!({
                    "revision": r.revision,
                    "flakeRef": r.flake_ref,
                    "appliedAt": r.applied_at,
                    "appliedBy": r.applied_by,
                    "rollbackOf": (r.rollback_of > 0).then_some(r.rollback_of),
                    "current": r.current,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    if revisions.is_empty() {
        println!("No configuration has been applied yet.");
        return Ok(());
    }
    println!(
        "{:<4} {:>8}  {:<20} {:<12} FLAKE",
        "", "REVISION", "APPLIED", "BY"
    );
    for r in revisions.iter().rev() {
        let note = if r.rollback_of > 0 {
            format!(" (rollback of {})", r.rollback_of)
        } else {
            String::new()
        };
        println!(
            "{:<4} {:>8}  {:<20} {:<12} {}{note}",
            if r.current { "*" } else { "" },
            r.revision,
            ago(r.applied_at),
            r.applied_by,
            r.flake_ref,
        );
    }
    Ok(())
}

/// "5m ago"-style rendering of a Unix timestamp.
fn ago(epoch: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let secs = now.saturating_sub(epoch);
    match secs {
        0..60 => format!("{secs}s ago"),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

pub async fn cmd_capacity(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.status(StatusRequest {}).await?;
    let status = resp.into_inner();

    println!("Cluster capacity:");
    let mut total_cpu = 0u64;
    let mut total_mem = 0u64;
    let mut total_disk = 0u64;
    for node in &status.nodes {
        if let Some(res) = &node.available_resources {
            total_cpu += res.cpu_millicores;
            total_mem += res.memory_mb;
            total_disk += res.disk_mb;
        }
    }
    println!("  Nodes: {}", status.nodes.len());
    println!("  Available CPU: {}m", total_cpu);
    println!("  Available memory: {}MB", total_mem);
    println!("  Available disk: {}MB", total_disk);

    if !status.pools.is_empty() {
        println!();
        println!("By pool:");
        for pool in &status.pools {
            let sched = pool.total_schedulable.as_ref();
            let alloc = pool.total_allocated.as_ref();
            let sched_cpu = sched.map(|r| r.cpu_millicores).unwrap_or(0);
            let sched_mem = sched.map(|r| r.memory_mb).unwrap_or(0);
            let alloc_cpu = alloc.map(|r| r.cpu_millicores).unwrap_or(0);
            let alloc_mem = alloc.map(|r| r.memory_mb).unwrap_or(0);
            println!(
                "  {} — {} machines — {}m/{}m CPU used, {}MB/{}MB mem used",
                pool.name, pool.machine_count, alloc_cpu, sched_cpu, alloc_mem, sched_mem
            );
        }
    }
    Ok(())
}

pub async fn cmd_services(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.status(StatusRequest {}).await?;
    let status = resp.into_inner();
    let job_runs = client
        .list_job_runs(ekafleet::proto::ListJobRunsRequest {
            service_name: String::new(),
            limit: 1000,
        })
        .await?
        .into_inner()
        .runs;
    let active: Vec<_> = job_runs.iter().filter(|r| !job_run_final(r)).collect();

    if status.services.is_empty() && active.is_empty() {
        println!("No services deployed.");
    } else {
        for svc in &status.services {
            println!("{}:", svc.name);
            for inst in &svc.instances {
                let state = ekafleet::proto::ServiceState::try_from(inst.state)
                    .unwrap_or(ekafleet::proto::ServiceState::Unknown);
                let health = ekafleet::proto::HealthStatus::try_from(inst.health)
                    .unwrap_or(ekafleet::proto::HealthStatus::HealthUnknown);
                println!(
                    "  {} on {} — {:?} / {:?}",
                    inst.instance_id, inst.node_id, state, health
                );
            }
        }
        let mut jobs: Vec<&str> = active.iter().map(|r| r.service_name.as_str()).collect();
        jobs.sort_unstable();
        jobs.dedup();
        for job in jobs {
            println!("{job} (job):");
            for run in active.iter().filter(|r| r.service_name == job) {
                println!("  {}", job_run_line(run));
            }
        }
    }
    Ok(())
}

pub async fn cmd_drain(machine: String, server: String, deadline: u64) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .drain(DrainRequest {
            machine: machine.clone(),
            deadline_seconds: deadline,
        })
        .await?;
    let result = resp.into_inner();

    if result.success {
        if result.rescheduled_services.is_empty() {
            println!("No services running on {machine}.");
        } else {
            println!("Drained {machine} — rescheduled services:");
            for svc in &result.rescheduled_services {
                println!("  {svc}");
            }
        }
    } else {
        anyhow::bail!("Drain failed");
    }
    Ok(())
}

pub async fn cmd_scale(service: String, count: u32, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .scale(ScaleRequest {
            service_name: service.clone(),
            desired_count: count,
        })
        .await?;
    let result = resp.into_inner();

    if result.success {
        println!("Service: {service}");
        println!("  Previous instances: {}", result.previous_count);
        println!("  New instances: {}", result.new_count);
        if result.previous_count == result.new_count {
            println!("  Already at desired count.");
        }
    } else {
        anyhow::bail!("Scale failed");
    }
    Ok(())
}

pub async fn cmd_rebalance(
    apply: bool,
    max_moves: u32,
    services: Vec<String>,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let result = client
        .rebalance(ekafleet::proto::RebalanceRequest {
            apply,
            max_moves,
            services,
        })
        .await?
        .into_inner();

    let line = |m: &ekafleet::proto::RebalanceMove| {
        format!(
            "  {} ({}): {} -> {}",
            m.service_name, m.instance_id, m.from_node, m.to_node
        )
    };
    if !result.pending.is_empty() {
        println!("In progress:");
        for m in &result.pending {
            println!("{}", line(m));
        }
    }
    if result.moves.is_empty() {
        println!("Nothing to move.");
    } else {
        println!(
            "{}",
            if result.applied {
                "Moving:"
            } else {
                "Would move:"
            }
        );
        for m in &result.moves {
            println!("{}", line(m));
        }
    }
    if !result.skipped.is_empty() {
        println!("Not moved:");
        for s in &result.skipped {
            println!("  {}: {}", s.service_name, s.reason);
        }
    }
    if !result.moves.is_empty() && !result.applied {
        println!("Run with --apply to make these moves.");
    }
    Ok(())
}

/// Parse a duration like `90`, `30s`, `15m`, `1h` or `7d`.
pub fn parse_duration(text: &str) -> anyhow::Result<std::time::Duration> {
    let text = text.trim();
    let (digits, unit) = text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let n: u64 = digits
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration '{text}' (e.g. 30m, 1h, 7d)"))?;
    let scale = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => anyhow::bail!("invalid duration unit in '{text}' (use s, m, h or d)"),
    };
    n.checked_mul(scale)
        .map(std::time::Duration::from_secs)
        .ok_or_else(|| anyhow::anyhow!("duration '{text}' is too large"))
}

pub async fn cmd_token_create(
    type_str: String,
    node: Option<String>,
    ttl: Option<String>,
    host_key: Option<String>,
    server: String,
) -> anyhow::Result<()> {
    if type_str != "agent" {
        if node.is_some() || ttl.is_some() || host_key.is_some() {
            anyhow::bail!("--node, --ttl and --host-key only apply to --type agent");
        }
        println!("{}", generate_token());
        return Ok(());
    }
    let node_name = node.ok_or_else(|| anyhow::anyhow!("--type agent requires --node <name>"))?;
    let ttl_secs = match ttl {
        Some(ttl) => parse_duration(&ttl)?.as_secs(),
        None => 0,
    };
    let host_key = host_key.map(|k| host_key_arg(&k)).transpose()?;
    let mut client = connect_server(&server).await?;
    let resp = client
        .create_join_token(ekafleet::proto::CreateJoinTokenRequest {
            node_name: node_name.clone(),
            ttl_secs,
            host_key: host_key
                .as_ref()
                .map(|k| k.to_openssh())
                .unwrap_or_default(),
        })
        .await?
        .into_inner();
    tracing::info!(
        node = %node_name,
        expires_at = resp.expires_at,
        host_key = ?host_key.map(|k| k.fingerprint()),
        "Join token created"
    );
    println!("{}", resp.token);
    Ok(())
}

/// `--host-key`: an `ssh-ed25519` public key, inline (`ssh-ed25519 AAAA...`,
/// or an `ssh-keyscan` line), or the path of a file holding one.
fn host_key_arg(arg: &str) -> anyhow::Result<ekafleet::attestation::host_key::HostPublicKey> {
    use ekafleet::attestation::host_key::HostPublicKey;
    // A key always has a space between its type and body; a path need not.
    if arg.trim().contains(char::is_whitespace) {
        return HostPublicKey::parse(arg).map_err(|e| anyhow::anyhow!("--host-key: {e}"));
    }
    let contents =
        std::fs::read_to_string(arg).map_err(|e| anyhow::anyhow!("--host-key: read {arg}: {e}"))?;
    HostPublicKey::parse(&contents).map_err(|e| anyhow::anyhow!("--host-key {arg}: {e}"))
}

pub async fn cmd_logs(
    service: String,
    follow: bool,
    tail: u32,
    node: Option<String>,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let mut stream = client
        .logs(ekafleet::proto::LogsRequest {
            service_name: service.clone(),
            lines: tail,
            follow,
            node_id: node.unwrap_or_default(),
        })
        .await?
        .into_inner();

    while let Some(chunk) = stream.message().await? {
        let text = String::from_utf8_lossy(&chunk.data);
        if !chunk.node_id.is_empty() {
            for line in text.lines() {
                println!("[{}] {}", chunk.node_id, line);
            }
        } else {
            print!("{text}");
        }
    }
    Ok(())
}

pub async fn cmd_ssh(machine: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.status(StatusRequest {}).await?;
    let status = resp.into_inner();

    let node = status.nodes.iter().find(|n| n.node_id == machine);
    match node {
        Some(n) => {
            let addr = &n.address;
            tracing::info!(machine = %machine, address = %addr, "Connecting via SSH");
            let ssh_target = if addr.contains(':') {
                addr.split(':').next().unwrap_or(addr).to_string()
            } else {
                addr.to_string()
            };

            let err = exec_ssh(&ssh_target);
            anyhow::bail!("ssh exec failed: {err}");
        }
        None => {
            anyhow::bail!("Machine '{machine}' not found in fleet");
        }
    }
}

/// Parse `KEY=VALUE` dispatch parameters; a malformed or repeated one is
/// an error rather than silently dropped.
fn dispatch_params(params: &[String]) -> anyhow::Result<std::collections::HashMap<String, String>> {
    let mut map = std::collections::HashMap::new();
    for param in params {
        let Some((key, value)) = param.split_once('=') else {
            anyhow::bail!("parameter '{param}' is not KEY=VALUE");
        };
        if key.is_empty() {
            anyhow::bail!("parameter '{param}' has no name");
        }
        if map.insert(key.to_string(), value.to_string()).is_some() {
            anyhow::bail!("parameter '{key}' is given twice");
        }
    }
    Ok(map)
}

/// Dispatch a parameterized job; with `follow`, wait for its runs to
/// finish and fail unless all succeeded.
pub async fn cmd_job_dispatch(
    service: String,
    params: Vec<String>,
    payload_file: Option<PathBuf>,
    follow: bool,
    server: String,
    output: &OutputFormat,
) -> anyhow::Result<()> {
    let params = dispatch_params(&params)?;
    let payload = match &payload_file {
        Some(path) => std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?,
        None => Vec::new(),
    };
    let mut client = connect_server(&server).await?;
    let result = client
        .dispatch(ekafleet::proto::DispatchRequest {
            service_name: service.clone(),
            params,
            payload,
        })
        .await
        .map_err(|e| anyhow::anyhow!("dispatch failed: {}", e.message()))?
        .into_inner();
    if !result.success {
        anyhow::bail!("dispatch failed: {}", result.message);
    }
    if follow {
        if matches!(output, OutputFormat::Text) {
            println!(
                "Dispatched {service} as {} ({} run(s))",
                result.instance_id,
                result.runs.len()
            );
        }
        return follow_job_runs(&mut client, &result.instance_id, result.runs, output).await;
    }
    match output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "instance_id": result.instance_id,
                "runs": result.runs.iter().map(job_run_json).collect::<Vec<_>>(),
            }))?
        ),
        OutputFormat::Text => {
            println!(
                "Dispatched {service} as {} ({} run(s))",
                result.instance_id,
                result.runs.len()
            );
            for run in &result.runs {
                println!("  {}", job_run_line(run));
            }
            println!(
                "Follow it with `ekafleet job status {} --follow`",
                result.instance_id
            );
        }
    }
    Ok(())
}

/// List job runs, newest first.
pub async fn cmd_job_list(
    service: Option<String>,
    limit: u32,
    server: String,
    output: &OutputFormat,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let runs = client
        .list_job_runs(ekafleet::proto::ListJobRunsRequest {
            service_name: service.unwrap_or_default(),
            limit,
        })
        .await?
        .into_inner()
        .runs;
    if matches!(output, OutputFormat::Json) {
        let runs: Vec<_> = runs.iter().map(job_run_json).collect();
        println!("{}", serde_json::to_string_pretty(&runs)?);
        return Ok(());
    }
    if runs.is_empty() {
        println!("No job runs.");
        return Ok(());
    }
    println!(
        "{:<16}  {:<20}  {:<9}  {:<10}  {:<16}  {:>8}  {:>4}  CREATED",
        "RUN", "JOB", "TRIGGER", "STATE", "NODE", "ATTEMPTS", "EXIT"
    );
    for run in &runs {
        println!(
            "{:<16}  {:<20}  {:<9}  {:<10}  {:<16}  {:>8}  {:>4}  {}",
            run.id,
            run.service_name,
            run.trigger,
            run.state,
            if run.node_id.is_empty() {
                "-"
            } else {
                &run.node_id
            },
            run.attempts,
            run.exit_code.map_or("-".to_string(), |c| c.to_string()),
            ago(run.created_at),
        );
    }
    Ok(())
}

/// Show a job run, or every run of a dispatch; with `follow`, wait until
/// they finish and fail unless all succeeded.
pub async fn cmd_job_status(
    id: String,
    follow: bool,
    server: String,
    output: &OutputFormat,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let runs = client
        .get_job_runs(ekafleet::proto::GetJobRunsRequest { id: id.clone() })
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.message()))?
        .into_inner()
        .runs;
    if follow {
        return follow_job_runs(&mut client, &id, runs, output).await;
    }
    match output {
        OutputFormat::Json => {
            let runs: Vec<_> = runs.iter().map(job_run_json).collect();
            println!("{}", serde_json::to_string_pretty(&runs)?);
        }
        OutputFormat::Text => {
            for run in &runs {
                print_job_run(run);
            }
        }
    }
    Ok(())
}

fn job_run_final(run: &ekafleet::proto::JobRun) -> bool {
    matches!(run.state.as_str(), "succeeded" | "failed" | "cancelled")
}

/// Poll the runs `id` names until all have finished, printing each change
/// of state. Fails unless every run succeeded.
async fn follow_job_runs(
    client: &mut FleetClient,
    id: &str,
    mut runs: Vec<ekafleet::proto::JobRun>,
    output: &OutputFormat,
) -> anyhow::Result<()> {
    let text = matches!(output, OutputFormat::Text);
    let mut seen: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    loop {
        for run in &runs {
            let now = (run.state.clone(), run.node_id.clone());
            if seen.get(&run.id) != Some(&now) {
                if text {
                    println!("  {}", job_run_line(run));
                }
                seen.insert(run.id.clone(), now);
            }
        }
        if runs.iter().all(job_run_final) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        runs = client
            .get_job_runs(ekafleet::proto::GetJobRunsRequest { id: id.to_string() })
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?
            .into_inner()
            .runs;
    }
    let failed = runs.iter().filter(|r| r.state != "succeeded").count();
    match output {
        OutputFormat::Json => {
            let runs: Vec<_> = runs.iter().map(job_run_json).collect();
            println!("{}", serde_json::to_string_pretty(&runs)?);
        }
        OutputFormat::Text => {
            for run in &runs {
                print_job_run(run);
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} of {} run(s) did not succeed", runs.len());
    }
    Ok(())
}

/// One line about a run: id, node and state.
fn job_run_line(run: &ekafleet::proto::JobRun) -> String {
    let node = if run.node_id.is_empty() {
        "waiting for a node".to_string()
    } else {
        format!("on {}", run.node_id)
    };
    let mut line = format!("run {} {node}: {}", run.id, run.state);
    if let Some(code) = run.exit_code {
        line.push_str(&format!(" (exit status {code})"));
    }
    line
}

fn print_job_run(run: &ekafleet::proto::JobRun) {
    println!("Run {} of {}", run.id, run.service_name);
    let trigger = match run.trigger.as_str() {
        "dispatch" => format!("dispatch {} by {}", run.dispatch_id, run.dispatched_by),
        "periodic" => format!("periodic (tick {})", run.tick),
        _ => format!("apply (revision {})", run.revision),
    };
    println!("  trigger:  {trigger}");
    println!(
        "  node:     {}",
        if run.node_id.is_empty() {
            "(waiting for a node)"
        } else {
            &run.node_id
        }
    );
    println!("  state:    {}", run.state);
    println!("  created:  {}", ago(run.created_at));
    if run.started_at > 0 {
        println!("  started:  {}", ago(run.started_at));
    }
    if run.finished_at > 0 {
        println!("  finished: {}", ago(run.finished_at));
    }
    println!("  attempts: {}", run.attempts);
    if let Some(code) = run.exit_code {
        println!("  exit:     {code}");
    }
    if !run.params.is_empty() {
        let mut params: Vec<_> = run.params.iter().collect();
        params.sort();
        for (key, value) in params {
            println!("  param:    {key}={value}");
        }
    }
    if !run.message.is_empty() {
        println!("  message:  {}", run.message);
    }
}

fn job_run_json(run: &ekafleet::proto::JobRun) -> serde_json::Value {
    serde_json::json!({
        "id": run.id,
        "service": run.service_name,
        "namespace": run.namespace,
        "trigger": run.trigger,
        "dispatch_id": run.dispatch_id,
        "dispatched_by": run.dispatched_by,
        "tick": run.tick,
        "node": run.node_id,
        "state": run.state,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "exit_code": run.exit_code,
        "attempts": run.attempts,
        "message": run.message,
        "revision": run.revision,
        "params": run.params,
    })
}

/// The latest run of each job, with how many are unfinished.
fn job_summaries(runs: &[ekafleet::proto::JobRun]) -> Vec<(&str, &ekafleet::proto::JobRun, usize)> {
    let mut by_job: std::collections::BTreeMap<&str, (&ekafleet::proto::JobRun, usize)> =
        std::collections::BTreeMap::new();
    // Newest first: the first run seen of a job is its latest.
    for run in runs {
        let active = usize::from(!job_run_final(run));
        by_job
            .entry(run.service_name.as_str())
            .and_modify(|(_, n)| *n += active)
            .or_insert((run, active));
    }
    by_job
        .into_iter()
        .map(|(job, (latest, active))| (job, latest, active))
        .collect()
}

pub fn cmd_completions(shell: clap_complete::Shell) {
    use clap::CommandFactory;
    let mut cmd = super::Cli::command();
    clap_complete::generate(shell, &mut cmd, "ekafleet", &mut std::io::stdout());
}

/// Print version and build information, honoring the output format.
pub fn cmd_version(output: &OutputFormat) {
    let name = env!("CARGO_PKG_NAME");
    let version = env!("CARGO_PKG_VERSION");
    match output {
        OutputFormat::Json => {
            let v = serde_json::json!({
                "name": name,
                "version": version,
            });
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        OutputFormat::Text => {
            println!("{name} {version}");
        }
    }
}

/// Print the effective connection context (server, namespace, whether a token
/// and TLS CA are configured). The token value itself is never printed.
pub fn cmd_context_show(output: &OutputFormat) {
    let ctx = client_config::context();
    match output {
        OutputFormat::Json => {
            let v = serde_json::json!({
                "server": ctx.server,
                "namespace": ctx.namespace,
                "tokenConfigured": ctx.token.is_some(),
                "caCert": ctx.ca_cert.as_ref().map(|p| p.display().to_string()),
                "configPath": client_config::config_path().map(|p| p.display().to_string()),
            });
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        OutputFormat::Text => {
            println!("server:     {}", ctx.server);
            println!("namespace:  {}", ctx.namespace);
            println!(
                "token:      {}",
                if ctx.token.is_some() {
                    "<configured>"
                } else {
                    "<none>"
                }
            );
            println!(
                "ca-cert:    {}",
                ctx.ca_cert
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<none>".to_string())
            );
            if let Some(path) = client_config::config_path() {
                println!("config:     {}", path.display());
            }
        }
    }
}

/// `ekafleet context use`.
pub async fn cmd_context_use(
    mut config: client_config::ClientConfig,
    name: &str,
) -> anyhow::Result<()> {
    config.use_context(name)?;
    config.save().await?;
    println!("Switched to context {name}");
    Ok(())
}

/// `ekafleet context set`.
pub async fn cmd_context_set(
    mut config: client_config::ClientConfig,
    name: &str,
    update: client_config::Context,
    make_current: bool,
) -> anyhow::Result<()> {
    let created = config.set_context(name, update)?;
    if make_current {
        config.use_context(name)?;
    }
    let path = config.save().await?;
    let verb = if created { "Created" } else { "Updated" };
    let current = if make_current { ", now current" } else { "" };
    println!("{verb} context {name} in {}{current}", path.display());
    Ok(())
}

/// `ekafleet context delete`.
pub async fn cmd_context_delete(
    mut config: client_config::ClientConfig,
    name: &str,
) -> anyhow::Result<()> {
    config.delete_context(name)?;
    config.save().await?;
    println!("Deleted context {name}");
    Ok(())
}

/// List the contexts defined in the config file and mark the current one.
pub fn cmd_context_list(config: &client_config::ClientConfig, output: &OutputFormat) {
    let mut names: Vec<&String> = config.contexts.keys().collect();
    names.sort();
    match output {
        OutputFormat::Json => {
            let v = serde_json::json!({
                "currentContext": config.current_context,
                "contexts": names,
            });
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        OutputFormat::Text => {
            if names.is_empty() {
                println!("(no contexts defined)");
                return;
            }
            for name in names {
                let marker = if config.current_context.as_deref() == Some(name.as_str()) {
                    "* "
                } else {
                    "  "
                };
                println!("{marker}{name}");
            }
        }
    }
}

pub async fn cmd_snapshot(output: PathBuf, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client.snapshot(SnapshotRequest {}).await?;
    let snapshot = resp.into_inner();

    tokio::fs::write(&output, &snapshot.data).await?;
    println!(
        "Snapshot saved to {} ({} bytes, Raft index {})",
        output.display(),
        snapshot.data.len(),
        snapshot.last_index
    );
    Ok(())
}

pub async fn cmd_restore(input: PathBuf, server: String) -> anyhow::Result<()> {
    let data = tokio::fs::read(&input).await?;
    println!("Restoring from {} ({} bytes)", input.display(), data.len());

    let mut client = connect_server(&server).await?;
    let resp = client
        .restore(ekafleet::proto::RestoreRequest { data })
        .await?;
    let result = resp.into_inner();

    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("Restore failed: {}", result.message);
    }
    Ok(())
}

pub async fn cmd_validate(config: PathBuf) -> anyhow::Result<()> {
    let fleet_config = ekafleet::server::nix::eval_fleet(&config).await?;
    match ekafleet::config::validate(&fleet_config) {
        Ok(()) => {
            println!(
                "Configuration valid: {} services, {} machines, {} pools",
                fleet_config.services.len(),
                fleet_config.machines.len(),
                fleet_config.node_pools.len()
            );
        }
        Err(errors) => {
            eprintln!("Configuration errors:");
            for err in &errors {
                eprintln!("  - {err}");
            }
            anyhow::bail!("{} validation error(s)", errors.len());
        }
    }
    Ok(())
}

pub async fn cmd_events(
    category: Option<String>,
    service: Option<String>,
    node: Option<String>,
    limit: u32,
    follow: bool,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let request = ekafleet::proto::EventsRequest {
        category: category.unwrap_or_default(),
        service: service.unwrap_or_default(),
        node: node.unwrap_or_default(),
        limit,
    };

    let print_event = |event: &ekafleet::proto::FleetEventProto| {
        let svc = if event.service.is_empty() {
            String::new()
        } else {
            format!(" service={}", event.service)
        };
        let node = if event.node.is_empty() {
            String::new()
        } else {
            format!(" node={}", event.node)
        };
        println!(
            "[{}] {} {}{}{} — {}",
            event.timestamp, event.level, event.category, svc, node, event.message
        );
    };

    let result = client.events(request.clone()).await?.into_inner();
    if !follow && result.events.is_empty() {
        println!("No events found.");
        return Ok(());
    }
    for event in &result.events {
        print_event(event);
    }

    if !follow {
        return Ok(());
    }

    // Follow mode: poll for new events, printing only those with a timestamp
    // strictly greater than the newest already shown.
    let mut last_seen = result.events.iter().map(|e| e.timestamp).max().unwrap_or(0);
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let batch = client.events(request.clone()).await?.into_inner();
        for event in &batch.events {
            if event.timestamp > last_seen {
                print_event(event);
            }
        }
        if let Some(max) = batch.events.iter().map(|e| e.timestamp).max() {
            last_seen = last_seen.max(max);
        }
    }
}

pub async fn cmd_audit(
    actor: Option<String>,
    action: Option<String>,
    outcome: Option<String>,
    limit: u32,
    json: bool,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let entries = client
        .query_audit(ekafleet::proto::AuditQueryRequest {
            actor: actor.unwrap_or_default(),
            action: action.unwrap_or_default(),
            outcome: outcome.unwrap_or_default(),
            limit,
        })
        .await?
        .into_inner()
        .entries;
    if json {
        for e in &entries {
            println!(
                "{}",
                serde_json::json!({
                    "timestamp": e.timestamp,
                    "actor": e.actor,
                    "action": e.action,
                    "resource": e.resource,
                    "detail": e.detail,
                    "outcome": e.outcome,
                    "count": e.count,
                })
            );
        }
        return Ok(());
    }
    if entries.is_empty() {
        println!("No audit entries found.");
        return Ok(());
    }
    for e in &entries {
        let count = if e.count > 1 {
            format!(" x{}", e.count)
        } else {
            String::new()
        };
        println!(
            "[{}] {} {} {} by {}{} — {}",
            e.timestamp, e.outcome, e.action, e.resource, e.actor, count, e.detail
        );
    }
    Ok(())
}

pub async fn cmd_node_list(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_nodes(ekafleet::proto::ListNodesRequest {})
        .await?;
    let result = resp.into_inner();

    if result.nodes.is_empty() {
        println!("No nodes connected.");
    } else {
        println!(
            "{:<36}  {:<20}  {:<12}  {:<8}  {:<10}  SERVICES",
            "NODE ID", "ADDRESS", "POOL", "HEALTH", "SCHED"
        );
        for node in &result.nodes {
            let health = if node.healthy { "ok" } else { "unhealthy" };
            let sched = if node.schedulable { "yes" } else { "cordoned" };
            println!(
                "{:<36}  {:<20}  {:<12}  {:<8}  {:<10}  {}",
                node.node_id,
                node.address,
                node.pool,
                health,
                sched,
                node.running_services.len()
            );
        }
    }
    Ok(())
}

pub async fn cmd_node_status(node: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .get_node(ekafleet::proto::GetNodeRequest {
            node_id: node.clone(),
        })
        .await?;
    let detail = resp.into_inner();

    println!("Node: {}", detail.node_id);
    println!("  Address:     {}", detail.address);
    println!("  Pool:        {}", detail.pool);
    println!(
        "  Health:      {}",
        if detail.healthy {
            "healthy"
        } else {
            "unhealthy"
        }
    );
    println!(
        "  Schedulable: {}",
        if detail.schedulable {
            "yes"
        } else {
            "cordoned"
        }
    );
    println!("  Heartbeat:   {}s ago", detail.last_heartbeat);
    if let Some(total) = &detail.total_resources {
        println!(
            "  Total:       {}m CPU, {}MB mem, {}MB disk",
            total.cpu_millicores, total.memory_mb, total.disk_mb
        );
    }
    if let Some(avail) = &detail.available_resources {
        println!(
            "  Available:   {}m CPU, {}MB mem, {}MB disk",
            avail.cpu_millicores, avail.memory_mb, avail.disk_mb
        );
    }
    if !detail.running_services.is_empty() {
        println!("  Services ({}):", detail.running_services.len());
        for svc in &detail.running_services {
            println!("    {} ({})", svc.service_name, svc.instance_id);
        }
    }
    Ok(())
}

pub async fn cmd_node_cordon(node: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .update_node(ekafleet::proto::UpdateNodeRequest {
            node_id: node.clone(),
            schedulable: false,
        })
        .await?;
    let result = resp.into_inner();
    if result.success {
        println!("Node {node} cordoned (marked unschedulable)");
    } else {
        anyhow::bail!("Failed to cordon node {node}");
    }
    Ok(())
}

pub async fn cmd_node_uncordon(node: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .update_node(ekafleet::proto::UpdateNodeRequest {
            node_id: node.clone(),
            schedulable: true,
        })
        .await?;
    let result = resp.into_inner();
    if result.success {
        println!("Node {node} uncordoned (marked schedulable)");
    } else {
        anyhow::bail!("Failed to uncordon node {node}");
    }
    Ok(())
}

pub async fn cmd_top_nodes(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .top(ekafleet::proto::TopRequest {
            mode: "nodes".to_string(),
        })
        .await?;
    let result = resp.into_inner();

    if result.nodes.is_empty() {
        println!("No nodes connected.");
    } else {
        println!(
            "{:<36}  {:<12}  {:>10}  {:>10}  {:>10}  {:>10}  SVCS",
            "NODE ID", "POOL", "CPU USED", "CPU TOTAL", "MEM USED", "MEM TOTAL"
        );
        for node in &result.nodes {
            let cpu_pct = (node.cpu_used * 100)
                .checked_div(node.cpu_total)
                .map_or_else(|| "-".to_string(), |p| format!("{p}%"));
            let mem_pct = (node.memory_used * 100)
                .checked_div(node.memory_total)
                .map_or_else(|| "-".to_string(), |p| format!("{p}%"));
            println!(
                "{:<36}  {:<12}  {:>7}m({:>3})  {:>7}m  {:>6}MB({:>3})  {:>6}MB  {}",
                node.node_id,
                node.pool,
                node.cpu_used,
                cpu_pct,
                node.cpu_total,
                node.memory_used,
                mem_pct,
                node.memory_total,
                node.service_count
            );
        }
    }
    Ok(())
}

pub async fn cmd_top_services(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .top(ekafleet::proto::TopRequest {
            mode: "services".to_string(),
        })
        .await?;
    let result = resp.into_inner();

    if result.services.is_empty() {
        println!("No services deployed.");
    } else {
        println!(
            "{:<30}  {:>10}  {:>12}  {:>12}",
            "SERVICE", "INSTANCES", "CPU REQUEST", "MEM REQUEST"
        );
        for svc in &result.services {
            println!(
                "{:<30}  {:>10}  {:>9}m  {:>9}MB",
                svc.service_name, svc.instance_count, svc.cpu_request, svc.memory_request
            );
        }
    }
    Ok(())
}

pub async fn cmd_deployment_list(
    service: Option<String>,
    limit: u32,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_deployments(ekafleet::proto::ListDeploymentsRequest {
            service: service.unwrap_or_default(),
            limit,
        })
        .await?;
    let result = resp.into_inner();

    if result.deployments.is_empty() {
        println!("No deployments found.");
    } else {
        println!(
            "{:<36}  {:<20}  {:<12}  {:<10}  STARTED",
            "DEPLOYMENT ID", "SERVICE", "STATUS", "STRATEGY"
        );
        for d in &result.deployments {
            println!(
                "{:<36}  {:<20}  {:<12}  {:<10}  {}",
                d.deployment_id, d.service_name, d.status, d.strategy, d.started_at
            );
        }
    }
    Ok(())
}

pub async fn cmd_deployment_status(service: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_deployments(ekafleet::proto::ListDeploymentsRequest {
            service: service.clone(),
            limit: 10,
        })
        .await?;
    let result = resp.into_inner();

    if result.deployments.is_empty() {
        println!("No deployments for service '{service}'.");
    } else {
        println!("Deployment history for {service}:");
        for d in &result.deployments {
            let completed = if d.completed_at > 0 {
                d.completed_at.to_string()
            } else {
                "in progress".to_string()
            };
            println!(
                "  {} — {} ({}) — {} instances — started {} completed {}",
                d.deployment_id, d.status, d.strategy, d.instance_count, d.started_at, completed
            );
        }
    }
    Ok(())
}

pub async fn cmd_deployment_promote(service: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .promote_deployment(ekafleet::proto::PromoteRequest {
            service_name: service.clone(),
        })
        .await?;
    let result = resp.into_inner();
    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("Promote failed: {}", result.message);
    }
    Ok(())
}

pub async fn cmd_deployment_fail(service: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .fail_deployment(ekafleet::proto::FailDeploymentRequest {
            service_name: service.clone(),
        })
        .await?;
    let result = resp.into_inner();
    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("Fail deployment failed: {}", result.message);
    }
    Ok(())
}

pub async fn cmd_acl_token_create(
    role: String,
    description: String,
    namespace: String,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .create_acl_token(ekafleet::proto::CreateAclTokenRequest {
            role: role.clone(),
            description,
            namespace: namespace.clone(),
        })
        .await?;
    let result = resp.into_inner();
    println!("Token:     {}", result.token);
    println!("Role:      {}", result.role);
    if !namespace.is_empty() {
        println!("Namespace: {namespace}");
    }
    Ok(())
}

pub async fn cmd_secret_set(
    service: String,
    name: String,
    file: Option<std::path::PathBuf>,
    server: String,
) -> anyhow::Result<()> {
    use std::io::{IsTerminal, Read};
    let mut value = zeroize::Zeroizing::new(Vec::new());
    match &file {
        Some(path) => {
            *value = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?
        }
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("Enter the value for {service}/{name}, then press Ctrl-D:");
            }
            std::io::stdin().read_to_end(&mut value)?;
        }
    }
    if value.is_empty() {
        anyhow::bail!("refusing to set an empty secret");
    }
    let mut client = connect_server(&server).await?;
    let resp = client
        .set_secret(ekafleet::proto::SetSecretRequest {
            service_name: service.clone(),
            secret_name: name.clone(),
            value: std::mem::take(&mut *value),
        })
        .await?
        .into_inner();
    println!("Secret {service}/{name} set (version {})", resp.version);
    Ok(())
}

pub async fn cmd_secret_list(service: Option<String>, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_secrets(ekafleet::proto::ListSecretsRequest {
            service_name: service.unwrap_or_default(),
        })
        .await?
        .into_inner();
    if resp.secrets.is_empty() {
        println!("No secrets.");
        return Ok(());
    }
    println!(
        "{:<24}  {:<24}  {:>7}  STATUS",
        "SERVICE", "SECRET", "VERSION"
    );
    for s in &resp.secrets {
        let status = match (s.version, s.declared) {
            (0, _) => "missing",
            (_, true) => "set",
            (_, false) => "set, not declared",
        };
        let version = if s.version == 0 {
            "-".to_string()
        } else {
            s.version.to_string()
        };
        println!(
            "{:<24}  {:<24}  {:>7}  {status}",
            s.service_name, s.secret_name, version
        );
    }
    Ok(())
}

/// Read a value from `file`, or stdin when absent.
fn read_input(
    file: Option<&std::path::Path>,
    what: &str,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::{IsTerminal, Read};
    let mut value = zeroize::Zeroizing::new(Vec::new());
    match file {
        Some(path) => {
            *value = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?
        }
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("Enter the {what}, then press Ctrl-D:");
            }
            std::io::stdin().read_to_end(&mut value)?;
        }
    }
    Ok(value)
}

fn print_transit_key(key: &ekafleet::proto::TransitKeyInfo) {
    println!(
        "{:<24}  {:<16}  {:>7}",
        key.name, key.namespace, key.latest_version
    );
}

pub async fn cmd_transit_key_create(name: String, server: String) -> anyhow::Result<()> {
    // An unset `--namespace` lets the server pick the token's namespace.
    let ctx = client_config::context();
    let namespace = if ctx.namespace == client_config::DEFAULT_NAMESPACE {
        String::new()
    } else {
        ctx.namespace.clone()
    };
    let mut client = connect_server(&server).await?;
    let key = client
        .create_transit_key(ekafleet::proto::CreateTransitKeyRequest { name, namespace })
        .await?
        .into_inner();
    println!(
        "Transit key {} created in namespace {}",
        key.name, key.namespace
    );
    Ok(())
}

pub async fn cmd_transit_key_rotate(name: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let key = client
        .rotate_transit_key(ekafleet::proto::RotateTransitKeyRequest { name })
        .await?
        .into_inner();
    println!(
        "Transit key {} now encrypts with version {}",
        key.name, key.latest_version
    );
    Ok(())
}

pub async fn cmd_transit_key_list(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let keys = client
        .list_transit_keys(ekafleet::proto::ListTransitKeysRequest {})
        .await?
        .into_inner()
        .keys;
    if keys.is_empty() {
        println!("No transit keys.");
        return Ok(());
    }
    println!("{:<24}  {:<16}  {:>7}", "KEY", "NAMESPACE", "VERSION");
    keys.iter().for_each(print_transit_key);
    Ok(())
}

pub async fn cmd_transit_key_delete(name: String, yes: bool, server: String) -> anyhow::Result<()> {
    if !yes {
        anyhow::bail!(
            "deleting transit key '{name}' makes everything encrypted with it unreadable; pass --yes"
        );
    }
    let mut client = connect_server(&server).await?;
    let resp = client
        .delete_transit_key(ekafleet::proto::DeleteTransitKeyRequest { name: name.clone() })
        .await?
        .into_inner();
    if resp.deleted {
        println!("Transit key {name} deleted.");
    } else {
        println!("No transit key {name}.");
    }
    Ok(())
}

fn print_raft_status(status: &ekafleet::proto::RaftStatusResponse) {
    let leader = match status.leader_id {
        0 => "none".to_string(),
        id => format!("{id} ({})", status.leader_addr),
    };
    println!(
        "Leader: {leader}  term {}  (answered by server {}, {}, applied {}/{})",
        status.term, status.node_id, status.state, status.last_applied, status.last_log_index
    );
    println!(
        "{:>4}  {:<28}  {:<8}  {:>8}",
        "ID", "ADDRESS", "ROLE", "MATCHED"
    );
    for member in &status.members {
        let role = if member.id == status.leader_id {
            "leader"
        } else if member.voter {
            "voter"
        } else {
            "learner"
        };
        // Replication progress is only known to the leader.
        let matched = if status.node_id == status.leader_id {
            member.matched.to_string()
        } else {
            "-".to_string()
        };
        println!(
            "{:>4}  {:<28}  {:<8}  {:>8}",
            member.id, member.addr, role, matched
        );
    }
}

pub async fn cmd_keys_export(
    data_dir: &std::path::Path,
    ca_dir: Option<&std::path::Path>,
    domain: &str,
    passphrase_file: &std::path::Path,
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let passphrase = server::seal::passphrase_from_file(passphrase_file)?;
    let bundle = server::keybundle::export(data_dir, ca_dir, domain, &passphrase).await?;
    ekafleet::fsutil::write_atomic(out, &bundle, 0o600).await?;
    println!(
        "Key bundle for {domain} written to {}. Import it on each new server with \
         `ekafleet keys import` before its first start.",
        out.display()
    );
    Ok(())
}

pub async fn cmd_keys_import(
    bundle: &std::path::Path,
    data_dir: &std::path::Path,
    scope: server::keybundle::Scope,
    domain: Option<&str>,
    passphrase_file: &std::path::Path,
) -> anyhow::Result<()> {
    let passphrase = server::seal::passphrase_from_file(passphrase_file)?;
    let sealed = tokio::fs::read(bundle)
        .await
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", bundle.display()))?;
    let report = server::keybundle::import(&sealed, &passphrase, data_dir, scope, domain).await?;
    for what in &report.written {
        println!("imported {what}");
    }
    for what in &report.kept {
        println!("kept existing {what}");
    }
    Ok(())
}

pub async fn cmd_raft_status(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let status = client
        .raft_status(ekafleet::proto::RaftStatusRequest {})
        .await?
        .into_inner();
    print_raft_status(&status);
    Ok(())
}

pub async fn cmd_raft_add(id: u64, addr: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    println!("Adding server {id} at {addr}; it votes once it has caught up...");
    let status = client
        .raft_add_member(ekafleet::proto::RaftAddMemberRequest { id, addr })
        .await?
        .into_inner();
    print_raft_status(&status);
    Ok(())
}

pub async fn cmd_raft_remove(id: u64, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let status = client
        .raft_remove_member(ekafleet::proto::RaftRemoveMemberRequest { id })
        .await?
        .into_inner();
    println!("Server {id} removed.");
    print_raft_status(&status);
    Ok(())
}

/// Client certificate and key for `transit encrypt/decrypt`.
pub struct ClientIdentity {
    pub cert: Option<std::path::PathBuf>,
    pub key: Option<std::path::PathBuf>,
}

impl ClientIdentity {
    async fn connect(&self, server: &str) -> anyhow::Result<FleetClient> {
        match (&self.cert, &self.key) {
            (Some(cert), Some(key)) => connect_server_as(server, Some((cert, key))).await,
            (None, None) => connect_server(server).await,
            _ => anyhow::bail!("--cert and --key go together"),
        }
    }
}

pub async fn cmd_transit_encrypt(
    key: String,
    file: Option<std::path::PathBuf>,
    identity: ClientIdentity,
    server: String,
) -> anyhow::Result<()> {
    let mut plaintext = read_input(file.as_deref(), "plaintext")?;
    let mut client = identity.connect(&server).await?;
    let resp = client
        .transit_encrypt(ekafleet::proto::TransitEncryptRequest {
            key_name: key,
            plaintext: std::mem::take(&mut *plaintext),
        })
        .await?
        .into_inner();
    println!("{}", resp.ciphertext);
    Ok(())
}

pub async fn cmd_transit_decrypt(
    key: String,
    file: Option<std::path::PathBuf>,
    identity: ClientIdentity,
    server: String,
) -> anyhow::Result<()> {
    use std::io::Write;
    let input = read_input(file.as_deref(), "ciphertext")?;
    let ciphertext = std::str::from_utf8(&input)
        .map_err(|_| anyhow::anyhow!("ciphertext is not text"))?
        .trim()
        .to_string();
    let mut client = identity.connect(&server).await?;
    let plaintext = zeroize::Zeroizing::new(
        client
            .transit_decrypt(ekafleet::proto::TransitDecryptRequest {
                key_name: key,
                ciphertext,
            })
            .await?
            .into_inner()
            .plaintext,
    );
    let mut out = std::io::stdout().lock();
    out.write_all(&plaintext)?;
    out.flush()?;
    Ok(())
}

pub async fn cmd_volume_snapshot(
    action: ekafleet::proto::VolumeSnapshotAction,
    request: ekafleet::proto::VolumeSnapshotRequest,
    server: String,
) -> anyhow::Result<()> {
    use ekafleet::proto::VolumeSnapshotAction as A;
    let mut client = connect_server(&server).await?;
    let target = format!("{}/{}", request.service_name, request.volume_name);
    let id = request.snapshot_id.clone();
    let snapshots = match action {
        A::VolumeSnapshotList => client.list_volume_snapshots(request).await,
        A::VolumeSnapshotCreate => client.create_volume_snapshot(request).await,
        A::VolumeSnapshotRestore => client.restore_volume_snapshot(request).await,
        A::VolumeSnapshotDelete => client.delete_volume_snapshot(request).await,
    }?
    .into_inner()
    .snapshots;
    match action {
        A::VolumeSnapshotList if snapshots.is_empty() => println!("No snapshots."),
        A::VolumeSnapshotList => {
            println!(
                "{:<16}  {:<20}  {:<16}  {:<18}  {:>12}  CREATED",
                "NODE", "SERVICE", "VOLUME", "SNAPSHOT", "SIZE"
            );
            for s in &snapshots {
                println!(
                    "{:<16}  {:<20}  {:<16}  {:<18}  {:>12}  {}",
                    s.node,
                    s.service_name,
                    s.volume_name,
                    s.snapshot_id,
                    format_bytes(s.size_bytes),
                    format_unix_time(s.created_at)
                );
            }
        }
        A::VolumeSnapshotCreate => {
            for s in &snapshots {
                println!(
                    "Created snapshot {} of {target} on {} ({})",
                    s.snapshot_id,
                    s.node,
                    format_bytes(s.size_bytes)
                );
            }
        }
        A::VolumeSnapshotRestore => println!("Restored {target} from snapshot {id}"),
        A::VolumeSnapshotDelete => println!("Deleted snapshot {id} of {target}"),
    }
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_unix_time(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
        .map_or_else(
            || "-".to_string(),
            |t| {
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
                    t.year(),
                    u8::from(t.month()),
                    t.day(),
                    t.hour(),
                    t.minute(),
                    t.second()
                )
            },
        )
}

pub async fn cmd_secret_delete(
    service: String,
    name: String,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .delete_secret(ekafleet::proto::DeleteSecretRequest {
            service_name: service.clone(),
            secret_name: name.clone(),
        })
        .await?
        .into_inner();
    if resp.deleted {
        println!("Secret {service}/{name} deleted");
    } else {
        println!("Secret {service}/{name} had no value");
    }
    Ok(())
}

pub async fn cmd_secret_versions(
    service: String,
    name: String,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_secret_versions(ekafleet::proto::ListSecretVersionsRequest {
            service_name: service.clone(),
            secret_name: name.clone(),
        })
        .await?
        .into_inner();
    if resp.current == 0 {
        println!("Secret {service}/{name} has no value");
        return Ok(());
    }
    println!("Secret {service}/{name}");
    println!("  current: {}", resp.current);
    if !resp.earlier.is_empty() {
        let earlier: Vec<String> = resp.earlier.iter().rev().map(u64::to_string).collect();
        println!("  earlier: {}", earlier.join(", "));
    }
    Ok(())
}

pub async fn cmd_secret_rollback(
    service: String,
    name: String,
    version: u64,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .rollback_secret(ekafleet::proto::RollbackSecretRequest {
            service_name: service.clone(),
            secret_name: name.clone(),
            version,
        })
        .await?
        .into_inner();
    println!(
        "Secret {service}/{name}: version {version} restored as version {}",
        resp.version
    );
    Ok(())
}

pub async fn cmd_secret_leases(service: Option<String>, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_dynamic_leases(ekafleet::proto::ListDynamicLeasesRequest {
            service_name: service.unwrap_or_default(),
        })
        .await?
        .into_inner();
    if resp.leases.is_empty() {
        println!("No dynamic secrets issued.");
    } else {
        println!(
            "{:<20}  {:<16}  {:<10}  {:<10}  {:<16}  {:<20}  EXPIRES",
            "SERVICE", "SECRET", "ENGINE", "ROLE", "USER", "RENEWS"
        );
        for l in &resp.leases {
            println!(
                "{:<20}  {:<16}  {:<10}  {:<10}  {:<16}  {:<20}  {}",
                l.service_name,
                l.secret_name,
                l.engine,
                l.role,
                l.username,
                format_unix_time(l.renew_at),
                format_unix_time(l.expires_at)
            );
        }
    }
    if !resp.retired.is_empty() {
        println!();
        println!("{:<10}  {:<16}  DROP AT", "ENGINE", "RETIRED USER");
        for u in &resp.retired {
            println!(
                "{:<10}  {:<16}  {}",
                u.engine,
                u.username,
                format_unix_time(u.drop_at)
            );
        }
    }
    Ok(())
}

pub async fn cmd_secret_revoke(
    service: String,
    name: String,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .revoke_dynamic_secret(ekafleet::proto::RevokeDynamicSecretRequest {
            service_name: service.clone(),
            secret_name: name.clone(),
        })
        .await?
        .into_inner();
    if resp.revoked {
        println!("Dynamic secret {service}/{name} revoked; a new user is being issued.");
    } else {
        anyhow::bail!("{service}/{name} has no issued dynamic credentials");
    }
    Ok(())
}

pub async fn cmd_acl_token_revoke(token: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .revoke_acl_token(ekafleet::proto::RevokeAclTokenRequest {
            token: token.clone(),
        })
        .await?;
    let result = resp.into_inner();
    if result.success {
        println!("Token revoked.");
    } else {
        anyhow::bail!("Failed to revoke token");
    }
    Ok(())
}

pub async fn cmd_acl_token_list(server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_acl_tokens(ekafleet::proto::ListAclTokensRequest {})
        .await?;
    let result = resp.into_inner();

    if result.tokens.is_empty() {
        println!("No tokens registered.");
    } else {
        println!("{:<12}  DESCRIPTION", "ROLE");
        for token in &result.tokens {
            println!("{:<12}  {}", token.role, token.description);
        }
    }
    Ok(())
}

pub async fn cmd_exec(
    service: String,
    command: Vec<String>,
    node: Option<String>,
    timeout: u32,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .exec(ekafleet::proto::ExecRequest {
            service_name: service,
            command,
            timeout_seconds: timeout,
            node_id: node.unwrap_or_default(),
        })
        .await?;
    let result = resp.into_inner();

    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);

    if !stdout.is_empty() {
        print!("{stdout}");
    }
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }

    if result.exit_code != 0 {
        std::process::exit(result.exit_code);
    }
    Ok(())
}

// --- Closure analysis (local, no server) ---

pub async fn cmd_closure_diff(path_a: String, path_b: String) -> anyhow::Result<()> {
    let output = tokio::process::Command::new("nix")
        .args(["store", "diff-closures", &path_a, &path_b])
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nix store diff-closures failed: {stderr}");
    }

    let text = String::from_utf8_lossy(&output.stdout);
    if text.is_empty() {
        println!("No differences between closures.");
    } else {
        print!("{text}");
    }
    Ok(())
}

pub async fn cmd_closure_deps(path: String, tree: bool) -> anyhow::Result<()> {
    let args = if tree {
        vec!["--query", "--tree", &path]
    } else {
        vec!["--query", "--requisites", &path]
    };

    let output = tokio::process::Command::new("nix-store")
        .args(&args)
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nix-store query failed: {stderr}");
    }

    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

pub async fn cmd_closure_size(path: String) -> anyhow::Result<()> {
    let output = tokio::process::Command::new("nix")
        .args(["path-info", "--closure-size", "--human-readable", &path])
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nix path-info failed: {stderr}");
    }

    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

// --- Generation management ---

pub async fn cmd_generation_list(machine: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .list_generations(ekafleet::proto::ListGenerationsRequest {
            machine: machine.clone(),
        })
        .await?;
    let result = resp.into_inner();

    if result.generations.is_empty() {
        println!("No generations found on {machine}.");
    } else {
        println!("{:>5}  {:>10}  {:<60}  ", "GEN", "DATE", "STORE PATH");
        for entry in &result.generations {
            let current = if entry.current { " (current)" } else { "" };
            println!(
                "{:>5}  {:>10}  {:<60}  {}",
                entry.number, entry.created_at, entry.store_path, current
            );
        }
    }
    Ok(())
}

pub async fn cmd_generation_switch(
    machine: String,
    generation: u64,
    action: &str,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .switch_generation(ekafleet::proto::SwitchGenerationRequest {
            machine: machine.clone(),
            generation,
            action: action.to_string(),
        })
        .await?;
    let result = resp.into_inner();

    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("{}", result.message);
    }
    Ok(())
}

pub async fn cmd_generation_diff(
    machine: String,
    gen_a: u64,
    gen_b: u64,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .diff_generations(ekafleet::proto::DiffGenerationsRequest {
            machine: machine.clone(),
            gen_a,
            gen_b,
        })
        .await?;
    let result = resp.into_inner();

    if result.diff.is_empty() {
        println!("No differences between generations {gen_a} and {gen_b} on {machine}.");
    } else {
        print!("{}", result.diff);
    }
    Ok(())
}

// --- System-wide operations ---

pub async fn cmd_system_gc(dry_run: bool, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .system_gc(ekafleet::proto::SystemGcRequest { dry_run })
        .await?;
    let result = resp.into_inner();

    if result.results.is_empty() {
        println!("No nodes to garbage-collect.");
    } else {
        let action = if dry_run { "would free" } else { "freed" };
        for r in &result.results {
            let mb = r.freed_bytes / (1024 * 1024);
            println!("{}: {action} {mb}MB", r.node_id);
            if !r.output.is_empty() {
                for line in r.output.lines() {
                    println!("  {line}");
                }
            }
        }
    }
    Ok(())
}

pub async fn cmd_system_reboot(
    pool: Option<String>,
    max_parallel: u32,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .system_reboot(ekafleet::proto::SystemRebootRequest {
            pool: pool.unwrap_or_default(),
            max_parallel,
        })
        .await?;
    let result = resp.into_inner();

    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("{}", result.message);
    }
    Ok(())
}

pub async fn cmd_system_rebuild(
    machine: Option<String>,
    all: bool,
    server: String,
) -> anyhow::Result<()> {
    if machine.is_none() && !all {
        anyhow::bail!("Specify a machine name or --all");
    }

    let mut client = connect_server(&server).await?;
    let resp = client
        .system_rebuild(ekafleet::proto::SystemRebuildRequest {
            machine: machine.unwrap_or_default(),
            all,
        })
        .await?;
    let result = resp.into_inner();

    if result.success {
        println!("{}", result.message);
    } else {
        anyhow::bail!("{}", result.message);
    }
    Ok(())
}

// --- Service introspection ---

pub async fn cmd_service_inspect(
    service: String,
    node: Option<String>,
    server: String,
) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;
    let resp = client
        .inspect_service(ekafleet::proto::InspectServiceRequest {
            service_name: service.clone(),
            node_id: node.unwrap_or_default(),
        })
        .await?;
    let info = resp.into_inner();

    println!("Service: {service}");
    println!(
        "  State:         {} ({})",
        info.active_state, info.sub_state
    );
    println!("  Main PID:      {}", info.main_pid);
    println!("  Control Group: {}", info.control_group);
    println!();
    println!("Resource Accounting:");
    println!("  CPU Usage:     {:.2}s", info.cpu_usage_nsec as f64 / 1e9);
    println!(
        "  Memory:        {}MB (peak {}MB)",
        info.memory_current / (1024 * 1024),
        info.memory_peak / (1024 * 1024)
    );
    println!("  IO Read:       {}MB", info.io_read_bytes / (1024 * 1024));
    println!("  IO Write:      {}MB", info.io_write_bytes / (1024 * 1024));
    println!("  Tasks:         {}", info.tasks_current);
    if !info.unit_file.is_empty() {
        println!();
        println!("Unit File:");
        for line in info.unit_file.lines() {
            println!("  {line}");
        }
    }
    Ok(())
}

pub async fn cmd_upgrade(store_path: String, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;

    // Step 1: Take a safety snapshot before upgrading
    println!("Taking pre-upgrade snapshot...");
    let snap_resp = client.snapshot(SnapshotRequest {}).await?;
    let snapshot = snap_resp.into_inner();
    let snapshot_file = format!(
        "ekafleet-pre-upgrade-{}.bin",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    tokio::fs::write(&snapshot_file, &snapshot.data).await?;
    println!(
        "Snapshot saved to {} ({} bytes, Raft index {})",
        snapshot_file,
        snapshot.data.len(),
        snapshot.last_index
    );

    // Step 2: Query current fleet status for upgrade plan
    let status_resp = client.status(StatusRequest {}).await?;
    let status = status_resp.into_inner();

    println!();
    println!("Upgrade plan:");
    println!("  New binary: {store_path}");
    println!("  Nodes to upgrade ({}):", status.nodes.len());
    for node in &status.nodes {
        let health = if node.healthy { "healthy" } else { "unhealthy" };
        println!("    {} ({}) - {}", node.node_id, node.address, health);
    }

    println!();
    println!("To complete the upgrade:");
    println!("  1. Deploy the new store path to each node:");
    for node in &status.nodes {
        println!(
            "     nix-copy-closure --to {} {store_path}",
            node.address.split(':').next().unwrap_or(&node.address)
        );
    }
    println!("  2. Restart ekafleet on each node (rolling, one at a time):");
    println!("     - Drain the node: ekafleet drain <node>");
    println!("     - Switch the binary: nix-env -i {store_path}");
    println!("     - Restart the service: systemctl restart ekafleet");
    println!("     - Verify health: ekafleet status");
    println!("  3. If anything goes wrong, restore from the snapshot:");
    println!("     ekafleet restore {snapshot_file}");

    Ok(())
}

// ---------------------------------------------------------------------------
// ekafleet images
// ---------------------------------------------------------------------------

pub async fn cmd_images_list(pool: Option<String>, server: String) -> anyhow::Result<()> {
    let mut client = connect_server(&server).await?;

    // Use the snapshot RPC to get Raft state, then query KV for images
    let resp = client.snapshot(SnapshotRequest {}).await?.into_inner();

    let raft = ekafleet::raft::state::FleetStateMachine::new();
    raft.restore(&resp.data)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let image_tracker = ekafleet::server::cloud::image_tracker::ImageTracker::new(raft);
    let images = image_tracker.list_all().await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let filtered: Vec<_> = if let Some(ref p) = pool {
        images.into_iter().filter(|i| &i.pool == p).collect()
    } else {
        images
    };

    if filtered.is_empty() {
        println!("No managed cloud images found.");
        return Ok(());
    }

    println!(
        "{:<30} {:<15} {:<12} {:<15} {:<10} {:<10}",
        "IMAGE_ID", "POOL", "PROVIDER", "STORE_HASH", "AGE", "LAST_USED"
    );
    for img in &filtered {
        let age = format_duration(now.saturating_sub(img.created_at));
        let last_used = format_duration(now.saturating_sub(img.last_used_at));
        println!(
            "{:<30} {:<15} {:<12} {:<15} {:<10} {:<10}",
            img.image_id,
            img.pool,
            img.provider,
            &img.store_path_hash[..12.min(img.store_path_hash.len())],
            age,
            last_used,
        );
    }

    Ok(())
}

pub async fn cmd_images_build(
    pool: String,
    config: std::path::PathBuf,
    server: String,
) -> anyhow::Result<()> {
    // Evaluate fleet config to get pool's cloud image settings
    let fleet_config = ekafleet::server::nix::eval_fleet(&config)
        .await
        .map_err(|e| anyhow::anyhow!("failed to evaluate fleet config: {e}"))?;

    let pool_config = fleet_config
        .node_pools
        .get(&pool)
        .ok_or_else(|| anyhow::anyhow!("pool '{}' not found in fleet config", pool))?;

    let cloud_config = pool_config
        .cloud
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("pool '{}' has no cloud provider config", pool))?;

    let image_config = cloud_config.image.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "pool '{}' has no managed image config (uses static imageId)",
            pool
        )
    })?;

    // Connect to server to access Raft state for tracking
    let mut client = connect_server(&server).await?;

    let resp = client.snapshot(SnapshotRequest {}).await?.into_inner();

    let raft = ekafleet::raft::state::FleetStateMachine::new();
    raft.restore(&resp.data)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let image_tracker = ekafleet::server::cloud::image_tracker::ImageTracker::new(raft);
    let manager = ekafleet::server::cloud::image::build_image_manager(cloud_config, image_config);

    println!("Building and registering image for pool '{pool}'...");

    let image_id = ekafleet::server::cloud::image::ensure_image(
        &pool,
        cloud_config,
        image_config,
        &fleet_config.name,
        &image_tracker,
        manager.as_ref(),
    )
    .await?;

    println!("Image ready: {image_id}");

    Ok(())
}

pub async fn cmd_images_gc(
    dry_run: bool,
    config: std::path::PathBuf,
    server: String,
) -> anyhow::Result<()> {
    let fleet_config = ekafleet::server::nix::eval_fleet(&config)
        .await
        .map_err(|e| anyhow::anyhow!("failed to evaluate fleet config: {e}"))?;

    let mut client = connect_server(&server).await?;

    let resp = client.snapshot(SnapshotRequest {}).await?.into_inner();

    let raft = ekafleet::raft::state::FleetStateMachine::new();
    raft.restore(&resp.data)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let image_tracker = ekafleet::server::cloud::image_tracker::ImageTracker::new(raft);

    // Build active hashes and image managers
    let mut image_managers: std::collections::HashMap<
        String,
        Box<dyn ekafleet::server::cloud::image::CloudImageManagerDyn>,
    > = std::collections::HashMap::new();
    let mut active_hashes: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for (pool_name, pool_config) in &fleet_config.node_pools {
        let Some(cloud) = &pool_config.cloud else {
            continue;
        };
        let Some(image_config) = &cloud.image else {
            continue;
        };

        // Determine current active hash
        let toplevel_attr = format!("{}.config.system.build.toplevel", image_config.nixos_config);
        if let Ok(store_path) = ekafleet::server::nix::build(&toplevel_attr).await
            && let Some(hash) = ekafleet::server::cloud::image::extract_store_path_hash(&store_path)
        {
            active_hashes.insert(pool_name.clone(), hash.to_string());
        }

        let manager_key = match cloud.provider {
            ekafleet::config::CloudProviderType::Aws => "aws",
            ekafleet::config::CloudProviderType::Azure => "azure",
            ekafleet::config::CloudProviderType::Gcp => "gcp",
        };
        let manager = ekafleet::server::cloud::image::build_image_manager(cloud, image_config);
        image_managers
            .entry(manager_key.to_string())
            .or_insert(manager);
    }

    if dry_run {
        println!("Dry run — would clean up the following expired images:");
        let all_images = image_tracker.list_all().await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        for img in &all_images {
            let is_active = active_hashes.get(&img.pool) == Some(&img.store_path_hash);
            if !is_active {
                let age = now.saturating_sub(img.created_at);
                println!(
                    "  {} (pool={}, age={}d, hash={})",
                    img.image_id,
                    img.pool,
                    age / 86400,
                    &img.store_path_hash[..12.min(img.store_path_hash.len())],
                );
            }
        }
    } else {
        ekafleet::server::cloud::image::cleanup_expired_images(
            &fleet_config,
            &image_tracker,
            &image_managers,
            &active_hashes,
        )
        .await;
        println!("Image garbage collection complete.");
    }

    Ok(())
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}
