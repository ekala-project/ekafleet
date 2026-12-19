pub mod activation;
pub mod exec;
pub mod health;
pub mod images;
pub mod logs;
pub mod metrics;
pub mod migrate;
pub mod netns;
pub mod oci;
pub mod storage;
pub mod supervisor;
pub mod template;
pub mod templates;

pub mod bootstrap;
pub mod closures;
pub mod crls;
mod handlers;
mod helpers;
mod latest;
mod types;

pub(crate) use helpers::now_epoch;
pub use helpers::system_hostname;
pub use types::{AgentConfig, NodeIdentity};

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{RwLock, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::agent::health::HealthChecker;
use crate::dns::agent::AgentDns;
use crate::mesh::peers::PeerManager;
use crate::mesh::wireguard::WireguardManager;
use crate::policy::nftables::PolicyEnforcer;
use crate::proto::agent_message::Payload;
use crate::proto::fleet_control_client::FleetControlClient;
use crate::proto::{AgentMessage, HealthReport, Heartbeat, StatusReport};
use crate::secrets::injector::SecretInjector;
use crate::spiffe::workload_api::WorkloadManager;

use helpers::collect_resources;
use types::{LocalState, PendingKeyStore};

pub async fn run(config: AgentConfig) -> anyhow::Result<()> {
    run_until(config, CancellationToken::new()).await
}

/// Delay before the first reconnect attempt; doubles per failed attempt.
const RECONNECT_BASE: Duration = Duration::from_secs(1);
/// Upper bound on the reconnect delay.
const RECONNECT_MAX: Duration = Duration::from_secs(60);

/// Run the agent until `stop` is cancelled. The node identity is
/// established once; the control stream is re-established with jittered
/// exponential backoff whenever it fails or ends, presenting the current
/// (possibly renewed) node SVID each time. Running services, the Workload
/// API and the mesh interface stay up across reconnects.
pub async fn run_until(config: AgentConfig, stop: CancellationToken) -> anyhow::Result<()> {
    // One or more servers; whichever leads serves the agent.
    let servers = bootstrap::server_list(&config.server_addr)?;

    tracing::info!(
        server = %config.server_addr,
        data_dir = %config.data_dir.display(),
        "Starting ekafleet agent"
    );

    crate::ca::validate_identity_name(&config.node_name)
        .map_err(|e| anyhow::anyhow!("invalid node name: {e}"))?;
    let node_id = config.node_name.clone();
    tracing::info!(node_id = %node_id, "Agent identity established");

    // The fleet's CRLs as last received, enforced from the start.
    let crls = crls::AgentCrls::load(&config.data_dir, config.ca_cert_pem.as_deref()).await;

    // Establish the node identity: a persisted node SVID for this name, or
    // a fresh one obtained with the join token.
    let mut identity = NodeIdentity::new(&config.data_dir);
    let loaded = identity.load().await;
    if loaded && !identity.certifies_node(&node_id) {
        // Renamed node or copied data dir: never present an SVID under a
        // name it does not certify.
        let certified = identity.spiffe_id.clone().unwrap_or_default();
        if config.join_token.is_none() {
            anyhow::bail!(
                "persisted node SVID {certified} does not match node name '{node_id}'; \
                 re-join with a join token for '{node_id}'"
            );
        }
        tracing::warn!(%certified, "Persisted node SVID is for another name; re-joining");
    }
    // A node SVID a CRL we hold revokes is as good as none.
    let revoked = loaded && identity.revoked_by(crls.set());
    if revoked {
        tracing::warn!("The persisted node SVID is revoked");
    }
    if loaded && identity.certifies_node(&node_id) && identity.has_valid_svid() && !revoked {
        if config.join_token.is_some() {
            tracing::info!("Node SVID present; the join token is not needed and was not used");
        }
    } else {
        let join_hint = format!(
            "create a join token with `ekafleet token create --type agent --node {node_id}` \
             and start the agent with --join-token-file"
        );
        match (&config.join_token, &config.ca_cert_pem) {
            (Some(join_token), Some(ca_pem)) => {
                let host_key = bootstrap::load_host_key(&config.host_key_file);
                bootstrap::join_any(
                    &servers,
                    ca_pem,
                    crls.set(),
                    &node_id,
                    join_token,
                    host_key.as_ref(),
                    &mut identity,
                )
                .await?;
            }
            (Some(_), None) => anyhow::bail!("--ca-cert is required to join the fleet"),
            (None, _) if config.token.is_some() => tracing::warn!(
                "No valid node SVID; authenticating with a bearer token \
                 (accepted only by `ekafleet dev`)"
            ),
            (None, _) if revoked => anyhow::bail!("node SVID is revoked; {join_hint}"),
            (None, _) if loaded => anyhow::bail!(
                "node SVID expired at {} (Unix time); {join_hint}",
                identity.expires_at
            ),
            (None, _) => {
                anyhow::bail!("no node SVID in {}; {join_hint}", config.data_dir.display())
            }
        }
    }
    let node_identity = Arc::new(RwLock::new(identity));

    let local_state = Arc::new(RwLock::new(LocalState::default()));
    // Trust domain starts as default; updated when TrustBundleUpdate is received from server.
    let workload_mgr = Arc::new(WorkloadManager::new(&config.data_dir, "fleet.internal"));
    let pending_keys = Arc::new(RwLock::new(PendingKeyStore::new()));
    let supervisor = Arc::new(RwLock::new(supervisor::Supervisor::new(&config.data_dir)));
    // Re-adopt services this agent was already running before the restart, so
    // orphaned units get reconciled away and unchanged ones are not needlessly
    // restarted when the next DesiredState arrives.
    match supervisor.write().await.adopt_existing_units().await {
        Ok(adopted) if !adopted.is_empty() => {
            tracing::info!(count = adopted.len(), services = ?adopted, "Re-adopted existing service units");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "Failed to re-adopt existing service units"),
    }
    // Keyless until the server sends this agent's derived fleet key.
    let secret_injector = Arc::new(RwLock::new(SecretInjector::new(Path::new(
        crate::secrets::AGENT_SECRETS_DIR,
    ))));
    // Services whose liveness probe failed are restarted here, off the
    // probe loops.
    let (restart_tx, mut restart_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let health_checker = HealthChecker::new().with_restarts(restart_tx);
    {
        let supervisor = supervisor.clone();
        let stop = stop.child_token();
        tokio::spawn(async move {
            loop {
                let service = tokio::select! {
                    _ = stop.cancelled() => return,
                    service = restart_rx.recv() => match service {
                        Some(service) => service,
                        None => return,
                    },
                };
                if let Err(e) = supervisor.read().await.restart(&service).await {
                    tracing::error!(service = %service, error = %e, "Restart after a failed liveness probe failed");
                }
            }
        });
    }
    let dns = Arc::new(AgentDns::start(&config.dns, stop.child_token()).await);
    let templates = Arc::new(templates::TemplateManager::new(
        std::path::PathBuf::from(templates::TEMPLATES_DIR),
        PathBuf::from(crate::secrets::AGENT_SECRETS_DIR),
        &node_id,
    ));
    if let Some(domain) = node_identity
        .read()
        .await
        .spiffe_id
        .as_deref()
        .and_then(|id| id.strip_prefix("spiffe://"))
        .and_then(|rest| rest.split('/').next())
    {
        dns.resolver().set_domain(domain).await;
    }
    let wg_manager = WireguardManager::new("wg-fleet", config.mesh.listen_port);
    let peer_manager = Arc::new(RwLock::new(
        PeerManager::new(wg_manager, config.mesh.clone(), &servers[0])
            .with_crls(crls.set().clone()),
    ));
    let policy_enforcer = Arc::new(PolicyEnforcer::new());
    {
        // Egress rules name unit cgroups, which a restart replaces.
        let policy_enforcer = policy_enforcer.clone();
        let stop = stop.child_token();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tick.tick() => policy_enforcer.refresh().await,
                }
            }
        });
    }
    let netns_manager = Arc::new(netns::NamespaceNetworkManager::new());
    let volumes = Arc::new(
        storage::VolumeManager::new(&config.data_dir, config.ca_cert_pem.clone())
            .with_crls(crls.set().clone()),
    );
    let images = Arc::new(images::ImageManager::new(
        &config.data_dir,
        Path::new(crate::secrets::AGENT_SECRETS_DIR),
    ));
    // Peers pull the volumes of services moving away from here; transfers
    // need node SVIDs, so there is no listener without a CA.
    if config.ca_cert_pem.is_some() {
        let listen = std::net::SocketAddr::from(([0, 0, 0, 0], migrate::VOLUME_TRANSFER_PORT));
        let (volumes, identity, stop) =
            (volumes.clone(), node_identity.clone(), stop.child_token());
        tokio::spawn(async move {
            if let Err(e) = migrate::serve(listen, volumes, identity, stop).await {
                tracing::error!(%listen, error = %e, "Volume transfer listener failed");
            }
        });
    }

    // Pre-allocate strings used in every heartbeat to avoid per-tick allocations
    let version: Arc<str> = Arc::from(env!("CARGO_PKG_VERSION"));

    // Spawn SPIFFE Workload API socket listener
    let wapi_mgr = workload_mgr.clone();
    let wapi_shutdown = stop.child_token();
    tokio::spawn(async move {
        if let Err(e) =
            crate::spiffe::socket::serve_workload_api(wapi_mgr, None, wapi_shutdown).await
        {
            tracing::error!(error = %e, "Workload API socket failed");
        }
    });

    let agent = Components {
        node_id,
        local_state,
        workload_mgr,
        pending_keys,
        supervisor,
        secret_injector,
        health_checker,
        dns,
        templates,
        peer_manager,
        policy_enforcer,
        netns_manager,
        volumes,
        images,
        node_identity,
        version,
        crls,
    };

    let mut attempt: u32 = 0;
    let (mut target, mut index) = (servers[0].clone(), 0);
    loop {
        let mut connected = false;
        let result = agent.session(&config, &target, &stop, &mut connected).await;
        if stop.is_cancelled() {
            return Ok(());
        }
        if connected {
            attempt = 0;
        }
        // A follower names the leader: go there next, without backing off
        // further. Otherwise try the next server.
        let (next, next_index, redirected) =
            bootstrap::next_server(&servers, index, result.as_ref().err());
        let delay = if redirected {
            RECONNECT_BASE
        } else {
            let delay = reconnect_delay(attempt);
            attempt = attempt.saturating_add(1);
            delay
        };
        let previous = std::mem::replace(&mut target, next);
        index = next_index;
        match result {
            // The server revoked this node: its SVID is no use any more.
            Err(e) if crls::is_revocation(&e) => {
                tracing::error!(server = %previous, error = %e, "This node was revoked");
                if let Err(io) = agent.node_identity.write().await.discard_revoked().await {
                    tracing::error!(error = %io, "Cannot set the revoked node SVID aside");
                }
                match agent.rejoin(&config, &servers).await {
                    Ok(true) => {
                        attempt = 0;
                        continue;
                    }
                    Ok(false) => {
                        return Err(e.context(format!(
                            "this node was revoked; create a join token with \
                             `ekafleet token create --type agent --node {}` \
                             and start the agent with --join-token-file",
                            agent.node_id
                        )));
                    }
                    Err(join) => {
                        return Err(join.context("this node was revoked and could not re-join"));
                    }
                }
            }
            // The server's TLS refused this node's certificate as revoked.
            // Unauthenticated: re-join if given a join token, else retry.
            Err(e) if crls::is_revoked_alert(&e) => match agent.rejoin(&config, &servers).await {
                Ok(true) => {
                    attempt = 0;
                    continue;
                }
                Ok(false) => tracing::error!(
                    server = %previous,
                    retry_in = ?delay,
                    "The server refused this node's certificate as revoked; restart the \
                     agent with a new join token (--join-token-file) to re-join"
                ),
                Err(join) => tracing::error!(
                    server = %previous,
                    error = %join,
                    retry_in = ?delay,
                    "The server refused this node's certificate as revoked, and re-joining failed"
                ),
            },
            Err(e) if redirected => {
                tracing::info!(server = %previous, leader = %target, error = %e, "Following the leader");
            }
            Ok(()) => {
                tracing::warn!(server = %previous, retry_in = ?delay, "Disconnected from the server")
            }
            // Retrying cannot fix a refused identity; exit and let the
            // supervisor (or operator) act on it.
            Err(e) if is_rejection(&e) => {
                return Err(e.context("the server refused this agent's credentials"));
            }
            Err(e) => {
                tracing::warn!(server = %previous, error = %e, retry_in = ?delay, "Disconnected from the server")
            }
        }
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// Whether `e` is the server refusing the agent's credentials, as opposed
/// to a transport failure worth retrying.
fn is_rejection(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause.downcast_ref::<tonic::Status>().is_some_and(|status| {
            matches!(
                status.code(),
                tonic::Code::Unauthenticated | tonic::Code::PermissionDenied
            )
        })
    })
}

/// `RECONNECT_BASE · 2^attempt`, capped at `RECONNECT_MAX`, minus up to
/// half of it at random so a fleet that lost its server does not reconnect
/// in lockstep.
fn reconnect_delay(attempt: u32) -> Duration {
    use ring::rand::SecureRandom;
    let full = RECONNECT_BASE
        .saturating_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX))
        .min(RECONNECT_MAX);
    let mut byte = [0u8; 1];
    let jitter = match ring::rand::SystemRandom::new().fill(&mut byte) {
        Ok(()) => full.mul_f64(f64::from(byte[0]) / 255.0 / 2.0),
        Err(_) => Duration::ZERO,
    };
    full - jitter
}

impl Components {
    /// Join again with the configured join token, replacing the node SVID.
    /// `Ok(false)` when the agent was given no join token (or CA).
    async fn rejoin(&self, config: &AgentConfig, servers: &[String]) -> anyhow::Result<bool> {
        let (Some(join_token), Some(ca_pem)) = (&config.join_token, &config.ca_cert_pem) else {
            return Ok(false);
        };
        let host_key = bootstrap::load_host_key(&config.host_key_file);
        let mut identity = self.node_identity.write().await;
        bootstrap::join_any(
            servers,
            ca_pem,
            self.crls.set(),
            &self.node_id,
            join_token,
            host_key.as_ref(),
            &mut identity,
        )
        .await?;
        tracing::info!(node_id = %self.node_id, "Re-joined the fleet with the join token");
        Ok(true)
    }
}

/// Agent state that outlives any one control stream.
struct Components {
    node_id: String,
    local_state: Arc<RwLock<LocalState>>,
    workload_mgr: Arc<WorkloadManager>,
    pending_keys: Arc<RwLock<PendingKeyStore>>,
    supervisor: Arc<RwLock<supervisor::Supervisor>>,
    secret_injector: Arc<RwLock<SecretInjector>>,
    health_checker: HealthChecker,
    dns: Arc<AgentDns>,
    templates: Arc<templates::TemplateManager>,
    peer_manager: Arc<RwLock<PeerManager>>,
    policy_enforcer: Arc<PolicyEnforcer>,
    netns_manager: Arc<netns::NamespaceNetworkManager>,
    volumes: Arc<storage::VolumeManager>,
    images: Arc<images::ImageManager>,
    node_identity: Arc<RwLock<NodeIdentity>>,
    version: Arc<str>,
    crls: crls::AgentCrls,
}

impl Components {
    /// One control stream: connect, run until it fails, ends, or `stop`.
    /// Sets `connected` once the server accepted the stream.
    async fn session(
        &self,
        config: &AgentConfig,
        server: &str,
        stop: &CancellationToken,
        connected: &mut bool,
    ) -> anyhow::Result<()> {
        let Components {
            node_id,
            local_state,
            workload_mgr,
            pending_keys,
            supervisor,
            secret_injector,
            health_checker,
            dns,
            templates,
            peer_manager,
            policy_enforcer,
            netns_manager,
            volumes,
            images,
            node_identity,
            version,
            crls,
        } = self;
        let use_mtls = node_identity.read().await.has_valid_svid();

        let channel = if let Some(ca_pem) = &config.ca_cert_pem {
            let svid = match &*node_identity.read().await {
                NodeIdentity {
                    cert_pem: Some(cert),
                    key_pem: Some(key),
                    ..
                } if use_mtls => {
                    tracing::info!("Using node SVID for mTLS authentication");
                    Some((cert.clone(), key.clone()))
                }
                _ => None,
            };
            let svid = svid
                .as_ref()
                .map(|(cert, key)| (cert.as_str(), key.as_str()));
            bootstrap::connect_control(server, ca_pem, crls.set(), svid, |e| {
                e.http2_keep_alive_interval(Duration::from_secs(20))
                    .keep_alive_timeout(Duration::from_secs(10))
                    .tcp_keepalive(Some(Duration::from_secs(60)))
            })
            .await?
        } else {
            // Plaintext fallback (development only)
            tracing::warn!("Connecting without TLS — use --ca-cert in production");
            let endpoint = format!("http://{server}");
            tonic::transport::Endpoint::from_shared(endpoint)?
                .http2_keep_alive_interval(Duration::from_secs(20))
                .keep_alive_timeout(Duration::from_secs(10))
                .tcp_keepalive(Some(Duration::from_secs(60)))
                .connect()
                .await?
        };

        // With a node SVID, authentication is the TLS client certificate and no
        // metadata is sent. Without one (dev only) the bearer token is attached.
        let bearer: Option<tonic::metadata::MetadataValue<_>> = match &config.token {
            Some(token) if !use_mtls => Some(format!("Bearer {}", token.as_str()).parse()?),
            _ => None,
        };
        let mut client: closures::AgentClient =
            FleetControlClient::with_interceptor(channel, closures::AgentAuth { bearer });

        // Channel for outgoing messages to server
        let (tx, rx) = mpsc::channel::<AgentMessage>(64);

        // Send initial heartbeat
        tx.send(AgentMessage {
            payload: Some(Payload::Heartbeat(Heartbeat {
                node_id: node_id.clone(),
                timestamp: now_epoch(),
                available_resources: Some(collect_resources()),
                pool: String::new(),
                version: version.to_string(),
            })),
        })
        .await?;

        // JWT-SVID requests from the Workload API go out on this connection.
        workload_mgr.jwt_broker().set_sender(tx.clone()).await;

        // Open bidirectional stream
        let response = client.stream_control(ReceiverStream::new(rx)).await?;
        let mut inbound = response.into_inner();
        *connected = true;
        tracing::info!(%server, "Connected to the server");

        // Ends this session's background tasks when the stream goes away.
        let shutdown = stop.child_token();
        let _end_session = shutdown.clone().drop_guard();

        // Spawn heartbeat sender
        let heartbeat_tx = tx.clone();
        let hb_node_id: Arc<str> = Arc::from(node_id.as_str());
        let hb_version = version.clone();
        let hb_shutdown = shutdown.child_token();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = hb_shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let msg = AgentMessage {
                    payload: Some(Payload::Heartbeat(Heartbeat {
                        node_id: hb_node_id.to_string(),
                        timestamp: now_epoch(),
                        available_resources: Some(collect_resources()),
                        pool: String::new(),
                        version: hb_version.to_string(),
                    })),
                };
                if heartbeat_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        // Spawn periodic status reporter
        let status_tx = tx.clone();
        let status_node_id: Arc<str> = Arc::from(node_id.as_str());
        let status_state = local_state.clone();
        let status_supervisor = supervisor.clone();
        let status_shutdown = shutdown.child_token();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = status_shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let state = status_state.read().await;
                let service_list: Vec<(String, String)> = state
                    .desired_services
                    .iter()
                    .map(|(name, spec)| (name.clone(), spec.store_path.clone()))
                    .collect();
                drop(state);

                // Query actual systemd state for each service
                let sv = status_supervisor.read().await;
                let mut running = Vec::with_capacity(service_list.len());
                for (name, store_path) in &service_list {
                    let actual_state = sv.service_state(name).await;
                    running.push(crate::proto::ServiceInstance {
                        service_name: name.clone(),
                        instance_id: format!("{}-{}", name, status_node_id),
                        store_path: store_path.clone(),
                        state: actual_state as i32,
                    });
                }
                drop(sv);

                let msg = AgentMessage {
                    payload: Some(Payload::Status(StatusReport {
                        node_id: status_node_id.to_string(),
                        running_services: running,
                        current_system_path: String::new(),
                    })),
                };
                if status_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        // Spawn SVID renewal checker
        let renewal_tx = tx.clone();
        let renewal_node_id: Arc<str> = Arc::from(node_id.as_str());
        let renewal_mgr = workload_mgr.clone();
        let renewal_keys = pending_keys.clone();
        let renewal_shutdown = shutdown.child_token();
        let renewal_identity = node_identity.clone();
        let renewal_mtls = use_mtls;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = renewal_shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                if renewal_mtls && renewal_identity.read().await.needs_renewal() {
                    helpers::request_node_svid(&renewal_keys, &renewal_tx, &renewal_node_id).await;
                }
                let renewals = renewal_mgr.needs_renewal().await;
                for service_name in renewals {
                    helpers::request_service_svid(
                        &renewal_mgr,
                        &renewal_keys,
                        &renewal_tx,
                        &renewal_node_id,
                        &service_name,
                    )
                    .await;
                }
            }
        });

        // Spawn periodic health reporter
        let health_tx = tx.clone();
        let health_node_id: Arc<str> = Arc::from(node_id.as_str());
        let health_checker_clone = health_checker.clone();
        let health_shutdown = shutdown.child_token();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = health_shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let services = health_checker_clone.reports(&health_node_id).await;
                if services.is_empty() {
                    continue;
                }
                let msg = AgentMessage {
                    payload: Some(Payload::Health(HealthReport {
                        node_id: health_node_id.to_string(),
                        services,
                    })),
                };
                if health_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        metrics::spawn_reporter(
            Arc::from(node_id.as_str()),
            config.data_dir.clone(),
            local_state.clone(),
            tx.clone(),
            shutdown.child_token(),
        );

        // Service closures are fetched off the message loop (a fetch can
        // take minutes); a desired state is applied once its closures are
        // here, and a newer one waiting for the fetch replaces an older one.
        let mut fetches = latest::Latest::new(|mut ds: crate::proto::DesiredState| {
            let client = &client;
            async move {
                let previous = local_state.read().await.desired_services.clone();
                ds.services = handlers::fetch_service_closures(
                    client,
                    std::mem::take(&mut ds.services),
                    &ds.cache_public_key,
                    &previous,
                )
                .await;
                ds
            }
        });

        // Process incoming server messages until stream ends or shutdown
        loop {
            tokio::select! {
                _ = stop.cancelled() => {
                    tracing::info!("Agent shutting down");
                    break;
                }
                // Start services whose volume hold ended (e.g. an export
                // that was never pulled: the service stayed here).
                _ = volumes.hold_ended() => {
                    handlers::converge_services(
                        supervisor,
                        local_state,
                        secret_injector,
                        templates,
                        dns,
                        volumes,
                        images,
                    )
                    .await;
                }
                // An image pull finished (or is due for a retry).
                _ = images.ready() => {
                    handlers::converge_services(
                        supervisor,
                        local_state,
                        secret_injector,
                        templates,
                        dns,
                        volumes,
                        images,
                    )
                    .await;
                }
                ds = fetches.next() => {
                    handlers::handle_server_message(
                        crate::proto::server_message::Payload::DesiredState(ds),
                        supervisor,
                        local_state,
                        workload_mgr,
                        pending_keys,
                        node_identity,
                        secret_injector,
                        dns,
                        templates,
                        peer_manager,
                        policy_enforcer,
                        health_checker,
                        netns_manager,
                        volumes,
                        images,
                        crls,
                        &tx,
                        node_id,
                    )
                    .await;
                }
                result = inbound.message() => {
                    match result? {
                        Some(msg) => {
                            let told_revoked = matches!(
                                &msg.payload,
                                Some(crate::proto::server_message::Payload::CrlUpdate(u)) if u.revoked
                            );
                            let generation = crls.set().generation();
                            if let Some(crate::proto::server_message::Payload::DesiredState(ds)) =
                                msg.payload
                            {
                                fetches.submit(ds);
                            } else if let Some(payload) = msg.payload {
                                handlers::handle_server_message(
                                    payload,
                                    supervisor,
                                    local_state,
                                    workload_mgr,
                                    pending_keys,
                                    node_identity,
                                    secret_injector,
                                    dns,
                                    templates,
                                    peer_manager,
                                    policy_enforcer,
                                    health_checker,
                                    netns_manager,
                                    volumes,
                                    images,
                                    crls,
                                    &tx,
                                    node_id,
                                )
                                .await;
                            }
                            if told_revoked
                                || (crls.set().generation() != generation
                                    && node_identity.read().await.revoked_by(crls.set()))
                            {
                                return Err(crls::NodeRevoked.into());
                            }
                        }
                        None => {
                            anyhow::bail!("server stream ended");
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_credential_rejections_stop_reconnecting() {
        let refused = anyhow::Error::from(tonic::Status::unauthenticated("no"));
        assert!(is_rejection(&refused.context("opening the stream")));
        assert!(is_rejection(&anyhow::Error::from(
            tonic::Status::permission_denied("no")
        )));
        assert!(!is_rejection(&anyhow::Error::from(
            tonic::Status::unavailable("down")
        )));
        assert!(!is_rejection(&anyhow::anyhow!("server stream ended")));
    }

    #[test]
    fn reconnect_delay_backs_off_with_jitter_up_to_the_cap() {
        for attempt in 0..40 {
            let full = RECONNECT_BASE
                .saturating_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX))
                .min(RECONNECT_MAX);
            let delay = reconnect_delay(attempt);
            assert!(delay <= full, "attempt {attempt}: {delay:?} > {full:?}");
            assert!(
                delay >= full / 2,
                "attempt {attempt}: {delay:?} < half of {full:?}"
            );
        }
        assert!(reconnect_delay(0) <= RECONNECT_BASE);
        assert!(reconnect_delay(30) >= RECONNECT_MAX / 2);
    }
}
