pub mod access_audit;
pub mod admission;
mod agent_msg;
pub mod alerts;
pub mod api;
mod api_system;
pub mod apply;
pub mod audit;
pub mod autoscaler;
pub mod bluegreen;
pub mod bootstrap;
pub mod cache;
pub mod cloud;
pub mod controller;
pub mod deployer;
pub mod dns;
pub mod dynamic;
pub mod events;
pub mod external;
pub mod federation;
pub mod flake_watch;
pub mod fleetkey;
pub mod http_tls;
pub mod identity;
pub mod images;
pub mod ingress;
pub mod keybundle;
pub mod leadership;
mod membership;
pub mod mesh;
pub mod moves;
pub mod netpolicy;
pub mod nix;
pub mod oidc;
pub mod policy;
pub mod raft_rpc;
pub mod rbac;
pub mod rebalance;
pub mod reconciler;
pub mod rest;
pub mod revocation;
pub mod scaling;
pub mod scheduler;
pub mod seal;
pub mod secrets;
pub mod state;
pub mod transit;
pub mod volumes;
pub mod webhook;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use state::FleetState;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::attestation::join_token::JoinTokenStore;
use crate::ca::CaSigner;
use crate::ca::issuer::CertIssuer;
use crate::ca::signer::{DirectCaSigner, RemoteCaSigner};
use crate::raft::state::FleetStateMachine;

pub struct ServerConfig {
    pub data_dir: PathBuf,
    /// This server's Raft node id.
    pub node_id: crate::raft::consensus::NodeId,
    /// The servers of a new cluster, this one included, by node id: their
    /// gRPC addresses as the others reach them. Only read on first boot;
    /// afterwards membership lives in the Raft log (`ekafleet raft`).
    /// Empty runs a one-server cluster.
    pub peers: std::collections::BTreeMap<crate::raft::consensus::NodeId, String>,
    pub grpc_listen: String,
    /// The gRPC address other servers and agents reach this server on,
    /// recorded in the Raft membership. Defaults to this server's entry
    /// in `peers`, else `grpc_listen` (its host replaced by the hostname
    /// when it is unspecified, like `0.0.0.0`).
    pub raft_addr: Option<String>,
    pub http_listen: String,
    pub token: String,
    /// Trust domain for SPIFFE identities (e.g., "fleet.internal").
    pub domain: String,
    /// Path to a CA signer Unix socket. When set, the server connects to
    /// an external `ca-signer` daemon instead of loading the CA key in-process.
    pub ca_socket: Option<PathBuf>,
    /// Accept agents authenticated by a bearer token instead of a node SVID.
    /// Only `ekafleet dev` sets this.
    pub allow_bearer_agents: bool,
    /// Also run an agent for this host in-process.
    pub embedded_agent: Option<EmbeddedAgentConfig>,
    /// Where federation peers fetch this cluster's trust bundles and
    /// exported services; `None` runs no federation listener.
    pub federation_listen: Option<std::net::SocketAddr>,
    /// How long a node may go without a heartbeat before the leader
    /// evicts it and reschedules its services. At least
    /// [`MIN_NODE_EVICTION_TIMEOUT`].
    pub node_eviction_timeout: std::time::Duration,
    /// How the REST API is served.
    pub http_tls: http_tls::HttpTls,
    /// Shared secret GitHub and GitLab push webhooks prove themselves with
    /// to `POST /v1/flake-watch/check`; `None` accepts only bearer tokens.
    pub flake_webhook_secret_file: Option<PathBuf>,
    /// Single sign-on: `ekafleet login` trades an ID token from this
    /// identity provider for a short-lived ACL token. `None` disables it.
    pub oidc: Option<crate::oidc::OidcSettings>,
}

/// The in-process agent of `ekafleet server --embedded-agent` and
/// `ekafleet dev`. It connects to its own server over loopback like any
/// other node, authenticating over mTLS with a node SVID the server signs
/// for it directly when it has no valid one (no join token involved).
pub struct EmbeddedAgentConfig {
    pub node_name: String,
    pub data_dir: PathBuf,
    pub mesh: crate::mesh::peers::MeshSettings,
    pub dns: crate::dns::agent::DnsSettings,
}

/// The node id of a server not given `--node-id`.
pub const DEFAULT_NODE_ID: crate::raft::consensus::NodeId = 1;

/// Dead-node eviction timeout of a server not given
/// `--node-eviction-timeout`.
pub const DEFAULT_NODE_EVICTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The shortest eviction timeout: well above the 15s after which a node
/// already shows unhealthy (agents heartbeat every 5s), so a few dropped
/// heartbeats never evict a node.
pub const MIN_NODE_EVICTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often to look for nodes past `timeout`: a quarter of it, between 5s
/// and 60s, so a node is evicted at most about a quarter late.
fn eviction_check_interval(timeout: std::time::Duration) -> std::time::Duration {
    (timeout / 4).clamp(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(60),
    )
}

/// `1=10.0.0.1:7400,2=10.0.0.2:7400` → node id → address.
pub fn parse_peers(
    peers: &str,
) -> anyhow::Result<std::collections::BTreeMap<crate::raft::consensus::NodeId, String>> {
    let mut parsed = std::collections::BTreeMap::new();
    for entry in peers.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, addr) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("peer '{entry}' is not <node-id>=<host:port>"))?;
        let id: crate::raft::consensus::NodeId = id
            .trim()
            .parse()
            .ok()
            .filter(|id| *id > 0)
            .ok_or_else(|| anyhow::anyhow!("peer '{entry}': node ids are positive integers"))?;
        let addr = addr.trim();
        if addr
            .rsplit_once(':')
            .is_none_or(|(host, port)| host.is_empty() || port.parse::<u16>().is_err())
        {
            anyhow::bail!("peer '{entry}': address must be host:port");
        }
        if parsed.insert(id, addr.to_string()).is_some() {
            anyhow::bail!("peer node id {id} is listed twice");
        }
    }
    Ok(parsed)
}

/// The Raft members of a new cluster, and this server's address in it.
fn initial_members(
    config: &ServerConfig,
) -> anyhow::Result<(
    std::collections::BTreeMap<crate::raft::consensus::NodeId, openraft::BasicNode>,
    String,
)> {
    if config.peers.is_empty() {
        let addr = match &config.raft_addr {
            Some(addr) => addr.clone(),
            None => reachable_listen_addr(&config.grpc_listen, crate::agent::system_hostname)?,
        };
        return Ok((
            [(config.node_id, openraft::BasicNode::new(&addr))].into(),
            addr,
        ));
    }
    let addr = config.peers.get(&config.node_id).cloned().ok_or_else(|| {
        anyhow::anyhow!(
            "--peers must list this server's own node id {} with its address",
            config.node_id
        )
    })?;
    if let Some(raft_addr) = &config.raft_addr
        && *raft_addr != addr
    {
        anyhow::bail!(
            "--raft-addr {raft_addr} differs from this server's address {addr} in --peers"
        );
    }
    let members = config
        .peers
        .iter()
        .map(|(id, addr)| (*id, openraft::BasicNode::new(addr)))
        .collect();
    Ok((members, addr))
}

/// `listen` as others can dial it: an unspecified host (`0.0.0.0`, `[::]`)
/// becomes `hostname()`.
fn reachable_listen_addr(
    listen: &str,
    hostname: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    match listen.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.ip().is_unspecified() => {
            let host = hostname()?;
            tracing::info!(
                %listen,
                advertised = %format!("{host}:{}", addr.port()),
                "Advertising this server by hostname; set --raft-addr to choose the address"
            );
            Ok(format!("{host}:{}", addr.port()))
        }
        _ => Ok(listen.to_string()),
    }
}

/// Correct this server's address in the Raft membership (on the leader):
/// servers from before `--raft-addr` may have recorded `0.0.0.0`.
async fn record_own_address(raft: &crate::raft::consensus::Raft, addr: &str) {
    let metrics = raft.metrics().borrow().clone();
    let recorded = metrics
        .membership_config
        .membership()
        .get_node(&metrics.id)
        .map(|n| n.addr.clone());
    if recorded.as_deref().is_none_or(|r| r == addr) {
        return;
    }
    let change =
        openraft::ChangeMembers::SetNodes([(metrics.id, openraft::BasicNode::new(addr))].into());
    match raft.change_membership(change, false).await {
        Ok(_) => tracing::info!(
            old = recorded.as_deref().unwrap_or_default(),
            new = %addr,
            "Recorded this server's address in the Raft membership"
        ),
        Err(e) => tracing::warn!(error = %e, "Could not record this server's address"),
    }
}

pub async fn run(config: ServerConfig) -> anyhow::Result<()> {
    if config.node_eviction_timeout < MIN_NODE_EVICTION_TIMEOUT {
        anyhow::bail!(
            "node eviction timeout {}s is below the minimum of {}s",
            config.node_eviction_timeout.as_secs(),
            MIN_NODE_EVICTION_TIMEOUT.as_secs()
        );
    }
    tracing::info!(
        data_dir = %config.data_dir.display(),
        node_id = config.node_id,
        peers = ?config.peers,
        grpc = %config.grpc_listen,
        http = %config.http_listen,
        ca_socket = ?config.ca_socket,
        "Starting ekafleet server"
    );

    let grpc_addr = config.grpc_listen.parse()?;
    let http_addr = config.http_listen.parse()?;

    // Apply configurable Nix timeouts and --option passthrough from the
    // environment before any Nix invocation runs.
    nix::init_options(nix::NixOptions::from_env());

    // Build the CA signer — either in-process or remote
    let ca: Arc<dyn CaSigner> = if let Some(socket_path) = &config.ca_socket {
        tracing::info!(socket = %socket_path.display(), "Using remote CA signer");
        Arc::new(RemoteCaSigner::new(socket_path))
    } else {
        tracing::info!("Using in-process CA (embedded mode)");
        let root_ca = crate::ca::persist::open_ca(&config.data_dir, &config.domain).await?;
        crate::ca::persist::spawn_intermediate_renewal(root_ca.clone(), config.data_dir.clone());
        let jwt = crate::ca::persist::open_jwt_signer(&config.data_dir).await?;
        Arc::new(DirectCaSigner::new(root_ca, jwt))
    };

    // Generate or load server identity
    let server_id = get_server_id(&config.data_dir).await?;
    tracing::info!(server_id = %server_id, domain = %config.domain, "Server identity established");

    // Issue a server SVID for gRPC TLS: spiffe://<domain>/server/<server-id>,
    // renewed before it expires.
    let (server_cert_pem, ca_chain_pem, expires_at) = ca.issue_server_svid(&server_id).await?;
    let server_identity = identity::ServerIdentity::from_pem(
        zeroize::Zeroizing::new(String::from_utf8(server_cert_pem)?),
        expires_at,
    )?;

    let tls = api::TlsConfig {
        identity: server_identity.clone(),
        ca_cert_pem: String::from_utf8(ca_chain_pem)?,
        crls: crate::ca::crl::CrlSet::new(),
    };
    let client_ca = tls.ca_cert_pem.clone();

    // The REST API carries bearer tokens: HTTPS unless turned off, with
    // the operator's certificate when given, else the server SVID.
    let mut http_cert_files = None;
    let http_tls: Option<Arc<dyn rustls::server::ResolvesServerCert>> = match &config.http_tls {
        http_tls::HttpTls::Off => {
            tracing::warn!("REST API served over plain HTTP: bearer tokens are sent in the clear");
            None
        }
        http_tls::HttpTls::Svid => Some(Arc::new(server_identity.clone())),
        http_tls::HttpTls::Files { cert, key } => {
            let loaded = http_tls::FileCertificate::load(cert.clone(), key.clone())?;
            http_cert_files = Some(loaded.clone());
            Some(Arc::new(loaded))
        }
    };

    let fleet_state = FleetState::new();

    // Initialize certificate issuer for SPIFFE SVID issuance. It authorizes
    // service SVIDs against the per-node assignments the reconciler publishes.
    let cert_issuer = CertIssuer::with_assignments(ca.clone(), fleet_state.service_assignments());

    let trust_bundle_pem = ca.trust_bundle_pem().await?;
    let jwt_bundle = ca.jwt_bundle().await?;

    // Generate or load fleet encryption key for secret distribution
    let fleet_key = get_or_create_fleet_key(&config.data_dir).await?;

    let event_store = events::EventStore::new();
    let metrics = crate::metrics::aggregator::MetricsAggregator::new();
    let alert_evaluator = crate::metrics::alerting::AlertEvaluator::new();
    // The audit trail is a security record: refuse to start without it.
    let audit_log = audit::AuditLog::open(&config.data_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot open the audit log in {}: {e}",
            config.data_dir.join("audit").display()
        )
    })?;

    // Initialize RBAC token store with persistence and load any saved tokens
    let token_store = rbac::TokenStore::with_persistence(&config.data_dir);
    if let Err(e) = token_store.load().await {
        tracing::warn!(error = %e, "Failed to load persisted tokens, starting fresh");
    }
    token_store
        .register(&config.token, rbac::Role::Admin, rbac::INITIAL_ADMIN_TOKEN)
        .await;

    // Initialize Raft state machine and cloud infrastructure.
    // The ScalingActuator is started later when a fleet config is available
    // (via `ekafleet apply --watch`), since it needs the pool/cloud configuration
    // from the evaluated Nix config. See cloud::actuator::ScalingActuator.
    // Fleet state persists in an encrypted, write-ahead Raft log plus
    // snapshots under a dedicated storage key (fleet-key rotation must not
    // strand it). Storage written by older versions under the fleet key is
    // read with it once and re-encrypted. Unreadable state is fatal: the
    // server never silently starts over with an empty fleet.
    let raft_storage = {
        let raft_key = get_or_create_key(&config.data_dir, "raft-key", "Raft storage key").await?;
        let raft_key = key_array(&raft_key)?;
        let legacy_key = key_array(&fleet_key)?;
        let storage = crate::raft::storage::RaftStorage::new(&config.data_dir, &raft_key)
            .with_legacy_key(&legacy_key);
        storage
            .initialize()
            .await
            .map_err(|e| anyhow::anyhow!("initialize Raft storage: {e}"))?;
        Arc::new(storage)
    };
    // Every write goes through Raft consensus. A server without peers is a
    // one-member cluster.
    let raft_state = FleetStateMachine::new();
    let (members, advertise) = initial_members(&config)?;
    let network = raft_rpc::GrpcNetwork::new(
        server_identity.clone(),
        &tls.ca_cert_pem,
        &config.domain,
        tls.crls.clone(),
    )?;
    let raft = crate::raft::consensus::boot(
        &raft_state,
        raft_storage.clone(),
        config.node_id,
        &advertise,
        network.clone(),
        crate::raft::consensus::raft_config(&config.domain)?,
    )
    .await
    .map_err(|e| {
        anyhow::anyhow!(
            "cannot load fleet state from {}: {e}. Refusing to start with empty state; \
             restore the data directory from backup, or move {} aside to start over",
            config.data_dir.join("raft").display(),
            config.data_dir.join("raft").display(),
        )
    })?;
    let alone = members.len() == 1;
    let forming = {
        let (raft, network) = (raft.clone(), network.clone());
        async move {
            crate::raft::consensus::form_cluster(&raft, members, |id, node| {
                let network = network.clone();
                async move {
                    use crate::raft::consensus::PeerState;
                    match network.status(&node.addr).await {
                        // Any member or log means it belongs to a cluster.
                        Ok(s) if !s.members.is_empty() || s.last_log_index > 0 => {
                            PeerState::Clustered
                        }
                        Ok(_) => PeerState::Empty,
                        Err(e) => {
                            tracing::debug!(peer = id, addr = %node.addr, error = %e, "Peer not reachable");
                            PeerState::Unreachable
                        }
                    }
                }
            })
            .await
        }
    };
    // A one-server cluster leads at once; serve only once it does. With
    // peers, this server serves (as a follower until elected) while it
    // waits for enough of them to form the cluster.
    if alone {
        forming
            .await
            .map_err(|e| anyhow::anyhow!("form the Raft cluster: {e}"))?;
    } else {
        tokio::spawn(async move {
            if let Err(e) = forming.await {
                tracing::error!(error = %e, "Could not form the Raft cluster");
            }
        });
    }
    if alone {
        crate::raft::consensus::wait_leading(&raft, std::time::Duration::from_secs(30))
            .await
            .map_err(|e| anyhow::anyhow!("Raft did not elect this server: {e}"))?;
    }
    let leadership = leadership::Leadership::new(raft.clone());
    // Tokens created through the API live in Raft; `--token` stays local.
    let token_store = token_store.with_replication(raft_state.clone());

    // A fleet key rotation interrupted by a crash leaves its key staged.
    let staged_key = if config.data_dir.join(secrets::NEXT_FLEET_KEY_FILE).exists() {
        Some(
            get_or_create_key(
                &config.data_dir,
                secrets::NEXT_FLEET_KEY_FILE,
                "staged fleet encryption key",
            )
            .await?,
        )
    } else {
        None
    };
    let fleet_key =
        secrets::settle_fleet_key(&config.data_dir, fleet_key, staged_key, &raft_state).await?;

    let instance_tracker = cloud::instance_tracker::InstanceTracker::new(raft_state.clone());
    let join_token_store =
        JoinTokenStore::with_persistence(&config.data_dir).with_replication(raft_state.clone());
    if let Err(e) = join_token_store.load().await {
        tracing::warn!(error = %e, "Failed to load persisted join tokens, starting fresh");
    }

    let binary_cache = cache::BinaryCache::open(&config.data_dir, &config.domain).await?;

    // Create a cancellation token for graceful shutdown
    let shutdown = CancellationToken::new();
    if let Some(files) = &http_cert_files {
        files.spawn_reload(http_tls::RELOAD_CHECK, shutdown.clone());
    }
    server_identity.spawn_renewal(ca.clone(), server_id.clone(), shutdown.child_token());
    revocation::spawn_crl_sync(
        raft_state.clone(),
        tls.crls.clone(),
        revocation::root_ders(&trust_bundle_pem),
        shutdown.child_token(),
    );

    let agent_ca_pem = trust_bundle_pem.clone();
    let revocation_writer = revocation::RevocationWriter::new(
        raft_state.clone(),
        leadership.clone(),
        network.clone(),
        &server_id,
    );

    // Start gRPC and HTTP servers concurrently
    let federation_view = federation::FederationView::new();
    let flake_watcher = flake_watch::FlakeWatcher::new();
    let flake_webhook_secret = match &config.flake_webhook_secret_file {
        Some(path) => flake_watch::WebhookSecret::load(path).map_err(|e| {
            anyhow::anyhow!(
                "cannot read the flake webhook secret {}: {e}",
                path.display()
            )
        })?,
        None => flake_watch::WebhookSecret::default(),
    };
    let oidc = match config.oidc {
        Some(settings) => {
            let oidc = Arc::new(
                oidc::OidcAuthenticator::new(settings, token_store.clone(), audit_log.clone())
                    .map_err(|e| anyhow::anyhow!("OIDC: {e}"))?,
            );
            let warm = oidc.clone();
            tokio::spawn(async move { warm.prefetch().await });
            Some(oidc)
        }
        None => None,
    };
    let mut grpc_config = api::GrpcServerConfig {
        addr: grpc_addr,
        tls,
        cert_issuer,
        ca,
        trust_bundle_pem,
        jwt_bundle: jwt_bundle.clone(),
        domain: config.domain,
        fleet_key,
        join_token_store,
        raft_state,
        instance_tracker: instance_tracker.clone(),
        event_store: event_store.clone(),
        data_dir: config.data_dir.clone(),
        allow_bearer_agents: config.allow_bearer_agents,
        binary_cache: Some(binary_cache),
        metrics: metrics.clone(),
        audit_log: audit_log.clone(),
        federation: federation_view.clone(),
        federation_listen: config.federation_listen,
        leadership: leadership.clone(),
        leader_tasks: Box::new(|_| {}),
        flake_watcher: flake_watcher.clone(),
        revocation_writer: revocation_writer.clone(),
        oidc: oidc.clone(),
    };

    let grpc_shutdown = shutdown.clone();
    let http_shutdown = shutdown.clone();
    let hk_shutdown = shutdown.clone();

    // Spawn housekeeping background task for periodic maintenance
    let hk_deps = HousekeepingDeps {
        fleet_state: fleet_state.clone(),
        join_tokens: grpc_config.join_token_store.clone(),
        raft_state: grpc_config.raft_state.clone(),
        metrics: metrics.clone(),
        alerts: alert_evaluator.clone(),
        audit_log: audit_log.clone(),
    };
    tokio::spawn(async move {
        housekeeping_loop(hk_deps, hk_shutdown).await;
    });
    tokio::spawn(eviction_loop(
        fleet_state.clone(),
        event_store.clone(),
        config.node_eviction_timeout,
        shutdown.clone(),
    ));

    // Started by serve_grpc for each term this server leads.
    let leader_tasks = {
        let (raft_state, fleet_state, events, metrics, alerts) = (
            grpc_config.raft_state.clone(),
            fleet_state.clone(),
            event_store.clone(),
            metrics.clone(),
            alert_evaluator.clone(),
        );
        let federation_view = federation_view.clone();
        let (acl_tokens, join_tokens) = (token_store.clone(), grpc_config.join_token_store.clone());
        let (own_raft, own_addr) = (raft.clone(), advertise.clone());
        Box::new(move |term: CancellationToken| {
            // Tokens persisted locally before they were replicated.
            let (acl_tokens, join_tokens) = (acl_tokens.clone(), join_tokens.clone());
            let (own_raft, own_addr) = (own_raft.clone(), own_addr.clone());
            tokio::spawn(async move {
                record_own_address(&own_raft, &own_addr).await;
                if let Err(e) = acl_tokens.migrate_to_replicated().await {
                    tracing::warn!(error = %e, "Could not move ACL tokens into Raft");
                }
                if let Err(e) = join_tokens.migrate_to_replicated().await {
                    tracing::warn!(error = %e, "Could not move join tokens into Raft");
                }
            });
            let external_health = external::ExternalHealth::new();
            external::ExternalChecker {
                raft_state: raft_state.clone(),
                health: external_health.clone(),
                events: events.clone(),
            }
            .spawn(term.child_token());
            dns::DnsPublisher::new(fleet_state.clone())
                .with_external(raft_state.clone(), external_health)
                .with_federation(federation_view.clone())
                .spawn(term.child_token());
            ingress::IngressPublisher::new(
                fleet_state.clone(),
                raft_state.clone(),
                client_ca.clone(),
            )
            .spawn(term.child_token());
            netpolicy::PolicyPublisher::new(fleet_state.clone(), raft_state.clone())
                .spawn(term.child_token());
            autoscaler::Autoscaler {
                raft_state: raft_state.clone(),
                state: fleet_state.clone(),
                metrics: metrics.clone(),
                events: events.clone(),
            }
            .spawn(term.child_token());
            alerts::AlertLoop {
                raft_state: raft_state.clone(),
                metrics: metrics.clone(),
                evaluator: alerts.clone(),
            }
            .spawn(term.child_token());
        })
    };
    grpc_config.leader_tasks = leader_tasks;

    if let Some(agent) = config.embedded_agent {
        spawn_embedded_agent(
            agent,
            grpc_addr,
            agent_ca_pem,
            grpc_config.ca.clone(),
            EmbeddedLedger {
                raft_state: grpc_config.raft_state.clone(),
                writer: revocation_writer,
            },
            shutdown.child_token(),
        )
        .await?;
    }

    let http_raft_state = grpc_config.raft_state.clone();
    let http_flake_raft_state = grpc_config.raft_state.clone();
    tokio::select! {
        result = api::serve_grpc(grpc_config, fleet_state.clone(), token_store.clone(), grpc_shutdown) => {
            result?;
        }
        result = rest::serve_http(
            http_addr,
            fleet_state,
            event_store,
            token_store,
            metrics,
            alert_evaluator,
            Some(instance_tracker),
            http_raft_state,
            jwt_bundle,
            http_tls,
            audit_log,
            Some(leadership),
            rest::FlakeHook {
                watcher: flake_watcher,
                secret: flake_webhook_secret,
                raft_state: http_flake_raft_state,
                tokens: rbac::TokenStore::new(),
                audit: audit::AuditLog::new(),
            },
            oidc,
            http_shutdown,
        ) => {
            result?;
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Received shutdown signal, stopping server");
            shutdown.cancel();
        }
    }

    if let Err(e) = raft.shutdown().await {
        tracing::warn!(error = %e, "Raft did not shut down cleanly");
    }
    Ok(())
}

/// Where the embedded agent's self-issued node SVID is checked and
/// recorded.
struct EmbeddedLedger {
    raft_state: FleetStateMachine,
    writer: revocation::RevocationWriter,
}

impl EmbeddedLedger {
    /// Sign the embedded agent's node SVID and record it through Raft, and
    /// install it once it is recorded valid. Refused (`Ok(false)`) while
    /// the node is revoked. Recording is retried until there is a leader.
    async fn issue(
        &self,
        ca: &dyn CaSigner,
        identity: &mut crate::agent::NodeIdentity,
        node: &str,
        stop: &CancellationToken,
    ) -> anyhow::Result<bool> {
        if self.raft_state.revocations().node_revoked(node) {
            return Ok(false);
        }
        let csr = crate::ca::csr::generate_node_csr(None, node)
            .map_err(|e| anyhow::anyhow!("embedded agent CSR: {e}"))?;
        let subject = crate::ca::SvidSubject::Agent(node.to_string());
        let (cert, chain, _) = ca
            .sign_csr(&csr.csr_der, &subject, None)
            .await
            .map_err(|e| anyhow::anyhow!("embedded agent node SVID: {e}"))?;
        let cert = String::from_utf8(cert)?;
        let chain = String::from_utf8(chain)?;
        let pem = format!("{}\n{chain}", cert.trim_end());
        let valid = loop {
            match self.writer.record_node_svid(pem.as_bytes(), node).await {
                Ok(valid) => break valid,
                Err(e) => {
                    tracing::info!(node, error = %e, "Cannot record the embedded agent's SVID yet");
                }
            }
            tokio::select! {
                _ = stop.cancelled() => anyhow::bail!("stopped"),
                _ = tokio::time::sleep(revocation::RETRY) => {}
            }
        };
        if !valid {
            return Ok(false);
        }
        identity
            .install(pem, Zeroizing::new(csr.keypair.serialize_pem()))
            .await?;
        tracing::info!(node, "Issued the embedded agent's node SVID");
        Ok(true)
    }
}

/// Start the in-process agent once the gRPC listener accepts connections.
async fn spawn_embedded_agent(
    agent: EmbeddedAgentConfig,
    grpc_addr: std::net::SocketAddr,
    ca_cert_pem: String,
    ca: Arc<dyn CaSigner>,
    ledger: EmbeddedLedger,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    // Dial the listener on loopback when it is bound to every address.
    let ip = match grpc_addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let server_addr = std::net::SocketAddr::new(ip, grpc_addr.port());
    crate::ca::validate_identity_name(&agent.node_name)
        .map_err(|e| anyhow::anyhow!("invalid embedded agent node name: {e}"))?;

    let mut identity = crate::agent::NodeIdentity::new(&agent.data_dir);
    let crls = crate::agent::crls::AgentCrls::load(&agent.data_dir, Some(&ca_cert_pem)).await;
    let joined = identity.load().await
        && identity.certifies_node(&agent.node_name)
        && identity.has_valid_svid()
        && !identity.revoked_by(crls.set());

    let config = crate::agent::AgentConfig {
        server_addr: server_addr.to_string(),
        token: None,
        join_token: None,
        node_name: agent.node_name.clone(),
        data_dir: agent.data_dir,
        ca_cert_pem: Some(ca_cert_pem),
        // The server issues its SVID itself; it never joins with a token.
        host_key_file: crate::attestation::host_key::DEFAULT_HOST_KEY.into(),
        mesh: agent.mesh,
        dns: agent.dns,
    };
    tracing::info!(node = %agent.node_name, server = %server_addr, "Starting embedded agent");
    tokio::spawn(async move {
        // The gRPC server is started right after this; joining needs it up.
        for _ in 0..100 {
            if stop.is_cancelled() || tokio::net::TcpStream::connect(server_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // The server signs its own agent's node SVID (no join token) and
        // records it like any other, through the leader.
        if !joined {
            match ledger
                .issue(ca.as_ref(), &mut identity, &config.node_name, &stop)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(
                        node = %config.node_name,
                        "The embedded agent's node is revoked; not starting it"
                    );
                    return;
                }
                Err(e) => {
                    tracing::error!(error = %e, "Cannot issue the embedded agent's node SVID");
                    return;
                }
            }
        }
        if let Err(e) = crate::agent::run_until(config, stop).await {
            tracing::error!(error = %e, "Embedded agent stopped");
        }
    });
    Ok(())
}

/// Get or create a persistent fleet encryption key (256-bit).
async fn get_or_create_fleet_key(data_dir: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    get_or_create_key(data_dir, "fleet-key", "fleet encryption key").await
}

/// Get or create a persistent 256-bit key at `data_dir/<file>`.
///
/// The key is stored as hex and sealed at rest when a passphrase is configured
/// (see [`seal`]). Legacy plaintext-hex files are read transparently.
/// The returned key is wrapped in [`Zeroizing`] so it is cleared from memory on
/// drop, consistent with how the WireGuard private key is handled.
async fn get_or_create_key(
    data_dir: &Path,
    file: &str,
    what: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let key_path = data_dir.join(file);
    if key_path.exists() {
        let hex_bytes = seal::read_maybe_sealed(&key_path).await?;
        let hex_str = Zeroizing::new(
            String::from_utf8(hex_bytes.to_vec())
                .map_err(|e| anyhow::anyhow!("invalid {what} encoding: {e}"))?
                .trim()
                .to_string(),
        );
        let key: Zeroizing<Vec<u8>> = Zeroizing::new(
            (0..hex_str.len())
                .step_by(2)
                .map(|i| {
                    hex_str
                        .get(i..i + 2)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                })
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| anyhow::anyhow!("invalid {what} hex"))?,
        );
        if key.len() != 32 {
            anyhow::bail!("{what} must be 32 bytes, got {}", key.len());
        }
        tracing::info!("{what} loaded from disk");
        Ok(key)
    } else {
        use ring::rand::{SecureRandom, SystemRandom};
        let rng = SystemRandom::new();
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill(key.as_mut())
            .map_err(|_| anyhow::anyhow!("RNG failure"))?;
        let hex: Zeroizing<String> =
            Zeroizing::new(key.iter().map(|b| format!("{b:02x}")).collect());
        seal::write_maybe_sealed(&key_path, hex.as_bytes(), what).await?;
        tracing::info!("{what} generated and persisted");
        Ok(Zeroizing::new(key.to_vec()))
    }
}

/// Copy a 256-bit key into a fixed-size array that is zeroized on drop.
fn key_array(key: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if key.len() != 32 {
        anyhow::bail!("expected a 256-bit key, got {} bytes", key.len());
    }
    out.copy_from_slice(key);
    Ok(out)
}

/// Dependencies for the periodic housekeeping loop.
struct HousekeepingDeps {
    fleet_state: FleetState,
    join_tokens: JoinTokenStore,
    raft_state: FleetStateMachine,
    metrics: crate::metrics::aggregator::MetricsAggregator,
    alerts: crate::metrics::alerting::AlertEvaluator,
    audit_log: audit::AuditLog,
}

/// Periodic housekeeping loop that runs every 60 seconds to clean up stale
/// resources across all server subsystems.
async fn housekeeping_loop(deps: HousekeepingDeps, shutdown: CancellationToken) {
    let HousekeepingDeps {
        fleet_state,
        join_tokens,
        raft_state,
        metrics,
        alerts,
        audit_log,
    } = deps;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
    let mut tick_count: u64 = 0;

    tracing::info!("Housekeeping background task started");

    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown.cancelled() => {
                tracing::info!("Housekeeping task shutting down");
                return;
            }
        }

        tick_count += 1;

        // 1. Drop expired join tokens
        join_tokens.expire().await;

        // 2. Prune metrics for disconnected nodes
        let active_nodes = fleet_state.connected_node_ids().await;
        metrics.prune_stale_nodes(&active_nodes).await;

        // 3. Prune alert history and expired silences
        alerts.prune_history(1000).await;
        alerts.expire_silences().await;
        audit_log.flush().await;

        // 4. Periodic Raft snapshot and log compaction (every ~100 minutes)
        if tick_count.is_multiple_of(100) {
            match raft_state.checkpoint().await {
                Ok(Some(index)) => tracing::info!(index, "Raft state checkpointed"),
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "Failed to checkpoint Raft state"),
            }
        }
    }
}

/// Evicts nodes that have sent no heartbeat for `timeout`, so the
/// controller reschedules their services. Only the leader holds agent
/// streams, so on a follower there is never a node to evict.
async fn eviction_loop(
    fleet_state: FleetState,
    event_store: events::EventStore,
    timeout: std::time::Duration,
    shutdown: CancellationToken,
) {
    let mut interval = tokio::time::interval(eviction_check_interval(timeout));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown.cancelled() => return,
        }
        let evicted = fleet_state.evict_dead_nodes(timeout).await;
        if evicted.is_empty() {
            continue;
        }
        tracing::info!(
            count = evicted.len(),
            nodes = ?evicted,
            timeout_secs = timeout.as_secs(),
            "Evicted dead nodes"
        );
        for node_id in &evicted {
            event_store
                .emit_detail(
                    events::EventLevel::Warning,
                    events::EventCategory::NodeLeave,
                    None,
                    Some(node_id),
                    &format!(
                        "Node {node_id} evicted (no heartbeat for {}s) — \
                         services on this node need rescheduling",
                        timeout.as_secs()
                    ),
                )
                .await;
        }
    }
}

/// Get or create a persistent server identity (UUIDv4), the last segment of
/// this server's SPIFFE ID.
///
/// It names nothing but the server SVID (Raft membership uses node ids), so
/// an empty file — what a crash can leave of a write that was never flushed
/// — is replaced with a new id rather than issuing `/server/` with none.
async fn get_server_id(data_dir: &Path) -> anyhow::Result<String> {
    let id_path = data_dir.join("server-id");
    match tokio::fs::read_to_string(&id_path).await {
        Ok(id) if !id.trim().is_empty() => {
            let id = id.trim().to_string();
            crate::ca::validate_identity_name(&id)
                .map_err(|e| anyhow::anyhow!("{}: invalid server id: {e}", id_path.display()))?;
            return Ok(id);
        }
        Ok(_) => {
            tracing::warn!(path = %id_path.display(), "Server id file is empty; making a new id");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let id = uuid::Uuid::new_v4().to_string();
    tokio::fs::create_dir_all(data_dir).await?;
    crate::fsutil::write_atomic(&id_path, id.as_bytes(), 0o600).await?;
    // Make the rename durable too.
    let dir = data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::File::open(dir)?.sync_all()).await??;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_is_checked_at_a_quarter_of_the_timeout_within_bounds() {
        let secs = std::time::Duration::from_secs;
        assert_eq!(
            eviction_check_interval(MIN_NODE_EVICTION_TIMEOUT),
            secs(7) + secs(1) / 2
        );
        assert_eq!(eviction_check_interval(secs(120)), secs(30));
        assert_eq!(
            eviction_check_interval(DEFAULT_NODE_EVICTION_TIMEOUT),
            secs(60)
        );
        assert_eq!(eviction_check_interval(secs(3600)), secs(60));
        assert_eq!(eviction_check_interval(secs(8)), secs(5));
    }

    #[tokio::test]
    async fn server_id_is_kept_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let id = get_server_id(dir.path()).await.unwrap();
        crate::ca::validate_identity_name(&id).unwrap();
        assert_eq!(get_server_id(dir.path()).await.unwrap(), id);
    }

    #[tokio::test]
    async fn an_empty_server_id_file_is_replaced() {
        // What a crash leaves of a write that never reached the disk.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("server-id"), "").unwrap();
        let id = get_server_id(dir.path()).await.unwrap();
        crate::ca::validate_identity_name(&id).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("server-id")).unwrap(),
            id
        );
    }

    #[tokio::test]
    async fn a_malformed_server_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("server-id"), "../agent/web\n").unwrap();
        assert!(get_server_id(dir.path()).await.is_err());
    }

    #[test]
    fn unspecified_listen_hosts_are_advertised_by_hostname() {
        let host = || Ok("s1.example".to_string());
        assert_eq!(
            reachable_listen_addr("0.0.0.0:7400", host).unwrap(),
            "s1.example:7400"
        );
        assert_eq!(
            reachable_listen_addr("[::]:7400", host).unwrap(),
            "s1.example:7400"
        );
        assert_eq!(
            reachable_listen_addr("10.0.0.1:7400", || unreachable!()).unwrap(),
            "10.0.0.1:7400"
        );
        assert_eq!(
            reachable_listen_addr("s1:7400", || unreachable!()).unwrap(),
            "s1:7400"
        );
    }
}
