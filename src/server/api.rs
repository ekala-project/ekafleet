use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use super::events::EventStore;
use super::rbac::{
    PeerIdentity, Permission, TokenStore, extract_bearer_token, require_fleet_permission,
    require_permission,
};
use super::state::FleetState;
use crate::attestation::join_token::JoinTokenStore;
use crate::ca::CaSigner;
use crate::ca::issuer::CertIssuer;
use crate::metrics::aggregator::MetricsAggregator;
use crate::proto::agent_message::Payload;
use crate::proto::fleet_bootstrap_server::FleetBootstrapServer;
use crate::proto::fleet_control_server::{FleetControl, FleetControlServer};
use crate::proto::server_message::Payload as ServerPayload;
use crate::proto::{
    AgentMessage, ApplyEvent, ApplyRequest, CheckFlakeWatchRequest, CheckFlakeWatchResponse,
    CreateAclTokenRequest, CreateAclTokenResponse, CreateJoinTokenRequest, CreateJoinTokenResponse,
    DiffGenerationsRequest, DiffGenerationsResponse, DrainRequest, DrainResponse, EventsRequest,
    EventsResponse, ExecRequest, ExecResponse, FailDeploymentRequest, FailDeploymentResponse,
    FlakeWatchStatus, FleetStatus, GetFlakeWatchRequest, GetNodeRequest, InspectServiceRequest,
    InspectServiceResponse, ListAclTokensRequest, ListAclTokensResponse, ListDeploymentsRequest,
    ListDeploymentsResponse, ListGenerationsRequest, ListGenerationsResponse, ListNodesRequest,
    ListNodesResponse, LogsChunk, LogsRequest, NodeDetail, OperationType, PlanRequest,
    PlanResponse, PlannedOperation, PromoteRequest, PromoteResponse, RebalanceMove,
    RebalanceRequest, RebalanceResponse, RebalanceSkip, RestoreRequest, RestoreResponse,
    RevokeAclTokenRequest, RevokeAclTokenResponse, RollbackRequest, RollbackResponse,
    RotateFleetKeyRequest, RotateFleetKeyResponse, ScaleRequest, ScaleResponse, ServerMessage,
    SnapshotRequest, SnapshotResponse, StatusRequest, StopFlakeWatchRequest,
    StopFlakeWatchResponse, SwitchGenerationRequest, SwitchGenerationResponse, SystemGcRequest,
    SystemGcResponse, SystemRebootRequest, SystemRebootResponse, SystemRebuildRequest,
    SystemRebuildResponse, TopRequest, TopResponse, UpdateNodeRequest, UpdateNodeResponse,
};
use crate::raft::state::FleetStateMachine;
use crate::secrets::store::SecretStore;
use crate::server::cloud::instance_tracker::InstanceTracker;

/// Fleet encryption key with version tracking for rotation.
pub struct FleetKeyState {
    pub key: zeroize::Zeroizing<Vec<u8>>,
    pub version: u64,
}

pub struct FleetControlService {
    pub(super) state: FleetState,
    pub(super) cert_issuer: Option<CertIssuer>,
    pub(super) ca: Option<Arc<dyn CaSigner>>,
    pub(super) trust_bundle_pem: Option<String>,
    /// The JWT bundle (JWKS) pushed to agents with the X.509 bundle.
    pub(super) jwt_bundle: Option<String>,
    /// Trust domain for SPIFFE identities (e.g., "fleet.internal").
    pub(super) domain: String,
    /// Fleet encryption key state — supports runtime rotation.
    pub(super) fleet_key: Arc<RwLock<FleetKeyState>>,
    /// Server-side encrypted secret storage (shared for rotation).
    pub(super) secret_store: Arc<RwLock<SecretStore>>,
    /// Path to persist the fleet key on disk.
    pub(super) data_dir: std::path::PathBuf,
    pub(super) join_token_store: JoinTokenStore,
    pub(super) metrics: MetricsAggregator,
    pub(super) raft_state: FleetStateMachine,
    /// Tracks cloud-provisioned machine instances for agent correlation
    /// and dynamic scheduling.
    pub(super) instance_tracker: InstanceTracker,
    pub(super) event_store: EventStore,
    pub(super) token_store: TokenStore,
    /// Append-only audit log recording which principal performed each action.
    pub(super) audit_log: super::audit::AuditLog,
    /// Client for admission webhooks.
    pub(super) webhook_client: super::webhook::WebhookClient,
    /// Accept agent streams authenticated by a bearer token instead of a
    /// node SVID. Only `ekafleet dev` enables this.
    pub(super) allow_bearer_agents: bool,
    /// Server-owned reconcile loop (spawned by `serve_grpc`).
    pub(super) controller: super::controller::Controller,
    /// Signed binary cache agents fetch service closures from.
    pub(super) binary_cache: Option<super::cache::BinaryCache>,
    /// Mesh address assignments and verified WireGuard peers.
    pub(super) mesh: super::mesh::MeshRegistry,
    /// Bundles and services learned from federation peers.
    pub(super) federation: super::federation::FederationView,
    /// Dials the other servers (a rotation stages its key on them).
    pub(super) raft_network: Option<super::raft_rpc::GrpcNetwork>,
    /// The leader's flake watcher (spawned by `serve_grpc`).
    pub(super) flake_watcher: super::flake_watch::FlakeWatcher,
}

impl FleetControlService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: FleetState,
        domain: &str,
        join_token_store: JoinTokenStore,
        raft_state: FleetStateMachine,
        instance_tracker: InstanceTracker,
        grpc_addr: &str,
        event_store: EventStore,
        token_store: TokenStore,
        data_dir: std::path::PathBuf,
    ) -> Self {
        let mesh = super::mesh::MeshRegistry::new(raft_state.clone(), domain);
        let controller = super::controller::Controller::new(
            state.clone(),
            raft_state.clone(),
            instance_tracker.clone(),
            join_token_store.clone(),
            event_store.clone(),
            grpc_addr,
        )
        .with_mesh(mesh.clone());
        state.set_trust_domain(domain.to_string());
        Self {
            controller,
            mesh,
            federation: super::federation::FederationView::new(),
            state,
            cert_issuer: None,
            ca: None,
            trust_bundle_pem: None,
            jwt_bundle: None,
            domain: domain.to_string(),
            fleet_key: Arc::new(RwLock::new(FleetKeyState {
                key: zeroize::Zeroizing::new(Vec::new()),
                version: 0,
            })),
            secret_store: Arc::new(RwLock::new(SecretStore::new(&[0u8; 32]))),
            data_dir,
            join_token_store,
            metrics: MetricsAggregator::new(),
            raft_state,
            instance_tracker,
            event_store,
            token_store,
            audit_log: super::audit::AuditLog::new(),
            webhook_client: super::webhook::WebhookClient::new(),
            allow_bearer_agents: false,
            binary_cache: None,
            raft_network: None,
            flake_watcher: super::flake_watch::FlakeWatcher::new(),
        }
    }

    /// Share `watcher` (triggered by the HTTP API as well).
    pub fn with_flake_watcher(mut self, watcher: super::flake_watch::FlakeWatcher) -> Self {
        self.flake_watcher = watcher;
        self
    }

    /// The pipeline `Apply` and the flake watcher record revisions through.
    pub(super) fn apply_pipeline(&self) -> super::apply::ApplyPipeline {
        super::apply::ApplyPipeline {
            raft_state: self.raft_state.clone(),
            controller: self.controller.clone(),
            gcroots: self.data_dir.join("gcroots"),
            secret_store: self.secret_store.clone(),
            webhook_client: self.webhook_client.clone(),
            audit_log: self.audit_log.clone(),
            event_store: self.event_store.clone(),
            flake_watcher: self.flake_watcher.clone(),
        }
    }

    /// Reach the other servers of the cluster through `network`.
    pub fn with_raft_network(mut self, network: super::raft_rpc::GrpcNetwork) -> Self {
        self.raft_network = Some(network);
        self
    }

    /// Serve service closures from `cache` and advertise its key to agents.
    /// Record audit entries in `audit_log` (persisted by the server).
    pub fn with_audit_log(mut self, audit_log: super::audit::AuditLog) -> Self {
        self.audit_log = audit_log;
        self
    }

    /// Share `view` of the federation peers (sent to agents with the
    /// trust bundle).
    pub fn with_federation(mut self, view: super::federation::FederationView) -> Self {
        self.federation = view;
        self
    }

    /// Ingest agent metrics into `metrics` (shared with the HTTP API and the
    /// alert evaluator) rather than a private aggregator.
    pub fn with_metrics(mut self, metrics: MetricsAggregator) -> Self {
        self.metrics = metrics;
        self
    }

    pub fn with_binary_cache(mut self, cache: super::cache::BinaryCache) -> Self {
        self.state.set_cache_public_key(cache.public_key());
        self.binary_cache = Some(cache);
        self
    }

    /// The binary cache and the store paths the caller may fetch from it:
    /// an agent's own assigned closures, or every node's for bearer-token
    /// callers allowed to act as agents (`ekafleet dev`).
    #[allow(clippy::result_large_err)]
    async fn cache_scope<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(&super::cache::BinaryCache, Vec<String>), Status> {
        require_fleet_permission(request, Permission::AgentConnect)?;
        let cache = self
            .binary_cache
            .as_ref()
            .ok_or_else(|| Status::unavailable("this server has no binary cache"))?;
        let node = match request.extensions().get::<PeerIdentity>() {
            Some(peer) => Some(peer.agent_name(&self.domain).ok_or_else(|| {
                Status::permission_denied(format!("{} is not an agent identity", peer.spiffe_id))
            })?),
            None => None,
        };
        Ok((cache, self.state.assigned_store_paths(node).await))
    }

    /// `service`'s configuration in the current revision.
    async fn service_config(&self, service: &str) -> Option<crate::config::ServiceConfig> {
        let config = self.raft_state.current_config().await?.config().ok()?;
        config.services.get(service).cloned()
    }

    /// For a namespace-scoped caller, the services of its namespace in the
    /// current configuration; `None` for fleet-wide callers.
    pub(super) async fn visible_services<T>(
        &self,
        request: &Request<T>,
    ) -> Option<std::collections::HashSet<String>> {
        let ns = super::rbac::namespace_scope(request)?;
        let services = match self.raft_state.current_config().await.map(|r| r.config()) {
            Some(Ok(config)) => config
                .services
                .into_iter()
                .filter(|(_, svc)| super::rbac::effective_namespace(&svc.namespace) == ns)
                .map(|(name, _)| name)
                .collect(),
            Some(Err(e)) => {
                tracing::warn!(error = %e, "Current configuration unreadable; namespace sees no services");
                Default::default()
            }
            None => Default::default(),
        };
        Some(services)
    }

    /// Refuse namespace-scoped callers access to services outside their
    /// namespace. Unknown services are refused the same way, so a scoped
    /// caller cannot probe other namespaces.
    #[allow(clippy::result_large_err)]
    pub(super) async fn require_service_access<T>(
        &self,
        request: &Request<T>,
        service: &str,
    ) -> Result<(), Status> {
        if let Some(visible) = self.visible_services(request).await
            && !visible.contains(service)
        {
            return Err(Status::permission_denied(format!(
                "service '{service}' is not in this token's namespace"
            )));
        }
        Ok(())
    }

    /// Accept bearer-token agent streams (development only).
    pub fn with_bearer_agents(mut self, allow: bool) -> Self {
        self.allow_bearer_agents = allow;
        self
    }

    /// Record an audit-log entry, attributing it to the principal that issued
    /// `request`. Bearer-token principals are identified by their non-secret
    /// token id; verified mTLS peers are recorded as `mtls-peer`.
    pub(super) async fn audit<T>(
        &self,
        request: &Request<T>,
        action: super::audit::AuditAction,
        resource: &str,
        detail: &str,
        outcome: super::audit::AuditOutcome,
    ) {
        let actor = Self::actor(request);
        self.audit_log
            .record(&actor, action, resource, detail, outcome)
            .await;
    }

    /// The principal that issued `request`, as recorded in the audit log.
    pub(super) fn actor<T>(request: &Request<T>) -> String {
        request
            .extensions()
            .get::<super::rbac::TokenIdentity>()
            .map(|id| id.actor())
            .or_else(|| {
                request
                    .extensions()
                    .get::<super::rbac::PeerIdentity>()
                    .map(|peer| peer.actor())
            })
            .unwrap_or_else(|| "unknown".to_string())
    }

    /// The server-owned reconcile loop. `serve_grpc` spawns it; embedders
    /// that build the service themselves spawn it with
    /// [`super::controller::Controller::spawn`].
    pub fn controller(&self) -> super::controller::Controller {
        self.controller.clone()
    }

    /// Configure the service with a certificate issuer for SPIFFE SVID issuance.
    pub fn with_cert_issuer(
        mut self,
        issuer: CertIssuer,
        trust_bundle_pem: String,
        jwt_bundle: String,
    ) -> Self {
        self.cert_issuer = Some(issuer);
        self.trust_bundle_pem = Some(trust_bundle_pem);
        self.jwt_bundle = Some(jwt_bundle);
        self
    }

    /// Configure the service with a CA signer for node SVID issuance during attestation.
    pub fn with_ca(mut self, ca: Arc<dyn CaSigner>) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Configure the fleet encryption key and secret store.
    ///
    /// Called while building the service, before its state is shared, so the
    /// locks are replaced rather than locked (this runs inside the runtime,
    /// where blocking on a tokio lock would panic).
    pub fn with_fleet_key(mut self, key: zeroize::Zeroizing<Vec<u8>>) -> Self {
        // Initialize the secret store with this key and set version 1
        let store = SecretStore::new(
            <&[u8; 32]>::try_from(key.as_slice()).expect("fleet key must be 32 bytes"),
        );
        self.fleet_key = Arc::new(RwLock::new(FleetKeyState { key, version: 1 }));
        self.secret_store = Arc::new(RwLock::new(store));
        self
    }

    /// Get a reference to the join token store (for registering tokens).
    pub fn join_token_store(&self) -> &JoinTokenStore {
        &self.join_token_store
    }
}

#[tonic::async_trait]
impl FleetControl for FleetControlService {
    type StreamControlStream = Pin<Box<ReceiverStream<Result<ServerMessage, Status>>>>;
    type LogsStream = Pin<Box<ReceiverStream<Result<LogsChunk, Status>>>>;
    type CacheNarStream = Pin<Box<ReceiverStream<Result<crate::proto::CacheNarChunk, Status>>>>;

    async fn cache_nar_info(
        &self,
        request: Request<crate::proto::CacheNarInfoRequest>,
    ) -> Result<Response<crate::proto::CacheNarInfoResponse>, Status> {
        let (cache, roots) = self.cache_scope(&request).await?;
        let info = cache
            .authorize(&roots, &request.get_ref().hash_part)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(crate::proto::CacheNarInfoResponse {
            found: info.is_some(),
            narinfo: info.map(|i| cache.narinfo(&i)).unwrap_or_default(),
        }))
    }

    async fn cache_nar(
        &self,
        request: Request<crate::proto::CacheNarRequest>,
    ) -> Result<Response<Self::CacheNarStream>, Status> {
        let (cache, roots) = self.cache_scope(&request).await?;
        let hash = &request.get_ref().hash_part;
        let info = cache
            .authorize(&roots, hash)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found(format!("{hash} is not in an assigned closure")))?;
        let mut chunks = super::cache::BinaryCache::dump(&info.path);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(chunk) = chunks.recv().await {
                let msg = chunk
                    .map(|data| crate::proto::CacheNarChunk { data })
                    .map_err(|e| Status::internal(e.to_string()));
                let failed = msg.is_err();
                if tx.send(msg).await.is_err() || failed {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn stream_control(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::StreamControlStream>, Status> {
        require_fleet_permission(&request, Permission::AgentConnect)?;
        // An mTLS session's node identity is the node SVID's SPIFFE ID; any
        // node_id the agent puts in its messages is only checked against it.
        let authenticated_node = match request.extensions().get::<PeerIdentity>() {
            Some(peer) => Some(
                peer.agent_name(&self.domain)
                    .ok_or_else(|| {
                        Status::permission_denied(format!(
                            "{} is not an agent identity",
                            peer.spiffe_id
                        ))
                    })?
                    .to_string(),
            ),
            None if self.allow_bearer_agents => None,
            None => {
                return Err(Status::permission_denied(
                    "agents must authenticate with a node SVID; \
                     join with `ekafleet agent --join-token-file` \
                     (bearer-token agents are only accepted by `ekafleet dev`)",
                ));
            }
        };
        let remote = request
            .remote_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".into());
        // The node SVID this stream authenticated with (mTLS only).
        let stream_cert: Option<Vec<u8>> = authenticated_node
            .as_ref()
            .and_then(|_| request.peer_certs())
            .and_then(|certs| certs.first().map(|c| c.to_vec()));

        let mut inbound = request.into_inner();

        // Wait for first message to identify the agent
        let first_msg = inbound
            .message()
            .await
            .map_err(|e| Status::internal(format!("stream error: {e}")))?
            .ok_or_else(|| Status::invalid_argument("no initial message"))?;

        let (claimed_node_id, pool) = match &first_msg.payload {
            Some(Payload::Heartbeat(hb)) => (hb.node_id.clone(), hb.pool.clone()),
            Some(Payload::Status(sr)) => (sr.node_id.clone(), String::new()),
            _ => {
                return Err(Status::invalid_argument(
                    "first message must be heartbeat or status",
                ));
            }
        };
        let node_id = resolve_stream_node_id(authenticated_node.as_deref(), &claimed_node_id)?;

        tracing::info!(
            node_id = %node_id,
            remote = %remote,
            mtls = authenticated_node.is_some(),
            "Agent connected"
        );

        // Register agent and get outbound channel
        let pool_name = if pool.is_empty() {
            "default".to_string()
        } else {
            pool
        };
        let (connection_id, rx) = self
            .state
            .register_agent_connection(&node_id, remote.clone(), pool_name)
            .await;
        self.event_store
            .emit_kind(
                "node.connected",
                super::events::EventLevel::Info,
                super::events::EventCategory::NodeJoin,
                None,
                Some(&node_id),
                &format!("Node {node_id} connected from {remote}"),
            )
            .await;

        // Correlate agent IP with a tracked cloud instance.
        // The remote address is "ip:port", so extract just the IP part.
        let agent_ip = remote.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(&remote);
        if let Some(tracked) = self.instance_tracker.find_by_ip(agent_ip).await {
            if let Err(e) = self
                .instance_tracker
                .associate_node(&tracked.cloud_instance_id, &node_id)
                .await
            {
                tracing::error!(
                    node_id = %node_id,
                    cloud_instance = %tracked.cloud_instance_id,
                    error = %e,
                    "Failed to record cloud instance correlation"
                );
            }
            tracing::info!(
                node_id = %node_id,
                cloud_instance = %tracked.cloud_instance_id,
                "Correlated agent with cloud instance"
            );
        }

        // Push trust bundle to newly connected agent
        if let Some(bundle_pem) = &self.trust_bundle_pem {
            let bundle_msg = super::federation::trust_bundle_message(
                &self.domain,
                bundle_pem,
                self.jwt_bundle.as_deref().unwrap_or_default(),
                self.federation.bundles().await,
            );
            let _ = self.state.send_to_agent(&node_id, bundle_msg).await;
        }

        // The fleet's CRLs, which the agent's verifiers enforce.
        let _ = self
            .state
            .send_to_agent(
                &node_id,
                super::revocation::crl_update(&self.raft_state.revocations(), false),
            )
            .await;

        // Push per-agent derived encryption key (for secret decryption).
        // The fleet master key stays on the server; each agent receives a unique
        // key derived via HKDF so that compromising one agent does not expose
        // secrets encrypted for other agents.
        {
            let fk = self.fleet_key.read().await;
            if fk.version > 0 {
                let agent_spiffe_id = format!("spiffe://{}/agent/{}", self.domain, node_id);
                let derived =
                    crate::secrets::key_derivation::derive_agent_key(&fk.key, &agent_spiffe_id);
                let key_msg = ServerMessage {
                    payload: Some(ServerPayload::FleetKey(crate::proto::FleetKeyUpdate {
                        encrypted_key: derived.to_vec(),
                        version: fk.version,
                    })),
                };
                let _ = self.state.send_to_agent(&node_id, key_msg).await;
            }
        }

        // The node's mesh address, then the peers it should configure. The
        // agent answers with its own signed advertisement.
        if let Some(assignment) = self.mesh.assignment(&node_id).await {
            let msg = ServerMessage {
                payload: Some(ServerPayload::Mesh(assignment)),
            };
            let _ = self.state.send_to_agent(&node_id, msg).await;
            let msg = ServerMessage {
                payload: Some(ServerPayload::Peers(self.mesh.peers_for(&node_id).await)),
            };
            let _ = self.state.send_to_agent(&node_id, msg).await;
        }

        // Replay the node's assigned desired state so a reconnecting agent
        // converges immediately instead of waiting for the next reconcile.
        // Sent after the trust bundle, which the agent needs to request SVIDs.
        if let Some(desired) = self.state.assigned_desired_state(&node_id).await {
            let msg = ServerMessage {
                payload: Some(ServerPayload::DesiredState(desired)),
            };
            let _ = self.state.send_to_agent(&node_id, msg).await;
            self.state.assignments_changed().trigger();
        }

        // Process the first message
        self.process_message(&node_id, first_msg, stream_cert.as_deref())
            .await;

        // Spawn task to process remaining inbound messages
        let state = self.state.clone();
        let nid = node_id.clone();
        let issuer = self.cert_issuer.clone();
        let metrics = self.metrics.clone();
        let mesh = self.mesh.clone();
        tokio::spawn(async move {
            loop {
                match inbound.message().await {
                    Ok(Some(msg)) => {
                        super::agent_msg::process_agent_message(
                            &state,
                            &nid,
                            msg,
                            issuer.as_ref(),
                            &metrics,
                            &mesh,
                            stream_cert.as_deref(),
                        )
                        .await;
                    }
                    Ok(None) => {
                        tracing::info!(node_id = %nid, "Agent stream ended");
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(node_id = %nid, error = %e, "Agent stream error");
                        break;
                    }
                }
            }
            state.deregister_agent(&nid, connection_id).await;
        });

        // Wrap rx in a stream of Result<ServerMessage, Status>
        let (result_tx, result_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let mut rx = rx;
            while let Some(msg) = rx.recv().await {
                if result_tx.send(Ok(msg)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(result_rx))))
    }

    type ApplyStream = Pin<Box<ReceiverStream<Result<ApplyEvent, Status>>>>;

    async fn plan(&self, request: Request<PlanRequest>) -> Result<Response<PlanResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let actor = Self::actor(&request);
        let req = request.into_inner();
        tracing::info!(flake_ref = %req.flake_ref, "Plan requested");

        let desired = super::nix::eval_flake(&req.flake_ref)
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?
            .config;

        // Validate
        if let Err(errors) = crate::config::validate(&desired) {
            return Err(Status::invalid_argument(format!(
                "validation failed: {}",
                errors.join("; ")
            )));
        }
        let previous = self.raft_state.current_config().await;
        let previous_config = previous.as_ref().and_then(|r| r.config().ok());
        let admission = super::admission::admit(
            &self.webhook_client,
            &desired,
            previous
                .as_ref()
                .zip(previous_config.as_ref())
                .map(|(r, c)| (r.revision, c)),
            super::admission::Request {
                actor: &actor,
                flake_ref: &req.flake_ref,
                dry_run: true,
            },
        )
        .await;
        if !admission.admitted() {
            return Err(Status::failed_precondition(format!(
                "admission rejected the configuration: {}",
                admission.errors.join("; ")
            )));
        }

        // Compute plan
        let current_nodes = self.state.connected_nodes().await;
        let plan = super::reconciler::compute_plan(
            &desired,
            &current_nodes,
            &self.state,
            Some(&self.instance_tracker),
            &self.raft_state,
        )
        .await;

        let mut operations = Vec::new();
        for op in &plan.creates {
            let nodes: Vec<&str> = op
                .placements
                .iter()
                .map(|p| p.machine_name.as_str())
                .collect();
            operations.push(PlannedOperation {
                operation_type: OperationType::Create as i32,
                service_name: op.service_name.clone(),
                target_node: nodes.join(", "),
                description: op.description.clone(),
            });
        }
        for op in &plan.updates {
            let nodes: Vec<&str> = op
                .placements
                .iter()
                .map(|p| p.machine_name.as_str())
                .collect();
            operations.push(PlannedOperation {
                operation_type: OperationType::Update as i32,
                service_name: op.service_name.clone(),
                target_node: nodes.join(", "),
                description: op.description.clone(),
            });
        }
        for op in &plan.destroys {
            operations.push(PlannedOperation {
                operation_type: OperationType::Destroy as i32,
                service_name: op.service_name.clone(),
                target_node: String::new(),
                description: op.description.clone(),
            });
        }
        for op in &plan.reschedules {
            let nodes: Vec<&str> = op
                .placements
                .iter()
                .map(|p| p.machine_name.as_str())
                .collect();
            operations.push(PlannedOperation {
                operation_type: OperationType::Reschedule as i32,
                service_name: op.service_name.clone(),
                target_node: nodes.join(", "),
                description: op.description.clone(),
            });
        }

        let mut warnings = admission.warnings;
        warnings.extend(super::secrets::missing_secret_warnings(&desired, &self.raft_state).await);
        Ok(Response::new(PlanResponse {
            operations,
            has_changes: plan.has_changes,
            warnings,
        }))
    }

    async fn apply(
        &self,
        request: Request<ApplyRequest>,
    ) -> Result<Response<Self::ApplyStream>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        let actor = Self::actor(&request);
        let flake_ref = request.get_ref().flake_ref.clone();
        if flake_ref.is_empty() {
            return Err(Status::invalid_argument("flake_ref is required"));
        }
        self.audit(
            &request,
            super::audit::AuditAction::Apply,
            &flake_ref,
            "apply requested",
            super::audit::AuditOutcome::Success,
        )
        .await;
        let follow = request.get_ref().follow;
        tracing::info!(%flake_ref, follow, "Apply requested");

        let watch = match request.get_ref().watch_interval_secs {
            0 => super::apply::WatchChange::Stop,
            secs => {
                let interval = Duration::from_secs(secs);
                if !(super::flake_watch::MIN_INTERVAL..=super::flake_watch::MAX_INTERVAL)
                    .contains(&interval)
                {
                    return Err(Status::invalid_argument(format!(
                        "watch interval must be between {}s and {}s",
                        super::flake_watch::MIN_INTERVAL.as_secs(),
                        super::flake_watch::MAX_INTERVAL.as_secs()
                    )));
                }
                super::apply::WatchChange::Start(crate::raft::state::FlakeWatch {
                    flake_ref: flake_ref.clone(),
                    interval_secs: secs,
                    set_by: actor.clone(),
                    set_at: unix_now(),
                })
            }
        };

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let pipeline = self.apply_pipeline();
        let controller = self.controller.clone();
        tokio::spawn(async move {
            let send = |revision: u64, status: crate::proto::ApplyStatus, message: String| {
                let tx = tx.clone();
                async move {
                    tx.send(Ok(ApplyEvent {
                        operation_id: uuid::Uuid::new_v4().to_string(),
                        status: status as i32,
                        message,
                        revision,
                    }))
                    .await
                    .is_ok()
                }
            };

            // Subscribed before the revision is recorded, so its first
            // reconcile is not missed.
            let mut updates = controller.subscribe();
            let revision = match pipeline.run(&flake_ref, &actor, watch, &send).await {
                Ok(revision) => revision,
                Err(e) => {
                    send(
                        0,
                        crate::proto::ApplyStatus::ApplyFailed,
                        format!("Apply failed: {e}"),
                    )
                    .await;
                    return;
                }
            };

            let Some(first) = super::controller::Controller::wait_for(&mut updates, revision).await
            else {
                return;
            };
            if !send(first.revision, first.status, first.message).await || !follow {
                return;
            }
            loop {
                match updates.recv().await {
                    Ok(update) if update.changed => {
                        if !send(update.revision, update.status, update.message).await {
                            return;
                        }
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn get_flake_watch(
        &self,
        request: Request<GetFlakeWatchRequest>,
    ) -> Result<Response<FlakeWatchStatus>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let Some(watch) = self.raft_state.flake_watch().await else {
            return Ok(Response::new(FlakeWatchStatus::default()));
        };
        let check = self.flake_watcher.status().await;
        Ok(Response::new(FlakeWatchStatus {
            watching: true,
            flake_ref: watch.flake_ref,
            interval_secs: watch.interval_secs,
            set_by: watch.set_by,
            set_at: watch.set_at,
            checked_at: check.checked_at,
            locked_ref: check.locked_ref,
            error: check.error,
        }))
    }

    async fn stop_flake_watch(
        &self,
        request: Request<StopFlakeWatchRequest>,
    ) -> Result<Response<StopFlakeWatchResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        let Some(watch) = self.raft_state.flake_watch().await else {
            return Ok(Response::new(StopFlakeWatchResponse { stopped: false }));
        };
        self.raft_state
            .apply_next(crate::raft::state::Command::FlakeWatchStop)
            .await
            .map_err(|e| Status::internal(format!("cannot stop the watch: {e}")))?;
        self.audit(
            &request,
            super::audit::AuditAction::Apply,
            &watch.flake_ref,
            "flake watch stopped",
            super::audit::AuditOutcome::Success,
        )
        .await;
        tracing::info!(flake_ref = %watch.flake_ref, "Flake watch stopped");
        Ok(Response::new(StopFlakeWatchResponse { stopped: true }))
    }

    async fn check_flake_watch(
        &self,
        request: Request<CheckFlakeWatchRequest>,
    ) -> Result<Response<CheckFlakeWatchResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        if self.raft_state.flake_watch().await.is_none() {
            return Err(Status::failed_precondition("no flake is being watched"));
        }
        self.flake_watcher.check_now();
        Ok(Response::new(CheckFlakeWatchResponse {}))
    }

    async fn create_join_token(
        &self,
        request: Request<CreateJoinTokenRequest>,
    ) -> Result<Response<CreateJoinTokenResponse>, Status> {
        require_fleet_permission(&request, Permission::ManageTokens)?;
        let req = request.get_ref();
        let ttl = (req.ttl_secs > 0).then(|| Duration::from_secs(req.ttl_secs));
        let host_key = match req.host_key.trim() {
            "" => None,
            key => Some(
                crate::attestation::host_key::HostPublicKey::parse(key)
                    .map_err(|e| Status::invalid_argument(format!("host key: {e}")))?,
            ),
        };
        let (token, expires_at) = self
            .join_token_store
            .create_bound(&req.node_name, ttl, host_key.as_ref())
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let bound = host_key
            .map(|k| format!(", host key {}", k.fingerprint()))
            .unwrap_or_default();
        self.audit(
            &request,
            super::audit::AuditAction::TokenCreate,
            &format!("join-token/{}", req.node_name),
            &format!(
                "join token for node {} (expires {expires_at}{bound})",
                req.node_name
            ),
            super::audit::AuditOutcome::Success,
        )
        .await;
        Ok(Response::new(CreateJoinTokenResponse { token, expires_at }))
    }

    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<FleetStatus>, Status> {
        require_permission(&request, Permission::Read)?;
        let (mut nodes, mut services, mut pools) = self.state.fleet_status().await;
        // A namespace sees its own services, not the nodes they run on.
        if let Some(visible) = self.visible_services(&request).await {
            nodes.clear();
            pools.clear();
            services.retain(|s| visible.contains(&s.name));
        }

        Ok(Response::new(FleetStatus {
            fleet_name: "ekafleet".into(),
            nodes,
            services,
            pools,
        }))
    }

    async fn rollback(
        &self,
        request: Request<RollbackRequest>,
    ) -> Result<Response<RollbackResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        let actor = Self::actor(&request);
        let revisions = self.raft_state.config_revisions().await;
        let Some(current) = revisions.last() else {
            return Err(Status::failed_precondition(
                "no configuration has been applied yet",
            ));
        };
        let wanted = match request.get_ref().to_revision {
            0 => current.revision.saturating_sub(1),
            n => n,
        };
        if wanted == current.revision {
            return Err(Status::invalid_argument(format!(
                "revision {wanted} is already the current revision"
            )));
        }
        let Some(target) = revisions.iter().find(|r| r.revision == wanted) else {
            let oldest = revisions.first().map_or(0, |r| r.revision);
            return Err(Status::not_found(format!(
                "revision {wanted} is not retained (available: {oldest}..={})",
                current.revision
            )));
        };
        self.audit(
            &request,
            super::audit::AuditAction::Rollback,
            &target.flake_ref,
            &format!("rollback to revision {wanted}"),
            super::audit::AuditOutcome::Success,
        )
        .await;

        // The target's closures are normally still rooted (and in the store)
        // because retained revisions keep their GC roots.
        realise_revision(&self.data_dir.join("gcroots"), target)
            .await
            .map_err(|e| Status::failed_precondition(format!("revision {wanted}: {e}")))?;

        let mut updates = self.controller.subscribe();
        let revision = self
            .raft_state
            .apply_config(crate::raft::state::Command::ApplyConfig {
                flake_ref: target.flake_ref.clone(),
                config_json: target.config_json.clone(),
                applied_at: unix_now(),
                applied_by: actor,
                rollback_of: Some(wanted),
                closures: target.closures.clone(),
                images: target.images.clone(),
                watch: None,
            })
            .await
            .map_err(|e| Status::internal(format!("cannot record configuration: {e}")))?;
        if let (Ok(previous), Ok(restored)) = (current.config(), target.config()) {
            super::autoscaler::settle_overrides(&self.raft_state, Some(&previous), &restored).await;
        }
        self.controller.trigger();
        tracing::info!(revision, rollback_of = wanted, "Rollback recorded");

        let update = super::controller::Controller::wait_for(&mut updates, revision)
            .await
            .ok_or_else(|| Status::unavailable("reconcile loop stopped"))?;
        Ok(Response::new(RollbackResponse {
            success: update.status == crate::proto::ApplyStatus::ApplySucceeded,
            message: format!(
                "Rolled back to revision {wanted} as revision {revision}. {}",
                update.message
            ),
            revision,
        }))
    }

    async fn list_config_revisions(
        &self,
        request: Request<crate::proto::ListConfigRevisionsRequest>,
    ) -> Result<Response<crate::proto::ListConfigRevisionsResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let revisions = self.raft_state.config_revisions().await;
        let current = revisions.last().map(|r| r.revision);
        let revisions = revisions
            .into_iter()
            .map(|r| crate::proto::ConfigRevisionInfo {
                current: Some(r.revision) == current,
                revision: r.revision,
                flake_ref: r.flake_ref,
                applied_at: r.applied_at,
                applied_by: r.applied_by,
                rollback_of: r.rollback_of.unwrap_or(0),
            })
            .collect();
        Ok(Response::new(crate::proto::ListConfigRevisionsResponse {
            revisions,
        }))
    }

    async fn drain(
        &self,
        request: Request<DrainRequest>,
    ) -> Result<Response<DrainResponse>, Status> {
        require_fleet_permission(&request, Permission::Drain)?;
        self.audit(
            &request,
            super::audit::AuditAction::Drain,
            &request.get_ref().machine,
            &format!("drain deadline {}s", request.get_ref().deadline_seconds),
            super::audit::AuditOutcome::Success,
        )
        .await;
        let req = request.into_inner();
        tracing::info!(machine = %req.machine, deadline = req.deadline_seconds, "Drain requested");

        // No new placements here, and existing ones move elsewhere.
        self.state.set_draining(&req.machine).await;
        self.event_store
            .emit_kind(
                "drain.started",
                super::events::EventLevel::Info,
                super::events::EventCategory::Drain,
                None,
                Some(&req.machine),
                &format!("Draining node {}", req.machine),
            )
            .await;

        // Find services running on this node
        let (_, services, _) = self.state.fleet_status().await;
        let services_on_node: Vec<String> = services
            .iter()
            .filter(|s| s.instances.iter().any(|i| i.node_id == req.machine))
            .map(|s| s.name.clone())
            .collect();

        if services_on_node.is_empty() {
            return Ok(Response::new(DrainResponse {
                success: true,
                rescheduled_services: vec![],
            }));
        }

        tracing::info!(
            machine = %req.machine,
            services = ?services_on_node,
            "Draining services from node"
        );

        // Reconcile now: the node is no longer a placement candidate, so its
        // services are rescheduled (stateful ones migrating their volumes
        // first) and its desired state then no longer lists them.
        self.state.reconcile_trigger().trigger();

        Ok(Response::new(DrainResponse {
            success: true,
            rescheduled_services: services_on_node,
        }))
    }

    async fn scale(
        &self,
        request: Request<ScaleRequest>,
    ) -> Result<Response<ScaleResponse>, Status> {
        require_permission(&request, Permission::Scale)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        let autoscale = self
            .raft_state
            .current_config()
            .await
            .and_then(|r| r.config().ok())
            .and_then(|c| c.services.get(&request.get_ref().service_name).cloned())
            .and_then(|s| s.scheduling.autoscale);
        if let Some(autoscale) = autoscale {
            return Err(Status::failed_precondition(format!(
                "service '{}' is autoscaled between {} and {} replicas; change \
                 scheduling.autoscale in the fleet configuration instead",
                request.get_ref().service_name,
                autoscale.min,
                autoscale.max
            )));
        }
        self.audit(
            &request,
            super::audit::AuditAction::Scale,
            &request.get_ref().service_name,
            &format!("scale to {}", request.get_ref().desired_count),
            super::audit::AuditOutcome::Success,
        )
        .await;
        let req = request.into_inner();
        tracing::info!(
            service = %req.service_name,
            desired_count = req.desired_count,
            "Scale requested"
        );

        // Look up current replica count
        let (_, services, _) = self.state.fleet_status().await;
        let current_count = services
            .iter()
            .find(|s| s.name == req.service_name)
            .map(|s| s.instances.len() as u32)
            .unwrap_or(0);

        if current_count == req.desired_count {
            return Ok(Response::new(ScaleResponse {
                success: true,
                previous_count: current_count,
                new_count: current_count,
            }));
        }

        // Update the desired replica count in Raft state so the next
        // reconciliation cycle picks up the change.
        self.raft_state
            .set_replica_override(&req.service_name, req.desired_count)
            .await
            .map_err(|e| Status::internal(format!("failed to record replica count: {e}")))?;

        tracing::info!(
            service = %req.service_name,
            from = current_count,
            to = req.desired_count,
            "Service replica override recorded"
        );

        Ok(Response::new(ScaleResponse {
            success: true,
            previous_count: current_count,
            new_count: req.desired_count,
        }))
    }

    async fn rebalance(
        &self,
        request: Request<RebalanceRequest>,
    ) -> Result<Response<RebalanceResponse>, Status> {
        let apply = request.get_ref().apply;
        require_permission(
            &request,
            if apply {
                Permission::Scale
            } else {
                Permission::Read
            },
        )?;
        for service in &request.get_ref().services {
            self.require_service_access(&request, service).await?;
        }
        let config = self
            .raft_state
            .current_config()
            .await
            .ok_or_else(|| Status::failed_precondition("no configuration has been applied"))?
            .config()
            .map_err(|e| Status::internal(format!("current configuration unreadable: {e}")))?;
        for service in &request.get_ref().services {
            if !config.services.contains_key(service) {
                return Err(Status::not_found(format!("no service '{service}'")));
            }
        }
        let only = match (
            self.visible_services(&request).await,
            &request.get_ref().services,
        ) {
            (visible, requested) if requested.is_empty() => visible,
            (_, requested) => Some(requested.iter().cloned().collect()),
        };
        let max_moves = request.get_ref().max_moves.max(1) as usize;

        let inputs = super::reconciler::scheduling_inputs(
            &config,
            &self.state,
            Some(&self.instance_tracker),
            &self.raft_state,
        )
        .await;
        let pending = self.raft_state.placement_moves().await;
        let eval = super::rebalance::evaluate(&config, &inputs, &pending, only.as_ref(), max_moves);

        if apply && !eval.moves.is_empty() {
            for m in &eval.moves {
                self.raft_state
                    .set_placement_move(&m.service, &m.instance_id, &m.to_node)
                    .await
                    .map_err(|e| Status::internal(format!("failed to record move: {e}")))?;
                let message = format!(
                    "moving {} from {} to {}",
                    m.instance_id, m.from_node, m.to_node
                );
                self.audit(
                    &request,
                    super::audit::AuditAction::Rebalance,
                    &m.service,
                    &message,
                    super::audit::AuditOutcome::Success,
                )
                .await;
                self.event_store
                    .emit_kind(
                        "rebalance.started",
                        super::events::EventLevel::Info,
                        super::events::EventCategory::Scheduling,
                        Some(&m.service),
                        Some(&m.to_node),
                        &message,
                    )
                    .await;
                tracing::info!(service = %m.service, instance = %m.instance_id,
                    from = %m.from_node, to = %m.to_node, "Rebalance move requested");
            }
            self.state.reconcile_trigger().trigger();
        }

        let to_proto = |m: super::rebalance::Move| RebalanceMove {
            service_name: m.service,
            instance_id: m.instance_id,
            from_node: m.from_node,
            to_node: m.to_node,
        };
        Ok(Response::new(RebalanceResponse {
            applied: apply && !eval.moves.is_empty(),
            moves: eval.moves.into_iter().map(to_proto).collect(),
            skipped: eval
                .skipped
                .into_iter()
                .map(|s| RebalanceSkip {
                    service_name: s.service,
                    reason: s.reason,
                })
                .collect(),
            pending: eval.pending.into_iter().map(to_proto).collect(),
        }))
    }

    async fn snapshot(
        &self,
        request: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        tracing::info!("Snapshot requested");

        let data = self.raft_state.snapshot().await;
        let last_index = self.raft_state.last_applied().await;

        Ok(Response::new(SnapshotResponse { data, last_index }))
    }

    async fn restore(
        &self,
        request: Request<RestoreRequest>,
    ) -> Result<Response<RestoreResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        let req = request.into_inner();
        tracing::info!(data_len = req.data.len(), "Restore requested");

        match self.raft_state.install_snapshot(&req.data).await {
            Ok(index) => Ok(Response::new(RestoreResponse {
                success: true,
                message: format!("State restored successfully (index {index})"),
            })),
            Err(e) => Ok(Response::new(RestoreResponse {
                success: false,
                message: format!("Restore failed: {e}"),
            })),
        }
    }

    async fn dispatch(
        &self,
        request: Request<crate::proto::DispatchRequest>,
    ) -> Result<Response<crate::proto::DispatchResponse>, Status> {
        require_permission(&request, Permission::Deploy)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        let req = request.into_inner();
        tracing::info!(
            service = %req.service_name,
            params = ?req.params,
            "Dispatch requested"
        );

        if req.service_name.is_empty() {
            return Err(Status::invalid_argument("service_name is required"));
        }

        // Verify the service is deployed (exists in Raft state)
        if self
            .raft_state
            .get_deployment(&req.service_name)
            .await
            .is_none()
        {
            return Err(Status::not_found(format!(
                "service '{}' is not deployed",
                req.service_name
            )));
        }

        let instance_id = format!("{}-{}", req.service_name, uuid::Uuid::new_v4());

        // Build environment from dispatch parameters
        let mut env: std::collections::HashMap<String, String> = req
            .params
            .iter()
            .map(|(k, v)| (format!("DISPATCH_{}", k.to_uppercase()), v.clone()))
            .collect();
        env.insert("DISPATCH_INSTANCE_ID".to_string(), instance_id.clone());
        env.insert("DISPATCH_PARENT_JOB".to_string(), req.service_name.clone());

        tracing::info!(
            instance_id = %instance_id,
            service = %req.service_name,
            "Dispatch job created"
        );

        Ok(Response::new(crate::proto::DispatchResponse {
            instance_id,
            success: true,
            message: String::new(),
        }))
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        require_permission(&request, Permission::Deploy)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        let req = request.into_inner();
        tracing::info!(
            service = %req.service_name,
            command = ?req.command,
            "Exec requested"
        );

        // Find a node running this service
        let (_, services, _) = self.state.fleet_status().await;
        let svc = services.iter().find(|s| s.name == req.service_name);
        let target_node = match svc {
            Some(s) => {
                if !req.node_id.is_empty() {
                    s.instances
                        .iter()
                        .find(|i| i.node_id == req.node_id)
                        .map(|i| i.node_id.clone())
                } else {
                    s.instances.first().map(|i| i.node_id.clone())
                }
            }
            None => None,
        };

        let Some(node_id) = target_node else {
            return Err(Status::not_found(format!(
                "no running instance of service '{}'",
                req.service_name
            )));
        };

        let correlation_id = uuid::Uuid::new_v4().to_string();
        let timeout_secs = if req.timeout_seconds == 0 {
            30
        } else {
            req.timeout_seconds
        };
        let msg = ServerMessage {
            payload: Some(ServerPayload::ExecCommand(crate::proto::ExecCommand {
                correlation_id: correlation_id.clone(),
                service_name: req.service_name.clone(),
                command: req.command.clone(),
                timeout_seconds: timeout_secs,
            })),
        };

        let resp = self
            .state
            .send_command(
                &node_id,
                msg,
                correlation_id,
                Duration::from_secs(timeout_secs as u64 + 5),
            )
            .await?;

        if !resp.success {
            return Err(Status::internal(resp.error_message));
        }

        match resp.result {
            Some(crate::proto::agent_command_response::Result::ExecResult(r)) => {
                Ok(Response::new(ExecResponse {
                    exit_code: r.exit_code,
                    stdout: r.stdout,
                    stderr: r.stderr,
                }))
            }
            _ => Err(Status::internal("unexpected response type from agent")),
        }
    }

    async fn logs(
        &self,
        request: Request<LogsRequest>,
    ) -> Result<Response<Self::LogsStream>, Status> {
        require_permission(&request, Permission::Read)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        let req = request.into_inner();
        tracing::info!(
            service = %req.service_name,
            lines = req.lines,
            follow = req.follow,
            "Logs requested"
        );

        let (tx, rx) = tokio::sync::mpsc::channel(64);

        // Find nodes running this service
        let (_, services, _) = self.state.fleet_status().await;
        let instances: Vec<(String, String)> = services
            .iter()
            .find(|s| s.name == req.service_name)
            .map(|s| {
                s.instances
                    .iter()
                    .filter(|i| req.node_id.is_empty() || i.node_id == req.node_id)
                    .map(|i| (i.node_id.clone(), i.instance_id.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let service_name = req.service_name.clone();
        let lines = if req.lines == 0 { 100 } else { req.lines };
        let follow = req.follow;
        let state = self.state.clone();

        tokio::spawn(async move {
            if instances.is_empty() {
                let _ = tx
                    .send(Ok(LogsChunk {
                        node_id: String::new(),
                        data: format!("No instances of service '{service_name}' found.\n")
                            .into_bytes(),
                    }))
                    .await;
                return;
            }

            for (node_id, _instance_id) in &instances {
                let correlation_id = uuid::Uuid::new_v4().to_string();
                let msg = ServerMessage {
                    payload: Some(ServerPayload::LogsCommand(crate::proto::LogsCommand {
                        correlation_id: correlation_id.clone(),
                        service_name: service_name.clone(),
                        lines,
                        follow,
                    })),
                };

                match state
                    .send_command(node_id, msg, correlation_id, Duration::from_secs(30))
                    .await
                {
                    Ok(resp) if resp.success => {
                        if let Some(crate::proto::agent_command_response::Result::LogsResult(r)) =
                            resp.result
                        {
                            let _ = tx
                                .send(Ok(LogsChunk {
                                    node_id: node_id.clone(),
                                    data: r.data,
                                }))
                                .await;
                        }
                    }
                    Ok(resp) => {
                        let _ = tx
                            .send(Ok(LogsChunk {
                                node_id: node_id.clone(),
                                data: format!("Error from {node_id}: {}\n", resp.error_message)
                                    .into_bytes(),
                            }))
                            .await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Ok(LogsChunk {
                                node_id: node_id.clone(),
                                data: format!("Error reaching {node_id}: {e}\n").into_bytes(),
                            }))
                            .await;
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn query_audit(
        &self,
        request: Request<crate::proto::AuditQueryRequest>,
    ) -> Result<Response<crate::proto::AuditQueryResponse>, Status> {
        require_fleet_permission(&request, Permission::ReadAudit)?;
        let req = request.into_inner();
        let non_empty = |s: String| (!s.is_empty()).then_some(s);
        let action = non_empty(req.action)
            .map(|a| a.parse())
            .transpose()
            .map_err(Status::invalid_argument)?;
        let outcome = non_empty(req.outcome)
            .map(|o| o.parse())
            .transpose()
            .map_err(Status::invalid_argument)?;
        let query = super::audit::AuditQuery {
            actor: non_empty(req.actor),
            action,
            outcome,
            limit: (req.limit as usize).min(10_000),
        };
        let entries = self
            .audit_log
            .query(&query)
            .await
            .into_iter()
            .map(|e| crate::proto::AuditEntryProto {
                timestamp: e.timestamp,
                actor: e.actor,
                action: e.action.as_str(),
                resource: e.resource,
                detail: e.detail,
                outcome: e.outcome.as_str().to_string(),
                count: e.count,
            })
            .collect();
        Ok(Response::new(crate::proto::AuditQueryResponse { entries }))
    }

    async fn events(
        &self,
        request: Request<EventsRequest>,
    ) -> Result<Response<EventsResponse>, Status> {
        require_permission(&request, Permission::Read)?;
        let visible = self.visible_services(&request).await;
        let req = request.into_inner();
        let limit = if req.limit == 0 {
            50
        } else {
            req.limit as usize
        };

        // Parse category filter
        let category = if req.category.is_empty() {
            None
        } else {
            use super::events::EventCategory;
            match req.category.as_str() {
                "deployment" => Some(EventCategory::Deployment),
                "scheduling" => Some(EventCategory::Scheduling),
                "health" => Some(EventCategory::Health),
                "scaling" => Some(EventCategory::Scaling),
                "node_join" => Some(EventCategory::NodeJoin),
                "node_leave" => Some(EventCategory::NodeLeave),
                "drain" => Some(EventCategory::Drain),
                "secret_rotation" => Some(EventCategory::SecretRotation),
                "attestation" => Some(EventCategory::Attestation),
                "configuration" => Some(EventCategory::Configuration),
                _ => None,
            }
        };

        let service = if req.service.is_empty() {
            None
        } else {
            Some(req.service.as_str())
        };

        // A namespace sees only events about its own services.
        let events = match &visible {
            None => self.event_store.query(category, service, limit).await,
            Some(visible) => {
                let mut events = self.event_store.query(category, service, usize::MAX).await;
                events.retain(|e| e.service.as_ref().is_some_and(|s| visible.contains(s)));
                events.truncate(limit); // newest first
                events
            }
        };
        let proto_events = events
            .iter()
            .map(|e| crate::proto::FleetEventProto {
                timestamp: e.timestamp,
                level: format!("{:?}", e.level).to_lowercase(),
                category: format!("{:?}", e.category),
                service: e.service.clone().unwrap_or_default(),
                node: e.node.clone().unwrap_or_default(),
                message: e.message.clone(),
            })
            .collect();

        Ok(Response::new(EventsResponse {
            events: proto_events,
        }))
    }

    async fn list_nodes(
        &self,
        request: Request<ListNodesRequest>,
    ) -> Result<Response<ListNodesResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let (nodes, services, _) = self.state.fleet_status().await;

        let mut details: Vec<NodeDetail> = Vec::with_capacity(nodes.len());
        for n in &nodes {
            let store_paths = self.state.node_store_paths(&n.node_id).await;
            let running: Vec<_> = services
                .iter()
                .flat_map(|s| {
                    s.instances
                        .iter()
                        .filter(|i| i.node_id == n.node_id)
                        .map(|i| {
                            let store_path = store_paths
                                .iter()
                                .find(|(name, _)| name == &s.name)
                                .map(|(_, p)| p.clone())
                                .unwrap_or_default();
                            crate::proto::ServiceInstance {
                                service_name: s.name.clone(),
                                instance_id: i.instance_id.clone(),
                                store_path,
                                state: i.state,
                            }
                        })
                })
                .collect();

            let schedulable = self.state.is_schedulable(&n.node_id).await;

            details.push(NodeDetail {
                node_id: n.node_id.clone(),
                address: n.address.clone(),
                pool: n.pool.clone(),
                healthy: n.healthy,
                schedulable,
                total_resources: n.total_resources,
                available_resources: n.available_resources,
                last_heartbeat: n.last_heartbeat,
                running_services: running,
            });
        }

        Ok(Response::new(ListNodesResponse { nodes: details }))
    }

    async fn get_node(
        &self,
        request: Request<GetNodeRequest>,
    ) -> Result<Response<NodeDetail>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let req = request.into_inner();
        let (nodes, services, _) = self.state.fleet_status().await;

        let node = nodes
            .iter()
            .find(|n| n.node_id == req.node_id)
            .ok_or_else(|| Status::not_found(format!("node '{}' not found", req.node_id)))?;

        let store_paths = self.state.node_store_paths(&req.node_id).await;
        let running: Vec<_> = services
            .iter()
            .flat_map(|s| {
                s.instances
                    .iter()
                    .filter(|i| i.node_id == req.node_id)
                    .map(|i| {
                        let store_path = store_paths
                            .iter()
                            .find(|(name, _)| name == &s.name)
                            .map(|(_, p)| p.clone())
                            .unwrap_or_default();
                        crate::proto::ServiceInstance {
                            service_name: s.name.clone(),
                            instance_id: i.instance_id.clone(),
                            store_path,
                            state: i.state,
                        }
                    })
            })
            .collect();

        let schedulable = self.state.is_schedulable(&req.node_id).await;

        Ok(Response::new(NodeDetail {
            node_id: node.node_id.clone(),
            address: node.address.clone(),
            pool: node.pool.clone(),
            healthy: node.healthy,
            schedulable,
            total_resources: node.total_resources,
            available_resources: node.available_resources,
            last_heartbeat: node.last_heartbeat,
            running_services: running,
        }))
    }

    async fn update_node(
        &self,
        request: Request<UpdateNodeRequest>,
    ) -> Result<Response<UpdateNodeResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        let req = request.into_inner();
        tracing::info!(
            node = %req.node_id,
            schedulable = req.schedulable,
            "Node update requested"
        );

        self.state
            .set_schedulable(&req.node_id, req.schedulable)
            .await;
        // Placement depends on eligibility.
        self.state.reconcile_trigger().trigger();

        Ok(Response::new(UpdateNodeResponse { success: true }))
    }

    async fn top(&self, request: Request<TopRequest>) -> Result<Response<TopResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let req = request.into_inner();
        let (nodes, services, _) = self.state.fleet_status().await;

        let node_usage: Vec<_> = nodes
            .iter()
            .map(|n| {
                let total_cpu = n
                    .total_resources
                    .as_ref()
                    .map(|r| r.cpu_millicores)
                    .unwrap_or(0);
                let total_mem = n.total_resources.as_ref().map(|r| r.memory_mb).unwrap_or(0);
                let avail_cpu = n
                    .available_resources
                    .as_ref()
                    .map(|r| r.cpu_millicores)
                    .unwrap_or(0);
                let avail_mem = n
                    .available_resources
                    .as_ref()
                    .map(|r| r.memory_mb)
                    .unwrap_or(0);
                let svc_count = services
                    .iter()
                    .flat_map(|s| &s.instances)
                    .filter(|i| i.node_id == n.node_id)
                    .count() as u32;

                crate::proto::NodeResourceUsage {
                    node_id: n.node_id.clone(),
                    pool: n.pool.clone(),
                    cpu_used: total_cpu.saturating_sub(avail_cpu),
                    cpu_total: total_cpu,
                    memory_used: total_mem.saturating_sub(avail_mem),
                    memory_total: total_mem,
                    service_count: svc_count,
                }
            })
            .collect();

        let mut svc_usage = Vec::with_capacity(services.len());
        for s in &services {
            // Per-instance requests are multiplied by the running instance count
            // to report the total requested capacity for the service.
            let (cpu_req, mem_req) = self.state.service_request(&s.name).await.unwrap_or((0, 0));
            let instances = s.instances.len() as u64;
            svc_usage.push(crate::proto::ServiceResourceUsage {
                service_name: s.name.clone(),
                instance_count: s.instances.len() as u32,
                cpu_request: cpu_req.saturating_mul(instances),
                memory_request: mem_req.saturating_mul(instances),
            });
        }

        Ok(Response::new(TopResponse {
            nodes: if req.mode == "services" {
                vec![]
            } else {
                node_usage
            },
            services: if req.mode == "nodes" {
                vec![]
            } else {
                svc_usage
            },
        }))
    }

    async fn list_deployments(
        &self,
        request: Request<ListDeploymentsRequest>,
    ) -> Result<Response<ListDeploymentsResponse>, Status> {
        require_permission(&request, Permission::Read)?;
        let visible = self.visible_services(&request).await;
        let req = request.into_inner();
        let _limit = if req.limit == 0 {
            20
        } else {
            req.limit as usize
        };

        // Deployment history is stored in EventStore which is not on
        // FleetControlService. Return data from Raft state deployments.
        let deployments = self.raft_state.all_deployments().await;
        let records: Vec<_> = deployments
            .values()
            .filter(|d| req.service.is_empty() || d.service_name == req.service)
            .filter(|d| visible.as_ref().is_none_or(|v| v.contains(&d.service_name)))
            .map(|d| crate::proto::DeploymentRecord {
                deployment_id: format!("{}-gen{}", d.service_name, d.generation),
                service_name: d.service_name.clone(),
                started_at: d.deployed_at,
                completed_at: d.deployed_at,
                status: "succeeded".to_string(),
                strategy: "rolling".to_string(),
                instance_count: d.placements.len() as u32,
                store_path: d.store_path.clone(),
            })
            .collect();

        Ok(Response::new(ListDeploymentsResponse {
            deployments: records,
        }))
    }

    async fn promote_deployment(
        &self,
        request: Request<PromoteRequest>,
    ) -> Result<Response<PromoteResponse>, Status> {
        require_permission(&request, Permission::Deploy)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        self.audit(
            &request,
            super::audit::AuditAction::Apply,
            &request.get_ref().service_name,
            "promote deployment",
            super::audit::AuditOutcome::Success,
        )
        .await;
        let req = request.into_inner();
        tracing::info!(service = %req.service_name, "Promote deployment requested");

        if let Some(cfg) = self.service_config(&req.service_name).await
            && let Some(result) = super::bluegreen::promote(
                &self.raft_state,
                &self.state,
                Some(&self.event_store),
                &req.service_name,
                &cfg,
            )
            .await
        {
            let (success, message) = match result {
                Ok(message) => (true, message),
                Err(message) => (false, message),
            };
            return Ok(Response::new(PromoteResponse { success, message }));
        }

        let pending = match self.state.pending_canaries().take(&req.service_name).await {
            Some(p) => p,
            None => {
                return Ok(Response::new(PromoteResponse {
                    success: false,
                    message: format!(
                        "No canary deployment awaiting promotion for '{}'",
                        req.service_name
                    ),
                }));
            }
        };

        match crate::server::deployer::promote_canary(
            &self.state,
            &pending,
            Some(&self.event_store),
        )
        .await
        {
            Ok(()) => Ok(Response::new(PromoteResponse {
                success: true,
                message: format!(
                    "Canary deployment for '{}' promoted to full rollout",
                    req.service_name
                ),
            })),
            Err(e) => {
                // Re-register the pending canary so the operator can retry or
                // fail it, rather than silently losing the deployment.
                self.state.pending_canaries().insert(pending).await;
                Ok(Response::new(PromoteResponse {
                    success: false,
                    message: format!("Promotion of '{}' failed: {e}", req.service_name),
                }))
            }
        }
    }

    async fn fail_deployment(
        &self,
        request: Request<FailDeploymentRequest>,
    ) -> Result<Response<FailDeploymentResponse>, Status> {
        require_permission(&request, Permission::Deploy)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        self.audit(
            &request,
            super::audit::AuditAction::Rollback,
            &request.get_ref().service_name,
            "fail deployment",
            super::audit::AuditOutcome::Success,
        )
        .await;
        let req = request.into_inner();
        tracing::info!(service = %req.service_name, "Fail deployment requested");

        if let Some(result) = super::bluegreen::fail(
            &self.raft_state,
            &self.state,
            Some(&self.event_store),
            &req.service_name,
        )
        .await
        {
            let (success, message) = match result {
                Ok(message) => (true, message),
                Err(message) => (false, message),
            };
            return Ok(Response::new(FailDeploymentResponse { success, message }));
        }

        let pending = match self.state.pending_canaries().take(&req.service_name).await {
            Some(p) => p,
            None => {
                return Ok(Response::new(FailDeploymentResponse {
                    success: false,
                    message: format!(
                        "No canary deployment awaiting promotion for '{}'",
                        req.service_name
                    ),
                }));
            }
        };

        crate::server::deployer::fail_canary(&self.state, &pending, Some(&self.event_store)).await;

        Ok(Response::new(FailDeploymentResponse {
            success: true,
            message: format!(
                "Deployment for '{}' marked as failed — canary rolled back",
                req.service_name
            ),
        }))
    }

    async fn create_acl_token(
        &self,
        request: Request<CreateAclTokenRequest>,
    ) -> Result<Response<CreateAclTokenResponse>, Status> {
        require_fleet_permission(&request, Permission::ManageTokens)?;
        let req = request.get_ref().clone();

        let role = match req.role.as_str() {
            "admin" => super::rbac::Role::Admin,
            "operator" => super::rbac::Role::Operator,
            "viewer" => super::rbac::Role::Viewer,
            _ => {
                return Err(Status::invalid_argument(
                    "role must be admin, operator, or viewer",
                ));
            }
        };

        // Generate a secure token
        use ring::rand::{SecureRandom, SystemRandom};
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| Status::internal("RNG failure"))?;
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();

        let namespace = if req.namespace.is_empty() {
            None
        } else {
            Some(req.namespace.clone())
        };

        self.token_store
            .register_with_opts(&token, role, &req.description, None, namespace)
            .await
            .map_err(super::membership::write_failed)?;

        tracing::info!(
            role = %req.role,
            description = %req.description,
            namespace = %req.namespace,
            "ACL token created"
        );

        self.audit(
            &request,
            super::audit::AuditAction::TokenCreate,
            &super::rbac::token_id(&token),
            &format!("create {} token: {}", req.role, req.description),
            super::audit::AuditOutcome::Success,
        )
        .await;

        Ok(Response::new(CreateAclTokenResponse {
            token,
            role: req.role,
            namespace: req.namespace,
        }))
    }

    async fn revoke_acl_token(
        &self,
        request: Request<RevokeAclTokenRequest>,
    ) -> Result<Response<RevokeAclTokenResponse>, Status> {
        require_fleet_permission(&request, Permission::ManageTokens)?;
        let req = request.get_ref();
        let (id, revoked) = match (req.token.is_empty(), req.id.is_empty()) {
            (false, true) => {
                let id = super::rbac::token_id(&req.token);
                tracing::info!(token_id = %id, "ACL token revoke requested");
                let revoked = self
                    .token_store
                    .revoke(&req.token)
                    .await
                    .map_err(super::membership::write_failed)?;
                (id, revoked)
            }
            (true, false) => {
                let id = req.id.clone();
                tracing::info!(token_id = %id, "ACL token revoke by ID requested");
                let outcome = self
                    .token_store
                    .revoke_id(&id)
                    .await
                    .map_err(super::membership::write_failed)?;
                if outcome == super::rbac::RevokeById::Ambiguous {
                    return Err(Status::failed_precondition(format!(
                        "more than one token has ID {id}; revoke it by the token itself"
                    )));
                }
                (id, outcome == super::rbac::RevokeById::Revoked)
            }
            _ => {
                return Err(Status::invalid_argument(
                    "give either the token or its ID, not both",
                ));
            }
        };
        self.audit(
            &request,
            super::audit::AuditAction::TokenRevoke,
            &id,
            "revoke ACL token",
            if revoked {
                super::audit::AuditOutcome::Success
            } else {
                super::audit::AuditOutcome::Failed
            },
        )
        .await;
        Ok(Response::new(RevokeAclTokenResponse { success: revoked }))
    }

    async fn list_acl_tokens(
        &self,
        request: Request<ListAclTokensRequest>,
    ) -> Result<Response<ListAclTokensResponse>, Status> {
        require_fleet_permission(&request, Permission::ManageTokens)?;
        let tokens = self.token_store.list().await;
        let infos = tokens
            .into_iter()
            .map(|t| {
                let (oidc_issuer, oidc_subject) =
                    t.oidc.map(|o| (o.issuer, o.subject)).unwrap_or_default();
                crate::proto::AclTokenInfo {
                    description: t.description,
                    role: t.role.name(),
                    namespace: t.namespace.unwrap_or_default(),
                    id: t.id,
                    created_at: t.created_at,
                    expires_at: t.expires_at.unwrap_or(0),
                    oidc_issuer,
                    oidc_subject,
                }
            })
            .collect();
        Ok(Response::new(ListAclTokensResponse { tokens: infos }))
    }

    async fn list_generations(
        &self,
        request: Request<ListGenerationsRequest>,
    ) -> Result<Response<ListGenerationsResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        self.handle_list_generations(request.into_inner()).await
    }

    async fn switch_generation(
        &self,
        request: Request<SwitchGenerationRequest>,
    ) -> Result<Response<SwitchGenerationResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        self.handle_switch_generation(request.into_inner()).await
    }

    async fn diff_generations(
        &self,
        request: Request<DiffGenerationsRequest>,
    ) -> Result<Response<DiffGenerationsResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        self.handle_diff_generations(request.into_inner()).await
    }

    async fn system_gc(
        &self,
        request: Request<SystemGcRequest>,
    ) -> Result<Response<SystemGcResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        self.handle_system_gc(request.into_inner()).await
    }

    async fn system_reboot(
        &self,
        request: Request<SystemRebootRequest>,
    ) -> Result<Response<SystemRebootResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        self.handle_system_reboot(request.into_inner()).await
    }

    async fn system_rebuild(
        &self,
        request: Request<SystemRebuildRequest>,
    ) -> Result<Response<SystemRebuildResponse>, Status> {
        require_fleet_permission(&request, Permission::Deploy)?;
        self.handle_system_rebuild(request.into_inner()).await
    }

    async fn inspect_service(
        &self,
        request: Request<InspectServiceRequest>,
    ) -> Result<Response<InspectServiceResponse>, Status> {
        require_permission(&request, Permission::Read)?;
        self.require_service_access(&request, &request.get_ref().service_name)
            .await?;
        self.handle_inspect_service(request.into_inner()).await
    }

    async fn rotate_fleet_key(
        &self,
        request: Request<RotateFleetKeyRequest>,
    ) -> Result<Response<RotateFleetKeyResponse>, Status> {
        require_fleet_permission(&request, Permission::ManageTokens)?;
        self.handle_rotate_fleet_key().await.map(Response::new)
    }

    async fn set_secret(
        &self,
        request: Request<crate::proto::SetSecretRequest>,
    ) -> Result<Response<crate::proto::SetSecretResponse>, Status> {
        self.handle_set_secret(request).await.map(Response::new)
    }

    async fn list_secrets(
        &self,
        request: Request<crate::proto::ListSecretsRequest>,
    ) -> Result<Response<crate::proto::ListSecretsResponse>, Status> {
        self.handle_list_secrets(request).await.map(Response::new)
    }

    async fn delete_secret(
        &self,
        request: Request<crate::proto::DeleteSecretRequest>,
    ) -> Result<Response<crate::proto::DeleteSecretResponse>, Status> {
        self.handle_delete_secret(request).await.map(Response::new)
    }

    async fn list_secret_versions(
        &self,
        request: Request<crate::proto::ListSecretVersionsRequest>,
    ) -> Result<Response<crate::proto::ListSecretVersionsResponse>, Status> {
        self.handle_list_secret_versions(request)
            .await
            .map(Response::new)
    }

    async fn rollback_secret(
        &self,
        request: Request<crate::proto::RollbackSecretRequest>,
    ) -> Result<Response<crate::proto::RollbackSecretResponse>, Status> {
        self.handle_rollback_secret(request)
            .await
            .map(Response::new)
    }

    async fn list_dynamic_leases(
        &self,
        request: Request<crate::proto::ListDynamicLeasesRequest>,
    ) -> Result<Response<crate::proto::ListDynamicLeasesResponse>, Status> {
        self.handle_list_dynamic_leases(request)
            .await
            .map(Response::new)
    }

    async fn revoke_dynamic_secret(
        &self,
        request: Request<crate::proto::RevokeDynamicSecretRequest>,
    ) -> Result<Response<crate::proto::RevokeDynamicSecretResponse>, Status> {
        self.handle_revoke_dynamic_secret(request)
            .await
            .map(Response::new)
    }

    async fn create_transit_key(
        &self,
        request: Request<crate::proto::CreateTransitKeyRequest>,
    ) -> Result<Response<crate::proto::TransitKeyInfo>, Status> {
        self.handle_create_transit_key(request)
            .await
            .map(Response::new)
    }

    async fn rotate_transit_key(
        &self,
        request: Request<crate::proto::RotateTransitKeyRequest>,
    ) -> Result<Response<crate::proto::TransitKeyInfo>, Status> {
        self.handle_rotate_transit_key(request)
            .await
            .map(Response::new)
    }

    async fn list_transit_keys(
        &self,
        request: Request<crate::proto::ListTransitKeysRequest>,
    ) -> Result<Response<crate::proto::ListTransitKeysResponse>, Status> {
        self.handle_list_transit_keys(request)
            .await
            .map(Response::new)
    }

    async fn raft_status(
        &self,
        request: Request<crate::proto::RaftStatusRequest>,
    ) -> Result<Response<crate::proto::RaftStatusResponse>, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        let raft = self
            .raft_state
            .raft()
            .ok_or_else(|| Status::failed_precondition("this server does not run Raft"))?;
        Ok(Response::new(super::leadership::raft_status(raft)))
    }

    async fn raft_add_member(
        &self,
        request: Request<crate::proto::RaftAddMemberRequest>,
    ) -> Result<Response<crate::proto::RaftStatusResponse>, Status> {
        self.handle_raft_add_member(request)
            .await
            .map(Response::new)
    }

    async fn raft_remove_member(
        &self,
        request: Request<crate::proto::RaftRemoveMemberRequest>,
    ) -> Result<Response<crate::proto::RaftStatusResponse>, Status> {
        self.handle_raft_remove_member(request)
            .await
            .map(Response::new)
    }

    async fn revoke_node(
        &self,
        request: Request<crate::proto::RevokeNodeRequest>,
    ) -> Result<Response<crate::proto::RevokeNodeResponse>, Status> {
        self.handle_revoke_node(request).await.map(Response::new)
    }

    async fn delete_transit_key(
        &self,
        request: Request<crate::proto::DeleteTransitKeyRequest>,
    ) -> Result<Response<crate::proto::DeleteTransitKeyResponse>, Status> {
        self.handle_delete_transit_key(request)
            .await
            .map(Response::new)
    }

    async fn transit_encrypt(
        &self,
        request: Request<crate::proto::TransitEncryptRequest>,
    ) -> Result<Response<crate::proto::TransitEncryptResponse>, Status> {
        self.handle_transit_encrypt(request)
            .await
            .map(Response::new)
    }

    async fn transit_decrypt(
        &self,
        request: Request<crate::proto::TransitDecryptRequest>,
    ) -> Result<Response<crate::proto::TransitDecryptResponse>, Status> {
        self.handle_transit_decrypt(request)
            .await
            .map(Response::new)
    }

    async fn create_volume_snapshot(
        &self,
        request: Request<crate::proto::VolumeSnapshotRequest>,
    ) -> Result<Response<crate::proto::VolumeSnapshotResponse>, Status> {
        self.handle_volume_snapshot(
            request,
            crate::proto::VolumeSnapshotAction::VolumeSnapshotCreate,
        )
        .await
        .map(Response::new)
    }

    async fn list_volume_snapshots(
        &self,
        request: Request<crate::proto::VolumeSnapshotRequest>,
    ) -> Result<Response<crate::proto::VolumeSnapshotResponse>, Status> {
        self.handle_volume_snapshot(
            request,
            crate::proto::VolumeSnapshotAction::VolumeSnapshotList,
        )
        .await
        .map(Response::new)
    }

    async fn restore_volume_snapshot(
        &self,
        request: Request<crate::proto::VolumeSnapshotRequest>,
    ) -> Result<Response<crate::proto::VolumeSnapshotResponse>, Status> {
        self.handle_volume_snapshot(
            request,
            crate::proto::VolumeSnapshotAction::VolumeSnapshotRestore,
        )
        .await
        .map(Response::new)
    }

    async fn delete_volume_snapshot(
        &self,
        request: Request<crate::proto::VolumeSnapshotRequest>,
    ) -> Result<Response<crate::proto::VolumeSnapshotResponse>, Status> {
        self.handle_volume_snapshot(
            request,
            crate::proto::VolumeSnapshotAction::VolumeSnapshotDelete,
        )
        .await
        .map(Response::new)
    }
}

impl FleetControlService {
    async fn process_message(&self, node_id: &str, msg: AgentMessage, stream_cert: Option<&[u8]>) {
        super::agent_msg::process_agent_message(
            &self.state,
            node_id,
            msg,
            self.cert_issuer.as_ref(),
            &self.metrics,
            &self.mesh,
            stream_cert,
        )
        .await;
    }
}

/// Decide which node a control stream speaks for.
///
/// With an mTLS node SVID the node is the one named by the certificate, and a
/// different self-asserted `node_id` is refused. Without one (bearer-token
/// sessions in dev mode) the agent's claimed name is used after validation.
#[allow(clippy::result_large_err)]
fn resolve_stream_node_id(authenticated: Option<&str>, claimed: &str) -> Result<String, Status> {
    match authenticated {
        Some(name) => {
            if !claimed.is_empty() && claimed != name {
                return Err(Status::permission_denied(format!(
                    "node SVID identifies '{name}' but the agent claimed to be '{claimed}'"
                )));
            }
            Ok(name.to_string())
        }
        None => {
            crate::ca::validate_identity_name(claimed)
                .map_err(|e| Status::invalid_argument(format!("invalid node name: {e}")))?;
            Ok(claimed.to_string())
        }
    }
}

/// TLS configuration for the gRPC server.
pub struct TlsConfig {
    /// The server SVID, renewed in place.
    pub identity: super::identity::ServerIdentity,
    /// CA certificate PEM (for client verification in mTLS)
    pub ca_cert_pem: String,
    /// CRLs client certificates are checked against, kept current from
    /// the replicated state.
    pub crls: crate::ca::crl::CrlSet,
}

/// rustls configuration of the gRPC listener: the server SVID is resolved
/// on every handshake (so renewals apply to new connections), and client
/// certificates are optional but must chain to the fleet CA, and not be
/// revoked by its CRLs, when presented.
pub(crate) fn grpc_tls_config(tls: &TlsConfig) -> anyhow::Result<rustls::ServerConfig> {
    let provider = crate::tls::provider();
    let mut roots = rustls::RootCertStore::empty();
    for cert in crate::ca::pki::pem_certs(&mut tls.ca_cert_pem.as_bytes()) {
        roots.add(cert?)?;
    }
    if roots.is_empty() {
        anyhow::bail!("the fleet CA PEM holds no certificate");
    }
    let verifier =
        crate::ca::crl::CrlClientVerifier::new(Arc::new(roots), tls.crls.clone(), false)?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(tls.identity.clone()));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Longest a client may take to complete the TLS handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Set on the refusal of a request authenticated with a revoked
/// certificate, so an agent can tell revocation from other refusals.
pub const REVOKED_METADATA: &str = "x-ekafleet-revoked";

type GrpcTlsStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// Accept connections on `listener` and complete their TLS handshakes
/// concurrently, yielding established streams until `shutdown`.
pub(crate) fn grpc_incoming(
    listener: tokio::net::TcpListener,
    config: rustls::ServerConfig,
    shutdown: tokio_util::sync::CancellationToken,
) -> tokio_stream::wrappers::ReceiverStream<Result<GrpcTlsStream, std::io::Error>> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = tokio::select! {
                _ = shutdown.cancelled() => return,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(error = %e, "gRPC accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => {
                        let _ = tx.send(Ok(stream)).await;
                    }
                    Ok(Err(e)) => tracing::debug!(%peer, error = %e, "gRPC TLS handshake failed"),
                    Err(_) => tracing::debug!(%peer, "gRPC TLS handshake timed out"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Configuration for starting the gRPC server.
pub struct GrpcServerConfig {
    pub addr: SocketAddr,
    pub tls: TlsConfig,
    pub cert_issuer: CertIssuer,
    pub ca: Arc<dyn CaSigner>,
    pub trust_bundle_pem: String,
    pub jwt_bundle: String,
    pub domain: String,
    pub fleet_key: zeroize::Zeroizing<Vec<u8>>,
    pub join_token_store: JoinTokenStore,
    pub raft_state: FleetStateMachine,
    pub instance_tracker: InstanceTracker,
    pub event_store: EventStore,
    pub data_dir: std::path::PathBuf,
    /// Accept bearer-token agent streams (`ekafleet dev` only).
    pub allow_bearer_agents: bool,
    /// Binary cache for service closures.
    pub binary_cache: Option<super::cache::BinaryCache>,
    /// Where agent metrics are aggregated.
    pub metrics: MetricsAggregator,
    pub audit_log: super::audit::AuditLog,
    /// What federation peers told this server.
    pub federation: super::federation::FederationView,
    /// Where peers fetch this cluster's federation document; `None` serves
    /// none (peers can still be fetched).
    pub federation_listen: Option<std::net::SocketAddr>,
    /// Whether this server leads; followers refuse control-plane RPCs.
    pub leadership: super::leadership::Leadership,
    /// More background tasks to run for each term this server leads.
    pub leader_tasks: Box<dyn Fn(tokio_util::sync::CancellationToken) + Send>,
    /// Watches the applied flake while this server leads.
    pub flake_watcher: super::flake_watch::FlakeWatcher,
    /// Records this server's CRLs (and its own agent's SVID) through Raft.
    pub revocation_writer: super::revocation::RevocationWriter,
    /// Single sign-on through an identity provider, when configured.
    pub oidc: Option<Arc<super::oidc::OidcAuthenticator>>,
}

/// Start the gRPC server with TLS and RBAC-based authentication.
pub async fn serve_grpc(
    config: GrpcServerConfig,
    state: FleetState,
    token_store: TokenStore,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let GrpcServerConfig {
        addr,
        tls,
        cert_issuer,
        ca,
        trust_bundle_pem,
        jwt_bundle,
        domain,
        fleet_key,
        join_token_store,
        raft_state,
        instance_tracker,
        event_store,
        data_dir,
        allow_bearer_agents,
        binary_cache,
        metrics,
        audit_log,
        federation,
        federation_listen,
        leadership,
        leader_tasks,
        flake_watcher,
        revocation_writer,
        oidc,
    } = config;

    tracing::info!(%addr, domain = %domain, "gRPC server listening (TLS + RBAC + SPIFFE)");

    let service_token_store = token_store.clone();
    let service_token_store_for_audit = token_store.clone();
    let interceptor_domain = domain.clone();
    let interceptor_revocations = raft_state.clone();
    #[allow(clippy::result_large_err)]
    let interceptor = move |mut req: Request<()>| -> Result<Request<()>, Status> {
        // Strip any client-supplied authentication markers. These are internal
        // signals derived by the server from the verified TLS peer certificate;
        // a client must never be able to assert them itself. Removing them here
        // closes the metadata-spoofing auth bypass.
        req.metadata_mut().remove("x-ekafleet-mtls");
        req.metadata_mut().remove("x-ekafleet-attest");

        // Extract the request namespace (CLI `--namespace`) and stash it in
        // extensions so handlers can scope operations. Absent/invalid markers
        // fall back to the default namespace.
        let namespace = req
            .metadata()
            .get(super::rbac::NAMESPACE_METADATA_KEY)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .map(|v| super::rbac::RequestNamespace(v.to_string()))
            .unwrap_or_default();
        req.extensions_mut().insert(namespace);

        // Accept mTLS-authenticated requests. Authentication is established by
        // the presence of a client certificate that rustls has *already verified*
        // against the configured CA (client_ca_root below). `peer_certs()` only
        // returns certificates for a genuinely completed, verified mTLS handshake,
        // so this cannot be forged by setting a header.
        //
        // Extract the SPIFFE ID from the leaf certificate's SAN URI and derive
        // a role from the path structure (/server/* → Admin, /agent/* → Agent,
        // /service/* → Workload, which may only use transit keys its service
        // declares). Any other CA-verified identity is refused outright rather
        // than granted a fallback role.
        if let Some(certs) = req.peer_certs()
            && let Some(leaf) = certs.first()
        {
            let spiffe_id = crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_der(leaf)
                .ok_or_else(|| Status::permission_denied("client certificate has no SPIFFE ID"))?;
            let peer = PeerIdentity::from_spiffe_id(&interceptor_domain, spiffe_id.clone())
                .ok_or_else(|| {
                    Status::permission_denied(format!(
                        "SPIFFE ID {spiffe_id} is not authorized for the control plane"
                    ))
                })?;
            // The replicated revocation records take effect before every
            // server has re-signed its CRL, and also cover SVIDs issued
            // before serials were recorded (refused by node name).
            let revocations = interceptor_revocations.revocations();
            if revocations.revokes_cert(leaf)
                || peer
                    .agent_name(&interceptor_domain)
                    .is_some_and(|node| revocations.node_revoked(node))
            {
                let mut metadata = tonic::metadata::MetadataMap::new();
                metadata.insert(
                    REVOKED_METADATA,
                    tonic::metadata::MetadataValue::from_static("1"),
                );
                return Err(Status::with_metadata(
                    tonic::Code::PermissionDenied,
                    format!("the certificate of {spiffe_id} is revoked"),
                    metadata,
                ));
            }
            let role = peer.role;
            req.extensions_mut().insert(role);
            req.extensions_mut().insert(peer);
            return Ok(req);
        }

        // RBAC bearer token authentication.
        // The token is validated against the TokenStore; role checks
        // happen at the RPC handler level via the role stored in metadata.
        let auth_header = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let raw_token = extract_bearer_token(auth_header)
            .ok_or_else(|| Status::unauthenticated("missing or invalid authorization header"))?;

        let (role, identity) = token_store
            .authenticate_identity(raw_token)
            .ok_or_else(|| Status::unauthenticated("invalid or expired token"))?;

        // Stash the role in request extensions so RPC handlers can check permissions,
        // and the token identity so handlers can attribute audit-log entries.
        req.extensions_mut().insert(role);
        req.extensions_mut().insert(identity);
        Ok(req)
    };

    // Client certificates are optional at the TLS layer: agents present
    // their node SVID, while the CLI (bearer token) and joining agents
    // (FleetBootstrap.Attest) have none. A certificate that is presented
    // must chain to the fleet CA; authorization is per RPC.
    let tls_config = grpc_tls_config(&tls)?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    let addr_str = addr.to_string();
    // Every SVID the server issues is recorded (and refused for revoked
    // nodes) before it is handed out.
    let ledger: Arc<dyn crate::ca::issuer::SvidLedger> = Arc::new(raft_state.clone());
    let cert_issuer = cert_issuer.with_ledger(ledger.clone());
    let fleet_roots = super::revocation::root_ders(&trust_bundle_pem);
    super::revocation::CrlPublisher {
        ca: ca.clone(),
        raft_state: raft_state.clone(),
        writer: revocation_writer,
    }
    .spawn(shutdown.clone());
    let service = FleetControlService::new(
        state,
        &domain,
        join_token_store,
        raft_state,
        instance_tracker,
        &addr_str,
        event_store,
        service_token_store,
        data_dir,
    )
    .with_cert_issuer(cert_issuer, trust_bundle_pem.clone(), jwt_bundle)
    .with_ca(ca.clone())
    .with_fleet_key(fleet_key)
    .with_bearer_agents(allow_bearer_agents)
    .with_metrics(metrics)
    .with_audit_log(audit_log.clone())
    .with_federation(federation.clone())
    .with_flake_watcher(flake_watcher)
    .with_raft_network(super::raft_rpc::GrpcNetwork::new(
        tls.identity.clone(),
        &tls.ca_cert_pem,
        &domain,
        tls.crls.clone(),
    )?);
    let service = match binary_cache {
        Some(cache) => service.with_binary_cache(cache),
        None => service,
    };
    // The controllers run only while this server leads.
    let controller = service.controller();
    let (state, raft_state, fleet_key, secret_store, events, mesh) = (
        service.state.clone(),
        service.raft_state.clone(),
        service.fleet_key.clone(),
        service.secret_store.clone(),
        service.event_store.clone(),
        service.mesh.clone(),
    );
    let trusted_peers = super::federation::TrustedPeers::default();
    let local_jwks = service.jwt_bundle.clone().unwrap_or_default();
    let term_domain = domain.clone();
    let term_bundle = trust_bundle_pem.clone();
    let identity = tls.identity.clone();
    let stop_state = service.state.clone();
    let term_pipeline = service.apply_pipeline();
    let term_tokens = service.token_store.clone();
    let term_gcroots = service
        .binary_cache
        .is_some()
        .then(|| service.data_dir.join("gcroots"));
    leadership.spawn_terms(
        shutdown.clone(),
        move |term| {
            // Agents fetch the current revision's closures from the leader.
            if let Some(gcroots) = term_gcroots.clone() {
                let raft_state = raft_state.clone();
                let term = term.clone();
                tokio::spawn(async move {
                    let Some(revision) = raft_state.current_config().await else {
                        return;
                    };
                    tokio::select! {
                        _ = term.cancelled() => {}
                        realised = realise_revision(&gcroots, &revision) => {
                            if let Err(e) = realised {
                                tracing::error!(
                                    revision = revision.revision,
                                    error = %e,
                                    "Cannot serve the current revision's closures"
                                );
                            }
                        }
                    }
                });
            }
            // Logins mint a token each; drop them once they expire.
            term_tokens.spawn_pruning(term.clone());
            term_pipeline
                .flake_watcher
                .spawn(term_pipeline.clone(), term.clone());
            controller.clone().spawn(
                term_bundle.clone(),
                super::controller::RECONCILE_INTERVAL,
                term.clone(),
            );
            super::secrets::SecretPublisher::new(
                state.clone(),
                raft_state.clone(),
                fleet_key.clone(),
                secret_store.clone(),
                &term_domain,
            )
            .spawn(term.clone());
            super::bluegreen::Driver {
                raft: raft_state.clone(),
                state: state.clone(),
                events: events.clone(),
            }
            .spawn(term.clone());
            super::dynamic::LeaseManager {
                raft_state: raft_state.clone(),
                state: state.clone(),
                events: events.clone(),
                fleet_key: fleet_key.clone(),
                secret_store: secret_store.clone(),
                backend: Arc::new(crate::secrets::dynamic::Databases),
            }
            .spawn(term.clone());
            super::webhook::EventNotifier {
                events: events.clone(),
                raft_state: raft_state.clone(),
                secret_store: secret_store.clone(),
            }
            .spawn(term.clone());
            super::federation::FederationManager {
                raft_state: raft_state.clone(),
                view: federation.clone(),
                trusted: trusted_peers.clone(),
                identity: identity.clone(),
                state: state.clone(),
                events: events.clone(),
                domain: term_domain.clone(),
                bundle_pem: term_bundle.clone(),
                jwks: local_jwks.clone(),
            }
            .spawn(term.clone());
            if let Some(listen) = federation_listen {
                let exporter = super::federation::Exporter {
                    domain: term_domain.clone(),
                    bundle_pem: term_bundle.clone(),
                    jwks: local_jwks.clone(),
                    raft_state: raft_state.clone(),
                    state: state.clone(),
                    mesh: mesh.clone(),
                };
                let (identity, trusted) = (identity.clone(), trusted_peers.clone());
                let term = term.clone();
                tokio::spawn(async move {
                    let served = match tokio::net::TcpListener::bind(listen).await {
                        Ok(listener) => {
                            super::federation::serve(listener, identity, trusted, exporter, term)
                                .await
                        }
                        Err(e) => Err(e.into()),
                    };
                    if let Err(e) = served {
                        tracing::error!(%listen, error = %e, "Federation listener failed");
                    }
                });
            }
            super::revocation::RevocationEnforcer {
                raft_state: raft_state.clone(),
                state: state.clone(),
                mesh: mesh.clone(),
            }
            .spawn(term.clone());
            leader_tasks(term);
        },
        move || {
            // Agents reconnect to the new leader.
            let state = stop_state.clone();
            tokio::spawn(async move { state.disconnect_agents().await });
        },
    );
    if allow_bearer_agents {
        tracing::warn!("Accepting bearer-token agents (development mode)");
    }
    let bootstrap = super::bootstrap::FleetBootstrapService::new(
        service.join_token_store.clone(),
        ca,
        &domain,
        trust_bundle_pem,
        service.audit_log.clone(),
    )
    .with_ledger(ledger)
    .with_oidc(oidc);

    let raft_service = super::raft_rpc::RaftService::new(service.raft_state.clone(), &domain)
        .with_fleet_key(service.fleet_key.clone(), &service.data_dir)
        .with_roots(fleet_roots);
    super::fleetkey::FleetKeySync {
        raft_state: service.raft_state.clone(),
        fleet_key: service.fleet_key.clone(),
        secret_store: service.secret_store.clone(),
        network: service
            .raft_network
            .clone()
            .expect("serve_grpc sets the Raft network"),
        state: service.state.clone(),
        data_dir: service.data_dir.clone(),
        domain: domain.clone(),
    }
    .spawn(shutdown.clone());
    let incoming = grpc_incoming(listener, tls_config, shutdown.clone());
    tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(Duration::from_secs(20)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .add_service(super::leadership::LeaderOnly::new(
            FleetBootstrapServer::new(bootstrap),
            leadership.clone(),
        ))
        .add_service(
            crate::proto::raft_internal_server::RaftInternalServer::new(raft_service)
                .max_decoding_message_size(super::raft_rpc::MAX_MESSAGE)
                .max_encoding_message_size(super::raft_rpc::MAX_MESSAGE),
        )
        .add_service(super::leadership::LeaderOnly::new(
            super::access_audit::AuditDenials::new(
                FleetControlServer::with_interceptor(service, interceptor),
                audit_log,
                service_token_store_for_audit,
            ),
            leadership,
        ))
        .serve_with_incoming_shutdown(incoming, shutdown.cancelled())
        .await?;

    Ok(())
}

type Closures = std::collections::BTreeMap<String, Vec<String>>;

/// GC-root directory for a set of closures, named by their content so a
/// rollback to the same closures reuses it.
fn closure_root_dir(gcroots: &std::path::Path, closures: &Closures) -> Option<std::path::PathBuf> {
    if closures.values().all(Vec::is_empty) {
        return None;
    }
    let json = serde_json::to_vec(closures).unwrap_or_default();
    let digest = ring::digest::digest(&ring::digest::SHA256, &json);
    let name: String = digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(gcroots.join(name))
}

/// Build the store paths every service of `locked_ref` refers to, rooted
/// under `gcroots`, reporting progress through `send`.
pub(super) async fn build_service_closures<F, Fut>(
    locked_ref: &str,
    gcroots: &std::path::Path,
    send: &F,
) -> Result<Closures, super::nix::NixError>
where
    F: Fn(u64, crate::proto::ApplyStatus, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let installables = super::nix::service_installables(locked_ref).await?;
    let count: usize = installables.values().map(Vec::len).sum();
    if count == 0 {
        return Ok(installables);
    }
    send(
        0,
        crate::proto::ApplyStatus::ApplyInProgress,
        format!(
            "Building {count} store paths for {} services",
            installables.len()
        ),
    )
    .await;
    // Build under a staging root (the content-named directory is only known
    // afterwards), re-root under that directory, then drop the staging root.
    let staging = gcroots.join(format!("staging-{}", uuid::Uuid::new_v4()));
    let built = match super::nix::build_closures(&installables, &staging).await {
        Ok(closures) => root_closures(gcroots, &closures).await.map(|()| closures),
        Err(e) => Err(e),
    };
    let _ = tokio::fs::remove_dir_all(&staging).await;
    built
}

/// The recorded store paths of `closures` this server's store lacks.
fn missing_paths(closures: &Closures) -> Vec<&str> {
    closures
        .values()
        .flatten()
        .map(String::as_str)
        .filter(|p| !std::path::Path::new(p).exists())
        .collect()
}

/// Make sure the store paths `revision` recorded are in this server's
/// store and rooted, rebuilding them from its locked flake reference when
/// they are not: a server that takes over leadership, or rolls back to a
/// revision whose paths it collected, then serves agents the same paths
/// the revision names.
pub(super) async fn realise_revision(
    gcroots: &std::path::Path,
    revision: &crate::raft::state::ConfigRevision,
) -> Result<(), super::nix::NixError> {
    let missing = missing_paths(&revision.closures);
    if missing.is_empty() {
        return root_closures(gcroots, &revision.closures).await;
    }
    tracing::info!(
        revision = revision.revision,
        flake_ref = %revision.flake_ref,
        missing = missing.len(),
        "Rebuilding the closures of a revision this server did not build"
    );
    let nothing = |_: u64, _: crate::proto::ApplyStatus, _: String| async { true };
    let rebuilt = build_service_closures(&revision.flake_ref, gcroots, &nothing).await?;
    if rebuilt != revision.closures {
        return Err(super::nix::NixError::BuildFailed(format!(
            "rebuilding revision {} from {} gave other store paths than recorded",
            revision.revision, revision.flake_ref
        )));
    }
    Ok(())
}

/// Make sure `closures` are present and rooted under their content-named
/// directory. Building already-built paths only creates the roots.
async fn root_closures(
    gcroots: &std::path::Path,
    closures: &Closures,
) -> Result<(), super::nix::NixError> {
    let Some(dir) = closure_root_dir(gcroots, closures) else {
        return Ok(());
    };
    if tokio::fs::try_exists(&dir).await.unwrap_or(false) {
        return Ok(());
    }
    // Roots are indirect (registered by link path), so they are created in
    // place rather than built elsewhere and renamed. A partial result is
    // removed so the next attempt starts over.
    let all: Closures = [(
        String::new(),
        closures.values().flatten().cloned().collect(),
    )]
    .into();
    if let Err(e) = super::nix::build_closures(&all, &dir).await {
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return Err(e);
    }
    Ok(())
}

/// Drop GC roots of closures no retained revision uses.
pub(super) async fn prune_gcroots(
    gcroots: &std::path::Path,
    retained: &[crate::raft::state::ConfigRevision],
) {
    let keep: std::collections::HashSet<std::path::PathBuf> = retained
        .iter()
        .filter_map(|r| closure_root_dir(gcroots, &r.closures))
        .collect();
    let Ok(mut entries) = tokio::fs::read_dir(gcroots).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        let name = entry.file_name();
        // Leave other applies' in-flight builds alone.
        if keep.contains(&path) || name.to_string_lossy().starts_with("staging-") {
            continue;
        }
        if let Err(e) = tokio::fs::remove_dir_all(&path).await {
            tracing::warn!(path = %path.display(), error = %e, "Failed to drop closure GC roots");
        }
    }
}

pub(super) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_paths_absent_from_the_store_are_missing() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().to_string_lossy().into_owned();
        let absent = dir.path().join("gone").to_string_lossy().into_owned();
        let closures: super::Closures = [
            ("web".to_string(), vec![present.clone()]),
            ("db".to_string(), vec![present, absent.clone()]),
        ]
        .into();
        assert_eq!(super::missing_paths(&closures), vec![absent.as_str()]);
        assert!(super::missing_paths(&super::Closures::new()).is_empty());
    }

    use super::resolve_stream_node_id;

    #[test]
    fn mtls_identity_wins_over_claim() {
        assert_eq!(resolve_stream_node_id(Some("n1"), "n1").unwrap(), "n1");
        assert_eq!(resolve_stream_node_id(Some("n1"), "").unwrap(), "n1");
        let err = resolve_stream_node_id(Some("n1"), "n2").unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn bearer_claim_must_be_valid_name() {
        assert_eq!(resolve_stream_node_id(None, "web-1").unwrap(), "web-1");
        for bad in ["", "../server/x", "a/b", "-x"] {
            let err = resolve_stream_node_id(None, bad).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{bad:?}");
        }
    }
}
