//! SVID revocation on the server.
//!
//! - [`spawn_crl_sync`] keeps this server's [`CrlSet`] (which its TLS
//!   verifiers enforce) in step with the CRLs in the replicated state.
//! - [`CrlPublisher`] (every server) signs a CRL with each of its
//!   intermediates whenever the revoked serials change, and at least every
//!   [`CRL_RESIGN_INTERVAL`], and records them through Raft.
//! - [`RevocationEnforcer`] (the leader) pushes the CRLs to agents, ends
//!   the control streams of revoked nodes, and drops them from the mesh.

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;

use super::leadership::Leadership;
use super::mesh::MeshRegistry;
use super::raft_rpc::GrpcNetwork;
use super::state::FleetState;
use crate::ca::CaSigner;
use crate::ca::crl::{CRL_RESIGN_INTERVAL, CRL_VALIDITY, CrlSet, RevokedSerial, SignedCrl};
use crate::proto::server_message::Payload as ServerPayload;
use crate::raft::revocation::{Revocations, SvidRecord};
use crate::raft::state::FleetStateMachine;

pub use crate::ca::crl::root_ders;

/// How soon a failed CRL publication or SVID record is retried.
pub const RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    #[error("no Raft leader is known yet")]
    NoLeader,
    #[error("the leader at {addr} refused: {message}")]
    Leader { addr: String, message: String },
    #[error(transparent)]
    Raft(#[from] crate::raft::RaftError),
    #[error("signing CRLs: {0}")]
    Sign(#[from] crate::ca::root::CaError),
    #[error("not a node SVID: {0}")]
    BadCertificate(String),
}

/// Writes revocation records through Raft: applied on this server when it
/// leads, otherwise sent to the leader (which checks them against the
/// fleet roots).
#[derive(Clone)]
pub struct RevocationWriter {
    raft_state: FleetStateMachine,
    /// `None` for a server that always leads.
    cluster: Option<(Leadership, GrpcNetwork)>,
    server_id: String,
}

impl RevocationWriter {
    pub fn new(
        raft_state: FleetStateMachine,
        leadership: Leadership,
        network: GrpcNetwork,
        server_id: &str,
    ) -> Self {
        Self {
            raft_state,
            cluster: Some((leadership, network)),
            server_id: server_id.to_string(),
        }
    }

    /// A writer that always applies to `raft_state` directly, for a server
    /// without Raft peers that always leads (tests, embedders).
    pub fn local(raft_state: FleetStateMachine, server_id: &str) -> Self {
        Self {
            raft_state,
            cluster: None,
            server_id: server_id.to_string(),
        }
    }

    /// The leader to send writes to: `None` when this server leads.
    fn leader(&self) -> Result<Option<(String, &GrpcNetwork)>, RevocationError> {
        let Some((leadership, network)) = &self.cluster else {
            return Ok(None);
        };
        if leadership.is_leader() {
            return Ok(None);
        }
        leadership
            .leader_addr()
            .map(|addr| Some((addr, network)))
            .ok_or(RevocationError::NoLeader)
    }

    /// Record CRLs this server signed.
    pub async fn publish_crls(&self, crls: Vec<SignedCrl>) -> Result<(), RevocationError> {
        match self.leader()? {
            None => Ok(self.raft_state.publish_crls(&self.server_id, crls).await?),
            Some((addr, network)) => {
                network
                    .publish_crls(&addr, &crls)
                    .await
                    .map_err(|e| RevocationError::Leader {
                        addr,
                        message: format!("{e:#}"),
                    })
            }
        }
    }

    /// Record the node SVID `cert_pem` (leaf first, then its chain) this
    /// server issued to `node` itself. Returns whether it is valid (it is
    /// born revoked when the node is revoked).
    pub async fn record_node_svid(
        &self,
        cert_pem: &[u8],
        node: &str,
    ) -> Result<bool, RevocationError> {
        match self.leader()? {
            None => {
                let leaf = crate::ca::pki::pem_certs(&mut &cert_pem[..])
                    .next()
                    .and_then(Result::ok)
                    .ok_or_else(|| RevocationError::BadCertificate("no certificate".into()))?;
                let record =
                    SvidRecord::of_cert(&leaf, format!("agent/{node}"), Some(node.to_string()))
                        .ok_or_else(|| {
                            RevocationError::BadCertificate("unreadable certificate".into())
                        })?;
                Ok(self.raft_state.record_svid(record, None).await?)
            }
            Some((addr, network)) => {
                network
                    .record_svid(&addr, cert_pem, node)
                    .await
                    .map_err(|e| RevocationError::Leader {
                        addr,
                        message: format!("{e:#}"),
                    })
            }
        }
    }
}

/// Signs this server's CRLs and records them through Raft.
pub struct CrlPublisher {
    pub ca: Arc<dyn CaSigner>,
    pub raft_state: FleetStateMachine,
    pub writer: RevocationWriter,
}

impl CrlPublisher {
    pub fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(shutdown))
    }

    async fn run(self, shutdown: CancellationToken) {
        let mut changes = self.raft_state.watch_revocations();
        // The revoked serials last published, and when.
        let mut published: Option<(Vec<RevokedSerial>, tokio::time::Instant)> = None;
        loop {
            let revoked = changes.borrow_and_update().revoked_serials();
            let due = match &published {
                Some((serials, at)) => *serials != revoked || at.elapsed() >= CRL_RESIGN_INTERVAL,
                None => true,
            };
            let mut wait = match &published {
                Some((_, at)) => CRL_RESIGN_INTERVAL.saturating_sub(at.elapsed()),
                None => RETRY,
            };
            if due {
                match self.publish(&revoked).await {
                    Ok(crls) => {
                        tracing::info!(
                            crls,
                            revoked = revoked.len(),
                            "Published this server's CRLs"
                        );
                        published = Some((revoked, tokio::time::Instant::now()));
                        wait = CRL_RESIGN_INTERVAL;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Cannot publish CRLs; retrying");
                        wait = RETRY;
                    }
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                changed = changes.changed() => if changed.is_err() { return },
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn publish(&self, revoked: &[RevokedSerial]) -> Result<usize, RevocationError> {
        let crls = self.ca.sign_crls(revoked, CRL_VALIDITY).await?;
        let count = crls.len();
        self.writer.publish_crls(crls).await?;
        Ok(count)
    }
}

/// The CRLs as the control stream carries them; `revoked` tells the
/// receiving node it is revoked.
pub fn crl_update(revocations: &Revocations, revoked: bool) -> crate::proto::ServerMessage {
    crate::proto::ServerMessage {
        payload: Some(ServerPayload::CrlUpdate(crate::proto::CrlUpdate {
            crls: revocations
                .crl_lists()
                .into_iter()
                .map(|(crl_der, issuer_cert_der)| crate::proto::RevocationList {
                    crl_der,
                    issuer_cert_der,
                })
                .collect(),
            revoked,
        })),
    }
}

/// Enforces revocations while this server leads: sends every agent the
/// CRLs when they change, ends revoked nodes' control streams, and drops
/// revoked nodes (and adverts signed with revoked certificates) from the
/// mesh.
pub struct RevocationEnforcer {
    pub raft_state: FleetStateMachine,
    pub state: FleetState,
    pub mesh: MeshRegistry,
}

impl RevocationEnforcer {
    pub fn spawn(self, term: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(term))
    }

    async fn run(self, term: CancellationToken) {
        let mut changes = self.raft_state.watch_revocations();
        let mut sent = Vec::new();
        loop {
            let revocations = changes.borrow_and_update().clone();
            self.enforce(&revocations, &mut sent).await;
            tokio::select! {
                _ = term.cancelled() => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    }

    async fn enforce(&self, revocations: &Revocations, sent: &mut Vec<(Vec<u8>, Vec<u8>)>) {
        // Revoked nodes first: told so (the message is queued ahead of the
        // end of the stream), then disconnected.
        for node in self.state.connected_nodes().await {
            if revocations.node_revoked(&node) {
                self.state
                    .send_to_agent(&node, crl_update(revocations, true))
                    .await;
                if self.state.disconnect_agent(&node).await {
                    tracing::warn!(node_id = %node, "Disconnected a revoked node");
                }
            }
        }
        let lists = revocations.crl_lists();
        if *sent != lists {
            self.state.broadcast(crl_update(revocations, false)).await;
            *sent = lists;
        }
        let dropped = self.mesh.forget_revoked(revocations).await;
        if !dropped.is_empty() {
            tracing::warn!(nodes = ?dropped, "Removed revoked nodes from the mesh");
            self.mesh.distribute(&self.state).await;
        }
    }
}

/// Load the replicated CRLs into `crls` now and on every change, until
/// `shutdown`. Lists that don't chain to `roots` are left out.
pub fn spawn_crl_sync(
    raft_state: FleetStateMachine,
    crls: CrlSet,
    roots: Vec<CertificateDer<'static>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let mut changes = raft_state.watch_revocations();
    tokio::spawn(async move {
        loop {
            let lists = changes.borrow_and_update().crl_lists();
            if crls.replace(&lists, &roots) {
                tracing::info!(
                    crls = lists.len(),
                    generation = crls.generation(),
                    "Loaded the fleet's CRLs"
                );
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    })
}

impl super::api::FleetControlService {
    /// `RevokeNode`: revoke every unexpired SVID issued to the node or
    /// through it, and refuse it new ones until it re-joins with a join
    /// token created afterwards. Admin only; audited.
    #[allow(clippy::result_large_err)]
    pub(super) async fn handle_revoke_node(
        &self,
        request: tonic::Request<crate::proto::RevokeNodeRequest>,
    ) -> Result<crate::proto::RevokeNodeResponse, tonic::Status> {
        use super::audit::{AuditAction, AuditOutcome};
        super::rbac::require_fleet_permission(&request, super::rbac::Permission::RevokeNodes)?;
        let req = request.get_ref();
        crate::ca::validate_identity_name(&req.node)
            .map_err(|e| tonic::Status::invalid_argument(format!("node name: {e}")))?;
        let reason = req.reason.trim();
        if reason.len() > 512 || reason.chars().any(char::is_control) {
            return Err(tonic::Status::invalid_argument(
                "the reason must be at most 512 printable characters",
            ));
        }
        let node = req.node.clone();
        let resource = format!("node/{node}");
        if let Some(existing) = self.raft_state.revoked_node(&node).await {
            self.audit(
                &request,
                AuditAction::NodeRevoke,
                &resource,
                &format!(
                    "already revoked at {} by {}",
                    existing.revoked_at, existing.revoked_by
                ),
                AuditOutcome::Success,
            )
            .await;
            return Ok(crate::proto::RevokeNodeResponse {
                revoked_certificates: 0,
                already_revoked: true,
            });
        }
        let actor = Self::actor(&request);
        let reason = if reason.is_empty() {
            format!("revoked by {actor}")
        } else {
            reason.to_string()
        };
        match self.raft_state.revoke_node(&node, &reason, &actor).await {
            Ok(revoked) => {
                tracing::warn!(node_id = %node, revoked, %actor, "Revoked a node");
                self.audit(
                    &request,
                    AuditAction::NodeRevoke,
                    &resource,
                    &format!("revoked {revoked} certificate(s): {reason}"),
                    AuditOutcome::Success,
                )
                .await;
                Ok(crate::proto::RevokeNodeResponse {
                    revoked_certificates: u32::try_from(revoked).unwrap_or(u32::MAX),
                    already_revoked: false,
                })
            }
            Err(e) => {
                self.audit(
                    &request,
                    AuditAction::NodeRevoke,
                    &resource,
                    &format!("failed: {e}"),
                    AuditOutcome::Failed,
                )
                .await;
                Err(tonic::Status::unavailable(format!(
                    "cannot revoke node {node}: {e}"
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::crl::{CRL_VALIDITY, RevokedSerial};

    #[tokio::test]
    async fn the_crl_set_follows_the_replicated_crls() {
        let ca = crate::ca::root::RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let roots = root_ders(&ca.root_certificate_pem().await.unwrap());

        let state = FleetStateMachine::new();
        let crls = CrlSet::new();
        let shutdown = CancellationToken::new();
        let task = spawn_crl_sync(state.clone(), crls.clone(), roots, shutdown.clone());

        let revoked = [RevokedSerial {
            serial: "01".into(),
            revoked_at: 1,
        }];
        let signed = ca.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        assert_eq!(signed.len(), 1);
        state.publish_crls("1", signed).await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while crls.snapshot().is_empty() {
            assert!(tokio::time::Instant::now() < deadline, "CRLs never loaded");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // A list from another CA is ignored.
        let other = crate::ca::root::RootCa::new("test.internal");
        other.initialize(None, None).await.unwrap();
        let foreign = other.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        let generation = crls.generation();
        state.publish_crls("2", foreign).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(crls.snapshot().lists().len(), 1);
        assert_eq!(crls.generation(), generation);

        shutdown.cancel();
        task.await.unwrap();
    }

    async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn every_server_publishes_crls_of_the_revoked_serials() {
        let root = crate::ca::root::RootCa::new("test.internal");
        root.initialize(None, None).await.unwrap();
        let roots = root_ders(&root.root_certificate_pem().await.unwrap());
        let (jwt, _) = crate::ca::jwt::JwtSigner::generate().unwrap();
        let ca: Arc<dyn CaSigner> = Arc::new(crate::ca::signer::DirectCaSigner::new(root, jwt));
        let state = FleetStateMachine::new();
        let shutdown = CancellationToken::new();
        let task = CrlPublisher {
            ca: ca.clone(),
            raft_state: state.clone(),
            writer: RevocationWriter::local(state.clone(), "1"),
        }
        .spawn(shutdown.clone());

        // An empty CRL at once.
        wait_for("no CRL published", || !state.revocations().crls.is_empty()).await;
        let first = state.revocations().crls.values().next().unwrap().clone();

        // A node's SVID, then the node revoked: a new CRL lists it.
        let issuer =
            crate::ca::issuer::CertIssuer::new(ca.clone()).with_ledger(Arc::new(state.clone()));
        let csr = crate::ca::csr::generate_node_csr(None, "n1").unwrap();
        let (cert, _, _) = issuer.issue_node_svid("n1", &csr.csr_der).await.unwrap();
        let leaf = crate::ca::pki::pem_certs(&mut cert.as_slice())
            .next()
            .unwrap()
            .unwrap();
        state.revoke_node("n1", "test", "admin").await.unwrap();
        let crls = CrlSet::new();
        wait_for("the revocation never reached a CRL", || {
            crls.replace(&state.revocations().crl_lists(), &roots);
            crls.revokes(&leaf)
        })
        .await;
        let second = state.revocations().crls.values().next().unwrap().clone();
        assert!(second.crl_number > first.crl_number);

        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn the_leader_tells_revoked_nodes_disconnects_them_and_drops_their_peers() {
        let raft = FleetStateMachine::new();
        let state = FleetState::new();
        let mesh = MeshRegistry::new(raft.clone(), super::super::mesh::tests::DOMAIN);
        for node in ["a", "b"] {
            super::super::mesh::tests::join_mesh(&mesh, node).await;
        }
        let mut rx_a = state
            .register_agent("a", "192.0.2.1".into(), String::new())
            .await;
        let mut rx_b = state
            .register_agent("b", "192.0.2.2".into(), String::new())
            .await;
        let term = CancellationToken::new();
        let task = RevocationEnforcer {
            raft_state: raft.clone(),
            state: state.clone(),
            mesh: mesh.clone(),
        }
        .spawn(term.clone());

        raft.revoke_node("b", "test", "admin").await.unwrap();
        // b is told, then its stream ends.
        let told = tokio::time::timeout(std::time::Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            told.payload,
            Some(ServerPayload::CrlUpdate(crate::proto::CrlUpdate {
                revoked: true,
                ..
            }))
        ));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), rx_b.recv())
                .await
                .unwrap()
                .is_none()
        );
        assert!(!state.connected_nodes().await.contains(&"b".to_string()));
        // a gets its peer set without b.
        let update = tokio::time::timeout(std::time::Duration::from_secs(5), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        let Some(ServerPayload::Peers(peers)) = update.payload else {
            panic!("expected a peer update, got {update:?}");
        };
        assert!(peers.peers.is_empty());
        assert!(mesh.peers_for("a").await.peers.is_empty());

        // New CRLs go to every agent.
        let ca = crate::ca::root::RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let signed = ca
            .sign_crls(&[], crate::ca::crl::CRL_VALIDITY)
            .await
            .unwrap();
        raft.publish_crls("1", signed).await.unwrap();
        let update = tokio::time::timeout(std::time::Duration::from_secs(5), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        let Some(ServerPayload::CrlUpdate(update)) = update.payload else {
            panic!("expected CRLs, got {update:?}");
        };
        assert!(!update.revoked);
        assert_eq!(update.crls.len(), 1);

        term.cancel();
        task.await.unwrap();
    }
}
