//! Raft RPCs between control-plane servers over the gRPC mTLS listener.
//!
//! [`RaftService`] serves `RaftInternal` to callers presenting a server
//! SVID of this trust domain and nobody else (no bearer token, not even
//! the admin's). [`GrpcNetwork`] is the openraft network that dials peers
//! with this server's SVID and accepts only their server SVIDs back.
//! Requests and results travel as openraft's own serde JSON.

// tonic's `Status` and openraft's `RPCError` are the errors these APIs use.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::Duration;

use openraft::BasicNode;
use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tonic::{Request, Response, Status};

use zeroize::Zeroizing;

use super::identity::ServerIdentity;
use crate::ca::crl::{CrlServerVerifier, CrlSet, ServerCheck};
use crate::proto::RaftMessage;
use crate::proto::raft_internal_client::RaftInternalClient;
use crate::proto::raft_internal_server::RaftInternal;
use crate::raft::consensus::{NodeId, Raft, TypeConfig};
use crate::raft::state::FleetStateMachine;

/// Largest Raft message either side accepts (entries batches, snapshot
/// chunks; see `consensus::raft_config`).
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;

/// How long a peer connection may take to establish.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The caller's server SPIFFE ID, if it presented a server SVID of
/// `domain`. The certificate chain was verified against the fleet CA in
/// the TLS handshake.
fn server_peer<T>(request: &Request<T>, domain: &str) -> Result<String, Status> {
    let certs = request
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("Raft requires a server SVID"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("Raft requires a server SVID"))?;
    if !super::federation::is_server_of(leaf, domain) {
        return Err(Status::permission_denied("Raft is served to servers only"));
    }
    Ok(crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_der(leaf).unwrap_or_default())
}

fn decode<T: DeserializeOwned>(message: RaftMessage) -> Result<T, Status> {
    serde_json::from_slice(&message.data)
        .map_err(|e| Status::invalid_argument(format!("Raft message: {e}")))
}

fn encode<T: Serialize>(value: &T) -> Result<Response<RaftMessage>, Status> {
    serde_json::to_vec(value)
        .map(|data| Response::new(RaftMessage { data }))
        .map_err(|e| Status::internal(format!("Raft message: {e}")))
}

/// Serves this server's Raft node to its peers.
pub struct RaftService {
    raft_state: FleetStateMachine,
    domain: String,
    fleet_key: Option<Arc<tokio::sync::RwLock<super::api::FleetKeyState>>>,
    /// Where a staged fleet key is kept.
    data_dir: Option<std::path::PathBuf>,
    /// The fleet roots CRLs and SVIDs from followers must chain to.
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl RaftService {
    pub fn new(raft_state: FleetStateMachine, domain: &str) -> Self {
        Self {
            raft_state,
            domain: domain.to_string(),
            fleet_key: None,
            data_dir: None,
            roots: Vec::new(),
        }
    }

    /// Accept CRLs and node SVIDs from followers that chain to `roots`.
    pub fn with_roots(mut self, roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> Self {
        self.roots = roots;
        self
    }

    /// Serve `fleet_key` to peers whose copy is out of date, and stage the
    /// keys a rotating leader sends under `data_dir`.
    pub fn with_fleet_key(
        mut self,
        fleet_key: Arc<tokio::sync::RwLock<super::api::FleetKeyState>>,
        data_dir: &std::path::Path,
    ) -> Self {
        self.fleet_key = Some(fleet_key);
        self.data_dir = Some(data_dir.to_path_buf());
        self
    }

    fn raft<T>(&self, request: &Request<T>) -> Result<&Raft, Status> {
        let peer = server_peer(request, &self.domain)?;
        tracing::trace!(%peer, "Raft RPC");
        self.raft_state
            .raft()
            .ok_or_else(|| Status::unavailable("Raft is not running"))
    }
}

#[tonic::async_trait]
impl RaftInternal for RaftService {
    async fn append_entries(
        &self,
        request: Request<RaftMessage>,
    ) -> Result<Response<RaftMessage>, Status> {
        let raft = self.raft(&request)?;
        let rpc: AppendEntriesRequest<TypeConfig> = decode(request.into_inner())?;
        encode(&raft.append_entries(rpc).await)
    }

    async fn vote(&self, request: Request<RaftMessage>) -> Result<Response<RaftMessage>, Status> {
        let raft = self.raft(&request)?;
        let rpc: VoteRequest<NodeId> = decode(request.into_inner())?;
        encode(&raft.vote(rpc).await)
    }

    async fn install_snapshot(
        &self,
        request: Request<RaftMessage>,
    ) -> Result<Response<RaftMessage>, Status> {
        let raft = self.raft(&request)?;
        let rpc: InstallSnapshotRequest<TypeConfig> = decode(request.into_inner())?;
        encode(&raft.install_snapshot(rpc).await)
    }

    async fn status(
        &self,
        request: Request<crate::proto::RaftStatusRequest>,
    ) -> Result<Response<crate::proto::RaftStatusResponse>, Status> {
        let raft = self.raft(&request)?;
        Ok(Response::new(super::leadership::raft_status(raft)))
    }

    async fn fleet_key(
        &self,
        request: Request<crate::proto::FleetKeyRequest>,
    ) -> Result<Response<crate::proto::FleetKeyResponse>, Status> {
        let peer = server_peer(&request, &self.domain)?;
        let (Some(fleet_key), Some(data_dir)) = (&self.fleet_key, &self.data_dir) else {
            return Err(Status::unavailable("no fleet key here"));
        };
        let check = &request.get_ref().check;
        let current = Zeroizing::new(fleet_key.read().await.key.to_vec());
        // A key staged but not adopted yet serves as well, once the check
        // names it.
        let key = if super::fleetkey::has_check(&current, check) {
            current
        } else {
            match super::fleetkey::read_staged(data_dir).await {
                Some(staged) if super::fleetkey::has_check(&staged, check) => staged,
                _ => {
                    return Err(Status::failed_precondition(
                        "this server does not hold the requested fleet key",
                    ));
                }
            }
        };
        tracing::info!(%peer, "Sending the current fleet key to a peer");
        Ok(Response::new(crate::proto::FleetKeyResponse {
            key: key.to_vec(),
        }))
    }

    async fn stage_fleet_key(
        &self,
        request: Request<crate::proto::StageFleetKeyRequest>,
    ) -> Result<Response<crate::proto::StageFleetKeyResponse>, Status> {
        let peer = server_peer(&request, &self.domain)?;
        let Some(data_dir) = &self.data_dir else {
            return Err(Status::unavailable("this server cannot stage a fleet key"));
        };
        let key = Zeroizing::new(std::mem::take(&mut request.into_inner().key));
        if key.len() != 32 {
            return Err(Status::invalid_argument("a fleet key is 32 bytes"));
        }
        super::fleetkey::write_staged(data_dir, &key)
            .await
            .map_err(|e| Status::internal(format!("cannot stage the fleet key: {e}")))?;
        tracing::info!(%peer, "Staged the fleet key a rotation will switch to");
        Ok(Response::new(crate::proto::StageFleetKeyResponse {}))
    }

    async fn publish_crls(
        &self,
        request: Request<crate::proto::PublishCrlsRequest>,
    ) -> Result<Response<crate::proto::PublishCrlsResponse>, Status> {
        let peer = server_peer(&request, &self.domain)?;
        let crls = request
            .into_inner()
            .crls
            .into_iter()
            .map(|l| {
                crate::ca::crl::SignedCrl::verified(l.crl_der, l.issuer_cert_der, &self.roots)
                    .map_err(|e| Status::invalid_argument(format!("CRL: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let server_id = peer.rsplit('/').next().unwrap_or_default().to_string();
        self.raft_state
            .publish_crls(&server_id, crls)
            .await
            .map_err(|e| Status::unavailable(format!("cannot record the CRLs: {e}")))?;
        tracing::debug!(%peer, "Recorded a follower's CRLs");
        Ok(Response::new(crate::proto::PublishCrlsResponse {}))
    }

    async fn record_svid(
        &self,
        request: Request<crate::proto::RecordSvidRequest>,
    ) -> Result<Response<crate::proto::RecordSvidResponse>, Status> {
        let peer = server_peer(&request, &self.domain)?;
        let req = request.into_inner();
        crate::ca::validate_identity_name(&req.node)
            .map_err(|e| Status::invalid_argument(format!("node name: {e}")))?;
        // Only a node SVID of this fleet, for the node named.
        let chain = crate::ca::pki::pem_certs(&mut req.certificate.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Status::invalid_argument(format!("certificate: {e}")))?;
        let leaf = chain
            .first()
            .ok_or_else(|| Status::invalid_argument("no certificate"))?;
        let expected = format!("spiffe://{}/agent/{}", self.domain, req.node);
        if crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_der(leaf).as_deref()
            != Some(expected.as_str())
        {
            return Err(Status::invalid_argument(format!(
                "the certificate is not {expected}"
            )));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(self.roots.iter().cloned());
        crate::ca::crl::verify_chain(
            leaf,
            &chain[1..],
            &roots,
            None,
            rustls::pki_types::UnixTime::now(),
            crate::ca::crl::Usage::Client,
            &crate::tls::provider(),
        )
        .map_err(|e| Status::invalid_argument(format!("certificate: {e}")))?;
        let record = crate::raft::revocation::SvidRecord::of_cert(
            leaf,
            format!("agent/{}", req.node),
            Some(req.node.clone()),
        )
        .ok_or_else(|| Status::invalid_argument("the certificate does not parse"))?;
        let valid = self
            .raft_state
            .record_svid(record, None)
            .await
            .map_err(|e| Status::unavailable(format!("cannot record the SVID: {e}")))?;
        tracing::info!(%peer, node = %req.node, valid, "Recorded a follower's embedded agent SVID");
        Ok(Response::new(crate::proto::RecordSvidResponse { valid }))
    }
}

/// Dials Raft peers over mTLS with this server's SVID.
#[derive(Clone)]
pub struct GrpcNetwork {
    tls: Arc<rustls::ClientConfig>,
}

impl GrpcNetwork {
    /// Present `identity` (renewals apply to new connections) and accept
    /// peers holding a server SVID of `domain` issued under `ca_pem` and
    /// not revoked by `crls`.
    pub fn new(
        identity: ServerIdentity,
        ca_pem: &str,
        domain: &str,
        crls: CrlSet,
    ) -> anyhow::Result<Self> {
        let roots = super::federation::roots_from_pem(ca_pem)
            .map_err(|e| anyhow::anyhow!("fleet CA PEM: {e}"))?;
        let tls = Self::verifying(Arc::new(roots), domain, crls)?
            .with_client_cert_resolver(Arc::new(identity));
        Ok(Self::from_config(tls))
    }

    /// A client config accepting only server SVIDs of `domain`.
    fn verifying(
        roots: Arc<rustls::RootCertStore>,
        domain: &str,
        crls: CrlSet,
    ) -> anyhow::Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>>
    {
        let domain = domain.to_string();
        let verifier = CrlServerVerifier::new(
            roots,
            Some(crls),
            ServerCheck::Custom(Box::new(move |cert| {
                super::federation::is_server_of(cert, &domain)
            })),
        );
        Ok(
            rustls::ClientConfig::builder_with_provider(crate::tls::provider())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier)),
        )
    }

    fn from_config(mut tls: rustls::ClientConfig) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Self { tls: Arc::new(tls) }
    }

    /// A lazily connecting channel to the peer at `addr` (`host:port`).
    fn channel(&self, addr: &str) -> Result<tonic::transport::Channel, String> {
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .map_err(|e| format!("Raft peer address {addr}: {e}"))?
            .connect_timeout(CONNECT_TIMEOUT)
            .http2_keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10));
        let tls = self.tls.clone();
        let addr = addr.to_string();
        let connector = tower::service_fn(move |_: tonic::transport::Uri| {
            let tls = tls.clone();
            let addr = addr.clone();
            async move {
                let host = addr
                    .rsplit_once(':')
                    .map_or(addr.as_str(), |(host, _)| host)
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let name =
                    rustls::pki_types::ServerName::try_from(host).map_err(std::io::Error::other)?;
                let tcp = tokio::net::TcpStream::connect(&addr).await?;
                tcp.set_nodelay(true)?;
                let stream = tokio_rustls::TlsConnector::from(tls)
                    .connect(name, tcp)
                    .await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        });
        Ok(endpoint.connect_with_connector_lazy(connector))
    }
}

impl GrpcNetwork {
    /// What the server at `addr` knows of the cluster.
    pub async fn status(&self, addr: &str) -> anyhow::Result<crate::proto::RaftStatusResponse> {
        let channel = self.channel(addr).map_err(anyhow::Error::msg)?;
        let status = tokio::time::timeout(
            CONNECT_TIMEOUT,
            RaftInternalClient::new(channel).status(crate::proto::RaftStatusRequest {}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{addr} did not answer"))??;
        Ok(status.into_inner())
    }

    /// Stage `key` on the server at `addr` ahead of a rotation.
    pub async fn stage_fleet_key(&self, addr: &str, key: &[u8]) -> anyhow::Result<()> {
        let channel = self.channel(addr).map_err(anyhow::Error::msg)?;
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            RaftInternalClient::new(channel)
                .stage_fleet_key(crate::proto::StageFleetKeyRequest { key: key.to_vec() }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{addr} did not answer"))??;
        Ok(())
    }

    /// Have the leader at `addr` record `crls`, signed by this server.
    pub async fn publish_crls(
        &self,
        addr: &str,
        crls: &[crate::ca::crl::SignedCrl],
    ) -> anyhow::Result<()> {
        let channel = self.channel(addr).map_err(anyhow::Error::msg)?;
        let request = crate::proto::PublishCrlsRequest {
            crls: crls
                .iter()
                .map(|c| crate::proto::RevocationList {
                    crl_der: c.crl_der.clone(),
                    issuer_cert_der: c.issuer_cert_der.clone(),
                })
                .collect(),
        };
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            RaftInternalClient::new(channel).publish_crls(request),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{addr} did not answer"))??;
        Ok(())
    }

    /// Have the leader at `addr` record the node SVID `certificate` (PEM)
    /// issued to `node`. Returns whether it is valid.
    pub async fn record_svid(
        &self,
        addr: &str,
        certificate: &[u8],
        node: &str,
    ) -> anyhow::Result<bool> {
        let channel = self.channel(addr).map_err(anyhow::Error::msg)?;
        let response = tokio::time::timeout(
            CONNECT_TIMEOUT,
            RaftInternalClient::new(channel).record_svid(crate::proto::RecordSvidRequest {
                certificate: certificate.to_vec(),
                node: node.to_string(),
            }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{addr} did not answer"))??;
        Ok(response.into_inner().valid)
    }

    /// The fleet key with check value `check`, from the server at `addr`.
    pub async fn fleet_key(&self, addr: &str, check: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let channel = self.channel(addr).map_err(anyhow::Error::msg)?;
        let response = tokio::time::timeout(
            CONNECT_TIMEOUT,
            RaftInternalClient::new(channel).fleet_key(crate::proto::FleetKeyRequest {
                check: check.to_vec(),
            }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("{addr} did not answer"))??;
        Ok(Zeroizing::new(std::mem::take(
            &mut response.into_inner().key,
        )))
    }
}

impl RaftNetworkFactory<TypeConfig> for GrpcNetwork {
    type Network = GrpcPeer;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> GrpcPeer {
        let client = self.channel(&node.addr).map(|channel| {
            RaftInternalClient::new(channel)
                .max_decoding_message_size(MAX_MESSAGE)
                .max_encoding_message_size(MAX_MESSAGE)
        });
        GrpcPeer { target, client }
    }
}

/// One peer's Raft connection.
pub struct GrpcPeer {
    target: NodeId,
    client: Result<RaftInternalClient<tonic::transport::Channel>, String>,
}

type Call<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<RaftMessage>, Status>> + Send + 'a>,
>;

impl GrpcPeer {
    /// Send `rpc` with `call` and decode the peer's `Result`.
    async fn send<Req, Resp, E>(
        &mut self,
        rpc: &Req,
        option: &RPCOption,
        call: impl for<'a> FnOnce(
            &'a mut RaftInternalClient<tonic::transport::Channel>,
            RaftMessage,
        ) -> Call<'a>,
    ) -> Result<Resp, RPCError<NodeId, BasicNode, E>>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        E: std::error::Error + DeserializeOwned,
    {
        let client = self.client.as_mut().map_err(|e| {
            RPCError::Unreachable(Unreachable::new(&std::io::Error::other(e.clone())))
        })?;
        let data = serde_json::to_vec(rpc).map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
        let response = tokio::time::timeout(option.hard_ttl(), call(client, RaftMessage { data }))
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?
            .map_err(|status| match status.code() {
                tonic::Code::Unavailable | tonic::Code::Unknown => {
                    RPCError::Unreachable(Unreachable::new(&status))
                }
                _ => RPCError::Network(NetworkError::new(&status)),
            })?;
        let result: Result<Resp, E> = serde_json::from_slice(&response.into_inner().data)
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
        result.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

impl RaftNetwork<TypeConfig> for GrpcPeer {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        self.send(&rpc, &option, |client, message| {
            Box::pin(client.append_entries(message))
        })
        .await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        self.send(&rpc, &option, |client, message| {
            Box::pin(client.install_snapshot(message))
        })
        .await
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        self.send(&rpc, &option, |client, message| {
            Box::pin(client.vote(message))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;

    use super::*;
    use crate::ca::CaSigner;
    use crate::ca::signer::DirectCaSigner;
    use crate::proto::raft_internal_server::RaftInternalServer;
    use crate::raft::consensus::{self, Proposal};
    use crate::raft::state::Command;

    const DOMAIN: &str = "fleet.test";

    async fn signer(dir: &std::path::Path) -> Arc<dyn CaSigner> {
        let root = crate::ca::persist::open_ca(dir, DOMAIN).await.unwrap();
        let jwt = crate::ca::persist::open_jwt_signer(dir).await.unwrap();
        Arc::new(DirectCaSigner::new(root, jwt))
    }

    struct Server {
        addr: SocketAddr,
        identity: ServerIdentity,
        ca_pem: String,
        state: FleetStateMachine,
        fleet_key: Arc<tokio::sync::RwLock<super::super::api::FleetKeyState>>,
        data_dir: tempfile::TempDir,
        _shutdown: tokio_util::sync::DropGuard,
    }

    /// Serve `RaftInternal` on the production TLS listener setup.
    async fn serve(ca: &Arc<dyn CaSigner>, id: &str) -> Server {
        serve_with(ca, id, CrlSet::new()).await
    }

    /// [`serve`], enforcing `crls` on client certificates.
    async fn serve_with(ca: &Arc<dyn CaSigner>, id: &str, crls: CrlSet) -> Server {
        let (pem, chain, expires_at) = ca.issue_server_svid(id).await.unwrap();
        let identity = ServerIdentity::from_pem(
            zeroize::Zeroizing::new(String::from_utf8(pem).unwrap()),
            expires_at,
        )
        .unwrap();
        let tls = super::super::api::TlsConfig {
            identity: identity.clone(),
            ca_cert_pem: String::from_utf8(chain).unwrap(),
            crls,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let incoming = super::super::api::grpc_incoming(
            listener,
            super::super::api::grpc_tls_config(&tls).unwrap(),
            shutdown.clone(),
        );
        let state = FleetStateMachine::new();
        let fleet_key = Arc::new(tokio::sync::RwLock::new(super::super::api::FleetKeyState {
            key: Zeroizing::new(vec![1; 32]),
            version: 1,
        }));
        let data_dir = tempfile::tempdir().unwrap();
        let service = RaftInternalServer::new(
            RaftService::new(state.clone(), DOMAIN)
                .with_fleet_key(fleet_key.clone(), data_dir.path())
                .with_roots(crate::ca::crl::root_ders(&tls.ca_cert_pem)),
        );
        let stop = shutdown.clone();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming_shutdown(incoming, stop.cancelled())
                .await
                .unwrap();
        });
        Server {
            addr,
            identity,
            ca_pem: tls.ca_cert_pem,
            state,
            fleet_key,
            data_dir,
            _shutdown: shutdown.drop_guard(),
        }
    }

    fn config() -> openraft::Config {
        openraft::Config {
            heartbeat_interval: 50,
            election_timeout_min: 300,
            election_timeout_max: 600,
            ..Default::default()
        }
        .validate()
        .unwrap()
    }

    #[tokio::test]
    async fn servers_replicate_over_mtls() {
        let ca_dir = tempfile::tempdir().unwrap();
        let ca = signer(ca_dir.path()).await;
        let servers = [serve(&ca, "s1").await, serve(&ca, "s2").await];
        let members: BTreeMap<NodeId, BasicNode> = servers
            .iter()
            .enumerate()
            .map(|(i, s)| (i as NodeId + 1, BasicNode::new(s.addr.to_string())))
            .collect();
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut rafts = Vec::new();
        for (i, server) in servers.iter().enumerate() {
            let storage = Arc::new(crate::raft::storage::RaftStorage::new(
                dirs[i].path(),
                &[3; 32],
            ));
            storage.initialize().await.unwrap();
            let network = GrpcNetwork::new(
                server.identity.clone(),
                &server.ca_pem,
                DOMAIN,
                CrlSet::new(),
            )
            .unwrap();
            let raft = consensus::boot(
                &server.state,
                storage,
                i as NodeId + 1,
                &server.addr.to_string(),
                network,
                config(),
            )
            .await
            .unwrap();
            rafts.push(raft);
        }
        // The second server already answers for the cluster it will join,
        // which is still empty: the first forms it.
        assert!(
            consensus::form_cluster(&rafts[0], members.clone(), |_, _| async {
                consensus::PeerState::Empty
            })
            .await
            .unwrap()
        );
        assert!(
            !consensus::form_cluster(&rafts[1], members, |_, _| async {
                consensus::PeerState::Empty
            })
            .await
            .unwrap()
        );
        let leader = rafts[0]
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.current_leader.is_some(), "leader")
            .await
            .unwrap()
            .current_leader
            .unwrap();
        rafts[(leader - 1) as usize]
            .client_write(Proposal::new(Command::KvPut {
                key: "k".into(),
                value: b"replicated".to_vec(),
            }))
            .await
            .unwrap();
        for server in &servers {
            let mut value = None;
            for _ in 0..100 {
                value = server.state.kv_get("k").await;
                if value.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(value.as_deref(), Some(&b"replicated"[..]));
        }
        // Peers report the cluster to each other's server SVIDs.
        let network = GrpcNetwork::new(
            servers[0].identity.clone(),
            &servers[0].ca_pem,
            DOMAIN,
            CrlSet::new(),
        )
        .unwrap();
        let status = network.status(&servers[1].addr.to_string()).await.unwrap();
        assert_eq!(status.node_id, 2);
        assert_eq!(status.leader_id, leader);
        assert_eq!(status.members.len(), 2);

        // A fleet key rotated on the leader reaches the other server.
        use super::super::fleetkey::{FleetKeySync, key_check};
        let (rotated, stale) = (
            &servers[(leader - 1) as usize],
            &servers[(2 - leader) as usize],
        );
        rotated.fleet_key.write().await.key = Zeroizing::new(vec![2; 32]);
        rafts[(leader - 1) as usize]
            .client_write(Proposal::new(Command::SetFleetKeyCheck {
                check: key_check(&[2; 32]),
            }))
            .await
            .unwrap();
        let sync = FleetKeySync {
            raft_state: stale.state.clone(),
            fleet_key: stale.fleet_key.clone(),
            secret_store: Arc::new(tokio::sync::RwLock::new(
                crate::secrets::store::SecretStore::new(&[1; 32]),
            )),
            network: GrpcNetwork::new(stale.identity.clone(), &stale.ca_pem, DOMAIN, CrlSet::new())
                .unwrap(),
            state: super::super::state::FleetState::new(),
            data_dir: stale.data_dir.path().to_path_buf(),
            domain: DOMAIN.into(),
        };
        for _ in 0..100 {
            if sync.sync().await && stale.fleet_key.read().await.key[..] == [2; 32] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(stale.fleet_key.read().await.key[..], [2; 32]);
        assert_eq!(stale.fleet_key.read().await.version, 2);
        assert!(stale.data_dir.path().join("fleet-key").exists());
        // Only the key asked for is served.
        let other = network
            .fleet_key(&servers[1].addr.to_string(), &key_check(&[9; 32]))
            .await
            .unwrap_err();
        assert!(other.to_string().contains("does not hold"), "{other}");

        // The next rotation is staged on both servers before it commits, so
        // the other server adopts its own copy even with the leader gone.
        let leader_network = GrpcNetwork::new(
            rotated.identity.clone(),
            &rotated.ca_pem,
            DOMAIN,
            CrlSet::new(),
        )
        .unwrap();
        super::super::fleetkey::stage_on_peers(&rotated.state, &leader_network, &[4; 32])
            .await
            .unwrap();
        rafts[(leader - 1) as usize]
            .client_write(Proposal::new(Command::SetFleetKeyCheck {
                check: key_check(&[4; 32]),
            }))
            .await
            .unwrap();
        // Served while staged, to a peer asking for it by its check.
        let served = leader_network
            .fleet_key(&stale.addr.to_string(), &key_check(&[4; 32]))
            .await
            .unwrap();
        assert_eq!(served[..], [4; 32]);
        rafts[(leader - 1) as usize].shutdown().await.unwrap();
        for _ in 0..100 {
            if stale.state.fleet_key_check().await == Some(key_check(&[4; 32])) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(sync.sync().await);
        assert_eq!(stale.fleet_key.read().await.key[..], [4; 32]);
        assert!(
            super::super::fleetkey::read_staged(stale.data_dir.path())
                .await
                .is_none(),
            "the adopted key is no longer staged"
        );
        // A key of the wrong size is refused.
        let short = leader_network
            .stage_fleet_key(&stale.addr.to_string(), &[1; 8])
            .await
            .unwrap_err();
        assert!(short.to_string().contains("32 bytes"), "{short}");

        rafts[(2 - leader) as usize].shutdown().await.unwrap();
    }

    /// Send a Vote RPC to `server` over `tls`, with an optional bearer token.
    async fn vote(server: &Server, tls: rustls::ClientConfig, bearer: Option<&str>) -> Status {
        let channel = GrpcNetwork::from_config(tls)
            .channel(&server.addr.to_string())
            .unwrap();
        let rpc = VoteRequest::new(openraft::Vote::new(1, 9), None);
        let mut request = Request::new(RaftMessage {
            data: serde_json::to_vec(&rpc).unwrap(),
        });
        if let Some(token) = bearer {
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        RaftInternalClient::new(channel)
            .vote(request)
            .await
            .expect_err("refused")
    }

    #[tokio::test]
    async fn only_server_svids_reach_raft() {
        let ca_dir = tempfile::tempdir().unwrap();
        let ca = signer(ca_dir.path()).await;
        let server = serve(&ca, "s1").await;
        let roots = Arc::new(super::super::federation::roots_from_pem(&server.ca_pem).unwrap());

        // No client certificate, with or without a bearer token.
        for bearer in [None, Some("admin-token")] {
            let tls = GrpcNetwork::verifying(roots.clone(), DOMAIN, CrlSet::new())
                .unwrap()
                .with_no_client_auth();
            let status = vote(&server, tls, bearer).await;
            assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status}");
        }

        // An agent SVID from the same CA.
        let csr = crate::ca::csr::generate_node_csr(None, "node-1").unwrap();
        let (cert, _chain, _) = ca
            .sign_csr(
                &csr.csr_der,
                &crate::ca::SvidSubject::Agent("node-1".into()),
                None,
            )
            .await
            .unwrap();
        let chain = crate::ca::pki::pem_certs(&mut cert.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(csr.keypair.serialize_der()).unwrap();
        let tls = GrpcNetwork::verifying(roots, DOMAIN, CrlSet::new())
            .unwrap()
            .with_client_auth_cert(chain, key)
            .unwrap();
        let status = vote(&server, tls, Some("admin-token")).await;
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status}");
    }

    #[tokio::test]
    async fn followers_record_crls_and_agent_svids_with_the_leader() {
        use crate::ca::crl::{CRL_VALIDITY, RevokedSerial};
        let ca_dir = tempfile::tempdir().unwrap();
        let ca = signer(ca_dir.path()).await;
        let leader = serve(&ca, "s1").await;
        let follower = serve(&ca, "s2").await;
        let network = GrpcNetwork::new(
            follower.identity.clone(),
            &follower.ca_pem,
            DOMAIN,
            CrlSet::new(),
        )
        .unwrap();
        let addr = leader.addr.to_string();

        let revoked = [RevokedSerial {
            serial: "0a".into(),
            revoked_at: 1,
        }];
        let crls = ca.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        network.publish_crls(&addr, &crls).await.unwrap();
        let recorded = leader.state.revocations();
        assert_eq!(recorded.crls.len(), 1);
        assert_eq!(
            recorded.crls.values().next().unwrap().crl_der,
            crls[0].crl_der
        );
        // CRLs of another CA are refused.
        let other_dir = tempfile::tempdir().unwrap();
        let other = signer(other_dir.path()).await;
        let foreign = other.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        let err = network.publish_crls(&addr, &foreign).await.unwrap_err();
        assert!(format!("{err:#}").contains("CRL"), "{err:#}");

        let agent_svid = |ca: Arc<dyn CaSigner>, subject: crate::ca::SvidSubject| async move {
            let csr = crate::ca::csr::generate_node_csr(None, "n1").unwrap();
            let (cert, chain, _) = ca.sign_csr(&csr.csr_der, &subject, None).await.unwrap();
            format!(
                "{}\n{}",
                String::from_utf8(cert).unwrap().trim_end(),
                String::from_utf8(chain).unwrap()
            )
        };
        let n1 = agent_svid(ca.clone(), crate::ca::SvidSubject::Agent("n1".into())).await;
        assert!(
            network
                .record_svid(&addr, n1.as_bytes(), "n1")
                .await
                .unwrap()
        );
        assert_eq!(leader.state.issued_svids_of("n1").await.len(), 1);
        // Only a node SVID of this fleet, for the node named.
        assert!(
            network
                .record_svid(&addr, n1.as_bytes(), "n2")
                .await
                .is_err()
        );
        let web = agent_svid(ca.clone(), crate::ca::SvidSubject::Service("web".into())).await;
        assert!(
            network
                .record_svid(&addr, web.as_bytes(), "web")
                .await
                .is_err()
        );
        let forged = agent_svid(other, crate::ca::SvidSubject::Agent("n1".into())).await;
        assert!(
            network
                .record_svid(&addr, forged.as_bytes(), "n1")
                .await
                .is_err()
        );
        assert_eq!(leader.state.issued_svids_of("n1").await.len(), 1);
        // Once the node is revoked, what a follower issues it is born revoked.
        leader
            .state
            .revoke_node("n1", "test", "admin")
            .await
            .unwrap();
        let late = agent_svid(ca.clone(), crate::ca::SvidSubject::Agent("n1".into())).await;
        assert!(
            !network
                .record_svid(&addr, late.as_bytes(), "n1")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn revoked_certificates_are_refused_on_both_ends() {
        use crate::ca::crl::{CRL_VALIDITY, RevokedSerial, root_ders, serial_hex};
        let ca_dir = tempfile::tempdir().unwrap();
        let ca = signer(ca_dir.path()).await;
        let server_crls = CrlSet::new();
        let server = serve_with(&ca, "s1", server_crls.clone()).await;
        let anchors = root_ders(&server.ca_pem);
        let roots = Arc::new(super::super::federation::roots_from_pem(&server.ca_pem).unwrap());
        let revoking = |cert: rustls::pki_types::CertificateDer<'static>| {
            let ca = ca.clone();
            async move {
                ca.sign_crls(
                    &[RevokedSerial {
                        serial: serial_hex(&cert).unwrap(),
                        revoked_at: 1,
                    }],
                    CRL_VALIDITY,
                )
                .await
                .unwrap()
                .into_iter()
                .map(|c| (c.crl_der, c.issuer_cert_der))
                .collect::<Vec<_>>()
            }
        };

        // An agent SVID reaches the server (which refuses it the RPC).
        let csr = crate::ca::csr::generate_node_csr(None, "node-1").unwrap();
        let (cert, _chain, _) = ca
            .sign_csr(
                &csr.csr_der,
                &crate::ca::SvidSubject::Agent("node-1".into()),
                None,
            )
            .await
            .unwrap();
        let chain = crate::ca::pki::pem_certs(&mut cert.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(csr.keypair.serialize_der()).unwrap();
        let client = |crls: CrlSet| {
            GrpcNetwork::verifying(roots.clone(), DOMAIN, crls)
                .unwrap()
                .with_client_auth_cert(chain.clone(), key.clone_key())
                .unwrap()
        };
        let status = vote(&server, client(CrlSet::new()), Some("admin-token")).await;
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status}");

        // The client refuses a server whose certificate is revoked.
        let client_crls = CrlSet::new();
        let server_leaf = server.identity.certified_key().cert[0].clone();
        assert!(client_crls.replace(&revoking(server_leaf).await, &anchors));
        let status = vote(&server, client(client_crls), Some("admin-token")).await;
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");

        // The server refuses a revoked client certificate in the handshake
        // (a TLS 1.3 client learns of it on its first read).
        assert!(server_crls.replace(&revoking(chain[0].clone()).await, &anchors));
        let status = vote(&server, client(CrlSet::new()), Some("admin-token")).await;
        assert_eq!(status.code(), tonic::Code::Unknown, "{status}");
        assert_eq!(status.message(), "transport error", "{status}");
    }
}
