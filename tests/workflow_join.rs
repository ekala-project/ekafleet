//! Node join workflow against the production server (`server::run`, the
//! real TLS config and authentication interceptor):
//!
//! operator creates a name-bound join token → agent attests over TLS with
//! no client certificate → node SVID → mTLS control stream → node SVID
//! renewal over the stream. Bearer-token agents are refused.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use ekafleet::proto::agent_message::Payload;
use ekafleet::proto::fleet_bootstrap_client::FleetBootstrapClient;
use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::server_message::Payload as ServerPayload;
use ekafleet::proto::{
    AgentMessage, CertRequestType, CertificateRequest, CreateJoinTokenRequest, Heartbeat,
    NodeAttestationRequest, StatusRequest,
};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Identity};

const ADMIN_TOKEN: &str = "workflow-admin-token";
const DOMAIN: &str = "workflow.test";

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Server {
    grpc: SocketAddr,
    ca_pem: String,
    _dir: tempfile::TempDir,
}

/// Boot `ekafleet server` in-process and wait until it serves TLS.
async fn start_server() -> Server {
    start_server_with(None).await
}

async fn start_server_with(
    embedded_agent: Option<ekafleet::server::EmbeddedAgentConfig>,
) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let grpc = free_addr();
    let config = ekafleet::server::ServerConfig {
        data_dir: dir.path().to_path_buf(),
        node_id: ekafleet::server::DEFAULT_NODE_ID,
        peers: Default::default(),
        grpc_listen: grpc.to_string(),
        raft_addr: None,
        http_listen: free_addr().to_string(),
        token: ADMIN_TOKEN.into(),
        domain: DOMAIN.into(),
        ca_socket: None,
        allow_bearer_agents: false,
        embedded_agent,
        federation_listen: None,
        node_eviction_timeout: ekafleet::server::DEFAULT_NODE_EVICTION_TIMEOUT,
        http_tls: ekafleet::server::http_tls::HttpTls::Svid,
        flake_webhook_secret_file: None,
        oidc: None,
    };
    tokio::spawn(async move {
        if let Err(e) = ekafleet::server::run(config).await {
            panic!("server exited: {e:#}");
        }
    });

    let ca_path = dir.path().join("ca-cert.pem");
    for _ in 0..200 {
        if let Ok(ca_pem) = std::fs::read_to_string(&ca_path)
            && tokio::net::TcpStream::connect(grpc).await.is_ok()
        {
            common::wait_for_leader(grpc, &ca_pem, ADMIN_TOKEN).await;
            return Server {
                grpc,
                ca_pem,
                _dir: dir,
            };
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

impl Server {
    fn tls(&self) -> ClientTlsConfig {
        ekafleet::agent::bootstrap::tls_config(&self.grpc.to_string(), &self.ca_pem)
    }

    async fn channel(&self, tls: ClientTlsConfig) -> Channel {
        Endpoint::from_shared(format!("https://{}", self.grpc))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap()
    }

    /// The CLI's connection: server-authenticated TLS plus a bearer token,
    /// no client certificate.
    async fn admin(
        &self,
    ) -> FleetControlClient<
        tonic::service::interceptor::InterceptedService<
            Channel,
            impl tonic::service::Interceptor + use<>,
        >,
    > {
        let channel = self.channel(self.tls()).await;
        #[allow(clippy::result_large_err)]
        FleetControlClient::with_interceptor(channel, |mut req: tonic::Request<()>| {
            req.metadata_mut().insert(
                "authorization",
                format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
            );
            Ok(req)
        })
    }

    async fn join_token(&self, node: &str) -> String {
        self.admin()
            .await
            .create_join_token(CreateJoinTokenRequest {
                node_name: node.into(),
                ttl_secs: 0,
                host_key: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .token
    }
}

fn heartbeat(node: &str) -> AgentMessage {
    AgentMessage {
        payload: Some(Payload::Heartbeat(Heartbeat {
            node_id: node.into(),
            ..Default::default()
        })),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn bearer_cli_works_without_a_client_certificate() {
    let server = start_server().await;
    let status = server.admin().await.status(StatusRequest {}).await;
    assert!(status.is_ok(), "{status:?}");
}

#[tokio::test]
async fn bearer_agents_are_refused_outside_dev_mode() {
    let server = start_server().await;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(heartbeat("web-1")).await.unwrap();
    let err = server
        .admin()
        .await
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}");
    assert!(err.message().contains("node SVID"));
}

#[tokio::test]
async fn join_tokens_require_manage_tokens_and_a_valid_name() {
    let server = start_server().await;
    let err = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "../server/x".into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    // Unauthenticated callers cannot create join tokens.
    let channel = server.channel(server.tls()).await;
    let err = FleetControlClient::new(channel)
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-1".into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn attest_refuses_bad_tokens_names_and_csrs_without_burning_the_token() {
    let server = start_server().await;
    let token = server.join_token("web-1").await;
    let mut bootstrap = FleetBootstrapClient::new(server.channel(server.tls()).await);
    let csr = ekafleet::ca::csr::generate_node_csr(None, "web-1").unwrap();
    let request = |token: &str, name: &str, csr: Vec<u8>| NodeAttestationRequest {
        attestation_type: "join_token".into(),
        attestation_data: token.as_bytes().to_vec(),
        csr,
        node_name: name.into(),
        host_key_signature: Vec::new(),
    };

    for (req, why) in [
        (
            request("not-a-token", "web-1", csr.csr_der.clone()),
            "unknown",
        ),
        (
            request(&token, "web-2", csr.csr_der.clone()),
            "different node",
        ),
        (request(&token, "web-1", b"garbage".to_vec()), "invalid CSR"),
    ] {
        let result = bootstrap.attest(req).await.unwrap().into_inner();
        assert!(!result.success, "{why}");
        assert!(
            result.error_message.contains(why),
            "{}",
            result.error_message
        );
        assert!(result.node_certificate.is_empty());
    }

    // None of the above consumed the token.
    let ok = bootstrap
        .attest(request(&token, "web-1", csr.csr_der.clone()))
        .await
        .unwrap()
        .into_inner();
    assert!(ok.success, "{}", ok.error_message);
    assert_eq!(ok.node_spiffe_id, format!("spiffe://{DOMAIN}/agent/web-1"));
    // 24h node SVID.
    assert!(ok.expires_at > now() + 23 * 3600 && ok.expires_at <= now() + 24 * 3600 + 60);

    let replay = bootstrap
        .attest(request(&token, "web-1", csr.csr_der))
        .await
        .unwrap()
        .into_inner();
    assert!(!replay.success);
    assert!(replay.error_message.contains("already used"));
}

#[tokio::test]
async fn joined_agent_streams_over_mtls_and_renews_its_svid() {
    let server = start_server().await;
    let token = server.join_token("web-1").await;

    // The agent's own join path: key + CSR locally, attest, verify, persist.
    let agent_dir = tempfile::tempdir().unwrap();
    let mut identity = ekafleet::agent::NodeIdentity::new(agent_dir.path());
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &server.ca_pem,
        &ekafleet::ca::crl::CrlSet::new(),
        "web-1",
        &token,
        None,
        &mut identity,
    )
    .await
    .unwrap();
    assert!(identity.has_valid_svid());
    assert!(identity.certifies_node("web-1"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = agent_dir.path().join("node-svid-key.pem");
        let mode = std::fs::metadata(key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }

    // A restart loads the same identity from disk.
    let mut reloaded = ekafleet::agent::NodeIdentity::new(agent_dir.path());
    assert!(reloaded.load().await);
    assert_eq!(reloaded.spiffe_id, identity.spiffe_id);

    let cert = identity.cert_pem.clone().unwrap();
    let key = identity.key_pem.clone().unwrap();
    let mtls = server
        .channel(
            server
                .tls()
                .identity(Identity::from_pem(cert.as_bytes(), key.as_bytes())),
        )
        .await;

    // The SVID names the node: claiming another name is refused.
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(heartbeat("web-2")).await.unwrap();
    let err = FleetControlClient::new(mtls.clone())
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // An agent SVID is not a CLI credential.
    let err = FleetControlClient::new(mtls.clone())
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-9".into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(heartbeat("web-1")).await.unwrap();
    let mut inbound = FleetControlClient::new(mtls)
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    // Renew the node SVID with a fresh key over the stream.
    let renewal = ekafleet::ca::csr::generate_node_csr(None, "web-1").unwrap();
    tx.send(AgentMessage {
        payload: Some(Payload::CertRequest(CertificateRequest {
            node_id: String::new(),
            service_name: String::new(),
            csr: renewal.csr_der,
            request_type: CertRequestType::NodeCert as i32,
        })),
    })
    .await
    .unwrap();

    let renewed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let msg = inbound.message().await.unwrap().expect("stream open");
            if let Some(ServerPayload::Cert(cert)) = msg.payload {
                return cert;
            }
        }
    })
    .await
    .expect("renewed node SVID");
    assert_eq!(renewed.request_type, CertRequestType::NodeCert as i32);
    let renewed_pem = String::from_utf8(renewed.certificate).unwrap();
    assert_eq!(
        ekafleet::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_pem(&renewed_pem)
            .as_deref(),
        Some(format!("spiffe://{DOMAIN}/agent/web-1").as_str())
    );
    let (_, parsed) = x509_parser::pem::parse_x509_pem(renewed_pem.as_bytes()).unwrap();
    let parsed = parsed.parse_x509().unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.as_ref(),
        renewal.keypair.public_key_raw()
    );
}

#[tokio::test]
async fn embedded_agent_joins_its_own_server_with_a_node_svid() {
    let agent_dir = tempfile::tempdir().unwrap();
    let server = start_server_with(Some(ekafleet::server::EmbeddedAgentConfig {
        node_name: "embedded".into(),
        data_dir: agent_dir.path().to_path_buf(),
        mesh: ekafleet::mesh::peers::MeshSettings {
            enabled: false,
            ..Default::default()
        },
        dns: ekafleet::dns::agent::DnsSettings::disabled(),
    }))
    .await;

    let mut admin = server.admin().await;
    let mut connected = false;
    for _ in 0..100 {
        let status = admin.status(StatusRequest {}).await.unwrap().into_inner();
        if status.nodes.iter().any(|n| n.node_id == "embedded") {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "the embedded agent never connected");

    // It joined with a node SVID for its name, persisted for restarts.
    let cert = std::fs::read_to_string(agent_dir.path().join("node-svid.pem")).unwrap();
    let mut reader = std::io::BufReader::new(cert.as_bytes());
    let der = ekafleet::ca::pki::pem_certs(&mut reader)
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(
        ekafleet::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_der(&der).as_deref(),
        Some(format!("spiffe://{DOMAIN}/agent/embedded").as_str())
    );
}

/// Join as `web-1` with `token`, signing with `host_key`, into a fresh data dir.
async fn try_join(
    server: &Server,
    token: &str,
    host_key: Option<&ekafleet::attestation::host_key::HostKey>,
) -> Result<ekafleet::agent::NodeIdentity, String> {
    let dir = tempfile::tempdir().unwrap();
    let mut identity = ekafleet::agent::NodeIdentity::new(dir.path());
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &server.ca_pem,
        &ekafleet::ca::crl::CrlSet::new(),
        "web-1",
        token,
        host_key,
        &mut identity,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(identity)
}

#[tokio::test]
async fn a_host_key_bound_token_joins_only_with_that_host_key() {
    use ekafleet::attestation::host_key::HostKey;
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let host_key = HostKey::load(&fixtures.join("ssh_host_ed25519_key")).unwrap();
    let other_key = HostKey::load(&fixtures.join("other_host_ed25519_key")).unwrap();
    let server = start_server().await;
    let token = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-1".into(),
            ttl_secs: 0,
            host_key: std::fs::read_to_string(fixtures.join("ssh_host_ed25519_key.pub")).unwrap(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;

    let unsigned = try_join(&server, &token, None).await.err().unwrap();
    assert!(unsigned.contains("no host key signature"), "{unsigned}");
    let stolen = try_join(&server, &token, Some(&other_key))
        .await
        .err()
        .unwrap();
    assert!(stolen.contains("does not match"), "{stolen}");

    // Neither attempt spent the token.
    let identity = try_join(&server, &token, Some(&host_key)).await.unwrap();
    assert!(identity.certifies_node("web-1"));

    // A malformed host key is refused when the token is created.
    let refused = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-2".into(),
            ttl_secs: 0,
            host_key: "ssh-rsa AAAAB3NzaC1yc2E".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
}

/// Open a control stream as `node` over `channel`, returning the inbound
/// messages, or the error the server answered with.
#[allow(clippy::result_large_err)]
async fn open_stream(
    channel: Channel,
    node: &str,
) -> Result<
    (
        tokio::sync::mpsc::Sender<AgentMessage>,
        tonic::Streaming<ekafleet::proto::ServerMessage>,
    ),
    tonic::Status,
> {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(heartbeat(node)).await.unwrap();
    let inbound = FleetControlClient::new(channel)
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await?
        .into_inner();
    Ok((tx, inbound))
}

/// An mTLS channel presenting `identity`'s node SVID (connecting lazily: a
/// refused client certificate shows on the first request).
fn mtls_channel(server: &Server, identity: &ekafleet::agent::NodeIdentity) -> Channel {
    let cert = identity.cert_pem.clone().unwrap();
    let key = identity.key_pem.clone().unwrap();
    Endpoint::from_shared(format!("https://{}", server.grpc))
        .unwrap()
        .tls_config(
            server
                .tls()
                .identity(Identity::from_pem(cert.as_bytes(), key.as_bytes())),
        )
        .unwrap()
        .connect_lazy()
}

#[tokio::test]
async fn a_revoked_node_is_refused_until_it_rejoins_with_a_new_token() {
    let server = start_server().await;
    let token = server.join_token("web-1").await;
    let revoked = try_join(&server, &token, None).await.unwrap();
    // A token created before the revocation, never used.
    let stale_token = server.join_token("web-1").await;

    let (_tx, mut inbound) = open_stream(mtls_channel(&server, &revoked), "web-1")
        .await
        .unwrap();
    // The server sends the fleet's CRLs on connect.
    let first_crls = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let msg = inbound.message().await.unwrap().expect("stream open");
            if let Some(ServerPayload::CrlUpdate(update)) = msg.payload {
                return update;
            }
        }
    })
    .await
    .expect("CRLs on connect");
    assert!(!first_crls.revoked);

    // Only an admin may revoke.
    let mut admin = server.admin().await;
    let refused = FleetControlClient::new(mtls_channel(&server, &revoked))
        .revoke_node(ekafleet::proto::RevokeNodeRequest {
            node: "web-1".into(),
            reason: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    let bad_name = admin
        .revoke_node(ekafleet::proto::RevokeNodeRequest {
            node: "../web-1".into(),
            reason: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(bad_name.code(), tonic::Code::InvalidArgument);

    let response = admin
        .revoke_node(ekafleet::proto::RevokeNodeRequest {
            node: "web-1".into(),
            reason: "key leaked".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.revoked_certificates, 1);
    assert!(!response.already_revoked);
    let again = admin
        .revoke_node(ekafleet::proto::RevokeNodeRequest {
            node: "web-1".into(),
            reason: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(again.already_revoked);

    // The connected node is told, then its stream ends.
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut told = false;
        while let Ok(Some(msg)) = inbound.message().await {
            if let Some(ServerPayload::CrlUpdate(update)) = msg.payload {
                told |= update.revoked;
            }
        }
        assert!(told, "the revoked node was not told");
    })
    .await
    .expect("the revoked node's stream ended");

    // The revoked SVID is refused: by the deny list at once, then by the
    // TLS handshake once the CRL is published.
    let refusal = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let Err(status) = open_stream(mtls_channel(&server, &revoked), "web-1").await else {
                panic!("a revoked node opened a control stream");
            };
            let revoked_metadata = status
                .metadata()
                .contains_key(ekafleet::server::api::REVOKED_METADATA);
            assert!(
                revoked_metadata && status.code() == tonic::Code::PermissionDenied
                    || status.code() == tonic::Code::Unknown,
                "{status:?}"
            );
            if status.code() == tonic::Code::Unknown {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the CRL never took effect at the TLS listener");
    assert!(
        ekafleet::agent::crls::is_revoked_alert(&anyhow::Error::from(refusal.clone())),
        "{refusal:?}"
    );

    // Tokens from before the revocation are gone; a new one re-joins.
    let Err(stale) = try_join(&server, &stale_token, None).await else {
        panic!("a join token from before the revocation was accepted");
    };
    assert!(
        stale.contains("invalid") || stale.contains("unknown"),
        "{stale}"
    );
    let fresh = server.join_token("web-1").await;
    let rejoined = try_join(&server, &fresh, None).await.unwrap();
    let (_tx, mut inbound) = open_stream(mtls_channel(&server, &rejoined), "web-1")
        .await
        .unwrap();
    let update = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let msg = inbound.message().await.unwrap().expect("stream open");
            if let Some(ServerPayload::CrlUpdate(update)) = msg.payload {
                return update;
            }
        }
    })
    .await
    .expect("CRLs on connect");
    assert!(!update.revoked);
    // The CRL it was sent revokes the old SVID but not the new one.
    let ca_crls = ekafleet::ca::crl::CrlSet::new();
    let lists: Vec<_> = update
        .crls
        .iter()
        .map(|l| (l.crl_der.clone(), l.issuer_cert_der.clone()))
        .collect();
    ca_crls.replace(&lists, &ekafleet::ca::crl::root_ders(&server.ca_pem));
    assert!(revoked.revoked_by(&ca_crls));
    assert!(!rejoined.revoked_by(&ca_crls));
    // And the old SVID stays refused.
    assert!(
        open_stream(mtls_channel(&server, &revoked), "web-1")
            .await
            .is_err()
    );
}

/// The production agent (`agent::run_until`) joined as `node` into
/// `data_dir`, with the mesh and DNS off.
fn agent_config(
    server: &Server,
    node: &str,
    data_dir: &std::path::Path,
    join_token: String,
) -> ekafleet::agent::AgentConfig {
    ekafleet::agent::AgentConfig {
        server_addr: server.grpc.to_string(),
        token: None,
        join_token: Some(zeroize::Zeroizing::new(join_token)),
        node_name: node.into(),
        data_dir: data_dir.to_path_buf(),
        ca_cert_pem: Some(server.ca_pem.clone()),
        host_key_file: data_dir.join("no-host-key"),
        mesh: ekafleet::mesh::peers::MeshSettings {
            enabled: false,
            ..Default::default()
        },
        dns: ekafleet::dns::agent::DnsSettings::disabled(),
    }
}

async fn wait_connected(server: &Server, node: &str, connected: bool) {
    let mut admin = server.admin().await;
    for _ in 0..200 {
        let status = admin.status(StatusRequest {}).await.unwrap().into_inner();
        if status.nodes.iter().any(|n| n.node_id == node) == connected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node {node} never became connected={connected}");
}

#[tokio::test]
async fn a_revoked_agent_sets_its_svid_aside_and_rejoins_with_a_new_token() {
    let server = start_server().await;
    let data_dir = tempfile::tempdir().unwrap();
    let token = server.join_token("db-1").await;
    let stop = tokio_util::sync::CancellationToken::new();
    let agent = tokio::spawn(ekafleet::agent::run_until(
        agent_config(&server, "db-1", data_dir.path(), token),
        stop.clone(),
    ));
    wait_connected(&server, "db-1", true).await;
    // The CRLs are persisted.
    for _ in 0..100 {
        if data_dir.path().join("crls.json").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(data_dir.path().join("crls.json").exists());

    server
        .admin()
        .await
        .revoke_node(ekafleet::proto::RevokeNodeRequest {
            node: "db-1".into(),
            reason: "test".into(),
        })
        .await
        .unwrap();
    // The agent stops: its token went with the revocation.
    let result = tokio::time::timeout(Duration::from_secs(20), agent)
        .await
        .expect("the revoked agent kept running")
        .unwrap();
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("revoked"), "{err}");
    assert!(!data_dir.path().join("node-svid.pem").exists());
    assert!(data_dir.path().join("node-svid.pem.revoked").exists());
    wait_connected(&server, "db-1", false).await;

    // Restarted with a new token, it joins again.
    let token = server.join_token("db-1").await;
    let agent = tokio::spawn(ekafleet::agent::run_until(
        agent_config(&server, "db-1", data_dir.path(), token),
        stop.clone(),
    ));
    wait_connected(&server, "db-1", true).await;
    assert!(data_dir.path().join("node-svid.pem").exists());
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(10), agent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
