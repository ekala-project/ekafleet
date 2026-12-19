//! Node join workflow against the production server (`server::run`, the
//! real TLS config and authentication interceptor):
//!
//! operator creates a name-bound join token → agent attests over TLS with
//! no client certificate → node SVID → mTLS control stream → node SVID
//! renewal over the stream. Bearer-token agents are refused.
//!
//! Joins proving a host key or a cloud instance identity (from a fake
//! metadata service, signed by test keys the server is told to trust),
//! and a server that requires attested joins.

mod common;

/// What the lib's attestation fixtures use, where they look for it.
mod attestation {
    pub use ekafleet::attestation::der;
}
/// The lib's attestation fixtures.
#[path = "../src/attestation/testing.rs"]
mod cloud_fixtures;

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
    _dir: Option<tempfile::TempDir>,
    /// The server's own runtime, when it can be stopped.
    runtime: Option<tokio::runtime::Runtime>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Boot `ekafleet server` in-process and wait until it serves TLS.
async fn start_server() -> Server {
    start_server_with(None).await
}

async fn start_server_with(
    embedded_agent: Option<ekafleet::server::EmbeddedAgentConfig>,
) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let mut server = launch(
        dir.path(),
        free_addr(),
        embedded_agent,
        Default::default(),
        false,
    )
    .await;
    server._dir = Some(dir);
    server
}

/// Boot a server over `data_dir` on `grpc`, on a runtime of its own when
/// `own_runtime` (dropping the server then stops everything it runs, so
/// it can be started again over the same state).
async fn launch(
    data_dir: &std::path::Path,
    grpc: SocketAddr,
    embedded_agent: Option<ekafleet::server::EmbeddedAgentConfig>,
    join_attestation: ekafleet::server::JoinAttestationConfig,
    own_runtime: bool,
) -> Server {
    let config = ekafleet::server::ServerConfig {
        data_dir: data_dir.to_path_buf(),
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
        join_attestation,
    };
    let run = async move {
        if let Err(e) = ekafleet::server::run(config).await {
            panic!("server exited: {e:#}");
        }
    };
    let runtime = if own_runtime {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.spawn(run);
        Some(runtime)
    } else {
        tokio::spawn(run);
        None
    };

    let ca_path = data_dir.join("ca-cert.pem");
    for _ in 0..200 {
        if let Ok(ca_pem) = std::fs::read_to_string(&ca_path)
            && tokio::net::TcpStream::connect(grpc).await.is_ok()
        {
            common::wait_for_leader(grpc, &ca_pem, ADMIN_TOKEN).await;
            return Server {
                grpc,
                ca_pem,
                _dir: None,
                runtime,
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
                ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
        ..Default::default()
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
        "web-1",
        &token,
        Default::default(),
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
            ..Default::default()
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
        "web-1",
        token,
        ekafleet::agent::bootstrap::JoinProofs {
            host_key,
            ..Default::default()
        },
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
            ..Default::default()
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
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
}

/// Join as `node` with `token`, with `proofs`, into a fresh data dir.
async fn join_as(
    server: &Server,
    node: &str,
    token: &str,
    proofs: ekafleet::agent::bootstrap::JoinProofs<'_>,
) -> Result<ekafleet::agent::NodeIdentity, String> {
    let dir = tempfile::tempdir().unwrap();
    let mut identity = ekafleet::agent::NodeIdentity::new(dir.path());
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &server.ca_pem,
        node,
        token,
        proofs,
        &mut identity,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    Ok(identity)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_attestation_refuses_unbound_tokens() {
    use ekafleet::attestation::host_key::HostKey;
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let host_key = HostKey::load(&fixtures.join("ssh_host_ed25519_key")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let grpc = free_addr();

    // Tokens made before the setting was turned on.
    let server = launch(dir.path(), grpc, None, Default::default(), true).await;
    let unbound = server.join_token("web-1").await;
    let bound = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-2".into(),
            host_key: std::fs::read_to_string(fixtures.join("ssh_host_ed25519_key.pub")).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .token;
    drop(server);
    for _ in 0..200 {
        if std::net::TcpListener::bind(grpc).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let required = ekafleet::server::JoinAttestationConfig {
        require: true,
        ..Default::default()
    };
    let server = launch(dir.path(), grpc, None, required, true).await;
    for _ in 0..2 {
        // Refused every time: the refusal does not spend it.
        let refused = join_as(&server, "web-1", &unbound, Default::default())
            .await
            .err()
            .unwrap();
        assert!(refused.contains("requires attested joins"), "{refused}");
    }
    let refused = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-3".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(
        refused.message().contains("--host-key"),
        "{}",
        refused.message()
    );

    // A bound token still joins, proving its binding.
    let proofs = ekafleet::agent::bootstrap::JoinProofs {
        host_key: Some(&host_key),
        ..Default::default()
    };
    let identity = join_as(&server, "web-2", &bound, proofs).await.unwrap();
    assert!(identity.certifies_node("web-2"));
}

/// A cloud metadata service answering as one instance on each cloud,
/// signing with test keys.
struct FakeCloud {
    aws: cloud_fixtures::Signer,
    google: cloud_fixtures::GoogleSigner,
    azure: cloud_fixtures::AzurePki,
    instance: String,
}

const ACCOUNT: &str = "123456789012";
const SUBSCRIPTION: &str = "8d9a1c2e-0000-4000-8000-000000000001";

impl FakeCloud {
    fn new(instance: &str) -> Self {
        Self {
            aws: cloud_fixtures::Signer::self_signed("Amazon Web Services LLC"),
            google: cloud_fixtures::GoogleSigner::new(),
            azure: cloud_fixtures::AzurePki::new(),
            instance: instance.into(),
        }
    }

    /// The server's trust in this cloud's keys, written under `dir`.
    fn trust(&self, dir: &std::path::Path) -> ekafleet::attestation::cloud::CloudTrustConfig {
        let write = |name: &str, contents: String| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            Some(path)
        };
        ekafleet::attestation::cloud::CloudTrustConfig {
            aws_certs: write("aws.pem", self.aws.cert_pem()),
            gcp_jwks: write("jwks.json", self.google.jwks()),
            azure_ca: write("azure.pem", self.azure.root.cert_pem()),
        }
    }

    /// Serve the metadata endpoints; returns the base URL.
    async fn serve(self) -> String {
        use axum::extract::{Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, put};
        use base64::Engine;
        use std::collections::HashMap;
        use std::sync::Arc;

        type Params = Query<HashMap<String, String>>;
        let header = |headers: &HeaderMap, name: &str, value: &str| {
            headers.get(name).and_then(|v| v.to_str().ok()) == Some(value)
        };
        let cloud = Arc::new(self);
        let app = axum::Router::new()
            .route("/latest/api/token", put(|| async { "imds-session" }))
            .route(
                "/latest/dynamic/instance-identity/rsa2048",
                get(
                    move |State(cloud): State<Arc<FakeCloud>>, headers: HeaderMap| async move {
                        if !header(&headers, "x-aws-ec2-metadata-token", "imds-session") {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        let document =
                            cloud_fixtures::aws_document(&cloud.instance, ACCOUNT, now() - 30);
                        let signed = cloud.aws.sign(&document, true, false);
                        Ok(base64::engine::general_purpose::STANDARD.encode(signed))
                    },
                ),
            )
            .route(
                "/computeMetadata/v1/instance/service-accounts/default/identity",
                get(
                    move |State(cloud): State<Arc<FakeCloud>>,
                          headers: HeaderMap,
                          Query(q): Params| async move {
                        if !header(&headers, "metadata-flavor", "Google")
                            || q.get("format").map(String::as_str) != Some("full")
                        {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        let audience = q.get("audience").ok_or(StatusCode::BAD_REQUEST)?;
                        Ok(cloud.google.token(audience, &cloud.instance, now()))
                    },
                ),
            )
            .route(
                "/metadata/attested/document",
                get(
                    move |State(cloud): State<Arc<FakeCloud>>,
                          headers: HeaderMap,
                          Query(q): Params| async move {
                        if !header(&headers, "metadata", "true") {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        let nonce = q.get("nonce").ok_or(StatusCode::BAD_REQUEST)?;
                        let document =
                            cloud
                                .azure
                                .document(nonce, &cloud.instance, SUBSCRIPTION, now() - 30);
                        Ok(String::from_utf8(document).unwrap())
                    },
                ),
            )
            .with_state(cloud);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

fn from(metadata_url: &str) -> ekafleet::agent::bootstrap::JoinProofs<'_> {
    ekafleet::agent::bootstrap::JoinProofs {
        cloud_metadata_url: Some(metadata_url),
        ..Default::default()
    }
}

fn cloud_binding(provider: &str, instance: &str) -> ekafleet::proto::JoinTokenCloudBinding {
    let (account, region, zone) = match provider {
        "aws" => (ACCOUNT, "us-east-1", "us-east-1a"),
        "gcp" => ("my-project", "", "us-central1-a"),
        _ => (SUBSCRIPTION, "", ""),
    };
    ekafleet::proto::JoinTokenCloudBinding {
        provider: provider.into(),
        instance_id: instance.into(),
        account: account.into(),
        region: region.into(),
        zone: zone.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_bound_tokens_join_with_their_instance_identity() {
    let instance = "4242";
    let cloud = FakeCloud::new(instance);
    let trust_dir = tempfile::tempdir().unwrap();
    let trust = cloud.trust(trust_dir.path());
    let metadata = cloud.serve().await;
    // Another cloud's keys, which the server does not trust.
    let forger = FakeCloud::new(instance).serve().await;

    let dir = tempfile::tempdir().unwrap();
    let required = ekafleet::server::JoinAttestationConfig {
        require: true,
        cloud_trust: trust,
    };
    let server = launch(dir.path(), free_addr(), None, required, true).await;
    let token_for = |node: &str, provider: &str, instance: &str| {
        let request = CreateJoinTokenRequest {
            node_name: node.into(),
            cloud: Some(cloud_binding(provider, instance)),
            ..Default::default()
        };
        async {
            server
                .admin()
                .await
                .create_join_token(request)
                .await
                .unwrap()
                .into_inner()
                .token
        }
    };

    for provider in ["aws", "gcp", "azure"] {
        // A token bound to another instance is refused, and kept.
        let node = format!("{provider}-other");
        let other = token_for(&node, provider, "7777").await;
        for _ in 0..2 {
            let refused = join_as(&server, &node, &other, from(&metadata))
                .await
                .err()
                .unwrap();
            assert!(
                refused.contains("another instance"),
                "{provider}: {refused}"
            );
        }

        // A document signed by keys the server does not trust.
        let node = format!("{provider}-1");
        let token = token_for(&node, provider, instance).await;
        let refused = join_as(&server, &node, &token, from(&forger))
            .await
            .err()
            .unwrap();
        assert!(
            refused.contains("not signed by a trusted"),
            "{provider}: {refused}"
        );

        // No metadata service at all.
        let refused = join_as(&server, &node, &token, from("http://127.0.0.1:9"))
            .await
            .err()
            .unwrap();
        assert!(
            refused.contains("identity document"),
            "{provider}: {refused}"
        );

        // The instance's own document: joins, once.
        let identity = join_as(&server, &node, &token, from(&metadata))
            .await
            .unwrap();
        assert!(identity.certifies_node(&node), "{provider}");
        let reused = join_as(&server, &node, &token, from(&metadata))
            .await
            .err()
            .unwrap();
        assert!(reused.contains("already used"), "{provider}: {reused}");
    }

    // An operator cannot bind a token without naming the instance.
    let refused = server
        .admin()
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "aws-2".into(),
            cloud: Some(cloud_binding("aws", "")),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
}
