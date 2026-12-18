//! Node identity bootstrap: exchange a one-time join token for a node SVID.
//!
//! The agent generates its own key, sends only a CSR plus the join token to
//! `FleetBootstrap.Attest` over server-authenticated TLS (no client
//! certificate yet), checks that the returned certificate certifies its key
//! as `spiffe://<domain>/agent/<name>`, and persists it. Every later
//! connection authenticates with that SVID.

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::ServerName;

use super::types::NodeIdentity;
use crate::attestation::host_key::HostKey;
use crate::ca::crl::{CrlServerVerifier, CrlSet, ServerCheck};
use crate::proto::NodeAttestationRequest;
use crate::proto::fleet_bootstrap_client::FleetBootstrapClient;

/// TLS client config that verifies the server against `ca_pem`. A server
/// addressed by IP is verified under its canonical name `ekafleet`.
pub fn tls_config(server_addr: &str, ca_pem: &str) -> tonic::transport::ClientTlsConfig {
    let ca_cert = tonic::transport::Certificate::from_pem(ca_pem);
    let mut tls = tonic::transport::ClientTlsConfig::new().ca_certificate(ca_cert);
    if server_addr.starts_with(|c: char| c.is_ascii_digit()) {
        tls = tls.domain_name("ekafleet");
    }
    tls
}

/// The DNS name every server SVID carries; servers are dialed by IP.
const SERVER_NAME: &str = "ekafleet";

/// Connect to the server at `server_addr` (`ip:port`) over TLS that
/// accepts only a certificate chaining to `ca_pem`, valid for the servers'
/// canonical name and not revoked by `crls`, presenting `svid` (node SVID
/// chain PEM, PKCS#8 key PEM) as the client certificate when given.
/// `configure` sets the endpoint's timeouts and keep-alives.
pub async fn connect_control(
    server_addr: &str,
    ca_pem: &str,
    crls: &CrlSet,
    svid: Option<(&str, &str)>,
    configure: impl FnOnce(tonic::transport::Endpoint) -> tonic::transport::Endpoint,
) -> anyhow::Result<tonic::transport::Channel> {
    let tls = Arc::new(control_tls(ca_pem, crls, svid)?);
    let name = ServerName::try_from(SERVER_NAME)?;
    let addr = server_addr.to_string();
    let connector = tower::service_fn(move |_: tonic::transport::Uri| {
        let (tls, addr, name) = (tls.clone(), addr.clone(), name.clone());
        async move {
            let tcp = tokio::net::TcpStream::connect(&addr).await?;
            tcp.set_nodelay(true)?;
            let stream = tokio_rustls::TlsConnector::from(tls)
                .connect(name, tcp)
                .await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    let endpoint = configure(tonic::transport::Endpoint::from_shared(format!(
        "http://{server_addr}"
    ))?);
    Ok(endpoint.connect_with_connector(connector).await?)
}

/// The rustls client configuration of [`connect_control`].
fn control_tls(
    ca_pem: &str,
    crls: &CrlSet,
    svid: Option<(&str, &str)>,
) -> anyhow::Result<rustls::ClientConfig> {
    let roots = crate::server::federation::roots_from_pem(ca_pem)
        .map_err(|e| anyhow::anyhow!("fleet CA PEM: {e}"))?;
    let verifier = CrlServerVerifier::new(
        Arc::new(roots),
        Some(crls.clone()),
        ServerCheck::FixedName(ServerName::try_from(SERVER_NAME)?),
    );
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut tls = match svid {
        Some((chain_pem, key_pem)) => {
            let chain = crate::ca::pki::pem_certs(&mut chain_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?;
            let key = crate::ca::pki::pem_private_key(&mut key_pem.as_bytes())?
                .ok_or_else(|| anyhow::anyhow!("the node SVID key PEM holds no key"))?;
            builder.with_client_auth_cert(chain, key)?
        }
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tls)
}

/// The host key at `path`, to sign the join with. A missing key is normal
/// (the token then must not be bound to one); an unusable one is reported.
pub fn load_host_key(path: &std::path::Path) -> Option<HostKey> {
    match HostKey::load(path) {
        Ok(key) => {
            tracing::info!(
                path = %path.display(),
                fingerprint = %key.public_key().fingerprint(),
                "Signing the join with the host key"
            );
            Some(key)
        }
        Err(crate::attestation::host_key::HostKeyError::Read { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            tracing::info!(path = %path.display(), "No host key; joining without one");
            None
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "Host key unusable; joining without one");
            None
        }
    }
}

/// Redirects followed from one server before trying the next.
const MAX_REDIRECTS: usize = 3;

/// The servers in a comma-separated `--join` list, each `ip:port`.
pub fn server_list(servers: &str) -> anyhow::Result<Vec<String>> {
    let list: Vec<String> = servers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if list.is_empty() {
        anyhow::bail!("no server address given");
    }
    for server in &list {
        server
            .parse::<std::net::SocketAddr>()
            .map_err(|e| anyhow::anyhow!("invalid server address '{server}': {e}"))?;
    }
    Ok(list)
}

/// The next server to try after `current` failed with `error`: the leader
/// a follower named, else the server after `index` in `servers`. Returns
/// the target and the index it continues from.
pub fn next_server(
    servers: &[String],
    index: usize,
    error: Option<&anyhow::Error>,
) -> (String, usize, bool) {
    if let Some(leader) = error.and_then(crate::server::leadership::leader_hint_in) {
        return (leader, index, true);
    }
    let next = (index + 1) % servers.len();
    (servers[next].clone(), next, false)
}

/// [`join`] through whichever of `servers` leads, following redirects.
pub async fn join_any(
    servers: &[String],
    ca_pem: &str,
    crls: &CrlSet,
    node_name: &str,
    join_token: &str,
    host_key: Option<&HostKey>,
    identity: &mut NodeIdentity,
) -> anyhow::Result<()> {
    let mut last = None;
    for (index, first) in servers.iter().enumerate() {
        let mut target = first.clone();
        for _ in 0..=MAX_REDIRECTS {
            match join(
                &target, ca_pem, crls, node_name, join_token, host_key, identity,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let (next, _, redirected) = next_server(servers, index, Some(&e));
                    tracing::warn!(server = %target, error = %e, "Join attempt failed");
                    last = Some(e);
                    if !redirected {
                        break;
                    }
                    target = next;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no server address given")))
}

/// Attest as `node_name` with `join_token`, signed by `host_key` if given,
/// and install the issued SVID.
pub async fn join(
    server_addr: &str,
    ca_pem: &str,
    crls: &CrlSet,
    node_name: &str,
    join_token: &str,
    host_key: Option<&HostKey>,
    identity: &mut NodeIdentity,
) -> anyhow::Result<()> {
    let csr = crate::ca::csr::generate_node_csr(None, node_name)
        .map_err(|e| anyhow::anyhow!("node CSR: {e}"))?;

    let channel = connect_control(server_addr, ca_pem, crls, None, |endpoint| {
        endpoint
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
    })
    .await
    .map_err(|e| anyhow::anyhow!("connect to {server_addr} to join: {e}"))?;
    let result = FleetBootstrapClient::new(channel)
        .attest(NodeAttestationRequest {
            attestation_type: "join_token".into(),
            attestation_data: join_token.as_bytes().to_vec(),
            host_key_signature: host_key
                .map(|k| k.sign(node_name, &csr.csr_der))
                .unwrap_or_default(),
            csr: csr.csr_der,
            node_name: node_name.to_string(),
        })
        .await?
        .into_inner();
    if !result.success {
        anyhow::bail!("join refused by server: {}", result.error_message);
    }

    let cert_pem = String::from_utf8(result.node_certificate)?;
    if !super::helpers::cert_certifies_key(&cert_pem, &csr.keypair) {
        anyhow::bail!("server returned a node SVID that does not certify this node's key");
    }
    let expected = format!("spiffe://{}/agent/{node_name}", result.trust_domain);
    let certified = crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_pem(&cert_pem);
    if certified.as_deref() != Some(expected.as_str()) {
        anyhow::bail!(
            "server returned a node SVID for {} instead of {expected}",
            certified.as_deref().unwrap_or("<no SPIFFE ID>")
        );
    }

    let chain = String::from_utf8(result.chain)?;
    let key_pem = zeroize::Zeroizing::new(csr.keypair.serialize_pem());
    identity
        .install(format!("{}\n{chain}", cert_pem.trim_end()), key_pem)
        .await?;
    tracing::info!(spiffe_id = %expected, "Joined the fleet");
    Ok(())
}

#[cfg(test)]
mod server_tests {
    use super::*;

    #[test]
    fn server_lists_are_validated() {
        assert_eq!(
            server_list("10.0.0.1:7400, 10.0.0.2:7400,").unwrap(),
            vec!["10.0.0.1:7400", "10.0.0.2:7400"]
        );
        assert!(server_list("").is_err());
        assert!(server_list("10.0.0.1:7400,nope").is_err());
    }

    #[test]
    fn failures_rotate_and_refusals_redirect() {
        let servers = server_list("10.0.0.1:7400,10.0.0.2:7400").unwrap();
        let down = anyhow::anyhow!("connection refused");
        assert_eq!(
            next_server(&servers, 1, Some(&down)),
            ("10.0.0.1:7400".to_string(), 0, false)
        );
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(
            crate::server::leadership::LEADER_METADATA,
            "10.0.0.3:7400".parse().unwrap(),
        );
        let refused = anyhow::Error::new(tonic::Status::with_metadata(
            tonic::Code::Unavailable,
            "not the leader",
            metadata,
        ))
        .context("stream_control");
        assert_eq!(
            next_server(&servers, 0, Some(&refused)),
            ("10.0.0.3:7400".to_string(), 0, true)
        );
    }

    /// A server on the production listener setup, serving `RaftInternal`
    /// (any service will do), and its fleet CA.
    async fn server() -> (
        String,
        crate::ca::root::RootCa,
        crate::server::identity::ServerIdentity,
        tokio_util::sync::DropGuard,
    ) {
        let ca = crate::ca::root::RootCa::new("fleet.test");
        ca.initialize(None, None).await.unwrap();
        let (pem, chain, expires_at) = ca.issue_server_svid("s1").await.unwrap();
        let identity = crate::server::identity::ServerIdentity::from_pem(
            zeroize::Zeroizing::new(String::from_utf8(pem).unwrap()),
            expires_at,
        )
        .unwrap();
        let tls = crate::server::api::TlsConfig {
            identity: identity.clone(),
            ca_cert_pem: String::from_utf8(chain).unwrap(),
            crls: CrlSet::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let incoming = crate::server::api::grpc_incoming(
            listener,
            crate::server::api::grpc_tls_config(&tls).unwrap(),
            shutdown.clone(),
        );
        let service = crate::proto::raft_internal_server::RaftInternalServer::new(
            crate::server::raft_rpc::RaftService::new(
                crate::raft::state::FleetStateMachine::new(),
                "fleet.test",
            ),
        );
        let stop = shutdown.clone();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming_shutdown(incoming, stop.cancelled())
                .await
                .unwrap();
        });
        (addr, ca, identity, shutdown.drop_guard())
    }

    #[tokio::test]
    async fn the_control_channel_refuses_a_revoked_server() {
        use crate::ca::crl::{CRL_VALIDITY, RevokedSerial, root_ders, serial_hex};
        let (addr, ca, identity, _server) = server().await;
        let root = ca.root_certificate_pem().await.unwrap();

        // An agent SVID authenticates the channel.
        let csr = crate::ca::csr::generate_node_csr(None, "node-1").unwrap();
        let (cert, chain, _) = ca
            .sign_csr(
                &csr.csr_der,
                &crate::ca::SvidSubject::Agent("node-1".into()),
                None,
            )
            .await
            .unwrap();
        let cert = format!(
            "{}\n{}",
            String::from_utf8(cert).unwrap().trim_end(),
            String::from_utf8(chain).unwrap()
        );
        let key = csr.keypair.serialize_pem();
        let crls = CrlSet::new();
        let channel = connect_control(&addr, &root, &crls, Some((&cert, &key)), |e| e)
            .await
            .unwrap();
        // The server saw the SVID: an agent may not call Raft.
        let status = crate::proto::raft_internal_client::RaftInternalClient::new(channel)
            .vote(crate::proto::RaftMessage { data: Vec::new() })
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status}");

        // Once the server's certificate is revoked, the agent refuses it.
        let revoked = ca
            .sign_crls(
                &[RevokedSerial {
                    serial: serial_hex(&identity.certified_key().cert[0]).unwrap(),
                    revoked_at: 1,
                }],
                CRL_VALIDITY,
            )
            .await
            .unwrap();
        let lists: Vec<_> = revoked
            .into_iter()
            .map(|c| (c.crl_der, c.issuer_cert_der))
            .collect();
        assert!(crls.replace(&lists, &root_ders(&root)));
        let err = connect_control(&addr, &root, &crls, Some((&cert, &key)), |e| e)
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("Revoked"), "{err:?}");

        // So it does a server that does not chain to the fleet CA it has.
        let other = crate::ca::root::RootCa::new("fleet.test");
        other.initialize(None, None).await.unwrap();
        let foreign = other.root_certificate_pem().await.unwrap();
        assert!(
            connect_control(&addr, &foreign, &CrlSet::new(), None, |e| e)
                .await
                .is_err()
        );
    }
}
