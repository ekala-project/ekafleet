//! Node identity bootstrap: exchange a one-time join token for a node SVID.
//!
//! The agent generates its own key, sends only a CSR plus the join token to
//! `FleetBootstrap.Attest` over server-authenticated TLS (no client
//! certificate yet), checks that the returned certificate certifies its key
//! as `spiffe://<domain>/agent/<name>`, and persists it. Every later
//! connection authenticates with that SVID.
//!
//! First it asks `FleetBootstrap.Challenge` what the token is bound to,
//! and proves it: a host key signs the join; a TPM activates the
//! credential the server seals to its endorsement key ([`super::tpm`]);
//! a cloud instance sends its signed identity document
//! ([`super::cloud_identity`]) for this join's audience or nonce.

use std::time::Duration;

use super::types::NodeIdentity;
use crate::attestation::host_key::HostKey;
use crate::proto::fleet_bootstrap_client::FleetBootstrapClient;
use crate::proto::{JoinChallengeRequest, NodeAttestationRequest};

/// What the node can prove besides holding its join token. Each is used
/// only when the server's challenge says the token is bound to it.
#[derive(Clone, Copy, Default)]
pub struct JoinProofs<'a> {
    /// The host key to sign the join with.
    pub host_key: Option<&'a HostKey>,
    /// The TCTI tpm2-tools reach the TPM with (`None`: their default).
    pub tpm_tcti: Option<&'a str>,
    /// The cloud metadata service, instead of the provider's address.
    pub cloud_metadata_url: Option<&'a str>,
}

/// Whether a failed join is worth retrying as is: the server said so
/// (a cloud instance not recorded yet, the CA briefly unavailable).
pub fn is_retryable(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}");
    message.contains("; retry shortly") || message.contains("; retry later")
}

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
    node_name: &str,
    join_token: &str,
    proofs: JoinProofs<'_>,
    identity: &mut NodeIdentity,
) -> anyhow::Result<()> {
    let mut last = None;
    for (index, first) in servers.iter().enumerate() {
        let mut target = first.clone();
        for _ in 0..=MAX_REDIRECTS {
            match join(&target, ca_pem, node_name, join_token, proofs, identity).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let (next, _, redirected) = next_server(servers, index, Some(&e));
                    tracing::warn!(server = %target, error = format!("{e:#}"), "Join attempt failed");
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

/// Attest as `node_name` with `join_token`, proving what the token is
/// bound to with `proofs`, and install the issued SVID.
pub async fn join(
    server_addr: &str,
    ca_pem: &str,
    node_name: &str,
    join_token: &str,
    proofs: JoinProofs<'_>,
    identity: &mut NodeIdentity,
) -> anyhow::Result<()> {
    let csr = crate::ca::csr::generate_node_csr(None, node_name)
        .map_err(|e| anyhow::anyhow!("node CSR: {e}"))?;

    let channel = tonic::transport::Endpoint::from_shared(format!("https://{server_addr}"))?
        .tls_config(tls_config(server_addr, ca_pem))?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .connect()
        .await
        .map_err(|e| anyhow::anyhow!("connect to {server_addr} to join: {e}"))?;
    let mut client = FleetBootstrapClient::new(channel);
    let mut request = NodeAttestationRequest {
        attestation_type: "join_token".into(),
        attestation_data: join_token.as_bytes().to_vec(),
        host_key_signature: proofs
            .host_key
            .map(|k| k.sign(node_name, &csr.csr_der))
            .unwrap_or_default(),
        csr: csr.csr_der.clone(),
        node_name: node_name.to_string(),
        ..Default::default()
    };
    answer_challenge(&mut client, &mut request, join_token, node_name, proofs).await?;
    let result = client.attest(request).await?.into_inner();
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

type Client = FleetBootstrapClient<tonic::transport::Channel>;

/// Ask the server what the token is bound to and add the proofs to
/// `request`. A server without challenges is joined without one.
async fn answer_challenge(
    client: &mut Client,
    request: &mut NodeAttestationRequest,
    join_token: &str,
    node_name: &str,
    proofs: JoinProofs<'_>,
) -> anyhow::Result<()> {
    let ask = |tpm: Option<&super::tpm::TpmKeys>| JoinChallengeRequest {
        join_token: join_token.as_bytes().to_vec(),
        node_name: node_name.to_string(),
        tpm_ek_public: tpm.map(|k| k.ek_public.clone()).unwrap_or_default(),
        tpm_ak_public: tpm.map(|k| k.ak_public.clone()).unwrap_or_default(),
    };
    let refused = |status: tonic::Status| {
        let message = format!("join refused by server: {}", status.message());
        anyhow::Error::new(status).context(message)
    };
    let mut challenge = match client.challenge(ask(None)).await {
        Ok(challenge) => challenge.into_inner(),
        Err(status) if status.code() == tonic::Code::Unimplemented => {
            tracing::info!("The server issues no join challenges; joining without one");
            return Ok(());
        }
        Err(status) => return Err(refused(status)),
    };
    if challenge.host_key && proofs.host_key.is_none() {
        // The server refuses it, and records the attempt.
        tracing::warn!(
            "The join token is bound to a host key, and this node has none (--host-key-file)"
        );
    }
    if challenge.tpm {
        // The EK and AK are made only for tokens bound to a TPM, then a
        // credential is asked for them.
        let tpm = super::tpm::Tpm::new(proofs.tpm_tcti);
        let keys = tpm
            .create_keys()
            .await
            .map_err(|e| anyhow::anyhow!("the join token is bound to a TPM: {e}"))?;
        challenge = client
            .challenge(ask(Some(&keys)))
            .await
            .map_err(refused)?
            .into_inner();
        if challenge.tpm_credential.is_empty() {
            anyhow::bail!("the server sealed no TPM credential for this join");
        }
        let secret = tpm
            .activate(&keys, &challenge.tpm_credential)
            .await
            .map_err(|e| anyhow::anyhow!("TPM credential activation: {e}"))?;
        request.tpm_secret = secret.to_vec();
    }
    if !challenge.cloud_provider.is_empty() {
        let provider: crate::attestation::cloud::CloudProvider =
            challenge
                .cloud_provider
                .parse()
                .map_err(|e| anyhow::anyhow!("join challenge: {e}"))?;
        request.cloud_document = super::cloud_identity::fetch_document(
            provider,
            &challenge.cloud_audience,
            &challenge.cloud_nonce,
            proofs.cloud_metadata_url,
        )
        .await
        .map_err(|e| {
            anyhow::anyhow!("the join token is bound to a {provider} instance, but its identity document is unavailable: {e}")
        })?;
        request.cloud_provider = challenge.cloud_provider;
    }
    request.challenge_id = challenge.challenge_id;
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
}
