//! `FleetBootstrap`: node attestation for agents that have no identity yet.
//!
//! This service is mounted *without* the authentication interceptor. The
//! one-time, name-bound join token in the request is the credential: a
//! valid token for `node_name` plus a CSR yields the node SVID
//! `spiffe://<domain>/agent/<node_name>`, signed over the agent's own key.
//! The server never sees the node's private key.
//!
//! A token bound to the node needs proof besides
//! ([`Bindings`](crate::attestation::join_token::Bindings)):
//!
//! - a host key: its signature over the node name and CSR;
//! - a TPM endorsement key: the node first sends its EK and an attestation
//!   key (AK) to `Challenge`, which checks the EK against the token's pin
//!   and returns a credential (TPM2 MakeCredential) for the AK sealed to
//!   the EK. Only that TPM can activate it, recovering the secret the node
//!   then sends to `Attest`;
//! - a cloud instance: `Challenge` names a per-join GCP audience and Azure
//!   nonce, and the node sends the identity document its cloud signed,
//!   which is verified ([`CloudVerifier`]) and matched against the binding.
//!
//! Challenges live in the leader's memory (both RPCs are leader-only),
//! for [`CHALLENGE_TTL`], and are used once. A refused proof never
//! consumes the token; it counts towards the source's failure limit and
//! is audited.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use super::audit::{AuditAction, AuditLog, AuditOutcome};
use crate::attestation::cloud::{CloudChallenge, CloudClaims, CloudProvider, CloudVerifier};
use crate::attestation::join_token::{self, JoinTokenStore};
use crate::attestation::tpm;
use crate::ca::{CaSigner, SvidSubject};
use crate::proto::fleet_bootstrap_server::FleetBootstrap;
use crate::proto::{
    JoinChallenge, JoinChallengeRequest, NodeAttestationRequest, NodeAttestationResult,
};

/// Upper bound on an accepted CSR (a P-256 CSR is a few hundred bytes).
const MAX_CSR_LEN: usize = 8 * 1024;
/// How long a challenge can be answered.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// Joins in progress at once.
const MAX_CHALLENGES: usize = 1024;
/// Bytes of the secret sealed in a TPM credential.
const TPM_SECRET_LEN: usize = 32;
/// Upper bound on a TPM2B_PUBLIC (an RSA-4096 key is well under 1 KiB).
const MAX_TPM_PUBLIC: usize = 2048;
/// Upper bound on a cloud identity document.
const MAX_CLOUD_DOCUMENT: usize = 32 * 1024;

pub struct FleetBootstrapService {
    join_tokens: JoinTokenStore,
    ca: Arc<dyn CaSigner>,
    domain: String,
    trust_bundle_pem: String,
    audit_log: AuditLog,
    cloud: Arc<CloudVerifier>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
}

/// A challenge handed out, awaiting `Attest`.
struct PendingChallenge {
    token_hash: String,
    node_name: String,
    expires: Instant,
    /// For a cloud-bound token: what the document must carry.
    cloud: Option<CloudChallenge>,
    /// For a TPM-bound token whose EK was presented: the EK's pin and the
    /// secret sealed to it.
    tpm: Option<(String, Zeroizing<Vec<u8>>)>,
}

fn random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    use ring::rand::SecureRandom;
    let mut bytes = Zeroizing::new([0u8; N]);
    ring::rand::SystemRandom::new()
        .fill(bytes.as_mut())
        .expect("system RNG failure");
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality of two secrets.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl FleetBootstrapService {
    pub fn new(
        join_tokens: JoinTokenStore,
        ca: Arc<dyn CaSigner>,
        domain: &str,
        trust_bundle_pem: String,
        audit_log: AuditLog,
        cloud: Arc<CloudVerifier>,
    ) -> Self {
        Self {
            join_tokens,
            ca,
            domain: domain.to_string(),
            trust_bundle_pem,
            audit_log,
            cloud,
            challenges: Mutex::new(HashMap::new()),
        }
    }

    async fn audit(&self, node_name: &str, detail: &str, outcome: AuditOutcome) {
        self.audit_log
            .record(
                "join-token",
                AuditAction::NodeAttest,
                &format!("agent/{node_name}"),
                detail,
                outcome,
            )
            .await;
    }

    /// Check the token and hand out this join's challenge.
    async fn issue_challenge(
        &self,
        req: &JoinChallengeRequest,
        source: Option<IpAddr>,
    ) -> Result<JoinChallenge, String> {
        let token = std::str::from_utf8(&req.join_token)
            .map_err(|_| "the join token must be valid UTF-8".to_string())?;
        let view = self
            .join_tokens
            .inspect(token, &req.node_name, source)
            .await
            .map_err(|e| e.to_string())?;
        let id = hex(random_bytes::<16>().as_ref());
        let mut challenge = JoinChallenge {
            challenge_id: id.clone(),
            expires_at: unix_now() + CHALLENGE_TTL.as_secs(),
            host_key: view.bindings.host_key.is_some(),
            tpm: view.bindings.tpm_ek.is_some(),
            ..Default::default()
        };
        let mut pending = PendingChallenge {
            token_hash: view.hash,
            node_name: req.node_name.clone(),
            expires: Instant::now() + CHALLENGE_TTL,
            cloud: None,
            tpm: None,
        };
        if let Some(binding) = &view.bindings.cloud {
            let nonce = u64::from_be_bytes(*random_bytes::<8>()) % 10_000_000_000;
            let cloud = CloudChallenge {
                nonce: format!("{nonce:010}"),
                audience: format!("https://{}/ekafleet/join/{id}", self.domain),
            };
            challenge.cloud_provider = binding.provider.to_string();
            challenge.cloud_nonce = cloud.nonce.clone();
            challenge.cloud_audience = cloud.audience.clone();
            pending.cloud = Some(cloud);
        }
        if let Some(pin) = &view.bindings.tpm_ek
            && !req.tpm_ek_public.is_empty()
        {
            match seal_tpm_credential(pin, &req.tpm_ek_public, &req.tpm_ak_public) {
                Ok((credential, secret)) => {
                    challenge.tpm_credential = credential;
                    pending.tpm = Some((pin.clone(), secret));
                }
                Err(e) => {
                    self.join_tokens.note_failure(source).await;
                    return Err(e);
                }
            }
        }

        let mut challenges = self.challenges.lock().await;
        if challenges.len() >= MAX_CHALLENGES {
            let now = Instant::now();
            challenges.retain(|_, c| c.expires > now);
        }
        if challenges.len() >= MAX_CHALLENGES {
            return Err("too many joins in progress; retry shortly".into());
        }
        challenges.insert(id, pending);
        Ok(challenge)
    }

    /// The pending challenge `id`, for this token and node, used up.
    async fn take_challenge(
        &self,
        id: &str,
        token: &[u8],
        node_name: &str,
    ) -> Result<PendingChallenge, String> {
        let pending = self
            .challenges
            .lock()
            .await
            .remove(id)
            .filter(|c| c.expires > Instant::now())
            .ok_or("unknown or expired join challenge; request a new one")?;
        let hash = join_token::token_hash(&String::from_utf8_lossy(token));
        if pending.token_hash != hash || pending.node_name != node_name {
            return Err("the join challenge was issued for another join".into());
        }
        Ok(pending)
    }

    async fn attest_join_token(
        &self,
        req: &NodeAttestationRequest,
        source: Option<IpAddr>,
    ) -> Result<(Vec<u8>, Vec<u8>, u64, String), String> {
        if req.attestation_type != "join_token" {
            return Err(format!(
                "unsupported attestation type '{}'",
                req.attestation_type
            ));
        }
        // Check the CSR (including its self-signature) before the token is
        // spent, so a malformed request does not burn it.
        if req.csr.is_empty() || req.csr.len() > MAX_CSR_LEN {
            return Err("a DER CSR of at most 8 KiB is required".into());
        }
        let csr_der = rustls_pki_types::CertificateSigningRequestDer::from(req.csr.clone());
        rcgen::CertificateSigningRequestParams::from_der(&csr_der)
            .map_err(|e| format!("invalid CSR: {e}"))?;

        let (tpm_ek, claims) = match self.check_challenge_proofs(req).await {
            Ok(proofs) => proofs,
            Err(e) => {
                self.join_tokens.note_failure(source).await;
                return Err(e);
            }
        };

        let attested = join_token::attest(
            &self.join_tokens,
            &req.attestation_data,
            &req.node_name,
            join_token::Proof {
                csr_der: &req.csr,
                host_key_signature: &req.host_key_signature,
                tpm_ek: tpm_ek.as_deref(),
                cloud: claims.as_ref(),
            },
            source,
        )
        .await
        .map_err(|e| e.to_string())?;
        let proven: Vec<String> = attested
            .selectors
            .iter()
            .filter(|(k, _)| k != "attestation_type" && k != "node_name")
            .map(|(k, v)| format!("{k}={v}"))
            .collect();

        match self
            .ca
            .sign_csr(&req.csr, &SvidSubject::Agent(req.node_name.clone()), None)
            .await
        {
            Ok((cert, chain, expires_at)) => Ok((cert, chain, expires_at, proven.join(", "))),
            Err(e) => {
                // Not the node's fault: let it retry with the same token.
                tracing::error!(node = %req.node_name, error = %e, "Node SVID signing failed");
                let token = String::from_utf8_lossy(&req.attestation_data);
                self.join_tokens.release(&token).await;
                Err("the CA could not sign the node SVID; retry later".into())
            }
        }
    }

    /// Check the proofs answering a challenge: the TPM secret and the
    /// cloud identity document. Returns the EK pin of the TPM that
    /// activated the credential and the verified cloud claims; whether the
    /// token needs them is decided when it is consumed.
    async fn check_challenge_proofs(
        &self,
        req: &NodeAttestationRequest,
    ) -> Result<(Option<String>, Option<CloudClaims>), String> {
        if req.challenge_id.is_empty() {
            return Ok((None, None));
        }
        let pending = self
            .take_challenge(&req.challenge_id, &req.attestation_data, &req.node_name)
            .await?;
        let tpm_ek = match (&pending.tpm, req.tpm_secret.is_empty()) {
            (_, true) => None,
            (None, false) => return Err("no TPM credential was issued for this join".into()),
            (Some((pin, secret)), false) => {
                if !same_secret(secret, &req.tpm_secret) {
                    tracing::warn!(node = %req.node_name, "TPM credential activation failed");
                    return Err(
                        "the TPM secret does not match the credential: the node's TPM \
                                does not hold the endorsement key"
                            .into(),
                    );
                }
                Some(pin.clone())
            }
        };
        let claims = match &pending.cloud {
            Some(challenge) if !req.cloud_document.is_empty() => {
                if req.cloud_document.len() > MAX_CLOUD_DOCUMENT {
                    return Err("the cloud identity document is too large".into());
                }
                let provider: CloudProvider =
                    req.cloud_provider.parse().map_err(|e| format!("{e}"))?;
                let claims = self
                    .cloud
                    .verify(provider, &req.cloud_document, challenge)
                    .await
                    .map_err(|e| e.to_string())?;
                tracing::info!(
                    node = %req.node_name,
                    %provider,
                    instance = %claims.instance_id,
                    "Cloud identity document verified"
                );
                Some(claims)
            }
            _ => None,
        };
        Ok((tpm_ek, claims))
    }
}

/// Check the EK against `pin` and the AK's attributes, and seal a fresh
/// secret in a credential for the AK that only the EK's TPM can activate.
fn seal_tpm_credential(
    pin: &str,
    ek_public: &[u8],
    ak_public: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    if ek_public.len() > MAX_TPM_PUBLIC || ak_public.len() > MAX_TPM_PUBLIC {
        return Err("TPM public area too large".into());
    }
    let ek = tpm::TpmPublic::from_tpm2b(ek_public)
        .map_err(|e| format!("invalid TPM endorsement key: {e}"))?;
    ek.check_endorsement_key()
        .map_err(|e| format!("invalid TPM endorsement key: {e}"))?;
    let presented = ek
        .fingerprint()
        .map_err(|e| format!("invalid TPM endorsement key: {e}"))?;
    if presented != pin {
        tracing::warn!(bound = %pin, %presented, "Join presented another TPM endorsement key");
        return Err("the TPM endorsement key is not the one the token is bound to".into());
    }
    let ak = tpm::TpmPublic::from_tpm2b(ak_public)
        .map_err(|e| format!("invalid TPM attestation key: {e}"))?;
    ak.check_attestation_key()
        .map_err(|e| format!("invalid TPM attestation key: {e}"))?;
    let secret = Zeroizing::new(random_bytes::<TPM_SECRET_LEN>().to_vec());
    let credential = tpm::make_credential(&ek, &ak.name(), &secret)
        .map_err(|e| format!("cannot seal a credential to the endorsement key: {e}"))?;
    Ok((credential, secret))
}

#[tonic::async_trait]
impl FleetBootstrap for FleetBootstrapService {
    async fn attest(
        &self,
        request: Request<NodeAttestationRequest>,
    ) -> Result<Response<NodeAttestationResult>, Status> {
        let source = request.remote_addr().map(|a| a.ip());
        let req = request.into_inner();
        tracing::info!(
            node = %req.node_name,
            attestation_type = %req.attestation_type,
            source = ?source,
            "Node attestation request"
        );

        match self.attest_join_token(&req, source).await {
            Ok((cert, chain, expires_at, proven)) => {
                let spiffe_id = SvidSubject::Agent(req.node_name.clone()).spiffe_id(&self.domain);
                let detail = if proven.is_empty() {
                    "node SVID issued".to_string()
                } else {
                    format!("node SVID issued (attested {proven})")
                };
                self.audit(&req.node_name, &detail, AuditOutcome::Success)
                    .await;
                tracing::info!(node = %req.node_name, %spiffe_id, %proven, "Node attested");
                Ok(Response::new(NodeAttestationResult {
                    success: true,
                    node_spiffe_id: spiffe_id,
                    node_certificate: cert,
                    trust_bundle: self.trust_bundle_pem.as_bytes().to_vec(),
                    error_message: String::new(),
                    trust_domain: self.domain.clone(),
                    chain,
                    expires_at,
                }))
            }
            Err(error) => {
                tracing::warn!(node = %req.node_name, source = ?source, %error, "Node attestation failed");
                self.audit(&req.node_name, &error, AuditOutcome::Denied)
                    .await;
                Ok(Response::new(NodeAttestationResult {
                    success: false,
                    error_message: error,
                    ..Default::default()
                }))
            }
        }
    }

    async fn challenge(
        &self,
        request: Request<JoinChallengeRequest>,
    ) -> Result<Response<JoinChallenge>, Status> {
        let source = request.remote_addr().map(|a| a.ip());
        let req = request.into_inner();
        match self.issue_challenge(&req, source).await {
            Ok(challenge) => {
                tracing::info!(
                    node = %req.node_name,
                    source = ?source,
                    host_key = challenge.host_key,
                    tpm = challenge.tpm,
                    tpm_credential = !challenge.tpm_credential.is_empty(),
                    cloud = %challenge.cloud_provider,
                    "Join challenge issued"
                );
                Ok(Response::new(challenge))
            }
            Err(error) => {
                tracing::warn!(node = %req.node_name, source = ?source, %error, "Join challenge refused");
                self.audit(
                    &req.node_name,
                    &format!("join challenge refused: {error}"),
                    AuditOutcome::Denied,
                )
                .await;
                Err(Status::permission_denied(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::cloud::CloudTrustConfig;
    use crate::attestation::join_token::Bindings;
    use crate::attestation::testing::GoogleSigner;
    use crate::attestation::tpm::TpmPublic;
    use crate::attestation::tpm::testing::{activate_credential, software_ak, software_ek};
    use crate::server::audit::AuditQuery;

    const NODE: &str = "web-1";
    const DOMAIN: &str = "fleet.test";

    struct Harness {
        service: FleetBootstrapService,
        tokens: JoinTokenStore,
        audit: AuditLog,
        _dir: tempfile::TempDir,
    }

    async fn harness(tokens: JoinTokenStore, google: Option<&GoogleSigner>) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let root = crate::ca::persist::open_ca(dir.path(), DOMAIN)
            .await
            .unwrap();
        let jwt = crate::ca::persist::open_jwt_signer(dir.path())
            .await
            .unwrap();
        let ca: Arc<dyn CaSigner> = Arc::new(crate::ca::signer::DirectCaSigner::new(root, jwt));
        let mut trust = CloudTrustConfig::default();
        if let Some(google) = google {
            let path = dir.path().join("jwks.json");
            std::fs::write(&path, google.jwks()).unwrap();
            trust.gcp_jwks = Some(path);
        }
        let audit = AuditLog::new();
        let service = FleetBootstrapService::new(
            tokens.clone(),
            ca,
            DOMAIN,
            String::new(),
            audit.clone(),
            Arc::new(CloudVerifier::new(&trust).unwrap()),
        );
        Harness {
            service,
            tokens,
            audit,
            _dir: dir,
        }
    }

    fn csr() -> Vec<u8> {
        crate::ca::csr::generate_node_csr(Some(DOMAIN), NODE)
            .unwrap()
            .csr_der
    }

    fn challenge_request(token: &str) -> JoinChallengeRequest {
        JoinChallengeRequest {
            join_token: token.as_bytes().to_vec(),
            node_name: NODE.into(),
            ..Default::default()
        }
    }

    fn attest_request(token: &str, challenge_id: &str) -> NodeAttestationRequest {
        NodeAttestationRequest {
            node_name: NODE.into(),
            attestation_type: "join_token".into(),
            attestation_data: token.as_bytes().to_vec(),
            csr: csr(),
            challenge_id: challenge_id.into(),
            ..Default::default()
        }
    }

    impl Harness {
        async fn attest(&self, req: NodeAttestationRequest) -> NodeAttestationResult {
            self.service
                .attest(Request::new(req))
                .await
                .unwrap()
                .into_inner()
        }

        async fn denials(&self) -> usize {
            self.audit
                .query(&AuditQuery {
                    action: Some(AuditAction::NodeAttest),
                    outcome: Some(AuditOutcome::Denied),
                    ..Default::default()
                })
                .await
                .len()
        }
    }

    #[tokio::test]
    async fn a_tpm_bound_token_joins_only_with_its_tpm() {
        let (ek_private, ek_public) = software_ek();
        let ek = TpmPublic::from_tpm2b(&ek_public).unwrap();
        let pin = ek.fingerprint().unwrap();
        let tokens = JoinTokenStore::new();
        let (token, _) = tokens
            .create_bound(
                NODE,
                None,
                Bindings {
                    tpm_ek: Some(pin.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let h = harness(tokens, None).await;

        // No proof at all: refused, token kept.
        let result = h.attest(attest_request(&token, "")).await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("TPM"),
            "{}",
            result.error_message
        );

        // Another TPM's EK: no credential is issued.
        let (_, other_ek) = software_ek();
        let ak_public = software_ak();
        let mut req = challenge_request(&token);
        req.tpm_ek_public = other_ek;
        req.tpm_ak_public = ak_public.clone();
        let refused = h.service.challenge(Request::new(req)).await.unwrap_err();
        assert!(
            refused.message().contains("not the one"),
            "{}",
            refused.message()
        );

        // The bound EK, but a secret the TPM did not recover.
        let mut req = challenge_request(&token);
        req.tpm_ek_public = ek_public.clone();
        req.tpm_ak_public = ak_public.clone();
        let challenge = h
            .service
            .challenge(Request::new(req.clone()))
            .await
            .unwrap()
            .into_inner();
        assert!(challenge.tpm && !challenge.tpm_credential.is_empty());
        let mut attest = attest_request(&token, &challenge.challenge_id);
        attest.tpm_secret = vec![0u8; TPM_SECRET_LEN];
        let result = h.attest(attest).await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("does not match"),
            "{}",
            result.error_message
        );

        // Activated by the right TPM: joins, once.
        let challenge = h
            .service
            .challenge(Request::new(req))
            .await
            .unwrap()
            .into_inner();
        let ak = TpmPublic::from_tpm2b(&ak_public).unwrap();
        let secret =
            activate_credential(&ek_private, &ek, &ak.name(), &challenge.tpm_credential).unwrap();
        let mut attest = attest_request(&token, &challenge.challenge_id);
        attest.tpm_secret = secret.clone();
        let result = h.attest(attest.clone()).await;
        assert!(result.success, "{}", result.error_message);
        assert_eq!(
            result.node_spiffe_id,
            format!("spiffe://{DOMAIN}/agent/{NODE}")
        );

        // The challenge and the token are both spent.
        let replay = h.attest(attest).await;
        assert!(!replay.success);
        assert!(
            replay.error_message.contains("challenge"),
            "{}",
            replay.error_message
        );
        assert!(h.denials().await >= 4);
        assert!(h.tokens.inspect(&token, NODE, None).await.is_err());
    }

    #[tokio::test]
    async fn a_challenge_answers_only_its_own_join() {
        let tokens = JoinTokenStore::new();
        let (token, _) = tokens.create(NODE, None).await.unwrap();
        let (other, _) = tokens.create(NODE, None).await.unwrap();
        let h = harness(tokens, None).await;
        let challenge = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap()
            .into_inner();
        assert!(!challenge.host_key && !challenge.tpm && challenge.cloud_provider.is_empty());

        let result = h
            .attest(attest_request(&other, &challenge.challenge_id))
            .await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("another join"),
            "{}",
            result.error_message
        );
        // Taken by the mismatched attempt: answering it again fails too.
        let result = h
            .attest(attest_request(&token, &challenge.challenge_id))
            .await;
        assert!(!result.success);
        // An unbound token still joins without a challenge.
        assert!(h.attest(attest_request(&token, "")).await.success);

        // A bad token gets no challenge.
        let refused = h
            .service
            .challenge(Request::new(challenge_request("not-a-token")))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn a_gcp_bound_token_needs_an_identity_token_for_this_join() {
        let google = GoogleSigner::new();
        let tokens = JoinTokenStore::new();
        let binding = |instance: &str| crate::attestation::cloud::CloudBinding {
            provider: CloudProvider::Gcp,
            instance_id: Some(instance.into()),
            account: Some("my-project".into()),
            region: None,
            zone: Some("us-central1-a".into()),
            launched_after: None,
        };
        let (token, _) = tokens
            .create_bound(
                NODE,
                None,
                Bindings {
                    cloud: Some(binding("4242")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let h = harness(tokens, Some(&google)).await;
        let now = unix_now();

        let challenge = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(challenge.cloud_provider, "gcp");
        assert!(
            challenge
                .cloud_audience
                .starts_with(&format!("https://{DOMAIN}/"))
        );
        assert_eq!(challenge.cloud_nonce.len(), 10);

        // An identity token for another join's audience.
        let mut req = attest_request(&token, &challenge.challenge_id);
        req.cloud_provider = "gcp".into();
        req.cloud_document = google
            .token(&format!("https://{DOMAIN}/ekafleet/join/0"), "4242", now)
            .into_bytes();
        let result = h.attest(req).await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("audience"),
            "{}",
            result.error_message
        );

        // Signed for this join, but by another instance.
        let challenge = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap()
            .into_inner();
        let mut req = attest_request(&token, &challenge.challenge_id);
        req.cloud_provider = "gcp".into();
        req.cloud_document = google
            .token(&challenge.cloud_audience, "9999", now)
            .into_bytes();
        let result = h.attest(req).await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("another instance"),
            "{}",
            result.error_message
        );

        // Signed by a key Google does not hold.
        let challenge = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap()
            .into_inner();
        let mut req = attest_request(&token, &challenge.challenge_id);
        req.cloud_provider = "gcp".into();
        req.cloud_document = GoogleSigner::new()
            .token_with_kid(&challenge.cloud_audience, "4242", now, &google.kid)
            .into_bytes();
        assert!(!h.attest(req).await.success);

        // The right instance, for this join.
        let challenge = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap()
            .into_inner();
        let mut req = attest_request(&token, &challenge.challenge_id);
        req.cloud_provider = "gcp".into();
        req.cloud_document = google
            .token(&challenge.cloud_audience, "4242", now)
            .into_bytes();
        let result = h.attest(req).await;
        assert!(result.success, "{}", result.error_message);
    }

    #[tokio::test]
    async fn required_attestation_refuses_unbound_tokens() {
        let tokens = JoinTokenStore::new();
        let (token, _) = tokens.create(NODE, None).await.unwrap();
        let h = harness(tokens.with_required_attestation(true), None).await;
        let result = h.attest(attest_request(&token, "")).await;
        assert!(!result.success);
        assert!(
            result.error_message.contains("requires attested joins"),
            "{}",
            result.error_message
        );
        assert_eq!(h.denials().await, 1);
        // Not consumed: it still names its node.
        let refused = h
            .service
            .challenge(Request::new(challenge_request(&token)))
            .await
            .unwrap_err();
        assert!(refused.message().contains("requires attested joins"));
    }

    #[test]
    fn secrets_compare_by_value_and_length() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(!same_secret(b"abc", b"abd"));
        assert!(!same_secret(b"abc", b"ab"));
    }
}
