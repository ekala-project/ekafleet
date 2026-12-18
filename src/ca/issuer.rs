use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use super::root::CaError;
use super::{CaSigner, SvidSubject};

/// Which services each node is currently assigned (node name → service
/// names). Shared between the scheduler side, which publishes each node's full
/// assignment whenever it pushes desired state, and [`CertIssuer`], which only
/// signs service SVIDs for assigned services.
#[derive(Clone, Default)]
pub struct ServiceAssignments {
    inner: Arc<RwLock<HashMap<String, Vec<String>>>>,
}

impl ServiceAssignments {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the full set of services assigned to a node.
    pub async fn set(&self, node_id: &str, services: Vec<String>) {
        self.inner
            .write()
            .await
            .insert(node_id.to_string(), services);
    }

    /// Forget all assignments for a node.
    pub async fn remove(&self, node_id: &str) {
        self.inner.write().await.remove(node_id);
    }

    /// Whether `service_name` is currently assigned to `node_id`.
    pub async fn is_assigned(&self, node_id: &str, service_name: &str) -> bool {
        self.inner
            .read()
            .await
            .get(node_id)
            .is_some_and(|services| services.iter().any(|s| s == service_name))
    }
}

/// The record of issued X.509-SVIDs (the replicated state): each SVID is
/// recorded before it is handed out, so it can be revoked, and a revoked
/// node is issued none.
#[tonic::async_trait]
pub trait SvidLedger: Send + Sync + 'static {
    /// Whether `node` is revoked (and has not re-joined since).
    fn node_revoked(&self, node: &str) -> bool;

    /// Record `cert` (PEM, leaf first), issued for `spiffe_path` to or
    /// through `node`. `rejoin` is the digest of the join token a node SVID
    /// was issued against. Returns whether the SVID is valid: `false` when
    /// it was recorded as revoked (its node is revoked).
    async fn record(
        &self,
        cert: &[u8],
        spiffe_path: &str,
        node: &str,
        rejoin: Option<String>,
    ) -> Result<bool, String>;
}

/// Sign `csr_der` for `subject`, issued to or through `node`, and record
/// it in `ledger` before returning it. Fails closed: a revoked node, an
/// SVID born revoked, or one that could not be recorded is not returned.
pub async fn sign_recorded(
    ca: &dyn CaSigner,
    ledger: Option<&dyn SvidLedger>,
    csr_der: &[u8],
    subject: &SvidSubject,
    node: &str,
    rejoin: Option<String>,
) -> Result<(Vec<u8>, Vec<u8>, u64), CaError> {
    let revoked = || {
        CaError::Revoked(format!(
            "node '{node}' is revoked; it must re-join with a new join token"
        ))
    };
    // A re-join is decided by the ledger, against the join token.
    if rejoin.is_none() && ledger.is_some_and(|l| l.node_revoked(node)) {
        return Err(revoked());
    }
    let issued = ca.sign_csr(csr_der, subject, None).await?;
    if let Some(ledger) = ledger {
        match ledger
            .record(&issued.0, &subject.spiffe_path(), node, rejoin)
            .await
        {
            Ok(true) => {}
            Ok(false) => return Err(revoked()),
            Err(e) => return Err(CaError::Unrecorded(e)),
        }
    }
    Ok(issued)
}

/// Certificate issuance service.
/// Validates CSRs, checks service assignment, and delegates to a `CaSigner`
/// implementation for signing.
#[derive(Clone)]
pub struct CertIssuer {
    ca: Arc<dyn CaSigner>,
    assignments: ServiceAssignments,
    /// Where issued SVIDs are recorded; without one (tests) none are.
    ledger: Option<Arc<dyn SvidLedger>>,
    /// Per-node bound on JWT-SVID signing. The agent caches a token per
    /// audience set, so only a workload asking for ever new audiences
    /// reaches it.
    jwt_limits: crate::proxy::ratelimit::RateLimiter,
}

/// JWT-SVIDs a node may have signed at once, then per second.
const JWT_SVID_BURST: u32 = 100;
const JWT_SVID_PER_SECOND: f64 = 10.0;

impl CertIssuer {
    pub fn new(ca: Arc<dyn CaSigner>) -> Self {
        Self::with_assignments(ca, ServiceAssignments::new())
    }

    /// Create an issuer that authorizes requests against a shared
    /// assignment table (normally `FleetState::service_assignments`).
    pub fn with_assignments(ca: Arc<dyn CaSigner>, assignments: ServiceAssignments) -> Self {
        Self {
            ca,
            assignments,
            ledger: None,
            jwt_limits: crate::proxy::ratelimit::RateLimiter::new(
                crate::proxy::ratelimit::RateLimitConfig {
                    requests_per_second: JWT_SVID_PER_SECOND,
                    burst: JWT_SVID_BURST,
                },
            ),
        }
    }

    /// Record every X.509-SVID in `ledger` before handing it out, and
    /// refuse revoked nodes.
    pub fn with_ledger(mut self, ledger: Arc<dyn SvidLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Refuse a revoked node anything.
    fn check_not_revoked(&self, node_id: &str) -> Result<(), CaError> {
        if self
            .ledger
            .as_ref()
            .is_some_and(|l| l.node_revoked(node_id))
        {
            tracing::warn!(node_id = %node_id, "SVID request from a revoked node refused");
            return Err(CaError::Revoked(format!(
                "node '{node_id}' is revoked; it must re-join with a new join token"
            )));
        }
        Ok(())
    }

    /// Replace the full set of services assigned to a node. Only assigned
    /// services may obtain SVIDs through [`Self::process_request`].
    pub async fn update_assignments(&self, node_id: &str, services: Vec<String>) {
        self.assignments.set(node_id, services).await;
    }

    /// Forget all assignments for a node (e.g. when it leaves the fleet).
    pub async fn remove_node(&self, node_id: &str) {
        self.assignments.remove(node_id).await;
    }

    /// Whether `service_name` is currently assigned to `node_id`.
    pub async fn is_assigned(&self, node_id: &str, service_name: &str) -> bool {
        self.assignments.is_assigned(node_id, service_name).await
    }

    /// Process a certificate request from an agent.
    ///
    /// `node_id` must be the *authenticated* identity of the requesting
    /// agent (taken from its control stream), never a value the agent put in
    /// the request. The request is honoured only when `service_name` is
    /// currently assigned to that node, and only as a proper PKCS#10 CSR: the
    /// CA never generates workload private keys.
    pub async fn process_request(
        &self,
        node_id: &str,
        service_name: &str,
        csr_der: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, u64), CaError> {
        tracing::info!(
            node_id = %node_id,
            service = %service_name,
            csr_len = csr_der.len(),
            "Processing certificate request"
        );

        if csr_der.is_empty() {
            return Err(CaError::InvalidCsr("empty CSR".into()));
        }
        let subject = SvidSubject::Service(service_name.to_string());
        subject.validate()?;
        self.check_not_revoked(node_id)?;

        if !self.is_assigned(node_id, service_name).await {
            tracing::warn!(
                node_id = %node_id,
                service = %service_name,
                "Certificate request denied: service not assigned to node"
            );
            return Err(CaError::AttestationFailed(format!(
                "service '{service_name}' is not assigned to node '{node_id}'"
            )));
        }

        sign_recorded(
            self.ca.as_ref(),
            self.ledger.as_deref(),
            csr_der,
            &subject,
            node_id,
            None,
        )
        .await
    }

    /// Renew the node SVID of the authenticated node `node_id` from its CSR.
    /// The caller must have authenticated the stream with that node's
    /// current SVID; a bearer token is never enough to mint an agent identity.
    pub async fn issue_node_svid(
        &self,
        node_id: &str,
        csr_der: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, u64), CaError> {
        if csr_der.is_empty() {
            return Err(CaError::InvalidCsr("empty CSR".into()));
        }
        let subject = SvidSubject::Agent(node_id.to_string());
        subject.validate()?;
        self.check_not_revoked(node_id)?;
        sign_recorded(
            self.ca.as_ref(),
            self.ledger.as_deref(),
            csr_der,
            &subject,
            node_id,
            None,
        )
        .await
    }

    /// Issue a JWT-SVID for `service_name` on behalf of the authenticated
    /// node `node_id`, under the same rule as X.509-SVIDs: only for a
    /// service currently assigned to that node.
    pub async fn issue_jwt_svid(
        &self,
        node_id: &str,
        service_name: &str,
        audience: &[String],
    ) -> Result<(String, u64), CaError> {
        let subject = SvidSubject::Service(service_name.to_string());
        subject.validate()?;
        super::validate_jwt_audience(audience)?;
        self.check_not_revoked(node_id)?;
        if !self.is_assigned(node_id, service_name).await {
            tracing::warn!(
                node_id = %node_id,
                service = %service_name,
                "JWT-SVID request denied: service not assigned to node"
            );
            return Err(CaError::AttestationFailed(format!(
                "service '{service_name}' is not assigned to node '{node_id}'"
            )));
        }
        if !self.jwt_limits.allow(node_id).await {
            return Err(CaError::RateLimited(format!(
                "node '{node_id}' asked for more than {JWT_SVID_BURST} JWT-SVIDs at once \
                 ({JWT_SVID_PER_SECOND}/s after that); retry later"
            )));
        }
        tracing::info!(node_id = %node_id, service = %service_name, ?audience, "Issuing JWT-SVID");
        self.ca.sign_jwt_svid(&subject, audience).await
    }

    /// The trust domain's JWT bundle (JWKS).
    pub async fn jwt_bundle(&self) -> Result<String, CaError> {
        self.ca.jwt_bundle().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::root::RootCa;
    use crate::ca::signer::DirectCaSigner;

    async fn test_issuer() -> CertIssuer {
        let ca = RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let (jwt, _) = crate::ca::jwt::JwtSigner::generate().unwrap();
        CertIssuer::new(Arc::new(DirectCaSigner::new(ca, jwt)))
    }

    fn csr(service: &str) -> Vec<u8> {
        crate::ca::csr::generate_service_csr("test.internal", service)
            .unwrap()
            .csr_der
    }

    fn cert_spiffe_id(cert_pem: &[u8]) -> Option<String> {
        crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_pem(
            std::str::from_utf8(cert_pem).unwrap(),
        )
    }

    #[tokio::test]
    async fn authorized_node_gets_certificate() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["my-service".to_string()])
            .await;

        let (cert, _chain, _expires) = issuer
            .process_request("node-1", "my-service", &csr("my-service"))
            .await
            .unwrap();

        let cert_str = String::from_utf8(cert.clone()).unwrap();
        assert!(cert_str.contains("BEGIN CERTIFICATE"));
        assert!(
            !cert_str.contains("PRIVATE KEY"),
            "cert from CSR signing must not contain private key"
        );
        assert_eq!(
            cert_spiffe_id(&cert).as_deref(),
            Some("spiffe://test.internal/service/my-service")
        );
    }

    #[tokio::test]
    async fn unauthorized_node_denied() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["allowed-service".to_string()])
            .await;

        let result = issuer
            .process_request("node-1", "other-service", &csr("other-service"))
            .await;

        assert!(matches!(result, Err(CaError::AttestationFailed(_))));
    }

    #[tokio::test]
    async fn service_assigned_elsewhere_denied() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["db".to_string()])
            .await;
        issuer
            .update_assignments("node-2", vec!["web".to_string()])
            .await;

        let result = issuer.process_request("node-2", "db", &csr("db")).await;
        assert!(matches!(result, Err(CaError::AttestationFailed(_))));
    }

    #[tokio::test]
    async fn unknown_node_denied() {
        let issuer = test_issuer().await;
        // No assignments registered for node-99

        let result = issuer
            .process_request("node-99", "any-service", &csr("any-service"))
            .await;

        assert!(matches!(result, Err(CaError::AttestationFailed(_))));
    }

    #[tokio::test]
    async fn empty_csr_rejected() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["svc".to_string()])
            .await;

        let result = issuer.process_request("node-1", "svc", b"").await;

        assert!(matches!(result, Err(CaError::InvalidCsr(_))));
    }

    #[tokio::test]
    async fn non_der_csr_rejected_without_server_keygen() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["legacy-svc".to_string()])
            .await;

        // The removed legacy path used to mint a server-generated keypair
        // for any non-DER "CSR" such as [0x01].
        let result = issuer
            .process_request("node-1", "legacy-svc", &[0x01])
            .await;
        assert!(matches!(result, Err(CaError::InvalidCsr(_))));
    }

    #[tokio::test]
    async fn invalid_service_name_rejected() {
        let issuer = test_issuer().await;

        for name in [
            "",
            "svc;drop table",
            "../server/x",
            "-svc",
            &"a".repeat(254),
        ] {
            issuer
                .update_assignments("node-1", vec![name.to_string()])
                .await;
            let result = issuer.process_request("node-1", name, &csr("x")).await;
            assert!(
                matches!(result, Err(CaError::InvalidCsr(_))),
                "name {name:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn valid_service_name_formats_accepted() {
        let issuer = test_issuer().await;
        let valid_names = vec!["my-service", "my_service", "my.service.v2", "svc123", "a"];

        for name in valid_names {
            issuer
                .update_assignments("node-1", vec![name.to_string()])
                .await;
            let result = issuer.process_request("node-1", name, &csr(name)).await;
            assert!(result.is_ok(), "valid name '{name}' should be accepted");
        }
    }

    #[tokio::test]
    async fn assignment_update_replaces_previous() {
        let issuer = test_issuer().await;

        issuer
            .update_assignments("node-1", vec!["svc-a".to_string()])
            .await;
        // Replace with svc-b only
        issuer
            .update_assignments("node-1", vec!["svc-b".to_string()])
            .await;

        let result = issuer
            .process_request("node-1", "svc-a", &csr("svc-a"))
            .await;
        assert!(
            matches!(result, Err(CaError::AttestationFailed(_))),
            "old assignment should no longer be valid"
        );

        let result = issuer
            .process_request("node-1", "svc-b", &csr("svc-b"))
            .await;
        assert!(result.is_ok(), "new assignment should be valid");

        issuer.remove_node("node-1").await;
        let result = issuer
            .process_request("node-1", "svc-b", &csr("svc-b"))
            .await;
        assert!(matches!(result, Err(CaError::AttestationFailed(_))));
    }

    #[tokio::test]
    async fn csr_requesting_other_identity_gets_assigned_identity() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["web".to_string()])
            .await;

        // A CSR whose SAN claims a server identity must still yield a cert
        // for the assigned service only.
        let forged = crate::ca::csr::generate_node_csr(Some("test.internal"), "x").unwrap();
        let (cert, _, _) = issuer
            .process_request("node-1", "web", &forged.csr_der)
            .await
            .unwrap();
        assert_eq!(
            cert_spiffe_id(&cert).as_deref(),
            Some("spiffe://test.internal/service/web")
        );
    }

    #[tokio::test]
    async fn jwt_svid_only_for_assigned_service() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["web".into()])
            .await;
        let aud = vec!["db".to_string()];

        let (token, exp) = issuer.issue_jwt_svid("node-1", "web", &aud).await.unwrap();
        let bundle = issuer.jwt_bundle().await.unwrap();
        let v = crate::ca::jwt::verify_jwt_svid(&token, &bundle, "test.internal", "db").unwrap();
        assert_eq!(v.spiffe_id, "spiffe://test.internal/service/web");
        assert_eq!(v.claims["exp"].as_u64(), Some(exp));

        assert!(matches!(
            issuer.issue_jwt_svid("node-2", "web", &aud).await,
            Err(CaError::AttestationFailed(_))
        ));
        assert!(matches!(
            issuer.issue_jwt_svid("node-1", "api", &aud).await,
            Err(CaError::AttestationFailed(_))
        ));
    }

    #[tokio::test]
    async fn jwt_svid_audience_is_validated() {
        let issuer = test_issuer().await;
        issuer
            .update_assignments("node-1", vec!["web".into()])
            .await;
        for bad in [
            vec![],
            vec![String::new()],
            vec!["has space".into()],
            vec!["a".into(); 9],
        ] {
            assert!(
                matches!(
                    issuer.issue_jwt_svid("node-1", "web", &bad).await,
                    Err(CaError::InvalidCsr(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn jwt_svids_are_rate_limited_per_node() {
        let issuer = test_issuer().await;
        for node in ["node-1", "node-2"] {
            issuer.update_assignments(node, vec!["web".into()]).await;
        }
        for i in 0..JWT_SVID_BURST {
            issuer
                .issue_jwt_svid("node-1", "web", &[format!("aud-{i}")])
                .await
                .unwrap();
        }
        let refused = issuer
            .issue_jwt_svid("node-1", "web", &["one-more".into()])
            .await;
        assert!(
            matches!(refused, Err(CaError::RateLimited(_))),
            "{refused:?}"
        );
        // Another node has its own allowance.
        issuer
            .issue_jwt_svid("node-2", "web", &["db".into()])
            .await
            .unwrap();
        // The allowance refills.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        issuer
            .issue_jwt_svid("node-1", "web", &["later".into()])
            .await
            .unwrap();
    }

    fn leaf_der(pem: &[u8]) -> Vec<u8> {
        crate::ca::pki::pem_certs(&mut &pem[..])
            .next()
            .unwrap()
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn issued_svids_are_recorded_and_revoked_nodes_refused() {
        let sm = crate::raft::state::FleetStateMachine::new();
        let issuer = test_issuer().await.with_ledger(Arc::new(sm.clone()));
        issuer
            .update_assignments("node-1", vec!["web".to_string()])
            .await;
        let (web, _, _) = issuer
            .process_request("node-1", "web", &csr("web"))
            .await
            .unwrap();
        let node_csr = crate::ca::csr::generate_node_csr(None, "node-1").unwrap();
        let (node, _, _) = issuer
            .issue_node_svid("node-1", &node_csr.csr_der)
            .await
            .unwrap();
        let issued = sm.issued_svids_of("node-1").await;
        assert_eq!(issued.len(), 2);
        assert!(issued.values().any(|r| r.spiffe_path == "service/web"));
        assert!(issued.values().any(|r| r.spiffe_path == "agent/node-1"));

        assert_eq!(sm.revoke_node("node-1", "test", "admin").await.unwrap(), 2);
        let revocations = sm.revocations();
        assert!(revocations.revokes_cert(&leaf_der(&web)));
        assert!(revocations.revokes_cert(&leaf_der(&node)));

        // Nothing more for the revoked node: X.509 or JWT.
        assert!(matches!(
            issuer.process_request("node-1", "web", &csr("web")).await,
            Err(CaError::Revoked(_))
        ));
        assert!(matches!(
            issuer.issue_node_svid("node-1", &node_csr.csr_der).await,
            Err(CaError::Revoked(_))
        ));
        assert!(matches!(
            issuer
                .issue_jwt_svid("node-1", "web", &["aud".to_string()])
                .await,
            Err(CaError::Revoked(_))
        ));
        // Other nodes are unaffected.
        issuer
            .update_assignments("node-2", vec!["web".to_string()])
            .await;
        issuer
            .process_request("node-2", "web", &csr("web"))
            .await
            .unwrap();
    }

    /// A ledger whose `record` answers `outcome` (the node is not revoked
    /// when asked up front: it is revoked meanwhile).
    struct Ledger {
        outcome: Result<bool, String>,
    }

    #[tonic::async_trait]
    impl SvidLedger for Ledger {
        fn node_revoked(&self, _: &str) -> bool {
            false
        }
        async fn record(
            &self,
            _: &[u8],
            _: &str,
            _: &str,
            _: Option<String>,
        ) -> Result<bool, String> {
            self.outcome.clone()
        }
    }

    #[tokio::test]
    async fn svids_born_revoked_or_unrecorded_are_not_handed_out() {
        let ca = RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let (jwt, _) = crate::ca::jwt::JwtSigner::generate().unwrap();
        let ca = DirectCaSigner::new(ca, jwt);
        let subject = SvidSubject::Agent("node-1".into());
        let node_csr = crate::ca::csr::generate_node_csr(None, "node-1").unwrap();
        let sign = |outcome: Result<bool, String>| {
            let (ca, subject, csr) = (&ca, &subject, &node_csr.csr_der);
            async move {
                let ledger = Ledger { outcome };
                sign_recorded(ca, Some(&ledger), csr, subject, "node-1", None).await
            }
        };
        assert!(sign(Ok(true)).await.is_ok());
        assert!(matches!(sign(Ok(false)).await, Err(CaError::Revoked(_))));
        assert!(matches!(
            sign(Err("no leader".into())).await,
            Err(CaError::Unrecorded(_))
        ));
        // Without a ledger (tests, `ekafleet dev` embedders) nothing is
        // recorded.
        assert!(
            sign_recorded(&ca, None, &node_csr.csr_der, &subject, "node-1", None)
                .await
                .is_ok()
        );
    }
}
