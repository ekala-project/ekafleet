//! Certificate revocation lists (CRLs) for fleet SVIDs.
//!
//! Every intermediate CA signs a CRL of the revoked SVID serials (recorded
//! in Raft). Servers keep the CRLs of every intermediate in the replicated
//! state and agents receive them over the control stream; each side loads
//! them into a [`CrlSet`], which every rustls verifier that checks fleet
//! SVIDs consults on each handshake:
//!
//! - [`CrlClientVerifier`] wraps rustls's `WebPkiClientVerifier` built
//!   `with_crls`, rebuilt whenever the set changes;
//! - [`verify_chain`] validates a server certificate (or any SVID) against
//!   the fleet CA and the set with `rustls-webpki`, for the verifiers that
//!   check SPIFFE IDs rather than DNS names.
//!
//! Revocation is checked for end-entity certificates only (intermediates
//! are never revoked, they rotate), and a certificate whose issuer has no
//! CRL in the set is accepted: a new server's intermediate has not signed
//! one yet, and a verifier that demanded one could never let that server
//! (or a node joining through it) in. Expired CRLs are still enforced
//! rather than ignored: only the server holding an intermediate's key can
//! re-sign its CRL, so a server that is down would otherwise take every
//! SVID it issued offline with it — or, worse, un-revoke them.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};

/// Lifetime of a signed CRL (`nextUpdate - thisUpdate`).
pub const CRL_VALIDITY: Duration = Duration::from_secs(2 * 3600);

/// How often each server re-signs its CRLs even when nothing changed, so
/// a current CRL is always well within [`CRL_VALIDITY`].
pub const CRL_RESIGN_INTERVAL: Duration = Duration::from_secs(3600);

/// A revoked SVID serial, as signed into a CRL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedSerial {
    /// Hex of the certificate's DER serial number content bytes.
    pub serial: String,
    /// Unix seconds.
    pub revoked_at: u64,
}

/// A CRL signed by one intermediate CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCrl {
    /// DER of the intermediate certificate that signed it.
    pub issuer_cert_der: Vec<u8>,
    /// When that intermediate expires (Unix seconds); its CRL is useless
    /// afterwards, as is every certificate it issued.
    pub issuer_not_after: u64,
    pub crl_der: Vec<u8>,
    /// Monotonic per issuer.
    pub crl_number: u64,
    pub this_update: u64,
    pub next_update: u64,
}

/// A CRL and the certificate of the intermediate that signed it, as kept
/// in files (the agent's copy, the ingress proxy's routes): base64 DER.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StoredCrl {
    #[serde(with = "base64_der")]
    pub crl: Vec<u8>,
    #[serde(with = "base64_der")]
    pub issuer: Vec<u8>,
}

impl StoredCrl {
    pub fn from_lists(lists: &[(Vec<u8>, Vec<u8>)]) -> Vec<Self> {
        lists
            .iter()
            .map(|(crl, issuer)| Self {
                crl: crl.clone(),
                issuer: issuer.clone(),
            })
            .collect()
    }

    pub fn to_lists(stored: &[Self]) -> Vec<(Vec<u8>, Vec<u8>)> {
        stored
            .iter()
            .map(|s| (s.crl.clone(), s.issuer.clone()))
            .collect()
    }
}

mod base64_der {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CrlError {
    #[error("unparsable: {0}")]
    Parse(String),
    #[error("issuer does not chain to the fleet CA: {0}")]
    Untrusted(String),
    #[error("bad CRL signature: {0}")]
    Signature(String),
}

/// The certificates in `pem` (the fleet roots CRL issuers chain to).
pub fn root_ders(pem: &str) -> Vec<CertificateDer<'static>> {
    crate::ca::pki::pem_certs(&mut pem.as_bytes())
        .filter_map(Result::ok)
        .collect()
}

/// Hex of `cert_der`'s serial number (the DER INTEGER content bytes).
pub fn serial_hex(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    Some(hex(cert.raw_serial()))
}

/// A stable key for an intermediate: hex SHA-256 of its certificate.
pub fn issuer_key(issuer_cert_der: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, issuer_cert_der).as_ref())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// What [`check_crl`] learned from a CRL it accepted.
#[derive(Debug, Clone)]
pub struct CheckedCrl {
    /// Raw DER of the issuer's subject name (= the CRL's issuer).
    issuer_subject: Vec<u8>,
    /// Raw serials it revokes.
    revoked: HashSet<Vec<u8>>,
    pub this_update: u64,
    pub next_update: Option<u64>,
    pub crl_number: u64,
    pub issuer_not_after: u64,
}

impl CheckedCrl {
    /// How many serials it revokes.
    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }
}

impl SignedCrl {
    /// The CRL `crl_der` signed by `issuer_cert_der`, checked against
    /// `roots` with [`check_crl`] (e.g. one another server sent).
    pub fn verified(
        crl_der: Vec<u8>,
        issuer_cert_der: Vec<u8>,
        roots: &[CertificateDer<'_>],
    ) -> Result<Self, CrlError> {
        let checked = check_crl(&crl_der, &issuer_cert_der, roots)?;
        Ok(Self {
            issuer_cert_der,
            issuer_not_after: checked.issuer_not_after,
            crl_der,
            crl_number: checked.crl_number,
            this_update: checked.this_update,
            next_update: checked.next_update.unwrap_or(checked.this_update),
        })
    }
}

/// Check that `issuer_cert_der` is a CA certificate signed by one of
/// `roots` and that it signed `crl_der`.
pub fn check_crl(
    crl_der: &[u8],
    issuer_cert_der: &[u8],
    roots: &[CertificateDer<'_>],
) -> Result<CheckedCrl, CrlError> {
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_cert_der)
        .map_err(|e| CrlError::Parse(format!("issuer certificate: {e}")))?;
    if !issuer.is_ca() {
        return Err(CrlError::Untrusted("the issuer is not a CA".into()));
    }
    let chained = roots.iter().any(|root| {
        x509_parser::parse_x509_certificate(root.as_ref()).is_ok_and(|(_, root)| {
            root.subject().as_raw() == issuer.issuer().as_raw()
                && issuer.verify_signature(Some(root.public_key())).is_ok()
        })
    });
    if !chained {
        return Err(CrlError::Untrusted("no fleet root signed it".into()));
    }
    let (_, crl) =
        x509_parser::parse_x509_crl(crl_der).map_err(|e| CrlError::Parse(format!("CRL: {e}")))?;
    if crl.issuer().as_raw() != issuer.subject().as_raw() {
        return Err(CrlError::Signature(
            "the CRL names another issuer than the certificate given".into(),
        ));
    }
    crl.verify_signature(issuer.public_key())
        .map_err(|e| CrlError::Signature(e.to_string()))?;
    let crl_number = crl
        .crl_number()
        .and_then(|n| u64::try_from(n.clone()).ok())
        .unwrap_or(0);
    Ok(CheckedCrl {
        issuer_subject: issuer.subject().as_raw().to_vec(),
        revoked: crl
            .iter_revoked_certificates()
            .map(|r| r.raw_serial().to_vec())
            .collect(),
        this_update: crl.last_update().timestamp().max(0) as u64,
        next_update: crl.next_update().map(|t| t.timestamp().max(0) as u64),
        crl_number,
        issuer_not_after: issuer.validity().not_after.timestamp().max(0) as u64,
    })
}

/// One CRL of a [`CrlSet`], checked when it was added.
struct CrlEntry {
    crl_der: CertificateRevocationListDer<'static>,
    issuer_cert_der: CertificateDer<'static>,
    parsed: webpki::CertRevocationList<'static>,
    checked: CheckedCrl,
}

/// The CRLs a [`CrlSet`] holds at one moment.
#[derive(Default)]
pub struct CrlSnapshot {
    /// Increases with every change of the set.
    pub generation: u64,
    entries: Vec<CrlEntry>,
}

impl std::fmt::Debug for CrlSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrlSnapshot")
            .field("generation", &self.generation)
            .field("crls", &self.entries.len())
            .finish()
    }
}

impl CrlSnapshot {
    /// The CRLs, as DER.
    pub fn crl_ders(&self) -> Vec<CertificateRevocationListDer<'static>> {
        self.entries.iter().map(|e| e.crl_der.clone()).collect()
    }

    /// Each CRL with the certificate of the intermediate that signed it.
    pub fn lists(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.entries
            .iter()
            .map(|e| (e.crl_der.to_vec(), e.issuer_cert_der.to_vec()))
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a CRL of the set revokes `cert_der` (same issuer, listed
    /// serial). Does not verify the certificate itself.
    pub fn revokes(&self, cert_der: &[u8]) -> bool {
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(cert_der) else {
            return false;
        };
        self.entries.iter().any(|e| {
            e.checked.issuer_subject == cert.issuer().as_raw()
                && e.checked.revoked.contains(cert.raw_serial())
        })
    }

    /// The oldest `nextUpdate` that has passed at `now`, if any (a CRL its
    /// server has not re-signed in time).
    pub fn stale_since(&self, now: u64) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|e| e.checked.next_update)
            .filter(|next| *next < now)
            .min()
    }
}

/// The CRLs a process enforces, shared by its verifiers. Cheap to clone.
#[derive(Clone, Default)]
pub struct CrlSet {
    inner: Arc<std::sync::RwLock<Arc<CrlSnapshot>>>,
}

impl std::fmt::Debug for CrlSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.snapshot().fmt(f)
    }
}

impl CrlSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current CRLs.
    pub fn snapshot(&self) -> Arc<CrlSnapshot> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn generation(&self) -> u64 {
        self.snapshot().generation
    }

    /// Whether a CRL of the set revokes `cert_der`.
    pub fn revokes(&self, cert_der: &[u8]) -> bool {
        self.snapshot().revokes(cert_der)
    }

    /// Replace the set with `lists` (CRL DER, issuer certificate DER),
    /// each checked against `roots` with [`check_crl`]. A list that fails
    /// the check is left out (and logged); of several lists from the same
    /// issuer the newest is kept. Returns whether the set changed.
    pub fn replace(&self, lists: &[(Vec<u8>, Vec<u8>)], roots: &[CertificateDer<'_>]) -> bool {
        let mut entries: Vec<CrlEntry> = Vec::new();
        for (crl_der, issuer_der) in lists {
            let checked = match check_crl(crl_der, issuer_der, roots) {
                Ok(checked) => checked,
                Err(e) => {
                    tracing::warn!(error = %e, "Ignoring a CRL that does not verify");
                    continue;
                }
            };
            let parsed = match webpki::OwnedCertRevocationList::from_der(crl_der) {
                Ok(parsed) => webpki::CertRevocationList::from(parsed),
                Err(e) => {
                    tracing::warn!(error = ?e, "Ignoring a CRL webpki cannot parse");
                    continue;
                }
            };
            let entry = CrlEntry {
                crl_der: CertificateRevocationListDer::from(crl_der.clone()),
                issuer_cert_der: CertificateDer::from(issuer_der.clone()),
                parsed,
                checked,
            };
            // webpki uses the first CRL whose issuer name matches; keep
            // one per issuer.
            match entries
                .iter_mut()
                .find(|e| e.checked.issuer_subject == entry.checked.issuer_subject)
            {
                Some(existing) => {
                    if (entry.checked.this_update, entry.checked.crl_number)
                        > (existing.checked.this_update, existing.checked.crl_number)
                    {
                        *existing = entry;
                    }
                }
                None => entries.push(entry),
            }
        }
        let mut current = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let same = current.entries.len() == entries.len()
            && current
                .entries
                .iter()
                .zip(&entries)
                .all(|(a, b)| a.crl_der == b.crl_der);
        if same {
            return false;
        }
        *current = Arc::new(CrlSnapshot {
            generation: current.generation + 1,
            entries,
        });
        true
    }
}

fn webpki_error(e: webpki::Error) -> rustls::Error {
    use rustls::CertificateError as C;
    let error = match e {
        webpki::Error::CertRevoked => C::Revoked,
        webpki::Error::CertExpired { .. } => C::Expired,
        webpki::Error::CertNotValidYet { .. } => C::NotValidYet,
        webpki::Error::UnknownIssuer => C::UnknownIssuer,
        webpki::Error::InvalidSignatureForPublicKey
        | webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => C::BadSignature,
        webpki::Error::CertNotValidForName(_) => C::NotValidForName,
        webpki::Error::RequiredEkuNotFoundContext(_) => C::InvalidPurpose,
        webpki::Error::BadDer | webpki::Error::BadDerTime => C::BadEncoding,
        other => C::Other(rustls::OtherError(Arc::new(WebpkiError(other)))),
    };
    rustls::Error::InvalidCertificate(error)
}

#[derive(Debug)]
struct WebpkiError(webpki::Error);

impl std::fmt::Display for WebpkiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::error::Error for WebpkiError {}

/// Which extended key usage a chain is verified for.
#[derive(Debug, Clone, Copy)]
pub enum Usage {
    Server,
    Client,
}

/// Verify that `end_entity` chains through `intermediates` to `roots`, is
/// valid at `now` for `usage`, and is not revoked by `crls`. Name and
/// SPIFFE ID checks are the caller's.
pub fn verify_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    roots: &RootCertStore,
    crls: Option<&CrlSnapshot>,
    now: UnixTime,
    usage: Usage,
    provider: &CryptoProvider,
) -> Result<(), rustls::Error> {
    let cert = webpki::EndEntityCert::try_from(end_entity).map_err(webpki_error)?;
    let usage = match usage {
        Usage::Server => webpki::KeyUsage::server_auth(),
        Usage::Client => webpki::KeyUsage::client_auth(),
    };
    let revocation = crls.and_then(CrlSnapshot::revocation_options_owned);
    cert.verify_for_usage(
        provider.signature_verification_algorithms.all,
        &roots.roots,
        intermediates,
        now,
        usage,
        revocation.as_ref().map(|r| r.options()),
        None,
    )
    .map(|_| ())
    .map_err(webpki_error)
}

/// Revocation options borrowing a snapshot's CRLs.
struct OwnedRevocation<'a> {
    lists: Vec<&'a webpki::CertRevocationList<'static>>,
}

impl<'a> OwnedRevocation<'a> {
    fn options(&self) -> webpki::RevocationOptions<'_> {
        webpki::RevocationOptionsBuilder::new(&self.lists)
            .expect("lists are never empty")
            .with_depth(webpki::RevocationCheckDepth::EndEntity)
            .with_status_policy(webpki::UnknownStatusPolicy::Allow)
            .with_expiration_policy(webpki::ExpirationPolicy::Ignore)
            .build()
    }
}

impl CrlSnapshot {
    fn revocation_options_owned(&self) -> Option<OwnedRevocation<'_>> {
        (!self.entries.is_empty()).then(|| OwnedRevocation {
            lists: self.entries.iter().map(|e| &e.parsed).collect(),
        })
    }
}

/// A client certificate verifier anchored at the fleet CA that enforces
/// a [`CrlSet`], rebuilding rustls's `WebPkiClientVerifier` whenever the
/// set changes.
pub struct CrlClientVerifier {
    roots: Arc<RootCertStore>,
    crls: CrlSet,
    mandatory: bool,
    provider: Arc<CryptoProvider>,
    hints: Vec<DistinguishedName>,
    current: std::sync::RwLock<(u64, Arc<dyn ClientCertVerifier>)>,
}

impl std::fmt::Debug for CrlClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrlClientVerifier")
            .field("crls", &self.crls)
            .field("mandatory", &self.mandatory)
            .finish()
    }
}

impl CrlClientVerifier {
    /// Verify client certificates chaining to `roots` against `crls`.
    /// Unless `mandatory`, clients may also connect without one.
    pub fn new(
        roots: Arc<RootCertStore>,
        crls: CrlSet,
        mandatory: bool,
    ) -> Result<Arc<Self>, rustls::server::VerifierBuilderError> {
        let provider = crate::tls::provider();
        let snapshot = crls.snapshot();
        let inner = Self::build(&roots, &snapshot, mandatory, &provider)?;
        Ok(Arc::new(Self {
            hints: roots.subjects(),
            roots,
            crls,
            mandatory,
            provider,
            current: std::sync::RwLock::new((snapshot.generation, inner)),
        }))
    }

    fn build(
        roots: &Arc<RootCertStore>,
        crls: &CrlSnapshot,
        mandatory: bool,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>, rustls::server::VerifierBuilderError> {
        let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots.clone(),
            provider.clone(),
        );
        if !crls.is_empty() {
            builder = builder
                .with_crls(crls.crl_ders())
                .only_check_end_entity_revocation()
                .allow_unknown_revocation_status();
        }
        if !mandatory {
            builder = builder.allow_unauthenticated();
        }
        builder.build()
    }

    /// The verifier for the current CRLs.
    fn verifier(&self) -> Result<Arc<dyn ClientCertVerifier>, rustls::Error> {
        let snapshot = self.crls.snapshot();
        {
            let current = self.current.read().unwrap_or_else(|e| e.into_inner());
            if current.0 == snapshot.generation {
                return Ok(current.1.clone());
            }
        }
        let rebuilt = Self::build(&self.roots, &snapshot, self.mandatory, &self.provider)
            .map_err(|e| rustls::Error::General(format!("client verifier: {e}")))?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) =
            (snapshot.generation, rebuilt.clone());
        Ok(rebuilt)
    }
}

impl ClientCertVerifier for CrlClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verifier()?
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What a [`CrlServerVerifier`] checks beyond the chain and the CRLs.
pub enum ServerCheck {
    /// The name the client connects to (DNS SAN), like rustls's default.
    Name,
    /// The fixed DNS name, whatever the client connects to (server SVIDs
    /// carry `ekafleet`, while clients often dial an IP).
    FixedName(ServerName<'static>),
    /// Exactly this SPIFFE ID (URI SAN).
    SpiffeId(String),
    /// A caller-supplied predicate on the leaf certificate.
    Custom(Box<dyn Fn(&CertificateDer<'_>) -> bool + Send + Sync>),
}

/// A server certificate verifier anchored at the fleet CA that enforces a
/// [`CrlSet`] (when given) and a [`ServerCheck`].
pub struct CrlServerVerifier {
    roots: Arc<RootCertStore>,
    crls: Option<CrlSet>,
    check: ServerCheck,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for CrlServerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrlServerVerifier")
            .field("crls", &self.crls)
            .finish()
    }
}

impl CrlServerVerifier {
    pub fn new(roots: Arc<RootCertStore>, crls: Option<CrlSet>, check: ServerCheck) -> Self {
        Self {
            roots,
            crls,
            check,
            provider: crate::tls::provider(),
        }
    }
}

fn not_valid_for_name() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
}

impl ServerCertVerifier for CrlServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let snapshot = self.crls.as_ref().map(CrlSet::snapshot);
        verify_chain(
            end_entity,
            intermediates,
            &self.roots,
            snapshot.as_deref(),
            now,
            Usage::Server,
            &self.provider,
        )?;
        let name_matches = |name: &ServerName<'_>| {
            webpki::EndEntityCert::try_from(end_entity)
                .and_then(|cert| cert.verify_is_valid_for_subject_name(name))
                .is_ok()
        };
        let ok = match &self.check {
            ServerCheck::Name => name_matches(server_name),
            ServerCheck::FixedName(name) => name_matches(name),
            ServerCheck::SpiffeId(expected) => {
                crate::proxy::mtls::SpiffeAuthorizer::extract_spiffe_id_from_der(
                    end_entity.as_ref(),
                )
                .as_deref()
                    == Some(expected.as_str())
            }
            ServerCheck::Custom(check) => check(end_entity),
        };
        if ok {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(not_valid_for_name())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
#[path = "crl_tests.rs"]
mod tests;
