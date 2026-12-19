//! ACME (RFC 8555) certificates for ingress routes with `tls.acme`.
//!
//! The Raft leader orders a certificate for every such host from the
//! fleet's `acme` directory and proves control of the name with HTTP-01:
//! a pending order's challenges are replicated in Raft and sent to every
//! node with its routes (see [`super::ingress`]), and each ingress proxy
//! answers `/.well-known/acme-challenge/<token>` for the host on its
//! plain-HTTP listener until the order is no longer pending.
//!
//! Issued certificates and their keys are `_fleet` secrets sealed under
//! the fleet key ([`crate::secrets::acme_cert_secret`]), delivered to the
//! nodes serving the host like `certSecret` ones. They are renewed two
//! thirds of the way through their validity; the current certificate is
//! served until its replacement is issued. A failed order is retried
//! with exponential backoff, and reported as an `acme.failed` event (an
//! issued certificate as `acme.issued`).
//!
//! Each step is recorded in Raft before the next is taken, so a new leader
//! resumes an order where the last one left off: the account credentials,
//! the order URL and the certificate's key (stored before the CSR is sent)
//! are all replicated.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::api::FleetKeyState;
use super::events::{EventCategory, EventLevel, EventStore};
use super::state::FleetState;
use crate::config::{AcmeConfig, FleetConfig};
use crate::raft::state::{AcmeAccount, AcmeChallenge, AcmeHost, AcmeOrder, FleetStateMachine};
use crate::secrets::store::SecretStore;
use crate::secrets::{
    ACME_ACCOUNT_SECRET, FLEET_SCOPE, acme_cert_secret, acme_key_secret, acme_next_key_secret,
};

/// How often certificates and orders are checked.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Seconds between recording a new order's challenges and asking the
/// certificate authority to validate them: routes reach the nodes every 5
/// seconds, and proxies read them every 2.
pub const PROPAGATION_SECS: u64 = 15;

/// An order not issued this long after it was placed is abandoned.
pub const ORDER_TIMEOUT_SECS: u64 = 15 * 60;

/// Wait after the first failure; doubled with each further one.
pub const BASE_BACKOFF_SECS: u64 = 60;

/// Longest wait between attempts.
pub const MAX_BACKOFF_SECS: u64 = 6 * 3600;

/// Longest request to the certificate authority.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    /// The certificate authority refused a request (an ACME problem).
    #[error("the certificate authority refused: {0}")]
    Rejected(String),
    /// The request did not get an answer (network, TLS, timeout).
    #[error("cannot reach the certificate authority: {0}")]
    Transport(String),
    #[error("ACME account credentials: {0}")]
    Credentials(String),
    #[error("certificate: {0}")]
    Certificate(String),
    #[error("cannot seal ACME secrets: {0}")]
    Seal(String),
    #[error("cannot record ACME state: {0}")]
    Raft(String),
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Delay before the next attempt after `failures` failures in a row.
pub fn backoff(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(20);
    BASE_BACKOFF_SECS
        .saturating_mul(1u64 << doublings)
        .min(MAX_BACKOFF_SECS)
}

/// Hosts of `tls.acme` routes → the routes serving them.
pub fn acme_hosts(config: &FleetConfig) -> BTreeMap<String, Vec<String>> {
    let mut hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, route) in &config.ingress {
        if route.tcp_port.is_none() && route.tls.as_ref().is_some_and(|t| t.acme) {
            hosts
                .entry(route.host.clone())
                .or_default()
                .push(name.clone());
        }
    }
    for routes in hosts.values_mut() {
        routes.sort();
    }
    hosts
}

/// The challenges every proxy answers: those of pending orders.
pub async fn pending_challenges(raft: &FleetStateMachine) -> Vec<crate::proto::AcmeChallenge> {
    let mut out: Vec<_> = raft
        .acme_hosts()
        .await
        .into_iter()
        .flat_map(|(host, state)| {
            state
                .order
                .into_iter()
                .flat_map(|order| order.challenges)
                .map(move |c| crate::proto::AcmeChallenge {
                    host: host.clone(),
                    token: c.token,
                    key_authorization: c.key_authorization,
                })
        })
        .collect();
    out.sort_by(|a, b| (&a.host, &a.token).cmp(&(&b.host, &b.token)));
    out
}

/// Status of every `tls.acme` host as of `now`.
pub async fn certificate_statuses(
    raft: &FleetStateMachine,
    now: u64,
) -> Vec<crate::proto::CertificateStatus> {
    let Some(config) = raft.current_config().await.and_then(|r| r.config().ok()) else {
        return Vec::new();
    };
    let stored = raft.acme_hosts().await;
    acme_hosts(&config)
        .into_iter()
        .map(|(host, routes)| {
            let current = stored.get(&host).cloned().unwrap_or_default();
            let has_cert = !current.directory.is_empty();
            let state = if has_cert && now >= current.not_after {
                "expired"
            } else if current.order.is_some() {
                "ordering"
            } else if has_cert {
                "valid"
            } else if current.failures > 0 {
                "failed"
            } else {
                "pending"
            };
            crate::proto::CertificateStatus {
                host,
                routes,
                state: state.to_string(),
                not_before: current.not_before,
                not_after: current.not_after,
                renew_at: current.renew_at(),
                issued_at: current.issued_at,
                directory: current.directory.clone(),
                order_started_at: current.order.as_ref().map_or(0, |o| o.started_at),
                failures: current.failures,
                last_error: current.last_error.clone().unwrap_or_default(),
                next_attempt: current.next_attempt,
            }
        })
        .collect()
}

/// `status` as JSON (REST and `ekafleet certificates --output json`):
/// unset times and errors are `null`.
pub fn status_json(status: &crate::proto::CertificateStatus) -> serde_json::Value {
    let time = |t: u64| (t != 0).then_some(t);
    let text = |s: &str| (!s.is_empty()).then(|| s.to_string());
    serde_json::json!({
        "host": status.host,
        "routes": status.routes,
        "state": status.state,
        "not_before": time(status.not_before),
        "not_after": time(status.not_after),
        "renew_at": time(status.renew_at),
        "issued_at": time(status.issued_at),
        "directory": text(&status.directory),
        "order_started_at": time(status.order_started_at),
        "failures": status.failures,
        "last_error": text(&status.last_error),
        "next_attempt": time(status.next_attempt),
    })
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where an order stands, as the certificate authority reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderStatus {
    /// Waiting for its challenges to be validated.
    Pending,
    /// Validated; waiting for the CSR.
    Ready,
    /// Issuing.
    Processing,
    /// Issued.
    Valid,
    Invalid,
}

/// An order as the certificate authority reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderView {
    pub url: String,
    pub status: OrderStatus,
    /// HTTP-01 challenges of the authorizations still pending.
    pub challenges: Vec<AcmeChallenge>,
    /// Why the order is invalid.
    pub error: Option<String>,
}

/// The certificate authority. `credentials` are those `create_account`
/// returned.
pub trait AcmeBackend: Send + Sync {
    /// Open an account; returns its credentials (including its key).
    fn create_account<'a>(
        &'a self,
        settings: &'a AcmeConfig,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, AcmeError>>;

    /// Order a certificate for `host`.
    fn new_order<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        host: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>>;

    /// The current state of the order at `url`.
    fn order<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>>;

    /// Ask the certificate authority to validate the order's pending
    /// HTTP-01 challenges.
    fn validate<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// Send the CSR (DER) of a ready order.
    fn finalize<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
        csr_der: &'a [u8],
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// The issued chain (PEM, leaf first) of a valid order; `None` while
    /// it is being issued.
    fn certificate<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, AcmeError>>;
}

/// A CSR for `host` with `key`.
pub fn csr(host: &str, key: &rcgen::KeyPair) -> Result<Vec<u8>, AcmeError> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])
        .map_err(|e| AcmeError::Certificate(format!("CSR for {host}: {e}")))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .serialize_request(key)
        .map(|csr| csr.der().to_vec())
        .map_err(|e| AcmeError::Certificate(format!("CSR for {host}: {e}")))
}

/// Check that `chain` (PEM) starts with a certificate for `host` and
/// `key`; returns its validity (Unix seconds).
pub fn check_certificate(
    host: &str,
    chain: &str,
    key: &rcgen::KeyPair,
) -> Result<(u64, u64), AcmeError> {
    use rustls_pki_types::pem::PemObject;
    use x509_parser::extensions::GeneralName;
    let invalid = |reason: String| AcmeError::Certificate(format!("issued for {host}: {reason}"));
    let certs: Vec<rustls_pki_types::CertificateDer<'_>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(chain.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| invalid(format!("unreadable PEM: {e}")))?;
    let leaf = certs
        .first()
        .ok_or_else(|| invalid("no certificate".into()))?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf)
        .map_err(|e| invalid(format!("unreadable certificate: {e}")))?;
    if cert.public_key().subject_public_key.data.as_ref() != key.public_key_raw() {
        return Err(invalid("certificate is not for the ordered key".into()));
    }
    let names_host = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .is_some_and(|san| {
            san.value
                .general_names
                .iter()
                .any(|n| matches!(n, GeneralName::DNSName(d) if d.eq_ignore_ascii_case(host)))
        });
    if !names_host {
        return Err(invalid("certificate does not name the host".into()));
    }
    let validity = cert.validity();
    let not_before = u64::try_from(validity.not_before.timestamp()).unwrap_or(0);
    let not_after = u64::try_from(validity.not_after.timestamp()).unwrap_or(0);
    if not_after <= not_before {
        return Err(invalid("certificate has no validity".into()));
    }
    Ok((not_before, not_after))
}

/// Orders and renews the certificates of `tls.acme` routes (on the Raft
/// leader).
#[derive(Clone)]
pub struct AcmeManager {
    raft_state: FleetStateMachine,
    state: FleetState,
    events: EventStore,
    fleet_key: Arc<RwLock<FleetKeyState>>,
    secret_store: Arc<RwLock<SecretStore>>,
    backend: Arc<dyn AcmeBackend>,
    /// Seconds between recording challenges and asking for validation.
    propagation: u64,
    /// The settings of the last run: when they change, hosts waiting
    /// after a failure are retried at once.
    last_settings: Arc<Mutex<Option<AcmeConfig>>>,
}

/// What a step for one host did.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Idle,
    Progressed,
    Issued,
}

impl AcmeManager {
    pub fn new(
        raft_state: FleetStateMachine,
        state: FleetState,
        events: EventStore,
        fleet_key: Arc<RwLock<FleetKeyState>>,
        secret_store: Arc<RwLock<SecretStore>>,
        backend: Arc<dyn AcmeBackend>,
    ) -> Self {
        Self {
            raft_state,
            state,
            events,
            fleet_key,
            secret_store,
            backend,
            propagation: PROPAGATION_SECS,
            last_settings: Arc::default(),
        }
    }

    /// Wait `secs` between recording challenges and asking for validation.
    pub fn with_propagation(mut self, secs: u64) -> Self {
        self.propagation = secs;
        self
    }

    /// Check every [`CHECK_INTERVAL`] until `shutdown`.
    pub fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(CHECK_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {}
                }
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = self.run(now()) => {}
                }
            }
        })
    }

    /// Take the next step for every `tls.acme` host as of `now`, and forget
    /// hosts no route needs. Returns how many certificates were issued.
    pub async fn run(&self, now: u64) -> usize {
        let Some(config) = self
            .raft_state
            .current_config()
            .await
            .and_then(|r| r.config().ok())
        else {
            return 0;
        };
        let wanted = acme_hosts(&config);
        let mut stored = self.raft_state.acme_hosts().await;
        for host in stored.keys().filter(|h| !wanted.contains_key(*h)) {
            self.forget(host).await;
        }
        let Some(settings) = config.acme.as_ref().filter(|_| !wanted.is_empty()) else {
            return 0;
        };
        self.retry_on_new_settings(settings, &mut stored).await;

        let mut account = None;
        let mut issued = 0;
        for host in wanted.keys() {
            let current = stored.get(host).cloned().unwrap_or_default();
            if self.step(settings, host, current, now, &mut account).await == Step::Issued {
                issued += 1;
            }
        }
        if issued > 0 {
            self.state.assignments_changed().trigger();
        }
        issued
    }

    /// Clear the backoff of failed hosts when the settings changed since
    /// the last run (likely fixing what failed).
    async fn retry_on_new_settings(
        &self,
        settings: &AcmeConfig,
        stored: &mut BTreeMap<String, AcmeHost>,
    ) {
        let mut last = self.last_settings.lock().await;
        let changed = last.as_ref().is_some_and(|l| l != settings);
        *last = Some(settings.clone());
        drop(last);
        if !changed {
            return;
        }
        for (host, current) in stored.iter_mut().filter(|(_, h)| h.next_attempt > 0) {
            current.next_attempt = 0;
            if let Err(e) = self
                .commit(host, Some(current.clone()), vec![], vec![])
                .await
            {
                tracing::warn!(host = %host, error = %e, "Cannot reset ACME backoff");
            }
        }
    }

    /// Remove the state and secrets of a host no route needs any more.
    async fn forget(&self, host: &str) {
        let remove = vec![
            acme_cert_secret(host),
            acme_key_secret(host),
            acme_next_key_secret(host),
        ];
        match self.commit(host, None, vec![], remove).await {
            Ok(()) => {
                tracing::info!(host = %host, "No route needs the ACME certificate of the host any more; removed it")
            }
            Err(e) => {
                tracing::warn!(host = %host, error = %e, "Cannot remove an unused ACME certificate")
            }
        }
    }

    /// Whether `current` needs a new certificate as of `now`.
    fn due(settings: &AcmeConfig, current: &AcmeHost, now: u64) -> bool {
        now >= current.next_attempt
            && (current.directory.is_empty()
                || current.directory != settings.directory
                || now >= current.renew_at())
    }

    async fn step(
        &self,
        settings: &AcmeConfig,
        host: &str,
        current: AcmeHost,
        now: u64,
        account: &mut Option<Result<Zeroizing<Vec<u8>>, String>>,
    ) -> Step {
        let Some(order) = current.order.clone() else {
            if !Self::due(settings, &current, now) {
                return Step::Idle;
            }
            let credentials = match self.account(settings, now, account).await {
                Ok(c) => c,
                Err(e) => return self.fail(host, current, now, &e).await,
            };
            return self
                .place_order(settings, host, current, &credentials, now)
                .await;
        };
        if order.directory != settings.directory {
            tracing::info!(host = %host, "ACME directory changed; ordering from the new one");
            let next = AcmeHost {
                order: None,
                ..current
            };
            return self
                .record(host, next, vec![acme_next_key_secret(host)])
                .await;
        }
        if now >= order.started_at + ORDER_TIMEOUT_SECS {
            let error = format!("order not issued within {ORDER_TIMEOUT_SECS} seconds");
            return self.fail(host, current, now, &error).await;
        }
        let credentials = match self.account(settings, now, account).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(host = %host, error = %e, "ACME account unavailable; retrying");
                return Step::Idle;
            }
        };
        let view = match self.backend.order(settings, &credentials, &order.url).await {
            Ok(view) => view,
            Err(e) => return self.on_error(host, current, now, e).await,
        };
        match view.status {
            OrderStatus::Pending => {
                if order.ready_at != 0 || now < order.started_at + self.propagation {
                    return Step::Idle;
                }
                if let Err(e) = self
                    .backend
                    .validate(settings, &credentials, &order.url)
                    .await
                {
                    return self.on_error(host, current, now, e).await;
                }
                tracing::info!(host = %host, "Asked the certificate authority to validate the ACME challenges");
                let next = AcmeHost {
                    order: Some(AcmeOrder {
                        ready_at: now,
                        ..order
                    }),
                    ..current
                };
                self.record(host, next, vec![]).await
            }
            OrderStatus::Ready => {
                self.finalize(settings, host, current, order, &credentials, now)
                    .await
            }
            OrderStatus::Processing => self.clear_challenges(host, current, order).await,
            OrderStatus::Valid => {
                self.install(settings, host, current, order, &credentials, now)
                    .await
            }
            OrderStatus::Invalid => {
                let error = view
                    .error
                    .unwrap_or_else(|| "the order is invalid".to_string());
                self.fail(host, current, now, &error).await
            }
        }
    }

    async fn place_order(
        &self,
        settings: &AcmeConfig,
        host: &str,
        current: AcmeHost,
        credentials: &[u8],
        now: u64,
    ) -> Step {
        let view = match self.backend.new_order(settings, credentials, host).await {
            Ok(view) => view,
            Err(e) => return self.fail(host, current, now, &e.to_string()).await,
        };
        tracing::info!(
            host = %host,
            renewal = !current.directory.is_empty(),
            challenges = view.challenges.len(),
            "Ordered an ACME certificate"
        );
        let challenges = if view.status == OrderStatus::Pending {
            view.challenges
        } else {
            Vec::new()
        };
        let next = AcmeHost {
            order: Some(AcmeOrder {
                url: view.url,
                directory: settings.directory.clone(),
                challenges,
                started_at: now,
                ready_at: 0,
            }),
            ..current
        };
        // A left-over key of an abandoned order is not reused.
        self.record(host, next, vec![acme_next_key_secret(host)])
            .await
    }

    /// Stop answering the challenges of an order no longer pending.
    async fn clear_challenges(&self, host: &str, current: AcmeHost, order: AcmeOrder) -> Step {
        if order.challenges.is_empty() {
            return Step::Idle;
        }
        let next = AcmeHost {
            order: Some(AcmeOrder {
                challenges: Vec::new(),
                ..order
            }),
            ..current
        };
        self.record(host, next, vec![]).await
    }

    /// Send the CSR of a validated order, with a key stored first so that
    /// whichever server leads when it is issued can install it.
    async fn finalize(
        &self,
        settings: &AcmeConfig,
        host: &str,
        current: AcmeHost,
        order: AcmeOrder,
        credentials: &[u8],
        now: u64,
    ) -> Step {
        let stored = match self.next_key(host).await {
            Ok(stored) => stored,
            Err(e) => return self.fail(host, current, now, &e.to_string()).await,
        };
        let key = match stored {
            Some(key) => {
                if !order.challenges.is_empty()
                    && self
                        .clear_challenges(host, current.clone(), order.clone())
                        .await
                        == Step::Idle
                {
                    return Step::Idle;
                }
                key
            }
            None => {
                let key = match rcgen::KeyPair::generate() {
                    Ok(key) => key,
                    Err(e) => {
                        let error = format!("cannot generate a key: {e}");
                        return self.fail(host, current, now, &error).await;
                    }
                };
                let pem = Zeroizing::new(key.serialize_pem().into_bytes());
                let next = AcmeHost {
                    order: Some(AcmeOrder {
                        challenges: Vec::new(),
                        ..order.clone()
                    }),
                    ..current.clone()
                };
                let secrets = vec![(acme_next_key_secret(host), pem)];
                if let Err(e) = self.commit(host, Some(next), secrets, vec![]).await {
                    tracing::warn!(host = %host, error = %e, "Cannot store the key of an ACME order; retrying");
                    return Step::Idle;
                }
                key
            }
        };
        let csr = match csr(host, &key) {
            Ok(csr) => csr,
            Err(e) => return self.fail(host, current, now, &e.to_string()).await,
        };
        match self
            .backend
            .finalize(settings, credentials, &order.url, &csr)
            .await
        {
            Ok(()) => {
                tracing::info!(host = %host, "Sent the CSR of an ACME order");
                Step::Progressed
            }
            Err(e) => self.on_error(host, current, now, e).await,
        }
    }

    /// Store the certificate of an issued order with its key.
    async fn install(
        &self,
        settings: &AcmeConfig,
        host: &str,
        current: AcmeHost,
        order: AcmeOrder,
        credentials: &[u8],
        now: u64,
    ) -> Step {
        let key = match self.next_key(host).await {
            Ok(Some(key)) => key,
            Ok(None) => {
                let error = "the order was issued without a stored key";
                return self.fail(host, current, now, error).await;
            }
            Err(e) => return self.fail(host, current, now, &e.to_string()).await,
        };
        let chain = match self
            .backend
            .certificate(settings, credentials, &order.url)
            .await
        {
            Ok(Some(chain)) => chain,
            Ok(None) => return self.clear_challenges(host, current, order).await,
            Err(e) => return self.on_error(host, current, now, e).await,
        };
        let (not_before, not_after) = match check_certificate(host, &chain, &key) {
            Ok(validity) => validity,
            Err(e) => return self.fail(host, current, now, &e.to_string()).await,
        };
        let issued = AcmeHost {
            directory: order.directory.clone(),
            not_before,
            not_after,
            issued_at: now,
            order: None,
            failures: 0,
            next_attempt: 0,
            last_error: None,
        };
        let secrets = vec![
            (acme_cert_secret(host), Zeroizing::new(chain.into_bytes())),
            (
                acme_key_secret(host),
                Zeroizing::new(key.serialize_pem().into_bytes()),
            ),
        ];
        if let Err(e) = self
            .commit(
                host,
                Some(issued.clone()),
                secrets,
                vec![acme_next_key_secret(host)],
            )
            .await
        {
            tracing::warn!(host = %host, error = %e, "Cannot store an issued ACME certificate; retrying");
            return Step::Idle;
        }
        tracing::info!(host = %host, not_after, renew_at = issued.renew_at(), "ACME certificate issued");
        self.events
            .emit_kind(
                "acme.issued",
                EventLevel::Info,
                EventCategory::SecretRotation,
                None,
                None,
                &format!(
                    "certificate for {host} issued by {}, valid until {not_after} (renewed at {})",
                    order.directory,
                    issued.renew_at()
                ),
            )
            .await;
        Step::Issued
    }

    /// A request about an existing order failed: a refusal fails the
    /// order; anything else is retried at the next check (within
    /// [`ORDER_TIMEOUT_SECS`]).
    async fn on_error(&self, host: &str, current: AcmeHost, now: u64, error: AcmeError) -> Step {
        match error {
            AcmeError::Rejected(_) => self.fail(host, current, now, &error.to_string()).await,
            _ => {
                tracing::warn!(host = %host, error = %error, "ACME request failed; retrying");
                Step::Idle
            }
        }
    }

    /// Drop the order and wait before the next one.
    async fn fail(&self, host: &str, current: AcmeHost, now: u64, error: &str) -> Step {
        let failures = current.failures.saturating_add(1);
        let next_attempt = now + backoff(failures);
        let next = AcmeHost {
            order: None,
            failures,
            next_attempt,
            last_error: Some(error.to_string()),
            ..current
        };
        tracing::warn!(host = %host, failures, next_attempt, error = %error, "ACME order failed");
        self.events
            .emit_kind(
                "acme.failed",
                EventLevel::Warning,
                EventCategory::SecretRotation,
                None,
                None,
                &format!(
                    "certificate for {host} not issued ({failures} failures in a row; next \
                     attempt at {next_attempt}): {error}"
                ),
            )
            .await;
        self.record(host, next, vec![acme_next_key_secret(host)])
            .await
    }

    /// Record `next` (and remove `remove`) without new secrets.
    async fn record(&self, host: &str, next: AcmeHost, remove: Vec<String>) -> Step {
        match self.commit(host, Some(next), vec![], remove).await {
            Ok(()) => Step::Progressed,
            Err(e) => {
                tracing::warn!(host = %host, error = %e, "Cannot record ACME state; retrying");
                Step::Idle
            }
        }
    }

    /// Seal `values` as `_fleet` secrets and record them with `host`'s
    /// state, under the fleet key lock so a rotation can't miss them.
    async fn commit(
        &self,
        host: &str,
        state: Option<AcmeHost>,
        values: Vec<(String, Zeroizing<Vec<u8>>)>,
        remove: Vec<String>,
    ) -> Result<(), AcmeError> {
        let fleet_key = self.fleet_key.read().await;
        let mut sealed = Vec::with_capacity(values.len());
        if !values.is_empty() {
            if !super::fleetkey::is_current(&self.raft_state, &fleet_key.key).await {
                return Err(AcmeError::Seal(
                    "this server's fleet key is out of date after a rotation".into(),
                ));
            }
            let store = self.secret_store.read().await;
            for (name, value) in values {
                let value = store
                    .seal(FLEET_SCOPE, &name, &value)
                    .map_err(|e| AcmeError::Seal(e.to_string()))?;
                sealed.push((name, value));
            }
        }
        self.raft_state
            .put_acme_host(host, state, sealed, remove)
            .await
            .map_err(|e| AcmeError::Raft(e.to_string()))?;
        drop(fleet_key);
        Ok(())
    }

    /// Open a `_fleet` secret.
    async fn open(&self, name: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AcmeError> {
        self.secret_store
            .read()
            .await
            .open(FLEET_SCOPE, name, sealed)
            .map_err(|e| AcmeError::Seal(format!("{FLEET_SCOPE}/{name}: {e}")))
    }

    /// The stored key of `host`'s order in progress.
    async fn next_key(&self, host: &str) -> Result<Option<rcgen::KeyPair>, AcmeError> {
        let name = acme_next_key_secret(host);
        let Some(sealed) = self.raft_state.fleet_secret(&name).await else {
            return Ok(None);
        };
        let pem = self.open(&name, &sealed).await?;
        let pem = std::str::from_utf8(&pem)
            .map_err(|_| AcmeError::Certificate(format!("{name} is not PEM")))?;
        rcgen::KeyPair::from_pem(pem)
            .map(Some)
            .map_err(|e| AcmeError::Certificate(format!("{name}: {e}")))
    }

    /// The account's credentials: the stored ones, or a new account's when
    /// there are none for these settings. Looked up once per run.
    async fn account(
        &self,
        settings: &AcmeConfig,
        now: u64,
        cache: &mut Option<Result<Zeroizing<Vec<u8>>, String>>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if let Some(cached) = cache {
            return cached.clone();
        }
        let result = self
            .load_or_create_account(settings, now)
            .await
            .map_err(|e| e.to_string());
        *cache = Some(result.clone());
        result
    }

    async fn load_or_create_account(
        &self,
        settings: &AcmeConfig,
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, AcmeError> {
        if let Some((account, sealed)) = self.raft_state.acme_account().await
            && account.directory == settings.directory
            && account.email == settings.email
        {
            return self.open(ACME_ACCOUNT_SECRET, &sealed).await;
        }
        let credentials = self.backend.create_account(settings).await?;
        let record = AcmeAccount {
            directory: settings.directory.clone(),
            email: settings.email.clone(),
            created_at: now,
        };
        {
            let fleet_key = self.fleet_key.read().await;
            if !super::fleetkey::is_current(&self.raft_state, &fleet_key.key).await {
                return Err(AcmeError::Seal(
                    "this server's fleet key is out of date after a rotation".into(),
                ));
            }
            let sealed = self
                .secret_store
                .read()
                .await
                .seal(FLEET_SCOPE, ACME_ACCOUNT_SECRET, &credentials)
                .map_err(|e| AcmeError::Seal(e.to_string()))?;
            self.raft_state
                .put_acme_account(record, sealed)
                .await
                .map_err(|e| AcmeError::Raft(e.to_string()))?;
        }
        tracing::info!(directory = %settings.directory, "Opened an ACME account");
        Ok(credentials)
    }
}

/// HTTPS to the certificate authority through the shared TLS provider.
struct AcmeHttp(
    hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        instant_acme::BodyWrapper<bytes::Bytes>,
    >,
);

impl instant_acme::HttpClient for AcmeHttp {
    fn request(
        &self,
        req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>,
    ) -> Pin<
        Box<dyn Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>,
    > {
        let fut = self.0.request(req);
        Box::pin(async move {
            match tokio::time::timeout(REQUEST_TIMEOUT, fut).await {
                Ok(Ok(response)) => Ok(instant_acme::BytesResponse::from(response)),
                Ok(Err(e)) => Err(instant_acme::Error::Other(Box::new(e))),
                Err(_) => Err(instant_acme::Error::Other(
                    format!("no answer within {}s", REQUEST_TIMEOUT.as_secs()).into(),
                )),
            }
        })
    }
}

/// [`AcmeBackend`] over `instant-acme`.
#[derive(Default)]
pub struct InstantAcmeBackend {
    /// The account last used, by digest of its credentials and CA bundle.
    account: Mutex<Option<(Vec<u8>, instant_acme::Account)>>,
}

fn acme_error(e: instant_acme::Error) -> AcmeError {
    match e {
        instant_acme::Error::Api(problem) => AcmeError::Rejected(problem.to_string()),
        other => AcmeError::Transport(other.to_string()),
    }
}

impl InstantAcmeBackend {
    /// An HTTPS client trusting `settings.ca_cert`, or else the system's
    /// roots.
    fn http(settings: &AcmeConfig) -> Result<Box<dyn instant_acme::HttpClient>, AcmeError> {
        use rustls_pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        match &settings.ca_cert {
            Some(pem) => {
                for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let cert =
                        cert.map_err(|e| AcmeError::Transport(format!("acme.caCert: {e}")))?;
                    roots
                        .add(cert)
                        .map_err(|e| AcmeError::Transport(format!("acme.caCert: {e}")))?;
                }
            }
            None => {
                for cert in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(cert);
                }
            }
        }
        if roots.is_empty() {
            return Err(AcmeError::Transport(
                "no CA certificates to verify the directory with".into(),
            ));
        }
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| AcmeError::Transport(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Ok(Box::new(AcmeHttp(
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector),
        )))
    }

    fn cache_key(settings: &AcmeConfig, credentials: &[u8]) -> Vec<u8> {
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(credentials);
        digest.update(&[0]);
        digest.update(settings.ca_cert.as_deref().unwrap_or("").as_bytes());
        digest.finish().as_ref().to_vec()
    }

    async fn account(
        &self,
        settings: &AcmeConfig,
        credentials: &[u8],
    ) -> Result<instant_acme::Account, AcmeError> {
        let key = Self::cache_key(settings, credentials);
        let mut cached = self.account.lock().await;
        if let Some((k, account)) = cached.as_ref()
            && *k == key
        {
            return Ok(account.clone());
        }
        let restored: instant_acme::AccountCredentials = serde_json::from_slice(credentials)
            .map_err(|e| AcmeError::Credentials(e.to_string()))?;
        let account = instant_acme::Account::builder_with_http(Self::http(settings)?)
            .from_credentials(restored)
            .await
            .map_err(acme_error)?;
        *cached = Some((key, account.clone()));
        Ok(account)
    }

    async fn view(order: &mut instant_acme::Order) -> Result<OrderView, AcmeError> {
        use instant_acme::{AuthorizationStatus, ChallengeType};
        let url = order.url().to_string();
        let state = order.state();
        let status = match state.status {
            instant_acme::OrderStatus::Pending => OrderStatus::Pending,
            instant_acme::OrderStatus::Ready => OrderStatus::Ready,
            instant_acme::OrderStatus::Processing => OrderStatus::Processing,
            instant_acme::OrderStatus::Valid => OrderStatus::Valid,
            instant_acme::OrderStatus::Invalid => OrderStatus::Invalid,
        };
        let error = state.error.as_ref().map(ToString::to_string);
        let mut challenges = Vec::new();
        if status == OrderStatus::Pending {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization.map_err(acme_error)?;
                if authorization.status != AuthorizationStatus::Pending {
                    continue;
                }
                let challenge =
                    authorization
                        .challenge(ChallengeType::Http01)
                        .ok_or_else(|| {
                            AcmeError::Rejected("the order offers no http-01 challenge".into())
                        })?;
                challenges.push(AcmeChallenge {
                    token: challenge.token.clone(),
                    key_authorization: challenge.key_authorization().as_str().to_string(),
                });
            }
        }
        Ok(OrderView {
            url,
            status,
            challenges,
            error,
        })
    }
}

impl AcmeBackend for InstantAcmeBackend {
    fn create_account<'a>(
        &'a self,
        settings: &'a AcmeConfig,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, AcmeError>> {
        Box::pin(async move {
            let contact = settings.email.as_ref().map(|e| format!("mailto:{e}"));
            let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
            let (account, credentials) =
                instant_acme::Account::builder_with_http(Self::http(settings)?)
                    .create(
                        &instant_acme::NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: settings.terms_of_service_agreed,
                            only_return_existing: false,
                        },
                        settings.directory.clone(),
                        None,
                    )
                    .await
                    .map_err(acme_error)?;
            let json = Zeroizing::new(
                serde_json::to_vec(&credentials)
                    .map_err(|e| AcmeError::Credentials(e.to_string()))?,
            );
            *self.account.lock().await = Some((Self::cache_key(settings, &json), account));
            Ok(json)
        })
    }

    fn new_order<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        host: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>> {
        Box::pin(async move {
            let account = self.account(settings, credentials).await?;
            let identifiers = [instant_acme::Identifier::Dns(host.to_string())];
            let mut order = account
                .new_order(&instant_acme::NewOrder::new(&identifiers))
                .await
                .map_err(acme_error)?;
            Self::view(&mut order).await
        })
    }

    fn order<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>> {
        Box::pin(async move {
            let account = self.account(settings, credentials).await?;
            let mut order = account.order(url.to_string()).await.map_err(acme_error)?;
            Self::view(&mut order).await
        })
    }

    fn validate<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            use instant_acme::{AuthorizationStatus, ChallengeStatus, ChallengeType};
            let account = self.account(settings, credentials).await?;
            let mut order = account.order(url.to_string()).await.map_err(acme_error)?;
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization.map_err(acme_error)?;
                if authorization.status != AuthorizationStatus::Pending {
                    continue;
                }
                let mut challenge =
                    authorization
                        .challenge(ChallengeType::Http01)
                        .ok_or_else(|| {
                            AcmeError::Rejected("the order offers no http-01 challenge".into())
                        })?;
                if challenge.status == ChallengeStatus::Pending {
                    challenge.set_ready().await.map_err(acme_error)?;
                }
            }
            Ok(())
        })
    }

    fn finalize<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
        csr_der: &'a [u8],
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            let account = self.account(settings, credentials).await?;
            let mut order = account.order(url.to_string()).await.map_err(acme_error)?;
            order.finalize_csr(csr_der).await.map_err(acme_error)
        })
    }

    fn certificate<'a>(
        &'a self,
        settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, AcmeError>> {
        Box::pin(async move {
            let account = self.account(settings, credentials).await?;
            let mut order = account.order(url.to_string()).await.map_err(acme_error)?;
            order.certificate().await.map_err(acme_error)
        })
    }
}

#[cfg(test)]
#[path = "acme_tests.rs"]
mod tests;
