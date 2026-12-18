use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::raft::state::Command;

const FLEET_KEY: [u8; 32] = [9; 32];
const HOST: &str = "www.example.com";
const DIRECTORY: &str = "https://ca.example.net/dir";
const LIFETIME: u64 = 3000;

struct FakeOrder {
    host: String,
    status: OrderStatus,
    token: String,
    /// Validation was asked for: the order is ready (or invalid) from the
    /// next look at it.
    validated: bool,
    chain: Option<String>,
}

#[derive(Default)]
struct FakeInner {
    accounts: Vec<String>,
    orders: HashMap<String, FakeOrder>,
    new_orders: usize,
    validations: usize,
    /// Refuse new orders with this problem.
    refuse: Option<String>,
    /// Fail validation (the order becomes invalid).
    invalidate: bool,
    /// Requests about existing orders fail as unreachable.
    down: bool,
    /// Validated orders stay pending (validation takes a while).
    slow: bool,
}

/// A certificate authority signing CSRs with a real CA key; certificates
/// are valid from `clock` for [`LIFETIME`] seconds.
struct FakeCa {
    inner: StdMutex<FakeInner>,
    clock: AtomicU64,
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
}

impl FakeCa {
    fn new() -> Arc<Self> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Arc::new(Self {
            inner: StdMutex::default(),
            clock: AtomicU64::new(0),
            key,
            cert,
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut FakeInner) -> T) -> T {
        f(&mut self.inner.lock().unwrap())
    }

    fn check_account(&self, credentials: &[u8]) -> Result<(), AcmeError> {
        let id = String::from_utf8(credentials.to_vec()).unwrap();
        if self.with(|i| i.accounts.contains(&id)) {
            Ok(())
        } else {
            Err(AcmeError::Rejected(format!("unknown account {id}")))
        }
    }

    fn view(url: &str, order: &FakeOrder) -> OrderView {
        let challenges = if order.status == OrderStatus::Pending {
            vec![AcmeChallenge {
                token: order.token.clone(),
                key_authorization: format!("{}.thumbprint", order.token),
            }]
        } else {
            Vec::new()
        };
        OrderView {
            url: url.to_string(),
            status: order.status,
            challenges,
            error: (order.status == OrderStatus::Invalid)
                .then(|| "urn:ietf:params:acme:error:unauthorized: 404 for the token".into()),
        }
    }

    fn existing(&self, credentials: &[u8], url: &str) -> Result<OrderView, AcmeError> {
        self.check_account(credentials)?;
        self.with(|i| {
            if i.down {
                return Err(AcmeError::Transport("connection refused".into()));
            }
            let (invalidate, slow) = (i.invalidate, i.slow);
            let order = i
                .orders
                .get_mut(url)
                .ok_or_else(|| AcmeError::Rejected(format!("no order {url}")))?;
            if order.status == OrderStatus::Pending && order.validated && !slow {
                order.status = if invalidate {
                    OrderStatus::Invalid
                } else {
                    OrderStatus::Ready
                };
            }
            Ok(Self::view(url, order))
        })
    }

    fn sign(&self, csr_der: &[u8]) -> String {
        let der = rustls_pki_types::CertificateSigningRequestDer::from(csr_der.to_vec());
        let mut csr = rcgen::CertificateSigningRequestParams::from_der(&der).unwrap();
        let start = self.clock.load(Ordering::SeqCst) as i64;
        csr.params.not_before = time::OffsetDateTime::from_unix_timestamp(start).unwrap();
        csr.params.not_after =
            time::OffsetDateTime::from_unix_timestamp(start + LIFETIME as i64).unwrap();
        let leaf = csr.signed_by(&self.cert, &self.key).unwrap();
        format!("{}{}", leaf.pem(), self.cert.pem())
    }
}

impl AcmeBackend for FakeCa {
    fn create_account<'a>(
        &'a self,
        settings: &'a AcmeConfig,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, AcmeError>> {
        Box::pin(async move {
            assert!(settings.terms_of_service_agreed);
            let id = self.with(|i| {
                let id = format!("{}#{}", settings.directory, i.accounts.len());
                i.accounts.push(id.clone());
                id
            });
            Ok(Zeroizing::new(id.into_bytes()))
        })
    }

    fn new_order<'a>(
        &'a self,
        _settings: &'a AcmeConfig,
        credentials: &'a [u8],
        host: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>> {
        Box::pin(async move {
            self.check_account(credentials)?;
            self.with(|i| {
                i.new_orders += 1;
                if let Some(problem) = &i.refuse {
                    return Err(AcmeError::Rejected(problem.clone()));
                }
                let url = format!("https://ca.example.net/order/{}", i.new_orders);
                let order = FakeOrder {
                    host: host.to_string(),
                    status: OrderStatus::Pending,
                    token: format!("token{}", i.new_orders),
                    validated: false,
                    chain: None,
                };
                let view = Self::view(&url, &order);
                i.orders.insert(url, order);
                Ok(view)
            })
        })
    }

    fn order<'a>(
        &'a self,
        _settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<OrderView, AcmeError>> {
        Box::pin(async move { self.existing(credentials, url) })
    }

    fn validate<'a>(
        &'a self,
        _settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            self.existing(credentials, url)?;
            self.with(|i| {
                i.validations += 1;
                let order = i.orders.get_mut(url).unwrap();
                assert_eq!(order.status, OrderStatus::Pending);
                order.validated = true;
            });
            Ok(())
        })
    }

    fn finalize<'a>(
        &'a self,
        _settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
        csr_der: &'a [u8],
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            self.existing(credentials, url)?;
            let chain = self.sign(csr_der);
            self.with(|i| {
                let order = i.orders.get_mut(url).unwrap();
                assert_eq!(order.status, OrderStatus::Ready);
                order.status = OrderStatus::Valid;
                order.chain = Some(chain);
            });
            Ok(())
        })
    }

    fn certificate<'a>(
        &'a self,
        _settings: &'a AcmeConfig,
        credentials: &'a [u8],
        url: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, AcmeError>> {
        Box::pin(async move {
            self.existing(credentials, url)?;
            Ok(self.with(|i| i.orders[url].chain.clone()))
        })
    }
}

fn settings_json(directory: &str, email: &str) -> serde_json::Value {
    serde_json::json!({
        "directory": directory,
        "email": email,
        "termsOfServiceAgreed": true,
    })
}

async fn apply(raft: &FleetStateMachine, acme: serde_json::Value, hosts: &[&str]) {
    let ingress: serde_json::Map<String, serde_json::Value> = hosts
        .iter()
        .enumerate()
        .map(|(n, host)| {
            (
                format!("site{n}"),
                serde_json::json!({
                    "host": host, "service": "web", "port": "http",
                    "tls": {"acme": true},
                }),
            )
        })
        .collect();
    let config = serde_json::json!({
        "name": "t",
        "domain": "fleet.test",
        "services": {"web": {"command": "/bin/web"}},
        "ingress": ingress,
        "acme": acme,
    });
    raft.apply_config(Command::ApplyConfig {
        flake_ref: ".".into(),
        config_json: config.to_string(),
        applied_at: 1,
        applied_by: "test".into(),
        rollback_of: None,
        closures: Default::default(),
        images: Default::default(),
        watch: None,
    })
    .await
    .unwrap();
}

fn manager(raft: &FleetStateMachine, ca: &Arc<FakeCa>) -> AcmeManager {
    AcmeManager::new(
        raft.clone(),
        FleetState::new(),
        EventStore::new(),
        Arc::new(RwLock::new(FleetKeyState {
            key: Zeroizing::new(FLEET_KEY.to_vec()),
            version: 1,
        })),
        Arc::new(RwLock::new(SecretStore::new(&FLEET_KEY))),
        ca.clone(),
    )
    .with_propagation(15)
}

async fn run(acme: &AcmeManager, ca: &FakeCa, now: u64) -> usize {
    ca.clock.store(now, Ordering::SeqCst);
    acme.run(now).await
}

async fn host_state(raft: &FleetStateMachine, host: &str) -> AcmeHost {
    raft.acme_hosts()
        .await
        .get(host)
        .cloned()
        .unwrap_or_default()
}

/// The open `_fleet` secret `name`.
async fn secret(raft: &FleetStateMachine, name: &str) -> Option<String> {
    let sealed = raft.fleet_secret(name).await?;
    let value = SecretStore::new(&FLEET_KEY)
        .open(FLEET_SCOPE, name, &sealed)
        .unwrap();
    Some(String::from_utf8(value.to_vec()).unwrap())
}

async fn kinds(events: &EventStore) -> Vec<String> {
    let mut kinds: Vec<String> = events
        .query(None, None, 100)
        .await
        .into_iter()
        .map(|e| e.kind)
        .collect();
    kinds.reverse();
    kinds
}

/// Take an order from placement to issuance, starting at `start`.
async fn issue(acme: &AcmeManager, ca: &FakeCa, start: u64) {
    assert_eq!(run(acme, ca, start).await, 0, "order placed");
    assert_eq!(run(acme, ca, start + 15).await, 0, "challenges validated");
    assert_eq!(run(acme, ca, start + 20).await, 0, "CSR sent");
    assert_eq!(run(acme, ca, start + 25).await, 1, "certificate installed");
}

#[tokio::test]
async fn certificates_are_issued_and_renewed_keeping_the_old_one_meanwhile() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;

    // An account is opened and an order placed; its challenge goes to
    // every proxy.
    assert_eq!(run(&acme, &ca, 1000).await, 0);
    let (account, _) = raft.acme_account().await.unwrap();
    assert_eq!(account.directory, DIRECTORY);
    assert_eq!(account.email.as_deref(), Some("ops@example.com"));
    let challenges = pending_challenges(&raft).await;
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].host, HOST);
    assert_eq!(challenges[0].token, "token1");
    assert_eq!(challenges[0].key_authorization, "token1.thumbprint");
    let statuses = certificate_statuses(&raft, 1000).await;
    assert_eq!(statuses[0].state, "ordering");
    assert_eq!(statuses[0].routes, ["site0"]);
    assert_eq!(statuses[0].order_started_at, 1000);

    // Validation waits for the challenge to reach the proxies.
    run(&acme, &ca, 1014).await;
    assert_eq!(ca.with(|i| i.validations), 0);
    ca.with(|i| i.slow = true);
    run(&acme, &ca, 1015).await;
    assert_eq!(ca.with(|i| i.validations), 1);
    run(&acme, &ca, 1016).await;
    assert_eq!(ca.with(|i| i.validations), 1, "asked once");
    assert_eq!(pending_challenges(&raft).await.len(), 1);
    ca.with(|i| i.slow = false);

    // Once validated the challenge is withdrawn, and a key is stored
    // before the CSR goes out.
    run(&acme, &ca, 1020).await;
    assert_eq!(ca.with(|i| i.validations), 1, "asked once");
    assert!(pending_challenges(&raft).await.is_empty());
    let next_key = secret(&raft, &acme_next_key_secret(HOST)).await.unwrap();
    assert!(next_key.contains("PRIVATE KEY"));
    assert!(secret(&raft, &acme_cert_secret(HOST)).await.is_none());

    assert_eq!(run(&acme, &ca, 1025).await, 1);
    let chain = secret(&raft, &acme_cert_secret(HOST)).await.unwrap();
    let key = secret(&raft, &acme_key_secret(HOST)).await.unwrap();
    assert_eq!(key, next_key);
    assert!(
        raft.fleet_secret(&acme_next_key_secret(HOST))
            .await
            .is_none()
    );
    let key_pair = rcgen::KeyPair::from_pem(&key).unwrap();
    assert_eq!(
        check_certificate(HOST, &chain, &key_pair).unwrap(),
        (1020, 1020 + LIFETIME)
    );
    let state = host_state(&raft, HOST).await;
    assert_eq!(state.directory, DIRECTORY);
    assert_eq!(state.issued_at, 1025);
    assert_eq!(state.order, None);
    assert_eq!(state.renew_at(), 1020 + 2000);
    let status = &certificate_statuses(&raft, 1025).await[0];
    assert_eq!(status.state, "valid");
    assert_eq!(status.not_after, 1020 + LIFETIME);
    assert_eq!(status.renew_at, 3020);
    assert_eq!(kinds(&acme.events).await, ["acme.issued"]);

    // Nothing to do until two thirds of the validity have passed.
    assert_eq!(run(&acme, &ca, 3019).await, 0);
    assert_eq!(ca.with(|i| i.new_orders), 1);
    run(&acme, &ca, 3020).await;
    assert_eq!(ca.with(|i| i.new_orders), 2);
    // The current certificate is still served while the renewal runs.
    assert_eq!(
        secret(&raft, &acme_cert_secret(HOST)).await.as_deref(),
        Some(chain.as_str())
    );
    assert_eq!(certificate_statuses(&raft, 3020).await[0].state, "ordering");
    run(&acme, &ca, 3035).await;
    run(&acme, &ca, 3040).await;
    assert_eq!(
        secret(&raft, &acme_cert_secret(HOST)).await.as_deref(),
        Some(chain.as_str())
    );
    assert_eq!(run(&acme, &ca, 3045).await, 1);
    let renewed = secret(&raft, &acme_cert_secret(HOST)).await.unwrap();
    assert_ne!(renewed, chain);
    assert_ne!(secret(&raft, &acme_key_secret(HOST)).await.unwrap(), key);
    assert_eq!(host_state(&raft, HOST).await.not_after, 3040 + LIFETIME);
    // One account for both orders.
    assert_eq!(ca.with(|i| i.accounts.len()), 1);
    assert_eq!(kinds(&acme.events).await, ["acme.issued", "acme.issued"]);
}

#[tokio::test]
async fn refused_orders_back_off_and_recover() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    ca.with(|i| i.refuse = Some("urn:ietf:params:acme:error:rateLimited".into()));

    run(&acme, &ca, 1000).await;
    let state = host_state(&raft, HOST).await;
    assert_eq!(state.failures, 1);
    assert_eq!(state.next_attempt, 1000 + BASE_BACKOFF_SECS);
    assert!(state.last_error.as_deref().unwrap().contains("rateLimited"));
    let status = &certificate_statuses(&raft, 1000).await[0];
    assert_eq!(status.state, "failed");
    assert!(status.last_error.contains("rateLimited"));
    assert_eq!(kinds(&acme.events).await, ["acme.failed"]);

    run(&acme, &ca, 1059).await;
    assert_eq!(ca.with(|i| i.new_orders), 1, "waits out the backoff");
    run(&acme, &ca, 1060).await;
    assert_eq!(ca.with(|i| i.new_orders), 2);
    let state = host_state(&raft, HOST).await;
    assert_eq!(state.failures, 2);
    assert_eq!(state.next_attempt, 1060 + 2 * BASE_BACKOFF_SECS);

    ca.with(|i| i.refuse = None);
    issue(&acme, &ca, 1180).await;
    let state = host_state(&raft, HOST).await;
    assert_eq!((state.failures, state.next_attempt), (0, 0));
    assert_eq!(state.last_error, None);
}

#[tokio::test]
async fn invalid_orders_fail_and_unreachable_cas_are_retried() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;

    // An unreachable certificate authority leaves the order in place.
    run(&acme, &ca, 1000).await;
    ca.with(|i| i.down = true);
    run(&acme, &ca, 1015).await;
    run(&acme, &ca, 1020).await;
    let state = host_state(&raft, HOST).await;
    assert!(state.order.is_some());
    assert_eq!(state.failures, 0);
    assert_eq!(pending_challenges(&raft).await.len(), 1);

    // A failed validation drops the order and its challenge.
    ca.with(|i| {
        i.down = false;
        i.invalidate = true;
    });
    run(&acme, &ca, 1025).await;
    run(&acme, &ca, 1030).await;
    let state = host_state(&raft, HOST).await;
    assert_eq!(state.order, None);
    assert_eq!(state.failures, 1);
    assert!(
        state
            .last_error
            .as_deref()
            .unwrap()
            .contains("unauthorized")
    );
    assert!(pending_challenges(&raft).await.is_empty());
    assert!(
        raft.fleet_secret(&acme_next_key_secret(HOST))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn orders_time_out() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    run(&acme, &ca, 1000).await;
    ca.with(|i| i.down = true);
    run(&acme, &ca, 1000 + ORDER_TIMEOUT_SECS).await;
    let state = host_state(&raft, HOST).await;
    assert_eq!(state.order, None);
    assert_eq!(state.failures, 1);
    assert!(state.last_error.unwrap().contains("not issued within"));
}

#[tokio::test]
async fn a_new_leader_resumes_an_order_with_the_stored_key() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    let first = manager(&raft, &ca);
    run(&first, &ca, 1000).await;
    run(&first, &ca, 1015).await;
    run(&first, &ca, 1020).await;
    let key = secret(&raft, &acme_next_key_secret(HOST)).await.unwrap();

    // Another server (with its own manager) leads from here.
    let second = manager(&raft, &ca);
    assert_eq!(run(&second, &ca, 1025).await, 1);
    assert_eq!(secret(&raft, &acme_key_secret(HOST)).await.unwrap(), key);
    assert_eq!(ca.with(|i| (i.accounts.len(), i.new_orders)), (1, 1));
}

#[tokio::test]
async fn unconfigured_hosts_lose_their_certificate() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    let other = "api.example.com";
    apply(
        &raft,
        settings_json(DIRECTORY, "ops@example.com"),
        &[HOST, other],
    )
    .await;
    run(&acme, &ca, 1000).await;
    run(&acme, &ca, 1015).await;
    run(&acme, &ca, 1020).await;
    assert_eq!(run(&acme, &ca, 1025).await, 2);
    assert_eq!(
        ca.with(|i| {
            let mut hosts: Vec<_> = i.orders.values().map(|o| o.host.clone()).collect();
            hosts.sort();
            hosts
        }),
        [other, HOST]
    );

    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[other]).await;
    run(&acme, &ca, 1030).await;
    assert_eq!(
        raft.acme_hosts().await.keys().collect::<Vec<_>>(),
        [&other.to_string()]
    );
    assert!(raft.fleet_secret(&acme_cert_secret(HOST)).await.is_none());
    assert!(raft.fleet_secret(&acme_key_secret(HOST)).await.is_none());
    assert!(raft.fleet_secret(&acme_cert_secret(other)).await.is_some());

    // Without any `tls.acme` route, the rest goes too.
    apply(&raft, serde_json::Value::Null, &[]).await;
    run(&acme, &ca, 1035).await;
    assert!(raft.acme_hosts().await.is_empty());
    assert!(raft.fleet_secret(&acme_cert_secret(other)).await.is_none());
}

#[tokio::test]
async fn new_settings_open_a_new_account_and_retry_at_once() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    issue(&acme, &ca, 1000).await;

    // A new directory re-orders before renewal is due, with a new account.
    let staging = "https://staging.example.net/dir";
    apply(&raft, settings_json(staging, "ops@example.com"), &[HOST]).await;
    issue(&acme, &ca, 1100).await;
    assert_eq!(ca.with(|i| i.accounts.len()), 2);
    assert_eq!(raft.acme_account().await.unwrap().0.directory, staging);
    assert_eq!(host_state(&raft, HOST).await.directory, staging);

    // A failure's backoff ends when the settings change.
    let mut renewal_due = host_state(&raft, HOST).await.renew_at();
    ca.with(|i| i.refuse = Some("urn:ietf:params:acme:error:rejectedIdentifier".into()));
    run(&acme, &ca, renewal_due).await;
    assert_eq!(host_state(&raft, HOST).await.failures, 1);
    ca.with(|i| i.refuse = None);
    apply(&raft, settings_json(staging, "admin@example.com"), &[HOST]).await;
    renewal_due += 5;
    run(&acme, &ca, renewal_due).await;
    assert_eq!(ca.with(|i| i.accounts.len()), 3, "new contact, new account");
    assert!(host_state(&raft, HOST).await.order.is_some());
}

#[tokio::test]
async fn an_order_in_progress_moves_to_a_new_directory() {
    let raft = FleetStateMachine::new();
    let ca = FakeCa::new();
    let acme = manager(&raft, &ca);
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    run(&acme, &ca, 1000).await;
    let staging = "https://staging.example.net/dir";
    apply(&raft, settings_json(staging, "ops@example.com"), &[HOST]).await;
    run(&acme, &ca, 1005).await;
    assert_eq!(host_state(&raft, HOST).await.order, None);
    run(&acme, &ca, 1010).await;
    let order = host_state(&raft, HOST).await.order.unwrap();
    assert_eq!(order.directory, staging);
}

#[test]
fn issued_certificates_must_match_the_key_and_host() {
    let ca = FakeCa::new();
    let key = rcgen::KeyPair::generate().unwrap();
    ca.clock.store(5000, Ordering::SeqCst);
    let chain = ca.sign(&csr(HOST, &key).unwrap());
    assert_eq!(
        check_certificate(HOST, &chain, &key).unwrap(),
        (5000, 5000 + LIFETIME)
    );
    assert!(check_certificate("WWW.Example.COM", &chain, &key).is_ok());

    let other_key = rcgen::KeyPair::generate().unwrap();
    let err = check_certificate(HOST, &chain, &other_key).unwrap_err();
    assert!(err.to_string().contains("not for the ordered key"), "{err}");
    let err = check_certificate("api.example.com", &chain, &key).unwrap_err();
    assert!(err.to_string().contains("does not name the host"), "{err}");
    assert!(check_certificate(HOST, "", &key).is_err());
}

#[test]
fn backoff_doubles_up_to_a_ceiling() {
    assert_eq!(backoff(1), BASE_BACKOFF_SECS);
    assert_eq!(backoff(2), 2 * BASE_BACKOFF_SECS);
    assert_eq!(backoff(4), 8 * BASE_BACKOFF_SECS);
    assert_eq!(backoff(1000), MAX_BACKOFF_SECS);
}

#[tokio::test]
async fn statuses_cover_every_acme_host() {
    let raft = FleetStateMachine::new();
    assert!(certificate_statuses(&raft, 0).await.is_empty());
    apply(&raft, settings_json(DIRECTORY, "ops@example.com"), &[HOST]).await;
    let statuses = certificate_statuses(&raft, 10).await;
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].state, "pending");
    assert_eq!(statuses[0].renew_at, 0);

    raft.put_acme_host(
        HOST,
        Some(AcmeHost {
            directory: DIRECTORY.into(),
            not_before: 100,
            not_after: 400,
            issued_at: 100,
            ..Default::default()
        }),
        vec![],
        vec![],
    )
    .await
    .unwrap();
    assert_eq!(certificate_statuses(&raft, 399).await[0].state, "valid");
    assert_eq!(certificate_statuses(&raft, 400).await[0].state, "expired");
}
