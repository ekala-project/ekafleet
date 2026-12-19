//! One-time join tokens for node attestation.
//!
//! An operator (or the cloud actuator) creates a token for a specific node
//! name with `ekafleet token create --type agent --node <name>`. The new
//! node presents it once, together with a CSR, to `FleetBootstrap.Attest`
//! and receives the node SVID `spiffe://<domain>/agent/<name>`. The token
//! is the only credential on that call, so it is:
//!
//! - 256 bits from the system RNG, and stored only as its SHA-256 hash
//!   (a leaked `join_tokens.json` reveals no usable token);
//! - bound to one node name: presenting it for any other name fails and
//!   leaves it unconsumed;
//! - short-lived (default [`DEFAULT_TTL`], at most [`MAX_TTL`]);
//! - consumed on first use, with a consumption record kept until the token
//!   would have expired anyway, so replays are reported as such;
//! - guarded by a per-source failure rate limit;
//! - optionally bound to the node itself ([`Bindings`]), so the token is
//!   useless anywhere else:
//!   - its `ssh-ed25519` host key ([`super::host_key`]): the node signs its
//!     node name and CSR with that key;
//!   - its TPM's endorsement key ([`super::tpm`]): the node activates a
//!     credential the server sealed to that EK;
//!   - its cloud instance ([`super::cloud`]): the node presents the
//!     identity document its cloud signs for it.
//!
//! A server started with `--require-join-attestation` refuses tokens bound
//! to none of these ([`JoinTokenStore::with_required_attestation`]).
//!
//! A missing or wrong proof never consumes the token. On a server the tokens
//! are kept in the replicated fleet state
//! ([`JoinTokenStore::with_replication`]), so a token created on one server
//! is accepted, and consumed once, cluster-wide. Failure counts stay local.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use super::cloud::{CloudBinding, CloudClaims};
use super::host_key::HostPublicKey;
use super::{AttestationError, AttestationResult};
use crate::raft::state::{Command, FleetStateMachine, JoinTokenRecord};

/// Lifetime of a join token when none is requested.
pub const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// Longest lifetime a join token may be given.
pub const MAX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

/// Failed attempts allowed per source address within `RATE_LIMIT_WINDOW_SECS`.
const RATE_LIMIT_MAX_FAILURES: usize = 20;
/// Sliding window (seconds) over which failed attempts are counted.
const RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Bound on the number of source addresses tracked for rate limiting.
const RATE_LIMIT_MAX_SOURCES: usize = 4096;

/// Why an unbound token is refused when attestation is required.
const UNBOUND: &str = "this server requires attested joins, and the join token is not bound \
                       to a host key, TPM or cloud instance";

#[derive(Clone)]
pub struct JoinTokenStore {
    inner: Arc<RwLock<State>>,
    persist_path: Option<PathBuf>,
    /// Serializes writes of the persisted file.
    persist_lock: Arc<Mutex<()>>,
    /// Where the tokens live when replicated (then `inner` keeps only the
    /// failure counts).
    replicated: Option<FleetStateMachine>,
    /// Refuse tokens bound to nothing ([`Bindings::is_empty`]).
    require_attestation: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    /// Live tokens keyed by the hex SHA-256 of the token.
    tokens: HashMap<String, TokenEntry>,
    /// Consumed tokens (by hash), kept until they would have expired.
    consumed: HashMap<String, ConsumedRecord>,
    /// Recent failure timestamps per source address. Not persisted.
    #[serde(skip)]
    failures: HashMap<Option<IpAddr>, Vec<u64>>,
}

#[derive(Serialize, Deserialize)]
struct TokenEntry {
    /// The only node name this token can attest.
    node_name: String,
    created_at: u64,
    expires_at: u64,
    #[serde(flatten)]
    bindings: Bindings,
}

#[derive(Serialize, Deserialize)]
struct ConsumedRecord {
    node_name: String,
    consumed_at: u64,
    expires_at: u64,
    #[serde(flatten)]
    bindings: Bindings,
}

/// What a join token is bound to, besides its node name. Empty for a
/// token any holder can use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bindings {
    /// The host key the node must sign with, as `ssh-ed25519 <base64>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// The TPM endorsement key the node must hold, as its pin
    /// (`sha256:<hex>` of the DER `SubjectPublicKeyInfo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_ek: Option<String>,
    /// The cloud instance the node must be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<CloudBinding>,
}

impl Bindings {
    pub fn host_key(key: &HostPublicKey) -> Self {
        Self {
            host_key: Some(key.to_openssh()),
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.host_key.is_none() && self.tpm_ek.is_none() && self.cloud.is_none()
    }

    fn of(record: &JoinTokenRecord) -> Self {
        Self {
            host_key: record.host_key.clone(),
            tpm_ek: record.tpm_ek.clone(),
            cloud: record.cloud.clone(),
        }
    }

    /// Check and canonicalize: a parseable host key, a well-formed EK pin,
    /// and a cloud binding that names its instance or is a pending launch.
    fn validated(mut self) -> Result<Self, AttestationError> {
        let invalid = |what: &str, e: &dyn std::fmt::Display| {
            AttestationError::InvalidData(format!("invalid {what}: {e}"))
        };
        if let Some(key) = &self.host_key {
            let key = HostPublicKey::parse(key).map_err(|e| invalid("host key", &e))?;
            self.host_key = Some(key.to_openssh());
        }
        if let Some(pin) = &self.tpm_ek {
            self.tpm_ek =
                Some(super::tpm::normalize_pin(pin).map_err(|e| invalid("TPM EK pin", &e))?);
        }
        if let Some(cloud) = &self.cloud {
            cloud
                .validate(false)
                .map_err(|e| invalid("cloud binding", &e))?;
            if cloud.instance_id.is_none() && cloud.launched_after.is_none() {
                return Err(AttestationError::InvalidData(
                    "a cloud binding needs the instance id".into(),
                ));
            }
        }
        Ok(self)
    }

    /// A short description for logs and the audit trail.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(key) = &self.host_key {
            let fingerprint = HostPublicKey::parse(key)
                .map(|k| k.fingerprint())
                .unwrap_or_else(|_| "(unreadable)".into());
            parts.push(format!("host key {fingerprint}"));
        }
        if let Some(pin) = &self.tpm_ek {
            parts.push(format!("TPM EK {pin}"));
        }
        if let Some(cloud) = &self.cloud {
            parts.push(cloud.describe());
        }
        if parts.is_empty() {
            "unbound".into()
        } else {
            parts.join(", ")
        }
    }

    /// Selectors describing how the node proved itself.
    fn selectors(&self) -> Vec<(String, String)> {
        let mut selectors = Vec::new();
        if let Some(key) = &self.host_key
            && let Ok(key) = HostPublicKey::parse(key)
        {
            selectors.push(("host_key".into(), key.fingerprint()));
        }
        if let Some(pin) = &self.tpm_ek {
            selectors.push(("tpm_ek".into(), pin.clone()));
        }
        if let Some(cloud) = &self.cloud {
            selectors.push(("cloud_provider".into(), cloud.provider.to_string()));
            if let Some(id) = &cloud.instance_id {
                selectors.push(("cloud_instance".into(), id.clone()));
            }
        }
        selectors
    }

    /// The Raft command creating a token with these bindings.
    fn put_command(self, hash: String, node_name: String, expires_at: u64) -> Command {
        if self.tpm_ek.is_none() && self.cloud.is_none() {
            Command::JoinTokenPut {
                hash,
                node_name,
                expires_at,
                host_key: self.host_key,
            }
        } else {
            Command::JoinTokenPutBound {
                hash,
                node_name,
                expires_at,
                host_key: self.host_key,
                tpm_ek: self.tpm_ek,
                cloud: self.cloud,
            }
        }
    }
}

/// What a node presents besides the token, already checked by the caller
/// where that needs more than the token: the CSR it wants certified, its
/// host key's signature over node name and CSR, the EK of the TPM that
/// activated this join's credential, and its verified cloud identity.
#[derive(Clone, Copy, Default)]
pub struct Proof<'a> {
    pub csr_der: &'a [u8],
    pub host_key_signature: &'a [u8],
    /// The pin of the EK whose credential the node activated.
    pub tpm_ek: Option<&'a str>,
    /// What the node's verified cloud identity document says.
    pub cloud: Option<&'a CloudClaims>,
}

/// A usable token, as [`JoinTokenStore::inspect`] found it.
#[derive(Debug, Clone)]
pub struct TokenView {
    /// The token's digest (what a challenge is tied to).
    pub hash: String,
    pub bindings: Bindings,
}

impl Default for JoinTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Generate a 256-bit random token as 64 hex characters.
pub fn generate_token() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .expect("system RNG failure");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digest a token is stored under.
pub fn token_hash(token: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, token.trim().as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl JoinTokenStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(State::default())),
            persist_path: None,
            persist_lock: Arc::new(Mutex::new(())),
            replicated: None,
            require_attestation: false,
        }
    }

    /// Keep the tokens in `state`, replicated to every server.
    pub fn with_replication(mut self, state: FleetStateMachine) -> Self {
        self.replicated = Some(state);
        self
    }

    /// Refuse to create or accept tokens bound to nothing.
    pub fn with_required_attestation(mut self, required: bool) -> Self {
        self.require_attestation = required;
        self
    }

    pub fn requires_attestation(&self) -> bool {
        self.require_attestation
    }

    /// Move the tokens loaded from a pre-replication `join_tokens.json` into
    /// the replicated state and remove the file. Call on the leader.
    pub async fn migrate_to_replicated(&self) -> Result<usize, crate::raft::RaftError> {
        let (Some(state), Some(path)) = (&self.replicated, &self.persist_path) else {
            return Ok(0);
        };
        let (tokens, consumed) = {
            let mut local = self.inner.write().await;
            (
                std::mem::take(&mut local.tokens),
                std::mem::take(&mut local.consumed),
            )
        };
        let count = tokens.len() + consumed.len();
        for (hash, entry) in tokens {
            state
                .apply_next(
                    entry
                        .bindings
                        .put_command(hash, entry.node_name, entry.expires_at),
                )
                .await?;
        }
        for (hash, record) in consumed {
            state
                .apply_next(record.bindings.put_command(
                    hash.clone(),
                    record.node_name,
                    record.expires_at,
                ))
                .await?;
            state.apply_next(Command::JoinTokenConsume { hash }).await?;
        }
        match tokio::fs::remove_file(path).await {
            Ok(()) => tracing::info!(count, "Moved join tokens from join_tokens.json into Raft"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "Could not remove the migrated join_tokens.json"),
        }
        Ok(count)
    }

    /// A store persisted to `join_tokens.json` under `data_dir`.
    pub fn with_persistence(data_dir: &std::path::Path) -> Self {
        Self {
            persist_path: Some(data_dir.join("join_tokens.json")),
            ..Self::new()
        }
    }

    /// Load persisted tokens, if configured and present.
    pub async fn load(&self) -> anyhow::Result<()> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        let data = match tokio::fs::read_to_string(path).await {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let loaded: State = serde_json::from_str(&data)?;
        let mut state = self.inner.write().await;
        state.tokens = loaded.tokens;
        state.consumed = loaded.consumed;
        tracing::info!(
            live = state.tokens.len(),
            consumed = state.consumed.len(),
            "Loaded persisted join tokens"
        );
        Ok(())
    }

    async fn persist(&self) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if self.replicated.is_some() {
            return;
        }
        let _guard = self.persist_lock.lock().await;
        let data = {
            let state = self.inner.read().await;
            serde_json::to_vec_pretty(&*state)
        };
        match data {
            Ok(data) => {
                if let Err(e) = crate::fsutil::write_atomic(path, &data, 0o600).await {
                    tracing::warn!(error = %e, "Failed to persist join tokens");
                }
            }
            Err(e) => tracing::warn!(error = %e, "Failed to serialize join tokens"),
        }
    }

    /// Create a token that can attest exactly `node_name` within `ttl`
    /// (default [`DEFAULT_TTL`]). Returns the token and its expiry.
    pub async fn create(
        &self,
        node_name: &str,
        ttl: Option<Duration>,
    ) -> Result<(String, u64), AttestationError> {
        self.create_bound(node_name, ttl, Bindings::default()).await
    }

    /// [`create`](Self::create) a token usable only by a node proving
    /// `bindings`.
    pub async fn create_bound(
        &self,
        node_name: &str,
        ttl: Option<Duration>,
        bindings: Bindings,
    ) -> Result<(String, u64), AttestationError> {
        crate::ca::validate_identity_name(node_name)
            .map_err(|e| AttestationError::InvalidData(format!("invalid node name: {e}")))?;
        let bindings = bindings.validated()?;
        if self.require_attestation && bindings.is_empty() {
            return Err(AttestationError::InvalidData(format!(
                "{UNBOUND}; bind it with --host-key, --tpm-ek or --cloud"
            )));
        }
        let ttl = ttl.unwrap_or(DEFAULT_TTL);
        if ttl.is_zero() || ttl > MAX_TTL {
            return Err(AttestationError::InvalidData(format!(
                "join token TTL must be between 1s and {}s",
                MAX_TTL.as_secs()
            )));
        }
        let token = generate_token();
        let now = now_epoch();
        let expires_at = now + ttl.as_secs();
        let bound = bindings.describe();
        if let Some(state) = &self.replicated {
            state
                .apply_next(bindings.put_command(
                    token_hash(&token),
                    node_name.to_string(),
                    expires_at,
                ))
                .await
                .map_err(|e| {
                    AttestationError::Failed(format!("could not record the join token: {e}"))
                })?;
            tracing::info!(node = %node_name, expires_at, %bound, "Join token created");
            return Ok((token, expires_at));
        }
        self.inner.write().await.tokens.insert(
            token_hash(&token),
            TokenEntry {
                node_name: node_name.to_string(),
                created_at: now,
                expires_at,
                bindings,
            },
        );
        tracing::info!(node = %node_name, expires_at, %bound, "Join token created");
        self.persist().await;
        Ok((token, expires_at))
    }

    /// Record the instance a token made for a cloud launch is for, once
    /// the cloud has named it. Only a pending binding (no instance id) of
    /// the same provider, on an unused token, is filled in.
    pub async fn bind_cloud(
        &self,
        token: &str,
        binding: CloudBinding,
    ) -> Result<(), AttestationError> {
        binding
            .validate(true)
            .map_err(|e| AttestationError::InvalidData(e.to_string()))?;
        let hash = token_hash(token);
        let pending = |cloud: Option<&CloudBinding>, consumed: bool| {
            !consumed
                && cloud.is_some_and(|c| c.instance_id.is_none() && c.provider == binding.provider)
        };
        let described = binding.describe();
        if let Some(state) = &self.replicated {
            let record = state.join_token(&hash).await;
            if !record
                .as_ref()
                .is_some_and(|r| pending(r.cloud.as_ref(), r.consumed_at.is_some()))
            {
                return Err(AttestationError::Failed(
                    "the join token is not waiting for a cloud instance".into(),
                ));
            }
            state
                .apply_next(Command::JoinTokenBindCloud { hash, binding })
                .await
                .map_err(|e| {
                    AttestationError::Failed(format!("could not record the cloud binding: {e}"))
                })?;
        } else {
            {
                let mut state = self.inner.write().await;
                let entry = state
                    .tokens
                    .get_mut(&hash)
                    .filter(|e| pending(e.bindings.cloud.as_ref(), false))
                    .ok_or_else(|| {
                        AttestationError::Failed(
                            "the join token is not waiting for a cloud instance".into(),
                        )
                    })?;
                let launched_after = entry.bindings.cloud.as_ref().and_then(|c| c.launched_after);
                entry.bindings.cloud = Some(CloudBinding {
                    launched_after,
                    ..binding
                });
            }
            self.persist().await;
        }
        tracing::info!(binding = %described, "Join token bound to its cloud instance");
        Ok(())
    }

    /// Drop expired tokens and consumption records. Returns how many live
    /// tokens expired.
    pub async fn expire(&self) -> usize {
        let now = now_epoch();
        if let Some(state) = &self.replicated {
            let tokens = state.join_tokens().await;
            let removed = tokens
                .values()
                .filter(|t| t.expires_at <= now && t.consumed_at.is_none())
                .count();
            let stale = tokens.values().any(|t| t.expires_at <= now)
                || state.acl_tokens().values().any(|t| t.expired_at(now));
            if !stale {
                return 0;
            }
            return match state.apply_next(Command::ExpireTokens).await {
                Ok(_) => {
                    if removed > 0 {
                        tracing::info!(removed, "Expired unused join tokens");
                    }
                    removed
                }
                // The leader expires them.
                Err(crate::raft::RaftError::NotLeader { .. }) => 0,
                Err(e) => {
                    tracing::warn!(error = %e, "Could not expire tokens");
                    0
                }
            };
        }
        let (removed, changed) = {
            let mut state = self.inner.write().await;
            let tokens = state.tokens.len();
            let consumed = state.consumed.len();
            state.tokens.retain(|_, e| e.expires_at > now);
            state.consumed.retain(|_, c| c.expires_at > now);
            let removed = tokens - state.tokens.len();
            (removed, removed > 0 || consumed != state.consumed.len())
        };
        if removed > 0 {
            tracing::info!(removed, "Expired unused join tokens");
        }
        if changed {
            self.persist().await;
        }
        removed
    }

    /// Count a failed attestation from `source` that was refused before
    /// the token was checked (a wrong TPM secret, an unverifiable cloud
    /// document).
    pub async fn note_failure(&self, source: Option<IpAddr>) {
        let mut state = self.inner.write().await;
        record_failure(&mut state, source, now_epoch());
    }

    /// Check that `token` could attest `node_name`, without consuming it,
    /// and return what it is bound to (so the caller can challenge the
    /// node for those proofs). Failures count towards the rate limit.
    pub async fn inspect(
        &self,
        token: &str,
        node_name: &str,
        source: Option<IpAddr>,
    ) -> Result<TokenView, AttestationError> {
        crate::ca::validate_identity_name(node_name)
            .map_err(|e| AttestationError::InvalidData(format!("invalid node name: {e}")))?;
        let token = token.trim();
        if token.is_empty() {
            return Err(AttestationError::InvalidData("empty token".into()));
        }
        let now = now_epoch();
        let hash = token_hash(token);
        let mut state = self.inner.write().await;
        check_rate(&mut state, source, now)?;
        let found = match &self.replicated {
            Some(replicated) => replicated.join_token(&hash).await.map(|r| {
                (
                    r.consumed_at.is_some(),
                    r.node_name.clone(),
                    r.expires_at,
                    Bindings::of(&r),
                )
            }),
            None => state
                .tokens
                .get(&hash)
                .map(|e| (false, e.node_name.clone(), e.expires_at, e.bindings.clone()))
                .or_else(|| {
                    state
                        .consumed
                        .get(&hash)
                        .map(|c| (true, c.node_name.clone(), c.expires_at, c.bindings.clone()))
                }),
        };
        let verdict = check_usable(
            found
                .as_ref()
                .map(|(consumed, name, expires_at, bindings)| Found {
                    consumed: *consumed,
                    node_name: name,
                    expires_at: *expires_at,
                    bindings,
                }),
            node_name,
            self.require_attestation,
            now,
        );
        match verdict {
            Ok(()) => Ok(TokenView {
                hash,
                bindings: found.map(|(_, _, _, b)| b).unwrap_or_default(),
            }),
            Err(failure) => {
                record_failure(&mut state, source, now);
                Err(AttestationError::Failed(failure))
            }
        }
    }

    /// Consume `token` for `node_name`. `source` is the caller's address,
    /// used to rate-limit failures. Returns what the token was bound to.
    async fn consume(
        &self,
        token: &str,
        node_name: &str,
        proof: Proof<'_>,
        source: Option<IpAddr>,
    ) -> Result<Bindings, AttestationError> {
        let now = now_epoch();
        let hash = token_hash(token);
        let require = self.require_attestation;
        let mut state = self.inner.write().await;
        check_rate(&mut state, source, now)?;

        let verdict = match &self.replicated {
            Some(replicated) => {
                // Not held across the commit: only failure counts live here.
                drop(state);
                let mut bindings = Bindings::default();
                let verdict = replicated
                    .consume_join_token(&hash, |record| {
                        if let Some(record) = record {
                            bindings = Bindings::of(record);
                        }
                        check(
                            record.map(|r| Found {
                                consumed: r.consumed_at.is_some(),
                                node_name: &r.node_name,
                                expires_at: r.expires_at,
                                bindings: &bindings,
                            }),
                            node_name,
                            proof,
                            require,
                            now,
                        )
                    })
                    .await
                    .map_err(|e| {
                        AttestationError::Failed(format!("could not record the join token: {e}"))
                    })?;
                state = self.inner.write().await;
                if verdict.is_ok() {
                    drop(state);
                    tracing::info!(node = %node_name, bound = %bindings.describe(), "Join token consumed");
                    return Ok(bindings);
                }
                verdict
            }
            None => check(
                state
                    .tokens
                    .get(&hash)
                    .map(|e| Found {
                        consumed: false,
                        node_name: &e.node_name,
                        expires_at: e.expires_at,
                        bindings: &e.bindings,
                    })
                    .or_else(|| {
                        state.consumed.get(&hash).map(|c| Found {
                            consumed: true,
                            node_name: &c.node_name,
                            expires_at: c.expires_at,
                            bindings: &c.bindings,
                        })
                    }),
                node_name,
                proof,
                require,
                now,
            ),
        };
        if let Err(failure) = verdict {
            record_failure(&mut state, source, now);
            return Err(AttestationError::Failed(failure));
        }

        let entry = state.tokens.remove(&hash).expect("checked above");
        let bindings = entry.bindings.clone();
        state.consumed.insert(
            hash,
            ConsumedRecord {
                node_name: node_name.to_string(),
                consumed_at: now,
                expires_at: entry.expires_at,
                bindings: entry.bindings,
            },
        );
        drop(state);
        tracing::info!(node = %node_name, bound = %bindings.describe(), "Join token consumed");
        self.persist().await;
        Ok(bindings)
    }

    /// Undo a successful [`attest`] whose SVID could not be issued (e.g. the
    /// CA signer was unreachable), so the node can retry with the same
    /// token. Only a consumed, unexpired token is restored.
    pub async fn release(&self, token: &str) {
        let hash = token_hash(token);
        if let Some(state) = &self.replicated {
            let usable = state
                .join_token(&hash)
                .await
                .is_some_and(|t| t.consumed_at.is_some() && t.expires_at > now_epoch());
            if usable && let Err(e) = state.apply_next(Command::JoinTokenRelease { hash }).await {
                tracing::warn!(error = %e, "Could not release the join token");
            }
            return;
        }
        let restored = {
            let mut state = self.inner.write().await;
            match state.consumed.remove(&hash) {
                Some(record) if record.expires_at > now_epoch() => {
                    state.tokens.insert(
                        hash,
                        TokenEntry {
                            node_name: record.node_name,
                            created_at: record.consumed_at,
                            expires_at: record.expires_at,
                            bindings: record.bindings,
                        },
                    );
                    true
                }
                _ => false,
            }
        };
        if restored {
            self.persist().await;
        }
    }

    /// Number of live (unconsumed) tokens.
    pub async fn count(&self) -> usize {
        match &self.replicated {
            Some(state) => state
                .join_tokens()
                .await
                .values()
                .filter(|t| t.consumed_at.is_none())
                .count(),
            None => self.inner.read().await.tokens.len(),
        }
    }
}

/// Refuse a source with too many recent failures.
fn check_rate(state: &mut State, source: Option<IpAddr>, now: u64) -> Result<(), AttestationError> {
    let window_start = now.saturating_sub(RATE_LIMIT_WINDOW_SECS);
    if let Some(recent) = state.failures.get_mut(&source) {
        recent.retain(|&t| t >= window_start);
        if recent.len() >= RATE_LIMIT_MAX_FAILURES {
            tracing::warn!(source = ?source, "Join token attestation rate limit exceeded");
            return Err(AttestationError::Failed(
                "too many failed attestation attempts; try again later".into(),
            ));
        }
    }
    Ok(())
}

fn record_failure(state: &mut State, source: Option<IpAddr>, now: u64) {
    let window_start = now.saturating_sub(RATE_LIMIT_WINDOW_SECS);
    if state.failures.len() >= RATE_LIMIT_MAX_SOURCES {
        state
            .failures
            .retain(|_, recent| recent.iter().any(|&t| t >= window_start));
        if state.failures.len() >= RATE_LIMIT_MAX_SOURCES {
            state.failures.clear();
        }
    }
    state.failures.entry(source).or_default().push(now);
}

/// A stored token, as [`check`] needs it.
struct Found<'a> {
    consumed: bool,
    node_name: &'a str,
    expires_at: u64,
    bindings: &'a Bindings,
}

/// Whether `token` can attest `node_name` at `now` at all, or why not.
fn check_usable(
    token: Option<Found<'_>>,
    node_name: &str,
    require_attestation: bool,
    now: u64,
) -> Result<(), String> {
    let Some(token) = token else {
        return Err("unknown join token".into());
    };
    if token.consumed {
        return Err("join token already used".into());
    }
    if token.expires_at <= now {
        return Err("join token expired".into());
    }
    if token.node_name != node_name {
        tracing::warn!(
            bound = %token.node_name,
            presented = %node_name,
            "Join token presented for a different node name"
        );
        return Err("join token is bound to a different node name".into());
    }
    if require_attestation && token.bindings.is_empty() {
        tracing::warn!(node = %node_name, "Unbound join token refused: attestation is required");
        return Err(UNBOUND.into());
    }
    Ok(())
}

/// Whether `token` attests `node_name` with `proof` at `now`, or why not.
fn check(
    token: Option<Found<'_>>,
    node_name: &str,
    proof: Proof<'_>,
    require_attestation: bool,
    now: u64,
) -> Result<(), String> {
    let bindings = token.as_ref().map(|t| t.bindings);
    check_usable(token, node_name, require_attestation, now)?;
    let bindings = bindings.expect("usable tokens exist");
    if let Some(bound) = &bindings.host_key {
        if proof.host_key_signature.is_empty() {
            return Err(
                "join token is bound to a host key, and no host key signature was sent".into(),
            );
        }
        let verified = HostPublicKey::parse(bound)
            .is_ok_and(|key| key.verify(node_name, proof.csr_der, proof.host_key_signature));
        if !verified {
            tracing::warn!(node = %node_name, "Join token presented without its host key");
            return Err(
                "the host key signature does not match the key the token is bound to".into(),
            );
        }
    }
    if let Some(bound) = &bindings.tpm_ek {
        match proof.tpm_ek {
            None => {
                return Err(
                    "join token is bound to a TPM, and no TPM credential was activated".into(),
                );
            }
            Some(ek) if ek != bound => {
                tracing::warn!(node = %node_name, bound = %bound, presented = %ek, "Join token presented with another TPM");
                return Err("the TPM endorsement key is not the one the token is bound to".into());
            }
            Some(_) => {}
        }
    }
    if let Some(bound) = &bindings.cloud {
        let Some(claims) = proof.cloud else {
            return Err(format!(
                "join token is bound to a {} instance, and no instance identity document was sent",
                bound.provider
            ));
        };
        bound.matches(claims)?;
    }
    Ok(())
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Attest `node_name` with the join token in `attestation_data`.
pub async fn attest(
    store: &JoinTokenStore,
    attestation_data: &[u8],
    node_name: &str,
    proof: Proof<'_>,
    source: Option<IpAddr>,
) -> Result<AttestationResult, AttestationError> {
    crate::ca::validate_identity_name(node_name)
        .map_err(|e| AttestationError::InvalidData(format!("invalid node name: {e}")))?;
    let token = std::str::from_utf8(attestation_data)
        .map_err(|_| AttestationError::InvalidData("token must be valid UTF-8".into()))?
        .trim();
    if token.is_empty() {
        return Err(AttestationError::InvalidData("empty token".into()));
    }

    let bindings = store.consume(token, node_name, proof, source).await?;

    let mut selectors = vec![
        ("attestation_type".to_string(), "join_token".to_string()),
        ("node_name".to_string(), node_name.to_string()),
    ];
    selectors.extend(bindings.selectors());
    Ok(AttestationResult {
        node_id: node_name.to_string(),
        selectors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_PROOF: Proof<'static> = Proof {
        csr_der: &[],
        host_key_signature: &[],
        tpm_ek: None,
        cloud: None,
    };
    const SRC: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));

    #[tokio::test]
    async fn token_attests_its_node_once() {
        let store = JoinTokenStore::new();
        let (token, expires_at) = store.create("web-1", None).await.unwrap();
        assert_eq!(token.len(), 64);
        assert!(expires_at > now_epoch());
        assert_eq!(store.count().await, 1);

        let result = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
        assert_eq!(result.node_id, "web-1");
        assert_eq!(store.count().await, 0);

        let replay = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(matches!(replay, Err(AttestationError::Failed(e)) if e.contains("already used")));
    }

    #[tokio::test]
    async fn a_host_key_bound_token_needs_that_keys_signature() {
        use crate::attestation::host_key::HostKey;
        let key = HostKey::from_openssh(include_str!("../../tests/fixtures/ssh_host_ed25519_key"))
            .unwrap();
        let other =
            HostKey::from_openssh(include_str!("../../tests/fixtures/other_host_ed25519_key"))
                .unwrap();
        let store = JoinTokenStore::new();
        let (token, _) = store
            .create_bound("web-1", None, Bindings::host_key(&key.public_key()))
            .await
            .unwrap();
        fn proof(signature: &[u8]) -> Proof<'_> {
            Proof {
                csr_der: b"csr",
                host_key_signature: signature,
                ..NO_PROOF
            }
        }

        let unsigned = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(failed(unsigned, "no host key signature"));
        let foreign = other.sign("web-1", b"csr");
        let wrong_key = attest(&store, token.as_bytes(), "web-1", proof(&foreign), SRC).await;
        assert!(failed(wrong_key, "does not match"));
        // Signed for another CSR: it could not certify the key it was meant for.
        let other_csr = key.sign("web-1", b"other csr");
        let swapped = attest(&store, token.as_bytes(), "web-1", proof(&other_csr), SRC).await;
        assert!(failed(swapped, "does not match"));

        // None of that burned the token.
        let signed = key.sign("web-1", b"csr");
        attest(&store, token.as_bytes(), "web-1", proof(&signed), SRC)
            .await
            .unwrap();

        // A released token stays bound.
        store.release(&token).await;
        let unsigned = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(failed(unsigned, "no host key signature"));
    }

    #[tokio::test]
    async fn token_is_bound_to_its_node_name() {
        let store = JoinTokenStore::new();
        let (token, _) = store.create("web-1", None).await.unwrap();
        let wrong = attest(&store, token.as_bytes(), "web-2", NO_PROOF, SRC).await;
        assert!(matches!(wrong, Err(AttestationError::Failed(e)) if e.contains("different node")));
        // A mismatch does not burn the token for its rightful node.
        attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_input_is_rejected() {
        let store = JoinTokenStore::new();
        assert!(matches!(
            attest(&store, b"", "web-1", NO_PROOF, SRC).await,
            Err(AttestationError::InvalidData(_))
        ));
        assert!(matches!(
            attest(&store, b"nope", "web-1", NO_PROOF, SRC).await,
            Err(AttestationError::Failed(_))
        ));
        for bad in ["", "../server/x", "a/b"] {
            assert!(store.create(bad, None).await.is_err(), "{bad:?}");
            assert!(matches!(
                attest(&store, b"tok", bad, NO_PROOF, SRC).await,
                Err(AttestationError::InvalidData(_))
            ));
        }
        assert!(store.create("web-1", Some(Duration::ZERO)).await.is_err());
        assert!(
            store
                .create("web-1", Some(MAX_TTL + Duration::from_secs(1)))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn expired_tokens_are_refused_and_dropped() {
        let store = JoinTokenStore::new();
        let (token, _) = store.create("web-1", None).await.unwrap();
        let (fresh, _) = store.create("web-2", None).await.unwrap();
        store
            .inner
            .write()
            .await
            .tokens
            .get_mut(&token_hash(&token))
            .unwrap()
            .expires_at = now_epoch() - 1;

        let expired = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(matches!(expired, Err(AttestationError::Failed(e)) if e.contains("expired")));
        assert_eq!(store.expire().await, 1);
        assert_eq!(store.count().await, 1);
        attest(&store, fresh.as_bytes(), "web-2", NO_PROOF, SRC)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn failures_are_rate_limited_per_source() {
        let store = JoinTokenStore::new();
        let other = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)));
        for _ in 0..RATE_LIMIT_MAX_FAILURES {
            let _ = attest(&store, b"nope", "web-1", NO_PROOF, SRC).await;
        }
        let (token, _) = store.create("web-1", None).await.unwrap();
        let blocked = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(matches!(blocked, Err(AttestationError::Failed(e)) if e.contains("too many")));
        assert_eq!(store.count().await, 1);
        // Another source is unaffected.
        attest(&store, token.as_bytes(), "web-1", NO_PROOF, other)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn released_token_can_be_retried() {
        let store = JoinTokenStore::new();
        let (token, _) = store.create("web-1", None).await.unwrap();
        attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
        store.release(&token).await;
        assert_eq!(store.count().await, 1);
        attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
        // Releasing an unknown token is a no-op.
        store.release("unknown").await;
        assert_eq!(store.count().await, 0);
    }

    #[tokio::test]
    async fn replicated_tokens_are_consumed_once_cluster_wide() {
        use crate::raft::consensus::testing::{Router, node};
        use openraft::BasicNode;
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let router = Router::default();
        let mut nodes = Vec::new();
        for id in 1..=2u64 {
            let (raft, state) = node(&router, id, dir.path().join(id.to_string()).as_path()).await;
            state.attach(raft.clone());
            nodes.push((raft, state));
        }
        nodes[0]
            .0
            .initialize(BTreeMap::from([
                (1, BasicNode::new("s1:7400")),
                (2, BasicNode::new("s2:7400")),
            ]))
            .await
            .unwrap();
        nodes[0]
            .0
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.current_leader == Some(1), "leader")
            .await
            .unwrap();

        // Tokens from a join_tokens.json written before replication move in.
        let legacy = JoinTokenStore::with_persistence(dir.path());
        let (old_used, _) = legacy.create("old-1", None).await.unwrap();
        let (old_live, _) = legacy.create("old-2", None).await.unwrap();
        attest(&legacy, old_used.as_bytes(), "old-1", NO_PROOF, SRC)
            .await
            .unwrap();
        let leader =
            JoinTokenStore::with_persistence(dir.path()).with_replication(nodes[0].1.clone());
        leader.load().await.unwrap();
        assert_eq!(leader.migrate_to_replicated().await.unwrap(), 2);
        assert!(!dir.path().join("join_tokens.json").exists());

        let (token, _) = leader.create("web-1", None).await.unwrap();
        assert_eq!(leader.count().await, 2);
        // Consumed through the leader once; then refused everywhere.
        attest(&leader, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
        let follower = JoinTokenStore::new().with_replication(nodes[1].1.clone());
        let mut replay = Ok(());
        for _ in 0..100 {
            replay = follower
                .replicated
                .as_ref()
                .unwrap()
                .join_token(&token_hash(&token))
                .await
                .and_then(|t| t.consumed_at)
                .map_or(Ok(()), |_| Err(()));
            if replay.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(replay.is_err(), "consumption replicated");
        let again = attest(&leader, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(matches!(again, Err(AttestationError::Failed(e)) if e.contains("already used")));
        let replayed = attest(&leader, old_used.as_bytes(), "old-1", NO_PROOF, SRC).await;
        assert!(matches!(replayed, Err(AttestationError::Failed(e)) if e.contains("already used")));
        let wrong = attest(&leader, old_live.as_bytes(), "web-9", NO_PROOF, SRC).await;
        assert!(matches!(wrong, Err(AttestationError::Failed(e)) if e.contains("different node")));

        // Released after a failed issuance: usable again.
        leader.release(&token).await;
        attest(&leader, token.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();
        // A follower cannot consume: it would race the leader.
        let refused = attest(&follower, old_live.as_bytes(), "old-2", NO_PROOF, SRC).await;
        assert!(matches!(refused, Err(AttestationError::Failed(e)) if e.contains("leader")));
        assert_eq!(follower.expire().await, 0);

        // Bindings replicate; a launch token is bound once its instance is known.
        let pending = CloudBinding {
            launched_after: Some(now_epoch()),
            ..aws_binding(None)
        };
        let (launch, _) = leader
            .create_bound(
                "cloud-1",
                None,
                Bindings {
                    tpm_ek: Some(EK.into()),
                    cloud: Some(pending),
                    ..Bindings::default()
                },
            )
            .await
            .unwrap();
        leader
            .bind_cloud(&launch, aws_binding(Some("i-0abc")))
            .await
            .unwrap();
        let record = nodes[0].1.join_token(&token_hash(&launch)).await.unwrap();
        assert_eq!(record.tpm_ek.as_deref(), Some(EK));
        assert_eq!(
            record.cloud.as_ref().and_then(|c| c.instance_id.as_deref()),
            Some("i-0abc")
        );
        let claims = aws_claims("i-0abc");
        let half = Proof {
            cloud: Some(&claims),
            ..NO_PROOF
        };
        assert!(failed(
            attest(&leader, launch.as_bytes(), "cloud-1", half, SRC).await,
            "no TPM credential"
        ));
        let both = Proof {
            tpm_ek: Some(EK),
            ..half
        };
        attest(&leader, launch.as_bytes(), "cloud-1", both, SRC)
            .await
            .unwrap();
        for (raft, _) in nodes {
            raft.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn persisted_file_holds_hashes_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = JoinTokenStore::with_persistence(dir.path());
        let (used, _) = store.create("web-1", None).await.unwrap();
        let (live, _) = store.create("web-2", None).await.unwrap();
        attest(&store, used.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();

        let path = dir.path().join("join_tokens.json");
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&used) && !raw.contains(&live));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let reloaded = JoinTokenStore::with_persistence(dir.path());
        reloaded.load().await.unwrap();
        assert_eq!(reloaded.count().await, 1);
        let replay = attest(&reloaded, used.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(matches!(replay, Err(AttestationError::Failed(e)) if e.contains("already used")));
        attest(&reloaded, live.as_bytes(), "web-2", NO_PROOF, SRC)
            .await
            .unwrap();
    }

    const EK: &str = "sha256:2b1a3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";
    const OTHER_EK: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000001";

    fn failed(r: Result<impl Sized, AttestationError>, why: &str) -> bool {
        matches!(r, Err(AttestationError::Failed(e)) if e.contains(why))
    }

    fn aws_binding(instance: Option<&str>) -> CloudBinding {
        CloudBinding {
            provider: crate::attestation::cloud::CloudProvider::Aws,
            instance_id: instance.map(str::to_string),
            account: Some("123456789012".into()),
            region: Some("us-east-1".into()),
            zone: None,
            launched_after: None,
        }
    }

    fn aws_claims(instance: &str) -> CloudClaims {
        CloudClaims {
            provider: crate::attestation::cloud::CloudProvider::Aws,
            instance_id: instance.into(),
            account: Some("123456789012".into()),
            region: Some("us-east-1".into()),
            zone: Some("us-east-1a".into()),
            launched_at: Some(now_epoch()),
        }
    }

    #[tokio::test]
    async fn a_tpm_bound_token_needs_that_eks_credential() {
        let store = JoinTokenStore::new();
        let bindings = Bindings {
            tpm_ek: Some(EK.trim_start_matches("sha256:").to_uppercase()),
            ..Bindings::default()
        };
        let (token, _) = store.create_bound("web-1", None, bindings).await.unwrap();
        let view = store.inspect(&token, "web-1", SRC).await.unwrap();
        assert_eq!(
            view.bindings.tpm_ek.as_deref(),
            Some(EK),
            "pins are canonical"
        );
        assert_eq!(view.hash, token_hash(&token));

        let none = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(failed(none, "no TPM credential"));
        let other = Proof {
            tpm_ek: Some(OTHER_EK),
            ..NO_PROOF
        };
        assert!(failed(
            attest(&store, token.as_bytes(), "web-1", other, SRC).await,
            "not the one the token is bound to"
        ));
        let right = Proof {
            tpm_ek: Some(EK),
            ..NO_PROOF
        };
        let result = attest(&store, token.as_bytes(), "web-1", right, SRC)
            .await
            .unwrap();
        assert!(result.selectors.contains(&("tpm_ek".into(), EK.into())));

        assert!(matches!(
            store
                .create_bound(
                    "web-2",
                    None,
                    Bindings {
                        tpm_ek: Some("sha256:abc".into()),
                        ..Bindings::default()
                    }
                )
                .await,
            Err(AttestationError::InvalidData(_))
        ));
    }

    #[tokio::test]
    async fn a_cloud_bound_token_needs_that_instances_identity() {
        let store = JoinTokenStore::new();
        let bindings = Bindings {
            cloud: Some(aws_binding(Some("i-0abc"))),
            ..Bindings::default()
        };
        let (token, _) = store.create_bound("web-1", None, bindings).await.unwrap();
        let none = attest(&store, token.as_bytes(), "web-1", NO_PROOF, SRC).await;
        assert!(failed(none, "no instance identity document"));
        let claims = aws_claims("i-0def");
        let wrong = Proof {
            cloud: Some(&claims),
            ..NO_PROOF
        };
        assert!(failed(
            attest(&store, token.as_bytes(), "web-1", wrong, SRC).await,
            "another instance"
        ));
        let claims = aws_claims("i-0abc");
        let right = Proof {
            cloud: Some(&claims),
            ..NO_PROOF
        };
        let result = attest(&store, token.as_bytes(), "web-1", right, SRC)
            .await
            .unwrap();
        assert!(
            result
                .selectors
                .contains(&("cloud_instance".into(), "i-0abc".into()))
        );

        // Operators bind instances; only launches may be pending.
        let unnamed = Bindings {
            cloud: Some(aws_binding(None)),
            ..Bindings::default()
        };
        assert!(store.create_bound("web-2", None, unnamed).await.is_err());
    }

    #[tokio::test]
    async fn a_launch_token_is_unusable_until_its_instance_is_bound() {
        let store = JoinTokenStore::new();
        let pending = CloudBinding {
            launched_after: Some(now_epoch()),
            ..aws_binding(None)
        };
        let (token, _) = store
            .create_bound(
                "web-1",
                None,
                Bindings {
                    cloud: Some(pending),
                    ..Bindings::default()
                },
            )
            .await
            .unwrap();
        let claims = aws_claims("i-0abc");
        let proof = Proof {
            cloud: Some(&claims),
            ..NO_PROOF
        };
        assert!(failed(
            attest(&store, token.as_bytes(), "web-1", proof, SRC).await,
            "not recorded yet"
        ));

        // Another provider's instance cannot be bound to it.
        let gcp = CloudBinding {
            provider: crate::attestation::cloud::CloudProvider::Gcp,
            ..aws_binding(Some("4242"))
        };
        assert!(store.bind_cloud(&token, gcp).await.is_err());
        store
            .bind_cloud(&token, aws_binding(Some("i-0abc")))
            .await
            .unwrap();
        // Bound once: not replaced.
        assert!(
            store
                .bind_cloud(&token, aws_binding(Some("i-0def")))
                .await
                .is_err()
        );
        let view = store.inspect(&token, "web-1", SRC).await.unwrap();
        let bound = view.bindings.cloud.unwrap();
        assert_eq!(bound.instance_id.as_deref(), Some("i-0abc"));
        assert!(bound.launched_after.is_some(), "the launch time is kept");
        attest(&store, token.as_bytes(), "web-1", proof, SRC)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn required_attestation_refuses_unbound_tokens_without_burning_them() {
        let store = JoinTokenStore::new();
        let (unbound, _) = store.create("web-1", None).await.unwrap();
        let (bound, _) = store
            .create_bound(
                "web-2",
                None,
                Bindings {
                    tpm_ek: Some(EK.into()),
                    ..Bindings::default()
                },
            )
            .await
            .unwrap();
        let strict = store.clone().with_required_attestation(true);
        assert!(strict.requires_attestation());

        let err = strict.create("web-3", None).await.unwrap_err();
        assert!(err.to_string().contains("requires attested joins"), "{err}");
        assert!(failed(
            strict.inspect(&unbound, "web-1", SRC).await,
            "requires attested joins"
        ));
        assert!(failed(
            attest(&strict, unbound.as_bytes(), "web-1", NO_PROOF, SRC).await,
            "requires attested joins"
        ));
        // Still there for a server that does not require attestation.
        assert_eq!(strict.count().await, 2);
        attest(&store, unbound.as_bytes(), "web-1", NO_PROOF, SRC)
            .await
            .unwrap();

        strict.inspect(&bound, "web-2", SRC).await.unwrap();
        let proof = Proof {
            tpm_ek: Some(EK),
            ..NO_PROOF
        };
        attest(&strict, bound.as_bytes(), "web-2", proof, SRC)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn inspecting_does_not_consume_and_failures_count() {
        let store = JoinTokenStore::new();
        let (token, _) = store.create("web-1", None).await.unwrap();
        let view = store.inspect(&token, "web-1", SRC).await.unwrap();
        assert!(view.bindings.is_empty());
        assert_eq!(store.count().await, 1);
        assert!(failed(
            store.inspect(&token, "web-2", SRC).await,
            "different node"
        ));
        for _ in 1..RATE_LIMIT_MAX_FAILURES {
            store.note_failure(SRC).await;
        }
        assert!(failed(
            store.inspect(&token, "web-1", SRC).await,
            "too many"
        ));
        attest(&store, token.as_bytes(), "web-1", NO_PROOF, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bound_tokens_persist_with_their_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let store = JoinTokenStore::with_persistence(dir.path());
        let (token, _) = store
            .create_bound(
                "web-1",
                None,
                Bindings {
                    tpm_ek: Some(EK.into()),
                    cloud: Some(aws_binding(Some("i-0abc"))),
                    ..Bindings::default()
                },
            )
            .await
            .unwrap();
        let reloaded = JoinTokenStore::with_persistence(dir.path());
        reloaded.load().await.unwrap();
        let view = reloaded.inspect(&token, "web-1", SRC).await.unwrap();
        assert_eq!(view.bindings.tpm_ek.as_deref(), Some(EK));
        assert_eq!(view.bindings.cloud, Some(aws_binding(Some("i-0abc"))));
    }
}
