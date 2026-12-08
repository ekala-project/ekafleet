//! Flake watching: the leader re-locks the watched flake and applies each
//! new revision through the same pipeline as `ekafleet apply`
//! (evaluation, validation, admission, image pinning, closure builds, audit).
//!
//! A watch is started by `ekafleet apply --watch [INTERVAL]` and stored with
//! the revision ([`crate::raft::state::FlakeWatch`]). Any other apply, a
//! rollback, or `ekafleet watch stop` ends it, so the watcher never undoes
//! an operator's change. Besides the interval, `POST /v1/flake-watch/check`
//! (a CI job or git forge webhook) asks for a check at once.
//!
//! A locked revision that fails to apply is not retried until the flake
//! moves on again; the failure is reported as an event.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;

use super::apply::{ApplyPipeline, WatchChange};
use super::events::{EventCategory, EventLevel};
use crate::raft::state::FlakeWatch;

/// Shortest interval a watch may poll at.
pub const MIN_INTERVAL: Duration = Duration::from_secs(30);
/// Longest interval a watch may poll at.
pub const MAX_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// The outcome of the last check, on the leader.
#[derive(Debug, Clone, Default)]
pub struct CheckStatus {
    /// Unix seconds; 0 before the first check this term.
    pub checked_at: u64,
    /// The locked reference the flake resolved to.
    pub locked_ref: String,
    /// Why the last check or apply failed, if it did.
    pub error: String,
}

/// Handle to the leader's watcher: trigger a check, read its status.
#[derive(Clone, Default)]
pub struct FlakeWatcher {
    trigger: Arc<Notify>,
    status: Arc<RwLock<CheckStatus>>,
}

impl FlakeWatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check the watched flake now, instead of at the next interval.
    pub fn check_now(&self) {
        self.trigger.notify_one();
    }

    pub async fn status(&self) -> CheckStatus {
        self.status.read().await.clone()
    }

    /// Run until `term` ends (this server stops leading).
    pub fn spawn(&self, pipeline: ApplyPipeline, term: CancellationToken) {
        let watcher = self.clone();
        tokio::spawn(async move { watcher.run(pipeline, term).await });
    }

    async fn run(self, pipeline: ApplyPipeline, term: CancellationToken) {
        *self.status.write().await = CheckStatus::default();
        // A locked reference that failed to apply, not retried until the
        // flake moves on.
        let mut failed: Option<String> = None;
        loop {
            let wait = match pipeline.raft_state.flake_watch().await {
                Some(watch) => Duration::from_secs(watch.interval_secs).max(MIN_INTERVAL),
                // Woken when a watch starts.
                None => MAX_INTERVAL,
            };
            tokio::select! {
                _ = term.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
                _ = self.trigger.notified() => {}
            }
            let Some(watch) = pipeline.raft_state.flake_watch().await else {
                continue;
            };
            tokio::select! {
                _ = term.cancelled() => return,
                _ = self.check(&pipeline, &watch, &mut failed) => {}
            }
        }
    }

    /// Lock the watched flake afresh and apply it if it moved.
    async fn check(
        &self,
        pipeline: &ApplyPipeline,
        watch: &FlakeWatch,
        failed: &mut Option<String>,
    ) {
        let locked = match super::nix::lock_flake(&watch.flake_ref, true).await {
            Ok(locked) => locked,
            Err(e) => {
                tracing::warn!(flake_ref = %watch.flake_ref, error = %e, "Cannot lock the watched flake");
                self.record(
                    String::new(),
                    format!("cannot lock {}: {e}", watch.flake_ref),
                )
                .await;
                return;
            }
        };
        let current = pipeline
            .raft_state
            .current_config()
            .await
            .map(|r| r.flake_ref);
        if current.as_deref() == Some(locked.as_str()) {
            self.record(locked, String::new()).await;
            return;
        }
        if failed.as_deref() == Some(locked.as_str()) {
            return;
        }
        tracing::info!(flake_ref = %watch.flake_ref, %locked, "Watched flake moved; applying");
        let actor = format!("flake-watch ({})", watch.set_by);
        let log = |_revision: u64, status: crate::proto::ApplyStatus, message: String| async move {
            tracing::info!(status = ?status, %message, "Flake watch apply");
            true
        };
        match pipeline
            .run(&locked, &actor, WatchChange::Keep(watch.clone()), log)
            .await
        {
            Ok(revision) => {
                *failed = None;
                pipeline
                    .event_store
                    .emit_kind(
                        "config.watch.applied",
                        EventLevel::Info,
                        EventCategory::Configuration,
                        None,
                        None,
                        &format!("Watched flake moved: applied {locked} as revision {revision}"),
                    )
                    .await;
                self.record(locked, String::new()).await;
            }
            Err(e) => {
                pipeline
                    .event_store
                    .emit_kind(
                        "config.watch.failed",
                        EventLevel::Warning,
                        EventCategory::Configuration,
                        None,
                        None,
                        &format!("Watched flake moved to {locked}, which did not apply: {e}"),
                    )
                    .await;
                *failed = Some(locked.clone());
                self.record(locked, e).await;
            }
        }
    }

    async fn record(&self, locked_ref: String, error: String) {
        *self.status.write().await = CheckStatus {
            checked_at: super::api::unix_now(),
            locked_ref,
            error,
        };
    }
}

/// How a `POST /v1/flake-watch/check` request proved it may ask for a
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookCaller {
    /// A fleet-wide bearer token with Deploy.
    Token(String),
    /// A GitHub webhook signed with the shared secret (`X-Hub-Signature-256`).
    GitHub,
    /// A GitLab webhook carrying the shared secret (`X-Gitlab-Token`).
    GitLab,
}

/// Why a check request was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HookError {
    #[error("no bearer token, X-Hub-Signature-256 or X-Gitlab-Token was sent")]
    Missing,
    #[error("invalid or expired token")]
    InvalidToken,
    #[error("the token cannot deploy to the whole fleet")]
    Forbidden,
    #[error("no webhook secret is configured (--flake-webhook-secret-file)")]
    NoSecret,
    #[error("the webhook signature or token does not match the configured secret")]
    BadSecret,
}

/// The shared secret forge webhooks prove themselves with.
#[derive(Clone, Default)]
pub struct WebhookSecret(Option<Arc<zeroize::Zeroizing<Vec<u8>>>>);

impl WebhookSecret {
    pub fn new(secret: zeroize::Zeroizing<Vec<u8>>) -> Self {
        Self(Some(Arc::new(secret)))
    }

    /// Read the secret from `path`, ignoring surrounding whitespace.
    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        let raw = zeroize::Zeroizing::new(std::fs::read(path)?);
        let text = raw.trim_ascii();
        if text.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} is empty", path.display()),
            ));
        }
        Ok(Self::new(zeroize::Zeroizing::new(text.to_vec())))
    }

    fn key(&self) -> Result<ring::hmac::Key, HookError> {
        let secret = self.0.as_ref().ok_or(HookError::NoSecret)?;
        Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret))
    }

    /// GitHub: `sha256=<hex HMAC-SHA256 of the body>`.
    fn verify_github(&self, header: &str, body: &[u8]) -> Result<(), HookError> {
        let key = self.key()?;
        let tag = header
            .strip_prefix("sha256=")
            .and_then(decode_hex)
            .ok_or(HookError::BadSecret)?;
        ring::hmac::verify(&key, body, &tag).map_err(|_| HookError::BadSecret)
    }

    /// GitLab: the secret itself, compared in constant time.
    fn verify_gitlab(&self, header: &str) -> Result<(), HookError> {
        let key = self.key()?;
        let secret = self.0.as_ref().ok_or(HookError::NoSecret)?;
        let tag = ring::hmac::sign(&key, header.as_bytes());
        ring::hmac::verify(&key, secret, tag.as_ref()).map_err(|_| HookError::BadSecret)
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Authorize a check request from its headers and body. A bearer token is
/// checked first; then a GitHub signature; then a GitLab token.
pub fn authorize_hook(
    headers: &axum::http::HeaderMap,
    body: &[u8],
    tokens: &super::rbac::TokenStore,
    secret: &WebhookSecret,
) -> Result<HookCaller, HookError> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(authorization) = header("authorization") {
        let token = authorization
            .strip_prefix("Bearer ")
            .ok_or(HookError::InvalidToken)?;
        let (role, identity) = tokens
            .authenticate_identity(token)
            .ok_or(HookError::InvalidToken)?;
        if identity.namespace.is_some() || !role.has_permission(super::rbac::Permission::Deploy) {
            return Err(HookError::Forbidden);
        }
        return Ok(HookCaller::Token(identity.description.clone()));
    }
    if let Some(signature) = header("x-hub-signature-256") {
        secret.verify_github(signature, body)?;
        return Ok(HookCaller::GitHub);
    }
    if let Some(token) = header("x-gitlab-token") {
        secret.verify_gitlab(token)?;
        return Ok(HookCaller::GitLab);
    }
    Err(HookError::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn secret() -> WebhookSecret {
        WebhookSecret::new(zeroize::Zeroizing::new(b"s3cret".to_vec()))
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, value.parse().unwrap());
        }
        map
    }

    fn github_signature(secret: &[u8], body: &[u8]) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        let tag = ring::hmac::sign(&key, body);
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256={hex}")
    }

    #[test]
    fn github_webhooks_need_a_signature_over_the_body() {
        let tokens = super::super::rbac::TokenStore::new();
        let body = br#"{"ref":"refs/heads/main"}"#;
        let good = github_signature(b"s3cret", body);
        assert_eq!(
            authorize_hook(
                &headers(&[("x-hub-signature-256", &good)]),
                body,
                &tokens,
                &secret()
            ),
            Ok(HookCaller::GitHub)
        );
        // Another body, another secret, or no secret configured.
        assert_eq!(
            authorize_hook(
                &headers(&[("x-hub-signature-256", &good)]),
                b"{}",
                &tokens,
                &secret()
            ),
            Err(HookError::BadSecret)
        );
        let other = github_signature(b"guess", body);
        assert_eq!(
            authorize_hook(
                &headers(&[("x-hub-signature-256", &other)]),
                body,
                &tokens,
                &secret()
            ),
            Err(HookError::BadSecret)
        );
        assert_eq!(
            authorize_hook(
                &headers(&[("x-hub-signature-256", &good)]),
                body,
                &tokens,
                &WebhookSecret::default()
            ),
            Err(HookError::NoSecret)
        );
        assert_eq!(
            authorize_hook(
                &headers(&[("x-hub-signature-256", "sha256=zz")]),
                body,
                &tokens,
                &secret()
            ),
            Err(HookError::BadSecret)
        );
    }

    #[test]
    fn gitlab_webhooks_need_the_secret() {
        let tokens = super::super::rbac::TokenStore::new();
        assert_eq!(
            authorize_hook(
                &headers(&[("x-gitlab-token", "s3cret")]),
                b"",
                &tokens,
                &secret()
            ),
            Ok(HookCaller::GitLab)
        );
        for wrong in ["s3cre", "s3cret2", ""] {
            assert_eq!(
                authorize_hook(
                    &headers(&[("x-gitlab-token", wrong)]),
                    b"",
                    &tokens,
                    &secret()
                ),
                Err(HookError::BadSecret),
                "{wrong:?}"
            );
        }
    }

    #[tokio::test]
    async fn bearer_tokens_need_fleet_wide_deploy() {
        use super::super::rbac::Role;
        let tokens = super::super::rbac::TokenStore::new();
        tokens.register("deploy-token", Role::Operator, "ci").await;
        tokens.register("read-token", Role::Viewer, "dash").await;
        let (deploy, read) = ("deploy-token", "read-token");
        let bearer = |t: &str| headers(&[("authorization", &format!("Bearer {t}"))]);
        assert_eq!(
            authorize_hook(&bearer(deploy), b"", &tokens, &WebhookSecret::default()),
            Ok(HookCaller::Token("ci".into()))
        );
        assert_eq!(
            authorize_hook(&bearer(read), b"", &tokens, &secret()),
            Err(HookError::Forbidden)
        );
        assert_eq!(
            authorize_hook(&bearer("nope"), b"", &tokens, &secret()),
            Err(HookError::InvalidToken)
        );
        assert_eq!(
            authorize_hook(&HeaderMap::new(), b"", &tokens, &secret()),
            Err(HookError::Missing)
        );
    }
}
