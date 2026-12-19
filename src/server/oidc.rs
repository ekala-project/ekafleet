//! Single sign-on: an ID token from the configured identity provider is
//! verified and traded for a short-lived ACL token.
//!
//! The token's claims pick the role and namespace through the configured
//! mappings. A token no mapping matches is refused. Each ID token is
//! accepted once. A login whose ID token carries a nonce (the browser flow)
//! must present that nonce, and the nonce must be one this server issued
//! within the last ten minutes and not used before. Nonces are stateless:
//! random bytes and an expiry, under an HMAC keyed per process. Every
//! login, accepted or refused, is audited. The ID token and the minted
//! token are never logged.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tonic::Status;

use super::audit::{AuditAction, AuditLog, AuditOutcome};
use super::rbac::{OidcIdentity, Role, TokenStore, token_id};
use crate::oidc::verify::{CLOCK_SKEW, IdTokenVerifier};
use crate::oidc::{OidcError, OidcSettings, mapping};

/// How long an issued nonce is accepted.
const NONCE_TTL_SECS: u64 = 600;
/// Random bytes in a nonce.
const NONCE_RANDOM: usize = 16;
/// Most ID tokens and nonces remembered as used at once.
const MAX_SEEN: usize = 100_000;

#[derive(Debug, thiserror::Error)]
pub enum OidcLoginError {
    #[error(transparent)]
    Refused(#[from] OidcError),
    #[error("cannot record the token: {0}")]
    Store(#[from] crate::raft::RaftError),
    #[error("too many recent logins; try again later")]
    Busy,
}

impl OidcLoginError {
    /// Whether the server or the identity provider, not the caller, is at
    /// fault.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Refused(e) => e.is_provider(),
            Self::Store(_) | Self::Busy => true,
        }
    }

    pub fn into_status(self) -> Status {
        match self {
            Self::Store(e) => super::membership::write_failed(e),
            e if e.is_unavailable() => Status::unavailable(e.to_string()),
            e => Status::unauthenticated(e.to_string()),
        }
    }
}

/// What `ekafleet login` needs to sign in at the identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginConfig {
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
}

/// The ACL token a login minted, and for whom.
#[derive(Debug, Clone)]
pub struct OidcGrant {
    pub token: String,
    pub token_id: String,
    pub role: Role,
    pub namespace: Option<String>,
    pub expires_at: u64,
    pub issuer: String,
    pub subject: String,
    /// The email, username or subject the token names.
    pub name: String,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `text` without control characters, cut to `max` characters, for logs and
/// the audit trail.
fn printable(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Trades verified ID tokens for ACL tokens.
pub struct OidcAuthenticator {
    verifier: IdTokenVerifier,
    tokens: TokenStore,
    audit: AuditLog,
    nonce_key: hmac::Key,
    /// ID token digests and nonces already used, until they expire.
    seen: Mutex<HashMap<String, u64>>,
}

impl OidcAuthenticator {
    pub fn new(
        settings: OidcSettings,
        tokens: TokenStore,
        audit: AuditLog,
    ) -> Result<Self, OidcError> {
        let settings = Arc::new(settings.validated()?);
        let nonce_key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| OidcError::Config("the system RNG failed".into()))?;
        Ok(Self {
            verifier: IdTokenVerifier::new(settings)?,
            tokens,
            audit,
            nonce_key,
            seen: Mutex::default(),
        })
    }

    pub fn settings(&self) -> &OidcSettings {
        self.verifier.settings()
    }

    /// Fetch the identity provider's keys, logging (not failing) when it
    /// cannot be reached: logins fetch them again.
    pub async fn prefetch(&self) {
        match self.verifier.prefetch().await {
            Ok(keys) => tracing::info!(
                issuer = %self.settings().issuer,
                keys,
                "OIDC single sign-on enabled"
            ),
            Err(e) => tracing::warn!(
                issuer = %self.settings().issuer,
                error = %e,
                "Cannot fetch the identity provider's keys yet; OIDC logins will retry"
            ),
        }
    }

    /// How to sign in, with a fresh nonce when `nonce` is set.
    pub fn config(&self, nonce: bool) -> Result<LoginConfig, OidcLoginError> {
        let settings = self.settings();
        Ok(LoginConfig {
            issuer: settings.issuer.clone(),
            client_id: settings.client_id.clone(),
            scopes: settings.scopes.clone(),
            nonce: if nonce {
                Some(self.issue_nonce(now_epoch())?)
            } else {
                None
            },
        })
    }

    fn issue_nonce(&self, now: u64) -> Result<String, OidcLoginError> {
        let mut data = vec![0u8; NONCE_RANDOM];
        SystemRandom::new()
            .fill(&mut data)
            .map_err(|_| OidcError::Login("the system RNG failed".into()))?;
        data.extend_from_slice(&(now + NONCE_TTL_SECS).to_be_bytes());
        let tag = hmac::sign(&self.nonce_key, &data);
        data.extend_from_slice(tag.as_ref());
        Ok(B64.encode(data))
    }

    /// When `nonce`, issued by this server, expires; refused if it is not
    /// one or has expired.
    fn check_nonce(&self, nonce: &str, now: u64) -> Result<u64, OidcError> {
        let bad = || OidcError::Nonce("not issued by this server, or expired".into());
        let data = B64.decode(nonce).map_err(|_| bad())?;
        if data.len() != NONCE_RANDOM + 8 + hmac::HMAC_SHA256.digest_algorithm().output_len() {
            return Err(bad());
        }
        let (signed, tag) = data.split_at(NONCE_RANDOM + 8);
        hmac::verify(&self.nonce_key, signed, tag).map_err(|_| bad())?;
        let expires_at = u64::from_be_bytes(signed[NONCE_RANDOM..].try_into().map_err(|_| bad())?);
        if now >= expires_at {
            return Err(bad());
        }
        Ok(expires_at)
    }

    /// Remember `key` as used until `until`; false if it already was.
    fn first_use(&self, key: &str, until: u64, now: u64) -> Result<bool, OidcLoginError> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, expires| *expires > now);
        if seen.contains_key(key) {
            return Ok(false);
        }
        if seen.len() >= MAX_SEEN {
            return Err(OidcLoginError::Busy);
        }
        seen.insert(key.to_string(), until);
        Ok(true)
    }

    fn forget(&self, keys: &[&str]) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        for key in keys {
            seen.remove(*key);
        }
    }

    /// Verify `id_token` and mint an ACL token for it. `nonce` is the one
    /// the token was requested with (empty for a device login). `source`
    /// is recorded in the audit trail.
    pub async fn login(
        &self,
        id_token: &str,
        nonce: &str,
        source: Option<IpAddr>,
    ) -> Result<OidcGrant, OidcLoginError> {
        self.login_at(id_token, nonce, source, now_epoch()).await
    }

    async fn login_at(
        &self,
        id_token: &str,
        nonce: &str,
        source: Option<IpAddr>,
        now: u64,
    ) -> Result<OidcGrant, OidcLoginError> {
        let mut actor = "oidc".to_string();
        let result = self.mint(id_token, nonce, now, &mut actor).await;
        match &result {
            Ok(grant) => {
                let scope = match &grant.namespace {
                    Some(ns) => format!("{}@{ns}", grant.role.name()),
                    None => grant.role.name(),
                };
                tracing::info!(
                    issuer = %grant.issuer,
                    subject = %grant.subject,
                    name = %grant.name,
                    token_id = %grant.token_id,
                    role = %scope,
                    expires_at = grant.expires_at,
                    "OIDC login"
                );
                self.audit
                    .record(
                        &actor,
                        AuditAction::OidcLogin,
                        &grant.token_id,
                        &super::access_audit::detail(
                            &format!("{scope} token until {}", grant.expires_at),
                            source,
                        ),
                        AuditOutcome::Success,
                    )
                    .await;
            }
            Err(e) => {
                let reason = printable(&e.to_string(), 256);
                tracing::warn!(actor = %actor, source = ?source, error = %reason, "OIDC login refused");
                let outcome = if e.is_unavailable() {
                    AuditOutcome::Failed
                } else {
                    AuditOutcome::Denied
                };
                self.audit
                    .record(
                        &actor,
                        AuditAction::OidcLogin,
                        "id-token",
                        &super::access_audit::detail(&reason, source),
                        outcome,
                    )
                    .await;
            }
        }
        result
    }

    async fn mint(
        &self,
        id_token: &str,
        nonce: &str,
        now: u64,
        actor: &mut String,
    ) -> Result<OidcGrant, OidcLoginError> {
        let claims = self.verifier.verify(id_token, now).await?;
        let name = claims.display_name();
        *actor = if name == claims.subject {
            format!("oidc:{}", claims.subject)
        } else {
            format!("oidc:{} ({name})", claims.subject)
        };

        // A token requested with a nonce (the browser flow) must carry it,
        // and a token carrying one must come with it.
        let nonce_until = match (nonce.is_empty(), claims.nonce.as_deref()) {
            (true, None) => None,
            (true, Some(_)) => {
                return Err(
                    OidcError::Nonce("the ID token carries a nonce; send it".into()).into(),
                );
            }
            (false, None) => {
                return Err(OidcError::Nonce("the ID token carries no nonce".into()).into());
            }
            (false, Some(carried)) if carried != nonce => {
                return Err(OidcError::Nonce("it does not match the ID token's".into()).into());
            }
            (false, Some(_)) => Some(self.check_nonce(nonce, now)?),
        };

        let settings = self.settings();
        let mapping = mapping::first_match(&settings.role_mappings, &claims.claims)
            .ok_or_else(|| OidcError::Unmapped(name.clone()))?;

        let digest = ring::digest::digest(&ring::digest::SHA256, id_token.as_bytes());
        let token_key = format!("id:{}", hex(digest.as_ref()));
        let nonce_key = format!("nonce:{nonce}");
        if !self.first_use(
            &token_key,
            claims.expires_at.saturating_add(CLOCK_SKEW),
            now,
        )? {
            return Err(OidcError::Replayed.into());
        }
        if let Some(until) = nonce_until
            && !self.first_use(&nonce_key, until, now)?
        {
            return Err(OidcError::Replayed.into());
        }

        let mut bytes = [0u8; 32];
        if SystemRandom::new().fill(&mut bytes).is_err() {
            self.forget(&[&token_key, &nonce_key]);
            return Err(OidcError::Login("the system RNG failed".into()).into());
        }
        let token = hex(&bytes);
        let ttl = settings.token_ttl.as_secs();
        let registered = self
            .tokens
            .register_oidc(
                &token,
                mapping.role,
                &format!("oidc: {name}"),
                ttl,
                mapping.namespace.clone(),
                OidcIdentity {
                    issuer: claims.issuer.clone(),
                    subject: claims.subject.clone(),
                },
            )
            .await;
        if let Err(e) = registered {
            // The ID token may be tried again once the store is writable.
            self.forget(&[&token_key, &nonce_key]);
            return Err(e.into());
        }
        Ok(OidcGrant {
            token_id: token_id(&token),
            token,
            role: mapping.role,
            namespace: mapping.namespace.clone(),
            expires_at: now + ttl,
            issuer: claims.issuer,
            subject: claims.subject,
            name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::mock_idp::{MockIdp, MockKey};
    use serde_json::json;

    async fn authenticator(idp: &MockIdp, mappings: &[&str]) -> (OidcAuthenticator, TokenStore) {
        let tokens = TokenStore::new();
        let settings = OidcSettings {
            issuer: idp.issuer.clone(),
            client_id: "ekafleet".into(),
            audiences: Vec::new(),
            scopes: Vec::new(),
            token_ttl: std::time::Duration::from_secs(3600),
            role_mappings: mappings.iter().map(|m| m.parse().unwrap()).collect(),
            ca_pem: Some(idp.ca_pem.clone()),
        };
        let auth = OidcAuthenticator::new(settings, tokens.clone(), AuditLog::new()).unwrap();
        (auth, tokens)
    }

    async fn audited(auth: &OidcAuthenticator) -> Vec<super::super::audit::AuditEntry> {
        auth.audit
            .query(&super::super::audit::AuditQuery::default())
            .await
            .into_iter()
            .filter(|e| e.action == AuditAction::OidcLogin)
            .collect()
    }

    #[tokio::test]
    async fn a_mapped_login_mints_a_namespace_scoped_token() {
        let idp = MockIdp::start().await;
        let (auth, tokens) = authenticator(
            &idp,
            &["groups=platform:admin", "groups=team-a:operator@team-a"],
        )
        .await;
        let source = Some(IpAddr::from([192, 0, 2, 7]));
        let grant = auth.login(&idp.token(json!({})), "", source).await.unwrap();
        assert_eq!(grant.role, Role::Operator);
        assert_eq!(grant.namespace.as_deref(), Some("team-a"));
        assert_eq!(grant.subject, "alice-0001");
        assert_eq!(grant.name, "alice@example.com");
        assert_eq!(grant.token.len(), 64);
        assert_eq!(grant.token_id, token_id(&grant.token));
        assert!(grant.expires_at > now_epoch() + 3500);

        let (role, identity) = tokens.authenticate_identity(&grant.token).unwrap();
        assert_eq!(role, Role::Operator);
        assert_eq!(identity.namespace.as_deref(), Some("team-a"));
        assert_eq!(identity.description, "oidc: alice@example.com");
        let listed = tokens.list().await;
        assert_eq!(
            listed[0].oidc,
            Some(OidcIdentity {
                issuer: idp.issuer.clone(),
                subject: "alice-0001".into()
            })
        );
        assert_eq!(listed[0].expires_at, Some(grant.expires_at));

        let entries = audited(&auth).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].outcome, AuditOutcome::Success);
        assert_eq!(entries[0].actor, "oidc:alice-0001 (alice@example.com)");
        assert_eq!(entries[0].resource, grant.token_id);
        assert!(entries[0].detail.contains("operator@team-a"));
        assert!(entries[0].detail.contains("192.0.2.7"));
        assert!(!entries[0].detail.contains(&grant.token));
    }

    #[tokio::test]
    async fn unmapped_forged_and_replayed_tokens_are_refused_and_audited() {
        let idp = MockIdp::start().await;
        let (auth, tokens) = authenticator(&idp, &["groups=platform:admin"]).await;

        // No mapping matches team-a.
        let err = auth
            .login(&idp.token(json!({})), "", None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcLoginError::Refused(OidcError::Unmapped(_))),
            "{err}"
        );
        assert_eq!(err.into_status().code(), tonic::Code::Unauthenticated);

        // Signed by a key the provider does not publish.
        let forged = MockKey::es256("rsa-1").sign(&idp.claims(json!({"groups": ["platform"]})));
        let err = auth.login(&forged, "", None).await.unwrap_err();
        assert!(matches!(err, OidcLoginError::Refused(_)), "{err}");

        // For another client.
        let other = idp.token(json!({"groups": ["platform"], "aud": "other-client"}));
        assert!(matches!(
            auth.login(&other, "", None).await,
            Err(OidcLoginError::Refused(OidcError::Audience))
        ));

        // A good token works once.
        let good = idp.token(json!({"groups": ["platform"]}));
        let grant = auth.login(&good, "", None).await.unwrap();
        assert_eq!(grant.role, Role::Admin);
        assert_eq!(grant.namespace, None);
        assert!(matches!(
            auth.login(&good, "", None).await,
            Err(OidcLoginError::Refused(OidcError::Replayed))
        ));
        assert_eq!(tokens.list().await.len(), 1);

        let entries = audited(&auth).await;
        let denied: Vec<_> = entries
            .iter()
            .filter(|e| e.outcome == AuditOutcome::Denied)
            .collect();
        assert_eq!(denied.len(), 4, "{entries:?}");
        assert!(denied.iter().any(|e| e.detail.contains("no role mapping")));
        assert!(denied.iter().any(|e| e.detail.contains("already used")));
        // Unverified tokens name no one.
        assert!(denied.iter().any(|e| e.actor == "oidc"));
    }

    #[tokio::test]
    async fn nonces_bind_browser_logins() {
        let idp = MockIdp::start().await;
        let (auth, _) = authenticator(&idp, &["groups=team-a:viewer"]).await;
        let now = now_epoch();
        let nonce = auth.config(true).unwrap().nonce.unwrap();
        assert_eq!(auth.config(false).unwrap().nonce, None);
        assert!(auth.check_nonce(&nonce, now).is_ok());

        let with_nonce = |n: &str| idp.token(json!({"nonce": n}));
        // The token's nonce must be sent, and must match.
        assert!(matches!(
            auth.login(&with_nonce(&nonce), "", None).await,
            Err(OidcLoginError::Refused(OidcError::Nonce(_)))
        ));
        assert!(matches!(
            auth.login(&idp.token(json!({})), &nonce, None).await,
            Err(OidcLoginError::Refused(OidcError::Nonce(_)))
        ));
        let other = auth.config(true).unwrap().nonce.unwrap();
        assert!(matches!(
            auth.login(&with_nonce(&nonce), &other, None).await,
            Err(OidcLoginError::Refused(OidcError::Nonce(_)))
        ));
        // A nonce this server did not issue is refused.
        let made_up = B64.encode([0u8; NONCE_RANDOM + 8 + 32]);
        assert!(matches!(
            auth.login(&with_nonce(&made_up), &made_up, None).await,
            Err(OidcLoginError::Refused(OidcError::Nonce(_)))
        ));
        let mut tampered = B64.decode(&nonce).unwrap();
        tampered[0] ^= 1;
        assert!(auth.check_nonce(&B64.encode(tampered), now).is_err());
        assert!(auth.check_nonce("short", now).is_err());
        // Nonces expire.
        assert!(auth.check_nonce(&nonce, now + NONCE_TTL_SECS + 1).is_err());

        let grant = auth.login(&with_nonce(&nonce), &nonce, None).await.unwrap();
        assert_eq!(grant.role, Role::Viewer);
        // A nonce is used once, even in another ID token.
        assert!(matches!(
            auth.login(&with_nonce(&nonce), &nonce, None).await,
            Err(OidcLoginError::Refused(OidcError::Replayed))
        ));
    }

    #[tokio::test]
    async fn an_unreachable_provider_is_unavailable_not_unauthenticated() {
        let idp = MockIdp::start().await;
        let (auth, _) = authenticator(&idp, &["groups=team-a:viewer"]).await;
        idp.state.lock().unwrap().fail = true;
        let err = auth
            .login(&idp.token(json!({})), "", None)
            .await
            .unwrap_err();
        assert!(err.is_unavailable(), "{err}");
        assert_eq!(err.into_status().code(), tonic::Code::Unavailable);
        let entries = audited(&auth).await;
        assert_eq!(entries[0].outcome, AuditOutcome::Failed);
    }

    #[test]
    fn the_used_set_is_bounded_and_forgets_expired_entries() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let idp = rt.block_on(MockIdp::start());
        let (auth, _) = rt.block_on(authenticator(&idp, &["groups=team-a:viewer"]));
        assert!(auth.first_use("a", 100, 10).unwrap());
        assert!(!auth.first_use("a", 100, 10).unwrap());
        // Expired entries are dropped.
        assert!(auth.first_use("a", 200, 100).unwrap());
        auth.seen
            .lock()
            .unwrap()
            .extend((0..MAX_SEEN).map(|i| (format!("k{i}"), 1_000)));
        assert!(matches!(
            auth.first_use("b", 1_000, 150),
            Err(OidcLoginError::Busy)
        ));
        assert!(auth.first_use("b", 2_000, 1_000).unwrap());
    }
}
