//! OpenID Connect single sign-on.
//!
//! `ekafleet login` signs a person in at the fleet's identity provider (the
//! device flow, or the authorization code flow with PKCE in a browser) and
//! hands the ID token to the server. The server verifies it ([`verify`]:
//! signature against the provider's JWKS, issuer, audience, expiry, nonce),
//! maps its claims to a role and namespace ([`mapping`]), and mints a
//! short-lived ACL token for it. Nothing here trusts the ID token's own
//! header for key material, and only asymmetric signature algorithms are
//! accepted.

pub mod http;
pub mod jws;
pub mod login;
pub mod mapping;
pub mod verify;

#[cfg(test)]
#[path = "../../tests/common/mock_idp.rs"]
pub(crate) mod mock_idp;

use std::time::Duration;

pub use mapping::RoleMapping;

/// Lifetime of the ACL token a login mints, unless configured.
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(8 * 3600);

/// Bounds on the configured token lifetime: sign-ins are meant to be
/// short-lived, and a token cannot outlive a week.
pub const MIN_TOKEN_TTL: Duration = Duration::from_secs(60);
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(7 * 86400);

/// Scopes asked for when none are configured.
pub const DEFAULT_SCOPES: &[&str] = &["openid", "profile", "email"];

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("invalid OIDC setting: {0}")]
    Config(String),
    #[error("identity provider: {0}")]
    Provider(String),
    #[error("malformed ID token: {0}")]
    Malformed(String),
    #[error("ID token algorithm '{0}' is not accepted")]
    Algorithm(String),
    #[error("no usable key '{0}' in the identity provider's JWKS")]
    UnknownKey(String),
    #[error("invalid ID token signature")]
    BadSignature,
    #[error("ID token issuer '{0}' is not the configured issuer")]
    Issuer(String),
    #[error("ID token audience is not accepted")]
    Audience,
    #[error("ID token has expired")]
    Expired,
    #[error("ID token is not valid yet")]
    NotYetValid,
    #[error("ID token nonce: {0}")]
    Nonce(String),
    #[error("this ID token was already used to log in")]
    Replayed,
    #[error("no role mapping matches {0}")]
    Unmapped(String),
    #[error("login: {0}")]
    Login(String),
}

impl OidcError {
    /// Whether the identity provider (not the caller) is at fault: it could
    /// not be reached or answered something unusable.
    pub fn is_provider(&self) -> bool {
        matches!(self, Self::Provider(_))
    }
}

/// How a server accepts OIDC sign-ins.
#[derive(Debug, Clone)]
pub struct OidcSettings {
    /// The issuer, exactly as ID tokens name it (an `https://` URL).
    pub issuer: String,
    /// The OAuth client `ekafleet login` signs in as (a public client).
    pub client_id: String,
    /// Audiences an ID token may be for; the client ID when empty.
    pub audiences: Vec<String>,
    /// Scopes `ekafleet login` asks for; `openid` is always among them.
    pub scopes: Vec<String>,
    /// Lifetime of the minted ACL token.
    pub token_ttl: Duration,
    /// Claim → role and namespace; the first that matches decides.
    pub role_mappings: Vec<RoleMapping>,
    /// More CA certificates (PEM) to trust for the identity provider,
    /// besides the system roots.
    pub ca_pem: Option<String>,
}

impl OidcSettings {
    /// Check the settings and fill in defaults: the audience defaults to
    /// the client ID, and `openid` is added to the scopes.
    pub fn validated(mut self) -> Result<Self, OidcError> {
        http::check_https_url(&self.issuer)
            .map_err(|e| OidcError::Config(format!("issuer: {e}")))?;
        if self.issuer.contains(['?', '#']) {
            return Err(OidcError::Config(
                "issuer: no query or fragment allowed".into(),
            ));
        }
        if self.client_id.trim().is_empty() {
            return Err(OidcError::Config("a client ID is required".into()));
        }
        self.audiences.retain(|a| !a.trim().is_empty());
        if self.audiences.is_empty() {
            self.audiences.push(self.client_id.clone());
        }
        self.scopes.retain(|s| !s.trim().is_empty());
        if self.scopes.is_empty() {
            self.scopes = DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect();
        }
        if let Some(bad) = self.scopes.iter().find(|s| s.contains(char::is_whitespace)) {
            return Err(OidcError::Config(format!(
                "scope {bad:?} contains whitespace"
            )));
        }
        if !self.scopes.iter().any(|s| s == "openid") {
            self.scopes.insert(0, "openid".into());
        }
        if !(MIN_TOKEN_TTL..=MAX_TOKEN_TTL).contains(&self.token_ttl) {
            return Err(OidcError::Config(format!(
                "token TTL {}s is outside {}s..={}s",
                self.token_ttl.as_secs(),
                MIN_TOKEN_TTL.as_secs(),
                MAX_TOKEN_TTL.as_secs()
            )));
        }
        if self.role_mappings.is_empty() {
            return Err(OidcError::Config(
                "at least one role mapping is required, or no one could log in".into(),
            ));
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::rbac::Role;

    fn settings() -> OidcSettings {
        OidcSettings {
            issuer: "https://idp.example.com".into(),
            client_id: "ekafleet".into(),
            audiences: Vec::new(),
            scopes: Vec::new(),
            token_ttl: DEFAULT_TOKEN_TTL,
            role_mappings: vec!["groups=ops:operator".parse().unwrap()],
            ca_pem: None,
        }
    }

    #[test]
    fn settings_are_checked_and_defaulted() {
        let s = settings().validated().unwrap();
        assert_eq!(s.audiences, ["ekafleet"]);
        assert_eq!(s.scopes, ["openid", "profile", "email"]);
        assert_eq!(s.role_mappings[0].role, Role::Operator);

        let s = OidcSettings {
            scopes: vec!["groups".into()],
            ..settings()
        }
        .validated()
        .unwrap();
        assert_eq!(s.scopes, ["openid", "groups"]);

        for bad in [
            OidcSettings {
                issuer: "http://idp.example.com".into(),
                ..settings()
            },
            OidcSettings {
                issuer: "https://idp.example.com/?x=1".into(),
                ..settings()
            },
            OidcSettings {
                client_id: " ".into(),
                ..settings()
            },
            OidcSettings {
                token_ttl: Duration::from_secs(30 * 86400),
                ..settings()
            },
            OidcSettings {
                token_ttl: Duration::from_secs(5),
                ..settings()
            },
            OidcSettings {
                role_mappings: Vec::new(),
                ..settings()
            },
            OidcSettings {
                scopes: vec!["openid email".into()],
                ..settings()
            },
        ] {
            assert!(bad.clone().validated().is_err(), "{bad:?}");
        }
    }
}
