//! ID token verification: the identity provider's discovery document and
//! JWKS (cached, refetched hourly and when a token names a key not seen
//! yet), the signature, and the claims (issuer, audience, authorized
//! party, expiry, not-before, issued-at).

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::http::{OidcHttp, check_https_url};
use super::jws::{self, Jwks};
use super::{OidcError, OidcSettings};

/// Clock skew tolerated on `exp`, `nbf` and `iat`.
pub const CLOCK_SKEW: u64 = 60;
/// How long fetched keys are used before they are fetched again.
const JWKS_MAX_AGE: Duration = Duration::from_secs(3600);
/// The least time between two fetches, so unknown key IDs or an
/// unreachable provider do not turn every login into a fetch.
const JWKS_MIN_REFETCH: Duration = Duration::from_secs(30);
/// How long keys are still used while the provider cannot be reached.
const JWKS_MAX_STALE: Duration = Duration::from_secs(24 * 3600);
/// Upper bound on a subject identifier (OIDC Core: at most 255 ASCII).
const MAX_SUBJECT_LEN: usize = 255;

/// The parts of an OpenID Provider's discovery document used here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub jwks_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_methods_supported: Option<Vec<String>>,
}

/// Where `issuer` publishes its discovery document.
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Fetch and check `issuer`'s discovery document: it must name `issuer`
/// exactly, and every endpoint must be HTTPS.
pub async fn discover(http: &OidcHttp, issuer: &str) -> Result<Discovery, OidcError> {
    let discovery: Discovery = http.get_json(&discovery_url(issuer)).await?;
    if discovery.issuer != issuer {
        return Err(OidcError::Provider(format!(
            "the discovery document names issuer {:?}, not {issuer:?}",
            discovery.issuer
        )));
    }
    let endpoints = [
        Some(&discovery.jwks_uri),
        discovery.authorization_endpoint.as_ref(),
        discovery.token_endpoint.as_ref(),
        discovery.device_authorization_endpoint.as_ref(),
    ];
    for endpoint in endpoints.into_iter().flatten() {
        check_https_url(endpoint).map_err(|e| OidcError::Provider(format!("discovery: {e}")))?;
    }
    Ok(discovery)
}

/// The verified claims of an ID token.
#[derive(Debug, Clone)]
pub struct IdClaims {
    pub issuer: String,
    pub subject: String,
    pub expires_at: u64,
    pub nonce: Option<String>,
    /// Every claim, for role mappings.
    pub claims: Map<String, Value>,
}

impl IdClaims {
    /// A name for people to recognise the user by: the email, preferred
    /// username or name the token carries, else the subject.
    pub fn display_name(&self) -> String {
        ["email", "preferred_username", "name"]
            .iter()
            .find_map(|c| self.claims.get(*c).and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.subject)
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect()
    }
}

/// A JWT NumericDate (seconds, possibly fractional) as whole seconds.
fn numeric_date(claims: &Map<String, Value>, name: &str) -> Result<Option<u64>, OidcError> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .or_else(|| value.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            .map(Some)
            .ok_or_else(|| OidcError::Malformed(format!("'{name}' is not a date"))),
    }
}

/// Check the claims of a token whose signature verified.
pub fn check_claims(
    settings: &OidcSettings,
    payload: &[u8],
    now: u64,
) -> Result<IdClaims, OidcError> {
    let claims: Map<String, Value> = serde_json::from_slice(payload)
        .map_err(|e| OidcError::Malformed(format!("claims: {e}")))?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);

    let issuer = text("iss").ok_or_else(|| OidcError::Malformed("no 'iss'".into()))?;
    if issuer != settings.issuer {
        return Err(OidcError::Issuer(issuer.chars().take(256).collect()));
    }

    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(aud)) => vec![aud.as_str()],
        Some(Value::Array(auds)) => auds.iter().filter_map(Value::as_str).collect(),
        _ => return Err(OidcError::Malformed("no 'aud'".into())),
    };
    if !audiences
        .iter()
        .any(|aud| settings.audiences.iter().any(|a| a == aud))
    {
        return Err(OidcError::Audience);
    }
    // The party the token was issued to, when named, must be ours too.
    match claims.get("azp") {
        None => {}
        Some(Value::String(azp)) if settings.audiences.iter().any(|a| a == azp) => {}
        Some(_) => return Err(OidcError::Audience),
    }

    let expires_at =
        numeric_date(&claims, "exp")?.ok_or_else(|| OidcError::Malformed("no 'exp'".into()))?;
    if now >= expires_at.saturating_add(CLOCK_SKEW) {
        return Err(OidcError::Expired);
    }
    if let Some(nbf) = numeric_date(&claims, "nbf")?
        && now.saturating_add(CLOCK_SKEW) < nbf
    {
        return Err(OidcError::NotYetValid);
    }
    let issued_at =
        numeric_date(&claims, "iat")?.ok_or_else(|| OidcError::Malformed("no 'iat'".into()))?;
    if now.saturating_add(CLOCK_SKEW) < issued_at {
        return Err(OidcError::NotYetValid);
    }

    let subject = text("sub").unwrap_or_default();
    if subject.is_empty() || subject.len() > MAX_SUBJECT_LEN || subject.contains(char::is_control) {
        return Err(OidcError::Malformed("missing or invalid 'sub'".into()));
    }
    let nonce = match claims.get("nonce") {
        None => None,
        Some(Value::String(nonce)) => Some(nonce.clone()),
        Some(_) => return Err(OidcError::Malformed("'nonce' is not a string".into())),
    };
    Ok(IdClaims {
        issuer: issuer.to_string(),
        subject: subject.to_string(),
        expires_at,
        nonce,
        claims,
    })
}

/// Verify `token` against `jwks` and check its claims.
pub fn verify_with(
    settings: &OidcSettings,
    jwks: &Jwks,
    token: &str,
    now: u64,
) -> Result<IdClaims, OidcError> {
    let jws = jws::parse(token)?;
    jws.verify(jwks)?;
    check_claims(settings, &jws.payload, now)
}

/// When fetched keys go stale (see the constants).
#[derive(Debug, Clone, Copy)]
struct KeyLimits {
    max_age: Duration,
    min_refetch: Duration,
    max_stale: Duration,
}

impl Default for KeyLimits {
    fn default() -> Self {
        Self {
            max_age: JWKS_MAX_AGE,
            min_refetch: JWKS_MIN_REFETCH,
            max_stale: JWKS_MAX_STALE,
        }
    }
}

#[derive(Default)]
struct KeyCache {
    jwks: Option<(Jwks, Instant)>,
    last_fetch: Option<Instant>,
}

/// Verifies ID tokens from the configured issuer.
pub struct IdTokenVerifier {
    settings: Arc<OidcSettings>,
    http: OidcHttp,
    limits: KeyLimits,
    // Held across a fetch, so concurrent logins wait for one fetch.
    keys: tokio::sync::Mutex<KeyCache>,
}

impl IdTokenVerifier {
    pub fn new(settings: Arc<OidcSettings>) -> Result<Self, OidcError> {
        let http = OidcHttp::new(settings.ca_pem.as_deref())?;
        Ok(Self {
            settings,
            http,
            limits: KeyLimits::default(),
            keys: tokio::sync::Mutex::default(),
        })
    }

    pub fn settings(&self) -> &OidcSettings {
        &self.settings
    }

    async fn fetch(&self) -> Result<Jwks, OidcError> {
        let discovery = discover(&self.http, &self.settings.issuer).await?;
        let jwks: Jwks = self.http.get_json(&discovery.jwks_uri).await?;
        if jwks.keys.is_empty() {
            return Err(OidcError::Provider("the JWKS holds no keys".into()));
        }
        Ok(jwks)
    }

    /// The provider's keys: cached, fetched when older than an hour, and,
    /// with `refetch`, again (at most every 30s) for a key not seen yet.
    async fn jwks(&self, refetch: bool) -> Result<Jwks, OidcError> {
        let limits = self.limits;
        let mut cache = self.keys.lock().await;
        let fresh = cache
            .jwks
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() < limits.max_age);
        let may_fetch = cache
            .last_fetch
            .is_none_or(|at| at.elapsed() >= limits.min_refetch);
        let usable = |cache: &KeyCache| {
            cache
                .jwks
                .as_ref()
                .filter(|(_, at)| at.elapsed() < limits.max_stale)
                .map(|(jwks, _)| jwks.clone())
        };
        if fresh && !(refetch && may_fetch) {
            return Ok(usable(&cache).expect("fresh keys are usable"));
        }
        if !may_fetch {
            return usable(&cache).ok_or_else(|| {
                OidcError::Provider("the identity provider's keys cannot be fetched".into())
            });
        }
        cache.last_fetch = Some(Instant::now());
        match self.fetch().await {
            Ok(jwks) => {
                tracing::info!(
                    issuer = %self.settings.issuer,
                    keys = jwks.keys.len(),
                    "Fetched the identity provider's keys"
                );
                cache.jwks = Some((jwks.clone(), Instant::now()));
                Ok(jwks)
            }
            Err(e) => match usable(&cache) {
                Some(jwks) => {
                    tracing::warn!(error = %e, "Cannot refresh the identity provider's keys; using those fetched before");
                    Ok(jwks)
                }
                None => Err(e),
            },
        }
    }

    /// Fetch the provider's keys now (e.g. at startup, to surface a
    /// misconfiguration early).
    pub async fn prefetch(&self) -> Result<usize, OidcError> {
        self.jwks(false).await.map(|jwks| jwks.keys.len())
    }

    /// Verify `token`: its algorithm, signature and claims.
    pub async fn verify(&self, token: &str, now: u64) -> Result<IdClaims, OidcError> {
        // Malformed tokens and refused algorithms cost no fetch.
        let jws = jws::parse(token)?;
        let jwks = self.jwks(false).await?;
        match jws.verify(&jwks) {
            Err(OidcError::UnknownKey(_)) => {
                // Perhaps the provider rotated its keys.
                let jwks = self.jwks(true).await?;
                jws.verify(&jwks)?;
            }
            verified => verified?,
        }
        check_claims(&self.settings, &jws.payload, now)
    }
}

#[cfg(test)]
mod tests {
    use super::super::jws::testing::Signer;
    use super::super::mock_idp::{MockIdp, MockKey};
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn settings() -> OidcSettings {
        OidcSettings {
            issuer: "https://idp.example.com".into(),
            client_id: "ekafleet".into(),
            audiences: vec!["ekafleet".into()],
            scopes: Vec::new(),
            token_ttl: super::super::DEFAULT_TOKEN_TTL,
            role_mappings: vec!["groups=ops:operator".parse().unwrap()],
            ca_pem: None,
        }
        .validated()
        .unwrap()
    }

    fn claims() -> Value {
        json!({
            "iss": "https://idp.example.com",
            "sub": "user-1",
            "aud": "ekafleet",
            "exp": NOW + 300,
            "iat": NOW - 10,
            "email": "alice@example.com",
            "groups": ["ops"],
        })
    }

    fn with(changes: Value) -> Value {
        let mut c = claims();
        for (k, v) in changes.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c
    }

    #[test]
    fn a_good_token_verifies() {
        let signer = Signer::rsa("k1");
        let jwks = Jwks {
            keys: vec![signer.jwk()],
        };
        let verified = verify_with(&settings(), &jwks, &signer.sign(&claims()), NOW).unwrap();
        assert_eq!(verified.subject, "user-1");
        assert_eq!(verified.issuer, "https://idp.example.com");
        assert_eq!(verified.expires_at, NOW + 300);
        assert_eq!(verified.display_name(), "alice@example.com");
        assert_eq!(verified.nonce, None);
    }

    #[test]
    fn a_bad_signature_is_refused() {
        let signer = Signer::rsa("k1");
        let other = Signer::p256("k1");
        let jwks = Jwks {
            keys: vec![Signer::p256("k1").jwk()],
        };
        assert!(matches!(
            verify_with(&settings(), &jwks, &other.sign(&claims()), NOW),
            Err(OidcError::BadSignature)
        ));
        // Same kid, different key type.
        assert!(matches!(
            verify_with(&settings(), &jwks, &signer.sign(&claims()), NOW),
            Err(OidcError::Algorithm(_))
        ));
    }

    #[test]
    fn issuer_audience_and_dates_are_checked() {
        let s = settings();
        let check = |c: Value| check_claims(&s, c.to_string().as_bytes(), NOW);
        assert!(check(claims()).is_ok());
        assert!(matches!(
            check(with(json!({"iss": "https://evil.example.com"}))),
            Err(OidcError::Issuer(_))
        ));
        // Issuers compare exactly.
        assert!(matches!(
            check(with(json!({"iss": "https://idp.example.com/"}))),
            Err(OidcError::Issuer(_))
        ));
        assert!(matches!(
            check(with(json!({"aud": "someone-else"}))),
            Err(OidcError::Audience)
        ));
        assert!(check(with(json!({"aud": ["someone-else", "ekafleet"]}))).is_ok());
        assert!(matches!(
            check(with(json!({"aud": ["ekafleet", "x"], "azp": "x"}))),
            Err(OidcError::Audience)
        ));
        assert!(check(with(json!({"aud": ["ekafleet", "x"], "azp": "ekafleet"}))).is_ok());
        assert!(matches!(
            check(with(json!({"exp": NOW - CLOCK_SKEW}))),
            Err(OidcError::Expired)
        ));
        // Within the skew.
        assert!(check(with(json!({"exp": NOW - CLOCK_SKEW + 1}))).is_ok());
        assert!(matches!(
            check(with(json!({"nbf": NOW + CLOCK_SKEW + 1}))),
            Err(OidcError::NotYetValid)
        ));
        assert!(check(with(json!({"nbf": NOW + CLOCK_SKEW}))).is_ok());
        assert!(matches!(
            check(with(json!({"iat": NOW + CLOCK_SKEW + 1}))),
            Err(OidcError::NotYetValid)
        ));
        // Fractional dates are fine.
        assert!(check(with(json!({"exp": (NOW + 10) as f64 + 0.5}))).is_ok());
        for missing in ["iss", "aud", "exp", "iat", "sub"] {
            assert!(
                matches!(
                    check(with(json!({ missing: null }))),
                    Err(OidcError::Malformed(_))
                ),
                "{missing}"
            );
        }
        for bad in [
            json!({"exp": "tomorrow"}),
            json!({"exp": -1}),
            json!({"sub": ""}),
            json!({"sub": "x".repeat(256)}),
            json!({"nonce": 7}),
        ] {
            assert!(check(with(bad.clone())).is_err(), "{bad}");
        }
        assert!(check_claims(&s, b"[1]", NOW).is_err());
        assert_eq!(
            check(with(json!({"nonce": "n-1"})))
                .unwrap()
                .nonce
                .as_deref(),
            Some("n-1")
        );
    }

    fn verifier_for(idp: &MockIdp) -> IdTokenVerifier {
        let settings = OidcSettings {
            issuer: idp.issuer.clone(),
            ca_pem: Some(idp.ca_pem.clone()),
            ..settings()
        };
        let mut verifier = IdTokenVerifier::new(Arc::new(settings)).unwrap();
        // Short limits, so ageing the cache needs no instant from long
        // before the machine booted.
        verifier.limits = LIMITS;
        verifier
    }

    const LIMITS: KeyLimits = KeyLimits {
        max_age: Duration::from_secs(60),
        min_refetch: Duration::from_secs(10),
        max_stale: Duration::from_secs(120),
    };

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Pretend the last fetch, and the keys it fetched, are `age` old.
    async fn age_keys(verifier: &IdTokenVerifier, age: Duration) {
        let then = Instant::now().checked_sub(age).unwrap();
        let mut cache = verifier.keys.lock().await;
        cache.last_fetch = Some(then);
        if let Some((_, at)) = cache.jwks.as_mut() {
            *at = then;
        }
    }

    #[tokio::test]
    async fn keys_are_cached_and_refetched_when_the_provider_rotates_them() {
        let idp = MockIdp::start().await;
        let verifier = verifier_for(&idp);
        let fetches = || idp.state.lock().unwrap().jwks_fetches;

        assert_eq!(verifier.prefetch().await.unwrap(), 1);
        let verified = verifier.verify(&idp.token(json!({})), unix_now()).await;
        assert_eq!(verified.unwrap().subject, "alice-0001");
        assert!(
            verifier
                .verify(&idp.token(json!({})), unix_now())
                .await
                .is_ok()
        );
        assert_eq!(fetches(), 1, "keys are cached");

        // The provider rotates to a new key. Right after a fetch a token
        // naming a key not seen yet does not refetch...
        let new_key = MockKey::es256("ec-2");
        idp.state.lock().unwrap().keys = vec![new_key.clone()];
        let token = new_key.sign(&idp.claims(json!({})));
        assert!(matches!(
            verifier.verify(&token, unix_now()).await,
            Err(OidcError::UnknownKey(_))
        ));
        assert_eq!(fetches(), 1);
        // ...but once the refetch interval has passed it does.
        age_keys(&verifier, LIMITS.min_refetch + Duration::from_secs(1)).await;
        assert!(verifier.verify(&token, unix_now()).await.is_ok());
        assert_eq!(fetches(), 2);
        // The old key is gone, and an unknown key costs no further fetch.
        let retired = MockKey::rsa("rsa-1").sign(&idp.claims(json!({})));
        assert!(matches!(
            verifier.verify(&retired, unix_now()).await,
            Err(OidcError::UnknownKey(_))
        ));
        assert_eq!(fetches(), 2);

        // While the provider is down, keys fetched before keep working
        // for a while...
        idp.state.lock().unwrap().fail = true;
        age_keys(&verifier, LIMITS.max_age + Duration::from_secs(1)).await;
        assert!(verifier.verify(&token, unix_now()).await.is_ok());
        // ...but not forever.
        age_keys(&verifier, LIMITS.max_stale + Duration::from_secs(1)).await;
        assert!(matches!(
            verifier.verify(&token, unix_now()).await,
            Err(OidcError::Provider(_))
        ));
    }

    #[tokio::test]
    async fn the_discovery_document_must_name_the_issuer() {
        let idp = MockIdp::start().await;
        let http = OidcHttp::new(Some(&idp.ca_pem)).unwrap();
        let discovery = discover(&http, &idp.issuer).await.unwrap();
        assert_eq!(discovery.jwks_uri, format!("{}/jwks", idp.issuer));
        // Asked as another issuer (here: with a trailing slash), the
        // document names the wrong one.
        assert!(matches!(
            discover(&http, &format!("{}/", idp.issuer)).await,
            Err(OidcError::Provider(_))
        ));
        // A provider the client does not trust is not talked to.
        let untrusting = OidcHttp::new(None).unwrap();
        assert!(matches!(
            discover(&untrusting, &idp.issuer).await,
            Err(OidcError::Provider(_))
        ));
        let no_keys = verifier_for(&idp);
        idp.state.lock().unwrap().keys.clear();
        assert!(matches!(
            no_keys.prefetch().await,
            Err(OidcError::Provider(_))
        ));
    }

    #[test]
    fn display_names_fall_back_to_the_subject() {
        let s = settings();
        let named = |c: Value| {
            check_claims(&s, c.to_string().as_bytes(), NOW)
                .unwrap()
                .display_name()
        };
        assert_eq!(
            named(with(json!({"email": null, "preferred_username": "alice"}))),
            "alice"
        );
        assert_eq!(named(with(json!({"email": null}))), "user-1");
        assert_eq!(named(with(json!({"email": "a\nb"}))), "ab");
    }
}
