//! GCP instance identity tokens.
//!
//! The node asks its metadata server for
//! `instance/service-accounts/default/identity?audience=<aud>&format=full`:
//! an RS256 JWT signed by Google, whose `google.compute_engine` claims name
//! the instance, project and zone. The audience is the one the server
//! handed out for this join, so a token cannot be replayed for another.
//! Google's signing keys are fetched from its JWKS endpoint (over HTTPS
//! with the shared TLS provider) and cached, or read from
//! `--gcp-identity-jwks` instead.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Deserialize;
use tokio::sync::Mutex;

use super::{CloudClaims, CloudError, CloudProvider, MAX_AGE_SECS, MAX_SKEW_SECS};

const PROVIDER: CloudProvider = CloudProvider::Gcp;

/// Google's published keys for its ID tokens.
pub const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
/// Issuers Google uses for instance identity tokens.
const ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// How long fetched keys are used before refetching.
const KEY_CACHE_TTL: Duration = Duration::from_secs(3600);
/// Least time between fetches (an unknown `kid` triggers one).
const MIN_REFETCH: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_JWKS: usize = 64 * 1024;
const MAX_TOKEN: usize = 8 * 1024;

/// RSA public keys by key id.
type Keys = HashMap<String, (Vec<u8>, Vec<u8>)>;

pub struct Verifier {
    source: Source,
}

enum Source {
    Fixed(Keys),
    Fetched { url: String, cache: Mutex<Cache> },
}

#[derive(Default)]
struct Cache {
    keys: Keys,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    #[serde(default)]
    kid: String,
    kty: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
struct Payload {
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
    google: Google,
}

#[derive(Deserialize)]
struct Google {
    compute_engine: ComputeEngine,
}

#[derive(Deserialize)]
struct ComputeEngine {
    instance_id: String,
    project_id: String,
    zone: String,
    #[serde(default)]
    instance_creation_timestamp: Option<u64>,
}

fn parse_jwks(data: &[u8]) -> Result<Keys, String> {
    let jwks: Jwks = serde_json::from_slice(data).map_err(|e| format!("invalid JWKS: {e}"))?;
    let mut keys = Keys::new();
    for key in jwks.keys.into_iter().filter(|k| k.kty == "RSA") {
        let n = B64
            .decode(&key.n)
            .map_err(|_| "invalid JWKS modulus".to_string())?;
        let e = B64
            .decode(&key.e)
            .map_err(|_| "invalid JWKS exponent".to_string())?;
        keys.insert(key.kid, (n, e));
    }
    if keys.is_empty() {
        return Err("the JWKS holds no RSA keys".into());
    }
    Ok(keys)
}

impl Verifier {
    /// Keys fetched from Google.
    pub fn google() -> Self {
        Self::fetching(GOOGLE_JWKS_URL)
    }

    /// Keys fetched from `url`.
    pub fn fetching(url: &str) -> Self {
        Self {
            source: Source::Fetched {
                url: url.to_string(),
                cache: Mutex::new(Cache::default()),
            },
        }
    }

    /// Keys from a JWKS document.
    pub fn from_jwks(data: &[u8]) -> Result<Self, CloudError> {
        Ok(Self {
            source: Source::Fixed(parse_jwks(data).map_err(CloudError::Config)?),
        })
    }

    /// The key `kid` names (any key if the token names none).
    async fn key(&self, kid: Option<&str>) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CloudError> {
        let pick = |keys: &Keys| -> Vec<(Vec<u8>, Vec<u8>)> {
            match kid {
                Some(kid) => keys.get(kid).cloned().into_iter().collect(),
                None => keys.values().cloned().collect(),
            }
        };
        let (url, cache) = match &self.source {
            Source::Fixed(keys) => return Ok(pick(keys)),
            Source::Fetched { url, cache } => (url, cache),
        };
        let mut cache = cache.lock().await;
        let fresh = cache.fetched.is_some_and(|t| t.elapsed() < KEY_CACHE_TTL);
        let found = pick(&cache.keys);
        if fresh && !found.is_empty() {
            return Ok(found);
        }
        if cache.attempted.is_some_and(|t| t.elapsed() < MIN_REFETCH) {
            return Ok(found);
        }
        cache.attempted = Some(Instant::now());
        let body =
            crate::attestation::http::fetch(hyper::Method::GET, url, &[], FETCH_TIMEOUT, MAX_JWKS)
                .await
                .map_err(CloudError::Keys)?;
        cache.keys = parse_jwks(&body).map_err(CloudError::Keys)?;
        cache.fetched = Some(Instant::now());
        tracing::debug!(keys = cache.keys.len(), %url, "Fetched Google signing keys");
        Ok(pick(&cache.keys))
    }

    /// Verify an identity token issued for `audience`, at `now`.
    pub async fn verify(
        &self,
        token: &[u8],
        audience: &str,
        now: u64,
    ) -> Result<CloudClaims, CloudError> {
        let malformed = |reason: &str| CloudError::Malformed {
            provider: PROVIDER,
            reason: reason.into(),
        };
        if token.len() > MAX_TOKEN {
            return Err(malformed("token too large"));
        }
        let token = std::str::from_utf8(token).map_err(|_| malformed("token is not text"))?;
        let token = token.trim();
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed("not a JWT"));
        };
        let header: Header = B64
            .decode(header_b64)
            .ok()
            .and_then(|h| serde_json::from_slice(&h).ok())
            .ok_or_else(|| malformed("unreadable JWT header"))?;
        if header.alg != "RS256" {
            return Err(malformed("only RS256 tokens are accepted"));
        }
        let signature = B64
            .decode(signature_b64)
            .map_err(|_| malformed("unreadable JWT signature"))?;
        let keys = self.key(header.kid.as_deref()).await?;
        if keys.is_empty() {
            return Err(CloudError::Untrusted {
                provider: PROVIDER,
                reason: "no Google signing key matches the token's key id".into(),
            });
        }
        let signed = &token.as_bytes()[..header_b64.len() + 1 + payload_b64.len()];
        let verified = keys.iter().any(|(n, e)| {
            ring::signature::RsaPublicKeyComponents { n, e }
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    signed,
                    &signature,
                )
                .is_ok()
        });
        if !verified {
            return Err(CloudError::Signature {
                provider: PROVIDER,
                reason: "RS256 signature mismatch".into(),
            });
        }
        let payload: Payload = B64
            .decode(payload_b64)
            .ok()
            .and_then(|p| serde_json::from_slice(&p).ok())
            .ok_or_else(|| {
                malformed("unreadable claims (was the token requested with format=full?)")
            })?;
        if !ISSUERS.contains(&payload.iss.as_str()) {
            return Err(CloudError::Untrusted {
                provider: PROVIDER,
                reason: format!("unexpected issuer '{}'", payload.iss),
            });
        }
        if payload.aud != audience {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the token was issued for another audience (another join)".into(),
            });
        }
        if payload.exp + MAX_SKEW_SECS <= now {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the token has expired".into(),
            });
        }
        if payload.iat > now + MAX_SKEW_SECS || payload.iat + MAX_AGE_SECS < now {
            return Err(CloudError::Stale {
                provider: PROVIDER,
                reason: "the token was not issued just now".into(),
            });
        }
        let engine = payload.google.compute_engine;
        let region = engine
            .zone
            .rsplit_once('-')
            .map(|(region, _)| region.to_string());
        Ok(CloudClaims {
            provider: PROVIDER,
            instance_id: engine.instance_id,
            account: Some(engine.project_id),
            region,
            zone: Some(engine.zone),
            launched_at: engine.instance_creation_timestamp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::testing::GoogleSigner;

    const NOW: u64 = 1_800_000_000;
    const AUD: &str = "ekafleet://fleet.internal/join/0123";

    #[tokio::test]
    async fn a_signed_token_for_this_join_yields_its_claims() {
        let google = GoogleSigner::new();
        let verifier = Verifier::from_jwks(google.jwks().as_bytes()).unwrap();
        let token = google.token(AUD, "4242", NOW - 5);
        let claims = verifier.verify(token.as_bytes(), AUD, NOW).await.unwrap();
        assert_eq!(claims.instance_id, "4242");
        assert_eq!(claims.account.as_deref(), Some("my-project"));
        assert_eq!(claims.zone.as_deref(), Some("us-central1-a"));
        assert_eq!(claims.region.as_deref(), Some("us-central1"));
    }

    #[tokio::test]
    async fn other_audiences_stale_tokens_and_foreign_keys_are_refused() {
        let google = GoogleSigner::new();
        let verifier = Verifier::from_jwks(google.jwks().as_bytes()).unwrap();

        let token = google.token("ekafleet://fleet.internal/join/other", "4242", NOW);
        assert!(matches!(
            verifier.verify(token.as_bytes(), AUD, NOW).await,
            Err(CloudError::Stale { .. })
        ));

        let old = google.token(AUD, "4242", NOW - MAX_AGE_SECS - 10);
        assert!(matches!(
            verifier.verify(old.as_bytes(), AUD, NOW).await,
            Err(CloudError::Stale { .. })
        ));

        let impostor = GoogleSigner::new();
        let forged = impostor.token(AUD, "4242", NOW);
        assert!(matches!(
            verifier.verify(forged.as_bytes(), AUD, NOW).await,
            Err(CloudError::Untrusted { .. })
        ));

        // The right key id, the wrong key.
        let forged = impostor.token_with_kid(AUD, "4242", NOW, &google.kid);
        assert!(matches!(
            verifier.verify(forged.as_bytes(), AUD, NOW).await,
            Err(CloudError::Signature { .. })
        ));

        // A tampered payload.
        let token = google.token(AUD, "4242", NOW);
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut payload: serde_json::Value =
            serde_json::from_slice(&B64.decode(&parts[1]).unwrap()).unwrap();
        payload["google"]["compute_engine"]["instance_id"] = "9999".into();
        parts[1] = B64.encode(serde_json::to_vec(&payload).unwrap());
        assert!(matches!(
            verifier.verify(parts.join(".").as_bytes(), AUD, NOW).await,
            Err(CloudError::Signature { .. })
        ));

        assert!(matches!(
            verifier.verify(b"a.b", AUD, NOW).await,
            Err(CloudError::Malformed { .. })
        ));
    }
}
