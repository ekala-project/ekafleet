//! OCI Distribution Spec registry client.
//!
//! Provides manifest fetching and blob downloading from any OCI-compliant
//! registry, with automatic token-based authentication.

use std::sync::Arc;
use std::time::Duration;

use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tokio::sync::RwLock;

use super::auth::{BearerChallenge, Credentials, TokenResponse};
use super::digest::{Digest, DigestVerifier};
use super::manifest::{ACCEPT_MANIFESTS, ManifestKind};
use super::reference::ImageReference;

/// Default per-request timeout applied to every registry HTTP request
/// (manifest, blob/layer, and token exchange). A stalled layer download must
/// not hang a service deployment indefinitely.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// HTTPS connector layered over the plain HTTP connector, providing rustls TLS
/// with a configurable root-certificate store.
type HttpsConnector =
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

/// An OCI registry client that handles authentication and content verification.
pub struct RegistryClient {
    http: Client<HttpsConnector, http_body_util::Full<Bytes>>,
    credentials: Credentials,
    /// Cached bearer tokens keyed by scope string.
    tokens: Arc<RwLock<std::collections::HashMap<String, String>>>,
    /// Per-request timeout bounding each individual manifest/blob fetch.
    request_timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("manifest not found: {0}")]
    NotFound(String),
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("manifest parse error: {0}")]
    ManifestParse(String),
    #[error("response body error: {0}")]
    Body(String),
    #[error("registry returned HTTP {status}: {message}")]
    Status { status: u16, message: String },
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    #[error("TLS configuration error: {0}")]
    Tls(String),
}

/// Result of fetching a manifest, including the raw bytes for digest verification.
pub struct ManifestResponse {
    /// Parsed manifest (single or index).
    pub kind: ManifestKind,
    /// Raw manifest bytes (for computing digest).
    pub raw: Vec<u8>,
    /// Digest of the raw manifest content.
    pub digest: Digest,
    /// Content-Type returned by the registry.
    pub media_type: String,
}

/// Result of fetching a blob.
pub struct BlobResponse {
    /// Raw blob content.
    pub data: Vec<u8>,
    /// Verified digest of the content.
    pub digest: Digest,
}

impl RegistryClient {
    /// Create a new registry client with the given credentials and the default
    /// per-request timeout, trusting the host's platform root certificates.
    pub fn new(credentials: Credentials) -> Self {
        Self::with_timeout(credentials, DEFAULT_REQUEST_TIMEOUT)
    }

    /// Create a registry client with an explicit per-request timeout, trusting
    /// the host's platform root certificates.
    pub fn with_timeout(credentials: Credentials, request_timeout: Duration) -> Self {
        let http = Self::build_client(Self::platform_root_store());
        Self {
            http,
            credentials,
            tokens: Arc::new(RwLock::new(std::collections::HashMap::new())),
            request_timeout,
        }
    }

    /// Create a registry client that trusts additional CA certificates loaded
    /// from a PEM bundle, in addition to the host's platform roots.
    ///
    /// This lets the agent pull from registries fronted by a private/internal
    /// certificate authority whose root is not in the system trust store.
    /// `ca_bundle_pem` is the concatenated PEM of one or more CA certificates.
    pub fn with_ca_bundle(
        credentials: Credentials,
        request_timeout: Duration,
        ca_bundle_pem: &[u8],
    ) -> Result<Self, RegistryError> {
        let mut roots = Self::platform_root_store();
        let mut reader = std::io::BufReader::new(ca_bundle_pem);
        let mut added = 0usize;
        for cert in crate::ca::pki::pem_certs(&mut reader) {
            let cert = cert.map_err(|e| RegistryError::Tls(format!("invalid CA PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| RegistryError::Tls(format!("rejected CA certificate: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(RegistryError::Tls(
                "CA bundle contained no certificates".to_string(),
            ));
        }

        Ok(Self {
            http: Self::build_client(roots),
            credentials,
            tokens: Arc::new(RwLock::new(std::collections::HashMap::new())),
            request_timeout,
        })
    }

    /// Build a root certificate store seeded with the host's platform trust
    /// anchors. Certificates the platform reports that rustls cannot parse are
    /// skipped rather than aborting client construction.
    fn platform_root_store() -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        roots
    }

    /// Construct the underlying HTTPS client from a root certificate store.
    fn build_client(
        roots: rustls::RootCertStore,
    ) -> Client<HttpsConnector, http_body_util::Full<Bytes>> {
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_all_versions()
            .build();
        Client::builder(TokioExecutor::new()).build(https)
    }

    /// Send a request under the configured per-request timeout, mapping an
    /// elapsed deadline to [`RegistryError::Timeout`].
    async fn send(
        &self,
        req: hyper::Request<http_body_util::Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, RegistryError> {
        match tokio::time::timeout(self.request_timeout, self.http.request(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(RegistryError::Http(e.to_string())),
            Err(_) => Err(RegistryError::Timeout(self.request_timeout)),
        }
    }

    /// Fetch a manifest (or image index) for the given image reference.
    pub async fn fetch_manifest(
        &self,
        image: &ImageReference,
    ) -> Result<ManifestResponse, RegistryError> {
        let reference = image.api_reference();
        let url = format!(
            "https://{}/v2/{}/manifests/{reference}",
            image.api_host(),
            image.repository
        );
        let scope = format!("repository:{}:pull", image.repository);

        let accept = ACCEPT_MANIFESTS.join(", ");
        let body = self
            .authenticated_get(&url, &scope, Some(&accept), MAX_MANIFEST_BYTES)
            .await?;

        let media_type = body.media_type.clone();
        let raw = body.data;
        let digest = Digest::from_bytes(&raw);

        // If the reference specified a digest, verify it matches.
        if let Some(expected) = &image.digest
            && &digest != expected
        {
            return Err(RegistryError::DigestMismatch {
                expected: expected.to_string(),
                actual: digest.to_string(),
            });
        }

        let kind = ManifestKind::from_json(&media_type, &raw)
            .map_err(|e| RegistryError::ManifestParse(e.to_string()))?;

        Ok(ManifestResponse {
            kind,
            raw,
            digest,
            media_type,
        })
    }

    /// Fetch a blob by digest (e.g. config or layer).
    pub async fn fetch_blob(
        &self,
        image: &ImageReference,
        expected_digest: &Digest,
    ) -> Result<BlobResponse, RegistryError> {
        let url = format!(
            "https://{}/v2/{}/blobs/{}",
            image.api_host(),
            image.repository,
            expected_digest
        );
        let scope = format!("repository:{}:pull", image.repository);

        let body = self
            .authenticated_get(&url, &scope, None, MAX_BLOB_BYTES)
            .await?;

        // Verify digest
        let mut verifier = DigestVerifier::new(expected_digest.clone());
        verifier.update(&body.data);
        let digest = verifier
            .finish()
            .map_err(|e| RegistryError::DigestMismatch {
                expected: e.expected.to_string(),
                actual: e.computed.to_string(),
            })?;

        Ok(BlobResponse {
            data: body.data,
            digest,
        })
    }

    /// Check if a manifest exists (HEAD request). Returns the digest if found.
    pub async fn head_manifest(
        &self,
        image: &ImageReference,
    ) -> Result<Option<Digest>, RegistryError> {
        let reference = image.api_reference();
        let url = format!(
            "https://{}/v2/{}/manifests/{reference}",
            image.api_host(),
            image.repository
        );
        let scope = format!("repository:{}:pull", image.repository);

        let token = self.get_token(image.api_host(), &scope).await?;

        let accept = ACCEPT_MANIFESTS.join(", ");
        let req = hyper::Request::builder()
            .method("HEAD")
            .uri(&url)
            .header("Accept", &accept);

        let req = if let Some(t) = &token {
            req.header("Authorization", format!("Bearer {t}"))
        } else {
            req
        };

        let req = req
            .body(http_body_util::Full::new(Bytes::new()))
            .map_err(|e| RegistryError::Http(e.to_string()))?;

        let resp = self.send(req).await?;

        match resp.status().as_u16() {
            200 => {
                // Parse digest from Docker-Content-Digest header
                if let Some(dcd) = resp.headers().get("docker-content-digest") {
                    let digest: Digest = dcd
                        .to_str()
                        .map_err(|e| RegistryError::Http(e.to_string()))?
                        .parse()
                        .map_err(|e: super::digest::DigestError| {
                            RegistryError::Http(e.to_string())
                        })?;
                    Ok(Some(digest))
                } else {
                    // No digest header; we'd need a full GET to compute it
                    Ok(None)
                }
            }
            404 => Ok(None),
            status => Err(RegistryError::Status {
                status,
                message: "HEAD manifest failed".to_string(),
            }),
        }
    }

    /// Perform an authenticated GET request, handling 401 → token exchange.
    async fn authenticated_get(
        &self,
        url: &str,
        scope: &str,
        accept: Option<&str>,
        limit: usize,
    ) -> Result<AuthenticatedResponse, RegistryError> {
        // Try with cached token first
        let token = self.get_token_cached(scope).await;
        let resp = self.do_get(url, token.as_deref(), accept, limit).await?;

        if resp.status == 401 {
            // Parse Www-Authenticate and exchange for a token
            let challenge = resp
                .www_authenticate
                .as_deref()
                .and_then(BearerChallenge::parse)
                .ok_or_else(|| {
                    RegistryError::Auth("missing or unparseable Www-Authenticate header".into())
                })?;

            let token = self.exchange_token(&challenge, Some(scope)).await?;

            // Cache the token
            self.tokens
                .write()
                .await
                .insert(scope.to_string(), token.clone());

            // Retry with new token
            let resp = self.do_get(url, Some(&token), accept, limit).await?;

            if resp.status != 200 {
                return Err(RegistryError::Status {
                    status: resp.status,
                    message: String::from_utf8_lossy(&resp.data).into_owned(),
                });
            }
            Ok(resp)
        } else if resp.status == 200 {
            Ok(resp)
        } else if resp.status == 404 {
            Err(RegistryError::NotFound(url.to_string()))
        } else {
            Err(RegistryError::Status {
                status: resp.status,
                message: String::from_utf8_lossy(&resp.data).into_owned(),
            })
        }
    }

    async fn do_get(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        limit: usize,
    ) -> Result<AuthenticatedResponse, RegistryError> {
        let origin = url_host(url).to_string();
        let mut url = url.to_string();
        // Registries commonly redirect blob downloads to a CDN or object
        // store; credentials are only ever sent to the registry itself.
        for _ in 0..=MAX_REDIRECTS {
            let same_host = url_host(&url) == origin;
            let mut builder = hyper::Request::builder().method("GET").uri(&url);
            if let Some(accept) = accept {
                builder = builder.header("Accept", accept);
            }
            if same_host {
                if let Some(token) = bearer_token {
                    builder = builder.header("Authorization", format!("Bearer {token}"));
                } else if let Some(basic) = self.basic_auth() {
                    builder = builder.header("Authorization", basic.as_str());
                }
            }

            let req = builder
                .body(http_body_util::Full::new(Bytes::new()))
                .map_err(|e| RegistryError::Http(e.to_string()))?;

            let resp = self.send(req).await?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        RegistryError::Http(format!("HTTP {status} without a Location"))
                    })?;
                url = resolve_location(&url, location)?;
                continue;
            }
            let www_auth = resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let media_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();

            let limited = http_body_util::Limited::new(resp.into_body(), limit);
            let body = http_body_util::BodyExt::collect(limited)
                .await
                .map_err(|e| RegistryError::Body(e.to_string()))?
                .to_bytes()
                .to_vec();

            return Ok(AuthenticatedResponse {
                status,
                data: body,
                www_authenticate: www_auth,
                media_type,
            });
        }
        Err(RegistryError::Http(format!(
            "more than {MAX_REDIRECTS} redirects fetching {url}"
        )))
    }

    /// The `Authorization` value for Basic credentials, if configured.
    fn basic_auth(&self) -> Option<zeroize::Zeroizing<String>> {
        match &self.credentials {
            Credentials::Basic { username, password } => {
                let pair = zeroize::Zeroizing::new(format!("{username}:{}", password.as_str()));
                Some(zeroize::Zeroizing::new(format!(
                    "Basic {}",
                    base64_encode(&pair)
                )))
            }
            _ => None,
        }
    }

    /// Exchange credentials for a bearer token at the token endpoint: a GET
    /// (with Basic credentials, if any), or for an identity token the
    /// OAuth2 refresh-token POST.
    async fn exchange_token(
        &self,
        challenge: &BearerChallenge,
        scope: Option<&str>,
    ) -> Result<String, RegistryError> {
        let req = if let Credentials::IdentityToken(refresh) = &self.credentials {
            let mut pairs: Vec<(&str, &str)> = vec![
                ("grant_type", "refresh_token"),
                ("client_id", "ekafleet"),
                ("refresh_token", refresh.as_str()),
            ];
            if let Some(service) = &challenge.service {
                pairs.push(("service", service));
            }
            if let Some(scope) = scope.or(challenge.scope.as_deref()) {
                pairs.push(("scope", scope));
            }
            let form = zeroize::Zeroizing::new(
                pairs
                    .iter()
                    .map(|(k, v)| format!("{k}={}", form_encode(v).as_str()))
                    .collect::<Vec<_>>()
                    .join("&"),
            );
            hyper::Request::builder()
                .method("POST")
                .uri(&challenge.realm)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(http_body_util::Full::new(Bytes::from(
                    form.as_bytes().to_vec(),
                )))
        } else {
            let mut builder = hyper::Request::builder()
                .method("GET")
                .uri(challenge.token_url(scope));
            if let Some(basic) = self.basic_auth() {
                builder = builder.header("Authorization", basic.as_str());
            }
            builder.body(http_body_util::Full::new(Bytes::new()))
        }
        .map_err(|e| RegistryError::Http(e.to_string()))?;

        let resp = self.send(req).await?;

        if resp.status() != 200 {
            return Err(RegistryError::Auth(format!(
                "token endpoint returned HTTP {}",
                resp.status()
            )));
        }

        let limited = http_body_util::Limited::new(resp.into_body(), MAX_MANIFEST_BYTES);
        let body = http_body_util::BodyExt::collect(limited)
            .await
            .map_err(|e| RegistryError::Body(e.to_string()))?
            .to_bytes();

        let token_resp: TokenResponse = serde_json::from_slice(&body)
            .map_err(|e| RegistryError::Auth(format!("token response parse error: {e}")))?;

        Ok(token_resp.token)
    }

    /// Try to get a token from an initial unauthenticated request to the registry.
    async fn get_token(
        &self,
        registry: &str,
        scope: &str,
    ) -> Result<Option<String>, RegistryError> {
        // Check cache first
        if let Some(token) = self.get_token_cached(scope).await {
            return Ok(Some(token));
        }

        // Probe the registry to get the auth challenge
        let probe_url = format!("https://{registry}/v2/");
        let resp = self
            .do_get(&probe_url, None, None, MAX_MANIFEST_BYTES)
            .await?;

        if resp.status == 200 {
            // No auth needed
            return Ok(None);
        }

        if resp.status == 401
            && let Some(challenge) = resp
                .www_authenticate
                .as_deref()
                .and_then(BearerChallenge::parse)
        {
            let token = self.exchange_token(&challenge, Some(scope)).await?;
            self.tokens
                .write()
                .await
                .insert(scope.to_string(), token.clone());
            return Ok(Some(token));
        }

        Ok(None)
    }

    async fn get_token_cached(&self, scope: &str) -> Option<String> {
        self.tokens.read().await.get(scope).cloned()
    }
}

struct AuthenticatedResponse {
    status: u16,
    data: Vec<u8>,
    www_authenticate: Option<String>,
    media_type: String,
}

/// `application/x-www-form-urlencoded` encoding of one value.
fn form_encode(value: &str) -> zeroize::Zeroizing<String> {
    let mut out = zeroize::Zeroizing::new(String::with_capacity(value.len()));
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Redirects followed per request.
const MAX_REDIRECTS: usize = 5;

/// Largest manifest (or error/probe body) accepted from a registry.
const MAX_MANIFEST_BYTES: usize = 4 << 20;

/// Largest blob accepted from a registry; blobs are held in memory.
const MAX_BLOB_BYTES: usize = 4 << 30;

/// The `host[:port]` of an absolute URL.
fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or_default()
}

/// Resolve a `Location` header against the URL that returned it. Only
/// HTTPS targets are followed.
fn resolve_location(base: &str, location: &str) -> Result<String, RegistryError> {
    let target = if location.contains("://") {
        location.to_string()
    } else if location.starts_with('/') {
        format!("https://{}{location}", url_host(base))
    } else {
        return Err(RegistryError::Http(format!(
            "unsupported redirect target {location}"
        )));
    };
    if !target.starts_with("https://") {
        return Err(RegistryError::Http(format!(
            "refusing to follow a redirect to {target}"
        )));
    }
    Ok(target)
}

/// Minimal base64 encoder (standard alphabet, with padding).
fn base64_encode(input: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);

        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }

        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_basic() {
        assert_eq!(base64_encode("hello"), "aGVsbG8=");
        assert_eq!(base64_encode("user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(""), "");
        assert_eq!(base64_encode("a"), "YQ==");
        assert_eq!(base64_encode("ab"), "YWI=");
        assert_eq!(base64_encode("abc"), "YWJj");
    }

    #[test]
    fn form_values_are_percent_encoded() {
        assert_eq!(
            form_encode("repository:a/b:pull x").as_str(),
            "repository%3Aa%2Fb%3Apull+x"
        );
    }

    #[test]
    fn redirects_resolve_to_https_only() {
        assert_eq!(url_host("https://ghcr.io/v2/x/blobs/sha256:1"), "ghcr.io");
        assert_eq!(url_host("https://reg:5000/v2/"), "reg:5000");
        assert_eq!(
            resolve_location("https://reg:5000/v2/a/blobs/b", "/store/b?sig=1").unwrap(),
            "https://reg:5000/store/b?sig=1"
        );
        assert_eq!(
            resolve_location("https://ghcr.io/v2/a", "https://cdn.example/b").unwrap(),
            "https://cdn.example/b"
        );
        assert!(resolve_location("https://ghcr.io/v2/a", "http://cdn.example/b").is_err());
        assert!(resolve_location("https://ghcr.io/v2/a", "relative/b").is_err());
    }

    #[test]
    fn creates_with_anonymous() {
        let _client = RegistryClient::new(Credentials::Anonymous);
    }

    #[test]
    fn creates_with_basic() {
        let _client = RegistryClient::new(Credentials::Basic {
            username: "user".to_string(),
            password: zeroize::Zeroizing::new("pass".to_string()),
        });
    }

    #[test]
    fn default_timeout_is_applied() {
        let client = RegistryClient::new(Credentials::Anonymous);
        assert_eq!(client.request_timeout, DEFAULT_REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn request_times_out() {
        // A listener that accepts connections but never sends a response, so the
        // request hangs until the per-request timeout elapses.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                // Hold the connection open without ever replying.
                tokio::spawn(async move {
                    let _held = stream;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });

        let client =
            RegistryClient::with_timeout(Credentials::Anonymous, Duration::from_millis(100));
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/v2/"))
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        match client.send(req).await {
            Err(RegistryError::Timeout(_)) => {}
            Err(other) => panic!("expected timeout, got {other:?}"),
            Ok(_) => panic!("expected timeout, got a successful response"),
        }
    }

    #[test]
    fn ca_bundle_rejects_empty_pem() {
        match RegistryClient::with_ca_bundle(
            Credentials::Anonymous,
            DEFAULT_REQUEST_TIMEOUT,
            b"not a certificate",
        ) {
            Err(RegistryError::Tls(_)) => {}
            Err(other) => panic!("expected TLS error, got {other:?}"),
            Ok(_) => panic!("expected TLS error for a bundle with no certificates"),
        }
    }

    #[test]
    fn ca_bundle_accepts_valid_certificate() {
        // A self-signed CA certificate in PEM form.
        let cert = rcgen::generate_simple_self_signed(vec!["registry.internal".to_string()])
            .expect("generate self-signed cert");
        let pem = cert.cert.pem();
        let client = RegistryClient::with_ca_bundle(
            Credentials::Anonymous,
            DEFAULT_REQUEST_TIMEOUT,
            pem.as_bytes(),
        )
        .expect("valid CA bundle must build a client");
        assert_eq!(client.request_timeout, DEFAULT_REQUEST_TIMEOUT);
    }
}
