//! A mock OpenID provider for tests. It serves discovery, the JWKS, and the
//! device and authorization code (PKCE) endpoints over HTTPS, using a CA
//! made up for the test.
//!
//! The `oidc` unit tests and `tests/workflow_oidc.rs` both use it (through
//! `#[path]`), so it uses no `ekafleet` items.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair};
use serde_json::{Value, json};

/// A 2048-bit RSA key made once per test process (PKCS#8 DER), so no
/// private key is checked in.
pub fn rsa_pkcs8() -> &'static [u8] {
    use aws_lc_rs::encoding::AsDer;
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        key.as_der().unwrap().as_ref().to_vec()
    })
}

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_CODE: &str = "device-code-1";

enum KeyKind {
    Rsa(signature::RsaKeyPair),
    Es256(signature::EcdsaKeyPair),
}

/// A signing key of the provider.
pub struct MockKey {
    pub kid: String,
    kind: KeyKind,
}

impl MockKey {
    /// The test process's RSA key, signing RS256.
    pub fn rsa(kid: &str) -> Arc<Self> {
        Arc::new(Self {
            kid: kid.into(),
            kind: KeyKind::Rsa(signature::RsaKeyPair::from_pkcs8(rsa_pkcs8()).unwrap()),
        })
    }

    /// A fresh P-256 key, signing ES256.
    pub fn es256(kid: &str) -> Arc<Self> {
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Arc::new(Self {
            kid: kid.into(),
            kind: KeyKind::Es256(
                signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap(),
            ),
        })
    }

    pub fn alg(&self) -> &'static str {
        match self.kind {
            KeyKind::Rsa(_) => "RS256",
            KeyKind::Es256(_) => "ES256",
        }
    }

    /// The public key as a JWK.
    pub fn jwk(&self) -> Value {
        match &self.kind {
            KeyKind::Rsa(key) => {
                let public: signature::RsaPublicKeyComponents<Vec<u8>> = key.public().into();
                json!({
                    "kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
                    "n": B64.encode(&public.n), "e": B64.encode(&public.e),
                })
            }
            KeyKind::Es256(key) => {
                let point = key.public_key().as_ref();
                json!({
                    "kty": "EC", "kid": self.kid, "use": "sig", "crv": "P-256",
                    "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..]),
                })
            }
        }
    }

    /// `claims` as a JWT signed by this key.
    pub fn sign(&self, claims: &Value) -> String {
        self.sign_with(
            &json!({"alg": self.alg(), "kid": self.kid, "typ": "JWT"}),
            claims,
        )
    }

    /// `claims` signed by this key under `header`.
    pub fn sign_with(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let rng = SystemRandom::new();
        let sig = match &self.kind {
            KeyKind::Rsa(key) => {
                let mut sig = vec![0; key.public().modulus_len()];
                key.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &rng,
                    input.as_bytes(),
                    &mut sig,
                )
                .unwrap();
                sig
            }
            KeyKind::Es256(key) => key.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
        };
        format!("{input}.{}", B64.encode(sig))
    }
}

struct Authorization {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    nonce: Option<String>,
}

/// What the provider serves and what it saw.
pub struct IdpState {
    pub issuer: String,
    pub client_id: String,
    /// The keys in the JWKS; the first signs the tokens it issues.
    pub keys: Vec<Arc<MockKey>>,
    /// Claims of the signed-in user, added to every token.
    pub user: Value,
    /// Answer discovery and JWKS requests with 503.
    pub fail: bool,
    pub discovery_fetches: usize,
    pub jwks_fetches: usize,
    /// Device token polls to answer `authorization_pending` before
    /// issuing.
    pub pending_polls: usize,
    /// Deny device logins.
    pub deny: bool,
    /// The scope the device authorization asked for.
    pub device_scope: Option<String>,
    /// Every ID token issued, with its claims.
    pub issued: Vec<(String, Value)>,
    /// Whether a code was exchanged with a verifier matching its
    /// challenge.
    pub pkce_verified: bool,
    codes: HashMap<String, Authorization>,
    next_code: usize,
}

type Shared = Arc<Mutex<IdpState>>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Standard claims for a fresh token, then the user's, then `extra` (a
/// `null` removes a claim).
fn claims_for(state: &IdpState, extra: &Value) -> Value {
    let mut claims = json!({
        "iss": state.issuer,
        "aud": state.client_id,
        "iat": now(),
        "exp": now() + 300,
    });
    for overlay in [&state.user, extra] {
        for (k, v) in overlay.as_object().into_iter().flatten() {
            if v.is_null() {
                claims.as_object_mut().unwrap().remove(k);
            } else {
                claims[k] = v.clone();
            }
        }
    }
    claims
}

fn oauth_error(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response()
}

async fn discovery(State(s): State<Shared>) -> Response {
    let mut st = s.lock().unwrap();
    st.discovery_fetches += 1;
    if st.fail {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let i = &st.issuer;
    Json(json!({
        "issuer": i,
        "jwks_uri": format!("{i}/jwks"),
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "device_authorization_endpoint": format!("{i}/device"),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    }))
    .into_response()
}

async fn jwks(State(s): State<Shared>) -> Response {
    let mut st = s.lock().unwrap();
    st.jwks_fetches += 1;
    if st.fail {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let keys: Vec<Value> = st.keys.iter().map(|k| k.jwk()).collect();
    Json(json!({ "keys": keys })).into_response()
}

async fn device(State(s): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut st = s.lock().unwrap();
    if form.get("client_id") != Some(&st.client_id) {
        return oauth_error("invalid_client");
    }
    st.device_scope = form.get("scope").cloned();
    Json(json!({
        "device_code": DEVICE_CODE,
        "user_code": "WDJB-MJHT",
        "verification_uri": format!("{}/activate", st.issuer),
        "expires_in": 600,
        "interval": 1,
    }))
    .into_response()
}

fn issue(st: &mut IdpState, nonce: Option<String>) -> Response {
    let claims = claims_for(st, &json!({ "nonce": nonce }));
    let token = st.keys[0].sign(&claims);
    st.issued.push((token.clone(), claims));
    Json(json!({
        "id_token": token,
        "access_token": "opaque-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
    }))
    .into_response()
}

async fn token(State(s): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut st = s.lock().unwrap();
    let field = |k: &str| form.get(k).map(String::as_str).unwrap_or_default();
    if field("client_id") != st.client_id {
        return oauth_error("invalid_client");
    }
    match field("grant_type") {
        DEVICE_GRANT => {
            if field("device_code") != DEVICE_CODE {
                return oauth_error("invalid_grant");
            }
            if st.deny {
                return oauth_error("access_denied");
            }
            if st.pending_polls > 0 {
                st.pending_polls -= 1;
                return oauth_error("authorization_pending");
            }
            issue(&mut st, None)
        }
        "authorization_code" => {
            let Some(auth) = st.codes.remove(field("code")) else {
                return oauth_error("invalid_grant");
            };
            let challenge = B64.encode(ring::digest::digest(
                &ring::digest::SHA256,
                field("code_verifier").as_bytes(),
            ));
            if auth.client_id != field("client_id")
                || auth.redirect_uri != field("redirect_uri")
                || auth.challenge != challenge
            {
                return oauth_error("invalid_grant");
            }
            st.pkce_verified = true;
            issue(&mut st, auth.nonce)
        }
        _ => oauth_error("unsupported_grant_type"),
    }
}

async fn authorize(
    State(s): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut st = s.lock().unwrap();
    let field = |k: &str| query.get(k).cloned().unwrap_or_default();
    let redirect_uri = field("redirect_uri");
    if field("response_type") != "code"
        || field("client_id") != st.client_id
        || field("code_challenge_method") != "S256"
        || field("code_challenge").is_empty()
        || field("state").is_empty()
        || !redirect_uri.starts_with("http://127.0.0.1:")
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    st.next_code += 1;
    let code = format!("code-{}", st.next_code);
    st.codes.insert(
        code.clone(),
        Authorization {
            client_id: field("client_id"),
            redirect_uri: redirect_uri.clone(),
            challenge: field("code_challenge"),
            nonce: query.get("nonce").cloned(),
        },
    );
    // The state is base64url, so it needs no escaping.
    Redirect::to(&format!(
        "{redirect_uri}?code={code}&state={}",
        field("state")
    ))
    .into_response()
}

/// A running mock provider; stops when dropped.
pub struct MockIdp {
    /// `https://127.0.0.1:PORT`.
    pub issuer: String,
    /// The CA its certificate chains to.
    pub ca_pem: String,
    pub state: Arc<Mutex<IdpState>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for MockIdp {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn tls_config() -> (String, rustls::ServerConfig) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "mock IdP CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (ca_cert.pem(), config)
}

impl MockIdp {
    /// A provider for the client `ekafleet`, signing with the fixture RSA
    /// key (kid `rsa-1`) for the user `alice`.
    pub async fn start() -> Self {
        let (ca_pem, config) = tls_config();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let issuer = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let state = Arc::new(Mutex::new(IdpState {
            issuer: issuer.clone(),
            client_id: "ekafleet".into(),
            keys: vec![MockKey::rsa("rsa-1")],
            user: json!({
                "sub": "alice-0001",
                "email": "alice@example.com",
                "email_verified": true,
                "groups": ["team-a"],
            }),
            fail: false,
            discovery_fetches: 0,
            jwks_fetches: 0,
            pending_polls: 0,
            deny: false,
            device_scope: None,
            issued: Vec::new(),
            pkce_verified: false,
            codes: HashMap::new(),
            next_code: 0,
        }));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/device", post(device))
            .route("/token", post(token))
            .route("/authorize", get(authorize))
            .with_state(state.clone());
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let (acceptor, app) = (acceptor.clone(), app.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(
                        hyper_util::rt::TokioIo::new(tls),
                        hyper_util::service::TowerToHyperService::new(app),
                    )
                    .await;
                });
            }
        });
        Self {
            issuer,
            ca_pem,
            state,
            server,
        }
    }

    /// Claims for a fresh token for the user, with `extra` on top (a
    /// `null` removes a claim).
    pub fn claims(&self, extra: Value) -> Value {
        claims_for(&self.state.lock().unwrap(), &extra)
    }

    /// A token the provider would issue, with `extra` claims.
    pub fn token(&self, extra: Value) -> String {
        let st = self.state.lock().unwrap();
        st.keys[0].sign(&claims_for(&st, &extra))
    }

    /// A browser that trusts the provider.
    pub fn browser(&self) -> Browser {
        Browser {
            client: reqwest::Client::builder()
                .add_root_certificate(
                    reqwest::Certificate::from_pem(self.ca_pem.as_bytes()).unwrap(),
                )
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }
}

/// Stands in for the user's browser in the authorization code flow.
#[derive(Clone)]
pub struct Browser {
    client: reqwest::Client,
}

impl Browser {
    /// Open `url` (the authorization endpoint) and follow its redirect to
    /// the loopback listener, in the background.
    pub fn visit(&self, url: &str) {
        let (client, url) = (self.client.clone(), url.to_string());
        tokio::spawn(async move {
            let response = client.get(&url).send().await.unwrap();
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .unwrap_or_else(|| panic!("no redirect from {url}: {}", response.status()))
                .to_str()
                .unwrap()
                .to_string();
            client.get(&location).send().await.unwrap();
        });
    }
}
