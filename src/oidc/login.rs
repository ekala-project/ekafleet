//! The client side of `ekafleet login`: getting an ID token from the
//! identity provider, by the device authorization grant (RFC 8628) or by
//! the authorization code grant with PKCE (RFC 7636) and a loopback
//! redirect (RFC 8252).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::OidcError;
use super::http::{OidcHttp, form_encode, parse_query};
use super::verify::Discovery;

/// The device code grant type.
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Polling interval when the provider names none (RFC 8628 3.2).
const DEFAULT_INTERVAL: u64 = 5;
/// The longest a device login may wait for the user.
const MAX_DEVICE_WAIT: Duration = Duration::from_secs(30 * 60);
/// The longest a browser login may wait for the redirect.
pub const BROWSER_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Largest request read on the loopback redirect listener.
const MAX_REDIRECT_REQUEST: usize = 16 * 1024;

/// What the user must do to approve a device login.
#[derive(Debug, Clone)]
pub struct DevicePrompt {
    pub verification_uri: String,
    pub user_code: String,
    /// The verification URI with the code filled in, if the provider
    /// offers one.
    pub verification_uri_complete: Option<String>,
}

fn random_b64(len: usize) -> Result<String, OidcError> {
    let mut bytes = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OidcError::Login("the system RNG failed".into()))?;
    Ok(B64.encode(bytes))
}

fn oauth_error(body: &serde_json::Value) -> (String, String) {
    let text = |k: &str| {
        body.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect::<String>()
    };
    (text("error"), text("error_description"))
}

fn id_token(body: &serde_json::Value) -> Result<String, OidcError> {
    body.get("id_token")
        .and_then(serde_json::Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            OidcError::Login(
                "the identity provider returned no ID token (is the openid scope allowed?)".into(),
            )
        })
}

fn endpoint<'a>(endpoint: &'a Option<String>, what: &str) -> Result<&'a str, OidcError> {
    endpoint
        .as_deref()
        .ok_or_else(|| OidcError::Login(format!("the identity provider has no {what} endpoint")))
}

/// Sign in with the device authorization grant: `prompt` is told where the
/// user approves the login, then the token endpoint is polled until they
/// do. Returns the ID token.
pub async fn device_flow(
    http: &OidcHttp,
    discovery: &Discovery,
    client_id: &str,
    scopes: &[String],
    prompt: impl FnOnce(&DevicePrompt),
) -> Result<String, OidcError> {
    let device_endpoint = endpoint(
        &discovery.device_authorization_endpoint,
        "device authorization",
    )?;
    let token_endpoint = endpoint(&discovery.token_endpoint, "token")?;
    let scope = scopes.join(" ");
    let (status, body) = http
        .post_form(
            device_endpoint,
            &[("client_id", client_id), ("scope", &scope)],
        )
        .await?;
    if !status.is_success() {
        let (error, description) = oauth_error(&body);
        return Err(OidcError::Login(format!(
            "the device authorization request was refused (HTTP {status}): {error} {description}"
        )));
    }
    let text = |k: &str| body.get(k).and_then(serde_json::Value::as_str);
    let (Some(device_code), Some(user_code)) = (text("device_code"), text("user_code")) else {
        return Err(OidcError::Login(
            "the device authorization response lacks a device or user code".into(),
        ));
    };
    // Some providers spell it `verification_url`.
    let verification_uri = text("verification_uri")
        .or_else(|| text("verification_url"))
        .ok_or_else(|| {
            OidcError::Login("the device authorization response lacks a verification URI".into())
        })?;
    prompt(&DevicePrompt {
        verification_uri: verification_uri.to_string(),
        user_code: user_code.to_string(),
        verification_uri_complete: text("verification_uri_complete").map(str::to_string),
    });

    let expires_in = body
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .map(Duration::from_secs)
        .unwrap_or(MAX_DEVICE_WAIT)
        .min(MAX_DEVICE_WAIT);
    let deadline = tokio::time::Instant::now() + expires_in;
    let mut interval = body
        .get("interval")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_INTERVAL)
        .clamp(1, 60);
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(OidcError::Login(
                "the login was not approved in time".into(),
            ));
        }
        let (status, body) = http
            .post_form(
                token_endpoint,
                &[
                    ("grant_type", DEVICE_GRANT),
                    ("device_code", device_code),
                    ("client_id", client_id),
                ],
            )
            .await?;
        if status.is_success() {
            return id_token(&body);
        }
        match oauth_error(&body) {
            (e, _) if e == "authorization_pending" => {}
            (e, _) if e == "slow_down" => interval = (interval + 5).min(60),
            (e, _) if e == "access_denied" => {
                return Err(OidcError::Login("the login was denied".into()));
            }
            (e, _) if e == "expired_token" => {
                return Err(OidcError::Login("the device code expired".into()));
            }
            (e, d) => {
                return Err(OidcError::Login(format!(
                    "the token endpoint refused the device code (HTTP {status}): {e} {d}"
                )));
            }
        }
    }
}

/// `url` with `params` appended to its query.
fn with_query(url: &str, params: &[(&str, &str)]) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}{}", form_encode(params))
}

/// Sign in with the authorization code grant and PKCE: `open` is handed
/// the authorization URL (to open in a browser), the provider redirects
/// back to a loopback listener, and the code is exchanged for tokens.
/// `nonce` (issued by the fleet server) is bound into the ID token.
/// Returns the ID token.
pub async fn browser_flow(
    http: &OidcHttp,
    discovery: &Discovery,
    client_id: &str,
    scopes: &[String],
    nonce: &str,
    open: impl FnOnce(&str),
    timeout: Duration,
) -> Result<String, OidcError> {
    let authorization_endpoint = endpoint(&discovery.authorization_endpoint, "authorization")?;
    let token_endpoint = endpoint(&discovery.token_endpoint, "token")?;
    // Never fall back to the `plain` method.
    if let Some(methods) = &discovery.code_challenge_methods_supported
        && !methods.iter().any(|m| m == "S256")
    {
        return Err(OidcError::Login(
            "the identity provider does not support PKCE with S256".into(),
        ));
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| OidcError::Login(format!("cannot listen for the redirect: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| OidcError::Login(e.to_string()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let state = random_b64(32)?;
    let verifier = zeroize::Zeroizing::new(random_b64(32)?);
    let challenge = B64.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ));
    let scope = scopes.join(" ");
    let url = with_query(
        authorization_endpoint,
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", &scope),
            ("state", &state),
            ("nonce", nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    );
    open(&url);

    let code = tokio::time::timeout(timeout, await_redirect(&listener, &state))
        .await
        .map_err(|_| OidcError::Login("no redirect from the browser in time".into()))??;
    let (status, body) = http
        .post_form(
            token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect_uri),
                ("client_id", client_id),
                ("code_verifier", &verifier),
            ],
        )
        .await?;
    if !status.is_success() {
        let (error, description) = oauth_error(&body);
        return Err(OidcError::Login(format!(
            "the token endpoint refused the code (HTTP {status}): {error} {description}"
        )));
    }
    id_token(&body)
}

const DONE_PAGE: &str = "<!doctype html><title>ekafleet</title><p>You are signed in to ekafleet; you can close this window.</p>";
const FAILED_PAGE: &str =
    "<!doctype html><title>ekafleet</title><p>The ekafleet login failed; see the terminal.</p>";

async fn respond(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The request target of an HTTP request read from `stream`.
async fn read_target(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut request = Vec::new();
    let mut buf = [0u8; 2048];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        if request.len() > MAX_REDIRECT_REQUEST {
            return None;
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        request.extend_from_slice(&buf[..n]);
    }
    let line = request.split(|b| *b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some(target)) => Some(target.to_string()),
        _ => None,
    }
}

/// Wait for the provider's redirect to `/callback` carrying `state`;
/// returns the authorization code.
async fn await_redirect(
    listener: &tokio::net::TcpListener,
    state: &str,
) -> Result<String, OidcError> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| OidcError::Login(format!("redirect listener: {e}")))?;
        let Some(target) = read_target(&mut stream).await else {
            respond(&mut stream, "400 Bad Request", FAILED_PAGE).await;
            continue;
        };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        if path != "/callback" {
            respond(&mut stream, "404 Not Found", "").await;
            continue;
        }
        let params = parse_query(query);
        let param = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        // A redirect for another login (or forged) is not ours to act on.
        if param("state") != Some(state) {
            respond(&mut stream, "400 Bad Request", FAILED_PAGE).await;
            continue;
        }
        if let Some(error) = param("error") {
            respond(&mut stream, "200 OK", FAILED_PAGE).await;
            let description: String = param("error_description")
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
            return Err(OidcError::Login(format!(
                "the identity provider refused the login: {} {description}",
                error.chars().take(64).collect::<String>()
            )));
        }
        let Some(code) = param("code").filter(|c| !c.is_empty()) else {
            respond(&mut stream, "400 Bad Request", FAILED_PAGE).await;
            return Err(OidcError::Login("the redirect carried no code".into()));
        };
        respond(&mut stream, "200 OK", DONE_PAGE).await;
        return Ok(code.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::super::mock_idp::MockIdp;
    use super::*;

    #[test]
    fn queries_are_appended() {
        assert_eq!(
            with_query("https://x/auth", &[("a", "1 2")]),
            "https://x/auth?a=1%202"
        );
        assert_eq!(
            with_query("https://x/auth?tenant=t", &[("a", "b")]),
            "https://x/auth?tenant=t&a=b"
        );
    }

    #[tokio::test]
    async fn the_device_flow_polls_until_approved() {
        let idp = MockIdp::start().await;
        idp.state.lock().unwrap().pending_polls = 1;
        let http = OidcHttp::new(Some(&idp.ca_pem)).unwrap();
        let discovery = super::super::verify::discover(&http, &idp.issuer)
            .await
            .unwrap();
        let mut shown = None;
        let token = device_flow(
            &http,
            &discovery,
            "ekafleet",
            &["openid".into(), "groups".into()],
            |p| shown = Some(p.clone()),
        )
        .await
        .unwrap();
        let shown = shown.unwrap();
        assert_eq!(shown.user_code, "WDJB-MJHT");
        assert!(shown.verification_uri.ends_with("/activate"));
        assert_eq!(token, idp.state.lock().unwrap().issued.last().unwrap().0);
        let state = idp.state.lock().unwrap();
        assert_eq!(state.pending_polls, 0);
        assert_eq!(state.device_scope.as_deref(), Some("openid groups"));
    }

    #[tokio::test]
    async fn a_denied_device_login_fails() {
        let idp = MockIdp::start().await;
        idp.state.lock().unwrap().deny = true;
        let http = OidcHttp::new(Some(&idp.ca_pem)).unwrap();
        let discovery = super::super::verify::discover(&http, &idp.issuer)
            .await
            .unwrap();
        let err = device_flow(&http, &discovery, "ekafleet", &["openid".into()], |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("denied"), "{err}");
    }

    #[tokio::test]
    async fn the_browser_flow_uses_pkce_state_and_the_nonce() {
        let idp = MockIdp::start().await;
        let http = OidcHttp::new(Some(&idp.ca_pem)).unwrap();
        let discovery = super::super::verify::discover(&http, &idp.issuer)
            .await
            .unwrap();
        let browser = idp.browser();
        let token = browser_flow(
            &http,
            &discovery,
            "ekafleet",
            &["openid".into()],
            "nonce-1",
            move |url| browser.visit(url),
            Duration::from_secs(20),
        )
        .await
        .unwrap();
        let state = idp.state.lock().unwrap();
        let (issued, claims) = state.issued.last().unwrap();
        assert_eq!(&token, issued);
        assert_eq!(claims["nonce"], "nonce-1");
        // The verifier sent to the token endpoint matched the challenge.
        assert!(state.pkce_verified);
    }

    #[tokio::test]
    async fn a_forged_redirect_is_ignored_and_errors_are_reported() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let get = |path: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out).await;
            out
        };
        let waiting = tokio::spawn(async move { await_redirect(&listener, "good").await });
        assert!(get("/favicon.ico".into()).await.starts_with("HTTP/1.1 404"));
        assert!(
            get("/callback?code=stolen&state=bad".into())
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert!(
            get("/callback?error=access_denied&state=good".into())
                .await
                .starts_with("HTTP/1.1 200")
        );
        let err = waiting.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("access_denied"), "{err}");
    }

    #[tokio::test]
    async fn pkce_without_s256_is_refused() {
        let discovery = Discovery {
            issuer: "https://idp".into(),
            jwks_uri: "https://idp/jwks".into(),
            authorization_endpoint: Some("https://idp/auth".into()),
            token_endpoint: Some("https://idp/token".into()),
            device_authorization_endpoint: None,
            code_challenge_methods_supported: Some(vec!["plain".into()]),
        };
        let http = OidcHttp::new(None).unwrap();
        let err = browser_flow(
            &http,
            &discovery,
            "c",
            &[],
            "n",
            |_| panic!("must not open"),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("S256"));
        // No device endpoint.
        assert!(
            device_flow(&http, &discovery, "c", &[], |_| {})
                .await
                .is_err()
        );
    }
}
