//! HTTPS to the identity provider: discovery, JWKS, and the OAuth
//! endpoints `ekafleet login` uses. HTTPS only, through the fleet's TLS
//! provider, trusting the system roots plus any CA configured for the
//! provider.

use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Bytes;

use super::OidcError;

/// Per-request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest response read from the identity provider.
const MAX_RESPONSE: usize = 256 * 1024;

type HttpsConnector =
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

/// Whether `url` is an absolute `https://` URL with a host and no
/// credentials.
pub fn check_https_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("{url:?} is not an https:// URL"))?;
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{url:?} contains whitespace"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.starts_with(':') {
        return Err(format!("{url:?} has no host"));
    }
    if authority.contains('@') {
        return Err(format!("{url:?} carries credentials"));
    }
    Ok(())
}

/// HTTPS client for the identity provider.
#[derive(Clone)]
pub struct OidcHttp {
    http: hyper_util::client::legacy::Client<HttpsConnector, http_body_util::Full<Bytes>>,
}

impl OidcHttp {
    /// A client trusting the system roots and the certificates in
    /// `extra_ca_pem`.
    pub fn new(extra_ca_pem: Option<&str>) -> Result<Self, OidcError> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        if let Some(pem) = extra_ca_pem {
            let mut added = 0;
            for cert in pem_certificates(pem)? {
                roots
                    .add(cert)
                    .map_err(|e| OidcError::Config(format!("CA certificate: {e}")))?;
                added += 1;
            }
            if added == 0 {
                return Err(OidcError::Config(
                    "the identity provider CA file holds no certificate".into(),
                ));
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| OidcError::Config(format!("TLS: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            http: hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(https),
        })
    }

    async fn send(
        &self,
        request: hyper::Request<http_body_util::Full<Bytes>>,
    ) -> Result<(hyper::StatusCode, Bytes), OidcError> {
        let uri = request.uri().clone();
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| OidcError::Provider(format!("{uri}: {e}")))?;
            let status = response.status();
            let body = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| OidcError::Provider(format!("{uri}: reading the response: {e}")))?
                .to_bytes();
            Ok((status, body))
        })
        .await
        .map_err(|_| OidcError::Provider(format!("{uri}: timed out after {REQUEST_TIMEOUT:?}")))?
    }

    /// GET a JSON document; anything but 200 is an error.
    pub async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<T, OidcError> {
        check_https_url(url).map_err(OidcError::Provider)?;
        let request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(url)
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::USER_AGENT, user_agent())
            .body(http_body_util::Full::new(Bytes::new()))
            .map_err(|e| OidcError::Provider(format!("{url}: {e}")))?;
        let (status, body) = self.send(request).await?;
        if status != hyper::StatusCode::OK {
            return Err(OidcError::Provider(format!("{url}: HTTP {status}")));
        }
        serde_json::from_slice(&body)
            .map_err(|e| OidcError::Provider(format!("{url}: invalid JSON: {e}")))
    }

    /// POST a form; the status and the JSON body (`null` when the body is
    /// not JSON), for OAuth endpoints that report errors as JSON.
    pub async fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<(hyper::StatusCode, serde_json::Value), OidcError> {
        check_https_url(url).map_err(OidcError::Provider)?;
        let request = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(url)
            .header(
                hyper::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::USER_AGENT, user_agent())
            .body(http_body_util::Full::new(Bytes::from(form_encode(form))))
            .map_err(|e| OidcError::Provider(format!("{url}: {e}")))?;
        let (status, body) = self.send(request).await?;
        Ok((
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        ))
    }
}

fn user_agent() -> &'static str {
    concat!("ekafleet/", env!("CARGO_PKG_VERSION"))
}

/// Certificates in a PEM bundle.
fn pem_certificates(
    pem: &str,
) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, OidcError> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| OidcError::Config(format!("CA certificate: {e}")))
}

/// Percent-encode everything but RFC 3986 unreserved characters.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode `%XX` escapes and `+` (a space, in forms and query strings).
/// `None` for a malformed escape or a result that is not UTF-8.
pub fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// `a=1&b=2`, percent-encoded.
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The pairs of a query string; malformed pairs are skipped.
pub fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(k)?, percent_decode(v)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_urls_with_a_host_are_accepted() {
        check_https_url("https://idp.example.com").unwrap();
        check_https_url("https://idp.example.com:8443/realms/x").unwrap();
        for bad in [
            "http://idp.example.com",
            "https://",
            "https:///path",
            "https://:443/",
            "https://user:pw@idp.example.com/",
            "https://idp.example.com/a b",
            "idp.example.com",
        ] {
            assert!(check_https_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn forms_and_queries_round_trip() {
        let encoded = form_encode(&[("scope", "openid email"), ("redirect_uri", "http://x/?a=1")]);
        assert_eq!(
            encoded,
            "scope=openid%20email&redirect_uri=http%3A%2F%2Fx%2F%3Fa%3D1"
        );
        let parsed = parse_query(&encoded);
        assert_eq!(parsed[0], ("scope".into(), "openid email".into()));
        assert_eq!(parsed[1], ("redirect_uri".into(), "http://x/?a=1".into()));
        assert_eq!(
            parse_query("code=a+b&state=%7E"),
            [
                ("code".to_string(), "a b".to_string()),
                ("state".to_string(), "~".to_string())
            ]
        );
        assert_eq!(percent_decode("%zz"), None);
        assert_eq!(percent_decode("%4"), None);
        assert_eq!(percent_decode("%ff"), None);
    }

    #[test]
    fn a_ca_file_without_certificates_is_refused() {
        assert!(OidcHttp::new(Some("not a certificate")).is_err());
        assert!(OidcHttp::new(None).is_ok());
    }
}
