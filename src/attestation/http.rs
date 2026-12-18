//! A small HTTP(S) client for attestation: the server fetching Google's
//! signing keys and Azure's intermediate certificates, and the agent
//! reading its cloud metadata service. HTTPS uses the shared rustls
//! provider ([`crate::tls::provider`]) and the platform's root
//! certificates.

use std::sync::OnceLock;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Bytes;

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;
type Client = hyper_util::client::legacy::Client<Connector, http_body_util::Full<Bytes>>;

fn client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector)
    })
}

/// Send a request with an empty body and read at most `max_body` bytes of
/// the response, all within `timeout`. Non-2xx statuses are errors.
pub async fn fetch(
    method: hyper::Method,
    url: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
    max_body: usize,
) -> Result<Bytes, String> {
    let mut request = hyper::Request::builder().method(method).uri(url).header(
        hyper::header::USER_AGENT,
        concat!("ekafleet/", env!("CARGO_PKG_VERSION")),
    );
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request
        .body(http_body_util::Full::new(Bytes::new()))
        .map_err(|e| format!("invalid request for {url}: {e}"))?;
    tokio::time::timeout(timeout, async {
        let response = client()
            .request(request)
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        let status = response.status();
        let body = http_body_util::Limited::new(response.into_body(), max_body)
            .collect()
            .await
            .map_err(|e| format!("{url}: reading the response: {e}"))?
            .to_bytes();
        if !status.is_success() {
            return Err(format!(
                "{url}: HTTP {status}: {}",
                String::from_utf8_lossy(&body[..body.len().min(200)]).trim()
            ));
        }
        Ok(body)
    })
    .await
    .map_err(|_| format!("{url}: timed out after {timeout:?}"))?
}

/// Percent-encode a query parameter value.
pub fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(
            encode_query("ekafleet://fleet.internal/join/ab"),
            "ekafleet%3A%2F%2Ffleet.internal%2Fjoin%2Fab"
        );
    }
}
