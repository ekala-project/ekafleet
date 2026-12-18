//! The OTLP span exporters: gRPC on a tonic channel, HTTP on a hyper
//! client. TLS to the collector uses [`crate::tls::provider`].

use std::time::Duration;

use hyper::http::{self, HeaderMap, HeaderName, HeaderValue, Uri};
use opentelemetry_http::{Bytes, HttpError};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use super::{OtlpConfig, OtlpProtocol, TelemetryError};

/// The most of a collector's answer read (it is a small protobuf).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// The certificates in `pem`; an error if one is malformed or there are none.
pub(super) fn roots_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("no PEM certificate found".into());
    }
    Ok(certs)
}

/// A client config trusting the system roots plus `config`'s CA bundle.
fn client_tls(
    config: &OtlpConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<rustls::ClientConfig, TelemetryError> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        // Platform certificates rustls cannot parse are skipped.
        let _ = roots.add(cert);
    }
    if let Some(pem) = &config.ca_cert_pem {
        for cert in roots_from_pem(pem).map_err(TelemetryError::Exporter)? {
            roots
                .add(cert)
                .map_err(|e| TelemetryError::Exporter(format!("OTLP CA certificate: {e}")))?;
        }
    }
    if roots.is_empty() && config.is_tls() {
        return Err(TelemetryError::Exporter(
            "no trusted root certificate for the https:// collector: pass a CA bundle".into(),
        ));
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TelemetryError::Exporter(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = alpn;
    Ok(tls)
}

/// The exporter `config` describes. Must run inside the tokio runtime.
pub(super) fn span_exporter(
    config: &OtlpConfig,
) -> Result<opentelemetry_otlp::SpanExporter, TelemetryError> {
    let built = match config.protocol {
        OtlpProtocol::Grpc => {
            let mut headers = HeaderMap::new();
            for (name, value) in &config.headers {
                headers.append(name.clone(), value.clone());
            }
            opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .with_channel(grpc_channel(config)?)
                .with_metadata(tonic::metadata::MetadataMap::from_headers(headers))
                .build()
        }
        OtlpProtocol::HttpProtobuf => opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(traces_url(&config.endpoint))
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_timeout(config.timeout)
            .with_http_client(OtlpHttpClient::new(config)?)
            .build(),
    };
    built.map_err(|e| TelemetryError::Exporter(e.to_string()))
}

/// Where OTLP/HTTP traces are POSTed: `<base>/v1/traces`, unless the
/// endpoint already names that path.
pub(super) fn traces_url(base: &Uri) -> String {
    let base = base.to_string();
    let base = base.trim_end_matches('/');
    if base.ends_with("/v1/traces") {
        base.to_string()
    } else {
        format!("{base}/v1/traces")
    }
}

/// The host and port of `uri`, defaulting the port by scheme.
fn host_port(config: &OtlpConfig) -> (String, u16) {
    let uri = &config.endpoint;
    let host = uri
        .host()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if config.is_tls() { 443 } else { 80 });
    (host, port)
}

/// A lazily connecting channel to the collector. For `https://`, TLS is
/// done here (with the shared provider) rather than by tonic.
fn grpc_channel(config: &OtlpConfig) -> Result<tonic::transport::Channel, TelemetryError> {
    let (host, port) = host_port(config);
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let invalid = |e: &dyn std::fmt::Display| TelemetryError::Endpoint {
        endpoint: config.endpoint.to_string(),
        reason: e.to_string(),
    };
    let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{authority}"))
        .map_err(|e| invalid(&e))?
        .connect_timeout(config.timeout)
        .timeout(config.timeout);
    if !config.is_tls() {
        return Ok(endpoint.connect_lazy());
    }
    let origin: Uri = format!("https://{authority}")
        .parse()
        .map_err(|e: http::uri::InvalidUri| invalid(&e))?;
    let tls = std::sync::Arc::new(client_tls(config, vec![b"h2".to_vec()])?);
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| invalid(&e))?;
    let connector = tower::service_fn(move |_: Uri| {
        let (tls, name, host) = (tls.clone(), name.clone(), host.clone());
        async move {
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
            tcp.set_nodelay(true)?;
            let stream = tokio_rustls::TlsConnector::from(tls)
                .connect(name, tcp)
                .await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    Ok(endpoint
        .origin(origin)
        .connect_with_connector_lazy(connector))
}

type HttpsClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Full<Bytes>,
>;

/// The OTLP/HTTP transport: hyper with the shared TLS provider, adding the
/// configured headers and bounding each export by the timeout.
struct OtlpHttpClient {
    client: HttpsClient,
    headers: Vec<(HeaderName, HeaderValue)>,
    timeout: Duration,
}

impl std::fmt::Debug for OtlpHttpClient {
    // Header values may be credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpHttpClient")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl OtlpHttpClient {
    fn new(config: &OtlpConfig) -> Result<Self, TelemetryError> {
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(client_tls(config, Vec::new())?)
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(https),
            headers: config.headers.clone(),
            timeout: config.timeout,
        })
    }
}

#[tonic::async_trait]
impl opentelemetry_http::HttpClient for OtlpHttpClient {
    async fn send_bytes(
        &self,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        use http_body_util::BodyExt;
        let (mut parts, body) = request.into_parts();
        for (name, value) in &self.headers {
            parts.headers.insert(name.clone(), value.clone());
        }
        parts.headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static(concat!("ekafleet/", env!("CARGO_PKG_VERSION"))),
        );
        let request = http::Request::from_parts(parts, http_body_util::Full::new(body));
        let exchange = async {
            let response = self.client.request(request).await?;
            let (parts, body) = response.into_parts();
            let body = http_body_util::Limited::new(body, MAX_RESPONSE_BYTES)
                .collect()
                .await?
                .to_bytes();
            Ok::<_, HttpError>(http::Response::from_parts(parts, body))
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| format!("the collector did not answer within {:?}", self.timeout))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traces_are_posted_under_v1_traces() {
        for (base, url) in [
            ("http://collector:4318", "http://collector:4318/v1/traces"),
            ("http://collector:4318/", "http://collector:4318/v1/traces"),
            (
                "https://otlp.example.com/tenant/a",
                "https://otlp.example.com/tenant/a/v1/traces",
            ),
            (
                "https://otlp.example.com/v1/traces",
                "https://otlp.example.com/v1/traces",
            ),
        ] {
            assert_eq!(traces_url(&base.parse().unwrap()), url);
        }
    }

    #[test]
    fn ports_default_by_scheme() {
        let at = |url| host_port(&OtlpConfig::new(url, OtlpProtocol::Grpc).unwrap());
        assert_eq!(at("http://collector"), ("collector".into(), 80));
        assert_eq!(at("https://collector"), ("collector".into(), 443));
        assert_eq!(at("https://[::1]:4317"), ("::1".into(), 4317));
    }

    #[test]
    fn pem_bundles_must_hold_a_certificate() {
        assert!(roots_from_pem("").is_err());
        let cert = rcgen::generate_simple_self_signed(vec!["collector".into()]).unwrap();
        let bundle = format!("{}{}", cert.cert.pem(), cert.cert.pem());
        assert_eq!(roots_from_pem(&bundle).unwrap().len(), 2);
    }
}
