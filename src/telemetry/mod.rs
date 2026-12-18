//! Opt-in OpenTelemetry export: the `tracing` spans of the server, agent
//! and proxy, sent to an OTLP collector.
//!
//! With no endpoint configured nothing changes: the process logs to stderr
//! exactly as before, no exporter runs and no trace context is sent. With
//! one, spans of the `ekafleet` crate (and the log lines emitted inside
//! them, as span events) are batched and exported over OTLP/gRPC or
//! OTLP/HTTP, tagged with the process's role, node and version.
//!
//! Trace context crosses process boundaries in W3C `traceparent` /
//! `tracestate` form: in gRPC metadata and HTTP headers (see
//! [`propagation`]), and in the `trace_context` map of each message the
//! server sends an agent over its control stream.
//!
//! TLS to the collector uses [`crate::tls::provider`], trusting the system
//! roots plus an optional CA bundle.

mod export;
pub mod grpc;
pub mod propagation;
pub mod rest;

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use zeroize::Zeroizing;

/// How long one export (connect included) may take.
pub const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("invalid OTLP endpoint {endpoint:?}: {reason}")]
    Endpoint { endpoint: String, reason: String },
    #[error("unknown OTLP protocol {0:?} (expected `grpc` or `http/protobuf`)")]
    Protocol(String),
    #[error("invalid OTLP header {0:?}: expected `key=value` with a valid header name and value")]
    Header(String),
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("OTLP CA certificate {path}: {reason}")]
    CaCert { path: PathBuf, reason: String },
    #[error("cannot build the OTLP exporter: {0}")]
    Exporter(String),
    #[error("cannot install the tracing subscriber: {0}")]
    Subscriber(String),
}

/// The OTLP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtlpProtocol {
    /// OTLP/gRPC (collectors listen on 4317 by convention).
    #[default]
    Grpc,
    /// OTLP/HTTP with protobuf bodies, POSTed to `<endpoint>/v1/traces`
    /// (collectors listen on 4318 by convention).
    HttpProtobuf,
}

impl FromStr for OtlpProtocol {
    type Err = TelemetryError;

    /// The values of `OTEL_EXPORTER_OTLP_PROTOCOL` this exporter speaks.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "grpc" => Ok(Self::Grpc),
            "http/protobuf" | "http" => Ok(Self::HttpProtobuf),
            other => Err(TelemetryError::Protocol(other.to_string())),
        }
    }
}

impl std::fmt::Display for OtlpProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Grpc => "grpc",
            Self::HttpProtobuf => "http/protobuf",
        })
    }
}

/// Where and how to export.
#[derive(Clone)]
pub struct OtlpConfig {
    /// `http://` or `https://` collector URL. For OTLP/HTTP, the base the
    /// `/v1/traces` path is appended to (unless it already ends in it).
    pub endpoint: hyper::http::Uri,
    pub protocol: OtlpProtocol,
    /// Sent with every export (e.g. a vendor API key).
    pub headers: Vec<(hyper::http::HeaderName, hyper::http::HeaderValue)>,
    /// Extra PEM roots for an `https://` collector.
    pub ca_cert_pem: Option<String>,
    pub timeout: Duration,
}

impl std::fmt::Debug for OtlpConfig {
    // Header values may be credentials: names only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpConfig")
            .field("endpoint", &self.endpoint)
            .field("protocol", &self.protocol)
            .field(
                "headers",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("ca_cert", &self.ca_cert_pem.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// `endpoint` with any `user:password@` in its authority masked, for
/// error messages.
fn redact_userinfo(endpoint: &str) -> String {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return endpoint.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
        None => endpoint.to_string(),
    }
}

impl OtlpConfig {
    /// Check `endpoint`: an absolute `http://` or `https://` URL with a
    /// host, no credentials and no query, and for gRPC, no path.
    pub fn new(endpoint: &str, protocol: OtlpProtocol) -> Result<Self, TelemetryError> {
        let invalid = |reason: &str| TelemetryError::Endpoint {
            endpoint: redact_userinfo(endpoint),
            reason: reason.to_string(),
        };
        let uri: hyper::http::Uri = endpoint
            .trim()
            .parse()
            .map_err(|e: hyper::http::uri::InvalidUri| invalid(&e.to_string()))?;
        match uri.scheme_str() {
            Some("http" | "https") => {}
            _ => return Err(invalid("the scheme must be http:// or https://")),
        }
        // The endpoint is logged; credentials go in headers.
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(invalid(
                "credentials in the URL are not allowed: use --otlp-headers-file",
            ));
        }
        if uri.host().is_none_or(str::is_empty) {
            return Err(invalid("no host"));
        }
        if uri.query().is_some() {
            return Err(invalid("a query is not allowed"));
        }
        // gRPC paths name the RPC: a prefix would be silently dropped.
        if protocol == OtlpProtocol::Grpc && !matches!(uri.path(), "" | "/") {
            return Err(invalid("an OTLP/gRPC endpoint has no path"));
        }
        Ok(Self {
            endpoint: uri,
            protocol,
            headers: Vec::new(),
            ca_cert_pem: None,
            timeout: EXPORT_TIMEOUT,
        })
    }

    /// Add the headers of `spec` (see [`parse_headers`]).
    pub fn with_headers(mut self, spec: &str) -> Result<Self, TelemetryError> {
        self.headers.extend(parse_headers(spec)?);
        Ok(self)
    }

    /// Add the headers listed in the file at `path`.
    pub fn with_headers_file(self, path: &Path) -> Result<Self, TelemetryError> {
        let spec = read(path)?;
        self.with_headers(&spec)
    }

    /// Trust the PEM certificates in `path` for an `https://` collector,
    /// besides the system roots.
    pub fn with_ca_cert(mut self, path: &Path) -> Result<Self, TelemetryError> {
        let pem = read(path)?;
        export::roots_from_pem(&pem).map_err(|reason| TelemetryError::CaCert {
            path: path.to_path_buf(),
            reason,
        })?;
        self.ca_cert_pem = Some(pem.to_string());
        Ok(self)
    }

    pub fn is_tls(&self) -> bool {
        self.endpoint.scheme_str() == Some("https")
    }
}

/// The OTLP flags of `ekafleet server`, `agent`, `proxy` and `dev`.
#[derive(clap::Args, Debug, Clone, Default)]
#[command(next_help_heading = "OpenTelemetry")]
pub struct OtlpArgs {
    /// OTLP collector to export traces to, as an `http://` or `https://`
    /// URL (e.g. `http://127.0.0.1:4317`). Unset: nothing is exported
    #[arg(long, env = "EKAFLEET_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,

    /// OTLP transport: `grpc`, or `http/protobuf` (POSTed to
    /// `<endpoint>/v1/traces`)
    #[arg(long, env = "EKAFLEET_OTLP_PROTOCOL", default_value_t = OtlpProtocol::Grpc)]
    pub otlp_protocol: OtlpProtocol,

    /// Headers sent with every export, as comma-separated `key=value`
    /// pairs with percent-encoded values. Prefer --otlp-headers-file for
    /// credentials: argv is readable by every local user
    #[arg(
        long,
        env = "EKAFLEET_OTLP_HEADERS",
        hide_env_values = true,
        conflicts_with = "otlp_headers_file"
    )]
    pub otlp_headers: Option<String>,

    /// File of export headers, one `key=value` per line
    #[arg(long, env = "EKAFLEET_OTLP_HEADERS_FILE")]
    pub otlp_headers_file: Option<PathBuf>,

    /// CA certificates (PEM) to trust for an `https://` collector, besides
    /// the system roots
    #[arg(long, env = "EKAFLEET_OTLP_CA_CERT")]
    pub otlp_ca_cert: Option<PathBuf>,
}

impl OtlpArgs {
    /// The export these flags describe; `None` without an endpoint.
    pub fn config(&self) -> Result<Option<OtlpConfig>, TelemetryError> {
        let Some(endpoint) = &self.otlp_endpoint else {
            // Export settings without an endpoint would silently do nothing.
            let stray = [
                (self.otlp_headers.is_some(), "--otlp-headers"),
                (self.otlp_headers_file.is_some(), "--otlp-headers-file"),
                (self.otlp_ca_cert.is_some(), "--otlp-ca-cert"),
            ];
            if let Some((_, flag)) = stray.iter().find(|(set, _)| *set) {
                return Err(TelemetryError::Endpoint {
                    endpoint: String::new(),
                    reason: format!("{flag} needs --otlp-endpoint"),
                });
            }
            return Ok(None);
        };
        let mut config = OtlpConfig::new(endpoint, self.otlp_protocol)?;
        if let Some(spec) = &self.otlp_headers {
            config = config.with_headers(spec)?;
        }
        if let Some(path) = &self.otlp_headers_file {
            config = config.with_headers_file(path)?;
        }
        if let Some(path) = &self.otlp_ca_cert {
            config = config.with_ca_cert(path)?;
        }
        Ok(Some(config))
    }
}

fn read(path: &Path) -> Result<Zeroizing<String>, TelemetryError> {
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|source| TelemetryError::Read {
            path: path.to_path_buf(),
            source,
        })
}

/// Parse export headers given as `key=value` pairs separated by commas or
/// newlines, the format of `OTEL_EXPORTER_OTLP_HEADERS`. Values are
/// percent-decoded; blank entries and `#` comment lines are skipped.
pub fn parse_headers(
    spec: &str,
) -> Result<Vec<(hyper::http::HeaderName, hyper::http::HeaderValue)>, TelemetryError> {
    spec.split([',', '\n'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && !entry.starts_with('#'))
        .map(|entry| {
            // The error names the header, never its value.
            let invalid = || TelemetryError::Header(entry.split('=').next().unwrap_or("").into());
            let (key, value) = entry.split_once('=').ok_or_else(invalid)?;
            let name =
                hyper::http::HeaderName::from_bytes(key.trim().to_ascii_lowercase().as_bytes())
                    .map_err(|_| invalid())?;
            let decoded = percent_decode(value.trim()).ok_or_else(invalid)?;
            let mut value = hyper::http::HeaderValue::from_str(&decoded).map_err(|_| invalid())?;
            value.set_sensitive(true);
            Ok((name, value))
        })
        .collect()
}

/// `%XX` escapes decoded; `None` for a malformed escape or non-UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Which ekafleet process is exporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Agent,
    Proxy,
}

impl Role {
    /// The `service.name` resource attribute.
    pub fn service_name(self) -> &'static str {
        match self {
            Self::Server => "ekafleet-server",
            Self::Agent => "ekafleet-agent",
            Self::Proxy => "ekafleet-proxy",
        }
    }
}

/// Who the exported spans come from.
#[derive(Debug, Clone)]
pub struct ServiceIdentity {
    pub role: Role,
    /// The node name (an agent's `--node-name`, else the hostname).
    pub node_name: String,
}

/// Resource attribute: the node an ekafleet process runs on.
pub const NODE_ATTRIBUTE: &str = "ekafleet.node";

impl ServiceIdentity {
    /// The OTel resource every exported span carries. `OTEL_RESOURCE_ATTRIBUTES`
    /// adds attributes; the ones set here take precedence.
    pub fn resource(&self) -> Resource {
        let host = crate::agent::system_hostname().unwrap_or_else(|_| self.node_name.clone());
        Resource::builder()
            .with_service_name(self.role.service_name())
            .with_attributes([
                KeyValue::new("service.namespace", "ekafleet"),
                KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
                KeyValue::new("service.instance.id", self.node_name.clone()),
                KeyValue::new("host.name", host),
                KeyValue::new(NODE_ATTRIBUTE, self.node_name.clone()),
            ])
            .build()
    }
}

/// The installed tracing pipeline.
pub struct Telemetry {
    provider: Option<SdkTracerProvider>,
}

impl Telemetry {
    /// Whether spans are exported.
    pub fn exporting(&self) -> bool {
        self.provider.is_some()
    }

    /// Export the spans still queued. Blocks the calling thread until the
    /// exporter answered or timed out: call it off the async workers (the
    /// thread of `#[tokio::main]` is fine).
    pub fn flush(&self) {
        if let Some(provider) = &self.provider
            && let Err(e) = provider.force_flush()
        {
            tracing::warn!(error = %e, "Cannot export the remaining spans");
        }
    }

    /// Export the spans still queued and stop the exporter, before the
    /// process exits. Blocks like [`Self::flush`].
    pub fn shutdown(&self) {
        if let Some(provider) = &self.provider
            && let Err(e) = provider.shutdown()
        {
            tracing::warn!(error = %e, "Cannot export the remaining spans");
        }
    }

    /// Flush the queued spans when SIGTERM arrives, then terminate as the
    /// signal would have. Without an exporter SIGTERM is left alone.
    pub fn flush_on_sigterm(self: &std::sync::Arc<Self>) {
        if !self.exporting() {
            return;
        }
        let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            return;
        };
        let telemetry = self.clone();
        tokio::spawn(async move {
            sigterm.recv().await;
            let flush = tokio::task::spawn_blocking(move || telemetry.shutdown());
            let _ = tokio::time::timeout(EXPORT_TIMEOUT, flush).await;
            // SAFETY: restoring the default disposition and re-raising ends
            // the process as SIGTERM would have without this handler.
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::raise(libc::SIGTERM);
            }
        });
    }
}

/// Install the process's tracing subscriber: log lines to stderr, filtered
/// by `RUST_LOG` (default `info`), and with `otlp` set, span export.
///
/// Must run inside the tokio runtime: the exporter runs on it.
pub fn init(otlp: Option<(OtlpConfig, ServiceIdentity)>) -> Result<Telemetry, TelemetryError> {
    let log_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Log lines stay as they were: events only, no span context.
    let logs = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        // No color escapes in the journal or other non-terminal sinks.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_filter(tracing_subscriber::filter::FilterExt::and(
            log_filter,
            tracing_subscriber::filter::filter_fn(|meta| !meta.is_span()),
        ));

    let provider = match &otlp {
        Some((config, identity)) => Some(tracer_provider(config, identity)?),
        None => None,
    };
    let spans = provider.as_ref().map(|provider| {
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer("ekafleet"))
            .with_filter(export_filter())
    });
    tracing_subscriber::registry()
        .with(logs)
        .with(spans)
        .try_init()
        .map_err(|e| TelemetryError::Subscriber(e.to_string()))?;
    if let Some((config, identity)) = &otlp {
        tracing::info!(
            endpoint = %config.endpoint,
            protocol = %config.protocol,
            service = identity.role.service_name(),
            node = %identity.node_name,
            "Exporting traces over OTLP"
        );
    }
    Ok(Telemetry { provider })
}

/// What is exported: ekafleet's own spans and events, at `info` and above.
/// Nothing from the libraries the exporter itself runs on (tonic, hyper,
/// h2, opentelemetry), which would otherwise trace their own exports.
pub fn export_filter() -> Targets {
    Targets::new().with_target("ekafleet", LevelFilter::INFO)
}

/// A batching tracer provider exporting to `config`, on the tokio runtime.
pub fn tracer_provider(
    config: &OtlpConfig,
    identity: &ServiceIdentity,
) -> Result<SdkTracerProvider, TelemetryError> {
    let exporter = export::span_exporter(config)?;
    let processor =
        BatchSpanProcessor::builder(exporter, opentelemetry_sdk::runtime::Tokio).build();
    Ok(SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_resource(identity.resource())
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_parse_by_their_otel_names() {
        assert_eq!("grpc".parse::<OtlpProtocol>().unwrap(), OtlpProtocol::Grpc);
        assert_eq!(
            "http/protobuf".parse::<OtlpProtocol>().unwrap(),
            OtlpProtocol::HttpProtobuf
        );
        assert_eq!(
            "http".parse::<OtlpProtocol>().unwrap(),
            OtlpProtocol::HttpProtobuf
        );
        // JSON bodies are not spoken.
        assert!("http/json".parse::<OtlpProtocol>().is_err());
        assert_eq!(OtlpProtocol::HttpProtobuf.to_string(), "http/protobuf");
    }

    #[test]
    fn endpoints_must_be_http_urls_with_a_host() {
        let ok = OtlpConfig::new("http://127.0.0.1:4317", OtlpProtocol::Grpc).unwrap();
        assert!(!ok.is_tls());
        assert_eq!(ok.timeout, EXPORT_TIMEOUT);
        assert!(
            OtlpConfig::new(
                "https://otlp.example.com:4318/prefix",
                OtlpProtocol::HttpProtobuf
            )
            .unwrap()
            .is_tls()
        );
        // A gRPC path would be ignored, so it is refused.
        assert!(OtlpConfig::new("https://otlp.example.com/prefix", OtlpProtocol::Grpc).is_err());
        assert!(OtlpConfig::new("https://otlp.example.com/", OtlpProtocol::Grpc).is_ok());
        for bad in [
            "127.0.0.1:4317",
            "grpc://collector:4317",
            "unix:///run/otel.sock",
            "http://",
            "http://collector:4318/?x=1",
            "http://user:secret@collector:4318",
            "",
        ] {
            assert!(
                OtlpConfig::new(bad, OtlpProtocol::Grpc).is_err(),
                "{bad:?} was accepted"
            );
        }
    }

    #[test]
    fn endpoint_errors_do_not_echo_credentials() {
        let err = OtlpConfig::new("https://user:hunter2@collector:4318/x", OtlpProtocol::Grpc)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("https://***@collector:4318/x"), "{err}");
        assert!(err.contains("--otlp-headers-file"), "{err}");
        assert_eq!(
            redact_userinfo("http://collector:4318/a@b"),
            "http://collector:4318/a@b"
        );
        assert_eq!(redact_userinfo("collector@x"), "collector@x");
    }

    #[test]
    fn headers_parse_like_otel_exporter_otlp_headers() {
        let headers = parse_headers(
            "x-api-key=abc%3D%3D, Authorization=Basic Zm9v\n# a comment\n\nx-team = core ,",
        )
        .unwrap();
        let pairs: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("x-api-key", "abc=="),
                ("authorization", "Basic Zm9v"),
                ("x-team", "core"),
            ]
        );
        // Values are marked sensitive so they never show in debug output.
        assert!(headers.iter().all(|(_, v)| v.is_sensitive()));
        assert!(parse_headers("").unwrap().is_empty());
    }

    #[test]
    fn malformed_headers_are_refused_without_echoing_the_value() {
        for bad in [
            "novalue",
            "bad name=x",
            "k=%zz",
            "k=%e2%28",
            "=v",
            "k=line\u{7f}",
        ] {
            let err = parse_headers(bad).unwrap_err().to_string();
            assert!(err.contains("invalid OTLP header"), "{bad:?}: {err}");
        }
        let err = parse_headers("x-api-key=%zzsecret")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("secret"), "{err}");
    }

    #[test]
    fn headers_and_ca_certificates_come_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let headers = dir.path().join("headers");
        std::fs::write(&headers, "x-api-key=secret\nx-tenant=a\n").unwrap();
        let config = OtlpConfig::new("https://collector:4317", OtlpProtocol::Grpc)
            .unwrap()
            .with_headers_file(&headers)
            .unwrap();
        assert_eq!(config.headers.len(), 2);
        // Debug output names headers, never their values.
        let debug = format!("{config:?}");
        assert!(
            debug.contains("x-api-key") && !debug.contains("secret"),
            "{debug}"
        );

        let ca = dir.path().join("ca.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["collector".into()]).unwrap();
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        assert!(
            config
                .clone()
                .with_ca_cert(&ca)
                .unwrap()
                .ca_cert_pem
                .is_some()
        );

        std::fs::write(&ca, "not a certificate").unwrap();
        assert!(matches!(
            config.clone().with_ca_cert(&ca),
            Err(TelemetryError::CaCert { .. })
        ));
        assert!(matches!(
            config.with_ca_cert(&dir.path().join("missing")),
            Err(TelemetryError::Read { .. })
        ));
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        otlp: OtlpArgs,
    }

    fn parse(args: &[&str]) -> Result<Option<OtlpConfig>, String> {
        use clap::Parser;
        let cli = Cli::try_parse_from(std::iter::once("ekafleet").chain(args.iter().copied()))
            .map_err(|e| e.to_string())?;
        cli.otlp.config().map_err(|e| e.to_string())
    }

    #[test]
    fn no_endpoint_means_no_export() {
        assert!(parse(&[]).unwrap().is_none());
        // Settings that would do nothing are refused rather than ignored.
        let err = parse(&["--otlp-headers", "x-api-key=k"]).unwrap_err();
        assert!(
            err.contains("--otlp-headers needs --otlp-endpoint"),
            "{err}"
        );
        assert!(parse(&["--otlp-ca-cert", "/ca.pem"]).is_err());
    }

    #[test]
    fn flags_describe_the_export() {
        let config = parse(&[
            "--otlp-endpoint",
            "https://collector.example.com:4318",
            "--otlp-protocol",
            "http/protobuf",
            "--otlp-headers",
            "x-api-key=k%2C1,x-tenant=a",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(config.protocol, OtlpProtocol::HttpProtobuf);
        assert!(config.is_tls());
        assert_eq!(config.headers.len(), 2);
        assert_eq!(config.headers[0].1, "k,1");

        let grpc = parse(&["--otlp-endpoint", "http://127.0.0.1:4317"])
            .unwrap()
            .unwrap();
        assert_eq!(grpc.protocol, OtlpProtocol::Grpc);
        assert!(grpc.headers.is_empty());

        assert!(parse(&["--otlp-endpoint", "collector:4317"]).is_err());
        assert!(parse(&["--otlp-endpoint", "http://c", "--otlp-protocol", "thrift"]).is_err());
        assert!(
            parse(&[
                "--otlp-endpoint",
                "http://c",
                "--otlp-headers",
                "a=b",
                "--otlp-headers-file",
                "/h"
            ])
            .is_err()
        );
    }

    #[test]
    fn each_role_exports_under_its_own_service_name() {
        for (role, name) in [
            (Role::Server, "ekafleet-server"),
            (Role::Agent, "ekafleet-agent"),
            (Role::Proxy, "ekafleet-proxy"),
        ] {
            let resource = ServiceIdentity {
                role,
                node_name: "node-1".into(),
            }
            .resource();
            let get = |key: &'static str| {
                resource
                    .get(&opentelemetry::Key::from_static_str(key))
                    .map(|v| v.to_string())
            };
            assert_eq!(get("service.name").as_deref(), Some(name));
            assert_eq!(get("service.namespace").as_deref(), Some("ekafleet"));
            assert_eq!(
                get("service.version").as_deref(),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(get("service.instance.id").as_deref(), Some("node-1"));
            assert_eq!(get(NODE_ATTRIBUTE).as_deref(), Some("node-1"));
            assert!(get("host.name").is_some());
        }
    }

    #[test]
    fn only_ekafleet_spans_are_exported() {
        let filter = export_filter();
        let enabled = |target, level| filter.would_enable(target, &level);
        assert!(enabled("ekafleet::server::api", tracing::Level::INFO));
        assert!(!enabled("ekafleet::server::api", tracing::Level::DEBUG));
        for exporter_internals in ["h2", "hyper", "tonic::transport", "opentelemetry_sdk"] {
            assert!(!enabled(exporter_internals, tracing::Level::ERROR));
        }
    }
}
