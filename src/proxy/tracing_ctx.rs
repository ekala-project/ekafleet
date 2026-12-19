//! Trace context through the ingress proxy.
//!
//! When the proxy exports traces over OTLP, each proxied request is a
//! `proxy.request` span: a child of the caller's W3C trace context
//! (`traceparent` / `tracestate`) when the request carries one, else the
//! root of a new trace. The upstream request carries the proxy span's
//! context in place of the caller's, so the service's own spans nest under
//! the proxy's. Without export, the headers pass through untouched.

use axum::http::{HeaderMap, Method, StatusCode};

use crate::telemetry::propagation;

/// The span of one proxied request, continuing the trace in `headers`.
pub fn request_span(
    method: &Method,
    host: &str,
    path: &str,
    client: std::net::IpAddr,
    headers: &HeaderMap,
) -> tracing::Span {
    let span = tracing::info_span!(
        "proxy.request",
        otel.name = %method,
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        http.request.method = %method,
        server.address = %super::router::host_without_port(host),
        url.path = %path,
        client.address = %client,
        ekafleet.service = tracing::field::Empty,
        upstream.address = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    );
    propagation::set_parent_from_headers(&span, headers);
    span
}

/// Record the route `service` that `span`'s request resolved to.
pub fn record_route(span: &tracing::Span, method: &Method, service: &str) {
    span.record("otel.name", format!("{method} {service}"));
    span.record("ekafleet.service", service);
}

/// Replace the caller's trace context in the upstream request's `headers`
/// with `span`'s. Leaves them alone when `span` is not exported.
pub fn propagate(span: &tracing::Span, headers: &mut HeaderMap) {
    propagation::inject_headers(span, headers);
}

/// Record the status the proxy answered `span`'s request with.
pub fn record_response(span: &tracing::Span, status: StatusCode) {
    // As i64: tracing-opentelemetry exports unsigned integers as strings.
    span.record("http.response.status_code", i64::from(status.as_u16()));
    if status.is_server_error() {
        span.record("otel.status_code", "error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::propagation::tests::{exporting_subscriber, finished};

    const CALLER: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

    fn caller_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", CALLER.parse().unwrap());
        headers.insert("tracestate", "vendor=1".parse().unwrap());
        headers
    }

    #[test]
    fn headers_pass_through_without_export() {
        let mut headers = caller_headers();
        let span = request_span(
            &Method::GET,
            "app.example.com",
            "/",
            [127, 0, 0, 1].into(),
            &headers,
        );
        propagate(&span, &mut headers);
        assert_eq!(headers, caller_headers());
    }

    #[test]
    fn upstreams_get_the_proxy_span_as_parent() {
        let (subscriber, provider, exporter) = exporting_subscriber();
        let upstream = tracing::subscriber::with_default(subscriber, || {
            let mut headers = caller_headers();
            let span = request_span(
                &Method::POST,
                "app.example.com:8080",
                "/orders",
                [10, 0, 0, 7].into(),
                &headers,
            );
            record_route(&span, &Method::POST, "web");
            propagate(&span, &mut headers);
            record_response(&span, StatusCode::BAD_GATEWAY);
            headers
        });
        let spans = finished(&provider, &exporter);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(span.name, "POST web");
        assert_eq!(span.parent_span_id.to_string(), "b7ad6b7169203331");
        assert_eq!(
            upstream["traceparent"].to_str().unwrap(),
            format!(
                "00-0af7651916cd43dd8448eb211c80319c-{}-01",
                span.span_context.span_id()
            )
        );
        assert_eq!(upstream["tracestate"], "vendor=1");
        let attr = |key: &str| {
            span.attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(attr("server.address").as_deref(), Some("app.example.com"));
        assert_eq!(attr("ekafleet.service").as_deref(), Some("web"));
        assert_eq!(attr("http.response.status_code").as_deref(), Some("502"));
        assert!(
            span.attributes
                .iter()
                .any(|kv| kv.key.as_str() == "http.response.status_code"
                    && kv.value == opentelemetry::Value::I64(502))
        );
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
    }
}
