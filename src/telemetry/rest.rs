//! A span per HTTP API request the server handles, continuing the
//! caller's trace when its headers carry one.

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;

use super::propagation;

/// Polled by load balancers and Prometheus: a span each would bury the
/// requests worth seeing.
const UNTRACED: [&str; 2] = ["/health", "/metrics"];

/// axum middleware (`axum::middleware::from_fn`): run the request in an
/// `http.request` span named by its method and route.
pub async fn trace_requests(req: Request, next: Next) -> Response {
    if UNTRACED.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let name = match &route {
        Some(route) => format!("{method} {route}"),
        None => method.to_string(),
    };
    let span = tracing::info_span!(
        "http.request",
        otel.name = %name,
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        http.request.method = %method,
        http.route = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    );
    if span.is_disabled() {
        return next.run(req).await;
    }
    if let Some(route) = &route {
        span.record("http.route", route.as_str());
    }
    propagation::set_parent_from_headers(&span, req.headers());
    let response = next.run(req).instrument(span.clone()).await;
    // As i64: tracing-opentelemetry exports unsigned integers as strings.
    span.record(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    if response.status().is_server_error() {
        span.record("otel.status_code", "error");
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::propagation::tests::{exporting_subscriber, finished};
    use axum::routing::get;
    use tower::ServiceExt;

    #[tokio::test]
    async fn api_requests_are_spans_named_by_route() {
        let (subscriber, provider, exporter) = exporting_subscriber();
        let _guard = tracing::subscriber::set_default(subscriber);
        let app = axum::Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(
                "/v1/kv/{*key}",
                get(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .layer(axum::middleware::from_fn(trace_requests));
        for uri in ["/health", "/v1/kv/app/secret-name"] {
            let request = axum::http::Request::builder()
                .uri(uri)
                .header(
                    "traceparent",
                    "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
                )
                .body(axum::body::Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap();
        }

        let spans = finished(&provider, &exporter);
        // Health checks are not traced.
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        // The route, not the path: keys stay out of span names.
        assert_eq!(span.name, "GET /v1/kv/{*key}");
        assert_eq!(span.parent_span_id.to_string(), "b7ad6b7169203331");
        let attr = |key: &str| {
            span.attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.to_string())
        };
        assert!(
            span.attributes
                .iter()
                .any(|kv| kv.key.as_str() == "http.response.status_code"
                    && kv.value == opentelemetry::Value::I64(500))
        );
        assert_eq!(attr("http.route").as_deref(), Some("/v1/kv/{*key}"));
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
    }
}
