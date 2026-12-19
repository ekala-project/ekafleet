//! A span per gRPC request the server handles, continuing the caller's
//! trace when its metadata carries one.

use std::task::{Context, Poll};

use tonic::codegen::{BoxFuture, Service, http};
use tonic::server::NamedService;
use tracing::Instrument;

use super::propagation;

/// Status codes that mean the server failed (OTel's gRPC server
/// conventions); the rest are the caller's problem.
fn server_error(code: i32) -> bool {
    use tonic::Code;
    [
        Code::Unknown,
        Code::DeadlineExceeded,
        Code::Unimplemented,
        Code::Internal,
        Code::Unavailable,
        Code::DataLoss,
    ]
    .iter()
    .any(|c| *c as i32 == code)
}

/// The span of one request to `path` (`/package.Service/Method`).
pub fn request_span(path: &str) -> tracing::Span {
    let rpc = path.trim_start_matches('/');
    let (service, method) = rpc.split_once('/').unwrap_or((rpc, ""));
    tracing::info_span!(
        "grpc.request",
        otel.name = %rpc,
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        rpc.system = "grpc",
        rpc.service = %service,
        rpc.method = %method,
        rpc.grpc.status_code = tracing::field::Empty,
    )
}

/// Wraps a gRPC service: each request runs in a [`request_span`] whose
/// parent is the trace context in the request's metadata, if any.
#[derive(Clone)]
pub struct GrpcTrace<S> {
    inner: S,
}

impl<S> GrpcTrace<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: NamedService> NamedService for GrpcTrace<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, B, ResB> Service<http::Request<B>> for GrpcTrace<S>
where
    S: Service<http::Request<B>, Response = http::Response<ResB>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: Send + 'static,
    ResB: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let span = request_span(req.uri().path());
        if span.is_disabled() {
            return Box::pin(inner.call(req));
        }
        propagation::set_parent_from_headers(&span, req.headers());
        let future = span.in_scope(|| inner.call(req));
        let recorder = span.clone();
        Box::pin(
            async move {
                let result = future.await;
                match &result {
                    // A unary call's status is in the trailers unless it
                    // failed before the body (a trailers-only response).
                    Ok(response) => {
                        if let Some(code) = response
                            .headers()
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse::<i32>().ok())
                        {
                            recorder.record("rpc.grpc.status_code", code);
                            if server_error(code) {
                                recorder.record("otel.status_code", "error");
                            }
                        }
                    }
                    Err(_) => {
                        recorder.record("otel.status_code", "error");
                    }
                }
                result
            }
            .instrument(span),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::propagation::tests::{exporting_subscriber, finished};
    use opentelemetry::trace::Status;

    /// A service answering every request with `grpc-status: code`.
    fn answering(
        code: i32,
    ) -> impl Service<
        http::Request<()>,
        Response = http::Response<()>,
        Error = std::convert::Infallible,
        Future = std::future::Ready<Result<http::Response<()>, std::convert::Infallible>>,
    > + Clone {
        tower::service_fn(move |_req: http::Request<()>| {
            tracing::info!("handling");
            std::future::ready(Ok(http::Response::builder()
                .header("grpc-status", code.to_string())
                .body(())
                .unwrap()))
        })
    }

    #[tokio::test]
    async fn requests_are_spans_continuing_the_callers_trace() {
        let (subscriber, provider, exporter) = exporting_subscriber();
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut service = GrpcTrace::new(answering(13));
        let request = http::Request::builder()
            .uri("/fleet.FleetControl/Status")
            .header(
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            )
            .body(())
            .unwrap();
        service.call(request).await.unwrap();
        let mut service = GrpcTrace::new(answering(5));
        service
            .call(
                http::Request::builder()
                    .uri("/fleet.FleetControl/Inspect")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();

        let spans = finished(&provider, &exporter);
        assert_eq!(spans.len(), 2);
        let status = &spans[0];
        assert_eq!(status.name, "fleet.FleetControl/Status");
        assert_eq!(status.span_kind, opentelemetry::trace::SpanKind::Server);
        assert_eq!(
            status.span_context.trace_id().to_string(),
            "0af7651916cd43dd8448eb211c80319c"
        );
        assert_eq!(status.parent_span_id.to_string(), "b7ad6b7169203331");
        let attr = |span: &opentelemetry_sdk::trace::SpanData, key: &str| {
            span.attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(attr(status, "rpc.system").as_deref(), Some("grpc"));
        assert_eq!(
            attr(status, "rpc.service").as_deref(),
            Some("fleet.FleetControl")
        );
        assert_eq!(attr(status, "rpc.method").as_deref(), Some("Status"));
        assert!(
            status
                .attributes
                .iter()
                .any(|kv| kv.key.as_str() == "rpc.grpc.status_code"
                    && kv.value == opentelemetry::Value::I64(13))
        );
        // INTERNAL is the server's failure; NOT_FOUND is not.
        assert!(matches!(status.status, Status::Error { .. }));
        // The handler's log line is a span event.
        assert_eq!(status.events.len(), 1);

        let inspect = &spans[1];
        assert_eq!(
            inspect.parent_span_id,
            opentelemetry::trace::SpanId::INVALID
        );
        assert!(!matches!(inspect.status, Status::Error { .. }));
    }
}
