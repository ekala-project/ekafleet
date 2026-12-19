//! W3C trace context (`traceparent`, `tracestate`) in and out of the
//! carriers ekafleet uses: HTTP headers, gRPC metadata and the
//! `trace_context` map of a `ServerMessage`.
//!
//! Every function is a no-op for a span that is not exported, so without
//! an OTLP endpoint nothing is injected and incoming context is ignored.

use std::collections::HashMap;

use hyper::http::{HeaderMap, HeaderName, HeaderValue};
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TraceContextExt;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// The header names the W3C propagator reads and writes.
pub const TRACE_HEADERS: [&str; 2] = ["traceparent", "tracestate"];

/// The OTel context of `span`, if it is exported and valid.
fn exported_context(span: &tracing::Span) -> Option<opentelemetry::Context> {
    if span.is_disabled() {
        return None;
    }
    let cx = span.context();
    cx.span().span_context().is_valid().then_some(cx)
}

/// Make `span` a child of the context `extractor` carries, if it carries a
/// valid one and `span` is exported.
fn set_parent(span: &tracing::Span, extractor: &dyn Extractor) {
    if span.is_disabled() {
        return;
    }
    let cx = TraceContextPropagator::new().extract(extractor);
    if cx.span().span_context().is_valid() {
        span.set_parent(cx);
    }
}

/// The trace context of `span` as `traceparent`/`tracestate` entries,
/// empty when `span` is not exported.
pub fn context_map(span: &tracing::Span) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(cx) = exported_context(span) {
        TraceContextPropagator::new().inject_context(&cx, &mut map);
    }
    map
}

/// [`context_map`] of the current span.
pub fn current_context_map() -> HashMap<String, String> {
    context_map(&tracing::Span::current())
}

/// Make `span` a child of the context in `map` (see [`context_map`]).
pub fn set_parent_from_map(span: &tracing::Span, map: &HashMap<String, String>) {
    if !map.is_empty() {
        set_parent(span, map);
    }
}

/// Make `span` a child of the context in the HTTP headers `headers`.
pub fn set_parent_from_headers(span: &tracing::Span, headers: &HeaderMap) {
    set_parent(span, &HeaderExtractor(headers));
}

/// Replace any trace context in `headers` with `span`'s. Returns whether
/// it did: nothing changes when `span` is not exported.
pub fn inject_headers(span: &tracing::Span, headers: &mut HeaderMap) -> bool {
    let Some(cx) = exported_context(span) else {
        return false;
    };
    for name in TRACE_HEADERS {
        headers.remove(name);
    }
    TraceContextPropagator::new().inject_context(&cx, &mut HeaderInjector(headers));
    true
}

/// Make `span` a child of the context in the gRPC metadata `metadata`.
pub fn set_parent_from_metadata(span: &tracing::Span, metadata: &tonic::metadata::MetadataMap) {
    // Trace context is ASCII metadata, carried as plain HTTP/2 headers.
    set_parent(span, &MetadataExtractor(metadata));
}

/// Add `span`'s trace context to the gRPC metadata `metadata`, replacing
/// any there. Nothing changes when `span` is not exported.
pub fn inject_metadata(span: &tracing::Span, metadata: &mut tonic::metadata::MetadataMap) {
    let Some(cx) = exported_context(span) else {
        return;
    };
    let mut map = HashMap::new();
    TraceContextPropagator::new().inject_context(&cx, &mut map);
    for (key, value) in map {
        if let Ok(key) = tonic::metadata::MetadataKey::from_bytes(key.as_bytes())
            && let Ok(value) = value.parse()
        {
            metadata.insert(key, value);
        }
    }
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeaderInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let Ok(name) = HeaderName::from_bytes(key.as_bytes())
            && let Ok(value) = HeaderValue::from_str(&value)
        {
            self.0.insert(name, value);
        }
    }
}

struct MetadataExtractor<'a>(&'a tonic::metadata::MetadataMap);

impl Extractor for MetadataExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0
            .keys()
            .filter_map(|k| match k {
                tonic::metadata::KeyRef::Ascii(k) => Some(k.as_str()),
                tonic::metadata::KeyRef::Binary(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
    use tracing_subscriber::layer::SubscriberExt;

    /// Keeps every exported span.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Collected(Arc<Mutex<Vec<SpanData>>>);

    impl SpanExporter for Collected {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }

    /// A subscriber exporting `ekafleet` spans to memory, filtered as
    /// [`super::super::init`] filters what goes to a collector.
    pub(crate) fn exporting_subscriber() -> (
        impl tracing::Subscriber + Send + Sync,
        SdkTracerProvider,
        Collected,
    ) {
        let exporter = Collected::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let layer = tracing_subscriber::Layer::with_filter(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("test")),
            super::super::export_filter(),
        );
        (
            tracing_subscriber::registry().with(layer),
            provider,
            exporter,
        )
    }

    /// The spans ended so far.
    pub(crate) fn finished(provider: &SdkTracerProvider, exporter: &Collected) -> Vec<SpanData> {
        provider.force_flush().unwrap();
        exporter.0.lock().unwrap().clone()
    }

    const PARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

    #[test]
    fn nothing_is_injected_or_extracted_without_an_exporter() {
        // No subscriber: spans are disabled, as when no endpoint is set.
        let span = tracing::info_span!("request");
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", PARENT.parse().unwrap());
        set_parent_from_headers(&span, &headers);
        assert!(context_map(&span).is_empty());
        // Incoming context passes through untouched.
        assert!(!inject_headers(&span, &mut headers));
        assert_eq!(headers["traceparent"], PARENT);
        let mut metadata = tonic::metadata::MetadataMap::new();
        inject_metadata(&span, &mut metadata);
        assert!(metadata.is_empty());
    }

    #[test]
    fn spans_continue_the_incoming_trace_and_pass_it_on() {
        let (subscriber, provider, exporter) = exporting_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request");
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", PARENT.parse().unwrap());
            headers.insert("tracestate", "vendor=1".parse().unwrap());
            set_parent_from_headers(&span, &headers);

            assert!(inject_headers(&span, &mut headers));
            let traceparent = headers["traceparent"].to_str().unwrap().to_string();
            // Same trace, this span as the new parent.
            assert!(traceparent.starts_with("00-0af7651916cd43dd8448eb211c80319c-"));
            assert!(!traceparent.contains("b7ad6b7169203331"));
            assert_eq!(headers["tracestate"], "vendor=1");

            let map = context_map(&span);
            assert_eq!(map["traceparent"], traceparent);

            // gRPC metadata and a message map carry the same context.
            let mut metadata = tonic::metadata::MetadataMap::new();
            inject_metadata(&span, &mut metadata);
            assert_eq!(metadata.get("traceparent").unwrap(), traceparent.as_str());
            let child = tracing::info_span!("handler");
            set_parent_from_metadata(&child, &metadata);
            let grandchild = tracing::info_span!("message");
            set_parent_from_map(&grandchild, &map);
            drop((child, grandchild, span));
        });
        let spans = finished(&provider, &exporter);
        assert_eq!(spans.len(), 3);
        let request = spans.iter().find(|s| s.name == "request").unwrap();
        for span in &spans {
            assert_eq!(
                span.span_context.trace_id().to_string(),
                "0af7651916cd43dd8448eb211c80319c"
            );
        }
        assert_eq!(request.parent_span_id.to_string(), "b7ad6b7169203331");
        for name in ["handler", "message"] {
            let span = spans.iter().find(|s| s.name == name).unwrap();
            assert_eq!(span.parent_span_id, request.span_context.span_id());
        }
    }

    #[test]
    fn malformed_incoming_context_starts_a_new_trace() {
        let (subscriber, provider, exporter) = exporting_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request");
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", "00-garbage-01".parse().unwrap());
            set_parent_from_headers(&span, &headers);
            drop(span);
        });
        let spans = finished(&provider, &exporter);
        assert_eq!(spans.len(), 1);
        assert_eq!(
            spans[0].parent_span_id,
            opentelemetry::trace::SpanId::INVALID
        );
    }
}
