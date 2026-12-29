//! Joining spans that have no common parent in this process: the packets of one
//! authentication, or a request and the program that sent it.

use std::collections::HashMap;

use opentelemetry::{Context, propagation::TextMapPropagator, trace::TraceContextExt};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Changes the name of a span once more is known. Recording `otel.name` does
/// nothing after the span has begun.
pub fn rename(span: &Span, name: String) {
    span.context().span().update_name(name);
}

/// Identifies a span without keeping it open.
#[derive(Debug, Clone)]
pub struct TraceParent(Context);

impl TraceParent {
    #[must_use]
    pub fn of(span: &Span) -> Self {
        let context = span.context().span().span_context().clone();
        Self(Context::new().with_remote_span_context(context))
    }

    /// From the headers of W3C Trace Context, `traceparent` and `tracestate`.
    /// `None` if there are none, or not valid ones.
    pub fn from_headers<'a>(header: impl Fn(&str) -> Option<&'a str>) -> Option<Self> {
        let headers: HashMap<String, String> = ["traceparent", "tracestate"]
            .into_iter()
            .filter_map(|name| Some((name.to_owned(), header(name)?.to_owned())))
            .collect();
        let context = TraceContextPropagator::new().extract_with_context(&Context::new(), &headers);
        let is_valid = context.span().span_context().is_valid();
        is_valid.then_some(Self(context))
    }

    /// Makes `span` a child. Call before the span is first entered. Does
    /// nothing when traces are not exported.
    pub fn adopt(&self, span: &Span) {
        let _ = span.set_parent(self.0.clone());
    }
}
