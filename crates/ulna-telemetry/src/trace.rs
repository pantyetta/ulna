//! Joining the packets of one authentication into one trace.

use opentelemetry::{Context, trace::TraceContextExt};
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Identifies a span without keeping it open.
#[derive(Debug, Clone)]
pub struct TraceParent(Context);

impl TraceParent {
    #[must_use]
    pub fn of(span: &Span) -> Self {
        let context = span.context().span().span_context().clone();
        Self(Context::new().with_remote_span_context(context))
    }

    /// Makes `span` a child. Call before the span is first entered. Does
    /// nothing when traces are not exported.
    pub fn adopt(&self, span: &Span) {
        let _ = span.set_parent(self.0.clone());
    }
}
