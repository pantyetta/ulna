//! W3C Trace Context: one trace from the proxy in front to ulna-api.

use std::collections::HashMap;

use axum::http::HeaderMap;
use opentelemetry::{Context, propagation::TextMapPropagator, trace::TraceContextExt};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Makes `span` a child of what the caller says. Call before it is entered.
pub fn adopt(span: &Span, headers: &HeaderMap) {
    let headers: HashMap<String, String> = ["traceparent", "tracestate"]
        .into_iter()
        .filter_map(|name| {
            let value = headers.get(name)?.to_str().ok()?;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect();
    let parent = TraceContextPropagator::new().extract_with_context(&Context::new(), &headers);
    if parent.span().span_context().is_valid() {
        let _ = span.set_parent(parent);
    }
}

/// For the next service. Empty when traces are not exported.
pub fn headers(span: &Span) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    let context = span.context();
    if context.span().span_context().is_valid() {
        TraceContextPropagator::new().inject_context(&context, &mut headers);
        headers.retain(|_, value| !value.is_empty());
    }
    headers
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[test]
    fn the_trace_of_the_caller_goes_on_to_the_next_service() {
        let tracer = SdkTracerProvider::builder().build().tracer("test");
        let layer = tracing_opentelemetry::layer().with_tracer(tracer);
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
            let mut given = HeaderMap::new();
            let trace = "0af7651916cd43dd8448eb211c80319c";
            let parent = format!("00-{trace}-b7ad6b7169203331-01");
            given.insert("traceparent", parent.parse().unwrap());
            let span = tracing::info_span!("request");
            adopt(&span, &given);
            let passed = headers(&span)["traceparent"].clone();
            assert!(passed.contains(trace) && passed != parent, "{passed}");
        });
        assert!(headers(&Span::none()).is_empty());
    }
}
