//! Durations of the work of the database, taken from the spans `db.query`.

use std::{fmt::Debug, time::Instant};

use opentelemetry::{
    KeyValue,
    metrics::{Histogram, Meter},
};
use tracing::{
    Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id},
};
use tracing_subscriber::{Layer, layer::Context, registry::LookupSpan};

/// Seconds.
const BOUNDARIES: [f64; 12] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0,
];

pub struct Queries(Histogram<f64>);

struct Started {
    at: Instant,
    attributes: Labels,
}

impl Queries {
    pub fn new(meter: &Meter) -> Self {
        let duration = meter
            .f64_histogram("db.client.operation.duration")
            .with_description("Duration of database operations")
            .with_unit("s")
            .with_boundaries(BOUNDARIES.to_vec())
            .build();
        Self(duration)
    }

    /// For a filter, so that other spans cost nothing.
    pub fn measures(metadata: &Metadata<'_>) -> bool {
        metadata.is_span() && metadata.name() == "db.query"
    }
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Queries {
    fn on_new_span(&self, new: &Attributes<'_>, id: &Id, context: Context<'_, S>) {
        let Some(span) = context.span(id) else { return };
        let mut attributes = Labels(Vec::new());
        new.record(&mut attributes);
        span.extensions_mut().insert(Started {
            at: Instant::now(),
            attributes,
        });
    }

    fn on_close(&self, id: Id, context: Context<'_, S>) {
        let Some(span) = context.span(&id) else {
            return;
        };
        if let Some(started) = span.extensions().get::<Started>() {
            let took = started.at.elapsed().as_secs_f64();
            self.0.record(took, &started.attributes.0);
        }
    }
}

/// Takes `db.system.name`, `db.operation.name` and `db.collection.name`, which
/// have few values.
struct Labels(Vec<KeyValue>);

impl Visit for Labels {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name().starts_with("db.") {
            self.0.push(KeyValue::new(field.name(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn Debug) {}
}
