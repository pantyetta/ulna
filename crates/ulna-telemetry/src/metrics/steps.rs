//! Durations of the parts of a request, taken from their spans. The code that
//! does the work needs to know nothing about metrics, and traces that are not
//! kept count, too.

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

use super::DURATION_BOUNDARIES;
use crate::names::{metric, span};

pub(crate) struct Steps {
    database: Histogram<f64>,
    others: Histogram<f64>,
}

struct Started {
    at: Instant,
    attributes: Vec<KeyValue>,
}

impl Steps {
    pub fn new(meter: &Meter) -> Self {
        let histogram = |name, description| {
            meter
                .f64_histogram(name)
                .with_description(description)
                .with_unit("s")
                .with_boundaries(DURATION_BOUNDARIES.to_vec())
                .build()
        };
        Self {
            database: histogram(metric::DB_DURATION, "Duration of database operations"),
            others: histogram(
                metric::STEP_DURATION,
                "Time spent on password hashes, waiting for a CPU to do so, and TLS handshakes",
            ),
        }
    }

    /// For a filter, so that other spans cost nothing.
    pub fn measures(metadata: &Metadata<'_>) -> bool {
        metadata.is_span()
            && (metadata.name() == span::DB_QUERY || span::STEPS.contains(&metadata.name()))
    }
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Steps {
    fn on_new_span(&self, new: &Attributes<'_>, id: &Id, context: Context<'_, S>) {
        let Some(span) = context.span(id) else { return };
        let mut attributes = Database(Vec::new());
        if span.name() == span::DB_QUERY {
            new.record(&mut attributes);
        } else {
            attributes.0.push(KeyValue::new("step", span.name()));
        }
        span.extensions_mut().insert(Started {
            at: Instant::now(),
            attributes: attributes.0,
        });
    }

    fn on_close(&self, id: Id, context: Context<'_, S>) {
        let Some(span) = context.span(&id) else {
            return;
        };
        let extensions = span.extensions();
        let Some(started) = extensions.get::<Started>() else {
            return;
        };
        let histogram = if span.name() == span::DB_QUERY {
            &self.database
        } else {
            &self.others
        };
        histogram.record(started.at.elapsed().as_secs_f64(), &started.attributes);
    }
}

/// Takes `db.system.name`, `db.operation.name` and `db.collection.name`, which
/// have few values.
struct Database(Vec<KeyValue>);

impl Visit for Database {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name().starts_with("db.") {
            self.0.push(KeyValue::new(field.name(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn Debug) {}
}
