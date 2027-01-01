//! Gauges that send what holds now, and nothing else. An ordinary gauge repeats
//! its last value for ever, even for what was removed from the configuration.

use std::sync::{Arc, Mutex, PoisonError};

use opentelemetry::{KeyValue, metrics::Meter};

#[derive(Debug, Clone, Default)]
pub(super) struct Observed(Arc<Mutex<Vec<Series>>>);

pub(super) type Series = (i64, Vec<KeyValue>);

impl Observed {
    pub fn new(
        meter: &Meter,
        name: &'static str,
        description: &'static str,
        unit: &'static str,
    ) -> Self {
        let observed = Self::default();
        let current = observed.clone();
        meter
            .i64_observable_gauge(name)
            .with_description(description)
            .with_unit(unit)
            .with_callback(move |observer| {
                let series = current.0.lock().unwrap_or_else(PoisonError::into_inner);
                for (value, attributes) in &*series {
                    observer.observe(*value, attributes);
                }
            })
            .build();
        observed
    }

    /// Everything there is from now on.
    pub fn replace(&self, series: impl IntoIterator<Item = Series>) {
        let series = series.into_iter().collect();
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = series;
    }
}
