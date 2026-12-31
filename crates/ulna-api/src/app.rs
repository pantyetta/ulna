//! What every request needs.

use std::sync::Arc;

use ulna_database::{Database, Keys};
use ulna_telemetry::metrics::HttpMetrics;

use crate::tokens::Tokens;

pub struct App {
    pub database: Database,
    pub keys: Arc<Keys>,
    pub tokens: Tokens,
    pub metrics: HttpMetrics,
}
