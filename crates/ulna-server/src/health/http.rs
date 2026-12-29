//! Health over HTTP, for load balancers and container platforms, which cannot
//! check UDP.

use std::{io, net::SocketAddr, sync::Arc};

use axum::{Router, extract::State, http::StatusCode, routing::get};
use tokio::net::TcpListener;

use super::Health;

pub struct HealthListener(TcpListener);

impl HealthListener {
    pub async fn bind(address: SocketAddr) -> io::Result<Self> {
        TcpListener::bind(address).await.map(Self)
    }

    /// Answers for as long as the server runs, also while it stops.
    pub async fn serve(self, health: Arc<Health>) {
        if let Ok(address) = self.0.local_addr() {
            tracing::info!(%address, "answering health checks");
        }
        let router = Router::new()
            .route("/live", get(|| async { "live\n" }))
            .route("/ready", get(ready))
            .with_state(health);
        if let Err(error) = axum::serve(self.0, router).await {
            tracing::error!(%error, "no longer answering health checks");
        }
    }
}

/// The reason is in the log: whoever asks here is not authenticated.
async fn ready(State(health): State<Arc<Health>>) -> (StatusCode, &'static str) {
    if health.is_ready() {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}
