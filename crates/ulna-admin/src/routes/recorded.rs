//! Doing something only once it is on record.

use std::sync::Arc;

use tracing::Instrument;

use crate::{actor::Actor, app::App, error::ApiError, store::Subject};

/// Records what is about to happen, does it, and records how it ended. If it
/// cannot be recorded, it does not happen.
pub async fn recorded<T: Send + 'static>(
    app: Arc<App>,
    actor: Actor,
    subject: Subject,
    work: impl Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    // PostgreSQL has no such text, and nothing real is called so.
    if (subject.fields.iter().chain([&subject.name])).any(|text| text.contains('\0')) {
        return Err(ApiError::InvalidValue("a name has a NUL in it"));
    }
    let id = app.store.begin_action(&actor, &subject).await?;
    // On its own, so that it ends properly even if the browser goes away.
    let task = async move {
        let result = work.await;
        let outcome = result.as_ref().map_or_else(ApiError::code, |_| "ok");
        tracing::info!(
            administrator = actor.administrator,
            address = actor.address,
            action = subject.action,
            kind = subject.kind,
            name = subject.name,
            result = outcome,
            "action"
        );
        if let Err(error) = app.store.end_action(id, outcome).await {
            // It has happened; to say that it failed would be wrong.
            tracing::error!(%error, id, "cannot record how an action ended");
        }
        result
    };
    let task = tokio::spawn(task.in_current_span());
    task.await.map_err(|_| ApiError::Internal)?
}
