//! HTTP route modules. Each module exposes `router() -> Router<AppState>`.

use std::time::Duration;

use axum::Router;

use crate::state::AppState;

pub mod account;
mod account_deletion;
pub mod attachments;
pub mod auth;
pub mod calls;
pub mod channels;
pub mod communities;
pub mod dms;
pub mod groups;
pub mod invites;
pub mod messages;
pub mod meta;
pub mod moderation;
pub mod notifications;
pub mod polls;
pub mod roles;
pub mod search;
pub mod secure;
pub mod social;
pub mod threads;
pub mod uploads;
pub mod vault;
pub mod voice;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(meta::router())
        .merge(auth::router())
        .merge(account::router())
        .merge(uploads::router())
        .merge(communities::router())
        .merge(channels::router())
        .merge(invites::router())
        .merge(roles::router())
        .merge(moderation::router())
        .merge(messages::router())
        .merge(threads::router())
        .merge(polls::router())
        .merge(attachments::router())
        .merge(search::router())
        .merge(notifications::router())
        .merge(voice::router())
        .merge(social::router())
        .merge(dms::router())
        .merge(groups::router())
        .merge(calls::router())
        .merge(vault::router())
        .merge(secure::router())
}

/// Periodic cleanup of expired, single-use rows.
pub fn spawn_maintenance(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            if let Err(e) = run_maintenance(&state).await {
                tracing::warn!(error = %e, "maintenance pass failed");
            }
        }
    });
}

pub async fn run_maintenance(state: &AppState) -> anyhow::Result<()> {
    let db = &state.db;
    account_deletion::purge_objects(state).await?;
    sqlx::query("DELETE FROM push_outbox WHERE expires_at <= now()").execute(db).await?;
    sqlx::query("DELETE FROM push_devices d USING user_sessions s WHERE d.session_id=s.id AND (s.expires_at <= now() OR s.revoked_at IS NOT NULL)")
        .execute(db).await?;
    sqlx::query("DELETE FROM oidc_states WHERE expires_at < now()").execute(db).await?;
    sqlx::query("DELETE FROM native_auth_attempts WHERE expires_at < now() - interval '1 day'").execute(db).await?;
    sqlx::query("DELETE FROM user_sessions WHERE expires_at < now() - interval '7 days' OR revoked_at < now() - interval '7 days'")
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM secure_enrollments WHERE status = 'pending' AND expires_at < now()").execute(db).await?;
    sqlx::query("DELETE FROM secure_device_challenges WHERE expires_at < now() - interval '1 hour'").execute(db).await?;
    // Abandoned uploads: remove rows (and objects) that never completed.
    let stale: Vec<String> = sqlx::query_scalar(
        "DELETE FROM attachments WHERE status = 'pending' AND created_at < now() - interval '1 day' RETURNING storage_key",
    )
    .fetch_all(db)
    .await?;
    for key in stale {
        state.storage.delete(&state.http, &key).await;
    }
    let stale: Vec<String> = sqlx::query_scalar(
        "DELETE FROM secure_mls_blobs WHERE status = 'pending' AND created_at < now() - interval '1 day' RETURNING storage_key",
    )
    .fetch_all(db)
    .await?;
    for key in stale {
        state.storage.delete(&state.http, &key).await;
    }
    Ok(())
}
