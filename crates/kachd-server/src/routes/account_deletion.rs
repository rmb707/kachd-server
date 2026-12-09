use axum::{extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    error::{ApiError, ApiResult},
    extract::ApiJson,
    state::AppState,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DeleteAccountRequest {
    confirm_username: String,
}

pub(super) async fn delete_account(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(request): ApiJson<DeleteAccountRequest>,
) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    if user.is_instance_owner {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(super::auth::REGISTRATION_LOCK)
            .execute(&mut *tx)
            .await?;
    }
    let (username, email, is_owner): (String, String, bool) = sqlx::query_as(
        "SELECT username, email, is_instance_owner FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::unauthorized)?;
    if request.confirm_username.trim() != username {
        return Err(ApiError::invalid(
            "confirmation_required",
            "Enter your current username to delete this account.",
        ));
    }
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
         AND expires_at > now() AND created_at > now() - interval '15 minutes')",
    ).bind(user.session_id).bind(user.user_id).fetch_one(&mut *tx).await?;
    if !recent {
        return Err(ApiError::forbidden_code(
            "recent_login_required",
            "Sign out and sign in again before deleting your account.",
        ));
    }
    if is_owner {
        let another_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id <> $1 AND is_instance_owner AND disabled_at IS NULL)",
        ).bind(user.user_id).fetch_one(&mut *tx).await?;
        if !another_owner {
            return Err(ApiError::conflict(
                "last_instance_owner",
                "Configure another active instance owner before deleting this account.",
            ));
        }
    }
    if state.config.owner_email.as_deref() == Some(email.as_str()) {
        return Err(ApiError::conflict(
            "configured_owner_email",
            "Update KACHD_OWNER_EMAIL to another active instance owner before deleting this account.",
        ));
    }
    hand_off_communities(&mut tx, user.user_id).await?;
    // Keep other members' replies and encrypted history while clearing the creator's attribution.
    sqlx::query("UPDATE threads SET title = 'Thread', created_by = NULL WHERE created_by = $1")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE secure_dm_groups SET creator_user_id = NULL, creator_device_id = '' WHERE creator_user_id = $1")
        .bind(user.user_id).execute(&mut *tx).await?;
    let sessions: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM user_sessions WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    for session in sessions {
        state.hub.disconnect_session(session);
    }
    tokio::spawn(async move {
        if let Err(error) = purge_objects(&state).await {
            tracing::warn!(%error, "Queued account file cleanup will be retried");
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn hand_off_communities(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> ApiResult<()> {
    let communities: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, name FROM communities WHERE owner_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(owner)
    .fetch_all(&mut **tx)
    .await?;
    for (id, name) in communities {
        // Lock the member rows too. Joining requires a reference to the locked community.
        let members: Vec<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT m.user_id, m.role, u.disabled_at IS NULL FROM community_members m JOIN users u ON u.id = m.user_id
             WHERE m.community_id = $1 AND m.user_id <> $2 ORDER BY m.joined_at, m.user_id FOR UPDATE OF m",
        ).bind(id).bind(owner).fetch_all(&mut **tx).await?;
        if members.is_empty() {
            sqlx::query("DELETE FROM communities WHERE id = $1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            continue;
        }
        let Some((successor, _, _)) = members
            .iter()
            .find(|(_, role, active)| role == "admin" && *active)
        else {
            return Err(ApiError::conflict("community_needs_admin",
                format!("Make a trusted member an administrator of {name} before deleting your account.")));
        };
        sqlx::query("UPDATE communities SET owner_id = $2 WHERE id = $1")
            .bind(id)
            .bind(successor)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "UPDATE community_members SET role = 'owner' WHERE community_id = $1 AND user_id = $2",
        )
        .bind(id)
        .bind(successor)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Claim a bounded batch before doing storage IO. A process that stops mid-batch leaves a retryable lease.
pub(super) async fn purge_objects(state: &AppState) -> anyhow::Result<()> {
    let objects: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "WITH due AS (SELECT storage_key FROM pending_object_deletions WHERE next_attempt_at <= now()
           ORDER BY next_attempt_at LIMIT 64 FOR UPDATE SKIP LOCKED)
         UPDATE pending_object_deletions p SET next_attempt_at = now() + interval '5 minutes' FROM due
         WHERE p.storage_key = due.storage_key RETURNING p.storage_key, p.upload_expires_at",
    ).fetch_all(&state.db).await?;
    for (key, expires) in objects {
        if state
            .storage
            .delete_checked(&state.http, &key)
            .await
            .is_err()
        {
            tracing::warn!("Object storage deletion failed and will be retried");
            continue;
        }
        if expires <= Utc::now() {
            sqlx::query("DELETE FROM pending_object_deletions WHERE storage_key = $1")
                .bind(key)
                .execute(&state.db)
                .await?;
        } else {
            // A presigned PUT can still complete. Delete again after its capability has expired.
            sqlx::query("UPDATE pending_object_deletions SET next_attempt_at = upload_expires_at WHERE storage_key = $1")
                .bind(key).execute(&state.db).await?;
        }
    }
    Ok(())
}
