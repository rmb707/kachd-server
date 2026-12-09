//! Account profile, settings, password and device (session) management.

use axum::{
    extract::State,
    routing::{delete, get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::auth::{AccountSettings, ChangePasswordRequest, DeviceSessionInfo, UpdateProfileRequest, UserSummary};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::{self, AuthUser},
    domain::users,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    realtime::ws::broadcast_presence,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/account", delete(super::account_deletion::delete_account))
        .route("/api/v1/account/profile", get(get_profile).patch(update_profile))
        .route("/api/v1/account/settings", get(get_settings).patch(update_settings))
        .route("/api/v1/account/password", post(change_password))
        .route("/api/v1/account/devices", get(list_devices))
        .route("/api/v1/account/devices/{id}", delete(revoke_device))
}

/// Profile media must be absolute http(s) URLs or server-relative paths.
pub fn validate_media_url(field: &str, v: &str) -> ApiResult<()> {
    let ok = v.len() <= 2048
        && ((v.starts_with('/') && !v.starts_with("//"))
            || url::Url::parse(v).is_ok_and(|u| matches!(u.scheme(), "http" | "https")));
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid("invalid_url", format!("{field} must be an http(s) URL or a server path")))
    }
}

async fn get_profile(State(state): State<AppState>, user: AuthUser) -> Reply<UserSummary> {
    ok(users::load_user(&state.db, user.user_id).await?.summary(true))
}

/// Normalizes an optional field: `Some("")` clears it (→ `Some(None)`), `None` leaves it.
fn patch_field(v: Option<String>, max: usize, field: &str) -> ApiResult<Option<Option<String>>> {
    match v {
        None => Ok(None),
        Some(s) => {
            let s = s.trim().to_string();
            if s.chars().count() > max {
                return Err(ApiError::invalid("invalid_input", format!("{field} must be at most {max} characters")));
            }
            Ok(Some((!s.is_empty()).then_some(s)))
        }
    }
}

async fn update_profile(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<UpdateProfileRequest>,
) -> Reply<UserSummary> {
    let display_name = match req.display_name {
        Some(d) => {
            let d = d.trim().to_string();
            if d.is_empty() || d.chars().count() > 64 {
                return Err(ApiError::invalid("invalid_display_name", "Display name must be 1-64 characters"));
            }
            Some(d)
        }
        None => None,
    };
    let bio = patch_field(req.bio, 1000, "bio")?;
    let custom_status = patch_field(req.custom_status, 128, "customStatus")?;
    let avatar = patch_field(req.avatar_url, 2048, "avatarUrl")?;
    let banner = patch_field(req.banner_url, 2048, "bannerUrl")?;
    for (f, v) in [("avatarUrl", &avatar), ("bannerUrl", &banner)] {
        if let Some(Some(u)) = v {
            validate_media_url(f, u)?;
        }
    }
    if let Some(s) = &req.status {
        if !matches!(s.as_str(), "online" | "idle" | "dnd" | "offline") {
            return Err(ApiError::invalid("invalid_status", "status must be online, idle, dnd or offline"));
        }
    }
    sqlx::query(
        "UPDATE users SET
            display_name  = COALESCE($2, display_name),
            bio           = CASE WHEN $3 THEN $4 ELSE bio END,
            custom_status = CASE WHEN $5 THEN $6 ELSE custom_status END,
            avatar_url    = CASE WHEN $7 THEN $8 ELSE avatar_url END,
            banner_url    = CASE WHEN $9 THEN $10 ELSE banner_url END,
            status        = COALESCE($11, status),
            updated_at    = now()
         WHERE id = $1",
    )
    .bind(user.user_id)
    .bind(display_name)
    .bind(bio.is_some())
    .bind(bio.flatten())
    .bind(custom_status.is_some())
    .bind(custom_status.flatten())
    .bind(avatar.is_some())
    .bind(avatar.flatten())
    .bind(banner.is_some())
    .bind(banner.flatten())
    .bind(&req.status)
    .execute(&state.db)
    .await?;
    if req.status.is_some() {
        broadcast_presence(&state, user.user_id, None).await?;
    }
    ok(users::load_user(&state.db, user.user_id).await?.summary(true))
}

#[derive(sqlx::FromRow)]
struct SettingsRow {
    notify_dms: bool,
    notify_mentions: bool,
    notify_replies: bool,
    notify_invites: bool,
    notify_friend_requests: bool,
    notify_calls: bool,
    quiet_hours_enabled: bool,
    quiet_hours_start: Option<String>,
    quiet_hours_end: Option<String>,
    custom_status: Option<String>,
}

impl From<SettingsRow> for AccountSettings {
    fn from(r: SettingsRow) -> Self {
        Self {
            notify_dms: r.notify_dms,
            notify_mentions: r.notify_mentions,
            notify_replies: r.notify_replies,
            notify_invites: r.notify_invites,
            notify_friend_requests: r.notify_friend_requests,
            notify_calls: r.notify_calls,
            quiet_hours_enabled: r.quiet_hours_enabled,
            quiet_hours_start: r.quiet_hours_start,
            quiet_hours_end: r.quiet_hours_end,
            custom_status: r.custom_status,
        }
    }
}

pub async fn load_settings(db: &sqlx::PgPool, user_id: Uuid) -> ApiResult<AccountSettings> {
    sqlx::query("INSERT INTO account_settings (user_id) VALUES ($1) ON CONFLICT DO NOTHING").bind(user_id).execute(db).await?;
    let row: SettingsRow = sqlx::query_as(
        "SELECT notify_dms, notify_mentions, notify_replies, notify_invites, notify_friend_requests, notify_calls,
                quiet_hours_enabled, quiet_hours_start, quiet_hours_end, custom_status
         FROM account_settings WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(row.into())
}

async fn get_settings(State(state): State<AppState>, user: AuthUser) -> Reply<AccountSettings> {
    ok(load_settings(&state.db, user.user_id).await?)
}

/// Partial settings update (every field optional).
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsRequest {
    pub notify_dms: Option<bool>,
    pub notify_mentions: Option<bool>,
    pub notify_replies: Option<bool>,
    pub notify_invites: Option<bool>,
    pub notify_friend_requests: Option<bool>,
    pub notify_calls: Option<bool>,
    pub quiet_hours_enabled: Option<bool>,
    pub quiet_hours_start: Option<String>,
    pub quiet_hours_end: Option<String>,
    pub custom_status: Option<String>,
}

fn valid_hhmm(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5
        && b[2] == b':'
        && s[..2].parse::<u8>().is_ok_and(|h| h < 24)
        && s[3..].parse::<u8>().is_ok_and(|m| m < 60)
        && s.chars().enumerate().all(|(i, c)| i == 2 || c.is_ascii_digit())
}

async fn update_settings(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<UpdateSettingsRequest>,
) -> Reply<AccountSettings> {
    let mut current = load_settings(&state.db, user.user_id).await?;
    macro_rules! apply {
        ($($f:ident),*) => { $( if let Some(v) = req.$f { current.$f = v; } )* };
    }
    apply!(notify_dms, notify_mentions, notify_replies, notify_invites, notify_friend_requests, notify_calls, quiet_hours_enabled);
    for (field, v, slot) in [
        ("quietHoursStart", req.quiet_hours_start, &mut current.quiet_hours_start),
        ("quietHoursEnd", req.quiet_hours_end, &mut current.quiet_hours_end),
    ] {
        if let Some(v) = v {
            let v = v.trim().to_string();
            if v.is_empty() {
                *slot = None;
            } else if valid_hhmm(&v) {
                *slot = Some(v);
            } else {
                return Err(ApiError::invalid("invalid_time", format!("{field} must be HH:MM (24h)")));
            }
        }
    }
    if let Some(cs) = patch_field(req.custom_status, 128, "customStatus")? {
        current.custom_status = cs;
    }
    sqlx::query(
        "UPDATE account_settings SET notify_dms = $2, notify_mentions = $3, notify_replies = $4, notify_invites = $5,
            notify_friend_requests = $6, notify_calls = $7, quiet_hours_enabled = $8, quiet_hours_start = $9,
            quiet_hours_end = $10, custom_status = $11, updated_at = now()
         WHERE user_id = $1",
    )
    .bind(user.user_id)
    .bind(current.notify_dms)
    .bind(current.notify_mentions)
    .bind(current.notify_replies)
    .bind(current.notify_invites)
    .bind(current.notify_friend_requests)
    .bind(current.notify_calls)
    .bind(current.quiet_hours_enabled)
    .bind(&current.quiet_hours_start)
    .bind(&current.quiet_hours_end)
    .bind(&current.custom_status)
    .execute(&state.db)
    .await?;
    ok(current)
}

async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> Reply<Value> {
    auth::validate_password_strength(&req.new_password)?;
    let current: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.user_id)
        .fetch_one(&state.db)
        .await?;
    // Accounts created via OIDC have no password yet; they may set one only via a
    // fresh session (the current password check is skipped for them).
    if let Some(hash) = current {
        if !auth::verify_password(req.current_password.clone(), hash).await {
            return Err(ApiError::forbidden_code("invalid_credentials", "Current password is incorrect"));
        }
    }
    let new_hash = auth::hash_password(req.new_password.clone()).await?;
    let revoked: Vec<Uuid> = {
        let mut tx = state.db.begin().await?;
        sqlx::query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1")
            .bind(user.user_id)
            .bind(new_hash)
            .execute(&mut *tx)
            .await?;
        // Changing the password signs out every other device.
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL RETURNING id",
        )
        .bind(user.user_id)
        .bind(user.session_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        ids
    };
    for id in &revoked {
        state.hub.disconnect_session(*id);
    }
    ok(json!({ "changed": true, "revokedSessions": revoked.len() }))
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: Uuid,
    device_name: String,
    platform: String,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

async fn list_devices(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<DeviceSessionInfo>> {
    let rows: Vec<DeviceRow> = sqlx::query_as(
        "SELECT id, device_name, platform, created_at, last_seen_at, expires_at FROM user_sessions
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY last_seen_at DESC",
    )
    .bind(user.user_id)
    .fetch_all(&state.db)
    .await?;
    ok(rows
        .into_iter()
        .map(|r| DeviceSessionInfo {
            current: r.id == user.session_id,
            id: r.id,
            device_name: r.device_name,
            platform: r.platform,
            created_at: r.created_at,
            last_seen_at: r.last_seen_at,
            expires_at: r.expires_at,
        })
        .collect())
}

async fn revoke_device(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let res = sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
        .bind(id)
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Device session"));
    }
    state.hub.disconnect_session(id);
    ok(json!({ "revoked": true, "current": id == user.session_id, "id": id }))
}
