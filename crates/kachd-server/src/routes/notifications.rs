//! Notification inbox and native push device registration.

use axum::{
    body::Bytes,
    extract::State,
    routing::{delete, get, post},
    Router,
};
use kachd_protocol::{
    notifications::{NotificationItem, RegisterPushDeviceRequest},
    Page,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::notify::{self, NotificationRow, NOTIFICATION_COLS},
    error::{ok, ApiError, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/notifications", get(list))
        .route("/api/v1/notifications/read-all", post(read_all))
        .route("/api/v1/notifications/{id}", get(get_one))
        .route("/api/v1/push/capabilities", get(push_capabilities))
        .route("/api/v1/push/devices/current", delete(unregister_current))
        .route("/api/v1/notifications/{id}/read", post(read_one))
        .route("/api/v1/push/devices", post(register_push).delete(unregister_push))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// `all` (default) or `mentions` (mentions + replies).
    pub filter: Option<String>,
    /// Clients may send the opaque `nextCursor` as `cursor` or `before`.
    #[serde(alias = "cursor")]
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
    pub unread: Option<bool>,
}

async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(q): ApiQuery<ListQuery>,
) -> Reply<Page<NotificationItem>> {
    let mentions = match q.filter.as_deref().unwrap_or("all") {
        "all" => false,
        "mentions" => true,
        _ => return Err(ApiError::invalid("invalid_filter", "filter must be all or mentions")),
    };
    let limit = util::page_limit(q.limit, 50, 100);
    let rows: Vec<NotificationRow> = sqlx::query_as(&format!(
        "SELECT {NOTIFICATION_COLS} FROM notifications n
         WHERE n.user_id = $1
           AND (NOT $2 OR n.kind IN ('mention', 'reply'))
           AND (NOT $3 OR n.read_at IS NULL)
           AND ($4::uuid IS NULL OR (n.created_at, n.id) < (SELECT c.created_at, c.id FROM notifications c WHERE c.id = $4 AND c.user_id = $1))
         ORDER BY n.created_at DESC, n.id DESC LIMIT $5"
    ))
    .bind(user.user_id)
    .bind(mentions)
    .bind(q.unread.unwrap_or(false))
    .bind(q.before)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = if has_more {
        rows.last().map(|r| r.id.to_string())
    } else {
        None
    };
    ok(Page::new(rows.into_iter().map(NotificationRow::item).collect(), next))
}

// Taps carry an opaque id. Resolve the destination through the signed-in
// account's inbox, even when the notification is beyond the first page.
async fn get_one(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<NotificationItem> {
    let row: NotificationRow = sqlx::query_as(&format!(
        "SELECT {NOTIFICATION_COLS} FROM notifications WHERE id=$1 AND user_id=$2"
    ))
    .bind(id)
    .bind(user.user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Notification"))?;
    ok(row.item())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CapabilityQuery {
    apns_environment: Option<String>,
}

async fn push_capabilities(
    State(state): State<AppState>,
    _user: AuthUser,
    ApiQuery(query): ApiQuery<CapabilityQuery>,
) -> Reply<Value> {
    let config = &state.config;
    // Older clients request the platform list without an environment.
    let apple = |platform: &str| match query.apns_environment.as_deref() {
        Some(env) => config.push_supports(platform, env),
        None => config.push.supports(platform),
    };
    ok(json!({"ios": apple("ios"), "macos": apple("macos"), "android": config.push.supports("android")}))
}

async fn unregister_current(State(state): State<AppState>, user: AuthUser) -> Reply<Value> {
    let res = sqlx::query("DELETE FROM push_devices WHERE session_id=$1 AND user_id=$2")
        .bind(user.session_id)
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    ok(json!({ "removed": res.rows_affected() > 0 }))
}

async fn read_one(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let res = sqlx::query("UPDATE notifications SET read_at = COALESCE(read_at, now()) WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Notification"));
    }
    notify::publish_unread(&state, user.user_id).await?;
    ok(json!({ "id": id, "read": true }))
}

async fn read_all(State(state): State<AppState>, user: AuthUser) -> Reply<Value> {
    let res = sqlx::query("UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL")
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    notify::publish_unread(&state, user.user_id).await?;
    ok(json!({ "updated": res.rows_affected() }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushDeviceInfo {
    pub id: Uuid,
    pub platform: String,
    pub environment: String,
    pub device_label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    #[serde(flatten)]
    device: RegisterPushDeviceRequest,
    time_zone: Option<String>,
}

async fn register_push(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(Registration { device: req, time_zone }): ApiJson<Registration>,
) -> Reply<PushDeviceInfo> {
    let platform = req.platform.trim().to_ascii_lowercase();
    if !matches!(platform.as_str(), "ios" | "macos" | "android" | "web") {
        return Err(ApiError::invalid(
            "invalid_platform",
            "platform must be ios, macos, android or web",
        ));
    }
    let environment = req.environment.trim().to_ascii_lowercase();
    if !matches!(environment.as_str(), "production" | "sandbox" | "self_host") {
        return Err(ApiError::invalid(
            "invalid_environment",
            "environment must be production, sandbox or self_host",
        ));
    }
    let token = req.token.trim();
    if token.is_empty() || token.len() > 4096 {
        return Err(ApiError::invalid("invalid_token", "token must be 1-4096 characters"));
    }
    if state.config.push.supports(&platform) {
        if !state.config.push_supports(&platform, &environment) {
            return Err(ApiError::invalid("invalid_environment", "Push is not configured for this environment"));
        }
        let valid = match platform.as_str() {
            "ios" | "macos" => {
                token.len() % 2 == 0 && token.bytes().all(|b| b.is_ascii_hexdigit())
            }
            "android" => {
                token.bytes().all(|b| b.is_ascii_graphic())
                    && token.strip_prefix("fid:").is_none_or(|fid| {
                        !fid.is_empty() && fid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    })
            }
            _ => true,
        };
        if !valid {
            return Err(ApiError::invalid(
                "invalid_token",
                "Invalid device token or environment for platform",
            ));
        }
    }
    let label = util::non_empty(req.device_label.clone()).map(|l| util::excerpt(&l, 100));
    let tz = time_zone.as_deref().unwrap_or("UTC");
    if tz != "UTC"
        && (tz.len() > 100
            || !sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name=$1)")
                .bind(tz)
                .fetch_one(&state.db)
                .await?)
    {
        return Err(ApiError::invalid("invalid_time_zone", "Use an IANA time zone"));
    }
    let mut tx = state.db.begin().await?;
    // Serialize rotation with logout. A delayed refresh cannot resurrect a revoked session.
    sqlx::query(
        "SELECT 1 FROM user_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now() FOR UPDATE",
    )
    .bind(user.session_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::unauthorized)?;
    sqlx::query("DELETE FROM push_devices WHERE session_id=$1 AND platform=$2 AND token<>$3")
        .bind(user.session_id)
        .bind(&platform)
        .bind(token)
        .execute(&mut *tx)
        .await?;
    // In-flight alerts may already be with the OS. Give each new owner a
    // different opaque binding so a late tap cannot follow a transferred token.
    if state.config.push.supports(&platform) {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 48121))")
            .bind(token)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM push_devices WHERE platform=$1 AND token=$2 AND session_id IS DISTINCT FROM $3")
            .bind(&platform)
            .bind(token)
            .bind(user.session_id)
            .execute(&mut *tx)
            .await?;
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO push_devices (user_id, platform, environment, token, device_label, session_id, time_zone)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (platform, token) DO UPDATE SET user_id = EXCLUDED.user_id, environment = EXCLUDED.environment,
             device_label = EXCLUDED.device_label, session_id=EXCLUDED.session_id, time_zone=EXCLUDED.time_zone, updated_at = now()
         RETURNING id",
    )
    .bind(user.user_id)
    .bind(&platform)
    .bind(&environment)
    .bind(token)
    .bind(&label)
    .bind(user.session_id)
    .bind(tz)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM push_outbox WHERE device_id=$1 AND session_id<>$2")
        .bind(id)
        .bind(user.session_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    ok(PushDeviceInfo {
        id,
        platform,
        environment,
        device_label: label,
    })
}

#[derive(Debug, Deserialize)]
pub struct TokenQuery {
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenBody {
    token: String,
}

async fn unregister_push(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(q): ApiQuery<TokenQuery>,
    body: Bytes,
) -> Reply<Value> {
    let token = match q.token {
        Some(t) => t,
        None if !body.is_empty() => {
            serde_json::from_slice::<TokenBody>(&body)
                .map_err(|e| ApiError::invalid("invalid_json", e.to_string()))?
                .token
        }
        None => return Err(ApiError::invalid("invalid_token", "token is required (query or body)")),
    };
    let res = sqlx::query("DELETE FROM push_devices WHERE user_id = $1 AND token = $2")
        .bind(user.user_id)
        .bind(token.trim())
        .execute(&state.db)
        .await?;
    ok(json!({ "removed": res.rows_affected() > 0 }))
}
