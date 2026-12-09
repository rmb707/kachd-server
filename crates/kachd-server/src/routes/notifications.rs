//! Notification inbox and native push device registration.

use axum::{
    body::Bytes,
    extract::State,
    routing::{get, post},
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

async fn list(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ListQuery>) -> Reply<Page<NotificationItem>> {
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
    let next = if has_more { rows.last().map(|r| r.id.to_string()) } else { None };
    ok(Page::new(rows.into_iter().map(NotificationRow::item).collect(), next))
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

async fn register_push(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<RegisterPushDeviceRequest>,
) -> Reply<PushDeviceInfo> {
    let platform = req.platform.trim().to_ascii_lowercase();
    if !matches!(platform.as_str(), "ios" | "macos" | "android" | "web") {
        return Err(ApiError::invalid("invalid_platform", "platform must be ios, macos, android or web"));
    }
    let environment = req.environment.trim().to_ascii_lowercase();
    if !matches!(environment.as_str(), "production" | "sandbox" | "self_host") {
        return Err(ApiError::invalid("invalid_environment", "environment must be production, sandbox or self_host"));
    }
    let token = req.token.trim();
    if token.is_empty() || token.len() > 4096 {
        return Err(ApiError::invalid("invalid_token", "token must be 1-4096 characters"));
    }
    let label = util::non_empty(req.device_label.clone()).map(|l| util::excerpt(&l, 100));
    // A token belongs to exactly one account: re-registering moves it to the caller.
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO push_devices (user_id, platform, environment, token, device_label) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (platform, token) DO UPDATE SET user_id = EXCLUDED.user_id, environment = EXCLUDED.environment,
             device_label = EXCLUDED.device_label, updated_at = now()
         RETURNING id",
    )
    .bind(user.user_id)
    .bind(&platform)
    .bind(&environment)
    .bind(token)
    .bind(&label)
    .fetch_one(&state.db)
    .await?;
    ok(PushDeviceInfo { id, platform, environment, device_label: label })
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
            serde_json::from_slice::<TokenBody>(&body).map_err(|e| ApiError::invalid("invalid_json", e.to_string()))?.token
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
