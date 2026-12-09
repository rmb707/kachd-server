//! Community invites: create/list, public preview, atomic redeem, revoke.

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use kachd_protocol::{
    community::{CommunitySummary, CreateInviteRequest, InviteInfo},
    Permission,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    realtime::subscriptions,
    auth::AuthUser,
    domain::community as dc,
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/communities/{id}/invites", get(list).post(create))
        .route("/api/v1/invites/{code}", get(preview).delete(revoke))
        .route("/api/v1/invites/{code}/redeem", post(redeem))
}

#[derive(sqlx::FromRow)]
struct InviteRow {
    code: String,
    community_id: Uuid,
    community_name: String,
    community_slug: String,
    community_description: Option<String>,
    community_icon_url: Option<String>,
    member_count: i64,
    created_by: Uuid,
    max_uses: Option<i32>,
    uses: i32,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<InviteRow> for InviteInfo {
    fn from(r: InviteRow) -> Self {
        InviteInfo {
            code: r.code,
            community_id: r.community_id,
            community_name: r.community_name,
            community_slug: r.community_slug,
            community_description: r.community_description,
            community_icon_url: r.community_icon_url,
            member_count: r.member_count,
            created_by: r.created_by,
            max_uses: r.max_uses,
            uses: r.uses,
            expires_at: r.expires_at,
            created_at: r.created_at,
        }
    }
}

const INVITE_SELECT: &str = "SELECT i.code, i.community_id, c.name AS community_name, c.slug AS community_slug,
        c.description AS community_description, c.icon_url AS community_icon_url,
        (SELECT count(*) FROM community_members m WHERE m.community_id = c.id) AS member_count,
        i.created_by, i.max_uses, i.uses, i.expires_at, i.created_at
     FROM invites i JOIN communities c ON c.id = i.community_id";

fn is_live(r: &InviteRow) -> bool {
    r.expires_at.is_none_or(|e| e > Utc::now()) && r.max_uses.is_none_or(|m| r.uses < m)
}

async fn load(state: &AppState, code: &str) -> ApiResult<InviteRow> {
    if code.len() > 32 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ApiError::not_found("Invite"));
    }
    sqlx::query_as::<_, InviteRow>(&format!("{INVITE_SELECT} WHERE i.code = $1"))
        .bind(code)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Invite"))
}

async fn list(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<InviteInfo>> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    member.require(Permission::CREATE_INVITES, "view invites")?;
    let all = member.has(Permission::MANAGE_COMMUNITY);
    let rows: Vec<InviteRow> = sqlx::query_as(&format!(
        "{INVITE_SELECT} WHERE i.community_id = $1 AND ($2 OR i.created_by = $3) ORDER BY i.created_at DESC"
    ))
    .bind(id)
    .bind(all)
    .bind(user.user_id)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(Into::into).collect())
}

async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateInviteRequest>,
) -> Reply<InviteInfo> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    member.require(Permission::CREATE_INVITES, "create invites")?;
    if req.max_uses.is_some_and(|m| !(1..=100_000).contains(&m)) {
        return Err(ApiError::invalid("invalid_max_uses", "maxUses must be between 1 and 100000"));
    }
    let expires_at = match req.expires_in_seconds {
        None => None,
        Some(s) if (60..=30 * 24 * 3600).contains(&s) => Some(Utc::now() + Duration::seconds(s)),
        Some(_) => return Err(ApiError::invalid("invalid_expiry", "expiresInSeconds must be between 60 and 2592000")),
    };
    let mut code = String::new();
    for _ in 0..5 {
        let candidate = util::random_alnum(10);
        let res = sqlx::query("INSERT INTO invites (code, community_id, created_by, max_uses, expires_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(&candidate)
            .bind(id)
            .bind(user.user_id)
            .bind(req.max_uses)
            .bind(expires_at)
            .execute(&state.db)
            .await;
        match res {
            Ok(_) => {
                code = candidate;
                break;
            }
            Err(e) if is_unique_violation(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    if code.is_empty() {
        return Err(ApiError::internal());
    }
    dc::audit(&state.db, id, user.user_id, "invite.create", "invite", Some(code.clone()), None, json!({ "maxUses": req.max_uses })).await?;
    ok(load(&state, &code).await?.into())
}

/// Public preview (no auth): works for private communities too — that is what invites are for.
async fn preview(State(state): State<AppState>, ApiPath(code): ApiPath<String>) -> Reply<InviteInfo> {
    let row = load(&state, &code).await?;
    if !is_live(&row) {
        return Err(ApiError::gone("invite_expired", "This invite has expired or been used up"));
    }
    ok(row.into())
}

async fn redeem(State(state): State<AppState>, user: AuthUser, ApiPath(code): ApiPath<String>) -> Reply<CommunitySummary> {
    let row = load(&state, &code).await?;
    let community = perms::load_community(&state.db, row.community_id).await?;
    if perms::member_ctx(&state.db, row.community_id, user.user_id).await?.is_some() {
        // Already a member: succeed without consuming a use.
        return ok(dc::summary(&state.db, Some(user.user_id), community).await?);
    }
    let mut tx = state.db.begin().await?;
    let banned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM community_bans WHERE community_id = $1 AND user_id = $2)")
        .bind(row.community_id)
        .bind(user.user_id)
        .fetch_one(&mut *tx)
        .await?;
    if banned {
        return Err(ApiError::forbidden_code("banned", "You are banned from this community"));
    }
    let consumed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE invites SET uses = uses + 1
         WHERE code = $1 AND (expires_at IS NULL OR expires_at > now()) AND (max_uses IS NULL OR uses < max_uses)
         RETURNING community_id",
    )
    .bind(&row.code)
    .fetch_optional(&mut *tx)
    .await?;
    if consumed.is_none() {
        return Err(ApiError::gone("invite_expired", "This invite has expired or been used up"));
    }
    let inserted = sqlx::query(
        "INSERT INTO community_members (community_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT (community_id, user_id) DO NOTHING",
    )
    .bind(row.community_id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 1 {
        tx.commit().await?;
        subscriptions::community_joined(&state, row.community_id, user.user_id).await;
    } else {
        tx.rollback().await?; // joined concurrently: do not consume the use
    }
    ok(dc::summary(&state.db, Some(user.user_id), community).await?)
}

async fn revoke(State(state): State<AppState>, user: AuthUser, ApiPath(code): ApiPath<String>) -> Reply<Value> {
    let row = load(&state, &code).await?;
    if row.created_by != user.user_id {
        let member = perms::require_member(&state.db, row.community_id, user.user_id).await?;
        member.require(Permission::MANAGE_COMMUNITY, "revoke this invite")?;
    }
    sqlx::query("DELETE FROM invites WHERE code = $1").bind(&row.code).execute(&state.db).await?;
    dc::audit(&state.db, row.community_id, user.user_id, "invite.delete", "invite", Some(row.code.clone()), None, json!({})).await?;
    ok(json!({ "deleted": true, "code": row.code }))
}
