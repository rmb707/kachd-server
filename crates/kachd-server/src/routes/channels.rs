//! Channel CRUD and per-role channel permission overrides.

use axum::{
    extract::State,
    routing::{get, patch, put},
    Router,
};
use kachd_protocol::{
    community::{ChannelInfo, CreateChannelRequest, UpdateChannelRequest},
    realtime::WsServerEvent,
    Permission,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::community as dc,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms::{self, ChannelAccess, ChannelRow, CHANNEL_COLS, SEND_MESSAGES, VIEW_CHANNEL},
    realtime::{subscriptions, Topic},
    state::AppState,
};

/// Every bit a role or override may carry.
pub(crate) const ASSIGNABLE_BITS: u64 = Permission::ALL | VIEW_CHANNEL | SEND_MESSAGES;

const KINDS: &[&str] = &["text", "announcement", "file", "voice", "stage", "forum", "media"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/communities/{id}/channels", get(list).post(create))
        .route("/api/v1/channels/{id}", patch(update).delete(delete_one))
        .route("/api/v1/channels/{id}/overrides", get(list_overrides))
        .route("/api/v1/channels/{id}/overrides/{role_id}", put(put_override).delete(delete_override))
}

fn validate_name(name: &str) -> ApiResult<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 {
        return Err(ApiError::invalid("invalid_name", "Channel name must be 1-100 characters"));
    }
    Ok(n.to_string())
}

fn validate_slowmode(s: Option<i32>) -> ApiResult<()> {
    if s.is_some_and(|v| !(0..=21600).contains(&v)) {
        return Err(ApiError::invalid("invalid_slowmode", "slowmodeSeconds must be between 0 and 21600"));
    }
    Ok(())
}

async fn list(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<ChannelInfo>> {
    perms::require_member(&state.db, id, user.user_id).await?;
    let channels = perms::viewable_channels(&state.db, user.user_id, Some(id)).await?;
    let ids: Vec<Uuid> = channels.iter().map(|(c, _)| c.id).collect();
    let unread = dc::channel_unread_counts(&state.db, user.user_id, &ids).await?;
    ok(channels.iter().map(|(c, _)| c.to_info(unread.get(&c.id).copied().unwrap_or(0))).collect())
}

async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateChannelRequest>,
) -> Reply<ChannelInfo> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    member.require(Permission::MANAGE_CHANNELS, "manage channels")?;
    let name = validate_name(&req.name)?;
    let kind = req.kind.as_deref().unwrap_or("text");
    if !KINDS.contains(&kind) {
        return Err(ApiError::invalid("invalid_kind", "kind must be text, announcement, file, voice, stage, forum or media"));
    }
    validate_slowmode(req.slowmode_seconds)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE community_id = $1").bind(id).fetch_one(&state.db).await?;
    if count >= 500 {
        return Err(ApiError::forbidden_code("channel_limit", "A community may have at most 500 channels"));
    }
    let row: ChannelRow = sqlx::query_as(&format!(
        "INSERT INTO channels (community_id, category_name, name, topic, kind, position, nsfw, slowmode_seconds)
         VALUES ($1, NULLIF(trim($2), ''), $3, NULLIF(trim($4), ''), $5,
                 (SELECT COALESCE(max(position) + 1, 0) FROM channels WHERE community_id = $1), $6, $7)
         RETURNING {CHANNEL_COLS}"
    ))
    .bind(id)
    .bind(&req.category_name)
    .bind(&name)
    .bind(&req.topic)
    .bind(kind)
    .bind(req.nsfw.unwrap_or(false))
    .bind(req.slowmode_seconds.unwrap_or(0))
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "channel.create", "channel", Some(row.id.to_string()), None, json!({ "name": name, "kind": kind }))
        .await?;
    dc::publish_channel_updated(&state, &row);
    subscriptions::channel_created(&state, id, row.id).await;
    ok(row.to_info(0))
}

/// Channel access + `MANAGE_CHANNELS` (channel overrides may deny it to moderators).
async fn manageable(state: &AppState, channel_id: Uuid, user: &AuthUser) -> ApiResult<ChannelAccess> {
    let access = perms::channel_access(&state.db, channel_id, user.user_id).await?;
    access.require(Permission::MANAGE_CHANNELS, "manage this channel")?;
    Ok(access)
}

async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateChannelRequest>,
) -> Reply<ChannelInfo> {
    let access = manageable(&state, id, &user).await?;
    let name = req.name.as_deref().map(validate_name).transpose()?;
    validate_slowmode(req.slowmode_seconds)?;
    let row: ChannelRow = sqlx::query_as(&format!(
        "UPDATE channels SET
            name             = COALESCE($2, name),
            category_name    = CASE WHEN $3 THEN NULLIF(trim($4), '') ELSE category_name END,
            topic            = CASE WHEN $5 THEN NULLIF(trim($6), '') ELSE topic END,
            position         = COALESCE($7, position),
            nsfw             = COALESCE($8, nsfw),
            slowmode_seconds = COALESCE($9, slowmode_seconds),
            updated_at       = now()
         WHERE id = $1 RETURNING {CHANNEL_COLS}"
    ))
    .bind(id)
    .bind(&name)
    .bind(req.category_name.is_some())
    .bind(&req.category_name)
    .bind(req.topic.is_some())
    .bind(&req.topic)
    .bind(req.position)
    .bind(req.nsfw)
    .bind(req.slowmode_seconds)
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, access.channel.community_id, user.user_id, "channel.update", "channel", Some(id.to_string()), None, json!({}))
        .await?;
    dc::publish_channel_updated(&state, &row);
    ok(row.to_info(0))
}

async fn delete_one(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let access = manageable(&state, id, &user).await?;
    let community_id = access.channel.community_id;
    let subscribers = state.hub.subscribers(Topic::Channel(id));
    state.hub.publish(&[Topic::Community(community_id), Topic::Channel(id)], &WsServerEvent::ChannelDeleted { community_id, channel_id: id });
    sqlx::query("DELETE FROM channels WHERE id = $1").bind(id).execute(&state.db).await?;
    for u in subscribers {
        state.hub.revoke_user_topics(u, &[Topic::Channel(id)]);
    }
    dc::audit(&state.db, community_id, user.user_id, "channel.delete", "channel", Some(id.to_string()), None, json!({ "name": access.channel.name }))
        .await?;
    ok(json!({ "deleted": true, "id": id }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverrideItem {
    pub role_id: Uuid,
    pub allow: u64,
    pub deny: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverrideRequest {
    #[serde(default)]
    pub allow: u64,
    #[serde(default)]
    pub deny: u64,
}

/// Channel access + permission to edit overrides (`MANAGE_ROLES` or `MANAGE_CHANNELS`).
async fn override_access(state: &AppState, channel_id: Uuid, user: &AuthUser) -> ApiResult<ChannelAccess> {
    let access = perms::channel_access(&state.db, channel_id, user.user_id).await?;
    if !(access.has(Permission::MANAGE_ROLES) || access.has(Permission::MANAGE_CHANNELS)) {
        return Err(ApiError::forbidden("Missing permission to edit channel permissions"));
    }
    Ok(access)
}

async fn overrides_of(state: &AppState, channel_id: Uuid) -> ApiResult<Vec<OverrideItem>> {
    Ok(perms::channel_overrides(&state.db, channel_id)
        .await?
        .into_iter()
        .map(|(r, o)| OverrideItem { role_id: r, allow: o.allow, deny: o.deny })
        .collect())
}

async fn list_overrides(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<OverrideItem>> {
    override_access(&state, id, &user).await?;
    ok(overrides_of(&state, id).await?)
}

async fn put_override(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, role_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<OverrideRequest>,
) -> Reply<Vec<OverrideItem>> {
    let access = override_access(&state, id, &user).await?;
    let in_community: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM community_roles WHERE id = $1 AND community_id = $2)")
        .bind(role_id)
        .bind(access.channel.community_id)
        .fetch_one(&state.db)
        .await?;
    if !in_community {
        return Err(ApiError::not_found("Role"));
    }
    if (req.allow | req.deny) & !ASSIGNABLE_BITS != 0 {
        return Err(ApiError::invalid("invalid_permissions", "Override contains unknown permission bits"));
    }
    if req.allow & req.deny != 0 {
        return Err(ApiError::invalid("invalid_permissions", "A bit cannot be both allowed and denied"));
    }
    if !access.member.is_admin_or_owner() && req.allow & !access.member.permissions() != 0 {
        return Err(ApiError::forbidden("You cannot allow permissions you do not have"));
    }
    if req.allow == 0 && req.deny == 0 {
        sqlx::query("DELETE FROM channel_permission_overrides WHERE channel_id = $1 AND role_id = $2")
            .bind(id)
            .bind(role_id)
            .execute(&state.db)
            .await?;
    } else {
        sqlx::query(
            "INSERT INTO channel_permission_overrides (channel_id, role_id, allow_bits, deny_bits) VALUES ($1, $2, $3, $4)
             ON CONFLICT (channel_id, role_id) DO UPDATE SET allow_bits = EXCLUDED.allow_bits, deny_bits = EXCLUDED.deny_bits, updated_at = now()",
        )
        .bind(id)
        .bind(role_id)
        .bind(req.allow as i64)
        .bind(req.deny as i64)
        .execute(&state.db)
        .await?;
    }
    dc::audit(
        &state.db,
        access.channel.community_id,
        user.user_id,
        "channel.override_update",
        "channel",
        Some(id.to_string()),
        None,
        json!({ "roleId": role_id, "allow": req.allow, "deny": req.deny }),
    )
    .await?;
    dc::revalidate_channel_subscribers(&state, id).await?;
    ok(overrides_of(&state, id).await?)
}

async fn delete_override(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, role_id)): ApiPath<(Uuid, Uuid)>,
) -> Reply<Vec<OverrideItem>> {
    let access = override_access(&state, id, &user).await?;
    sqlx::query("DELETE FROM channel_permission_overrides WHERE channel_id = $1 AND role_id = $2")
        .bind(id)
        .bind(role_id)
        .execute(&state.db)
        .await?;
    dc::audit(
        &state.db,
        access.channel.community_id,
        user.user_id,
        "channel.override_delete",
        "channel",
        Some(id.to_string()),
        None,
        json!({ "roleId": role_id }),
    )
    .await?;
    dc::revalidate_channel_subscribers(&state, id).await?;
    ok(overrides_of(&state, id).await?)
}
