//! Members, role assignment, kick/ban/unban/timeout, bans list, audit log,
//! custom emojis, webhooks (+ execution), AutoMod rules and content reports.

use std::time::Duration as StdDuration;

use axum::{
    body::Bytes,
    extract::State,
    routing::{delete, get, patch, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use kachd_protocol::{
    community::{
        AuditLogEntry, AutoModRule, BannedMemberRecord, CommunityMember, ContentReport, CreateReportRequest, CustomEmoji,
        ModerationActionRequest, UpdateMemberRoleRequest, WebhookInfo,
    },
    messaging::MessageItem,
    permissions::RolePermissions,
    realtime::WsServerEvent,
    Page, Permission,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{communities::revalidate_community_channels, roles::check_mask};
use crate::{
    auth::{self, AuthUser},
    domain::{automod, community as dc, messages, notify},
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms::{self, MemberCtx},
    realtime::Topic,
    routes::account::validate_media_url,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/communities/{id}/members", get(list_members))
        .route("/api/v1/communities/{id}/members/{member_id}/role", patch(update_member_role))
        .route("/api/v1/communities/{id}/members/{member_id}/kick", post(kick))
        .route("/api/v1/communities/{id}/members/{member_id}/ban", post(ban))
        .route("/api/v1/communities/{id}/members/{member_id}/unban", post(unban))
        .route("/api/v1/communities/{id}/members/{member_id}/timeout", post(timeout))
        .route("/api/v1/communities/{id}/bans", get(list_bans))
        .route("/api/v1/communities/{id}/audit-log", get(audit_log))
        .route("/api/v1/communities/{id}/emojis", get(list_emojis).post(create_emoji))
        .route("/api/v1/communities/{id}/emojis/{emoji_id}", delete(delete_emoji))
        .route("/api/v1/communities/{id}/webhooks", get(list_webhooks).post(create_webhook))
        .route("/api/v1/communities/{id}/webhooks/{webhook_id}", delete(delete_webhook))
        .route("/api/v1/webhooks/{id}/{token}", post(execute_webhook))
        .route("/api/v1/communities/{id}/automod", get(list_automod).post(create_automod))
        .route("/api/v1/communities/{id}/automod/{rule_id}", patch(update_automod).delete(delete_automod))
        .route("/api/v1/reports", post(create_report))
        .route("/api/v1/communities/{id}/reports", get(list_reports).patch(update_report_body))
        .route("/api/v1/communities/{id}/reports/{report_id}", patch(update_report))
}

// ─── Members ─────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct MemberRow {
    id: Uuid,
    community_id: Uuid,
    user_id: Uuid,
    username: String,
    display_name: String,
    avatar_url: Option<String>,
    status: String,
    role: String,
    role_ids: Vec<Uuid>,
    timed_out_until: Option<DateTime<Utc>>,
    joined_at: DateTime<Utc>,
}

const MEMBER_SELECT: &str = "SELECT m.id, m.community_id, m.user_id, u.username, u.display_name, u.avatar_url, u.status, m.role,
        COALESCE(array_agg(mr.role_id) FILTER (WHERE mr.role_id IS NOT NULL), '{}') AS role_ids,
        m.timed_out_until, m.joined_at
     FROM community_members m JOIN users u ON u.id = m.user_id LEFT JOIN member_roles mr ON mr.member_id = m.id";

fn member_item(state: &AppState, r: MemberRow) -> CommunityMember {
    // Users with no live connection, or who chose "offline" (invisible), appear offline.
    let status = if state.hub.is_online(r.user_id) && r.status != "offline" { r.status } else { "offline".into() };
    CommunityMember {
        id: r.id,
        community_id: r.community_id,
        user_id: r.user_id,
        username: r.username,
        display_name: r.display_name,
        avatar_url: r.avatar_url,
        status,
        role: r.role,
        role_ids: r.role_ids,
        banned: false,
        timed_out_until: r.timed_out_until.filter(|t| *t > Utc::now()),
        joined_at: r.joined_at,
    }
}

async fn load_member_item(state: &AppState, community_id: Uuid, member_id: Uuid) -> ApiResult<CommunityMember> {
    let row: MemberRow = sqlx::query_as(&format!("{MEMBER_SELECT} WHERE m.community_id = $1 AND m.id = $2 GROUP BY m.id, u.id"))
        .bind(community_id)
        .bind(member_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Member"))?;
    Ok(member_item(state, row))
}

/// Resolves a `memberId` path value that may be a member row id or a user id.
async fn resolve_member(state: &AppState, community_id: Uuid, member_ref: Uuid) -> ApiResult<MemberCtx> {
    let user_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM community_members WHERE community_id = $1 AND (id = $2 OR user_id = $2) LIMIT 1",
    )
    .bind(community_id)
    .bind(member_ref)
    .fetch_optional(&state.db)
    .await?;
    let user_id = user_id.ok_or_else(|| ApiError::not_found("Member"))?;
    perms::member_ctx(&state.db, community_id, user_id).await?.ok_or_else(|| ApiError::not_found("Member"))
}

/// Kick/ban bodies are optional: an empty body means no reason / no purge.
fn optional_action(body: &Bytes) -> ApiResult<ModerationActionRequest> {
    let raw = if body.iter().all(u8::is_ascii_whitespace) { &b"{}"[..] } else { &body[..] };
    serde_json::from_slice(raw).map_err(|e| ApiError::invalid("invalid_json", format!("Invalid JSON body: {e}")))
}

fn require_outranks(actor: &MemberCtx, target: &MemberCtx) -> ApiResult<()> {
    if actor.user_id == target.user_id {
        return Err(ApiError::forbidden_code("cannot_target_self", "You cannot moderate yourself"));
    }
    if !actor.outranks(target) {
        return Err(ApiError::forbidden_code("hierarchy", "You can only moderate members ranked below you"));
    }
    Ok(())
}

async fn notify_moderation(state: &AppState, community_id: Uuid, actor: Uuid, target: Uuid, title: String, body: String) -> ApiResult<()> {
    notify::notify(
        state,
        notify::NewNotification {
            user_id: target,
            kind: "moderation",
            title,
            body,
            actor_id: Some(actor),
            community_id: Some(community_id),
            ..Default::default()
        },
    )
    .await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MembersQuery {
    pub limit: Option<i64>,
    pub cursor: Option<String>,
    pub q: Option<String>,
}

async fn list_members(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<MembersQuery>,
) -> Reply<Vec<CommunityMember>> {
    perms::require_member(&state.db, id, user.user_id).await?;
    let limit = util::page_limit(q.limit, 200, 1000);
    let offset: i64 = q.cursor.as_deref().and_then(|c| c.parse().ok()).unwrap_or(0).max(0);
    let pattern = util::non_empty(q.q).map(|s| format!("%{}%", util::like_escape(&s)));
    let rows: Vec<MemberRow> = sqlx::query_as(&format!(
        "{MEMBER_SELECT} WHERE m.community_id = $1
           AND ($2::text IS NULL OR u.username ILIKE $2 ESCAPE '\\' OR u.display_name ILIKE $2 ESCAPE '\\')
         GROUP BY m.id, u.id
         ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 WHEN 'member' THEN 3 ELSE 4 END,
                  lower(u.username)
         LIMIT $3 OFFSET $4"
    ))
    .bind(id)
    .bind(&pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(|r| member_item(&state, r)).collect())
}

async fn update_member_role(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, member_ref)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<UpdateMemberRoleRequest>,
) -> Reply<CommunityMember> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_ROLES, "manage member roles")?;
    let target = resolve_member(&state, id, member_ref).await?;
    require_outranks(&actor, &target)?;
    if req.role.is_none() && req.role_ids.is_none() {
        return Err(ApiError::bad_request("Provide role and/or roleIds"));
    }
    let mut tx = state.db.begin().await?;
    if let Some(role) = req.role.as_deref() {
        if !perms::is_valid_legacy_role(role) || role == "owner" {
            return Err(ApiError::invalid("invalid_role", "role must be admin, moderator, member or viewer"));
        }
        if RolePermissions::legacy_position(&actor.role) <= RolePermissions::legacy_position(role) {
            return Err(ApiError::forbidden_code("hierarchy", "You cannot assign a role equal to or above your own"));
        }
        let changed = sqlx::query("UPDATE community_members SET role = $2 WHERE id = $1 AND role <> 'owner'")
            .bind(target.member_id)
            .bind(role)
            .execute(&mut *tx)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(ApiError::conflict("member_changed", "Community membership changed. Refresh and try again."));
        }
    }
    if let Some(ids) = &req.role_ids {
        let mut ids = ids.clone();
        ids.sort();
        ids.dedup();
        let roles: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT id, permissions FROM community_roles WHERE community_id = $1 AND id = ANY($2) AND NOT is_default",
        )
        .bind(id)
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        if roles.len() != ids.len() {
            return Err(ApiError::invalid("invalid_role", "roleIds must reference custom roles of this community"));
        }
        // Non-owners may only add/remove roles whose bits they hold themselves.
        let current: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT r.id, r.permissions FROM member_roles mr JOIN community_roles r ON r.id = mr.role_id WHERE mr.member_id = $1",
        )
        .bind(target.member_id)
        .fetch_all(&mut *tx)
        .await?;
        for (rid, mask) in roles.iter().chain(current.iter()) {
            let changed = ids.contains(rid) != current.iter().any(|c| c.0 == *rid);
            if changed {
                check_mask(&actor, *mask as u64)?;
            }
        }
        sqlx::query("DELETE FROM member_roles WHERE member_id = $1").bind(target.member_id).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO member_roles (member_id, role_id) SELECT $1, unnest($2::uuid[])")
            .bind(target.member_id)
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    dc::audit(
        &state.db,
        id,
        user.user_id,
        "member.role_update",
        "user",
        Some(target.user_id.to_string()),
        None,
        json!({ "role": req.role, "roleIds": req.role_ids }),
    )
    .await?;
    revalidate_community_channels(&state, id).await?;
    ok(load_member_item(&state, id, target.member_id).await?)
}

async fn kick(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, member_ref)): ApiPath<(Uuid, Uuid)>,
    body: Bytes,
) -> Reply<Value> {
    let reason = util::non_empty(optional_action(&body)?.reason);
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::KICK_MEMBERS, "kick members")?;
    let target = resolve_member(&state, id, member_ref).await?;
    require_outranks(&actor, &target)?;
    dc::remove_member(&state, id, target.user_id).await?;
    dc::audit(&state.db, id, user.user_id, "member.kick", "user", Some(target.user_id.to_string()), reason.clone(), json!({})).await?;
    let community = perms::load_community(&state.db, id).await?;
    notify_moderation(&state, id, user.user_id, target.user_id, format!("You were removed from {}", community.name), reason.unwrap_or_default())
        .await?;
    ok(json!({ "kicked": true, "userId": target.user_id }))
}

async fn ban(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, member_ref)): ApiPath<(Uuid, Uuid)>,
    body: Bytes,
) -> Reply<Value> {
    let req = optional_action(&body)?;
    let reason = util::non_empty(req.reason.clone());
    let purge_hours = req.purge_hours.unwrap_or(0);
    if !(0..=168).contains(&purge_hours) {
        return Err(ApiError::invalid("invalid_purge", "purgeHours must be between 0 and 168"));
    }
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::BAN_MEMBERS, "ban members")?;
    // The target may be a current member (hierarchy applies) or any user (pre-emptive ban).
    let target_user = match resolve_member(&state, id, member_ref).await {
        Ok(target) => {
            require_outranks(&actor, &target)?;
            target.user_id
        }
        Err(_) => {
            let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
                .bind(member_ref)
                .fetch_one(&state.db)
                .await?;
            if !exists || member_ref == user.user_id {
                return Err(ApiError::not_found("Member"));
            }
            member_ref
        }
    };
    sqlx::query(
        "INSERT INTO community_bans (community_id, user_id, reason, banned_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (community_id, user_id) DO UPDATE SET reason = EXCLUDED.reason, banned_by = EXCLUDED.banned_by, banned_at = now()",
    )
    .bind(id)
    .bind(target_user)
    .bind(&reason)
    .bind(user.user_id)
    .execute(&state.db)
    .await?;
    dc::remove_member(&state, id, target_user).await?;
    let mut purged = 0usize;
    if purge_hours > 0 {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "UPDATE messages SET deleted_at = now()
             WHERE author_id = $1 AND deleted_at IS NULL AND created_at > now() - make_interval(hours => $3)
               AND channel_id IN (SELECT id FROM channels WHERE community_id = $2)
             RETURNING id, channel_id",
        )
        .bind(target_user)
        .bind(id)
        .bind(purge_hours)
        .fetch_all(&state.db)
        .await?;
        purged = rows.len();
        for (message_id, channel_id) in rows {
            state.hub.publish(&[Topic::Channel(channel_id)], &WsServerEvent::MessageDeleted { channel_id, message_id });
        }
    }
    dc::audit(
        &state.db,
        id,
        user.user_id,
        "member.ban",
        "user",
        Some(target_user.to_string()),
        reason.clone(),
        json!({ "purgeHours": purge_hours, "purgedMessages": purged }),
    )
    .await?;
    let community = perms::load_community(&state.db, id).await?;
    notify_moderation(&state, id, user.user_id, target_user, format!("You were banned from {}", community.name), reason.unwrap_or_default())
        .await?;
    ok(json!({ "banned": true, "userId": target_user, "purgedMessages": purged }))
}

async fn unban(State(state): State<AppState>, user: AuthUser, ApiPath((id, member_ref)): ApiPath<(Uuid, Uuid)>) -> Reply<Value> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::BAN_MEMBERS, "unban members")?;
    let res = sqlx::query("DELETE FROM community_bans WHERE community_id = $1 AND user_id = $2")
        .bind(id)
        .bind(member_ref)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Ban"));
    }
    dc::audit(&state.db, id, user.user_id, "member.unban", "user", Some(member_ref.to_string()), None, json!({})).await?;
    ok(json!({ "unbanned": true, "userId": member_ref }))
}

const MAX_TIMEOUT_SECS: i64 = 28 * 24 * 3600;

async fn timeout(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, member_ref)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<ModerationActionRequest>,
) -> Reply<CommunityMember> {
    let secs = req.duration_seconds.ok_or_else(|| ApiError::invalid("invalid_duration", "durationSeconds is required"))?;
    if !(0..=MAX_TIMEOUT_SECS).contains(&secs) {
        return Err(ApiError::invalid("invalid_duration", "durationSeconds must be between 0 and 2419200 (28 days)"));
    }
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::KICK_MEMBERS, "time out members")?;
    let target = resolve_member(&state, id, member_ref).await?;
    require_outranks(&actor, &target)?;
    let until = (secs > 0).then(|| Utc::now() + Duration::seconds(secs));
    sqlx::query("UPDATE community_members SET timed_out_until = $2 WHERE id = $1")
        .bind(target.member_id)
        .bind(until)
        .execute(&state.db)
        .await?;
    let reason = util::non_empty(req.reason);
    let action = if until.is_some() { "member.timeout" } else { "member.timeout_clear" };
    dc::audit(&state.db, id, user.user_id, action, "user", Some(target.user_id.to_string()), reason.clone(), json!({ "until": until }))
        .await?;
    let community = perms::load_community(&state.db, id).await?;
    let title = match until {
        Some(u) => format!("You were timed out in {} until {}", community.name, u.format("%Y-%m-%d %H:%M UTC")),
        None => format!("Your timeout in {} was lifted", community.name),
    };
    notify_moderation(&state, id, user.user_id, target.user_id, title, reason.unwrap_or_default()).await?;
    ok(load_member_item(&state, id, target.member_id).await?)
}

async fn list_bans(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<BannedMemberRecord>> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::BAN_MEMBERS, "view bans")?;
    let rows: Vec<(Uuid, String, String, Option<String>, Option<Uuid>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT b.user_id, u.username, u.display_name, b.reason, b.banned_by, b.banned_at
         FROM community_bans b JOIN users u ON u.id = b.user_id WHERE b.community_id = $1 ORDER BY b.banned_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    ok(rows
        .into_iter()
        .map(|r| BannedMemberRecord { user_id: r.0, username: r.1, display_name: r.2, reason: r.3, banned_by: r.4, banned_at: r.5 })
        .collect())
}

// ─── Audit log ───────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub cursor: Option<Uuid>,
    pub action: Option<String>,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: Uuid,
    community_id: Uuid,
    actor_id: Uuid,
    actor_username: String,
    action: String,
    target_type: String,
    target_id: Option<String>,
    reason: Option<String>,
    metadata: Value,
    created_at: DateTime<Utc>,
}

async fn audit_log(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<AuditQuery>,
) -> Reply<Page<AuditLogEntry>> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    if !(actor.is_admin_or_owner() || actor.has(Permission::VIEW_ANALYTICS)) {
        return Err(ApiError::forbidden("Missing permission to view the audit log"));
    }
    let limit = util::page_limit(q.limit, 50, 200);
    let mut rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT a.id, a.community_id, a.actor_id, u.username AS actor_username, a.action, a.target_type, a.target_id,
                a.reason, a.metadata, a.created_at
         FROM audit_logs a JOIN users u ON u.id = a.actor_id
         WHERE a.community_id = $1
           AND ($2::text IS NULL OR a.action = $2)
           AND ($3::uuid IS NULL OR (a.created_at, a.id) < (SELECT created_at, id FROM audit_logs WHERE id = $3))
         ORDER BY a.created_at DESC, a.id DESC LIMIT $4",
    )
    .bind(id)
    .bind(&q.action)
    .bind(q.cursor)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let next = if rows.len() as i64 > limit {
        rows.truncate(limit as usize);
        rows.last().map(|r| r.id.to_string())
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|r| AuditLogEntry {
            id: r.id,
            community_id: r.community_id,
            actor_id: r.actor_id,
            actor_username: r.actor_username,
            action: r.action,
            target_type: r.target_type,
            target_id: r.target_id,
            reason: r.reason,
            metadata: r.metadata,
            created_at: r.created_at,
        })
        .collect();
    ok(Page::new(items, next))
}

// ─── Custom emojis ───────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateEmojiRequest {
    pub name: String,
    pub image_url: String,
}

type EmojiRow = (Uuid, Uuid, String, String, Uuid, DateTime<Utc>);

fn emoji(r: EmojiRow) -> CustomEmoji {
    CustomEmoji { id: r.0, community_id: r.1, name: r.2, image_url: r.3, created_by: r.4, created_at: r.5 }
}

async fn list_emojis(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<CustomEmoji>> {
    perms::require_member(&state.db, id, user.user_id).await?;
    let rows: Vec<EmojiRow> = sqlx::query_as(
        "SELECT id, community_id, name, image_url, created_by, created_at FROM custom_emojis WHERE community_id = $1 ORDER BY name",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(emoji).collect())
}

async fn create_emoji(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateEmojiRequest>,
) -> Reply<CustomEmoji> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_COMMUNITY, "manage emojis")?;
    let name = req.name.trim().trim_matches(':').to_string();
    if !(2..=32).contains(&name.len()) || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(ApiError::invalid("invalid_name", "Emoji name must be 2-32 characters of letters, digits or '_'"));
    }
    validate_media_url("imageUrl", req.image_url.trim())?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM custom_emojis WHERE community_id = $1").bind(id).fetch_one(&state.db).await?;
    if count >= 500 {
        return Err(ApiError::forbidden_code("emoji_limit", "A community may have at most 500 custom emojis"));
    }
    let row: EmojiRow = sqlx::query_as(
        "INSERT INTO custom_emojis (community_id, name, image_url, created_by) VALUES ($1, $2, $3, $4)
         RETURNING id, community_id, name, image_url, created_by, created_at",
    )
    .bind(id)
    .bind(&name)
    .bind(req.image_url.trim())
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| if is_unique_violation(&e) { ApiError::conflict("emoji_exists", "An emoji with that name exists") } else { e.into() })?;
    dc::audit(&state.db, id, user.user_id, "emoji.create", "emoji", Some(row.0.to_string()), None, json!({ "name": name })).await?;
    ok(emoji(row))
}

async fn delete_emoji(State(state): State<AppState>, user: AuthUser, ApiPath((id, emoji_id)): ApiPath<(Uuid, Uuid)>) -> Reply<Value> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_COMMUNITY, "manage emojis")?;
    let res = sqlx::query("DELETE FROM custom_emojis WHERE id = $1 AND community_id = $2").bind(emoji_id).bind(id).execute(&state.db).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Emoji"));
    }
    dc::audit(&state.db, id, user.user_id, "emoji.delete", "emoji", Some(emoji_id.to_string()), None, json!({})).await?;
    ok(json!({ "deleted": true, "id": emoji_id }))
}

// ─── Webhooks ────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWebhookRequest {
    pub name: String,
    pub channel_id: Uuid,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedWebhook {
    #[serde(flatten)]
    pub webhook: WebhookInfo,
    /// Shown exactly once; only its SHA-256 is stored.
    pub token: String,
    pub url: String,
}

type WebhookRow = (Uuid, Uuid, Uuid, String, String, DateTime<Utc>);

fn webhook(r: WebhookRow) -> WebhookInfo {
    WebhookInfo { id: r.0, community_id: r.1, channel_id: r.2, name: r.3, token_preview: r.4, created_at: r.5 }
}

async fn list_webhooks(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<WebhookInfo>> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_CHANNELS, "manage webhooks")?;
    let rows: Vec<WebhookRow> = sqlx::query_as(
        "SELECT id, community_id, channel_id, name, token_preview, created_at FROM webhooks WHERE community_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(webhook).collect())
}

async fn create_webhook(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateWebhookRequest>,
) -> Reply<CreatedWebhook> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_CHANNELS, "manage webhooks")?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::invalid("invalid_name", "Webhook name must be 1-80 characters"));
    }
    let channel = perms::load_channel(&state.db, req.channel_id).await?;
    if channel.community_id != id {
        return Err(ApiError::not_found("Channel"));
    }
    if matches!(channel.kind.as_str(), "voice" | "stage") {
        return Err(ApiError::invalid("wrong_channel_kind", "Webhooks must target a text channel"));
    }
    let token = util::random_token();
    let preview = format!("{}…", &token[..6]);
    let row: WebhookRow = sqlx::query_as(
        "INSERT INTO webhooks (community_id, channel_id, name, token_hash, token_preview, created_by) VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, community_id, channel_id, name, token_preview, created_at",
    )
    .bind(id)
    .bind(channel.id)
    .bind(name)
    .bind(util::sha256(token.as_bytes()))
    .bind(&preview)
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "webhook.create", "webhook", Some(row.0.to_string()), None, json!({ "channelId": channel.id }))
        .await?;
    let url = format!("{}/api/v1/webhooks/{}/{token}", state.config.public_url, row.0);
    ok(CreatedWebhook { webhook: webhook(row), token, url })
}

async fn delete_webhook(State(state): State<AppState>, user: AuthUser, ApiPath((id, webhook_id)): ApiPath<(Uuid, Uuid)>) -> Reply<Value> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_CHANNELS, "manage webhooks")?;
    let res = sqlx::query("DELETE FROM webhooks WHERE id = $1 AND community_id = $2").bind(webhook_id).bind(id).execute(&state.db).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Webhook"));
    }
    dc::audit(&state.db, id, user.user_id, "webhook.delete", "webhook", Some(webhook_id.to_string()), None, json!({})).await?;
    ok(json!({ "deleted": true, "id": webhook_id }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteWebhookRequest {
    pub content: String,
}

/// `POST /api/v1/webhooks/{id}/{token}` — the token is the credential (no bearer auth).
async fn execute_webhook(
    State(state): State<AppState>,
    ApiPath((id, token)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<ExecuteWebhookRequest>,
) -> Reply<MessageItem> {
    let row: Option<(Vec<u8>, Uuid, Uuid, Uuid)> =
        sqlx::query_as("SELECT token_hash, channel_id, community_id, created_by FROM webhooks WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let invalid = || ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "invalid_webhook", "Unknown webhook or bad token");
    let (hash, channel_id, community_id, creator) = row.ok_or_else(invalid)?;
    if !auth::constant_time_eq(&hash, &util::sha256(token.as_bytes())) {
        return Err(invalid());
    }
    if !state.limiter.check(&format!("webhook:{id}"), 30, StdDuration::from_secs(60)) {
        return Err(ApiError::too_many("Webhook rate limit exceeded"));
    }
    if perms::member_ctx(&state.db, community_id, creator).await?.is_none() {
        return Err(ApiError::gone("webhook_disabled", "The webhook's creator is no longer a member"));
    }
    let channel = perms::load_channel(&state.db, channel_id).await?;
    let item = messages::post_channel_message(
        &state,
        &channel,
        messages::PostMessage { author_id: creator, content: req.content, webhook_id: Some(id), bypass_slowmode: true, ..Default::default() },
    )
    .await?;
    ok(item)
}

// ─── AutoMod ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomodRequest {
    pub name: Option<String>,
    pub pattern: Option<String>,
    pub action: Option<String>,
    pub enabled: Option<bool>,
}

type RuleRow = (Uuid, Uuid, String, String, String, bool, DateTime<Utc>);
const RULE_COLS: &str = "id, community_id, name, pattern, action, enabled, created_at";

fn rule(r: RuleRow) -> AutoModRule {
    AutoModRule { id: r.0, community_id: r.1, name: r.2, pattern: r.3, action: r.4, enabled: r.5, created_at: r.6 }
}

fn validate_rule(name: Option<&str>, pattern: Option<&str>, action: Option<&str>) -> ApiResult<()> {
    if let Some(n) = name {
        if n.trim().is_empty() || n.chars().count() > 100 {
            return Err(ApiError::invalid("invalid_name", "Rule name must be 1-100 characters"));
        }
    }
    if let Some(p) = pattern {
        if p.chars().count() > 2000 || automod::keywords(p).is_empty() {
            return Err(ApiError::invalid("invalid_pattern", "pattern must contain at least one keyword (max 2000 chars)"));
        }
    }
    if let Some(a) = action {
        if !matches!(a, "block" | "flag" | "timeout") {
            return Err(ApiError::invalid("invalid_action", "action must be block, flag or timeout"));
        }
    }
    Ok(())
}

async fn automod_actor(state: &AppState, id: Uuid, user: &AuthUser) -> ApiResult<MemberCtx> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_COMMUNITY, "manage AutoMod")?;
    Ok(actor)
}

async fn list_automod(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<AutoModRule>> {
    automod_actor(&state, id, &user).await?;
    let rows: Vec<RuleRow> = sqlx::query_as(&format!("SELECT {RULE_COLS} FROM automod_rules WHERE community_id = $1 ORDER BY created_at"))
        .bind(id)
        .fetch_all(&state.db)
        .await?;
    ok(rows.into_iter().map(rule).collect())
}

async fn create_automod(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AutomodRequest>,
) -> Reply<AutoModRule> {
    automod_actor(&state, id, &user).await?;
    let name = req.name.as_deref().map(str::trim).ok_or_else(|| ApiError::invalid("invalid_name", "name is required"))?;
    let pattern = req.pattern.as_deref().ok_or_else(|| ApiError::invalid("invalid_pattern", "pattern is required"))?;
    let action = req.action.as_deref().unwrap_or("block");
    validate_rule(Some(name), Some(pattern), Some(action))?;
    let row: RuleRow = sqlx::query_as(&format!(
        "INSERT INTO automod_rules (community_id, name, pattern, action, enabled, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING {RULE_COLS}"
    ))
    .bind(id)
    .bind(name)
    .bind(pattern.trim())
    .bind(action)
    .bind(req.enabled.unwrap_or(true))
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "automod.create", "automod_rule", Some(row.0.to_string()), None, json!({ "action": action })).await?;
    ok(rule(row))
}

async fn update_automod(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, rule_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<AutomodRequest>,
) -> Reply<AutoModRule> {
    automod_actor(&state, id, &user).await?;
    validate_rule(req.name.as_deref(), req.pattern.as_deref(), req.action.as_deref())?;
    let row: RuleRow = sqlx::query_as(&format!(
        "UPDATE automod_rules SET name = COALESCE(trim($3), name), pattern = COALESCE(trim($4), pattern),
            action = COALESCE($5, action), enabled = COALESCE($6, enabled)
         WHERE id = $1 AND community_id = $2 RETURNING {RULE_COLS}"
    ))
    .bind(rule_id)
    .bind(id)
    .bind(&req.name)
    .bind(&req.pattern)
    .bind(&req.action)
    .bind(req.enabled)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("AutoMod rule"))?;
    dc::audit(&state.db, id, user.user_id, "automod.update", "automod_rule", Some(rule_id.to_string()), None, json!({})).await?;
    ok(rule(row))
}

async fn delete_automod(State(state): State<AppState>, user: AuthUser, ApiPath((id, rule_id)): ApiPath<(Uuid, Uuid)>) -> Reply<Value> {
    automod_actor(&state, id, &user).await?;
    let res = sqlx::query("DELETE FROM automod_rules WHERE id = $1 AND community_id = $2").bind(rule_id).bind(id).execute(&state.db).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("AutoMod rule"));
    }
    dc::audit(&state.db, id, user.user_id, "automod.delete", "automod_rule", Some(rule_id.to_string()), None, json!({})).await?;
    ok(json!({ "deleted": true, "id": rule_id }))
}

// ─── Content reports ─────────────────────────────────────────────────────────

type ReportRow = (Uuid, Option<Uuid>, Uuid, String, String, String, Option<String>, String, DateTime<Utc>);
const REPORT_COLS: &str = "id, community_id, reporter_id, target_type, target_id, reason, details, status, created_at";

fn report(r: ReportRow) -> ContentReport {
    ContentReport {
        id: r.0,
        community_id: r.1,
        reporter_id: r.2,
        target_type: r.3,
        target_id: r.4,
        reason: r.5,
        details: r.6,
        status: r.7,
        created_at: r.8,
    }
}

async fn create_report(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<CreateReportRequest>) -> Reply<ContentReport> {
    if !matches!(req.target_type.as_str(), "message" | "file" | "user") {
        return Err(ApiError::invalid("invalid_target_type", "targetType must be message, file or user"));
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().count() > 200 {
        return Err(ApiError::invalid("invalid_reason", "reason must be 1-200 characters"));
    }
    let target_id = req.target_id.trim();
    if target_id.is_empty() || target_id.len() > 128 {
        return Err(ApiError::invalid("invalid_target", "targetId is required"));
    }
    if req.details.as_ref().is_some_and(|d| d.chars().count() > 4000) {
        return Err(ApiError::invalid("invalid_details", "details must be at most 4000 characters"));
    }
    if !state.limiter.check(&format!("report:{}", user.user_id), 20, StdDuration::from_secs(3600)) {
        return Err(ApiError::too_many("Too many reports; try again later"));
    }
    if let Some(cid) = req.community_id {
        perms::require_member(&state.db, cid, user.user_id).await?;
        if req.target_type == "message" {
            let msg_id: Uuid = target_id.parse().map_err(|_| ApiError::invalid("invalid_target", "targetId must be a message id"))?;
            let ok_target: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM messages m JOIN channels c ON c.id = m.channel_id WHERE m.id = $1 AND c.community_id = $2)",
            )
            .bind(msg_id)
            .bind(cid)
            .fetch_one(&state.db)
            .await?;
            if !ok_target {
                return Err(ApiError::not_found("Message"));
            }
        }
    }
    let row: ReportRow = sqlx::query_as(&format!(
        "INSERT INTO content_reports (community_id, reporter_id, target_type, target_id, reason, details)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING {REPORT_COLS}"
    ))
    .bind(req.community_id)
    .bind(user.user_id)
    .bind(&req.target_type)
    .bind(target_id)
    .bind(reason)
    .bind(util::non_empty(req.details))
    .fetch_one(&state.db)
    .await?;
    ok(report(row))
}

fn require_moderator(actor: &MemberCtx) -> ApiResult<()> {
    if actor.is_admin_or_owner() || actor.has(Permission::DELETE_MESSAGES) || actor.has(Permission::KICK_MEMBERS) {
        Ok(())
    } else {
        Err(ApiError::forbidden("Only moderators can review reports"))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportsQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
}

async fn list_reports(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ReportsQuery>,
) -> Reply<Vec<ContentReport>> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    require_moderator(&actor)?;
    let limit = util::page_limit(q.limit, 100, 500);
    let rows: Vec<ReportRow> = sqlx::query_as(&format!(
        "SELECT {REPORT_COLS} FROM content_reports WHERE community_id = $1 AND ($2::text IS NULL OR status = $2)
         ORDER BY created_at DESC LIMIT $3"
    ))
    .bind(id)
    .bind(&q.status)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(report).collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateReportRequest {
    pub report_id: Option<Uuid>,
    pub status: String,
}

async fn set_report_status(state: &AppState, user: &AuthUser, id: Uuid, report_id: Uuid, status: &str) -> ApiResult<ContentReport> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    require_moderator(&actor)?;
    if !matches!(status, "open" | "resolved" | "dismissed") {
        return Err(ApiError::invalid("invalid_status", "status must be open, resolved or dismissed"));
    }
    let row: ReportRow = sqlx::query_as(&format!(
        "UPDATE content_reports SET status = $3,
            resolved_by = CASE WHEN $3 = 'open' THEN NULL ELSE $4 END,
            resolved_at = CASE WHEN $3 = 'open' THEN NULL ELSE now() END
         WHERE id = $1 AND community_id = $2 RETURNING {REPORT_COLS}"
    ))
    .bind(report_id)
    .bind(id)
    .bind(status)
    .bind(user.user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Report"))?;
    dc::audit(&state.db, id, user.user_id, "report.update", "report", Some(report_id.to_string()), None, json!({ "status": status })).await?;
    Ok(report(row))
}

async fn update_report(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, report_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<UpdateReportRequest>,
) -> Reply<ContentReport> {
    ok(set_report_status(&state, &user, id, report_id, &req.status).await?)
}

/// `PATCH /communities/{id}/reports` with `{reportId, status}` in the body.
async fn update_report_body(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateReportRequest>,
) -> Reply<ContentReport> {
    let report_id = req.report_id.ok_or_else(|| ApiError::invalid("invalid_report", "reportId is required"))?;
    ok(set_report_status(&state, &user, id, report_id, &req.status).await?)
}
