//! Group DMs: create/list/get/rename, membership (owner-managed), leave,
//! ownership transfer and messages (shared DM message path).

use axum::{
    extract::State,
    routing::{delete, get, post},
    Router,
};
use kachd_protocol::{
    dm::{
        CreateGroupDmRequest, DmConversationSummary, DmMessageItem, GroupDmMembersRequest, SendDmMessageRequest,
        TransferGroupOwnerRequest, UpdateGroupDmRequest,
    },
    Page,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::dms::{self, PageQuery};
use crate::{
    auth::AuthUser,
    domain::dm::{self, ConversationRow},
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms,
    realtime::{subscriptions, Topic},
    state::AppState,
    util,
};

/// Maximum active members of a group DM (including the owner).
pub const MAX_GROUP_MEMBERS: usize = 10;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/groups", get(list_groups).post(create_group))
        .route("/api/v1/groups/{id}", get(get_group).patch(rename_group))
        .route("/api/v1/groups/{id}/members", post(add_members))
        .route("/api/v1/groups/{id}/members/{user_id}", delete(remove_member))
        .route("/api/v1/groups/{id}/leave", post(leave_group))
        .route("/api/v1/groups/{id}/transfer", post(transfer_owner))
        .route("/api/v1/groups/{id}/messages", get(list_messages).post(send_message))
}

/// Requires an active membership in a *group* conversation (404 otherwise).
async fn require_group(state: &AppState, id: Uuid, me: Uuid) -> ApiResult<ConversationRow> {
    let conv = dm::require_participant(&state.db, id, me).await?;
    if conv.kind != "group" {
        return Err(ApiError::not_found("Group"));
    }
    Ok(conv)
}

fn require_owner(conv: &ConversationRow, me: Uuid) -> ApiResult<()> {
    if conv.owner_id == Some(me) {
        Ok(())
    } else {
        Err(ApiError::forbidden_code("not_owner", "Only the group owner can do that"))
    }
}

fn clean_name(name: Option<String>) -> ApiResult<Option<String>> {
    let name = util::non_empty(name);
    if name.as_ref().is_some_and(|n| n.chars().count() > 100) {
        return Err(ApiError::invalid("invalid_name", "Group name must be at most 100 characters"));
    }
    Ok(name)
}

/// Validates candidates exist, are active accounts and have no block relation with `actor`.
async fn validate_candidates(state: &AppState, actor: Uuid, ids: &[Uuid]) -> ApiResult<()> {
    let existing: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = ANY($1) AND disabled_at IS NULL")
        .bind(ids)
        .fetch_all(&state.db)
        .await?;
    if existing.len() != ids.len() {
        return Err(ApiError::not_found("User"));
    }
    let blocked = perms::block_set(&state.db, actor).await?;
    if ids.iter().any(|i| blocked.contains(i)) {
        return Err(ApiError::forbidden_code("blocked", "You cannot add a user you blocked or who blocked you"));
    }
    Ok(())
}

async fn list_groups(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<DmConversationSummary>> {
    ok(dms::my_conversations(&state, user.user_id, Some("group")).await?)
}

async fn create_group(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateGroupDmRequest>,
) -> Reply<DmConversationSummary> {
    let me = user.user_id;
    let mut members: Vec<Uuid> = req.member_user_ids.into_iter().filter(|u| *u != me).collect();
    members.sort();
    members.dedup();
    if members.is_empty() {
        return Err(ApiError::invalid("invalid_members", "A group needs at least one other member"));
    }
    if members.len() + 1 > MAX_GROUP_MEMBERS {
        return Err(ApiError::invalid("group_full", format!("Groups may have at most {MAX_GROUP_MEMBERS} members")));
    }
    let name = clean_name(req.name)?;
    validate_candidates(&state, me, &members).await?;
    let mut tx = state.db.begin().await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO dm_conversations (kind, name, owner_id) VALUES ('group', $1, $2) RETURNING id")
        .bind(&name)
        .bind(me)
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)")
        .bind(id)
        .bind(me)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO dm_participants (conversation_id, user_id, joined_at)
         SELECT $1, u, now() + interval '1 microsecond' FROM unnest($2::uuid[]) AS u",
    )
    .bind(id)
    .bind(&members)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    subscriptions::conversation_joined(&state, id, &[me]);
    subscriptions::conversation_joined(&state, id, &members);
    let row = dm::load_conversation(&state.db, id).await?;
    ok(dms::summary(&state, me, row).await?)
}

async fn get_group(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<DmConversationSummary> {
    let conv = require_group(&state, id, user.user_id).await?;
    ok(dms::summary(&state, user.user_id, conv).await?)
}

async fn rename_group(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateGroupDmRequest>,
) -> Reply<DmConversationSummary> {
    require_group(&state, id, user.user_id).await?;
    let name = clean_name(req.name)?;
    sqlx::query("UPDATE dm_conversations SET name = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(&name)
        .execute(&state.db)
        .await?;
    let row = dm::load_conversation(&state.db, id).await?;
    ok(dms::summary(&state, user.user_id, row).await?)
}

async fn add_members(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<GroupDmMembersRequest>,
) -> Reply<DmConversationSummary> {
    let me = user.user_id;
    let conv = require_group(&state, id, me).await?;
    require_owner(&conv, me)?;
    let current = dm::active_participants(&state.db, id).await?;
    let mut new: Vec<Uuid> = req.user_ids.into_iter().filter(|u| !current.contains(u)).collect();
    new.sort();
    new.dedup();
    if new.is_empty() {
        return ok(dms::summary(&state, me, conv).await?);
    }
    if current.len() + new.len() > MAX_GROUP_MEMBERS {
        return Err(ApiError::invalid("group_full", format!("Groups may have at most {MAX_GROUP_MEMBERS} members")));
    }
    validate_candidates(&state, me, &new).await?;
    sqlx::query(
        "INSERT INTO dm_participants (conversation_id, user_id) SELECT $1, u FROM unnest($2::uuid[]) AS u
         ON CONFLICT (conversation_id, user_id) DO UPDATE SET left_at = NULL, joined_at = now()",
    )
    .bind(id)
    .bind(&new)
    .execute(&state.db)
    .await?;
    sqlx::query("UPDATE dm_conversations SET updated_at = now() WHERE id = $1").bind(id).execute(&state.db).await?;
    subscriptions::conversation_joined(&state, id, &new);
    let row = dm::load_conversation(&state.db, id).await?;
    ok(dms::summary(&state, me, row).await?)
}

async fn deactivate(state: &AppState, conv_id: Uuid, user_id: Uuid) -> ApiResult<bool> {
    let res = sqlx::query("UPDATE dm_participants SET left_at = now() WHERE conversation_id = $1 AND user_id = $2 AND left_at IS NULL")
        .bind(conv_id)
        .bind(user_id)
        .execute(&state.db)
        .await?;
    state.hub.revoke_user_topics(user_id, &[Topic::Conversation(conv_id)]);
    Ok(res.rows_affected() == 1)
}

async fn remove_member(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, target)): ApiPath<(Uuid, Uuid)>,
) -> Reply<DmConversationSummary> {
    let me = user.user_id;
    let conv = require_group(&state, id, me).await?;
    require_owner(&conv, me)?;
    if target == me {
        return Err(ApiError::invalid("use_leave", "Use POST /leave to leave the group"));
    }
    if !deactivate(&state, id, target).await? {
        return Err(ApiError::not_found("Group member"));
    }
    let row = dm::load_conversation(&state.db, id).await?;
    ok(dms::summary(&state, me, row).await?)
}

async fn leave_group(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let me = user.user_id;
    let conv = require_group(&state, id, me).await?;
    deactivate(&state, id, me).await?;
    let mut new_owner = conv.owner_id;
    if conv.owner_id == Some(me) {
        // Ownership passes to the longest-standing remaining member.
        new_owner = dm::active_participants(&state.db, id).await?.first().copied();
        sqlx::query("UPDATE dm_conversations SET owner_id = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(new_owner)
            .execute(&state.db)
            .await?;
    }
    ok(json!({ "left": true, "ownerId": new_owner }))
}

async fn transfer_owner(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<TransferGroupOwnerRequest>,
) -> Reply<DmConversationSummary> {
    let me = user.user_id;
    let conv = require_group(&state, id, me).await?;
    require_owner(&conv, me)?;
    if !dm::active_participants(&state.db, id).await?.contains(&req.new_owner_user_id) {
        return Err(ApiError::invalid("not_member", "The new owner must be a current member"));
    }
    sqlx::query("UPDATE dm_conversations SET owner_id = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(req.new_owner_user_id)
        .execute(&state.db)
        .await?;
    let row = dm::load_conversation(&state.db, id).await?;
    ok(dms::summary(&state, me, row).await?)
}

async fn list_messages(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> Reply<Page<DmMessageItem>> {
    let conv = require_group(&state, id, user.user_id).await?;
    ok(dms::list_page(&state, user.user_id, &conv, &q).await?)
}

async fn send_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SendDmMessageRequest>,
) -> Reply<DmMessageItem> {
    let conv = require_group(&state, id, user.user_id).await?;
    ok(dms::send(&state, &user, &conv, req).await?)
}
