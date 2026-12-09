//! Friends (requests / accept / remove) and user blocks.

use axum::{
    extract::State,
    routing::{delete, get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::dm::{FriendRequestItem, FriendUser, SendFriendRequest};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::{
        notify::{self, NewNotification},
        users,
    },
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/friends", get(list_friends))
        .route("/api/v1/friends/requests", get(list_requests).post(send_request))
        .route("/api/v1/friends/requests/{id}/accept", post(accept_request))
        .route("/api/v1/friends/{user_id}", delete(remove_friend))
        .route("/api/v1/blocks", get(list_blocks))
        .route("/api/v1/blocks/{user_id}", post(block_user).delete(unblock_user))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FriendsResponse {
    pub friends: Vec<FriendUser>,
    pub requests: Vec<FriendRequestItem>,
    /// Same list as `requests`, under the name native apps and `AppStateSnapshot` use.
    pub friend_requests: Vec<FriendRequestItem>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct FriendshipRow {
    id: Uuid,
    requester_id: Uuid,
    addressee_id: Uuid,
    status: String,
    created_at: DateTime<Utc>,
}

const FRIENDSHIP_COLS: &str = "id, requester_id, addressee_id, status, created_at";

async fn request_item(state: &AppState, me: Uuid, row: &FriendshipRow) -> ApiResult<FriendRequestItem> {
    let peer_id = if row.requester_id == me { row.addressee_id } else { row.requester_id };
    let peer = users::load_user(&state.db, peer_id).await?;
    Ok(FriendRequestItem {
        id: row.id,
        from_user_id: row.requester_id,
        to_user_id: row.addressee_id,
        peer_username: peer.username,
        peer_display_name: peer.display_name,
        peer_avatar_url: peer.avatar_url,
        direction: if row.requester_id == me { "outgoing".into() } else { "incoming".into() },
        status: row.status.clone(),
        created_at: row.created_at,
    })
}

async fn pair_row(state: &AppState, a: Uuid, b: Uuid) -> ApiResult<Option<FriendshipRow>> {
    Ok(sqlx::query_as::<_, FriendshipRow>(&format!(
        "SELECT {FRIENDSHIP_COLS} FROM friendships
         WHERE (requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1)"
    ))
    .bind(a)
    .bind(b)
    .fetch_optional(&state.db)
    .await?)
}

async fn list_friends(State(state): State<AppState>, user: AuthUser) -> Reply<FriendsResponse> {
    ok(friends_view(&state, user.user_id).await?)
}

async fn friends_view(state: &AppState, me: Uuid) -> ApiResult<FriendsResponse> {
    let rows: Vec<FriendshipRow> = sqlx::query_as(&format!(
        "SELECT {FRIENDSHIP_COLS} FROM friendships WHERE requester_id = $1 OR addressee_id = $1 ORDER BY created_at DESC"
    ))
    .bind(me)
    .fetch_all(&state.db)
    .await?;
    let blocked = perms::block_set(&state.db, me).await?;
    let rows: Vec<FriendshipRow> = rows
        .into_iter()
        .filter(|r| {
            let peer = if r.requester_id == me { r.addressee_id } else { r.requester_id };
            !blocked.contains(&peer)
        })
        .collect();
    let peer_ids: Vec<Uuid> =
        rows.iter().map(|r| if r.requester_id == me { r.addressee_id } else { r.requester_id }).collect();
    let peers = users::load_users(&state.db, &peer_ids).await?;
    let mut friends = Vec::new();
    let mut requests = Vec::new();
    for r in &rows {
        let peer_id = if r.requester_id == me { r.addressee_id } else { r.requester_id };
        let Some(peer) = peers.get(&peer_id) else { continue };
        if r.status == "accepted" {
            friends.push(peer.friend_user());
        } else {
            requests.push(FriendRequestItem {
                id: r.id,
                from_user_id: r.requester_id,
                to_user_id: r.addressee_id,
                peer_username: peer.username.clone(),
                peer_display_name: peer.display_name.clone(),
                peer_avatar_url: peer.avatar_url.clone(),
                direction: if r.requester_id == me { "outgoing".into() } else { "incoming".into() },
                status: r.status.clone(),
                created_at: r.created_at,
            });
        }
    }
    friends.sort_by_key(|f| f.username.to_lowercase());
    Ok(FriendsResponse { friends, friend_requests: requests.clone(), requests })
}

/// `GET /api/v1/friends/requests`: pending incoming and outgoing requests.
async fn list_requests(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<FriendRequestItem>> {
    ok(friends_view(&state, user.user_id).await?.requests)
}

async fn accept_row(state: &AppState, me: Uuid, row: &FriendshipRow) -> ApiResult<FriendRequestItem> {
    let accepted: FriendshipRow = sqlx::query_as(&format!(
        "UPDATE friendships SET status = 'accepted', accepted_at = now() WHERE id = $1 RETURNING {FRIENDSHIP_COLS}"
    ))
    .bind(row.id)
    .fetch_one(&state.db)
    .await?;
    let me_row = users::load_user(&state.db, me).await?;
    notify::notify(
        state,
        NewNotification {
            user_id: accepted.requester_id,
            kind: "friend_request",
            title: format!("{} accepted your friend request", me_row.display_name),
            body: format!("You and @{} are now friends", me_row.username),
            actor_id: Some(me),
            ..Default::default()
        },
    )
    .await?;
    request_item(state, me, &accepted).await
}

async fn send_request(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<SendFriendRequest>,
) -> Reply<FriendRequestItem> {
    let me = user.user_id;
    let target = match (req.user_id, req.username.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
        (Some(id), _) => users::load_user(&state.db, id).await?,
        (None, Some(name)) => users::find_by_username(&state.db, name).await?.ok_or_else(|| ApiError::not_found("User"))?,
        (None, None) => return Err(ApiError::invalid("invalid_target", "Provide username or userId")),
    };
    if target.id == me {
        return Err(ApiError::invalid("invalid_target", "You cannot friend yourself"));
    }
    if perms::is_blocked_either(&state.db, me, target.id).await? {
        return Err(ApiError::forbidden_code("blocked", "You cannot send a friend request to this user"));
    }
    if let Some(row) = pair_row(&state, me, target.id).await? {
        if row.status == "accepted" {
            return Err(ApiError::conflict("already_friends", "You are already friends"));
        }
        if row.requester_id == me {
            // Idempotent re-send of a pending request.
            return ok(request_item(&state, me, &row).await?);
        }
        // They already asked us: accept.
        return ok(accept_row(&state, me, &row).await?);
    }
    let row: FriendshipRow = sqlx::query_as(&format!(
        "INSERT INTO friendships (requester_id, addressee_id) VALUES ($1, $2) RETURNING {FRIENDSHIP_COLS}"
    ))
    .bind(me)
    .bind(target.id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::conflict("request_exists", "A friend request already exists")
        } else {
            e.into()
        }
    })?;
    let me_row = users::load_user(&state.db, me).await?;
    notify::notify(
        &state,
        NewNotification {
            user_id: target.id,
            kind: "friend_request",
            title: format!("{} sent you a friend request", me_row.display_name),
            body: format!("@{} wants to be friends", me_row.username),
            actor_id: Some(me),
            ..Default::default()
        },
    )
    .await?;
    ok(request_item(&state, me, &row).await?)
}

async fn accept_request(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Reply<FriendRequestItem> {
    let row: FriendshipRow = sqlx::query_as(&format!("SELECT {FRIENDSHIP_COLS} FROM friendships WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .filter(|r: &FriendshipRow| r.addressee_id == user.user_id || r.requester_id == user.user_id)
        .ok_or_else(|| ApiError::not_found("Friend request"))?;
    if row.status == "accepted" {
        return ok(request_item(&state, user.user_id, &row).await?);
    }
    if row.addressee_id != user.user_id {
        return Err(ApiError::forbidden("Only the recipient can accept a friend request"));
    }
    if perms::is_blocked_either(&state.db, row.requester_id, row.addressee_id).await? {
        return Err(ApiError::forbidden_code("blocked", "You cannot accept this friend request"));
    }
    ok(accept_row(&state, user.user_id, &row).await?)
}

async fn remove_friend(State(state): State<AppState>, user: AuthUser, ApiPath(peer): ApiPath<Uuid>) -> Reply<Value> {
    let res = sqlx::query(
        "DELETE FROM friendships WHERE (requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1)",
    )
    .bind(user.user_id)
    .bind(peer)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Friendship"));
    }
    ok(json!({ "removed": true }))
}

async fn list_blocks(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<FriendUser>> {
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT blocked_id FROM user_blocks WHERE blocker_id = $1 ORDER BY created_at DESC")
            .bind(user.user_id)
            .fetch_all(&state.db)
            .await?;
    let map = users::load_users(&state.db, &ids).await?;
    ok(ids.iter().filter_map(|i| map.get(i).map(|u| u.friend_user())).collect())
}

async fn block_user(State(state): State<AppState>, user: AuthUser, ApiPath(target): ApiPath<Uuid>) -> Reply<Value> {
    if target == user.user_id {
        return Err(ApiError::invalid("invalid_target", "You cannot block yourself"));
    }
    users::load_user(&state.db, target).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(user.user_id)
        .bind(target)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM friendships WHERE (requester_id = $1 AND addressee_id = $2) OR (requester_id = $2 AND addressee_id = $1)",
    )
    .bind(user.user_id)
    .bind(target)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    ok(json!({ "blocked": true }))
}

async fn unblock_user(State(state): State<AppState>, user: AuthUser, ApiPath(target): ApiPath<Uuid>) -> Reply<Value> {
    let res = sqlx::query("DELETE FROM user_blocks WHERE blocker_id = $1 AND blocked_id = $2")
        .bind(user.user_id)
        .bind(target)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Block"));
    }
    ok(json!({ "blocked": false }))
}
