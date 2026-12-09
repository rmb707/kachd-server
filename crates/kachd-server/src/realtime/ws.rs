//! `GET /api/v1/ws` — authenticated WebSocket realtime stream.
//!
//! Auth: `Authorization: Bearer <token>` or `?token=<token>` (browsers cannot set
//! headers on WebSocket upgrades). Every subscription is authorization-checked
//! when it is made, and revoked by the server on kick/ban/permission change.

use std::time::Duration;

use axum::{
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, CloseFrame, Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::HeaderMap,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use kachd_protocol::realtime::{WsClientFrame, WsServerEvent};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::hub::{Outbound, Topic, OUTBOUND_QUEUE};
use crate::{
    auth::{authenticate, bearer_token, AuthUser},
    domain::dm,
    error::{ApiError, ApiResult},
    extract::ApiQuery,
    perms,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub token: Option<String>,
}

const MAX_SUBSCRIBE_IDS: usize = 500;
const PING_INTERVAL: Duration = Duration::from_secs(25);

pub async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiQuery(q): ApiQuery<WsQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let token = bearer_token(&headers).or(q.token).ok_or_else(ApiError::unauthorized)?;
    let user = authenticate(&state, &token).await?;
    let ws = ws.map_err(|r| ApiError::invalid("websocket_upgrade_required", r.body_text()))?;
    Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| run(state, user, socket)))
}

fn encode(ev: &WsServerEvent) -> Message {
    Message::Text(serde_json::to_string(ev).unwrap_or_default().into())
}

async fn run(state: AppState, user: AuthUser, socket: WebSocket) {
    let (tx, mut rx) = mpsc::channel::<Outbound>(OUTBOUND_QUEUE);
    let was_online = state.hub.is_online(user.user_id);
    let conn = state.hub.register(user.user_id, user.session_id, tx.clone());
    // Auto-subscribe to every community, viewable channel and conversation so
    // clients receive live events without sending explicit `subscribe` frames.
    match super::subscriptions::user_topics(&state, user.user_id).await {
        Ok(topics) => state.hub.subscribe(conn, topics),
        Err(e) => tracing::warn!(error = %e.message, user = %user.user_id, "initial realtime auto-subscribe failed"),
    }
    let (mut sink, mut stream) = socket.split();

    let ready = WsServerEvent::Ready {
        user_id: user.user_id,
        session_id: user.session_id,
        server_time_ms: chrono::Utc::now().timestamp_millis(),
    };
    if sink.send(encode(&ready)).await.is_err() {
        state.hub.unregister(conn);
        return;
    }
    if !was_online {
        let _ = broadcast_presence(&state, user.user_id, None).await;
    }

    let mut writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.tick().await;
        loop {
            tokio::select! {
                out = rx.recv() => match out {
                    Some(Outbound::Event(payload)) => {
                        if sink.send(Message::Text(payload.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Outbound::Close(reason)) => {
                        let _ = sink.send(Message::Close(Some(CloseFrame { code: 4000, reason: reason.into() }))).await;
                        break;
                    }
                    None => break,
                },
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Default::default())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut writer => break,
            msg = stream.next() => match msg {
                Some(Ok(Message::Text(text))) => {
                    if let Err(e) = handle_frame(&state, &user, conn, &tx, text.as_str()).await {
                        let _ = tx.try_send(Outbound::Event(
                            serde_json::to_string(&WsServerEvent::Error { code: e.code, message: e.message })
                                .unwrap_or_default()
                                .into(),
                        ));
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    }
    writer.abort();
    if state.hub.unregister(conn) {
        let _ = broadcast_presence(&state, user.user_id, Some("offline")).await;
    }
}

fn send(tx: &mpsc::Sender<Outbound>, ev: &WsServerEvent) {
    if let Ok(s) = serde_json::to_string(ev) {
        let _ = tx.try_send(Outbound::Event(s.into()));
    }
}

async fn handle_frame(state: &AppState, user: &AuthUser, conn: u64, tx: &mpsc::Sender<Outbound>, text: &str) -> ApiResult<()> {
    let frame: WsClientFrame =
        serde_json::from_str(text).map_err(|e| ApiError::invalid("invalid_frame", format!("Invalid frame: {e}")))?;
    match frame {
        WsClientFrame::Ping { ts } => send(tx, &WsServerEvent::Pong { ts }),
        WsClientFrame::Subscribe { channel_ids, conversation_ids, community_ids } => {
            if channel_ids.len() + conversation_ids.len() + community_ids.len() > MAX_SUBSCRIBE_IDS {
                return Err(ApiError::invalid("too_many_subscriptions", "Too many ids in one subscribe frame"));
            }
            let mut topics = Vec::new();
            let mut denied: Vec<Uuid> = Vec::new();
            for id in channel_ids {
                match perms::channel_access(&state.db, id, user.user_id).await {
                    Ok(_) => topics.push(Topic::Channel(id)),
                    Err(_) => denied.push(id),
                }
            }
            for id in conversation_ids {
                match dm::require_participant(&state.db, id, user.user_id).await {
                    Ok(_) => topics.push(Topic::Conversation(id)),
                    Err(_) => denied.push(id),
                }
            }
            for id in community_ids {
                match perms::member_ctx(&state.db, id, user.user_id).await? {
                    Some(_) => topics.push(Topic::Community(id)),
                    None => denied.push(id),
                }
            }
            state.hub.subscribe(conn, topics);
            if !denied.is_empty() {
                let ids: Vec<String> = denied.iter().map(Uuid::to_string).collect();
                return Err(ApiError::forbidden_code(
                    "subscribe_denied",
                    format!("Not authorized to subscribe to: {}", ids.join(",")),
                ));
            }
        }
        WsClientFrame::Unsubscribe { channel_ids, conversation_ids, community_ids } => {
            let topics = channel_ids
                .into_iter()
                .map(Topic::Channel)
                .chain(conversation_ids.into_iter().map(Topic::Conversation))
                .chain(community_ids.into_iter().map(Topic::Community));
            state.hub.unsubscribe(conn, topics);
        }
        WsClientFrame::Typing { channel_id, conversation_id } => {
            let me = user.user_id;
            let ev = WsServerEvent::TypingStarted { channel_id, conversation_id, user_id: me, username: user.username.clone() };
            if let Some(ch) = channel_id {
                let access = perms::channel_access(&state.db, ch, me).await?;
                access.require_send()?;
                state.hub.publish_filtered(&[Topic::Channel(ch)], &ev, |u| u != me);
            } else if let Some(cid) = conversation_id {
                dm::require_participant(&state.db, cid, me).await?;
                let blocked = perms::block_set(&state.db, me).await?;
                let targets: Vec<Topic> = dm::active_participants(&state.db, cid)
                    .await?
                    .into_iter()
                    .filter(|u| *u != me && !blocked.contains(u))
                    .map(Topic::User)
                    .collect();
                state.hub.publish(&targets, &ev);
            } else {
                return Err(ApiError::invalid("invalid_frame", "typing requires channel_id or conversation_id"));
            }
        }
        WsClientFrame::Presence { status, custom_status } => {
            if !matches!(status.as_str(), "online" | "idle" | "dnd" | "offline") {
                return Err(ApiError::invalid("invalid_status", "status must be online, idle, dnd or offline"));
            }
            let custom = custom_status.map(|s| crate::util::excerpt(s.trim(), 128));
            sqlx::query("UPDATE users SET status = $2, custom_status = COALESCE($3, custom_status), updated_at = now() WHERE id = $1")
                .bind(user.user_id)
                .bind(&status)
                .bind(&custom)
                .execute(&state.db)
                .await?;
            broadcast_presence(state, user.user_id, None).await?;
        }
    }
    Ok(())
}

/// Publishes the user's presence to their friends and the communities they belong to.
/// `override_status` is used for connection-level transitions (last socket closed → offline).
pub async fn broadcast_presence(state: &AppState, user_id: Uuid, override_status: Option<&str>) -> ApiResult<()> {
    let (status, custom_status): (String, Option<String>) =
        sqlx::query_as("SELECT status, custom_status FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
    // Invisible users ("offline" chosen status) always appear offline.
    let status = override_status.map(str::to_string).unwrap_or(status);
    let friends: Vec<Uuid> = sqlx::query_scalar(
        "SELECT CASE WHEN requester_id = $1 THEN addressee_id ELSE requester_id END FROM friendships
         WHERE status = 'accepted' AND (requester_id = $1 OR addressee_id = $1)",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    let communities: Vec<Uuid> = sqlx::query_scalar("SELECT community_id FROM community_members WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(&state.db)
        .await?;
    let blocked = perms::block_set(&state.db, user_id).await?;
    let mut topics: Vec<Topic> = vec![Topic::User(user_id)];
    topics.extend(friends.into_iter().map(Topic::User));
    topics.extend(communities.into_iter().map(Topic::Community));
    state.hub.publish_filtered(
        &topics,
        &WsServerEvent::PresenceUpdated { user_id, status, custom_status },
        |u| !blocked.contains(&u),
    );
    Ok(())
}
