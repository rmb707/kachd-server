//! 1:1 DM conversations and the DM message path shared with group DMs.
//!
//! Messages carry a per-conversation monotonic `seq` allocated inside the send
//! transaction (`UPDATE dm_conversations SET last_seq = last_seq + 1`). Encrypted
//! (`openmls-v1`) conversations only accept opaque ciphertext; the server never
//! sees plaintext for them.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::State,
    routing::{get, patch, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    dm::{CreateDmRequest, DmConversationSummary, DmMessageItem, SendDmMessageRequest},
    messaging::{AttachmentRef, EditMessageRequest, MarkReadRequest, ReactionSummary, ToggleReactionRequest},
    realtime::WsServerEvent,
    Page,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::{
        dm::{self, ConversationRow, CONVERSATION_COLS},
        messages::attachment_url,
        notify::{self, NewNotification},
        users,
    },
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms,
    realtime::{subscriptions, Topic},
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/conversations", get(list_conversations).post(create_conversation))
        .route("/api/v1/conversations/{id}/messages", get(list_messages).post(send_message))
        .route("/api/v1/conversations/{id}/messages/{msg_id}", patch(edit_message).delete(delete_message))
        .route("/api/v1/conversations/{id}/messages/{msg_id}/reactions", post(add_reaction).delete(remove_reaction))
        .route("/api/v1/conversations/{id}/read", post(mark_read))
}

pub(crate) const MAX_DM_CHARS: usize = 4000;
pub(crate) const ENCRYPTION_MODES: &[&str] = &["openmls-v1", "legacy-archive", "pending-setup"];

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct DmMessageRow {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub content: String,
    pub ciphertext_b64: Option<String>,
    pub encryption_mode: String,
    pub epoch: Option<i64>,
    pub seq: i64,
    pub reply_to_id: Option<Uuid>,
    pub edited_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub(crate) const DM_MESSAGE_COLS: &str = "id, conversation_id, sender_id, content, ciphertext_b64, encryption_mode, epoch, seq, reply_to_id, edited_at, deleted_at, created_at";

// ─── Projections ──────────────────────────────────────────────────────────────

/// Projects conversation rows for `me` (participants, unread, last message preview).
pub(crate) async fn summaries(state: &AppState, me: Uuid, rows: Vec<ConversationRow>) -> ApiResult<Vec<DmConversationSummary>> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let parts: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT conversation_id, user_id FROM dm_participants
         WHERE conversation_id = ANY($1) AND left_at IS NULL ORDER BY joined_at, user_id",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    let user_ids: Vec<Uuid> = parts.iter().map(|p| p.1).collect();
    let people = users::load_users(&state.db, &user_ids).await?;
    let unread: HashMap<Uuid, i64> = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT m.conversation_id, count(*) FROM dm_messages m
         LEFT JOIN dm_reads r ON r.conversation_id = m.conversation_id AND r.user_id = $2
         WHERE m.conversation_id = ANY($1) AND m.sender_id <> $2 AND m.deleted_at IS NULL
           AND m.seq > COALESCE(r.last_read_seq, 0)
           AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE b.blocker_id = $2 AND b.blocked_id = m.sender_id)
         GROUP BY m.conversation_id",
    )
    .bind(&ids)
    .bind(me)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .collect();
    let last: HashMap<Uuid, (String, Option<String>)> = sqlx::query_as::<_, (Uuid, String, Option<String>)>(
        "SELECT DISTINCT ON (conversation_id) conversation_id, content, ciphertext_b64 FROM dm_messages
         WHERE conversation_id = ANY($1) AND deleted_at IS NULL ORDER BY conversation_id, seq DESC",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|(c, content, ct)| (c, (content, ct)))
    .collect();
    Ok(rows
        .into_iter()
        .map(|r| {
            let participants = parts
                .iter()
                .filter(|p| p.0 == r.id)
                .filter_map(|p| people.get(&p.1).map(|u| u.friend_user()))
                .collect();
            let preview = last.get(&r.id).map(|(content, ct)| {
                if ct.is_some() && content.is_empty() {
                    "Encrypted message".to_string()
                } else {
                    util::excerpt(content, 120)
                }
            });
            DmConversationSummary {
                id: r.id,
                kind: r.kind,
                name: r.name,
                owner_id: r.owner_id,
                participants,
                mls_group_id: r.mls_group_id,
                encryption_mode: r.encryption_mode,
                unread_count: unread.get(&r.id).copied().unwrap_or(0),
                last_message_preview: preview,
                last_message_at: r.last_message_at,
                created_at: r.created_at,
            }
        })
        .collect())
}

pub(crate) async fn summary(state: &AppState, me: Uuid, row: ConversationRow) -> ApiResult<DmConversationSummary> {
    Ok(summaries(state, me, vec![row]).await?.remove(0))
}

/// Conversations where `me` is an active participant, optionally limited to one kind.
pub(crate) async fn my_conversations(state: &AppState, me: Uuid, kind: Option<&str>) -> ApiResult<Vec<DmConversationSummary>> {
    let rows: Vec<ConversationRow> = sqlx::query_as(&format!(
        "SELECT {cols} FROM dm_conversations c
         WHERE c.id IN (SELECT conversation_id FROM dm_participants WHERE user_id = $1 AND left_at IS NULL)
           AND ($2::text IS NULL OR c.kind = $2)
           AND NOT (c.kind = 'direct' AND EXISTS (
                SELECT 1 FROM dm_participants p JOIN user_blocks b ON b.blocker_id = $1 AND b.blocked_id = p.user_id
                WHERE p.conversation_id = c.id AND p.user_id <> $1))
         ORDER BY COALESCE(c.last_message_at, c.created_at) DESC, c.id",
        cols = CONVERSATION_COLS.split(", ").map(|c| format!("c.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .bind(me)
    .bind(kind)
    .fetch_all(&state.db)
    .await?;
    summaries(state, me, rows).await
}

/// Hydrates DM message rows (sender profile, attachments, reactions). Tombstones are emptied.
pub(crate) async fn hydrate(state: &AppState, viewer: Uuid, rows: Vec<DmMessageRow>) -> ApiResult<Vec<DmMessageItem>> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let sender_ids: Vec<Uuid> = rows.iter().map(|r| r.sender_id).collect();
    let senders = users::load_users(&state.db, &sender_ids).await?;
    let atts: Vec<(Uuid, Uuid, String, String, i64, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT dm_message_id, id, filename, content_type, size_bytes, width, height FROM attachments
         WHERE dm_message_id = ANY($1) AND status = 'attached' ORDER BY created_at",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    let mut attachments: HashMap<Uuid, Vec<AttachmentRef>> = HashMap::new();
    for a in atts {
        attachments.entry(a.0).or_default().push(AttachmentRef {
            id: a.1,
            filename: a.2,
            content_type: a.3,
            size_bytes: a.4,
            download_url: attachment_url(&state.config.public_url, a.1),
            width: a.5,
            height: a.6,
        });
    }
    let reactions = reaction_map(state, viewer, &ids).await?;
    let mut reactions = reactions;
    Ok(rows
        .into_iter()
        .map(|r| {
            let s = senders.get(&r.sender_id);
            let deleted = r.deleted_at.is_some();
            DmMessageItem {
                id: r.id,
                conversation_id: r.conversation_id,
                sender_id: r.sender_id,
                sender_username: s.map(|u| u.username.clone()).unwrap_or_default(),
                sender_display_name: s.map(|u| u.display_name.clone()).unwrap_or_default(),
                sender_avatar_url: s.and_then(|u| u.avatar_url.clone()),
                content: if deleted { String::new() } else { r.content },
                ciphertext_b64: if deleted { None } else { r.ciphertext_b64 },
                encryption_mode: r.encryption_mode,
                epoch: r.epoch,
                seq: Some(r.seq),
                reply_to_id: r.reply_to_id,
                edited_at: r.edited_at,
                deleted_at: r.deleted_at,
                attachments: if deleted { vec![] } else { attachments.remove(&r.id).unwrap_or_default() },
                reactions: if deleted { vec![] } else { reactions.remove(&r.id).unwrap_or_default() },
                created_at: r.created_at,
            }
        })
        .collect())
}

async fn reaction_map(state: &AppState, viewer: Uuid, ids: &[Uuid]) -> ApiResult<HashMap<Uuid, Vec<ReactionSummary>>> {
    let rows: Vec<(Uuid, String, i64, bool)> = sqlx::query_as(
        "SELECT message_id, emoji, count(*), bool_or(user_id = $2) FROM dm_message_reactions
         WHERE message_id = ANY($1) GROUP BY message_id, emoji ORDER BY min(created_at)",
    )
    .bind(ids)
    .bind(viewer)
    .fetch_all(&state.db)
    .await?;
    let mut map: HashMap<Uuid, Vec<ReactionSummary>> = HashMap::new();
    for r in rows {
        map.entry(r.0).or_default().push(ReactionSummary { emoji: r.1, count: r.2, reacted_by_me: r.3 });
    }
    Ok(map)
}

// ─── Shared DM message operations (used by group DMs too) ─────────────────────

/// For direct conversations: refuses if either side blocks the other.
pub(crate) async fn ensure_not_blocked(state: &AppState, conv: &ConversationRow, me: Uuid) -> ApiResult<()> {
    if conv.kind == "direct" {
        if let Some(peer) = dm::direct_peer(&state.db, conv.id, me).await? {
            if perms::is_blocked_either(&state.db, me, peer).await? {
                return Err(ApiError::forbidden_code("blocked", "You cannot message this user"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageQuery {
    /// Clients may send the opaque `nextCursor` as `cursor` or `before`.
    #[serde(alias = "cursor")]
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
}

/// Newest-first page of messages (senders the viewer blocks are hidden).
pub(crate) async fn list_page(state: &AppState, me: Uuid, conv: &ConversationRow, q: &PageQuery) -> ApiResult<Page<DmMessageItem>> {
    let limit = util::page_limit(q.limit, 50, 100);
    let cursor_seq: Option<i64> = match q.before {
        None => None,
        Some(id) => Some(
            sqlx::query_scalar("SELECT seq FROM dm_messages WHERE id = $1 AND conversation_id = $2")
                .bind(id)
                .bind(conv.id)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::invalid("invalid_cursor", "before must reference a message in this conversation"))?,
        ),
    };
    let rows: Vec<DmMessageRow> = sqlx::query_as(&format!(
        "SELECT {DM_MESSAGE_COLS} FROM dm_messages m
         WHERE m.conversation_id = $1 AND ($2::bigint IS NULL OR m.seq < $2)
           AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE b.blocker_id = $3 AND b.blocked_id = m.sender_id)
         ORDER BY m.seq DESC LIMIT $4"
    ))
    .bind(conv.id)
    .bind(cursor_seq)
    .bind(me)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    let rows: Vec<DmMessageRow> = rows.into_iter().take(limit as usize).collect();
    let next = if has_more { rows.last().map(|r| r.id.to_string()) } else { None };
    Ok(Page::new(hydrate(state, me, rows).await?, next))
}

async fn load_message(state: &AppState, conv_id: Uuid, msg_id: Uuid) -> ApiResult<DmMessageRow> {
    sqlx::query_as::<_, DmMessageRow>(&format!(
        "SELECT {DM_MESSAGE_COLS} FROM dm_messages WHERE id = $1 AND conversation_id = $2"
    ))
    .bind(msg_id)
    .bind(conv_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Message"))
}

/// Sends a DM / group message (validation, seq allocation, attachments, fan-out, notifications).
pub(crate) async fn send(state: &AppState, user: &AuthUser, conv: &ConversationRow, req: SendDmMessageRequest) -> ApiResult<DmMessageItem> {
    let me = user.user_id;
    ensure_not_blocked(state, conv, me).await?;
    let attachment_ids: Vec<Uuid> = {
        let mut v = req.attachment_ids.clone().unwrap_or_default();
        v.sort();
        v.dedup();
        v
    };
    if attachment_ids.len() > 10 {
        return Err(ApiError::invalid("too_many_attachments", "At most 10 attachments per message"));
    }
    let ciphertext = util::non_empty(req.ciphertext_b64.clone());
    let content = req.content.clone().unwrap_or_default().trim().to_string();
    let mode = match &ciphertext {
        Some(ct) => {
            if ct.len() > 262_144 || util::b64_decode(ct).is_none() {
                return Err(ApiError::invalid("invalid_ciphertext", "ciphertextB64 must be base64 (max 256 KiB)"));
            }
            let mode = req.encryption_mode.clone().unwrap_or_else(|| "openmls-v1".into());
            if !ENCRYPTION_MODES.contains(&mode.as_str()) || mode == "pending-setup" {
                return Err(ApiError::invalid("invalid_encryption_mode", "encryptionMode must be openmls-v1 or legacy-archive"));
            }
            mode
        }
        None => {
            if conv.encryption_mode == "openmls-v1" {
                return Err(ApiError::invalid("encryption_required", "This conversation only accepts end-to-end encrypted messages"));
            }
            if content.is_empty() && attachment_ids.is_empty() {
                return Err(ApiError::invalid("empty_message", "Message must have content or attachments"));
            }
            "pending-setup".to_string()
        }
    };
    // Ciphertext messages store no server-readable content.
    let content = if ciphertext.is_some() { String::new() } else { content };
    if content.chars().count() > MAX_DM_CHARS {
        return Err(ApiError::invalid("content_too_long", "Message content exceeds 4000 characters"));
    }
    let nonce = util::non_empty(req.client_nonce.clone());
    if let Some(n) = &nonce {
        if n.len() > 64 {
            return Err(ApiError::invalid("invalid_nonce", "clientNonce must be at most 64 characters"));
        }
        if let Some(row) = find_by_nonce(state, conv.id, me, n).await? {
            return Ok(hydrate(state, me, vec![row]).await?.remove(0));
        }
    }
    if let Some(reply) = req.reply_to_id {
        let okay: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dm_messages WHERE id = $1 AND conversation_id = $2)")
            .bind(reply)
            .bind(conv.id)
            .fetch_one(&state.db)
            .await?;
        if !okay {
            return Err(ApiError::invalid("invalid_reply", "replyToId must reference a message in this conversation"));
        }
    }

    let mut tx = state.db.begin().await?;
    let seq: i64 = sqlx::query_scalar(
        "UPDATE dm_conversations SET last_seq = last_seq + 1, last_message_at = now(), updated_at = now()
         WHERE id = $1 RETURNING last_seq",
    )
    .bind(conv.id)
    .fetch_one(&mut *tx)
    .await?;
    let inserted = sqlx::query_as::<_, DmMessageRow>(&format!(
        "INSERT INTO dm_messages (conversation_id, sender_id, content, ciphertext_b64, encryption_mode, epoch, seq, reply_to_id, client_nonce)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {DM_MESSAGE_COLS}"
    ))
    .bind(conv.id)
    .bind(me)
    .bind(&content)
    .bind(&ciphertext)
    .bind(&mode)
    .bind(req.epoch)
    .bind(seq)
    .bind(req.reply_to_id)
    .bind(&nonce)
    .fetch_one(&mut *tx)
    .await;
    let row = match inserted {
        Ok(r) => r,
        Err(e) if is_unique_violation(&e) && nonce.is_some() => {
            drop(tx);
            let row = find_by_nonce(state, conv.id, me, nonce.as_deref().unwrap_or_default())
                .await?
                .ok_or_else(ApiError::internal)?;
            return Ok(hydrate(state, me, vec![row]).await?.remove(0));
        }
        Err(e) => return Err(e.into()),
    };
    if !attachment_ids.is_empty() {
        let res = sqlx::query(
            "UPDATE attachments SET dm_message_id = $1, conversation_id = $2, status = 'attached'
             WHERE id = ANY($3) AND uploader_id = $4 AND status IN ('uploaded', 'confirmed')
               AND message_id IS NULL AND dm_message_id IS NULL AND channel_id IS NULL
               AND (conversation_id IS NULL OR conversation_id = $2)",
        )
        .bind(row.id)
        .bind(conv.id)
        .bind(&attachment_ids)
        .bind(me)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() as usize != attachment_ids.len() {
            return Err(ApiError::invalid(
                "invalid_attachment",
                "Attachments must be uploaded by you, confirmed and not already attached",
            ));
        }
    }
    tx.commit().await?;
    fan_out(state, me, conv, row).await
}

/// Publishes a stored DM row to participants (realtime + notifications + unread).
/// Shared by plaintext sends and OpenMLS application messages (ciphertext only).
pub(crate) async fn fan_out(state: &AppState, me: Uuid, conv: &ConversationRow, row: DmMessageRow) -> ApiResult<DmMessageItem> {
    let item = hydrate(state, me, vec![row]).await?.remove(0);
    let participants = dm::active_participants(&state.db, conv.id).await?;
    let blocked = perms::block_set(&state.db, me).await?;
    let mut topics: Vec<Topic> = participants.iter().map(|p| Topic::User(*p)).collect();
    topics.push(Topic::Conversation(conv.id));
    state
        .hub
        .publish_filtered(&topics, &WsServerEvent::DmMessageCreated { message: item.clone() }, |u| !blocked.contains(&u));
    let sender = users::load_user(&state.db, me).await?;
    let body = if item.ciphertext_b64.is_some() { "Encrypted message".to_string() } else { util::excerpt(&item.content, 200) };
    let title = match (&conv.kind[..], &conv.name) {
        ("group", Some(n)) => format!("{} in {n}", sender.display_name),
        ("group", None) => format!("{} in a group", sender.display_name),
        _ => format!("{} sent you a message", sender.display_name),
    };
    for p in participants.iter().filter(|p| **p != me) {
        if blocked.contains(p) {
            continue;
        }
        let created = notify::notify(
            state,
            NewNotification {
                user_id: *p,
                kind: "dm",
                title: title.clone(),
                body: body.clone(),
                actor_id: Some(me),
                conversation_id: Some(conv.id),
                message_id: Some(item.id),
                ..Default::default()
            },
        )
        .await?;
        if created.is_none() {
            notify::publish_unread(state, *p).await?;
        }
    }
    Ok(item)
}

async fn find_by_nonce(state: &AppState, conv: Uuid, sender: Uuid, nonce: &str) -> ApiResult<Option<DmMessageRow>> {
    Ok(sqlx::query_as::<_, DmMessageRow>(&format!(
        "SELECT {DM_MESSAGE_COLS} FROM dm_messages WHERE conversation_id = $1 AND sender_id = $2 AND client_nonce = $3"
    ))
    .bind(conv)
    .bind(sender)
    .bind(nonce)
    .fetch_optional(&state.db)
    .await?)
}

pub(crate) async fn edit(state: &AppState, me: Uuid, conv: &ConversationRow, msg_id: Uuid, content: &str) -> ApiResult<DmMessageItem> {
    let row = load_message(state, conv.id, msg_id).await?;
    if row.sender_id != me {
        return Err(ApiError::forbidden("Only the sender can edit this message"));
    }
    if row.deleted_at.is_some() {
        return Err(ApiError::gone("message_deleted", "Message was deleted"));
    }
    if row.ciphertext_b64.is_some() {
        return Err(ApiError::invalid("encrypted_message", "Encrypted messages cannot be edited on the server"));
    }
    let content = content.trim();
    if content.is_empty() || content.chars().count() > MAX_DM_CHARS {
        return Err(ApiError::invalid("invalid_content", "Message content must be 1-4000 characters"));
    }
    let row: DmMessageRow = sqlx::query_as(&format!(
        "UPDATE dm_messages SET content = $2, edited_at = now() WHERE id = $1 RETURNING {DM_MESSAGE_COLS}"
    ))
    .bind(msg_id)
    .bind(content)
    .fetch_one(&state.db)
    .await?;
    Ok(hydrate(state, me, vec![row]).await?.remove(0))
}

pub(crate) async fn remove(state: &AppState, me: Uuid, conv: &ConversationRow, msg_id: Uuid) -> ApiResult<Value> {
    let row = load_message(state, conv.id, msg_id).await?;
    if row.sender_id != me {
        return Err(ApiError::forbidden("Only the sender can delete this message"));
    }
    sqlx::query(
        "UPDATE dm_messages SET deleted_at = COALESCE(deleted_at, now()), content = '', ciphertext_b64 = NULL WHERE id = $1",
    )
    .bind(msg_id)
    .execute(&state.db)
    .await?;
    sqlx::query("DELETE FROM dm_message_reactions WHERE message_id = $1").bind(msg_id).execute(&state.db).await?;
    Ok(json!({ "deleted": true, "id": msg_id }))
}

pub(crate) async fn react(state: &AppState, me: Uuid, conv: &ConversationRow, msg_id: Uuid, emoji: &str, add: bool) -> ApiResult<Vec<ReactionSummary>> {
    let row = load_message(state, conv.id, msg_id).await?;
    let emoji = emoji.trim();
    if emoji.is_empty() || emoji.chars().count() > 64 {
        return Err(ApiError::invalid("invalid_emoji", "emoji must be 1-64 characters"));
    }
    if add {
        if row.deleted_at.is_some() {
            return Err(ApiError::gone("message_deleted", "Message was deleted"));
        }
        ensure_not_blocked(state, conv, me).await?;
        sqlx::query("INSERT INTO dm_message_reactions (message_id, user_id, emoji) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(msg_id)
            .bind(me)
            .bind(emoji)
            .execute(&state.db)
            .await?;
    } else {
        sqlx::query("DELETE FROM dm_message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3")
            .bind(msg_id)
            .bind(me)
            .bind(emoji)
            .execute(&state.db)
            .await?;
    }
    Ok(reaction_map(state, me, &[msg_id]).await?.remove(&msg_id).unwrap_or_default())
}

pub(crate) async fn read(state: &AppState, me: Uuid, conv: &ConversationRow, req: MarkReadRequest) -> ApiResult<Value> {
    let (msg_id, seq): (Option<Uuid>, i64) = match req.last_read_message_id {
        Some(id) => {
            let seq: i64 = sqlx::query_scalar("SELECT seq FROM dm_messages WHERE id = $1 AND conversation_id = $2")
                .bind(id)
                .bind(conv.id)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::invalid("invalid_message", "lastReadMessageId is not in this conversation"))?;
            (Some(id), seq)
        }
        None => sqlx::query_as("SELECT (SELECT id FROM dm_messages WHERE conversation_id = $1 ORDER BY seq DESC LIMIT 1), last_seq FROM dm_conversations WHERE id = $1")
            .bind(conv.id)
            .fetch_one(&state.db)
            .await?,
    };
    let mut tx = state.db.begin().await?;
    if !notify::lock_dm_inbox(&mut tx, conv.id, me).await? {
        return Err(ApiError::not_found("Conversation"));
    }
    let last: i64 = sqlx::query_scalar(
        "INSERT INTO dm_reads (conversation_id, user_id, last_read_message_id, last_read_seq) VALUES ($1, $2, $3, $4)
         ON CONFLICT (conversation_id, user_id) DO UPDATE SET
            last_read_message_id = CASE WHEN EXCLUDED.last_read_seq >= dm_reads.last_read_seq THEN EXCLUDED.last_read_message_id ELSE dm_reads.last_read_message_id END,
            last_read_seq = GREATEST(dm_reads.last_read_seq, EXCLUDED.last_read_seq),
            last_read_at = now()
         RETURNING last_read_seq",
    )
    .bind(conv.id)
    .bind(me)
    .bind(msg_id)
    .bind(seq)
    .fetch_one(&mut *tx)
    .await?;
    // Preserve the inbox history, other chats, missed calls and newer messages.
    sqlx::query(
        "UPDATE notifications n SET read_at=now() FROM dm_messages m
         WHERE n.user_id=$1 AND n.conversation_id=$2 AND n.kind='dm' AND n.read_at IS NULL
           AND m.id=n.message_id AND m.conversation_id=$2 AND m.seq <= $3",
    )
    .bind(me)
    .bind(conv.id)
    .bind(last)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    notify::publish_unread(state, me).await?;
    let (_, unread_dms) = notify::unread_counts(&state.db, me).await?;
    Ok(json!({ "lastReadSeq": last, "unreadDms": unread_dms }))
}

/// Parses an optional JSON body (empty body → `None`).
pub(crate) fn optional_json<T: serde::de::DeserializeOwned>(body: &Bytes) -> ApiResult<Option<T>> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(body).map(Some).map_err(|e| ApiError::invalid("invalid_json", format!("Invalid JSON body: {e}")))
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

async fn list_conversations(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<DmConversationSummary>> {
    ok(my_conversations(&state, user.user_id, None).await?)
}

async fn create_conversation(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateDmRequest>,
) -> Reply<DmConversationSummary> {
    if req.peer_user_id != user.user_id && perms::is_blocked_either(&state.db, user.user_id, req.peer_user_id).await? {
        return Err(ApiError::forbidden_code("blocked", "You cannot message this user"));
    }
    let id = dm::get_or_create_direct(&state.db, user.user_id, req.peer_user_id).await?;
    subscriptions::conversation_joined(&state, id, &[user.user_id, req.peer_user_id]);
    let row = dm::load_conversation(&state.db, id).await?;
    ok(summary(&state, user.user_id, row).await?)
}

async fn list_messages(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> Reply<Page<DmMessageItem>> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    ok(list_page(&state, user.user_id, &conv, &q).await?)
}

async fn send_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SendDmMessageRequest>,
) -> Reply<DmMessageItem> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    ok(send(&state, &user, &conv, req).await?)
}

async fn edit_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<EditMessageRequest>,
) -> Reply<DmMessageItem> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    ok(edit(&state, user.user_id, &conv, msg_id, &req.content).await?)
}

async fn delete_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
) -> Reply<Value> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    ok(remove(&state, user.user_id, &conv, msg_id).await?)
}

async fn add_reaction(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<ToggleReactionRequest>,
) -> Reply<Vec<ReactionSummary>> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    ok(react(&state, user.user_id, &conv, msg_id, &req.emoji, true).await?)
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmojiQuery {
    pub emoji: Option<String>,
}

async fn remove_reaction(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiQuery(q): ApiQuery<EmojiQuery>,
    body: Bytes,
) -> Reply<Vec<ReactionSummary>> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    let emoji = optional_json::<ToggleReactionRequest>(&body)?
        .map(|b| b.emoji)
        .or(q.emoji)
        .ok_or_else(|| ApiError::invalid("invalid_emoji", "Provide emoji in the body or ?emoji="))?;
    ok(react(&state, user.user_id, &conv, msg_id, &emoji, false).await?)
}

async fn mark_read(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    body: Bytes,
) -> Reply<Value> {
    let conv = dm::require_participant(&state.db, id, user.user_id).await?;
    let req = optional_json::<MarkReadRequest>(&body)?.unwrap_or(MarkReadRequest { last_read_message_id: None });
    ok(read(&state, user.user_id, &conv, req).await?)
}
