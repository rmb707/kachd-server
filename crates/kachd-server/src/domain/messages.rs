//! Channel message persistence, hydration into `MessageItem`, and the shared
//! send path (AutoMod, slowmode, idempotency, attachments, mentions, realtime).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use kachd_protocol::{
    messaging::{AttachmentRef, MessageItem, PollInfo, PollOptionInfo, ReactionSummary},
    realtime::WsServerEvent,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    domain::{automod, notify, users},
    error::{ApiError, ApiResult},
    perms::ChannelRow,
    realtime::Topic,
    state::AppState,
    util,
};

pub const MAX_CONTENT_CHARS: usize = 4000;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    pub id: Uuid,
    pub channel_id: Uuid,
    pub thread_id: Option<Uuid>,
    pub author_id: Uuid,
    pub content: String,
    pub reply_to_id: Option<Uuid>,
    pub pinned: bool,
    pub edited_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub const MESSAGE_COLS: &str =
    "id, channel_id, thread_id, author_id, content, reply_to_id, pinned, edited_at, deleted_at, created_at";

pub fn attachment_url(public_url: &str, id: Uuid) -> String {
    format!("{public_url}/api/v1/attachments/{id}")
}

/// Loads poll projections for `viewer`.
pub async fn load_polls(db: &PgPool, viewer: Uuid, poll_ids: &[Uuid]) -> ApiResult<HashMap<Uuid, PollInfo>> {
    if poll_ids.is_empty() {
        return Ok(HashMap::new());
    }
    #[derive(sqlx::FromRow)]
    struct P {
        id: Uuid,
        channel_id: Uuid,
        message_id: Option<Uuid>,
        created_by: Uuid,
        question: String,
        allow_multiple: bool,
        closed: bool,
        expires_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
    }
    let polls: Vec<P> = sqlx::query_as(
        "SELECT id, channel_id, message_id, created_by, question, allow_multiple, closed, expires_at, created_at
         FROM polls WHERE id = ANY($1)",
    )
    .bind(poll_ids)
    .fetch_all(db)
    .await?;
    let options: Vec<(Uuid, Uuid, String, i64, bool)> = sqlx::query_as(
        "SELECT o.poll_id, o.id, o.label, count(v.user_id), COALESCE(bool_or(v.user_id = $2), FALSE)
         FROM poll_options o LEFT JOIN poll_votes v ON v.option_id = o.id
         WHERE o.poll_id = ANY($1) GROUP BY o.poll_id, o.id, o.label, o.position ORDER BY o.position",
    )
    .bind(poll_ids)
    .bind(viewer)
    .fetch_all(db)
    .await?;
    let voters: HashMap<Uuid, i64> = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT poll_id, count(DISTINCT user_id) FROM poll_votes WHERE poll_id = ANY($1) GROUP BY poll_id",
    )
    .bind(poll_ids)
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();
    let now = Utc::now();
    Ok(polls
        .into_iter()
        .map(|p| {
            let opts: Vec<PollOptionInfo> = options
                .iter()
                .filter(|o| o.0 == p.id)
                .map(|o| PollOptionInfo { id: o.1, label: o.2.clone(), votes: o.3, voted_by_me: o.4 })
                .collect();
            (
                p.id,
                PollInfo {
                    id: p.id,
                    channel_id: p.channel_id,
                    message_id: p.message_id,
                    created_by: p.created_by,
                    question: p.question,
                    allow_multiple: p.allow_multiple,
                    closed: p.closed || p.expires_at.is_some_and(|e| e <= now),
                    expires_at: p.expires_at,
                    total_votes: voters.get(&p.id).copied().unwrap_or(0),
                    options: opts,
                    created_at: p.created_at,
                },
            )
        })
        .collect())
}

/// Hydrates message rows for `viewer` (authors, attachments, reactions, polls).
/// Soft-deleted messages are returned as tombstones with empty content.
pub async fn hydrate(state: &AppState, viewer: Uuid, rows: Vec<MessageRow>) -> ApiResult<Vec<MessageItem>> {
    let db = &state.db;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let author_ids: Vec<Uuid> = rows.iter().map(|r| r.author_id).collect::<HashSet<_>>().into_iter().collect();
    let authors = users::load_users(db, &author_ids).await?;

    let attachment_rows: Vec<(Uuid, Uuid, String, String, i64, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT message_id, id, filename, content_type, size_bytes, width, height FROM attachments
         WHERE message_id = ANY($1) AND status = 'attached' ORDER BY created_at",
    )
    .bind(&ids)
    .fetch_all(db)
    .await?;
    let mut attachments: HashMap<Uuid, Vec<AttachmentRef>> = HashMap::new();
    for a in attachment_rows {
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

    let reaction_rows: Vec<(Uuid, String, i64, bool)> = sqlx::query_as(
        "SELECT message_id, emoji, count(*), bool_or(user_id = $2) FROM message_reactions
         WHERE message_id = ANY($1) GROUP BY message_id, emoji ORDER BY min(created_at)",
    )
    .bind(&ids)
    .bind(viewer)
    .fetch_all(db)
    .await?;
    let mut reactions: HashMap<Uuid, Vec<ReactionSummary>> = HashMap::new();
    for r in reaction_rows {
        reactions.entry(r.0).or_default().push(ReactionSummary { emoji: r.1, count: r.2, reacted_by_me: r.3 });
    }

    let poll_map: Vec<(Uuid, Uuid)> = sqlx::query_as("SELECT message_id, id FROM polls WHERE message_id = ANY($1)")
        .bind(&ids)
        .fetch_all(db)
        .await?;
    let poll_ids: Vec<Uuid> = poll_map.iter().map(|p| p.1).collect();
    let mut polls = load_polls(db, viewer, &poll_ids).await?;
    let poll_by_message: HashMap<Uuid, Uuid> = poll_map.into_iter().collect();

    Ok(rows
        .into_iter()
        .map(|r| {
            let author = authors.get(&r.author_id);
            let deleted = r.deleted_at.is_some();
            MessageItem {
                id: r.id,
                channel_id: r.channel_id,
                thread_id: r.thread_id,
                author_id: r.author_id,
                author_username: author.map(|a| a.username.clone()).unwrap_or_default(),
                author_display_name: author.map(|a| a.display_name.clone()).unwrap_or_default(),
                author_avatar_url: author.and_then(|a| a.avatar_url.clone()),
                content: if deleted { String::new() } else { r.content },
                reply_to_id: r.reply_to_id,
                pinned: r.pinned && !deleted,
                edited_at: r.edited_at,
                deleted_at: r.deleted_at,
                attachments: if deleted { vec![] } else { attachments.remove(&r.id).unwrap_or_default() },
                reactions: if deleted { vec![] } else { reactions.remove(&r.id).unwrap_or_default() },
                poll: if deleted { None } else { poll_by_message.get(&r.id).and_then(|p| polls.remove(p)) },
                created_at: r.created_at,
            }
        })
        .collect())
}

pub async fn load_row(db: &PgPool, message_id: Uuid) -> ApiResult<MessageRow> {
    sqlx::query_as::<_, MessageRow>(&format!("SELECT {MESSAGE_COLS} FROM messages WHERE id = $1"))
        .bind(message_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Message"))
}

pub async fn get(state: &AppState, viewer: Uuid, message_id: Uuid) -> ApiResult<MessageItem> {
    let row = load_row(&state.db, message_id).await?;
    Ok(hydrate(state, viewer, vec![row]).await?.remove(0))
}

/// Everything needed to post a message to a channel.
#[derive(Debug, Clone, Default)]
pub struct PostMessage {
    pub thread_id: Option<Uuid>,
    pub author_id: Uuid,
    pub content: String,
    pub reply_to_id: Option<Uuid>,
    pub attachment_ids: Vec<Uuid>,
    pub client_nonce: Option<String>,
    pub webhook_id: Option<Uuid>,
    /// Moderators bypass slowmode.
    pub bypass_slowmode: bool,
    /// Trusted system posts (e.g. vault share captions are still checked; webhooks are checked).
    pub skip_automod: bool,
}

/// Extracts `@username` mentions (deduplicated, max 20).
pub fn parse_mentions(content: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (i, _) in content.match_indices('@') {
        if content[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric()) {
            continue; // e-mail addresses
        }
        let name: String = content[i + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            .collect();
        let name = name.trim_end_matches(['.', '-']).to_lowercase();
        if name.len() >= 2 && !out.contains(&name) {
            out.push(name);
            if out.len() >= 20 {
                break;
            }
        }
    }
    out
}

/// Posts a channel (or thread) message. Callers must already have checked the
/// author's `SEND_MESSAGES` access (see `perms::ChannelAccess::require_send`).
pub async fn post_channel_message(state: &AppState, channel: &ChannelRow, msg: PostMessage) -> ApiResult<MessageItem> {
    let db = &state.db;
    let content = msg.content.trim().to_string();
    if content.chars().count() > MAX_CONTENT_CHARS {
        return Err(ApiError::invalid("content_too_long", "Message content exceeds 4000 characters"));
    }
    if content.is_empty() && msg.attachment_ids.is_empty() {
        return Err(ApiError::invalid("empty_message", "Message must have content or attachments"));
    }
    if matches!(channel.kind.as_str(), "voice" | "stage") {
        return Err(ApiError::invalid("wrong_channel_kind", "Cannot post text messages to a voice channel"));
    }
    let nonce = util::non_empty(msg.client_nonce.clone());
    if let Some(n) = &nonce {
        if n.len() > 64 {
            return Err(ApiError::invalid("invalid_nonce", "clientNonce must be at most 64 characters"));
        }
        let existing: Option<MessageRow> = sqlx::query_as(&format!(
            "SELECT {MESSAGE_COLS} FROM messages WHERE channel_id = $1 AND author_id = $2 AND client_nonce = $3"
        ))
        .bind(channel.id)
        .bind(msg.author_id)
        .bind(n)
        .fetch_optional(db)
        .await?;
        if let Some(row) = existing {
            return Ok(hydrate(state, msg.author_id, vec![row]).await?.remove(0));
        }
    }

    if channel.slowmode_seconds > 0 && !msg.bypass_slowmode && msg.webhook_id.is_none() {
        let last: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT max(created_at) FROM messages WHERE channel_id = $1 AND author_id = $2 AND webhook_id IS NULL",
        )
        .bind(channel.id)
        .bind(msg.author_id)
        .fetch_one(db)
        .await?;
        if let Some(last) = last {
            let wait = last + Duration::seconds(channel.slowmode_seconds as i64) - Utc::now();
            if wait > Duration::zero() {
                return Err(ApiError::too_many(format!(
                    "Slowmode is enabled; wait {} more second(s)",
                    wait.num_seconds().max(1)
                )));
            }
        }
    }

    let mut flagged = false;
    if !msg.skip_automod && !content.is_empty() {
        let outcome = automod::evaluate(db, channel.community_id, &content).await?;
        if let Some(rule) = outcome.timeout_rule {
            let until = Utc::now() + Duration::minutes(10);
            sqlx::query("UPDATE community_members SET timed_out_until = $3 WHERE community_id = $1 AND user_id = $2 AND role NOT IN ('owner', 'admin')")
                .bind(channel.community_id)
                .bind(msg.author_id)
                .bind(until)
                .execute(db)
                .await?;
            super::community::audit(
                db,
                channel.community_id,
                msg.author_id,
                "automod.timeout",
                "user",
                Some(msg.author_id.to_string()),
                Some(format!("AutoMod rule \"{rule}\"")),
                serde_json::json!({ "until": until }),
            )
            .await?;
            return Err(ApiError::invalid("automod_blocked", format!("Message blocked by AutoMod rule \"{rule}\"")));
        }
        flagged = outcome.flagged;
    }

    if let Some(reply) = msg.reply_to_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2)")
            .bind(reply)
            .bind(channel.id)
            .fetch_one(db)
            .await?;
        if !ok {
            return Err(ApiError::invalid("invalid_reply", "replyToId must reference a message in this channel"));
        }
    }

    let mut tx = db.begin().await?;
    let row: MessageRow = sqlx::query_as(&format!(
        "INSERT INTO messages (channel_id, thread_id, author_id, webhook_id, content, reply_to_id, flagged, client_nonce)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {MESSAGE_COLS}"
    ))
    .bind(channel.id)
    .bind(msg.thread_id)
    .bind(msg.author_id)
    .bind(msg.webhook_id)
    .bind(&content)
    .bind(msg.reply_to_id)
    .bind(flagged)
    .bind(&nonce)
    .fetch_one(&mut *tx)
    .await?;
    if !msg.attachment_ids.is_empty() {
        let mut ids = msg.attachment_ids.clone();
        ids.sort();
        ids.dedup();
        if ids.len() > 10 {
            return Err(ApiError::invalid("too_many_attachments", "At most 10 attachments per message"));
        }
        let res = sqlx::query(
            "UPDATE attachments SET message_id = $1, channel_id = $2, status = 'attached'
             WHERE id = ANY($3) AND uploader_id = $4 AND status IN ('uploaded', 'confirmed')
               AND message_id IS NULL AND dm_message_id IS NULL AND conversation_id IS NULL
               AND (channel_id IS NULL OR channel_id = $2)",
        )
        .bind(row.id)
        .bind(channel.id)
        .bind(&ids)
        .bind(msg.author_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() as usize != ids.len() {
            return Err(ApiError::invalid(
                "invalid_attachment",
                "Attachments must be uploaded by you, confirmed and not already attached",
            ));
        }
    }
    sqlx::query("UPDATE channels SET last_message_at = $2 WHERE id = $1")
        .bind(channel.id)
        .bind(row.created_at)
        .execute(&mut *tx)
        .await?;
    if let Some(t) = msg.thread_id {
        sqlx::query("UPDATE threads SET last_message_at = $2 WHERE id = $1")
            .bind(t)
            .bind(row.created_at)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    let item = hydrate(state, msg.author_id, vec![row]).await?.remove(0);
    state.hub.publish(&[Topic::Channel(channel.id)], &WsServerEvent::MessageCreated { message: item.clone() });
    notify_mentions_and_reply(state, channel, &item).await?;
    Ok(item)
}

/// Creates `mention` and `reply` notifications for a freshly posted message.
pub async fn notify_mentions_and_reply(state: &AppState, channel: &ChannelRow, item: &MessageItem) -> ApiResult<()> {
    let mut notified: HashSet<Uuid> = HashSet::from([item.author_id]);
    let author = if item.author_display_name.is_empty() { &item.author_username } else { &item.author_display_name };
    if let Some(reply_to) = item.reply_to_id {
        let parent_author: Option<Uuid> = sqlx::query_scalar("SELECT author_id FROM messages WHERE id = $1 AND deleted_at IS NULL")
            .bind(reply_to)
            .fetch_optional(&state.db)
            .await?;
        if let Some(target) = parent_author {
            if notified.insert(target) && crate::perms::channel_access(&state.db, channel.id, target).await.is_ok() {
                notify::notify(
                    state,
                    notify::NewNotification {
                        user_id: target,
                        kind: "reply",
                        title: format!("{author} replied in #{}", channel.name),
                        body: util::excerpt(&item.content, 200),
                        actor_id: Some(item.author_id),
                        community_id: Some(channel.community_id),
                        channel_id: Some(channel.id),
                        message_id: Some(item.id),
                        ..Default::default()
                    },
                )
                .await?;
            }
        }
    }
    let names = parse_mentions(&item.content);
    if names.is_empty() {
        return Ok(());
    }
    let targets: Vec<Uuid> = sqlx::query_scalar(
        "SELECT u.id FROM users u JOIN community_members m ON m.user_id = u.id AND m.community_id = $1
         WHERE lower(u.username) = ANY($2)",
    )
    .bind(channel.community_id)
    .bind(&names)
    .fetch_all(&state.db)
    .await?;
    for target in targets {
        if !notified.insert(target) || crate::perms::channel_access(&state.db, channel.id, target).await.is_err() {
            continue;
        }
        notify::notify(
            state,
            notify::NewNotification {
                user_id: target,
                kind: "mention",
                title: format!("{author} mentioned you in #{}", channel.name),
                body: util::excerpt(&item.content, 200),
                actor_id: Some(item.author_id),
                community_id: Some(channel.community_id),
                channel_id: Some(channel.id),
                message_id: Some(item.id),
                ..Default::default()
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mention_parsing() {
        assert_eq!(parse_mentions("hi @Alice and @bob_2. mail me@example.com @alice"), vec!["alice", "bob_2"]);
        assert!(parse_mentions("no mentions @ here").is_empty());
    }
}
