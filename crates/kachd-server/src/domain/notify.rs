//! Notification inbox writes (+ realtime fan-out) and unread counters.

use chrono::{DateTime, Utc};
use kachd_protocol::{notifications::NotificationItem, realtime::WsServerEvent};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{error::ApiResult, realtime::Topic, state::AppState, util};

#[derive(Debug, Clone, Default)]
pub struct NewNotification {
    pub user_id: Uuid,
    /// "mention" | "reply" | "dm" | "invite" | "friend_request" | "call" | "moderation" | "system"
    pub kind: &'static str,
    pub title: String,
    pub body: String,
    pub actor_id: Option<Uuid>,
    pub community_id: Option<Uuid>,
    pub channel_id: Option<Uuid>,
    pub conversation_id: Option<Uuid>,
    pub message_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
pub struct NotificationRow {
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub community_id: Option<Uuid>,
    pub channel_id: Option<Uuid>,
    pub conversation_id: Option<Uuid>,
    pub message_id: Option<Uuid>,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub const NOTIFICATION_COLS: &str =
    "id, kind, title, body, community_id, channel_id, conversation_id, message_id, read_at, created_at";

impl NotificationRow {
    pub fn item(self) -> NotificationItem {
        NotificationItem {
            id: self.id,
            kind: self.kind,
            title: self.title,
            body: self.body,
            community_id: self.community_id,
            channel_id: self.channel_id,
            conversation_id: self.conversation_id,
            message_id: self.message_id,
            read: self.read_at.is_some(),
            created_at: self.created_at,
        }
    }
}

/// Which `account_settings` column gates a notification kind (`None` = always delivered).
fn setting_column(kind: &str) -> Option<&'static str> {
    match kind {
        "mention" => Some("notify_mentions"),
        "reply" => Some("notify_replies"),
        "dm" => Some("notify_dms"),
        "invite" => Some("notify_invites"),
        "friend_request" => Some("notify_friend_requests"),
        "call" => Some("notify_calls"),
        _ => None,
    }
}

/// Serialize DM inbox creation with the read marker for just this recipient and
/// conversation. The participant exists even before the very first read. The
/// *next* statement sees a read or insert committed while we waited for the lock.
pub(crate) async fn lock_dm_inbox(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation: Uuid,
    user: Uuid,
) -> ApiResult<bool> {
    let participant = sqlx::query(
        "SELECT 1 FROM dm_participants
         WHERE conversation_id=$1 AND user_id=$2 AND left_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(conversation)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(participant.is_some())
}

/// Creates a notification unless the recipient is the actor, either side blocks the
/// other, or the recipient disabled this kind. Publishes `notification_created`
/// and `unread_updated` to the recipient's live connections.
pub async fn notify(state: &AppState, n: NewNotification) -> ApiResult<Option<NotificationItem>> {
    if n.actor_id == Some(n.user_id) {
        return Ok(None);
    }
    if let Some(actor) = n.actor_id {
        if crate::perms::is_blocked_either(&state.db, n.user_id, actor).await? {
            return Ok(None);
        }
    }
    if let Some(col) = setting_column(n.kind) {
        // Column name comes from the static match above, never from input.
        let enabled: Option<bool> =
            sqlx::query_scalar(&format!("SELECT {col} FROM account_settings WHERE user_id = $1"))
                .bind(n.user_id)
                .fetch_optional(&state.db)
                .await?;
        if enabled == Some(false) {
            return Ok(None);
        }
    }
    let sql = format!(
        "WITH inbox AS (
            INSERT INTO notifications (user_id, kind, title, body, actor_id, community_id, channel_id, conversation_id, message_id)
            SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
            WHERE $2 <> 'dm' OR NOT EXISTS (
                SELECT 1 FROM dm_reads r JOIN dm_messages m ON m.conversation_id=r.conversation_id
                WHERE r.conversation_id=$8 AND r.user_id=$1 AND m.id=$9 AND m.seq <= r.last_read_seq
            ) RETURNING {NOTIFICATION_COLS}
         ), queued AS (
            INSERT INTO push_outbox (notification_id,device_id,session_id)
            SELECT inbox.id, d.id, d.session_id FROM inbox CROSS JOIN push_devices d
            WHERE d.user_id=$1 AND d.session_id IS NOT NULL AND d.platform=ANY($10::text[])
            FOR KEY SHARE OF d
         ) SELECT * FROM inbox"
    );
    let insert = sqlx::query_as::<_, NotificationRow>(&sql)
        .bind(n.user_id)
        .bind(n.kind)
        .bind(util::excerpt(&n.title, 200))
        .bind(util::excerpt(&n.body, 500))
        .bind(n.actor_id)
        .bind(n.community_id)
        .bind(n.channel_id)
        .bind(n.conversation_id)
        .bind(n.message_id)
        .bind(
            ["ios", "macos", "android"]
                .into_iter()
                .filter(|p| state.config.push.supports(p))
                .collect::<Vec<_>>(),
        );
    let row = if let ("dm", Some(conversation), Some(_)) = (n.kind, n.conversation_id, n.message_id) {
        // Realtime delivery precedes fan-out. Don't resurrect an alert if the
        // recipient has already read this message from another connection.
        let mut tx = state.db.begin().await?;
        if !lock_dm_inbox(&mut tx, conversation, n.user_id).await? {
            return Ok(None);
        }
        let Some(row) = insert.fetch_optional(&mut *tx).await? else {
            return Ok(None);
        };
        tx.commit().await?;
        row
    } else {
        insert.fetch_one(&state.db).await?
    };
    let item = row.item();
    state.hub.publish(&[Topic::User(n.user_id)], &WsServerEvent::NotificationCreated { notification: item.clone() });
    publish_unread(state, n.user_id).await?;
    Ok(Some(item))
}

/// `(unread_notifications, unread_dms)` for a user.
pub async fn unread_counts(db: &PgPool, user_id: Uuid) -> ApiResult<(i64, i64)> {
    let notifications: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notifications WHERE user_id = $1 AND read_at IS NULL")
            .bind(user_id)
            .fetch_one(db)
            .await?;
    let dms: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dm_messages m
         JOIN dm_participants p ON p.conversation_id = m.conversation_id AND p.user_id = $1 AND p.left_at IS NULL
         LEFT JOIN dm_reads r ON r.conversation_id = m.conversation_id AND r.user_id = $1
         WHERE m.sender_id <> $1 AND m.deleted_at IS NULL AND m.seq > COALESCE(r.last_read_seq, 0)
           AND NOT EXISTS (SELECT 1 FROM user_blocks b
                           WHERE (b.blocker_id = $1 AND b.blocked_id = m.sender_id)
                              OR (b.blocker_id = m.sender_id AND b.blocked_id = $1))",
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok((notifications, dms))
}

pub async fn publish_unread(state: &AppState, user_id: Uuid) -> ApiResult<()> {
    if !state.hub.is_online(user_id) {
        return Ok(());
    }
    let (unread_notifications, unread_dms) = unread_counts(&state.db, user_id).await?;
    state
        .hub
        .publish(&[Topic::User(user_id)], &WsServerEvent::UnreadUpdated { unread_notifications, unread_dms });
    Ok(())
}
