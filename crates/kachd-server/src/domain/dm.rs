//! DM conversation primitives shared by DMs, group DMs, calls and the MLS DS.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ConversationRow {
    pub id: Uuid,
    pub kind: String,
    pub name: Option<String>,
    pub owner_id: Option<Uuid>,
    pub mls_group_id: Option<String>,
    pub encryption_mode: String,
    pub last_message_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub const CONVERSATION_COLS: &str =
    "id, kind, name, owner_id, mls_group_id, encryption_mode, last_message_at, created_at";

/// Canonical key for a 1:1 conversation between two users (order independent).
pub fn direct_key(a: Uuid, b: Uuid) -> String {
    let (x, y) = if a < b { (a, b) } else { (b, a) };
    format!("{x}:{y}")
}

/// Returns the 1:1 conversation between `a` and `b`, creating it if needed.
/// Callers are responsible for block checks.
pub async fn get_or_create_direct(db: &PgPool, a: Uuid, b: Uuid) -> ApiResult<Uuid> {
    if a == b {
        return Err(ApiError::invalid("invalid_peer", "Cannot open a DM with yourself"));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND disabled_at IS NULL)")
        .bind(b)
        .fetch_one(db)
        .await?;
    if !exists {
        return Err(ApiError::not_found("User"));
    }
    let key = direct_key(a, b);
    let mut tx = db.begin().await?;
    let created: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO dm_conversations (kind, direct_key) VALUES ('direct', $1) ON CONFLICT (direct_key) DO NOTHING RETURNING id",
    )
    .bind(&key)
    .fetch_optional(&mut *tx)
    .await?;
    let id = match created {
        Some(id) => {
            sqlx::query("INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)")
                .bind(id)
                .bind(a)
                .bind(b)
                .execute(&mut *tx)
                .await?;
            id
        }
        None => sqlx::query_scalar("SELECT id FROM dm_conversations WHERE direct_key = $1")
            .bind(&key)
            .fetch_one(&mut *tx)
            .await?,
    };
    tx.commit().await?;
    Ok(id)
}

pub async fn load_conversation(db: &PgPool, id: Uuid) -> ApiResult<ConversationRow> {
    sqlx::query_as::<_, ConversationRow>(&format!("SELECT {CONVERSATION_COLS} FROM dm_conversations WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Conversation"))
}

/// Requires that `user_id` is an active participant; 404 otherwise (no existence leak).
pub async fn require_participant(db: &PgPool, conversation_id: Uuid, user_id: Uuid) -> ApiResult<ConversationRow> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = $1 AND user_id = $2 AND left_at IS NULL)",
    )
    .bind(conversation_id)
    .bind(user_id)
    .fetch_one(db)
    .await?;
    if !ok {
        return Err(ApiError::not_found("Conversation"));
    }
    load_conversation(db, conversation_id).await
}

/// Active participant ids, oldest first.
pub async fn active_participants(db: &PgPool, conversation_id: Uuid) -> ApiResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT user_id FROM dm_participants WHERE conversation_id = $1 AND left_at IS NULL ORDER BY joined_at, user_id",
    )
    .bind(conversation_id)
    .fetch_all(db)
    .await?)
}

/// For a 1:1 conversation, the other participant.
pub async fn direct_peer(db: &PgPool, conversation_id: Uuid, me: Uuid) -> ApiResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT p.user_id FROM dm_participants p JOIN dm_conversations c ON c.id = p.conversation_id
         WHERE p.conversation_id = $1 AND c.kind = 'direct' AND p.user_id <> $2",
    )
    .bind(conversation_id)
    .bind(me)
    .fetch_optional(db)
    .await?)
}
