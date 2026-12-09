//! Community creation, membership and summary projection.

use std::collections::HashMap;

use kachd_protocol::{
    community::{CommunitySummary, CreateCommunityRequest},
    realtime::WsServerEvent,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    error::{is_unique_violation, ApiError, ApiResult},
    perms::{self, CommunityRow, COMMUNITY_COLS},
    realtime::Topic,
    state::AppState,
    util,
};

pub fn validate_visibility(v: &str) -> ApiResult<()> {
    if matches!(v, "public" | "private" | "invite_only") {
        Ok(())
    } else {
        Err(ApiError::invalid("invalid_visibility", "visibility must be public, private or invite_only"))
    }
}

/// Creates a community with an `@everyone` default role, the creator as `owner`
/// and a `#general` text channel. Returns the community and the general channel id.
pub async fn create_community(
    db: &PgPool,
    owner_id: Uuid,
    req: &CreateCommunityRequest,
) -> ApiResult<(CommunityRow, Uuid)> {
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::invalid("invalid_name", "Community name must be 1-100 characters"));
    }
    let visibility = req.visibility.as_deref().unwrap_or("public");
    validate_visibility(visibility)?;
    let explicit_slug = req.slug.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let base_slug = match explicit_slug {
        Some(s) => {
            let s = s.to_ascii_lowercase();
            if !(2..=48).contains(&s.len())
                || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || s.starts_with('-')
            {
                return Err(ApiError::invalid("invalid_slug", "Slug must be 2-48 characters of a-z, 0-9 and '-'"));
            }
            s
        }
        None => util::slugify(name),
    };

    for attempt in 0..6 {
        let slug = if attempt == 0 {
            base_slug.clone()
        } else if explicit_slug.is_some() {
            return Err(ApiError::conflict("slug_taken", "That community slug is already taken"));
        } else {
            format!("{}-{}", &base_slug[..base_slug.len().min(40)], util::random_alnum(5).to_ascii_lowercase())
        };
        let mut tx = db.begin().await?;
        let inserted = sqlx::query_as::<_, CommunityRow>(&format!(
            "INSERT INTO communities (slug, name, description, owner_id, visibility, topic)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {COMMUNITY_COLS}"
        ))
        .bind(&slug)
        .bind(name)
        .bind(util::non_empty(req.description.clone()))
        .bind(owner_id)
        .bind(visibility)
        .bind(util::non_empty(req.topic.clone()).map(|t| t.to_lowercase()))
        .fetch_one(&mut *tx)
        .await;
        let community = match inserted {
            Ok(c) => c,
            Err(e) if is_unique_violation(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        sqlx::query(
            "INSERT INTO community_roles (community_id, name, permissions, position, is_default) VALUES ($1, '@everyone', 0, 0, TRUE)",
        )
        .bind(community.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO community_members (community_id, user_id, role) VALUES ($1, $2, 'owner')")
            .bind(community.id)
            .bind(owner_id)
            .execute(&mut *tx)
            .await?;
        let general: Uuid = sqlx::query_scalar(
            "INSERT INTO channels (community_id, name, kind, position, category_name) VALUES ($1, 'general', 'text', 0, 'Text Channels') RETURNING id",
        )
        .bind(community.id)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO audit_logs (community_id, actor_id, action, target_type, target_id) VALUES ($1, $2, 'community.create', 'community', $3)",
        )
        .bind(community.id)
        .bind(owner_id)
        .bind(community.id.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok((community, general));
    }
    Err(ApiError::conflict("slug_taken", "Could not allocate a unique slug"))
}

/// Adds a member (idempotent). Refuses banned users. Returns `true` if newly joined.
pub async fn add_member(db: &PgPool, community_id: Uuid, user_id: Uuid, role: &str) -> ApiResult<bool> {
    let banned: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM community_bans WHERE community_id = $1 AND user_id = $2)")
            .bind(community_id)
            .bind(user_id)
            .fetch_one(db)
            .await?;
    if banned {
        return Err(ApiError::forbidden_code("banned", "You are banned from this community"));
    }
    let res = sqlx::query(
        "INSERT INTO community_members (community_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT (community_id, user_id) DO NOTHING",
    )
    .bind(community_id)
    .bind(user_id)
    .bind(role)
    .execute(db)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Removes a member and drops their realtime subscriptions to the community.
pub async fn remove_member(state: &AppState, community_id: Uuid, user_id: Uuid) -> ApiResult<bool> {
    let res = sqlx::query("DELETE FROM community_members WHERE community_id = $1 AND user_id = $2 AND role <> 'owner'")
        .bind(community_id)
        .bind(user_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM voice_participants WHERE user_id = $1 AND channel_id IN (SELECT id FROM channels WHERE community_id = $2)")
        .bind(user_id)
        .bind(community_id)
        .execute(&state.db)
        .await?;
    revoke_community_topics(state, community_id, user_id).await?;
    Ok(true)
}

pub async fn revoke_community_topics(state: &AppState, community_id: Uuid, user_id: Uuid) -> ApiResult<()> {
    let channel_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM channels WHERE community_id = $1")
        .bind(community_id)
        .fetch_all(&state.db)
        .await?;
    let mut topics: Vec<Topic> = channel_ids.into_iter().map(Topic::Channel).collect();
    topics.push(Topic::Community(community_id));
    state.hub.revoke_user_topics(user_id, &topics);
    Ok(())
}

/// Re-checks every live subscriber of a channel (after override/role changes) and
/// drops subscriptions for users who can no longer view it.
pub async fn revalidate_channel_subscribers(state: &AppState, channel_id: Uuid) -> ApiResult<()> {
    for user in state.hub.subscribers(Topic::Channel(channel_id)) {
        if perms::channel_access(&state.db, channel_id, user).await.is_err() {
            state.hub.revoke_user_topics(user, &[Topic::Channel(channel_id)]);
        }
    }
    Ok(())
}

/// Unread message counts per channel for a member (messages by others since their read marker / join).
pub async fn channel_unread_counts(db: &PgPool, user_id: Uuid, channel_ids: &[Uuid]) -> ApiResult<HashMap<Uuid, i64>> {
    if channel_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT c.id,
                (SELECT count(*) FROM messages m
                  WHERE m.channel_id = c.id AND m.thread_id IS NULL AND m.deleted_at IS NULL AND m.author_id <> $1
                    AND m.created_at > GREATEST(COALESCE(r.last_read_at, '-infinity'::timestamptz), cm.joined_at)
                    AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE b.blocker_id = $1 AND b.blocked_id = m.author_id))
         FROM channels c
         JOIN community_members cm ON cm.community_id = c.community_id AND cm.user_id = $1
         LEFT JOIN channel_reads r ON r.channel_id = c.id AND r.user_id = $1
         WHERE c.id = ANY($2)",
    )
    .bind(user_id)
    .bind(channel_ids)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Projects community rows for a viewer (membership, role, permissions, unread).
pub async fn summaries(db: &PgPool, viewer: Option<Uuid>, rows: Vec<CommunityRow>) -> ApiResult<Vec<CommunitySummary>> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let counts: HashMap<Uuid, i64> = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT community_id, count(*) FROM community_members WHERE community_id = ANY($1) GROUP BY community_id",
    )
    .bind(&ids)
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let (joined, my_role, my_permissions, unread_count) = match viewer {
            None => (false, None, 0, 0),
            Some(uid) => match perms::member_ctx(db, r.id, uid).await? {
                None => (false, None, 0, 0),
                Some(m) => {
                    let channels = perms::viewable_channels(db, uid, Some(r.id)).await?;
                    let ids: Vec<Uuid> = channels.iter().map(|(c, _)| c.id).collect();
                    let unread: i64 = channel_unread_counts(db, uid, &ids).await?.values().sum();
                    (true, Some(m.role.clone()), m.permissions() & kachd_protocol::Permission::ALL, unread)
                }
            },
        };
        out.push(CommunitySummary {
            id: r.id,
            slug: r.slug,
            name: r.name,
            description: r.description,
            icon_url: r.icon_url,
            banner_url: r.banner_url,
            owner_id: r.owner_id,
            visibility: r.visibility,
            topic: r.topic,
            member_count: counts.get(&r.id).copied().unwrap_or(0),
            unread_count,
            joined,
            my_role,
            my_permissions,
            created_at: r.created_at,
        });
    }
    Ok(out)
}

pub async fn summary(db: &PgPool, viewer: Option<Uuid>, row: CommunityRow) -> ApiResult<CommunitySummary> {
    Ok(summaries(db, viewer, vec![row]).await?.remove(0))
}

/// Writes an audit-log entry.
pub async fn audit(
    db: &PgPool,
    community_id: Uuid,
    actor_id: Uuid,
    action: &str,
    target_type: &str,
    target_id: Option<String>,
    reason: Option<String>,
    metadata: serde_json::Value,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO audit_logs (community_id, actor_id, action, target_type, target_id, reason, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(community_id)
    .bind(actor_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(reason)
    .bind(metadata)
    .execute(db)
    .await?;
    Ok(())
}

/// Broadcasts a channel create/update to the community topic.
pub fn publish_channel_updated(state: &AppState, channel: &perms::ChannelRow) {
    state.hub.publish(
        &[Topic::Community(channel.community_id), Topic::Channel(channel.id)],
        &WsServerEvent::ChannelUpdated { channel: channel.to_info(0) },
    );
}
