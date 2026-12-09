//! Community / channel authorization built on `kachd_protocol::permissions`.
//!
//! The shared protocol bitfield (bits 0‥15) carries management permissions. The
//! server adds two *channel access* bits above that range, which every member
//! receives implicitly and which channel overrides can deny/allow per role:
//!
//! * [`VIEW_CHANNEL`] – see the channel and read its messages (all members).
//! * [`SEND_MESSAGES`] – post, react and vote (all members except `viewer`).
//!
//! Community owners/admins bypass channel overrides (via
//! `compute_channel_permissions`). Banned users are not members. Timed-out
//! members keep read access but lose [`SEND_MESSAGES`].

use chrono::{DateTime, Utc};
use kachd_protocol::permissions::{compute_channel_permissions, ChannelOverride, Permission, RolePermissions};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

pub const VIEW_CHANNEL: u64 = 1 << 16;
pub const SEND_MESSAGES: u64 = 1 << 17;

/// Implicit channel-access bits granted by a legacy member role.
pub fn implicit_bits(role: &str) -> u64 {
    match role {
        "viewer" => VIEW_CHANNEL,
        "owner" | "admin" | "moderator" | "member" => VIEW_CHANNEL | SEND_MESSAGES,
        _ => 0,
    }
}

pub fn is_valid_legacy_role(role: &str) -> bool {
    matches!(role, "owner" | "admin" | "moderator" | "member" | "viewer")
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CommunityRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub icon_url: Option<String>,
    pub banner_url: Option<String>,
    pub owner_id: Uuid,
    pub visibility: String,
    pub topic: Option<String>,
    pub created_at: DateTime<Utc>,
}

pub const COMMUNITY_COLS: &str =
    "id, slug, name, description, icon_url, banner_url, owner_id, visibility, topic, created_at";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ChannelRow {
    pub id: Uuid,
    pub community_id: Uuid,
    pub category_name: Option<String>,
    pub name: String,
    pub topic: Option<String>,
    pub kind: String,
    pub position: i32,
    pub nsfw: bool,
    pub slowmode_seconds: i32,
    pub last_message_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub const CHANNEL_COLS: &str =
    "id, community_id, category_name, name, topic, kind, position, nsfw, slowmode_seconds, last_message_at, created_at";

impl ChannelRow {
    pub fn to_info(&self, unread_count: i64) -> kachd_protocol::community::ChannelInfo {
        kachd_protocol::community::ChannelInfo {
            id: self.id,
            community_id: self.community_id,
            category_name: self.category_name.clone(),
            name: self.name.clone(),
            topic: self.topic.clone(),
            kind: self.kind.clone(),
            position: self.position,
            nsfw: self.nsfw,
            slowmode_seconds: self.slowmode_seconds,
            unread_count,
            last_message_at: self.last_message_at,
            created_at: self.created_at,
        }
    }
}

/// A caller's membership in one community.
#[derive(Debug, Clone)]
pub struct MemberCtx {
    pub member_id: Uuid,
    pub community_id: Uuid,
    pub user_id: Uuid,
    pub role: String,
    /// Explicitly assigned custom role ids.
    pub role_ids: Vec<Uuid>,
    /// The community's `@everyone` default role id.
    pub default_role_id: Option<Uuid>,
    /// Permission masks of the default role + assigned roles.
    pub role_masks: Vec<u64>,
    pub timed_out_until: Option<DateTime<Utc>>,
}

impl MemberCtx {
    /// Community-level permissions (legacy role ∪ roles ∪ implicit channel bits).
    pub fn permissions(&self) -> u64 {
        let mut masks = self.role_masks.clone();
        masks.push(implicit_bits(&self.role));
        compute_channel_permissions(&self.role, &masks, &[])
    }

    pub fn has(&self, perm: u64) -> bool {
        Permission::has(self.permissions(), perm)
    }

    pub fn require(&self, perm: u64, what: &str) -> ApiResult<()> {
        if self.has(perm) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!("Missing permission to {what}")))
        }
    }

    pub fn is_owner(&self) -> bool {
        self.role == "owner"
    }

    pub fn is_admin_or_owner(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "admin")
    }

    pub fn is_timed_out(&self) -> bool {
        self.timed_out_until.is_some_and(|t| t > Utc::now())
    }

    /// Role ids whose channel overrides apply to this member.
    pub fn override_role_ids(&self) -> Vec<Uuid> {
        let mut ids = self.role_ids.clone();
        if let Some(d) = self.default_role_id {
            ids.push(d);
        }
        ids
    }

    /// Hierarchy check for moderation: actor must strictly outrank target.
    pub fn outranks(&self, target: &MemberCtx) -> bool {
        RolePermissions::legacy_position(&self.role) > RolePermissions::legacy_position(&target.role)
    }
}

#[derive(sqlx::FromRow)]
struct MemberRow {
    member_id: Uuid,
    role: String,
    timed_out_until: Option<DateTime<Utc>>,
}

pub async fn load_community(db: &PgPool, community_id: Uuid) -> ApiResult<CommunityRow> {
    sqlx::query_as::<_, CommunityRow>(&format!("SELECT {COMMUNITY_COLS} FROM communities WHERE id = $1"))
        .bind(community_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Community"))
}

/// Membership context, or `None` if the user is not a member.
pub async fn member_ctx(db: &PgPool, community_id: Uuid, user_id: Uuid) -> ApiResult<Option<MemberCtx>> {
    let row: Option<MemberRow> = sqlx::query_as(
        "SELECT id AS member_id, role, timed_out_until FROM community_members WHERE community_id = $1 AND user_id = $2",
    )
    .bind(community_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let roles: Vec<(Uuid, i64, bool)> = sqlx::query_as(
        "SELECT r.id, r.permissions, r.is_default FROM community_roles r
         WHERE r.community_id = $1
           AND (r.is_default OR r.id IN (SELECT role_id FROM member_roles WHERE member_id = $2))",
    )
    .bind(community_id)
    .bind(row.member_id)
    .fetch_all(db)
    .await?;
    Ok(Some(MemberCtx {
        member_id: row.member_id,
        community_id,
        user_id,
        role: row.role,
        role_ids: roles.iter().filter(|r| !r.2).map(|r| r.0).collect(),
        default_role_id: roles.iter().find(|r| r.2).map(|r| r.0),
        role_masks: roles.iter().map(|r| r.1 as u64).collect(),
        timed_out_until: row.timed_out_until,
    }))
}

/// Requires membership; 404 if the community does not exist, 403 otherwise.
pub async fn require_member(db: &PgPool, community_id: Uuid, user_id: Uuid) -> ApiResult<MemberCtx> {
    match member_ctx(db, community_id, user_id).await? {
        Some(m) => Ok(m),
        None => {
            load_community(db, community_id).await?;
            Err(ApiError::forbidden_code("not_member", "You are not a member of this community"))
        }
    }
}

pub async fn load_channel(db: &PgPool, channel_id: Uuid) -> ApiResult<ChannelRow> {
    sqlx::query_as::<_, ChannelRow>(&format!("SELECT {CHANNEL_COLS} FROM channels WHERE id = $1"))
        .bind(channel_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Channel"))
}

pub async fn channel_overrides(db: &PgPool, channel_id: Uuid) -> ApiResult<Vec<(Uuid, ChannelOverride)>> {
    let rows: Vec<(Uuid, i64, i64)> =
        sqlx::query_as("SELECT role_id, allow_bits, deny_bits FROM channel_permission_overrides WHERE channel_id = $1")
            .bind(channel_id)
            .fetch_all(db)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(r, a, d)| (r, ChannelOverride { role_id: r.to_string(), allow: a as u64, deny: d as u64 }))
        .collect())
}

/// Effective permissions of `member` in a channel with the given overrides.
pub fn effective_channel_perms(member: &MemberCtx, overrides: &[(Uuid, ChannelOverride)]) -> u64 {
    let applicable = member.override_role_ids();
    let ovs: Vec<ChannelOverride> =
        overrides.iter().filter(|(r, _)| applicable.contains(r)).map(|(_, o)| o.clone()).collect();
    let mut masks = member.role_masks.clone();
    masks.push(implicit_bits(&member.role));
    let mut perms = compute_channel_permissions(&member.role, &masks, &ovs);
    if member.is_timed_out() {
        perms &= !SEND_MESSAGES;
    }
    perms
}

/// A caller's resolved access to one channel.
#[derive(Debug, Clone)]
pub struct ChannelAccess {
    pub channel: ChannelRow,
    pub member: MemberCtx,
    pub perms: u64,
}

impl ChannelAccess {
    pub fn has(&self, perm: u64) -> bool {
        Permission::has(self.perms, perm)
    }

    pub fn require(&self, perm: u64, what: &str) -> ApiResult<()> {
        if self.has(perm) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!("Missing permission to {what}")))
        }
    }

    /// Posting / reacting / voting: refuses timed-out members with a clear code.
    pub fn require_send(&self) -> ApiResult<()> {
        if self.member.is_timed_out() {
            return Err(ApiError::forbidden_code("timed_out", "You are timed out in this community"));
        }
        self.require(SEND_MESSAGES, "send messages in this channel")
    }
}

/// Resolves channel access; requires membership and `VIEW_CHANNEL`.
pub async fn channel_access(db: &PgPool, channel_id: Uuid, user_id: Uuid) -> ApiResult<ChannelAccess> {
    let channel = load_channel(db, channel_id).await?;
    let member = require_member(db, channel.community_id, user_id).await?;
    let overrides = channel_overrides(db, channel_id).await?;
    let perms = effective_channel_perms(&member, &overrides);
    if !Permission::has(perms, VIEW_CHANNEL) {
        return Err(ApiError::not_found("Channel"));
    }
    Ok(ChannelAccess { channel, member, perms })
}

/// Every channel the user can view (optionally limited to one community), with perms.
pub async fn viewable_channels(
    db: &PgPool,
    user_id: Uuid,
    community_id: Option<Uuid>,
) -> ApiResult<Vec<(ChannelRow, u64)>> {
    let communities: Vec<Uuid> = match community_id {
        Some(c) => vec![c],
        None => sqlx::query_scalar("SELECT community_id FROM community_members WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(db)
            .await?,
    };
    let mut out = Vec::new();
    for cid in communities {
        let Some(member) = member_ctx(db, cid, user_id).await? else { continue };
        let channels: Vec<ChannelRow> = sqlx::query_as(&format!(
            "SELECT {CHANNEL_COLS} FROM channels WHERE community_id = $1 ORDER BY position, created_at"
        ))
        .bind(cid)
        .fetch_all(db)
        .await?;
        let ids: Vec<Uuid> = channels.iter().map(|c| c.id).collect();
        let ovs: Vec<(Uuid, Uuid, i64, i64)> = sqlx::query_as(
            "SELECT channel_id, role_id, allow_bits, deny_bits FROM channel_permission_overrides WHERE channel_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(db)
        .await?;
        for ch in channels {
            let these: Vec<(Uuid, ChannelOverride)> = ovs
                .iter()
                .filter(|o| o.0 == ch.id)
                .map(|o| (o.1, ChannelOverride { role_id: o.1.to_string(), allow: o.2 as u64, deny: o.3 as u64 }))
                .collect();
            let p = effective_channel_perms(&member, &these);
            if Permission::has(p, VIEW_CHANNEL) {
                out.push((ch, p));
            }
        }
    }
    Ok(out)
}

/// Does either user block the other?
pub async fn is_blocked_either(db: &PgPool, a: Uuid, b: Uuid) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_blocks
                       WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1))",
    )
    .bind(a)
    .bind(b)
    .fetch_one(db)
    .await?)
}

/// User ids the caller blocks or is blocked by (excluded from DMs, search, feeds).
pub async fn block_set(db: &PgPool, user_id: Uuid) -> ApiResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT blocked_id FROM user_blocks WHERE blocker_id = $1
         UNION SELECT blocker_id FROM user_blocks WHERE blocked_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(role: &str, default_role: Uuid, extra: Vec<(Uuid, u64)>) -> MemberCtx {
        let mut masks = vec![0];
        masks.extend(extra.iter().map(|e| e.1));
        MemberCtx {
            member_id: Uuid::new_v4(),
            community_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            role: role.into(),
            role_ids: extra.iter().map(|e| e.0).collect(),
            default_role_id: Some(default_role),
            role_masks: masks,
            timed_out_until: None,
        }
    }

    #[test]
    fn private_channel_via_everyone_deny_and_role_allow() {
        let everyone = Uuid::new_v4();
        let staff = Uuid::new_v4();
        let ovs = vec![
            (everyone, ChannelOverride { role_id: everyone.to_string(), allow: 0, deny: VIEW_CHANNEL }),
            (staff, ChannelOverride { role_id: staff.to_string(), allow: VIEW_CHANNEL, deny: 0 }),
        ];
        let plain = member("member", everyone, vec![]);
        assert!(!Permission::has(effective_channel_perms(&plain, &ovs), VIEW_CHANNEL));
        let staffer = member("member", everyone, vec![(staff, 0)]);
        assert!(Permission::has(effective_channel_perms(&staffer, &ovs), VIEW_CHANNEL));
        let admin = member("admin", everyone, vec![]);
        assert!(Permission::has(effective_channel_perms(&admin, &ovs), VIEW_CHANNEL));
    }

    #[test]
    fn viewers_cannot_send_and_timeouts_strip_send() {
        let everyone = Uuid::new_v4();
        let viewer = member("viewer", everyone, vec![]);
        let p = effective_channel_perms(&viewer, &[]);
        assert!(Permission::has(p, VIEW_CHANNEL) && !Permission::has(p, SEND_MESSAGES));
        let mut m = member("member", everyone, vec![]);
        m.timed_out_until = Some(Utc::now() + chrono::Duration::minutes(5));
        assert!(!Permission::has(effective_channel_perms(&m, &[]), SEND_MESSAGES));
    }
}
