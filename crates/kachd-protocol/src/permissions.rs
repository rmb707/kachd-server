//! Discord-style bitfield permissions matching `packages/shared/src/permissions.ts`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Permission(pub u64);

impl Permission {
    pub const MANAGE_COMMUNITY: u64 = 1 << 0;
    pub const MANAGE_CHANNELS: u64 = 1 << 1;
    pub const MANAGE_ROLES: u64 = 1 << 2;
    pub const KICK_MEMBERS: u64 = 1 << 3;
    pub const BAN_MEMBERS: u64 = 1 << 4;
    pub const DELETE_FILES: u64 = 1 << 5;
    pub const UPLOAD_FILES: u64 = 1 << 6;
    pub const DOWNLOAD_FILES: u64 = 1 << 7;
    pub const CREATE_INVITES: u64 = 1 << 8;
    pub const DELETE_MESSAGES: u64 = 1 << 9;
    pub const SELL_CONTENT: u64 = 1 << 10;
    pub const MANAGE_SALES: u64 = 1 << 11;
    pub const VIEW_ANALYTICS: u64 = 1 << 12;
    pub const USE_MUSIC: u64 = 1 << 13;
    pub const MANAGE_MUSIC: u64 = 1 << 14;
    pub const CREATE_CLIPS: u64 = 1 << 15;

    pub const ALL: u64 = 0xFFFF;

    #[inline]
    pub fn has(mask: u64, perm: u64) -> bool {
        (mask & perm) == perm
    }

    #[inline]
    pub fn add(mask: u64, perm: u64) -> u64 {
        mask | perm
    }

    #[inline]
    pub fn remove(mask: u64, perm: u64) -> u64 {
        mask & !perm
    }
}

pub struct RolePermissions;

impl RolePermissions {
    pub const OWNER: u64 = Permission::ALL;
    pub const ADMIN: u64 = Permission::ALL & !Permission::MANAGE_COMMUNITY;
    pub const MODERATOR: u64 = Permission::MANAGE_CHANNELS
        | Permission::KICK_MEMBERS
        | Permission::BAN_MEMBERS
        | Permission::DELETE_FILES
        | Permission::DELETE_MESSAGES
        | Permission::UPLOAD_FILES
        | Permission::DOWNLOAD_FILES
        | Permission::CREATE_INVITES;
    pub const MEMBER: u64 =
        Permission::UPLOAD_FILES | Permission::DOWNLOAD_FILES | Permission::CREATE_INVITES;
    pub const VIEWER: u64 = Permission::DOWNLOAD_FILES;

    pub fn for_legacy_role(role: &str) -> u64 {
        match role {
            "owner" => Self::OWNER,
            "admin" => Self::ADMIN,
            "moderator" => Self::MODERATOR,
            "member" => Self::MEMBER,
            "viewer" => Self::VIEWER,
            _ => 0,
        }
    }

    pub fn legacy_position(role: &str) -> i32 {
        match role {
            "owner" => 999,
            "admin" => 100,
            "moderator" => 50,
            "member" => 1,
            "viewer" => 0,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelOverride {
    pub role_id: String,
    pub allow: u64,
    pub deny: u64,
}

/// Computes effective channel permissions matching `apps/web/src/lib/permissions.ts`.
pub fn compute_channel_permissions(
    legacy_role: &str,
    base_role_masks: &[u64],
    overrides: &[ChannelOverride],
) -> u64 {
    let mut base = RolePermissions::for_legacy_role(legacy_role);
    for m in base_role_masks {
        base |= *m;
    }
    if legacy_role == "owner" || legacy_role == "admin" {
        return base;
    }
    let mut total_allow = 0u64;
    let mut total_deny = 0u64;
    for o in overrides {
        total_allow |= o.allow;
        total_deny |= o.deny;
    }
    (base & !total_deny) | total_allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_roles_match_typescript_bits() {
        assert_eq!(RolePermissions::OWNER, 0xFFFF);
        assert_eq!(RolePermissions::ADMIN, 0xFFFE);
        assert!(Permission::has(RolePermissions::MODERATOR, Permission::KICK_MEMBERS));
        assert!(!Permission::has(RolePermissions::MODERATOR, Permission::MANAGE_ROLES));
        assert!(Permission::has(RolePermissions::MEMBER, Permission::UPLOAD_FILES));
        assert!(!Permission::has(RolePermissions::VIEWER, Permission::UPLOAD_FILES));
    }

    #[test]
    fn owner_and_admin_bypass_channel_overrides() {
        let ov = [ChannelOverride {
            role_id: "r1".into(),
            allow: 0,
            deny: Permission::DELETE_MESSAGES | Permission::DOWNLOAD_FILES,
        }];
        let admin = compute_channel_permissions("admin", &[], &ov);
        assert!(Permission::has(admin, Permission::DELETE_MESSAGES));
        let member = compute_channel_permissions("member", &[], &ov);
        assert!(!Permission::has(member, Permission::DOWNLOAD_FILES));
    }
}
