//! User rows and protocol projections.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use kachd_protocol::{auth::UserSummary, dm::FriendUser};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: Option<String>,
    pub username: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub banner_url: Option<String>,
    pub bio: Option<String>,
    pub status: String,
    pub custom_status: Option<String>,
    pub is_instance_owner: bool,
    pub created_at: DateTime<Utc>,
}

pub const USER_COLS: &str =
    "id, email, username, display_name, avatar_url, banner_url, bio, status, custom_status, is_instance_owner, created_at";

impl UserRow {
    /// `include_email` is true only for the account owner.
    pub fn summary(&self, include_email: bool) -> UserSummary {
        UserSummary {
            id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            email: if include_email { self.email.clone() } else { None },
            avatar_url: self.avatar_url.clone(),
            banner_url: self.banner_url.clone(),
            bio: self.bio.clone(),
            status: self.status.clone(),
            custom_status: self.custom_status.clone(),
            is_instance_owner: self.is_instance_owner,
            created_at: self.created_at,
        }
    }

    pub fn friend_user(&self) -> FriendUser {
        FriendUser {
            user_id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            avatar_url: self.avatar_url.clone(),
            status: self.status.clone(),
            custom_status: self.custom_status.clone(),
        }
    }
}

pub async fn load_user(db: &PgPool, id: Uuid) -> ApiResult<UserRow> {
    sqlx::query_as::<_, UserRow>(&format!("SELECT {USER_COLS} FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::not_found("User"))
}

pub async fn load_users(db: &PgPool, ids: &[Uuid]) -> ApiResult<HashMap<Uuid, UserRow>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<UserRow> = sqlx::query_as(&format!("SELECT {USER_COLS} FROM users WHERE id = ANY($1)"))
        .bind(ids)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(|r| (r.id, r)).collect())
}

pub async fn find_by_username(db: &PgPool, username: &str) -> ApiResult<Option<UserRow>> {
    Ok(sqlx::query_as::<_, UserRow>(&format!("SELECT {USER_COLS} FROM users WHERE lower(username) = lower($1)"))
        .bind(username.trim().trim_start_matches('@'))
        .fetch_optional(db)
        .await?)
}

/// Validates a username: 2–32 chars of `[A-Za-z0-9_.-]`, starting alphanumeric.
pub fn validate_username(u: &str) -> ApiResult<()> {
    let ok = (2..=32).contains(&u.len())
        && u.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid(
            "invalid_username",
            "Username must be 2-32 characters of letters, digits, '_', '.' or '-' and start with a letter or digit",
        ))
    }
}

pub fn validate_email(e: &str) -> ApiResult<()> {
    let ok = e.len() <= 254
        && e.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
        && !e.chars().any(char::is_whitespace);
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid("invalid_email", "Email address is not valid"))
    }
}
