//! Custom community roles (bitfield permissions). `@everyone` is the default role.

use axum::{
    extract::State,
    routing::{get, patch},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    community::{CommunityRole, CreateRoleRequest, UpdateRoleRequest},
    Permission,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{channels::ASSIGNABLE_BITS, communities::revalidate_community_channels};
use crate::{
    auth::AuthUser,
    domain::community as dc,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms::{self, MemberCtx},
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/communities/{id}/roles", get(list).post(create))
        .route("/api/v1/communities/{id}/roles/{role_id}", patch(update).delete(delete_one))
}

#[derive(sqlx::FromRow)]
pub(crate) struct RoleRow {
    pub id: Uuid,
    pub community_id: Uuid,
    pub name: String,
    pub color: Option<String>,
    pub permissions: i64,
    pub position: i32,
    pub is_default: bool,
    pub created_at: DateTime<Utc>,
}

pub(crate) const ROLE_COLS: &str = "id, community_id, name, color, permissions, position, is_default, created_at";

impl From<RoleRow> for CommunityRole {
    fn from(r: RoleRow) -> Self {
        CommunityRole {
            id: r.id,
            community_id: r.community_id,
            name: r.name,
            color: r.color,
            permissions: r.permissions as u64,
            position: r.position,
            is_default: r.is_default,
            created_at: r.created_at,
        }
    }
}

fn validate_color(c: &Option<String>) -> ApiResult<Option<String>> {
    match c.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let ok = s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit());
            if ok {
                Ok(Some(s.to_ascii_lowercase()))
            } else {
                Err(ApiError::invalid("invalid_color", "color must be #RRGGBB"))
            }
        }
    }
}

/// Mask must use known bits, and non-owners may only grant bits they hold.
pub(crate) fn check_mask(actor: &MemberCtx, mask: u64) -> ApiResult<()> {
    if mask & !ASSIGNABLE_BITS != 0 {
        return Err(ApiError::invalid("invalid_permissions", "permissions contains unknown bits"));
    }
    if !actor.is_owner() && mask & !actor.permissions() != 0 {
        return Err(ApiError::forbidden("You cannot grant permissions you do not have"));
    }
    Ok(())
}

async fn load_role(state: &AppState, community_id: Uuid, role_id: Uuid) -> ApiResult<RoleRow> {
    sqlx::query_as::<_, RoleRow>(&format!("SELECT {ROLE_COLS} FROM community_roles WHERE id = $1 AND community_id = $2"))
        .bind(role_id)
        .bind(community_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Role"))
}

async fn list(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<CommunityRole>> {
    perms::require_member(&state.db, id, user.user_id).await?;
    let rows: Vec<RoleRow> =
        sqlx::query_as(&format!("SELECT {ROLE_COLS} FROM community_roles WHERE community_id = $1 ORDER BY position DESC, created_at"))
            .bind(id)
            .fetch_all(&state.db)
            .await?;
    ok(rows.into_iter().map(Into::into).collect())
}

async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateRoleRequest>,
) -> Reply<CommunityRole> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_ROLES, "manage roles")?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.eq_ignore_ascii_case("@everyone") {
        return Err(ApiError::invalid("invalid_name", "Role name must be 1-64 characters and not @everyone"));
    }
    check_mask(&actor, req.permissions)?;
    let color = validate_color(&req.color)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM community_roles WHERE community_id = $1").bind(id).fetch_one(&state.db).await?;
    if count >= 250 {
        return Err(ApiError::forbidden_code("role_limit", "A community may have at most 250 roles"));
    }
    let row: RoleRow = sqlx::query_as(&format!(
        "INSERT INTO community_roles (community_id, name, color, permissions, position)
         VALUES ($1, $2, $3, $4, COALESCE($5, (SELECT COALESCE(max(position) + 1, 1) FROM community_roles WHERE community_id = $1)))
         RETURNING {ROLE_COLS}"
    ))
    .bind(id)
    .bind(name)
    .bind(&color)
    .bind(req.permissions as i64)
    .bind(req.position.map(|p| p.max(1)))
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "role.create", "role", Some(row.id.to_string()), None, json!({ "name": name, "permissions": req.permissions }))
        .await?;
    ok(row.into())
}

async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, role_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<UpdateRoleRequest>,
) -> Reply<CommunityRole> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_ROLES, "manage roles")?;
    let role = load_role(&state, id, role_id).await?;
    // Editing a role that already holds bits the actor lacks would let them strip/shape it.
    check_mask(&actor, role.permissions as u64)?;
    if let Some(p) = req.permissions {
        check_mask(&actor, p)?;
    }
    let name = match req.name.as_deref().map(str::trim) {
        None => None,
        Some(_) if role.is_default => return Err(ApiError::invalid("default_role", "The @everyone role cannot be renamed")),
        Some(n) if n.is_empty() || n.chars().count() > 64 || n.eq_ignore_ascii_case("@everyone") => {
            return Err(ApiError::invalid("invalid_name", "Role name must be 1-64 characters and not @everyone"))
        }
        Some(n) => Some(n.to_string()),
    };
    let color = validate_color(&req.color)?;
    let position = if role.is_default { None } else { req.position.map(|p| p.max(1)) };
    let row: RoleRow = sqlx::query_as(&format!(
        "UPDATE community_roles SET name = COALESCE($3, name), color = CASE WHEN $4 THEN $5 ELSE color END,
            permissions = COALESCE($6, permissions), position = COALESCE($7, position)
         WHERE id = $1 AND community_id = $2 RETURNING {ROLE_COLS}"
    ))
    .bind(role_id)
    .bind(id)
    .bind(&name)
    .bind(req.color.is_some())
    .bind(&color)
    .bind(req.permissions.map(|p| p as i64))
    .bind(position)
    .fetch_one(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "role.update", "role", Some(role_id.to_string()), None, json!({ "permissions": req.permissions }))
        .await?;
    if req.permissions.is_some() {
        revalidate_community_channels(&state, id).await?;
    }
    ok(row.into())
}

async fn delete_one(State(state): State<AppState>, user: AuthUser, ApiPath((id, role_id)): ApiPath<(Uuid, Uuid)>) -> Reply<Value> {
    let actor = perms::require_member(&state.db, id, user.user_id).await?;
    actor.require(Permission::MANAGE_ROLES, "manage roles")?;
    let role = load_role(&state, id, role_id).await?;
    if role.is_default {
        return Err(ApiError::conflict("default_role", "The @everyone role cannot be deleted"));
    }
    check_mask(&actor, role.permissions as u64)?;
    sqlx::query("DELETE FROM community_roles WHERE id = $1").bind(role_id).execute(&state.db).await?;
    dc::audit(&state.db, id, user.user_id, "role.delete", "role", Some(role_id.to_string()), None, json!({ "name": role.name })).await?;
    revalidate_community_channels(&state, id).await?;
    ok(json!({ "deleted": true, "id": role_id }))
}
