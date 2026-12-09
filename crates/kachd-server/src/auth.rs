//! Password hashing (Argon2id), opaque bearer sessions (SHA-256 hashed at rest)
//! and the `AuthUser` extractor.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap},
};
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::{
    error::{ApiError, ApiResult},
    state::AppState,
    util,
};

/// Bearer tokens are `kachd_` + 43 base64url chars (256 bits of entropy).
pub const TOKEN_PREFIX: &str = "kachd_";

pub async fn hash_password(password: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string())
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|_| ApiError::internal())
}

pub async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or(false)
}

/// A hash that never verifies; used to equalize timing for unknown accounts.
pub const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$4a7yGfpN9mVOZPq6c6S8iE5q2OxGmK3Rbo4gJ8mXr9o";

pub fn validate_password_strength(pw: &str) -> ApiResult<()> {
    let len = pw.chars().count();
    if len < 8 {
        return Err(ApiError::invalid("weak_password", "Password must be at least 8 characters"));
    }
    if len > 256 {
        return Err(ApiError::invalid("weak_password", "Password must be at most 256 characters"));
    }
    Ok(())
}

pub fn token_hash(token: &str) -> Vec<u8> {
    util::sha256(token.as_bytes())
}

pub struct NewSession {
    pub token: String,
    pub session_id: Uuid,
    pub expires_at: DateTime<Utc>,
}

/// Creates a session row and returns the raw bearer token (only ever shown once).
pub async fn create_session<'e, E>(
    db: E,
    ttl_days: i64,
    user_id: Uuid,
    device_name: Option<&str>,
    platform: Option<&str>,
    method: &str,
) -> ApiResult<NewSession>
where
    E: sqlx::PgExecutor<'e>,
{
    let token = format!("{TOKEN_PREFIX}{}", util::random_token());
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::days(ttl_days.max(1));
    let device_name = device_name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Unknown device");
    let platform = platform.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("unknown");
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, token_hash, device_name, platform, auth_method, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(token_hash(&token))
    .bind(util::excerpt(device_name, 100))
    .bind(util::excerpt(platform, 32))
    .bind(method)
    .bind(expires_at)
    .execute(db)
    .await?;
    Ok(NewSession { token, session_id, expires_at })
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub username: String,
    pub is_instance_owner: bool,
    /// The OpenMLS device this session has proven possession of, if any.
    pub secure_device_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    session_id: Uuid,
    user_id: Uuid,
    username: String,
    is_instance_owner: bool,
    secure_device_id: Option<String>,
    last_seen_at: DateTime<Utc>,
}

/// Extracts a bearer token from `Authorization: Bearer …`.
pub fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_string())
}

/// Resolves a raw bearer token to an active session.
pub async fn authenticate(state: &AppState, token: &str) -> ApiResult<AuthUser> {
    if !token.starts_with(TOKEN_PREFIX) || token.len() > 128 {
        return Err(ApiError::unauthorized());
    }
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id AS session_id, s.user_id, u.username, u.is_instance_owner, s.secure_device_id, s.last_seen_at
         FROM user_sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND u.disabled_at IS NULL",
    )
    .bind(token_hash(token))
    .fetch_optional(&state.db)
    .await?;
    let row = row.ok_or_else(ApiError::unauthorized)?;
    if Utc::now() - row.last_seen_at > Duration::seconds(60) {
        sqlx::query("UPDATE user_sessions SET last_seen_at = now() WHERE id = $1")
            .bind(row.session_id)
            .execute(&state.db)
            .await?;
    }
    Ok(AuthUser {
        user_id: row.user_id,
        session_id: row.session_id,
        username: row.username,
        is_instance_owner: row.is_instance_owner,
        secure_device_id: row.secure_device_id,
    })
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers).ok_or_else(ApiError::unauthorized)?;
        authenticate(state, &token).await
    }
}

/// Optional authentication (public endpoints that personalize when signed in).
#[derive(Debug, Clone)]
pub struct MaybeAuthUser(pub Option<AuthUser>);

impl FromRequestParts<AppState> for MaybeAuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match bearer_token(&parts.headers) {
            None => Ok(Self(None)),
            Some(t) => Ok(Self(Some(authenticate(state, &t).await?))),
        }
    }
}

/// PKCE S256: `base64url(sha256(verifier)) == challenge`.
pub fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    let computed = util::b64url(util::sha256(verifier.as_bytes()));
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn argon2id_roundtrip() {
        let h = hash_password("correct horse".into()).await.unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse".into(), h.clone()).await);
        assert!(!verify_password("wrong".into(), h).await);
        assert!(!verify_password("x".into(), DUMMY_HASH.into()).await);
    }

    #[test]
    fn pkce_rfc7636_vector() {
        assert!(pkce_s256_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_s256_matches("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "nope"));
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, "Bearer kachd_abc".parse().unwrap());
        assert_eq!(bearer_token(&h).as_deref(), Some("kachd_abc"));
        h.insert(header::AUTHORIZATION, "Basic xyz".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
    }
}
