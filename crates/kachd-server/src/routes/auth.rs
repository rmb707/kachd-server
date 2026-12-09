//! Local auth (Argon2id), bootstrap, native OS auth-sheet handoff and OIDC.

use std::time::Duration as StdDuration;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use kachd_protocol::{
    auth::{
        AuthSessionResponse, BootstrapResponse, LoginRequest, NativeAuthClaimRequest, NativeAuthStartRequest,
        NativeAuthStartResponse, RegisterRequest,
    },
    ApiEnvelope,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::{self, AuthUser},
    config::RegistrationMode,
    domain::{notify, users},
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    state::AppState,
    util,
};

/// Arbitrary constant for the "first user becomes owner" advisory lock.
pub(super) const REGISTRATION_LOCK: i64 = 0x6b61_6368_6400;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/bootstrap", get(bootstrap))
        .route("/api/v1/auth/native/start", post(native_start))
        .route("/api/v1/auth/native/approve", post(native_approve))
        .route("/api/v1/auth/native/claim", post(native_claim))
        .route("/api/v1/auth/native/cancel", post(native_cancel))
        .route("/api/v1/auth/native/attempts/{id}", get(native_attempt))
        .route("/api/v1/auth/oidc/start", get(oidc_start))
        .route("/api/v1/auth/oidc/callback", get(oidc_callback))
}

/// Builds the session response for a freshly created session.
pub async fn session_response(state: &AppState, user_id: Uuid, s: auth::NewSession) -> ApiResult<AuthSessionResponse> {
    let user = users::load_user(&state.db, user_id).await?;
    Ok(AuthSessionResponse {
        token: s.token,
        session_id: s.session_id,
        expires_at: s.expires_at,
        user: user.summary(true),
        capabilities: state.config.capabilities(),
    })
}

/// Atomically consumes one use of an invite inside a transaction; returns its community.
async fn consume_invite(tx: &mut sqlx::PgConnection, code: &str) -> ApiResult<Uuid> {
    sqlx::query_scalar(
        "UPDATE invites SET uses = uses + 1
         WHERE code = $1 AND (expires_at IS NULL OR expires_at > now()) AND (max_uses IS NULL OR uses < max_uses)
         RETURNING community_id",
    )
    .bind(code.trim())
    .fetch_optional(tx)
    .await?
    .ok_or_else(|| ApiError::invalid("invalid_invite", "Invite code is invalid, expired or used up"))
}

async fn register(State(state): State<AppState>, ApiJson(req): ApiJson<RegisterRequest>) -> ApiResult<Response> {
    if !state.limiter.check("register:global", 60, StdDuration::from_secs(60)) {
        return Err(ApiError::too_many("Too many registrations; try again shortly"));
    }
    let email = req.email.trim().to_ascii_lowercase();
    let username = req.username.trim().to_string();
    users::validate_email(&email)?;
    users::validate_username(&username)?;
    auth::validate_password_strength(&req.password)?;
    let display_name = util::non_empty(req.display_name.clone()).unwrap_or_else(|| username.clone());
    if display_name.chars().count() > 64 {
        return Err(ApiError::invalid("invalid_display_name", "Display name must be at most 64 characters"));
    }
    let password_hash = auth::hash_password(req.password.clone()).await?;

    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(REGISTRATION_LOCK).execute(&mut *tx).await?;
    let has_users: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)").fetch_one(&mut *tx).await?;
    let owner_email_match = state.config.owner_email.as_deref() == Some(email.as_str());
    let is_owner = !has_users || owner_email_match;
    let invite_code = util::non_empty(req.invite_code.clone());

    if !is_owner {
        match state.config.registration_mode {
            RegistrationMode::Closed => {
                return Err(ApiError::forbidden_code("registration_closed", "Registration is closed on this instance"))
            }
            RegistrationMode::InviteOnly if invite_code.is_none() => {
                return Err(ApiError::forbidden_code("invite_required", "An invite code is required to register"))
            }
            _ => {}
        }
    }
    let (username_taken, email_taken): (bool, bool) = sqlx::query_as(
        "SELECT COALESCE(bool_or(lower(username) = lower($1)), FALSE), COALESCE(bool_or(lower(email) = $2), FALSE)
         FROM users WHERE lower(username) = lower($1) OR lower(email) = $2",
    )
    .bind(&username)
    .bind(&email)
    .fetch_one(&mut *tx)
    .await?;
    if username_taken {
        return Err(ApiError::conflict("username_taken", "That username is already taken"));
    }
    if email_taken {
        return Err(ApiError::conflict("email_taken", "An account with that email already exists"));
    }
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, username, display_name, password_hash, is_instance_owner) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(&email)
    .bind(&username)
    .bind(&display_name)
    .bind(&password_hash)
    .bind(is_owner)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::conflict("username_taken", "That username or email is already taken")
        } else {
            e.into()
        }
    })?;
    sqlx::query("INSERT INTO account_settings (user_id) VALUES ($1)").bind(user_id).execute(&mut *tx).await?;
    if let Some(code) = &invite_code {
        let community_id = consume_invite(&mut tx, code).await?;
        sqlx::query("INSERT INTO community_members (community_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING")
            .bind(community_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    let session = auth::create_session(
        &mut *tx,
        state.config.session_ttl_days,
        user_id,
        req.device_name.as_deref(),
        req.platform.as_deref(),
        "password",
    )
    .await?;
    tx.commit().await?;
    tracing::info!(%user_id, owner = is_owner, "account registered");
    let resp = session_response(&state, user_id, session).await?;
    Ok((StatusCode::CREATED, Json(ApiEnvelope::ok(resp))).into_response())
}

async fn login(State(state): State<AppState>, ApiJson(req): ApiJson<LoginRequest>) -> Reply<AuthSessionResponse> {
    let ident = req.identifier.trim().to_ascii_lowercase();
    let key = format!("login:{ident}");
    if !state.limiter.check(&key, 10, StdDuration::from_secs(15 * 60)) {
        return Err(ApiError::too_many("Too many sign-in attempts; try again in a few minutes"));
    }
    let row: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT id, password_hash FROM users WHERE (lower(email) = $1 OR lower(username) = $1) AND disabled_at IS NULL",
    )
    .bind(&ident)
    .fetch_optional(&state.db)
    .await?;
    let (user_id, hash) = match row {
        Some((id, Some(h))) => (Some(id), h),
        _ => (None, auth::DUMMY_HASH.to_string()),
    };
    let valid = auth::verify_password(req.password.clone(), hash).await;
    let Some(user_id) = user_id.filter(|_| valid) else {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "Invalid username/email or password"));
    };
    state.limiter.reset(&key);
    let session = auth::create_session(
        &state.db,
        state.config.session_ttl_days,
        user_id,
        req.device_name.as_deref(),
        req.platform.as_deref(),
        "password",
    )
    .await?;
    ok(session_response(&state, user_id, session).await?)
}

async fn logout(State(state): State<AppState>, user: AuthUser) -> Reply<Value> {
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(user.session_id)
        .execute(&state.db)
        .await?;
    state.hub.disconnect_session(user.session_id);
    ok(json!({ "loggedOut": true }))
}

async fn bootstrap(State(state): State<AppState>, user: AuthUser) -> Reply<BootstrapResponse> {
    let row = users::load_user(&state.db, user.user_id).await?;
    let (unread_notifications, unread_dms) = notify::unread_counts(&state.db, user.user_id).await?;
    ok(BootstrapResponse {
        user: row.summary(true),
        instance_name: state.config.instance_name.clone(),
        canonical_origin: state.config.public_url.clone(),
        capabilities: state.config.capabilities(),
        unread_notifications,
        unread_dms,
    })
}

// ─── Native OS auth-sheet handoff ─────────────────────────────────────────────

/// Native callbacks must be private-use URI schemes or loopback http (RFC 8252 §7).
fn validate_native_callback(uri: &str) -> ApiResult<()> {
    let bad = || ApiError::invalid("invalid_callback_uri", "callbackUri must be a private-use scheme or loopback URL");
    let url = url::Url::parse(uri).map_err(|_| bad())?;
    match url.scheme() {
        "http" => match url.host_str() {
            Some("127.0.0.1") | Some("[::1]") | Some("localhost") => Ok(()),
            _ => Err(bad()),
        },
        "https" | "javascript" | "data" | "file" | "about" | "blob" | "ftp" | "ws" | "wss" => Err(bad()),
        s if s.len() >= 3 => Ok(()),
        _ => Err(bad()),
    }
}

async fn native_start(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<NativeAuthStartRequest>,
) -> Reply<NativeAuthStartResponse> {
    if !state.limiter.check("native:start", 120, StdDuration::from_secs(60)) {
        return Err(ApiError::too_many("Too many sign-in attempts"));
    }
    validate_native_callback(&req.callback_uri)?;
    let challenge = req.code_challenge.trim();
    if challenge.len() != 43 || !challenge.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(ApiError::invalid("invalid_code_challenge", "codeChallenge must be a base64url S256 challenge"));
    }
    let expires_at = Utc::now() + Duration::minutes(10);
    let attempt_id: Uuid = sqlx::query_scalar(
        "INSERT INTO native_auth_attempts (callback_uri, code_challenge, platform, device_name, expires_at)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(&req.callback_uri)
    .bind(challenge)
    .bind(util::excerpt(req.platform.trim(), 32))
    .bind(util::non_empty(req.device_name.clone()).map(|d| util::excerpt(&d, 100)))
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;
    ok(NativeAuthStartResponse {
        attempt_id,
        authorize_url: format!("{}/auth/native?attempt={attempt_id}", state.config.public_url),
        expires_at,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAttemptRef {
    pub attempt_id: Uuid,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAttemptInfo {
    pub attempt_id: Uuid,
    pub status: String,
    pub platform: String,
    pub device_name: Option<String>,
    pub callback_scheme: String,
    pub expires_at: chrono::DateTime<Utc>,
}

/// Lets the signed-in web approval page show what it is approving.
async fn native_attempt(
    State(state): State<AppState>,
    _user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Reply<NativeAttemptInfo> {
    let row: Option<(String, String, Option<String>, String, chrono::DateTime<Utc>)> = sqlx::query_as(
        "SELECT status, platform, device_name, callback_uri, expires_at FROM native_auth_attempts WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let (status, platform, device_name, callback, expires_at) = row.ok_or_else(|| ApiError::not_found("Sign-in attempt"))?;
    let callback_scheme = url::Url::parse(&callback).map(|u| u.scheme().to_string()).unwrap_or_default();
    ok(NativeAttemptInfo { attempt_id: id, status, platform, device_name, callback_scheme, expires_at })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeApproveResponse {
    pub attempt_id: Uuid,
    pub code: String,
    pub redirect_url: String,
    pub expires_at: chrono::DateTime<Utc>,
}

async fn native_approve(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<NativeAttemptRef>,
) -> Reply<NativeApproveResponse> {
    let code = util::random_token();
    let expires_at = Utc::now() + Duration::minutes(5);
    let callback: Option<String> = sqlx::query_scalar(
        "UPDATE native_auth_attempts SET status = 'approved', user_id = $2, code_hash = $3, approved_at = now(), expires_at = $4
         WHERE id = $1 AND status = 'pending' AND expires_at > now() RETURNING callback_uri",
    )
    .bind(req.attempt_id)
    .bind(user.user_id)
    .bind(util::sha256(code.as_bytes()))
    .bind(expires_at)
    .fetch_optional(&state.db)
    .await?;
    let callback = callback.ok_or_else(|| ApiError::gone("attempt_unavailable", "Sign-in attempt is no longer pending"))?;
    let mut url = url::Url::parse(&callback).map_err(|_| ApiError::internal())?;
    url.query_pairs_mut().append_pair("code", &code).append_pair("attempt_id", &req.attempt_id.to_string());
    ok(NativeApproveResponse { attempt_id: req.attempt_id, code, redirect_url: url.to_string(), expires_at })
}

async fn native_claim(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<NativeAuthClaimRequest>,
) -> Reply<AuthSessionResponse> {
    let mut tx = state.db.begin().await?;
    let row: Option<(String, String, Option<Uuid>, Option<Vec<u8>>, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT status, code_challenge, user_id, code_hash, platform, device_name, expires_at > now()
         FROM native_auth_attempts WHERE id = $1 FOR UPDATE",
    )
    .bind(req.attempt_id)
    .fetch_optional(&mut *tx)
    .await?;
    let unavailable = || ApiError::gone("attempt_unavailable", "Sign-in attempt is invalid or expired");
    let (status, challenge, user_id, code_hash, platform, device_name, live) = row.ok_or_else(unavailable)?;
    if status != "approved" || !live {
        return Err(unavailable());
    }
    let code_ok = code_hash.as_deref().is_some_and(|h| auth::constant_time_eq(h, &util::sha256(req.code.as_bytes())));
    let pkce_ok = auth::pkce_s256_matches(&req.code_verifier, &challenge);
    if !code_ok || !pkce_ok {
        // One-shot: a wrong code or verifier burns the attempt.
        sqlx::query("UPDATE native_auth_attempts SET status = 'cancelled' WHERE id = $1")
            .bind(req.attempt_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_grant", "Authorization code or verifier is invalid"));
    }
    let user_id = user_id.ok_or_else(ApiError::internal)?;
    sqlx::query("UPDATE native_auth_attempts SET status = 'claimed', claimed_at = now(), code_hash = NULL WHERE id = $1")
        .bind(req.attempt_id)
        .execute(&mut *tx)
        .await?;
    let session =
        auth::create_session(&mut *tx, state.config.session_ttl_days, user_id, device_name.as_deref(), Some(&platform), "native")
            .await?;
    tx.commit().await?;
    ok(session_response(&state, user_id, session).await?)
}

async fn native_cancel(State(state): State<AppState>, ApiJson(req): ApiJson<NativeAttemptRef>) -> Reply<Value> {
    let res = sqlx::query(
        "UPDATE native_auth_attempts SET status = 'cancelled', code_hash = NULL WHERE id = $1 AND status IN ('pending', 'approved')",
    )
    .bind(req.attempt_id)
    .execute(&state.db)
    .await?;
    ok(json!({ "cancelled": res.rows_affected() == 1 }))
}

// ─── OIDC (authorization code + PKCE S256 + RFC 9207 issuer check) ────────────

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

async fn discover(state: &AppState) -> ApiResult<ProviderMetadata> {
    let oidc = state.config.oidc.as_ref().ok_or_else(oidc_unconfigured)?;
    let url = format!("{}/.well-known/openid-configuration", oidc.issuer);
    let meta: ProviderMetadata = state
        .http
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::bad_gateway(format!("OIDC discovery failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::bad_gateway(format!("OIDC discovery document invalid: {e}")))?;
    if meta.issuer.trim_end_matches('/') != oidc.issuer {
        return Err(ApiError::bad_gateway("OIDC discovery issuer does not match KACHD_OIDC_ISSUER"));
    }
    Ok(meta)
}

fn oidc_unconfigured() -> ApiError {
    ApiError::unavailable("oidc_not_configured", "OIDC sign-in is not configured on this instance")
}

fn oidc_redirect_uri(state: &AppState) -> String {
    format!("{}/api/v1/auth/oidc/callback", state.config.public_url)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcStartQuery {
    pub return_to: Option<String>,
    pub device_name: Option<String>,
    pub platform: Option<String>,
    /// `json` returns `{authorizeUrl}` instead of a 302 redirect.
    pub format: Option<String>,
}

async fn oidc_start(State(state): State<AppState>, ApiQuery(q): ApiQuery<OidcStartQuery>) -> ApiResult<Response> {
    let oidc = state.config.oidc.clone().ok_or_else(oidc_unconfigured)?;
    if let Some(rt) = &q.return_to {
        // Only same-origin return targets (no open redirects).
        let same_origin = rt.starts_with('/') && !rt.starts_with("//")
            || rt.starts_with(&format!("{}/", state.config.public_url));
        if !same_origin {
            return Err(ApiError::invalid("invalid_return_to", "returnTo must be a same-origin path"));
        }
    }
    let meta = discover(&state).await?;
    let st = util::random_token();
    let nonce = util::random_token();
    let verifier = format!("{}{}", util::random_token(), util::random_token());
    let challenge = util::b64url(util::sha256(verifier.as_bytes()));
    sqlx::query(
        "INSERT INTO oidc_states (state, nonce, code_verifier, return_to, device_name, platform, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now() + interval '10 minutes')",
    )
    .bind(&st)
    .bind(&nonce)
    .bind(&verifier)
    .bind(&q.return_to)
    .bind(&q.device_name)
    .bind(&q.platform)
    .execute(&state.db)
    .await?;
    let mut url = url::Url::parse(&meta.authorization_endpoint)
        .map_err(|_| ApiError::bad_gateway("OIDC authorization_endpoint is invalid"))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &oidc.client_id)
        .append_pair("redirect_uri", &oidc_redirect_uri(&state))
        .append_pair("scope", &oidc.scopes)
        .append_pair("state", &st)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if q.format.as_deref() == Some("json") {
        return Ok(Json(ApiEnvelope::ok(json!({ "authorizeUrl": url.to_string(), "provider": oidc.display_name })))
            .into_response());
    }
    Ok((StatusCode::FOUND, [(header::LOCATION, url.to_string())]).into_response())
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Claims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Value>,
    exp: Option<i64>,
    nonce: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    preferred_username: Option<String>,
    name: Option<String>,
    picture: Option<String>,
}

/// Decodes the (unverified) payload of a JWT. Safe here because the ID token is
/// received directly from the token endpoint over TLS (OIDC Core §3.1.3.7 item 6).
fn jwt_payload(token: &str) -> Option<Claims> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&util::b64_decode(payload)?).ok()
}

async fn oidc_callback(State(state): State<AppState>, ApiQuery(q): ApiQuery<OidcCallbackQuery>) -> ApiResult<Response> {
    let oidc = state.config.oidc.clone().ok_or_else(oidc_unconfigured)?;
    if let Some(err) = q.error {
        return Err(ApiError::invalid("oidc_denied", q.error_description.unwrap_or(err)));
    }
    let (code, st) = match (q.code, q.state) {
        (Some(c), Some(s)) => (c, s),
        _ => return Err(ApiError::bad_request("Missing code or state")),
    };
    let row: Option<(String, String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "DELETE FROM oidc_states WHERE state = $1 AND expires_at > now() RETURNING nonce, code_verifier, return_to, device_name, platform",
    )
    .bind(&st)
    .fetch_optional(&state.db)
    .await?;
    let (nonce, verifier, return_to, device_name, platform) =
        row.ok_or_else(|| ApiError::invalid("invalid_state", "Sign-in state is invalid or expired"))?;
    let meta = discover(&state).await?;
    // RFC 9207: authorization server issuer identification (mix-up defence).
    match &q.iss {
        Some(iss) if iss.trim_end_matches('/') != oidc.issuer => {
            return Err(ApiError::invalid("issuer_mismatch", "Authorization response issuer does not match"))
        }
        None if meta.authorization_response_iss_parameter_supported => {
            return Err(ApiError::invalid("issuer_missing", "Authorization response is missing the iss parameter"))
        }
        _ => {}
    }
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", oidc_redirect_uri(&state)),
        ("client_id", oidc.client_id.clone()),
        ("code_verifier", verifier),
    ];
    if let Some(secret) = &oidc.client_secret {
        form.push(("client_secret", secret.clone()));
    }
    let tokens: TokenResponse = state
        .http
        .post(&meta.token_endpoint)
        .form(&form)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::bad_gateway(format!("OIDC token exchange failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::bad_gateway(format!("OIDC token response invalid: {e}")))?;
    let id = tokens
        .id_token
        .as_deref()
        .and_then(jwt_payload)
        .ok_or_else(|| ApiError::bad_gateway("OIDC token response has no valid id_token"))?;
    let aud_ok = match &id.aud {
        Some(Value::String(a)) => a == &oidc.client_id,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(oidc.client_id.as_str())),
        _ => false,
    };
    if id.iss.as_deref().map(|s| s.trim_end_matches('/')) != Some(oidc.issuer.as_str())
        || !aud_ok
        || id.nonce.as_deref() != Some(nonce.as_str())
        || id.exp.is_none_or(|e| e < Utc::now().timestamp())
    {
        return Err(ApiError::invalid("invalid_id_token", "ID token failed issuer/audience/nonce/expiry validation"));
    }
    let sub = id.sub.clone().ok_or_else(|| ApiError::bad_gateway("ID token has no subject"))?;
    let mut claims = id;
    if let Some(ep) = &meta.userinfo_endpoint {
        if let Ok(resp) = state.http.get(ep).bearer_auth(&tokens.access_token).send().await {
            if let Ok(info) = resp.error_for_status().map_err(|_| ()) {
                if let Ok(ui) = info.json::<Claims>().await {
                    if ui.sub.as_deref() == Some(sub.as_str()) {
                        claims.email = ui.email.or(claims.email);
                        claims.email_verified = ui.email_verified.or(claims.email_verified);
                        claims.preferred_username = ui.preferred_username.or(claims.preferred_username);
                        claims.name = ui.name.or(claims.name);
                        claims.picture = ui.picture.or(claims.picture);
                    }
                }
            }
        }
    }
    let user_id = oidc_find_or_create(&state, &oidc.issuer, &sub, &claims).await?;
    let session = auth::create_session(
        &state.db,
        state.config.session_ttl_days,
        user_id,
        device_name.as_deref().or(Some("Single sign-on")),
        platform.as_deref().or(Some("web")),
        "oidc",
    )
    .await?;
    let resp = session_response(&state, user_id, session).await?;
    if let Some(rt) = return_to {
        let target = if rt.starts_with('/') { format!("{}{rt}", state.config.public_url) } else { rt };
        let loc = format!(
            "{target}#token={}&expires_at={}",
            resp.token,
            url::form_urlencoded::byte_serialize(resp.expires_at.to_rfc3339().as_bytes()).collect::<String>()
        );
        return Ok((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response());
    }
    Ok(Json(ApiEnvelope::ok(resp)).into_response())
}

async fn oidc_find_or_create(state: &AppState, issuer: &str, sub: &str, c: &Claims) -> ApiResult<Uuid> {
    if let Some(id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2 AND disabled_at IS NULL",
    )
    .bind(issuer)
    .bind(sub)
    .fetch_optional(&state.db)
    .await?
    {
        return Ok(id);
    }
    let email = c.email.as_deref().map(|e| e.trim().to_ascii_lowercase()).filter(|e| users::validate_email(e).is_ok());
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(REGISTRATION_LOCK).execute(&mut *tx).await?;
    // Link to an existing local account only when the IdP asserts the email is verified.
    if let (Some(e), Some(true)) = (&email, c.email_verified) {
        let linked: Option<Uuid> = sqlx::query_scalar(
            "UPDATE users SET oidc_issuer = $1, oidc_subject = $2, updated_at = now()
             WHERE lower(email) = $3 AND oidc_subject IS NULL AND disabled_at IS NULL RETURNING id",
        )
        .bind(issuer)
        .bind(sub)
        .bind(e)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(id) = linked {
            tx.commit().await?;
            return Ok(id);
        }
    }
    let has_users: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)").fetch_one(&mut *tx).await?;
    let owner_email_match = email.is_some() && state.config.owner_email == email && c.email_verified == Some(true);
    let is_owner = !has_users || owner_email_match;
    if !is_owner && state.config.registration_mode != RegistrationMode::Open {
        return Err(ApiError::forbidden_code("registration_closed", "New accounts cannot be created on this instance"));
    }
    let base: String = c
        .preferred_username
        .clone()
        .or_else(|| email.as_ref().and_then(|e| e.split('@').next().map(str::to_string)))
        .unwrap_or_else(|| "user".into())
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
        .take(24)
        .collect();
    let base = if base.len() < 2 || !base.starts_with(|ch: char| ch.is_ascii_alphanumeric()) {
        format!("user{}", util::random_alnum(4).to_ascii_lowercase())
    } else {
        base
    };
    let mut username = base.clone();
    for _ in 0..8 {
        let taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE lower(username) = lower($1))")
            .bind(&username)
            .fetch_one(&mut *tx)
            .await?;
        if !taken {
            break;
        }
        username = format!("{base}{}", util::random_alnum(4).to_ascii_lowercase());
    }
    let display = c.name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| username.clone());
    // An unverified email is not stored (it could collide with/claim someone else's address).
    let stored_email = if c.email_verified == Some(true) { email } else { None };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, username, display_name, avatar_url, is_instance_owner, oidc_issuer, oidc_subject)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(stored_email)
    .bind(&username)
    .bind(util::excerpt(&display, 64))
    .bind(&c.picture)
    .bind(is_owner)
    .bind(issuer)
    .bind(sub)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO account_settings (user_id) VALUES ($1)").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_callbacks() {
        assert!(validate_native_callback("kachd://auth/callback").is_ok());
        assert!(validate_native_callback("com.kachd.app:/oauth").is_ok());
        assert!(validate_native_callback("http://127.0.0.1:51234/cb").is_ok());
        assert!(validate_native_callback("https://evil.example/cb").is_err());
        assert!(validate_native_callback("http://evil.example/cb").is_err());
        assert!(validate_native_callback("javascript:alert(1)").is_err());
    }
}
