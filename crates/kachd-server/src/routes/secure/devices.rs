//! Realm, device enrollment/proof, device lists, identity and recovery backups.

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use kachd_protocol::dm::{EnrollStartRequest, EnrollStartResponse, EnrollVerifyRequest, SecureDeviceRecord, SecureRealmInfo};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    active_devices, bound_device, decode_b64, ensure_visible, invalid_signature, ordered, owned_active_device,
    validate_device_id, verify_sig, verifying_key, DeviceRow, ENROLL_CONTEXT,
    PROVE_CONTEXT,
};
use crate::{
    auth::AuthUser,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    state::AppState,
    util,
};

const MAX_BLOB: usize = 256 * 1024;
const MAX_BACKUP: usize = 768 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/secure/v1/realm", get(realm))
        .route("/api/secure/v1/enroll/start", post(enroll_start))
        .route("/api/secure/v1/enroll/verify", post(enroll_verify))
        .route("/api/secure/v1/devices/challenge", post(device_challenge))
        .route("/api/secure/v1/devices/prove", post(device_prove))
        .route("/api/secure/v1/devices/session", get(device_session))
        .route("/api/secure/v1/devices/revoke", post(device_revoke))
        .route("/api/secure/v1/device-lists", get(my_device_list).post(publish_device_list))
        .route("/api/secure/v1/users/{user_id}/device-lists", get(user_device_list))
        .route("/api/secure/v1/identity", get(get_identity).post(publish_identity))
        .route("/api/secure/v1/identity/me", get(my_identity))
        .route("/api/secure/v1/identity/recovery", get(get_recovery).post(publish_recovery))
        .route("/api/secure/v1/identity/recovery-admission", post(recovery_admission))
}

async fn realm(State(state): State<AppState>) -> Reply<SecureRealmInfo> {
    let origin = state.config.public_url.clone();
    ok(SecureRealmInfo {
        realm_id: format!("kachd:{}", &util::sha256_hex(origin.as_bytes())[..32]),
        origin,
        protocol_version: 1,
        cipher_suite: super::CIPHER_SUITE.into(),
        mls_enabled: true,
    })
}

// ─── Enrollment ───────────────────────────────────────────────────────────────

async fn enroll_start(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<EnrollStartRequest>,
) -> Reply<EnrollStartResponse> {
    validate_device_id(&req.device_id)?;
    verifying_key(&req.signing_public_key_b64)?;
    decode_b64("credentialB64", &req.credential_b64, MAX_BLOB)?;
    if let Some(aik) = &req.aik_public_key_b64 {
        decode_b64("aikPublicKeyB64", aik, 1024)?;
    }
    let platform = req.platform.trim();
    let name = req.device_name.trim();
    if platform.is_empty() || platform.len() > 32 || name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::invalid("invalid_input", "platform (≤32) and deviceName (≤100) are required"));
    }
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT user_id FROM secure_devices WHERE device_id = $1")
        .bind(&req.device_id)
        .fetch_optional(&state.db)
        .await?;
    if owner.is_some_and(|o| o != user.user_id) {
        return Err(ApiError::conflict("device_conflict", "That deviceId is registered to another account"));
    }
    let challenge = util::random_bytes(32);
    let expires_at = Utc::now() + Duration::minutes(10);
    let enrollment_id: Uuid = sqlx::query_scalar(
        "INSERT INTO secure_enrollments (user_id, session_id, device_id, platform, device_name, signing_public_key_b64,
                                         credential_b64, aik_public_key_b64, challenge, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .bind(&req.device_id)
    .bind(platform)
    .bind(name)
    .bind(req.signing_public_key_b64.trim())
    .bind(req.credential_b64.trim())
    .bind(&req.aik_public_key_b64)
    .bind(&challenge)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;
    ok(EnrollStartResponse { enrollment_id, challenge_b64: util::b64(&challenge), expires_at })
}

#[derive(sqlx::FromRow)]
struct EnrollmentRow {
    session_id: Uuid,
    device_id: String,
    platform: String,
    device_name: String,
    signing_public_key_b64: String,
    credential_b64: String,
    aik_public_key_b64: Option<String>,
    challenge: Vec<u8>,
    status: String,
    live: bool,
}

async fn enroll_verify(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<EnrollVerifyRequest>,
) -> Reply<SecureDeviceRecord> {
    let mut tx = state.db.begin().await?;
    let row: Option<EnrollmentRow> = sqlx::query_as(
        "SELECT session_id, device_id, platform, device_name, signing_public_key_b64, credential_b64, aik_public_key_b64,
                challenge, status, expires_at > now() AS live
         FROM secure_enrollments WHERE id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(req.enrollment_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let gone = || ApiError::gone("enrollment_unavailable", "Enrollment is unknown, expired or already used");
    let e = row.ok_or_else(gone)?;
    if e.status != "pending" || !e.live || e.session_id != user.session_id {
        return Err(gone());
    }
    let mut msg = ENROLL_CONTEXT.to_vec();
    msg.extend_from_slice(&e.challenge);
    if !verify_sig(&e.signing_public_key_b64, &msg, &req.signature_b64) {
        // One-shot: a bad signature burns the enrollment.
        sqlx::query("DELETE FROM secure_enrollments WHERE id = $1").bind(req.enrollment_id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Err(invalid_signature());
    }
    let existing: Option<(Uuid, String, String)> =
        sqlx::query_as("SELECT user_id, signing_public_key_b64, status FROM secure_devices WHERE device_id = $1 FOR UPDATE")
            .bind(&e.device_id)
            .fetch_optional(&mut *tx)
            .await?;
    match existing {
        Some((owner, _, _)) if owner != user.user_id => {
            return Err(ApiError::conflict("device_conflict", "That deviceId is registered to another account"))
        }
        Some((_, key, status)) if key != e.signing_public_key_b64 || status != "active" => {
            return Err(ApiError::conflict("device_conflict", "That deviceId is already enrolled with different keys or revoked"))
        }
        Some(_) => {}
        None => {
            sqlx::query(
                "INSERT INTO secure_devices (device_id, user_id, platform, device_name, signing_public_key_b64, credential_b64, aik_public_key_b64)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&e.device_id)
            .bind(user.user_id)
            .bind(&e.platform)
            .bind(&e.device_name)
            .bind(&e.signing_public_key_b64)
            .bind(&e.credential_b64)
            .bind(&e.aik_public_key_b64)
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query("UPDATE secure_enrollments SET status = 'verified', verified_at = now() WHERE id = $1")
        .bind(req.enrollment_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE user_sessions SET secure_device_id = $2, secure_bound_at = now() WHERE id = $1")
        .bind(user.session_id)
        .bind(&e.device_id)
        .execute(&mut *tx)
        .await?;
    if let Some(list) = &req.device_list_b64 {
        decode_b64("deviceListB64", list, MAX_BLOB)?;
        sqlx::query(
            "INSERT INTO secure_device_lists (user_id, version, device_list_b64, signer_device_id)
             SELECT $1, COALESCE(max(version), 0) + 1, $2, $3 FROM secure_device_lists WHERE user_id = $1",
        )
        .bind(user.user_id)
        .bind(list)
        .bind(&e.device_id)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(backup) = &req.recovery_backup_b64 {
        decode_b64("recoveryBackupB64", backup, MAX_BACKUP)?;
        sqlx::query(
            "INSERT INTO secure_recovery_backups (user_id, version, backup_b64)
             SELECT $1, COALESCE(max(version), 0) + 1, $2 FROM secure_recovery_backups WHERE user_id = $1",
        )
        .bind(user.user_id)
        .bind(backup)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let dev = owned_active_device(&state.db, user.user_id, &e.device_id).await?.ok_or_else(ApiError::internal)?;
    ok(dev.record())
}

// ─── Device possession proofs ─────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRef {
    pub device_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceChallenge {
    pub challenge_id: Uuid,
    pub challenge_b64: String,
    pub expires_at: DateTime<Utc>,
}

async fn device_challenge(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<DeviceRef>,
) -> Reply<DeviceChallenge> {
    owned_active_device(&state.db, user.user_id, &req.device_id).await?.ok_or_else(|| ApiError::not_found("Device"))?;
    let challenge = util::random_bytes(32);
    let expires_at = Utc::now() + Duration::minutes(5);
    let challenge_id: Uuid = sqlx::query_scalar(
        "INSERT INTO secure_device_challenges (user_id, session_id, device_id, challenge, expires_at) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .bind(&req.device_id)
    .bind(&challenge)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;
    ok(DeviceChallenge { challenge_id, challenge_b64: util::b64(&challenge), expires_at })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProveRequest {
    pub challenge_id: Uuid,
    pub signature_b64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSessionView {
    pub session_id: Uuid,
    pub device_id: Option<String>,
    pub bound_at: Option<DateTime<Utc>>,
    pub device: Option<SecureDeviceRecord>,
}

async fn device_prove(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<ProveRequest>) -> Reply<DeviceSessionView> {
    let mut tx = state.db.begin().await?;
    let row: Option<(Uuid, String, Vec<u8>, bool, bool)> = sqlx::query_as(
        "SELECT session_id, device_id, challenge, consumed_at IS NULL, expires_at > now()
         FROM secure_device_challenges WHERE id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(req.challenge_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let gone = || ApiError::gone("challenge_unavailable", "Challenge is unknown, expired or already used");
    let (session_id, device_id, challenge, unused, live) = row.ok_or_else(gone)?;
    if session_id != user.session_id || !unused || !live {
        return Err(gone());
    }
    sqlx::query("UPDATE secure_device_challenges SET consumed_at = now() WHERE id = $1")
        .bind(req.challenge_id)
        .execute(&mut *tx)
        .await?;
    let key: Option<String> =
        sqlx::query_scalar("SELECT signing_public_key_b64 FROM secure_devices WHERE device_id = $1 AND user_id = $2 AND status = 'active'")
            .bind(&device_id)
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let mut msg = PROVE_CONTEXT.to_vec();
    msg.extend_from_slice(&challenge);
    if !key.is_some_and(|k| verify_sig(&k, &msg, &req.signature_b64)) {
        tx.commit().await?;
        return Err(invalid_signature());
    }
    let bound_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE user_sessions SET secure_device_id = $2, secure_bound_at = now() WHERE id = $1 RETURNING secure_bound_at",
    )
    .bind(user.session_id)
    .bind(&device_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let dev = owned_active_device(&state.db, user.user_id, &device_id).await?;
    ok(DeviceSessionView { session_id: user.session_id, device_id: Some(device_id), bound_at: Some(bound_at), device: dev.map(|d| d.record()) })
}

async fn device_session(State(state): State<AppState>, user: AuthUser) -> Reply<DeviceSessionView> {
    let (device_id, bound_at): (Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT secure_device_id, secure_bound_at FROM user_sessions WHERE id = $1")
            .bind(user.session_id)
            .fetch_one(&state.db)
            .await?;
    let device = match &device_id {
        Some(d) => owned_active_device(&state.db, user.user_id, d).await?.map(|d| d.record()),
        None => None,
    };
    ok(DeviceSessionView { session_id: user.session_id, device_id: device.as_ref().and(device_id), bound_at, device })
}

async fn device_revoke(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<DeviceRef>) -> Reply<serde_json::Value> {
    if !super::revoke_device(&state, user.user_id, &req.device_id).await? {
        return Err(ApiError::not_found("Device"));
    }
    ok(serde_json::json!({ "revoked": true, "deviceId": req.device_id }))
}

// ─── Device lists ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceListView {
    pub user_id: Uuid,
    pub version: Option<i64>,
    pub device_list_b64: Option<String>,
    pub signature_b64: Option<String>,
    pub signer_device_id: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    /// Currently active devices (signing keys + MLS credentials).
    pub devices: Vec<SecureDeviceRecord>,
}

async fn device_list_view(state: &AppState, user_id: Uuid) -> ApiResult<DeviceListView> {
    let latest: Option<(i64, String, Option<String>, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT version, device_list_b64, signature_b64, signer_device_id, created_at FROM secure_device_lists
         WHERE user_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    let devices = active_devices(&state.db, user_id).await?.iter().map(DeviceRow::record).collect();
    Ok(match latest {
        Some((v, l, s, d, c)) => DeviceListView {
            user_id,
            version: Some(v),
            device_list_b64: Some(l),
            signature_b64: s,
            signer_device_id: d,
            created_at: Some(c),
            devices,
        },
        None => DeviceListView {
            user_id,
            version: None,
            device_list_b64: None,
            signature_b64: None,
            signer_device_id: None,
            created_at: None,
            devices,
        },
    })
}

async fn my_device_list(State(state): State<AppState>, user: AuthUser) -> Reply<DeviceListView> {
    ok(device_list_view(&state, user.user_id).await?)
}

async fn user_device_list(State(state): State<AppState>, user: AuthUser, ApiPath(target): ApiPath<Uuid>) -> Reply<DeviceListView> {
    ensure_visible(&state.db, user.user_id, target).await?;
    ok(device_list_view(&state, target).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishDeviceListRequest {
    pub version: i64,
    pub device_list_b64: String,
    pub signature_b64: Option<String>,
}

/// Bytes a device signs to publish a device list.
pub fn device_list_signing_bytes(user_id: Uuid, version: i64, list: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = util::sha256(list).as_slice().try_into().expect("sha256 digest");
    kachd_protocol::secure::device_list_signing_bytes(user_id, version, &digest)
}

async fn publish_device_list(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<PublishDeviceListRequest>,
) -> Reply<DeviceListView> {
    let dev = bound_device(&state.db, &user).await?;
    let list = decode_b64("deviceListB64", &req.device_list_b64, MAX_BLOB)?;
    if let Some(sig) = &req.signature_b64 {
        if !verify_sig(&dev.signing_public_key_b64, &device_list_signing_bytes(user.user_id, req.version, &list), sig) {
            return Err(invalid_signature());
        }
    }
    let current: Option<i64> = sqlx::query_scalar("SELECT max(version) FROM secure_device_lists WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_one(&state.db)
        .await?;
    if req.version <= current.unwrap_or(0) {
        return Err(ApiError::conflict("stale_version", format!("version must be greater than {}", current.unwrap_or(0))));
    }
    sqlx::query(
        "INSERT INTO secure_device_lists (user_id, version, device_list_b64, signature_b64, signer_device_id) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(user.user_id)
    .bind(req.version)
    .bind(&req.device_list_b64)
    .bind(&req.signature_b64)
    .bind(&dev.device_id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if crate::error::is_unique_violation(&e) {
            ApiError::conflict("stale_version", "A device list with that version already exists")
        } else {
            e.into()
        }
    })?;
    ok(device_list_view(&state, user.user_id).await?)
}

// ─── Identity ─────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct IdentityView {
    pub user_id: Uuid,
    pub aik_public_key_b64: String,
    pub identity_b64: String,
    pub generation: i64,
    pub updated_at: DateTime<Utc>,
}

async fn load_identity(state: &AppState, user_id: Uuid) -> ApiResult<IdentityView> {
    sqlx::query_as::<_, IdentityView>(
        "SELECT user_id, aik_public_key_b64, identity_b64, generation, updated_at FROM secure_identities WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Identity"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserQuery {
    pub user_id: Option<Uuid>,
}

async fn get_identity(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<UserQuery>) -> Reply<IdentityView> {
    let target = q.user_id.unwrap_or(user.user_id);
    ensure_visible(&state.db, user.user_id, target).await?;
    ok(load_identity(&state, target).await?)
}

async fn my_identity(State(state): State<AppState>, user: AuthUser) -> Reply<IdentityView> {
    ok(load_identity(&state, user.user_id).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishIdentityRequest {
    pub aik_public_key_b64: String,
    pub identity_b64: String,
    /// Required to rotate the AIK: must equal the current generation (CAS).
    pub expected_generation: Option<i64>,
}

async fn publish_identity(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<PublishIdentityRequest>,
) -> Reply<IdentityView> {
    bound_device(&state.db, &user).await?;
    decode_b64("aikPublicKeyB64", &req.aik_public_key_b64, 1024)?;
    decode_b64("identityB64", &req.identity_b64, MAX_BLOB)?;
    let mut tx = state.db.begin().await?;
    let current: Option<(String, i64)> =
        sqlx::query_as("SELECT aik_public_key_b64, generation FROM secure_identities WHERE user_id = $1 FOR UPDATE")
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    match current {
        None => {
            sqlx::query("INSERT INTO secure_identities (user_id, aik_public_key_b64, identity_b64) VALUES ($1, $2, $3)")
                .bind(user.user_id)
                .bind(&req.aik_public_key_b64)
                .bind(&req.identity_b64)
                .execute(&mut *tx)
                .await?;
        }
        Some((aik, _)) if aik == req.aik_public_key_b64 => {
            sqlx::query("UPDATE secure_identities SET identity_b64 = $2, updated_at = now() WHERE user_id = $1")
                .bind(user.user_id)
                .bind(&req.identity_b64)
                .execute(&mut *tx)
                .await?;
        }
        Some((_, generation)) => {
            if req.expected_generation != Some(generation) {
                return Err(ApiError::conflict(
                    "generation_mismatch",
                    format!("Rotating the identity key requires expectedGeneration = {generation}"),
                ));
            }
            sqlx::query(
                "UPDATE secure_identities SET aik_public_key_b64 = $2, identity_b64 = $3, generation = generation + 1, updated_at = now()
                 WHERE user_id = $1",
            )
            .bind(user.user_id)
            .bind(&req.aik_public_key_b64)
            .bind(&req.identity_b64)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    ok(load_identity(&state, user.user_id).await?)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryBackupView {
    pub version: i64,
    pub backup_b64: String,
    pub created_at: DateTime<Utc>,
}

async fn latest_backup(state: &AppState, user_id: Uuid) -> ApiResult<Option<RecoveryBackupView>> {
    Ok(sqlx::query_as::<_, RecoveryBackupView>(
        "SELECT version, backup_b64, created_at FROM secure_recovery_backups WHERE user_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?)
}

async fn get_recovery(State(state): State<AppState>, user: AuthUser) -> Reply<RecoveryBackupView> {
    ok(latest_backup(&state, user.user_id).await?.ok_or_else(|| ApiError::not_found("Recovery backup"))?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishRecoveryRequest {
    pub backup_b64: String,
    /// Optional CAS: must equal current version + 1.
    pub version: Option<i64>,
}

async fn publish_recovery(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<PublishRecoveryRequest>,
) -> Reply<RecoveryBackupView> {
    bound_device(&state.db, &user).await?;
    decode_b64("backupB64", &req.backup_b64, MAX_BACKUP)?;
    let current: Option<i64> = sqlx::query_scalar("SELECT max(version) FROM secure_recovery_backups WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_one(&state.db)
        .await?;
    let next = current.unwrap_or(0) + 1;
    if req.version.is_some_and(|v| v != next) {
        return Err(ApiError::conflict("stale_version", format!("next recovery backup version is {next}")));
    }
    let row: RecoveryBackupView = sqlx::query_as(
        "INSERT INTO secure_recovery_backups (user_id, version, backup_b64) VALUES ($1, $2, $3) RETURNING version, backup_b64, created_at",
    )
    .bind(user.user_id)
    .bind(next)
    .bind(&req.backup_b64)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if crate::error::is_unique_violation(&e) {
            ApiError::conflict("stale_version", "Concurrent recovery backup publish; retry")
        } else {
            e.into()
        }
    })?;
    ok(row)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAdmissionView {
    pub device_id: String,
    pub backup: Option<RecoveryBackupView>,
    pub base: ordered::ChainBase,
}

/// Everything a freshly enrolled device needs to restore the account identity
/// and then admit itself with a `recovery` ordered proposal it signs itself.
async fn recovery_admission(State(state): State<AppState>, user: AuthUser) -> Reply<RecoveryAdmissionView> {
    let dev = bound_device(&state.db, &user).await?;
    let backup = latest_backup(&state, user.user_id).await?;
    let base = ordered::chain_base(&state.db, user.user_id).await?;
    ok(RecoveryAdmissionView { device_id: dev.device_id, backup, base })
}
