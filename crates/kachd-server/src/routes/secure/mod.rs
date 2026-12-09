//! OpenMLS Delivery Service (`/api/secure/v1/*`).
//!
//! The server never sees plaintext or MLS secrets. It stores device identities,
//! signed device lists, a per-account hash-chained admission history, KeyPackages
//! (each reservable exactly once), and per-conversation MLS logs with a
//! transactional, gap-free monotonic `seq` and server-enforced epoch ordering.
//!
//! # Canonical signed byte strings (all Ed25519, raw 32-byte public keys)
//!
//! | Purpose | Message |
//! |---|---|
//! | Enrollment | `"kachd-secure/v1/enroll\0" ‖ challenge` |
//! | Device proof (session binding) | `"kachd-secure/v1/device-proof\0" ‖ challenge` |
//! | Device list | `"kachd-secure/v1/device-list\0" ‖ user_id(16) ‖ version(u64 BE) ‖ sha256(device_list)` |
//! | Ordered proposal | `"kachd-secure/v1/ordered-proposal\0" ‖ proposal_id(16) ‖ user_id(16) ‖ seq(u64 BE) ‖ base_head(32) ‖ head(32)` |
//!
//! Ordered-chain heads: `head = sha256(prev_head ‖ seq(u64 BE) ‖ kind ‖ 0x00 ‖ subject_device_id ‖ 0x00 ‖ payload)`
//! with a genesis head of 32 zero bytes. UUIDs are their 16 raw bytes.

mod devices;
mod groups;
mod keys;
mod ordered;

use axum::Router;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use kachd_protocol::dm::SecureDeviceRecord;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    error::{ApiError, ApiResult},
    state::AppState,
    util,
};

pub const CIPHER_SUITE: &str = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";

// Shared with `kachd-client` so both sides sign / verify identical bytes.
pub use kachd_protocol::secure::{DEVICE_LIST_CONTEXT, ENROLL_CONTEXT, PROVE_CONTEXT};
pub const ORDERED_CONTEXT: &[u8] = b"kachd-secure/v1/ordered-proposal\0";

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(devices::router())
        .merge(ordered::router())
        .merge(keys::router())
        .merge(groups::router())
}

/// Decodes a base64 field, enforcing a maximum decoded size.
pub(crate) fn decode_b64(field: &str, v: &str, max_bytes: usize) -> ApiResult<Vec<u8>> {
    let bytes = util::b64_decode(v).ok_or_else(|| ApiError::invalid("invalid_base64", format!("{field} is not valid base64")))?;
    if bytes.is_empty() {
        return Err(ApiError::invalid("invalid_input", format!("{field} must not be empty")));
    }
    if bytes.len() > max_bytes {
        return Err(ApiError::payload_too_large(format!("{field} exceeds {max_bytes} bytes")));
    }
    Ok(bytes)
}

pub(crate) fn verifying_key(b64: &str) -> ApiResult<VerifyingKey> {
    let raw = util::b64_decode(b64).unwrap_or_default();
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| ApiError::invalid("invalid_public_key", "signingPublicKeyB64 must be a 32-byte Ed25519 key"))?;
    VerifyingKey::from_bytes(&arr).map_err(|_| ApiError::invalid("invalid_public_key", "signing key is not a valid Ed25519 point"))
}

/// Strict Ed25519 verification of `sig_b64` over `msg`.
pub(crate) fn verify_sig(public_key_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(vk) = verifying_key(public_key_b64) else { return false };
    let Some(sig) = util::b64_decode(sig_b64).and_then(|s| Signature::from_slice(&s).ok()) else { return false };
    vk.verify_strict(msg, &sig).is_ok()
}

pub(crate) fn invalid_signature() -> ApiError {
    ApiError::invalid("invalid_signature", "Signature verification failed")
}

pub(crate) fn validate_device_id(id: &str) -> ApiResult<()> {
    let ok = (8..=128).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid("invalid_device_id", "deviceId must be 8-128 characters of [A-Za-z0-9_-]"))
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct DeviceRow {
    pub device_id: String,
    pub user_id: Uuid,
    pub platform: String,
    pub device_name: String,
    pub signing_public_key_b64: String,
    pub credential_b64: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

pub(crate) const DEVICE_COLS: &str =
    "device_id, user_id, platform, device_name, signing_public_key_b64, credential_b64, status, created_at";

impl DeviceRow {
    pub fn record(&self) -> SecureDeviceRecord {
        SecureDeviceRecord {
            device_id: self.device_id.clone(),
            user_id: self.user_id,
            platform: self.platform.clone(),
            device_name: self.device_name.clone(),
            signing_public_key_b64: self.signing_public_key_b64.clone(),
            credential_b64: self.credential_b64.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
        }
    }
}

/// An active device owned by `user_id`.
pub(crate) async fn owned_active_device(db: &PgPool, user_id: Uuid, device_id: &str) -> ApiResult<Option<DeviceRow>> {
    Ok(sqlx::query_as::<_, DeviceRow>(&format!(
        "SELECT {DEVICE_COLS} FROM secure_devices WHERE device_id = $1 AND user_id = $2 AND status = 'active'"
    ))
    .bind(device_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?)
}

pub(crate) async fn active_devices(db: &PgPool, user_id: Uuid) -> ApiResult<Vec<DeviceRow>> {
    Ok(sqlx::query_as::<_, DeviceRow>(&format!(
        "SELECT {DEVICE_COLS} FROM secure_devices WHERE user_id = $1 AND status = 'active' ORDER BY created_at, device_id"
    ))
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

fn not_bound() -> ApiError {
    ApiError::forbidden_code("device_not_bound", "This session has not proven possession of an active secure device")
}

/// The active device this session is bound to (403 `device_not_bound` otherwise).
pub(crate) async fn bound_device(db: &PgPool, user: &AuthUser) -> ApiResult<DeviceRow> {
    let id = user.secure_device_id.as_deref().ok_or_else(not_bound)?;
    owned_active_device(db, user.user_id, id).await?.ok_or_else(not_bound)
}

/// Requires the session-bound device to be exactly `device_id`.
pub(crate) async fn require_bound(db: &PgPool, user: &AuthUser, device_id: &str) -> ApiResult<DeviceRow> {
    let dev = bound_device(db, user).await?;
    if dev.device_id != device_id {
        return Err(not_bound());
    }
    Ok(dev)
}

/// Target user must exist and neither side may block the other (404 otherwise).
pub(crate) async fn ensure_visible(db: &PgPool, me: Uuid, target: Uuid) -> ApiResult<()> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND disabled_at IS NULL)")
        .bind(target)
        .fetch_one(db)
        .await?;
    if !exists || (me != target && crate::perms::is_blocked_either(db, me, target).await?) {
        return Err(ApiError::not_found("User"));
    }
    Ok(())
}

/// Revokes a device: flips status, drops unreserved KeyPackages, unbinds sessions.
pub(crate) async fn revoke_device(state: &AppState, user_id: Uuid, device_id: &str) -> ApiResult<bool> {
    let mut tx = state.db.begin().await?;
    let res = sqlx::query(
        "UPDATE secure_devices SET status = 'revoked', revoked_at = now() WHERE device_id = $1 AND user_id = $2 AND status = 'active'",
    )
    .bind(device_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM secure_key_packages WHERE device_id = $1 AND status = 'available'")
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE user_sessions SET secure_device_id = NULL, secure_bound_at = NULL WHERE user_id = $1 AND secure_device_id = $2")
        .bind(user_id)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(res.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ids() {
        assert!(validate_device_id("dev_ABC-123").is_ok());
        assert!(validate_device_id("short").is_err());
        assert!(validate_device_id("has space here").is_err());
    }

    #[test]
    fn signature_roundtrip() {
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = util::b64(sk.verifying_key().as_bytes());
        let sig = util::b64(sk.sign(b"msg").to_bytes());
        assert!(verify_sig(&pk, b"msg", &sig));
        assert!(!verify_sig(&pk, b"other", &sig));
        assert!(!verify_sig("bm90IGEga2V5", b"msg", &sig));
    }
}
