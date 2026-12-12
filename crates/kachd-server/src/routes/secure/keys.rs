//! KeyPackage publication/inventory and single-consumption reservations.
//!
//! A reservation claims one `available` KeyPackage per active target device with
//! `SELECT … FOR UPDATE SKIP LOCKED`, flips it to `reserved` and records it under
//! a `UNIQUE (key_package_id)` row, so a KeyPackage can never be handed out twice.
//! Reservations are idempotent per `(caller, reservationKey)`.

use std::collections::BTreeSet;

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::dm::{KeyPackagePublishRequest, KeyPackageRecord, ReserveKeyPackagesRequest};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{bound_device, decode_b64, ensure_visible, require_bound};
use crate::{
    auth::AuthUser,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiQuery},
    perms,
    state::AppState,
    util,
};

const MAX_PER_PUBLISH: usize = 100;
const MAX_AVAILABLE_PER_DEVICE: i64 = 500;
const MAX_KEY_PACKAGE_BYTES: usize = 48 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/secure/v1/key-packages/inventory", get(inventory))
        .route("/api/secure/v1/key-packages/publish", post(publish))
        .route("/api/secure/v1/key-packages/recover", get(recover_own))
        .route("/api/secure/v1/dm-key-reservations/reserve", post(reserve))
        .route("/api/secure/v1/dm-key-reservations/recover", get(recover_reservation))
}

#[derive(sqlx::FromRow)]
struct KeyPackageRow {
    id: Uuid,
    user_id: Uuid,
    device_id: String,
    key_package_b64: String,
    created_at: DateTime<Utc>,
}

impl KeyPackageRow {
    fn record(self) -> KeyPackageRecord {
        KeyPackageRecord {
            id: self.id,
            user_id: self.user_id,
            device_id: self.device_id,
            key_package_b64: self.key_package_b64,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishResult {
    pub device_id: String,
    pub published: i64,
    pub duplicates: i64,
    pub available: i64,
}

async fn publish(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<KeyPackagePublishRequest>,
) -> Reply<PublishResult> {
    require_bound(&state.db, &user, &req.device_id).await?;
    if req.key_packages_b64.is_empty() || req.key_packages_b64.len() > MAX_PER_PUBLISH {
        return Err(ApiError::invalid("invalid_input", format!("Publish between 1 and {MAX_PER_PUBLISH} key packages")));
    }
    let mut decoded = Vec::with_capacity(req.key_packages_b64.len());
    for kp in &req.key_packages_b64 {
        let bytes = decode_b64("keyPackagesB64[]", kp, MAX_KEY_PACKAGE_BYTES)?;
        decoded.push((util::b64(&bytes), util::sha256(&bytes)));
    }
    let mut tx = state.db.begin().await?;
    let available: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM secure_key_packages WHERE device_id = $1 AND status = 'available'",
    )
    .bind(&req.device_id)
    .fetch_one(&mut *tx)
    .await?;
    if available + decoded.len() as i64 > MAX_AVAILABLE_PER_DEVICE {
        return Err(ApiError::conflict(
            "inventory_full",
            format!("A device may hold at most {MAX_AVAILABLE_PER_DEVICE} unreserved key packages"),
        ));
    }
    let mut published = 0;
    for (b64, hash) in &decoded {
        let res = sqlx::query(
            "INSERT INTO secure_key_packages (user_id, device_id, key_package_b64, key_package_hash) VALUES ($1, $2, $3, $4)
             ON CONFLICT (key_package_hash) DO NOTHING",
        )
        .bind(user.user_id)
        .bind(&req.device_id)
        .bind(b64)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        published += res.rows_affected() as i64;
    }
    tx.commit().await?;
    ok(PublishResult {
        device_id: req.device_id,
        published,
        duplicates: decoded.len() as i64 - published,
        available: available + published,
    })
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct InventoryItem {
    pub device_id: String,
    pub available: i64,
    pub reserved: i64,
}

async fn inventory(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<InventoryItem>> {
    let rows: Vec<InventoryItem> = sqlx::query_as(
        "SELECT d.device_id,
                count(k.id) FILTER (WHERE k.status = 'available') AS available,
                count(k.id) FILTER (WHERE k.status = 'reserved') AS reserved
         FROM secure_devices d LEFT JOIN secure_key_packages k ON k.device_id = d.device_id
         WHERE d.user_id = $1 AND d.status = 'active'
         GROUP BY d.device_id, d.created_at ORDER BY d.created_at",
    )
    .bind(user.user_id)
    .fetch_all(&state.db)
    .await?;
    ok(rows)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnRecoverQuery {
    pub device_id: Option<String>,
}

/// The caller's still-unreserved KeyPackages (for the bound device, or `?deviceId` they own).
async fn recover_own(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(q): ApiQuery<OwnRecoverQuery>,
) -> Reply<Vec<KeyPackageRecord>> {
    let device_id = match q.device_id {
        Some(d) => {
            super::owned_active_device(&state.db, user.user_id, &d).await?.ok_or_else(|| ApiError::not_found("Device"))?;
            d
        }
        None => bound_device(&state.db, &user).await?.device_id,
    };
    let rows: Vec<KeyPackageRow> = sqlx::query_as(
        "SELECT id, user_id, device_id, key_package_b64, created_at FROM secure_key_packages
         WHERE device_id = $1 AND user_id = $2 AND status = 'available' ORDER BY created_at",
    )
    .bind(&device_id)
    .bind(user.user_id)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(KeyPackageRow::record).collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservedPackage {
    pub reservation_id: Uuid,
    pub target_user_id: Uuid,
    pub target_device_id: String,
    pub key_package: KeyPackageRecord,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingDevice {
    pub user_id: Uuid,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservationView {
    pub reservation_key: String,
    pub reservations: Vec<ReservedPackage>,
    /// Active target devices that had no available KeyPackage.
    pub missing_devices: Vec<MissingDevice>,
    /// `false` when an earlier reservation with this key was returned.
    pub created: bool,
}

#[derive(sqlx::FromRow)]
struct ReservationRow {
    reservation_id: Uuid,
    target_user_id: Uuid,
    target_device_id: String,
    id: Uuid,
    user_id: Uuid,
    device_id: String,
    key_package_b64: String,
    created_at: DateTime<Utc>,
}

async fn load_reservations(db: impl sqlx::PgExecutor<'_>, reserver: Uuid, key: &str) -> ApiResult<Vec<ReservedPackage>> {
    let rows: Vec<ReservationRow> = sqlx::query_as(
        "SELECT r.id AS reservation_id, r.target_user_id, r.target_device_id,
                k.id, k.user_id, k.device_id, k.key_package_b64, k.created_at
         FROM secure_key_reservations r JOIN secure_key_packages k ON k.id = r.key_package_id
         WHERE r.reserver_user_id = $1 AND r.reservation_key = $2 ORDER BY r.created_at, r.target_device_id",
    )
    .bind(reserver)
    .bind(key)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ReservedPackage {
            reservation_id: r.reservation_id,
            target_user_id: r.target_user_id,
            target_device_id: r.target_device_id,
            key_package: KeyPackageRecord {
                id: r.id,
                user_id: r.user_id,
                device_id: r.device_id,
                key_package_b64: r.key_package_b64,
                created_at: r.created_at,
            },
        })
        .collect())
}

fn validate_reservation_key(key: &str) -> ApiResult<()> {
    if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
        return Err(ApiError::invalid("invalid_reservation_key", "reservationKey must be 1-128 printable characters"));
    }
    Ok(())
}

/// Reserves one KeyPackage per active device of each target (excluding the caller's bound device).
pub(crate) async fn reserve_core(state: &AppState, user: &AuthUser, targets: &[Uuid], key: &str, device: Option<Uuid>) -> ApiResult<ReservationView> {
    if device.is_some() && (targets != [user.user_id] || user.secure_device_id.is_none()) {
        return Err(ApiError::invalid("invalid_input", "A targeted reservation requires your own bound account"));
    }
    let device = device.map(|id| id.to_string());
    validate_reservation_key(key)?;
    let targets: BTreeSet<Uuid> = targets.iter().copied().collect();
    if targets.is_empty() || targets.len() > 50 {
        return Err(ApiError::invalid("invalid_input", "targetUserIds must contain 1-50 users"));
    }
    for t in &targets {
        ensure_visible(&state.db, user.user_id, *t).await?;
        if *t != user.user_id && perms::is_blocked_either(&state.db, user.user_id, *t).await? {
            return Err(ApiError::forbidden_code("blocked", "You cannot reserve key packages for this user"));
        }
    }
    // A unique constraint on (caller, key, device) does not serialize two
    // simultaneous uses of the same key for *different* devices. Keep the
    // replay check and claims on one connection under a per-request lock.
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("secure-reserve:{}:{key}", user.user_id))
        .execute(&mut *tx).await?;
    let existing = load_reservations(&mut *tx, user.user_id, key).await?;
    if !existing.is_empty() {
        if existing.iter().any(|row| !targets.contains(&row.target_user_id)
            || device.as_ref().is_some_and(|id| id != &row.target_device_id)) {
            return Err(ApiError::conflict("reservation_conflict", "Reservation key already used for another target"));
        }
        return Ok(ReservationView { reservation_key: key.into(), reservations: existing, missing_devices: vec![], created: false });
    }
    let own_device = user.secure_device_id.clone();
    let mut missing = Vec::new();
    for t in &targets {
        let devices: Vec<String> = sqlx::query_scalar(
            "SELECT device_id FROM secure_devices WHERE user_id = $1 AND status = 'active'
                AND device_id IS DISTINCT FROM $2 AND ($3::text IS NULL OR device_id = $3)
                ORDER BY created_at, device_id",
        )
        .bind(t).bind(&own_device).bind(&device).fetch_all(&mut *tx).await?;
        for device_id in devices {
            let claimed: Option<Uuid> = sqlx::query_scalar(
                "UPDATE secure_key_packages SET status = 'reserved', reserved_at = now()
                 WHERE id = (SELECT id FROM secure_key_packages
                             WHERE device_id = $1 AND status = 'available'
                             ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
                 RETURNING id",
            )
            .bind(&device_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(kp) = claimed else {
                missing.push(MissingDevice { user_id: *t, device_id });
                continue;
            };
            sqlx::query(
                "INSERT INTO secure_key_reservations (reserver_user_id, reservation_key, target_user_id, target_device_id, key_package_id)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(user.user_id)
            .bind(key)
            .bind(*t)
            .bind(&device_id)
            .bind(kp)
            .execute(&mut *tx)
            .await?;
        }
    }
    let reservations = load_reservations(&mut *tx, user.user_id, key).await?;
    tx.commit().await?;
    Ok(ReservationView { reservation_key: key.into(), reservations, missing_devices: missing, created: true })
}

async fn reserve(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<ReserveKeyPackagesRequest>,
) -> Reply<ReservationView> {
    ok(reserve_core(&state, &user, &req.target_user_ids, req.reservation_key.trim(), req.target_device_id).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservationQuery {
    pub reservation_key: String,
}

async fn recover_reservation(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(q): ApiQuery<ReservationQuery>,
) -> Reply<ReservationView> {
    let key = q.reservation_key.trim();
    validate_reservation_key(key)?;
    let reservations = load_reservations(&state.db, user.user_id, key).await?;
    if reservations.is_empty() {
        return Err(ApiError::not_found("Reservation"));
    }
    ok(ReservationView { reservation_key: key.into(), reservations, missing_devices: vec![], created: false })
}
