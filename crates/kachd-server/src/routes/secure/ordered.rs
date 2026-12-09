//! Per-account hash-chained ordered admission history.
//!
//! Proposals are prepared against an explicit base `(seq, head)` (optimistic
//! CAS), signed by an active device of the account, and published atomically.
//! A stale base is rejected with `409 stale_base`; publish is idempotent.

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::{bound_device, decode_b64, ensure_visible, invalid_signature, verify_sig, ORDERED_CONTEXT};
use crate::{
    auth::AuthUser,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiQuery},
    state::AppState,
    util,
};

pub const GENESIS_HEAD: [u8; 32] = [0u8; 32];
const KINDS: &[&str] = &["admit", "remove", "rotate", "recovery"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/secure/v1/ordered-admissions", get(list_admissions))
        .route("/api/secure/v1/ordered-admissions/base", get(get_base))
        .route("/api/secure/v1/ordered-proposals/prepare", post(prepare))
        .route("/api/secure/v1/ordered-proposals/publish", post(publish))
        .route("/api/secure/v1/ordered-proposals/recover", get(recover))
}

/// `sha256(prev_head ‖ seq(u64 BE) ‖ kind ‖ 0x00 ‖ subject_device_id ‖ 0x00 ‖ payload)`.
pub fn next_head(prev: &[u8], seq: i64, kind: &str, subject: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(prev.len() + 8 + kind.len() + subject.len() + payload.len() + 2);
    m.extend_from_slice(prev);
    m.extend_from_slice(&(seq as u64).to_be_bytes());
    m.extend_from_slice(kind.as_bytes());
    m.push(0);
    m.extend_from_slice(subject.as_bytes());
    m.push(0);
    m.extend_from_slice(payload);
    util::sha256(m)
}

/// `"kachd-secure/v1/ordered-proposal\0" ‖ proposal_id ‖ user_id ‖ seq(u64 BE) ‖ base_head ‖ head`.
pub fn proposal_signing_bytes(proposal_id: Uuid, user_id: Uuid, seq: i64, base_head: &[u8], head: &[u8]) -> Vec<u8> {
    let mut m = ORDERED_CONTEXT.to_vec();
    m.extend_from_slice(proposal_id.as_bytes());
    m.extend_from_slice(user_id.as_bytes());
    m.extend_from_slice(&(seq as u64).to_be_bytes());
    m.extend_from_slice(base_head);
    m.extend_from_slice(head);
    m
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainBase {
    pub user_id: Uuid,
    pub seq: i64,
    pub head_hex: String,
}

pub async fn chain_base<'e, E: sqlx::PgExecutor<'e>>(db: E, user_id: Uuid) -> ApiResult<ChainBase> {
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT seq, head FROM secure_ordered_admissions WHERE user_id = $1 ORDER BY seq DESC LIMIT 1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    let (seq, head) = row.unwrap_or((0, GENESIS_HEAD.to_vec()));
    Ok(ChainBase { user_id, seq, head_hex: hex::encode(head) })
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub user_id: Uuid,
    pub seq: i64,
    pub kind: String,
    pub device_id: String,
    pub payload_b64: String,
    pub prev_head_hex: String,
    pub head_hex: String,
    pub proposal_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

const ENTRY_COLS: &str = "user_id, seq, kind, device_id, payload_b64, encode(prev_head, 'hex') AS prev_head_hex,
                          encode(head, 'hex') AS head_hex, proposal_id, created_at";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub user_id: Option<Uuid>,
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

async fn list_admissions(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ListQuery>) -> Reply<Vec<EntryView>> {
    let target = q.user_id.unwrap_or(user.user_id);
    ensure_visible(&state.db, user.user_id, target).await?;
    let rows: Vec<EntryView> = sqlx::query_as(&format!(
        "SELECT {ENTRY_COLS} FROM secure_ordered_admissions WHERE user_id = $1 AND seq > $2 ORDER BY seq LIMIT $3"
    ))
    .bind(target)
    .bind(q.after.unwrap_or(0))
    .bind(util::page_limit(q.limit, 100, 500))
    .fetch_all(&state.db)
    .await?;
    ok(rows)
}

async fn get_base(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ListQuery>) -> Reply<ChainBase> {
    let target = q.user_id.unwrap_or(user.user_id);
    ensure_visible(&state.db, user.user_id, target).await?;
    ok(chain_base(&state.db, target).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareRequest {
    pub kind: String,
    pub subject_device_id: String,
    pub payload_b64: String,
    pub base_seq: i64,
    pub base_head_hex: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalView {
    pub proposal_id: Uuid,
    pub user_id: Uuid,
    pub signer_device_id: String,
    pub kind: String,
    pub subject_device_id: String,
    pub seq: i64,
    pub base_seq: i64,
    pub base_head_hex: String,
    pub head_hex: String,
    pub status: String,
    pub published_seq: Option<i64>,
    /// Exact bytes the signer device must sign (base64).
    pub signing_payload_b64: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct ProposalRow {
    id: Uuid,
    user_id: Uuid,
    signer_device_id: String,
    kind: String,
    subject_device_id: String,
    payload_b64: String,
    base_seq: i64,
    base_head: Vec<u8>,
    status: String,
    published_seq: Option<i64>,
    expires_at: DateTime<Utc>,
}

const PROPOSAL_COLS: &str =
    "id, user_id, signer_device_id, kind, subject_device_id, payload_b64, base_seq, base_head, status, published_seq, expires_at";

impl ProposalRow {
    fn head(&self) -> Vec<u8> {
        let payload = util::b64_decode(&self.payload_b64).unwrap_or_default();
        next_head(&self.base_head, self.base_seq + 1, &self.kind, &self.subject_device_id, &payload)
    }
    fn view(&self) -> ProposalView {
        let head = self.head();
        ProposalView {
            proposal_id: self.id,
            user_id: self.user_id,
            signer_device_id: self.signer_device_id.clone(),
            kind: self.kind.clone(),
            subject_device_id: self.subject_device_id.clone(),
            seq: self.base_seq + 1,
            base_seq: self.base_seq,
            base_head_hex: hex::encode(&self.base_head),
            head_hex: hex::encode(&head),
            status: self.status.clone(),
            published_seq: self.published_seq,
            signing_payload_b64: util::b64(proposal_signing_bytes(self.id, self.user_id, self.base_seq + 1, &self.base_head, &head)),
            expires_at: self.expires_at,
        }
    }
}

fn stale(current: &ChainBase) -> ApiError {
    ApiError::conflict(
        "stale_base",
        format!("Ordered history moved on; current base is seq {} head {}", current.seq, current.head_hex),
    )
}

async fn prepare(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<PrepareRequest>) -> Reply<ProposalView> {
    let signer = bound_device(&state.db, &user).await?;
    if !KINDS.contains(&req.kind.as_str()) {
        return Err(ApiError::invalid("invalid_kind", "kind must be admit, remove, rotate or recovery"));
    }
    decode_b64("payloadB64", &req.payload_b64, 64 * 1024)?;
    let base_head = hex::decode(req.base_head_hex.trim())
        .ok()
        .filter(|h| h.len() == 32)
        .ok_or_else(|| ApiError::invalid("invalid_head", "baseHeadHex must be 32 bytes of hex"))?;
    let subject_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM secure_devices WHERE device_id = $1 AND user_id = $2")
            .bind(&req.subject_device_id)
            .bind(user.user_id)
            .fetch_optional(&state.db)
            .await?;
    match subject_status.as_deref() {
        None => return Err(ApiError::not_found("Subject device")),
        Some("active") => {}
        Some(_) => return Err(ApiError::invalid("device_revoked", "Subject device is revoked")),
    }
    let current = chain_base(&state.db, user.user_id).await?;
    if current.seq != req.base_seq || current.head_hex != hex::encode(&base_head) {
        return Err(stale(&current));
    }
    let row: ProposalRow = sqlx::query_as(&format!(
        "INSERT INTO secure_ordered_proposals (user_id, signer_device_id, kind, subject_device_id, payload_b64, base_seq, base_head, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {PROPOSAL_COLS}"
    ))
    .bind(user.user_id)
    .bind(&signer.device_id)
    .bind(&req.kind)
    .bind(&req.subject_device_id)
    .bind(req.payload_b64.trim())
    .bind(req.base_seq)
    .bind(&base_head)
    .bind(Utc::now() + Duration::minutes(10))
    .fetch_one(&state.db)
    .await?;
    ok(row.view())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishRequest {
    pub proposal_id: Uuid,
    pub signature_b64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishedView {
    pub proposal: ProposalView,
    pub entry: Option<EntryView>,
}

async fn load_entry(db: &PgPool, user_id: Uuid, seq: i64) -> ApiResult<Option<EntryView>> {
    Ok(sqlx::query_as(&format!("SELECT {ENTRY_COLS} FROM secure_ordered_admissions WHERE user_id = $1 AND seq = $2"))
        .bind(user_id)
        .bind(seq)
        .fetch_optional(db)
        .await?)
}

async fn publish(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<PublishRequest>) -> Reply<PublishedView> {
    let mut tx = state.db.begin().await?;
    // Serialize every append to this account's chain.
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE").bind(user.user_id).execute(&mut *tx).await?;
    let mut p: ProposalRow = sqlx::query_as(&format!(
        "SELECT {PROPOSAL_COLS} FROM secure_ordered_proposals WHERE id = $1 AND user_id = $2 FOR UPDATE"
    ))
    .bind(req.proposal_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("Proposal"))?;
    if p.status == "published" {
        tx.commit().await?;
        let entry = load_entry(&state.db, user.user_id, p.published_seq.unwrap_or(0)).await?;
        return ok(PublishedView { proposal: p.view(), entry });
    }
    if p.status == "superseded" {
        return Err(ApiError::conflict("stale_base", "Proposal was superseded by a newer history entry"));
    }
    if p.expires_at <= Utc::now() {
        return Err(ApiError::gone("proposal_expired", "Proposal expired; prepare a new one"));
    }
    let key: Option<String> =
        sqlx::query_scalar("SELECT signing_public_key_b64 FROM secure_devices WHERE device_id = $1 AND user_id = $2 AND status = 'active'")
            .bind(&p.signer_device_id)
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let head = p.head();
    let seq = p.base_seq + 1;
    let msg = proposal_signing_bytes(p.id, p.user_id, seq, &p.base_head, &head);
    if !key.is_some_and(|k| verify_sig(&k, &msg, &req.signature_b64)) {
        return Err(invalid_signature());
    }
    let current = chain_base(&mut *tx, user.user_id).await?;
    if current.seq != p.base_seq || current.head_hex != hex::encode(&p.base_head) {
        sqlx::query("UPDATE secure_ordered_proposals SET status = 'superseded' WHERE id = $1").bind(p.id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Err(stale(&current));
    }
    sqlx::query(
        "INSERT INTO secure_ordered_admissions (user_id, seq, kind, device_id, payload_b64, prev_head, head, proposal_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(user.user_id)
    .bind(seq)
    .bind(&p.kind)
    .bind(&p.subject_device_id)
    .bind(&p.payload_b64)
    .bind(&p.base_head)
    .bind(&head)
    .bind(p.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE secure_ordered_proposals SET status = 'published', published_seq = $2 WHERE id = $1")
        .bind(p.id)
        .bind(seq)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if p.kind == "remove" {
        super::revoke_device(&state, user.user_id, &p.subject_device_id).await?;
    }
    p.status = "published".into();
    p.published_seq = Some(seq);
    let entry = load_entry(&state.db, user.user_id, seq).await?;
    ok(PublishedView { proposal: p.view(), entry })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverQuery {
    pub proposal_id: Uuid,
}

async fn recover(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<RecoverQuery>) -> Reply<PublishedView> {
    let p: ProposalRow =
        sqlx::query_as(&format!("SELECT {PROPOSAL_COLS} FROM secure_ordered_proposals WHERE id = $1 AND user_id = $2"))
            .bind(q.proposal_id)
            .bind(user.user_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::not_found("Proposal"))?;
    let entry = match p.published_seq {
        Some(seq) => load_entry(&state.db, user.user_id, seq).await?,
        None => None,
    };
    ok(PublishedView { proposal: p.view(), entry })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_is_deterministic_and_binding() {
        let h1 = next_head(&GENESIS_HEAD, 1, "admit", "dev-aaaaaaaa", b"p");
        assert_eq!(h1, next_head(&GENESIS_HEAD, 1, "admit", "dev-aaaaaaaa", b"p"));
        assert_ne!(h1, next_head(&GENESIS_HEAD, 1, "admit", "dev-aaaaaaab", b"p"));
        assert_ne!(h1, next_head(&GENESIS_HEAD, 2, "admit", "dev-aaaaaaaa", b"p"));
        assert_eq!(h1.len(), 32);
    }
}
