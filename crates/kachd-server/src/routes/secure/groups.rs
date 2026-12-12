//! MLS DM groups: group registration, the ordered per-conversation log
//! (commits / proposals / welcomes / application messages), welcomes, epoch
//! proofs and encrypted blobs.
//!
//! Every append runs in one transaction holding `secure_dm_groups … FOR UPDATE`:
//! it checks the epoch, allocates `seq = last_seq + 1` (gap-free, strictly
//! monotonic), advances the epoch on commits, and is idempotent on
//! `(conversation, sender_device_id, client_nonce)`.

use std::collections::HashSet;

use axum::{
    extract::State,
    http::HeaderValue,
    response::Response,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    dm::{MlsGroupEnvelopeRequest, MlsLogEnvelope, SecureDeviceRecord},
    realtime::WsServerEvent,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::{active_devices, bound_device, decode_b64, keys, require_bound, DeviceRow};
use crate::{
    auth::AuthUser,
    domain::dm,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiQuery},
    perms,
    realtime::Topic,
    routes::{dms, uploads},
    state::AppState,
    util,
};

const MAX_PAYLOAD_BYTES: usize = 768 * 1024;
/// `dm_messages.ciphertext_b64` column limit.
const MAX_TIMELINE_CIPHERTEXT: usize = 262_144;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/secure/v1/dm-groups/accept", post(accept))
        .route("/api/secure/v1/dm-groups/resolve", post(resolve))
        .route("/api/secure/v1/dm-groups/receive", get(receive))
        .route("/api/secure/v1/dm-groups/recover", get(recover))
        .route("/api/secure/v1/dm-groups/proof/publish", post(proof_publish))
        .route("/api/secure/v1/dm-groups/proof/recover", get(proof_recover))
        .route("/api/secure/v1/dm-groups/members/state", get(members_state))
        .route("/api/secure/v1/dm-groups/members/packages", post(members_packages))
        .route("/api/secure/v1/dm-groups/members/publish", post(members_publish))
        .route("/api/secure/v1/dm-groups/members/welcome", get(members_welcome))
        .route("/api/secure/v1/dm-groups/text/publish", post(text_publish))
        .route("/api/secure/v1/dm-groups/text/read", get(text_read))
        .route("/api/secure/v1/dm-groups/text/recover", get(text_recover))
        .route("/api/secure/v1/dm-groups/blobs/presign", post(blob_presign))
        .route("/api/secure/v1/dm-groups/blobs/confirm", post(blob_confirm))
        .route("/api/secure/v1/dm-groups/blobs/fetch", get(blob_fetch))
}

// ─── Group state ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct GroupState {
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub creator_user_id: Uuid,
    pub creator_device_id: String,
    pub epoch: i64,
    pub last_seq: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// The wire format requires a UUID. The nil UUID identifies a deleted creator.
const GROUP_COLS: &str = "conversation_id, mls_group_id,
    COALESCE(creator_user_id, '00000000-0000-0000-0000-000000000000'::uuid) AS creator_user_id,
    creator_device_id, epoch, last_seq, created_at, updated_at";

async fn load_group(db: &PgPool, conversation_id: Uuid) -> ApiResult<Option<GroupState>> {
    Ok(sqlx::query_as::<_, GroupState>(&format!("SELECT {GROUP_COLS} FROM secure_dm_groups WHERE conversation_id = $1"))
        .bind(conversation_id)
        .fetch_optional(db)
        .await?)
}

async fn require_group(db: &PgPool, conversation_id: Uuid) -> ApiResult<GroupState> {
    load_group(db, conversation_id).await?.ok_or_else(|| ApiError::not_found("MLS group"))
}

/// Participant check (404 for outsiders) + block check for 1:1 conversations.
async fn participant(state: &AppState, user: &AuthUser, conversation_id: Uuid, writing: bool) -> ApiResult<dm::ConversationRow> {
    let conv = dm::require_participant(&state.db, conversation_id, user.user_id).await?;
    if writing && conv.kind == "direct" {
        if let Some(peer) = dm::direct_peer(&state.db, conversation_id, user.user_id).await? {
            if perms::is_blocked_either(&state.db, user.user_id, peer).await? {
                return Err(ApiError::forbidden_code("blocked", "You cannot message this user"));
            }
        }
    }
    Ok(conv)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptRequest {
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    /// Defaults to the session-bound device.
    pub device_id: Option<String>,
    pub epoch: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptResponse {
    pub group: GroupState,
    /// `true` if this request registered the group, `false` if it already existed.
    pub created: bool,
}

async fn accept(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<AcceptRequest>) -> Reply<AcceptResponse> {
    participant(&state, &user, req.conversation_id, true).await?;
    let dev = match &req.device_id {
        Some(d) => require_bound(&state.db, &user, d).await?,
        None => bound_device(&state.db, &user).await?,
    };
    let gid = req.mls_group_id.trim();
    if gid.is_empty() || gid.len() > 256 {
        return Err(ApiError::invalid("invalid_group_id", "mlsGroupId must be 1-256 characters"));
    }
    let epoch = req.epoch.unwrap_or(0);
    if epoch < 0 {
        return Err(ApiError::invalid("invalid_epoch", "epoch must be non-negative"));
    }
    let mut tx = state.db.begin().await?;
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO secure_dm_groups (conversation_id, mls_group_id, creator_user_id, creator_device_id, epoch)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING conversation_id",
    )
    .bind(req.conversation_id)
    .bind(gid)
    .bind(user.user_id)
    .bind(&dev.device_id)
    .bind(epoch)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_some() {
        sqlx::query("UPDATE dm_conversations SET mls_group_id = $2, encryption_mode = 'openmls-v1', updated_at = now() WHERE id = $1")
            .bind(req.conversation_id)
            .bind(gid)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if crate::error::is_unique_violation(&e) {
                    ApiError::conflict("group_conflict", "That mlsGroupId is already in use")
                } else {
                    e.into()
                }
            })?;
        tx.commit().await?;
        return ok(AcceptResponse { group: require_group(&state.db, req.conversation_id).await?, created: true });
    }
    drop(tx);
    match load_group(&state.db, req.conversation_id).await? {
        Some(g) if g.mls_group_id == gid => ok(AcceptResponse { group: g, created: false }),
        Some(g) => Err(ApiError::conflict(
            "group_conflict",
            format!("Conversation already has MLS group {}; resolve and join it", g.mls_group_id),
        )),
        None => Err(ApiError::conflict("group_conflict", "That mlsGroupId is already used by another conversation")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationRef {
    pub conversation_id: Uuid,
}

async fn resolve(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<ConversationRef>) -> Reply<GroupState> {
    participant(&state, &user, req.conversation_id, false).await?;
    ok(require_group(&state.db, req.conversation_id).await?)
}

// ─── Log ──────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct LogRow {
    seq: i64,
    conversation_id: Uuid,
    mls_group_id: String,
    epoch: i64,
    sender_user_id: Uuid,
    sender_device_id: String,
    kind: String,
    payload_b64: String,
    created_at: DateTime<Utc>,
}

const LOG_COLS: &str = "seq, conversation_id, mls_group_id, epoch, sender_user_id, sender_device_id, kind, payload_b64, created_at";

impl LogRow {
    fn envelope(self) -> MlsLogEnvelope {
        MlsLogEnvelope {
            seq: self.seq,
            conversation_id: self.conversation_id,
            mls_group_id: self.mls_group_id,
            epoch: self.epoch,
            sender_user_id: self.sender_user_id,
            sender_device_id: self.sender_device_id,
            kind: self.kind,
            payload_b64: self.payload_b64,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishResponse {
    pub envelope: MlsLogEnvelope,
    /// Group epoch after this append.
    pub epoch: i64,
    /// `false` if this was an idempotent replay of an earlier publish (same clientNonce).
    pub created: bool,
    /// For new `application` envelopes: the ciphertext-only timeline row (no plaintext).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<kachd_protocol::dm::DmMessageItem>,
}

/// Appends one envelope to a conversation's MLS log (see module docs).
async fn append(state: &AppState, user: &AuthUser, req: &MlsGroupEnvelopeRequest, allowed: &[&str]) -> ApiResult<PublishResponse> {
    if !allowed.contains(&req.kind.as_str()) {
        return Err(ApiError::invalid("invalid_kind", format!("kind must be one of: {}", allowed.join(", "))));
    }
    require_bound(&state.db, user, &req.sender_device_id).await?;
    participant(state, user, req.conversation_id, true).await?;
    decode_b64("payloadB64", &req.payload_b64, MAX_PAYLOAD_BYTES)?;
    let nonce = util::non_empty(req.client_nonce.clone());
    if nonce.as_ref().is_some_and(|n| n.len() > 128) {
        return Err(ApiError::invalid("invalid_nonce", "clientNonce must be at most 128 characters"));
    }
    let welcomes = req.welcome_targets.clone().unwrap_or_default();
    if !welcomes.is_empty() && req.kind != "commit" && req.kind != "welcome" {
        return Err(ApiError::invalid("invalid_welcomes", "welcomeTargets are only allowed on commit/welcome envelopes"));
    }
    if welcomes.len() > 100 {
        return Err(ApiError::invalid("invalid_welcomes", "At most 100 welcome targets"));
    }
    let participants: HashSet<Uuid> = dm::active_participants(&state.db, req.conversation_id).await?.into_iter().collect();
    for w in &welcomes {
        decode_b64("welcomeB64", &w.welcome_b64, MAX_PAYLOAD_BYTES)?;
        if !participants.contains(&w.recipient_user_id)
            || super::owned_active_device(&state.db, w.recipient_user_id, &w.recipient_device_id).await?.is_none()
        {
            return Err(ApiError::invalid(
                "invalid_welcome_target",
                format!("Welcome recipient {}/{} is not an active participant device", w.recipient_user_id, w.recipient_device_id),
            ));
        }
    }

    let mut tx = state.db.begin().await?;
    let group: Option<(String, i64, i64)> =
        sqlx::query_as("SELECT mls_group_id, epoch, last_seq FROM secure_dm_groups WHERE conversation_id = $1 FOR UPDATE")
            .bind(req.conversation_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (group_id, epoch, last_seq) =
        group.ok_or_else(|| ApiError::conflict("group_not_accepted", "No MLS group is registered for this conversation"))?;
    if let Some(n) = &nonce {
        let existing: Option<LogRow> = sqlx::query_as(&format!(
            "SELECT {LOG_COLS} FROM secure_mls_log WHERE conversation_id = $1 AND sender_device_id = $2 AND client_nonce = $3"
        ))
        .bind(req.conversation_id)
        .bind(&req.sender_device_id)
        .bind(n)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            tx.commit().await?;
            return Ok(PublishResponse { envelope: row.envelope(), epoch, created: false, message: None });
        }
    }
    if group_id != req.mls_group_id {
        return Err(ApiError::conflict("group_mismatch", format!("Conversation's MLS group is {group_id}")));
    }
    if req.epoch != epoch {
        return Err(ApiError::conflict("epoch_mismatch", format!("Group is at epoch {epoch}")));
    }
    let seq = last_seq + 1;
    let new_epoch = if req.kind == "commit" { epoch + 1 } else { epoch };
    let row: LogRow = sqlx::query_as(&format!(
        "INSERT INTO secure_mls_log (conversation_id, seq, mls_group_id, epoch, sender_user_id, sender_device_id, kind, payload_b64, client_nonce)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {LOG_COLS}"
    ))
    .bind(req.conversation_id)
    .bind(seq)
    .bind(&group_id)
    .bind(epoch)
    .bind(user.user_id)
    .bind(&req.sender_device_id)
    .bind(&req.kind)
    .bind(req.payload_b64.trim())
    .bind(&nonce)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE secure_dm_groups SET last_seq = $2, epoch = $3, updated_at = now() WHERE conversation_id = $1")
        .bind(req.conversation_id)
        .bind(seq)
        .bind(new_epoch)
        .execute(&mut *tx)
        .await?;
    for w in &welcomes {
        sqlx::query(
            "INSERT INTO secure_mls_welcomes (conversation_id, mls_group_id, epoch, log_seq, sender_user_id, recipient_user_id, recipient_device_id, welcome_b64)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(req.conversation_id)
        .bind(&group_id)
        .bind(new_epoch)
        .bind(seq)
        .bind(user.user_id)
        .bind(w.recipient_user_id)
        .bind(&w.recipient_device_id)
        .bind(w.welcome_b64.trim())
        .execute(&mut *tx)
        .await?;
    }
    // Application messages are mirrored into the conversation timeline as an
    // opaque ciphertext-only row (empty `content`) so unread counts, previews,
    // notifications, pagination and `dm_message_created` events work unchanged.
    let mirrored: Option<dms::DmMessageRow> = if req.kind == "application" && row.payload_b64.len() > MAX_TIMELINE_CIPHERTEXT {
        // Too large for a timeline row (e.g. a future encrypted blob): log only.
        sqlx::query("UPDATE dm_conversations SET last_message_at = $2, updated_at = now() WHERE id = $1")
            .bind(req.conversation_id)
            .bind(row.created_at)
            .execute(&mut *tx)
            .await?;
        None
    } else if req.kind == "application" {
        let dm_seq: i64 = sqlx::query_scalar(
            "UPDATE dm_conversations SET last_seq = last_seq + 1, last_message_at = $2, updated_at = now()
             WHERE id = $1 RETURNING last_seq",
        )
        .bind(req.conversation_id)
        .bind(row.created_at)
        .fetch_one(&mut *tx)
        .await?;
        Some(
            sqlx::query_as(&format!(
                "INSERT INTO dm_messages (conversation_id, sender_id, content, ciphertext_b64, encryption_mode, epoch, seq, created_at)
                 VALUES ($1, $2, '', $3, 'openmls-v1', $4, $5, $6) RETURNING {}",
                dms::DM_MESSAGE_COLS
            ))
            .bind(req.conversation_id)
            .bind(user.user_id)
            .bind(&row.payload_b64)
            .bind(epoch)
            .bind(dm_seq)
            .bind(row.created_at)
            .fetch_one(&mut *tx)
            .await?,
        )
    } else {
        None
    };
    tx.commit().await?;
    let envelope = row.envelope();
    let mut topics: Vec<Topic> = participants.iter().map(|u| Topic::User(*u)).collect();
    topics.push(Topic::Conversation(req.conversation_id));
    state.hub.publish(&topics, &WsServerEvent::MlsEnvelopeReceived { envelope: envelope.clone() });
    let message = match mirrored {
        Some(dm_row) => {
            let conv = dm::load_conversation(&state.db, req.conversation_id).await?;
            Some(dms::fan_out(state, user.user_id, &conv, dm_row).await?)
        }
        None => None,
    };
    Ok(PublishResponse { envelope, epoch: new_epoch, created: true, message })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogQuery {
    pub conversation_id: Uuid,
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogPage {
    pub entries: Vec<MlsLogEnvelope>,
    pub epoch: i64,
    pub last_seq: i64,
    pub has_more: bool,
}

async fn read_log(state: &AppState, user: &AuthUser, q: &LogQuery, only_application: bool) -> ApiResult<LogPage> {
    participant(state, user, q.conversation_id, false).await?;
    let group = require_group(&state.db, q.conversation_id).await?;
    let limit = util::page_limit(q.limit, 100, 500);
    let rows: Vec<LogRow> = sqlx::query_as(&format!(
        "SELECT {LOG_COLS} FROM secure_mls_log WHERE conversation_id = $1 AND seq > $2 AND ($3 = FALSE OR kind = 'application')
         ORDER BY seq LIMIT $4"
    ))
    .bind(q.conversation_id)
    .bind(q.after.unwrap_or(0).max(0))
    .bind(only_application)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    Ok(LogPage {
        entries: rows.into_iter().take(limit as usize).map(LogRow::envelope).collect(),
        epoch: group.epoch,
        last_seq: group.last_seq,
        has_more,
    })
}

async fn receive(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<LogQuery>) -> Reply<LogPage> {
    ok(read_log(&state, &user, &q, false).await?)
}

async fn text_read(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<LogQuery>) -> Reply<LogPage> {
    ok(read_log(&state, &user, &q, true).await?)
}

async fn text_publish(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<MlsGroupEnvelopeRequest>) -> Reply<PublishResponse> {
    ok(append(&state, &user, &req, &["application"]).await?)
}

async fn members_publish(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<MlsGroupEnvelopeRequest>,
) -> Reply<PublishResponse> {
    ok(append(&state, &user, &req, &["commit", "proposal", "welcome"]).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NonceQuery {
    pub conversation_id: Uuid,
    pub client_nonce: String,
}

/// Recovers an envelope this session's device published (after a lost response).
async fn text_recover(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<NonceQuery>) -> Reply<MlsLogEnvelope> {
    participant(&state, &user, q.conversation_id, false).await?;
    let dev = bound_device(&state.db, &user).await?;
    let row: LogRow = sqlx::query_as(&format!(
        "SELECT {LOG_COLS} FROM secure_mls_log WHERE conversation_id = $1 AND sender_device_id = $2 AND client_nonce = $3"
    ))
    .bind(q.conversation_id)
    .bind(&dev.device_id)
    .bind(q.client_nonce.trim())
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Envelope"))?;
    ok(row.envelope())
}

// ─── Welcomes ─────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct WelcomeView {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub epoch: i64,
    pub log_seq: i64,
    pub sender_user_id: Uuid,
    pub recipient_device_id: String,
    pub welcome_b64: String,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

const WELCOME_COLS: &str =
    "id, conversation_id, mls_group_id, epoch, log_seq, sender_user_id, recipient_device_id, welcome_b64, created_at, delivered_at";

async fn welcomes_for(db: &PgPool, user_id: Uuid, device_id: &str, conversation: Option<Uuid>) -> ApiResult<Vec<WelcomeView>> {
    Ok(sqlx::query_as::<_, WelcomeView>(&format!(
        "SELECT {WELCOME_COLS} FROM secure_mls_welcomes
         WHERE recipient_user_id = $1 AND recipient_device_id = $2 AND ($3::uuid IS NULL OR conversation_id = $3)
           AND conversation_id IN (SELECT conversation_id FROM dm_participants WHERE user_id = $1 AND left_at IS NULL)
         ORDER BY created_at, log_seq"
    ))
    .bind(user_id)
    .bind(device_id)
    .bind(conversation)
    .fetch_all(db)
    .await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WelcomeQuery {
    pub device_id: Option<String>,
    pub conversation_id: Option<Uuid>,
}

async fn members_welcome(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<WelcomeQuery>) -> Reply<Vec<WelcomeView>> {
    let device_id = match q.device_id {
        Some(d) => {
            super::owned_active_device(&state.db, user.user_id, &d)
                .await?
                .ok_or_else(|| ApiError::forbidden_code("not_your_device", "Welcomes can only be fetched for your own active devices"))?;
            d
        }
        None => bound_device(&state.db, &user).await?.device_id,
    };
    let rows = welcomes_for(&state.db, user.user_id, &device_id, q.conversation_id).await?;
    let ids: Vec<Uuid> = rows.iter().filter(|w| w.delivered_at.is_none()).map(|w| w.id).collect();
    if !ids.is_empty() {
        sqlx::query("UPDATE secure_mls_welcomes SET delivered_at = now() WHERE id = ANY($1)").bind(&ids).execute(&state.db).await?;
    }
    ok(rows)
}

// ─── Recovery & membership state ──────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct ProofView {
    pub conversation_id: Uuid,
    pub epoch: i64,
    pub proof_b64: String,
    pub publisher_user_id: Uuid,
    pub publisher_device_id: String,
    pub created_at: DateTime<Utc>,
}

const PROOF_COLS: &str = "conversation_id, epoch, proof_b64, publisher_user_id, publisher_device_id, created_at";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverView {
    pub group: GroupState,
    pub proof: Option<ProofView>,
    pub welcomes: Vec<WelcomeView>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationQuery {
    pub conversation_id: Uuid,
    pub epoch: Option<i64>,
}

async fn recover(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ConversationQuery>) -> Reply<RecoverView> {
    participant(&state, &user, q.conversation_id, false).await?;
    let group = require_group(&state.db, q.conversation_id).await?;
    let proof = latest_proof(&state.db, q.conversation_id, None).await?;
    let welcomes = match &user.secure_device_id {
        Some(d) => welcomes_for(&state.db, user.user_id, d, Some(q.conversation_id)).await?,
        None => vec![],
    };
    ok(RecoverView { group, proof, welcomes })
}

async fn latest_proof(db: &PgPool, conversation_id: Uuid, epoch: Option<i64>) -> ApiResult<Option<ProofView>> {
    Ok(sqlx::query_as::<_, ProofView>(&format!(
        "SELECT {PROOF_COLS} FROM secure_dm_group_proofs WHERE conversation_id = $1 AND ($2::bigint IS NULL OR epoch = $2)
         ORDER BY epoch DESC LIMIT 1"
    ))
    .bind(conversation_id)
    .bind(epoch)
    .fetch_optional(db)
    .await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofRequest {
    pub conversation_id: Uuid,
    pub epoch: i64,
    pub proof_b64: String,
}

async fn proof_publish(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<ProofRequest>) -> Reply<ProofView> {
    participant(&state, &user, req.conversation_id, true).await?;
    let dev = bound_device(&state.db, &user).await?;
    decode_b64("proofB64", &req.proof_b64, 64 * 1024)?;
    let group = require_group(&state.db, req.conversation_id).await?;
    if req.epoch != group.epoch {
        return Err(ApiError::conflict("epoch_mismatch", format!("Group is at epoch {}", group.epoch)));
    }
    sqlx::query(
        "INSERT INTO secure_dm_group_proofs (conversation_id, epoch, proof_b64, publisher_user_id, publisher_device_id)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (conversation_id, epoch) DO NOTHING",
    )
    .bind(req.conversation_id)
    .bind(req.epoch)
    .bind(req.proof_b64.trim())
    .bind(user.user_id)
    .bind(&dev.device_id)
    .execute(&state.db)
    .await?;
    let stored = latest_proof(&state.db, req.conversation_id, Some(req.epoch)).await?.ok_or_else(ApiError::internal)?;
    if stored.proof_b64 != req.proof_b64.trim() {
        return Err(ApiError::conflict("proof_conflict", "A different proof was already published for this epoch"));
    }
    ok(stored)
}

async fn proof_recover(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ConversationQuery>) -> Reply<ProofView> {
    participant(&state, &user, q.conversation_id, false).await?;
    ok(latest_proof(&state.db, q.conversation_id, q.epoch).await?.ok_or_else(|| ApiError::not_found("Proof"))?)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberState {
    pub user_id: Uuid,
    pub devices: Vec<SecureDeviceRecord>,
    pub available_key_packages: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MembersStateView {
    pub conversation_id: Uuid,
    pub group: Option<GroupState>,
    pub members: Vec<MemberState>,
}

async fn members_state(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ConversationQuery>) -> Reply<MembersStateView> {
    participant(&state, &user, q.conversation_id, false).await?;
    let group = load_group(&state.db, q.conversation_id).await?;
    let mut members = Vec::new();
    for uid in dm::active_participants(&state.db, q.conversation_id).await? {
        let devices = active_devices(&state.db, uid).await?;
        let available: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM secure_key_packages k JOIN secure_devices d ON d.device_id = k.device_id
             WHERE k.user_id = $1 AND k.status = 'available' AND d.status = 'active'",
        )
        .bind(uid)
        .fetch_one(&state.db)
        .await?;
        members.push(MemberState { user_id: uid, devices: devices.iter().map(DeviceRow::record).collect(), available_key_packages: available });
    }
    ok(MembersStateView { conversation_id: q.conversation_id, group, members })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberPackagesRequest {
    pub conversation_id: Uuid,
    pub user_ids: Vec<Uuid>,
    pub reservation_key: String,
}

/// Reserves KeyPackages for adding conversation participants to the MLS group.
async fn members_packages(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<MemberPackagesRequest>,
) -> Reply<keys::ReservationView> {
    participant(&state, &user, req.conversation_id, true).await?;
    let participants: HashSet<Uuid> = dm::active_participants(&state.db, req.conversation_id).await?.into_iter().collect();
    if let Some(bad) = req.user_ids.iter().find(|u| !participants.contains(u)) {
        return Err(ApiError::invalid("not_participant", format!("User {bad} is not a participant of this conversation")));
    }
    let key = format!("conv:{}:{}", req.conversation_id, req.reservation_key.trim());
    ok(keys::reserve_core(&state, &user, &req.user_ids, &key, None).await?)
}

// ─── Encrypted blobs ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobPresignRequest {
    pub conversation_id: Uuid,
    pub size_bytes: i64,
    pub sha256_hex: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobPresignResponse {
    pub blob_id: Uuid,
    pub upload_url: String,
    pub upload_method: String,
    pub upload_token: String,
    pub expires_at: DateTime<Utc>,
}

async fn blob_presign(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<BlobPresignRequest>,
) -> Reply<BlobPresignResponse> {
    participant(&state, &user, req.conversation_id, true).await?;
    let dev = bound_device(&state.db, &user).await?;
    uploads::check_size(&state, req.size_bytes)?;
    let sha = uploads::validate_sha256_hex(&Some(req.sha256_hex.clone()))?
        .ok_or_else(|| ApiError::invalid("invalid_sha256", "sha256Hex is required for encrypted blobs"))?;
    let ticket = uploads::issue_ticket("mls");
    let blob_id: Uuid = sqlx::query_scalar(
        "INSERT INTO secure_mls_blobs (conversation_id, uploader_user_id, uploader_device_id, size_bytes, declared_sha256, storage_key,
                                       upload_token_hash, upload_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(req.conversation_id)
    .bind(user.user_id)
    .bind(&dev.device_id)
    .bind(req.size_bytes)
    .bind(&sha)
    .bind(&ticket.storage_key)
    .bind(&ticket.token_hash)
    .bind(ticket.expires_at)
    .fetch_one(&state.db)
    .await?;
    let (upload_url, upload_method) = ticket.target(&state, "application/octet-stream");
    ok(BlobPresignResponse { blob_id, upload_url, upload_method, upload_token: ticket.token, expires_at: ticket.expires_at })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobRef {
    pub blob_id: Uuid,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct BlobView {
    pub blob_id: Uuid,
    pub conversation_id: Uuid,
    pub uploader_user_id: Uuid,
    pub size_bytes: i64,
    pub sha256_hex: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

async fn blob_confirm(State(state): State<AppState>, user: AuthUser, ApiJson(req): ApiJson<BlobRef>) -> Reply<BlobView> {
    let row: Option<(Uuid, String, i64, String, String)> = sqlx::query_as(
        "SELECT conversation_id, storage_key, size_bytes, declared_sha256, status FROM secure_mls_blobs WHERE id = $1 AND uploader_user_id = $2",
    )
    .bind(req.blob_id)
    .bind(user.user_id)
    .fetch_optional(&state.db)
    .await?;
    let (conversation_id, key, size, declared, status) = row.ok_or_else(|| ApiError::not_found("Blob"))?;
    participant(&state, &user, conversation_id, false).await?;
    if state.storage.is_local() {
        if status == "pending" {
            return Err(ApiError::conflict("not_uploaded", "Blob has not been uploaded yet"));
        }
    } else if status == "pending" {
        state.storage.verify_remote(&state.http, &key, size).await?;
    }
    let view: BlobView = sqlx::query_as(
        "UPDATE secure_mls_blobs SET status = 'confirmed', sha256_hex = COALESCE(sha256_hex, $2), uploaded_at = COALESCE(uploaded_at, now()),
                upload_token_hash = NULL
         WHERE id = $1
         RETURNING id AS blob_id, conversation_id, uploader_user_id, size_bytes, sha256_hex, status, created_at",
    )
    .bind(req.blob_id)
    .bind(&declared)
    .fetch_one(&state.db)
    .await?;
    ok(view)
}

async fn blob_fetch(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<BlobRef>) -> ApiResult<Response> {
    let row: Option<(Uuid, String, Option<String>, String)> =
        sqlx::query_as("SELECT conversation_id, storage_key, sha256_hex, status FROM secure_mls_blobs WHERE id = $1")
            .bind(q.blob_id)
            .fetch_optional(&state.db)
            .await?;
    let (conversation_id, key, sha, status) = row.ok_or_else(|| ApiError::not_found("Blob"))?;
    participant(&state, &user, conversation_id, false).await?;
    if status != "confirmed" {
        return Err(ApiError::not_found("Blob"));
    }
    let mut resp = state.storage.download_response(&key, "mls-blob.bin", "application/octet-stream").await?;
    if let Some(sha) = sha.and_then(|s| HeaderValue::from_str(&s).ok()) {
        resp.headers_mut().insert("x-kachd-sha256", sha);
    }
    Ok(resp)
}
