//! Vault: personal/community file library, authorized downloads, sharing to
//! channels, reports, purchases/sales and optional Stripe Checkout commerce.
//!
//! Download authorization: the owner, a buyer with a completed purchase, or —
//! for free approved files attached to a community — members holding
//! `DOWNLOAD_FILES` (in the file's channel, if it has one). Paid offers are
//! cleanly disabled (`503 stripe_not_configured`) when `STRIPE_SECRET_KEY` is
//! unset; free claims always work.

use axum::{
    body::Bytes,
    extract::State,
    http::HeaderMap,
    response::Response,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use kachd_protocol::{
    community::ContentReport,
    messaging::MessageItem,
    vault::{CreateVaultFileRequest, CreateVaultFileResponse, ShareVaultFileRequest, VaultFileItem, VaultPurchaseRecord, VaultSaleRecord},
    Permission,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

use crate::{
    auth::{constant_time_eq, AuthUser},
    domain::messages::{post_channel_message, PostMessage},
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms,
    routes::uploads::{check_size, issue_ticket},
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/vault/files", get(list_files).post(create_file))
        .route("/api/v1/vault/files/{id}", get(get_file).patch(update_file).delete(delete_file))
        .route("/api/v1/vault/files/{id}/confirm", post(confirm_file))
        .route("/api/v1/vault/files/{id}/download", get(download_file))
        .route("/api/v1/vault/files/{id}/share", post(share_file))
        .route("/api/v1/vault/files/{id}/report", post(report_file))
        .route("/api/v1/vault/purchases", get(list_purchases))
        .route("/api/v1/vault/sales", get(list_sales))
        .route("/api/v1/vault/offers/{file_id}/purchase", post(purchase))
        .route("/api/v1/vault/stripe/webhook", post(stripe_webhook))
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct VaultRow {
    id: Uuid,
    owner_id: Uuid,
    owner_username: String,
    title: String,
    description: Option<String>,
    filename: String,
    content_type: String,
    size_bytes: i64,
    price_cents: i64,
    currency: String,
    status: String,
    community_id: Option<Uuid>,
    community_name: Option<String>,
    channel_id: Option<Uuid>,
    channel_name: Option<String>,
    download_count: i64,
    storage_key: String,
    uploaded_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

const VAULT_SELECT: &str = "SELECT f.id, f.owner_id, u.username AS owner_username, f.title, f.description, f.filename,
        f.content_type, f.size_bytes, f.price_cents, f.currency, f.status, f.community_id, c.name AS community_name,
        f.channel_id, ch.name AS channel_name, f.download_count, f.storage_key, f.uploaded_at, f.created_at
    FROM vault_files f JOIN users u ON u.id = f.owner_id
    LEFT JOIN communities c ON c.id = f.community_id LEFT JOIN channels ch ON ch.id = f.channel_id";

/// A viewer's resolved rights on one vault file.
#[derive(Debug, Clone, Copy, Default)]
struct Access {
    visible: bool,
    is_owner: bool,
    can_download: bool,
    can_share: bool,
    /// Community/channel permissions when the viewer reaches the file through membership.
    perms: Option<u64>,
}

async fn has_completed_purchase(state: &AppState, file_id: Uuid, user: Uuid) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM vault_purchases WHERE file_id = $1 AND buyer_id = $2 AND status = 'completed')",
    )
    .bind(file_id)
    .bind(user)
    .fetch_one(&state.db)
    .await?)
}

async fn access(state: &AppState, viewer: Uuid, f: &VaultRow) -> ApiResult<Access> {
    let uploaded = f.uploaded_at.is_some();
    if f.owner_id == viewer {
        return Ok(Access { visible: true, is_owner: true, can_download: uploaded, can_share: uploaded, perms: None });
    }
    let purchased = has_completed_purchase(state, f.id, viewer).await?;
    let perms = match (f.channel_id, f.community_id) {
        (Some(ch), _) => perms::channel_access(&state.db, ch, viewer).await.ok().map(|a| a.perms),
        (None, Some(c)) => perms::member_ctx(&state.db, c, viewer).await?.map(|m| m.permissions()),
        (None, None) => None,
    };
    let approved = f.status == "approved";
    let visible = purchased || (perms.is_some() && approved);
    let free_member = approved && f.price_cents == 0 && perms.is_some_and(|p| Permission::has(p, Permission::DOWNLOAD_FILES));
    let can_download = uploaded && f.status != "removed" && (purchased || free_member);
    Ok(Access { visible, is_owner: false, can_download, can_share: can_download, perms })
}

fn item(f: VaultRow, a: Access) -> VaultFileItem {
    VaultFileItem {
        id: f.id,
        owner_id: f.owner_id,
        owner_username: f.owner_username,
        title: f.title,
        description: f.description,
        filename: f.filename,
        content_type: f.content_type,
        size_bytes: f.size_bytes,
        price_cents: f.price_cents,
        currency: f.currency,
        status: f.status,
        community_id: f.community_id,
        community_name: f.community_name,
        channel_id: f.channel_id,
        channel_name: f.channel_name,
        download_count: f.download_count,
        can_download: a.can_download,
        can_share: a.can_share,
        created_at: f.created_at,
    }
}

async fn load_row(state: &AppState, id: Uuid) -> ApiResult<VaultRow> {
    sqlx::query_as::<_, VaultRow>(&format!("{VAULT_SELECT} WHERE f.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("File"))
}

/// Loads a file the viewer may see (404 otherwise, no existence leak).
async fn visible_file(state: &AppState, viewer: Uuid, id: Uuid) -> ApiResult<(VaultRow, Access)> {
    let f = load_row(state, id).await?;
    let a = access(state, viewer, &f).await?;
    if !a.visible {
        return Err(ApiError::not_found("File"));
    }
    Ok((f, a))
}

async fn file_item(state: &AppState, viewer: Uuid, id: Uuid) -> ApiResult<VaultFileItem> {
    let (f, a) = visible_file(state, viewer, id).await?;
    Ok(item(f, a))
}

// ─── Files ────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    /// `mine` = only my uploads; default = everything I can see.
    scope: Option<String>,
    community_id: Option<Uuid>,
}

async fn list_files(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<ListQuery>) -> Reply<Vec<VaultFileItem>> {
    let me = user.user_id;
    let mine_only = q.scope.as_deref() == Some("mine");
    let rows: Vec<VaultRow> = sqlx::query_as(&format!(
        "{VAULT_SELECT}
         WHERE (f.owner_id = $1
             OR (NOT $2 AND f.status = 'approved' AND f.community_id IN (SELECT community_id FROM community_members WHERE user_id = $1))
             OR (NOT $2 AND f.id IN (SELECT file_id FROM vault_purchases WHERE buyer_id = $1 AND status = 'completed')))
           AND ($3::uuid IS NULL OR f.community_id = $3)
         ORDER BY f.created_at DESC LIMIT 200"
    ))
    .bind(me)
    .bind(mine_only)
    .bind(q.community_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for f in rows {
        let a = access(&state, me, &f).await?;
        if a.visible {
            out.push(item(f, a));
        }
    }
    ok(out)
}

fn clean_filename(name: &str) -> ApiResult<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let base: String = base.chars().filter(|c| !c.is_control()).collect();
    if base.is_empty() || base == "." || base == ".." || base.chars().count() > 255 {
        return Err(ApiError::invalid("invalid_filename", "filename must be 1-255 characters"));
    }
    Ok(base)
}

fn clean_currency(c: Option<String>) -> ApiResult<String> {
    let c = c.unwrap_or_else(|| "usd".into()).trim().to_ascii_lowercase();
    if c.len() == 3 && c.chars().all(|ch| ch.is_ascii_lowercase()) {
        Ok(c)
    } else {
        Err(ApiError::invalid("invalid_currency", "currency must be a 3-letter ISO code"))
    }
}

/// Validates where a file is published and that the caller may upload/sell there.
/// Returns the (community, channel) pair to store.
async fn placement(
    state: &AppState,
    me: Uuid,
    community_id: Option<Uuid>,
    channel_id: Option<Uuid>,
    price_cents: i64,
) -> ApiResult<(Option<Uuid>, Option<Uuid>)> {
    let (community, perms_mask) = match channel_id {
        Some(ch) => {
            let a = perms::channel_access(&state.db, ch, me).await?;
            if community_id.is_some_and(|c| c != a.channel.community_id) {
                return Err(ApiError::invalid("invalid_channel", "channelId does not belong to communityId"));
            }
            (Some(a.channel.community_id), Some(a.perms))
        }
        None => match community_id {
            Some(c) => (Some(c), Some(perms::require_member(&state.db, c, me).await?.permissions())),
            None => (None, None),
        },
    };
    if let Some(p) = perms_mask {
        if !Permission::has(p, Permission::UPLOAD_FILES) {
            return Err(ApiError::forbidden("Missing permission to upload files here"));
        }
        if price_cents > 0 && !Permission::has(p, Permission::SELL_CONTENT) {
            return Err(ApiError::forbidden("Missing permission to sell content here"));
        }
    } else if price_cents > 0 {
        return Err(ApiError::invalid("community_required", "Paid offers must be published to a community"));
    }
    Ok((community, channel_id))
}

async fn create_file(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateVaultFileRequest>,
) -> Reply<CreateVaultFileResponse> {
    let me = user.user_id;
    let title = req.title.trim().to_string();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::invalid("invalid_title", "title must be 1-200 characters"));
    }
    let description = util::non_empty(req.description.clone());
    if description.as_ref().is_some_and(|d| d.chars().count() > 4000) {
        return Err(ApiError::invalid("invalid_description", "description must be at most 4000 characters"));
    }
    let filename = clean_filename(&req.filename)?;
    let content_type = req.content_type.trim();
    if content_type.is_empty() || content_type.len() > 255 {
        return Err(ApiError::invalid("invalid_content_type", "contentType must be 1-255 characters"));
    }
    check_size(&state, req.size_bytes)?;
    let price = req.price_cents.unwrap_or(0);
    if price < 0 {
        return Err(ApiError::invalid("invalid_price", "priceCents must be non-negative"));
    }
    let currency = clean_currency(req.currency.clone())?;
    let (community, channel) = placement(&state, me, req.community_id, req.channel_id, price).await?;
    let ticket = issue_ticket("vault");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO vault_files (owner_id, title, description, filename, content_type, size_bytes, storage_key,
                                  price_cents, currency, community_id, channel_id, upload_token_hash, upload_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id",
    )
    .bind(me)
    .bind(&title)
    .bind(&description)
    .bind(&filename)
    .bind(content_type)
    .bind(req.size_bytes)
    .bind(&ticket.storage_key)
    .bind(price)
    .bind(&currency)
    .bind(community)
    .bind(channel)
    .bind(&ticket.token_hash)
    .bind(ticket.expires_at)
    .fetch_one(&state.db)
    .await?;
    let (upload_url, _method) = ticket.target(&state, content_type);
    ok(CreateVaultFileResponse { file: file_item(&state, me, id).await?, upload_url, upload_token: ticket.token })
}

async fn get_file(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<VaultFileItem> {
    ok(file_item(&state, user.user_id, id).await?)
}

/// Completes an upload. Local uploads are finalized by the upload sink; for S3 the
/// object is verified with a HEAD request.
async fn confirm_file(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<VaultFileItem> {
    let f = load_row(&state, id).await?;
    if f.owner_id != user.user_id {
        return Err(ApiError::not_found("File"));
    }
    if f.uploaded_at.is_none() {
        if state.storage.is_local() {
            return Err(ApiError::conflict("not_uploaded", "The file has not been uploaded yet"));
        }
        state.storage.verify_remote(&state.http, &f.storage_key, f.size_bytes).await?;
        sqlx::query(
            "UPDATE vault_files SET uploaded_at = now(), upload_token_hash = NULL, updated_at = now(),
                 status = CASE WHEN status = 'pending' THEN 'approved' ELSE status END
             WHERE id = $1",
        )
        .bind(id)
        .execute(&state.db)
        .await?;
    }
    ok(file_item(&state, user.user_id, id).await?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateVaultFileRequest {
    title: Option<String>,
    description: Option<String>,
    price_cents: Option<i64>,
    currency: Option<String>,
}

async fn update_file(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateVaultFileRequest>,
) -> Reply<VaultFileItem> {
    let f = load_row(&state, id).await?;
    if f.owner_id != user.user_id {
        return Err(ApiError::not_found("File"));
    }
    let title = match req.title {
        Some(t) => {
            let t = t.trim().to_string();
            if t.is_empty() || t.chars().count() > 200 {
                return Err(ApiError::invalid("invalid_title", "title must be 1-200 characters"));
            }
            t
        }
        None => f.title.clone(),
    };
    let description = match req.description {
        Some(d) => util::non_empty(Some(d)),
        None => f.description.clone(),
    };
    if description.as_ref().is_some_and(|d| d.chars().count() > 4000) {
        return Err(ApiError::invalid("invalid_description", "description must be at most 4000 characters"));
    }
    let price = req.price_cents.unwrap_or(f.price_cents);
    if price < 0 {
        return Err(ApiError::invalid("invalid_price", "priceCents must be non-negative"));
    }
    if price > 0 && price != f.price_cents {
        placement(&state, user.user_id, f.community_id, f.channel_id, price).await?;
    }
    let currency = match req.currency {
        Some(c) => clean_currency(Some(c))?,
        None => f.currency.clone(),
    };
    sqlx::query("UPDATE vault_files SET title = $2, description = $3, price_cents = $4, currency = $5, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(&title)
        .bind(&description)
        .bind(price)
        .bind(&currency)
        .execute(&state.db)
        .await?;
    ok(file_item(&state, user.user_id, id).await?)
}

/// Owners delete their file outright; community moderators with `DELETE_FILES`
/// remove it from circulation (`status = removed`).
async fn delete_file(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let f = load_row(&state, id).await?;
    if f.owner_id == user.user_id {
        sqlx::query("DELETE FROM vault_files WHERE id = $1").bind(id).execute(&state.db).await?;
        state.storage.delete(&state.http, &f.storage_key).await;
        return ok(json!({ "deleted": true }));
    }
    let a = access(&state, user.user_id, &f).await?;
    if !a.visible {
        return Err(ApiError::not_found("File"));
    }
    let can_moderate = match f.community_id {
        Some(c) => perms::member_ctx(&state.db, c, user.user_id).await?.is_some_and(|m| m.has(Permission::DELETE_FILES)),
        None => false,
    };
    if !can_moderate {
        return Err(ApiError::forbidden("Missing permission to delete this file"));
    }
    sqlx::query("UPDATE vault_files SET status = 'removed', updated_at = now() WHERE id = $1").bind(id).execute(&state.db).await?;
    if let Some(c) = f.community_id {
        crate::domain::community::audit(
            &state.db,
            c,
            user.user_id,
            "vault.remove",
            "file",
            Some(id.to_string()),
            None,
            json!({ "title": f.title }),
        )
        .await?;
    }
    ok(json!({ "deleted": false, "removed": true }))
}

async fn download_file(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> ApiResult<Response> {
    let (f, a) = visible_file(&state, user.user_id, id).await?;
    if !a.can_download {
        return Err(ApiError::forbidden_code("download_forbidden", "You are not allowed to download this file"));
    }
    if !a.is_owner {
        sqlx::query("UPDATE vault_files SET download_count = download_count + 1 WHERE id = $1").bind(id).execute(&state.db).await?;
    }
    state.storage.download_response(&f.storage_key, &f.filename, &f.content_type).await
}

async fn share_file(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ShareVaultFileRequest>,
) -> Reply<MessageItem> {
    let (f, a) = visible_file(&state, user.user_id, id).await?;
    if !a.can_share {
        return Err(ApiError::forbidden("You are not allowed to share this file"));
    }
    let ch = perms::channel_access(&state.db, req.channel_id, user.user_id).await?;
    ch.require_send()?;
    let caption = util::non_empty(req.caption.clone()).map(|c| util::excerpt(&c, 1000));
    let price = if f.price_cents > 0 {
        format!(" ({}.{:02} {})", f.price_cents / 100, f.price_cents % 100, f.currency.to_uppercase())
    } else {
        String::new()
    };
    let link = format!("📎 {}{price} — {}/api/v1/vault/files/{}", f.title, state.config.public_url, f.id);
    let content = match caption {
        Some(c) => format!("{c}\n{link}"),
        None => link,
    };
    let bypass = ch.has(Permission::MANAGE_CHANNELS) || ch.has(Permission::DELETE_MESSAGES);
    let msg = post_channel_message(
        &state,
        &ch.channel,
        PostMessage { author_id: user.user_id, content, bypass_slowmode: bypass, ..Default::default() },
    )
    .await?;
    ok(msg)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportFileRequest {
    reason: String,
    details: Option<String>,
}

async fn report_file(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ReportFileRequest>,
) -> Reply<ContentReport> {
    let (f, a) = visible_file(&state, user.user_id, id).await?;
    if a.is_owner {
        return Err(ApiError::invalid("own_file", "You cannot report your own file"));
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().count() > 200 {
        return Err(ApiError::invalid("invalid_reason", "reason must be 1-200 characters"));
    }
    let details = util::non_empty(req.details).map(|d| util::excerpt(&d, 4000));
    let (rid, status, created_at): (Uuid, String, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO content_reports (community_id, reporter_id, target_type, target_id, reason, details)
         VALUES ($1, $2, 'file', $3, $4, $5) RETURNING id, status, created_at",
    )
    .bind(f.community_id)
    .bind(user.user_id)
    .bind(id.to_string())
    .bind(reason)
    .bind(&details)
    .fetch_one(&state.db)
    .await?;
    ok(ContentReport {
        id: rid,
        community_id: f.community_id,
        reporter_id: user.user_id,
        target_type: "file".into(),
        target_id: id.to_string(),
        reason: reason.to_string(),
        details,
        status,
        created_at,
    })
}

// ─── Purchases & sales ────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct PurchaseRow {
    id: Uuid,
    file_id: Uuid,
    file_title: String,
    seller_id: Uuid,
    seller_username: String,
    buyer_id: Uuid,
    buyer_username: String,
    amount_cents: i64,
    currency: String,
    status: String,
    file_status: String,
    uploaded: bool,
    created_at: DateTime<Utc>,
}

const PURCHASE_SELECT: &str = "SELECT p.id, p.file_id, f.title AS file_title, p.seller_id, s.username AS seller_username,
        p.buyer_id, b.username AS buyer_username, p.amount_cents, p.currency, p.status, f.status AS file_status,
        (f.uploaded_at IS NOT NULL) AS uploaded, p.created_at
    FROM vault_purchases p JOIN vault_files f ON f.id = p.file_id
    JOIN users s ON s.id = p.seller_id JOIN users b ON b.id = p.buyer_id";

impl PurchaseRow {
    fn record(self) -> VaultPurchaseRecord {
        VaultPurchaseRecord {
            can_download: self.status == "completed" && self.file_status != "removed" && self.uploaded,
            id: self.id,
            file_id: self.file_id,
            file_title: self.file_title,
            seller_id: self.seller_id,
            seller_username: self.seller_username,
            amount_cents: self.amount_cents,
            currency: self.currency,
            status: self.status,
            created_at: self.created_at,
        }
    }
}

async fn purchase_record(state: &AppState, id: Uuid) -> ApiResult<VaultPurchaseRecord> {
    let row: PurchaseRow = sqlx::query_as(&format!("{PURCHASE_SELECT} WHERE p.id = $1")).bind(id).fetch_one(&state.db).await?;
    Ok(row.record())
}

async fn list_purchases(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<VaultPurchaseRecord>> {
    let rows: Vec<PurchaseRow> = sqlx::query_as(&format!("{PURCHASE_SELECT} WHERE p.buyer_id = $1 ORDER BY p.created_at DESC"))
        .bind(user.user_id)
        .fetch_all(&state.db)
        .await?;
    ok(rows.into_iter().map(PurchaseRow::record).collect())
}

async fn list_sales(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<VaultSaleRecord>> {
    let rows: Vec<PurchaseRow> = sqlx::query_as(&format!("{PURCHASE_SELECT} WHERE p.seller_id = $1 ORDER BY p.created_at DESC"))
        .bind(user.user_id)
        .fetch_all(&state.db)
        .await?;
    ok(rows
        .into_iter()
        .map(|r| VaultSaleRecord {
            id: r.id,
            file_id: r.file_id,
            file_title: r.file_title,
            buyer_id: r.buyer_id,
            buyer_username: r.buyer_username,
            amount_cents: r.amount_cents,
            currency: r.currency,
            status: r.status,
            created_at: r.created_at,
        })
        .collect())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurchaseResponse {
    pub purchase_id: Uuid,
    pub status: String,
    pub checkout_url: Option<String>,
    pub purchase: VaultPurchaseRecord,
}

#[derive(Debug, Deserialize)]
struct CheckoutSession {
    id: String,
    url: Option<String>,
}

async fn purchase(State(state): State<AppState>, user: AuthUser, ApiPath(file_id): ApiPath<Uuid>) -> Reply<PurchaseResponse> {
    let me = user.user_id;
    let f = load_row(&state, file_id).await?;
    if f.owner_id == me {
        return Err(ApiError::conflict("own_file", "You already own this file"));
    }
    let a = access(&state, me, &f).await?;
    if !a.visible {
        return Err(ApiError::not_found("File"));
    }
    if f.status != "approved" || f.uploaded_at.is_none() {
        return Err(ApiError::conflict("not_available", "This file is not available for purchase"));
    }
    let existing: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, status FROM vault_purchases WHERE file_id = $1 AND buyer_id = $2")
            .bind(file_id)
            .bind(me)
            .fetch_optional(&state.db)
            .await?;
    if let Some((pid, status)) = &existing {
        if status == "completed" {
            return ok(PurchaseResponse {
                purchase_id: *pid,
                status: status.clone(),
                checkout_url: None,
                purchase: purchase_record(&state, *pid).await?,
            });
        }
    }

    if f.price_cents == 0 {
        // Free claim: needs download permission in the file's community.
        if !a.perms.is_some_and(|p| Permission::has(p, Permission::DOWNLOAD_FILES)) {
            return Err(ApiError::forbidden("Missing permission to download files here"));
        }
        let pid: Uuid = sqlx::query_scalar(
            "INSERT INTO vault_purchases (file_id, buyer_id, seller_id, amount_cents, currency, status, provider, completed_at)
             VALUES ($1, $2, $3, 0, $4, 'completed', 'free', now())
             ON CONFLICT (file_id, buyer_id) DO UPDATE SET status = 'completed', provider = 'free', amount_cents = 0, completed_at = now()
             RETURNING id",
        )
        .bind(file_id)
        .bind(me)
        .bind(f.owner_id)
        .bind(&f.currency)
        .fetch_one(&state.db)
        .await?;
        return ok(PurchaseResponse {
            purchase_id: pid,
            status: "completed".into(),
            checkout_url: None,
            purchase: purchase_record(&state, pid).await?,
        });
    }

    let stripe = state
        .config
        .stripe
        .clone()
        .ok_or_else(|| ApiError::unavailable("stripe_not_configured", "Paid offers are not enabled on this instance"))?;
    let pid: Uuid = sqlx::query_scalar(
        "INSERT INTO vault_purchases (file_id, buyer_id, seller_id, amount_cents, currency, status, provider)
         VALUES ($1, $2, $3, $4, $5, 'pending', 'stripe')
         ON CONFLICT (file_id, buyer_id) DO UPDATE SET amount_cents = EXCLUDED.amount_cents, currency = EXCLUDED.currency,
             status = 'pending', provider = 'stripe'
         RETURNING id",
    )
    .bind(file_id)
    .bind(me)
    .bind(f.owner_id)
    .bind(f.price_cents)
    .bind(&f.currency)
    .fetch_one(&state.db)
    .await?;
    let base = &state.config.public_url;
    let form: Vec<(&str, String)> = vec![
        ("mode", "payment".into()),
        ("success_url", format!("{base}/vault/purchases?purchase={pid}&status=success")),
        ("cancel_url", format!("{base}/vault/purchases?purchase={pid}&status=cancelled")),
        ("client_reference_id", pid.to_string()),
        ("metadata[purchase_id]", pid.to_string()),
        ("metadata[file_id]", file_id.to_string()),
        ("line_items[0][quantity]", "1".into()),
        ("line_items[0][price_data][currency]", f.currency.clone()),
        ("line_items[0][price_data][unit_amount]", f.price_cents.to_string()),
        ("line_items[0][price_data][product_data][name]", util::excerpt(&f.title, 200)),
    ];
    let session: CheckoutSession = state
        .http
        .post(format!("{}/v1/checkout/sessions", stripe.api_base))
        .bearer_auth(&stripe.secret_key)
        .form(&form)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::bad_gateway(format!("Stripe checkout failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::bad_gateway(format!("Stripe response invalid: {e}")))?;
    sqlx::query("UPDATE vault_purchases SET provider_ref = $2 WHERE id = $1")
        .bind(pid)
        .bind(&session.id)
        .execute(&state.db)
        .await?;
    ok(PurchaseResponse {
        purchase_id: pid,
        status: "pending".into(),
        checkout_url: session.url,
        purchase: purchase_record(&state, pid).await?,
    })
}

/// Stripe webhook signature tolerance (seconds).
pub const STRIPE_TOLERANCE_SECS: i64 = 300;

/// Verifies a `Stripe-Signature` header (`t=…,v1=…`) over `"{t}.{payload}"`.
pub fn verify_stripe_signature(secret: &str, header: &str, payload: &[u8], now: i64) -> bool {
    let mut ts: Option<i64> = None;
    let mut sigs: Vec<&str> = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => ts = v.parse().ok(),
            Some(("v1", v)) => sigs.push(v),
            _ => {}
        }
    }
    let Some(ts) = ts else { return false };
    if (now - ts).abs() > STRIPE_TOLERANCE_SECS || sigs.is_empty() {
        return false;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
    mac.update(format!("{ts}.").as_bytes());
    mac.update(payload);
    let expected = hex::encode(mac.finalize().into_bytes());
    sigs.iter().any(|s| constant_time_eq(s.as_bytes(), expected.as_bytes()))
}

async fn stripe_webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Reply<Value> {
    let secret = state
        .config
        .stripe
        .as_ref()
        .and_then(|s| s.webhook_secret.clone())
        .ok_or_else(|| ApiError::unavailable("stripe_not_configured", "Stripe webhooks are not configured"))?;
    let sig = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !verify_stripe_signature(&secret, sig, &body, Utc::now().timestamp()) {
        return Err(ApiError::invalid("invalid_signature", "Stripe signature verification failed"));
    }
    let event: Value = serde_json::from_slice(&body).map_err(|_| ApiError::invalid("invalid_json", "Invalid event payload"))?;
    let mut completed = 0u64;
    if event["type"] == "checkout.session.completed" {
        let obj = &event["data"]["object"];
        let paid = obj["payment_status"].as_str().is_none_or(|s| s == "paid");
        let session_id = obj["id"].as_str().unwrap_or_default();
        let purchase_id = obj["client_reference_id"]
            .as_str()
            .or(obj["metadata"]["purchase_id"].as_str())
            .and_then(|s| Uuid::parse_str(s).ok());
        if paid {
            let res = sqlx::query(
                "UPDATE vault_purchases SET status = 'completed', completed_at = now(),
                     provider_ref = COALESCE(provider_ref, NULLIF($1, ''))
                 WHERE provider = 'stripe' AND status <> 'completed'
                   AND (provider_ref = $1 OR ($2::uuid IS NOT NULL AND id = $2 AND (provider_ref IS NULL OR provider_ref = $1)))",
            )
            .bind(session_id)
            .bind(purchase_id)
            .execute(&state.db)
            .await?;
            completed = res.rows_affected();
        }
    }
    ok(json!({ "received": true, "completed": completed }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripe_signature_verification() {
        let payload = br#"{"type":"ping"}"#;
        let now = 1_700_000_000;
        let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test").unwrap();
        mac.update(format!("{now}.").as_bytes());
        mac.update(payload);
        let sig = hex::encode(mac.finalize().into_bytes());
        let header = format!("t={now},v1=deadbeef,v1={sig}");
        assert!(verify_stripe_signature("whsec_test", &header, payload, now + 10));
        assert!(!verify_stripe_signature("whsec_test", &header, payload, now + 301));
        assert!(!verify_stripe_signature("other", &header, payload, now));
        assert!(!verify_stripe_signature("whsec_test", &header, b"tampered", now));
        assert!(!verify_stripe_signature("whsec_test", "garbage", payload, now));
    }

    #[test]
    fn filenames_are_reduced_to_basenames() {
        assert_eq!(clean_filename("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(clean_filename("C:\\Users\\x\\a.pdf").unwrap(), "a.pdf");
        assert!(clean_filename("..").is_err());
        assert!(clean_filename("dir/").is_err());
    }
}
