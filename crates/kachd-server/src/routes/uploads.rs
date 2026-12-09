//! `PUT /api/v1/attachments/upload/{token}` — local-storage upload sink shared by
//! channel/DM attachments, vault files and MLS encrypted blobs.
//!
//! The opaque upload token *is* the capability: it is random (256-bit), stored only
//! as a SHA-256 hash, single-use, expiring and bound to one pre-declared object
//! (size + optional SHA-256). The server picks the storage key; the client's file
//! name never reaches the filesystem.

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap},
    routing::put,
    Router,
};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    error::{ok, ApiError, ApiResult, Reply},
    extract::ApiPath,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/attachments/upload/{token}", put(upload).layer(DefaultBodyLimit::disable()))
}

/// Upload tokens are valid for 15 minutes.
pub const UPLOAD_TTL_MINUTES: i64 = 15;

/// A freshly issued upload capability: store `token_hash` + `expires_at` on the row,
/// hand `token`/`url`/`method` to the client.
pub struct UploadTicket {
    pub token: String,
    pub token_hash: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub storage_key: String,
}

/// Issues a new upload ticket for an object of `kind` ("attachments" | "vault" | "mls").
pub fn issue_ticket(kind: &str) -> UploadTicket {
    let token = util::random_token();
    UploadTicket {
        token_hash: util::sha256(token.as_bytes()),
        token,
        expires_at: Utc::now() + Duration::minutes(UPLOAD_TTL_MINUTES),
        storage_key: crate::storage::Storage::new_key(kind),
    }
}

impl UploadTicket {
    /// `(upload_url, upload_method)` for this ticket (local PUT endpoint or presigned S3 PUT).
    pub fn target(&self, state: &AppState, content_type: &str) -> (String, String) {
        state.storage.upload_target(&state.config.public_url, &self.token, &self.storage_key, content_type)
    }
}

/// Validates a declared upload size against the configured limit.
pub fn check_size(state: &AppState, size_bytes: i64) -> ApiResult<()> {
    if size_bytes < 0 {
        return Err(ApiError::invalid("invalid_size", "sizeBytes must be non-negative"));
    }
    if size_bytes > state.config.max_upload_bytes {
        return Err(ApiError::payload_too_large(format!(
            "Files may be at most {} bytes on this instance",
            state.config.max_upload_bytes
        )));
    }
    Ok(())
}

pub fn validate_sha256_hex(v: &Option<String>) -> ApiResult<Option<String>> {
    match v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let s = s.to_ascii_lowercase();
            if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                Ok(Some(s))
            } else {
                Err(ApiError::invalid("invalid_sha256", "sha256Hex must be 64 hex characters"))
            }
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadResult {
    pub id: Uuid,
    pub kind: &'static str,
    pub size_bytes: i64,
    pub sha256_hex: String,
}

/// Which table a token belongs to.
#[derive(Clone, Copy)]
enum Target {
    Attachment,
    Vault,
    Blob,
}

impl Target {
    fn table(self) -> &'static str {
        match self {
            Self::Attachment => "attachments",
            Self::Vault => "vault_files",
            Self::Blob => "secure_mls_blobs",
        }
    }
    fn kind(self) -> &'static str {
        match self {
            Self::Attachment => "attachment",
            Self::Vault => "vault_file",
            Self::Blob => "mls_blob",
        }
    }
}

async fn upload(
    State(state): State<AppState>,
    ApiPath(token): ApiPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Reply<UploadResult> {
    if !state.storage.is_local() {
        return Err(ApiError::invalid("direct_upload_required", "This instance uses object storage; PUT to the presigned URL"));
    }
    if token.len() > 128 {
        return Err(ApiError::not_found("Upload"));
    }
    let hash = util::sha256(token.as_bytes());

    // Atomically claim the token (single use) before streaming any bytes.
    let mut claimed: Option<(Target, Uuid, String, i64, Option<String>)> = None;
    for target in [Target::Attachment, Target::Vault, Target::Blob] {
        let declared_col = match target {
            Target::Vault => "NULL::text",
            _ => "declared_sha256",
        };
        let pending = match target {
            Target::Vault => "uploaded_at IS NULL",
            _ => "status = 'pending'",
        };
        // Table/column names are static per-variant strings, never user input.
        let row: Option<(Uuid, String, i64, Option<String>)> = sqlx::query_as(&format!(
            "UPDATE {t} SET upload_token_hash = NULL
             WHERE upload_token_hash = $1 AND {pending} AND upload_expires_at > now()
             RETURNING id, storage_key, size_bytes, {declared_col}",
            t = target.table()
        ))
        .bind(&hash)
        .fetch_optional(&state.db)
        .await?;
        if let Some((id, key, size, declared)) = row {
            claimed = Some((target, id, key, size, declared));
            break;
        }
    }
    let (target, id, key, size, declared) =
        claimed.ok_or_else(|| ApiError::gone("upload_unavailable", "Upload token is invalid, used or expired"))?;

    let restore = |state: AppState| async move {
        let _ = sqlx::query(&format!(
            "UPDATE {} SET upload_token_hash = $2 WHERE id = $1 AND upload_token_hash IS NULL",
            target.table()
        ))
        .bind(id)
        .bind(&hash)
        .execute(&state.db)
        .await;
    };

    if let Some(len) = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<i64>().ok()) {
        if len != size {
            restore(state.clone()).await;
            return Err(ApiError::invalid("size_mismatch", "Content-Length does not match the declared size"));
        }
    }
    let stored = match state.storage.write_local(&key, body, size).await {
        Ok(s) => s,
        Err(e) => {
            restore(state.clone()).await;
            return Err(e);
        }
    };
    if let Some(expected) = declared {
        if expected != stored.sha256_hex {
            state.storage.delete(&state.http, &key).await;
            restore(state.clone()).await;
            return Err(ApiError::invalid("sha256_mismatch", "Uploaded bytes do not match the declared SHA-256"));
        }
    }
    let sql = match target {
        Target::Vault => {
            "UPDATE vault_files SET sha256_hex = $2, uploaded_at = now(), updated_at = now(),
                 status = CASE WHEN status = 'pending' THEN 'approved' ELSE status END
             WHERE id = $1"
        }
        Target::Attachment => "UPDATE attachments SET status = 'uploaded', sha256_hex = $2, uploaded_at = now() WHERE id = $1",
        Target::Blob => "UPDATE secure_mls_blobs SET status = 'uploaded', sha256_hex = $2, uploaded_at = now() WHERE id = $1",
    };
    let updated = sqlx::query(sql).bind(id).bind(&stored.sha256_hex).execute(&state.db).await?;
    if updated.rows_affected() == 0 {
        state.storage.delete(&state.http, &key).await;
        return Err(ApiError::gone("upload_removed", "The upload was removed."));
    }
    ok(UploadResult { id, kind: target.kind(), size_bytes: stored.size_bytes, sha256_hex: stored.sha256_hex })
}
