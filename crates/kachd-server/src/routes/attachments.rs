//! Attachments: presign → upload (shared sink in `uploads`) → confirm → attach on
//! send → authenticated streaming download.

use axum::{
    extract::State,
    response::Response,
    routing::{get, post},
    Router,
};
use kachd_protocol::{
    messaging::{AttachmentRef, ConfirmAttachmentRequest, PresignAttachmentRequest, PresignAttachmentResponse},
    Permission,
};
use uuid::Uuid;

use super::uploads;
use crate::{
    auth::AuthUser,
    domain::{dm, messages::attachment_url},
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/attachments/presign", post(presign))
        .route("/api/v1/attachments/confirm", post(confirm))
        .route("/api/v1/attachments/{id}", get(download))
}

/// Display-only file name: last path component, control characters removed.
fn clean_filename(raw: &str) -> ApiResult<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let name: String = base.chars().filter(|c| !c.is_control()).collect();
    let name = name.trim().to_string();
    if name.is_empty() || name == "." || name == ".." || name.chars().count() > 255 {
        return Err(ApiError::invalid("invalid_filename", "filename must be 1-255 characters"));
    }
    Ok(name)
}

fn clean_content_type(raw: &str) -> ApiResult<String> {
    let ct = raw.trim().to_ascii_lowercase();
    let valid = !ct.is_empty()
        && ct.len() <= 255
        && ct.contains('/')
        && ct.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    if valid {
        Ok(ct)
    } else {
        Err(ApiError::invalid("invalid_content_type", "contentType must be a MIME type"))
    }
}

async fn presign(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<PresignAttachmentRequest>,
) -> Reply<PresignAttachmentResponse> {
    let filename = clean_filename(&req.filename)?;
    let content_type = clean_content_type(&req.content_type)?;
    uploads::check_size(&state, req.size_bytes)?;
    let declared = uploads::validate_sha256_hex(&req.sha256_hex)?;
    if let Some(ch) = req.channel_id {
        let access = perms::channel_access(&state.db, ch, user.user_id).await?;
        access.require_send()?;
        access.require(Permission::UPLOAD_FILES, "upload files in this channel")?;
    }
    let ticket = uploads::issue_ticket("attachments");
    let attachment_id: Uuid = sqlx::query_scalar(
        "INSERT INTO attachments (uploader_id, channel_id, filename, content_type, size_bytes, declared_sha256, storage_key,
                                  upload_token_hash, upload_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(user.user_id)
    .bind(req.channel_id)
    .bind(&filename)
    .bind(&content_type)
    .bind(req.size_bytes)
    .bind(&declared)
    .bind(&ticket.storage_key)
    .bind(&ticket.token_hash)
    .bind(ticket.expires_at)
    .fetch_one(&state.db)
    .await?;
    let (upload_url, upload_method) = ticket.target(&state, &content_type);
    ok(PresignAttachmentResponse {
        attachment_id,
        upload_url,
        upload_method,
        upload_token: ticket.token,
        expires_at: ticket.expires_at,
    })
}

#[derive(sqlx::FromRow)]
struct AttachmentRow {
    id: Uuid,
    uploader_id: Uuid,
    channel_id: Option<Uuid>,
    conversation_id: Option<Uuid>,
    message_id: Option<Uuid>,
    dm_message_id: Option<Uuid>,
    filename: String,
    content_type: String,
    size_bytes: i64,
    declared_sha256: Option<String>,
    storage_key: String,
    status: String,
    width: Option<i32>,
    height: Option<i32>,
}

async fn load(state: &AppState, id: Uuid) -> ApiResult<AttachmentRow> {
    sqlx::query_as(
        "SELECT id, uploader_id, channel_id, conversation_id, message_id, dm_message_id, filename, content_type, size_bytes,
                declared_sha256, storage_key, status, width, height
         FROM attachments WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Attachment"))
}

fn to_ref(state: &AppState, a: &AttachmentRow) -> AttachmentRef {
    AttachmentRef {
        id: a.id,
        filename: a.filename.clone(),
        content_type: a.content_type.clone(),
        size_bytes: a.size_bytes,
        download_url: attachment_url(&state.config.public_url, a.id),
        width: a.width,
        height: a.height,
    }
}

async fn confirm(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<ConfirmAttachmentRequest>,
) -> Reply<AttachmentRef> {
    let a = load(&state, req.attachment_id).await?;
    if a.uploader_id != user.user_id {
        return Err(ApiError::not_found("Attachment"));
    }
    match a.status.as_str() {
        "confirmed" | "attached" => return ok(to_ref(&state, &a)),
        "uploaded" => {}
        _ if !state.storage.is_local() => {
            state.storage.verify_remote(&state.http, &a.storage_key, a.size_bytes).await?;
        }
        _ => return Err(ApiError::conflict("not_uploaded", "The file has not been uploaded yet")),
    }
    sqlx::query(
        "UPDATE attachments SET status = 'confirmed', upload_token_hash = NULL,
             sha256_hex = COALESCE(sha256_hex, $2), uploaded_at = COALESCE(uploaded_at, now())
         WHERE id = $1 AND status IN ('pending', 'uploaded')",
    )
    .bind(a.id)
    .bind(&a.declared_sha256)
    .execute(&state.db)
    .await?;
    ok(to_ref(&state, &a))
}

async fn download(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> ApiResult<Response> {
    let a = load(&state, id).await?;
    if a.status == "pending" {
        return Err(ApiError::not_found("Attachment"));
    }
    if a.uploader_id != user.user_id {
        if let Some(message_id) = a.message_id {
            let (channel_id, deleted): (Uuid, bool) =
                sqlx::query_as("SELECT channel_id, deleted_at IS NOT NULL FROM messages WHERE id = $1")
                    .bind(message_id)
                    .fetch_optional(&state.db)
                    .await?
                    .ok_or_else(|| ApiError::not_found("Attachment"))?;
            if deleted {
                return Err(ApiError::not_found("Attachment"));
            }
            let access = perms::channel_access(&state.db, channel_id, user.user_id)
                .await
                .map_err(|_| ApiError::not_found("Attachment"))?;
            access.require(Permission::DOWNLOAD_FILES, "download files in this channel")?;
        } else if let Some(dm_message_id) = a.dm_message_id {
            let conv: Option<(Uuid, bool)> =
                sqlx::query_as("SELECT conversation_id, deleted_at IS NOT NULL FROM dm_messages WHERE id = $1")
                    .bind(dm_message_id)
                    .fetch_optional(&state.db)
                    .await?;
            let conversation = match (conv, a.conversation_id) {
                (Some((c, false)), _) => c,
                _ => return Err(ApiError::not_found("Attachment")),
            };
            dm::require_participant(&state.db, conversation, user.user_id)
                .await
                .map_err(|_| ApiError::not_found("Attachment"))?;
        } else {
            // Unattached uploads are private to their uploader.
            let _ = a.channel_id;
            return Err(ApiError::not_found("Attachment"));
        }
    }
    state.storage.download_response(&a.storage_key, &a.filename, &a.content_type).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filenames_are_display_only() {
        assert_eq!(clean_filename("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(clean_filename("C:\\x\\report.pdf").unwrap(), "report.pdf");
        assert!(clean_filename("../").is_err());
        assert!(clean_content_type("text/html").is_ok());
        assert!(clean_content_type("nonsense").is_err());
    }
}
