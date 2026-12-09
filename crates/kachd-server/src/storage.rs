//! File storage: local disk under `KACHD_STORAGE_DIR` (default) or any S3-compatible
//! bucket (AWS S3, Cloudflare R2, MinIO) via pure-Rust SigV4 presigned URLs.
//!
//! Storage keys are always server generated (`<kind>/<uuid>`); user-supplied file
//! names never touch the filesystem.

use std::{path::PathBuf, sync::Arc};

use axum::{
    body::Body,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::{
    config::{Config, S3Config},
    error::{ApiError, ApiResult},
};

pub const KEY_KINDS: &[&str] = &["attachments", "vault", "mls"];

#[derive(Clone)]
pub enum Storage {
    Local { root: PathBuf },
    S3(Arc<S3Config>),
}

/// Result of streaming an upload to local storage.
#[derive(Debug, Clone)]
pub struct StoredObject {
    pub size_bytes: i64,
    pub sha256_hex: String,
}

impl Storage {
    pub fn from_config(config: &Config) -> Self {
        match &config.s3 {
            Some(s3) => Self::S3(Arc::new(s3.clone())),
            None => Self::Local { root: config.storage_dir.clone() },
        }
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Local { root } => format!("local:{}", root.display()),
            Self::S3(c) => format!("s3:{}/{}", c.endpoint, c.bucket),
        }
    }

    /// New server-generated storage key, e.g. `attachments/0b6f…`.
    pub fn new_key(kind: &str) -> String {
        debug_assert!(KEY_KINDS.contains(&kind));
        format!("{kind}/{}", Uuid::new_v4())
    }

    /// Validates a key is exactly `<known-kind>/<uuid>` (defence in depth against traversal).
    pub fn validate_key(key: &str) -> ApiResult<(&str, Uuid)> {
        let (kind, rest) = key.split_once('/').ok_or_else(ApiError::internal)?;
        if !KEY_KINDS.contains(&kind) {
            return Err(ApiError::internal());
        }
        let id = Uuid::parse_str(rest).map_err(|_| ApiError::internal())?;
        if id.to_string() != rest {
            return Err(ApiError::internal());
        }
        Ok((kind, id))
    }

    /// Absolute local path for a key (local storage only).
    pub fn local_path(&self, key: &str) -> ApiResult<PathBuf> {
        let (kind, id) = Self::validate_key(key)?;
        match self {
            Self::Local { root } => Ok(root.join(kind).join(id.to_string())),
            Self::S3(_) => Err(ApiError::internal()),
        }
    }

    /// Ensures the local storage root exists and is writable.
    pub async fn ensure_ready(&self) -> anyhow::Result<()> {
        if let Self::Local { root } = self {
            for kind in KEY_KINDS {
                tokio::fs::create_dir_all(root.join(kind)).await?;
            }
            let probe = root.join(format!(".write-probe-{}", Uuid::new_v4()));
            tokio::fs::write(&probe, b"ok").await?;
            tokio::fs::remove_file(&probe).await?;
        }
        Ok(())
    }

    /// Upload URL + method for a freshly issued token.
    pub fn upload_target(&self, public_url: &str, token: &str, key: &str, content_type: &str) -> (String, String) {
        match self {
            Self::Local { .. } => (format!("{public_url}/api/v1/attachments/upload/{token}"), "PUT".into()),
            Self::S3(c) => {
                let _ = content_type;
                (presign(c, "PUT", key, 900, Utc::now()), "PUT".into())
            }
        }
    }

    /// Streams a request body to local storage, enforcing an exact expected size.
    pub async fn write_local(&self, key: &str, body: Body, expected_size: i64) -> ApiResult<StoredObject> {
        let path = self.local_path(key)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension(format!("part-{}", Uuid::new_v4().simple()));
        let mut file = tokio::fs::File::create(&tmp).await?;
        let mut hasher = Sha256::new();
        let mut written: i64 = 0;
        let mut stream = body.into_data_stream();
        let result: ApiResult<()> = async {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| ApiError::bad_request("Upload stream interrupted"))?;
                written += chunk.len() as i64;
                if written > expected_size {
                    return Err(ApiError::payload_too_large("Upload exceeds the declared size"));
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            if written != expected_size {
                return Err(ApiError::invalid("size_mismatch", "Uploaded byte count does not match the declared size"));
            }
            file.flush().await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;
        drop(file);
        if let Err(e) = result {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        tokio::fs::rename(&tmp, &path).await?;
        Ok(StoredObject { size_bytes: written, sha256_hex: hex::encode(hasher.finalize()) })
    }

    /// For S3: confirms the object exists with the declared size (HEAD via presigned URL).
    pub async fn verify_remote(&self, http: &reqwest::Client, key: &str, expected_size: i64) -> ApiResult<()> {
        let Self::S3(c) = self else { return Ok(()) };
        let url = presign(c, "HEAD", key, 300, Utc::now());
        let resp = http.head(url).send().await.map_err(|e| ApiError::bad_gateway(format!("object store: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ApiError::conflict("not_uploaded", "Object has not been uploaded yet"));
        }
        if !resp.status().is_success() {
            return Err(ApiError::bad_gateway(format!("object store HEAD returned {}", resp.status())));
        }
        let len = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok());
        if len != Some(expected_size) {
            return Err(ApiError::invalid("size_mismatch", "Uploaded object size does not match the declared size"));
        }
        Ok(())
    }

    /// Authenticated download response: streams local files, redirects to a short-lived presigned S3 URL.
    pub async fn download_response(&self, key: &str, filename: &str, content_type: &str) -> ApiResult<Response> {
        let (ctype, inline) = safe_content_type(content_type);
        let disposition = content_disposition(filename, inline);
        match self {
            Self::Local { .. } => {
                let path = self.local_path(key)?;
                let file = match tokio::fs::File::open(&path).await {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ApiError::not_found("File")),
                    Err(e) => return Err(e.into()),
                };
                let len = file.metadata().await?.len();
                let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
                let mut resp = Response::new(body);
                let h = resp.headers_mut();
                h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&ctype).unwrap_or(HeaderValue::from_static("application/octet-stream")));
                h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
                if let Ok(v) = HeaderValue::from_str(&disposition) {
                    h.insert(header::CONTENT_DISPOSITION, v);
                }
                h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox; default-src 'none'"));
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
                Ok(resp)
            }
            Self::S3(c) => {
                let url = presign(c, "GET", key, 300, Utc::now());
                Ok((StatusCode::FOUND, [(header::LOCATION, url), (header::CACHE_CONTROL, "private, no-store".to_string())])
                    .into_response())
            }
        }
    }

    /// Reads a whole object into memory (small objects only, e.g. tests / MLS blobs ≤ limits).
    pub async fn read_local(&self, key: &str) -> ApiResult<Vec<u8>> {
        Ok(tokio::fs::read(self.local_path(key)?).await?)
    }

    pub async fn delete(&self, http: &reqwest::Client, key: &str) {
        let _ = self.delete_checked(http, key).await;
    }

    pub async fn delete_checked(&self, http: &reqwest::Client, key: &str) -> ApiResult<()> {
        Self::validate_key(key)?;
        match self {
            Self::Local { .. } => match tokio::fs::remove_file(self.local_path(key)?).await {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            },
            Self::S3(c) => {
                let url = presign(c, "DELETE", key, 300, Utc::now());
                let status = http.delete(url).send().await.map_err(|_| ApiError::unavailable("storage_unavailable", "Storage is unavailable"))?.status();
                if status.is_success() || status == StatusCode::NOT_FOUND {
                    Ok(())
                } else {
                    Err(ApiError::unavailable("storage_unavailable", "Storage could not remove the file"))
                }
            }
        }
    }
}

/// Only media types that are safe to render inline keep their type; everything
/// else is served as an `attachment` download.
fn safe_content_type(ct: &str) -> (String, bool) {
    let ct = ct.trim().to_ascii_lowercase();
    let essence = ct.split(';').next().unwrap_or("").trim();
    const INLINE: &[&str] = &[
        "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "audio/mpeg", "audio/ogg", "audio/wav",
        "audio/webm", "video/mp4", "video/webm", "video/ogg", "application/pdf", "text/plain",
    ];
    if INLINE.contains(&essence) {
        let t = if essence == "text/plain" { "text/plain; charset=utf-8".to_string() } else { essence.to_string() };
        (t, true)
    } else {
        ("application/octet-stream".into(), false)
    }
}

fn content_disposition(filename: &str, inline: bool) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' })
        .collect();
    let encoded = uri_encode(filename, true);
    format!("{}; filename=\"{}\"; filename*=UTF-8''{}", if inline { "inline" } else { "attachment" }, ascii, encoded)
}

// ─── AWS Signature V4 query presigning ────────────────────────────────────────

fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') || (c == '/' && !encode_slash) {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// Builds a SigV4 presigned URL (`UNSIGNED-PAYLOAD`, `host` signed header only).
pub fn presign(c: &S3Config, method: &str, key: &str, expires_secs: u64, now: DateTime<Utc>) -> String {
    let endpoint = url::Url::parse(&c.endpoint).expect("validated S3 endpoint");
    let scheme = endpoint.scheme();
    let base_host = match endpoint.port() {
        Some(p) => format!("{}:{p}", endpoint.host_str().unwrap_or_default()),
        None => endpoint.host_str().unwrap_or_default().to_string(),
    };
    let (host, path) = if c.path_style {
        if key.is_empty() {
            // The bucket itself (e.g. CreateBucket / HeadBucket).
            (base_host, format!("/{}", uri_encode(&c.bucket, true)))
        } else {
            (base_host, format!("/{}/{}", uri_encode(&c.bucket, true), uri_encode(key, false)))
        }
    } else {
        (format!("{}.{base_host}", c.bucket), format!("/{}", uri_encode(key, false)))
    };
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date = now.format("%Y%m%d").to_string();
    let scope = format!("{date}/{}/s3/aws4_request", c.region);
    let credential = format!("{}/{scope}", c.access_key_id);
    let mut params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_secs.to_string()),
        ("X-Amz-SignedHeaders", "host".to_string()),
    ];
    params.sort_by(|a, b| a.0.cmp(b.0));
    let query = params.iter().map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true))).collect::<Vec<_>>().join("&");
    let canonical = format!("{method}\n{path}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex::encode(Sha256::digest(canonical.as_bytes())));
    let k_date = hmac(format!("AWS4{}", c.secret_access_key).as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, c.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    format!("{scheme}://{host}{path}?{query}&X-Amz-Signature={signature}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// Reference vector from the AWS SigV4 query-string authentication documentation.
    #[test]
    fn sigv4_matches_aws_reference_vector() {
        let c = S3Config {
            bucket: "examplebucket".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.amazonaws.com".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            path_style: false,
        };
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let url = presign(&c, "GET", "test.txt", 86400, now);
        assert!(url.starts_with("https://examplebucket.s3.amazonaws.com/test.txt?"));
        assert!(url.ends_with("X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"), "{url}");
    }

    #[test]
    fn keys_are_validated() {
        let k = Storage::new_key("attachments");
        assert!(Storage::validate_key(&k).is_ok());
        assert!(Storage::validate_key("attachments/../../etc/passwd").is_err());
        assert!(Storage::validate_key("etc/0b6f0000-0000-0000-0000-000000000000").is_err());
    }

    #[test]
    fn dangerous_types_download_as_attachments() {
        assert_eq!(safe_content_type("text/html").0, "application/octet-stream");
        assert!(!safe_content_type("image/svg+xml").1);
        assert_eq!(safe_content_type("image/png"), ("image/png".into(), true));
        assert!(content_disposition("a\"b.txt", false).starts_with("attachment; filename=\"a_b.txt\""));
    }
}
