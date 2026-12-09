//! Vault file library, sharing, offers, purchases, sales and optional creator commerce DTOs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFileItem {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub owner_username: String,
    pub title: String,
    pub description: Option<String>,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub price_cents: i64,
    pub currency: String,
    pub status: String, // "pending" | "approved" | "flagged" | "removed"
    pub community_id: Option<Uuid>,
    pub community_name: Option<String>,
    pub channel_id: Option<Uuid>,
    pub channel_name: Option<String>,
    pub download_count: i64,
    pub can_download: bool,
    pub can_share: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultFileRequest {
    pub title: String,
    pub description: Option<String>,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub price_cents: Option<i64>,
    pub currency: Option<String>,
    pub community_id: Option<Uuid>,
    pub channel_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultFileResponse {
    pub file: VaultFileItem,
    pub upload_url: String,
    pub upload_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareVaultFileRequest {
    pub channel_id: Uuid,
    pub caption: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultPurchaseRecord {
    pub id: Uuid,
    pub file_id: Uuid,
    pub file_title: String,
    pub seller_id: Uuid,
    pub seller_username: String,
    pub amount_cents: i64,
    pub currency: String,
    pub status: String,
    pub can_download: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSaleRecord {
    pub id: Uuid,
    pub file_id: Uuid,
    pub file_title: String,
    pub buyer_id: Uuid,
    pub buyer_username: String,
    pub amount_cents: i64,
    pub currency: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}
