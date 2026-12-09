//! Notification inbox and native push registration DTOs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationItem {
    pub id: Uuid,
    pub kind: String, // "mention" | "reply" | "dm" | "invite" | "friend_request" | "call" | "moderation" | "system"
    pub title: String,
    pub body: String,
    pub community_id: Option<Uuid>,
    pub channel_id: Option<Uuid>,
    pub conversation_id: Option<Uuid>,
    pub message_id: Option<Uuid>,
    pub read: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPushDeviceRequest {
    pub platform: String, // "ios" | "macos" | "android" | "web"
    pub environment: String, // "production" | "sandbox" | "self_host"
    pub token: String,
    pub device_label: Option<String>,
}
