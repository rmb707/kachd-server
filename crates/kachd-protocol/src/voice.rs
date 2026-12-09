//! Voice/video channels, LiveKit tokens, and DM/Group calls DTOs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveKitTokenRequest {
    pub room_kind: String, // "channel" | "dm_call"
    pub target_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveKitTokenResponse {
    pub url: String,
    pub room_name: String,
    pub token: String,
    pub identity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceParticipant {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub muted: bool,
    pub deafened: bool,
    pub video_enabled: bool,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceJoinRequest {
    pub muted: Option<bool>,
    pub deafened: Option<bool>,
    pub video_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartDmCallRequest {
    pub conversation_id: Uuid,
    pub video: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmCallInfo {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub initiated_by: Uuid,
    pub status: String, // "ringing" | "active" | "ended" | "rejected"
    pub video: bool,
    pub room_name: String,
    pub participant_ids: Vec<Uuid>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}
