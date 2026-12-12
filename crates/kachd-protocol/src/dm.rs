//! Direct messages, Group DMs, Friends, Blocks, and OpenMLS Delivery Service DTOs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::messaging::{AttachmentRef, ReactionSummary};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FriendUser {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub status: String,
    pub custom_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FriendRequestItem {
    pub id: Uuid,
    pub from_user_id: Uuid,
    pub to_user_id: Uuid,
    pub peer_username: String,
    pub peer_display_name: String,
    pub peer_avatar_url: Option<String>,
    pub direction: String, // "incoming" | "outgoing"
    pub status: String,    // "pending" | "accepted"
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFriendRequest {
    pub username: Option<String>,
    pub user_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmConversationSummary {
    pub id: Uuid,
    pub kind: String, // "direct" | "group"
    pub name: Option<String>,
    pub owner_id: Option<Uuid>,
    pub participants: Vec<FriendUser>,
    pub mls_group_id: Option<String>,
    pub encryption_mode: String, // "openmls-v1" | "legacy-archive" | "pending-setup"
    pub unread_count: i64,
    pub last_message_preview: Option<String>,
    pub last_message_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDmRequest {
    pub peer_user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGroupDmRequest {
    pub name: Option<String>,
    pub member_user_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateGroupDmRequest {
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupDmMembersRequest {
    pub user_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferGroupOwnerRequest {
    pub new_owner_user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmMessageItem {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub sender_username: String,
    pub sender_display_name: String,
    pub sender_avatar_url: Option<String>,
    pub content: String,
    pub ciphertext_b64: Option<String>,
    pub encryption_mode: String,
    pub epoch: Option<i64>,
    pub seq: Option<i64>,
    pub reply_to_id: Option<Uuid>,
    pub edited_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub attachments: Vec<AttachmentRef>,
    pub reactions: Vec<ReactionSummary>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendDmMessageRequest {
    pub content: Option<String>,
    pub ciphertext_b64: Option<String>,
    pub encryption_mode: Option<String>,
    pub epoch: Option<i64>,
    pub reply_to_id: Option<Uuid>,
    pub attachment_ids: Option<Vec<Uuid>>,
    pub client_nonce: Option<String>,
}

// ─── OpenMLS Delivery Service (`/api/secure/v1/*`) ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureRealmInfo {
    pub realm_id: String,
    pub origin: String,
    pub protocol_version: u32,
    pub cipher_suite: String,
    pub mls_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureDeviceRecord {
    pub device_id: String,
    pub user_id: Uuid,
    pub platform: String,
    pub device_name: String,
    pub signing_public_key_b64: String,
    pub credential_b64: String,
    pub status: String, // "active" | "revoked"
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollStartRequest {
    pub device_id: String,
    pub platform: String,
    pub device_name: String,
    pub signing_public_key_b64: String,
    pub credential_b64: String,
    pub aik_public_key_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollStartResponse {
    pub enrollment_id: Uuid,
    pub challenge_b64: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollVerifyRequest {
    pub enrollment_id: Uuid,
    pub signature_b64: String,
    pub device_list_b64: Option<String>,
    pub recovery_backup_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackagePublishRequest {
    pub device_id: String,
    pub key_packages_b64: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackageRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: String,
    pub key_package_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReserveKeyPackagesRequest {
    /// Same-account device addition only. Omission preserves group setup semantics.
    pub target_device_id: Option<Uuid>,
    pub target_user_ids: Vec<Uuid>,
    pub reservation_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsGroupEnvelopeRequest {
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub epoch: i64,
    pub sender_device_id: String,
    pub kind: String, // "application" | "commit" | "welcome" | "proposal"
    pub payload_b64: String,
    pub welcome_targets: Option<Vec<MlsWelcomeTarget>>,
    pub client_nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsWelcomeTarget {
    pub recipient_user_id: Uuid,
    pub recipient_device_id: String,
    pub welcome_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsLogEnvelope {
    pub seq: i64,
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub epoch: i64,
    pub sender_user_id: Uuid,
    pub sender_device_id: String,
    pub kind: String,
    pub payload_b64: String,
    pub created_at: DateTime<Utc>,
}
