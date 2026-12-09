//! Response and request shapes of the OpenMLS Delivery Service (`/api/secure/v1/*`)
//! that are not already covered by [`crate::dm`].
//!
//! These mirror the JSON produced by `kachd-server` exactly so `kachd-client`
//! can speak the server's contract without hand-written `serde_json::Value`
//! plumbing. The canonical signed byte strings are defined here too, so both
//! sides sign and verify the same bytes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dm::{DmMessageItem, KeyPackageRecord, MlsLogEnvelope, SecureDeviceRecord};

/// Ed25519 enrollment proof context: `ENROLL_CONTEXT ‖ challenge`.
pub const ENROLL_CONTEXT: &[u8] = b"kachd-secure/v1/enroll\0";
/// Ed25519 session-binding proof context: `PROVE_CONTEXT ‖ challenge`.
pub const PROVE_CONTEXT: &[u8] = b"kachd-secure/v1/device-proof\0";
/// Ed25519 device-list context (see [`device_list_signing_bytes`]).
pub const DEVICE_LIST_CONTEXT: &[u8] = b"kachd-secure/v1/device-list\0";

/// Bytes a device signs to publish a device list:
/// `DEVICE_LIST_CONTEXT ‖ user_id(16) ‖ version(u64 BE) ‖ sha256(device_list)`.
pub fn device_list_signing_bytes(user_id: Uuid, version: i64, list_sha256: &[u8; 32]) -> Vec<u8> {
    let mut m = DEVICE_LIST_CONTEXT.to_vec();
    m.extend_from_slice(user_id.as_bytes());
    m.extend_from_slice(&(version as u64).to_be_bytes());
    m.extend_from_slice(list_sha256);
    m
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureDeviceRef {
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceChallengeResponse {
    pub challenge_id: Uuid,
    pub challenge_b64: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceProveRequest {
    pub challenge_id: Uuid,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSessionView {
    pub session_id: Uuid,
    pub device_id: Option<String>,
    pub bound_at: Option<DateTime<Utc>>,
    pub device: Option<SecureDeviceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceListView {
    pub user_id: Uuid,
    pub version: Option<i64>,
    pub device_list_b64: Option<String>,
    pub signature_b64: Option<String>,
    pub signer_device_id: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub devices: Vec<SecureDeviceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishDeviceListRequest {
    pub version: i64,
    pub device_list_b64: String,
    pub signature_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackagePublishResult {
    pub device_id: String,
    pub published: i64,
    pub duplicates: i64,
    pub available: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackageInventoryItem {
    pub device_id: String,
    pub available: i64,
    pub reserved: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservedKeyPackage {
    pub reservation_id: Uuid,
    pub target_user_id: Uuid,
    pub target_device_id: String,
    pub key_package: KeyPackageRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingKeyPackageDevice {
    pub user_id: Uuid,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackageReservation {
    pub reservation_key: String,
    pub reservations: Vec<ReservedKeyPackage>,
    pub missing_devices: Vec<MissingKeyPackageDevice>,
    pub created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptDmGroupRequest {
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub device_id: Option<String>,
    pub epoch: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsGroupState {
    pub conversation_id: Uuid,
    pub mls_group_id: String,
    pub creator_user_id: Uuid,
    pub creator_device_id: String,
    pub epoch: i64,
    pub last_seq: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptDmGroupResponse {
    pub group: MlsGroupState,
    pub created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureConversationRef {
    pub conversation_id: Uuid,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsLogQuery {
    pub conversation_id: Uuid,
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsLogPage {
    pub entries: Vec<MlsLogEnvelope>,
    pub epoch: i64,
    pub last_seq: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsPublishResponse {
    pub envelope: MlsLogEnvelope,
    pub epoch: i64,
    pub created: bool,
    /// For `application` envelopes: the ciphertext-only conversation timeline row.
    #[serde(default)]
    pub message: Option<DmMessageItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsWelcomeQuery {
    pub device_id: Option<String>,
    pub conversation_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsWelcomeView {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_list_bytes_are_domain_separated() {
        let user = Uuid::from_u128(7);
        let bytes = device_list_signing_bytes(user, 3, &[9; 32]);
        assert!(bytes.starts_with(DEVICE_LIST_CONTEXT));
        assert_eq!(bytes.len(), DEVICE_LIST_CONTEXT.len() + 16 + 8 + 32);
        assert_eq!(&bytes[DEVICE_LIST_CONTEXT.len() + 16..][..8], &3u64.to_be_bytes());
    }
}
