//! Canonical JSON-in / JSON-out FFI contract for iOS/macOS SwiftUI and Android Jetpack Compose.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{AccountSettings, BootstrapResponse, LoginRequest, RegisterRequest, UpdateProfileRequest},
    community::{
        ChannelInfo, CommunityMember, CommunityRole, CommunitySummary, CreateChannelRequest,
        CreateCommunityRequest, CreateInviteRequest, HomeActivityItem, InviteInfo,
        ModerationActionRequest,
    },
    discovery::InstanceDescriptor,
    dm::{
        CreateDmRequest, CreateGroupDmRequest, DmConversationSummary, DmMessageItem,
        FriendRequestItem, FriendUser,
    },
    messaging::{CreatePollRequest, MessageItem, PollInfo, SearchResponse},
    notifications::NotificationItem,
    vault::{VaultFileItem, VaultPurchaseRecord, VaultSaleRecord},
    voice::{DmCallInfo, LiveKitTokenResponse, VoiceParticipant},
};

pub const FFI_ABI_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FfiCommand {
    Version,
    ConfigureInstance {
        base_url: String,
        storage_dir: String,
        storage_key_b64: String,
    },
    DiscoverInstance {
        base_url: String,
    },
    RestoreSession {
        base_url: String,
        token: String,
    },
    Register {
        request: RegisterRequest,
    },
    Login {
        request: LoginRequest,
    },
    Logout,
    ForgetLocalAccount {
        account_id: Uuid,
    },
    Bootstrap,
    // Home & Discovery
    HomeActivity,
    DiscoverCommunities {
        query: Option<String>,
        topic: Option<String>,
    },
    // Communities & Channels
    ListCommunities,
    CreateCommunity {
        request: CreateCommunityRequest,
    },
    JoinCommunity {
        community_id: Uuid,
    },
    LeaveCommunity {
        community_id: Uuid,
    },
    PreviewInvite {
        code: String,
    },
    RedeemInvite {
        code: String,
    },
    CreateInvite {
        community_id: Uuid,
        request: CreateInviteRequest,
    },
    ListChannels {
        community_id: Uuid,
    },
    CreateChannel {
        community_id: Uuid,
        request: CreateChannelRequest,
    },
    ListMembers {
        community_id: Uuid,
    },
    ListRoles {
        community_id: Uuid,
    },
    KickMember {
        community_id: Uuid,
        member_id: Uuid,
        request: ModerationActionRequest,
    },
    BanMember {
        community_id: Uuid,
        member_id: Uuid,
        request: ModerationActionRequest,
    },
    TimeoutMember {
        community_id: Uuid,
        member_id: Uuid,
        request: ModerationActionRequest,
    },
    // Channel Messaging
    ListMessages {
        channel_id: Uuid,
        cursor: Option<String>,
    },
    SendMessage {
        channel_id: Uuid,
        content: String,
        reply_to_id: Option<Uuid>,
        attachment_ids: Option<Vec<Uuid>>,
    },
    EditMessage {
        channel_id: Uuid,
        message_id: Uuid,
        content: String,
    },
    DeleteMessage {
        channel_id: Uuid,
        message_id: Uuid,
    },
    ToggleReaction {
        channel_id: Uuid,
        message_id: Uuid,
        emoji: String,
    },
    CreatePoll {
        channel_id: Uuid,
        request: CreatePollRequest,
    },
    VotePoll {
        channel_id: Uuid,
        poll_id: Uuid,
        option_ids: Vec<Uuid>,
    },
    MarkChannelRead {
        channel_id: Uuid,
        last_read_message_id: Option<Uuid>,
    },
    Search {
        query: String,
        community_id: Option<Uuid>,
    },
    // DMs, Group DMs, Friends, Blocks & OpenMLS
    ListFriends,
    SendFriendRequest {
        username: String,
    },
    AcceptFriendRequest {
        request_id: Uuid,
    },
    BlockUser {
        user_id: Uuid,
    },
    UnblockUser {
        user_id: Uuid,
    },
    ListConversations,
    CreateDm {
        request: CreateDmRequest,
    },
    CreateGroupDm {
        request: CreateGroupDmRequest,
    },
    RenameGroupDm {
        group_id: Uuid,
        name: String,
    },
    LeaveGroupDm {
        group_id: Uuid,
    },
    ListDmMessages {
        conversation_id: Uuid,
        cursor: Option<String>,
    },
    SendDmMessage {
        conversation_id: Uuid,
        content: String,
        reply_to_id: Option<Uuid>,
    },
    MarkConversationRead {
        conversation_id: Uuid,
        // Optional for older callers. New clients acknowledge only the visible head.
        last_read_message_id: Option<Uuid>,
    },
    // OpenMLS Encryption Setup & Recovery
    MlsStatus,
    MlsEnrollDevice {
        device_name: String,
        platform: String,
    },
    MlsSyncInbox,
    MlsDeviceCode,
    MlsApproveDevice {
        conversation_id: Uuid,
        device_code: String,
    },
    // Vault
    ListVaultFiles,
    ShareVaultFile {
        file_id: Uuid,
        channel_id: Uuid,
        caption: Option<String>,
    },
    ListVaultPurchases,
    ListVaultSales,
    // Voice & Calls
    JoinVoiceChannel {
        channel_id: Uuid,
    },
    LeaveVoiceChannel {
        channel_id: Uuid,
    },
    StartDmCall {
        conversation_id: Uuid,
        video: bool,
    },
    AcceptDmCall {
        call_id: Uuid,
    },
    EndDmCall {
        call_id: Uuid,
    },
    // Notifications & Settings
    ListNotifications {
        filter: Option<String>,
    },
    MarkNotificationRead {
        notification_id: Uuid,
    },
    MarkAllNotificationsRead,
    RegisterPushToken {
        platform: String,
        environment: String,
        token: String,
    },
    GetAccountSettings,
    UpdateAccountSettings {
        settings: AccountSettings,
    },
    UpdateProfile {
        request: UpdateProfileRequest,
    },
    // Realtime polling / drain for native UI loops
    ConnectRealtime,
    DrainRealtimeEvents,
    // Direct pass-through to audited OpenMLS & legacy engines for advanced ops
    SecureCoreRaw {
        request: serde_json::Value,
    },
    LegacyReaderRaw {
        request: serde_json::Value,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MlsStatusSummary {
    pub enrolled: bool,
    pub device_id: Option<String>,
    pub realm_origin: Option<String>,
    pub recovery_phrase_saved: bool,
    pub active_group_count: usize,
    pub key_packages_remaining: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStateSnapshot {
    pub instance: Option<InstanceDescriptor>,
    pub bootstrap: Option<BootstrapResponse>,
    pub home_activity: Vec<HomeActivityItem>,
    pub communities: Vec<CommunitySummary>,
    pub channels: Vec<ChannelInfo>,
    pub members: Vec<CommunityMember>,
    pub roles: Vec<CommunityRole>,
    pub messages: Vec<MessageItem>,
    pub conversations: Vec<DmConversationSummary>,
    pub dm_messages: Vec<DmMessageItem>,
    pub friends: Vec<FriendUser>,
    pub friend_requests: Vec<FriendRequestItem>,
    pub vault_files: Vec<VaultFileItem>,
    pub vault_purchases: Vec<VaultPurchaseRecord>,
    pub vault_sales: Vec<VaultSaleRecord>,
    pub notifications: Vec<NotificationItem>,
    pub voice_participants: Vec<VoiceParticipant>,
    pub active_call: Option<DmCallInfo>,
    pub livekit: Option<LiveKitTokenResponse>,
    pub search: Option<SearchResponse>,
    pub invite_preview: Option<InviteInfo>,
    pub poll: Option<PollInfo>,
    pub mls: Option<MlsStatusSummary>,
}
