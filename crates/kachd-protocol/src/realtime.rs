//! Built-in WebSocket realtime protocol frames (`GET /api/v1/ws`).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    community::ChannelInfo,
    dm::{DmMessageItem, MlsLogEnvelope},
    messaging::{MessageItem, PollInfo},
    notifications::NotificationItem,
    voice::{DmCallInfo, VoiceParticipant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientFrame {
    Subscribe {
        channel_ids: Vec<Uuid>,
        conversation_ids: Vec<Uuid>,
        community_ids: Vec<Uuid>,
    },
    Unsubscribe {
        channel_ids: Vec<Uuid>,
        conversation_ids: Vec<Uuid>,
        community_ids: Vec<Uuid>,
    },
    Typing {
        channel_id: Option<Uuid>,
        conversation_id: Option<Uuid>,
    },
    Presence {
        status: String, // "online" | "idle" | "dnd" | "offline"
        custom_status: Option<String>,
    },
    Ping {
        ts: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerEvent {
    Ready {
        user_id: Uuid,
        session_id: Uuid,
        server_time_ms: i64,
    },
    Pong {
        ts: i64,
    },
    MessageCreated {
        message: MessageItem,
    },
    MessageUpdated {
        message: MessageItem,
    },
    MessageDeleted {
        channel_id: Uuid,
        message_id: Uuid,
    },
    ReactionUpdated {
        channel_id: Uuid,
        message_id: Uuid,
        emoji: String,
        count: i64,
    },
    PollUpdated {
        poll: PollInfo,
    },
    ChannelUpdated {
        channel: ChannelInfo,
    },
    ChannelDeleted {
        community_id: Uuid,
        channel_id: Uuid,
    },
    TypingStarted {
        channel_id: Option<Uuid>,
        conversation_id: Option<Uuid>,
        user_id: Uuid,
        username: String,
    },
    PresenceUpdated {
        user_id: Uuid,
        status: String,
        custom_status: Option<String>,
    },
    DmMessageCreated {
        message: DmMessageItem,
    },
    MlsEnvelopeReceived {
        envelope: MlsLogEnvelope,
    },
    VoiceParticipantsUpdated {
        channel_id: Uuid,
        participants: Vec<VoiceParticipant>,
    },
    CallUpdated {
        call: DmCallInfo,
    },
    NotificationCreated {
        notification: NotificationItem,
    },
    UnreadUpdated {
        unread_notifications: i64,
        unread_dms: i64,
    },
    Error {
        code: String,
        message: String,
    },
}
