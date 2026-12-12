//! Cross-crate end-to-end suite: real `kachd_client::KachdEngine` instances (the
//! engine behind the iOS, macOS, Android and desktop apps) drive a real
//! kachd-server over TCP + WebSocket, backed by a real PostgreSQL 16 database.
//!
//! Covers all feature areas: discovery/auth/account, communities & invites &
//! moderation, channel messaging with live realtime, polls/threads/search/
//! attachments, friends & blocks, OpenMLS E2EE 1:1 + group DMs (with a direct
//! SQL proof that no plaintext reaches the server), vault, voice, DM calls and
//! notifications.

mod common;
#[path = "common/push.rs"]
mod push;

use std::{path::Path, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use common::TestApp;
use kachd_client::{api::ApiClient, KachdEngine};
use kachd_protocol::{
    auth::{AccountSettings, LoginRequest, RegisterRequest, UpdateProfileRequest},
    community::{CreateChannelRequest, CreateCommunityRequest, CreateInviteRequest, ModerationActionRequest},
    dm::{CreateDmRequest, CreateGroupDmRequest, ReserveKeyPackagesRequest},
    ffi::FfiCommand,
    messaging::{ConfirmAttachmentRequest, CreatePollRequest, CreateThreadRequest, PresignAttachmentRequest, SendMessageRequest},
    vault::CreateVaultFileRequest,
};
use serde_json::{json, Value};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const ALICE_SECRET: &str = "Top secret OpenMLS message from Alice!";
const RACING_MESSAGE: &str = "A second private message arrived during a read";
const BOB_SECRET: &str = "Encrypted reply from Bob!";
const GROUP_SECRET: &str = "Group secret from Alice to the Crypto Club";
const CAROL_SECRET: &str = "Carol answers the group, end-to-end encrypted";
const UPGRADE_SECRET: &str = "Dave is enrolled now, so this one is sealed";

/// A temporary directory removed on drop.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("kachd-e2e-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One native client: its engine, its sealed storage directory, and its account.
struct Client {
    name: &'static str,
    engine: KachdEngine,
    dir: Dir,
    id: Uuid,
    token: String,
    /// Drained realtime events not yet matched by a `wait_event`.
    events: std::sync::Mutex<Vec<Value>>,
}

impl Client {
    async fn register(origin: &str, name: &'static str, key_byte: u8) -> Self {
        let engine = KachdEngine::new();
        let dir = Dir::new(name);
        ok(&engine, FfiCommand::ConfigureInstance {
            base_url: origin.to_owned(),
            storage_dir: dir.0.display().to_string(),
            storage_key_b64: STANDARD.encode([key_byte; 32]),
        })
        .await;
        let registered = ok(&engine, FfiCommand::Register {
            request: RegisterRequest {
                email: format!("{name}@example.test"),
                username: name.to_owned(),
                display_name: Some(capitalize(name)),
                password: PASSWORD.to_owned(),
                invite_code: None,
                device_name: Some(format!("{name}'s laptop")),
                platform: Some("linux".into()),
            },
        })
        .await;
        Self {
            name,
            engine,
            dir,
            id: uuid(&registered["user"]["id"]),
            token: registered["token"].as_str().unwrap().to_owned(),
            events: Default::default(),
        }
    }

    async fn run(&self, command: FfiCommand) -> Value {
        ok(&self.engine, command).await
    }

    async fn api(&self) -> ApiClient {
        self.engine.authenticated_api().await.unwrap()
    }

    async fn enroll(&self) -> Value {
        self.run(FfiCommand::MlsEnrollDevice { device_name: format!("{} laptop", self.name), platform: "linux".into() }).await
    }

    /// Syncs the MLS inbox, then lists the conversation's (decrypted) messages.
    async fn read_dm(&self, conversation: Uuid) -> Vec<Value> {
        self.run(FfiCommand::MlsSyncInbox).await;
        let page = self.run(FfiCommand::ListDmMessages { conversation_id: conversation, cursor: None }).await;
        items(&page)
    }

    /// Drains realtime events until `predicate` matches one (10 s budget).
    async fn wait_event(&self, what: &str, predicate: impl Fn(&Value) -> bool) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let drained = self.run(FfiCommand::DrainRealtimeEvents).await;
            let events = drained["events"]
                .as_array()
                .unwrap_or_else(|| panic!("DrainRealtimeEvents must return {{events: [...]}}: {drained}"));
            {
                let mut buffer = self.events.lock().unwrap();
                buffer.extend(events.iter().cloned());
                if let Some(index) = buffer.iter().position(&predicate) {
                    return buffer.remove(index);
                }
            }
            assert!(tokio::time::Instant::now() < deadline, "{}: timed out waiting for realtime {what}", self.name);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn ok(engine: &KachdEngine, command: FfiCommand) -> Value {
    let label: String = format!("{command:?}").chars().take(160).collect();
    let response = engine.execute_command(command).await;
    assert!(response.ok, "{label} failed: {:?}", response.error);
    response.data.unwrap_or(Value::Null)
}

fn uuid(value: &Value) -> Uuid {
    value.as_str().unwrap_or_else(|| panic!("expected a UUID string, got {value}")).parse().unwrap()
}

fn items(value: &Value) -> Vec<Value> {
    value.get("items").unwrap_or(value).as_array().unwrap_or_else(|| panic!("expected a collection, got {value}")).clone()
}

fn capitalize(name: &str) -> String {
    let mut chars = name.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

fn find<'a>(rows: &'a [Value], key: &str, expected: &str) -> Option<&'a Value> {
    rows.iter().find(|row| row[key] == expected)
}

/// Every table.column (text, json, bytea or array) holding a row that contains `needle`.
async fn plaintext_occurrences(db: &sqlx::PgPool, needle: &str) -> Vec<String> {
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, data_type::text FROM information_schema.columns
         WHERE table_schema = 'public' AND data_type IN ('text', 'character varying', 'json', 'jsonb', 'bytea', 'ARRAY')",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert!(columns.iter().any(|(t, c, _)| t == "secure_mls_log" && c == "payload_b64"));
    assert!(columns.iter().any(|(t, c, _)| t == "dm_messages" && c == "content"));
    let mut hits = Vec::new();
    for (table, column, kind) in columns {
        let predicate = if kind == "bytea" {
            format!("position(convert_to($1, 'UTF8') in \"{column}\") > 0")
        } else {
            format!("\"{column}\"::text LIKE '%' || $1 || '%'")
        };
        let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM \"{table}\" WHERE {predicate}"))
            .bind(needle)
            .fetch_one(db)
            .await
            .unwrap();
        if count > 0 {
            hits.push(format!("{table}.{column} ({count} rows)"));
        }
    }
    hits
}

/// Whether any file in a client's storage directory (SQLite + WAL) contains `needle`.
fn local_store_contains(dir: &Path, needle: &str) -> bool {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .any(|entry| std::fs::read(entry.path()).is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle.as_bytes())))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_clients_drive_every_feature_against_real_postgres() {
    // Real server on a real TCP port; its public URL is the clients' origin.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let t = TestApp::with_config(|c| c.public_url = origin.clone()).await;
    let app = t.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let db = t.state.db.clone();

    // ═══ 1. Discovery → register → bootstrap → restore → profile → settings → devices ═══
    let discovery_engine = KachdEngine::new();
    let instance = ok(&discovery_engine, FfiCommand::DiscoverInstance { base_url: origin.clone() }).await;
    assert_eq!(instance["canonicalOrigin"], origin.as_str());
    assert_eq!(instance["features"]["mlsDms"], true);
    assert_eq!(instance["features"]["websocketRealtime"], true);

    let alice = Client::register(&origin, "alice", 1).await;
    let bob = Client::register(&origin, "bob", 2).await;
    let carol = Client::register(&origin, "carol", 3).await;
    let dave = Client::register(&origin, "dave", 4).await;

    let boot = alice.run(FfiCommand::Bootstrap).await;
    assert_eq!(boot["user"]["username"], "alice");
    assert_eq!(boot["canonicalOrigin"], origin.as_str());
    let restored = alice.run(FfiCommand::RestoreSession { base_url: origin.clone(), token: alice.token.clone() }).await;
    assert_eq!(uuid(&restored["user"]["id"]), alice.id);

    let profile = alice
        .run(FfiCommand::UpdateProfile {
            request: UpdateProfileRequest {
                display_name: Some("Alice Liddell".into()),
                bio: Some("Builds Rust things".into()),
                avatar_url: None,
                banner_url: None,
                status: None,
                custom_status: None,
            },
        })
        .await;
    assert_eq!(profile["displayName"], "Alice Liddell");
    assert_eq!(alice.api().await.account_profile().await.unwrap().bio.as_deref(), Some("Builds Rust things"));

    let mut settings: AccountSettings = serde_json::from_value(alice.run(FfiCommand::GetAccountSettings).await).unwrap();
    assert!(settings.notify_dms);
    settings.notify_calls = false;
    settings.quiet_hours_enabled = true;
    settings.quiet_hours_start = Some("22:00".into());
    settings.quiet_hours_end = Some("07:00".into());
    settings.custom_status = Some("Shipping".into());
    let updated = alice.run(FfiCommand::UpdateAccountSettings { settings: settings.clone() }).await;
    assert_eq!((updated["notifyCalls"].clone(), updated["quietHoursStart"].clone()), (json!(false), json!("22:00")));
    assert_eq!(updated["customStatus"], "Shipping");
    settings.custom_status = None; // Clearing must reach the server.
    let cleared = alice.run(FfiCommand::UpdateAccountSettings { settings }).await;
    assert_eq!(cleared["customStatus"], Value::Null);
    assert_eq!(alice.run(FfiCommand::GetAccountSettings).await["quietHoursEnd"], "07:00");
    let devices = alice.api().await.account_devices().await.unwrap();
    assert!(devices.items().iter().any(|d| d.current && d.platform == "linux"), "current device listed");

    // ═══ 2. Communities, discovery, invites, channels, members/roles, moderation ═══
    let community = alice
        .run(FfiCommand::CreateCommunity {
            request: CreateCommunityRequest {
                name: "Rust Builders".into(),
                slug: None,
                description: Some("Systems programming".into()),
                visibility: Some("public".into()),
                topic: Some("programming".into()),
            },
        })
        .await;
    let community_id = uuid(&community["id"]);
    let discovered = items(&bob.run(FfiCommand::DiscoverCommunities { query: Some("Rust".into()), topic: None }).await);
    assert!(find(&discovered, "id", &community_id.to_string()).is_some(), "discoverable: {discovered:?}");
    bob.run(FfiCommand::JoinCommunity { community_id }).await;
    assert!(items(&bob.run(FfiCommand::ListCommunities).await).iter().any(|c| uuid(&c["id"]) == community_id));
    bob.run(FfiCommand::LeaveCommunity { community_id }).await;

    let invite = alice
        .run(FfiCommand::CreateInvite { community_id, request: CreateInviteRequest { max_uses: Some(5), expires_in_seconds: Some(3600) } })
        .await;
    let code = invite["code"].as_str().unwrap().to_owned();
    let preview = bob.run(FfiCommand::PreviewInvite { code: code.clone() }).await;
    assert_eq!(preview["communityName"], "Rust Builders");
    bob.run(FfiCommand::RedeemInvite { code: code.clone() }).await;
    carol.run(FfiCommand::RedeemInvite { code: code.clone() }).await;
    assert_eq!(alice.run(FfiCommand::PreviewInvite { code }).await["uses"], 2);

    let dev = alice
        .run(FfiCommand::CreateChannel {
            community_id,
            request: CreateChannelRequest { name: "dev".into(), kind: None, category_name: None, topic: None, nsfw: None, slowmode_seconds: None },
        })
        .await;
    let dev_id = uuid(&dev["id"]);
    let channels = items(&bob.run(FfiCommand::ListChannels { community_id }).await);
    assert!(channels.len() >= 2 && find(&channels, "name", "dev").is_some());
    let members = items(&alice.run(FfiCommand::ListMembers { community_id }).await);
    assert_eq!(members.len(), 3);
    assert!(!items(&alice.run(FfiCommand::ListRoles { community_id }).await).is_empty());
    let timed_out = alice
        .run(FfiCommand::TimeoutMember {
            community_id,
            member_id: carol.id,
            request: ModerationActionRequest { reason: Some("cool off".into()), purge_hours: None, duration_seconds: Some(60) },
        })
        .await;
    assert!(timed_out["timedOutUntil"].is_string(), "{timed_out}");
    let audit = alice.api().await.audit_log(community_id, &Default::default()).await.unwrap();
    assert!(audit.items().iter().any(|e| e.action == "member.timeout" && e.reason.as_deref() == Some("cool off")));
    alice
        .run(FfiCommand::TimeoutMember {
            community_id,
            member_id: carol.id,
            request: ModerationActionRequest { reason: None, purge_hours: None, duration_seconds: Some(0) },
        })
        .await;

    // ═══ 3. Channel messaging + LIVE realtime without any manual subscribe ═══
    alice.run(FfiCommand::ConnectRealtime).await;
    alice.wait_event("ready", |e| e["type"] == "ready").await;
    // Created AFTER the socket connected: the server must subscribe Alice live.
    let live = alice
        .run(FfiCommand::CreateChannel {
            community_id,
            request: CreateChannelRequest { name: "live".into(), kind: None, category_name: None, topic: None, nsfw: None, slowmode_seconds: None },
        })
        .await;
    let live_id = uuid(&live["id"]);
    let sent = bob
        .run(FfiCommand::SendMessage { channel_id: live_id, content: "Hello live world".into(), reply_to_id: None, attachment_ids: None })
        .await;
    let message_id = uuid(&sent["id"]);
    let event = alice
        .wait_event("message_created", |e| e["type"] == "message_created" && e["message"]["id"] == message_id.to_string())
        .await;
    assert_eq!(event["message"]["content"], "Hello live world");
    assert_eq!(uuid(&event["message"]["channelId"]), live_id);

    let edited = bob.run(FfiCommand::EditMessage { channel_id: live_id, message_id, content: "Hello live world (edited)".into() }).await;
    assert!(edited["editedAt"].is_string());
    alice
        .wait_event("message_updated", |e| e["type"] == "message_updated" && e["message"]["content"] == "Hello live world (edited)")
        .await;
    alice.run(FfiCommand::ToggleReaction { channel_id: live_id, message_id, emoji: "🔥".into() }).await;
    alice.wait_event("reaction_updated", |e| e["type"] == "reaction_updated" && e["count"] == 1).await;
    let doomed = bob
        .run(FfiCommand::SendMessage { channel_id: live_id, content: "to be deleted".into(), reply_to_id: None, attachment_ids: None })
        .await;
    bob.run(FfiCommand::DeleteMessage { channel_id: live_id, message_id: uuid(&doomed["id"]) }).await;
    alice.wait_event("message_deleted", |e| e["type"] == "message_deleted" && e["message_id"] == doomed["id"]).await;
    let timeline = items(&alice.run(FfiCommand::ListMessages { channel_id: live_id, cursor: None }).await);
    let message = find(&timeline, "id", &message_id.to_string()).expect("message listed");
    assert_eq!(message["content"], "Hello live world (edited)");
    assert_eq!(message["reactions"][0]["count"], 1);
    alice.run(FfiCommand::MarkChannelRead { channel_id: live_id, last_read_message_id: Some(message_id) }).await;
    let channels = items(&alice.run(FfiCommand::ListChannels { community_id }).await);
    assert_eq!(find(&channels, "id", &live_id.to_string()).unwrap()["unreadCount"], 0);

    // ═══ 4. Polls, threads, search, attachments ═══
    let poll = alice
        .run(FfiCommand::CreatePoll {
            channel_id: dev_id,
            request: CreatePollRequest {
                question: "Best language?".into(),
                options: vec!["Rust".into(), "Go".into()],
                allow_multiple: None,
                expires_in_seconds: None,
            },
        })
        .await;
    let poll_id = uuid(&poll["id"]);
    let rust_option = find(poll["options"].as_array().unwrap(), "label", "Rust").unwrap()["id"].clone();
    let voted = bob.run(FfiCommand::VotePoll { channel_id: dev_id, poll_id, option_ids: vec![uuid(&rust_option)] }).await;
    assert_eq!(voted["totalVotes"], 1);
    let dev_timeline = items(&alice.run(FfiCommand::ListMessages { channel_id: dev_id, cursor: None }).await);
    let poll_message = dev_timeline
        .iter()
        .find(|m| m["poll"]["id"] == poll_id.to_string())
        .expect("poll embedded in MessageItem");
    assert_eq!(poll_message["poll"]["totalVotes"], 1);
    assert_eq!(find(poll_message["poll"]["options"].as_array().unwrap(), "label", "Rust").unwrap()["votes"], 1);

    let thread = alice
        .api()
        .await
        .create_thread(dev_id, &CreateThreadRequest { title: "Release planning".into(), root_message_id: None, initial_content: Some("Kickoff".into()) })
        .await
        .unwrap();
    bob.api()
        .await
        .send_thread_message(thread.id, &SendMessageRequest { content: "Count me in".into(), reply_to_id: None, attachment_ids: None, client_nonce: None })
        .await
        .unwrap();
    let thread_messages = bob.api().await.list_thread_messages(thread.id, &Default::default()).await.unwrap();
    assert!(thread_messages.items().iter().any(|m| m.content == "Count me in"));
    assert!(alice.api().await.list_threads(dev_id, &Default::default()).await.unwrap().items().iter().any(|t| t.id == thread.id));

    let search = alice.run(FfiCommand::Search { query: "live world".into(), community_id: Some(community_id) }).await;
    assert!(search["messages"].as_array().unwrap().iter().any(|m| uuid(&m["id"]) == message_id), "{search}");

    let file = b"kachd attachment payload".to_vec();
    let api = alice.api().await;
    let presigned = api
        .presign_attachment(&PresignAttachmentRequest {
            filename: "notes.txt".into(),
            content_type: "text/plain".into(),
            size_bytes: file.len() as i64,
            channel_id: Some(dev_id),
            sha256_hex: None,
        })
        .await
        .unwrap();
    api.upload_attachment(&presigned.upload_token, "text/plain", file.clone()).await.unwrap();
    let attachment = api.confirm_attachment(&ConfirmAttachmentRequest { attachment_id: presigned.attachment_id }).await.unwrap();
    assert_eq!(attachment.size_bytes, file.len() as i64);
    let with_file = alice
        .run(FfiCommand::SendMessage {
            channel_id: dev_id,
            content: "see attached".into(),
            reply_to_id: None,
            attachment_ids: Some(vec![attachment.id]),
        })
        .await;
    assert_eq!(with_file["attachments"][0]["filename"], "notes.txt");
    let downloaded = bob.api().await.download_attachment(attachment.id).await.unwrap().bytes().await.unwrap();
    assert_eq!(downloaded.as_ref(), file.as_slice());

    // ═══ 5. Friends + blocks ═══
    alice.run(FfiCommand::SendFriendRequest { username: "bob".into() }).await;
    let bob_friends = bob.run(FfiCommand::ListFriends).await;
    let incoming = bob_friends["friendRequests"].as_array().expect("friendRequests key for native apps");
    let request = incoming
        .iter()
        .find(|r| r["direction"] == "incoming" && r["peerUsername"] == "alice")
        .expect("incoming request");
    assert_eq!(bob_friends["requests"], bob_friends["friendRequests"]);
    let outgoing = alice.run(FfiCommand::ListFriends).await;
    assert_eq!(outgoing["friendRequests"][0]["direction"], "outgoing");
    bob.run(FfiCommand::AcceptFriendRequest { request_id: uuid(&request["id"]) }).await;
    let friends = alice.run(FfiCommand::ListFriends).await;
    assert!(friends["friends"].as_array().unwrap().iter().any(|f| f["username"] == "bob"));
    alice.run(FfiCommand::BlockUser { user_id: dave.id }).await;
    assert!(alice.api().await.list_blocks().await.unwrap().items().iter().any(|b| b.user_id == dave.id));
    alice.run(FfiCommand::UnblockUser { user_id: dave.id }).await;
    assert!(alice.api().await.list_blocks().await.unwrap().items().is_empty());

    // ═══ 6. REAL OpenMLS E2EE: 1:1 DM, group DM, pending-setup upgrade ═══
    for client in [&alice, &bob, &carol] {
        let enrolled = client.enroll().await;
        assert_eq!(enrolled["stage"], "enrolled");
        let status = client.run(FfiCommand::MlsStatus).await;
        assert_eq!(status["enrolled"], true, "{}: {status}", client.name);
        assert!(status["keyPackagesRemaining"].as_u64().unwrap() > 0);
        assert!(status["deviceId"].is_string());
    }
    bob.run(FfiCommand::ConnectRealtime).await;
    bob.wait_event("ready", |e| e["type"] == "ready").await;

    let dm = alice.run(FfiCommand::CreateDm { request: CreateDmRequest { peer_user_id: bob.id } }).await;
    let dm_id = uuid(&dm["id"]);
    assert_eq!(dm["encryptionMode"], "openmls-v1", "{dm}");
    assert!(dm["mlsGroupId"].as_str().is_some_and(|g| !g.is_empty()));

    // A brand-new login session must be re-bound to the enrolled device automatically.
    alice
        .run(FfiCommand::Login {
            request: LoginRequest { identifier: "alice".into(), password: PASSWORD.into(), device_name: None, platform: Some("linux".into()) },
        })
        .await;
    // A new session starts without a socket; native apps reconnect right after login.
    alice.run(FfiCommand::ConnectRealtime).await;
    alice.wait_event("ready", |e| e["type"] == "ready").await;
    let sent = alice.run(FfiCommand::SendDmMessage { conversation_id: dm_id, content: ALICE_SECRET.into(), reply_to_id: None }).await;
    assert_eq!(sent["content"], ALICE_SECRET);
    assert_eq!(sent["encryptionMode"], "openmls-v1");
    let live_dm = bob
        .wait_event("dm_message_created", |e| e["type"] == "dm_message_created" && e["message"]["conversationId"] == dm_id.to_string())
        .await;
    assert_eq!(live_dm["message"]["content"], "", "the server only relays ciphertext");
    assert!(live_dm["message"]["ciphertextB64"].is_string());
    bob.wait_event("mls_envelope_received", |e| e["type"] == "mls_envelope_received").await;

    let bob_view = bob.read_dm(dm_id).await;
    let received = find(&bob_view, "content", ALICE_SECRET).unwrap_or_else(|| panic!("Bob decrypts Alice: {bob_view:?}"));
    assert_eq!(received["encryptionMode"], "openmls-v1");
    assert_eq!(uuid(&received["senderId"]), alice.id);
    assert_eq!(received["ciphertextB64"], Value::Null);
    let conversations = items(&bob.run(FfiCommand::ListConversations).await);
    let summary = find(&conversations, "id", &dm_id.to_string()).unwrap();
    assert_eq!(summary["lastMessagePreview"], "Encrypted message");
    assert_eq!(summary["unreadCount"], 1);
    // A delayed receipt must not acknowledge an arrival newer than the rendered head.
    alice.run(FfiCommand::SendDmMessage { conversation_id: dm_id, content: RACING_MESSAGE.into(), reply_to_id: None }).await;
    bob.run(FfiCommand::MarkConversationRead { conversation_id: dm_id, last_read_message_id: Some(uuid(&received["id"])) }).await;
    let after_read = items(&bob.run(FfiCommand::ListConversations).await);
    assert_eq!(find(&after_read, "id", &dm_id.to_string()).unwrap()["unreadCount"], 1);
    bob.run(FfiCommand::MarkConversationRead { conversation_id: dm_id, last_read_message_id: None }).await;

    bob.run(FfiCommand::SendDmMessage { conversation_id: dm_id, content: BOB_SECRET.into(), reply_to_id: Some(uuid(&received["id"])) })
        .await;
    let alice_view = alice.read_dm(dm_id).await;
    assert!(find(&alice_view, "content", BOB_SECRET).is_some(), "Alice decrypts Bob: {alice_view:?}");
    assert!(find(&alice_view, "content", ALICE_SECRET).is_some(), "Alice still reads her own sent message");

    // Group DM with three enrolled members.
    let group = alice
        .run(FfiCommand::CreateGroupDm {
            request: CreateGroupDmRequest { name: Some("Crypto Club".into()), member_user_ids: vec![bob.id, carol.id] },
        })
        .await;
    let group_id = uuid(&group["id"]);
    assert_eq!(group["encryptionMode"], "openmls-v1", "{group}");
    alice.run(FfiCommand::SendDmMessage { conversation_id: group_id, content: GROUP_SECRET.into(), reply_to_id: None }).await;
    for reader in [&bob, &carol] {
        let view = reader.read_dm(group_id).await;
        assert!(find(&view, "content", GROUP_SECRET).is_some(), "{} decrypts the group: {view:?}", reader.name);
    }
    carol.run(FfiCommand::SendDmMessage { conversation_id: group_id, content: CAROL_SECRET.into(), reply_to_id: None }).await;
    for reader in [&alice, &bob] {
        let view = reader.read_dm(group_id).await;
        assert!(find(&view, "content", CAROL_SECRET).is_some(), "{} decrypts Carol: {view:?}", reader.name);
    }
    alice.run(FfiCommand::RenameGroupDm { group_id, name: "Crypto Club II".into() }).await;

    // Honest pending-setup: Dave has no enrolled device yet.
    let pending = alice.run(FfiCommand::CreateDm { request: CreateDmRequest { peer_user_id: dave.id } }).await;
    let pending_id = uuid(&pending["id"]);
    assert_eq!(pending["encryptionMode"], "pending-setup");
    let plain = alice
        .run(FfiCommand::SendDmMessage { conversation_id: pending_id, content: "hi Dave, enroll when you can".into(), reply_to_id: None })
        .await;
    assert_eq!(plain["encryptionMode"], "pending-setup");
    dave.enroll().await;
    let sealed = alice.run(FfiCommand::SendDmMessage { conversation_id: pending_id, content: UPGRADE_SECRET.into(), reply_to_id: None }).await;
    assert_eq!(sealed["encryptionMode"], "openmls-v1", "the conversation upgrades once the peer enrolls");
    let dave_view = dave.read_dm(pending_id).await;
    assert!(find(&dave_view, "content", UPGRADE_SECRET).is_some(), "Dave decrypts after upgrade: {dave_view:?}");
    assert!(find(&dave_view, "content", "hi Dave, enroll when you can").is_some());
    let upgraded = items(&dave.run(FfiCommand::ListConversations).await);
    assert_eq!(find(&upgraded, "id", &pending_id.to_string()).unwrap()["encryptionMode"], "openmls-v1");

    // SQL proof: ciphertext is stored, plaintext is nowhere in PostgreSQL.
    let ciphertexts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM secure_mls_log WHERE kind = 'application'").fetch_one(&db).await.unwrap();
    let mirrored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dm_messages WHERE encryption_mode = 'openmls-v1' AND content = '' AND ciphertext_b64 IS NOT NULL",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!((ciphertexts, mirrored), (6, 6), "six encrypted texts, each mirrored as ciphertext only");
    let groups: i64 = sqlx::query_scalar("SELECT count(*) FROM secure_dm_groups").fetch_one(&db).await.unwrap();
    assert_eq!(groups, 3);
    let reserved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM secure_key_packages WHERE status = 'reserved'").fetch_one(&db).await.unwrap();
    let handed_out: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT key_package_id) FROM secure_key_reservations").fetch_one(&db).await.unwrap();
    assert_eq!(reserved, handed_out, "every reserved KeyPackage was handed out exactly once");
    for secret in [ALICE_SECRET, RACING_MESSAGE, BOB_SECRET, GROUP_SECRET, CAROL_SECRET, UPGRADE_SECRET, "Top secret OpenMLS", "Encrypted reply from Bob"] {
        let hits = plaintext_occurrences(&db, secret).await;
        assert!(hits.is_empty(), "plaintext {secret:?} leaked into PostgreSQL: {hits:?}");
    }
    for client in [&alice, &bob, &carol, &dave] {
        assert!(!local_store_contains(&client.dir.0, ALICE_SECRET), "{}'s SQLite store must be sealed", client.name);
    }

    // ═══ 7. Vault, voice, DM calls, mentions & notifications, home ═══
    let vault_bytes = b"%PDF-1.7 kachd vault design".to_vec();
    let vault = alice
        .api()
        .await
        .create_vault_file(&CreateVaultFileRequest {
            title: "Design doc".into(),
            description: Some("Architecture".into()),
            filename: "design.pdf".into(),
            content_type: "application/pdf".into(),
            size_bytes: vault_bytes.len() as i64,
            price_cents: None,
            currency: None,
            community_id: Some(community_id),
            channel_id: Some(dev_id),
        })
        .await
        .unwrap();
    alice.api().await.upload_attachment(&vault.upload_token, "application/pdf", vault_bytes.clone()).await.unwrap();
    let files = items(&alice.run(FfiCommand::ListVaultFiles).await);
    let listed = find(&files, "id", &vault.file.id.to_string()).expect("vault file listed");
    assert_eq!(listed["status"], "approved", "{listed}");
    let shared = alice
        .run(FfiCommand::ShareVaultFile { file_id: vault.file.id, channel_id: dev_id, caption: Some("Read me".into()) })
        .await;
    assert!(shared.is_object());
    let fetched = alice.api().await.download_vault_file(vault.file.id).await.unwrap().bytes().await.unwrap();
    assert_eq!(fetched.as_ref(), vault_bytes.as_slice());
    assert!(items(&alice.run(FfiCommand::ListVaultPurchases).await).is_empty());
    assert!(items(&alice.run(FfiCommand::ListVaultSales).await).is_empty());

    let voice = alice
        .run(FfiCommand::CreateChannel {
            community_id,
            request: CreateChannelRequest {
                name: "Voice Lounge".into(),
                kind: Some("voice".into()),
                category_name: None,
                topic: None,
                nsfw: None,
                slowmode_seconds: None,
            },
        })
        .await;
    let voice_id = uuid(&voice["id"]);
    bob.run(FfiCommand::JoinVoiceChannel { channel_id: voice_id }).await;
    let participants = alice.api().await.voice_participants(voice_id).await.unwrap();
    assert_eq!(participants.items().iter().map(|p| p.user_id).collect::<Vec<_>>(), vec![bob.id]);
    alice
        .wait_event("voice_participants_updated", |e| e["type"] == "voice_participants_updated" && e["channel_id"] == voice_id.to_string())
        .await;
    bob.run(FfiCommand::LeaveVoiceChannel { channel_id: voice_id }).await;
    assert!(alice.api().await.voice_participants(voice_id).await.unwrap().items().is_empty());

    let call = alice.run(FfiCommand::StartDmCall { conversation_id: dm_id, video: false }).await;
    let call_id = uuid(&call["id"]);
    assert_eq!(call["status"], "ringing");
    bob.wait_event("call_updated", |e| e["type"] == "call_updated" && e["call"]["id"] == call_id.to_string()).await;
    assert_eq!(bob.run(FfiCommand::AcceptDmCall { call_id }).await["status"], "active");
    alice.run(FfiCommand::EndDmCall { call_id }).await;
    assert!(bob.api().await.list_dm_calls().await.unwrap().items().iter().any(|c| c.id == call_id && c.status == "ended"));

    bob.run(FfiCommand::SendMessage {
        channel_id: dev_id,
        content: "@alice please review the design".into(),
        reply_to_id: None,
        attachment_ids: None,
    })
    .await;
    alice
        .wait_event("notification_created", |e| e["type"] == "notification_created" && e["notification"]["kind"] == "mention")
        .await;
    let mentions = items(&alice.run(FfiCommand::ListNotifications { filter: Some("mentions".into()) }).await);
    let mention = mentions.iter().find(|n| n["kind"] == "mention" && n["read"] == false).expect("unread mention");
    alice.run(FfiCommand::MarkNotificationRead { notification_id: uuid(&mention["id"]) }).await;
    let after = items(&alice.run(FfiCommand::ListNotifications { filter: Some("mentions".into()) }).await);
    assert_eq!(find(&after, "id", mention["id"].as_str().unwrap()).unwrap()["read"], true);
    alice.run(FfiCommand::MarkAllNotificationsRead).await;
    assert!(items(&alice.run(FfiCommand::ListNotifications { filter: None }).await).iter().all(|n| n["read"] == true));
    assert_eq!(alice.run(FfiCommand::Bootstrap).await["unreadNotifications"], 0);

    let home = items(&bob.run(FfiCommand::HomeActivity).await);
    assert!(home.iter().any(|h| h["communityName"] == "Rust Builders"), "{home:?}");

    bob.run(FfiCommand::LeaveGroupDm { group_id }).await;
    for client in [&alice, &bob, &carol, &dave] {
        client.run(FfiCommand::Logout).await;
    }
}

/// Never open a recipient WebSocket. Encrypted delivery must still reach the
/// native outbox, and reads from a separate login must suppress pending alerts.
#[tokio::test]
async fn offline_mls_recipient_gets_an_opaque_alert_unless_read_elsewhere() {
    use axum::http::Method;
    use kachd_server::push::dispatch_batch;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let sink = std::sync::Arc::new(push::Capture::default());
    let t = TestApp::with_config(|c| {
        c.public_url = origin.clone();
        c.push = sink.clone();
    }).await;
    let app = t.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let alice = Client::register(&origin, "alice", 1).await;
    let bob = Client::register(&origin, "bob", 2).await;
    for client in [&alice, &bob] {
        assert_eq!(client.enroll().await["stage"], "enrolled");
    }
    let registration = bob.run(FfiCommand::RegisterPushToken {
        platform: "android".into(), environment: "production".into(), token: "fid:offline-test".into(),
    }).await;
    let device = uuid(&registration["id"]);
    let dm = alice.run(FfiCommand::CreateDm { request: CreateDmRequest { peer_user_id: bob.id } }).await;
    let conversation_id = uuid(&dm["id"]);
    let send = || alice.run(FfiCommand::SendDmMessage { conversation_id, content: ALICE_SECRET.into(), reply_to_id: None });
    let sent = send().await;
    assert_eq!(sent["encryptionMode"], "openmls-v1");
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    let events = std::mem::take(&mut *sink.sent.lock().unwrap());
    assert_eq!(events.len(), 1);
    let (destination, notification, platform) = &events[0];
    assert_eq!(*destination, device);
    assert_eq!(platform, "android");
    let path = format!("/api/v1/notifications/{notification}");
    let item = t.ok(Method::GET, &path, &bob.token, None).await;
    assert_eq!(item["body"], "Encrypted message");
    assert_eq!(item["conversationId"], dm["id"]);
    assert_eq!(item["messageId"], sent["id"]);
    assert!(find(&bob.read_dm(conversation_id).await, "content", ALICE_SECRET).is_some());

    send().await;
    let other = bob.api().await.login(&LoginRequest {
        identifier: "bob".into(), password: PASSWORD.into(), device_name: Some("other".into()), platform: Some("macos".into()),
    }).await.unwrap();
    assert!(bob.token != other.token, "read must come from a separate session");
    t.ok(Method::POST, &format!("/api/v1/conversations/{conversation_id}/read"), &other.token, Some(json!({}))).await;
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert!(sink.sent.lock().unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn approved_sibling_joins_once_and_only_reads_future_mls_messages() {
    use kachd_client::{mls::MlsManager, store::LocalStore};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let t = TestApp::with_config(|config| config.public_url = origin.clone()).await;
    let app = t.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let alice = Client::register(&origin, "alice", 1).await;
    let bob = Client::register(&origin, "bob", 2).await;
    alice.enroll().await;
    let api = bob.api().await;
    let manager = |dir: &Dir, key: u8| {
        let store = LocalStore::open(&dir.0, api.origin().clone(), &STANDARD.encode([key; 32])).unwrap();
        MlsManager::new(store.into(), bob.id).unwrap()
    };
    let laptop = Dir::new("laptop");
    let old = manager(&laptop, 3);
    old.enroll(&api, "laptop".into(), "linux".into()).await.unwrap();
    let dm = alice.run(FfiCommand::CreateDm { request: CreateDmRequest { peer_user_id: bob.id } }).await;
    let id = uuid(&dm["id"]);
    alice.run(FfiCommand::SendDmMessage { conversation_id: id, content: ALICE_SECRET.into(), reply_to_id: None }).await;
    let conversations = api.list_conversations().await.unwrap();
    let conversation = conversations.items().iter().find(|item| item.id == id).unwrap();
    assert_eq!(old.sync_conversation(&api, conversation).await.unwrap()["state"], "ready");

    let login = api.login(&LoginRequest {
        identifier: "bob".into(), password: PASSWORD.into(), device_name: Some("desktop".into()), platform: Some("linux".into()),
    }).await.unwrap();
    let second = api.with_token(login.token.into()).unwrap();
    let desktop = Dir::new("desktop");
    let new = manager(&desktop, 4);
    new.enroll(&second, "desktop".into(), "linux".into()).await.unwrap();
    let extra_login = api.login(&LoginRequest {
        identifier: "bob".into(), password: PASSWORD.into(), device_name: Some("tablet".into()), platform: Some("ios".into()),
    }).await.unwrap();
    let third = api.with_token(extra_login.token.into()).unwrap();
    let tablet = Dir::new("tablet");
    let unapproved = manager(&tablet, 5);
    unapproved.enroll(&third, "tablet".into(), "ios".into()).await.unwrap();
    let target = new.device_id();
    let fingerprint = new.device_fingerprint().unwrap();
    let peer = uuid(&alice.run(FfiCommand::MlsStatus).await["deviceId"]);
    assert!(old.admit_device(&api, conversation, peer, &fingerprint).await.is_err());
    assert!(old.admit_device(&api, conversation, old.device_id(), &fingerprint).await.is_err());
    assert!(old.admit_device(&api, conversation, target, &old.device_fingerprint().unwrap()).await.is_err());
    assert_eq!(new.sync_conversation(&second, conversation).await.unwrap()["state"], "not_member");
    assert!(new.admit_device(&second, conversation, old.device_id(), &old.device_fingerprint().unwrap()).await.is_err());

    let (first, retry) = tokio::join!(
        old.admit_device(&api, conversation, target, &fingerprint),
        old.admit_device(&api, conversation, target, &fingerprint),
    );
    first.unwrap();
    retry.unwrap();
    drop(old);
    let reopened = manager(&laptop, 3);
    reopened.admit_device(&api, conversation, target, &fingerprint).await.unwrap();
    let reservation_key: String = sqlx::query_scalar(
        "SELECT reservation_key FROM secure_key_reservations WHERE target_device_id = $1 AND reservation_key LIKE 'admit:%'",
    ).bind(target.to_string()).fetch_one(&t.state.db).await.unwrap();
    let reserve = |user, device| ReserveKeyPackagesRequest {
        target_device_id: Some(device), target_user_ids: vec![user], reservation_key: reservation_key.clone(),
    };
    let replay = api.secure().reserve_key_packages(&reserve(bob.id, target)).await.unwrap();
    assert!(!replay.created);
    assert_eq!(replay.reservations.len(), 1);
    assert!(api.secure().reserve_key_packages(&reserve(alice.id, peer)).await.is_err());
    assert!(api.secure().reserve_key_packages(&reserve(bob.id, unapproved.device_id())).await.is_err());
    let other_claims: i64 = sqlx::query_scalar("SELECT count(*) FROM secure_key_reservations WHERE target_device_id = $1")
        .bind(unapproved.device_id().to_string()).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(other_claims, 0, "one approval must not consume another device’s inventory");
    assert_eq!(unapproved.sync_conversation(&third, conversation).await.unwrap()["state"], "not_member");
    let commits: i64 = sqlx::query_scalar("SELECT count(*) FROM secure_mls_log WHERE conversation_id = $1 AND kind = 'commit'")
        .bind(id).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(commits, 2, "initial setup plus exactly one Add");
    alice.run(FfiCommand::SendDmMessage { conversation_id: id, content: GROUP_SECRET.into(), reply_to_id: None }).await;
    assert_eq!(new.sync_conversation(&second, conversation).await.unwrap()["state"], "ready");
    let mut page = second.list_dm_messages(id, &Default::default()).await.unwrap();
    for row in page.items_mut() {
        new.reveal(row).unwrap();
    }
    assert_eq!(page.items().len(), 2);
    assert!(page.items().iter().any(|row| row.content.is_empty() && row.ciphertext_b64.is_some()));
    assert!(page.items().iter().any(|row| row.content == GROUP_SECRET));
    new.send_text(&second, conversation, BOB_SECRET, None).await.unwrap();
    assert!(find(&alice.read_dm(id).await, "content", BOB_SECRET).is_some());
    server.abort();
}

#[tokio::test]
async fn history_transfer_between_independent_devices_is_private_scoped_and_read_only() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let t = TestApp::with_config(|c| c.public_url = origin.clone()).await;
    let app = t.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let alice = Client::register(&origin, "alice", 1).await;
    let bob = Client::register(&origin, "bob", 2).await;
    let carol = Client::register(&origin, "carol", 3).await;
    for client in [&alice, &bob, &carol] {
        client.enroll().await;
    }
    let dm = alice.run(FfiCommand::CreateDm { request: CreateDmRequest { peer_user_id: bob.id } }).await;
    let id = uuid(&dm["id"]);
    let group = alice.run(FfiCommand::CreateGroupDm {
        request: CreateGroupDmRequest { name: Some("Trip".into()), member_user_ids: vec![bob.id, carol.id] },
    }).await;
    let team = uuid(&group["id"]);
    let first = alice.run(FfiCommand::SendDmMessage { conversation_id: id, content: ALICE_SECRET.into(), reply_to_id: None }).await;
    let reply_to_id = Some(uuid(&first["id"]));
    bob.read_dm(id).await;
    bob.run(FfiCommand::SendDmMessage { conversation_id: id, content: BOB_SECRET.into(), reply_to_id }).await;
    carol.run(FfiCommand::SendDmMessage { conversation_id: team, content: CAROL_SECRET.into(), reply_to_id: None }).await;
    bob.read_dm(team).await;
    // Cross the 100-row transfer boundary and the 50-row native timeline boundary.
    for i in 0..99 {
        bob.run(FfiCommand::SendDmMessage { conversation_id: id, content: format!("page test {i}"), reply_to_id: None }).await;
    }
    let direct = bob.engine.export_history(id).await.unwrap();
    let group = bob.engine.export_history(team).await.unwrap();
    let second = bob.engine.export_history(id).await.unwrap();
    assert_eq!((direct.count, group.count), (101, 1));
    assert_eq!(direct.words.split_whitespace().count(), 24);
    assert!(direct.file != second.file && direct.words != second.words);
    for value in [ALICE_SECRET, BOB_SECRET, &direct.words, &bob.token] {
        assert!(!direct.file.windows(value.len()).any(|w| w == value.as_bytes()));
    }
    // Alice is a valid peer in this conversation, but not the exporting account.
    assert!(alice.engine.import_history(id, &direct.file, &direct.words).await.is_err());
    let dir = Dir::new("new-bob");
    let login = bob.api().await.login(&LoginRequest {
        identifier: "bob".into(), password: PASSWORD.into(), device_name: Some("new desktop".into()), platform: Some("linux".into()),
    }).await.unwrap();
    let launch = || async {
        let e = KachdEngine::new();
        e.configure_instance(&origin, &dir.0, &STANDARD.encode([9; 32])).await.unwrap();
        e.restore_session(&origin, login.token.clone().into()).await.unwrap();
        e
    };
    let new = launch().await;
    assert!(new.import_history(id, &direct.file, &direct.words).await.is_err());
    ok(&new, FfiCommand::MlsEnrollDevice { device_name: "new desktop".into(), platform: "linux".into() }).await;
    let status = ok(&new, FfiCommand::MlsStatus).await;
    assert_ne!(status["deviceId"], bob.run(FfiCommand::MlsStatus).await["deviceId"]);
    let timeline = |conversation_id| FfiCommand::ListDmMessages { conversation_id, cursor: None };
    let first_page = ok(&new, timeline(id)).await;
    assert_eq!(first_page["mlsState"], "not_member");
    let locked = items(&first_page);
    assert_eq!(locked.len(), 50);
    assert!(locked.iter().all(|i| i["ciphertextB64"].is_string() && i["content"] == ""));
    assert!(new.import_history(team, &direct.file, &direct.words).await.is_err());
    assert!(new.import_history(id, &direct.file, &second.words).await.is_err());
    for pos in [0, direct.file.len()-1] {
        let mut damaged = direct.file.clone();
        damaged[pos] ^= 1;
        assert!(new.import_history(id, &damaged, &direct.words).await.is_err());
    }
    assert_eq!(items(&ok(&new, timeline(id)).await), locked);
    let result = new.import_history(id, &direct.file, &direct.words).await.unwrap();
    assert_eq!((result.inserted, result.skipped), (101, 0));
    let replay = new.import_history(id, &second.file, &second.words).await.unwrap();
    assert_eq!((replay.inserted, replay.skipped), (0, 101));
    assert_eq!(new.import_history(team, &group.file, &group.words).await.unwrap().inserted, 1);
    drop(new);
    let reopened = launch().await;
    let mut rows = Vec::new();
    let mut cursor = None;
    for _ in 0..3 {
        let page = ok(&reopened, FfiCommand::ListDmMessages { conversation_id: id, cursor }).await;
        rows.extend(items(&page));
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() { break; }
    }
    assert_eq!(rows.len(), 101);
    assert!(rows.iter().all(|row| row["ciphertextB64"].is_null()));
    assert!(find(&rows, "content", ALICE_SECRET).is_some());
    assert_eq!(find(&rows, "content", BOB_SECRET).unwrap()["replyToId"], first["id"]);
    assert!(find(&items(&ok(&reopened, timeline(team)).await), "content", CAROL_SECRET).is_some());
    let after = ok(&reopened, FfiCommand::MlsStatus).await;
    assert_eq!(after["deviceId"], status["deviceId"]);
    assert_eq!(after["activeGroupCount"], 0);
    let refused = reopened.execute_command(FfiCommand::SendDmMessage {
        conversation_id: id, content: "must not fall back to plain text".into(), reply_to_id: None,
    }).await;
    assert!(!refused.ok, "a history file cannot join the group");
    for text in [ALICE_SECRET, BOB_SECRET, CAROL_SECRET, "must not fall back to plain text", &direct.words] {
        assert!(!local_store_contains(&dir.0, text));
        assert!(plaintext_occurrences(&t.state.db, text).await.is_empty());
    }
    let sync = ok(&reopened, FfiCommand::MlsSyncInbox).await;
    assert_eq!(find(sync.as_array().unwrap(), "conversationId", &id.to_string()).unwrap()["state"], "not_member");
    // A transfer never grants access. Only the independent, explicit approval in
    // the chosen conversation allows this new device to read future messages.
    let code = ok(&reopened, FfiCommand::MlsDeviceCode).await.as_str().unwrap().to_owned();
    let approve = |device_code: String| FfiCommand::MlsApproveDevice { conversation_id: team, device_code };
    assert!(!bob.engine.execute_command(approve(code[..50].into())).await.ok);
    assert!(!carol.engine.execute_command(approve(code.clone())).await.ok);
    bob.run(approve(code.clone())).await;
    bob.run(approve(code)).await;
    let future = "Newly approved devices can read this group text";
    alice.run(FfiCommand::SendDmMessage { conversation_id: team, content: future.into(), reply_to_id: None }).await;
    let approved_page = ok(&reopened, timeline(team)).await;
    assert_eq!(approved_page["mlsState"], "ready");
    assert_eq!(ok(&reopened, timeline(id)).await["mlsState"], "not_member");
    let group_page = items(&approved_page);
    assert!(find(&group_page, "content", future).is_some());
    assert!(find(&group_page, "content", CAROL_SECRET).is_some());
    let sync = ok(&reopened, FfiCommand::MlsSyncInbox).await;
    assert_eq!(find(sync.as_array().unwrap(), "conversationId", &id.to_string()).unwrap()["state"], "not_member");
    assert_eq!(find(sync.as_array().unwrap(), "conversationId", &team.to_string()).unwrap()["state"], "ready");
    let old_id = bob.run(FfiCommand::MlsStatus).await["deviceId"].clone();
    t.ok(axum::http::Method::POST, "/api/secure/v1/devices/revoke", &login.token,
        Some(json!({"deviceId":old_id}))).await;
    assert!(reopened.import_history(id, &direct.file, &direct.words).await.is_err(), "revoked source");
    // Existing text stays readable without reusing the old device's identity.
    let reply = find(&rows, "content", BOB_SECRET).unwrap();
    let first_page = ok(&reopened, FfiCommand::ListDmMessages {
        conversation_id: id, cursor: Some(uuid(&reply["id"]).to_string()),
    }).await;
    assert!(find(&items(&first_page), "content", ALICE_SECRET).is_some());
    server.abort();
}
