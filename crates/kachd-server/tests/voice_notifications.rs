//! Notifications, push devices, LiveKit tokens and voice channels (incl. real WebSocket fan-out).

mod common;

use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::{TestApp, TestUser};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use kachd_server::{
    config::LiveKitConfig,
    domain::notify::{notify, NewNotification},
};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

const LK_SECRET: &str = "test-livekit-secret-that-is-long-enough-123";

async fn add_channel(t: &TestApp, community: Uuid, name: &str, kind: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO channels (community_id, name, kind) VALUES ($1, $2, $3) RETURNING id")
        .bind(community)
        .bind(name)
        .bind(kind)
        .fetch_one(&t.state.db)
        .await
        .unwrap()
}

async fn system_note(t: &TestApp, user: &TestUser, title: &str) {
    notify(&t.state, NewNotification { user_id: user.id, kind: "system", title: title.into(), body: "b".into(), ..Default::default() })
        .await
        .unwrap()
        .expect("system notification created");
}

#[tokio::test]
async fn notification_inbox_filter_read_and_read_all() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let (community, general) = t.community(&alice, "N").await;
    t.join(&bob, community).await;
    let m = t.ok(Method::POST, &format!("/api/v1/channels/{general}/messages"), &alice.token, Some(json!({"content":"root"}))).await;
    t.ok(Method::POST, &format!("/api/v1/channels/{general}/messages"), &bob.token, Some(json!({"content":"hey @alice"}))).await;
    t.ok(Method::POST, &format!("/api/v1/channels/{general}/messages"), &bob.token, Some(json!({"content":"re","replyToId": m["id"]}))).await;
    system_note(&t, &alice, "Welcome").await;

    let all = t.ok(Method::GET, "/api/v1/notifications", &alice.token, None).await;
    let kinds: Vec<&str> = all["items"].as_array().unwrap().iter().map(|n| n["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["system", "reply", "mention"]);
    assert_eq!(all["items"][2]["channelId"], general.to_string());
    let mentions = t.ok(Method::GET, "/api/v1/notifications?filter=mentions", &alice.token, None).await;
    assert_eq!(mentions["items"].as_array().unwrap().len(), 2);
    let (s, _) = t.get("/api/v1/notifications?filter=weird", &alice.token).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Pagination.
    let p1 = t.ok(Method::GET, "/api/v1/notifications?limit=2", &alice.token, None).await;
    assert_eq!(p1["has_more"], true);
    let p2 = t.ok(Method::GET, &format!("/api/v1/notifications?limit=2&before={}", p1["next_cursor"].as_str().unwrap()), &alice.token, None).await;
    assert_eq!(p2["items"].as_array().unwrap().len(), 1);
    assert_eq!(p2["items"][0]["kind"], "mention");

    // Read one; strangers cannot touch it.
    let first = all["items"][0]["id"].as_str().unwrap().to_string();
    let (s, _) = t.post(&format!("/api/v1/notifications/{first}/read"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    t.ok(Method::POST, &format!("/api/v1/notifications/{first}/read"), &alice.token, Some(json!({}))).await;
    let boot = t.ok(Method::GET, "/api/v1/bootstrap", &alice.token, None).await;
    assert_eq!(boot["unreadNotifications"], 2);
    let unread = t.ok(Method::GET, "/api/v1/notifications?unread=true", &alice.token, None).await;
    assert_eq!(unread["items"].as_array().unwrap().len(), 2);
    let r = t.ok(Method::POST, "/api/v1/notifications/read-all", &alice.token, Some(json!({}))).await;
    assert_eq!(r["updated"], 2);
    let boot = t.ok(Method::GET, "/api/v1/bootstrap", &alice.token, None).await;
    assert_eq!(boot["unreadNotifications"], 0);
    let all = t.ok(Method::GET, "/api/v1/notifications", &alice.token, None).await;
    assert!(all["items"].as_array().unwrap().iter().all(|n| n["read"] == true));

    // Disabled mention notifications are not created.
    t.ok(Method::PATCH, "/api/v1/account/settings", &alice.token, Some(json!({"notifyMentions": false}))).await;
    t.ok(Method::POST, &format!("/api/v1/channels/{general}/messages"), &bob.token, Some(json!({"content":"again @alice"}))).await;
    let all = t.ok(Method::GET, "/api/v1/notifications", &alice.token, None).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn push_device_register_upsert_and_unregister() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let d = t
        .ok(Method::POST, "/api/v1/push/devices", &alice.token, Some(json!({"platform":"ios","environment":"sandbox","token":"apns-1","deviceLabel":"iPhone"})))
        .await;
    assert_eq!((d["platform"].clone(), d["deviceLabel"].clone()), (json!("ios"), json!("iPhone")));
    // Same token re-registered by bob moves to bob (one row).
    let d2 = t.ok(Method::POST, "/api/v1/push/devices", &bob.token, Some(json!({"platform":"ios","environment":"production","token":"apns-1"}))).await;
    assert_eq!(d2["id"], d["id"]);
    let owner: Uuid = sqlx::query_scalar("SELECT user_id FROM push_devices WHERE token = 'apns-1'").fetch_one(&t.state.db).await.unwrap();
    assert_eq!(owner, bob.id);
    let (s, _) = t.post("/api/v1/push/devices", &alice.token, json!({"platform":"symbian","environment":"production","token":"x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post("/api/v1/push/devices", &alice.token, json!({"platform":"web","environment":"moon","token":"x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Alice can no longer remove it; bob can, by query or body.
    let r = t.ok(Method::DELETE, "/api/v1/push/devices?token=apns-1", &alice.token, None).await;
    assert_eq!(r["removed"], false);
    let r = t.ok(Method::DELETE, "/api/v1/push/devices?token=apns-1", &bob.token, None).await;
    assert_eq!(r["removed"], true);
    t.ok(Method::POST, "/api/v1/push/devices", &alice.token, Some(json!({"platform":"android","environment":"production","token":"fcm-9"}))).await;
    let r = t.ok(Method::DELETE, "/api/v1/push/devices", &alice.token, Some(json!({"token":"fcm-9"}))).await;
    assert_eq!(r["removed"], true);
    let (s, _) = t.delete("/api/v1/push/devices", &alice.token).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn livekit_unconfigured_is_503() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let (community, _) = t.community(&alice, "V").await;
    let voice = add_channel(&t, community, "Lounge", "voice").await;
    let (s, v) = t.post("/api/v1/livekit/token", &alice.token, json!({"roomKind":"channel","targetId": voice})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("livekit_not_configured")));
    let (_, d) = t.call(Method::GET, "/.well-known/kachd-instance", None, None).await;
    assert_eq!(d["data"]["features"]["livekitConfigured"], false);
}

fn decode_verified(token: &str) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    let mut mac = Hmac::<Sha256>::new_from_slice(LK_SECRET.as_bytes()).unwrap();
    mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
    mac.verify_slice(&kachd_server::util::b64_decode(parts[2]).unwrap()).expect("HS256 signature verifies");
    serde_json::from_slice(&kachd_server::util::b64_decode(parts[1]).unwrap()).unwrap()
}

#[tokio::test]
async fn livekit_tokens_for_channels_and_dm_calls() {
    let t = TestApp::with_config(|c| {
        c.livekit = Some(LiveKitConfig { url: "wss://lk.example".into(), api_key: "APIkey123".into(), api_secret: LK_SECRET.into() })
    })
    .await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let (community, general) = t.community(&alice, "V").await;
    t.join(&bob, community).await;
    let voice = add_channel(&t, community, "Lounge", "voice").await;

    let r = t.ok(Method::POST, "/api/v1/livekit/token", &bob.token, Some(json!({"roomKind":"channel","targetId": voice}))).await;
    assert_eq!(r["url"], "wss://lk.example");
    assert_eq!(r["roomName"], format!("kachd-ch-{voice}"));
    assert_eq!(r["identity"], bob.id.to_string());
    let claims = decode_verified(r["token"].as_str().unwrap());
    assert_eq!(claims["iss"], "APIkey123");
    assert_eq!(claims["sub"], bob.id.to_string());
    assert_eq!(claims["video"]["room"], format!("kachd-ch-{voice}"));
    assert_eq!(claims["video"]["canPublish"], true);
    assert!(claims["exp"].as_i64().unwrap() > chrono::Utc::now().timestamp());

    // Viewers subscribe only.
    sqlx::query("UPDATE community_members SET role = 'viewer' WHERE community_id = $1 AND user_id = $2").bind(community).bind(bob.id).execute(&t.state.db).await.unwrap();
    let r = t.ok(Method::POST, "/api/v1/livekit/token", &bob.token, Some(json!({"roomKind":"channel","targetId": voice}))).await;
    assert_eq!(decode_verified(r["token"].as_str().unwrap())["video"]["canPublish"], false);

    let (s, _) = t.post("/api/v1/livekit/token", &bob.token, json!({"roomKind":"channel","targetId": general})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "text channels have no rooms");
    let (s, _) = t.post("/api/v1/livekit/token", &carol.token, json!({"roomKind":"channel","targetId": voice})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post("/api/v1/livekit/token", &bob.token, json!({"roomKind":"stadium","targetId": voice})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // DM calls.
    let conv = t.direct(&alice, &bob).await;
    let call: Uuid = sqlx::query_scalar(
        "INSERT INTO dm_calls (conversation_id, initiated_by, room_name, participant_ids) VALUES ($1, $2, 'kachd-call-test', ARRAY[$2, $3]) RETURNING id",
    )
    .bind(conv)
    .bind(alice.id)
    .bind(bob.id)
    .fetch_one(&t.state.db)
    .await
    .unwrap();
    let r = t.ok(Method::POST, "/api/v1/livekit/token", &bob.token, Some(json!({"roomKind":"dm_call","targetId": call}))).await;
    assert_eq!(r["roomName"], "kachd-call-test");
    assert_eq!(decode_verified(r["token"].as_str().unwrap())["video"]["canPublish"], true);
    let (s, _) = t.post("/api/v1/livekit/token", &carol.token, json!({"roomKind":"dm_call","targetId": call})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    sqlx::query("UPDATE dm_calls SET status = 'ended', ended_at = now() WHERE id = $1").bind(call).execute(&t.state.db).await.unwrap();
    let (s, v) = t.post("/api/v1/livekit/token", &bob.token, json!({"roomKind":"dm_call","targetId": call})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("call_not_active")));
}

#[tokio::test]
async fn voice_join_leave_with_websocket_fanout() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let (community, general) = t.community(&alice, "V").await;
    t.join(&bob, community).await;
    let lounge = add_channel(&t, community, "Lounge", "voice").await;
    let stage = add_channel(&t, community, "Stage", "stage").await;
    let addr = t.serve().await;

    let (mut ws, _) = connect_async(format!("ws://{addr}/api/v1/ws?token={}", alice.token)).await.unwrap();
    ws.send(Message::Text(json!({"type":"subscribe","channel_ids":[],"conversation_ids":[],"community_ids":[community]}).to_string().into()))
        .await
        .unwrap();
    ws.send(Message::Text(json!({"type":"ping","ts":1}).to_string().into())).await.unwrap();
    let mut next_voice = async || -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let msg = tokio::time::timeout_at(deadline, ws.next()).await.expect("voice event").unwrap().unwrap();
            if let Message::Text(txt) = msg {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v["type"] == "voice_participants_updated" {
                    return v;
                }
            }
        }
    };

    let p = t.ok(Method::POST, &format!("/api/v1/voice/{lounge}/join"), &bob.token, Some(json!({"muted": true}))).await;
    assert_eq!(p.as_array().unwrap().len(), 1);
    assert_eq!((p[0]["username"].clone(), p[0]["muted"].clone()), (json!("bob"), json!(true)));
    let ev = next_voice().await;
    assert_eq!(ev["channel_id"], lounge.to_string());
    assert_eq!(ev["participants"][0]["userId"], bob.id.to_string());

    // Join with no body; then moving to the stage leaves the lounge.
    t.ok(Method::POST, &format!("/api/v1/voice/{lounge}/join"), &alice.token, None).await;
    next_voice().await;
    let list = t.ok(Method::GET, &format!("/api/v1/voice/{lounge}/participants"), &bob.token, None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    t.ok(Method::POST, &format!("/api/v1/voice/{stage}/join"), &bob.token, Some(json!({"videoEnabled": true}))).await;
    let e1 = next_voice().await;
    let e2 = next_voice().await;
    let lounge_ev = if e1["channel_id"] == lounge.to_string() { &e1 } else { &e2 };
    assert_eq!(lounge_ev["participants"].as_array().unwrap().len(), 1, "bob left the lounge");
    let in_stage = t.ok(Method::GET, &format!("/api/v1/voice/{stage}/participants"), &alice.token, None).await;
    assert_eq!(in_stage[0]["videoEnabled"], true);

    let r = t.ok(Method::POST, &format!("/api/v1/voice/{stage}/leave"), &bob.token, Some(json!({}))).await;
    assert_eq!(r["left"], true);
    let ev = next_voice().await;
    assert!(ev["participants"].as_array().unwrap().is_empty());
    let r = t.ok(Method::POST, &format!("/api/v1/voice/{stage}/leave"), &bob.token, Some(json!({}))).await;
    assert_eq!(r["left"], false);

    // Viewers join forced-muted; text channels and outsiders refused.
    sqlx::query("UPDATE community_members SET role = 'viewer' WHERE community_id = $1 AND user_id = $2").bind(community).bind(bob.id).execute(&t.state.db).await.unwrap();
    let p = t.ok(Method::POST, &format!("/api/v1/voice/{stage}/join"), &bob.token, Some(json!({"muted": false, "videoEnabled": true}))).await;
    assert_eq!((p[0]["muted"].clone(), p[0]["videoEnabled"].clone()), (json!(true), json!(false)));
    let (s, v) = t.post(&format!("/api/v1/voice/{general}/join"), &bob.token, json!({})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("wrong_channel_kind")));
    let (s, _) = t.post(&format!("/api/v1/voice/{lounge}/join"), &carol.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.get(&format!("/api/v1/voice/{lounge}/participants"), &carol.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
