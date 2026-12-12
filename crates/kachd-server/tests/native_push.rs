//! Full HTTP handlers and real PostgreSQL migrations. Only provider I/O is substituted.
mod common;
#[path = "common/push.rs"]
mod push;
use push::Capture;

use axum::http::{Method, StatusCode};
use common::{TestApp, TestUser};
use kachd_server::{
    domain::notify::{notify, NewNotification},
    push::{dispatch_batch, Outcome},
};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

async fn setup() -> (TestApp, Arc<Capture>, TestUser) {
    let sink = Arc::new(Capture::default());
    let t = TestApp::with_config(|c| c.push = sink.clone()).await;
    let alice = t.register("alice").await;
    (t, sink, alice)
}
const DEVICES: &str = "/api/v1/push/devices";
async fn bind(t: &TestApp, user: &TestUser, platform: &str, token: &str) -> Uuid {
    let v = t
        .ok(
            Method::POST,
            DEVICES,
            &user.token,
            Some(
                json!({"platform":platform,"token":token,"environment":"production","timeZone":"America/Los_Angeles"}),
            ),
        )
        .await;
    assert!(v.get("token").is_none());
    v["id"].as_str().unwrap().parse().unwrap()
}
async fn note(t: &TestApp, user: &TestUser) -> Uuid {
    notify(
        &t.state,
        NewNotification {
            user_id: user.id,
            kind: "dm",
            title: "private".into(),
            body: "must stay in the inbox".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap()
    .id
}
async fn counts(t: &TestApp) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM push_devices),(SELECT count(*) FROM push_outbox)")
        .fetch_one(&t.state.db)
        .await
        .unwrap()
}
#[tokio::test]
async fn web_key_is_not_native_push() {
    let t = TestApp::with_config(|c| c.vapid_public_key = Some("browser-only".into())).await;
    let alice = t.register("alice").await;
    assert!(!t.state.config.push_configured());
    assert_eq!(
        t.ok(Method::GET, "/api/v1/push/capabilities", &alice.token, None)
            .await,
        json!({"ios":false,"macos":false,"android":false})
    );
    bind(&t, &alice, "ios", "aa33").await;
    note(&t, &alice).await;
    assert_eq!(counts(&t).await.1, 0);
}
#[tokio::test]
async fn apple_environment_scopes_capabilities_registration_and_queued_delivery() {
    let (t, sink, alice) = setup().await;
    for (env, expected) in [("production", true), ("sandbox", false), ("unknown", false)] {
        let path = format!("/api/v1/push/capabilities?apnsEnvironment={env}");
        let flags = t.ok(Method::GET, &path, &alice.token, None).await;
        assert_eq!(flags, json!({"ios":expected,"macos":expected,"android":true}));
    }
    let device = bind(&t, &alice, "ios", "01ab").await;
    let (status, _) = t.post(DEVICES, &alice.token,
        json!({"platform":"ios","environment":"sandbox","token":"02ab"})).await;
    assert!(status.is_client_error());
    // A queued registration from a previous configuration must not get sent or pruned.
    note(&t, &alice).await;
    sqlx::query("UPDATE push_devices SET environment='sandbox' WHERE id=$1")
        .bind(device).execute(&t.state.db).await.unwrap();
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert!(sink.sent.lock().unwrap().is_empty());
    assert_eq!(counts(&t).await, (1, 0));
}

#[tokio::test]
async fn dm_and_mention_claim_once_and_resolve_for_recipient_only() {
    let (t, sink, alice) = setup().await;
    let bob = t.register("bob").await;
    let device = bind(&t, &alice, "ios", "01ab").await;
    assert_eq!(
        t.ok(Method::GET, "/api/v1/push/capabilities", &alice.token, None)
            .await,
        json!({"ios":true,"macos":true,"android":true})
    );
    let conv = t
        .ok(
            Method::POST,
            "/api/v1/conversations",
            &bob.token,
            Some(json!({"peerUserId":alice.id})),
        )
        .await;
    let path = format!(
        "/api/v1/conversations/{}/messages",
        conv["id"].as_str().unwrap()
    );
    for _ in 0..2 {
        t.ok(
            Method::POST,
            &path,
            &bob.token,
            Some(json!({"content":"private","clientNonce":"same"})),
        )
        .await;
    }
    let (community, channel) = t.community(&alice, "K").await;
    t.join(&bob, community).await;
    t.ok(
        Method::POST,
        &format!("/api/v1/channels/{channel}/messages"),
        &bob.token,
        Some(json!({"content":"hey @alice"})),
    )
    .await;
    assert_eq!(counts(&t).await, (1, 2));
    let (a, b) = tokio::join!(dispatch_batch(&t.state), dispatch_batch(&t.state));
    assert_eq!(a.unwrap() + b.unwrap(), 2);
    let events = sink.sent.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    assert_ne!(events[0].1, events[1].1);
    for (id, n, p) in events {
        assert_eq!(id, device);
        assert_eq!(p, "ios");
        let path = format!("/api/v1/notifications/{n}");
        assert_eq!(t.get(&path, &bob.token).await.0, StatusCode::NOT_FOUND);
        let item = t.ok(Method::GET, &path, &alice.token, None).await;
        match item["kind"].as_str().unwrap() {
            "dm" => assert_eq!(item["conversationId"], conv["id"]),
            "mention" => assert_eq!(item["channelId"], channel.to_string()),
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(counts(&t).await, (1, 0));
}
#[tokio::test]
async fn quiet_hours_reads_preferences_and_expiration_are_rechecked() {
    let (t, sink, alice) = setup().await;
    bind(&t, &alice, "android", "android-token").await;
    let settings = "/api/v1/account/settings";
    let id = note(&t, &alice).await;
    t.ok(
        Method::POST,
        &format!("/api/v1/notifications/{id}/read"),
        &alice.token,
        Some(json!({})),
    )
    .await;
    note(&t, &alice).await;
    sqlx::query(
        "UPDATE push_outbox SET expires_at=now()-interval '1 minute' WHERE notification_id<>$1",
    )
    .bind(id)
    .execute(&t.state.db)
    .await
    .unwrap();
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 2);
    note(&t, &alice).await;
    t.ok(
        Method::PATCH,
        settings,
        &alice.token,
        Some(json!({"notifyDms":false})),
    )
    .await;
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    t.ok(
        Method::PATCH,
        settings,
        &alice.token,
        Some(json!({"notifyDms":true,"quietHoursEnabled":true,"quietHoursStart":"22:00","quietHoursEnd":"06:00"})),
    )
    .await;
    let id = note(&t, &alice).await;
    // 07:30 UTC = 23:30 previous day in the saved device time zone.
    sqlx::query("UPDATE notifications SET created_at='2026-01-15 07:30:00+00' WHERE id=$1")
        .bind(id)
        .execute(&t.state.db)
        .await
        .unwrap();
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert_eq!(counts(&t).await, (1, 0));
    assert!(sink.sent.lock().unwrap().is_empty());
}
#[tokio::test]
async fn rotate_reassign_opt_out_and_revoke() {
    let (t, sink, alice) = setup().await;
    let bob = t.register("bob").await;
    let first = bind(&t, &alice, "android", "old").await;
    note(&t, &alice).await;
    let second = bind(&t, &alice, "android", "new").await;
    assert_ne!(first, second);
    assert_eq!(counts(&t).await, (1, 0));
    note(&t, &alice).await;
    let rebound = bind(&t, &bob, "android", "new").await;
    assert_ne!(
        second, rebound,
        "a late alert must not be accepted by the next login"
    );
    assert_eq!(counts(&t).await, (1, 0));
    t.ok(
        Method::DELETE,
        "/api/v1/push/devices/current",
        &alice.token,
        None,
    )
    .await;
    note(&t, &bob).await;
    assert_eq!(counts(&t).await, (1, 1));
    t.ok(
        Method::DELETE,
        "/api/v1/push/devices/current",
        &bob.token,
        None,
    )
    .await;
    assert_eq!(counts(&t).await, (0, 0));
    bind(&t, &bob, "android", "new").await;
    note(&t, &bob).await;
    t.ok(
        Method::POST,
        "/api/v1/auth/logout",
        &bob.token,
        Some(json!({})),
    )
    .await;
    assert_eq!(counts(&t).await, (0, 0));
    assert!(sink.sent.lock().unwrap().is_empty());
}
#[tokio::test]
async fn backoff_and_prune_only_confirmed_invalid_tokens() {
    let (t, sink, alice) = setup().await;
    bind(&t, &alice, "android", "one").await;
    note(&t, &alice).await;
    *sink.next.lock().unwrap() = Some(Outcome::Retry);
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 0);
    assert_eq!(counts(&t).await, (1, 1));
    sqlx::query("UPDATE push_outbox SET due_at=now()")
        .execute(&t.state.db)
        .await
        .unwrap();
    *sink.next.lock().unwrap() = Some(Outcome::Rejected);
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert_eq!(counts(&t).await, (1, 0));
    note(&t, &alice).await;
    *sink.next.lock().unwrap() = Some(Outcome::InvalidToken);
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert_eq!(counts(&t).await, (0, 0));
}

#[tokio::test]
async fn invalid_targets_and_blocked_senders_do_not_reach_providers() {
    let (t, sink, alice) = setup().await;
    for (platform, token, zone) in [
        ("android", "fid:", "UTC"),
        ("android", "fid:unrelated/field", "UTC"),
        ("ios", "not-hex", "UTC"),
        ("ios", "abcd", "Not/A_Timezone"),
    ] {
        let (s, _) = t
            .post(
                DEVICES,
                &alice.token,
                json!({"platform":platform,"token":token,"environment":"production","timeZone":zone}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    assert_eq!(counts(&t).await, (0, 0));
    let bob = t.register("bob").await;
    bind(&t, &alice, "android", "fid:instance-123").await;
    let conv = t.direct(&alice, &bob).await;
    t.ok(
        Method::POST,
        &format!("/api/v1/conversations/{conv}/messages"),
        &bob.token,
        Some(json!({"content":"hello"})),
    )
    .await;
    assert_eq!(counts(&t).await, (1, 1));
    t.ok(
        Method::POST,
        &format!("/api/v1/blocks/{}", bob.id),
        &alice.token,
        Some(json!({})),
    )
    .await;
    dispatch_batch(&t.state).await.unwrap();
    assert!(sink.sent.lock().unwrap().is_empty());
    assert_eq!(counts(&t).await, (1, 0));
}

#[tokio::test]
async fn read_markers_and_deleted_messages_cancel_only_stale_alerts() {
    let (t, sink, alice) = setup().await;
    let bob = t.register("bob").await;
    let (community, channel) = t.community(&alice, "K").await;
    t.join(&bob, community).await;
    let conversation = t.direct(&alice, &bob).await;
    bind(&t, &alice, "macos", "deca").await;
    for (path, content) in [
        (format!("/api/v1/channels/{channel}"), "hello @alice"),
        (format!("/api/v1/conversations/{conversation}"), "hello"),
    ] {
        let messages = format!("{path}/messages");
        let mut ids = vec![];
        for i in 0..3 {
            let sent = t
                .ok(
                    Method::POST,
                    &messages,
                    &bob.token,
                    Some(json!({"content":format!("{content} {i}")})),
                )
                .await;
            ids.push(sent["id"].as_str().unwrap().to_owned());
        }
        t.ok(
            Method::POST,
            &format!("{path}/read"),
            &alice.token,
            Some(json!({"lastReadMessageId":ids[0]})),
        )
        .await;
        t.ok(
            Method::DELETE,
            &format!("{messages}/{}", ids[1]),
            &bob.token,
            None,
        )
        .await;
        assert_eq!(dispatch_batch(&t.state).await.unwrap(), 3);
        let events = std::mem::take(&mut *sink.sent.lock().unwrap());
        assert_eq!(
            events.len(),
            1,
            "Only the newer, undeleted message should alert: {path}"
        );
        let item = t
            .ok(
                Method::GET,
                &format!("/api/v1/notifications/{}", events[0].1),
                &alice.token,
                None,
            )
            .await;
        assert_eq!(item["messageId"], ids[2]);
    }
}

#[tokio::test]
async fn do_not_ring_for_an_ended_or_expired_call_even_after_redial() {
    let (t, sink, alice) = setup().await;
    let bob = t.register("bob").await;
    let conv = t.direct(&alice, &bob).await;
    bind(&t, &alice, "ios", "abcd").await;
    let start = || {
        t.ok(
            Method::POST,
            "/api/v1/dm-calls",
            &bob.token,
            Some(json!({"conversationId":conv})),
        )
    };
    let first = start().await;
    let end = format!("/api/v1/dm-calls/{}/end", first["id"].as_str().unwrap());
    t.ok(Method::POST, &end, &bob.token, Some(json!({}))).await;
    start().await;
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 2);
    assert_eq!(sink.sent.lock().unwrap().len(), 1);
    sqlx::query("UPDATE dm_calls SET started_at=now()-interval '2 minutes'")
        .execute(&t.state.db)
        .await
        .unwrap();
    start().await;
    sqlx::query("UPDATE dm_calls SET started_at=now()-interval '2 minutes'")
        .execute(&t.state.db)
        .await
        .unwrap();
    assert_eq!(dispatch_batch(&t.state).await.unwrap(), 1);
    assert_eq!(sink.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn reading_a_dm_clears_only_covered_alerts_even_if_fanout_arrives_late() {
    let (t, _, alice) = setup().await;
    let bob = t.register("bob").await;
    let other = t.register("other").await;
    let conversation = t.direct(&alice, &bob).await;
    let unrelated = t.direct(&alice, &other).await;
    let path = format!("/api/v1/conversations/{conversation}");
    let mut ids = Vec::new();
    for (chat, sender) in [
        (conversation, &bob),
        (conversation, &bob),
        (unrelated, &other),
    ] {
        let msg = t
            .ok(
                Method::POST,
                &format!("/api/v1/conversations/{chat}/messages"),
                &sender.token,
                Some(json!({"content":"inbox reconciliation"})),
            )
            .await;
        ids.push(msg["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    let system = notify(
        &t.state,
        NewNotification {
            user_id: alice.id,
            kind: "system",
            conversation_id: Some(conversation),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    let read = format!("{path}/read");
    let partial = json!({"lastReadMessageId":ids[0]});
    t.ok(Method::POST, &read, &alice.token, Some(partial.clone()))
        .await;
    let unread = t
        .ok(
            Method::GET,
            "/api/v1/notifications?unread=true",
            &alice.token,
            None,
        )
        .await;
    let items = unread["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert!(!items.iter().any(|n| n["messageId"] == json!(ids[0])));
    // The realtime event can reach an active reader before the inbox insert.
    let late = notify(
        &t.state,
        NewNotification {
            user_id: alice.id,
            actor_id: Some(bob.id),
            kind: "dm",
            conversation_id: Some(conversation),
            message_id: Some(ids[0]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(late.is_none());
    t.ok(Method::POST, &read, &alice.token, Some(json!({})))
        .await;
    t.ok(Method::POST, &read, &alice.token, Some(partial)).await;
    let unread = t
        .ok(
            Method::GET,
            "/api/v1/notifications?unread=true",
            &alice.token,
            None,
        )
        .await;
    let items = unread["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().any(|n| n["messageId"] == json!(ids[2])));
    assert!(items.iter().any(|n| n["id"] == json!(system.id)));
    let all = t
        .ok(Method::GET, "/api/v1/notifications", &alice.token, None)
        .await;
    assert_eq!(
        all["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["read"] == true)
            .count(),
        2
    );
}
