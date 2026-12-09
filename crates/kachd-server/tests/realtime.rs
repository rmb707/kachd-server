//! Real WebSocket tests over TCP with two tokio-tungstenite clients.

mod common;

use std::time::Duration;

use common::{TestApp, TestUser};
use futures_util::{SinkExt, StreamExt};
use kachd_server::domain::messages::{post_channel_message, PostMessage};
use serde_json::{json, Value};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_query(addr: std::net::SocketAddr, user: &TestUser) -> Ws {
    let (ws, _) = connect_async(format!("ws://{addr}/api/v1/ws?token={}", user.token)).await.expect("ws connect");
    ws
}

async fn connect_header(addr: std::net::SocketAddr, user: &TestUser) -> Ws {
    let mut req = format!("ws://{addr}/api/v1/ws").into_client_request().unwrap();
    req.headers_mut().insert("Authorization", format!("Bearer {}", user.token).parse().unwrap());
    let (ws, _) = connect_async(req).await.expect("ws connect with header");
    ws
}

/// Next JSON event whose `type` matches, skipping others (presence etc.).
async fn next_event(ws: &mut Ws, ty: &str) -> Value {
    next_matching(ws, ty, |_| true).await
}

/// Next event of type `ty` satisfying `pred`.
async fn next_matching(ws: &mut Ws, ty: &str, pred: impl Fn(&Value) -> bool) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let msg = tokio::time::timeout_at(deadline, ws.next()).await.unwrap_or_else(|_| panic!("timed out waiting for {ty}"));
        match msg {
            Some(Ok(Message::Text(t))) => {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == ty && pred(&v) {
                    return v;
                }
            }
            Some(Ok(Message::Close(f))) => panic!("socket closed while waiting for {ty}: {f:?}"),
            Some(Ok(_)) => {}
            other => panic!("socket ended while waiting for {ty}: {other:?}"),
        }
    }
}

/// Asserts no event of type `ty` arrives within `ms`.
async fn assert_silent(ws: &mut Ws, ty: &str, ms: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    while let Ok(Some(Ok(msg))) = tokio::time::timeout_at(deadline, ws.next()).await {
        if let Message::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            assert_ne!(v["type"], ty, "unexpected {ty}: {v}");
        }
    }
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

#[tokio::test]
async fn two_clients_receive_broadcasts_and_typing() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let mallory = t.register("mallory").await;
    let (community, general) = t.community(&alice, "Realtime").await;
    t.join(&bob, community).await;
    let addr = t.serve().await;

    let mut a = connect_header(addr, &alice).await;
    let mut b = connect_query(addr, &bob).await;
    let mut m = connect_query(addr, &mallory).await;
    let ready = next_event(&mut a, "ready").await;
    assert_eq!(ready["user_id"], alice.id.to_string());
    next_event(&mut b, "ready").await;
    next_event(&mut m, "ready").await;

    let sub = json!({"type":"subscribe","channel_ids":[general],"conversation_ids":[],"community_ids":[community]});
    send(&mut a, sub.clone()).await;
    send(&mut b, sub.clone()).await;
    // Non-member subscription is denied and gets nothing.
    send(&mut m, sub).await;
    let err = next_event(&mut m, "error").await;
    assert_eq!(err["code"], "subscribe_denied");

    // Ping/pong round trip also proves subscriptions were processed (frames are handled in order).
    send(&mut a, json!({"type":"ping","ts":42})).await;
    assert_eq!(next_event(&mut a, "pong").await["ts"], 42);
    send(&mut b, json!({"type":"ping","ts":43})).await;
    assert_eq!(next_event(&mut b, "pong").await["ts"], 43);

    // Typing from Alice reaches Bob, not Alice herself.
    send(&mut a, json!({"type":"typing","channel_id":general,"conversation_id":null})).await;
    let typing = next_event(&mut b, "typing_started").await;
    assert_eq!(typing["username"], "alice");
    assert_eq!(typing["channel_id"], general.to_string());

    // A channel message fans out to both subscribers.
    let channel = kachd_server::perms::load_channel(&t.state.db, general).await.unwrap();
    let posted = post_channel_message(
        &t.state,
        &channel,
        PostMessage { author_id: bob.id, content: "hello realtime @alice".into(), ..Default::default() },
    )
    .await
    .unwrap();
    for ws in [&mut a, &mut b] {
        let ev = next_event(ws, "message_created").await;
        assert_eq!(ev["message"]["id"], posted.id.to_string());
        assert_eq!(ev["message"]["content"], "hello realtime @alice");
        assert_eq!(ev["message"]["authorUsername"], "bob");
    }
    // The @mention produced a live notification for Alice only.
    let n = next_event(&mut a, "notification_created").await;
    assert_eq!(n["notification"]["kind"], "mention");
    let unread = next_event(&mut a, "unread_updated").await;
    assert_eq!(unread["unread_notifications"], 1);
    assert_silent(&mut m, "message_created", 300).await;
    assert_silent(&mut a, "typing_started", 100).await;

    // Kicking Bob revokes his channel subscription server-side.
    kachd_server::domain::community::remove_member(&t.state, community, bob.id).await.unwrap();
    post_channel_message(&t.state, &channel, PostMessage { author_id: alice.id, content: "after kick".into(), ..Default::default() })
        .await
        .unwrap();
    next_event(&mut a, "message_created").await;
    assert_silent(&mut b, "message_created", 300).await;
}

#[tokio::test]
async fn presence_dm_typing_and_session_revocation() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let conv = t.direct(&alice, &bob).await;
    sqlx::query("INSERT INTO friendships (requester_id, addressee_id, status, accepted_at) VALUES ($1, $2, 'accepted', now())")
        .bind(alice.id)
        .bind(bob.id)
        .execute(&t.state.db)
        .await
        .unwrap();
    let addr = t.serve().await;
    let mut a = connect_query(addr, &alice).await;
    next_event(&mut a, "ready").await;
    let mut b = connect_query(addr, &bob).await;
    next_event(&mut b, "ready").await;
    // Bob coming online is visible to his friend Alice.
    let bob_id = bob.id.to_string();
    let p = next_matching(&mut a, "presence_updated", |v| v["user_id"] == bob_id.as_str()).await;
    assert_eq!(p["status"], "online");

    send(&mut b, json!({"type":"presence","status":"dnd","custom_status":"focusing"})).await;
    let p = next_matching(&mut a, "presence_updated", |v| v["user_id"] == bob_id.as_str() && v["status"] == "dnd").await;
    assert_eq!(p["custom_status"], "focusing");

    send(&mut a, json!({"type":"typing","channel_id":null,"conversation_id":conv})).await;
    let ty = next_event(&mut b, "typing_started").await;
    assert_eq!(ty["conversation_id"], conv.to_string());

    send(&mut a, json!({"type":"bogus"})).await;
    assert_eq!(next_event(&mut a, "error").await["code"], "invalid_frame");

    // Revoking Bob's session closes his socket.
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1").bind(bob.session_id).execute(&t.state.db).await.unwrap();
    t.state.hub.disconnect_session(bob.session_id);
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match b.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(closed);
    // And Alice sees Bob go offline.
    next_matching(&mut a, "presence_updated", |v| v["user_id"] == bob_id.as_str() && v["status"] == "offline").await;

    // Revoked / missing tokens cannot connect.
    assert!(connect_async(format!("ws://{addr}/api/v1/ws?token={}", bob.token)).await.is_err());
    assert!(connect_async(format!("ws://{addr}/api/v1/ws")).await.is_err());
}
