//! Channel messaging, threads, polls, attachments and search against real PostgreSQL.

mod common;

use axum::http::{header, Method, StatusCode};
use common::{uuid, TestApp, TestUser};
use kachd_server::perms::{SEND_MESSAGES, VIEW_CHANNEL};
use kachd_protocol::Permission;
use serde_json::{json, Value};
use uuid::Uuid;

async fn add_channel(t: &TestApp, community: Uuid, name: &str, kind: &str, nsfw: bool) -> Uuid {
    sqlx::query_scalar("INSERT INTO channels (community_id, name, kind, nsfw) VALUES ($1, $2, $3, $4) RETURNING id")
        .bind(community)
        .bind(name)
        .bind(kind)
        .bind(nsfw)
        .fetch_one(&t.state.db)
        .await
        .unwrap()
}

async fn everyone_role(t: &TestApp, community: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM community_roles WHERE community_id = $1 AND is_default")
        .bind(community)
        .fetch_one(&t.state.db)
        .await
        .unwrap()
}

async fn set_override(t: &TestApp, channel: Uuid, role: Uuid, allow: u64, deny: u64) {
    sqlx::query("INSERT INTO channel_permission_overrides (channel_id, role_id, allow_bits, deny_bits) VALUES ($1, $2, $3, $4)")
        .bind(channel)
        .bind(role)
        .bind(allow as i64)
        .bind(deny as i64)
        .execute(&t.state.db)
        .await
        .unwrap();
}

async fn sql(t: &TestApp, q: &str, community: Uuid, user: Uuid) {
    sqlx::query(q).bind(community).bind(user).execute(&t.state.db).await.unwrap();
}

async fn send(t: &TestApp, ch: Uuid, u: &TestUser, body: Value) -> (StatusCode, Value) {
    t.post(&format!("/api/v1/channels/{ch}/messages"), &u.token, body).await
}

async fn send_ok(t: &TestApp, ch: Uuid, u: &TestUser, content: &str) -> Value {
    let (s, v) = send(t, ch, u, json!({ "content": content })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["data"].clone()
}

struct World {
    t: TestApp,
    alice: TestUser,
    bob: TestUser,
    carol: TestUser,
    community: Uuid,
    general: Uuid,
}

/// alice owns a community with #general; bob is a member; carol is an outsider.
async fn world() -> World {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let (community, general) = t.community(&alice, "Main").await;
    t.join(&bob, community).await;
    World { t, alice, bob, carol, community, general }
}

#[tokio::test]
async fn messages_crud_pagination_idempotency_and_notifications() {
    let World { t, alice, bob, carol, general, .. } = world().await;
    let path = format!("/api/v1/channels/{general}/messages");
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(uuid(&send_ok(&t, general, &alice, &format!("message {i}")).await["id"]));
    }
    // Newest first, cursor pagination.
    let p1 = t.ok(Method::GET, &format!("{path}?limit=2"), &bob.token, None).await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    assert_eq!(p1["items"][0]["content"], "message 4");
    assert_eq!(p1["has_more"], true);
    let cursor = p1["next_cursor"].as_str().unwrap();
    let p2 = t.ok(Method::GET, &format!("{path}?limit=2&before={cursor}"), &bob.token, None).await;
    assert_eq!(p2["items"][0]["content"], "message 2");
    let p3 = t.ok(Method::GET, &format!("{path}?limit=2&before={}", p2["next_cursor"].as_str().unwrap()), &bob.token, None).await;
    assert_eq!(p3["items"].as_array().unwrap().len(), 1);
    assert_eq!(p3["has_more"], false);
    assert!(p3.get("next_cursor").is_none());
    let (s, v) = t.get(&format!("{path}?before={}", Uuid::new_v4()), &bob.token).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_cursor")));

    // Idempotent client nonce.
    let a = send(&t, general, &bob, json!({"content":"once","clientNonce":"n-1"})).await.1["data"].clone();
    let b = send(&t, general, &bob, json!({"content":"once again","clientNonce":"n-1"})).await.1["data"].clone();
    assert_eq!(a["id"], b["id"]);
    assert_eq!(b["content"], "once");
    let (s, v) = send(&t, general, &bob, json!({"content":"   "})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("empty_message")));
    let (s, _) = send(&t, general, &bob, json!({"content":"x".repeat(4001)})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Outsider refused.
    let (s, v) = t.get(&path, &carol.token).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("not_member")));
    let (s, _) = send(&t, general, &carol, json!({"content":"hi"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Edit: author only.
    let mid = ids[0];
    let e = t.ok(Method::PATCH, &format!("{path}/{mid}"), &alice.token, Some(json!({"content":"edited"}))).await;
    assert_eq!(e["content"], "edited");
    assert!(e["editedAt"].is_string());
    let (s, _) = t.patch(&format!("{path}/{mid}"), &bob.token, json!({"content":"hijack"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Delete: bob can't delete alice's; bob can delete his own; owner can delete anyone's.
    let (s, _) = t.delete(&format!("{path}/{mid}"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let bob_msg = uuid(&a["id"]);
    t.ok(Method::DELETE, &format!("{path}/{bob_msg}"), &bob.token, None).await;
    t.ok(Method::DELETE, &format!("{path}/{}", ids[1]), &alice.token, None).await;
    let page = t.ok(Method::GET, &path, &bob.token, None).await;
    let tomb = page["items"].as_array().unwrap().iter().find(|m| m["id"] == bob_msg.to_string()).unwrap().clone();
    assert_eq!(tomb["content"], "");
    assert!(tomb["deletedAt"].is_string());
    let (s, _) = t.patch(&format!("{path}/{bob_msg}"), &bob.token, json!({"content":"revive"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Reply + mention notifications.
    let reply = send(&t, general, &bob, json!({"content":"replying, cc @carol and @alice","replyToId": ids[2]})).await.1["data"].clone();
    assert_eq!(reply["replyToId"], ids[2].to_string());
    let notes = t.ok(Method::GET, "/api/v1/notifications", &alice.token, None).await;
    let kinds: Vec<&str> = notes["items"].as_array().unwrap().iter().map(|n| n["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["reply"], "one notification: the reply already covers alice's mention");
    // Carol isn't a member → no mention notification.
    let carol_notes = t.ok(Method::GET, "/api/v1/notifications", &carol.token, None).await;
    assert!(carol_notes["items"].as_array().unwrap().is_empty());
    let (s, _) = send(&t, general, &bob, json!({"content":"bad reply","replyToId": Uuid::new_v4()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn channel_permissions_timeouts_slowmode_and_automod() {
    let World { t, alice, bob, community, general, .. } = world().await;

    // Private channel hidden from @everyone, visible to owner.
    let private = add_channel(&t, community, "staff", "text", false).await;
    let everyone = everyone_role(&t, community).await;
    set_override(&t, private, everyone, 0, VIEW_CHANNEL).await;
    let (s, _) = t.get(&format!("/api/v1/channels/{private}/messages"), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    send_ok(&t, private, &alice, "owners bypass overrides").await;

    // Read-only announcement channel (deny SEND to @everyone).
    let news = add_channel(&t, community, "news", "announcement", false).await;
    set_override(&t, news, everyone, 0, SEND_MESSAGES).await;
    t.ok(Method::GET, &format!("/api/v1/channels/{news}/messages"), &bob.token, None).await;
    assert_eq!(send(&t, news, &bob, json!({"content":"hi"})).await.0, StatusCode::FORBIDDEN);

    // Viewers read but cannot send.
    sql(&t, "UPDATE community_members SET role = 'viewer' WHERE community_id = $1 AND user_id = $2", community, bob.id).await;
    t.ok(Method::GET, &format!("/api/v1/channels/{general}/messages"), &bob.token, None).await;
    assert_eq!(send(&t, general, &bob, json!({"content":"hi"})).await.0, StatusCode::FORBIDDEN);
    sql(&t, "UPDATE community_members SET role = 'member' WHERE community_id = $1 AND user_id = $2", community, bob.id).await;

    // Timed-out members cannot send.
    sql(&t, "UPDATE community_members SET timed_out_until = now() + interval '1 hour' WHERE community_id = $1 AND user_id = $2", community, bob.id).await;
    let (s, v) = send(&t, general, &bob, json!({"content":"hi"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("timed_out")));
    sql(&t, "UPDATE community_members SET timed_out_until = NULL WHERE community_id = $1 AND user_id = $2", community, bob.id).await;

    // Slowmode: members wait, the owner bypasses.
    sqlx::query("UPDATE channels SET slowmode_seconds = 60 WHERE id = $1").bind(general).execute(&t.state.db).await.unwrap();
    send_ok(&t, general, &bob, "first").await;
    let (s, v) = send(&t, general, &bob, json!({"content":"second"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::TOO_MANY_REQUESTS, json!("rate_limited")));
    send_ok(&t, general, &alice, "owner 1").await;
    send_ok(&t, general, &alice, "owner 2").await;
    sqlx::query("UPDATE channels SET slowmode_seconds = 0 WHERE id = $1").bind(general).execute(&t.state.db).await.unwrap();

    // AutoMod: block, flag and timeout rules on send and edit.
    for (name, pattern, action) in [("slurs", "badword|worse phrase", "block"), ("links", "spam*", "flag"), ("scam", "free money", "timeout")] {
        sqlx::query("INSERT INTO automod_rules (community_id, name, pattern, action, created_by) VALUES ($1, $2, $3, $4, $5)")
            .bind(community)
            .bind(name)
            .bind(pattern)
            .bind(action)
            .bind(alice.id)
            .execute(&t.state.db)
            .await
            .unwrap();
    }
    let (s, v) = send(&t, general, &bob, json!({"content":"you BadWord"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("automod_blocked")));
    let flagged = send_ok(&t, general, &bob, "look at this spammy link").await;
    let is_flagged: bool = sqlx::query_scalar("SELECT flagged FROM messages WHERE id = $1")
        .bind(uuid(&flagged["id"]))
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert!(is_flagged);
    let clean = send_ok(&t, general, &bob, "clean").await;
    let (s, v) = t
        .patch(&format!("/api/v1/channels/{general}/messages/{}", clean["id"].as_str().unwrap()), &bob.token, json!({"content":"badword now"}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("automod_blocked")));
    let (s, _) = send(&t, general, &bob, json!({"content":"get free money"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = send(&t, general, &bob, json!({"content":"innocent"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("timed_out")), "timeout rule timed bob out");
}

#[tokio::test]
async fn pins_reactions_and_read_markers() {
    let World { t, alice, bob, general, .. } = world().await;
    let base = format!("/api/v1/channels/{general}/messages");
    let m = send_ok(&t, general, &alice, "pin me").await;
    let mid = m["id"].as_str().unwrap().to_string();
    send_ok(&t, general, &alice, "other").await;

    let (s, _) = t.post(&format!("{base}/{mid}/pin"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let p = t.ok(Method::POST, &format!("{base}/{mid}/pin"), &alice.token, Some(json!({}))).await;
    assert_eq!(p["pinned"], true);
    let pins = t.ok(Method::GET, &format!("{base}?pinned=true"), &bob.token, None).await;
    assert_eq!(pins["items"].as_array().unwrap().len(), 1);
    let p = t.ok(Method::DELETE, &format!("{base}/{mid}/pin"), &alice.token, None).await;
    assert_eq!(p["pinned"], false);
    let pins = t.ok(Method::GET, &format!("{base}?pinned=true"), &bob.token, None).await;
    assert!(pins["items"].as_array().unwrap().is_empty());

    // Reactions toggle.
    let r = t.ok(Method::POST, &format!("{base}/{mid}/reactions"), &bob.token, Some(json!({"emoji":"👍"}))).await;
    assert_eq!((r["count"].clone(), r["reactedByMe"].clone()), (json!(1), json!(true)));
    let r = t.ok(Method::POST, &format!("{base}/{mid}/reactions"), &alice.token, Some(json!({"emoji":"👍"}))).await;
    assert_eq!(r["count"], 2);
    let msg = t.ok(Method::GET, &base, &bob.token, None).await["items"][1].clone();
    assert_eq!(msg["reactions"][0], json!({"emoji":"👍","count":2,"reactedByMe":true}));
    let r = t.ok(Method::POST, &format!("{base}/{mid}/reactions"), &bob.token, Some(json!({"emoji":"👍"}))).await;
    assert_eq!((r["count"].clone(), r["reactedByMe"].clone()), (json!(1), json!(false)));
    let r = t.ok(Method::DELETE, &format!("{base}/{mid}/reactions?emoji=%F0%9F%91%8D"), &alice.token, None).await;
    assert_eq!(r["count"], 0);
    t.ok(Method::POST, &format!("{base}/{mid}/reactions"), &bob.token, Some(json!({"emoji":"🔥"}))).await;
    let r = t.ok(Method::DELETE, &format!("{base}/{mid}/reactions"), &bob.token, Some(json!({"emoji":"🔥"}))).await;
    assert_eq!(r["count"], 0);
    let (s, _) = t.post(&format!("{base}/{mid}/reactions"), &bob.token, json!({"emoji":"a b"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.delete(&format!("{base}/{mid}/reactions"), &bob.token).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Read markers drive unread counts.
    let unread = |t: &TestApp, user: Uuid| {
        let db = t.state.db.clone();
        async move { kachd_server::domain::community::channel_unread_counts(&db, user, &[general]).await.unwrap()[&general] }
    };
    assert_eq!(unread(&t, bob.id).await, 2);
    let r = t.ok(Method::POST, &format!("/api/v1/channels/{general}/read"), &bob.token, Some(json!({"lastReadMessageId": mid}))).await;
    assert_eq!(r["lastReadMessageId"], mid);
    assert_eq!(unread(&t, bob.id).await, 1);
    t.ok(Method::POST, &format!("/api/v1/channels/{general}/read"), &bob.token, None).await;
    assert_eq!(unread(&t, bob.id).await, 0);
    let (s, _) = t.post(&format!("/api/v1/channels/{general}/read"), &bob.token, json!({"lastReadMessageId": Uuid::new_v4()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn threads_lifecycle() {
    let World { t, alice, bob, carol, general, .. } = world().await;
    let root = send_ok(&t, general, &alice, "root message").await;
    let th = t
        .ok(
            Method::POST,
            &format!("/api/v1/channels/{general}/threads"),
            &bob.token,
            Some(json!({"title":"Discussion","rootMessageId": root["id"], "initialContent":"first in thread"})),
        )
        .await;
    assert_eq!(th["messageCount"], 1);
    assert_eq!(th["rootMessageId"], root["id"]);
    let tid = th["id"].as_str().unwrap().to_string();
    let (s, v) = t.post(&format!("/api/v1/channels/{general}/threads"), &bob.token, json!({"title":"Dup","rootMessageId": root["id"]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("thread_exists")));
    let (s, _) = t.post(&format!("/api/v1/channels/{general}/threads"), &bob.token, json!({"title":""})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/channels/{general}/threads"), &bob.token, json!({"title":"x","rootMessageId": Uuid::new_v4()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let m = t.ok(Method::POST, &format!("/api/v1/threads/{tid}/messages"), &alice.token, Some(json!({"content":"reply in thread"}))).await;
    assert_eq!(m["threadId"], tid);
    let page = t.ok(Method::GET, &format!("/api/v1/threads/{tid}/messages"), &bob.token, None).await;
    let contents: Vec<&str> = page["items"].as_array().unwrap().iter().map(|m| m["content"].as_str().unwrap()).collect();
    assert_eq!(contents, vec!["reply in thread", "first in thread"]);
    // Thread replies are not part of the channel timeline.
    let channel = t.ok(Method::GET, &format!("/api/v1/channels/{general}/messages"), &bob.token, None).await;
    assert_eq!(channel["items"].as_array().unwrap().len(), 1);
    let list = t.ok(Method::GET, &format!("/api/v1/channels/{general}/threads"), &bob.token, None).await;
    assert_eq!(list[0]["messageCount"], 2);
    let (s, _) = t.get(&format!("/api/v1/threads/{tid}/messages"), &carol.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    sqlx::query("UPDATE threads SET archived = TRUE WHERE id = $1").bind(uuid(&json!(tid))).execute(&t.state.db).await.unwrap();
    let (s, v) = t.post(&format!("/api/v1/threads/{tid}/messages"), &alice.token, json!({"content":"late"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("thread_archived")));
    let (s, _) = t.get(&format!("/api/v1/threads/{}/messages", Uuid::new_v4()), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn polls_create_vote_clear_and_close() {
    let World { t, alice, bob, general, .. } = world().await;
    let path = format!("/api/v1/channels/{general}/polls");
    let (s, _) = t.post(&path, &alice.token, json!({"question":"Q?","options":["only one"]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&path, &alice.token, json!({"question":"Q?","options":["a",""]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let poll = t.ok(Method::POST, &path, &alice.token, Some(json!({"question":"Lunch?","options":["Pizza","Sushi","Tacos"]}))).await;
    let pid = poll["id"].as_str().unwrap().to_string();
    assert_eq!(poll["options"].as_array().unwrap().len(), 3);
    assert_eq!(poll["allowMultiple"], false);
    // The poll is attached to a channel message.
    let msgs = t.ok(Method::GET, &format!("/api/v1/channels/{general}/messages"), &bob.token, None).await;
    assert_eq!(msgs["items"][0]["content"], "Lunch?");
    assert_eq!(msgs["items"][0]["poll"]["id"], pid);

    let opt = |i: usize| poll["options"][i]["id"].clone();
    let (s, v) = t.post(&format!("{path}/{pid}/vote"), &bob.token, json!({"optionIds":[opt(0), opt(1)]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("single_choice")));
    let v = t.ok(Method::POST, &format!("{path}/{pid}/vote"), &bob.token, Some(json!({"optionIds":[opt(0)]}))).await;
    assert_eq!((v["totalVotes"].clone(), v["options"][0]["votes"].clone(), v["options"][0]["votedByMe"].clone()), (json!(1), json!(1), json!(true)));
    let v = t.ok(Method::POST, &format!("{path}/{pid}/vote"), &bob.token, Some(json!({"optionIds":[opt(2)]}))).await;
    assert_eq!((v["options"][0]["votes"].clone(), v["options"][2]["votes"].clone(), v["totalVotes"].clone()), (json!(0), json!(1), json!(1)));
    t.ok(Method::POST, &format!("{path}/{pid}/vote"), &alice.token, Some(json!({"optionIds":[opt(2)]}))).await;
    let v = t.ok(Method::DELETE, &format!("{path}/{pid}/vote"), &bob.token, None).await;
    assert_eq!((v["totalVotes"].clone(), v["options"][2]["votedByMe"].clone()), (json!(1), json!(false)));
    let (s, _) = t.post(&format!("{path}/{pid}/vote"), &bob.token, json!({"optionIds":[Uuid::new_v4()]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let multi = t.ok(Method::POST, &path, &alice.token, Some(json!({"question":"Pick","options":["x","y"],"allowMultiple":true,"expiresInSeconds":3600}))).await;
    let mid = multi["id"].as_str().unwrap();
    let v = t
        .ok(Method::POST, &format!("{path}/{mid}/vote"), &bob.token, Some(json!({"optionIds":[multi["options"][0]["id"], multi["options"][1]["id"]]})))
        .await;
    assert_eq!(v["totalVotes"], 1, "total counts distinct voters");
    let list = t.ok(Method::GET, &path, &bob.token, None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);

    sqlx::query("UPDATE polls SET expires_at = now() - interval '1 second' WHERE id = $1").bind(uuid(&json!(pid))).execute(&t.state.db).await.unwrap();
    let (s, v) = t.post(&format!("{path}/{pid}/vote"), &bob.token, json!({"optionIds":[opt(0)]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("poll_closed")));
    let list = t.ok(Method::GET, &path, &bob.token, None).await;
    assert!(list.as_array().unwrap().iter().any(|p| p["id"] == pid.as_str() && p["closed"] == true));
}

#[tokio::test]
async fn attachments_presign_upload_confirm_attach_download() {
    let World { t, alice, bob, carol, community, general } = world().await;
    let bytes = b"%PDF-1.4 fake pdf bytes for kachd".to_vec();
    let sha = kachd_server::util::sha256_hex(&bytes);
    let pre = t
        .ok(
            Method::POST,
            "/api/v1/attachments/presign",
            &alice.token,
            Some(json!({"filename":"../report.pdf","contentType":"application/pdf","sizeBytes": bytes.len(),"channelId": general,"sha256Hex": sha})),
        )
        .await;
    assert_eq!(pre["uploadMethod"], "PUT");
    let aid = pre["attachmentId"].as_str().unwrap().to_string();

    // Not uploaded yet: confirm conflicts, download hidden, attaching refused.
    let (s, v) = t.post("/api/v1/attachments/confirm", &alice.token, json!({"attachmentId": aid})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("not_uploaded")));
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &alice.token).await.0, StatusCode::NOT_FOUND);
    let (s, v) = send(&t, general, &alice, json!({"content":"early","attachmentIds":[aid]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_attachment")));

    let (s, v) = t.put_bytes(pre["uploadUrl"].as_str().unwrap(), bytes.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = t.post("/api/v1/attachments/confirm", &bob.token, json!({"attachmentId": aid})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only the uploader confirms");
    let r = t.ok(Method::POST, "/api/v1/attachments/confirm", &alice.token, Some(json!({"attachmentId": aid}))).await;
    assert_eq!(r["filename"], "report.pdf");
    assert!(r["downloadUrl"].as_str().unwrap().ends_with(&format!("/api/v1/attachments/{aid}")));
    // Unattached files are private to the uploader.
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &bob.token).await.0, StatusCode::NOT_FOUND);
    let (s, _) = send(&t, general, &bob, json!({"content":"steal","attachmentIds":[aid]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only the uploader can attach");

    let msg = send(&t, general, &alice, json!({"content":"see attached","attachmentIds":[aid]})).await.1["data"].clone();
    assert_eq!(msg["attachments"][0]["id"], aid);
    assert_eq!(msg["attachments"][0]["sizeBytes"], bytes.len());
    let (s, _) = send(&t, general, &alice, json!({"content":"reuse","attachmentIds":[aid]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "already attached");

    let (s, h, body) = t.get_bytes(&format!("/api/v1/attachments/{aid}"), &bob.token).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(kachd_server::util::sha256_hex(&body), sha);
    assert_eq!(h[header::CONTENT_TYPE], "application/pdf");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().contains("report.pdf"));
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &carol.token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{}", Uuid::new_v4()), &bob.token).await.0, StatusCode::NOT_FOUND);

    // Deny DOWNLOAD_FILES to @everyone → members get 403, the owner still downloads.
    let everyone = everyone_role(&t, community).await;
    set_override(&t, general, everyone, 0, Permission::DOWNLOAD_FILES).await;
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &bob.token).await.0, StatusCode::FORBIDDEN);
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &alice.token).await.0, StatusCode::OK);

    // Deleted message hides its attachment.
    t.ok(Method::DELETE, &format!("/api/v1/channels/{general}/messages/{}", msg["id"].as_str().unwrap()), &alice.token, None).await;
    sqlx::query("DELETE FROM channel_permission_overrides WHERE channel_id = $1").bind(general).execute(&t.state.db).await.unwrap();
    assert_eq!(t.get_bytes(&format!("/api/v1/attachments/{aid}"), &bob.token).await.0, StatusCode::NOT_FOUND);

    // Dangerous types download as octet-stream attachments.
    let html = b"<script>alert(1)</script>".to_vec();
    let pre = t
        .ok(Method::POST, "/api/v1/attachments/presign", &bob.token, Some(json!({"filename":"x.html","contentType":"text/html","sizeBytes": html.len()})))
        .await;
    t.put_bytes(pre["uploadUrl"].as_str().unwrap(), html).await;
    let id = pre["attachmentId"].as_str().unwrap();
    t.ok(Method::POST, "/api/v1/attachments/confirm", &bob.token, Some(json!({"attachmentId": id}))).await;
    let (_, h, _) = t.get_bytes(&format!("/api/v1/attachments/{id}"), &bob.token).await;
    assert_eq!(h[header::CONTENT_TYPE], "application/octet-stream");
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().starts_with("attachment"));

    // Validation + permission refusals on presign.
    let (s, _) = t.post("/api/v1/attachments/presign", &carol.token, json!({"filename":"a","contentType":"text/plain","sizeBytes":1,"channelId": general})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post("/api/v1/attachments/presign", &bob.token, json!({"filename":"a","contentType":"text/plain","sizeBytes": i64::MAX})).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let (s, _) = t.post("/api/v1/attachments/presign", &bob.token, json!({"filename":"a","contentType":"text/plain","sizeBytes":1,"sha256Hex":"zz"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE community_members SET role = 'viewer' WHERE community_id = $1 AND user_id = $2").bind(community).bind(bob.id).execute(&t.state.db).await.unwrap();
    let (s, _) = t.post("/api/v1/attachments/presign", &bob.token, json!({"filename":"a","contentType":"text/plain","sizeBytes":1,"channelId": general})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "viewers cannot upload");
}

#[tokio::test]
async fn search_respects_permissions_nsfw_blocks_and_communities() {
    let World { t, alice, bob, carol, community, general } = world().await;
    let nsfw = add_channel(&t, community, "after-dark", "text", true).await;
    let hidden = add_channel(&t, community, "secret-room", "text", false).await;
    set_override(&t, hidden, everyone_role(&t, community).await, 0, VIEW_CHANNEL).await;
    let (other_c, other_general) = t.community(&carol, "Elsewhere").await;
    let _ = other_c;
    send_ok(&t, general, &alice, "the needle is here").await;
    send_ok(&t, general, &bob, "bob's NEEDLE too").await;
    send_ok(&t, nsfw, &alice, "nsfw needle").await;
    send_ok(&t, hidden, &alice, "secret needle").await;
    send_ok(&t, other_general, &carol, "foreign needle").await;
    let deleted = send_ok(&t, general, &alice, "deleted needle").await;
    t.ok(Method::DELETE, &format!("/api/v1/channels/{general}/messages/{}", deleted["id"].as_str().unwrap()), &alice.token, None).await;
    send_ok(&t, general, &alice, "100% literal_match").await;

    let r = t.ok(Method::GET, "/api/v1/search?q=needle", &bob.token, None).await;
    let found: Vec<&str> = r["messages"].as_array().unwrap().iter().map(|m| m["content"].as_str().unwrap()).collect();
    assert_eq!(found, vec!["bob's NEEDLE too", "the needle is here"]);

    // Blocking alice hides her messages from bob's results (and vice versa).
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(bob.id).bind(alice.id).execute(&t.state.db).await.unwrap();
    let r = t.ok(Method::GET, "/api/v1/search?q=needle", &bob.token, None).await;
    assert_eq!(r["messages"].as_array().unwrap().len(), 1);
    let r = t.ok(Method::GET, "/api/v1/search?q=needle", &alice.token, None).await;
    let found: Vec<&str> = r["messages"].as_array().unwrap().iter().map(|m| m["content"].as_str().unwrap()).collect();
    assert_eq!(found, vec!["secret needle", "the needle is here"], "owner sees hidden channel, never NSFW, not blocked bob");

    // LIKE metacharacters are literal.
    let r = t.ok(Method::GET, "/api/v1/search?q=100%25%20literal_", &alice.token, None).await;
    assert_eq!(r["messages"].as_array().unwrap().len(), 1);
    let r = t.ok(Method::GET, "/api/v1/search?q=%25_", &alice.token, None).await;
    assert!(r["messages"].as_array().unwrap().is_empty(), "unescaped '%_' would match everything");

    // Channel search + filters + pagination.
    let r = t.ok(Method::GET, &format!("/api/v1/search?q=secret&communityId={community}"), &bob.token, None).await;
    assert!(r["channels"].as_array().unwrap().is_empty(), "hidden channel names never leak");
    let r = t.ok(Method::GET, "/api/v1/search?q=gener", &carol.token, None).await;
    assert_eq!(r["channels"].as_array().unwrap().len(), 1);
    assert_eq!(r["channels"][0]["id"], other_general.to_string());
    let r = t.ok(Method::GET, &format!("/api/v1/search?q=needle&channelId={nsfw}"), &alice.token, None).await;
    assert!(r["messages"].as_array().unwrap().is_empty());
    let r = t.ok(Method::GET, "/api/v1/search?q=needle&limit=1", &alice.token, None).await;
    let cursor = r["nextCursor"].as_str().unwrap();
    let r2 = t.ok(Method::GET, &format!("/api/v1/search?q=needle&limit=1&cursor={cursor}"), &alice.token, None).await;
    assert_eq!(r2["messages"][0]["content"], "the needle is here");
    let (s, _) = t.get("/api/v1/search?q=a", &bob.token).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
