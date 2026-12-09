//! Friends, blocks, 1:1 DMs, group DMs and DM calls against real PostgreSQL.

mod common;

use axum::http::{Method, StatusCode};
use common::{uuid, TestApp, TestUser};
use serde_json::{json, Value};
use uuid::Uuid;

async fn notifications_of_kind(t: &TestApp, user: &TestUser, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM notifications WHERE user_id = $1 AND kind = $2")
        .bind(user.id)
        .bind(kind)
        .fetch_one(&t.state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn friend_requests_and_blocks() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;

    let r = t.ok(Method::POST, "/api/v1/friends/requests", &alice.token, Some(json!({"username":"Bob"}))).await;
    assert_eq!((r["direction"].clone(), r["status"].clone()), (json!("outgoing"), json!("pending")));
    assert_eq!(r["peerUsername"], "bob");
    let req_id = r["id"].as_str().unwrap().to_string();
    // Re-sending is idempotent.
    let again = t.ok(Method::POST, "/api/v1/friends/requests", &alice.token, Some(json!({"userId":bob.id}))).await;
    assert_eq!(again["id"], req_id.as_str());
    assert_eq!(notifications_of_kind(&t, &bob, "friend_request").await, 1);

    let f = t.ok(Method::GET, "/api/v1/friends", &bob.token, None).await;
    assert_eq!(f["requests"][0]["direction"], "incoming");
    assert_eq!(f["friends"].as_array().unwrap().len(), 0);

    // Only the recipient can accept; self-requests and unknown users are refused.
    let (s, _) = t.post(&format!("/api/v1/friends/requests/{req_id}/accept"), &alice.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/friends/requests/{req_id}/accept"), &carol.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.post("/api/v1/friends/requests", &alice.token, json!({"username":"alice"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post("/api/v1/friends/requests", &alice.token, json!({"username":"nobody"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.post("/api/v1/friends/requests", &alice.token, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let acc = t.ok(Method::POST, &format!("/api/v1/friends/requests/{req_id}/accept"), &bob.token, Some(json!({}))).await;
    assert_eq!(acc["status"], "accepted");
    assert_eq!(notifications_of_kind(&t, &alice, "friend_request").await, 1, "acceptance notifies requester");
    let f = t.ok(Method::GET, "/api/v1/friends", &alice.token, None).await;
    assert_eq!(f["friends"][0]["username"], "bob");
    assert_eq!(f["requests"].as_array().unwrap().len(), 0);
    let (s, v) = t.post("/api/v1/friends/requests", &bob.token, json!({"username":"alice"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("already_friends")));

    // Crossing requests auto-accept.
    t.ok(Method::POST, "/api/v1/friends/requests", &carol.token, Some(json!({"username":"alice"}))).await;
    let crossed = t.ok(Method::POST, "/api/v1/friends/requests", &alice.token, Some(json!({"username":"carol"}))).await;
    assert_eq!(crossed["status"], "accepted");
    let f = t.ok(Method::GET, "/api/v1/friends", &alice.token, None).await;
    assert_eq!(f["friends"].as_array().unwrap().len(), 2);

    // Unfriend.
    t.ok(Method::DELETE, &format!("/api/v1/friends/{}", carol.id), &alice.token, None).await;
    let (s, _) = t.delete(&format!("/api/v1/friends/{}", carol.id), &alice.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Blocking removes the friendship and refuses requests both ways.
    t.ok(Method::POST, &format!("/api/v1/blocks/{}", alice.id), &bob.token, Some(json!({}))).await;
    let blocks = t.ok(Method::GET, "/api/v1/blocks", &bob.token, None).await;
    assert_eq!(blocks[0]["username"], "alice");
    let f = t.ok(Method::GET, "/api/v1/friends", &alice.token, None).await;
    assert_eq!(f["friends"].as_array().unwrap().len(), 0);
    let (s, v) = t.post("/api/v1/friends/requests", &alice.token, json!({"username":"bob"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
    let (s, v) = t.post("/api/v1/friends/requests", &bob.token, json!({"username":"alice"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
    let (s, _) = t.post(&format!("/api/v1/blocks/{}", bob.id), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/blocks/{}", Uuid::new_v4()), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    t.ok(Method::DELETE, &format!("/api/v1/blocks/{}", alice.id), &bob.token, None).await;
    let (s, _) = t.delete(&format!("/api/v1/blocks/{}", alice.id), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    t.ok(Method::POST, "/api/v1/friends/requests", &alice.token, Some(json!({"username":"bob"}))).await;
}

async fn send_dm(t: &TestApp, user: &TestUser, conv: &str, body: Value) -> (StatusCode, Value) {
    t.post(&format!("/api/v1/conversations/{conv}/messages"), &user.token, body).await
}

#[tokio::test]
async fn direct_messages_seq_idempotency_reads_and_blocks() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let eve = t.register("eve").await;

    let conv = t.ok(Method::POST, "/api/v1/conversations", &alice.token, Some(json!({"peerUserId":bob.id}))).await;
    assert_eq!((conv["kind"].clone(), conv["encryptionMode"].clone()), (json!("direct"), json!("pending-setup")));
    let cid = conv["id"].as_str().unwrap().to_string();
    let same = t.ok(Method::POST, "/api/v1/conversations", &bob.token, Some(json!({"peerUserId":alice.id}))).await;
    assert_eq!(same["id"], cid.as_str(), "1:1 conversations are unique per pair");
    assert_eq!(conv["participants"].as_array().unwrap().len(), 2);
    let (s, _) = t.post("/api/v1/conversations", &alice.token, json!({"peerUserId":alice.id})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Monotonic seq + idempotent client nonce.
    let mut ids = Vec::new();
    for (i, text) in ["one", "two", "three"].iter().enumerate() {
        let (s, v) = send_dm(&t, &alice, &cid, json!({"content":text,"clientNonce":format!("n{i}")})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["data"]["seq"], (i + 1) as i64);
        ids.push(v["data"]["id"].as_str().unwrap().to_string());
    }
    let (_, dup) = send_dm(&t, &alice, &cid, json!({"content":"ignored","clientNonce":"n1"})).await;
    assert_eq!(dup["data"]["id"], ids[1].as_str());
    assert_eq!(dup["data"]["seq"], 2);
    let (s, _) = send_dm(&t, &alice, &cid, json!({"content":"   "})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send_dm(&t, &alice, &cid, json!({"content":"bad reply","replyToId":Uuid::new_v4()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = send_dm(&t, &bob, &cid, json!({"content":"reply","replyToId":ids[0]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["seq"], 4);
    assert_eq!(notifications_of_kind(&t, &bob, "dm").await, 3);

    // Newest first with cursor pagination.
    let page = t.ok(Method::GET, &format!("/api/v1/conversations/{cid}/messages?limit=2"), &bob.token, None).await;
    let items = page["items"].as_array().unwrap();
    assert_eq!((items[0]["seq"].clone(), items[1]["seq"].clone()), (json!(4), json!(3)));
    assert_eq!(page["has_more"], true);
    let next = page["next_cursor"].as_str().unwrap();
    let page2 = t.ok(Method::GET, &format!("/api/v1/conversations/{cid}/messages?limit=2&before={next}"), &bob.token, None).await;
    let seqs: Vec<i64> = page2["items"].as_array().unwrap().iter().map(|m| m["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, vec![2, 1]);
    assert_eq!(page2["has_more"], false);

    // Non-participants see nothing.
    let (s, _) = t.get(&format!("/api/v1/conversations/{cid}/messages"), &eve.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = send_dm(&t, &eve, &cid, json!({"content":"hi"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Unread counts flow through bootstrap and conversation summaries.
    let boot = t.ok(Method::GET, "/api/v1/bootstrap", &bob.token, None).await;
    assert_eq!(boot["unreadDms"], 3);
    let list = t.ok(Method::GET, "/api/v1/conversations", &bob.token, None).await;
    assert_eq!(list[0]["unreadCount"], 3);
    assert_eq!(list[0]["lastMessagePreview"], "reply");
    let r = t.ok(Method::POST, &format!("/api/v1/conversations/{cid}/read"), &bob.token, Some(json!({"lastReadMessageId":ids[1]}))).await;
    assert_eq!((r["lastReadSeq"].clone(), r["unreadDms"].clone()), (json!(2), json!(1)));
    let r = t.ok(Method::POST, &format!("/api/v1/conversations/{cid}/read"), &bob.token, None).await;
    assert_eq!((r["lastReadSeq"].clone(), r["unreadDms"].clone()), (json!(4), json!(0)));
    // Read markers never move backwards.
    let r = t.ok(Method::POST, &format!("/api/v1/conversations/{cid}/read"), &bob.token, Some(json!({"lastReadMessageId":ids[0]}))).await;
    assert_eq!(r["lastReadSeq"], 4);

    // Edit / delete: sender only.
    let path = format!("/api/v1/conversations/{cid}/messages/{}", ids[0]);
    let (s, _) = t.patch(&path, &bob.token, json!({"content":"hijack"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let e = t.ok(Method::PATCH, &path, &alice.token, Some(json!({"content":"one (edited)"}))).await;
    assert_eq!(e["content"], "one (edited)");
    assert!(e["editedAt"].is_string());
    // Reactions.
    let rx = t.ok(Method::POST, &format!("{path}/reactions"), &bob.token, Some(json!({"emoji":"👍"}))).await;
    assert_eq!(rx[0]["count"], 1);
    let rx = t.ok(Method::POST, &format!("{path}/reactions"), &alice.token, Some(json!({"emoji":"👍"}))).await;
    assert_eq!((rx[0]["count"].clone(), rx[0]["reactedByMe"].clone()), (json!(2), json!(true)));
    let rx = t.ok(Method::DELETE, &format!("{path}/reactions?emoji=%F0%9F%91%8D"), &alice.token, None).await;
    assert_eq!((rx[0]["count"].clone(), rx[0]["reactedByMe"].clone()), (json!(1), json!(false)));
    let rx = t.ok(Method::DELETE, &format!("{path}/reactions"), &bob.token, Some(json!({"emoji":"👍"}))).await;
    assert!(rx.as_array().unwrap().is_empty());
    let (s, _) = t.delete(&path, &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.ok(Method::DELETE, &path, &alice.token, None).await;
    let page = t.ok(Method::GET, &format!("/api/v1/conversations/{cid}/messages"), &bob.token, None).await;
    let tomb = page["items"].as_array().unwrap().iter().find(|m| m["id"] == ids[0].as_str()).unwrap().clone();
    assert_eq!(tomb["content"], "");
    assert!(tomb["deletedAt"].is_string());
    let (s, _) = t.patch(&path, &alice.token, json!({"content":"zombie"})).await;
    assert_eq!(s, StatusCode::GONE);

    // Attachments: only the uploader's confirmed, unattached files.
    let mk_att = |owner: Uuid, status: &'static str| {
        let db = t.state.db.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO attachments (uploader_id, filename, content_type, size_bytes, storage_key, status)
                 VALUES ($1, 'a.png', 'image/png', 3, 'attachments/' || gen_random_uuid(), $2) RETURNING id",
            )
            .bind(owner)
            .bind(status)
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };
    let mine = mk_att(alice.id, "uploaded").await;
    let theirs = mk_att(bob.id, "uploaded").await;
    let pending = mk_att(alice.id, "pending").await;
    for bad in [theirs, pending] {
        let (s, v) = send_dm(&t, &alice, &cid, json!({"content":"file","attachmentIds":[bad]})).await;
        assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_attachment")));
    }
    let (s, v) = send_dm(&t, &alice, &cid, json!({"attachmentIds":[mine]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(uuid(&v["data"]["attachments"][0]["id"]), mine);
    assert!(v["data"]["attachments"][0]["downloadUrl"].as_str().unwrap().ends_with(&format!("/api/v1/attachments/{mine}")));
    let (s, _) = send_dm(&t, &alice, &cid, json!({"content":"again","attachmentIds":[mine]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "attachments attach once");

    // OpenMLS conversations only accept ciphertext.
    sqlx::query("UPDATE dm_conversations SET encryption_mode = 'openmls-v1' WHERE id = $1")
        .bind(uuid(&json!(cid)))
        .execute(&t.state.db)
        .await
        .unwrap();
    let (s, v) = send_dm(&t, &alice, &cid, json!({"content":"plaintext"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("encryption_required")));
    let (s, _) = send_dm(&t, &alice, &cid, json!({"ciphertextB64":"%%%not base64%%%"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = send_dm(&t, &alice, &cid, json!({"ciphertextB64":"AAECAwQ=","epoch":3,"content":"leak?"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["data"]["encryptionMode"].clone(), v["data"]["epoch"].clone()), (json!("openmls-v1"), json!(3)));
    assert_eq!(v["data"]["content"], "", "server stores no plaintext alongside ciphertext");
    let enc_id = v["data"]["id"].as_str().unwrap().to_string();
    let (s, _) = t.patch(&format!("/api/v1/conversations/{cid}/messages/{enc_id}"), &alice.token, json!({"content":"x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let list = t.ok(Method::GET, "/api/v1/conversations", &bob.token, None).await;
    assert_eq!(list[0]["lastMessagePreview"], "Encrypted message");

    // Blocks: sending/creating refused, blocker no longer lists the conversation.
    t.ok(Method::POST, &format!("/api/v1/blocks/{}", alice.id), &bob.token, Some(json!({}))).await;
    let (s, v) = send_dm(&t, &alice, &cid, json!({"ciphertextB64":"AAEC"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
    let (s, _) = t.post("/api/v1/conversations", &alice.token, json!({"peerUserId":bob.id})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("{path}/reactions"), &alice.token, json!({"emoji":"x"})).await;
    assert!(s == StatusCode::FORBIDDEN || s == StatusCode::GONE);
    let list = t.ok(Method::GET, "/api/v1/conversations", &bob.token, None).await;
    assert!(list.as_array().unwrap().is_empty(), "blocked peer's DM is hidden: {list}");
    let list = t.ok(Method::GET, "/api/v1/conversations", &alice.token, None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn group_dms_membership_ownership_and_messages() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let mut users = Vec::new();
    for i in 0..10 {
        users.push(t.register(&format!("member{i}")).await);
    }
    let blocker = t.register("blocker").await;
    t.ok(Method::POST, &format!("/api/v1/blocks/{}", owner.id), &blocker.token, Some(json!({}))).await;

    let ten: Vec<Uuid> = users.iter().map(|u| u.id).collect();
    let (s, v) = t.post("/api/v1/groups", &owner.token, json!({"name":"Too big","memberUserIds":ten})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("group_full")));
    let (s, _) = t.post("/api/v1/groups", &owner.token, json!({"memberUserIds":[]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = t.post("/api/v1/groups", &owner.token, json!({"memberUserIds":[users[0].id, blocker.id]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
    let (s, _) = t.post("/api/v1/groups", &owner.token, json!({"memberUserIds":[Uuid::new_v4()]})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let g = t
        .ok(Method::POST, "/api/v1/groups", &owner.token, Some(json!({"name":"Crew","memberUserIds":[users[0].id, users[1].id, users[1].id]})))
        .await;
    let gid = g["id"].as_str().unwrap().to_string();
    assert_eq!((g["kind"].clone(), g["name"].clone()), (json!("group"), json!("Crew")));
    assert_eq!(g["ownerId"], owner.id.to_string());
    assert_eq!(g["participants"].as_array().unwrap().len(), 3);
    assert_eq!(t.ok(Method::GET, "/api/v1/groups", &users[0].token, None).await.as_array().unwrap().len(), 1);
    let (s, _) = t.get(&format!("/api/v1/groups/{gid}"), &users[5].token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A direct conversation is not a group.
    let direct = t.direct(&owner, &users[0]).await;
    let (s, _) = t.get(&format!("/api/v1/groups/{direct}"), &owner.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Any member may rename.
    let r = t.ok(Method::PATCH, &format!("/api/v1/groups/{gid}"), &users[1].token, Some(json!({"name":"Crew 2"}))).await;
    assert_eq!(r["name"], "Crew 2");

    // Membership is owner-managed and capped at 10.
    let (s, v) = t.post(&format!("/api/v1/groups/{gid}/members"), &users[0].token, json!({"userIds":[users[2].id]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("not_owner")));
    let (s, _) = t.post(&format!("/api/v1/groups/{gid}/members"), &owner.token, json!({"userIds":[blocker.id]})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let more: Vec<Uuid> = users[2..9].iter().map(|u| u.id).collect();
    let g = t.ok(Method::POST, &format!("/api/v1/groups/{gid}/members"), &owner.token, Some(json!({"userIds":more}))).await;
    assert_eq!(g["participants"].as_array().unwrap().len(), 10);
    let (s, v) = t.post(&format!("/api/v1/groups/{gid}/members"), &owner.token, json!({"userIds":[users[9].id]})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("group_full")));

    // Messages.
    let (s, v) = t.post(&format!("/api/v1/groups/{gid}/messages"), &users[3].token, json!({"content":"hello crew"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["seq"], 1);
    let page = t.ok(Method::GET, &format!("/api/v1/groups/{gid}/messages"), &owner.token, None).await;
    assert_eq!(page["items"][0]["content"], "hello crew");
    assert_eq!(notifications_of_kind(&t, &users[0], "dm").await, 1);
    let page = t.ok(Method::GET, &format!("/api/v1/conversations/{gid}/messages"), &users[0].token, None).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "group is also reachable via /conversations");

    // Removal by owner only; removed members lose access.
    let (s, _) = t.delete(&format!("/api/v1/groups/{gid}/members/{}", users[2].id), &users[1].token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let g = t.ok(Method::DELETE, &format!("/api/v1/groups/{gid}/members/{}", users[2].id), &owner.token, None).await;
    assert_eq!(g["participants"].as_array().unwrap().len(), 9);
    let (s, _) = t.get(&format!("/api/v1/groups/{gid}/messages"), &users[2].token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.delete(&format!("/api/v1/groups/{gid}/members/{}", owner.id), &owner.token).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.delete(&format!("/api/v1/groups/{gid}/members/{}", users[2].id), &owner.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Re-adding a former member works.
    let g = t.ok(Method::POST, &format!("/api/v1/groups/{gid}/members"), &owner.token, Some(json!({"userIds":[users[2].id]}))).await;
    assert_eq!(g["participants"].as_array().unwrap().len(), 10);

    // Transfer.
    let (s, _) = t.post(&format!("/api/v1/groups/{gid}/transfer"), &users[0].token, json!({"newOwnerUserId":users[0].id})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/groups/{gid}/transfer"), &owner.token, json!({"newOwnerUserId":users[9].id})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let g = t.ok(Method::POST, &format!("/api/v1/groups/{gid}/transfer"), &owner.token, Some(json!({"newOwnerUserId":users[1].id}))).await;
    assert_eq!(g["ownerId"], users[1].id.to_string());
    // Plain member leaves.
    let l = t.ok(Method::POST, &format!("/api/v1/groups/{gid}/leave"), &owner.token, Some(json!({}))).await;
    assert_eq!(l["ownerId"], users[1].id.to_string());
    // Owner leaving hands ownership to the longest-standing remaining member.
    let l = t.ok(Method::POST, &format!("/api/v1/groups/{gid}/leave"), &users[1].token, Some(json!({}))).await;
    assert_eq!(l["ownerId"], users[0].id.to_string());
    let (s, _) = t.post(&format!("/api/v1/groups/{gid}/leave"), &users[1].token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dm_call_lifecycle() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let eve = t.register("eve").await;
    let conv = t.direct(&alice, &bob).await;

    let c = t.ok(Method::POST, "/api/v1/dm-calls", &alice.token, Some(json!({"conversationId":conv,"video":true}))).await;
    let call_id = c["id"].as_str().unwrap().to_string();
    assert_eq!((c["status"].clone(), c["video"].clone()), (json!("ringing"), json!(true)));
    assert_eq!(c["roomName"], format!("kachd-call-{call_id}"));
    assert_eq!(notifications_of_kind(&t, &bob, "call").await, 1);
    let (s, v) = t.post("/api/v1/dm-calls", &bob.token, json!({"conversationId":conv})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("call_in_progress")));
    let (s, _) = t.post("/api/v1/dm-calls", &eve.token, json!({"conversationId":conv})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{call_id}/accept"), &eve.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let list = t.ok(Method::GET, "/api/v1/dm-calls", &bob.token, None).await;
    assert_eq!(list[0]["id"], call_id.as_str());

    let r = t.ok(Method::POST, &format!("/api/v1/dm-calls/{call_id}/reject"), &bob.token, Some(json!({}))).await;
    assert_eq!(r["status"], "rejected");
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{call_id}/accept"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let c = t.ok(Method::POST, "/api/v1/dm-calls", &alice.token, Some(json!({"conversationId":conv}))).await;
    let call_id = c["id"].as_str().unwrap().to_string();
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{call_id}/accept"), &alice.token, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let a = t.ok(Method::POST, &format!("/api/v1/dm-calls/{call_id}/accept"), &bob.token, Some(json!({}))).await;
    assert_eq!(a["status"], "active");
    assert_eq!(a["participantIds"].as_array().unwrap().len(), 2);
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{call_id}/reject"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "active calls cannot be rejected");
    let e = t.ok(Method::POST, &format!("/api/v1/dm-calls/{call_id}/end"), &alice.token, Some(json!({}))).await;
    assert_eq!(e["status"], "ended");
    assert!(e["endedAt"].is_string());
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{call_id}/end"), &alice.token, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Unanswered calls expire after 60s.
    let c = t.ok(Method::POST, "/api/v1/dm-calls", &alice.token, Some(json!({"conversationId":conv}))).await;
    let stale = uuid(&c["id"]);
    sqlx::query("UPDATE dm_calls SET started_at = now() - interval '2 minutes' WHERE id = $1")
        .bind(stale)
        .execute(&t.state.db)
        .await
        .unwrap();
    let (s, _) = t.post(&format!("/api/v1/dm-calls/{stale}/accept"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let c = t.ok(Method::POST, "/api/v1/dm-calls", &bob.token, Some(json!({"conversationId":conv}))).await;
    assert_eq!(c["status"], "ringing");
    t.ok(Method::POST, &format!("/api/v1/dm-calls/{}/reject", c["id"].as_str().unwrap()), &bob.token, Some(json!({}))).await;
    let list = t.ok(Method::GET, "/api/v1/dm-calls", &alice.token, None).await;
    assert!(list.as_array().unwrap().iter().all(|c| c["status"] != "ringing"));

    // Blocked direct conversations cannot ring.
    t.ok(Method::POST, &format!("/api/v1/blocks/{}", bob.id), &alice.token, Some(json!({}))).await;
    let (s, v) = t.post("/api/v1/dm-calls", &bob.token, json!({"conversationId":conv})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
}
