//! Communities, channels, overrides, invites, roles, moderation, emojis, webhooks,
//! AutoMod, reports, discovery and home activity — against real PostgreSQL.

mod common;

use axum::http::{Method, StatusCode};
use common::{uuid, TestApp, TestUser};
use kachd_server::{
    domain::messages::{post_channel_message, PostMessage},
    perms::{self, SEND_MESSAGES, VIEW_CHANNEL},
};
use serde_json::{json, Value};
use uuid::Uuid;

/// Posts as `user` through the real access check + shared send path.
async fn post(t: &TestApp, user: &TestUser, channel: Uuid, content: &str) -> Result<Uuid, kachd_server::ApiError> {
    let access = perms::channel_access(&t.state.db, channel, user.id).await?;
    access.require_send()?;
    let m = post_channel_message(&t.state, &access.channel, PostMessage { author_id: user.id, content: content.into(), ..Default::default() })
        .await?;
    Ok(m.id)
}

async fn channel_names(t: &TestApp, user: &TestUser, community: Uuid) -> Vec<String> {
    let list = t.ok(Method::GET, &format!("/api/v1/communities/{community}/channels"), &user.token, None).await;
    list.as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap().to_string()).collect()
}

async fn set_role(t: &TestApp, community: Uuid, user: &TestUser, role: &str) {
    sqlx::query("UPDATE community_members SET role = $3 WHERE community_id = $1 AND user_id = $2")
        .bind(community)
        .bind(user.id)
        .bind(role)
        .execute(&t.state.db)
        .await
        .unwrap();
}

fn err(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test]
async fn community_crud_join_leave_and_discover() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let bob = t.register("bob").await;

    let c = t
        .ok(Method::POST, "/api/v1/communities", &owner.token, Some(json!({"name":"Rust Fans","topic":"Programming","description":"all things rust"})))
        .await;
    let cid = uuid(&c["id"]);
    assert_eq!(c["slug"], "rust-fans");
    assert_eq!((c["joined"].clone(), c["myRole"].clone(), c["memberCount"].clone()), (json!(true), json!("owner"), json!(1)));
    assert_eq!(c["topic"], "programming");
    assert_eq!(c["myPermissions"], 0xFFFF);
    let p = t.ok(Method::POST, "/api/v1/communities", &owner.token, Some(json!({"name":"Secret Club","visibility":"private"}))).await;
    let private = uuid(&p["id"]);
    let other = t.ok(Method::POST, "/api/v1/communities", &owner.token, Some(json!({"name":"Gardening","topic":"hobby"}))).await;
    let (s, v) = t.post("/api/v1/communities", &owner.token, json!({"name":"Dup","slug":"rust-fans"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "slug_taken"));
    let (s, _) = t.post("/api/v1/communities", &owner.token, json!({"name":"x","visibility":"secret"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // #general + @everyone are auto-created.
    assert_eq!(channel_names(&t, &owner, cid).await, vec!["general"]);
    let roles = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/roles"), &owner.token, None).await;
    assert!(roles.as_array().unwrap().iter().any(|r| r["name"] == "@everyone" && r["isDefault"] == true));

    let mine = t.ok(Method::GET, "/api/v1/communities", &owner.token, None).await;
    assert_eq!(mine.as_array().unwrap().len(), 3);
    assert_eq!(t.ok(Method::GET, "/api/v1/communities", &bob.token, None).await.as_array().unwrap().len(), 0);

    // Visibility: public readable (even anonymously), private hidden from non-members.
    let g = t.ok(Method::GET, &format!("/api/v1/communities/{cid}"), &bob.token, None).await;
    assert_eq!(g["joined"], false);
    let (s, _) = t.call(Method::GET, &format!("/api/v1/communities/{cid}"), None, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = t.get(&format!("/api/v1/communities/{private}"), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = t.post(&format!("/api/v1/communities/{private}/join"), &bob.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "invite_required"));
    let j = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/join"), &bob.token, Some(json!({}))).await;
    assert_eq!((j["joined"].clone(), j["memberCount"].clone(), j["myRole"].clone()), (json!(true), json!(2), json!("member")));
    // Non-member channel listing refused.
    let (s, v) = t.get(&format!("/api/v1/communities/{}/channels", uuid(&other["id"])), &bob.token).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "not_member"));

    // Update requires MANAGE_COMMUNITY.
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}"), &bob.token, json!({"name":"Hijacked"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let u = t
        .ok(Method::PATCH, &format!("/api/v1/communities/{cid}"), &owner.token, Some(json!({"name":"Rustaceans","description":"","iconUrl":"https://img.example/i.png"})))
        .await;
    assert_eq!((u["name"].clone(), u["description"].clone(), u["iconUrl"].clone()), (json!("Rustaceans"), Value::Null, json!("https://img.example/i.png")));
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}"), &owner.token, json!({"iconUrl":"javascript:x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Discovery: public only, search + topic filters, pagination, joined flags.
    let d = t.ok(Method::GET, "/api/v1/discover?q=rustace", &bob.token, None).await;
    let items = d["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["joined"], true);
    let d = t.ok(Method::GET, "/api/v1/discover?topic=Hobby", &bob.token, None).await;
    assert_eq!(d["items"][0]["name"], "Gardening");
    let d = t.ok(Method::GET, "/api/v1/discover?q=secret", &bob.token, None).await;
    assert!(d["items"].as_array().unwrap().is_empty(), "private communities are never listed");
    let (_, d) = t.call(Method::GET, "/api/v1/discover?limit=1", None, None).await;
    assert_eq!(d["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(d["data"]["items"][0]["name"], "Rustaceans", "ordered by member count");
    assert_eq!(d["data"]["has_more"], true);
    let cursor = d["data"]["next_cursor"].as_str().unwrap().to_string();
    let (_, d2) = t.call(Method::GET, &format!("/api/v1/discover?limit=1&cursor={cursor}"), None, None).await;
    assert_eq!(d2["data"]["items"][0]["name"], "Gardening");
    assert_eq!(d2["data"]["has_more"], false);
    let d = t.ok(Method::GET, "/api/v1/discover?q=%25", &bob.token, None).await;
    assert!(d["items"].as_array().unwrap().is_empty(), "LIKE wildcards are escaped");

    // Leave / delete.
    let (s, v) = t.post(&format!("/api/v1/communities/{cid}/leave"), &owner.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "owner_cannot_leave"));
    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/leave"), &bob.token, Some(json!({}))).await;
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/leave"), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.join(&bob, cid).await;
    let (s, _) = t.delete(&format!("/api/v1/communities/{cid}"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.ok(Method::DELETE, &format!("/api/v1/communities/{cid}"), &owner.token, None).await;
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}"), &owner.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn channels_overrides_and_private_channels() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let bob = t.register("bob").await;
    let (cid, general) = t.community(&owner, "Chan").await;
    t.join(&bob, cid).await;
    let (other_cid, _) = t.community(&owner, "Other").await;

    let staff = t
        .ok(Method::POST, &format!("/api/v1/communities/{cid}/channels"), &owner.token, Some(json!({"name":"staff","topic":"mods only","categoryName":"Admin"})))
        .await;
    let staff_id = uuid(&staff["id"]);
    assert_eq!((staff["kind"].clone(), staff["position"].clone(), staff["categoryName"].clone()), (json!("text"), json!(1), json!("Admin")));
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/channels"), &bob.token, json!({"name":"bobs"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/channels"), &owner.token, json!({"name":"x","kind":"hologram"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let voice = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/channels"), &owner.token, Some(json!({"name":"Lounge","kind":"voice"}))).await;
    assert_eq!(voice["kind"], "voice");

    // Staff role + private channel: @everyone deny VIEW, Staff allow VIEW.
    let roles = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/roles"), &owner.token, None).await;
    let everyone = uuid(&roles.as_array().unwrap().iter().find(|r| r["isDefault"] == true).unwrap()["id"]);
    let staff_role = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/roles"), &owner.token, Some(json!({"name":"Staff","permissions":0,"color":"#B1C5FF"}))).await;
    let staff_role_id = uuid(&staff_role["id"]);
    assert_eq!(staff_role["color"], "#b1c5ff");
    let ov = t
        .ok(Method::PUT, &format!("/api/v1/channels/{staff_id}/overrides/{everyone}"), &owner.token, Some(json!({"allow":0,"deny":VIEW_CHANNEL})))
        .await;
    assert_eq!(ov.as_array().unwrap().len(), 1);
    t.ok(Method::PUT, &format!("/api/v1/channels/{staff_id}/overrides/{staff_role_id}"), &owner.token, Some(json!({"allow":VIEW_CHANNEL,"deny":0}))).await;
    assert!(!channel_names(&t, &bob, cid).await.contains(&"staff".to_string()));
    assert!(channel_names(&t, &owner, cid).await.contains(&"staff".to_string()), "owners bypass overrides");
    assert_eq!(perms::channel_access(&t.state.db, staff_id, bob.id).await.unwrap_err().status, StatusCode::NOT_FOUND);
    let (s, _) = t.patch(&format!("/api/v1/channels/{staff_id}"), &bob.token, json!({"name":"pwned"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "hidden channels don't leak existence");

    // Granting Staff reveals it.
    let m = t
        .ok(Method::PATCH, &format!("/api/v1/communities/{cid}/members/{}/role", bob.id), &owner.token, Some(json!({"roleIds":[staff_role_id]})))
        .await;
    assert_eq!(m["roleIds"], json!([staff_role_id]));
    assert!(channel_names(&t, &bob, cid).await.contains(&"staff".to_string()));

    // Read-only via SEND deny on @everyone.
    t.ok(Method::PUT, &format!("/api/v1/channels/{general}/overrides/{everyone}"), &owner.token, Some(json!({"allow":0,"deny":SEND_MESSAGES})))
        .await;
    assert_eq!(post(&t, &bob, general, "hi").await.unwrap_err().status, StatusCode::FORBIDDEN);
    post(&t, &owner, general, "announcement").await.unwrap();
    t.ok(Method::DELETE, &format!("/api/v1/channels/{general}/overrides/{everyone}"), &owner.token, None).await;
    post(&t, &bob, general, "now I can talk").await.unwrap();

    // Override validation.
    let (s, _) = t.put(&format!("/api/v1/channels/{staff_id}/overrides/{everyone}"), &owner.token, json!({"allow":1u64 << 40,"deny":0})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.put(&format!("/api/v1/channels/{staff_id}/overrides/{everyone}"), &owner.token, json!({"allow":VIEW_CHANNEL,"deny":VIEW_CHANNEL})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let other_roles = t.ok(Method::GET, &format!("/api/v1/communities/{other_cid}/roles"), &owner.token, None).await;
    let foreign = uuid(&other_roles[0]["id"]);
    let (s, _) = t.put(&format!("/api/v1/channels/{staff_id}/overrides/{foreign}"), &owner.token, json!({"allow":0,"deny":VIEW_CHANNEL})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.get(&format!("/api/v1/channels/{general}/overrides"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(t.ok(Method::GET, &format!("/api/v1/channels/{staff_id}/overrides"), &owner.token, None).await.as_array().unwrap().len(), 2);

    // Unread counts: owner's message after bob joined is unread for bob.
    let list = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/channels"), &bob.token, None).await;
    let g = list.as_array().unwrap().iter().find(|c| c["name"] == "general").unwrap().clone();
    assert_eq!(g["unreadCount"], 1);
    assert!(g["lastMessageAt"].is_string());

    // Patch / delete.
    let p = t
        .ok(Method::PATCH, &format!("/api/v1/channels/{staff_id}"), &owner.token, Some(json!({"name":"staff-room","slowmodeSeconds":30,"nsfw":true,"categoryName":""})))
        .await;
    assert_eq!((p["name"].clone(), p["slowmodeSeconds"].clone(), p["nsfw"].clone(), p["categoryName"].clone()), (json!("staff-room"), json!(30), json!(true), Value::Null));
    let (s, _) = t.patch(&format!("/api/v1/channels/{staff_id}"), &owner.token, json!({"slowmodeSeconds":99999})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.delete(&format!("/api/v1/channels/{general}"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.ok(Method::DELETE, &format!("/api/v1/channels/{staff_id}"), &owner.token, None).await;
    assert!(!channel_names(&t, &owner, cid).await.contains(&"staff-room".to_string()));

    let log = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/audit-log?limit=100"), &owner.token, None).await;
    let actions: Vec<&str> = log["items"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for a in ["channel.create", "channel.override_update", "channel.update", "channel.delete", "role.create", "member.role_update"] {
        assert!(actions.contains(&a), "audit log has {a}: {actions:?}");
    }
}

#[tokio::test]
async fn invites_preview_redeem_exhaustion_expiry_and_revoke() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let dave = t.register("dave").await;
    let eve = t.register("eve").await;
    let c = t.ok(Method::POST, "/api/v1/communities", &owner.token, Some(json!({"name":"Hidden","visibility":"invite_only"}))).await;
    let cid = uuid(&c["id"]);

    let inv = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/invites"), &owner.token, Some(json!({"maxUses":2}))).await;
    let code = inv["code"].as_str().unwrap().to_string();
    assert_eq!((inv["uses"].clone(), inv["maxUses"].clone(), inv["communityName"].clone()), (json!(0), json!(2), json!("Hidden")));
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/invites"), &owner.token, json!({"expiresInSeconds":5})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Anonymous preview of an invite-only community.
    let (s, v) = t.call(Method::GET, &format!("/api/v1/invites/{code}"), None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["data"]["memberCount"], 1);
    let (s, _) = t.call(Method::GET, "/api/v1/invites/doesnotexist1", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.call(Method::GET, "/api/v1/invites/bad-code!", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let r = t.ok(Method::POST, &format!("/api/v1/invites/{code}/redeem"), &bob.token, Some(json!({}))).await;
    assert_eq!((r["joined"].clone(), r["memberCount"].clone()), (json!(true), json!(2)));
    // Redeeming as an existing member does not consume a use.
    t.ok(Method::POST, &format!("/api/v1/invites/{code}/redeem"), &bob.token, Some(json!({}))).await;
    t.ok(Method::POST, &format!("/api/v1/invites/{code}/redeem"), &owner.token, Some(json!({}))).await;
    let p = t.ok(Method::GET, &format!("/api/v1/invites/{code}"), &bob.token, None).await;
    assert_eq!(p["uses"], 1);
    t.ok(Method::POST, &format!("/api/v1/invites/{code}/redeem"), &carol.token, Some(json!({}))).await;
    let (s, v) = t.post(&format!("/api/v1/invites/{code}/redeem"), &dave.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::GONE, "invite_expired"));
    let (s, _) = t.call(Method::GET, &format!("/api/v1/invites/{code}"), None, None).await;
    assert_eq!(s, StatusCode::GONE);

    // Expiry.
    let inv2 = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/invites"), &bob.token, Some(json!({"expiresInSeconds":3600}))).await;
    let code2 = inv2["code"].as_str().unwrap().to_string();
    sqlx::query("UPDATE invites SET expires_at = now() - interval '1 minute' WHERE code = $1").bind(&code2).execute(&t.state.db).await.unwrap();
    let (s, _) = t.post(&format!("/api/v1/invites/{code2}/redeem"), &dave.token, json!({})).await;
    assert_eq!(s, StatusCode::GONE);

    // Members see only their own invites; managers see all.
    let mine = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/invites"), &bob.token, None).await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    assert_eq!(t.ok(Method::GET, &format!("/api/v1/communities/{cid}/invites"), &owner.token, None).await.as_array().unwrap().len(), 2);
    // Viewers cannot create invites.
    set_role(&t, cid, &carol, "viewer").await;
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/invites"), &carol.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/invites"), &dave.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "non-members cannot create invites");

    // Banned users cannot redeem.
    let inv3 = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/invites"), &owner.token, Some(json!({}))).await;
    let code3 = inv3["code"].as_str().unwrap().to_string();
    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{}/ban", eve.id), &owner.token, Some(json!({"reason":"spam"}))).await;
    let (s, v) = t.post(&format!("/api/v1/invites/{code3}/redeem"), &eve.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "banned"));
    let uses: i32 = sqlx::query_scalar("SELECT uses FROM invites WHERE code = $1").bind(&code3).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(uses, 0, "refused redemption consumed nothing");

    // Revoke: creator or manager only.
    let (s, _) = t.delete(&format!("/api/v1/invites/{code3}"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.ok(Method::DELETE, &format!("/api/v1/invites/{code2}"), &bob.token, None).await;
    t.ok(Method::DELETE, &format!("/api/v1/invites/{code3}"), &owner.token, None).await;
    let (s, _) = t.call(Method::GET, &format!("/api/v1/invites/{code3}"), None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn roles_crud_and_grant_limits() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let admin = t.register("admin").await;
    let member = t.register("member").await;
    let (cid, _) = t.community(&owner, "Roles").await;
    t.join(&admin, cid).await;
    t.join(&member, cid).await;
    set_role(&t, cid, &admin, "admin").await;

    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/roles"), &member.token, json!({"name":"Mine","permissions":0})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Admins lack MANAGE_COMMUNITY (bit 0) and cannot grant it.
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/roles"), &admin.token, json!({"name":"Boss","permissions":1})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/roles"), &admin.token, json!({"name":"Weird","permissions":1u64 << 40})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/roles"), &admin.token, json!({"name":"@everyone","permissions":0})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let r = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/roles"), &admin.token, Some(json!({"name":"Kicker","permissions":8}))).await;
    let rid = uuid(&r["id"]);
    assert_eq!((r["permissions"].clone(), r["isDefault"].clone()), (json!(8), json!(false)));
    let ownerrole = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/roles"), &owner.token, Some(json!({"name":"Managers","permissions":1}))).await;
    let mgr = uuid(&ownerrole["id"]);
    // Admin cannot edit/delete a role holding bits they lack, nor assign it.
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/roles/{mgr}"), &admin.token, json!({"name":"Mine now"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.delete(&format!("/api/v1/communities/{cid}/roles/{mgr}"), &admin.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/members/{}/role", member.id), &admin.token, json!({"roleIds":[mgr]})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Custom role grants: member with Kicker can kick (bits OR'd into base).
    t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/members/{}/role", member.id), &admin.token, Some(json!({"roleIds":[rid]}))).await;
    let ctx = perms::member_ctx(&t.state.db, cid, member.id).await.unwrap().unwrap();
    assert!(ctx.has(kachd_protocol::Permission::KICK_MEMBERS));

    let u = t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/roles/{rid}"), &admin.token, Some(json!({"name":"Bouncer","permissions":24,"position":5}))).await;
    assert_eq!((u["name"].clone(), u["permissions"].clone(), u["position"].clone()), (json!("Bouncer"), json!(24), json!(5)));
    let roles = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/roles"), &member.token, None).await;
    let everyone = uuid(&roles.as_array().unwrap().iter().find(|r| r["isDefault"] == true).unwrap()["id"]);
    let (s, v) = t.patch(&format!("/api/v1/communities/{cid}/roles/{everyone}"), &owner.token, json!({"name":"all"})).await;
    assert_eq!((s, err(&v)), (StatusCode::BAD_REQUEST, "default_role"));
    let e = t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/roles/{everyone}"), &owner.token, Some(json!({"permissions":256}))).await;
    assert_eq!(e["permissions"], 256);
    let (s, v) = t.delete(&format!("/api/v1/communities/{cid}/roles/{everyone}"), &owner.token).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "default_role"));
    t.ok(Method::DELETE, &format!("/api/v1/communities/{cid}/roles/{rid}"), &admin.token, None).await;
    let ctx = perms::member_ctx(&t.state.db, cid, member.id).await.unwrap().unwrap();
    assert!(ctx.role_ids.is_empty(), "deleting a role unassigns it");
    let (s, _) = t.delete(&format!("/api/v1/communities/{cid}/roles/{rid}"), &admin.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn members_kick_ban_unban_timeout_and_hierarchy() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let admin = t.register("admin").await;
    let modr = t.register("modr").await;
    let bob = t.register("bob").await;
    let dave = t.register("dave").await;
    let stranger = t.register("stranger").await;
    let (cid, general) = t.community(&owner, "Mods").await;
    for u in [&admin, &modr, &bob, &dave] {
        t.join(u, cid).await;
    }
    set_role(&t, cid, &admin, "admin").await;
    set_role(&t, cid, &modr, "moderator").await;

    let members = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/members"), &bob.token, None).await;
    let list = members.as_array().unwrap();
    assert_eq!(list.len(), 5);
    assert_eq!(list[0]["role"], "owner", "ordered by rank");
    assert_eq!(list[0]["status"], "offline", "no live connection");
    let found = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/members?q=dav"), &bob.token, None).await;
    assert_eq!(found.as_array().unwrap().len(), 1);
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}/members"), &stranger.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let dave_member_id = uuid(&found[0]["id"]);

    // Legacy role changes respect hierarchy.
    let m = t
        .ok(Method::PATCH, &format!("/api/v1/communities/{cid}/members/{}/role", bob.id), &admin.token, Some(json!({"role":"moderator"})))
        .await;
    assert_eq!(m["role"], "moderator");
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/members/{}/role", bob.id), &admin.token, json!({"role":"admin"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/members/{}/role", bob.id), &owner.token, json!({"role":"owner"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/members/{}/role", owner.id), &admin.token, json!({"role":"member"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/members/{}/role", bob.id), &owner.token, Some(json!({"role":"member"}))).await;

    // Kick: permission, hierarchy, self, member-row-id addressing.
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/kick", dave.id), &bob.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = t.post(&format!("/api/v1/communities/{cid}/members/{}/kick", admin.id), &modr.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "hierarchy"));
    let (s, v) = t.post(&format!("/api/v1/communities/{cid}/members/{}/kick", modr.id), &modr.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "cannot_target_self"));
    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{dave_member_id}/kick"), &modr.token, Some(json!({"reason":"cool off"}))).await;
    assert!(perms::member_ctx(&t.state.db, cid, dave.id).await.unwrap().is_none());
    let notes = sqlx::query_scalar::<_, String>("SELECT kind FROM notifications WHERE user_id = $1").bind(dave.id).fetch_all(&t.state.db).await.unwrap();
    assert_eq!(notes, vec!["moderation"]);
    // Kicked users may rejoin public communities.
    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/join"), &dave.token, Some(json!({}))).await;

    // Ban with message purge (empty body also accepted for kick/ban).
    let m1 = post(&t, &bob, general, "spam spam").await.unwrap();
    let keep = post(&t, &dave, general, "innocent").await.unwrap();
    let r = t
        .ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{}/ban", bob.id), &modr.token, Some(json!({"reason":"spam","purgeHours":1})))
        .await;
    assert_eq!(r["purgedMessages"], 1);
    let deleted: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM messages WHERE id = $1").bind(m1).fetch_one(&t.state.db).await.unwrap();
    assert!(deleted.is_some());
    let kept: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM messages WHERE id = $1").bind(keep).fetch_one(&t.state.db).await.unwrap();
    assert!(kept.is_none());
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/ban", bob.id), &modr.token, json!({"purgeHours":500})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let bans = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/bans"), &modr.token, None).await;
    assert_eq!(bans[0]["username"], "bob");
    assert_eq!(bans[0]["reason"], "spam");
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}/bans"), &dave.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = t.post(&format!("/api/v1/communities/{cid}/join"), &bob.token, json!({})).await;
    assert_eq!((s, err(&v)), (StatusCode::FORBIDDEN, "banned"));
    // Pre-emptive ban of a non-member; empty body.
    let res = t
        .raw(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/communities/{cid}/members/{}/ban", stranger.id))
                .header("authorization", format!("Bearer {}", owner.token))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/join"), &stranger.token, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{}/unban", bob.id), &modr.token, Some(json!({}))).await;
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/unban", bob.id), &modr.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    t.ok(Method::POST, &format!("/api/v1/communities/{cid}/join"), &bob.token, Some(json!({}))).await;

    // Timeout blocks sending through the shared send path; 0 clears.
    let m = t
        .ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{}/timeout", dave.id), &modr.token, Some(json!({"durationSeconds":600,"reason":"heated"})))
        .await;
    assert!(m["timedOutUntil"].is_string());
    let e = post(&t, &dave, general, "let me talk").await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (StatusCode::FORBIDDEN, "timed_out"));
    assert!(perms::channel_access(&t.state.db, general, dave.id).await.is_ok(), "timed-out members can still read");
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/timeout", dave.id), &modr.token, json!({"durationSeconds":30 * 86400})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/timeout", dave.id), &modr.token, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/members/{}/timeout", owner.id), &admin.token, json!({"durationSeconds":60})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let m = t
        .ok(Method::POST, &format!("/api/v1/communities/{cid}/members/{}/timeout", dave.id), &modr.token, Some(json!({"durationSeconds":0})))
        .await;
    assert_eq!(m["timedOutUntil"], Value::Null);
    post(&t, &dave, general, "thanks").await.unwrap();

    // Audit log: access control + cursor pagination + action filter.
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}/audit-log"), &modr.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let page = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/audit-log?limit=2"), &admin.token, None).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(page["has_more"], true);
    let cursor = page["next_cursor"].as_str().unwrap();
    let page2 = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/audit-log?limit=2&cursor={cursor}"), &admin.token, None).await;
    assert_ne!(page2["items"][0]["id"], page["items"][0]["id"]);
    let bans_only = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/audit-log?action=member.ban"), &owner.token, None).await;
    let items = bans_only["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|e| e["action"] == "member.ban"));
    assert!(items.iter().any(|e| e["reason"] == "spam" && e["actorUsername"] == "modr" && e["metadata"]["purgedMessages"] == 1));
}

#[tokio::test]
async fn emojis_webhooks_automod_and_reports() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let bob = t.register("bob").await;
    let stranger = t.register("stranger").await;
    let (cid, general) = t.community(&owner, "Tools").await;
    t.join(&bob, cid).await;
    let (other_cid, other_general) = t.community(&owner, "Elsewhere").await;

    // Emojis.
    let e = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/emojis"), &owner.token, Some(json!({"name":":party_cat:","imageUrl":"https://img.example/p.png"}))).await;
    assert_eq!(e["name"], "party_cat");
    let (s, v) = t.post(&format!("/api/v1/communities/{cid}/emojis"), &owner.token, json!({"name":"party_cat","imageUrl":"https://img.example/q.png"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "emoji_exists"));
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/emojis"), &owner.token, json!({"name":"no spaces","imageUrl":"https://img.example/q.png"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/emojis"), &bob.token, json!({"name":"bobmoji","imageUrl":"https://img.example/q.png"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(t.ok(Method::GET, &format!("/api/v1/communities/{cid}/emojis"), &bob.token, None).await.as_array().unwrap().len(), 1);
    t.ok(Method::DELETE, &format!("/api/v1/communities/{cid}/emojis/{}", uuid(&e["id"])), &owner.token, None).await;
    let (s, _) = t.delete(&format!("/api/v1/communities/{cid}/emojis/{}", uuid(&e["id"])), &owner.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Webhooks: token returned once, only hashed at rest.
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/webhooks"), &bob.token, json!({"name":"CI","channelId":general})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/webhooks"), &owner.token, json!({"name":"CI","channelId":other_general})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "channel must belong to the community");
    let w = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/webhooks"), &owner.token, Some(json!({"name":"CI","channelId":general}))).await;
    let wid = uuid(&w["id"]);
    let token = w["token"].as_str().unwrap().to_string();
    let url = w["url"].as_str().unwrap().to_string();
    assert!(url.ends_with(&format!("/api/v1/webhooks/{wid}/{token}")));
    let list = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/webhooks"), &owner.token, None).await;
    assert!(list[0].get("token").is_none());
    assert!(w["tokenPreview"].as_str().unwrap().ends_with('…'));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM webhooks WHERE id = $1").bind(wid).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(stored, kachd_server::util::sha256(token.as_bytes()));

    let (s, v) = t.call(Method::POST, &format!("/api/v1/webhooks/{wid}/{token}"), None, Some(json!({"content":"Build passed ✅"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["data"]["content"].clone(), v["data"]["authorId"].clone()), (json!("Build passed ✅"), json!(owner.id.to_string())));
    let webhook_id: Option<Uuid> = sqlx::query_scalar("SELECT webhook_id FROM messages WHERE id = $1")
        .bind(uuid(&v["data"]["id"]))
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert_eq!(webhook_id, Some(wid));
    let (s, _) = t.call(Method::POST, &format!("/api/v1/webhooks/{wid}/wrongtoken"), None, Some(json!({"content":"x"}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // AutoMod: block keyword enforced on webhooks and members alike.
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}/automod"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/automod"), &owner.token, json!({"name":"empty","pattern":" | , "})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/communities/{cid}/automod"), &owner.token, json!({"name":"x","pattern":"a","action":"nuke"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let rule = t.ok(Method::POST, &format!("/api/v1/communities/{cid}/automod"), &owner.token, Some(json!({"name":"No slurs","pattern":"badword|worse word"}))).await;
    let rule_id = uuid(&rule["id"]);
    assert_eq!((rule["action"].clone(), rule["enabled"].clone()), (json!("block"), json!(true)));
    let (s, v) = t.call(Method::POST, &format!("/api/v1/webhooks/{wid}/{token}"), None, Some(json!({"content":"this has a BADWORD"}))).await;
    assert_eq!((s, err(&v)), (StatusCode::BAD_REQUEST, "automod_blocked"));
    let e = post(&t, &bob, general, "you said worse word?").await.unwrap_err();
    assert_eq!(e.code, "automod_blocked");
    post(&t, &bob, other_general, "badword is fine elsewhere").await.unwrap_err(); // bob is not a member there
    post(&t, &owner, other_general, "badword is fine elsewhere").await.unwrap();
    let r = t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/automod/{rule_id}"), &owner.token, Some(json!({"action":"flag"}))).await;
    assert_eq!(r["action"], "flag");
    let flagged_id = post(&t, &bob, general, "flag this badword").await.unwrap();
    let flagged: bool = sqlx::query_scalar("SELECT flagged FROM messages WHERE id = $1").bind(flagged_id).fetch_one(&t.state.db).await.unwrap();
    assert!(flagged);
    t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/automod/{rule_id}"), &owner.token, Some(json!({"enabled":false}))).await;
    post(&t, &bob, general, "badword allowed now").await.unwrap();
    assert_eq!(t.ok(Method::GET, &format!("/api/v1/communities/{cid}/automod"), &owner.token, None).await.as_array().unwrap().len(), 1);
    t.ok(Method::DELETE, &format!("/api/v1/communities/{cid}/automod/{rule_id}"), &owner.token, None).await;
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/automod/{rule_id}"), &owner.token, json!({"enabled":true})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Webhook deletion invalidates its token.
    t.ok(Method::DELETE, &format!("/api/v1/communities/{cid}/webhooks/{wid}"), &owner.token, None).await;
    let (s, _) = t.call(Method::POST, &format!("/api/v1/webhooks/{wid}/{token}"), None, Some(json!({"content":"ghost"}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Reports.
    let target = post(&t, &owner, general, "questionable").await.unwrap();
    let rep = t
        .ok(Method::POST, "/api/v1/reports", &bob.token, Some(json!({"communityId":cid,"targetType":"message","targetId":target,"reason":"rude","details":"very"})))
        .await;
    let rep_id = uuid(&rep["id"]);
    assert_eq!(rep["status"], "open");
    let (s, _) = t.post("/api/v1/reports", &stranger.token, json!({"communityId":cid,"targetType":"message","targetId":target,"reason":"x"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.post("/api/v1/reports", &bob.token, json!({"communityId":cid,"targetType":"planet","targetId":"x","reason":"x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t
        .post("/api/v1/reports", &owner.token, json!({"communityId":other_cid,"targetType":"message","targetId":target,"reason":"wrong community"}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    t.ok(Method::POST, "/api/v1/reports", &stranger.token, Some(json!({"targetType":"user","targetId":bob.id,"reason":"impersonation"}))).await;
    let (s, _) = t.get(&format!("/api/v1/communities/{cid}/reports"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let open = t.ok(Method::GET, &format!("/api/v1/communities/{cid}/reports?status=open"), &owner.token, None).await;
    assert_eq!(open.as_array().unwrap().len(), 1);
    let r = t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/reports/{rep_id}"), &owner.token, Some(json!({"status":"resolved"}))).await;
    assert_eq!(r["status"], "resolved");
    let r = t.ok(Method::PATCH, &format!("/api/v1/communities/{cid}/reports"), &owner.token, Some(json!({"reportId":rep_id,"status":"dismissed"}))).await;
    assert_eq!(r["status"], "dismissed");
    let (s, _) = t.patch(&format!("/api/v1/communities/{cid}/reports/{rep_id}"), &owner.token, json!({"status":"burned"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(t.ok(Method::GET, &format!("/api/v1/communities/{cid}/reports?status=open"), &owner.token, None).await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn home_activity_respects_permissions_blocks_and_deletes() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let bob = t.register("bob").await;
    let troll = t.register("troll").await;
    let (c1, g1) = t.community(&owner, "First").await;
    let (c2, g2) = t.community(&owner, "Second").await;
    let (_c3, g3) = t.community(&owner, "NotJoined").await;
    for c in [c1, c2] {
        t.join(&bob, c).await;
        t.join(&troll, c).await;
    }
    let roles = t.ok(Method::GET, &format!("/api/v1/communities/{c1}/roles"), &owner.token, None).await;
    let everyone = uuid(&roles[0]["id"]);
    let secret = t.ok(Method::POST, &format!("/api/v1/communities/{c1}/channels"), &owner.token, Some(json!({"name":"secret"}))).await;
    let secret_id = uuid(&secret["id"]);
    t.ok(Method::PUT, &format!("/api/v1/channels/{secret_id}/overrides/{everyone}"), &owner.token, Some(json!({"deny":VIEW_CHANNEL}))).await;

    post(&t, &owner, g1, "hello first").await.unwrap();
    post(&t, &owner, g2, "hello second").await.unwrap();
    post(&t, &owner, g3, "hello unjoined").await.unwrap();
    post(&t, &owner, secret_id, "hidden stuff").await.unwrap();
    post(&t, &troll, g1, "troll message").await.unwrap();
    let gone = post(&t, &owner, g2, "deleted later").await.unwrap();
    sqlx::query("UPDATE messages SET deleted_at = now() WHERE id = $1").bind(gone).execute(&t.state.db).await.unwrap();
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(bob.id).bind(troll.id).execute(&t.state.db).await.unwrap();

    let feed = t.ok(Method::GET, "/api/v1/home/activity", &bob.token, None).await;
    let excerpts: Vec<&str> = feed.as_array().unwrap().iter().map(|i| i["excerpt"].as_str().unwrap()).collect();
    assert_eq!(excerpts, vec!["hello second", "hello first"], "newest first; no hidden/unjoined/blocked/deleted");
    assert_eq!(feed[0]["communityName"], "Second");
    assert_eq!(feed[0]["channelName"], "general");
    let feed = t.ok(Method::GET, "/api/v1/home/activity?limit=1", &owner.token, None).await;
    assert_eq!(feed.as_array().unwrap().len(), 1);
    let empty = t.register("lonely").await;
    assert!(t.ok(Method::GET, "/api/v1/home/activity", &empty.token, None).await.as_array().unwrap().is_empty());
}
