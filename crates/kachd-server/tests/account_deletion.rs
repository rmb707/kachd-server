//! Permanent account removal against real PostgreSQL and local object storage.
mod common;
use axum::http::{Method, StatusCode};
use common::{uuid, TestApp};
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn requires_confirmation_recent_auth_and_another_instance_owner() {
    let app = TestApp::new().await;
    let owner = app.register("serverowner").await;
    let user = app.register("member").await;
    let path = "/api/v1/account";
    let request = |name: &str| Some(json!({"confirmUsername":name}));
    assert_eq!(
        app.call(Method::DELETE, path, None, request("member"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, reply) = app
        .call(
            Method::DELETE,
            path,
            Some(&user.token),
            request("different"),
        )
        .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::BAD_REQUEST, &json!("confirmation_required"))
    );
    let (status, reply) = app
        .call(
            Method::DELETE,
            path,
            Some(&owner.token),
            request("serverowner"),
        )
        .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::CONFLICT, &json!("last_instance_owner"))
    );
    sqlx::query(
        "UPDATE user_sessions SET created_at = now() - interval '20 minutes' WHERE id = $1",
    )
    .bind(user.session_id)
    .execute(&app.state.db)
    .await
    .unwrap();
    let (status, reply) = app
        .call(Method::DELETE, path, Some(&user.token), request("member"))
        .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("recent_login_required"))
    );
    let (_, signed_in) = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"identifier":"member","password":"password123"})),
        )
        .await;
    let fresh = signed_in["data"]["token"].as_str().unwrap();
    assert_eq!(
        app.call(Method::DELETE, path, Some(fresh), request("member"))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    for revoked in [&user.token[..], fresh] {
        assert_eq!(
            app.get("/api/v1/account/profile", revoked).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        app.get("/api/v1/account/profile", &owner.token).await.0,
        StatusCode::OK
    );
    let (status, _) = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"identifier":"member","password":"password123"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn preserves_other_members_and_removes_the_deleted_users_data_and_bytes() {
    let app = TestApp::new().await;
    let peer = app.register("reviewpeer").await;
    let leaving = app.register("departing").await;
    let (solo, _) = app.community(&leaving, "Solo").await;
    let (shared, channel) = app.community(&leaving, "Shared").await;
    app.join(&peer, shared).await;
    let messages = format!("/api/v1/channels/{channel}/messages");
    let own = app
        .ok(
            Method::POST,
            &messages,
            &leaving.token,
            Some(json!({"content":"departing member"})),
        )
        .await;
    let kept = app
        .ok(
            Method::POST,
            &messages,
            &peer.token,
            Some(json!({"content":"peer's independent message"})),
        )
        .await;
    let file = app.ok(Method::POST, "/api/v1/vault/files", &leaving.token,
        Some(json!({"title":"Sample","filename":"sample.txt","contentType":"text/plain","sizeBytes":4}))).await;
    let fid = uuid(&file["file"]["id"]);
    assert_eq!(
        app.put_bytes(file["uploadUrl"].as_str().unwrap(), b"test".to_vec())
            .await
            .0,
        StatusCode::OK
    );
    app.ok(
        Method::POST,
        &format!("/api/v1/vault/files/{fid}/confirm"),
        &leaving.token,
        Some(json!({})),
    )
    .await;
    let key: String = sqlx::query_scalar("SELECT storage_key FROM vault_files WHERE id=$1")
        .bind(fid)
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    let disk = app.state.storage.local_path(&key).unwrap();
    assert_eq!(std::fs::read(&disk).unwrap(), b"test");
    let confirm = Some(json!({"confirmUsername":"departing"}));
    let (status, reply) = app
        .call(
            Method::DELETE,
            "/api/v1/account",
            Some(&leaving.token),
            confirm.clone(),
        )
        .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::CONFLICT, &json!("community_needs_admin"))
    );
    assert!(disk.is_file());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM communities WHERE id = $1)"
    )
    .bind(solo)
    .fetch_one(&app.state.db)
    .await
    .unwrap());
    sqlx::query("UPDATE community_members SET role='admin' WHERE community_id=$1 AND user_id=$2")
        .bind(shared)
        .bind(peer.id)
        .execute(&app.state.db)
        .await
        .unwrap();
    let (status, reply) = app
        .call(
            Method::DELETE,
            "/api/v1/account",
            Some(&leaving.token),
            confirm,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{reply}");
    let successor: (Uuid, String) = sqlx::query_as("SELECT c.owner_id, m.role FROM communities c JOIN community_members m ON (m.community_id, m.user_id)=(c.id,c.owner_id) WHERE c.id=$1")
        .bind(shared).fetch_one(&app.state.db).await.unwrap();
    assert_eq!(successor, (peer.id, "owner".into()));
    let counts: (i64,i64,i64,i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM communities WHERE id=$1),(SELECT count(*) FROM users WHERE id=$2),(SELECT count(*) FROM vault_files WHERE id=$3),(SELECT count(*) FROM messages WHERE id=$4),(SELECT count(*) FROM messages WHERE id=$5)")
        .bind(solo).bind(leaving.id).bind(fid).bind(uuid(&own["id"])).bind(uuid(&kept["id"])).fetch_one(&app.state.db).await.unwrap();
    assert_eq!(counts, (0, 0, 0, 0, 1));
    tokio::time::timeout(Duration::from_secs(5), async {
        while disk.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("uploaded bytes purged");
    assert_eq!(
        app.get("/api/v1/account/profile", &peer.token).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn peer_replies_and_encrypted_history_survive_the_creators_deletion() {
    let app = TestApp::new().await;
    let peer = app.register("othermember").await;
    let leaving = app.register("threadstarter").await;
    let (community, channel) = app.community(&peer, "Member Test").await;
    app.join(&leaving, community).await;
    let thread = app
        .ok(
            Method::POST,
            &format!("/api/v1/channels/{channel}/threads"),
            &leaving.token,
            Some(json!({"title":"Original title"})),
        )
        .await;
    let thread_id = uuid(&thread["id"]);
    let reply = app
        .ok(
            Method::POST,
            &format!("/api/v1/threads/{thread_id}/messages"),
            &peer.token,
            Some(json!({"content":"Another member's reply"})),
        )
        .await;
    let conv = app.direct(&peer, &leaving).await;
    sqlx::query("INSERT INTO secure_dm_groups (conversation_id,mls_group_id,creator_user_id,creator_device_id) VALUES($1,'fixture-group',$2,'creator-device')")
        .bind(conv).bind(leaving.id).execute(&app.state.db).await.unwrap();
    sqlx::query("INSERT INTO secure_mls_log (conversation_id,seq,mls_group_id,epoch,sender_user_id,sender_device_id,kind,payload_b64) VALUES($1,1,'fixture-group',0,$2,'peer-device','application','AQ==')")
        .bind(conv).bind(peer.id).execute(&app.state.db).await.unwrap();
    let (status, body) = app
        .call(
            Method::DELETE,
            "/api/v1/account",
            Some(&leaving.token),
            Some(json!({"confirmUsername":leaving.username})),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let threads = app
        .ok(
            Method::GET,
            &format!("/api/v1/channels/{channel}/threads"),
            &peer.token,
            None,
        )
        .await;
    assert_eq!(threads[0]["id"], thread["id"]);
    assert_eq!(threads[0]["createdBy"], json!(Uuid::nil()));
    assert_eq!(threads[0]["title"], "Thread");
    let timeline = app
        .ok(
            Method::GET,
            &format!("/api/v1/threads/{thread_id}/messages"),
            &peer.token,
            None,
        )
        .await;
    assert_eq!(timeline["items"][0]["id"], reply["id"]);
    let retained: (Option<Uuid>, String, i64) = sqlx::query_as("SELECT creator_user_id, creator_device_id, (SELECT count(*) FROM secure_mls_log WHERE conversation_id=$1 AND sender_user_id=$2) FROM secure_dm_groups WHERE conversation_id=$1")
        .bind(conv).bind(peer.id).fetch_one(&app.state.db).await.unwrap();
    assert_eq!(retained, (None, String::new(), 1));
}

#[tokio::test]
async fn configured_owner_can_delete_after_the_operator_updates_the_reservation() {
    let mut app =
        TestApp::with_config(|config| config.owner_email = Some("configured@example.test".into()))
            .await;
    let _first = app.register("originalowner").await;
    let configured = app.register("configured").await;
    let confirm = Some(json!({"confirmUsername":"configured"}));
    let (status, reply) = app
        .call(
            Method::DELETE,
            "/api/v1/account",
            Some(&configured.token),
            confirm.clone(),
        )
        .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::CONFLICT, &json!("configured_owner_email"))
    );
    let mut config = (*app.state.config).clone();
    config.owner_email = Some("originalowner@example.test".into());
    let state = kachd_server::AppState::new(config, app.state.db.clone());
    app.app = kachd_server::build_app(state.clone());
    app.state = state;
    assert_eq!(
        app
            .call(
                Method::DELETE,
                "/api/v1/account",
                Some(&configured.token),
                confirm
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}
