//! Discovery, health, local auth, account, native handoff, OIDC, headers, uploads.

mod common;

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use common::{uuid, TestApp};
use kachd_server::config::RegistrationMode;
use serde_json::{json, Value};

#[tokio::test]
async fn discovery_health_and_version() {
    let t = TestApp::new().await;
    let (s, v) = t.call(Method::GET, "/.well-known/kachd-instance", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], true);
    let d = &v["data"];
    assert_eq!(d["product"], "kachd");
    assert_eq!(d["instanceName"], "Kachd");
    assert_eq!(d["registrationMode"], "open");
    assert_eq!(d["websocketPath"], "/api/v1/ws");
    assert_eq!(d["features"]["mlsDms"], true);
    assert_eq!(d["features"]["livekitConfigured"], false);
    assert_eq!(d["oidcEnabled"], false);

    let (s, v) = t.call(Method::GET, "/api/health", None, None).await;
    assert_eq!((s, v["data"]["status"].clone()), (StatusCode::OK, json!("ok")));
    let (s, v) = t.call(Method::GET, "/api/health/db", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["data"]["upToDate"], true);
    let (_, v) = t.call(Method::GET, "/api/version", None, None).await;
    assert_eq!(v["data"]["protocolVersion"], 1);
    assert!(v["data"]["schemaVersion"].as_i64().unwrap() >= 1);

    let (s, v) = t.call(Method::GET, "/api/v1/nope", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "not_found");
}

#[tokio::test]
async fn register_login_logout_and_first_user_owner() {
    let t = TestApp::new().await;
    let owner = t.register("owner").await;
    let member = t.register("member").await;
    let me = t.ok(Method::GET, "/api/v1/bootstrap", &owner.token, None).await;
    assert_eq!(me["user"]["isInstanceOwner"], true);
    assert_eq!(me["user"]["email"], "owner@example.test");
    assert_eq!(me["instanceName"], "Kachd");
    assert_eq!(me["unreadNotifications"], 0);
    let me2 = t.ok(Method::GET, "/api/v1/bootstrap", &member.token, None).await;
    assert_eq!(me2["user"]["isInstanceOwner"], false);

    // Password stored as Argon2id, token stored only as SHA-256.
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(owner.id)
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM user_sessions WHERE id = $1")
        .bind(owner.session_id)
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert_eq!(stored, kachd_server::util::sha256(owner.token.as_bytes()));

    // Duplicate username / email.
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"x@example.test","username":"OWNER","password":"password123"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("username_taken")));
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"OWNER@example.test","username":"other","password":"password123"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("email_taken")));
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"y@example.test","username":"shorty","password":"short"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("weak_password")));

    // Login by username or email; wrong password rejected.
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"Member","password":"password123","deviceName":"Laptop"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let token2 = v["data"]["token"].as_str().unwrap().to_string();
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"member@example.test","password":"password123"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"member","password":"nope-nope"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("invalid_credentials")));

    // Logout revokes only that session.
    t.ok(Method::POST, "/api/v1/auth/logout", &token2, Some(json!({}))).await;
    let (s, v) = t.get("/api/v1/bootstrap", &token2).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("unauthorized")));
    t.ok(Method::GET, "/api/v1/bootstrap", &member.token, None).await;
    let (s, _) = t.call(Method::GET, "/api/v1/bootstrap", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = t.get("/api/v1/bootstrap", "kachd_forged").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_is_rate_limited_per_identifier() {
    let t = TestApp::new().await;
    t.register("alice").await;
    let mut last = StatusCode::OK;
    for _ in 0..11 {
        let (s, _) = t
            .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"alice","password":"wrong-password"})))
            .await;
        last = s;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn registration_modes_closed_and_invite_only() {
    let t = TestApp::with_config(|c| c.registration_mode = RegistrationMode::Closed).await;
    let owner = t.register("first").await; // bootstrap owner always allowed
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"b@example.test","username":"second","password":"password123"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("registration_closed")));
    let _ = owner;

    let t = TestApp::with_config(|c| {
        c.registration_mode = RegistrationMode::InviteOnly;
        c.owner_email = Some("boss@example.test".into());
    })
    .await;
    let owner = t.register("first").await;
    let (cid, _) = t.community(&owner, "Invited").await;
    sqlx::query("INSERT INTO invites (code, community_id, created_by, max_uses) VALUES ('JOINME123', $1, $2, 1)")
        .bind(cid)
        .bind(owner.id)
        .execute(&t.state.db)
        .await
        .unwrap();
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"c@example.test","username":"noinvite","password":"password123"})))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("invite_required")));
    let (s, v) = t
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({"email":"d@example.test","username":"invited","password":"password123","inviteCode":"JOINME123"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let invited = uuid(&v["data"]["user"]["id"]);
    let member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM community_members WHERE community_id = $1 AND user_id = $2)")
        .bind(cid)
        .bind(invited)
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert!(member, "invite redemption joins the community");
    // max_uses = 1 → exhausted.
    let (s, v) = t
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({"email":"e@example.test","username":"latecomer","password":"password123","inviteCode":"JOINME123"})),
        )
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_invite")));
    // KACHD_OWNER_EMAIL may always register and becomes an instance owner.
    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/register", None, Some(json!({"email":"Boss@example.test","username":"boss","password":"password123"})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["data"]["user"]["isInstanceOwner"], true);
}

#[tokio::test]
async fn account_profile_settings_password_and_devices() {
    let t = TestApp::new().await;
    let u = t.register("carol").await;
    let p = t
        .ok(Method::PATCH, "/api/v1/account/profile", &u.token, Some(json!({"displayName":"Carol C","bio":"hi","status":"dnd","avatarUrl":"https://img.example/a.png"})))
        .await;
    assert_eq!(p["displayName"], "Carol C");
    assert_eq!(p["status"], "dnd");
    assert_eq!(p["avatarUrl"], "https://img.example/a.png");
    let p = t.ok(Method::PATCH, "/api/v1/account/profile", &u.token, Some(json!({"bio":""}))).await;
    assert_eq!(p["bio"], Value::Null);
    let (s, _) = t.patch("/api/v1/account/profile", &u.token, json!({"avatarUrl":"javascript:alert(1)"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.patch("/api/v1/account/profile", &u.token, json!({"status":"busy"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let st = t.ok(Method::GET, "/api/v1/account/settings", &u.token, None).await;
    assert_eq!(st["notifyDms"], true);
    let st = t
        .ok(Method::PATCH, "/api/v1/account/settings", &u.token, Some(json!({"notifyDms":false,"quietHoursEnabled":true,"quietHoursStart":"22:00","quietHoursEnd":"07:30"})))
        .await;
    assert_eq!((st["notifyDms"].clone(), st["quietHoursStart"].clone()), (json!(false), json!("22:00")));
    assert_eq!(st["notifyMentions"], true);
    let (s, _) = t.patch("/api/v1/account/settings", &u.token, json!({"quietHoursStart":"25:00"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Second device, list, revoke.
    let (_, v) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"carol","password":"password123","deviceName":"Phone","platform":"ios"})))
        .await;
    let phone = v["data"]["token"].as_str().unwrap().to_string();
    let phone_sid = uuid(&v["data"]["sessionId"]);
    let devices = t.ok(Method::GET, "/api/v1/account/devices", &u.token, None).await;
    let list = devices.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().any(|d| d["deviceName"] == "Phone" && d["platform"] == "ios" && d["current"] == false));
    assert!(list.iter().any(|d| d["current"] == true));
    t.ok(Method::DELETE, &format!("/api/v1/account/devices/{phone_sid}"), &u.token, None).await;
    assert_eq!(t.get("/api/v1/bootstrap", &phone).await.0, StatusCode::UNAUTHORIZED);
    let (s, _) = t.delete(&format!("/api/v1/account/devices/{phone_sid}"), &u.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Password change: wrong current refused; success revokes other sessions.
    let (_, v) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"carol","password":"password123"})))
        .await;
    let other = v["data"]["token"].as_str().unwrap().to_string();
    let (s, _) = t.post("/api/v1/account/password", &u.token, json!({"currentPassword":"bad","newPassword":"newpassword1"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let r = t
        .ok(Method::POST, "/api/v1/account/password", &u.token, Some(json!({"currentPassword":"password123","newPassword":"newpassword1"})))
        .await;
    assert_eq!(r["revokedSessions"], 1);
    assert_eq!(t.get("/api/v1/bootstrap", &other).await.0, StatusCode::UNAUTHORIZED);
    t.ok(Method::GET, "/api/v1/bootstrap", &u.token, None).await;
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/login", None, Some(json!({"identifier":"carol","password":"newpassword1"})))
        .await;
    assert_eq!(s, StatusCode::OK);
}

async fn native_start(t: &TestApp, challenge: &str) -> Value {
    let (s, v) = t
        .call(
            Method::POST,
            "/api/v1/auth/native/start",
            None,
            Some(json!({"callbackUri":"kachd://auth/callback","codeChallenge":challenge,"platform":"ios","deviceName":"Dave's iPhone"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["data"].clone()
}

#[tokio::test]
async fn native_auth_handoff_pkce_flow() {
    let t = TestApp::new().await;
    let u = t.register("dave").await;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/native/start", None, Some(json!({"callbackUri":"https://evil.example/cb","codeChallenge":challenge,"platform":"ios"})))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let st = native_start(&t, challenge).await;
    let attempt = st["attemptId"].as_str().unwrap().to_string();
    assert!(st["authorizeUrl"].as_str().unwrap().ends_with(&format!("/auth/native?attempt={attempt}")));

    let info = t.ok(Method::GET, &format!("/api/v1/auth/native/attempts/{attempt}"), &u.token, None).await;
    assert_eq!((info["status"].clone(), info["callbackScheme"].clone()), (json!("pending"), json!("kachd")));

    // Claim before approval fails.
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/native/claim", None, Some(json!({"attemptId":attempt,"code":"x","codeVerifier":verifier})))
        .await;
    assert_eq!(s, StatusCode::GONE);

    let ap = t.ok(Method::POST, "/api/v1/auth/native/approve", &u.token, Some(json!({"attemptId":attempt}))).await;
    let code = ap["code"].as_str().unwrap().to_string();
    assert!(ap["redirectUrl"].as_str().unwrap().starts_with("kachd://auth/callback?code="));
    // Double approve refused.
    let (s, _) = t.post("/api/v1/auth/native/approve", &u.token, json!({"attemptId":attempt})).await;
    assert_eq!(s, StatusCode::GONE);

    let (s, v) = t
        .call(Method::POST, "/api/v1/auth/native/claim", None, Some(json!({"attemptId":attempt,"code":code,"codeVerifier":verifier})))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let native_token = v["data"]["token"].as_str().unwrap().to_string();
    assert_eq!(uuid(&v["data"]["user"]["id"]), u.id);
    let devices = t.ok(Method::GET, "/api/v1/account/devices", &native_token, None).await;
    assert!(devices.as_array().unwrap().iter().any(|d| d["deviceName"] == "Dave's iPhone" && d["current"] == true));
    // Replay refused.
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/native/claim", None, Some(json!({"attemptId":attempt,"code":code,"codeVerifier":verifier})))
        .await;
    assert_eq!(s, StatusCode::GONE);

    // Wrong verifier burns the attempt.
    let st = native_start(&t, challenge).await;
    let attempt = st["attemptId"].as_str().unwrap().to_string();
    let ap = t.ok(Method::POST, "/api/v1/auth/native/approve", &u.token, Some(json!({"attemptId":attempt}))).await;
    let code = ap["code"].as_str().unwrap().to_string();
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/native/claim", None, Some(json!({"attemptId":attempt,"code":code,"codeVerifier":"x".repeat(43)})))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = t
        .call(Method::POST, "/api/v1/auth/native/claim", None, Some(json!({"attemptId":attempt,"code":code,"codeVerifier":verifier})))
        .await;
    assert_eq!(s, StatusCode::GONE);

    // Cancel.
    let st = native_start(&t, challenge).await;
    let attempt = st["attemptId"].as_str().unwrap().to_string();
    let (_, v) = t.call(Method::POST, "/api/v1/auth/native/cancel", None, Some(json!({"attemptId":attempt}))).await;
    assert_eq!(v["data"]["cancelled"], true);
    let (s, _) = t.post("/api/v1/auth/native/approve", &u.token, json!({"attemptId":attempt})).await;
    assert_eq!(s, StatusCode::GONE);
}

#[tokio::test]
async fn oidc_unconfigured_is_a_clean_503() {
    let t = TestApp::new().await;
    let (s, v) = t.call(Method::GET, "/api/v1/auth/oidc/start", None, None).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("oidc_not_configured")));
    let (s, _) = t.call(Method::GET, "/api/v1/auth/oidc/callback?code=a&state=b", None, None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

/// Minimal mock OpenID provider (discovery, token, userinfo).
async fn mock_idp(nonce: Arc<Mutex<String>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let iss = issuer.clone();
    let iss2 = issuer.clone();
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let iss = iss.clone();
                async move {
                    Json(json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "userinfo_endpoint": format!("{iss}/userinfo"),
                        "authorization_response_iss_parameter_supported": true
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(move |body: String| {
                let iss = iss2.clone();
                let nonce = nonce.lock().unwrap().clone();
                async move {
                    assert!(body.contains("code_verifier="), "PKCE verifier sent");
                    assert!(body.contains("code=good-code"));
                    let b64 = |v: Value| kachd_server::util::b64url(v.to_string());
                    let id_token = format!(
                        "{}.{}.sig",
                        b64(json!({"alg":"RS256"})),
                        b64(json!({"iss": iss, "sub": "idp-user-1", "aud": "kachd-client", "exp": chrono::Utc::now().timestamp() + 300, "nonce": nonce}))
                    );
                    Json(json!({"access_token":"at-1","token_type":"Bearer","id_token":id_token}))
                }
            }),
        )
        .route(
            "/userinfo",
            get(|| async {
                Json(json!({"sub":"idp-user-1","email":"sso@example.test","email_verified":true,"preferred_username":"sso.user","name":"SSO User"}))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

#[tokio::test]
async fn oidc_pkce_flow_against_mock_provider() {
    let nonce = Arc::new(Mutex::new(String::new()));
    let issuer = mock_idp(nonce.clone()).await;
    let iss = issuer.clone();
    let t = TestApp::with_config(move |c| {
        c.oidc = Some(kachd_server::config::OidcConfig {
            issuer: iss,
            client_id: "kachd-client".into(),
            client_secret: Some("s3cret".into()),
            scopes: "openid email profile".into(),
            display_name: "Mock SSO".into(),
        });
    })
    .await;
    let (_, d) = t.call(Method::GET, "/.well-known/kachd-instance", None, None).await;
    assert_eq!(d["data"]["oidcEnabled"], true);
    assert_eq!(d["data"]["authMode"], "local+oidc");

    // Redirect mode.
    let res = t.raw(Request::builder().uri("/api/v1/auth/oidc/start").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::FOUND);
    assert!(res.headers()[header::LOCATION].to_str().unwrap().starts_with(&format!("{issuer}/authorize?")));
    // Open redirect refused.
    let (s, _) = t.call(Method::GET, "/api/v1/auth/oidc/start?returnTo=https://evil.example/", None, None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = t.call(Method::GET, "/api/v1/auth/oidc/start?format=json&deviceName=Browser", None, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let auth_url = url::Url::parse(v["data"]["authorizeUrl"].as_str().unwrap()).unwrap();
    let q: std::collections::HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["client_id"], "kachd-client");
    *nonce.lock().unwrap() = q["nonce"].clone();
    let state_param = q["state"].clone();

    // RFC 9207: wrong / missing issuer rejected (state is consumed by each attempt).
    let (s, v) = t
        .call(Method::GET, &format!("/api/v1/auth/oidc/callback?code=good-code&state={state_param}&iss=http://evil.example"), None, None)
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("issuer_mismatch")));

    let (_, v) = t.call(Method::GET, "/api/v1/auth/oidc/start?format=json", None, None).await;
    let auth_url = url::Url::parse(v["data"]["authorizeUrl"].as_str().unwrap()).unwrap();
    let q: std::collections::HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    *nonce.lock().unwrap() = q["nonce"].clone();
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let (s, v) = t
        .call(Method::GET, &format!("/api/v1/auth/oidc/callback?code=good-code&state={}&iss={}", q["state"], enc(&issuer)), None, None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let user = &v["data"]["user"];
    assert_eq!(user["username"], "sso.user");
    assert_eq!(user["displayName"], "SSO User");
    assert_eq!(user["email"], "sso@example.test");
    assert_eq!(user["isInstanceOwner"], true, "first account on the instance");
    let token = v["data"]["token"].as_str().unwrap().to_string();
    t.ok(Method::GET, "/api/v1/bootstrap", &token, None).await;
    // State is single-use.
    let (s, v) = t
        .call(Method::GET, &format!("/api/v1/auth/oidc/callback?code=good-code&state={}&iss={}", q["state"], enc(&issuer)), None, None)
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_state")));

    // A second login with the same subject maps to the same account.
    let (_, v) = t.call(Method::GET, "/api/v1/auth/oidc/start?format=json", None, None).await;
    let auth_url = url::Url::parse(v["data"]["authorizeUrl"].as_str().unwrap()).unwrap();
    let q: std::collections::HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    *nonce.lock().unwrap() = q["nonce"].clone();
    let (_, v) = t
        .call(Method::GET, &format!("/api/v1/auth/oidc/callback?code=good-code&state={}&iss={}", q["state"], enc(&issuer)), None, None)
        .await;
    assert_eq!(v["data"]["user"]["id"], user["id"]);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(&t.state.db).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn security_headers_cors_and_error_envelopes() {
    let t = TestApp::new().await;
    let u = t.register("erin").await;
    let res = t
        .raw(Request::builder().uri("/api/v1/bootstrap").header(header::AUTHORIZATION, format!("Bearer {}", u.token)).body(Body::empty()).unwrap())
        .await;
    assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");

    let res = t
        .raw(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/bootstrap")
                .header(header::ORIGIN, "https://app.example")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(res.status().is_success());
    assert_eq!(res.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");

    // Malformed JSON → envelope.
    let res = t
        .raw(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!((v["ok"].clone(), v["error"]["code"].clone()), (json!(false), json!("invalid_json")));
    // Bad path param → envelope.
    let (s, v) = t.delete("/api/v1/account/devices/not-a-uuid", &u.token).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_path")));
}

#[tokio::test]
async fn upload_sink_streams_to_disk_with_sha256_and_single_use_tokens() {
    let t = TestApp::new().await;
    let u = t.register("frank").await;
    let bytes = b"hello kachd storage".to_vec();
    let sha = kachd_server::util::sha256_hex(&bytes);
    let ticket = kachd_server::routes::uploads::issue_ticket("attachments");
    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO attachments (uploader_id, filename, content_type, size_bytes, declared_sha256, storage_key, upload_token_hash, upload_expires_at)
         VALUES ($1, '../../etc/passwd', 'text/plain', $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(u.id)
    .bind(bytes.len() as i64)
    .bind(&sha)
    .bind(&ticket.storage_key)
    .bind(&ticket.token_hash)
    .bind(ticket.expires_at)
    .fetch_one(&t.state.db)
    .await
    .unwrap();
    let (url, method) = ticket.target(&t.state, "text/plain");
    assert_eq!(method, "PUT");

    // Wrong size refused and token restored.
    let (s, _) = t.put_bytes(&url, b"short".to_vec()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = t.put_bytes(&url, bytes.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["sha256Hex"], sha);
    assert_eq!(uuid(&v["data"]["id"]), id);
    // Single use.
    let (s, _) = t.put_bytes(&url, bytes.clone()).await;
    assert_eq!(s, StatusCode::GONE);
    // Stored under the server key, never the client file name.
    let path = t.state.storage.local_path(&ticket.storage_key).unwrap();
    assert!(path.starts_with(&t.storage_dir));
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    let status: String = sqlx::query_scalar("SELECT status FROM attachments WHERE id = $1").bind(id).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(status, "uploaded");

    // SHA mismatch is rejected.
    let ticket = kachd_server::routes::uploads::issue_ticket("attachments");
    sqlx::query(
        "INSERT INTO attachments (uploader_id, filename, content_type, size_bytes, declared_sha256, storage_key, upload_token_hash, upload_expires_at)
         VALUES ($1, 'f.bin', 'application/octet-stream', 3, $2, $3, $4, $5)",
    )
    .bind(u.id)
    .bind("0".repeat(64))
    .bind(&ticket.storage_key)
    .bind(&ticket.token_hash)
    .bind(ticket.expires_at)
    .execute(&t.state.db)
    .await
    .unwrap();
    let (url, _) = ticket.target(&t.state, "application/octet-stream");
    let (s, v) = t.put_bytes(&url, b"abc".to_vec()).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("sha256_mismatch")));
}

#[tokio::test]
async fn backup_meta_reports_schema_and_counts() {
    let t = TestApp::new().await;
    t.register("gina").await;
    let meta = kachd_server::db::backup_meta(&t.state.db).await.unwrap();
    assert_eq!(meta["upToDate"], true);
    assert_eq!(meta["tables"]["users"], 1);
    assert_eq!(meta["tables"]["user_sessions"], 1);
    for table in kachd_server::db::TABLES {
        assert!(meta["tables"][*table].is_i64(), "table {table} exists after migrations");
    }
    kachd_server::routes::run_maintenance(&t.state).await.unwrap();
}
