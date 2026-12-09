//! Vault: upload/download authorization, sharing, reports, free claims, and paid
//! offers through a mock Stripe API with signed webhooks.

mod common;

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    routing::post,
    Json, Router,
};
use common::{uuid, TestApp, TestUser};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

/// Creates a vault file and uploads `bytes` through the returned upload URL.
async fn create_and_upload(t: &TestApp, owner: &TestUser, body: Value, bytes: &[u8]) -> Value {
    let created = t.ok(Method::POST, "/api/v1/vault/files", &owner.token, Some(body)).await;
    assert_eq!(created["file"]["status"], "pending");
    assert_eq!(created["file"]["canDownload"], false);
    let (s, v) = t.put_bytes(created["uploadUrl"].as_str().unwrap(), bytes.to_vec()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["kind"], "vault_file");
    let id = created["file"]["id"].as_str().unwrap();
    t.ok(Method::POST, &format!("/api/v1/vault/files/{id}/confirm"), &owner.token, Some(json!({}))).await
}

#[tokio::test]
async fn vault_upload_download_share_report_and_free_claims() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let (community, general) = t.community(&alice, "Library").await;
    t.join(&bob, community).await;

    // Placement + permission checks.
    let base = json!({"title":"Guide","filename":"../../guide.pdf","contentType":"application/pdf","sizeBytes":11});
    let mut b = base.clone();
    b["priceCents"] = json!(500);
    let (s, v) = t.post("/api/v1/vault/files", &alice.token, b).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("community_required")));
    let mut b = base.clone();
    b["communityId"] = json!(community);
    let (s, _) = t.post("/api/v1/vault/files", &carol.token, b.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "non-members cannot publish to a community");
    let mut too_big = base.clone();
    too_big["sizeBytes"] = json!(t.state.config.max_upload_bytes + 1);
    let (s, _) = t.post("/api/v1/vault/files", &alice.token, too_big).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    sqlx::query("UPDATE community_members SET role = 'viewer' WHERE user_id = $1").bind(bob.id).execute(&t.state.db).await.unwrap();
    let (s, _) = t.post("/api/v1/vault/files", &bob.token, b.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "viewers lack UPLOAD_FILES");
    let mut priced = b.clone();
    priced["priceCents"] = json!(100);
    sqlx::query("UPDATE community_members SET role = 'member' WHERE user_id = $1").bind(bob.id).execute(&t.state.db).await.unwrap();
    let (s, _) = t.post("/api/v1/vault/files", &bob.token, priced).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "members lack SELL_CONTENT");

    // Before upload: no download, confirm refuses.
    let pending = t.ok(Method::POST, "/api/v1/vault/files", &alice.token, Some(b.clone())).await;
    let pid = pending["file"]["id"].as_str().unwrap().to_string();
    assert_eq!(pending["file"]["filename"], "guide.pdf", "client paths are reduced to a basename");
    let (s, _) = t.post(&format!("/api/v1/vault/files/{pid}/confirm"), &alice.token, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = t.get(&format!("/api/v1/vault/files/{pid}/download"), &alice.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Free community file: full flow.
    let bytes = b"hello vault";
    let f = create_and_upload(&t, &alice, b.clone(), bytes).await;
    let fid = f["id"].as_str().unwrap().to_string();
    assert_eq!((f["status"].clone(), f["canDownload"].clone()), (json!("approved"), json!(true)));
    assert_eq!((f["communityName"].clone(), f["ownerUsername"].clone()), (json!("Library"), json!("alice")));
    let (s, _, got) = t.get_bytes(&format!("/api/v1/vault/files/{fid}/download"), &alice.token).await;
    assert_eq!((s, got.as_slice()), (StatusCode::OK, &bytes[..]));
    let (s, h, got) = t.get_bytes(&format!("/api/v1/vault/files/{fid}/download"), &bob.token).await;
    assert_eq!((s, got.as_slice()), (StatusCode::OK, &bytes[..]));
    assert_eq!(h["content-type"], "application/pdf");
    let seen = t.ok(Method::GET, &format!("/api/v1/vault/files/{fid}"), &bob.token, None).await;
    assert_eq!((seen["downloadCount"].clone(), seen["canDownload"].clone()), (json!(1), json!(true)));
    // Outsiders cannot see or fetch it.
    let (s, _) = t.get(&format!("/api/v1/vault/files/{fid}"), &carol.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = t.get_bytes(&format!("/api/v1/vault/files/{fid}/download"), &carol.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let list = t.ok(Method::GET, "/api/v1/vault/files", &carol.token, None).await;
    assert!(list.as_array().unwrap().is_empty());
    let list = t.ok(Method::GET, "/api/v1/vault/files", &bob.token, None).await;
    assert_eq!(list.as_array().unwrap().len(), 1, "pending files of others are hidden");
    assert!(t.ok(Method::GET, "/api/v1/vault/files?scope=mine", &bob.token, None).await.as_array().unwrap().is_empty());
    assert_eq!(t.ok(Method::GET, "/api/v1/vault/files?scope=mine", &alice.token, None).await.as_array().unwrap().len(), 2);

    // Free claim → purchase record with file id + canDownload; idempotent; owner cannot buy.
    let p = t.ok(Method::POST, &format!("/api/v1/vault/offers/{fid}/purchase"), &bob.token, Some(json!({}))).await;
    assert_eq!((p["status"].clone(), p["checkoutUrl"].clone()), (json!("completed"), Value::Null));
    let p2 = t.ok(Method::POST, &format!("/api/v1/vault/offers/{fid}/purchase"), &bob.token, Some(json!({}))).await;
    assert_eq!(p2["purchaseId"], p["purchaseId"]);
    let (s, v) = t.post(&format!("/api/v1/vault/offers/{fid}/purchase"), &alice.token, json!({})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("own_file")));
    let (s, _) = t.post(&format!("/api/v1/vault/offers/{fid}/purchase"), &carol.token, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let purchases = t.ok(Method::GET, "/api/v1/vault/purchases", &bob.token, None).await;
    assert_eq!(purchases[0]["fileId"], fid.as_str());
    assert_eq!((purchases[0]["canDownload"].clone(), purchases[0]["amountCents"].clone()), (json!(true), json!(0)));
    let sales = t.ok(Method::GET, "/api/v1/vault/sales", &alice.token, None).await;
    assert_eq!(sales[0]["buyerUsername"], "bob");

    // Share posts a channel message.
    let m = t
        .ok(Method::POST, &format!("/api/v1/vault/files/{fid}/share"), &bob.token, Some(json!({"channelId":general,"caption":"Read this"})))
        .await;
    assert!(m["content"].as_str().unwrap().starts_with("Read this\n📎 Guide"));
    assert_eq!(uuid(&m["channelId"]), general);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE channel_id = $1 AND author_id = $2")
        .bind(general)
        .bind(bob.id)
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    let (s, _) = t.post(&format!("/api/v1/vault/files/{fid}/share"), &carol.token, json!({"channelId":general})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Report.
    let r = t
        .ok(Method::POST, &format!("/api/v1/vault/files/{fid}/report"), &bob.token, Some(json!({"reason":"spam","details":"not a guide"})))
        .await;
    assert_eq!((r["targetType"].clone(), r["status"].clone()), (json!("file"), json!("open")));
    assert_eq!(uuid(&r["communityId"]), community);
    let (s, _) = t.post(&format!("/api/v1/vault/files/{fid}/report"), &alice.token, json!({"reason":"x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post(&format!("/api/v1/vault/files/{fid}/report"), &bob.token, json!({"reason":""})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Paid offer without Stripe: cleanly disabled; buyer cannot download.
    let mut paid = b.clone();
    paid["priceCents"] = json!(500);
    paid["title"] = json!("Premium");
    paid["sizeBytes"] = json!(13);
    let pf = create_and_upload(&t, &alice, paid, b"premium bytes").await;
    let pfid = pf["id"].as_str().unwrap().to_string();
    let (s, v) = t.post(&format!("/api/v1/vault/offers/{pfid}/purchase"), &bob.token, json!({})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("stripe_not_configured")));
    let (s, v) = t.get(&format!("/api/v1/vault/files/{pfid}/download"), &bob.token).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("download_forbidden")));
    let item = t.ok(Method::GET, &format!("/api/v1/vault/files/{pfid}"), &bob.token, None).await;
    assert_eq!((item["canDownload"].clone(), item["priceCents"].clone()), (json!(false), json!(500)));
    let (s, v) = t.call(Method::POST, "/api/v1/vault/stripe/webhook", None, Some(json!({}))).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::SERVICE_UNAVAILABLE, json!("stripe_not_configured")));

    // Edit (owner only) and moderation removal / owner deletion.
    let (s, _) = t.patch(&format!("/api/v1/vault/files/{fid}"), &bob.token, json!({"title":"Mine now"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let e = t.ok(Method::PATCH, &format!("/api/v1/vault/files/{fid}"), &alice.token, Some(json!({"title":"Guide v2","description":"Updated"}))).await;
    assert_eq!((e["title"].clone(), e["description"].clone()), (json!("Guide v2"), json!("Updated")));
    let (s, _) = t.delete(&format!("/api/v1/vault/files/{pfid}"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE community_members SET role = 'moderator' WHERE user_id = $1").bind(bob.id).execute(&t.state.db).await.unwrap();
    let d = t.ok(Method::DELETE, &format!("/api/v1/vault/files/{fid}"), &bob.token, None).await;
    assert_eq!(d["removed"], true);
    let p = t.ok(Method::GET, "/api/v1/vault/purchases", &bob.token, None).await;
    assert_eq!(p[0]["canDownload"], false, "removed files cannot be downloaded");
    let key: String = sqlx::query_scalar("SELECT storage_key FROM vault_files WHERE id = $1")
        .bind(uuid(&json!(pfid)))
        .fetch_one(&t.state.db)
        .await
        .unwrap();
    t.ok(Method::DELETE, &format!("/api/v1/vault/files/{pfid}"), &alice.token, None).await;
    let (s, _) = t.get(&format!("/api/v1/vault/files/{pfid}"), &alice.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(!t.state.storage.local_path(&key).unwrap().exists(), "owner deletion removes the stored object");
}

fn sign(secret: &str, payload: &str, ts: i64) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}.{payload}").as_bytes());
    format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()))
}

async fn webhook(t: &TestApp, payload: &str, signature: &str) -> (StatusCode, Value) {
    let res = t
        .raw(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", signature)
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await;
    let status = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn paid_offer_via_mock_stripe_checkout_and_signed_webhook() {
    // Mock Stripe API capturing the checkout form.
    let captured: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let cap = captured.clone();
    let mock = Router::new().route(
        "/v1/checkout/sessions",
        post(move |headers: axum::http::HeaderMap, body: String| {
            let cap = cap.clone();
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                *cap.lock().unwrap() = Some((auth, body));
                Json(json!({"id":"cs_test_123","url":"https://checkout.stripe.test/c/cs_test_123"}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let t = TestApp::with_config(move |c| {
        c.stripe = Some(kachd_server::config::StripeConfig {
            secret_key: "sk_test_kachd".into(),
            webhook_secret: Some("whsec_kachd".into()),
            api_base,
        });
    })
    .await;
    let (_, d) = t.call(Method::GET, "/.well-known/kachd-instance", None, None).await;
    assert_eq!(d["data"]["features"]["vaultCommerce"], true);
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let (community, _) = t.community(&alice, "Shop").await;
    t.join(&bob, community).await;
    let f = create_and_upload(
        &t,
        &alice,
        json!({"title":"Sample pack","filename":"pack.zip","contentType":"application/zip","sizeBytes":4,"priceCents":500,"currency":"EUR","communityId":community}),
        b"PK\x03\x04",
    )
    .await;
    let fid = f["id"].as_str().unwrap().to_string();
    assert_eq!(f["currency"], "eur");

    let p = t.ok(Method::POST, &format!("/api/v1/vault/offers/{fid}/purchase"), &bob.token, Some(json!({}))).await;
    assert_eq!(p["status"], "pending");
    assert_eq!(p["checkoutUrl"], "https://checkout.stripe.test/c/cs_test_123");
    let purchase_id = p["purchaseId"].as_str().unwrap().to_string();
    let (auth, form) = captured.lock().unwrap().clone().expect("stripe called");
    assert_eq!(auth, "Bearer sk_test_kachd");
    let pairs: std::collections::HashMap<String, String> = url::form_urlencoded::parse(form.as_bytes()).into_owned().collect();
    assert_eq!(pairs["mode"], "payment");
    assert_eq!(pairs["line_items[0][price_data][unit_amount]"], "500");
    assert_eq!(pairs["line_items[0][price_data][currency]"], "eur");
    assert_eq!(pairs["client_reference_id"], purchase_id);
    let (s, _) = t.get(&format!("/api/v1/vault/files/{fid}/download"), &bob.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "pending purchases do not unlock downloads");
    let purchases = t.ok(Method::GET, "/api/v1/vault/purchases", &bob.token, None).await;
    assert_eq!((purchases[0]["status"].clone(), purchases[0]["canDownload"].clone()), (json!("pending"), json!(false)));

    let event = json!({
        "id": "evt_1",
        "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_test_123", "client_reference_id": purchase_id, "payment_status": "paid"}}
    })
    .to_string();
    let now = chrono::Utc::now().timestamp();
    // Bad signature, wrong secret and stale timestamps are rejected.
    let (s, v) = webhook(&t, &event, "t=1,v1=deadbeef").await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_signature")));
    let (s, _) = webhook(&t, &event, &sign("whsec_wrong", &event, now)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = webhook(&t, &event, &sign("whsec_kachd", &event, now - 3600)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = webhook(&t, &event.replace("paid", "unpaid"), &sign("whsec_kachd", &event, now)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "payload tampering invalidates the signature");

    let (s, v) = webhook(&t, &event, &sign("whsec_kachd", &event, now)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["completed"], 1);
    let (_, v) = webhook(&t, &event, &sign("whsec_kachd", &event, now)).await;
    assert_eq!(v["data"]["completed"], 0, "webhook delivery is idempotent");

    let purchases = t.ok(Method::GET, "/api/v1/vault/purchases", &bob.token, None).await;
    assert_eq!((purchases[0]["status"].clone(), purchases[0]["canDownload"].clone()), (json!("completed"), json!(true)));
    assert_eq!(purchases[0]["amountCents"], 500);
    let (s, _, got) = t.get_bytes(&format!("/api/v1/vault/files/{fid}/download"), &bob.token).await;
    assert_eq!((s, got.as_slice()), (StatusCode::OK, &b"PK\x03\x04"[..]));
    let sales = t.ok(Method::GET, "/api/v1/vault/sales", &alice.token, None).await;
    assert_eq!((sales[0]["status"].clone(), sales[0]["amountCents"].clone()), (json!("completed"), json!(500)));
    // A completed purchase short-circuits re-purchase.
    let again = t.ok(Method::POST, &format!("/api/v1/vault/offers/{fid}/purchase"), &bob.token, Some(json!({}))).await;
    assert_eq!((again["status"].clone(), again["purchaseId"].clone()), (json!("completed"), json!(purchase_id)));
}
