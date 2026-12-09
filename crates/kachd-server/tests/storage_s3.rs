//! Real S3-compatible storage round trip (MinIO / R2 / AWS).
//!
//! Runs only when `KACHD_TEST_S3_ENDPOINT` is set, e.g.:
//!   docker run -d -p 9000:8333 -v $PWD/s3.json:/etc/s3.json chrislusf/seaweedfs server -dir=/data -s3 -s3.config=/etc/s3.json
//!   KACHD_TEST_S3_ENDPOINT=http://127.0.0.1:9000 KACHD_TEST_S3_KEY=kachd KACHD_TEST_S3_SECRET=kachdsecret \
//!     cargo test -p kachd-server --test storage_s3
//! The bucket (`KACHD_TEST_S3_BUCKET`, default `kachd-test`) is created if missing.

use chrono::Utc;
use kachd_server::{
    config::S3Config,
    storage::{presign, Storage},
};

fn s3_config() -> Option<S3Config> {
    let endpoint = std::env::var("KACHD_TEST_S3_ENDPOINT").ok()?;
    Some(S3Config {
        bucket: std::env::var("KACHD_TEST_S3_BUCKET").unwrap_or_else(|_| "kachd-test".into()),
        region: std::env::var("KACHD_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".into()),
        endpoint,
        access_key_id: std::env::var("KACHD_TEST_S3_KEY").unwrap_or_else(|_| "kachd".into()),
        secret_access_key: std::env::var("KACHD_TEST_S3_SECRET").unwrap_or_else(|_| "kachdsecret".into()),
        path_style: true,
    })
}

#[tokio::test]
async fn presigned_put_head_get_delete_against_real_s3() {
    let Some(cfg) = s3_config() else {
        eprintln!("skipping: KACHD_TEST_S3_ENDPOINT not set");
        return;
    };
    let http = reqwest::Client::new();
    // Create the bucket via a presigned PUT on the bucket itself (empty key).
    let bucket_url = presign(&cfg, "PUT", "", 300, Utc::now());
    let r = http.put(&bucket_url).send().await.unwrap();
    assert!(r.status().is_success() || r.status() == reqwest::StatusCode::CONFLICT, "create bucket: {}", r.status());

    let storage = Storage::S3(std::sync::Arc::new(cfg.clone()));
    let key = Storage::new_key("attachments");
    let body = b"kachd s3 roundtrip".to_vec();
    let (url, method) = storage.upload_target("https://unused", "tok", &key, "text/plain");
    assert_eq!(method, "PUT");
    let r = http.put(&url).body(body.clone()).send().await.unwrap();
    assert!(r.status().is_success(), "presigned PUT: {} {}", r.status(), r.text().await.unwrap_or_default());

    storage.verify_remote(&http, &key, body.len() as i64).await.expect("HEAD verifies size");
    assert!(storage.verify_remote(&http, &key, 1).await.is_err(), "size mismatch detected");

    let resp = storage.download_response(&key, "f.txt", "text/plain").await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::FOUND);
    let loc = resp.headers()[axum::http::header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(http.get(&loc).send().await.unwrap().bytes().await.unwrap().to_vec(), body);

    storage.delete(&http, &key).await;
    assert!(storage.verify_remote(&http, &key, body.len() as i64).await.is_err(), "deleted");
}
