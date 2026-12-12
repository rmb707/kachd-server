//! Provider substitute: record only opaque routing IDs and the platform.
use futures_util::future::BoxFuture;
use kachd_server::push::{Delivery, Outcome, Transport};
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Default, Debug)]
pub struct Capture {
    pub sent: Mutex<Vec<(Uuid, Uuid, String)>>,
    pub next: Mutex<Option<Outcome>>,
}
impl Transport for Capture {
    fn supports(&self, p: &str) -> bool {
        matches!(p, "ios" | "android" | "macos")
    }
    fn deliver<'a>(&'a self, d: &'a Delivery) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            self.sent
                .lock()
                .unwrap()
                .push((d.device_id, d.notification_id, d.platform.clone()));
            self.next
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Outcome::Delivered)
        })
    }
}
