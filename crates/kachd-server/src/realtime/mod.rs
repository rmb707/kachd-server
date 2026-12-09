//! Built-in WebSocket realtime: fan-out hub + `/api/v1/ws` endpoint.

pub mod hub;
pub mod subscriptions;
pub mod ws;

pub use hub::{Hub, Outbound, Topic};
