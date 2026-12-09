//! Shared protocol types for the Kachd open-source Rust server and native Rust clients.

pub mod auth;
pub mod community;
pub mod discovery;
pub mod dm;
pub mod envelope;
pub mod ffi;
pub mod messaging;
pub mod notifications;
pub mod permissions;
pub mod realtime;
pub mod secure;
pub mod vault;
pub mod voice;

pub use envelope::{ApiEnvelope, ApiErrorBody, Page};
pub use permissions::{ChannelOverride, Permission, RolePermissions};
