//! In-process fan-out hub for WebSocket connections.
//!
//! Connections subscribe to [`Topic`]s; every authenticated connection is
//! implicitly subscribed to its own `Topic::User`. Publishing to several topics
//! delivers each event at most once per connection.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
};

use kachd_protocol::realtime::WsServerEvent;
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Topic {
    User(Uuid),
    Channel(Uuid),
    Conversation(Uuid),
    Community(Uuid),
}

/// Messages delivered to a connection's writer task.
#[derive(Debug, Clone)]
pub enum Outbound {
    Event(Arc<str>),
    Close(&'static str),
}

/// Per-connection outbound queue depth; slow consumers beyond it are dropped.
pub const OUTBOUND_QUEUE: usize = 512;

struct Conn {
    user_id: Uuid,
    session_id: Uuid,
    tx: mpsc::Sender<Outbound>,
    topics: HashSet<Topic>,
}

#[derive(Default)]
struct HubState {
    conns: HashMap<u64, Conn>,
    topics: HashMap<Topic, HashSet<u64>>,
}

#[derive(Clone, Default)]
pub struct Hub {
    state: Arc<RwLock<HubState>>,
    next_id: Arc<AtomicU64>,
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a connection, auto-subscribing it to its user topic.
    pub fn register(&self, user_id: Uuid, session_id: Uuid, tx: mpsc::Sender<Outbound>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut st = self.state.write().expect("hub lock");
        let topic = Topic::User(user_id);
        st.conns.insert(id, Conn { user_id, session_id, tx, topics: HashSet::from([topic]) });
        st.topics.entry(topic).or_default().insert(id);
        id
    }

    /// Removes a connection. Returns `true` if it was the user's last connection.
    pub fn unregister(&self, conn_id: u64) -> bool {
        let mut st = self.state.write().expect("hub lock");
        let Some(conn) = st.conns.remove(&conn_id) else { return false };
        for t in &conn.topics {
            if let Some(set) = st.topics.get_mut(t) {
                set.remove(&conn_id);
                if set.is_empty() {
                    st.topics.remove(t);
                }
            }
        }
        // Connections being closed have no topics left; they do not count as online.
        !st.conns.values().any(|c| c.user_id == conn.user_id && !c.topics.is_empty())
    }

    pub fn subscribe(&self, conn_id: u64, topics: impl IntoIterator<Item = Topic>) {
        let mut st = self.state.write().expect("hub lock");
        let topics: Vec<Topic> = topics.into_iter().collect();
        let Some(conn) = st.conns.get_mut(&conn_id) else { return };
        conn.topics.extend(topics.iter().copied());
        for t in topics {
            st.topics.entry(t).or_default().insert(conn_id);
        }
    }

    /// Subscribes every live connection of `user_id` to `topics` (new community,
    /// channel or conversation the user can now see). Closing connections are skipped.
    pub fn subscribe_user(&self, user_id: Uuid, topics: impl IntoIterator<Item = Topic>) {
        let topics: Vec<Topic> = topics.into_iter().collect();
        if topics.is_empty() {
            return;
        }
        let mut st = self.state.write().expect("hub lock");
        let ids: Vec<u64> = st
            .conns
            .iter()
            .filter(|(_, c)| c.user_id == user_id && !c.topics.is_empty())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(conn) = st.conns.get_mut(&id) {
                conn.topics.extend(topics.iter().copied());
            }
            for t in &topics {
                st.topics.entry(*t).or_default().insert(id);
            }
        }
    }

    pub fn unsubscribe(&self, conn_id: u64, topics: impl IntoIterator<Item = Topic>) {
        let mut st = self.state.write().expect("hub lock");
        let topics: Vec<Topic> = topics.into_iter().filter(|t| !matches!(t, Topic::User(_))).collect();
        if let Some(conn) = st.conns.get_mut(&conn_id) {
            for t in &topics {
                conn.topics.remove(t);
            }
        }
        for t in topics {
            if let Some(set) = st.topics.get_mut(&t) {
                set.remove(&conn_id);
                if set.is_empty() {
                    st.topics.remove(&t);
                }
            }
        }
    }

    /// Drops every subscription `user_id` holds on `topics` (kick/ban/leave/permission change).
    pub fn revoke_user_topics(&self, user_id: Uuid, topics: &[Topic]) {
        let conn_ids: Vec<u64> = {
            let st = self.state.read().expect("hub lock");
            st.conns.iter().filter(|(_, c)| c.user_id == user_id).map(|(id, _)| *id).collect()
        };
        for id in conn_ids {
            self.unsubscribe(id, topics.iter().copied());
        }
    }

    /// Users currently subscribed to a topic (used to re-validate access after permission changes).
    pub fn subscribers(&self, topic: Topic) -> Vec<Uuid> {
        let st = self.state.read().expect("hub lock");
        let mut users: Vec<Uuid> = st
            .topics
            .get(&topic)
            .map(|ids| ids.iter().filter_map(|id| st.conns.get(id).map(|c| c.user_id)).collect())
            .unwrap_or_default();
        users.sort();
        users.dedup();
        users
    }

    /// Delivers `event` to every connection subscribed to any of `topics` (once per connection).
    pub fn publish(&self, topics: &[Topic], event: &WsServerEvent) {
        self.publish_filtered(topics, event, |_| true);
    }

    /// Like [`publish`](Self::publish) but skips connections whose user fails `keep`.
    pub fn publish_filtered(&self, topics: &[Topic], event: &WsServerEvent, keep: impl Fn(Uuid) -> bool) {
        let payload: Arc<str> = match serde_json::to_string(event) {
            Ok(s) => s.into(),
            Err(e) => {
                tracing::error!(error = %e, "failed to serialize ws event");
                return;
            }
        };
        let targets: Vec<(u64, mpsc::Sender<Outbound>)> = {
            let st = self.state.read().expect("hub lock");
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for t in topics {
                if let Some(ids) = st.topics.get(t) {
                    for id in ids {
                        if seen.insert(*id) {
                            if let Some(c) = st.conns.get(id) {
                                if keep(c.user_id) {
                                    out.push((*id, c.tx.clone()));
                                }
                            }
                        }
                    }
                }
            }
            out
        };
        let mut overflowed = Vec::new();
        for (id, tx) in targets {
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(Outbound::Event(payload.clone())) {
                overflowed.push(id);
            }
        }
        for id in overflowed {
            tracing::warn!(conn = id, "dropping slow websocket consumer");
            self.close_conn(id, "slow_consumer");
        }
    }

    pub fn publish_users(&self, user_ids: &[Uuid], event: &WsServerEvent) {
        let topics: Vec<Topic> = user_ids.iter().map(|u| Topic::User(*u)).collect();
        self.publish(&topics, event);
    }

    fn close_conn(&self, conn_id: u64, reason: &'static str) {
        let tx = {
            let st = self.state.read().expect("hub lock");
            st.conns.get(&conn_id).map(|c| c.tx.clone())
        };
        if let Some(tx) = tx {
            let _ = tx.try_send(Outbound::Close(reason));
        }
        // Detach from every topic immediately (no further deliveries), but leave the
        // connection entry for the socket task's own `unregister`, which decides
        // whether this was the user's last connection (offline presence).
        let mut st = self.state.write().expect("hub lock");
        let topics: Vec<Topic> = st.conns.get_mut(&conn_id).map(|c| c.topics.drain().collect()).unwrap_or_default();
        for t in topics {
            if let Some(set) = st.topics.get_mut(&t) {
                set.remove(&conn_id);
                if set.is_empty() {
                    st.topics.remove(&t);
                }
            }
        }
    }

    /// Closes every connection authenticated with `session_id` (device revoked / logout).
    pub fn disconnect_session(&self, session_id: Uuid) {
        let ids: Vec<u64> = {
            let st = self.state.read().expect("hub lock");
            st.conns.iter().filter(|(_, c)| c.session_id == session_id).map(|(id, _)| *id).collect()
        };
        for id in ids {
            self.close_conn(id, "session_revoked");
        }
    }

    pub fn is_online(&self, user_id: Uuid) -> bool {
        let st = self.state.read().expect("hub lock");
        st.topics.get(&Topic::User(user_id)).is_some_and(|s| !s.is_empty())
    }

    pub fn connection_count(&self) -> usize {
        self.state.read().expect("hub lock").conns.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publishes_once_per_connection_across_topics() {
        let hub = Hub::new();
        let (tx, mut rx) = mpsc::channel(8);
        let u = Uuid::new_v4();
        let ch = Uuid::new_v4();
        let id = hub.register(u, Uuid::new_v4(), tx);
        hub.subscribe(id, [Topic::Channel(ch)]);
        hub.publish(&[Topic::Channel(ch), Topic::User(u)], &WsServerEvent::Pong { ts: 1 });
        assert!(matches!(rx.recv().await, Some(Outbound::Event(_))));
        assert!(rx.try_recv().is_err());
        hub.unsubscribe(id, [Topic::Channel(ch)]);
        hub.publish(&[Topic::Channel(ch)], &WsServerEvent::Pong { ts: 2 });
        assert!(rx.try_recv().is_err());
        assert!(hub.unregister(id));
        assert_eq!(hub.connection_count(), 0);
    }

    #[tokio::test]
    async fn subscribe_user_reaches_every_live_connection() {
        let hub = Hub::new();
        let u = Uuid::new_v4();
        let (tx1, mut rx1) = mpsc::channel(8);
        let (tx2, mut rx2) = mpsc::channel(8);
        let (tx3, mut rx3) = mpsc::channel(8);
        hub.register(u, Uuid::new_v4(), tx1);
        hub.register(u, Uuid::new_v4(), tx2);
        hub.register(Uuid::new_v4(), Uuid::new_v4(), tx3);
        let conv = Uuid::new_v4();
        hub.subscribe_user(u, [Topic::Conversation(conv)]);
        hub.publish(&[Topic::Conversation(conv)], &WsServerEvent::Pong { ts: 1 });
        assert!(matches!(rx1.recv().await, Some(Outbound::Event(_))));
        assert!(matches!(rx2.recv().await, Some(Outbound::Event(_))));
        assert!(rx3.try_recv().is_err());
        assert_eq!(hub.subscribers(Topic::Conversation(conv)), vec![u]);
    }
}
