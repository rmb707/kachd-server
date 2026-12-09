//! Server-side automatic topic subscriptions.
//!
//! Native clients should not have to know every channel / conversation id before
//! they receive live events. A connection is subscribed on connect to everything
//! its user can see, and live connections are subscribed again whenever the user
//! gains access to a new community, channel or conversation. Every topic is
//! derived from the same authorization checks as the explicit `subscribe` frame.

use uuid::Uuid;

use super::Topic;
use crate::{error::ApiResult, perms, state::AppState};

/// Every topic `user_id` may currently receive: communities they belong to,
/// channels they can view, and DM / group conversations they participate in.
pub async fn user_topics(state: &AppState, user_id: Uuid) -> ApiResult<Vec<Topic>> {
    let communities: Vec<Uuid> = sqlx::query_scalar("SELECT community_id FROM community_members WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(&state.db)
        .await?;
    let mut topics: Vec<Topic> = communities.into_iter().map(Topic::Community).collect();
    topics.extend(perms::viewable_channels(&state.db, user_id, None).await?.into_iter().map(|(c, _)| Topic::Channel(c.id)));
    let conversations: Vec<Uuid> =
        sqlx::query_scalar("SELECT conversation_id FROM dm_participants WHERE user_id = $1 AND left_at IS NULL")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    topics.extend(conversations.into_iter().map(Topic::Conversation));
    Ok(topics)
}

/// After `user_id` created or joined `community_id`: subscribe their live
/// connections to the community and every channel in it they can view.
pub async fn community_joined(state: &AppState, community_id: Uuid, user_id: Uuid) {
    let result: ApiResult<()> = async {
        let mut topics = vec![Topic::Community(community_id)];
        topics.extend(
            perms::viewable_channels(&state.db, user_id, Some(community_id))
                .await?
                .into_iter()
                .map(|(c, _)| Topic::Channel(c.id)),
        );
        state.hub.subscribe_user(user_id, topics);
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::warn!(error = %e.message, community = %community_id, "auto-subscribe after join failed");
    }
}

/// After a channel is created: every online community member who can view it
/// is subscribed to it.
pub async fn channel_created(state: &AppState, community_id: Uuid, channel_id: Uuid) {
    for user in state.hub.subscribers(Topic::Community(community_id)) {
        if perms::channel_access(&state.db, channel_id, user).await.is_ok() {
            state.hub.subscribe_user(user, [Topic::Channel(channel_id)]);
        }
    }
}

/// After a DM / group conversation is created or members are added.
pub fn conversation_joined(state: &AppState, conversation_id: Uuid, users: &[Uuid]) {
    for user in users {
        state.hub.subscribe_user(*user, [Topic::Conversation(conversation_id)]);
    }
}
