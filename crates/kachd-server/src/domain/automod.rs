//! AutoMod keyword rules, enforced on every channel message send/edit.
//!
//! A rule `pattern` is a list of keywords/phrases separated by `|`, `,` or newlines.
//! Matching is case-insensitive on whole words (phrase boundaries are
//! non-alphanumeric characters), so `ass` does not match `class`.
//! A trailing `*` makes a keyword a prefix match (`spam*` matches `spammer`).

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutomodOutcome {
    /// Content should be stored but flagged for moderator review.
    pub flagged: bool,
    /// The author should be timed out (rule action `timeout`); message is blocked.
    pub timeout_rule: Option<String>,
}

pub fn keywords(pattern: &str) -> Vec<String> {
    pattern
        .split(['|', ',', '\n'])
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty() && k != "*")
        .collect()
}

pub fn matches(pattern: &str, content: &str) -> bool {
    let hay = content.to_lowercase();
    keywords(pattern).iter().any(|k| contains_word(&hay, k))
}

fn contains_word(hay: &str, kw: &str) -> bool {
    let (kw, prefix) = match kw.strip_suffix('*') {
        Some(k) => (k, true),
        None => (kw, false),
    };
    if kw.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = hay[start..].find(kw) {
        let i = start + pos;
        let end = i + kw.len();
        let before_ok = hay[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric());
        let after_ok = prefix || hay[end..].chars().next().is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = i + hay[i..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Evaluates enabled rules. `block` rules reject with `400 automod_blocked`;
/// `timeout` rules reject and report the rule so the caller can time the author out.
pub async fn evaluate(db: &PgPool, community_id: Uuid, content: &str) -> ApiResult<AutomodOutcome> {
    let rules: Vec<(String, String, String)> =
        sqlx::query_as("SELECT name, pattern, action FROM automod_rules WHERE community_id = $1 AND enabled")
            .bind(community_id)
            .fetch_all(db)
            .await?;
    let mut outcome = AutomodOutcome::default();
    for (name, pattern, action) in rules {
        if !matches(&pattern, content) {
            continue;
        }
        match action.as_str() {
            "block" => {
                return Err(ApiError::invalid(
                    "automod_blocked",
                    format!("Message blocked by AutoMod rule \"{name}\""),
                ))
            }
            "timeout" => outcome.timeout_rule = Some(name),
            _ => outcome.flagged = true,
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_boundaries() {
        assert!(matches("badword", "this has a BadWord in it"));
        assert!(!matches("ass", "first class"));
        assert!(matches("spam*", "spammer detected"));
        assert!(matches("buy now|free money", "get FREE MONEY today"));
        assert!(!matches("", "anything"));
    }
}
