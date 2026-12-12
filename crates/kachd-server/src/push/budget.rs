//! Reserve an attempt before any relay I/O. Immutable empty markers on a
//! shared volume survive crashes, retries and concurrent processes. No
//! recipient identifiers or credentials are recorded. Never refund a slot.
use anyhow::{ensure, Result};
use std::{fs::File, io::ErrorKind, path::PathBuf};

#[derive(Clone)]
pub(super) struct Budget {
    dir: PathBuf,
    limit: u32,
}

impl Budget {
    pub(super) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        match (
            get("KACHD_PUSH_RELAY_LEDGER"),
            get("KACHD_PUSH_RELAY_DAILY_LIMIT"),
        ) {
            (None, None) => Ok(None),
            (Some(dir), Some(limit)) => {
                let dir = PathBuf::from(dir);
                let limit: u32 = limit.parse()?;
                ensure!(
                    dir.is_absolute() && dir.is_dir() && (1..=10000).contains(&limit),
                    "expected existing absolute relay ledger directory and daily limit 1..10000"
                );
                Ok(Some(Self { dir, limit }))
            }
            _ => anyhow::bail!("relay budget requires ledger directory and daily limit together"),
        }
    }

    pub(super) async fn reserve(&self) -> bool {
        let budget = self.clone();
        tokio::task::spawn_blocking(move || {
            let day = chrono::Utc::now().date_naive();
            budget.claim(day).unwrap_or(false) && chrono::Utc::now().date_naive() == day
        })
        .await
        .unwrap_or(false)
    }

    fn claim(&self, day: chrono::NaiveDate) -> std::io::Result<bool> {
        let directory = File::open(&self.dir)?;
        // Slots are filled contiguously, so binary search for the first unused
        // slot; create_new, not the search, arbitrates competing writers.
        let path = |slot| self.dir.join(format!("{day}-{slot}"));
        let (mut lo, mut hi) = (0, self.limit);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if path(mid).try_exists()? {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for slot in lo..self.limit {
            match File::create_new(path(slot)) {
                Ok(marker) => {
                    marker.sync_all()?;
                    directory.sync_all()?;
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn concurrent_attempts_restart_rollover_and_missing_storage() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        let load = || {
            Budget::from_lookup(|n| match n {
                "KACHD_PUSH_RELAY_LEDGER" => Some(dir.to_str().unwrap().to_owned()),
                "KACHD_PUSH_RELAY_DAILY_LIMIT" => Some("5".into()),
                _ => None,
            })
            .unwrap()
            .unwrap()
        };
        let day = chrono::Utc::now().date_naive();
        let attempts = (0..32).map(|_| {
            let b = load();
            async move { b.reserve().await }
        });
        let results = futures_util::future::join_all(attempts).await;
        assert_eq!(results.into_iter().filter(|&v| v).count(), 5);
        let b = load();
        assert!(!b.reserve().await);
        assert!(b.claim(day.succ_opt().unwrap()).unwrap());
        assert!(!b.claim(day).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!b.reserve().await);
        assert!(Budget::from_lookup(|name| name.ends_with("LIMIT").then(|| "2".into())).is_err());
    }
}
