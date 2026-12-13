use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::backend::Flow;
use crate::go_router::connect_abstract;
use crate::routing::Target;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    url: String,
    #[serde(default)]
    deduplication: u64,
}

impl WebhookConfig {
    pub(crate) fn new(url: String, deduplication: u64) -> Self {
        Self { url, deduplication }
    }
}

const MAX_SEEN: usize = 4096;

pub struct Webhook {
    address: String,
    path: String,
    dedup: Duration,
    seen: Mutex<HashMap<String, Instant>>,
    slots: Arc<Semaphore>,
    last_sweep: Mutex<Option<Instant>>,
}

impl Webhook {
    pub fn compile(config: WebhookConfig) -> Result<Self> {
        let (address, path) = config
            .url
            .strip_prefix('@')
            .and_then(|url| url.split_once(':'))
            .context("expected Remnanode webhook socket")?;
        ensure!(
            !address.is_empty()
                && path.starts_with("/internal/webhook?")
                && !path.contains(['\r', '\n', ' ']),
            "invalid Remnanode webhook path"
        );
        Ok(Self {
            address: address.into(),
            path: path.into(),
            dedup: Duration::from_secs(config.deduplication),
            seen: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(64)),
            last_sweep: Mutex::new(None),
        })
    }

    /// Records `email` and reports whether it was already seen within the
    /// deduplication window. The table is bounded; when full, expired entries
    /// are swept (at most once per window) and then the oldest one is evicted.
    fn is_duplicate(&self, email: &str, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen
            .get(email)
            .is_some_and(|last| now.duration_since(*last) < self.dedup)
        {
            return true;
        }
        if seen.len() >= MAX_SEEN {
            let mut last_sweep = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if last_sweep.is_none_or(|prev| now.duration_since(prev) >= self.dedup) {
                seen.retain(|_, last| now.duration_since(*last) < self.dedup);
                *last_sweep = Some(now);
            }
            if seen.len() >= MAX_SEEN
                && let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(k, _)| k.clone())
            {
                seen.remove(&oldest);
            }
        }
        seen.insert(email.into(), now);
        false
    }

    pub fn fire(
        &self,
        flow: Flow<'_>,
        protocol: &str,
        network: &str,
        original: &Target,
        route: &Target,
        tag: &str,
    ) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            crate::log::emit(
                crate::log::Level::Warning,
                "Remnanode route webhook dropped: too many in flight",
            );
            return;
        };
        // Xray does not deduplicate flows without an e-mail.
        if !self.dedup.is_zero() && !flow.email.is_empty() {
            let now = Instant::now();
            if self.is_duplicate(flow.email, now) {
                return;
            }
        }
        let body = json!({
            "email": flow.email, "level": 0, "protocol": protocol, "network": network,
            "source": format!("{network}:{}", flow.peer),
            "destination": format!("{network}:{}", route.authority()),
            "originalTarget": format!("{network}:{}", original.authority()),
            "routeTarget": format!("{network}:{}", route.authority()),
            "inboundTag": crate::state::display_tag(flow.inbound), "inboundName": "vless",
            "inboundLocal": format!("{network}:{}", flow.listener),
            "outboundTag": tag,
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        })
        .to_string();
        let address = self.address.clone();
        let path = self.path.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let send = async {
                let mut stream = connect_abstract(&address).await?;
                let header = format!(
                    "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).await?;
                stream.write_all(body.as_bytes()).await?;
                let mut response = [0; 12];
                stream.read_exact(&mut response).await?;
                ensure!(
                    &response[..7] == b"HTTP/1." && response[9] == b'2',
                    "Remnanode rejected webhook"
                );
                Ok::<_, anyhow::Error>(())
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), send).await,
                Ok(Ok(()))
            ) {
                crate::log::emit(crate::log::Level::Warning, "Remnanode route webhook failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn webhook(dedup: u64) -> Webhook {
        Webhook::compile(WebhookConfig::new(
            "@sock:/internal/webhook?token=x".into(),
            dedup,
        ))
        .unwrap()
    }

    #[test]
    fn duplicate_email_is_suppressed_within_the_window() {
        let hook = webhook(60);
        let now = Instant::now();
        assert!(!hook.is_duplicate("a@test", now));
        assert!(hook.is_duplicate("a@test", now));
        assert!(!hook.is_duplicate("b@test", now));
    }

    #[test]
    fn full_table_evicts_the_oldest_instead_of_losing_dedup() {
        let hook = webhook(3600);
        let start = Instant::now();
        for n in 0..MAX_SEEN {
            assert!(!hook.is_duplicate(&format!("u{n}@test"), start));
        }
        assert!(!hook.is_duplicate("new@test", start));
        assert!(
            hook.is_duplicate("new@test", start),
            "new e-mail must be deduplicated"
        );
        assert_eq!(hook.seen.lock().unwrap().len(), MAX_SEEN);
    }
}
