//! Xray's balancers and the observatory that measures their outbounds.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::backend::{Backend, Tunnel, dial};
use crate::routing::{Host, Router, Target};
use crate::tls_stream::TlsStream;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_URL: &str = "https://www.google.com/generate_204";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BalancerConfig {
    tag: String,
    selector: Vec<String>,
    #[serde(default)]
    fallback_tag: String,
    #[serde(default)]
    strategy: Option<StrategyConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategyConfig {
    #[serde(rename = "type", default)]
    kind: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Strategy {
    Random,
    RoundRobin,
    LeastPing,
}

pub struct Balancer {
    /// Sorted, as Xray selects them.
    tags: Vec<String>,
    strategy: Strategy,
    fallback: Option<String>,
    next: AtomicUsize,
}

fn selected<'a>(tags: impl Iterator<Item = &'a String>, selector: &[String]) -> Vec<String> {
    let mut tags: Vec<String> = tags
        .filter(|tag| selector.iter().any(|prefix| tag.starts_with(prefix)))
        .cloned()
        .collect();
    tags.sort();
    tags
}

impl Balancer {
    pub fn compile<'a>(
        config: BalancerConfig,
        outbounds: impl Iterator<Item = &'a String> + Clone,
    ) -> Result<(String, Self)> {
        let strategy = match config
            .strategy
            .map_or_else(String::new, |strategy| strategy.kind)
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "random" => Strategy::Random,
            "roundrobin" => Strategy::RoundRobin,
            "leastping" => Strategy::LeastPing,
            other => bail!("unsupported balancing strategy {other}"),
        };
        ensure!(!config.tag.is_empty(), "balancer without a tag");
        let fallback = Some(config.fallback_tag).filter(|tag| !tag.is_empty());
        if let Some(fallback) = &fallback {
            ensure!(
                outbounds.clone().any(|tag| tag == fallback),
                "unknown balancer fallbackTag"
            );
        }
        Ok((
            config.tag,
            Self {
                tags: selected(outbounds, &config.selector),
                strategy,
                fallback,
                next: AtomicUsize::new(0),
            },
        ))
    }

    /// `None` leaves the choice to the default outbound.
    pub fn pick(&self, observatory: Option<&Observatory>) -> Option<&str> {
        let measured = |tag: &String| observatory.and_then(|observatory| observatory.delay(tag));
        let picked = match self.strategy {
            // Only outbounds that have answered a probe.
            Strategy::LeastPing => self
                .tags
                .iter()
                .filter_map(|tag| Some((measured(tag)??, tag)))
                .min_by_key(|(delay, _)| *delay)
                .map(|(_, tag)| tag),
            strategy => {
                // Dead outbounds are skipped only when there is somewhere to fall back.
                let alive: Vec<&String> = self
                    .tags
                    .iter()
                    .filter(|tag| self.fallback.is_none() || measured(tag) != Some(None))
                    .collect();
                let index = match strategy {
                    Strategy::RoundRobin => self.next.fetch_add(1, Relaxed),
                    _ => {
                        let mut random = [0; 8];
                        aws_lc_rs::rand::fill(&mut random).ok()?;
                        usize::from_ne_bytes(random)
                    }
                };
                alive.get(index.checked_rem(alive.len())?).copied()
            }
        };
        picked.or(self.fallback.as_ref()).map(String::as_str)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservatoryConfig {
    #[serde(default)]
    subject_selector: Vec<String>,
    #[serde(default, alias = "probeURL")]
    probe_url: String,
    #[serde(default)]
    probe_interval: String,
    #[serde(default)]
    enable_concurrency: bool,
}

pub struct Observatory {
    tags: Vec<String>,
    url: String,
    interval: Duration,
    concurrent: bool,
    /// The delay of the last probe, `None` for a failed one.
    status: RwLock<HashMap<String, Option<Duration>>>,
}

/// Go durations as configs write them: "30s", "1m30s", "500ms".
fn duration(text: &str) -> Option<Duration> {
    let mut total = Duration::ZERO;
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let number: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        total += match &rest[..unit] {
            "ms" => Duration::from_millis(number),
            "s" => Duration::from_secs(number),
            "m" => Duration::from_secs(number.checked_mul(60)?),
            "h" => Duration::from_secs(number.checked_mul(3600)?),
            _ => return None,
        };
        rest = &rest[unit..];
    }
    Some(total)
}

impl Observatory {
    pub fn new(config: ObservatoryConfig, outbounds: &[String]) -> Self {
        Self {
            tags: selected(outbounds.iter(), &config.subject_selector),
            url: if config.probe_url.is_empty() {
                PROBE_URL.into()
            } else {
                config.probe_url
            },
            interval: duration(&config.probe_interval)
                .filter(|interval| !interval.is_zero())
                .unwrap_or(Duration::from_secs(10)),
            concurrent: config.enable_concurrency,
            status: RwLock::default(),
        }
    }

    /// `None` before the first probe, `Some(None)` while dead.
    fn delay(&self, tag: &str) -> Option<Option<Duration>> {
        self.status.read().unwrap().get(tag).copied()
    }

    fn record(&self, tag: String, result: Result<Duration>) {
        if let Err(error) = &result {
            eprintln!("outbound {tag} failed its probe: {error:#}");
        }
        self.status.write().unwrap().insert(tag, result.ok());
    }
}

/// Probes the observed outbounds for as long as the core runs.
pub async fn observe(backend: Arc<Backend>) -> Result<()> {
    let Backend::Native(router) = backend.as_ref() else {
        bail!("observatory needs native routing");
    };
    let observatory = router.observatory().context("no observatory")?;
    if observatory.tags.is_empty() {
        eprintln!("observatory: no outbound matches subjectSelector");
        std::future::pending::<()>().await;
    }
    loop {
        if observatory.concurrent {
            let mut probes = JoinSet::new();
            for tag in observatory.tags.clone() {
                let (backend, url) = (backend.clone(), observatory.url.clone());
                probes.spawn(async move {
                    let result = match backend.as_ref() {
                        Backend::Native(router) => probe(router, &tag, &url).await,
                        Backend::Go(_) => Err(anyhow::anyhow!("no native router")),
                    };
                    (tag, result)
                });
            }
            while let Some(done) = probes.join_next().await {
                let (tag, result) = done?;
                observatory.record(tag, result);
            }
            tokio::time::sleep(observatory.interval).await;
        } else {
            for tag in &observatory.tags {
                let result = probe(router, tag, &observatory.url).await;
                observatory.record(tag.clone(), result);
                tokio::time::sleep(observatory.interval).await;
            }
        }
    }
}

/// How long a GET of `url` through the outbound takes.
async fn probe(router: &Router, tag: &str, url: &str) -> Result<Duration> {
    let uri: http::Uri = url.parse().context("invalid probeUrl")?;
    let secure = uri.scheme_str() == Some("https");
    let name = uri.host().context("probeUrl without a host")?.to_owned();
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let target = Target {
        host: name
            .parse()
            .map(Host::Ip)
            .unwrap_or_else(|_| Host::Name(name.clone())),
        port,
    };
    let started = Instant::now();
    timeout(PROBE_TIMEOUT, async {
        let egress = router.egress(tag).context("outbound unavailable")?;
        let addresses = match &egress {
            crate::egress::Egress::Direct(direct) => {
                direct.addresses(router, &target, false).await?
            }
            _ => Vec::new(),
        };
        let stream = dial(router, egress, &target, &addresses).await?;
        let mut stream: Box<dyn Tunnel> = if secure {
            let mut tls =
                rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                    .with_root_certificates(crate::dns::system_roots()?)
                    .with_no_client_auth()?;
            tls.alpn_protocols = vec![b"http/1.1".as_slice().into()];
            let name = rustls::pki_types::ServerName::try_from(name.clone())?;
            Box::new(TlsStream::connect(stream, Arc::new(tls), name).await?)
        } else {
            stream
        };
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut status = [0; 5];
        stream.read_exact(&mut status).await?;
        ensure!(&status == b"HTTP/", "probe answer is not HTTP");
        Ok::<_, anyhow::Error>(started.elapsed())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn balancer(strategy: &str, fallback: &str) -> Balancer {
        let config = serde_json::from_value(serde_json::json!({
            "tag": "b", "selector": ["x-"], "fallbackTag": fallback,
            "strategy": {"type": strategy}}))
        .unwrap();
        let outbounds = ["x-2", "x-1", "other"].map(String::from);
        Balancer::compile(config, outbounds.iter()).unwrap().1
    }

    fn observed(results: &[(&str, Option<u64>)]) -> Observatory {
        let config = serde_json::from_value(serde_json::json!({"subjectSelector": ["x-"]})).unwrap();
        let observatory = Observatory::new(config, &["x-1".into(), "x-2".into()]);
        for (tag, delay) in results {
            let delay = delay.map(Duration::from_millis);
            observatory.status.write().unwrap().insert(tag.to_string(), delay);
        }
        observatory
    }

    #[test]
    fn least_ping_takes_the_fastest_live_outbound() {
        let observatory = observed(&[("x-1", Some(90)), ("x-2", Some(20))]);
        assert_eq!(balancer("leastPing", "other").pick(Some(&observatory)), Some("x-2"));
        let observatory = observed(&[("x-1", None), ("x-2", None)]);
        assert_eq!(balancer("leastPing", "other").pick(Some(&observatory)), Some("other"));
        assert_eq!(balancer("leastPing", "").pick(Some(&observatory)), None);
    }

    #[test]
    fn round_robin_skips_the_dead_only_with_a_fallback() {
        let observatory = observed(&[("x-1", None)]);
        let with = balancer("roundRobin", "other");
        assert_eq!(with.pick(Some(&observatory)), Some("x-2"));
        assert_eq!(with.pick(Some(&observatory)), Some("x-2"));
        let without = balancer("roundRobin", "");
        assert_eq!(without.pick(Some(&observatory)), Some("x-1"));
        assert_eq!(without.pick(Some(&observatory)), Some("x-2"));
    }

    #[test]
    fn parses_go_durations() {
        assert_eq!(duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(duration("soon"), None);
    }
}
