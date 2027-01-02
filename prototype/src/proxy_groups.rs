//! Client subscriptions (`proxy-providers`) and Clash / sing-box `proxy-groups`
//! (`select`, `url-test`, `fallback`, `load-balance`).
//!
//! Provides:
//! - Configuration types [`ProxyGroupConfig`], [`ProxyGroupType`], [`ProxyProviderConfig`],
//!   and [`ProxyProviderKind`] compatible with Clash / sing-box schemas.
//! - Subscription parser ([`parse_subscription`], [`parse_uri`]) supporting base64-encoded
//!   and plain line-separated URI lists for `vless://`, `ss://`, `hysteria2://`, `hy2://`,
//!   `tuic://`, and `anytls://`.
//! - Runtime [`ProxyGroupManager`] with recursive group resolution, cycle protection,
//!   live `select()` switching for Clash API `PUT /proxies/:name`, latency tracking,
//!   and `list_groups()` for `GET /proxies`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

/// Supported proxy-group scheduling strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupType {
    /// Manual selection (switchable at runtime via `PUT /proxies/:name`).
    Select,
    /// Automatically selects the lowest-latency alive proxy within `tolerance_ms`.
    UrlTest,
    /// Picks the first alive proxy in configured order.
    Fallback,
    /// Round-robins across all alive proxies.
    LoadBalance,
}

/// Configuration for a single proxy group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default, alias = "use")]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "default_interval_secs", alias = "interval")]
    pub interval_secs: u64,
    #[serde(default = "default_tolerance_ms", alias = "tolerance")]
    pub tolerance_ms: u32,
    #[serde(default = "default_lazy")]
    pub lazy: bool,
}

fn default_interval_secs() -> u64 {
    300
}

fn default_tolerance_ms() -> u32 {
    150
}

fn default_lazy() -> bool {
    true
}

/// Source kind for a subscription `proxy-provider`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyProviderKind {
    Http,
    File,
}

/// Configuration for a subscription `proxy-provider`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProviderConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyProviderKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_provider_interval_secs", alias = "interval")]
    pub interval_secs: u64,
}

fn default_provider_interval_secs() -> u64 {
    3600
}

// ============================================================================
// Subscription URI parser
// ============================================================================

/// Supported URI schemes in subscription lists.
const SUPPORTED_SCHEMES: &[&str] = &["vless", "ss", "hysteria2", "hy2", "tuic", "anytls"];

/// A single proxy node parsed from a subscription URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNode {
    /// Display name / outbound tag (from `#fragment`, or `scheme://server:port`).
    pub tag: String,
    /// Normalized lowercase scheme (`vless`, `ss`, `hysteria2`, `tuic`, `anytls`).
    pub scheme: String,
    /// Server hostname or IP address (brackets stripped for IPv6).
    pub server: String,
    /// Server port.
    pub port: u16,
    /// Decoded userinfo (e.g. UUID, `method:password`, or password).
    pub user_info: String,
    /// Decoded query parameters.
    pub params: HashMap<String, String>,
    /// Original raw URI line.
    pub raw_uri: String,
}

/// Parse a subscription payload that is either a base64-encoded URI list or a
/// plain line-separated list of proxy URIs.
///
/// Blank lines and `#` comment lines are ignored. Unsupported or malformed lines
/// return an error only if no valid URI is found and the input is non-empty;
/// valid lines are parsed in order.
pub fn parse_subscription(input: &str) -> Result<Vec<SubscriptionNode>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let text = if looks_like_plain_uri_list(trimmed) {
        trimmed.to_owned()
    } else if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        decoded
    } else {
        trimmed.to_owned()
    };

    let mut nodes = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        nodes.push(parse_uri(line)?);
    }

    Ok(nodes)
}

/// Parse a single proxy URI (`vless://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `anytls://`).
pub fn parse_uri(uri: &str) -> Result<SubscriptionNode> {
    let raw = uri.trim();
    let (scheme_raw, rest) = raw
        .split_once("://")
        .context("URI missing '://' scheme separator")?;

    let scheme_lower = scheme_raw.to_ascii_lowercase();
    ensure!(
        SUPPORTED_SCHEMES.contains(&scheme_lower.as_str()),
        "unsupported proxy URI scheme: {scheme_raw}"
    );
    let scheme = if scheme_lower == "hy2" {
        "hysteria2".to_owned()
    } else {
        scheme_lower
    };

    // Split optional #fragment
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(decode_percent(f))),
        None => (rest, None),
    };

    // Split optional ?query
    let (authority_and_path, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };

    // Strip optional trailing path (e.g. `hysteria2://pass@host:443/?sni=...`)
    let authority = authority_and_path
        .split_once('/')
        .map_or(authority_and_path, |(a, _)| a);

    // Handle legacy `ss://<base64(method:password@host:port)>` where there is no `@`
    // in the raw authority.
    let (user_info, host_port) = if scheme == "ss" && !authority.contains('@') {
        let decoded =
            try_decode_base64_utf8(authority).context("invalid legacy base64 shadowsocks URI")?;
        let (u, hp) = decoded
            .rsplit_once('@')
            .context("decoded shadowsocks URI missing '@'")?;
        (u.to_owned(), hp.to_owned())
    } else if let Some((u, hp)) = authority.rsplit_once('@') {
        // For SIP002 `ss://`, userinfo is often base64-encoded `method:password`.
        let user_info = if scheme == "ss" && !u.contains(':') {
            try_decode_base64_utf8(u).unwrap_or_else(|| decode_percent(u))
        } else {
            decode_percent(u)
        };
        (user_info, hp.to_owned())
    } else {
        (String::new(), authority.to_owned())
    };

    let (server, port) = parse_host_port(&host_port)?;
    let params = query_str.map(parse_query_params).unwrap_or_default();

    let tag = match frag {
        Some(f) if !f.trim().is_empty() => f,
        _ => format!("{scheme}://{server}:{port}"),
    };

    Ok(SubscriptionNode {
        tag,
        scheme,
        server,
        port,
        user_info,
        params,
        raw_uri: raw.to_owned(),
    })
}

fn looks_like_plain_uri_list(s: &str) -> bool {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| {
            l.split_once("://").is_some_and(|(scheme, _)| {
                SUPPORTED_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str())
            })
        })
}

fn try_decode_base64_utf8(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn decode_percent(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn parse_host_port(hp: &str) -> Result<(String, u16)> {
    let hp = hp.trim();
    ensure!(!hp.is_empty(), "empty host:port in URI");

    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .context("invalid IPv6 host:port in URI")?;
        let port: u16 = port_part.parse().context("invalid port in IPv6 URI")?;
        ensure!(!host.is_empty(), "empty IPv6 host in URI");
        Ok((host.to_owned(), port))
    } else {
        let (host, port_part) = hp.rsplit_once(':').context("missing ':port' in URI")?;
        let port: u16 = port_part.parse().context("invalid port in URI")?;
        ensure!(!host.is_empty(), "empty host in URI");
        Ok((host.to_owned(), port))
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(decode_percent(k), decode_percent(v));
    }
    map
}

// ============================================================================
// ProxyGroupManager
// ============================================================================

/// Snapshot of a proxy group's runtime state for Clash API `GET /proxies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxyGroupStatus {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    /// Currently active direct member (if any).
    pub now: Option<String>,
    /// All candidate members (configured `proxies` + expanded `use_providers`).
    pub all: Vec<String>,
}

struct UrlTestState {
    sticky: Option<Arc<str>>,
    cached_version: u64,
    cached_pick: Option<Arc<str>>,
}

/// Cache-line-padded `AtomicUsize` to isolate write-heavy cursors from
/// read-mostly sibling fields across 128-byte adjacent-line prefetch pairs.
#[repr(align(128))]
struct PaddedUsize(AtomicUsize);

struct GroupState {
    config: ProxyGroupConfig,
    /// Prebuilt expanded candidate members (`config.proxies` + `use_providers`).
    candidates: RwLock<Arc<[Arc<str>]>>,
    /// Selected member for `Select`.
    selected: RwLock<Option<Arc<str>>>,
    /// Cached `UrlTest` sticky winner and versioned pick.
    url_test: RwLock<UrlTestState>,
    /// Cached `Fallback` versioned pick.
    fallback_cache: RwLock<(u64, Option<Arc<str>>)>,
    /// Cached `LoadBalance` versioned alive/untested pool.
    lb_pool: RwLock<(u64, Arc<[Arc<str>]>)>,
    /// Round-robin cursor for `LoadBalance`.
    rr_cursor: PaddedUsize,
}

/// Manages proxy groups, subscription providers, latency measurements, and
/// recursive target resolution.
pub struct ProxyGroupManager {
    /// Dense group storage preserving insertion order for `list_groups()`.
    groups: Vec<GroupState>,
    /// Lookup table from group name to dense index in `groups`.
    group_index: HashMap<Box<str>, usize>,
    providers: HashMap<String, ProxyProviderConfig>,
    /// Parsed subscription nodes keyed by provider name.
    provider_nodes: RwLock<HashMap<String, Vec<SubscriptionNode>>>,
    /// Recorded probe delays: `Some(ms)` = alive, `None` = dead/timeout.
    delays: RwLock<HashMap<String, Option<u32>>>,
    /// Monotonic version bumped whenever delays or provider nodes change.
    version: AtomicU64,
}

impl ProxyGroupManager {
    /// Create a new manager from configured proxy groups and providers.
    pub fn new(groups: Vec<ProxyGroupConfig>, providers: Vec<ProxyProviderConfig>) -> Self {
        let mut dense_groups = Vec::with_capacity(groups.len());
        let mut group_index: HashMap<Box<str>, usize> = HashMap::with_capacity(groups.len());

        for cfg in groups {
            let candidates: Arc<[Arc<str>]> =
                cfg.proxies.iter().map(|s| Arc::from(s.as_str())).collect();
            let initial = if cfg.kind == ProxyGroupType::Select {
                candidates.first().cloned()
            } else {
                None
            };
            let state = GroupState {
                config: cfg,
                candidates: RwLock::new(candidates),
                selected: RwLock::new(initial),
                url_test: RwLock::new(UrlTestState {
                    sticky: None,
                    cached_version: 0,
                    cached_pick: None,
                }),
                fallback_cache: RwLock::new((0, None)),
                lb_pool: RwLock::new((0, Arc::from([] as [Arc<str>; 0]))),
                rr_cursor: PaddedUsize(AtomicUsize::new(0)),
            };
            if let Some(&idx) = group_index.get(state.config.name.as_str()) {
                dense_groups[idx] = state;
            } else {
                let idx = dense_groups.len();
                group_index.insert(state.config.name.clone().into_boxed_str(), idx);
                dense_groups.push(state);
            }
        }

        let provider_map: HashMap<String, ProxyProviderConfig> =
            providers.into_iter().map(|p| (p.name.clone(), p)).collect();

        Self {
            groups: dense_groups,
            group_index,
            providers: provider_map,
            provider_nodes: RwLock::new(HashMap::new()),
            delays: RwLock::new(HashMap::new()),
            version: AtomicU64::new(1),
        }
    }

    fn build_candidates(
        config: &ProxyGroupConfig,
        pnodes: &HashMap<String, Vec<SubscriptionNode>>,
    ) -> Arc<[Arc<str>]> {
        let mut total = config.proxies.len();
        for prov in &config.use_providers {
            if let Some(nodes) = pnodes.get(prov) {
                total += nodes.len();
            }
        }
        let mut out: Vec<Arc<str>> = Vec::with_capacity(total);
        for p in &config.proxies {
            out.push(Arc::from(p.as_str()));
        }
        for prov in &config.use_providers {
            if let Some(nodes) = pnodes.get(prov) {
                for node in nodes {
                    out.push(Arc::from(node.tag.as_str()));
                }
            }
        }
        Arc::from(out)
    }

    /// Replace the parsed nodes for a registered `proxy-provider`.
    pub fn update_provider_nodes(
        &self,
        provider: &str,
        nodes: Vec<SubscriptionNode>,
    ) -> Result<()> {
        ensure!(
            self.providers.contains_key(provider),
            "unknown proxy-provider: {provider}"
        );
        {
            let mut pnodes = self
                .provider_nodes
                .write()
                .expect("provider_nodes lock poisoned");
            pnodes.insert(provider.to_owned(), nodes);
            for state in &self.groups {
                if state.config.use_providers.iter().any(|p| p == provider) {
                    let rebuilt = Self::build_candidates(&state.config, &pnodes);
                    let mut candidates_guard =
                        state.candidates.write().expect("candidates lock poisoned");
                    if state.config.kind == ProxyGroupType::Select {
                        let mut sel = state.selected.write().expect("selected lock poisoned");
                        let next = sel
                            .as_ref()
                            .and_then(|s| {
                                rebuilt.iter().find(|c| c.as_ref() == s.as_ref()).cloned()
                            })
                            .or_else(|| rebuilt.first().cloned());
                        *sel = next;
                    }
                    *candidates_guard = rebuilt;
                }
            }
        }
        self.version.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Live-switch the active proxy for a `select` group (Clash API `PUT /proxies/:name`).
    pub fn select(&self, group: &str, proxy: &str) -> Result<()> {
        let &idx = self
            .group_index
            .get(group)
            .with_context(|| format!("unknown proxy group: {group}"))?;
        let state = &self.groups[idx];

        if state.config.kind != ProxyGroupType::Select {
            bail!(
                "proxy group '{group}' is {:?}, not Select",
                state.config.kind
            );
        }

        // Hold `candidates.read()` across the `selected.write()` update (matching
        // `update_provider_nodes`'s `candidates -> selected` lock order) so a concurrent
        // provider refresh cannot invalidate `chosen` before it is stored.
        let candidates = state.candidates.read().expect("candidates lock poisoned");
        let chosen = candidates
            .iter()
            .find(|c| c.as_ref() == proxy)
            .cloned()
            .with_context(|| format!("proxy '{proxy}' is not a member of group '{group}'"))?;

        *state.selected.write().expect("selected lock poisoned") = Some(chosen);
        Ok(())
    }

    /// Record a health-check / URL-test latency result for `proxy`.
    ///
    /// Pass `Some(delay_ms)` when alive, or `None` when unreachable / timed out.
    pub fn record_delay(&self, proxy: &str, delay_ms: Option<u32>) {
        let changed = {
            let mut map = self.delays.write().expect("delays lock poisoned");
            if let Some(slot) = map.get_mut(proxy) {
                if *slot == delay_ms {
                    false
                } else {
                    *slot = delay_ms;
                    true
                }
            } else {
                map.insert(proxy.to_owned(), delay_ms);
                true
            }
        };
        if changed {
            self.version.fetch_add(1, Ordering::Release);
        }
    }

    /// Recursively resolve `tag` to a leaf outbound tag as `Arc<str>`, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `Some(Arc::from(tag))`.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve_arc(&self, tag: &str) -> Option<Arc<str>> {
        let Some(&first_idx) = self.group_index.get(tag) else {
            return Some(Arc::from(tag));
        };

        let use_mask = self.groups.len() <= 64;
        let mut visited_mask: u64 = 0;
        let mut visited_vec: Vec<usize> = Vec::new();
        let mut idx = first_idx;

        loop {
            if use_mask {
                let bit = 1u64 << idx;
                if visited_mask & bit != 0 {
                    return None;
                }
                visited_mask |= bit;
            } else {
                if visited_vec.contains(&idx) {
                    return None;
                }
                visited_vec.push(idx);
            }

            let next = self.pick_member(&self.groups[idx])?;
            match self.group_index.get(next.as_ref()) {
                Some(&next_idx) => idx = next_idx,
                None => return Some(next),
            }
        }
    }

    /// Recursively resolve `tag` to a leaf outbound tag, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `Some(tag.to_owned())`.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve(&self, tag: &str) -> Option<String> {
        if !self.group_index.contains_key(tag) {
            return Some(tag.to_owned());
        }
        self.resolve_arc(tag).map(|s| s.to_string())
    }

    /// Return status snapshots for all configured groups (for Clash API `GET /proxies`).
    pub fn list_groups(&self) -> Vec<ProxyGroupStatus> {
        self.groups
            .iter()
            .map(|state| {
                let candidates = self.candidates_arc(state);
                let now = self
                    .peek_current_member(state, &candidates)
                    .map(|s| s.to_string());
                let all = candidates.iter().map(|s| s.to_string()).collect();
                ProxyGroupStatus {
                    name: state.config.name.clone(),
                    kind: state.config.kind,
                    now,
                    all,
                }
            })
            .collect()
    }

    #[inline]
    fn candidates_arc(&self, state: &GroupState) -> Arc<[Arc<str>]> {
        Arc::clone(&state.candidates.read().expect("candidates lock poisoned"))
    }

    fn pick_member(&self, state: &GroupState) -> Option<Arc<str>> {
        match state.config.kind {
            ProxyGroupType::Select => state
                .selected
                .read()
                .expect("selected lock poisoned")
                .clone(),
            ProxyGroupType::UrlTest => self.pick_url_test(state),
            ProxyGroupType::Fallback => self.pick_fallback(state),
            ProxyGroupType::LoadBalance => self.pick_load_balance(state),
        }
    }

    fn peek_current_member(&self, state: &GroupState, candidates: &[Arc<str>]) -> Option<Arc<str>> {
        if candidates.is_empty() {
            return None;
        }
        match state.config.kind {
            ProxyGroupType::Select => {
                let sel = state
                    .selected
                    .read()
                    .expect("selected lock poisoned")
                    .clone();
                match sel {
                    Some(ref s) if candidates.iter().any(|c| c.as_ref() == s.as_ref()) => {
                        Some(Arc::clone(s))
                    }
                    _ => candidates.first().cloned(),
                }
            }
            ProxyGroupType::UrlTest => {
                let cur_ver = self.version.load(Ordering::Acquire);
                let sticky = {
                    let ut = state.url_test.read().expect("url_test lock poisoned");
                    if ut.cached_version == cur_ver {
                        return ut.cached_pick.clone();
                    }
                    ut.sticky.clone()
                };
                let delays = self.delays.read().expect("delays lock poisoned");
                let (_, pick) = Self::compute_url_test(
                    candidates,
                    &delays,
                    state.config.tolerance_ms,
                    sticky.as_ref(),
                );
                pick
            }
            ProxyGroupType::Fallback => {
                let cur_ver = self.version.load(Ordering::Acquire);
                {
                    let fb = state
                        .fallback_cache
                        .read()
                        .expect("fallback_cache lock poisoned");
                    if fb.0 == cur_ver {
                        return fb.1.clone();
                    }
                }
                let delays = self.delays.read().expect("delays lock poisoned");
                Self::compute_fallback(candidates, &delays)
            }
            ProxyGroupType::LoadBalance => {
                let cur_ver = self.version.load(Ordering::Acquire);
                {
                    let lb = state.lb_pool.read().expect("lb_pool lock poisoned");
                    if lb.0 == cur_ver {
                        return if lb.1.is_empty() {
                            None
                        } else {
                            let idx = state.rr_cursor.0.load(Ordering::Relaxed) % lb.1.len();
                            Some(Arc::clone(&lb.1[idx]))
                        };
                    }
                }
                let pool = self.compute_alive_or_untested(candidates);
                if pool.is_empty() {
                    None
                } else {
                    let idx = state.rr_cursor.0.load(Ordering::Relaxed) % pool.len();
                    Some(Arc::clone(&pool[idx]))
                }
            }
        }
    }

    fn compute_url_test(
        candidates: &[Arc<str>],
        delays: &HashMap<String, Option<u32>>,
        tolerance_ms: u32,
        current_sticky: Option<&Arc<str>>,
    ) -> (Option<Arc<str>>, Option<Arc<str>>) {
        let mut best: Option<(&Arc<str>, u32)> = None;
        for c in candidates {
            if let Some(Some(ms)) = delays.get(c.as_ref()) {
                if best.is_none_or(|(_, best_ms)| *ms < best_ms) {
                    best = Some((c, *ms));
                }
            }
        }

        if let Some((best_tag, best_ms)) = best {
            if let Some(current) = current_sticky {
                if candidates.iter().any(|c| c.as_ref() == current.as_ref()) {
                    if let Some(Some(cur_ms)) = delays.get(current.as_ref()) {
                        if *cur_ms <= best_ms.saturating_add(tolerance_ms) {
                            return (Some(Arc::clone(current)), Some(Arc::clone(current)));
                        }
                    }
                }
            }
            return (Some(Arc::clone(best_tag)), Some(Arc::clone(best_tag)));
        }

        // No candidate has an alive measurement yet: fall back to first untested candidate,
        // preserving any existing sticky member.
        let pick = candidates
            .iter()
            .find(|c| !delays.contains_key(c.as_ref()))
            .cloned();
        (current_sticky.cloned(), pick)
    }

    fn pick_url_test(&self, state: &GroupState) -> Option<Arc<str>> {
        let cur_ver = self.version.load(Ordering::Acquire);
        let prev_sticky = {
            let ut = state.url_test.read().expect("url_test lock poisoned");
            if ut.cached_version == cur_ver {
                return ut.cached_pick.clone();
            }
            ut.sticky.clone()
        };

        let candidates = self.candidates_arc(state);
        if candidates.is_empty() {
            let mut ut = state.url_test.write().expect("url_test lock poisoned");
            if ut.cached_version < cur_ver {
                ut.cached_version = cur_ver;
                ut.cached_pick = None;
            }
            return ut.cached_pick.clone();
        }

        let (new_sticky, pick) = {
            let delays = self.delays.read().expect("delays lock poisoned");
            Self::compute_url_test(
                &candidates,
                &delays,
                state.config.tolerance_ms,
                prev_sticky.as_ref(),
            )
        };

        let mut ut = state.url_test.write().expect("url_test lock poisoned");
        if ut.cached_version >= cur_ver {
            return ut.cached_pick.clone();
        }
        ut.sticky = new_sticky;
        ut.cached_version = cur_ver;
        ut.cached_pick = pick.clone();
        pick
    }

    fn compute_fallback(
        candidates: &[Arc<str>],
        delays: &HashMap<String, Option<u32>>,
    ) -> Option<Arc<str>> {
        // First explicitly alive candidate in configured order.
        if let Some(alive) = candidates
            .iter()
            .find(|c| matches!(delays.get(c.as_ref()), Some(Some(_))))
        {
            return Some(Arc::clone(alive));
        }

        // Otherwise, first untested candidate (if any).
        candidates
            .iter()
            .find(|c| !delays.contains_key(c.as_ref()))
            .cloned()
    }

    fn pick_fallback(&self, state: &GroupState) -> Option<Arc<str>> {
        let cur_ver = self.version.load(Ordering::Acquire);
        {
            let fb = state
                .fallback_cache
                .read()
                .expect("fallback_cache lock poisoned");
            if fb.0 == cur_ver {
                return fb.1.clone();
            }
        }

        let candidates = self.candidates_arc(state);
        let pick = if candidates.is_empty() {
            None
        } else {
            let delays = self.delays.read().expect("delays lock poisoned");
            Self::compute_fallback(&candidates, &delays)
        };

        let mut fb = state
            .fallback_cache
            .write()
            .expect("fallback_cache lock poisoned");
        if fb.0 < cur_ver {
            *fb = (cur_ver, pick);
        }
        fb.1.clone()
    }

    fn pick_load_balance(&self, state: &GroupState) -> Option<Arc<str>> {
        let cur_ver = self.version.load(Ordering::Acquire);
        {
            let lb = state.lb_pool.read().expect("lb_pool lock poisoned");
            if lb.0 == cur_ver {
                if lb.1.is_empty() {
                    return None;
                }
                let idx = state.rr_cursor.0.fetch_add(1, Ordering::Relaxed) % lb.1.len();
                return Some(Arc::clone(&lb.1[idx]));
            }
        }

        let candidates = self.candidates_arc(state);
        let pool: Arc<[Arc<str>]> = if candidates.is_empty() {
            Arc::from([] as [Arc<str>; 0])
        } else {
            Arc::from(self.compute_alive_or_untested(&candidates))
        };

        let active = {
            let mut lb = state.lb_pool.write().expect("lb_pool lock poisoned");
            if lb.0 < cur_ver {
                *lb = (cur_ver, pool);
            }
            Arc::clone(&lb.1)
        };
        if active.is_empty() {
            return None;
        }
        let idx = state.rr_cursor.0.fetch_add(1, Ordering::Relaxed) % active.len();
        Some(Arc::clone(&active[idx]))
    }

    fn compute_alive_or_untested(&self, candidates: &[Arc<str>]) -> Vec<Arc<str>> {
        let delays = self.delays.read().expect("delays lock poisoned");
        let alive: Vec<Arc<str>> = candidates
            .iter()
            .filter(|c| matches!(delays.get(c.as_ref()), Some(Some(_))))
            .cloned()
            .collect();
        if !alive.is_empty() {
            return alive;
        }
        candidates
            .iter()
            .filter(|c| !delays.contains_key(c.as_ref()))
            .cloned()
            .collect()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_group(
        name: &str,
        kind: ProxyGroupType,
        proxies: &[&str],
        tolerance_ms: u32,
    ) -> ProxyGroupConfig {
        ProxyGroupConfig {
            name: name.to_owned(),
            kind,
            proxies: proxies.iter().map(|s| (*s).to_owned()).collect(),
            use_providers: Vec::new(),
            url: Some("https://www.gstatic.com/generate_204".to_owned()),
            interval_secs: 300,
            tolerance_ms,
            lazy: true,
        }
    }

    #[test]
    fn parse_plain_subscription_all_schemes() {
        let ss_userinfo = STANDARD_NO_PAD.encode("aes-256-gcm:secretpass");
        let legacy_ss = STANDARD.encode("chacha20-ietf-poly1305:pw@ss2.example.com:8388");
        let input = format!(
            "\
# comment line
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&sni=example.com#US%20VLESS
ss://{ss_userinfo}@ss1.example.com:8388#JP-SS
ss://{legacy_ss}#Legacy-SS
hysteria2://my-pass@[2001:db8::1]:8443/?sni=hy.example.com#EU-HY2
hy2://pass2@hy2.example.com:443?insecure=1#SG-HY2
tuic://uuid:pass@tuic.example.com:443?alpn=h3#TUIC-Node
anytls://token123@any.example.com:443?sni=any.example.com#AnyTLS-Node
"
        );

        let nodes = parse_subscription(&input).expect("plain subscription should parse");
        assert_eq!(nodes.len(), 7);

        assert_eq!(nodes[0].scheme, "vless");
        assert_eq!(nodes[0].tag, "US VLESS");
        assert_eq!(nodes[0].server, "vless.example.com");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(
            nodes[0].params.get("security").map(String::as_str),
            Some("reality")
        );

        assert_eq!(nodes[1].scheme, "ss");
        assert_eq!(nodes[1].user_info, "aes-256-gcm:secretpass");
        assert_eq!(nodes[1].tag, "JP-SS");

        assert_eq!(nodes[2].scheme, "ss");
        assert_eq!(nodes[2].user_info, "chacha20-ietf-poly1305:pw");
        assert_eq!(nodes[2].server, "ss2.example.com");
        assert_eq!(nodes[2].port, 8388);
        assert_eq!(nodes[2].tag, "Legacy-SS");

        assert_eq!(nodes[3].scheme, "hysteria2");
        assert_eq!(nodes[3].server, "2001:db8::1");
        assert_eq!(nodes[3].port, 8443);
        assert_eq!(nodes[3].tag, "EU-HY2");

        assert_eq!(nodes[4].scheme, "hysteria2");
        assert_eq!(nodes[4].tag, "SG-HY2");

        assert_eq!(nodes[5].scheme, "tuic");
        assert_eq!(nodes[5].tag, "TUIC-Node");

        assert_eq!(nodes[6].scheme, "anytls");
        assert_eq!(nodes[6].user_info, "token123");
        assert_eq!(nodes[6].tag, "AnyTLS-Node");
    }

    #[test]
    fn parse_base64_subscription() {
        let plain =
            "vless://abc@node1.example.com:443#Node1\nanytls://tok@node2.example.com:443#Node2\n";
        let encoded = STANDARD.encode(plain);
        let nodes = parse_subscription(&encoded).expect("base64 subscription should parse");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "Node1");
        assert_eq!(nodes[1].tag, "Node2");
    }

    #[test]
    fn select_group_and_live_switching() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "PROXY",
                ProxyGroupType::Select,
                &["us-1", "jp-1", "sg-1"],
                0,
            )],
            vec![],
        );

        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("us-1"));

        mgr.select("PROXY", "jp-1").expect("valid switch");
        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("jp-1"));

        // Invalid proxy member
        assert!(mgr.select("PROXY", "nonexistent").is_err());
        // Unknown group
        assert!(mgr.select("NO_SUCH_GROUP", "us-1").is_err());
    }

    #[test]
    fn url_test_picks_lowest_latency_with_tolerance() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "AUTO",
                ProxyGroupType::UrlTest,
                &["n1", "n2", "n3"],
                50,
            )],
            vec![],
        );

        // Before any delays recorded, falls back to first untested.
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));

        mgr.record_delay("n1", Some(120));
        mgr.record_delay("n2", Some(80));
        mgr.record_delay("n3", None); // dead
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 60ms, but n2 (80ms) is within 50ms tolerance -> stays on n2.
        mgr.record_delay("n1", Some(60));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 20ms (80 > 20 + 50) -> switches to n1.
        mgr.record_delay("n1", Some(20));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));
    }

    #[test]
    fn fallback_picks_first_alive() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "FB",
                ProxyGroupType::Fallback,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", None);
        mgr.record_delay("b", Some(200));
        mgr.record_delay("c", Some(40));
        assert_eq!(mgr.resolve("FB").as_deref(), Some("b"));

        // All dead -> None
        mgr.record_delay("b", None);
        mgr.record_delay("c", None);
        assert_eq!(mgr.resolve("FB"), None);
    }

    #[test]
    fn load_balance_round_robins_alive_proxies() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "LB",
                ProxyGroupType::LoadBalance,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", Some(30));
        mgr.record_delay("b", None); // dead, must be skipped
        mgr.record_delay("c", Some(50));

        let seq: Vec<_> = (0..4).map(|_| mgr.resolve("LB").unwrap()).collect();
        assert_eq!(seq, vec!["a", "c", "a", "c"]);
    }

    #[test]
    fn nested_groups_and_cycle_protection() {
        let mgr = ProxyGroupManager::new(
            vec![
                make_group("ROOT", ProxyGroupType::Select, &["CHILD", "direct"], 0),
                make_group("CHILD", ProxyGroupType::Fallback, &["node-1"], 0),
                make_group("CYCLE_A", ProxyGroupType::Select, &["CYCLE_B"], 0),
                make_group("CYCLE_B", ProxyGroupType::Select, &["CYCLE_A"], 0),
            ],
            vec![],
        );

        assert_eq!(mgr.resolve("ROOT").as_deref(), Some("node-1"));
        assert_eq!(mgr.resolve("CYCLE_A"), None);
    }

    #[test]
    fn provider_expansion_and_list_groups() {
        let mut group = make_group("SUB_SELECT", ProxyGroupType::Select, &["manual"], 0);
        group.use_providers = vec!["my-sub".to_owned()];

        let provider = ProxyProviderConfig {
            name: "my-sub".to_owned(),
            kind: ProxyProviderKind::Http,
            url: Some("https://example.com/sub".to_owned()),
            path: None,
            interval_secs: 3600,
        };

        let mgr = ProxyGroupManager::new(vec![group], vec![provider]);
        let nodes = parse_subscription(
            "vless://u@h1.example.com:443#Sub1\ntuic://u:p@h2.example.com:443#Sub2",
        )
        .unwrap();
        mgr.update_provider_nodes("my-sub", nodes).unwrap();

        mgr.select("SUB_SELECT", "Sub2").unwrap();
        assert_eq!(mgr.resolve("SUB_SELECT").as_deref(), Some("Sub2"));

        let listed = mgr.list_groups();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "SUB_SELECT");
        assert_eq!(listed[0].now.as_deref(), Some("Sub2"));
        assert_eq!(listed[0].all, vec!["manual", "Sub1", "Sub2"]);
    }

    #[test]
    fn resolve_arc_and_noop_record_delay_versioning() {
        let mgr = ProxyGroupManager::new(
            vec![
                make_group("AUTO", ProxyGroupType::UrlTest, &["n1", "n2"], 50),
                make_group("ROOT", ProxyGroupType::Select, &["AUTO"], 0),
            ],
            vec![],
        );

        let v0 = mgr.version.load(Ordering::Acquire);
        mgr.record_delay("n1", Some(100));
        let v1 = mgr.version.load(Ordering::Acquire);
        assert_eq!(v1, v0 + 1);

        // Recording the identical delay must not bump version.
        mgr.record_delay("n1", Some(100));
        assert_eq!(mgr.version.load(Ordering::Acquire), v1);

        // Read-only list_groups must not mutate cached url_test state.
        let listed = mgr.list_groups();
        assert_eq!(listed[0].now.as_deref(), Some("n1"));
        assert_eq!(mgr.groups[0].url_test.read().unwrap().cached_version, 0);

        // resolve_arc populates cache and resolves nested groups without String alloc.
        assert_eq!(mgr.resolve_arc("ROOT").as_deref(), Some("n1"));
        assert_eq!(mgr.resolve_arc("direct").as_deref(), Some("direct"));
        assert_eq!(mgr.groups[0].url_test.read().unwrap().cached_version, v1);

        // Updating delay bumps version and refreshes cached winner.
        mgr.record_delay("n2", Some(20));
        assert_eq!(mgr.version.load(Ordering::Acquire), v1 + 1);
        assert_eq!(mgr.resolve_arc("ROOT").as_deref(), Some("n2"));
    }

    #[test]
    fn cycle_protection_works_above_64_groups() {
        let mut groups = Vec::with_capacity(66);
        for i in 0..64 {
            groups.push(make_group(
                &format!("G{i}"),
                ProxyGroupType::Select,
                &["leaf"],
                0,
            ));
        }
        groups.push(make_group("C1", ProxyGroupType::Select, &["C2"], 0));
        groups.push(make_group("C2", ProxyGroupType::Select, &["C1"], 0));

        let mgr = ProxyGroupManager::new(groups, vec![]);
        assert_eq!(mgr.resolve_arc("G0").as_deref(), Some("leaf"));
        assert_eq!(mgr.resolve_arc("C1"), None);
    }

    #[test]
    fn select_group_revalidates_selected_on_provider_update() {
        let mut group = make_group("PROV_ONLY", ProxyGroupType::Select, &[], 0);
        group.use_providers = vec!["sub".to_owned()];

        let provider = ProxyProviderConfig {
            name: "sub".to_owned(),
            kind: ProxyProviderKind::Http,
            url: Some("https://example.com/sub".to_owned()),
            path: None,
            interval_secs: 3600,
        };

        let mgr = ProxyGroupManager::new(vec![group], vec![provider]);
        // Initially empty -> None.
        assert_eq!(mgr.resolve_arc("PROV_ONLY"), None);

        // First provider load initializes selected to the first candidate.
        let nodes1 = parse_subscription(
            "vless://u@h1.example.com:443#Sub1\nvless://u@h2.example.com:443#Sub2",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes1).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub1"));

        // Switch to Sub2, then refresh keeping Sub2 -> selection preserved.
        mgr.select("PROV_ONLY", "Sub2").unwrap();
        let nodes2 = parse_subscription(
            "vless://u@h2.example.com:443#Sub2\nvless://u@h3.example.com:443#Sub3",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes2).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub2"));

        // Refresh removing Sub2 -> falls back to new first candidate (Sub3).
        let nodes3 = parse_subscription(
            "vless://u@h3.example.com:443#Sub3\nvless://u@h4.example.com:443#Sub4",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes3).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub3"));

        // Refresh clearing all candidates -> resets selected to None.
        mgr.update_provider_nodes("sub", Vec::new()).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY"), None);
    }

    #[test]
    fn load_balance_rr_cursor_is_cache_line_padded() {
        assert_eq!(std::mem::align_of::<PaddedUsize>(), 128);
        assert_eq!(std::mem::size_of::<PaddedUsize>(), 128);
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "LB",
                ProxyGroupType::LoadBalance,
                &["a", "b"],
                0,
            )],
            vec![],
        );
        let state = &mgr.groups[0];
        let pool_addr = std::ptr::addr_of!(state.lb_pool) as usize;
        let pool_end = pool_addr + std::mem::size_of_val(&state.lb_pool) - 1;
        let cursor_addr = std::ptr::addr_of!(state.rr_cursor) as usize;
        assert_eq!(cursor_addr % 128, 0);
        assert_ne!(
            cursor_addr / 128,
            pool_addr / 128,
            "rr_cursor must not share a 128-byte cache line with lb_pool"
        );
        assert_ne!(
            cursor_addr / 128,
            pool_end / 128,
            "rr_cursor must not share a 128-byte cache line with lb_pool"
        );
    }
}
