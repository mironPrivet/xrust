use crate::address::Strategy;
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::RegexSet;
use serde::Deserialize;
use tokio::net::lookup_host;

use crate::backend::Flow;
use crate::balancer::{
    Balancer, BalancerConfig, BurstObservatoryConfig, Observatory, ObservatoryConfig, Observer,
};
use crate::dns::{self, Resolver};
use crate::domain_trie::{DomainTrie, is_indexable};
use crate::egress::Egress;
pub use crate::egress::Outbound;
use crate::geodata::{DomainKind, Geodata};
use crate::sniff::{Detected, Sniffing};
use crate::tblocker::{BanScope, RuleAction};
use crate::webhook::{GlobalBan, GlobalBanConfig, Webhook, WebhookConfig};
use xcommon::ip_set::{IpRangeSet, IpRangeSetBuilder};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

pub(crate) fn validate_domain(domain: &str) -> Result<&str> {
    let name = domain.trim_end_matches('.');
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)),
        "invalid destination domain"
    );
    Ok(name)
}

impl Target {
    pub fn socket(address: SocketAddr) -> Self {
        Self {
            host: Host::Ip(address.ip()),
            port: address.port(),
        }
    }

    pub async fn addresses(&self) -> Result<Vec<SocketAddr>> {
        match &self.host {
            Host::Ip(ip) => Ok(vec![SocketAddr::new(*ip, self.port)]),
            Host::Name(name) => Ok(lookup_host((name.as_str(), self.port)).await?.collect()),
        }
    }

    pub fn authority(&self) -> String {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).to_string(),
            Host::Name(name) => format!("{name}:{}", self.port),
        }
    }
}

/// Accepts either a JSON array of strings or a single comma-separated string, matching Xray's `StringList`.
#[derive(Clone, Default)]
pub(crate) struct StringList(pub Vec<String>);

impl std::ops::Deref for StringList {
    type Target = [String];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<StringList> for Vec<String> {
    fn from(value: StringList) -> Self {
        value.0
    }
}

impl<'de> Deserialize<'de> for StringList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            List(Vec<String>),
            One(String),
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::List(items) => Self(items),
            Raw::One(text) => Self(if text.is_empty() {
                Vec::new()
            } else {
                text.split(',').map(str::to_owned).collect()
            }),
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default)]
    domain_strategy: String,
    #[serde(default)]
    rules: Vec<RuleConfig>,
    /// Chooses between two matchers in Xray with the same results.
    #[serde(default, rename = "domainMatcher")]
    _domain_matcher: String,
    #[serde(default)]
    balancers: Vec<BalancerConfig>,
    #[serde(default, alias = "rule_set", alias = "ruleSets")]
    pub rule_set: Vec<crate::srs::RuleSetConfig>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RuleConfig {
    #[serde(rename = "type", default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) rule_tag: String,
    #[serde(default, alias = "domains")]
    pub(crate) domain: StringList,
    #[serde(default)]
    pub(crate) ip: StringList,
    #[serde(default, alias = "rule_set")]
    pub(crate) rule_set: StringList,
    #[serde(default, alias = "process_name")]
    pub(crate) process_name: StringList,
    #[serde(default, alias = "package_name")]
    pub(crate) package_name: StringList,
    #[serde(default)]
    pub(crate) uid: Vec<u32>,
    #[serde(default)]
    pub(crate) network: String,
    #[serde(default)]
    pub(crate) port: serde_json::Value,
    #[serde(default)]
    pub(crate) source_port: serde_json::Value,
    #[serde(default)]
    pub(crate) local_port: serde_json::Value,
    #[serde(default)]
    pub(crate) inbound_tag: StringList,
    #[serde(default)]
    pub(crate) user: StringList,
    #[serde(default)]
    pub(crate) protocol: StringList,
    #[serde(default)]
    pub(crate) webhook: Option<WebhookConfig>,
    #[serde(default)]
    pub(crate) outbound_tag: String,
    #[serde(default)]
    pub(crate) balancer_tag: String,
    #[serde(default, alias = "sourceIP")]
    pub(crate) source: StringList,
    #[serde(default, rename = "localIP")]
    pub(crate) local_ip: StringList,
    #[serde(default)]
    pub(crate) vless_route: serde_json::Value,
    #[serde(default)]
    pub(crate) user_level: serde_json::Value,
    #[serde(default, rename = "domainMatcher")]
    _domain_matcher: String,
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    #[serde(default)]
    pub(crate) attrs: Option<serde_json::Value>,
    #[serde(default, rename = "localOS")]
    pub(crate) local_os: StringList,
    #[serde(default)]
    _remarks: String,
    #[serde(default)]
    action: StringList,
    #[serde(default)]
    ip_ban_duration: String,
    #[serde(default)]
    user_ban_duration: String,
    #[serde(default, rename = "banScope")]
    pub(crate) ban_scope: BanScope,
    #[serde(default, rename = "globalBan")]
    pub(crate) global_ban: Option<GlobalBanConfig>,
}

#[derive(Clone, Debug, Default)]
pub struct RoutingEvent {
    pub inbound_tag: String,
    pub network: String,
    pub source_ips: Vec<IpAddr>,
    pub target_ips: Vec<IpAddr>,
    pub source_port: u16,
    pub target_port: u16,
    pub target_domain: String,
    pub protocol: String,
    pub user: String,
    pub attributes: HashMap<String, String>,
    pub outbound_group_tags: Vec<String>,
    pub outbound_tag: String,
    pub local_ips: Vec<IpAddr>,
    pub local_port: u16,
    pub vless_route: u16,
    pub user_level: u16,
}

const KEYWORD_REGEX_THRESHOLD: usize = 8;

#[inline]
fn normalize_domain<'a>(name: &'a str, stack: &'a mut [u8; 256]) -> Cow<'a, str> {
    let name = name.trim_end_matches('.');
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Cow::Borrowed(name);
    }
    if name.len() <= stack.len() {
        let lower = &mut stack[..name.len()];
        lower.copy_from_slice(name.as_bytes());
        lower.make_ascii_lowercase();
        // ASCII case folding preserves UTF-8 validity.
        return Cow::Borrowed(std::str::from_utf8(lower).unwrap());
    }
    Cow::Owned(name.to_ascii_lowercase())
}

#[derive(Default)]
pub(crate) struct Domains {
    trie: DomainTrie<()>,
    degenerate_exact: Box<[Box<str>]>,
    degenerate_suffix: Box<[Box<str>]>,
    keywords: Box<[Box<str>]>,
    keyword_set: Option<RegexSet>,
    dotless: Box<[Box<str>]>,
    regexes: Option<RegexSet>,
    match_all: bool,
}

impl Domains {
    pub(crate) fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        Self::compile_with_index(items, geodata, None)
    }

    fn compile_with_index(
        items: Vec<String>,
        geodata: &mut Geodata,
        index: Option<(&mut DomainTrie<u32>, u32)>,
    ) -> Result<Self> {
        struct Acc<'a> {
            trie: DomainTrie<()>,
            index: Option<(&'a mut DomainTrie<u32>, u32)>,
            degenerate_exact: Vec<Box<str>>,
            degenerate_suffix: Vec<Box<str>>,
            keywords: Vec<Box<str>>,
            dotless: Vec<Box<str>>,
            patterns: Vec<String>,
            match_all: bool,
        }
        impl Acc<'_> {
            fn add_exact(&mut self, text: &str) {
                let mut stack = [0u8; 256];
                let lower = normalize_domain(text, &mut stack);
                let lower = lower.as_ref();
                if is_indexable(lower) {
                    if let Some((idx_trie, rule_idx)) = self.index.as_mut() {
                        idx_trie.insert_exact_multi(lower, *rule_idx);
                    } else {
                        self.trie.insert_exact(lower, ());
                    }
                } else {
                    self.degenerate_exact.push(Box::<str>::from(lower));
                }
            }

            fn add_suffix(&mut self, text: &str) {
                let text = text.strip_prefix('.').unwrap_or(text);
                let mut stack = [0u8; 256];
                let lower = normalize_domain(text, &mut stack);
                let lower = lower.as_ref();
                if is_indexable(lower) {
                    if let Some((idx_trie, rule_idx)) = self.index.as_mut() {
                        idx_trie.insert_suffix_multi(lower, *rule_idx);
                    } else {
                        self.trie.insert_suffix(lower, ());
                    }
                } else {
                    self.degenerate_suffix.push(Box::<str>::from(lower));
                }
            }

            fn add_keyword(&mut self, text: &str) {
                if text.is_empty() {
                    self.match_all = true;
                } else {
                    self.keywords
                        .push(Box::<str>::from(text.to_ascii_lowercase()));
                }
            }
        }

        let mut acc = Acc {
            trie: DomainTrie::new(),
            index,
            degenerate_exact: Vec::new(),
            degenerate_suffix: Vec::new(),
            keywords: Vec::new(),
            dotless: Vec::new(),
            patterns: Vec::new(),
            match_all: false,
        };

        for item in items {
            let matched = geodata.visit_domains(&item, |kind, val| {
                match kind {
                    DomainKind::Full => acc.add_exact(val),
                    DomainKind::Domain => acc.add_suffix(val),
                    DomainKind::Keyword => acc.add_keyword(val),
                    DomainKind::Regexp => acc.patterns.push(val.to_owned()),
                }
                Ok(())
            })?;
            if !matched {
                match item.split_once(':') {
                    Some(("full", text)) => acc.add_exact(text),
                    Some(("domain", text)) => acc.add_suffix(text),
                    Some(("keyword" | "plain", text)) => acc.add_keyword(text),
                    Some(("dotless", text)) => {
                        ensure!(!text.contains('.'), "dotless rule cannot contain '.'");
                        acc.dotless
                            .push(Box::<str>::from(text.to_ascii_lowercase()));
                    }
                    Some(("regexp", text)) => acc.patterns.push(text.to_owned()),
                    // Xray-core 26.11.9 (common/geodata/rule_parser.go,
                    // parseCustomDomainRule): any string without a known
                    // prefix (`regexp:`, `domain:`, `full:`, `keyword:`,
                    // `dotless:`, `geosite:`/`ext*:`) falls into `default:`
                    // and becomes a substring (keyword) rule over the WHOLE
                    // string, prefix included. So `geoip:instagram` inside
                    // `domain` is not an error: it is the keyword
                    // "geoip:instagram", which can never match a hostname
                    // (no ':' in names) and just stays inert. Same for
                    // plain words and unknown `foo:bar` forms.
                    Some(_) | None => acc.add_keyword(&item),
                }
            }
        }

        acc.trie.seal();
        let (keywords, keyword_set) = if acc.keywords.len() >= KEYWORD_REGEX_THRESHOLD {
            let escaped: Vec<String> = acc.keywords.iter().map(|k| regex::escape(k)).collect();
            (Box::default(), Some(RegexSet::new(&escaped)?))
        } else {
            (acc.keywords.into_boxed_slice(), None)
        };
        let regexes = (!acc.patterns.is_empty())
            .then(|| RegexSet::new(&acc.patterns))
            .transpose()?;

        Ok(Self {
            trie: acc.trie,
            degenerate_exact: acc.degenerate_exact.into_boxed_slice(),
            degenerate_suffix: acc.degenerate_suffix.into_boxed_slice(),
            keywords,
            keyword_set,
            dotless: acc.dotless.into_boxed_slice(),
            regexes,
            match_all: acc.match_all,
        })
    }

    fn is_empty(&self) -> bool {
        self.trie.is_empty()
            && self.degenerate_exact.is_empty()
            && self.degenerate_suffix.is_empty()
            && self.keywords.is_empty()
            && self.keyword_set.is_none()
            && self.dotless.is_empty()
            && self.regexes.is_none()
            && !self.match_all
    }

    #[inline]
    pub(crate) fn matches_normalized(&self, name: &str) -> bool {
        if self.match_all {
            return true;
        }
        if !self.trie.is_empty() && self.trie.contains_normalized(name) {
            return true;
        }
        if !self.degenerate_exact.is_empty()
            && self.degenerate_exact.iter().any(|e| e.as_ref() == name)
        {
            return true;
        }
        if !self.degenerate_suffix.is_empty()
            && (self.degenerate_suffix.iter().any(|s| s.as_ref() == name)
                || name.match_indices('.').any(|(dot, _)| {
                    let rest = &name[dot + 1..];
                    self.degenerate_suffix.iter().any(|s| s.as_ref() == rest)
                }))
        {
            return true;
        }
        if !self.keywords.is_empty() && self.keywords.iter().any(|p| name.contains(p.as_ref())) {
            return true;
        }
        if self.keyword_set.as_ref().is_some_and(|s| s.is_match(name)) {
            return true;
        }
        if !self.dotless.is_empty()
            && !name.contains('.')
            && self.dotless.iter().any(|sub| name.contains(sub.as_ref()))
        {
            return true;
        }
        self.regexes.as_ref().is_some_and(|set| set.is_match(name))
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        let mut stack = [0u8; 256];
        let lower = normalize_domain(name, &mut stack);
        self.matches_normalized(lower.as_ref())
    }
}

#[derive(Default)]
struct UsersMatcher {
    exact: HashSet<String>,
    regexes: Option<RegexSet>,
}

impl UsersMatcher {
    fn compile(items: Vec<String>) -> Result<Self> {
        let mut exact = HashSet::new();
        let mut patterns = Vec::new();
        // Xray never matches an anonymous (empty) user.
        for item in items.into_iter().filter(|item| !item.is_empty()) {
            if let Some(pat) = item.strip_prefix("regexp:") {
                patterns.push(pat.to_owned());
            } else {
                exact.insert(item);
            }
        }
        let regexes = (!patterns.is_empty())
            .then(|| RegexSet::new(&patterns))
            .transpose()?;
        Ok(Self { exact, regexes })
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.regexes.is_none()
    }

    fn matches(&self, user: &str) -> bool {
        self.exact.contains(user) || self.regexes.as_ref().is_some_and(|set| set.is_match(user))
    }
}

#[inline]
fn push_merging_range<A: Copy + Ord>(
    pending: &mut Vec<(A, A)>,
    start: A,
    end: A,
    next: impl Fn(A) -> Option<A>,
) {
    if let Some(last) = pending.last_mut() {
        let touches = start >= last.0 && (start <= last.1 || next(last.1) == Some(start));
        if touches {
            if end > last.1 {
                last.1 = end;
            }
            return;
        }
    }
    pending.push((start, end));
}

fn add_v4_range_to_builder(builder: &mut IpRangeSetBuilder, mut cur: u32, end_u: u32) {
    loop {
        let trailing = cur.trailing_zeros();
        let max_span = end_u - cur;
        let mut prefix = 32 - trailing;
        while prefix < 32 {
            let span = (1u32 << (32 - prefix)) - 1;
            if span <= max_span {
                break;
            }
            prefix += 1;
        }
        builder.add_v4(Ipv4Net::new(Ipv4Addr::from(cur), prefix as u8).unwrap());
        let step = if prefix == 0 {
            u32::MAX
        } else {
            (1u32 << (32 - prefix)) - 1
        };
        if cur.saturating_add(step) >= end_u {
            break;
        }
        cur = cur + step + 1;
    }
}

fn add_v6_range_to_builder(builder: &mut IpRangeSetBuilder, mut cur: u128, end_u: u128) {
    loop {
        let trailing = cur.trailing_zeros();
        let max_span = end_u - cur;
        let mut prefix = 128 - trailing;
        while prefix < 128 {
            let span = (1u128 << (128 - prefix)) - 1;
            if span <= max_span {
                break;
            }
            prefix += 1;
        }
        builder.add_v6(Ipv6Net::new(Ipv6Addr::from(cur), prefix as u8).unwrap());
        let step = if prefix == 0 {
            u128::MAX
        } else {
            (1u128 << (128 - prefix)) - 1
        };
        if cur.saturating_add(step) >= end_u {
            break;
        }
        cur = cur + step + 1;
    }
}

/// Policy-wide first-match-wins IP interval index for pure-IP rules.
/// Flat sorted disjoint intervals `(start, end) -> min_rule_idx`, with an optional
/// 256-entry `/8` bucket table for large IPv4 tables. When any absorbed rule is tagged,
/// raw source intervals are retained so `remove_rule` can rebuild the index cleanly.
struct IpIndexSources {
    v4: Box<[(u32, u32, u32)]>,
    v6: Box<[(u128, u128, u32)]>,
}

#[derive(Default)]
struct IpIntervalIndex {
    v4_starts: Box<[u32]>,
    v4_ends: Box<[u32]>,
    v4_rules: Box<[u32]>,
    v4_buckets: Option<Box<[(u32, u32); 256]>>,
    v6_starts: Box<[u128]>,
    v6_ends: Box<[u128]>,
    v6_rules: Box<[u32]>,
    min_rule: Option<u32>,
    sources: Option<IpIndexSources>,
}

impl IpIntervalIndex {
    #[inline]
    fn is_empty(&self) -> bool {
        self.v4_starts.is_empty() && self.v6_starts.is_empty()
    }

    #[inline]
    fn min_rule_idx(&self) -> Option<usize> {
        self.min_rule.map(|r| r as usize)
    }

    fn rebuild_without(&self, removed: &[bool]) -> Self {
        let Some(sources) = &self.sources else {
            return Self::default();
        };
        let mut builder = IpIntervalIndexBuilder::default();
        for &(s, e, rule_idx) in &sources.v4 {
            if !removed[rule_idx as usize] {
                builder.min_rule = Some(builder.min_rule.map_or(rule_idx, |m| m.min(rule_idx)));
                builder.v4.push((s, e, rule_idx));
            }
        }
        for &(s, e, rule_idx) in &sources.v6 {
            if !removed[rule_idx as usize] {
                builder.min_rule = Some(builder.min_rule.map_or(rule_idx, |m| m.min(rule_idx)));
                builder.v6.push((s, e, rule_idx));
            }
        }
        builder.build_with_sources(true)
    }

    #[inline]
    fn search_v4(&self, addr: u32) -> Option<usize> {
        if self.v4_starts.is_empty() {
            return None;
        }
        let (lo, hi) = if let Some(buckets) = &self.v4_buckets {
            let (l, h) = buckets[(addr >> 24) as usize];
            (l as usize, h as usize)
        } else {
            (0, self.v4_starts.len())
        };
        let rel = self.v4_starts[lo..hi].partition_point(|&s| s <= addr);
        if rel > 0 {
            let idx = lo + rel - 1;
            if addr <= self.v4_ends[idx] {
                return Some(self.v4_rules[idx] as usize);
            }
        }
        None
    }

    #[inline]
    fn search_v6(&self, addr: u128) -> Option<usize> {
        if self.v6_starts.is_empty() {
            return None;
        }
        let idx = self.v6_starts.partition_point(|&s| s <= addr);
        if idx > 0 && addr <= self.v6_ends[idx - 1] {
            return Some(self.v6_rules[idx - 1] as usize);
        }
        None
    }

    #[inline]
    fn search(&self, ip: IpAddr) -> Option<usize> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.search_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.search_v6(u128::from(v6)),
        }
    }
}

#[derive(Default)]
struct IpIntervalIndexBuilder {
    v4: Vec<(u32, u32, u32)>,
    v6: Vec<(u128, u128, u32)>,
    min_rule: Option<u32>,
}

impl IpIntervalIndexBuilder {
    fn add_v4_ranges(&mut self, ranges: &[(u32, u32)], rule_idx: u32) {
        if ranges.is_empty() {
            return;
        }
        self.min_rule = Some(self.min_rule.map_or(rule_idx, |m| m.min(rule_idx)));
        self.v4.reserve(ranges.len());
        for &(start, end) in ranges {
            self.v4.push((start, end, rule_idx));
        }
    }

    fn add_v6_ranges(&mut self, ranges: &[(u128, u128)], rule_idx: u32) {
        if ranges.is_empty() {
            return;
        }
        self.min_rule = Some(self.min_rule.map_or(rule_idx, |m| m.min(rule_idx)));
        self.v6.reserve(ranges.len());
        for &(start, end) in ranges {
            self.v6.push((start, end, rule_idx));
        }
    }

    fn sweep<A>(
        mut input: Vec<(A, A, u32)>,
        sub_one: impl Fn(A) -> A,
        add_one: impl Fn(A) -> Option<A>,
        zero: A,
    ) -> (Box<[A]>, Box<[A]>, Box<[u32]>)
    where
        A: Copy + Ord,
    {
        if input.is_empty() {
            return (Box::default(), Box::default(), Box::default());
        }
        input.sort_unstable_by_key(|&(start, _, rule)| (start, rule));
        let mut starts: Vec<A> = Vec::with_capacity(input.len());
        let mut ends: Vec<A> = Vec::with_capacity(input.len());
        let mut rules: Vec<u32> = Vec::with_capacity(input.len());
        let mut active: BinaryHeap<Reverse<(u32, A)>> = BinaryHeap::new();
        let mut i = 0usize;
        let mut pos = zero;

        while i < input.len() || !active.is_empty() {
            while let Some(&Reverse((_, end))) = active.peek() {
                if end < pos {
                    active.pop();
                } else {
                    break;
                }
            }
            if active.is_empty() {
                if i >= input.len() {
                    break;
                }
                pos = input[i].0;
            }
            while i < input.len() && input[i].0 <= pos {
                active.push(Reverse((input[i].2, input[i].1)));
                i += 1;
            }
            let Some(&Reverse((best_rule, best_end))) = active.peek() else {
                continue;
            };
            if best_end < pos {
                active.pop();
                continue;
            }
            let seg_end = if i < input.len() && input[i].0 <= best_end {
                sub_one(input[i].0)
            } else {
                best_end
            };
            if let (Some(&last_rule), Some(last_end)) = (rules.last(), ends.last_mut())
                && last_rule == best_rule
                && add_one(*last_end) == Some(pos)
            {
                *last_end = seg_end;
            } else {
                starts.push(pos);
                ends.push(seg_end);
                rules.push(best_rule);
            }
            match add_one(seg_end) {
                Some(next_pos) => pos = next_pos,
                None => break,
            }
        }
        (
            starts.into_boxed_slice(),
            ends.into_boxed_slice(),
            rules.into_boxed_slice(),
        )
    }

    #[cfg(test)]
    fn build(self) -> IpIntervalIndex {
        self.build_with_sources(false)
    }

    fn build_with_sources(self, retain_sources: bool) -> IpIntervalIndex {
        let sources = retain_sources.then(|| IpIndexSources {
            v4: self.v4.clone().into_boxed_slice(),
            v6: self.v6.clone().into_boxed_slice(),
        });
        let (v4_starts, v4_ends, v4_rules) =
            Self::sweep(self.v4, |x| x - 1, |x| x.checked_add(1), 0u32);
        let (v6_starts, v6_ends, v6_rules) =
            Self::sweep(self.v6, |x| x - 1, |x| x.checked_add(1), 0u128);
        let v4_buckets = if v4_starts.len() >= 256 {
            let mut buckets = [(0u32, 0u32); 256];
            for (b, slot) in buckets.iter_mut().enumerate() {
                let b_lo = (b as u32) << 24;
                let b_hi = b_lo | 0x00FF_FFFF;
                let lo = v4_ends.partition_point(|&e| e < b_lo) as u32;
                let hi = v4_starts.partition_point(|&s| s <= b_hi) as u32;
                *slot = (lo, hi);
            }
            Some(Box::new(buckets))
        } else {
            None
        };
        IpIntervalIndex {
            v4_starts,
            v4_ends,
            v4_rules,
            v4_buckets,
            v6_starts,
            v6_ends,
            v6_rules,
            min_rule: self.min_rule,
            sources,
        }
    }
}

#[derive(Default)]
pub(crate) struct IpGroups {
    pos: IpRangeSet,
    neg: IpRangeSet,
}

impl IpGroups {
    pub(crate) fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        let (groups, _) = Self::compile_with_index(items, geodata, None)?;
        Ok(groups)
    }

    fn compile_with_index(
        items: Vec<String>,
        geodata: &mut Geodata,
        ip_index: Option<(&mut IpIntervalIndexBuilder, u32)>,
    ) -> Result<(Self, bool)> {
        let mut pos_v4: Vec<(u32, u32)> = Vec::new();
        let mut pos_v6: Vec<(u128, u128)> = Vec::new();
        let mut neg_v4: Vec<(u32, u32)> = Vec::new();
        let mut neg_v6: Vec<(u128, u128)> = Vec::new();
        let mut tmp_v4: Vec<(u32, u32)> = Vec::new();
        let mut tmp_v6: Vec<(u128, u128)> = Vec::new();

        for item in items {
            tmp_v4.clear();
            tmp_v6.clear();
            if let Some(inverse) = geodata.visit_cidrs(&item, |net| match net {
                IpNet::V4(v4) => push_merging_range(
                    &mut tmp_v4,
                    u32::from(v4.network()),
                    u32::from(v4.broadcast()),
                    |a| a.checked_add(1),
                ),
                IpNet::V6(v6) => push_merging_range(
                    &mut tmp_v6,
                    u128::from(v6.network()),
                    u128::from(v6.broadcast()),
                    |a| a.checked_add(1),
                ),
            })? {
                let (dst_v4, dst_v6) = if inverse {
                    (&mut neg_v4, &mut neg_v6)
                } else {
                    (&mut pos_v4, &mut pos_v6)
                };
                for (s, e) in tmp_v4.drain(..) {
                    push_merging_range(dst_v4, s, e, |a| a.checked_add(1));
                }
                for (s, e) in tmp_v6.drain(..) {
                    push_merging_range(dst_v6, s, e, |a| a.checked_add(1));
                }
            } else {
                let (stripped, inverse) = crate::geodata::strip_negation(&item);
                let net = stripped
                    .parse::<IpNet>()
                    .or_else(|_| stripped.parse::<IpAddr>().map(IpNet::from))
                    .context("unsupported IP matcher")?;
                let (dst_v4, dst_v6) = if inverse {
                    (&mut neg_v4, &mut neg_v6)
                } else {
                    (&mut pos_v4, &mut pos_v6)
                };
                match net {
                    IpNet::V4(v4) => push_merging_range(
                        dst_v4,
                        u32::from(v4.network()),
                        u32::from(v4.broadcast()),
                        |a| a.checked_add(1),
                    ),
                    IpNet::V6(v6) => push_merging_range(
                        dst_v6,
                        u128::from(v6.network()),
                        u128::from(v6.broadcast()),
                        |a| a.checked_add(1),
                    ),
                }
            }
        }

        if let Some((builder, rule_idx)) = ip_index
            && neg_v4.is_empty()
            && neg_v6.is_empty()
            && (!pos_v4.is_empty() || !pos_v6.is_empty())
        {
            builder.add_v4_ranges(&pos_v4, rule_idx);
            builder.add_v6_ranges(&pos_v6, rule_idx);
            return Ok((Self::default(), true));
        }

        let mut pos = IpRangeSetBuilder::default();
        let mut neg = IpRangeSetBuilder::default();
        for (s, e) in pos_v4 {
            add_v4_range_to_builder(&mut pos, s, e);
        }
        for (s, e) in pos_v6 {
            add_v6_range_to_builder(&mut pos, s, e);
        }
        for (s, e) in neg_v4 {
            add_v4_range_to_builder(&mut neg, s, e);
        }
        for (s, e) in neg_v6 {
            add_v6_range_to_builder(&mut neg, s, e);
        }
        Ok((
            Self {
                pos: pos.build(),
                neg: neg.build(),
            },
            false,
        ))
    }

    fn is_empty(&self) -> bool {
        self.pos.is_empty() && self.neg.is_empty()
    }

    #[inline]
    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                (self.pos.has_v4() && self.pos.contains_v4(v4))
                    || (self.neg.has_v4() && !self.neg.contains_v4(v4))
            }
            IpAddr::V6(v6) => {
                (self.pos.has_v6() && self.pos.contains_v6(v6))
                    || (self.neg.has_v6() && !self.neg.contains_v6(v6))
            }
        }
    }
}

#[derive(Default)]
enum PortMatcher {
    #[default]
    Any,
    Single(u16),
    Range(u16, u16),
    Many(Box<[(u16, u16)]>),
}

impl PortMatcher {
    fn compile(value: serde_json::Value) -> Result<Self> {
        let mut ranges = match value {
            serde_json::Value::Null => return Ok(Self::Any),
            serde_json::Value::Number(number) => {
                let port = number
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .context("invalid port")?;
                return Ok(Self::Single(port));
            }
            serde_json::Value::String(text) => text
                .split(',')
                .filter(|v| !v.trim().is_empty())
                .map(|value| {
                    let (start, end) = value.split_once('-').unwrap_or((value, value));
                    let (start, end) = (start.trim().parse()?, end.trim().parse()?);
                    ensure!(start <= end, "invalid port range");
                    Ok((start, end))
                })
                .collect::<Result<Vec<(u16, u16)>>>()?,
            _ => bail!("unsupported port matcher"),
        };
        if ranges.is_empty() {
            return Ok(Self::Any);
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && (start <= last.1 || last.1.checked_add(1) == Some(start))
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged.push((start, end));
        }
        Ok(match merged.as_slice() {
            [] => Self::Any,
            &[(p, q)] if p == q => Self::Single(p),
            &[(lo, hi)] => Self::Range(lo, hi),
            _ => Self::Many(merged.into_boxed_slice()),
        })
    }

    #[inline]
    fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }

    #[inline]
    fn matches(&self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Single(p) => port == *p,
            Self::Range(lo, hi) => port >= *lo && port <= *hi,
            Self::Many(ranges) => {
                if ranges.len() <= 8 {
                    ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
                } else {
                    let idx = ranges.partition_point(|&(lo, _)| lo <= port);
                    idx > 0 && port <= ranges[idx - 1].1
                }
            }
        }
    }
}

const FIELD_DOMAIN: u32 = 1 << 0;
const FIELD_IP: u32 = 1 << 1;
const FIELD_SOURCE: u32 = 1 << 2;
const FIELD_SOURCE_PORT: u32 = 1 << 3;
const FIELD_LOCAL: u32 = 1 << 4;
const FIELD_LOCAL_PORT: u32 = 1 << 5;
const FIELD_PORT: u32 = 1 << 6;
const FIELD_ROUTE: u32 = 1 << 7;
const FIELD_NETWORK: u32 = 1 << 8;
const FIELD_INBOUND: u32 = 1 << 9;
const FIELD_USER: u32 = 1 << 10;
const FIELD_PROTOCOL: u32 = 1 << 11;
const FIELD_USER_LEVEL: u32 = 1 << 12;
const FIELD_RULE_SET: u32 = 1 << 13;
const FIELD_PROCESS: u32 = 1 << 14;
const FIELD_LOCAL_OS: u32 = 1 << 15;
const FIELD_ATTRS: u32 = 1 << 16;

fn normalize_os_name(os: &str) -> &str {
    if os.eq_ignore_ascii_case("macos") {
        "darwin"
    } else {
        os
    }
}

fn matches_current_os(os: &str) -> bool {
    normalize_os_name(os.trim()).eq_ignore_ascii_case(normalize_os_name(std::env::consts::OS))
}

#[derive(Default)]
struct AttrsMatcher {
    entries: Box<[(Box<str>, regex::Regex)]>,
}

impl AttrsMatcher {
    fn compile(value: Option<serde_json::Value>) -> Result<Self> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        match value {
            serde_json::Value::Null => Ok(Self::default()),
            serde_json::Value::Object(map) => {
                let mut entries = Vec::with_capacity(map.len());
                for (key, val) in map {
                    let pattern = val.as_str().ok_or_else(|| {
                        anyhow::anyhow!("routing rule attrs value for '{key}' must be a string")
                    })?;
                    let re = regex::Regex::new(pattern)
                        .with_context(|| format!("invalid regex in routing rule attrs '{key}'"))?;
                    entries.push((key.to_ascii_lowercase().into_boxed_str(), re));
                }
                Ok(Self {
                    entries: entries.into_boxed_slice(),
                })
            }
            _ => bail!("routing rule attrs must be an object"),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn matches(&self, attrs: &HashMap<String, String>) -> bool {
        self.entries.iter().all(|(key, re)| {
            let val = attrs.get(key.as_ref()).or_else(|| {
                attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            });
            val.is_some_and(|v| re.is_match(v))
        })
    }
}

const NET_TCP: u8 = 1 << 0;
const NET_UDP: u8 = 1 << 1;

#[inline]
/// Xray ignores `routeOnly` for fake-IP destinations and `fakedns` protocols.
fn route_only_applies(route_only: bool, has_fake: bool, protocol: &str) -> bool {
    route_only && !has_fake && !matches!(protocol, "fakedns" | "fakedns+others")
}

fn network_bit(network: &str) -> u8 {
    match network {
        "tcp" => NET_TCP,
        "udp" => NET_UDP,
        _ => 0,
    }
}

struct Rule {
    rule_tag: String,
    present_mask: u32,
    network_mask: u8,
    local_os_matched: bool,
    in_domain_index: bool,
    in_ip_index: bool,
    ports: PortMatcher,
    source_ports: PortMatcher,
    local_ports: PortMatcher,
    routes: PortMatcher,
    user_levels: PortMatcher,
    inbounds: Box<[Box<str>]>,
    protocols: Box<[Box<str>]>,
    users: UsersMatcher,
    sources: IpGroups,
    locals: IpGroups,
    ips: IpGroups,
    domains: Domains,
    rule_sets: Box<[Arc<crate::srs::RuleSetEntry>]>,
    process: crate::process_match::ProcessMatcher,
    attrs: AttrsMatcher,
    webhook: Option<Webhook>,
    action: Option<RuleAction>,
    ban_scope: BanScope,
    global_ban: Option<GlobalBan>,
    tag: Destination,
}

enum Destination {
    Outbound(Arc<str>),
    Balancer(Arc<str>),
    Block,
}

struct RuleCompileOutcome {
    rule: Rule,
    fully_trie_owned: bool,
    fully_ip_indexed: bool,
}

impl Rule {
    /// Compiles a rule, optionally absorbing pure-domain patterns into
    /// `domain_index` and anonymous pure-IP patterns into `ip_index`.
    fn compile(
        config: RuleConfig,
        rule_idx: u32,
        geodata: &mut Geodata,
        domain_index: Option<&mut DomainTrie<u32>>,
        ip_index: Option<&mut IpIntervalIndexBuilder>,
        rule_set_mgr: &crate::srs::RuleSetManager,
    ) -> Result<RuleCompileOutcome> {
        ensure!(
            matches!(config.kind.as_str(), "" | "field"),
            "unsupported routing rule type"
        );
        let attrs = AttrsMatcher::compile(config.attrs)?;
        let raw_local_os: Vec<String> = Vec::from(config.local_os)
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect();
        let has_local_os = !raw_local_os.is_empty();
        let local_os_matched = raw_local_os.iter().any(|os| matches_current_os(os));
        let sources = IpGroups::compile(config.source.into(), geodata)?;
        let locals = IpGroups::compile(config.local_ip.into(), geodata)?;
        let ports = PortMatcher::compile(config.port)?;
        let source_ports = PortMatcher::compile(config.source_port)?;
        let local_ports = PortMatcher::compile(config.local_port)?;
        let routes = PortMatcher::compile(config.vless_route)?;
        let user_levels = PortMatcher::compile(config.user_level)?;
        let mut network_mask = 0u8;
        for v in config
            .network
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if v.eq_ignore_ascii_case("tcp") {
                network_mask |= NET_TCP;
            } else if v.eq_ignore_ascii_case("udp") {
                network_mask |= NET_UDP;
            } else {
                bail!("invalid route network");
            }
        }
        let inbounds: Box<[Box<str>]> = Vec::from(config.inbound_tag)
            .into_iter()
            .map(Box::<str>::from)
            .collect();
        let protocols: Box<[Box<str>]> = Vec::from(config.protocol)
            .into_iter()
            .filter(|p| !p.is_empty())
            .map(Box::<str>::from)
            .collect();
        let raw_rule_sets: Vec<String> = Vec::from(config.rule_set);
        let has_rule_set_input = raw_rule_sets.iter().any(|s| !s.is_empty());
        let rule_sets: Box<[Arc<crate::srs::RuleSetEntry>]> = raw_rule_sets
            .into_iter()
            .filter(|s| !s.is_empty())
            .filter_map(|tag| rule_set_mgr.entry(&tag))
            .collect();
        let process = crate::process_match::ProcessMatcher::compile(
            config.process_name.into(),
            config.package_name.into(),
            config.uid,
        )?;
        let users = UsersMatcher::compile(config.user.into())?;
        let webhook = config.webhook.map(Webhook::compile).transpose()?;
        let global_ban = config.global_ban.map(GlobalBan::compile).transpose()?;
        let ban_scope = config.ban_scope;
        if ban_scope == BanScope::Global && webhook.is_none() && global_ban.is_none() {
            crate::log::warn(
                "app/tblocker",
                "routing rule has banScope \"global\" without webhook or globalBan; panel will not be notified",
            );
        }
        let action = RuleAction::compile(
            &config.action,
            &config.ip_ban_duration,
            &config.user_ban_duration,
        )?;
        // As Xray, a balancer is used only when no outbound is named.
        let tag = match (config.outbound_tag, config.balancer_tag) {
            (outbound, _) if !outbound.is_empty() => Destination::Outbound(Arc::from(outbound)),
            (_, balancer) if !balancer.is_empty() => Destination::Balancer(Arc::from(balancer)),
            _ if action.as_ref().is_some_and(|a| a.block_traffic) => Destination::Block,
            _ => bail!("routing rule names no outbound"),
        };

        let mut present_mask = 0u32;
        if !sources.is_empty() {
            present_mask |= FIELD_SOURCE;
        }
        if !source_ports.is_any() {
            present_mask |= FIELD_SOURCE_PORT;
        }
        if !locals.is_empty() {
            present_mask |= FIELD_LOCAL;
        }
        if !local_ports.is_any() {
            present_mask |= FIELD_LOCAL_PORT;
        }
        if !ports.is_any() {
            present_mask |= FIELD_PORT;
        }
        if !routes.is_any() {
            present_mask |= FIELD_ROUTE;
        }
        if network_mask != 0 {
            present_mask |= FIELD_NETWORK;
        }
        if !inbounds.is_empty() {
            present_mask |= FIELD_INBOUND;
        }
        if !users.is_empty() {
            present_mask |= FIELD_USER;
        }
        if !protocols.is_empty() {
            present_mask |= FIELD_PROTOCOL;
        }
        if !user_levels.is_any() && !user_levels.matches(0) {
            present_mask |= FIELD_USER_LEVEL;
        }
        if has_rule_set_input {
            present_mask |= FIELD_RULE_SET;
        }
        if !process.is_empty() {
            present_mask |= FIELD_PROCESS;
        }
        if has_local_os {
            present_mask |= FIELD_LOCAL_OS;
        }
        if !attrs.is_empty() {
            present_mask |= FIELD_ATTRS;
        }

        let raw_domains: Vec<String> = config.domain.into();
        let has_domain_input = !raw_domains.is_empty();
        let raw_ips: Vec<String> = config.ip.into();
        let has_ip_input = !raw_ips.is_empty();

        // Pure-IP rules (including tagged rules; rare `remove_rule` rebuilds the
        // index from retained sources) without webhooks absorb directly into the
        // policy-wide IpIntervalIndex, turning O(R_ip * log M) scans into one O(log M) lookup.
        let absorb_ip = ip_index.is_some()
            && present_mask == 0
            && user_levels.is_any()
            && !has_domain_input
            && has_ip_input
            && webhook.is_none()
            && global_ban.is_none();
        let (ips, fully_ip_indexed) = IpGroups::compile_with_index(
            raw_ips,
            geodata,
            if absorb_ip {
                ip_index.map(|i| (i, rule_idx))
            } else {
                None
            },
        )?;
        if fully_ip_indexed || !ips.is_empty() {
            present_mask |= FIELD_IP;
        }

        // Pure-domain rules (including tagged rules; dynamic removal is handled via
        // `removed_rules` + slot overflow in DomainTrie) absorb their exact/suffix
        // patterns directly into the policy-wide DomainIndex.
        let absorb_domain = domain_index.is_some()
            && present_mask == 0
            && user_levels.is_any()
            && has_domain_input
            && webhook.is_none()
            && global_ban.is_none();
        let domains = if absorb_domain {
            Domains::compile_with_index(raw_domains, geodata, domain_index.map(|i| (i, rule_idx)))?
        } else {
            Domains::compile(raw_domains, geodata)?
        };
        if has_domain_input && (absorb_domain || !domains.is_empty()) {
            present_mask |= FIELD_DOMAIN;
        }
        ensure!(
            present_mask != 0 || !user_levels.is_any(),
            "this rule has no effective fields"
        );
        let fully_trie_owned = absorb_domain && domains.is_empty();

        Ok(RuleCompileOutcome {
            rule: Self {
                rule_tag: config.rule_tag,
                present_mask,
                network_mask,
                local_os_matched,
                in_domain_index: absorb_domain,
                in_ip_index: fully_ip_indexed,
                ports,
                source_ports,
                local_ports,
                routes,
                user_levels,
                inbounds,
                protocols,
                users,
                sources,
                locals,
                ips,
                domains,
                rule_sets,
                process,
                attrs,
                webhook,
                action,
                ban_scope,
                global_ban,
                tag,
            },
            fully_trie_owned,
            fully_ip_indexed,
        })
    }

    #[inline]
    fn matches_metadata(&self, query: &Query<'_>) -> bool {
        let mask = self.present_mask;
        if (mask & FIELD_DOMAIN != 0) && query.domain_lower.is_none() {
            return false;
        }
        if (mask & FIELD_NETWORK != 0) && (self.network_mask & query.network_bit == 0) {
            return false;
        }
        if (mask & FIELD_PORT != 0) && !self.ports.matches(query.dst_port) {
            return false;
        }
        if (mask & FIELD_SOURCE_PORT != 0) && !self.source_ports.matches(query.source_port) {
            return false;
        }
        if (mask & FIELD_LOCAL_PORT != 0) && !self.local_ports.matches(query.local_port) {
            return false;
        }
        if (mask & FIELD_ROUTE != 0) && !self.routes.matches(query.route) {
            return false;
        }
        if (mask & FIELD_INBOUND != 0) && !self.inbounds.iter().any(|v| v.as_ref() == query.inbound)
        {
            return false;
        }
        if (mask & FIELD_PROTOCOL != 0)
            && !self
                .protocols
                .iter()
                .any(|value| query.protocol.starts_with(value.as_ref()))
        {
            return false;
        }
        if (mask & FIELD_USER != 0) && !self.users.matches(query.user) {
            return false;
        }
        if (mask & FIELD_USER_LEVEL != 0) && !self.user_levels.matches(query.user_level) {
            return false;
        }
        if (mask & FIELD_SOURCE != 0) && !query.source.is_some_and(|ip| self.sources.matches(ip)) {
            return false;
        }
        if (mask & FIELD_LOCAL != 0) && !query.local.is_some_and(|ip| self.locals.matches(ip)) {
            return false;
        }
        if (mask & FIELD_DOMAIN != 0)
            && !query
                .domain_lower
                .is_some_and(|d| self.domains.matches_normalized(d))
        {
            return false;
        }
        if (mask & FIELD_PROCESS != 0)
            && !query
                .process
                .as_ref()
                .is_some_and(|info| self.process.matches(info))
        {
            return false;
        }
        if (mask & FIELD_LOCAL_OS != 0) && !self.local_os_matched {
            return false;
        }
        if (mask & FIELD_ATTRS != 0)
            && !query.attrs.is_some_and(|attrs| self.attrs.matches(attrs))
        {
            return false;
        }
        true
    }
}

/// What routing rules look at, besides the destination IP.
struct Query<'a> {
    domain_lower: Option<&'a str>,
    dst_port: u16,
    source: Option<IpAddr>,
    source_port: u16,
    local: Option<IpAddr>,
    local_port: u16,
    route: u16,
    user_level: u16,
    network_bit: u8,
    inbound: &'a str,
    user: &'a str,
    protocol: &'a str,
    pub process: Option<crate::process_match::ProcessInfo>,
    pub attrs: Option<&'a HashMap<String, String>>,
}

enum OnDemandStep {
    Matched(Option<usize>),
    NeedsDns { resume_rule_idx: usize },
}

/// A route that waits for the destination's addresses.
enum Pending {
    /// IPOnDemand: an `ip` rule at `resume_rule_idx` needs them.
    OnDemand {
        gen_before: u64,
        resume_rule_idx: usize,
        trie_hit: Option<usize>,
    },
    /// IPIfNonMatch: nothing matched the name.
    OnMiss { gen_before: u64 },
}

enum RouteStep {
    Done {
        tag: Arc<str>,
        egress: Arc<Egress>,
        action: Option<crate::tblocker::RuleAction>,
        balancer: Option<Arc<str>>,
        open: bool,
        system_dns: bool,
    },
    Loopback(String),
    NeedsDns {
        pending: Pending,
        dns: Option<Arc<Resolver>>,
    },
}

enum TagRef<'a> {
    Borrowed(&'a str),
    Shared(Arc<str>),
}

impl AsRef<str> for TagRef<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Shared(s) => s.as_ref(),
        }
    }
}

impl TagRef<'_> {
    #[inline]
    fn into_string(self) -> String {
        self.as_ref().to_owned()
    }
}

static NEXT_ROUTER_ID: AtomicU64 = AtomicU64::new(1);

struct CachedPolicy {
    router_id: u64,
    generation: u64,
    policy: Arc<Policy>,
}

thread_local! {
    static POLICY_CACHE: std::cell::RefCell<Option<CachedPolicy>> =
        const { std::cell::RefCell::new(None) };
}

pub struct Router {
    router_id: u64,
    policy: RwLock<Arc<Policy>>,
    /// Monotonically incremented whenever `policy` is replaced or mutated.
    rules_gen: AtomicU64,
    allow: Option<Vec<SocketAddr>>,
    routing_events: tokio::sync::broadcast::Sender<RoutingEvent>,
    observer_changed: Arc<tokio::sync::Notify>,
    /// Outside `Policy`: received hints outlive a hot-reload.
    hints: Arc<crate::hints::HintCache>,
    hints_enabled: AtomicBool,
    /// Short-lived answers of the system resolver (names without a `dns` server).
    system_dns: dns::SystemCache,
}

impl Drop for Router {
    fn drop(&mut self) {
        let id = self.router_id;
        let _ = POLICY_CACHE.try_with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut()
                && slot.as_ref().is_some_and(|c| c.router_id == id)
            {
                *slot = None;
            }
        });
    }
}

pub struct PreparedRouterPolicy(Policy);

#[derive(Clone)]
struct Policy {
    /// Tags of the inbounds that serve applications on this host.
    local: HashSet<String>,
    default: Arc<str>,
    resolve_before: bool,
    resolve_on_miss: bool,
    dns: Option<Arc<Resolver>>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
    observer: Option<Arc<Observer>>,
    has_portals: bool,
    balancers: Arc<HashMap<Arc<str>, Balancer>>,
    rules: Vec<Arc<Rule>>,
    removed_rules: Vec<bool>,
    domain_index: Arc<DomainTrie<u32>>,
    domain_min_rule: Option<usize>,
    has_removed_trie_rules: bool,
    ip_index: Arc<IpIntervalIndex>,
    /// Indices into `rules` of active rules not fully owned by `domain_index` or `ip_index`.
    non_trie_rules: Vec<u32>,
    /// Indices into `rules` of active non-indexed rules that carry a destination `ip` condition.
    ip_rules: Vec<u32>,
    rule_sets: Arc<crate::srs::RuleSetManager>,
    outbounds: HashMap<Arc<str>, Arc<Egress>>,
}

impl Policy {
    fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        if let Some(dns) = self.dns.as_mut().and_then(Arc::get_mut) {
            dns.set_fakedns(fakedns.clone());
        }
        self.fakedns = Some(fakedns);
    }

    #[inline]
    fn has_ip_rules(&self) -> bool {
        !self.ip_rules.is_empty() || !self.ip_index.is_empty()
    }

    #[inline]
    fn matches_rule_sets(&self, rule: &Rule, query: &Query<'_>, dst_ip: Option<IpAddr>) -> bool {
        if rule.present_mask & FIELD_RULE_SET == 0 {
            return true;
        }
        let network = match query.network_bit {
            NET_TCP => "tcp",
            NET_UDP => "udp",
            _ => "",
        };
        let srs_query = crate::srs::SrsQuery {
            domain: query.domain_lower,
            domain_normalized: true,
            dst_ip,
            src_ip: query.source,
            dst_port: query.dst_port,
            src_port: query.source_port,
            network,
            protocol: query.protocol,
            process_name: query
                .process
                .as_ref()
                .and_then(|p| p.process_name.as_deref()),
            package_name: query
                .process
                .as_ref()
                .and_then(|p| p.package_name.as_deref()),
        };
        rule.rule_sets.iter().any(|entry| entry.matches(&srs_query))
    }

    #[inline]
    fn trie_hit(&self, query: &Query<'_>) -> Option<usize> {
        let d = query.domain_lower?;
        if !self.has_removed_trie_rules {
            self.domain_index
                .search_min_normalized(d)
                .map(|i| i as usize)
        } else {
            self.domain_index
                .search_min_filtered(d, |idx| !self.removed_rules[idx as usize])
                .map(|i| i as usize)
        }
    }

    #[inline]
    fn min_opt(a: Option<usize>, b: Option<usize>) -> Option<usize> {
        match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        }
    }

    fn match_direct(&self, query: &Query<'_>, ip: Option<IpAddr>) -> Option<usize> {
        let dom_min = query.domain_lower.and(self.domain_min_rule);
        let ip_min = ip.and_then(|_| self.ip_index.min_rule_idx());
        let prefix_limit = Self::min_opt(dom_min, ip_min).unwrap_or(usize::MAX);

        // Evaluate prefix non-trie rules before touching multi-MB domain/IP indices;
        // a match here is guaranteed to win by rule priority and short-circuits both indices.
        let mut split = 0usize;
        while split < self.non_trie_rules.len() {
            let idx = self.non_trie_rules[split] as usize;
            if idx >= prefix_limit {
                break;
            }
            split += 1;
            let rule = &self.rules[idx];
            if (rule.present_mask & FIELD_IP != 0) && ip.is_none() {
                continue;
            }
            if rule.matches_metadata(query)
                && ((rule.present_mask & FIELD_IP == 0)
                    || ip.is_some_and(|ip| rule.ips.matches(ip)))
                && self.matches_rule_sets(rule, query, ip)
            {
                return Some(idx);
            }
        }

        let (domain_hit, ip_hit) = if ip_min.is_some_and(|im| im <= dom_min.unwrap_or(usize::MAX)) {
            let ih = ip.and_then(|addr| self.ip_index.search(addr));
            let dh = if dom_min.is_some_and(|dm| dm < ih.unwrap_or(usize::MAX)) {
                self.trie_hit(query)
            } else {
                None
            };
            (dh, ih)
        } else {
            let dh = if dom_min.is_some() {
                self.trie_hit(query)
            } else {
                None
            };
            let ih = if ip_min.is_some_and(|im| im < dh.unwrap_or(usize::MAX)) {
                ip.and_then(|addr| self.ip_index.search(addr))
            } else {
                None
            };
            (dh, ih)
        };
        let indexed_hit = Self::min_opt(domain_hit, ip_hit);
        let ceiling = indexed_hit.unwrap_or(usize::MAX);
        for &idx in &self.non_trie_rules[split..] {
            let idx = idx as usize;
            if idx >= ceiling {
                break;
            }
            let rule = &self.rules[idx];
            if (rule.present_mask & FIELD_IP != 0) && ip.is_none() {
                continue;
            }
            if rule.matches_metadata(query)
                && ((rule.present_mask & FIELD_IP == 0)
                    || ip.is_some_and(|ip| rule.ips.matches(ip)))
                && self.matches_rule_sets(rule, query, ip)
            {
                return Some(idx);
            }
        }
        indexed_hit
    }

    fn match_ip_pass(&self, query: &Query<'_>, ips: &[IpAddr]) -> Option<usize> {
        if ips.is_empty() || !self.has_ip_rules() {
            return None;
        }
        let ip_min = self.ip_index.min_rule_idx().unwrap_or(usize::MAX);
        let mut split = 0usize;
        while split < self.ip_rules.len() {
            let idx = self.ip_rules[split] as usize;
            if idx >= ip_min {
                break;
            }
            split += 1;
            let rule = &self.rules[idx];
            if rule.matches_metadata(query)
                && ips.iter().any(|&ip| {
                    rule.ips.matches(ip) && self.matches_rule_sets(rule, query, Some(ip))
                })
            {
                return Some(idx);
            }
        }
        let ip_index_hit = if self.ip_index.is_empty() {
            None
        } else {
            ips.iter().filter_map(|&ip| self.ip_index.search(ip)).min()
        };
        let ceiling = ip_index_hit.unwrap_or(usize::MAX);
        for &idx in &self.ip_rules[split..] {
            let idx = idx as usize;
            if idx >= ceiling {
                break;
            }
            let rule = &self.rules[idx];
            if rule.matches_metadata(query)
                && ips.iter().any(|&ip| {
                    rule.ips.matches(ip) && self.matches_rule_sets(rule, query, Some(ip))
                })
            {
                return Some(idx);
            }
        }
        ip_index_hit
    }

    /// Evaluates `IPOnDemand` prefix `non_trie_rules` strictly before
    /// `min(domain_min_rule, ip_min_rule)`, returning `Some(step)` if a prefix rule
    /// matches or requests DNS (or if neither index can match), or `None` with the
    /// next rule index `prefix_limit` to resume from after probing `domain_index`.
    fn match_on_demand_prefix(&self, query: &Query<'_>) -> Result<OnDemandStep, usize> {
        let dom_min = query.domain_lower.and(self.domain_min_rule);
        let ip_min = self.ip_index.min_rule_idx();
        let prefix_limit = Self::min_opt(dom_min, ip_min).unwrap_or(usize::MAX);
        for &idx in &self.non_trie_rules {
            let idx = idx as usize;
            if idx >= prefix_limit {
                return Err(prefix_limit);
            }
            let rule = &self.rules[idx];
            if !rule.matches_metadata(query) {
                continue;
            }
            if rule.present_mask & FIELD_IP == 0 {
                if self.matches_rule_sets(rule, query, None) {
                    return Ok(OnDemandStep::Matched(Some(idx)));
                }
                continue;
            }
            return Ok(OnDemandStep::NeedsDns {
                resume_rule_idx: idx,
            });
        }
        if prefix_limit == usize::MAX {
            Ok(OnDemandStep::Matched(None))
        } else {
            Err(prefix_limit)
        }
    }

    fn match_on_demand_pass(
        &self,
        query: &Query<'_>,
        resume_rule_idx: usize,
        trie_hit: Option<usize>,
        resolved_ips: Option<&[IpAddr]>,
    ) -> OnDemandStep {
        let start = self
            .non_trie_rules
            .partition_point(|&i| (i as usize) < resume_rule_idx);
        if let Some(ips) = resolved_ips {
            let ip_index_hit = if self.ip_index.is_empty() {
                None
            } else {
                ips.iter().filter_map(|&ip| self.ip_index.search(ip)).min()
            };
            let indexed_hit = Self::min_opt(trie_hit, ip_index_hit);
            let ceiling = indexed_hit.unwrap_or(usize::MAX);
            for &idx in &self.non_trie_rules[start..] {
                let idx = idx as usize;
                if idx >= ceiling {
                    break;
                }
                let rule = &self.rules[idx];
                if !rule.matches_metadata(query) {
                    continue;
                }
                if rule.present_mask & FIELD_IP == 0 {
                    if self.matches_rule_sets(rule, query, None) {
                        return OnDemandStep::Matched(Some(idx));
                    }
                    continue;
                }
                if ips.iter().any(|&ip| {
                    rule.ips.matches(ip) && self.matches_rule_sets(rule, query, Some(ip))
                }) {
                    return OnDemandStep::Matched(Some(idx));
                }
            }
            OnDemandStep::Matched(indexed_hit)
        } else {
            let first_indexed_ip = self.ip_index.min_rule_idx();
            let scan_limit = Self::min_opt(trie_hit, first_indexed_ip).unwrap_or(usize::MAX);
            for &idx in &self.non_trie_rules[start..] {
                let idx = idx as usize;
                if idx >= scan_limit {
                    break;
                }
                let rule = &self.rules[idx];
                if !rule.matches_metadata(query) {
                    continue;
                }
                if rule.present_mask & FIELD_IP == 0 {
                    if self.matches_rule_sets(rule, query, None) {
                        return OnDemandStep::Matched(Some(idx));
                    }
                    continue;
                }
                return OnDemandStep::NeedsDns {
                    resume_rule_idx: idx,
                };
            }
            if let Some(ip_idx) = first_indexed_ip
                && ip_idx < trie_hit.unwrap_or(usize::MAX)
            {
                return OnDemandStep::NeedsDns {
                    resume_rule_idx: ip_idx,
                };
            }
            OnDemandStep::Matched(trie_hit)
        }
    }
}

pub struct Route {
    pub tag: Arc<str>,
    pub target: Target,
    pub egress: Arc<Egress>,
    pub addresses: Vec<SocketAddr>,
    /// Balancer tag that selected this route, if any (used for reactive failover).
    pub balancer: Option<Arc<str>>,
}

impl Router {
    /// Lock-free borrowed view of the current `Policy` validated by `rules_gen`.
    /// Borrows `&cached.policy` directly from `POLICY_CACHE` without cloning
    /// `Arc<Policy>` on the hot path; falls back to a single `RwLock::read` only
    /// when `rules_gen` changes.
    #[inline]
    fn with_policy<R>(&self, f: impl FnOnce(u64, &Policy) -> R) -> R {
        let generation = self.rules_gen.load(Acquire);
        let id = self.router_id;
        POLICY_CACHE.with(|cell| {
            if let Ok(borrow) = cell.try_borrow()
                && let Some(cached) = borrow.as_ref()
                && cached.router_id == id
                && cached.generation == generation
            {
                return f(generation, &cached.policy);
            }
            let (fresh_gen, fresh_policy) = {
                let guard = self.policy.read().unwrap();
                let g = self.rules_gen.load(Acquire);
                (g, Arc::clone(&*guard))
            };
            if let Ok(mut borrow) = cell.try_borrow_mut() {
                *borrow = Some(CachedPolicy {
                    router_id: id,
                    generation: fresh_gen,
                    policy: Arc::clone(&fresh_policy),
                });
            }
            f(fresh_gen, &fresh_policy)
        })
    }

    /// Lock-free owned snapshot of the current `Policy` (test helper).
    #[cfg(test)]
    #[inline]
    fn load_policy(&self) -> (u64, Arc<Policy>) {
        let generation = self.rules_gen.load(Acquire);
        let id = self.router_id;
        POLICY_CACHE.with(|cell| {
            if let Ok(borrow) = cell.try_borrow()
                && let Some(cached) = borrow.as_ref()
                && cached.router_id == id
                && cached.generation == generation
            {
                return (generation, Arc::clone(&cached.policy));
            }
            let (fresh_gen, fresh_policy) = {
                let guard = self.policy.read().unwrap();
                let g = self.rules_gen.load(Acquire);
                (g, Arc::clone(&*guard))
            };
            if let Ok(mut borrow) = cell.try_borrow_mut() {
                *borrow = Some(CachedPolicy {
                    router_id: id,
                    generation: fresh_gen,
                    policy: Arc::clone(&fresh_policy),
                });
            }
            (fresh_gen, fresh_policy)
        })
    }

    fn mutate_policy<R>(&self, f: impl FnOnce(&mut Policy) -> R) -> R {
        let mut guard = self.policy.write().unwrap();
        let res = f(Arc::make_mut(&mut *guard));
        self.rules_gen.fetch_add(1, Release);
        res
    }

    pub fn reset_connections(&self) {
        self.with_policy(|_, policy| {
            for egress in policy.outbounds.values() {
                egress.reset_connections();
            }
            if let Some(dns) = &policy.dns {
                dns.reset_pools();
            }
        });
    }

    /// Fast Rebind handler triggered on OS network / route / IP changes or
    /// explicit `on_network_changed()` calls.
    pub fn on_network_changed(&self) {
        // Another network may well have another resolver and other answers.
        self.system_dns.clear();
        self.with_policy(|_, policy| {
            for egress in policy.outbounds.values() {
                egress.on_network_changed();
            }
            if let Some(dns) = &policy.dns {
                dns.on_network_changed();
            }
        });
    }

    pub fn has_reverse_portals(&self) -> bool {
        self.with_policy(|_, policy| policy.has_portals)
    }

    pub fn reverse_portal(&self, tag: &str) -> Option<Arc<crate::reverse::Portal>> {
        self.with_policy(|_, policy| match policy.outbounds.get(tag)?.as_ref() {
            Egress::ReversePortal(portal) => Some(portal.clone()),
            _ => None,
        })
    }

    pub(crate) fn add_vless_portal(&self, tag: &str) -> Result<()> {
        self.mutate_policy(|policy| {
            if let Some(egress) = policy.outbounds.get(tag) {
                ensure!(
                    matches!(egress.as_ref(), Egress::ReversePortal(p) if p.is_vless()),
                    "reverse tag conflicts with outbound"
                );
            } else {
                policy.outbounds.insert(
                    Arc::from(tag),
                    Arc::new(Egress::ReversePortal(crate::reverse::Portal::vless(
                        tag.to_owned(),
                    ))),
                );
            }
            Ok(())
        })
    }

    /// Called under State::mutations after removing an account or listener.
    pub(crate) fn prune_vless_portals(&self, state: &crate::state::State) {
        let mut live = HashSet::new();
        let inbounds = state.inbounds.read().unwrap();
        let removed = state.removed_inbounds.read().unwrap();
        for (tag, users) in inbounds.iter() {
            if !removed.contains(tag) {
                live.extend(
                    users
                        .read()
                        .unwrap()
                        .values()
                        .filter_map(|u| u.reverse_tag.clone()),
                );
            }
        }
        self.mutate_policy(|policy| {
            policy.outbounds.retain(|tag, e| {
                !matches!(e.as_ref(), Egress::ReversePortal(p) if p.is_vless())
                    || live.contains(tag.as_ref())
            });
        });
    }

    pub fn insert_local(&self, tag: String) {
        self.mutate_policy(|policy| {
            policy.local.insert(tag);
        });
    }

    pub fn remove_local(&self, tag: &str) {
        self.mutate_policy(|policy| {
            policy.local.remove(tag);
        });
    }

    pub fn set_local(&self, local: HashSet<String>) {
        self.mutate_policy(|policy| {
            policy.local = local;
        });
    }

    pub fn observer_changed(&self) -> Arc<tokio::sync::Notify> {
        self.observer_changed.clone()
    }

    pub fn new(
        config: RoutingConfig,
        outbounds: Vec<Outbound>,
        allow: Option<Vec<SocketAddr>>,
        dns: Option<dns::Config>,
    ) -> Result<Self> {
        Self::new_with_reverse(config, outbounds, allow, dns, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_policy(
        config: RoutingConfig,
        outbounds: Vec<Outbound>,
        dns: Option<dns::Config>,
        fakedns_cfg: Option<crate::fakedns::FakeDnsConfig>,
        observatory: Option<ObservatoryConfig>,
        burst_observatory: Option<BurstObservatoryConfig>,
        portals: Vec<Arc<crate::reverse::Portal>>,
        local: HashSet<String>,
    ) -> Result<Policy> {
        let has_portals = portals.iter().any(|p| !p.is_vless());
        // As Xray: with no outbound there is no default handler and traffic is dropped.
        let default: Arc<str> = outbounds
            .first()
            .map(|o| Arc::from(o.tag.as_str()))
            .or_else(|| {
                portals
                    .iter()
                    .find(|p| !p.is_vless())
                    .map(|p| Arc::from(p.tag()))
            })
            .unwrap_or_else(|| Arc::from(""));
        let mut handlers: HashMap<Arc<str>, Arc<Egress>> = HashMap::new();
        for outbound in outbounds {
            let tag: Arc<str> = Arc::from(outbound.tag.as_str());
            let egress = Arc::new(
                Egress::compile(outbound).with_context(|| format!("configure outbound {tag}"))?,
            );
            ensure!(
                handlers.insert(tag, egress).is_none(),
                "duplicate outbound tag"
            );
        }
        for portal in portals {
            let tag: Arc<str> = Arc::from(portal.tag());
            ensure!(
                handlers
                    .insert(tag, Arc::new(Egress::ReversePortal(portal)))
                    .is_none(),
                "duplicate outbound tag"
            );
        }
        let rule_sets = crate::srs::RuleSetManager::load_configs(config.rule_set)?;
        let mut geodata = Geodata::default();
        let mut dns = dns
            .map(|config| Resolver::compile(config, &mut geodata))
            .transpose()?;
        let fakedns = if let Some(cfg) = fakedns_cfg {
            let compiled = Arc::new(crate::fakedns::FakeDns::compile(cfg.into_pools())?);
            if let Some(resolver) = dns.as_mut() {
                resolver.set_fakedns(compiled.clone());
            }
            Some(compiled)
        } else {
            dns.as_ref().and_then(|r| r.fakedns().cloned())
        };
        let dns = dns.map(Arc::new);
        let mut domain_index = DomainTrie::new();
        let mut domain_min_rule: Option<usize> = None;
        let mut ip_index_builder = IpIntervalIndexBuilder::default();
        let mut has_tagged_ip_index = false;
        let mut rules: Vec<Arc<Rule>> = Vec::new();
        let mut removed_rules: Vec<bool> = Vec::new();
        let mut non_trie_rules = Vec::new();
        let mut ip_rules = Vec::new();
        for rule_cfg in config
            .rules
            .into_iter()
            .filter(|rule| rule.outbound_tag != "REMNAWAVE_API")
            .filter(|rule| rule.enabled.unwrap_or(true))
        {
            let rule_idx = u32::try_from(rules.len()).context("routing rule count overflow")?;
            let outcome = Rule::compile(
                rule_cfg,
                rule_idx,
                &mut geodata,
                Some(&mut domain_index),
                Some(&mut ip_index_builder),
                &rule_sets,
            )?;
            if outcome.rule.in_domain_index {
                let idx = rule_idx as usize;
                domain_min_rule = Some(domain_min_rule.map_or(idx, |m| m.min(idx)));
            }
            if outcome.rule.in_ip_index && !outcome.rule.rule_tag.is_empty() {
                has_tagged_ip_index = true;
            }
            if !outcome.fully_trie_owned && !outcome.fully_ip_indexed {
                non_trie_rules.push(rule_idx);
            }
            if (outcome.rule.present_mask & FIELD_IP != 0) && !outcome.fully_ip_indexed {
                ip_rules.push(rule_idx);
            }
            rules.push(Arc::new(outcome.rule));
            removed_rules.push(false);
        }
        domain_index.seal();
        let ip_index = Arc::new(ip_index_builder.build_with_sources(has_tagged_ip_index));
        let mut balancers: HashMap<Arc<str>, Balancer> = HashMap::new();
        let handler_tags: Vec<String> = handlers.keys().map(|k| k.to_string()).collect();
        for balancer in config.balancers {
            let (tag, balancer) = Balancer::compile(balancer, handler_tags.iter())?;
            ensure!(
                balancers.insert(Arc::from(tag), balancer).is_none(),
                "duplicate balancer tag"
            );
        }
        for rule in &rules {
            match &rule.tag {
                Destination::Outbound(tag) => ensure!(
                    handlers.contains_key(tag.as_ref()),
                    "rule references an unknown outbound or balancer"
                ),
                Destination::Balancer(tag) => ensure!(
                    balancers.contains_key(tag.as_ref()),
                    "balancer {tag:?} not found"
                ),
                Destination::Block => {}
            }
        }
        for tag in handlers.keys() {
            let mut seen = HashSet::new();
            let mut current = tag.as_ref();
            while let Some(next) = handlers.get(current).and_then(|e| e.dialer_proxy()) {
                ensure!(
                    handlers.contains_key(next),
                    "dialerProxy references unknown outbound {next:?}"
                );
                ensure!(
                    seen.insert(current),
                    "dialerProxy chain contains a cycle at {next:?}"
                );
                current = next;
            }
        }
        // As Xray (infra/conf/router.go): case-insensitive, unknown means AsIs.
        let (resolve_before, resolve_on_miss) =
            match config.domain_strategy.to_ascii_lowercase().as_str() {
                "ipifnonmatch" => (false, true),
                "ipondemand" => (true, false),
                _ => (false, false),
            };
        let observer = match (observatory, burst_observatory) {
            (Some(obs), Some(burst)) => Some(Arc::new(Observer::both(
                Observatory::new(obs, &handler_tags),
                crate::balancer::BurstObservatory::new(burst, &handler_tags)?,
            ))),
            (Some(obs), None) => Some(Arc::new(Observer::Observatory(Observatory::new(
                obs,
                &handler_tags,
            )))),
            (None, Some(burst)) => Some(Arc::new(Observer::Burst(
                crate::balancer::BurstObservatory::new(burst, &handler_tags)?,
            ))),
            (None, None) => None,
        };
        Ok(Policy {
            local,
            default,
            resolve_before,
            resolve_on_miss,
            dns,
            fakedns,
            observer,
            has_portals,
            balancers: Arc::new(balancers),
            rules,
            removed_rules,
            domain_index: Arc::new(domain_index),
            domain_min_rule,
            has_removed_trie_rules: false,
            ip_index,
            non_trie_rules,
            ip_rules,
            rule_sets,
            outbounds: handlers,
        })
    }

    pub fn new_with_reverse(
        config: RoutingConfig,
        outbounds: Vec<Outbound>,
        allow: Option<Vec<SocketAddr>>,
        dns: Option<dns::Config>,
        portals: Vec<Arc<crate::reverse::Portal>>,
    ) -> Result<Self> {
        let policy = Self::compile_policy(
            config,
            outbounds,
            dns,
            None,
            None,
            None,
            portals,
            HashSet::new(),
        )?;
        let (routing_events, _) = tokio::sync::broadcast::channel(256);
        Ok(Self {
            router_id: NEXT_ROUTER_ID.fetch_add(1, Relaxed),
            policy: RwLock::new(Arc::new(policy)),
            rules_gen: AtomicU64::new(0),
            allow,
            routing_events,
            observer_changed: Arc::new(tokio::sync::Notify::new()),
            hints: Arc::new(crate::hints::HintCache::new()),
            hints_enabled: AtomicBool::new(true),
            system_dns: dns::SystemCache::default(),
        })
    }

    /// Compiles and validates a replacement routing/outbound/DNS/FakeDNS/observatory
    /// snapshot without mutating the live router. FakeDNS migration waits for commit.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_reload(
        &self,
        config: RoutingConfig,
        outbounds: Vec<Outbound>,
        dns: Option<dns::Config>,
        fakedns: Option<crate::fakedns::FakeDnsConfig>,
        observatory: Option<ObservatoryConfig>,
        burst_observatory: Option<BurstObservatoryConfig>,
        portals: Vec<Arc<crate::reverse::Portal>>,
        local: HashSet<String>,
    ) -> Result<PreparedRouterPolicy> {
        let next = Self::compile_policy(
            config,
            outbounds,
            dns,
            fakedns,
            observatory,
            burst_observatory,
            portals,
            local,
        )?;
        Ok(PreparedRouterPolicy(next))
    }

    /// Atomically swaps in a prepared policy snapshot and wakes the observatory supervisor.
    pub fn apply_reload(&self, prepared: PreparedRouterPolicy) {
        let mut next = prepared.0;
        let mut guard = self.policy.write().unwrap();
        if let Some(live) = &guard.fakedns {
            let replacement = next.fakedns.take().map(|fresh| {
                // Rebind the unpublished resolver before taking its pool table.
                next.set_fakedns(live.clone());
                Arc::into_inner(fresh).expect("unpublished FakeDNS must be uniquely owned")
            });
            live.reload(replacement);
        }
        // Keep live carriers for retained VLESS tags. Per-user revocation
        // independently tears down workers for removed/retagged accounts.
        for (tag, egress) in &mut next.outbounds {
            if matches!(egress.as_ref(), Egress::ReversePortal(p) if p.is_vless())
                && let Some(old) = guard.outbounds.get(tag.as_ref())
                && matches!(old.as_ref(), Egress::ReversePortal(p) if p.is_vless())
            {
                *egress = old.clone();
            }
        }
        *guard = Arc::new(next);
        self.rules_gen.fetch_add(1, Release);
        drop(guard);
        self.observer_changed.notify_waiters();
    }

    pub fn dns_resolver(&self) -> Option<Arc<Resolver>> {
        self.with_policy(|_, policy| policy.dns.clone())
    }

    pub fn rule_sets(&self) -> Arc<crate::srs::RuleSetManager> {
        self.policy.read().unwrap().rule_sets.clone()
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        self.mutate_policy(|policy| policy.set_fakedns(fakedns));
    }

    #[cfg(test)]
    pub fn fakedns(&self) -> Option<Arc<crate::fakedns::FakeDns>> {
        self.with_policy(|_, policy| policy.fakedns.clone())
    }

    pub fn fakedns_lookup(&self, ip: IpAddr) -> Option<String> {
        self.with_policy(|_, policy| policy.fakedns.as_ref()?.lookup(ip))
    }

    pub async fn resolve(
        &self,
        target: &Target,
        configured: bool,
        ipv4_only: bool,
    ) -> Result<Vec<SocketAddr>> {
        match &target.host {
            Host::Ip(ip) => {
                if ipv4_only && !ip.is_ipv4() {
                    return Ok(Vec::new());
                }
                Ok(vec![SocketAddr::new(*ip, target.port)])
            }
            Host::Name(name) => {
                let dns = if configured {
                    self.with_policy(|_, policy| policy.dns.clone())
                } else {
                    None
                };
                let ips = self.resolve_ips_with_dns(name, dns, ipv4_only).await?;
                Ok(ips
                    .iter()
                    .map(|&ip| SocketAddr::new(ip, target.port))
                    .collect())
            }
        }
    }

    /// Resolves a hostname directly to `Arc<[IpAddr]>` without an intermediate
    /// `Vec<IpAddr>` copy on DNS/system cache hits.
    async fn resolve_ips_with_dns(
        &self,
        name: &str,
        dns: Option<Arc<Resolver>>,
        ipv4_only: bool,
    ) -> Result<Arc<[IpAddr]>> {
        if let Some(dns) = dns {
            return dns
                .lookup_shared(
                    name,
                    ipv4_only,
                    false,
                    |tag, address| self.direct_dns(tag, address, "udp"),
                    |tag, address| self.direct_dns(tag, address, "tcp"),
                )
                .await;
        }
        let ips = self
            .system_dns
            .resolve(name, dns::SYSTEM_LOOKUP_TIMEOUT)
            .await?;
        if ipv4_only && ips.iter().any(|ip| !ip.is_ipv4()) {
            let filtered: Arc<[IpAddr]> = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
            return Ok(filtered);
        }
        Ok(ips)
    }

    /// The addresses to dial a server at, as an outbound's `domainStrategy` says.
    pub async fn resolve_as(&self, target: &Target, strategy: Strategy) -> Result<Vec<SocketAddr>> {
        // A strategy is about names; an address written out is dialled as written.
        if !strategy.resolves() || !matches!(target.host, Host::Name(_)) {
            return self.resolve(target, false, false).await;
        }
        let has_dns = self.with_policy(|_, policy| policy.dns.is_some());
        match self
            .resolve(target, true, strategy.ipv4_only())
            .await
            .and_then(|addresses| strategy.select(addresses))
        {
            // "UseIP..." falls back to the plain lookup only when no built-in DNS
            // resolver is configured; otherwise falling back to `getaddrinfo` leaks
            // queries outside the configured DNS servers.
            Err(_) if !strategy.forces() && !has_dns => self.resolve(target, false, false).await,
            selected => selected,
        }
    }

    fn direct_dns(
        &self,
        inbound: &str,
        address: SocketAddr,
        network: &str,
    ) -> Option<crate::address::Options> {
        self.with_policy(|_, policy| {
            let query = Query {
                domain_lower: None,
                dst_port: address.port(),
                source: None,
                source_port: 0,
                local: None,
                local_port: 0,
                route: 0,
                user_level: 0,
                network_bit: network_bit(network),
                inbound,
                user: "",
                protocol: "",
                process: None,
                attrs: None,
            };
            let rule = policy
                .match_direct(&query, Some(address.ip()))
                .and_then(|idx| policy.rules.get(idx).map(Arc::as_ref));
            let tag = self.destination(policy, rule);
            match policy.outbounds.get(tag.as_ref()).map(Arc::as_ref) {
                Some(Egress::Direct(direct)) => Some(direct.dial_options()),
                _ => None,
            }
        })
    }

    /// The outbound a matched rule names; the default one without a rule, or
    /// when a balancer has nothing to offer.
    fn destination<'a>(&'a self, policy: &'a Policy, rule: Option<&'a Rule>) -> TagRef<'a> {
        match rule.map(|rule| &rule.tag) {
            Some(Destination::Outbound(tag)) => TagRef::Borrowed(tag.as_ref()),
            Some(Destination::Balancer(tag)) => match policy.balancers.get(tag.as_ref()) {
                Some(balancer) => balancer
                    .pick_arc(policy.observer.as_deref(), self.active_hints())
                    .map(TagRef::Shared)
                    .unwrap_or_else(|| TagRef::Borrowed(policy.default.as_ref())),
                None => TagRef::Borrowed("block"),
            },
            Some(Destination::Block) => TagRef::Borrowed("block"),
            None => TagRef::Borrowed(policy.default.as_ref()),
        }
    }

    /// Like [`Self::destination`], returning a shared `Arc<str>` with zero heap
    /// allocation so tags can leave a `with_policy` closure cheaply.
    fn destination_arc(&self, policy: &Policy, rule: Option<&Rule>) -> Arc<str> {
        static BLOCK_TAG: std::sync::OnceLock<Arc<str>> = std::sync::OnceLock::new();
        let block = || Arc::clone(BLOCK_TAG.get_or_init(|| Arc::from("block")));
        match rule.map(|rule| &rule.tag) {
            Some(Destination::Outbound(tag)) => Arc::clone(tag),
            Some(Destination::Balancer(tag)) => match policy.balancers.get(tag.as_ref()) {
                Some(balancer) => balancer
                    .pick_arc(policy.observer.as_deref(), self.active_hints())
                    .unwrap_or_else(|| Arc::clone(&policy.default)),
                None => block(),
            },
            Some(Destination::Block) => block(),
            None => Arc::clone(&policy.default),
        }
    }

    /// Synchronous route evaluation helper for C ABI differential tests.
    pub(crate) fn eval_route_sync(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        dst_port: u16,
        network: &str,
        inbound: &str,
        protocol: Option<&str>,
    ) -> (String, bool) {
        let mut stack = [0u8; 256];
        let domain_lower = domain.map(|d| normalize_domain(d, &mut stack));
        let query = Query {
            domain_lower: domain_lower.as_deref(),
            dst_port,
            source: None,
            source_port: 0,
            local: None,
            local_port: 0,
            route: 0,
            network_bit: network_bit(network),
            inbound,
            user: "",
            user_level: 0,
            protocol: protocol.unwrap_or(""),
            process: None,
            attrs: None,
        };
        self.with_policy(|_, policy| {
            let matched = policy.match_direct(&query, ip);
            let rule = matched.and_then(|idx| policy.rules.get(idx).map(Arc::as_ref));
            let is_blackhole = matches!(rule.map(|r| &r.tag), Some(Destination::Block))
                || matches!(rule.map(|r| &r.tag), Some(Destination::Balancer(b)) if !policy.balancers.contains_key(b.as_ref()));
            let tag = self.destination(policy, rule).into_string();
            (tag, is_blackhole)
        })
    }

    pub fn balancer_info(&self, tag: &str) -> Result<(Option<String>, Vec<String>)> {
        self.with_policy(|_, policy| {
            let balancer = policy
                .balancers
                .get(tag)
                .with_context(|| format!("unknown balancer {tag:?}"))?;
            Ok((
                balancer.override_target(),
                balancer.principle_targets(policy.observer.as_deref(), self.active_hints()),
            ))
        })
    }

    pub fn override_balancer_target(&self, balancer_tag: &str, target: &str) -> Result<()> {
        self.with_policy(|_, policy| {
            let balancer = policy
                .balancers
                .get(balancer_tag)
                .with_context(|| format!("unknown balancer {balancer_tag:?}"))?;
            if !target.is_empty() {
                ensure!(
                    policy.outbounds.contains_key(target),
                    "unknown outbound {target:?}"
                );
            }
            balancer.set_override(if target.is_empty() {
                None
            } else {
                Some(target.to_owned())
            });
            Ok(())
        })
    }

    pub fn remove_rule(&self, rule_tag: &str) -> bool {
        if rule_tag.is_empty() {
            return false;
        }
        let mut guard = self.policy.write().unwrap();
        let has_match = guard
            .rules
            .iter()
            .enumerate()
            .any(|(i, rule)| !guard.removed_rules[i] && rule.rule_tag == rule_tag);
        if !has_match {
            return false;
        }
        let policy = Arc::make_mut(&mut *guard);
        let mut removed_domain_indexed = false;
        let mut removed_ip_indexed = false;
        for (i, rule) in policy.rules.iter().enumerate() {
            if !policy.removed_rules[i] && rule.rule_tag == rule_tag {
                policy.removed_rules[i] = true;
                if rule.in_domain_index {
                    policy.has_removed_trie_rules = true;
                    removed_domain_indexed = true;
                }
                if rule.in_ip_index {
                    removed_ip_indexed = true;
                }
            }
        }
        if removed_domain_indexed {
            policy.domain_min_rule = policy
                .rules
                .iter()
                .enumerate()
                .find(|&(i, r)| !policy.removed_rules[i] && r.in_domain_index)
                .map(|(i, _)| i);
        }
        if removed_ip_indexed {
            policy.ip_index = Arc::new(policy.ip_index.rebuild_without(&policy.removed_rules));
        }
        let removed_flags = &policy.removed_rules;
        policy
            .non_trie_rules
            .retain(|&idx| !removed_flags[idx as usize]);
        policy.ip_rules.retain(|&idx| !removed_flags[idx as usize]);
        self.rules_gen.fetch_add(1, Release);
        true
    }

    pub(crate) fn add_rules(&self, configs: Vec<RuleConfig>, should_append: bool) -> Result<()> {
        // Compile before locking: reading geodata takes long enough that holding
        // the write lock would stall routing on every worker thread.
        let rule_sets = self.with_policy(|_, policy| policy.rule_sets.clone());
        let mut geodata = Geodata::shared();
        let mut domain_index = DomainTrie::new();
        let mut domain_min_rule: Option<usize> = None;
        let mut ip_index_builder = IpIntervalIndexBuilder::default();
        let mut has_tagged_ip_index = false;
        let mut compiled = Vec::new();
        for cfg in configs
            .into_iter()
            .filter(|r| r.outbound_tag != "REMNAWAVE_API")
            .filter(|r| r.enabled.unwrap_or(true))
        {
            let rule_idx = u32::try_from(compiled.len()).context("routing rule count overflow")?;
            // Only a replaced policy gets fresh policy-wide domain/IP indices to absorb into.
            let dom_idx = (!should_append).then_some(&mut domain_index);
            let ip_idx = (!should_append).then_some(&mut ip_index_builder);
            let outcome = Rule::compile(cfg, rule_idx, &mut geodata, dom_idx, ip_idx, &rule_sets)?;
            if outcome.rule.in_domain_index {
                let idx = rule_idx as usize;
                domain_min_rule = Some(domain_min_rule.map_or(idx, |m| m.min(idx)));
            }
            if outcome.rule.in_ip_index && !outcome.rule.rule_tag.is_empty() {
                has_tagged_ip_index = true;
            }
            compiled.push(outcome);
        }

        let mut guard = self.policy.write().unwrap();
        for outcome in &compiled {
            match &outcome.rule.tag {
                Destination::Outbound(tag) => ensure!(
                    guard.outbounds.contains_key(tag.as_ref()),
                    "rule references unknown outbound {tag:?}"
                ),
                Destination::Balancer(tag) => ensure!(
                    guard.balancers.contains_key(tag.as_ref()),
                    "balancer {tag:?} not found"
                ),
                Destination::Block => {}
            }
        }
        // Xray: "duplicate ruleTag" against live rules (when appending) and
        // within the batch itself.
        {
            let mut seen = std::collections::HashSet::new();
            for outcome in &compiled {
                if outcome.rule.rule_tag.is_empty() {
                    continue;
                }
                ensure!(
                    seen.insert(outcome.rule.rule_tag.as_str())
                        && !(should_append
                            && guard
                                .rules
                                .iter()
                                .enumerate()
                                .any(|(i, r)| !guard.removed_rules[i]
                                    && r.rule_tag == outcome.rule.rule_tag)),
                    "duplicate ruleTag {:?}",
                    outcome.rule.rule_tag
                );
            }
        }
        let base = if should_append { guard.rules.len() } else { 0 };
        u32::try_from(base + compiled.len()).context("routing rule count overflow")?;
        let policy = Arc::make_mut(&mut *guard);
        if !should_append {
            domain_index.seal();
            policy.domain_index = Arc::new(domain_index);
            policy.domain_min_rule = domain_min_rule;
            policy.has_removed_trie_rules = false;
            policy.ip_index = Arc::new(ip_index_builder.build_with_sources(has_tagged_ip_index));
            policy.rules.clear();
            policy.removed_rules.clear();
            policy.non_trie_rules.clear();
            policy.ip_rules.clear();
        }
        for outcome in compiled {
            let rule_idx = policy.rules.len() as u32;
            if !outcome.fully_trie_owned && !outcome.fully_ip_indexed {
                policy.non_trie_rules.push(rule_idx);
            }
            if (outcome.rule.present_mask & FIELD_IP != 0) && !outcome.fully_ip_indexed {
                policy.ip_rules.push(rule_idx);
            }
            policy.rules.push(Arc::new(outcome.rule));
            policy.removed_rules.push(false);
        }
        self.rules_gen.fetch_add(1, Release);
        Ok(())
    }

    pub fn list_rules(&self) -> Vec<(String, String)> {
        self.with_policy(|_, policy| {
            policy
                .rules
                .iter()
                .enumerate()
                .filter(|&(i, _)| !policy.removed_rules[i])
                .map(|(_, rule)| {
                    let tag = match &rule.tag {
                        Destination::Outbound(t) | Destination::Balancer(t) => t.to_string(),
                        Destination::Block => "block".to_owned(),
                    };
                    (tag, rule.rule_tag.clone())
                })
                .collect()
        })
    }

    pub fn add_outbound(&self, outbound: Outbound) -> Result<()> {
        let tag = outbound.tag.clone();
        ensure!(!tag.is_empty(), "outbound tag is empty");
        let egress = Arc::new(
            Egress::compile(outbound).with_context(|| format!("configure outbound {tag}"))?,
        );
        let mut guard = self.policy.write().unwrap();
        ensure!(
            !guard.outbounds.contains_key(tag.as_str()),
            "outbound {tag:?} already exists"
        );
        Arc::make_mut(&mut *guard)
            .outbounds
            .insert(Arc::from(tag), egress);
        self.rules_gen.fetch_add(1, Release);
        Ok(())
    }

    pub fn remove_outbound(&self, tag: &str) -> bool {
        let mut guard = self.policy.write().unwrap();
        if !guard.outbounds.contains_key(tag) {
            return false;
        }
        Arc::make_mut(&mut *guard).outbounds.remove(tag);
        self.rules_gen.fetch_add(1, Release);
        drop(guard);
        self.hints.clear(tag);
        true
    }

    pub fn list_outbounds(&self) -> Vec<(String, String)> {
        self.with_policy(|_, policy| {
            let mut list: Vec<(String, String)> = policy
                .outbounds
                .iter()
                .map(|(tag, egress)| (tag.to_string(), egress.protocol_type().to_owned()))
                .collect();
            list.sort_by(|a, b| a.0.cmp(&b.0));
            list
        })
    }

    pub fn subscribe_routing_events(&self) -> tokio::sync::broadcast::Receiver<RoutingEvent> {
        self.routing_events.subscribe()
    }

    #[cfg(test)]
    pub fn routing_subscriber_count(&self) -> usize {
        self.routing_events.receiver_count()
    }

    pub fn publish_routing_event(&self, event: RoutingEvent) {
        if self.routing_events.receiver_count() > 0 {
            let _ = self.routing_events.send(event);
        }
    }

    /// Dry-run route evaluation for `RoutingService.TestRoute` without opening any connection.
    pub async fn test_route(&self, mut event: RoutingEvent, publish: bool) -> Result<RoutingEvent> {
        let network = if event.network.is_empty() {
            "tcp"
        } else {
            event.network.as_str()
        };
        let net_bit = network_bit(network);
        let mut domain_stack = [0u8; 256];
        let domain_lower = if !event.target_domain.is_empty() {
            Some(normalize_domain(&event.target_domain, &mut domain_stack))
        } else {
            None
        };
        let initial_ip = event.target_ips.first().copied();
        let source = event.source_ips.first().copied();
        let local = event.local_ips.first().copied();
        let mut current_inbound = Cow::Borrowed(event.inbound_tag.as_str());
        let mut loopback_hops = 0u8;
        let (tag, group_tags) = self.with_policy(|_, policy| -> Result<(String, Vec<String>)> {
            loop {
                let query = Query {
                    inbound: current_inbound.as_ref(),
                    network_bit: net_bit,
                    protocol: event.protocol.as_str(),
                    domain_lower: domain_lower.as_deref(),
                    dst_port: event.target_port,
                    source,
                    source_port: event.source_port,
                    local,
                    local_port: event.local_port,
                    user: event.user.as_str(),
                    route: event.vless_route,
                    user_level: event.user_level,
                    process: None,
                    attrs: (!event.attributes.is_empty()).then_some(&event.attributes),
                };
                let matched_idx = policy.match_direct(&query, initial_ip);
                let matched_rule = matched_idx.map(|i| policy.rules[i].as_ref());
                let mut groups = Vec::new();
                if let Some(rule) = matched_rule
                    && let Destination::Balancer(btag) = &rule.tag
                {
                    groups.push(btag.to_string());
                }
                let tag = self.destination(policy, matched_rule);
                let loopback_next =
                    policy
                        .outbounds
                        .get(tag.as_ref())
                        .and_then(|e| match e.as_ref() {
                            Egress::Loopback(next) => Some(next.clone()),
                            _ => None,
                        });
                if let Some(next_inbound) = loopback_next {
                    loopback_hops += 1;
                    ensure!(loopback_hops <= 4, "loopback routing cycle detected");
                    current_inbound = Cow::Owned(next_inbound);
                    continue;
                }
                return Ok((tag.into_string(), groups));
            }
        })?;
        event.outbound_tag = tag;
        event.outbound_group_tags = group_tags;
        if publish {
            self.publish_routing_event(event.clone());
        }
        Ok(event)
    }

    pub fn observe(&mut self, config: ObservatoryConfig) {
        self.mutate_policy(|policy| {
            let tags: Vec<String> = policy.outbounds.keys().map(|k| k.to_string()).collect();
            let obs = Observatory::new(config, &tags);
            policy.observer = Some(Arc::new(
                match policy.observer.take().and_then(Arc::into_inner) {
                    Some(Observer::Burst(burst)) | Some(Observer::Both { burst, .. }) => {
                        Observer::both(obs, burst)
                    }
                    _ => Observer::Observatory(obs),
                },
            ));
        });
    }

    pub fn observe_burst(&mut self, config: BurstObservatoryConfig) -> Result<()> {
        self.mutate_policy(|policy| {
            let tags: Vec<String> = policy.outbounds.keys().map(|k| k.to_string()).collect();
            let burst = crate::balancer::BurstObservatory::new(config, &tags)?;
            policy.observer = Some(Arc::new(
                match policy.observer.take().and_then(Arc::into_inner) {
                    Some(Observer::Observatory(obs))
                    | Some(Observer::Both {
                        observatory: obs, ..
                    }) => Observer::both(obs, burst),
                    _ => Observer::Burst(burst),
                },
            ));
            Ok(())
        })
    }

    pub fn observer(&self) -> Option<Arc<Observer>> {
        self.with_policy(|_, policy| policy.observer.clone())
    }

    #[cfg(test)]
    pub fn hints(&self) -> &Arc<crate::hints::HintCache> {
        &self.hints
    }

    pub fn hints_enabled(&self) -> bool {
        self.hints_enabled.load(Relaxed)
    }

    pub fn set_hints_enabled(&self, enabled: bool) {
        self.hints_enabled.store(enabled, Relaxed);
    }

    pub fn has_bittorrent_rule(&self) -> bool {
        self.with_policy(|_, policy| {
            policy.rules.iter().enumerate().any(|(i, rule)| {
                !policy.removed_rules[i]
                    && rule
                        .protocols
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case("bittorrent"))
            })
        })
    }

    pub fn active_hints(&self) -> Option<&crate::hints::HintCache> {
        self.hints_enabled().then_some(self.hints.as_ref())
    }

    pub fn hint_sink(&self, tag: &str) -> Option<(Arc<crate::hints::HintCache>, String)> {
        (self.hints_enabled() && !tag.is_empty()).then(|| (self.hints.clone(), tag.to_owned()))
    }

    pub fn egress(&self, tag: &str) -> Option<Arc<Egress>> {
        self.with_policy(|_, policy| policy.outbounds.get(tag).cloned())
    }

    fn is_proxy_egress(egress: &Egress) -> bool {
        matches!(
            egress,
            Egress::Vless(_)
                | Egress::Shadowsocks(_)
                | Egress::Hysteria(_)
                | Egress::Socks(_)
                | Egress::Http(_)
                | Egress::WireGuard(_)
        )
    }

    /// Reports a real-traffic dial/handshake/timeout failure on a proxy outbound so the
    /// observer can immediately evict it and start accelerated recovery probing.
    pub fn report_dial_failure(&self, tag: &str, egress: &Egress) {
        if !Self::is_proxy_egress(egress) {
            return;
        }
        self.with_policy(|_, policy| {
            if let Some(observer) = &policy.observer
                && observer.tracks(tag)
            {
                observer.record_dial_failure(tag);
            }
        });
    }

    /// Reports a successful proxy dial/handshake duration for adaptive RTT spike detection.
    pub fn report_dial_success(&self, tag: &str, egress: &Egress, elapsed: std::time::Duration) {
        if !Self::is_proxy_egress(egress) {
            return;
        }
        self.with_policy(|_, policy| {
            if let Some(observer) = &policy.observer
                && observer.tracks(tag)
            {
                observer.record_dial_success(tag, elapsed);
            }
        });
    }

    /// Returns true if `balancer_tag` has at least one outbound outside `excluded`.
    pub fn has_balancer_alternative(&self, balancer_tag: &str, excluded: &[String]) -> bool {
        self.with_policy(|_, policy| {
            policy
                .balancers
                .get(balancer_tag)
                .is_some_and(|b| b.has_alternative(excluded))
        })
    }

    /// Picks an alternative outbound from `balancer_tag`, excluding already-tried tags.
    pub async fn pick_balancer_retry(
        &self,
        balancer_tag: &str,
        target: &Target,
        inbound: &str,
        excluded: &[String],
    ) -> Option<(Arc<str>, Arc<Egress>, Vec<SocketAddr>)> {
        let (tag, egress, open) = self.with_policy(|_, policy| {
            let balancer = policy.balancers.get(balancer_tag)?;
            let tag = balancer.pick_arc_excluding(
                policy.observer.as_deref(),
                self.active_hints(),
                excluded,
            )?;
            if excluded.iter().any(|e| e.as_str() == tag.as_ref()) {
                return None;
            }
            let egress = policy.outbounds.get(tag.as_ref())?.clone();
            let open = self.allow.is_some() || policy.local.contains(inbound);
            Some((tag, egress, open))
        })?;
        let mut addresses = Vec::new();
        if let Egress::Direct(direct) = egress.as_ref()
            && direct.dialer_proxy().is_none()
        {
            addresses = direct.addresses(self, target, open).await.ok()?;
            addresses.retain(|address| {
                self.allow
                    .as_ref()
                    .is_none_or(|allow| allow.contains(address))
            });
            if addresses.is_empty() {
                return None;
            }
        }
        Some((tag, egress, addresses))
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_matched(
        &self,
        policy: &Policy,
        matched_rule_idx: Option<usize>,
        open: bool,
        system_dns: bool,
        target: &Target,
        flow: Flow<'_>,
        network: &str,
        protocol: &str,
        has_override: bool,
        route_domain: Option<&str>,
    ) -> Result<RouteStep> {
        let rule = matched_rule_idx.and_then(|idx| policy.rules.get(idx).map(Arc::as_ref));
        let balancer_tag = match rule.map(|r| &r.tag) {
            Some(Destination::Balancer(b)) => Some(Arc::clone(b)),
            _ => None,
        };
        let tag = self.destination_arc(policy, rule);
        let action = rule.and_then(|rule| rule.action.clone());
        let ban_scope = rule.map(|r| r.ban_scope).unwrap_or_default();
        let ban_duration_sec = action
            .as_ref()
            .map_or(0, RuleAction::effective_ban_duration_secs);
        if let Some(webhook) = rule.and_then(|rule| rule.webhook.as_ref()) {
            let route_target_cow: Cow<'_, Target> = if has_override {
                Cow::Owned(Target {
                    host: Host::Name(route_domain.unwrap_or_default().to_owned()),
                    port: target.port,
                })
            } else {
                Cow::Borrowed(target)
            };
            webhook.fire(
                flow,
                0,
                "",
                protocol,
                network,
                target,
                &route_target_cow,
                tag.as_ref(),
                ban_scope,
                ban_duration_sec,
            );
        }
        if ban_scope == BanScope::Global
            && let Some(global_ban) = rule.and_then(|rule| rule.global_ban.as_ref())
        {
            global_ban.fire(flow, ban_duration_sec);
        }
        static BLOCK_EGRESS: std::sync::OnceLock<Arc<Egress>> = std::sync::OnceLock::new();
        let egress = if matches!(rule.map(|r| &r.tag), Some(Destination::Block)) {
            Arc::clone(BLOCK_EGRESS.get_or_init(|| Arc::new(Egress::Block)))
        } else {
            policy
                .outbounds
                .get(tag.as_ref())
                .context("outbound unavailable")?
                .clone()
        };
        if let Egress::Loopback(next_inbound) = egress.as_ref() {
            return Ok(RouteStep::Loopback(next_inbound.clone()));
        }
        Ok(RouteStep::Done {
            tag,
            egress,
            action,
            balancer: balancer_tag,
            open,
            system_dns,
        })
    }

    pub async fn route(
        &self,
        target: &Target,
        network: &str,
        flow: Flow<'_>,
        sniffing: &Sniffing,
        detected: &Detected,
    ) -> Result<Route> {
        let bans = crate::tblocker::registry();
        ensure!(
            !bans.is_banned(flow.peer.ip(), flow.email, flow.id),
            "client is temporarily banned"
        );
        let target_ip = match target.host {
            Host::Ip(ip) => Some(ip),
            Host::Name(_) => None,
        };
        let faked_name = if sniffing.wants_fakedns() {
            target_ip.and_then(|ip| self.with_policy(|_, p| p.fakedns.as_ref()?.lookup_arc(ip)))
        } else {
            None
        };
        let has_fake = faked_name.is_some();
        let sniffed_name = sniffing.routing_domain(detected, target_ip);
        let has_override = sniffed_name.is_some() || has_fake;
        let route_domain: Option<&str> =
            sniffed_name
                .or(faked_name.as_deref())
                .or_else(|| match &target.host {
                    Host::Name(name) => Some(name.as_str()),
                    Host::Ip(_) => None,
                });
        // As Xray (dispatcher/default.go): routeOnly never applies to fake-IP targets.
        let route_only = route_only_applies(sniffing.route_only, has_fake, detected.protocol);
        // With routeOnly the real destination IP stays visible to `ip` rules.
        let initial_ip = if route_only || !has_override {
            target_ip
        } else {
            None
        };
        let net_bit = network_bit(network);
        let user_level = crate::udp::USER_LEVEL
            .try_with(|l| u16::try_from(*l).unwrap_or(u16::MAX))
            .unwrap_or(0);
        let mut current_inbound = Cow::Borrowed(flow.inbound);
        let mut resolved_ips: Option<Arc<[IpAddr]>> = None;
        let mut loopback_hops = 0u8;
        let (tag, egress, action, balancer, open, system_dns) = loop {
            // Keep `domain_stack` ([u8; 256]) and `Query` strictly inside synchronous
            // blocks so they are never captured across `.await` points in the Future state.
            let step = {
                let mut domain_stack = [0u8; 256];
                let domain_lower =
                    route_domain.map(|name| normalize_domain(name, &mut domain_stack));
                let query = Query {
                    domain_lower: domain_lower.as_deref(),
                    dst_port: target.port,
                    source: Some(flow.peer.ip()),
                    source_port: flow.peer.port(),
                    local: Some(flow.listener.ip()),
                    local_port: flow.listener.port(),
                    route: flow.route,
                    user_level,
                    network_bit: net_bit,
                    inbound: &current_inbound,
                    user: flow.email,
                    protocol: detected.protocol,
                    process: None,
                    attrs: None,
                };
                self.with_policy(|gen_before, policy| -> Result<RouteStep> {
                    let open = self.allow.is_some() || policy.local.contains(flow.inbound);
                    let system_dns = policy.dns.is_none();
                    if policy.resolve_before && initial_ip.is_none() {
                        let (start_idx, trie_hit) = if resolved_ips.is_none() {
                            match policy.match_on_demand_prefix(&query) {
                                Ok(OnDemandStep::Matched(matched)) => {
                                    return self.resolve_matched(
                                        policy,
                                        matched,
                                        open,
                                        system_dns,
                                        target,
                                        flow,
                                        network,
                                        detected.protocol,
                                        has_override,
                                        route_domain,
                                    );
                                }
                                Ok(OnDemandStep::NeedsDns { resume_rule_idx }) => {
                                    return Ok(RouteStep::NeedsDns {
                                        pending: Pending::OnDemand {
                                            gen_before,
                                            resume_rule_idx,
                                            trie_hit: policy.trie_hit(&query),
                                        },
                                        dns: policy.dns.clone(),
                                    });
                                }
                                Err(prefix_limit) => (prefix_limit, policy.trie_hit(&query)),
                            }
                        } else {
                            (0, policy.trie_hit(&query))
                        };
                        match policy.match_on_demand_pass(
                            &query,
                            start_idx,
                            trie_hit,
                            resolved_ips.as_deref(),
                        ) {
                            OnDemandStep::Matched(matched) => self.resolve_matched(
                                policy,
                                matched,
                                open,
                                system_dns,
                                target,
                                flow,
                                network,
                                detected.protocol,
                                has_override,
                                route_domain,
                            ),
                            OnDemandStep::NeedsDns { resume_rule_idx } => Ok(RouteStep::NeedsDns {
                                pending: Pending::OnDemand {
                                    gen_before,
                                    resume_rule_idx,
                                    trie_hit,
                                },
                                dns: policy.dns.clone(),
                            }),
                        }
                    } else {
                        let direct_hit = policy.match_direct(&query, initial_ip);
                        if direct_hit.is_some()
                            || !(policy.resolve_on_miss
                                && initial_ip.is_none()
                                && policy.has_ip_rules())
                        {
                            self.resolve_matched(
                                policy,
                                direct_hit,
                                open,
                                system_dns,
                                target,
                                flow,
                                network,
                                detected.protocol,
                                has_override,
                                route_domain,
                            )
                        } else {
                            Ok(RouteStep::NeedsDns {
                                pending: Pending::OnMiss { gen_before },
                                dns: policy.dns.clone(),
                            })
                        }
                    }
                })?
            };
            let step = match step {
                RouteStep::NeedsDns { pending, dns } => {
                    static EMPTY_IPS: std::sync::OnceLock<Arc<[IpAddr]>> =
                        std::sync::OnceLock::new();
                    let empty_ips =
                        || Arc::clone(EMPTY_IPS.get_or_init(|| Arc::<[IpAddr]>::from([])));
                    let ips = match route_domain {
                        Some(name) => Box::pin(self.resolve_ips_with_dns(name, dns, false))
                            .await
                            .unwrap_or_else(|_| empty_ips()),
                        None => empty_ips(),
                    };
                    resolved_ips = Some(ips);
                    // Reload may have changed policy while DNS was pending.
                    // Re-evaluate every guard from the policy that now decides
                    // the route, before any private address is handed to the
                    // dialer.
                    let mut domain_stack = [0u8; 256];
                    let domain_lower =
                        route_domain.map(|name| normalize_domain(name, &mut domain_stack));
                    let query = Query {
                        domain_lower: domain_lower.as_deref(),
                        dst_port: target.port,
                        source: Some(flow.peer.ip()),
                        source_port: flow.peer.port(),
                        local: Some(flow.listener.ip()),
                        local_port: flow.listener.port(),
                        route: flow.route,
                        user_level,
                        network_bit: net_bit,
                        inbound: &current_inbound,
                        user: flow.email,
                        protocol: detected.protocol,
                        process: None,
                        attrs: None,
                    };
                    self.with_policy(|cur_gen, policy| -> Result<RouteStep> {
                        let open = self.allow.is_some() || policy.local.contains(flow.inbound);
                        let system_dns = policy.dns.is_none();
                        let matched = match pending {
                            Pending::OnDemand {
                                gen_before,
                                resume_rule_idx,
                                trie_hit,
                            } => {
                                let (start_idx, effective_trie_hit) = if cur_gen == gen_before {
                                    (resume_rule_idx, trie_hit)
                                } else {
                                    (0, policy.trie_hit(&query))
                                };
                                match policy.match_on_demand_pass(
                                    &query,
                                    start_idx,
                                    effective_trie_hit,
                                    resolved_ips.as_deref(),
                                ) {
                                    OnDemandStep::Matched(matched) => matched,
                                    OnDemandStep::NeedsDns { .. } => unreachable!(),
                                }
                            }
                            Pending::OnMiss { gen_before } => {
                                let ips_slice = resolved_ips.as_deref().unwrap_or(&[]);
                                if cur_gen == gen_before {
                                    policy.match_ip_pass(&query, ips_slice)
                                } else {
                                    policy
                                        .match_direct(&query, initial_ip)
                                        .or_else(|| policy.match_ip_pass(&query, ips_slice))
                                }
                            }
                        };
                        self.resolve_matched(
                            policy,
                            matched,
                            open,
                            system_dns,
                            target,
                            flow,
                            network,
                            detected.protocol,
                            has_override,
                            route_domain,
                        )
                    })?
                }
                other => other,
            };
            match step {
                RouteStep::Done {
                    tag,
                    egress,
                    action,
                    balancer,
                    open,
                    system_dns,
                } => break (tag, egress, action, balancer, open, system_dns),
                RouteStep::Loopback(next_inbound) => {
                    loopback_hops += 1;
                    ensure!(loopback_hops <= 4, "loopback routing cycle detected");
                    current_inbound = Cow::Owned(next_inbound);
                    continue;
                }
                RouteStep::NeedsDns { .. } => unreachable!(),
            }
        };
        let mut blocked = matches!(egress.as_ref(), Egress::Block)
            || (matches!(egress.as_ref(), Egress::BlockHttp) && network != "tcp");
        if let Some(action) = action {
            if action.ban_ip {
                bans.ban_ip(flow.peer.ip(), action.ip_ban_duration);
            }
            if action.ban_user {
                bans.ban_user(flow.email, flow.id, action.user_ban_duration);
            }
            if action.block_traffic {
                blocked = true;
            }
        }
        // Construct owned connect_target at most once (borrowed when route_only or no override).
        let connect_target: Cow<'_, Target> = if has_override && !route_only {
            let name = match sniffed_name {
                Some(s) => s.to_owned(),
                None => faked_name.as_deref().unwrap_or_default().to_owned(),
            };
            Cow::Owned(Target {
                host: Host::Name(name),
                port: target.port,
            })
        } else {
            Cow::Borrowed(target)
        };
        if self.routing_events.receiver_count() > 0 {
            let (target_domain, target_ips) = match &connect_target.host {
                Host::Name(name) => (name.clone(), Vec::new()),
                Host::Ip(ip) => (String::new(), vec![*ip]),
            };
            let _ = self.routing_events.send(RoutingEvent {
                inbound_tag: crate::state::display_tag(flow.inbound).to_owned(),
                network: network.to_owned(),
                source_ips: vec![flow.peer.ip()],
                target_ips,
                source_port: flow.peer.port(),
                target_port: connect_target.port,
                target_domain,
                protocol: detected.protocol.to_owned(),
                user: flow.email.to_owned(),
                attributes: HashMap::new(),
                outbound_group_tags: Vec::new(),
                outbound_tag: tag.to_string(),
                local_ips: vec![flow.listener.ip()],
                local_port: flow.listener.port(),
                vless_route: flow.route,
                user_level,
            });
        }
        if crate::log::access_enabled() {
            crate::log::access(
                flow.peer.ip(),
                flow.peer.port(),
                network,
                &connect_target.authority(),
                flow.inbound,
                tag.as_ref(),
                flow.email,
                blocked,
            );
        }
        ensure!(!blocked, "routing blocked the destination");
        let mut addresses = Vec::new();
        if let Egress::Direct(direct) = egress.as_ref()
            && direct.dialer_proxy().is_none()
        {
            // The private-network guard protects a server from its users, not a
            // client from the applications on its own host (`open`).
            //
            // Routing has just asked the system resolver for this very name (no
            // `dns` section); a freedom that would ask it again dials that answer.
            let prefetched = resolved_ips
                .as_deref()
                .filter(|ips| system_dns && !ips.is_empty() && (!route_only || !has_override));
            addresses = direct
                .addresses_prefetched_for_network(
                    self,
                    connect_target.as_ref(),
                    open,
                    prefetched,
                    network,
                )
                .await?;
            addresses.retain(|address| {
                self.allow
                    .as_ref()
                    .is_none_or(|allow| allow.contains(address))
            });
            ensure!(!addresses.is_empty(), "destination not permitted");
        }
        Ok(Route {
            tag,
            target: connect_target.into_owned(),
            egress,
            addresses,
            balancer,
        })
    }

    pub fn disable_torrent(&self) {
        self.mutate_policy(|policy| {
            let tag = crate::go_router::TORRENT_OUTBOUND;
            let mut removed_any = false;
            let mut removed_domain_indexed = false;
            let mut removed_ip_indexed = false;
            for (i, rule) in policy.rules.iter().enumerate() {
                if !policy.removed_rules[i]
                    && matches!(&rule.tag, Destination::Outbound(name) if name.as_ref() == tag)
                    && rule.webhook.is_some()
                {
                    policy.removed_rules[i] = true;
                    if rule.in_domain_index {
                        policy.has_removed_trie_rules = true;
                        removed_domain_indexed = true;
                    }
                    if rule.in_ip_index {
                        removed_ip_indexed = true;
                    }
                    removed_any = true;
                }
            }
            if removed_domain_indexed {
                policy.domain_min_rule = policy
                    .rules
                    .iter()
                    .enumerate()
                    .find(|&(i, r)| !policy.removed_rules[i] && r.in_domain_index)
                    .map(|(i, _)| i);
            }
            if removed_ip_indexed {
                policy.ip_index = Arc::new(policy.ip_index.rebuild_without(&policy.removed_rules));
            }
            if removed_any {
                let removed_flags = &policy.removed_rules;
                policy
                    .non_trie_rules
                    .retain(|&idx| !removed_flags[idx as usize]);
                policy.ip_rules.retain(|&idx| !removed_flags[idx as usize]);
            }
            policy.outbounds.remove(tag);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn test_router(routing: serde_json::Value) -> Router {
        let outbounds = vec![
            serde_json::from_value(json!({
                "tag": "DEFAULT",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 1}
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "tag": "DIRECT",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 2}
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "tag": "EXIT",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 3}
            }))
            .unwrap(),
        ];
        let routing: RoutingConfig = serde_json::from_value(routing).unwrap();
        Router::new(routing, outbounds, None, None).unwrap()
    }

    fn prepare_fakedns(router: &Router, size: Option<usize>) -> PreparedRouterPolicy {
        let dns = serde_json::from_value(json!({"servers": ["fakedns"]})).unwrap();
        let fakedns = size.map(|size| {
            serde_json::from_value(json!({"ipPool": "198.18.0.0/24", "poolSize": size})).unwrap()
        });
        router
            .prepare_reload(
                RoutingConfig::default(),
                Vec::new(),
                Some(dns),
                fakedns,
                None,
                None,
                Vec::new(),
                HashSet::new(),
            )
            .unwrap()
    }

    #[test]
    fn fakedns_reload_reuses_explicit_and_automatic_pools() {
        for size in [Some(2), None] {
            let router = test_router(json!({}));
            router.apply_reload(prepare_fakedns(&router, size));
            let live = router.fakedns().unwrap();
            let prepared = prepare_fakedns(&router, size);
            let ip = live.resolve("late.example", true, false)[0];
            router.apply_reload(prepared);

            let resolver = router.dns_resolver().unwrap();
            assert!(Arc::ptr_eq(&live, &router.fakedns().unwrap()));
            assert!(Arc::ptr_eq(&live, resolver.fakedns().unwrap()));
            assert_eq!(router.fakedns_lookup(ip).as_deref(), Some("late.example"));
        }
    }

    #[tokio::test]
    async fn fakedns_reload_includes_late_evictions_and_switches_old_resolvers() {
        let router = test_router(json!({}));
        router.apply_reload(prepare_fakedns(&router, Some(1)));
        let old = router.dns_resolver().unwrap();
        let lookup = |name| old.lookup_with(name, true, true, |_, _| None, |_, _| None);
        let first = lookup("first.example").await.unwrap()[0];
        let prepared = prepare_fakedns(&router, Some(2));
        let late = lookup("late.example").await.unwrap()[0];
        assert_eq!(late, first);
        router.apply_reload(prepared);

        let after = lookup("after.example").await.unwrap()[0];
        assert_ne!(after, late);
        assert_eq!(router.fakedns_lookup(late).as_deref(), Some("late.example"));
        assert_eq!(
            router.fakedns_lookup(after).as_deref(),
            Some("after.example")
        );
    }

    #[tokio::test]
    async fn system_answers_are_cached_briefly_and_dropped_on_network_change() {
        let router = test_router(json!({}));
        let target = Target {
            host: Host::Name("localhost".into()),
            port: 80,
        };
        let first = router.resolve(&target, true, false).await.unwrap();
        assert!(!first.is_empty());
        // Seen by the cache: a planted answer is returned without asking the system.
        router
            .system_dns
            .insert("localhost", Some(&["192.0.2.9".parse().unwrap()]));
        let cached = router.resolve(&target, true, false).await.unwrap();
        assert_eq!(cached, ["192.0.2.9:80".parse::<SocketAddr>().unwrap()]);
        router.on_network_changed();
        assert_eq!(router.resolve(&target, true, false).await.unwrap(), first);
        // A failure is remembered too, and reported as one.
        let dead = Target {
            host: Host::Name("system-cache.invalid".into()),
            port: 80,
        };
        assert!(router.resolve(&dead, true, false).await.is_err());
        assert!(router.system_dns.get("system-cache.invalid").is_some());
        assert!(router.resolve(&dead, true, false).await.is_err());
    }

    fn flow<'a>(peer: &str, listener: &str, email: &'a str) -> Flow<'a> {
        Flow {
            inbound: "in",
            email,
            id: uuid::Uuid::nil(),
            route: 0,
            peer: peer.parse().unwrap(),
            listener: listener.parse().unwrap(),
        }
    }

    #[test]
    fn domain_strategy_is_case_insensitive_and_unknown_is_as_is() {
        for strategy in ["ipifnonmatch", "IpIfNonMatch", "IPONDEMAND", "bogus"] {
            test_router(json!({"domainStrategy": strategy, "rules": []}));
        }
    }

    #[test]
    fn unknown_balancer_tag_is_a_config_error() {
        let outbounds = vec![
            serde_json::from_value(json!({
                "tag": "DEFAULT", "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 1}
            }))
            .unwrap(),
        ];
        let routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "network": "tcp", "balancerTag": "missing"}]
        }))
        .unwrap();
        assert!(Router::new(routing, outbounds, None, None).is_err());
    }

    #[test]
    fn rule_attrs_and_local_os_matching_and_validation() {
        let outbounds = || {
            vec![
                serde_json::from_value(json!({
                    "tag": "DEFAULT", "protocol": "socks",
                    "settings": {"address": "127.0.0.1", "port": 1}
                }))
                .unwrap(),
                serde_json::from_value(json!({
                    "tag": "MATCHED", "protocol": "socks",
                    "settings": {"address": "127.0.0.1", "port": 2}
                }))
                .unwrap(),
            ]
        };

        // Invalid non-object or non-string attrs are rejected
        let bad_attrs: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "attrs": {":method": 123}, "outboundTag": "DEFAULT"}]
        }))
        .unwrap();
        assert!(Router::new(bad_attrs, outbounds(), None, None).is_err());

        // Empty protocol entries are still ignored
        let routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "protocol": ["http", ""], "outboundTag": "DEFAULT"}]
        }))
        .unwrap();
        assert!(Router::new(routing, outbounds(), None, None).is_ok());

        // attrs rule matches when HTTP attrs are present, does not match when absent
        let attrs_routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{
                "type": "field",
                "attrs": {
                    ":method": "^GET$",
                    ":path": "^/api/v[0-9]+",
                    "User-Agent": "curl/"
                },
                "outboundTag": "MATCHED"
            }]
        }))
        .unwrap();
        let router = Router::new(attrs_routing, outbounds(), None, None).unwrap();
        let policy = router.policy.read().unwrap();
        fn base_query<'a>(attrs: Option<&'a HashMap<String, String>>) -> Query<'a> {
            Query {
                domain_lower: None,
                dst_port: 80,
                source: None,
                source_port: 0,
                local: None,
                local_port: 0,
                route: 0,
                user_level: 0,
                network_bit: NET_TCP,
                inbound: "in",
                user: "",
                protocol: "http",
                process: None,
                attrs,
            }
        }
        assert_eq!(policy.match_direct(&base_query(None), None), None);
        let mut hdrs = HashMap::new();
        hdrs.insert(":method".to_owned(), "GET".to_owned());
        hdrs.insert(":path".to_owned(), "/api/v2/users".to_owned());
        hdrs.insert("user-agent".to_owned(), "curl/8.5.0".to_owned());
        assert_eq!(policy.match_direct(&base_query(Some(&hdrs)), None), Some(0));
        hdrs.insert(":method".to_owned(), "POST".to_owned());
        assert_eq!(policy.match_direct(&base_query(Some(&hdrs)), None), None);

        // localOS matches current OS (and "macos" alias on darwin) and rejects other OSes
        let current_os = std::env::consts::OS;
        let matching_entry = if current_os == "darwin" {
            "MacOS"
        } else {
            current_os
        };
        let non_matching_entry = if current_os == "windows" {
            "linux"
        } else {
            "windows"
        };
        let os_routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [
                {"type": "field", "localOS": [non_matching_entry], "outboundTag": "DEFAULT"},
                {"type": "field", "localOS": [matching_entry], "outboundTag": "MATCHED"}
            ]
        }))
        .unwrap();
        let os_router = Router::new(os_routing, outbounds(), None, None).unwrap();
        let os_policy = os_router.policy.read().unwrap();
        assert_eq!(os_policy.match_direct(&base_query(None), None), Some(1));
    }

    #[test]
    fn empty_protocol_and_user_entries_never_match() {
        let users = UsersMatcher::compile(vec![String::new()]).unwrap();
        assert!(users.is_empty());
        assert!(!users.matches(""));
    }

    #[test]
    fn ip_groups_match_ipv4_mapped_ipv6() {
        let mut geodata = Geodata::default();
        let groups = IpGroups::compile(vec!["10.0.0.0/8".into()], &mut geodata).unwrap();
        assert!(groups.matches("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!groups.matches("::ffff:11.1.2.3".parse().unwrap()));
    }

    #[test]
    fn route_only_ignored_for_fake_ip_targets() {
        assert!(route_only_applies(true, false, "tls"));
        assert!(!route_only_applies(true, true, "tls"));
        assert!(!route_only_applies(true, false, "fakedns"));
        assert!(!route_only_applies(false, false, "tls"));
    }

    #[tokio::test]
    async fn route_only_keeps_real_ip_for_ip_rules() {
        let router = test_router(json!({
            "rules": [{"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "EXIT"}]
        }));
        let sniffing: Sniffing = serde_json::from_value(json!({
            "enabled": true, "destOverride": ["tls"], "routeOnly": true
        }))
        .unwrap();
        let detected = Detected {
            protocol: "tls",
            domain: Some("example.com".into()),
        };
        let t = Target {
            host: Host::Ip("10.1.2.3".parse().unwrap()),
            port: 443,
        };
        let route = router
            .route(
                &t,
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &sniffing,
                &detected,
            )
            .await
            .unwrap();
        assert_eq!(route.tag.as_ref(), "EXIT");
    }

    #[tokio::test]
    async fn domains_support_case_folding_leading_dot_dotless_and_regex_set() {
        let router = test_router(json!({
            "rules": [
                {"type": "field", "domains": ["domain:.Sub.Example.COM"], "outboundTag": "DIRECT"},
                {"type": "field", "domain": ["dotless:local"], "outboundTag": "EXIT"},
                {"type": "field", "domain": ["regexp:^cdn-[0-9]+\\.test$"], "outboundTag": "EXIT"}
            ]
        }));
        let f = flow("127.0.0.1:100", "127.0.0.1:1080", "");
        for (domain, expected) in [
            ("API.SUB.EXAMPLE.COM", "DIRECT"),
            ("sub.example.com", "DIRECT"),
            ("intranet-local", "EXIT"),
            ("intranet.local", "DEFAULT"),
            ("CDN-42.test", "EXIT"),
        ] {
            let t = Target {
                host: Host::Name(domain.into()),
                port: 443,
            };
            let route = router
                .route(&t, "tcp", f, &Default::default(), &Default::default())
                .await
                .unwrap();
            assert_eq!(route.tag.as_ref(), expected, "domain {domain}");
        }
    }

    #[tokio::test]
    async fn unknown_prefix_in_domain_is_inert_keyword_like_xray() {
        // Issue #12 p.3: Xray treats an unknown prefix (e.g. `geoip:`) as a
        // keyword over the whole string instead of rejecting the config.
        let router = test_router(json!({
            "rules": [
                {
                    "type": "field",
                    "domain": ["geoip:instagram", "domain:example.com", "foo:bar"],
                    "outboundTag": "DIRECT"
                }
            ]
        }));
        let f = flow("127.0.0.1:100", "127.0.0.1:1080", "");
        for (domain, expected) in [
            ("www.example.com", "DIRECT"),
            ("instagram.com", "DEFAULT"),
            ("geoip", "DEFAULT"),
            ("bar.org", "DEFAULT"),
        ] {
            let t = Target {
                host: Host::Name(domain.into()),
                port: 443,
            };
            let route = router
                .route(&t, "tcp", f, &Default::default(), &Default::default())
                .await
                .unwrap();
            assert_eq!(route.tag.as_ref(), expected, "domain {domain}");
        }
    }

    #[tokio::test]
    async fn source_local_port_and_user_regex_rules_match() {
        let router = test_router(json!({
            "rules": [
                {
                    "type": "field",
                    "sourcePort": "1000-1010",
                    "localPort": 1080,
                    "localIP": "127.0.0.1",
                    "port": "",
                    "user": "regexp:^vip-[0-9]+$",
                    "outboundTag": "EXIT"
                }
            ]
        }));
        let target = Target::socket("1.1.1.1:443".parse().unwrap());
        let ok = router
            .route(
                &target,
                "tcp",
                flow("192.0.2.5:1005", "127.0.0.1:1080", "vip-7"),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(ok.tag.as_ref(), "EXIT");
        let wrong_port = router
            .route(
                &target,
                "tcp",
                flow("192.0.2.5:2000", "127.0.0.1:1080", "vip-7"),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_port.tag.as_ref(), "DEFAULT");
    }

    #[test]
    fn ip_negation_scopes_by_family_and_unions_excludes() {
        let mut geodata = Geodata::default();
        let groups = IpGroups::compile(
            vec!["!10.0.0.0/8".into(), "!192.168.0.0/16".into()],
            &mut geodata,
        )
        .unwrap();
        assert!(!groups.matches("10.1.2.3".parse().unwrap()));
        assert!(!groups.matches("192.168.1.1".parse().unwrap()));
        assert!(groups.matches("8.8.8.8".parse().unwrap()));
        // Negating IPv4 CIDRs must not falsely match IPv6 addresses.
        assert!(!groups.matches("2001:db8::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn private_network_guard_follows_policy_changes_made_during_dns() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

        let dns_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_socket.local_addr().unwrap();
        let (queried_tx, queried_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let dns_task = tokio::spawn(async move {
            let mut packet = [0u8; 512];
            let (size, peer) = dns_socket.recv_from(&mut packet).await.unwrap();
            let mut reply = Message::from_vec(&packet[..size]).unwrap();
            let question = reply.queries[0].clone();
            assert_eq!(question.query_type(), RecordType::A);
            reply.metadata.message_type = MessageType::Response;
            reply.add_answer(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A(Ipv4Addr::new(10, 9, 8, 7))),
            ));
            queried_tx.send(()).unwrap();
            let _ = release_rx.await;
            dns_socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(json!([
            {"tag": "DIRECT", "protocol": "freedom"}
        ]))
        .unwrap();
        let dns_config: crate::dns::Config = serde_json::from_value(json!({
            "servers": [{"address": "127.0.0.1", "port": dns_addr.port()}],
            "queryStrategy": "UseIPv4"
        }))
        .unwrap();
        let routing: RoutingConfig = serde_json::from_value(json!({
            "domainStrategy": "IPOnDemand",
            "rules": [{
                "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "DIRECT"
            }]
        }))
        .unwrap();
        let router = Router::new(routing, outbounds, None, Some(dns_config)).unwrap();
        router.insert_local("in".into());
        let target = Target {
            host: Host::Name("guard-while-resolving.test".into()),
            port: 80,
        };
        let flow = Flow {
            inbound: "in",
            email: "",
            id: uuid::Uuid::nil(),
            route: 0,
            peer: "192.0.2.5:2000".parse().unwrap(),
            listener: "127.0.0.1:1080".parse().unwrap(),
        };
        let sniffing = Sniffing::default();
        let detected = Detected::default();
        let routing_future = router.route(&target, "tcp", flow, &sniffing, &detected);
        tokio::pin!(routing_future);
        tokio::select! {
            _ = queried_rx => {}
            result = &mut routing_future => {
                panic!("route completed before DNS was released: {:?}", result.map(|r| r.addresses));
            }
        }
        // This is the state a reload removing the inbound from `local` and
        // dropping the dns section leaves behind while the original configured
        // lookup is still in flight. The fresh policy must govern both the
        // private-network guard and prefetched-address handling.
        router.set_local(std::collections::HashSet::new());
        router.mutate_policy(|p| p.dns = None);
        release_tx.send(()).unwrap();
        let denied = match routing_future.await {
            Ok(route) => panic!(
                "a non-local inbound must not receive a private address after reload: {:?}",
                route.addresses
            ),
            Err(error) => error,
        };
        assert!(
            format!("{denied:#}").contains("not permitted"),
            "{denied:#}"
        );
        dns_task.await.unwrap();
    }

    #[tokio::test]
    async fn ip_on_demand_skips_dns_until_an_ip_rule_is_reached() {
        let router = test_router(json!({
            "domainStrategy": "IPOnDemand",
            "rules": [
                {"type": "field", "domain": ["full:fast.test"], "outboundTag": "DIRECT"},
                {"type": "field", "ip": ["1.2.3.4/32"], "outboundTag": "EXIT"}
            ]
        }));
        let t = Target {
            host: Host::Name("fast.test".into()),
            port: 443,
        };
        let route = router
            .route(
                &t,
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(route.tag.as_ref(), "DIRECT");
    }

    #[tokio::test]
    async fn xray_routing_rule_conditions() {
        let router = test_router(json!({
            "rules": [
                {
                    "type": "field",
                    "domain": ["example.com", "domain:google.com", "regexp:^facebook\\.com$"],
                    "outboundTag": "DIRECT"
                },
                {
                    "type": "field",
                    "ip": ["8.8.8.8/32", "2001:0db8:85a3::8a2e:0370:7334/128"],
                    "outboundTag": "EXIT"
                },
                {"type": "field", "source": ["192.168.0.0/16"], "outboundTag": "EXIT"},
                {"type": "field", "user": ["admin@example.com"], "outboundTag": "EXIT"},
                {"type": "field", "protocol": ["http"], "outboundTag": "EXIT"},
                {"type": "field", "inboundTag": ["test", "test1"], "outboundTag": "EXIT"},
                {"type": "field", "port": "443,1000-1100", "outboundTag": "EXIT"},
                {"type": "field", "sourcePort": "123,9993-9999", "outboundTag": "EXIT"}
            ]
        }));
        let check = |target: Target,
                     peer: &str,
                     inbound: &'static str,
                     email: &'static str,
                     proto: &'static str| {
            let r = &router;
            let peer: SocketAddr = peer.parse().unwrap();
            async move {
                let f = Flow {
                    inbound,
                    email,
                    id: uuid::Uuid::nil(),
                    route: 0,
                    peer,
                    listener: "127.0.0.1:1080".parse().unwrap(),
                };
                let det = Detected {
                    protocol: proto,
                    domain: None,
                };
                r.route(&target, "tcp", f, &Default::default(), &det)
                    .await
                    .unwrap()
                    .tag
                    .to_string()
            }
        };
        let dom = |host: &str, port: u16| Target {
            host: Host::Name(host.into()),
            port,
        };
        let ip = |addr: &str| Target::socket(addr.parse().unwrap());

        assert_eq!(
            check(dom("example.com", 80), "127.0.0.1:1", "in", "", "").await,
            "DIRECT"
        );
        assert_eq!(
            check(dom("www.example.com.www", 80), "127.0.0.1:1", "in", "", "").await,
            "DIRECT"
        );
        assert_eq!(
            check(dom("example.co", 80), "127.0.0.1:1", "in", "", "").await,
            "DEFAULT"
        );
        assert_eq!(
            check(dom("www.google.com", 80), "127.0.0.1:1", "in", "", "").await,
            "DIRECT"
        );
        assert_eq!(
            check(dom("facebook.com", 80), "127.0.0.1:1", "in", "", "").await,
            "DIRECT"
        );
        assert_eq!(
            check(dom("www.facebook.com", 80), "127.0.0.1:1", "in", "", "").await,
            "DEFAULT"
        );

        assert_eq!(
            check(ip("8.8.8.8:80"), "127.0.0.1:1", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("8.8.4.4:80"), "127.0.0.1:1", "in", "", "").await,
            "DEFAULT"
        );
        assert_eq!(
            check(
                ip("[2001:0db8:85a3::8a2e:0370:7334]:80"),
                "127.0.0.1:1",
                "in",
                "",
                ""
            )
            .await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "192.168.0.1:80", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "10.0.0.1:80", "in", "", "").await,
            "DEFAULT"
        );
        assert_eq!(
            check(
                ip("1.1.1.1:80"),
                "127.0.0.1:1",
                "in",
                "admin@example.com",
                ""
            )
            .await,
            "EXIT"
        );
        assert_eq!(
            check(
                ip("1.1.1.1:80"),
                "127.0.0.1:1",
                "in",
                "love@example.com",
                ""
            )
            .await,
            "DEFAULT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:1", "in", "", "http/1.1").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:1", "test", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:1", "test2", "", "").await,
            "DEFAULT"
        );
        assert_eq!(
            check(ip("1.1.1.1:443"), "127.0.0.1:1", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:1005"), "127.0.0.1:1", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:53"), "127.0.0.1:1", "in", "", "").await,
            "DEFAULT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:123", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:9994", "in", "", "").await,
            "EXIT"
        );
        assert_eq!(
            check(ip("1.1.1.1:80"), "127.0.0.1:53", "in", "", "").await,
            "DEFAULT"
        );
    }

    #[tokio::test]
    async fn xray_router_simple_and_balancer() {
        let outbounds: Vec<Outbound> = vec![
            serde_json::from_value(json!({
                "tag": "fallback",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 1}
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "tag": "test-1",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": 2}
            }))
            .unwrap(),
        ];
        let routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "network": "tcp", "balancerTag": "balance"}],
            "balancers": [{"tag": "balance", "selector": ["test-"]}]
        }))
        .unwrap();
        let router = Router::new(routing, outbounds, None, None).unwrap();
        let target = Target {
            host: Host::Name("example.com".into()),
            port: 80,
        };
        let route = router
            .route(
                &target,
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(route.tag.as_ref(), "test-1");
    }

    #[tokio::test]
    async fn xray_router_ip_on_demand_and_ip_if_non_match() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        let queries = Arc::new(AtomicUsize::new(0));
        let queries_srv = queries.clone();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                    break;
                };
                queries_srv.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut msg) = Message::from_vec(&buf[..n])
                    && let Some(q) = msg.queries.first().cloned()
                {
                    msg.metadata.message_type = MessageType::Response;
                    if q.query_type() == RecordType::A {
                        msg.add_answer(Record::from_rdata(
                            q.name().clone(),
                            600,
                            RData::A(A(Ipv4Addr::new(192, 168, 0, 1))),
                        ));
                    }
                    if let Ok(wire) = msg.to_vec() {
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });

        let dns_cfg: dns::Config = serde_json::from_value(json!({
            "servers": [{"address": "127.0.0.1", "port": dns_port}],
            "disableCache": true,
            "queryStrategy": "UseIPv4"
        }))
        .unwrap();
        let outbounds: Vec<Outbound> = vec![
            serde_json::from_value(json!({"tag": "DEFAULT", "protocol": "freedom"})).unwrap(),
            serde_json::from_value(json!({"tag": "test", "protocol": "freedom"})).unwrap(),
        ];

        // TestIPOnDemand
        let routing_ondemand: RoutingConfig = serde_json::from_value(json!({
            "domainStrategy": "IPOnDemand",
            "rules": [{"type": "field", "ip": ["192.168.0.0/16"], "outboundTag": "test"}]
        }))
        .unwrap();
        let r1 = Router::new(
            routing_ondemand,
            serde_json::from_value(json!([
                {"tag": "DEFAULT", "protocol": "freedom"},
                {"tag": "test", "protocol": "freedom"}
            ]))
            .unwrap(),
            None,
            Some(
                serde_json::from_value(json!({
                    "servers": [{"address": "127.0.0.1", "port": dns_port}],
                    "disableCache": true,
                    "queryStrategy": "UseIPv4"
                }))
                .unwrap(),
            ),
        )
        .unwrap();
        let res1 = r1
            .route(
                &Target {
                    host: Host::Name("example.com".into()),
                    port: 80,
                },
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(res1.tag.as_ref(), "test");
        assert!(queries.load(Ordering::Relaxed) >= 1);

        // TestIPIfNonMatchDomain & TestIPIfNonMatchIP
        let routing_ifnonmatch: RoutingConfig = serde_json::from_value(json!({
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "ip": ["192.168.0.0/16", "127.0.0.0/8"], "outboundTag": "test"}]
        }))
        .unwrap();
        let r2 = Router::new(routing_ifnonmatch, outbounds, None, Some(dns_cfg)).unwrap();
        r2.insert_local("in".into());
        let before = queries.load(Ordering::Relaxed);
        let res_ip = r2
            .route(
                &Target::socket("127.0.0.1:80".parse().unwrap()),
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(res_ip.tag.as_ref(), "test");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            before,
            "IP target must not trigger DNS"
        );

        let res_dom = r2
            .route(
                &Target {
                    host: Host::Name("example.com".into()),
                    port: 80,
                },
                "tcp",
                flow("127.0.0.1:1", "127.0.0.1:2", ""),
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(res_dom.tag.as_ref(), "test");
        assert!(queries.load(Ordering::Relaxed) > before);
        dns_task.abort();
    }

    #[test]
    fn xray_router_config_json() {
        let outbounds: Vec<Outbound> = vec![
            serde_json::from_value(json!({"tag": "direct", "protocol": "freedom"})).unwrap(),
            serde_json::from_value(json!({"tag": "test", "protocol": "freedom"})).unwrap(),
            serde_json::from_value(json!({"tag": "fall", "protocol": "freedom"})).unwrap(),
        ];
        let routing: RoutingConfig = serde_json::from_value(json!({
            "domainStrategy": "AsIs",
            "rules": [
                {"domain": ["baidu.com", "qq.com"], "outboundTag": "direct"},
                {"ip": ["10.0.0.0/8", "::1/128"], "outboundTag": "test"},
                {"port": "53, 443, 1000-2000", "outboundTag": "test"},
                {"port": 123, "outboundTag": "test"}
            ],
            "balancers": [
                {"tag": "b1", "selector": ["test"], "fallbackTag": "fall"},
                {
                    "tag": "b2",
                    "selector": ["test"],
                    "strategy": {
                        "type": "leastload",
                        "settings": {
                            "costs": [{"regexp": true, "match": "\\d+(\\.\\d+)", "value": 5}],
                            "baselines": ["400ms", "600ms"],
                            "expected": 6,
                            "maxRTT": "1000ms",
                            "tolerance": 0.5
                        }
                    },
                    "fallbackTag": "fall"
                }
            ]
        }))
        .unwrap();
        let router = Router::new(routing, outbounds, None, None).unwrap();
        assert_eq!(router.policy.read().unwrap().balancers.len(), 2);
        assert_eq!(router.policy.read().unwrap().rules.len(), 4);
    }

    #[tokio::test]
    async fn domain_index_first_match_wins_with_broader_suffix_and_residuals() {
        let router = test_router(json!({
            "rules": [
                // Rule 0: pure-domain with broad suffix + residual regex
                {
                    "type": "field",
                    "domain": ["domain:broad.test", "regexp:^special-[0-9]+\\.late\\.test$"],
                    "outboundTag": "DIRECT"
                },
                // Rule 1: non-domain rule (port 8443)
                {
                    "type": "field",
                    "port": 8443,
                    "outboundTag": "EXIT"
                },
                // Rule 2: pure-domain with specific exact under broad.test + late.test + >=8 keywords
                {
                    "type": "field",
                    "domain": [
                        "full:sub.broad.test",
                        "domain:late.test",
                        "kw0", "kw1", "kw2", "kw3", "kw4", "kw5", "kw6", "kw7", "kw8"
                    ],
                    "outboundTag": "EXIT"
                }
            ]
        }));
        let f = flow("127.0.0.1:100", "127.0.0.1:1080", "");
        let run = |host: &str, port: u16| {
            let r = &router;
            let t = Target {
                host: Host::Name(host.into()),
                port,
            };
            async move {
                r.route(&t, "tcp", f, &Default::default(), &Default::default())
                    .await
                    .unwrap()
                    .tag
                    .to_string()
            }
        };

        // Broader rule 0 beats more specific rule 2 (first-match-wins!)
        assert_eq!(run("sub.broad.test", 443).await, "DIRECT");
        assert_eq!(run("SUB.BROAD.TEST", 8443).await, "DIRECT");
        // Rule 0's residual regex beats rule 2's domain:late.test
        assert_eq!(run("special-99.late.test", 443).await, "DIRECT");
        // Rule 1 (port 8443) beats rule 2 (domain:late.test)
        assert_eq!(run("other.late.test", 8443).await, "EXIT");
        // Rule 2 domain:late.test matches on port 443
        assert_eq!(run("other.late.test", 443).await, "EXIT");
        // Rule 2 >=8-keyword RegexSet matches
        assert_eq!(run("foo-kw7-bar.example", 443).await, "EXIT");
        // Miss falls back to DEFAULT
        assert_eq!(run("nomatch.example", 443).await, "DEFAULT");
    }

    #[tokio::test]
    async fn remove_rule_preserves_domain_index_indices() {
        let router = test_router(json!({
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "removable",
                    "domain": ["domain:target.test"],
                    "outboundTag": "DIRECT"
                },
                {
                    "type": "field",
                    "domain": ["domain:target.test"],
                    "outboundTag": "EXIT"
                }
            ]
        }));
        let f = flow("127.0.0.1:100", "127.0.0.1:1080", "");
        let t = Target {
            host: Host::Name("api.target.test".into()),
            port: 443,
        };
        assert_eq!(
            router
                .route(&t, "tcp", f, &Default::default(), &Default::default())
                .await
                .unwrap()
                .tag
                .as_ref(),
            "DIRECT"
        );
        assert!(router.remove_rule("removable"));
        assert!(!router.remove_rule("removable"));
        // After removing rule 0, rule 1 (in DomainIndex!) must still match EXIT.
        assert_eq!(
            router
                .route(&t, "tcp", f, &Default::default(), &Default::default())
                .await
                .unwrap()
                .tag
                .as_ref(),
            "EXIT"
        );
    }

    #[tokio::test]
    async fn ip_on_demand_dns_gating_and_ip_if_non_match_no_ip_rules() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        let queries = Arc::new(AtomicUsize::new(0));
        let queries_srv = queries.clone();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                    break;
                };
                queries_srv.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut msg) = Message::from_vec(&buf[..n])
                    && let Some(q) = msg.queries.first().cloned()
                {
                    msg.metadata.message_type = MessageType::Response;
                    if q.query_type() == RecordType::A {
                        msg.add_answer(Record::from_rdata(
                            q.name().clone(),
                            600,
                            RData::A(A(Ipv4Addr::new(10, 20, 30, 40))),
                        ));
                    }
                    if let Ok(wire) = msg.to_vec() {
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });

        let dns_cfg = || -> dns::Config {
            serde_json::from_value(json!({
                "servers": [{"address": "127.0.0.1", "port": dns_port, "tag": "dns-out"}],
                "disableCache": true,
                "queryStrategy": "UseIPv4"
            }))
            .unwrap()
        };
        let outs = || -> Vec<Outbound> {
            serde_json::from_value(json!([
                {"tag": "DEFAULT", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1}},
                {"tag": "DIRECT", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 2}},
                {"tag": "EXIT", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 3}},
                {"tag": "DNS_DIRECT", "protocol": "freedom"}
            ]))
            .unwrap()
        };

        // IPOnDemand: DomainIndex rule BEFORE IP rule skips DNS; IP rule BEFORE DomainIndex rule triggers DNS.
        let r_ondemand = Router::new(
            serde_json::from_value(json!({
                "domainStrategy": "IPOnDemand",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-out"], "outboundTag": "DNS_DIRECT"},
                    {"type": "field", "domain": ["domain:early.test"], "outboundTag": "DIRECT"},
                    {"type": "field", "ip": ["10.20.0.0/16"], "outboundTag": "EXIT"},
                    {"type": "field", "domain": ["domain:late.test"], "outboundTag": "DIRECT"}
                ]
            }))
            .unwrap(),
            outs(),
            None,
            Some(dns_cfg()),
        )
        .unwrap();

        let f = flow("127.0.0.1:1", "127.0.0.1:2", "");
        let before = queries.load(Ordering::Relaxed);
        let r1 = r_ondemand
            .route(
                &Target {
                    host: Host::Name("a.early.test".into()),
                    port: 443,
                },
                "tcp",
                f,
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.tag.as_ref(), "DIRECT");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            before,
            "DomainIndex rule before IP rule must not trigger DNS"
        );

        let r2 = r_ondemand
            .route(
                &Target {
                    host: Host::Name("a.late.test".into()),
                    port: 443,
                },
                "tcp",
                f,
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(r2.tag.as_ref(), "EXIT");
        assert!(
            queries.load(Ordering::Relaxed) > before,
            "IP rule before DomainIndex rule must trigger DNS"
        );

        // IPIfNonMatch with NO IP rules skips DNS on miss.
        let r_no_ip = Router::new(
            serde_json::from_value(json!({
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-out"], "outboundTag": "DNS_DIRECT"},
                    {"type": "field", "domain": ["domain:only.test"], "outboundTag": "DIRECT"}
                ]
            }))
            .unwrap(),
            outs(),
            None,
            Some(dns_cfg()),
        )
        .unwrap();
        let before2 = queries.load(Ordering::Relaxed);
        let r3 = r_no_ip
            .route(
                &Target {
                    host: Host::Name("miss.test".into()),
                    port: 443,
                },
                "tcp",
                f,
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(r3.tag.as_ref(), "DEFAULT");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            before2,
            "IPIfNonMatch with no IP rules must skip DNS"
        );
        dns_task.abort();
    }

    #[test]
    #[ignore = "microbenchmark: run with cargo test --release bench_routing_100k_domains_10k_cidrs -- --ignored --nocapture"]
    fn bench_routing_100k_domains_10k_cidrs() {
        use std::hint::black_box;
        use std::time::Instant;

        let tlds = [
            "com", "net", "org", "io", "dev", "ru", "cn", "de", "uk", "jp",
        ];
        let mut rules_json: Vec<serde_json::Value> = Vec::new();

        // 10 metadata rules (port / protocol / inbound / network)
        rules_json
            .push(json!({"type": "field", "protocol": ["bittorrent"], "outboundTag": "EXIT"}));
        rules_json
            .push(json!({"type": "field", "network": "udp", "port": 53, "outboundTag": "DIRECT"}));
        for i in 0..8 {
            rules_json.push(json!({
                "type": "field",
                "inboundTag": [format!("special-in-{i}")],
                "port": format!("{}", 10000 + i),
                "outboundTag": "EXIT"
            }));
        }

        // 5 large pure-domain rules totaling 120,000 domains (24k each)
        for group in 0..5usize {
            let mut doms = Vec::with_capacity(24_000);
            for i in 0..24_000usize {
                let tld = tlds[(group * 7 + i) % tlds.len()];
                if i % 5 == 0 {
                    doms.push(format!("full:host-{i}.g{group}.{tld}"));
                } else {
                    doms.push(format!("domain:site-{i}.g{group}.{tld}"));
                }
            }
            let tag = if group % 2 == 0 { "DIRECT" } else { "EXIT" };
            rules_json.push(json!({
                "type": "field",
                "domain": doms,
                "outboundTag": tag
            }));
        }

        // 4 IP rules totaling 10,000 IPv4 + 2,000 IPv6 CIDRs
        for group in 0..4usize {
            let mut ips = Vec::with_capacity(3_000);
            for i in 0..2_500usize {
                let b1 = 11 + group as u8 * 10 + ((i >> 8) as u8);
                let b2 = (i & 0xFF) as u8;
                // Deliberately create both adjacent and gapped /24s
                let b3 = ((i * 3) & 0xFE) as u8;
                ips.push(format!("{b1}.{b2}.{b3}.0/24"));
            }
            for i in 0..500usize {
                ips.push(format!("2001:db8:{:x}:{:x}::/64", group, i * 2));
            }
            rules_json.push(json!({
                "type": "field",
                "ip": ips,
                "outboundTag": if group % 2 == 0 { "DIRECT" } else { "EXIT" }
            }));
        }

        let t0 = Instant::now();
        let router = test_router(json!({
            "domainStrategy": "AsIs",
            "rules": rules_json
        }));
        let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let policy = router.policy.read().unwrap();
        let trie_bytes = policy.domain_index.heap_bytes();
        let ip_bytes: usize = policy
            .rules
            .iter()
            .map(|r| r.ips.pos.heap_bytes() + r.ips.neg.heap_bytes())
            .sum();
        let total_intervals: (usize, usize) = policy.rules.iter().fold((0, 0), |acc, r| {
            let (v4, v6) = r.ips.pos.interval_counts();
            (acc.0 + v4, acc.1 + v6)
        });

        println!("=== xrust Routing Microbenchmark (120k domains + 12k CIDRs + 19 rules) ===");
        println!("compile time     : {compile_ms:.2} ms");
        println!(
            "DomainIndex heap : {:.2} MB ({:.1} bytes/domain)",
            trie_bytes as f64 / (1024.0 * 1024.0),
            trie_bytes as f64 / 120_000.0
        );
        println!(
            "IpRangeSet heap  : {:.2} KB ({} v4 + {} v6 coalesced intervals)",
            ip_bytes as f64 / 1024.0,
            total_intervals.0,
            total_intervals.1
        );
        println!(
            "non_trie_rules   : {} / {} total rules",
            policy.non_trie_rules.len(),
            policy.rules.len()
        );

        let iters = 200_000usize;
        let run_bench = |label: &str, f: &dyn Fn(usize) -> Option<usize>| {
            let start = Instant::now();
            let mut acc = 0usize;
            for i in 0..iters {
                if let Some(idx) = f(i) {
                    acc = acc.wrapping_add(idx);
                }
            }
            let elapsed = start.elapsed();
            let ns = elapsed.as_nanos() as f64 / iters as f64;
            black_box(acc);
            println!("{label:<28}: {ns:7.1} ns/op ({:.2} M ops/s)", 1000.0 / ns);
        };

        fn make_query(dom: Option<&str>) -> Query<'_> {
            Query {
                domain_lower: dom,
                dst_port: 443,
                source: Some("198.51.100.7".parse().unwrap()),
                source_port: 54321,
                local: Some("127.0.0.1".parse().unwrap()),
                local_port: 1080,
                route: 0,
                user_level: 0,
                network_bit: NET_TCP,
                inbound: "in",
                user: "alice@example.com",
                protocol: "tls",
                process: None,
                attrs: None,
            }
        }

        // 1. Early domain hit (group 0)
        let q_early = make_query(Some("api.site-1234.g0.dev"));
        run_bench("domain hit (group 0/5)", &|_| {
            policy.match_direct(black_box(&q_early), None)
        });

        // 2. Late domain hit (group 4 — 120k domains)
        let q_late = make_query(Some("cdn.edge.site-23999.g4.uk"));
        run_bench("domain hit (group 4/5)", &|_| {
            policy.match_direct(black_box(&q_late), None)
        });

        // 3. Domain miss (not in any of 120k domains)
        let q_miss = make_query(Some("unknown.notfound.example.org"));
        run_bench("domain miss (120k doms)", &|_| {
            policy.match_direct(black_box(&q_miss), None)
        });

        // 4. Uppercase domain normalization + hit (zero-alloc stack buffer)
        let upper = "CDN.EDGE.SITE-23999.G4.UK";
        run_bench("uppercase norm + hit", &|_| {
            let mut stack = [0u8; 256];
            let lower = normalize_domain(black_box(upper), &mut stack);
            let q = make_query(Some(lower.as_ref()));
            policy.match_direct(&q, None)
        });

        // 5. IPv4 hit (last IP rule)
        let q_ip = make_query(None);
        let v4_hit: IpAddr = "45.100.200.5".parse().unwrap();
        run_bench("IPv4 CIDR hit (10k v4)", &|_| {
            policy.match_direct(black_box(&q_ip), Some(black_box(v4_hit)))
        });

        // 6. IPv4 miss
        let v4_miss: IpAddr = "8.8.8.8".parse().unwrap();
        run_bench("IPv4 CIDR miss (10k v4)", &|_| {
            policy.match_direct(black_box(&q_ip), Some(black_box(v4_miss)))
        });

        // 7. IPv6 hit
        let v6_hit: IpAddr = "2001:db8:3:1f4::1".parse().unwrap();
        run_bench("IPv6 CIDR hit (2k v6)", &|_| {
            policy.match_direct(black_box(&q_ip), Some(black_box(v6_hit)))
        });
    }

    #[test]
    fn add_rules_rejects_duplicate_rule_tag_and_unknown_balancer() {
        let outbounds: Vec<Outbound> =
            serde_json::from_value(json!([{ "tag": "direct", "protocol": "freedom" }])).unwrap();
        let router = Router::new(RoutingConfig::default(), outbounds, None, None).unwrap();
        let rule = |tag: &str| -> Vec<RuleConfig> {
            serde_json::from_value(json!([{
                "type": "field", "domain": ["domain:a.example"],
                "outboundTag": "direct", "ruleTag": tag
            }]))
            .unwrap()
        };
        router.add_rules(rule("t1"), true).unwrap();
        let err = router.add_rules(rule("t1"), true).unwrap_err().to_string();
        assert!(err.contains("duplicate ruleTag"), "{err}");
        // A removed rule frees its tag.
        assert!(router.remove_rule("t1"));
        router.add_rules(rule("t1"), true).unwrap();
        // Duplicates within one batch are refused too.
        let batch: Vec<RuleConfig> = serde_json::from_value(json!([
            {"type": "field", "domain": ["domain:a.example"], "outboundTag": "direct", "ruleTag": "x"},
            {"type": "field", "domain": ["domain:b.example"], "outboundTag": "direct", "ruleTag": "x"}
        ]))
        .unwrap();
        assert!(router.add_rules(batch, true).is_err());
        let unknown: Vec<RuleConfig> = serde_json::from_value(json!([
            {"type": "field", "domain": ["domain:a.example"], "balancerTag": "nope"}
        ]))
        .unwrap();
        let err = router.add_rules(unknown, true).unwrap_err().to_string();
        assert!(err.contains("not found"), "{err}");
    }

    #[test]
    fn on_demand_pass_restarts_when_rules_replaced_between_passes() {
        let outbounds: Vec<Outbound> = serde_json::from_value(json!([
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ]))
        .unwrap();
        let routing: RoutingConfig = serde_json::from_value(json!({
            "domainStrategy": "IPOnDemand",
            "rules": [
                { "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "block" },
                { "type": "field", "domain": ["domain:other.example"], "outboundTag": "direct" },
                { "type": "field", "domain": ["domain:target.example"], "outboundTag": "block" }
            ]
        }))
        .unwrap();
        let router = Router::new(routing, outbounds, None, None).unwrap();
        let query = Query {
            domain_lower: Some("target.example"),
            dst_port: 443,
            source: None,
            source_port: 0,
            local: None,
            local_port: 0,
            route: 0,
            user_level: 0,
            network_bit: NET_TCP,
            inbound: "in",
            user: "",
            protocol: "",
            process: None,
            attrs: None,
        };

        // Pass 1 sees trie_hit = Some(2) and NeedsDns at rule 0.
        let (gen_before, resume_idx, trie_hit) = {
            let policy = router.policy.read().unwrap();
            let gen_now = router.rules_gen.load(Acquire);
            let th = policy.trie_hit(&query);
            assert_eq!(th, Some(2));
            match policy.match_on_demand_pass(&query, 0, th, None) {
                OnDemandStep::NeedsDns { resume_rule_idx } => (gen_now, resume_rule_idx, th),
                OnDemandStep::Matched(_) => panic!("expected NeedsDns"),
            }
        };
        assert_eq!(resume_idx, 0);

        // Concurrent AddRule(should_append=false) replaces rules with a single rule (len=1).
        let replacement: Vec<RuleConfig> = serde_json::from_value(json!([
            { "type": "field", "domain": ["domain:target.example"], "outboundTag": "direct" }
        ]))
        .unwrap();
        router.add_rules(replacement, false).unwrap();

        // Pass 2 detects generation change and re-evaluates cleanly without OOB panic.
        let policy = router.policy.read().unwrap();
        assert_ne!(router.rules_gen.load(Acquire), gen_before);
        let (start_idx, effective_trie_hit) = if router.rules_gen.load(Acquire) == gen_before {
            (resume_idx, trie_hit)
        } else {
            (0, policy.trie_hit(&query))
        };
        let matched = match policy.match_on_demand_pass(
            &query,
            start_idx,
            effective_trie_hit,
            Some(&["1.2.3.4".parse().unwrap()]),
        ) {
            OnDemandStep::Matched(m) => m,
            OnDemandStep::NeedsDns { .. } => unreachable!(),
        };
        assert_eq!(matched, Some(0));
        assert!(
            matches!(policy.rules[0].tag, Destination::Outbound(ref t) if t.as_ref() == "direct")
        );
    }

    #[test]
    fn routing_user_level_matching_and_validation() {
        let mut geodata = Geodata::default();
        let rule_sets = crate::srs::RuleSetManager::new();
        let mut make_rule = |val: serde_json::Value| -> Result<Rule> {
            let cfg: RuleConfig = serde_json::from_value(json!({
                "type": "field",
                "network": "tcp",
                "userLevel": val,
                "outboundTag": "proxy"
            }))?;
            Ok(Rule::compile(cfg, 0, &mut geodata, None, None, &rule_sets)?.rule)
        };
        let make_query = |level: u16| Query {
            domain_lower: None,
            dst_port: 443,
            source: None,
            source_port: 0,
            local: None,
            local_port: 0,
            route: 0,
            user_level: level,
            network_bit: NET_TCP,
            inbound: "in",
            user: "",
            protocol: "",
            process: None,
            attrs: None,
        };

        // String range "1,3-5"
        let r = make_rule(json!("1,3-5")).unwrap();
        assert!(!r.matches_metadata(&make_query(0)));
        assert!(r.matches_metadata(&make_query(1)));
        assert!(!r.matches_metadata(&make_query(2)));
        assert!(r.matches_metadata(&make_query(3)));
        assert!(r.matches_metadata(&make_query(4)));
        assert!(r.matches_metadata(&make_query(5)));
        assert!(!r.matches_metadata(&make_query(6)));

        // Single number
        let r_num = make_rule(json!(7)).unwrap();
        assert!(r_num.matches_metadata(&make_query(7)));
        assert!(!r_num.matches_metadata(&make_query(8)));

        // Contains 0 -> matches any session user_level
        let r_zero = make_rule(json!("0,2")).unwrap();
        assert!(r_zero.matches_metadata(&make_query(0)));
        assert!(r_zero.matches_metadata(&make_query(99)));

        // Empty -> matches any session user_level
        let r_empty = make_rule(json!("")).unwrap();
        assert!(r_empty.matches_metadata(&make_query(0)));
        assert!(r_empty.matches_metadata(&make_query(42)));

        // Reject > 65535
        assert!(make_rule(json!(65536)).is_err());
        assert!(make_rule(json!("1-65536")).is_err());
    }

    #[test]
    fn routing_srs_rule_set_process_match_and_geodata_coexist() {
        fn adler32(data: &[u8]) -> u32 {
            const MOD: u32 = 65521;
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in data {
                a = (a + u32::from(byte)) % MOD;
                b = (b + a) % MOD;
            }
            (b << 16) | a
        }

        fn build_srs_keyword_rule(keyword: &str) -> Vec<u8> {
            // 1 top-level default rule with ITEM_DOMAIN_KEYWORD (tag 3), ITEM_FINAL (0xFF), invert=false
            let mut payload = Vec::new();
            payload.push(1); // rule_count = 1
            payload.push(0); // RULE_TYPE_DEFAULT
            payload.push(3); // ITEM_DOMAIN_KEYWORD
            payload.push(1); // list count = 1
            payload.push(keyword.len() as u8);
            payload.extend_from_slice(keyword.as_bytes());
            payload.push(0xFF); // ITEM_FINAL
            payload.push(0); // invert = false

            let mut zlib = vec![0x78, 0x01, 0x01];
            let len = payload.len() as u16;
            zlib.extend_from_slice(&len.to_le_bytes());
            zlib.extend_from_slice(&(!len).to_le_bytes());
            zlib.extend_from_slice(&payload);
            zlib.extend_from_slice(&adler32(&payload).to_be_bytes());

            let mut srs = Vec::new();
            srs.extend_from_slice(&crate::srs::SRS_MAGIC);
            srs.push(1); // version 1
            srs.extend_from_slice(&zlib);
            srs
        }

        let dir =
            std::env::temp_dir().join(format!("xrust-routing-srs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let srs_path = dir.join("ads.srs");
        std::fs::write(&srs_path, build_srs_keyword_rule("ads-tracker")).unwrap();

        let router = test_router(json!({
            "ruleSet": [
                {
                    "tag": "ads",
                    "type": "local",
                    "format": "binary",
                    "path": srs_path.to_string_lossy(),
                }
            ],
            "rules": [
                {
                    "type": "field",
                    "ruleSet": ["ads"],
                    "outboundTag": "EXIT"
                },
                {
                    "type": "field",
                    "processName": ["curl"],
                    "packageName": ["com.example.app"],
                    "uid": [10123],
                    "outboundTag": "DIRECT"
                },
                {
                    "type": "field",
                    "ip": ["192.168.0.0/16"],
                    "outboundTag": "DIRECT"
                },
                {
                    "type": "field",
                    "domain": ["domain:example.org"],
                    "outboundTag": "EXIT"
                }
            ]
        }));

        let policy = router.policy.read().unwrap();
        // Rule 0 (ruleSet) and Rule 1 (process) must not be absorbed into domain_index.
        assert!(policy.non_trie_rules.contains(&0));
        assert!(policy.non_trie_rules.contains(&1));

        fn base_query<'a>(
            dom: Option<&'a str>,
            proc_info: Option<crate::process_match::ProcessInfo>,
        ) -> Query<'a> {
            Query {
                domain_lower: dom,
                dst_port: 443,
                source: None,
                source_port: 0,
                local: None,
                local_port: 0,
                route: 0,
                user_level: 0,
                network_bit: NET_TCP,
                inbound: "in",
                user: "",
                protocol: "",
                process: proc_info,
                attrs: None,
            }
        }

        // 1. `.srs` rule_set matches rule 0 -> EXIT
        let q_srs = base_query(Some("pixel.ads-tracker.net"), None);
        assert_eq!(policy.match_direct(&q_srs, None), Some(0));

        // 2. Process / package / UID matches rule 1 -> DIRECT
        let proc_ok = crate::process_match::ProcessInfo {
            process_name: Some("curl".into()),
            process_path: Some("/usr/bin/curl".into()),
            uid: Some(10123),
            package_name: Some("com.example.app".into()),
        };
        let q_proc = base_query(Some("unrelated.example"), Some(proc_ok.clone()));
        assert_eq!(policy.match_direct(&q_proc, None), Some(1));

        // Wrong UID does not match rule 1
        let proc_bad_uid = crate::process_match::ProcessInfo {
            uid: Some(9999),
            ..proc_ok
        };
        let q_proc_miss = base_query(Some("unrelated.example"), Some(proc_bad_uid));
        assert_eq!(policy.match_direct(&q_proc_miss, None), None);

        // 3. Existing `geoip:private` rule still matches rule 2 -> DIRECT
        let q_geoip = base_query(None, None);
        assert_eq!(
            policy.match_direct(&q_geoip, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))),
            Some(2)
        );

        // 4. Existing pure-domain trie rule still matches rule 3 -> EXIT
        let q_dom = base_query(Some("sub.example.org"), None);
        assert_eq!(policy.match_direct(&q_dom, None), Some(3));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn direct_dns_propagates_freedom_sockopt_and_send_through() {
        let router = Router::new(
            serde_json::from_value(serde_json::json!({
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["dns-in"],
                        "outboundTag": "dns-direct"
                    }
                ]
            }))
            .unwrap(),
            vec![
                serde_json::from_value(serde_json::json!({
                    "tag": "default-direct",
                    "protocol": "freedom"
                }))
                .unwrap(),
                serde_json::from_value(serde_json::json!({
                    "tag": "dns-direct",
                    "protocol": "freedom",
                    "sendThrough": "127.0.0.1",
                    "streamSettings": {
                        "sockopt": {
                            "mark": 255
                        }
                    }
                }))
                .unwrap(),
            ],
            None,
            None,
        )
        .unwrap();

        let opts = router
            .direct_dns("dns-in", SocketAddr::from(([1, 1, 1, 1], 443)), "tcp")
            .expect("dns-in should route to freedom outbound");
        assert_eq!(opts.mark, 255);
        assert_eq!(opts.bind, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[tokio::test]
    async fn resolve_as_does_not_leak_to_system_dns_when_configured_dns_fails() {
        // Bind a UDP socket and immediately drop it so queries to this port fail/timeout.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_port = sock.local_addr().unwrap().port();
        drop(sock);

        let dns_cfg: crate::dns::Config = serde_json::from_value(serde_json::json!({
            "servers": [
                {
                    "address": "127.0.0.1",
                    "port": dead_port,
                    "timeoutMs": 100
                }
            ]
        }))
        .unwrap();

        let router = Router::new(
            serde_json::from_value(serde_json::json!({})).unwrap(),
            vec![
                serde_json::from_value(serde_json::json!({
                    "tag": "direct",
                    "protocol": "freedom"
                }))
                .unwrap(),
            ],
            None,
            Some(dns_cfg),
        )
        .unwrap();

        let target = Target {
            host: Host::Name("localhost".to_owned()),
            port: 443,
        };
        let result = router
            .resolve_as(&target, Strategy::parse("UseIP").unwrap())
            .await;
        assert!(
            result.is_err(),
            "UseIP must not fall back to system resolver when built-in DNS is configured"
        );
    }

    #[test]
    fn rule_without_effective_fields_is_rejected() {
        let routing_cfg: RoutingConfig = serde_json::from_value(serde_json::json!({
            "rules": [
                {
                    "type": "field",
                    "outboundTag": "direct"
                }
            ]
        }))
        .unwrap();
        let err = Router::new(
            routing_cfg,
            vec![
                serde_json::from_value(serde_json::json!({
                    "tag": "direct",
                    "protocol": "freedom"
                }))
                .unwrap(),
            ],
            None,
            None,
        )
        .err()
        .expect("rule with no effective conditions must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("this rule has no effective fields"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn ip_interval_index_sweep_first_match_wins_and_boundaries() {
        let mut b = IpIntervalIndexBuilder::default();
        // Rule 5: broad 10.0.0.0/8
        b.add_v4_ranges(
            &[(
                u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                u32::from(Ipv4Addr::new(10, 255, 255, 255)),
            )],
            5,
        );
        // Rule 2: nested 10.1.0.0/16 (higher priority than rule 5)
        b.add_v4_ranges(
            &[(
                u32::from(Ipv4Addr::new(10, 1, 0, 0)),
                u32::from(Ipv4Addr::new(10, 1, 255, 255)),
            )],
            2,
        );
        // Rule 8: nested inside rule 2 (lower priority, shadowed)
        b.add_v4_ranges(
            &[(
                u32::from(Ipv4Addr::new(10, 1, 2, 0)),
                u32::from(Ipv4Addr::new(10, 1, 2, 255)),
            )],
            8,
        );
        // Boundary: 0.0.0.0 and 255.255.255.255 (u32::MAX)
        b.add_v4_ranges(&[(0, 0), (u32::MAX - 1, u32::MAX)], 1);
        // > 256 disjoint intervals to trigger /8 v4_buckets
        for i in 0..300u32 {
            let base = u32::from(Ipv4Addr::new(100, (i / 2) as u8, ((i % 2) * 10) as u8, 0));
            b.add_v4_ranges(&[(base, base + 255)], 10 + (i % 3));
        }
        // IPv6 boundary: :: and ffff:..:ffff (u128::MAX)
        b.add_v6_ranges(&[(0, 10), (u128::MAX - 5, u128::MAX)], 3);
        let idx = b.build();
        assert!(idx.v4_buckets.is_some());
        assert_eq!(idx.min_rule_idx(), Some(1));

        assert_eq!(idx.search(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))), Some(1));
        assert_eq!(
            idx.search(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))),
            Some(1)
        );
        assert_eq!(idx.search(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), Some(5));
        assert_eq!(idx.search(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))), Some(2));
        assert_eq!(idx.search(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))), Some(5));
        assert_eq!(idx.search(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))), None);
        assert_eq!(
            idx.search(IpAddr::V4(Ipv4Addr::new(100, 50, 0, 42))),
            Some(10 + (100 % 3))
        );
        assert_eq!(idx.search(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), Some(3));
        assert_eq!(idx.search(IpAddr::V6(Ipv6Addr::from(u128::MAX))), Some(3));
        assert_eq!(idx.search(IpAddr::V6(Ipv6Addr::from(100u128))), None);
    }

    #[test]
    fn tagged_pure_domain_rules_absorbed_and_removed_cleanly() {
        let router = test_router(json!({
            "rules": [
                { "type": "field", "ruleTag": "r1", "domain": ["domain:example.com"], "outboundTag": "EXIT" },
                { "type": "field", "ruleTag": "r2", "domain": ["domain:example.com"], "outboundTag": "DIRECT" },
                { "type": "field", "ruleTag": "r3", "domain": ["full:sub.example.com"], "outboundTag": "EXIT" }
            ]
        }));
        {
            let (_, policy) = router.load_policy();
            assert!(
                policy.non_trie_rules.is_empty(),
                "tagged pure-domain rules should be absorbed into domain_index"
            );
        }
        assert_eq!(
            router
                .eval_route_sync(Some("sub.example.com"), None, 443, "tcp", "in", None)
                .0,
            "EXIT"
        );
        // Remove r1 -> shadowed tagged rule r2 ("DIRECT") takes over.
        assert!(router.remove_rule("r1"));
        assert_eq!(
            router
                .eval_route_sync(Some("sub.example.com"), None, 443, "tcp", "in", None)
                .0,
            "DIRECT"
        );
        // Remove r2 -> r3 ("EXIT") takes over for exact sub.example.com, DEFAULT for other subdomains.
        assert!(router.remove_rule("r2"));
        assert_eq!(
            router
                .eval_route_sync(Some("sub.example.com"), None, 443, "tcp", "in", None)
                .0,
            "EXIT"
        );
        assert_eq!(
            router
                .eval_route_sync(Some("other.example.com"), None, 443, "tcp", "in", None)
                .0,
            "DEFAULT"
        );
    }

    #[test]
    fn port_matcher_many_binary_search_above_threshold() {
        let ports: Vec<String> = (1..=20)
            .map(|i| format!("{}-{}", i * 100, i * 100 + 10))
            .collect();
        let matcher = PortMatcher::compile(serde_json::Value::String(ports.join(","))).unwrap();
        assert!(matches!(matcher, PortMatcher::Many(ref s) if s.len() == 20));
        for i in 1..=20u16 {
            assert!(matcher.matches(i * 100));
            assert!(matcher.matches(i * 100 + 5));
            assert!(matcher.matches(i * 100 + 10));
            assert!(!matcher.matches(i * 100 - 1));
            assert!(!matcher.matches(i * 100 + 11));
        }
        assert!(!matcher.matches(0));
        assert!(!matcher.matches(u16::MAX));
    }

    #[test]
    fn tagged_pure_ip_rules_absorbed_and_rebuilt_on_remove() {
        let router = test_router(json!({
            "rules": [
                { "type": "field", "ruleTag": "ip-r1", "ip": ["10.0.0.0/8"], "outboundTag": "EXIT" },
                { "type": "field", "ip": ["10.1.0.0/16"], "outboundTag": "DIRECT" },
                { "type": "field", "ruleTag": "ip-r2", "ip": ["10.0.0.0/8", "2001:db8::/32"], "outboundTag": "EXIT" }
            ]
        }));
        {
            let (_, policy) = router.load_policy();
            assert!(
                policy.non_trie_rules.is_empty(),
                "tagged pure-IP rules should be absorbed into ip_index"
            );
            assert!(policy.ip_rules.is_empty());
            assert_eq!(policy.ip_index.min_rule_idx(), Some(0));
        }
        let ip_inner: IpAddr = "10.1.2.3".parse().unwrap();
        let ip_outer: IpAddr = "10.2.3.4".parse().unwrap();
        let ip_v6: IpAddr = "2001:db8::1".parse().unwrap();

        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_inner), 443, "tcp", "in", None)
                .0,
            "EXIT"
        );
        // Remove ip-r1 -> anonymous rule 1 (DIRECT) takes 10.1.0.0/16, ip-r2 (EXIT) takes rest of 10.0.0.0/8.
        assert!(router.remove_rule("ip-r1"));
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_inner), 443, "tcp", "in", None)
                .0,
            "DIRECT"
        );
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_outer), 443, "tcp", "in", None)
                .0,
            "EXIT"
        );
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_v6), 443, "tcp", "in", None)
                .0,
            "EXIT"
        );
        // Remove ip-r2 -> only anonymous rule 1 (10.1.0.0/16 -> DIRECT) remains.
        assert!(router.remove_rule("ip-r2"));
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_inner), 443, "tcp", "in", None)
                .0,
            "DIRECT"
        );
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_outer), 443, "tcp", "in", None)
                .0,
            "DEFAULT"
        );
        assert_eq!(
            router
                .eval_route_sync(None, Some(ip_v6), 443, "tcp", "in", None)
                .0,
            "DEFAULT"
        );
    }

    #[test]
    fn prefix_non_trie_rules_preserve_priority_against_domain_and_ip_indices() {
        let router = test_router(json!({
            "rules": [
                { "type": "field", "port": 53, "outboundTag": "DIRECT" },
                { "type": "field", "domain": ["domain:example.com"], "outboundTag": "EXIT" },
                { "type": "field", "protocol": ["bittorrent"], "outboundTag": "DIRECT" },
                { "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "EXIT" },
                { "type": "field", "network": "udp", "outboundTag": "DIRECT" }
            ]
        }));
        // Rule 0 (prefix non-trie port 53) beats rule 1 (domain_index) and rule 3 (ip_index).
        assert_eq!(
            router
                .eval_route_sync(
                    Some("api.example.com"),
                    Some("10.0.0.1".parse().unwrap()),
                    53,
                    "udp",
                    "in",
                    Some("bittorrent")
                )
                .0,
            "DIRECT"
        );
        // Rule 1 (domain_index) beats rule 2 (middle non-trie bittorrent).
        assert_eq!(
            router
                .eval_route_sync(
                    Some("api.example.com"),
                    Some("10.0.0.1".parse().unwrap()),
                    443,
                    "tcp",
                    "in",
                    Some("bittorrent")
                )
                .0,
            "EXIT"
        );
        // Rule 2 (middle non-trie bittorrent) beats rule 3 (ip_index).
        assert_eq!(
            router
                .eval_route_sync(
                    Some("other.org"),
                    Some("10.0.0.1".parse().unwrap()),
                    443,
                    "tcp",
                    "in",
                    Some("bittorrent")
                )
                .0,
            "DIRECT"
        );
        // Rule 3 (ip_index) beats rule 4 (trailing non-trie udp).
        assert_eq!(
            router
                .eval_route_sync(
                    Some("other.org"),
                    Some("10.0.0.1".parse().unwrap()),
                    443,
                    "udp",
                    "in",
                    None
                )
                .0,
            "EXIT"
        );
        // Rule 4 (trailing non-trie udp) matches when nothing earlier does.
        assert_eq!(
            router
                .eval_route_sync(
                    Some("other.org"),
                    Some("8.8.8.8".parse().unwrap()),
                    443,
                    "udp",
                    "in",
                    None
                )
                .0,
            "DIRECT"
        );
    }
}
