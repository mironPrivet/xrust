use crate::address::Strategy;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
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
use crate::tblocker::RuleAction;
use crate::webhook::{Webhook, WebhookConfig};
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
    #[serde(default, rename = "domainMatcher")]
    _domain_matcher: String,
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    #[serde(default)]
    attrs: Option<serde_json::Value>,
    #[serde(default)]
    _remarks: String,
    #[serde(default)]
    action: StringList,
    #[serde(default)]
    ip_ban_duration: String,
    #[serde(default)]
    user_ban_duration: String,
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
                        idx_trie.insert_exact(lower, *rule_idx);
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
                        idx_trie.insert_suffix(lower, *rule_idx);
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

#[derive(Default)]
pub(crate) struct IpGroups {
    pos: IpRangeSet,
    neg: IpRangeSet,
}

impl IpGroups {
    pub(crate) fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        let mut pos = IpRangeSetBuilder::default();
        let mut neg = IpRangeSetBuilder::default();
        let mut tmp = Vec::new();
        for item in items {
            tmp.clear();
            if let Some(inverse) = geodata.visit_cidrs(&item, |net| tmp.push(net))? {
                let target = if inverse { &mut neg } else { &mut pos };
                for net in tmp.drain(..) {
                    target.add(net);
                }
            } else {
                let (stripped, inverse) = crate::geodata::strip_negation(&item);
                let net = stripped
                    .parse::<IpNet>()
                    .or_else(|_| stripped.parse::<IpAddr>().map(IpNet::from))
                    .context("unsupported IP matcher")?;
                if inverse {
                    neg.add(net);
                } else {
                    pos.add(net);
                }
            }
        }
        Ok(Self {
            pos: pos.build(),
            neg: neg.build(),
        })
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
            Self::Many(ranges) => ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi),
        }
    }
}

const FIELD_DOMAIN: u16 = 1 << 0;
const FIELD_IP: u16 = 1 << 1;
const FIELD_SOURCE: u16 = 1 << 2;
const FIELD_SOURCE_PORT: u16 = 1 << 3;
const FIELD_LOCAL: u16 = 1 << 4;
const FIELD_LOCAL_PORT: u16 = 1 << 5;
const FIELD_PORT: u16 = 1 << 6;
const FIELD_ROUTE: u16 = 1 << 7;
const FIELD_NETWORK: u16 = 1 << 8;
const FIELD_INBOUND: u16 = 1 << 9;
const FIELD_USER: u16 = 1 << 10;
const FIELD_PROTOCOL: u16 = 1 << 11;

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
    present_mask: u16,
    network_mask: u8,
    removed: bool,
    ports: PortMatcher,
    source_ports: PortMatcher,
    local_ports: PortMatcher,
    routes: PortMatcher,
    inbounds: Box<[Box<str>]>,
    protocols: Box<[Box<str>]>,
    users: UsersMatcher,
    sources: IpGroups,
    locals: IpGroups,
    ips: IpGroups,
    domains: Domains,
    webhook: Option<Webhook>,
    action: Option<RuleAction>,
    tag: Destination,
}

enum Destination {
    Outbound(String),
    Balancer(String),
    Block,
}

impl Rule {
    /// Compiles a rule. Returns `(rule, absorbed_into_domain_index)`.
    fn compile(
        config: RuleConfig,
        rule_idx: u32,
        geodata: &mut Geodata,
        domain_index: Option<&mut DomainTrie<u32>>,
    ) -> Result<(Self, bool)> {
        ensure!(
            matches!(config.kind.as_str(), "" | "field"),
            "unsupported routing rule type"
        );
        // `attrs` (HTTP header / :method matching) is not implemented: fail closed
        // instead of silently widening the rule.
        ensure!(
            config.attrs.as_ref().is_none_or(|v| match v {
                serde_json::Value::Null => true,
                serde_json::Value::Object(map) => map.is_empty(),
                _ => false,
            }),
            "routing rule attrs is not supported"
        );
        let ips = IpGroups::compile(config.ip.into(), geodata)?;
        let sources = IpGroups::compile(config.source.into(), geodata)?;
        let locals = IpGroups::compile(config.local_ip.into(), geodata)?;
        let ports = PortMatcher::compile(config.port)?;
        let source_ports = PortMatcher::compile(config.source_port)?;
        let local_ports = PortMatcher::compile(config.local_port)?;
        let routes = PortMatcher::compile(config.vless_route)?;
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
        let users = UsersMatcher::compile(config.user.into())?;
        let webhook = config.webhook.map(Webhook::compile).transpose()?;
        let action = RuleAction::compile(
            &config.action,
            &config.ip_ban_duration,
            &config.user_ban_duration,
        )?;
        // As Xray, a balancer is used only when no outbound is named.
        let tag = match (config.outbound_tag, config.balancer_tag) {
            (outbound, _) if !outbound.is_empty() => Destination::Outbound(outbound),
            (_, balancer) if !balancer.is_empty() => Destination::Balancer(balancer),
            _ if action.as_ref().is_some_and(|a| a.block_traffic) => Destination::Block,
            _ => bail!("routing rule names no outbound"),
        };

        let mut present_mask = 0u16;
        if !ips.is_empty() {
            present_mask |= FIELD_IP;
        }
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

        let raw_domains: Vec<String> = config.domain.into();
        let has_domain_input = !raw_domains.is_empty();
        // Pure-domain rules that cannot be dynamically removed (anonymous & no webhook)
        // absorb their exact/suffix patterns directly into the policy-wide DomainIndex,
        // avoiding duplicate RAM and turning O(R) scans into one trie probe.
        let absorb = domain_index.is_some()
            && present_mask == 0
            && has_domain_input
            && config.rule_tag.is_empty()
            && webhook.is_none();
        let domains = if absorb {
            Domains::compile_with_index(raw_domains, geodata, domain_index.map(|i| (i, rule_idx)))?
        } else {
            Domains::compile(raw_domains, geodata)?
        };
        if has_domain_input && (absorb || !domains.is_empty()) {
            present_mask |= FIELD_DOMAIN;
        }
        let fully_trie_owned = absorb && domains.is_empty();

        Ok((
            Self {
                rule_tag: config.rule_tag,
                present_mask,
                network_mask,
                removed: false,
                ports,
                source_ports,
                local_ports,
                routes,
                inbounds,
                protocols,
                users,
                sources,
                locals,
                ips,
                domains,
                webhook,
                action,
                tag,
            },
            fully_trie_owned,
        ))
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
    network_bit: u8,
    inbound: &'a str,
    user: &'a str,
    protocol: &'a str,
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

pub struct Router {
    policy: RwLock<Policy>,
    /// Monotonically incremented whenever `policy.rules` or the `Policy` snapshot changes.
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

pub struct PreparedRouterPolicy(Policy);

struct Policy {
    /// Tags of the inbounds that serve applications on this host.
    local: HashSet<String>,
    default: String,
    resolve_before: bool,
    resolve_on_miss: bool,
    dns: Option<Arc<Resolver>>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
    observer: Option<Arc<Observer>>,
    has_portals: bool,
    balancers: HashMap<String, Balancer>,
    rules: Vec<Rule>,
    domain_index: DomainTrie<u32>,
    /// Indices into `rules` of active rules not fully owned by `domain_index`.
    non_trie_rules: Vec<u32>,
    /// Indices into `rules` of active rules that carry a destination `ip` condition.
    ip_rules: Vec<u32>,
    outbounds: HashMap<String, Arc<Egress>>,
}

impl Policy {
    #[inline]
    fn trie_hit(&self, query: &Query<'_>) -> Option<usize> {
        query
            .domain_lower
            .and_then(|d| self.domain_index.search_min_normalized(d))
            .map(|i| i as usize)
    }

    fn match_direct(&self, query: &Query<'_>, ip: Option<IpAddr>) -> Option<usize> {
        let trie_hit = self.trie_hit(query);
        let ceiling = trie_hit.unwrap_or(usize::MAX);
        for &idx in &self.non_trie_rules {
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
            {
                return Some(idx);
            }
        }
        trie_hit
    }

    fn match_ip_pass(&self, query: &Query<'_>, addrs: &[SocketAddr]) -> Option<usize> {
        if addrs.is_empty() || self.ip_rules.is_empty() {
            return None;
        }
        for &idx in &self.ip_rules {
            let idx = idx as usize;
            let rule = &self.rules[idx];
            if rule.matches_metadata(query) && addrs.iter().any(|a| rule.ips.matches(a.ip())) {
                return Some(idx);
            }
        }
        None
    }

    fn match_on_demand_pass(
        &self,
        query: &Query<'_>,
        resume_rule_idx: usize,
        trie_hit: Option<usize>,
        resolved_ips: Option<&[IpAddr]>,
    ) -> OnDemandStep {
        let ceiling = trie_hit.unwrap_or(usize::MAX);
        let start = self
            .non_trie_rules
            .partition_point(|&i| (i as usize) < resume_rule_idx);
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
                return OnDemandStep::Matched(Some(idx));
            }
            if let Some(ips) = resolved_ips {
                if ips.iter().any(|&ip| rule.ips.matches(ip)) {
                    return OnDemandStep::Matched(Some(idx));
                }
            } else {
                return OnDemandStep::NeedsDns {
                    resume_rule_idx: idx,
                };
            }
        }
        OnDemandStep::Matched(trie_hit)
    }
}

pub struct Route {
    pub tag: String,
    pub target: Target,
    pub egress: Arc<Egress>,
    pub addresses: Vec<SocketAddr>,
    /// Balancer tag that selected this route, if any (used for reactive failover).
    pub balancer: Option<String>,
}

impl Router {
    pub fn reset_connections(&self) {
        let policy = self.policy.read().unwrap();
        for egress in policy.outbounds.values() {
            egress.reset_connections();
        }
        if let Some(dns) = &policy.dns {
            dns.reset_pools();
        }
    }

    /// Fast Rebind handler triggered on OS network / route / IP changes or
    /// explicit `on_network_changed()` calls.
    pub fn on_network_changed(&self) {
        // Another network may well have another resolver and other answers.
        self.system_dns.clear();
        let policy = self.policy.read().unwrap();
        for egress in policy.outbounds.values() {
            egress.on_network_changed();
        }
        if let Some(dns) = &policy.dns {
            dns.on_network_changed();
        }
    }

    pub fn has_reverse_portals(&self) -> bool {
        self.policy.read().unwrap().has_portals
    }

    pub fn insert_local(&self, tag: String) {
        self.policy.write().unwrap().local.insert(tag);
    }

    pub fn remove_local(&self, tag: &str) {
        self.policy.write().unwrap().local.remove(tag);
    }

    pub fn set_local(&self, local: HashSet<String>) {
        self.policy.write().unwrap().local = local;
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
        previous_fakedns: Option<&crate::fakedns::FakeDns>,
        observatory: Option<ObservatoryConfig>,
        burst_observatory: Option<BurstObservatoryConfig>,
        portals: Vec<Arc<crate::reverse::Portal>>,
        local: HashSet<String>,
    ) -> Result<Policy> {
        ensure!(
            observatory.is_none() || burst_observatory.is_none(),
            "observatory and burstObservatory cannot both be configured"
        );
        let has_portals = !portals.is_empty();
        // As Xray: with no outbound there is no default handler and traffic is dropped.
        let default = outbounds
            .first()
            .map(|o| o.tag.clone())
            .or_else(|| portals.first().map(|p| p.tag().to_string()))
            .unwrap_or_default();
        let mut handlers = HashMap::new();
        for outbound in outbounds {
            let tag = outbound.tag.clone();
            let egress = Arc::new(
                Egress::compile(outbound).with_context(|| format!("configure outbound {tag}"))?,
            );
            ensure!(
                handlers.insert(tag, egress).is_none(),
                "duplicate outbound tag"
            );
        }
        for portal in portals {
            let tag = portal.tag().to_string();
            ensure!(
                handlers
                    .insert(tag, Arc::new(Egress::ReversePortal(portal)))
                    .is_none(),
                "duplicate outbound tag"
            );
        }
        let mut geodata = Geodata::default();
        let mut dns = dns
            .map(|config| Resolver::compile(config, &mut geodata))
            .transpose()?;
        let fakedns = if let Some(cfg) = fakedns_cfg {
            let compiled = Arc::new(crate::fakedns::FakeDns::compile_preserving(
                cfg.into_pools(),
                previous_fakedns,
            )?);
            if let Some(resolver) = dns.as_mut() {
                resolver.set_fakedns(compiled.clone());
            }
            Some(compiled)
        } else if let Some(resolver_fdns) = dns.as_ref().and_then(|r| r.fakedns().cloned()) {
            // If DNS auto-created a default FakeDNS pool (via `"fakedns"` server) and we had
            // a previous FakeDNS, preserve existing mappings into a fresh default pool.
            if let Some(prev) = previous_fakedns {
                let preserved = Arc::new(crate::fakedns::FakeDns::compile_preserving(
                    Vec::new(),
                    Some(prev),
                )?);
                if let Some(resolver) = dns.as_mut() {
                    resolver.set_fakedns(preserved.clone());
                }
                Some(preserved)
            } else {
                Some(resolver_fdns)
            }
        } else {
            None
        };
        let dns = dns.take().map(Arc::new);
        let mut domain_index = DomainTrie::new();
        let mut rules = Vec::new();
        let mut non_trie_rules = Vec::new();
        let mut ip_rules = Vec::new();
        for rule_cfg in config
            .rules
            .into_iter()
            .filter(|rule| rule.outbound_tag != "REMNAWAVE_API")
            .filter(|rule| rule.enabled.unwrap_or(true))
        {
            let rule_idx = u32::try_from(rules.len()).context("routing rule count overflow")?;
            let (rule, fully_trie_owned) =
                Rule::compile(rule_cfg, rule_idx, &mut geodata, Some(&mut domain_index))?;
            if !fully_trie_owned {
                non_trie_rules.push(rule_idx);
            }
            if rule.present_mask & FIELD_IP != 0 {
                ip_rules.push(rule_idx);
            }
            rules.push(rule);
        }
        domain_index.seal();
        let mut balancers = HashMap::new();
        for balancer in config.balancers {
            let (tag, balancer) = Balancer::compile(balancer, handlers.keys())?;
            ensure!(
                balancers.insert(tag, balancer).is_none(),
                "duplicate balancer tag"
            );
        }
        for rule in &rules {
            match &rule.tag {
                Destination::Outbound(tag) => ensure!(
                    handlers.contains_key(tag),
                    "rule references an unknown outbound or balancer"
                ),
                Destination::Balancer(tag) => {
                    ensure!(balancers.contains_key(tag), "balancer {tag:?} not found")
                }
                Destination::Block => {}
            }
        }
        for tag in handlers.keys() {
            let mut seen = HashSet::new();
            let mut current = tag.as_str();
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
        let observer_tags: Vec<String> = handlers.keys().cloned().collect();
        let observer = if let Some(obs) = observatory {
            Some(Arc::new(Observer::Observatory(Observatory::new(
                obs,
                &observer_tags,
            ))))
        } else if let Some(burst) = burst_observatory {
            Some(Arc::new(Observer::Burst(
                crate::balancer::BurstObservatory::new(burst, &observer_tags)?,
            )))
        } else {
            None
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
            balancers,
            rules,
            domain_index,
            non_trie_rules,
            ip_rules,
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
            None,
            portals,
            HashSet::new(),
        )?;
        let (routing_events, _) = tokio::sync::broadcast::channel(256);
        Ok(Self {
            policy: RwLock::new(policy),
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
    /// snapshot without mutating the live router. Preserves valid existing FakeDNS
    /// IP -> domain mappings where possible.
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
        let prev_fakedns = self.policy.read().unwrap().fakedns.clone();
        let next = Self::compile_policy(
            config,
            outbounds,
            dns,
            fakedns,
            prev_fakedns.as_deref(),
            observatory,
            burst_observatory,
            portals,
            local,
        )?;
        Ok(PreparedRouterPolicy(next))
    }

    /// Atomically swaps in a prepared policy snapshot and wakes the observatory supervisor.
    pub fn apply_reload(&self, prepared: PreparedRouterPolicy) {
        let mut policy = self.policy.write().unwrap();
        *policy = prepared.0;
        self.rules_gen.fetch_add(1, Release);
        drop(policy);
        self.observer_changed.notify_waiters();
    }

    pub fn dns_resolver(&self) -> Option<Arc<Resolver>> {
        self.policy.read().unwrap().dns.clone()
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        let mut policy = self.policy.write().unwrap();
        if let Some(dns) = policy.dns.as_mut().and_then(Arc::get_mut) {
            dns.set_fakedns(fakedns.clone());
        }
        policy.fakedns = Some(fakedns);
    }

    #[cfg(test)]
    pub fn fakedns(&self) -> Option<Arc<crate::fakedns::FakeDns>> {
        self.policy.read().unwrap().fakedns.clone()
    }

    pub fn fakedns_lookup(&self, ip: IpAddr) -> Option<String> {
        self.policy.read().unwrap().fakedns.as_ref()?.lookup(ip)
    }

    pub async fn resolve(
        &self,
        target: &Target,
        configured: bool,
        ipv4_only: bool,
    ) -> Result<Vec<SocketAddr>> {
        if let Host::Name(name) = &target.host {
            let dns = if configured {
                self.policy.read().unwrap().dns.clone()
            } else {
                None
            };
            if let Some(dns) = dns {
                let ips = dns
                    .lookup(
                        name,
                        ipv4_only,
                        |tag, address| self.direct_dns(tag, address, "udp"),
                        |tag, address| self.direct_dns(tag, address, "tcp"),
                    )
                    .await?;
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port))
                    .collect());
            }
        }
        let mut addresses = match &target.host {
            Host::Name(name) => self.system_lookup(name, target.port).await?,
            Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        };
        if ipv4_only {
            addresses.retain(SocketAddr::is_ipv4);
        }
        Ok(addresses)
    }

    /// `getaddrinfo` through [`dns::SystemCache`]: a burst of connections to one
    /// name costs one lookup, failures included.
    async fn system_lookup(&self, name: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Some(ips) = self.system_dns.get(name) {
            ensure!(!ips.is_empty(), "failed to resolve {name} (cached)");
            return Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
        }
        match lookup_host((name, port)).await {
            Ok(addresses) => {
                let addresses: Vec<SocketAddr> = addresses.collect();
                let ips: Vec<IpAddr> = addresses.iter().map(SocketAddr::ip).collect();
                self.system_dns.insert(name, Some(&ips));
                Ok(addresses)
            }
            Err(error) => {
                self.system_dns.insert(name, None);
                Err(error.into())
            }
        }
    }

    /// The addresses to dial a server at, as an outbound's `domainStrategy` says.
    pub async fn resolve_as(&self, target: &Target, strategy: Strategy) -> Result<Vec<SocketAddr>> {
        // A strategy is about names; an address written out is dialled as written.
        if !strategy.resolves() || !matches!(target.host, Host::Name(_)) {
            return self.resolve(target, false, false).await;
        }
        match self
            .resolve(target, true, strategy.ipv4_only())
            .await
            .and_then(|addresses| strategy.select(addresses))
        {
            // "UseIP..." falls back to the plain lookup; "ForceIP..." fails.
            Err(_) if !strategy.forces() => self.resolve(target, false, false).await,
            selected => selected,
        }
    }

    fn direct_dns(&self, inbound: &str, address: SocketAddr, network: &str) -> bool {
        let policy = self.policy.read().unwrap();
        let query = Query {
            domain_lower: None,
            dst_port: address.port(),
            source: None,
            source_port: 0,
            local: None,
            local_port: 0,
            route: 0,
            network_bit: network_bit(network),
            inbound,
            user: "",
            protocol: "",
        };
        let rule = policy
            .match_direct(&query, Some(address.ip()))
            .and_then(|idx| policy.rules.get(idx));
        let tag = self.destination(&policy, rule);
        matches!(
            policy.outbounds.get(tag.as_ref()).map(Arc::as_ref),
            Some(Egress::Direct(_))
        )
    }

    /// The outbound a matched rule names; the default one without a rule, or
    /// when a balancer has nothing to offer.
    fn destination<'a>(&'a self, policy: &'a Policy, rule: Option<&'a Rule>) -> Cow<'a, str> {
        match rule.map(|rule| &rule.tag) {
            Some(Destination::Outbound(tag)) => Cow::Borrowed(tag.as_str()),
            Some(Destination::Balancer(tag)) => match policy.balancers.get(tag) {
                Some(balancer) => balancer
                    .pick(policy.observer.as_deref(), self.active_hints())
                    .map(Cow::Owned)
                    .unwrap_or_else(|| Cow::Borrowed(policy.default.as_str())),
                None => Cow::Borrowed("block"),
            },
            Some(Destination::Block) => Cow::Borrowed("block"),
            None => Cow::Borrowed(policy.default.as_str()),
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
            protocol: protocol.unwrap_or(""),
        };
        let policy = self.policy.read().unwrap();
        let matched = policy.match_direct(&query, ip);
        let rule = matched.and_then(|idx| policy.rules.get(idx));
        let is_blackhole = matches!(rule.map(|r| &r.tag), Some(Destination::Block))
            || matches!(rule.map(|r| &r.tag), Some(Destination::Balancer(b)) if !policy.balancers.contains_key(b));
        let tag = self.destination(&policy, rule).into_owned();
        (tag, is_blackhole)
    }

    pub fn balancer_info(&self, tag: &str) -> Result<(Option<String>, Vec<String>)> {
        let policy = self.policy.read().unwrap();
        let balancer = policy
            .balancers
            .get(tag)
            .with_context(|| format!("unknown balancer {tag:?}"))?;
        Ok((
            balancer.override_target(),
            balancer.principle_targets(policy.observer.as_deref(), self.active_hints()),
        ))
    }

    pub fn override_balancer_target(&self, balancer_tag: &str, target: &str) -> Result<()> {
        let policy = self.policy.read().unwrap();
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
    }

    pub fn remove_rule(&self, rule_tag: &str) -> bool {
        if rule_tag.is_empty() {
            return false;
        }
        let mut policy = self.policy.write().unwrap();
        let policy = &mut *policy;
        let mut removed_any = false;
        for rule in &mut policy.rules {
            if !rule.removed && rule.rule_tag == rule_tag {
                rule.removed = true;
                removed_any = true;
            }
        }
        if removed_any {
            let rules = &policy.rules;
            policy
                .non_trie_rules
                .retain(|&idx| !rules[idx as usize].removed);
            policy.ip_rules.retain(|&idx| !rules[idx as usize].removed);
            self.rules_gen.fetch_add(1, Release);
        }
        removed_any
    }

    pub(crate) fn add_rules(&self, configs: Vec<RuleConfig>, should_append: bool) -> Result<()> {
        // Compile before locking: reading geodata takes long enough that holding
        // the write lock would stall routing on every worker thread.
        let mut geodata = Geodata::shared();
        let mut domain_index = DomainTrie::new();
        let mut compiled = Vec::new();
        for cfg in configs
            .into_iter()
            .filter(|r| r.outbound_tag != "REMNAWAVE_API")
            .filter(|r| r.enabled.unwrap_or(true))
        {
            let rule_idx = u32::try_from(compiled.len()).context("routing rule count overflow")?;
            // Only a replaced policy gets a fresh domain index to absorb into.
            let index = (!should_append).then_some(&mut domain_index);
            compiled.push(Rule::compile(cfg, rule_idx, &mut geodata, index)?);
        }

        let mut policy = self.policy.write().unwrap();
        let policy = &mut *policy;
        for (rule, _) in &compiled {
            match &rule.tag {
                Destination::Outbound(tag) => ensure!(
                    policy.outbounds.contains_key(tag),
                    "rule references unknown outbound {tag:?}"
                ),
                Destination::Balancer(tag) => ensure!(
                    policy.balancers.contains_key(tag),
                    "balancer {tag:?} not found"
                ),
                Destination::Block => {}
            }
        }
        // Xray: "duplicate ruleTag" against live rules (when appending) and
        // within the batch itself.
        {
            let mut seen = std::collections::HashSet::new();
            for (rule, _) in &compiled {
                if rule.rule_tag.is_empty() {
                    continue;
                }
                ensure!(
                    seen.insert(rule.rule_tag.as_str())
                        && !(should_append
                            && policy
                                .rules
                                .iter()
                                .any(|r| !r.removed && r.rule_tag == rule.rule_tag)),
                    "duplicate ruleTag {:?}",
                    rule.rule_tag
                );
            }
        }
        let base = if should_append { policy.rules.len() } else { 0 };
        u32::try_from(base + compiled.len()).context("routing rule count overflow")?;
        if !should_append {
            domain_index.seal();
            policy.domain_index = domain_index;
            policy.rules.clear();
            policy.non_trie_rules.clear();
            policy.ip_rules.clear();
        }
        for (rule, fully_trie_owned) in compiled {
            let rule_idx = policy.rules.len() as u32;
            if !fully_trie_owned {
                policy.non_trie_rules.push(rule_idx);
            }
            if rule.present_mask & FIELD_IP != 0 {
                policy.ip_rules.push(rule_idx);
            }
            policy.rules.push(rule);
        }
        self.rules_gen.fetch_add(1, Release);
        Ok(())
    }

    pub fn list_rules(&self) -> Vec<(String, String)> {
        let policy = self.policy.read().unwrap();
        policy
            .rules
            .iter()
            .filter(|rule| !rule.removed)
            .map(|rule| {
                let tag = match &rule.tag {
                    Destination::Outbound(t) | Destination::Balancer(t) => t.clone(),
                    Destination::Block => "block".to_owned(),
                };
                (tag, rule.rule_tag.clone())
            })
            .collect()
    }

    pub fn add_outbound(&self, outbound: Outbound) -> Result<()> {
        let tag = outbound.tag.clone();
        ensure!(!tag.is_empty(), "outbound tag is empty");
        let egress = Arc::new(
            Egress::compile(outbound).with_context(|| format!("configure outbound {tag}"))?,
        );
        let mut policy = self.policy.write().unwrap();
        ensure!(
            !policy.outbounds.contains_key(&tag),
            "outbound {tag:?} already exists"
        );
        policy.outbounds.insert(tag, egress);
        Ok(())
    }

    pub fn remove_outbound(&self, tag: &str) -> bool {
        let removed = self.policy.write().unwrap().outbounds.remove(tag).is_some();
        if removed {
            self.hints.clear(tag);
        }
        removed
    }

    pub fn list_outbounds(&self) -> Vec<(String, String)> {
        let policy = self.policy.read().unwrap();
        let mut list: Vec<(String, String)> = policy
            .outbounds
            .iter()
            .map(|(tag, egress)| (tag.clone(), egress.protocol_type().to_owned()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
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
        let (tag, group_tags) = loop {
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
            };
            let (tag, group_tags, loopback_next) = {
                let policy = self.policy.read().unwrap();
                let matched_idx = policy.match_direct(&query, initial_ip);
                let matched_rule = matched_idx.map(|i| &policy.rules[i]);
                let mut groups = Vec::new();
                if let Some(rule) = matched_rule
                    && let Destination::Balancer(btag) = &rule.tag
                {
                    groups.push(btag.clone());
                }
                let tag = self.destination(&policy, matched_rule).into_owned();
                let loopback = policy.outbounds.get(&tag).and_then(|e| match e.as_ref() {
                    Egress::Loopback(next) => Some(next.clone()),
                    _ => None,
                });
                (tag, groups, loopback)
            };
            if let Some(next_inbound) = loopback_next {
                loopback_hops += 1;
                ensure!(loopback_hops <= 4, "loopback routing cycle detected");
                current_inbound = Cow::Owned(next_inbound);
                continue;
            }
            break (tag, group_tags);
        };
        event.outbound_tag = tag;
        event.outbound_group_tags = group_tags;
        if publish {
            self.publish_routing_event(event.clone());
        }
        Ok(event)
    }

    pub fn observe(&mut self, config: ObservatoryConfig) {
        let mut policy = self.policy.write().unwrap();
        let tags: Vec<String> = policy.outbounds.keys().cloned().collect();
        policy.observer = Some(Arc::new(Observer::Observatory(Observatory::new(
            config, &tags,
        ))));
    }

    pub fn observe_burst(&mut self, config: BurstObservatoryConfig) -> Result<()> {
        let mut policy = self.policy.write().unwrap();
        let tags: Vec<String> = policy.outbounds.keys().cloned().collect();
        policy.observer = Some(Arc::new(Observer::Burst(
            crate::balancer::BurstObservatory::new(config, &tags)?,
        )));
        Ok(())
    }

    pub fn observer(&self) -> Option<Arc<Observer>> {
        self.policy.read().unwrap().observer.clone()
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

    pub fn active_hints(&self) -> Option<&crate::hints::HintCache> {
        self.hints_enabled().then_some(self.hints.as_ref())
    }

    pub fn hint_sink(&self, tag: &str) -> Option<(Arc<crate::hints::HintCache>, String)> {
        (self.hints_enabled() && !tag.is_empty()).then(|| (self.hints.clone(), tag.to_owned()))
    }

    pub fn egress(&self, tag: &str) -> Option<Arc<Egress>> {
        self.policy.read().unwrap().outbounds.get(tag).cloned()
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
        let observer = self.policy.read().unwrap().observer.clone();
        if let Some(observer) = observer
            && observer.tracks(tag)
        {
            observer.record_dial_failure(tag);
        }
    }

    /// Reports a successful proxy dial/handshake duration for adaptive RTT spike detection.
    pub fn report_dial_success(&self, tag: &str, egress: &Egress, elapsed: std::time::Duration) {
        if !Self::is_proxy_egress(egress) {
            return;
        }
        let observer = self.policy.read().unwrap().observer.clone();
        if let Some(observer) = observer
            && observer.tracks(tag)
        {
            observer.record_dial_success(tag, elapsed);
        }
    }

    /// Returns true if `balancer_tag` has at least one outbound outside `excluded`.
    pub fn has_balancer_alternative(&self, balancer_tag: &str, excluded: &[String]) -> bool {
        let policy = self.policy.read().unwrap();
        policy
            .balancers
            .get(balancer_tag)
            .is_some_and(|b| b.has_alternative(excluded))
    }

    /// Picks an alternative outbound from `balancer_tag`, excluding already-tried tags.
    pub async fn pick_balancer_retry(
        &self,
        balancer_tag: &str,
        target: &Target,
        inbound: &str,
        excluded: &[String],
    ) -> Option<(String, Arc<Egress>, Vec<SocketAddr>)> {
        let (tag, egress, open) = {
            let policy = self.policy.read().unwrap();
            let balancer = policy.balancers.get(balancer_tag)?;
            let tag = balancer.pick_excluding(
                policy.observer.as_deref(),
                self.active_hints(),
                excluded,
            )?;
            if excluded.iter().any(|e| e == &tag) {
                return None;
            }
            let egress = policy.outbounds.get(&tag)?.clone();
            let open = self.allow.is_some() || policy.local.contains(inbound);
            (tag, egress, open)
        };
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
            !bans.is_ip_banned(flow.peer.ip()) && !bans.is_user_banned(flow.email, flow.id),
            "client is temporarily banned"
        );
        let faked = if sniffing.wants_fakedns() {
            match target.host {
                Host::Ip(ip) => self.fakedns_lookup(ip).map(|name| Target {
                    host: Host::Name(name),
                    port: target.port,
                }),
                Host::Name(_) => None,
            }
        } else {
            None
        };
        let has_fake = faked.is_some();
        let sniffed = sniffing
            .routing_domain(
                detected,
                match target.host {
                    Host::Ip(ip) => Some(ip),
                    Host::Name(_) => None,
                },
            )
            .map(|name| Target {
                host: Host::Name(name.into()),
                port: target.port,
            })
            .or(faked);
        let route_target = sniffed.as_ref().unwrap_or(target);
        // As Xray (dispatcher/default.go): routeOnly never applies to fake-IP targets.
        let route_only = route_only_applies(sniffing.route_only, has_fake, detected.protocol);
        let connect_target = if route_only { target } else { route_target };
        // With routeOnly the real destination IP stays visible to `ip` rules.
        let initial_ip = match (&target.host, &route_target.host) {
            (Host::Ip(ip), _) if route_only => Some(*ip),
            (_, Host::Ip(ip)) => Some(*ip),
            _ => None,
        };
        let mut domain_stack = [0u8; 256];
        let domain_lower = match &route_target.host {
            Host::Name(name) => Some(normalize_domain(name, &mut domain_stack)),
            Host::Ip(_) => None,
        };
        let net_bit = network_bit(network);
        let mut current_inbound = Cow::Borrowed(flow.inbound);
        let mut resolved_ips: Option<Vec<IpAddr>> = None;
        // Set from the policy that picked the route.
        let mut open: bool;
        let mut system_dns: bool;
        let mut loopback_hops = 0u8;
        let (tag, egress, action, balancer) = loop {
            let query = Query {
                domain_lower: domain_lower.as_deref(),
                dst_port: route_target.port,
                source: Some(flow.peer.ip()),
                source_port: flow.peer.port(),
                local: Some(flow.listener.ip()),
                local_port: flow.listener.port(),
                route: flow.route,
                network_bit: net_bit,
                inbound: &current_inbound,
                user: flow.email,
                protocol: detected.protocol,
            };
            let resolve_matched = |policy: &Policy,
                                   matched_rule_idx: Option<usize>|
             -> Result<(
                String,
                Arc<Egress>,
                Option<crate::tblocker::RuleAction>,
                Option<String>,
            )> {
                let rule = matched_rule_idx.and_then(|idx| policy.rules.get(idx));
                let balancer_tag = match rule.map(|r| &r.tag) {
                    Some(Destination::Balancer(b)) => Some(b.clone()),
                    _ => None,
                };
                let tag = self.destination(policy, rule);
                let action = rule.and_then(|rule| rule.action.clone());
                if let Some(webhook) = rule.and_then(|rule| rule.webhook.as_ref()) {
                    webhook.fire(
                        flow,
                        detected.protocol,
                        network,
                        target,
                        route_target,
                        tag.as_ref(),
                    );
                }
                let egress = if matches!(rule.map(|r| &r.tag), Some(Destination::Block)) {
                    Arc::new(Egress::Block)
                } else {
                    policy
                        .outbounds
                        .get(tag.as_ref())
                        .context("outbound unavailable")?
                        .clone()
                };
                Ok((tag.into_owned(), egress, action, balancer_tag))
            };
            // One read guard decides the route unless it needs a DNS answer first.
            let step = {
                let policy = self.policy.read().unwrap();
                let gen_before = self.rules_gen.load(Acquire);
                open = self.allow.is_some() || policy.local.contains(flow.inbound);
                system_dns = policy.dns.is_none();
                if policy.resolve_before && initial_ip.is_none() {
                    let trie_hit = policy.trie_hit(&query);
                    match policy.match_on_demand_pass(&query, 0, trie_hit, resolved_ips.as_deref())
                    {
                        OnDemandStep::Matched(matched) => Ok(resolve_matched(&policy, matched)?),
                        OnDemandStep::NeedsDns { resume_rule_idx } => Err(Pending::OnDemand {
                            gen_before,
                            resume_rule_idx,
                            trie_hit,
                        }),
                    }
                } else {
                    let direct_hit = policy.match_direct(&query, initial_ip);
                    if direct_hit.is_some()
                        || !(policy.resolve_on_miss
                            && initial_ip.is_none()
                            && !policy.ip_rules.is_empty())
                    {
                        Ok(resolve_matched(&policy, direct_hit)?)
                    } else {
                        Err(Pending::OnMiss { gen_before })
                    }
                }
            };
            let (tag, egress, action, balancer) = match step {
                Ok(res) => res,
                Err(Pending::OnDemand {
                    gen_before,
                    resume_rule_idx,
                    trie_hit,
                }) => {
                    let addrs = self
                        .resolve(route_target, true, false)
                        .await
                        .unwrap_or_default();
                    let ips: Vec<IpAddr> = addrs.into_iter().map(|a| a.ip()).collect();
                    resolved_ips = Some(ips);
                    let policy = self.policy.read().unwrap();
                    // Reload may have changed policy while DNS was pending.
                    // Re-evaluate every guard from the policy that now decides
                    // the route, before any private address is handed to the
                    // dialer.
                    open = self.allow.is_some() || policy.local.contains(flow.inbound);
                    system_dns = policy.dns.is_none();
                    let (start_idx, effective_trie_hit) =
                        if self.rules_gen.load(Acquire) == gen_before {
                            (resume_rule_idx, trie_hit)
                        } else {
                            (0, policy.trie_hit(&query))
                        };
                    let matched = match policy.match_on_demand_pass(
                        &query,
                        start_idx,
                        effective_trie_hit,
                        resolved_ips.as_deref(),
                    ) {
                        OnDemandStep::Matched(matched) => matched,
                        OnDemandStep::NeedsDns { .. } => unreachable!(),
                    };
                    resolve_matched(&policy, matched)?
                }
                Err(Pending::OnMiss { gen_before }) => {
                    let addrs = self
                        .resolve(route_target, true, false)
                        .await
                        .unwrap_or_default();
                    resolved_ips = Some(addrs.iter().map(SocketAddr::ip).collect());
                    let policy = self.policy.read().unwrap();
                    open = self.allow.is_some() || policy.local.contains(flow.inbound);
                    system_dns = policy.dns.is_none();
                    let matched_rule_idx = if self.rules_gen.load(Acquire) == gen_before {
                        policy.match_ip_pass(&query, &addrs)
                    } else {
                        policy
                            .match_direct(&query, initial_ip)
                            .or_else(|| policy.match_ip_pass(&query, &addrs))
                    };
                    resolve_matched(&policy, matched_rule_idx)?
                }
            };
            if let Egress::Loopback(next_inbound) = egress.as_ref() {
                loopback_hops += 1;
                ensure!(loopback_hops <= 4, "loopback routing cycle detected");
                current_inbound = Cow::Owned(next_inbound.clone());
                continue;
            }
            break (tag, egress, action, balancer);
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
                outbound_tag: tag.clone(),
                local_ips: vec![flow.listener.ip()],
                local_port: flow.listener.port(),
                vless_route: flow.route,
            });
        }
        if crate::log::access_enabled() {
            crate::log::access(
                flow.peer.ip(),
                flow.peer.port(),
                network,
                &connect_target.authority(),
                flow.inbound,
                &tag,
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
            let prefetched = resolved_ips.as_deref().filter(|ips| {
                system_dns && !ips.is_empty() && std::ptr::eq(connect_target, route_target)
            });
            addresses = direct
                .addresses_prefetched(self, connect_target, open, prefetched)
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
            target: connect_target.clone(),
            egress,
            addresses,
            balancer,
        })
    }

    pub fn disable_torrent(&self) {
        let mut policy = self.policy.write().unwrap();
        let policy = &mut *policy;
        let tag = crate::go_router::TORRENT_OUTBOUND;
        let mut removed_any = false;
        for rule in &mut policy.rules {
            if !rule.removed
                && matches!(&rule.tag, Destination::Outbound(name) if name == tag)
                && rule.webhook.is_some()
            {
                rule.removed = true;
                removed_any = true;
            }
        }
        if removed_any {
            let rules = &policy.rules;
            policy
                .non_trie_rules
                .retain(|&idx| !rules[idx as usize].removed);
            policy.ip_rules.retain(|&idx| !rules[idx as usize].removed);
            self.rules_gen.fetch_add(1, Release);
        }
        policy.outbounds.remove(tag);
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
    fn rule_attrs_fail_closed_and_empty_entries_are_ignored() {
        let outbounds = || {
            vec![
                serde_json::from_value(json!({
                    "tag": "DEFAULT", "protocol": "socks",
                    "settings": {"address": "127.0.0.1", "port": 1}
                }))
                .unwrap(),
            ]
        };
        let routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "attrs": {":method": "GET"}, "outboundTag": "DEFAULT"}]
        }))
        .unwrap();
        assert!(Router::new(routing, outbounds(), None, None).is_err());
        let routing: RoutingConfig = serde_json::from_value(json!({
            "rules": [{"type": "field", "protocol": ["http", ""], "outboundTag": "DEFAULT"}]
        }))
        .unwrap();
        assert!(Router::new(routing, outbounds(), None, None).is_ok());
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
        assert_eq!(route.tag, "EXIT");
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
            assert_eq!(route.tag, expected, "domain {domain}");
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
            assert_eq!(route.tag, expected, "domain {domain}");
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
        assert_eq!(ok.tag, "EXIT");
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
        assert_eq!(wrong_port.tag, "DEFAULT");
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
        router.policy.write().unwrap().dns = None;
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
        assert_eq!(route.tag, "DIRECT");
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
        assert_eq!(route.tag, "test-1");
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
        assert_eq!(res1.tag, "test");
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
        assert_eq!(res_ip.tag, "test");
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
        assert_eq!(res_dom.tag, "test");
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
                .tag,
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
                .tag,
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
        assert_eq!(r1.tag, "DIRECT");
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
        assert_eq!(r2.tag, "EXIT");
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
        assert_eq!(r3.tag, "DEFAULT");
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
                network_bit: NET_TCP,
                inbound: "in",
                user: "alice@example.com",
                protocol: "tls",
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
            network_bit: NET_TCP,
            inbound: "in",
            user: "",
            protocol: "",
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
        assert!(matches!(policy.rules[0].tag, Destination::Outbound(ref t) if t == "direct"));
    }
}
