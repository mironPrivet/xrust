use crate::address::Strategy;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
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
use crate::egress::Egress;
pub use crate::egress::Outbound;
use crate::geodata::Geodata;
use crate::sniff::{Detected, Sniffing};
use crate::tblocker::RuleAction;
use crate::webhook::{Webhook, WebhookConfig};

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleConfig {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    rule_tag: String,
    #[serde(default, alias = "domains")]
    domain: StringList,
    #[serde(default)]
    ip: StringList,
    #[serde(default)]
    network: String,
    #[serde(default)]
    port: serde_json::Value,
    #[serde(default)]
    source_port: serde_json::Value,
    #[serde(default)]
    local_port: serde_json::Value,
    #[serde(default)]
    inbound_tag: StringList,
    #[serde(default)]
    user: StringList,
    #[serde(default)]
    protocol: StringList,
    #[serde(default)]
    webhook: Option<WebhookConfig>,
    #[serde(default)]
    outbound_tag: String,
    #[serde(default)]
    balancer_tag: String,
    #[serde(default, alias = "sourceIP")]
    source: StringList,
    #[serde(default, rename = "localIP")]
    local_ip: StringList,
    #[serde(default)]
    vless_route: serde_json::Value,
    #[serde(default, rename = "domainMatcher")]
    _domain_matcher: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    _attrs: Option<serde_json::Value>,
    #[serde(default)]
    _remarks: String,
    #[serde(default)]
    action: StringList,
    #[serde(default)]
    ip_ban_duration: String,
    #[serde(default)]
    user_ban_duration: String,
}

#[derive(Default)]
pub(crate) struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    dotless: Vec<String>,
    regexes: Option<RegexSet>,
}

impl Domains {
    pub(crate) fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        let mut result = Self::default();
        let mut patterns = Vec::new();
        for item in items {
            if let Some(group) = geodata.domains(&item)? {
                for domain in group {
                    result.add(&domain, &mut patterns)?;
                }
            } else {
                result.add(&item, &mut patterns)?;
            }
        }
        if !patterns.is_empty() {
            result.regexes = Some(RegexSet::new(&patterns)?);
        }
        result.exact.shrink_to_fit();
        result.suffix.shrink_to_fit();
        result.keywords.shrink_to_fit();
        result.dotless.shrink_to_fit();
        Ok(result)
    }

    fn add(&mut self, value: &str, patterns: &mut Vec<String>) -> Result<()> {
        match value.split_once(':') {
            Some(("full", text)) => {
                self.exact.insert(text.to_ascii_lowercase());
            }
            Some(("domain", text)) => {
                let text = text.strip_prefix('.').unwrap_or(text);
                self.suffix.insert(text.to_ascii_lowercase());
            }
            Some(("keyword" | "plain", text)) => self.keywords.push(text.to_ascii_lowercase()),
            Some(("dotless", text)) => {
                ensure!(!text.contains('.'), "dotless rule cannot contain '.'");
                self.dotless.push(text.to_ascii_lowercase());
            }
            Some(("regexp", text)) => patterns.push(text.to_owned()),
            Some(_) => bail!("unsupported domain matcher"),
            None => self.keywords.push(value.to_ascii_lowercase()),
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.dotless.is_empty()
            && self.regexes.is_none()
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        let name: Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        let name = name.as_ref();
        self.exact.contains(name)
            || self.suffix.contains(name)
            || name
                .match_indices('.')
                .any(|(dot, _)| self.suffix.contains(&name[dot + 1..]))
            || self.keywords.iter().any(|pattern| name.contains(pattern))
            || (!self.dotless.is_empty()
                && !name.contains('.')
                && self.dotless.iter().any(|sub| name.contains(sub)))
            || self.regexes.as_ref().is_some_and(|set| set.is_match(name))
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
        for item in items {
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
struct IpGroups {
    pos_v4: Vec<Ipv4Net>,
    pos_v6: Vec<Ipv6Net>,
    neg_v4: Vec<Ipv4Net>,
    neg_v6: Vec<Ipv6Net>,
}

fn build_v4_v6(nets: Vec<IpNet>) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for net in IpNet::aggregate(&nets) {
        match net {
            IpNet::V4(n) => v4.push(n),
            IpNet::V6(n) => v6.push(n),
        }
    }
    v4.sort_unstable_by_key(|net| net.network());
    v6.sort_unstable_by_key(|net| net.network());
    (v4, v6)
}

fn contains_v4(nets: &[Ipv4Net], ip: std::net::Ipv4Addr) -> bool {
    let n = nets.partition_point(|net| net.network() <= ip);
    n > 0 && nets[n - 1].contains(&ip)
}

fn contains_v6(nets: &[Ipv6Net], ip: std::net::Ipv6Addr) -> bool {
    let n = nets.partition_point(|net| net.network() <= ip);
    n > 0 && nets[n - 1].contains(&ip)
}

impl IpGroups {
    fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        let mut positive = Vec::new();
        let mut negative = Vec::new();
        for item in items {
            if let Some((networks, inverse)) = geodata.cidrs(&item)? {
                if inverse {
                    negative.extend(networks);
                } else {
                    positive.extend(networks);
                }
            } else {
                let (stripped, inverse) = crate::geodata::strip_negation(&item);
                let net = stripped
                    .parse::<IpNet>()
                    .or_else(|_| stripped.parse::<IpAddr>().map(IpNet::from))
                    .context("unsupported IP matcher")?;
                if inverse {
                    negative.push(net);
                } else {
                    positive.push(net);
                }
            }
        }
        let (pos_v4, pos_v6) = build_v4_v6(positive);
        let (neg_v4, neg_v6) = build_v4_v6(negative);
        Ok(Self {
            pos_v4,
            pos_v6,
            neg_v4,
            neg_v6,
        })
    }

    fn is_empty(&self) -> bool {
        self.pos_v4.is_empty()
            && self.pos_v6.is_empty()
            && self.neg_v4.is_empty()
            && self.neg_v6.is_empty()
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                (!self.pos_v4.is_empty() && contains_v4(&self.pos_v4, v4))
                    || (!self.neg_v4.is_empty() && !contains_v4(&self.neg_v4, v4))
            }
            IpAddr::V6(v6) => {
                (!self.pos_v6.is_empty() && contains_v6(&self.pos_v6, v6))
                    || (!self.neg_v6.is_empty() && !contains_v6(&self.neg_v6, v6))
            }
        }
    }
}

/// Xray's port list: a number, or "80,443,1000-2000".
fn port_ranges(value: serde_json::Value) -> Result<Vec<(u16, u16)>> {
    Ok(match value {
        serde_json::Value::Null => Vec::new(),
        serde_json::Value::Number(number) => {
            let port = number
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .context("invalid port")?;
            vec![(port, port)]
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
            .collect::<Result<Vec<_>>>()?,
        _ => bail!("unsupported port matcher"),
    })
}

fn in_ranges(ranges: &[(u16, u16)], port: u16) -> bool {
    ranges.is_empty()
        || ranges
            .iter()
            .any(|&(start, end)| (start..=end).contains(&port))
}

struct Rule {
    rule_tag: String,
    sources: IpGroups,
    source_ports: Vec<(u16, u16)>,
    locals: IpGroups,
    local_ports: Vec<(u16, u16)>,
    routes: Vec<(u16, u16)>,
    domains: Domains,
    ips: IpGroups,
    ports: Vec<(u16, u16)>,
    networks: Vec<String>,
    inbounds: Vec<String>,
    users: UsersMatcher,
    protocols: Vec<String>,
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
    fn compile(config: RuleConfig, geodata: &mut Geodata) -> Result<Self> {
        ensure!(
            matches!(config.kind.as_str(), "" | "field"),
            "unsupported routing rule type"
        );
        let domains = Domains::compile(config.domain.into(), geodata)?;
        let ips = IpGroups::compile(config.ip.into(), geodata)?;
        let sources = IpGroups::compile(config.source.into(), geodata)?;
        let locals = IpGroups::compile(config.local_ip.into(), geodata)?;
        let ports = port_ranges(config.port)?;
        let source_ports = port_ranges(config.source_port)?;
        let local_ports = port_ranges(config.local_port)?;
        let routes = port_ranges(config.vless_route)?;
        let networks: Vec<_> = config
            .network
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        ensure!(
            networks.iter().all(|v| matches!(v.as_str(), "tcp" | "udp")),
            "invalid route network"
        );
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
        Ok(Self {
            rule_tag: config.rule_tag,
            sources,
            source_ports,
            locals,
            local_ports,
            routes,
            domains,
            ips,
            ports,
            networks,
            inbounds: config.inbound_tag.into(),
            users: UsersMatcher::compile(config.user.into())?,
            protocols: config.protocol.into(),
            webhook: config.webhook.map(Webhook::compile).transpose()?,
            action,
            tag,
        })
    }

    fn matches_metadata(&self, query: &Query<'_>) -> bool {
        let match_ip = |groups: &IpGroups, ip: Option<IpAddr>| {
            groups.is_empty() || ip.is_some_and(|ip| groups.matches(ip))
        };
        (self.domains.is_empty()
            || matches!(&query.target.host, Host::Name(name) if self.domains.matches(name)))
            && match_ip(&self.sources, query.source)
            && in_ranges(&self.source_ports, query.source_port)
            && match_ip(&self.locals, query.local)
            && in_ranges(&self.local_ports, query.local_port)
            && in_ranges(&self.ports, query.target.port)
            && in_ranges(&self.routes, query.route)
            && (self.networks.is_empty() || self.networks.iter().any(|v| v == query.network))
            && (self.inbounds.is_empty() || self.inbounds.iter().any(|v| v == query.inbound))
            && (self.users.is_empty() || self.users.matches(query.user))
            && (self.protocols.is_empty()
                || self
                    .protocols
                    .iter()
                    .any(|value| query.protocol.starts_with(value)))
    }

    fn matches(&self, query: &Query<'_>, ip: Option<IpAddr>) -> bool {
        self.matches_metadata(query)
            && (self.ips.is_empty() || ip.is_some_and(|ip| self.ips.matches(ip)))
    }
}

/// What routing rules look at, besides the destination address.
struct Query<'a> {
    target: &'a Target,
    source: Option<IpAddr>,
    source_port: u16,
    local: Option<IpAddr>,
    local_port: u16,
    route: u16,
    network: &'a str,
    inbound: &'a str,
    user: &'a str,
    protocol: &'a str,
}

pub struct Router {
    /// Tags of the inbounds that serve applications on this host.
    pub local: HashSet<String>,
    policy: RwLock<Policy>,
    default: String,
    resolve_before: bool,
    resolve_on_miss: bool,
    allow: Option<Vec<SocketAddr>>,
    dns: Option<Arc<Resolver>>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
    observer: Option<Observer>,
}

struct Policy {
    balancers: HashMap<String, Balancer>,
    rules: Vec<Rule>,
    outbounds: HashMap<String, Arc<Egress>>,
}

pub struct Route {
    pub tag: String,
    pub target: Target,
    pub egress: Arc<Egress>,
    pub addresses: Vec<SocketAddr>,
}

impl Router {
    pub fn reset_connections(&self) {
        let policy = self.policy.read().unwrap();
        for egress in policy.outbounds.values() {
            egress.reset_connections();
        }
        if let Some(dns) = &self.dns {
            dns.reset_pools();
        }
    }

    pub fn new(
        config: RoutingConfig,
        outbounds: Vec<Outbound>,
        allow: Option<Vec<SocketAddr>>,
        dns: Option<dns::Config>,
    ) -> Result<Self> {
        let default = outbounds.first().context("no outbounds")?.tag.clone();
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
        let mut geodata = Geodata::default();
        let mut dns = dns
            .map(|config| Resolver::compile(config, &mut geodata))
            .transpose()?;
        let fakedns = dns.as_ref().and_then(|r| r.fakedns().cloned());
        let dns = dns.take().map(Arc::new);
        let rules = config
            .rules
            .into_iter()
            .filter(|rule| rule.outbound_tag != "REMNAWAVE_API")
            .filter(|rule| rule.enabled.unwrap_or(true))
            .map(|rule| Rule::compile(rule, &mut geodata))
            .collect::<Result<Vec<_>>>()?;
        let mut balancers = HashMap::new();
        for balancer in config.balancers {
            let (tag, balancer) = Balancer::compile(balancer, handlers.keys())?;
            ensure!(
                balancers.insert(tag, balancer).is_none(),
                "duplicate balancer tag"
            );
        }
        ensure!(
            rules.iter().all(|rule| match &rule.tag {
                Destination::Outbound(tag) => handlers.contains_key(tag),
                Destination::Balancer(tag) => balancers.contains_key(tag),
                Destination::Block => true,
            }),
            "rule references an unknown outbound or balancer"
        );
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
        let (resolve_before, resolve_on_miss) = match config.domain_strategy.as_str() {
            "" | "AsIs" => (false, false),
            "IPIfNonMatch" => (false, true),
            "IPOnDemand" => (true, false),
            _ => bail!("unsupported domain strategy"),
        };
        Ok(Self {
            local: HashSet::new(),
            observer: None,
            policy: RwLock::new(Policy {
                balancers,
                rules,
                outbounds: handlers,
            }),
            default,
            resolve_before,
            resolve_on_miss,
            allow,
            dns,
            fakedns,
        })
    }

    pub fn dns_resolver(&self) -> Option<Arc<Resolver>> {
        self.dns.clone()
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        if let Some(dns) = self.dns.as_mut().and_then(Arc::get_mut) {
            dns.set_fakedns(fakedns.clone());
        }
        self.fakedns = Some(fakedns);
    }

    pub fn fakedns_lookup(&self, ip: IpAddr) -> Option<String> {
        self.fakedns.as_ref()?.lookup(ip)
    }

    pub async fn resolve(
        &self,
        target: &Target,
        configured: bool,
        ipv4_only: bool,
    ) -> Result<Vec<SocketAddr>> {
        if let Host::Name(name) = &target.host {
            if let Some(dns) = self.dns.as_ref().filter(|_| configured) {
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
        let mut addresses = target.addresses().await?;
        if ipv4_only {
            addresses.retain(SocketAddr::is_ipv4);
        }
        Ok(addresses)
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
        let target = Target {
            host: Host::Ip(address.ip()),
            port: address.port(),
        };
        let policy = self.policy.read().unwrap();
        let query = Query {
            target: &target,
            source: None,
            source_port: 0,
            local: None,
            local_port: 0,
            route: 0,
            network,
            inbound,
            user: "",
            protocol: "",
        };
        let rule = policy
            .rules
            .iter()
            .find(|rule| rule.matches(&query, Some(address.ip())));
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
            Some(Destination::Balancer(tag)) => policy.balancers[tag]
                .pick(self.observer.as_ref())
                .map(Cow::Owned)
                .unwrap_or_else(|| Cow::Borrowed(self.default.as_str())),
            Some(Destination::Block) => Cow::Borrowed("block"),
            None => Cow::Borrowed(self.default.as_str()),
        }
    }

    pub fn balancer_info(&self, tag: &str) -> Result<(Option<String>, Vec<String>)> {
        let policy = self.policy.read().unwrap();
        let balancer = policy
            .balancers
            .get(tag)
            .with_context(|| format!("unknown balancer {tag:?}"))?;
        Ok((
            balancer.override_target(),
            balancer.principle_targets(self.observer.as_ref()),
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
        let before = policy.rules.len();
        policy.rules.retain(|rule| rule.rule_tag != rule_tag);
        policy.rules.len() != before
    }

    pub fn observe(&mut self, config: ObservatoryConfig) {
        let tags: Vec<String> = {
            let policy = self.policy.read().unwrap();
            policy.outbounds.keys().cloned().collect()
        };
        self.observer = Some(Observer::Observatory(Observatory::new(config, &tags)));
    }

    pub fn observe_burst(&mut self, config: BurstObservatoryConfig) -> Result<()> {
        let tags: Vec<String> = {
            let policy = self.policy.read().unwrap();
            policy.outbounds.keys().cloned().collect()
        };
        self.observer = Some(Observer::Burst(crate::balancer::BurstObservatory::new(
            config, &tags,
        )?));
        Ok(())
    }

    pub fn observer(&self) -> Option<&Observer> {
        self.observer.as_ref()
    }

    pub fn egress(&self, tag: &str) -> Option<Arc<Egress>> {
        self.policy.read().unwrap().outbounds.get(tag).cloned()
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
        let sniffed = sniffing
            .routing_domain(detected)
            .map(|name| Target {
                host: Host::Name(name.into()),
                port: target.port,
            })
            .or(faked);
        let route_target = sniffed.as_ref().unwrap_or(target);
        let connect_target = if sniffing.route_only {
            target
        } else {
            route_target
        };
        let initial_ip = match route_target.host {
            Host::Ip(ip) => Some(ip),
            Host::Name(_) => None,
        };
        let mut current_inbound = Cow::Borrowed(flow.inbound);
        let mut resolved_ips: Option<Vec<IpAddr>> = None;
        let mut loopback_hops = 0u8;
        let (tag, egress, action) = loop {
            let query = Query {
                target: route_target,
                source: Some(flow.peer.ip()),
                source_port: flow.peer.port(),
                local: Some(flow.listener.ip()),
                local_port: flow.listener.port(),
                route: flow.route,
                network,
                inbound: &current_inbound,
                user: flow.email,
                protocol: detected.protocol,
            };
            let resolve_matched = |policy: &Policy, matched_rule_idx: Option<usize>| -> Result<(String, Arc<Egress>, Option<crate::tblocker::RuleAction>)> {
                let rule = matched_rule_idx.and_then(|idx| policy.rules.get(idx));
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
                Ok((tag.into_owned(), egress, action))
            };
            let (tag, egress, action) = if self.resolve_before && initial_ip.is_none() {
                let mut idx = 0;
                let matched_rule_idx: Option<usize> = loop {
                    let action = {
                        let policy = self.policy.read().unwrap();
                        let Some(rule) = policy.rules.get(idx) else {
                            break None;
                        };
                        if !rule.matches_metadata(&query) {
                            None
                        } else if rule.ips.is_empty() {
                            break Some(idx);
                        } else if let Some(ips) = &resolved_ips {
                            if ips.iter().any(|&ip| rule.ips.matches(ip)) {
                                break Some(idx);
                            }
                            None
                        } else {
                            Some(())
                        }
                    };
                    if action.is_some() {
                        let addrs = self
                            .resolve(route_target, true, false)
                            .await
                            .unwrap_or_default();
                        resolved_ips = Some(addrs.into_iter().map(|a| a.ip()).collect());
                        // Re-check this same rule with the freshly resolved IPs before advancing.
                        continue;
                    }
                    idx += 1;
                };
                let policy = self.policy.read().unwrap();
                resolve_matched(&policy, matched_rule_idx)?
            } else {
                let fast = {
                    let policy = self.policy.read().unwrap();
                    let direct_hit = policy
                        .rules
                        .iter()
                        .position(|rule| rule.matches(&query, initial_ip));
                    if direct_hit.is_some() || !(self.resolve_on_miss && initial_ip.is_none()) {
                        Some(resolve_matched(&policy, direct_hit)?)
                    } else {
                        None
                    }
                };
                match fast {
                    Some(res) => res,
                    None => {
                        let addrs = self
                            .resolve(route_target, true, false)
                            .await
                            .unwrap_or_default();
                        let policy = self.policy.read().unwrap();
                        let matched_rule_idx = policy.rules.iter().position(|rule| {
                            rule.matches_metadata(&query)
                                && (rule.ips.is_empty()
                                    || addrs.iter().any(|addr| rule.ips.matches(addr.ip())))
                        });
                        resolve_matched(&policy, matched_rule_idx)?
                    }
                }
            };
            if let Egress::Loopback(next_inbound) = egress.as_ref() {
                loopback_hops += 1;
                ensure!(loopback_hops <= 4, "loopback routing cycle detected");
                current_inbound = Cow::Owned(next_inbound.clone());
                continue;
            }
            break (tag, egress, action);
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
            // client from the applications on its own host.
            let open = self.allow.is_some() || self.local.contains(flow.inbound);
            addresses = direct.addresses(self, connect_target, open).await?;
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
        })
    }

    pub fn disable_torrent(&self) {
        let mut policy = self.policy.write().unwrap();
        let tag = crate::go_router::TORRENT_OUTBOUND;
        policy.rules.retain(|rule| {
            !matches!(&rule.tag, Destination::Outbound(name) if name == tag)
                || rule.webhook.is_none()
        });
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
        let mut r2 = Router::new(routing_ifnonmatch, outbounds, None, Some(dns_cfg)).unwrap();
        r2.local.insert("in".into());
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
}
