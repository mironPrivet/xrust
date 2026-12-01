use crate::address::Strategy;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use tokio::net::lookup_host;

use crate::backend::Flow;
use crate::balancer::{Balancer, BalancerConfig, Observatory, ObservatoryConfig};
use crate::dns::{self, Resolver};
use crate::egress::Egress;
pub use crate::egress::Outbound;
use crate::geodata::Geodata;
use crate::sniff::{Detected, Sniffing};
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
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
    #[serde(default)]
    network: String,
    #[serde(default)]
    port: serde_json::Value,
    #[serde(default)]
    inbound_tag: Vec<String>,
    #[serde(default)]
    user: Vec<String>,
    #[serde(default)]
    protocol: Vec<String>,
    #[serde(default)]
    webhook: Option<WebhookConfig>,
    #[serde(default)]
    outbound_tag: String,
    #[serde(default)]
    balancer_tag: String,
    #[serde(default, alias = "sourceIP")]
    source: Vec<String>,
    #[serde(default)]
    vless_route: serde_json::Value,
}

#[derive(Default)]
pub(crate) struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    other: Vec<DomainRule>,
}

enum DomainRule {
    Keyword(String),
    Regex(Regex),
}

impl Domains {
    pub(crate) fn compile(items: Vec<String>, geodata: &mut Geodata) -> Result<Self> {
        let mut result = Self::default();
        for item in items {
            if let Some(group) = geodata.domains(&item)? {
                for domain in group {
                    result.add(&domain)?;
                }
            } else {
                result.add(&item)?;
            }
        }
        Ok(result)
    }

    fn add(&mut self, value: &str) -> Result<()> {
        match value.split_once(':') {
            Some(("full", text)) => {
                self.exact.insert(text.to_ascii_lowercase());
            }
            Some(("domain", text)) => {
                self.suffix.insert(text.to_ascii_lowercase());
            }
            Some(("keyword" | "plain", text)) => self
                .other
                .push(DomainRule::Keyword(text.to_ascii_lowercase())),
            Some(("regexp", text)) => self.other.push(DomainRule::Regex(Regex::new(text)?)),
            Some(_) => bail!("unsupported domain matcher"),
            None => self
                .other
                .push(DomainRule::Keyword(value.to_ascii_lowercase())),
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty() && self.other.is_empty()
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.exact.contains(name)
            || self.suffix.contains(name)
            || name
                .match_indices('.')
                .any(|(dot, _)| self.suffix.contains(&name[dot + 1..]))
            || self.other.iter().any(|rule| match rule {
                DomainRule::Keyword(pattern) => name.contains(pattern),
                DomainRule::Regex(pattern) => pattern.is_match(name),
            })
    }
}

struct IpGroup {
    v4: Vec<ipnet::Ipv4Net>,
    v6: Vec<ipnet::Ipv6Net>,
    inverse: bool,
}

impl IpGroup {
    fn new(networks: Vec<IpNet>, inverse: bool) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for network in IpNet::aggregate(&networks) {
            match network {
                IpNet::V4(net) => v4.push(net),
                IpNet::V6(net) => v6.push(net),
            }
        }
        v4.sort_unstable_by_key(|net| net.network());
        v6.sort_unstable_by_key(|net| net.network());
        Self { v4, v6, inverse }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let matched = match ip {
            IpAddr::V4(ip) => {
                let n = self.v4.partition_point(|net| net.network() <= ip);
                n > 0 && self.v4[n - 1].contains(&ip)
            }
            IpAddr::V6(ip) => {
                let n = self.v6.partition_point(|net| net.network() <= ip);
                n > 0 && self.v6[n - 1].contains(&ip)
            }
        };
        matched != self.inverse
    }
}

fn ip_groups(items: Vec<String>, geodata: &mut Geodata) -> Result<Vec<IpGroup>> {
    let mut groups = Vec::new();
    let mut standalone = Vec::new();
    for item in items {
        if let Some((networks, inverse)) = geodata.cidrs(&item)? {
            groups.push(IpGroup::new(networks, inverse));
        } else {
            standalone.push(
                item.parse::<IpNet>()
                    .or_else(|_| item.parse::<IpAddr>().map(IpNet::from))
                    .context("unsupported IP matcher")?,
            );
        }
    }
    if !standalone.is_empty() {
        groups.push(IpGroup::new(standalone, false));
    }
    Ok(groups)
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
    sources: Vec<IpGroup>,
    routes: Vec<(u16, u16)>,
    domains: Domains,
    ips: Vec<IpGroup>,
    ports: Vec<(u16, u16)>,
    networks: Vec<String>,
    inbounds: Vec<String>,
    users: Vec<String>,
    protocols: Vec<String>,
    webhook: Option<Webhook>,
    tag: Destination,
}

enum Destination {
    Outbound(String),
    Balancer(String),
}

impl Rule {
    fn compile(config: RuleConfig, geodata: &mut Geodata) -> Result<Self> {
        ensure!(
            matches!(config.kind.as_str(), "" | "field"),
            "unsupported routing rule type"
        );
        let domains = Domains::compile(config.domain, geodata)?;
        let ips = ip_groups(config.ip, geodata)?;
        let sources = ip_groups(config.source, geodata)?;
        let ports = port_ranges(config.port)?;
        let routes = port_ranges(config.vless_route)?;
        let networks: Vec<_> = config
            .network
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect();
        ensure!(
            networks.iter().all(|v| matches!(v.as_str(), "tcp" | "udp")),
            "invalid route network"
        );
        let _ = config.rule_tag;
        // As Xray, a balancer is used only when no outbound is named.
        let tag = match (config.outbound_tag, config.balancer_tag) {
            (outbound, _) if !outbound.is_empty() => Destination::Outbound(outbound),
            (_, balancer) if !balancer.is_empty() => Destination::Balancer(balancer),
            _ => bail!("routing rule names no outbound"),
        };
        Ok(Self {
            sources,
            routes,
            domains,
            ips,
            ports,
            networks,
            inbounds: config.inbound_tag,
            users: config.user,
            protocols: config.protocol,
            webhook: config.webhook.map(Webhook::compile).transpose()?,
            tag,
        })
    }

    fn matches(&self, query: &Query<'_>, ip: Option<IpAddr>) -> bool {
        let any = |groups: &[IpGroup], ip: Option<IpAddr>| {
            groups.is_empty() || ip.is_some_and(|ip| groups.iter().any(|group| group.matches(ip)))
        };
        (self.domains.is_empty()
            || matches!(&query.target.host, Host::Name(name) if self.domains.matches(name)))
            && any(&self.ips, ip)
            && any(&self.sources, query.source)
            && in_ranges(&self.ports, query.target.port)
            && in_ranges(&self.routes, query.route)
            && (self.networks.is_empty() || self.networks.iter().any(|v| v == query.network))
            && (self.inbounds.is_empty() || self.inbounds.iter().any(|v| v == query.inbound))
            && (self.users.is_empty() || self.users.iter().any(|v| v == query.user))
            && (self.protocols.is_empty()
                || self
                    .protocols
                    .iter()
                    .any(|value| query.protocol.starts_with(value)))
    }
}

/// What routing rules look at, besides the destination address.
struct Query<'a> {
    target: &'a Target,
    source: Option<IpAddr>,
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
    dns: Option<Resolver>,
    observatory: Option<Observatory>,
}

struct Policy {
    balancers: HashMap<String, Balancer>,
    rules: Vec<Rule>,
    outbounds: HashMap<String, Egress>,
}

pub struct Route {
    pub tag: String,
    pub target: Target,
    pub egress: Egress,
    pub addresses: Vec<SocketAddr>,
}

impl Router {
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
            let egress =
                Egress::compile(outbound).with_context(|| format!("configure outbound {tag}"))?;
            ensure!(
                handlers.insert(tag, egress).is_none(),
                "duplicate outbound tag"
            );
        }
        let mut geodata = Geodata::default();
        let dns = dns
            .map(|config| Resolver::compile(config, &mut geodata))
            .transpose()?;
        let rules = config
            .rules
            .into_iter()
            .filter(|rule| rule.outbound_tag != "REMNAWAVE_API")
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
            }),
            "rule references an unknown outbound or balancer"
        );
        let (resolve_before, resolve_on_miss) = match config.domain_strategy.as_str() {
            "" | "AsIs" => (false, false),
            "IPIfNonMatch" => (false, true),
            "IPOnDemand" => (true, false),
            _ => bail!("unsupported domain strategy"),
        };
        Ok(Self {
            local: HashSet::new(),
            observatory: None,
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
        })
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
        matches!(policy.outbounds.get(tag), Some(Egress::Direct(_)))
    }

    /// The outbound a matched rule names; the default one without a rule, or
    /// when a balancer has nothing to offer.
    fn destination<'a>(&'a self, policy: &'a Policy, rule: Option<&'a Rule>) -> &'a str {
        match rule.map(|rule| &rule.tag) {
            Some(Destination::Outbound(tag)) => tag,
            Some(Destination::Balancer(tag)) => policy.balancers[tag]
                .pick(self.observatory.as_ref())
                .unwrap_or(&self.default),
            None => &self.default,
        }
    }

    pub fn observe(&mut self, config: ObservatoryConfig) {
        let tags: Vec<String> = {
            let policy = self.policy.read().unwrap();
            policy.outbounds.keys().cloned().collect()
        };
        self.observatory = Some(Observatory::new(config, &tags));
    }

    pub fn observatory(&self) -> Option<&Observatory> {
        self.observatory.as_ref()
    }

    pub fn egress(&self, tag: &str) -> Option<Egress> {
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
        let sniffed = sniffing.routing_domain(detected).map(|name| Target {
            host: Host::Name(name.into()),
            port: target.port,
        });
        let route_target = sniffed.as_ref().unwrap_or(target);
        let connect_target = if sniffing.route_only {
            target
        } else {
            route_target
        };
        let ip = match connect_target.host {
            Host::Ip(ip) => Some(ip),
            Host::Name(_) => None,
        };
        let query = Query {
            target: route_target,
            source: Some(flow.peer.ip()),
            route: flow.route,
            network,
            inbound: flow.inbound,
            user: flow.email,
            protocol: detected.protocol,
        };
        let matches = |rule: &Rule, ip| rule.matches(&query, ip);
        let needs_dns = ip.is_none()
            && (self.resolve_before
                || self.resolve_on_miss && {
                    let policy = self.policy.read().unwrap();
                    !policy.rules.iter().any(|rule| matches(rule, None))
                });
        let ips = if needs_dns {
            self.resolve(connect_target, true, false)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let (tag, egress) = {
            let policy = self.policy.read().unwrap();
            let rule = policy.rules.iter().find(|rule| {
                matches(rule, ip) || ips.iter().any(|addr| matches(rule, Some(addr.ip())))
            });
            let tag = self.destination(&policy, rule);
            if let Some(webhook) = rule.and_then(|rule| rule.webhook.as_ref()) {
                webhook.fire(flow, detected.protocol, network, target, route_target, tag);
            }
            let egress = policy
                .outbounds
                .get(tag)
                .context("outbound unavailable")?
                .clone();
            (tag.to_owned(), egress)
        };
        ensure!(
            !matches!(egress, Egress::Block),
            "routing blocked the destination"
        );
        let mut addresses = Vec::new();
        if let Egress::Direct(direct) = &egress {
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
        policy
            .rules
            .retain(|rule| {
                !matches!(&rule.tag, Destination::Outbound(name) if name == tag)
                    || rule.webhook.is_none()
            });
        policy.outbounds.remove(tag);
    }
}
