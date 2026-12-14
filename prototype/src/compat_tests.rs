//! Compatibility coverage against upstream Xray-core (issue #22).
//!
//! `compat/fixtures/*.json` describe how the pinned upstream parser treats a
//! configuration value (omitted, null, 0, false, defaults, aliases, invalid
//! input): accept or reject, the error category and the effective value. The
//! Go test `abi_tests/compat_test.go` checks every fixture against upstream;
//! this module checks the same fixtures against xrust. A case where xrust
//! deliberately or knowingly differs names a `divergence` listed in
//! `compat/inventory.json` and states xrust's own outcome under `rust`, so a
//! change on either side fails one of the two tests.
//!
//! `compat/inventory.json` maps configuration areas to the upstream Go code,
//! the Rust modules and the tests that cover them; its consistency is checked
//! here too. Everything is in-memory: no listener, no network.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

macro_rules! fixtures {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../compat/fixtures/", $name)))),*]
    };
}

/// Every file in `compat/fixtures/`; `fixture_files_are_all_listed` keeps this
/// list complete.
const FIXTURES: &[(&str, &str)] = fixtures![
    "fakedns.json",
    "log.json",
    "policy.json",
    "profile.json",
    "reality.json",
    "routing.json",
    "sockopt.json",
    "xhttp.json",
];
const INVENTORY: &str = include_str!("../compat/inventory.json");
const GO_MOD: &str = include_str!("../abi_tests/go.mod");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureFile {
    area: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    port: u16,
    network: String,
    #[serde(default, rename = "inboundTag")]
    inbound_tag: String,
    #[serde(default)]
    protocol: Option<String>,
    outbound: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    expect: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    effective: Option<serde_json::Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    kind: String,
    input: Value,
    #[serde(default)]
    level: u32,
    expect: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    effective: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    requests: Vec<Request>,
    #[serde(default)]
    divergence: Option<String>,
    #[serde(default)]
    rust: Option<Outcome>,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    reference: Reference,
    statuses: Vec<String>,
    areas: Vec<Area>,
    divergences: Vec<Divergence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    module: String,
    release: String,
    commit: String,
    pinned_in: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Area {
    id: String,
    status: String,
    #[serde(default)]
    reason: Option<String>,
    upstream: Vec<String>,
    rust: Vec<String>,
    #[serde(default)]
    rust_tests: Vec<String>,
    #[serde(default)]
    go_tests: Vec<String>,
    #[serde(default)]
    fixtures: Vec<String>,
    #[serde(default)]
    local: Vec<String>,
    #[serde(default)]
    gaps: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Divergence {
    id: String,
    area: String,
    kind: String,
    upstream: String,
    xrust: String,
    reason: String,
}

fn fixtures() -> Vec<(String, FixtureFile)> {
    FIXTURES
        .iter()
        .map(|(name, text)| {
            let file: FixtureFile =
                serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            (name.to_string(), file)
        })
        .collect()
}

fn inventory() -> Inventory {
    serde_json::from_str(INVENTORY).expect("compat/inventory.json")
}

/// The fixture categories: "type" when the JSON does not have the shape the
/// decoder wants (syntax, a wrong JSON type, an integer out of range), "value"
/// for anything a decoder accepted and a later check refused. Missing required
/// fields are "value": Go has no such decode error, its Build checks them.
fn category(error: &anyhow::Error) -> &'static str {
    for cause in error.chain() {
        if let Some(error) = cause.downcast_ref::<serde_json::Error>() {
            use serde_json::error::Category;
            match error.classify() {
                Category::Syntax | Category::Eof => return "type",
                Category::Data => {
                    let text = error.to_string();
                    if [
                        "invalid type",
                        "invalid value",
                        "invalid length",
                        "data did not match any variant",
                    ]
                    .iter()
                    .any(|prefix| text.starts_with(prefix))
                    {
                        return "type";
                    }
                }
                Category::Io => {}
            }
        }
    }
    "value"
}

struct Effective {
    values: serde_json::Map<String, Value>,
    routes: Vec<String>,
}

impl Effective {
    fn values(values: Value) -> Self {
        let Value::Object(values) = values else {
            unreachable!()
        };
        Self {
            values,
            routes: Vec::new(),
        }
    }
}

fn range(r: crate::xhttp_config::Range) -> Value {
    json!({"from": r.from, "to": r.to})
}

fn run_policy(case: &Case) -> Result<Effective> {
    let parsed: Option<crate::config::PolicyConfig> = serde_json::from_value(case.input.clone())?;
    let compiled = crate::config::compile_policy(parsed.as_ref())?;
    let runtime = crate::state::RuntimePolicy::default();
    runtime.apply_with_system(compiled.default_level, compiled.levels, compiled.system);
    let level = runtime.level(case.level);
    let system = runtime.system();
    Ok(Effective::values(json!({
        "handshake": level.handshake_secs,
        "connIdle": level.conn_idle_secs,
        "uplinkOnly": level.uplink_only_secs,
        "downlinkOnly": level.downlink_only_secs,
        "bufferSize": level.buffer_size,
        "statsUserUplink": level.stats_user_uplink,
        "statsUserDownlink": level.stats_user_downlink,
        "statsUserOnline": level.stats_user_online,
        "statsInboundUplink": system.stats_inbound_uplink,
        "statsInboundDownlink": system.stats_inbound_downlink,
        "statsOutboundUplink": system.stats_outbound_uplink,
        "statsOutboundDownlink": system.stats_outbound_downlink,
    })))
}

fn run_sockopt(case: &Case) -> Result<Effective> {
    let s: crate::config::SocketOptions = serde_json::from_value(case.input.clone())?;
    let he = s.happy_eyeballs;
    Ok(Effective::values(json!({
        "mark": s.mark,
        "tcpFastOpen": s.tcp_fast_open,
        "tproxy": s.tproxy.as_str(),
        "domainStrategy": s.domain_strategy.as_str(),
        "addressPortStrategy": s.address_port_strategy.as_str(),
        "tcpCongestion": s.tcp_congestion(),
        "tcpKeepAliveIdle": s.tcp_keep_alive_idle,
        "tcpKeepAliveInterval": s.tcp_keep_alive_interval,
        "acceptProxyProtocol": s.accept_proxy_protocol,
        "happyEyeballs": {
            "prioritizeIPv6": he.prioritize_ipv6,
            "tryDelayMs": he.try_delay_ms,
            "interleave": he.interleave,
            "maxConcurrentTry": he.max_concurrent_try,
        },
    })))
}

fn run_reality(case: &Case) -> Result<Effective> {
    let value = crate::config::validate_reality_settings_json(&case.input.to_string())?;
    Ok(Effective::values(value))
}

fn run_xhttp(case: &Case) -> Result<Effective> {
    use crate::xhttp_config::Place;
    let c = crate::xhttp_config::Config::parse(case.input.clone())?;
    let place = |p: Place| match p {
        Place::Path => "path",
        Place::Query => "query",
        Place::Header => "header",
        Place::Cookie => "cookie",
        Place::QueryInHeader => "queryInHeader",
        Place::Body => "body",
        Place::Auto => "auto",
    };
    Ok(Effective::values(json!({
        "mode": c.mode,
        "host": c.host,
        "path": c.path,
        "query": c.query,
        "xPaddingBytes": range(c.padding),
        "xPaddingObfsMode": c.padding_obfs,
        "xPaddingKey": c.padding_key,
        "xPaddingHeader": c.padding_header,
        "xPaddingPlacement": place(c.padding_place),
        "xPaddingMethod": if c.tokenish { "tokenish" } else { "repeat-x" },
        "uplinkHTTPMethod": c.uplink_method,
        "sessionIDPlacement": place(c.session_place),
        "sessionIDKey": c.session_key,
        "seqPlacement": place(c.seq_place),
        "seqKey": c.seq_key,
        "uplinkDataPlacement": place(c.data_place),
        "uplinkDataKey": c.data_key,
        "noGRPCHeader": !c.grpc_header,
        "noSSEHeader": c.no_sse_header,
        "scMaxEachPostBytes": range(c.post_size),
        "scMinPostsIntervalMs": range(c.post_interval),
        "scMaxBufferedPosts": c.max_buffered,
        "scStreamUpServerSecs": range(c.stream_up_secs),
        "serverMaxHeaderBytes": c.max_header,
        "xmux": {
            "maxConcurrency": range(c.xmux.max_concurrency),
            "maxConnections": range(c.xmux.max_connections),
            "cMaxReuseTimes": range(c.xmux.c_max_reuse_times),
            "hMaxRequestTimes": range(c.xmux.h_max_request_times),
            "hMaxReusableSecs": range(c.xmux.h_max_reusable_secs),
            "hKeepAlivePeriod": c.xmux.h_keep_alive_period,
        },
    })))
}

fn run_log(case: &Case) -> Result<Effective> {
    let config: Option<crate::log::LogConfig> = serde_json::from_value(case.input.clone())?;
    let (access, error, level) = crate::log::describe(&config.unwrap_or_default())?;
    Ok(Effective::values(
        json!({"access": access, "error": error, "level": level}),
    ))
}

fn run_fakedns(case: &Case) -> Result<Effective> {
    let config: crate::fakedns::FakeDnsConfig = serde_json::from_value(case.input.clone())?;
    let pools = config.into_pools();
    let count = pools.len();
    crate::fakedns::FakeDns::compile(pools)?;
    Ok(Effective::values(json!({"pools": count})))
}

/// What the core checks before it runs a profile, without binding anything:
/// the reload parser (inbounds, policy, version, env, retired protocols), the
/// log settings and the router with its outbounds, DNS and FakeDNS.
fn compile_profile(input: &Value) -> Result<crate::routing::Router> {
    let mut parts = crate::config::parse_reload_parts(input.clone())?;
    if let Some(log) = &parts.log {
        crate::log::describe(log)?;
    }
    let mut router = crate::routing::Router::new_with_reverse(
        std::mem::take(&mut parts.routing),
        std::mem::take(&mut parts.outbounds),
        None,
        parts.dns.take(),
        std::mem::take(&mut parts.reverse_portals),
    )?;
    if let Some(fakedns) = parts.fakedns.take() {
        router.set_fakedns(std::sync::Arc::new(crate::fakedns::FakeDns::compile(
            fakedns.into_pools(),
        )?));
    }
    Ok(router)
}

fn run_profile(case: &Case) -> Result<Effective> {
    compile_profile(&case.input)?;
    Ok(Effective::values(json!({})))
}

fn run_routing(case: &Case) -> Result<Effective> {
    let router = compile_profile(&case.input)?;
    let mut routes = Vec::new();
    for request in &case.requests {
        let ip = request
            .ip
            .as_deref()
            .map(|ip| ip.parse().expect("fixture IP"));
        let (tag, _) = router.eval_route_sync(
            request.domain.as_deref(),
            ip,
            request.port,
            &request.network,
            &request.inbound_tag,
            request.protocol.as_deref(),
        );
        routes.push(tag);
    }
    Ok(Effective {
        values: serde_json::Map::new(),
        routes,
    })
}

fn run(case: &Case) -> Result<Effective> {
    match case.kind.as_str() {
        "policy" => run_policy(case),
        "sockopt" => run_sockopt(case),
        "reality" => run_reality(case),
        "xhttp" => run_xhttp(case),
        "log" => run_log(case),
        "fakedns" => run_fakedns(case),
        "routing" => run_routing(case),
        "profile" => run_profile(case),
        other => panic!("{}: unknown kind {other:?}", case.id),
    }
}

/// Runs one case and returns a description of every mismatch.
fn check(case: &Case) -> Vec<String> {
    let mut problems = Vec::new();
    // Where xrust is known to differ, its own outcome is what is checked.
    let want = case.rust.clone().unwrap_or(Outcome {
        expect: case.expect.clone(),
        category: case.category.clone(),
        effective: case.effective.clone(),
    });
    let check_routes = case.rust.is_none() || want.expect == case.expect;
    match (run(case), want.expect.as_str()) {
        (Err(error), "reject") => {
            let got = category(&error);
            if Some(got) != want.category.as_deref() {
                problems.push(format!(
                    "rejected with category {got:?}, want {:?}: {error:#}",
                    want.category
                ));
            }
        }
        (Err(error), _) => problems.push(format!("rejected, want accept: {error:#}")),
        (Ok(_), "reject") => problems.push(format!("accepted, want reject ({:?})", want.category)),
        (Ok(effective), _) => {
            for (key, value) in want.effective.iter().flatten() {
                match effective.values.get(key) {
                    None => problems.push(format!("effective {key:?} is not reported")),
                    Some(got) if got != value => {
                        problems.push(format!("effective {key:?}: got {got}, want {value}"))
                    }
                    _ => {}
                }
            }
            if check_routes {
                if effective.routes.len() != case.requests.len() {
                    problems.push(format!(
                        "routed {} of {} requests",
                        effective.routes.len(),
                        case.requests.len()
                    ));
                }
                for (got, request) in effective.routes.iter().zip(&case.requests) {
                    if *got != request.outbound {
                        problems.push(format!(
                            "{:?}/{:?}:{} picked {got:?}, want {:?}",
                            request.domain, request.ip, request.port, request.outbound
                        ));
                    }
                }
            }
        }
    }
    problems
}

#[test]
fn fixtures_match_upstream_behaviour() {
    let divergences: HashSet<String> = inventory().divergences.into_iter().map(|d| d.id).collect();
    let mut ids = HashSet::new();
    let mut failures = Vec::new();
    let mut total = 0;
    for (name, file) in fixtures() {
        assert!(!file.area.is_empty(), "{name}: empty area");
        for case in &file.cases {
            total += 1;
            assert!(
                ids.insert(case.id.clone()),
                "duplicate fixture id {}",
                case.id
            );
            assert!(
                matches!(case.expect.as_str(), "accept" | "reject"),
                "{}: bad expect",
                case.id
            );
            assert_eq!(
                case.expect == "reject",
                case.category.is_some(),
                "{}: a category is given exactly for rejects",
                case.id
            );
            assert_eq!(
                case.divergence.is_some(),
                case.rust.is_some(),
                "{}: a divergence names xrust's own outcome and vice versa",
                case.id
            );
            if let Some(divergence) = &case.divergence {
                assert!(
                    divergences.contains(divergence),
                    "{}: divergence {divergence:?} is not in compat/inventory.json",
                    case.id
                );
            }
            for problem in check(case) {
                failures.push(format!("{name} {}: {problem}", case.id));
            }
        }
    }
    assert!(
        total >= 30,
        "expected at least 30 fixture cases, got {total}"
    );
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `.rs` under `src/` and `.go` under `abi_tests/`, read once.
fn sources() -> HashMap<PathBuf, String> {
    fn walk(dir: &Path, ext: &str, out: &mut HashMap<PathBuf, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, ext, out);
            } else if path.extension().is_some_and(|e| e == ext) {
                let text = std::fs::read_to_string(&path).unwrap();
                out.insert(path, text);
            }
        }
    }
    let mut out = HashMap::new();
    walk(&manifest_dir().join("src"), "rs", &mut out);
    walk(&manifest_dir().join("abi_tests"), "go", &mut out);
    out
}

#[test]
fn fixture_files_are_all_listed() {
    let dir = manifest_dir().join("compat/fixtures");
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".json"))
        .collect();
    on_disk.sort();
    let listed: Vec<String> = FIXTURES.iter().map(|(name, _)| name.to_string()).collect();
    assert_eq!(on_disk, listed, "add new fixture files to FIXTURES");
}

#[test]
fn inventory_is_consistent() {
    let inv = inventory();

    // The reference is pinned in abi_tests/go.mod; the inventory must name it.
    assert_eq!(inv.reference.pinned_in, "prototype/abi_tests/go.mod");
    let required = GO_MOD
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&format!("require {} ", inv.reference.module)))
        .expect("go.mod requires the upstream module directly");
    let pseudo = required.rsplit(' ').next().unwrap();
    assert!(
        pseudo.ends_with(&inv.reference.commit[..12]),
        "go.mod pins {pseudo}, inventory names commit {}",
        inv.reference.commit
    );
    assert_eq!(inv.reference.commit.len(), 40, "full commit hash");
    assert_eq!(inv.reference.release.split('.').count(), 3);

    let statuses: HashSet<&str> = inv.statuses.iter().map(String::as_str).collect();
    let fixture_ids: HashSet<String> = fixtures()
        .into_iter()
        .flat_map(|(_, f)| f.cases.into_iter().map(|c| c.id))
        .collect();
    let sources = sources();
    let defined = |marker: String| sources.values().any(|text| text.contains(&marker));
    let mut area_ids = HashSet::new();
    let mut problems = Vec::new();
    for area in &inv.areas {
        let id = &area.id;
        if !area_ids.insert(id.as_str()) {
            problems.push(format!("{id}: duplicate area"));
        }
        if !statuses.contains(area.status.as_str()) {
            problems.push(format!("{id}: unknown status {:?}", area.status));
        }
        if area.status != "supported" && area.reason.as_deref().is_none_or(str::is_empty) {
            problems.push(format!("{id}: status {:?} needs a reason", area.status));
        }
        if area.upstream.is_empty() {
            problems.push(format!("{id}: no upstream paths"));
        }
        for path in &area.upstream {
            if path.starts_with('/') || path.contains("..") {
                problems.push(format!(
                    "{id}: upstream path {path:?} must be module-relative"
                ));
            }
        }
        if area.status != "unsupported" && area.rust.is_empty() {
            problems.push(format!("{id}: no Rust modules"));
        }
        for module in &area.rust {
            if !manifest_dir().join(module).exists() {
                problems.push(format!("{id}: Rust module {module} does not exist"));
            }
        }
        for test in &area.rust_tests {
            if !defined(format!("fn {test}(")) {
                problems.push(format!("{id}: Rust test {test} not found under src/"));
            }
        }
        for test in &area.go_tests {
            if !defined(format!("func {test}(")) {
                problems.push(format!("{id}: Go test {test} not found under abi_tests/"));
            }
        }
        for fixture in &area.fixtures {
            if !fixture_ids.contains(fixture) {
                problems.push(format!("{id}: fixture {fixture} does not exist"));
            }
        }
        for script in &area.local {
            if !manifest_dir().join(script).exists() {
                problems.push(format!("{id}: local check {script} does not exist"));
            }
        }
        if area.status != "supported" && area.status != "unsupported" && area.gaps.is_empty() {
            problems.push(format!("{id}: status {:?} lists no gaps", area.status));
        }
    }
    for required in [
        "routing",
        "dns",
        "fakedns",
        "vless-vision",
        "reality",
        "xhttp",
        "grpc",
        "ws",
        "httpupgrade",
        "shadowsocks",
        "ss2022",
        "hysteria2",
        "wireguard",
        "tun",
        "mux-xudp",
        "finalmask",
        "sockopt",
        "policy-stats-api",
        "log",
        "reverse",
        "observatory-balancer",
    ] {
        if !area_ids.contains(required) {
            problems.push(format!("area {required} is missing"));
        }
    }
    let mut divergence_ids = HashSet::new();
    let used: HashSet<String> = fixtures()
        .into_iter()
        .flat_map(|(_, f)| f.cases.into_iter().filter_map(|c| c.divergence))
        .collect();
    for d in &inv.divergences {
        if !divergence_ids.insert(d.id.as_str()) {
            problems.push(format!("divergence {}: duplicate", d.id));
        }
        if !area_ids.contains(d.area.as_str()) {
            problems.push(format!("divergence {}: unknown area {}", d.id, d.area));
        }
        if !matches!(d.kind.as_str(), "intentional" | "known") {
            problems.push(format!(
                "divergence {}: kind must be intentional or known",
                d.id
            ));
        }
        if d.upstream.is_empty() || d.xrust.is_empty() || d.reason.is_empty() {
            problems.push(format!(
                "divergence {}: upstream, xrust and reason are required",
                d.id
            ));
        }
    }
    for id in &used {
        if !divergence_ids.contains(id.as_str()) {
            problems.push(format!("fixture divergence {id} is not in the inventory"));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
