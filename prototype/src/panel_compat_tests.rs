//! Config shapes taken from production Remnawave profiles, with invented values.

use serde_json::{Value, json};

use crate::backend::Flow;
use crate::routing::Target;

const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

pub(crate) async fn load(profile: Value) -> anyhow::Result<crate::config::Config> {
    let path = std::env::temp_dir().join(format!("xrust-panel-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&path, serde_json::to_vec(&profile).unwrap()).unwrap();
    let config = crate::config::load(path.to_str().unwrap()).await;
    std::fs::remove_file(path).unwrap();
    config
}

fn vless_in(stream: Value) -> Value {
    json!({"tag": "in", "listen": "127.0.0.1", "port": 18443, "protocol": "vless",
           "settings": {"decryption": "none", "clients": []}, "streamSettings": stream})
}

fn direct() -> Value {
    json!({"tag": "DIRECT", "protocol": "freedom"})
}

async fn accepts(inbound: Value, outbound: Value) {
    let profile = json!({"inbounds": [inbound], "outbounds": [outbound]});
    if let Err(error) = load(profile).await {
        panic!("{error:#}");
    }
}

#[tokio::test]
async fn reality_inbound_may_carry_client_side_fields() {
    let reality = json!({"network": "raw", "security": "reality", "realitySettings": {
        "privateKey": KEY, "publicKey": KEY, "fingerprint": "chrome", "spiderX": "/",
        "serverNames": ["a.test"], "shortIds": ["01"], "dest": "a.test:443", "xver": 1}});
    accepts(vless_in(reality), direct()).await;
}

#[tokio::test]
async fn reality_require_mlkem_loads_on_inbound_and_outbound() {
    for flag in [false, true] {
        let inbound = vless_in(
            json!({"network": "raw", "security": "reality", "realitySettings": {
            "privateKey": KEY, "serverNames": ["a.test"], "shortIds": ["01"],
            "dest": "a.test:443", "requireMlkem": flag}}),
        );
        let outbound = json!({"tag": "EXIT", "protocol": "vless",
            "settings": {"vnext": [{"address": "a.test", "port": 443,
                "users": [{"id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "serverName": "a.test", "publicKey": KEY, "shortId": "01",
                "fingerprint": "chrome", "requireMlkem": flag}}});
        let cfg = load(json!({"inbounds": [inbound], "outbounds": [outbound]}))
            .await
            .unwrap();
        let crate::config::Transport::Reality { verifier, .. } = &cfg.inbounds[0].transport else {
            panic!("expected REALITY inbound");
        };
        assert_eq!(verifier.require_mlkem(), flag);
    }
}

#[tokio::test]
async fn reality_target_may_share_the_port_of_a_wildcard_listener() {
    let mut inbound = vless_in(
        json!({"network": "raw", "security": "reality", "realitySettings": {
        "privateKey": KEY, "serverNames": ["a.test"], "shortIds": ["01"], "target": "a.test:443"}}),
    );
    inbound["listen"] = "0.0.0.0".into();
    inbound["port"] = 443.into();
    accepts(inbound, direct()).await;
}

fn grpc_out(extra: Value) -> Value {
    let mut stream = json!({"network": "grpc", "security": "tls",
        "tlsSettings": {"allowInsecure": false, "alpn": ["h2"], "serverName": "a.test"}});
    stream
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    json!({"tag": "EXIT", "protocol": "vless", "streamSettings": stream, "settings": {"vnext": [
        {"address": "a.test", "port": 443,
         "users": [{"id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}]}]}})
}

fn socks_in() -> Value {
    json!({"tag": "local", "protocol": "socks", "listen": "127.0.0.1", "port": 1, "settings": {}})
}

#[tokio::test]
async fn grpc_outbound_service_name_is_optional() {
    accepts(socks_in(), grpc_out(json!({}))).await;
    accepts(
        socks_in(),
        grpc_out(json!({"grpcSettings": {"multiMode": true}})),
    )
    .await;
}

async fn routed(profile: Value, inbound: &str, id: u128, host: &str, peer: &str) -> String {
    let config = load(profile)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    let crate::backend::Backend::Native(router) = config.backend.as_ref() else {
        panic!("native router");
    };
    let flow = Flow {
        inbound,
        email: "",
        id: uuid::Uuid::from_u128(id),
        route: u16::from_be_bytes(
            uuid::Uuid::from_u128(id).as_bytes()[6..8]
                .try_into()
                .unwrap(),
        ),
        peer: peer.parse().unwrap(),
        listener: "127.0.0.1:2".parse().unwrap(),
    };
    let target = Target {
        host: crate::routing::Host::Ip(host.parse().unwrap()),
        port: 443,
    };
    router
        .route(
            &target,
            "tcp",
            flow,
            &Default::default(),
            &Default::default(),
        )
        .await
        .unwrap()
        .tag
}

fn exits(routing: Value) -> Value {
    let freedom = |tag: &str| json!({"tag": tag, "protocol": "freedom"});
    json!({"inbounds": [socks_in()], "routing": routing,
           "outbounds": [freedom("DIRECT"), freedom("EXIT_A"), freedom("EXIT_B")]})
}

// The 7th and 8th bytes of the UUID a client sends.
fn route_id(route: u16) -> u128 {
    0x11111111_1111_0000_1111_111111111111 | u128::from(route) << 64
}

#[tokio::test]
async fn vless_route_matches_bytes_of_the_sent_uuid() {
    let routing = json!({"rules": [{"type": "field", "vlessRoute": "1001", "outboundTag": "EXIT_A"},
                                   {"type": "field", "vlessRoute": "1002-1004", "outboundTag": "EXIT_B"}]});
    for (route, tag) in [(1001, "EXIT_A"), (1003, "EXIT_B"), (7, "DIRECT")] {
        let got = routed(
            exits(routing.clone()),
            "local",
            route_id(route),
            "8.8.8.8",
            "127.0.0.1:1",
        );
        assert_eq!(got.await, tag, "route {route}");
    }
}

#[tokio::test]
async fn source_rules_match_the_client_address() {
    let routing = json!({"rules": [{"type": "field", "source": ["203.0.113.7/32"], "outboundTag": "EXIT_A"}]});
    for (peer, tag) in [("203.0.113.7:5", "EXIT_A"), ("203.0.113.8:5", "DIRECT")] {
        let got = routed(exits(routing.clone()), "local", 0, "8.8.8.8", peer);
        assert_eq!(got.await, tag);
    }
}

#[tokio::test]
async fn round_robin_balancer_takes_selected_outbounds_in_turn() {
    let profile = exits(json!({
        "balancers": [{"tag": "ALL", "selector": ["EXIT_"], "strategy": {"type": "roundRobin"}}],
        "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "ALL"}]}));
    let config = load(profile).await.unwrap();
    let crate::backend::Backend::Native(router) = config.backend.as_ref() else {
        panic!("native router");
    };
    let mut tags = Vec::new();
    for _ in 0..4 {
        let flow = Flow {
            inbound: "local",
            email: "",
            id: uuid::Uuid::nil(),
            route: 0,
            peer: "127.0.0.1:1".parse().unwrap(),
            listener: "127.0.0.1:2".parse().unwrap(),
        };
        let target = Target::socket("8.8.8.8:443".parse().unwrap());
        let route = router
            .route(
                &target,
                "tcp",
                flow,
                &Default::default(),
                &Default::default(),
            )
            .await
            .unwrap();
        tags.push(route.tag);
    }
    assert_eq!(tags, ["EXIT_A", "EXIT_B", "EXIT_A", "EXIT_B"]);
}

#[tokio::test]
async fn least_ping_without_measurements_uses_the_fallback() {
    let mut profile = exits(json!({
        "balancers": [{"tag": "ALL", "selector": ["EXIT_"], "fallbackTag": "EXIT_B",
                       "strategy": {"type": "leastPing"}}],
        "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "ALL"}]}));
    profile["observatory"] = json!({"subjectSelector": ["EXIT_"], "probeInterval": "30s",
        "probeUrl": "https://www.gstatic.com/generate_204", "enableConcurrency": true});
    assert_eq!(
        routed(profile, "local", 0, "8.8.8.8", "127.0.0.1:1").await,
        "EXIT_B"
    );
}

#[tokio::test]
async fn least_load_with_burst_observatory_loads_and_uses_fallback() {
    let mut profile = exits(json!({
        "balancers": [{
            "tag": "ALL",
            "selector": "EXIT_",
            "fallbackTag": "EXIT_B",
            "strategy": {
                "type": "leastLoad",
                "settings": {
                    "expected": 2,
                    "maxRTT": "1s",
                    "baselines": ["1s"],
                    "tolerance": 0.01,
                    "costs": [{"regexp": false, "match": "EXIT_A", "value": 1.0}]
                }
            }
        }],
        "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "ALL"}]}));
    profile["burstObservatory"] = json!({
        "subjectSelector": ["EXIT_"],
        "pingConfig": {
            "destination": "https://connectivitycheck.gstatic.com/generate_204",
            "interval": "30s",
            "sampling": 5,
            "timeout": "5s"
        }
    });
    assert_eq!(
        routed(profile, "local", 0, "8.8.8.8", "127.0.0.1:1").await,
        "EXIT_B"
    );
}

#[tokio::test]
async fn shadowsocks_inbound_takes_one_account_or_a_client_list() {
    for settings in [
        json!({"method": "chacha20-ietf-poly1305", "password": "p", "network": "tcp,udp"}),
        json!({"method": "chacha20-ietf-poly1305", "clients": [], "network": "tcp,udp"}),
    ] {
        let inbound = json!({"tag": "ss", "port": 18444, "protocol": "shadowsocks",
                             "settings": settings});
        accepts(inbound, direct()).await;
    }
}

#[tokio::test]
async fn shadowsocks_outbound_may_name_its_networks() {
    let outbound = json!({"tag": "ss", "protocol": "shadowsocks", "settings": {"servers": [
        {"address": "192.0.2.1", "port": 1, "method": "chacha20-ietf-poly1305", "password": "p",
         "network": "tcp,udp", "uot": false, "level": 0}]}});
    accepts(socks_in(), outbound).await;
}

#[tokio::test]
async fn cleartext_vless_over_tcp_is_an_inbound() {
    accepts(
        vless_in(json!({"network": "raw", "security": "none"})),
        direct(),
    )
    .await;
}

#[tokio::test]
async fn routing_accepts_string_list_and_source_local_ports() {
    let routing = json!({
        "rules": [{
            "type": "field",
            "inboundTag": "local",
            "network": "tcp",
            "localIP": "127.0.0.1",
            "localPort": "2",
            "sourcePort": "100",
            "outboundTag": "EXIT_A"
        }]
    });
    assert_eq!(
        routed(
            exits(routing.clone()),
            "local",
            0,
            "8.8.8.8",
            "127.0.0.1:100"
        )
        .await,
        "EXIT_A"
    );
    assert_eq!(
        routed(exits(routing), "local", 0, "8.8.8.8", "127.0.0.1:101").await,
        "DIRECT"
    );
}
