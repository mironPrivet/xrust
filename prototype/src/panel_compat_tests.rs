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
async fn unix_vless_may_keep_port_zero() {
    let mut inbound = vless_in(json!({"network": "ws", "security": "none",
        "wsSettings": {"path": "/x"}}));
    inbound["listen"] = json!("/tmp/xrust-unix-port-zero.sock");
    inbound["port"] = json!(0);
    let config = load(json!({"inbounds": [inbound]})).await.unwrap();
    assert!(config.inbounds[0].unix.is_some());
}

#[tokio::test]
async fn reality_fallback_cannot_point_to_any_listener_port() {
    let mut inbound = vless_in(json!({"network": "raw", "security": "reality",
        "realitySettings": {"privateKey": KEY, "serverNames": ["a.test"],
            "shortIds": ["01"], "dest": "127.0.0.1:18443"}}));
    inbound["port"] = json!("18442,18443");
    let error = load(json!({"inbounds": [inbound]})).await.err().unwrap();
    assert!(
        format!("{error:#}").contains("points to its own listener"),
        "{error:#}"
    );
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

fn proxy_out(protocol: &str, stream: Value) -> Value {
    json!({"tag": "proxy", "protocol": protocol,
           "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]},
           "streamSettings": stream})
}

#[tokio::test]
async fn socks_and_http_outbounds_accept_sockopt() {
    for protocol in ["socks", "http"] {
        accepts(
            socks_in(),
            proxy_out(protocol, json!({"sockopt": {"tcpKeepAliveIdle": 100}})),
        )
        .await;
    }
}

#[tokio::test]
async fn inbound_sockopt_accepts_lowercase_tcp_congestion() {
    let cfg = load(json!({
        "inbounds": [vless_in(json!({"network": "raw", "security": "none",
            "sockopt": {"tcpcongestion": "bbr"}}))],
        "outbounds": [direct()]
    }))
    .await
    .unwrap();
    assert_eq!(cfg.inbounds[0].socket_options.tcp_congestion(), "bbr");
}

#[tokio::test]
async fn both_tcp_congestion_spellings_load() {
    let cfg = load(json!({
        "inbounds": [vless_in(json!({"network": "raw", "security": "none",
            "sockopt": {"tcpCongestion": "bbr", "tcpcongestion": "cubic"}}))],
        "outbounds": [direct()]
    }))
    .await
    .unwrap();
    assert_eq!(cfg.inbounds[0].socket_options.tcp_congestion(), "cubic");
}

#[tokio::test]
async fn empty_server_name_falls_back_to_the_server_address() {
    for name in ["", "   "] {
        accepts(
            socks_in(),
            grpc_out(json!({"tlsSettings": {"serverName": name, "alpn": ["h2"]}})),
        )
        .await;
    }
}

#[tokio::test]
async fn unknown_xhttp_settings_are_ignored() {
    accepts(
        vless_in(json!({"network": "xhttp", "security": "none",
            "xhttpSettings": {"path": "/x", "futureOption": 1}})),
        direct(),
    )
    .await;
}

#[tokio::test]
async fn unknown_dns_server_fields_are_ignored() {
    load(json!({"inbounds": [socks_in()], "outbounds": [direct()],
        "dns": {"servers": [{"address": "8.8.8.8", "future": 1}]}}))
    .await
    .unwrap();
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
async fn shadowsocks_inbound_accepts_users_and_clients_wins() {
    accepts(
        json!({"tag": "ss", "port": 18444, "protocol": "shadowsocks",
            "settings": {"method": "chacha20-ietf-poly1305",
                "users": [{"method": "chacha20-ietf-poly1305", "password": "p", "email": "legacy"}],
                "network": "tcp"}}),
        direct(),
    )
    .await;
    let cfg = load(json!({
        "inbounds": [{"tag": "ss", "port": 18444, "protocol": "shadowsocks",
            "settings": {"method": "chacha20-ietf-poly1305",
                "clients": [{"method": "chacha20-ietf-poly1305", "password": "p", "email": "new"}],
                "users": [{"method": "chacha20-ietf-poly1305", "password": "q", "email": "old"}],
                "network": "tcp"}}],
        "outbounds": [direct()]
    }))
    .await
    .unwrap();
    let users = cfg.shadowsocks[0].users.read().unwrap();
    assert_eq!(users.len(), 1);
    assert!(users.values().any(|user| user.user.email == "new"));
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

// Remnanode hands the core Xray's own profiles, where most inbound fields are optional.

#[tokio::test]
async fn an_empty_profile_loads_and_idles_as_in_xray() {
    for profile in [
        json!({}),
        json!({"log": {"loglevel": "warning"}}),
        json!({"inbounds": [], "outbounds": []}),
        json!({"outbounds": [direct()]}),
    ] {
        let config = load(profile.clone())
            .await
            .unwrap_or_else(|error| panic!("{profile}: {error:#}"));
        assert!(config.inbounds.is_empty() && config.dokodemo.is_empty());
    }
}

#[test]
fn the_reload_path_takes_the_same_profiles() {
    // `{}` and a profile without outbounds, as Remnanode may send them.
    for profile in [json!({}), json!({"inbounds": []}), json!({"log": {}})] {
        let parts = crate::config::parse_reload_parts(profile.clone())
            .unwrap_or_else(|error| panic!("{profile}: {error:#}"));
        assert!(parts.inbounds.is_empty() && parts.hysteria.is_empty());
    }
    // No `listen` and a Hysteria setting this core's own schema never had.
    let hysteria = hysteria_in(json!({"version": 2, "ignoreClientBandwidth": true}));
    assert!(hysteria.get("listen").is_none());
    let mut dokodemo = json!({"tag": "dk", "port": 18445, "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}});
    let parts =
        crate::config::parse_reload_parts(json!({"inbounds": [hysteria, dokodemo.clone()]}))
            .unwrap_or_else(|error| panic!("{error:#}"));
    assert_eq!(parts.hysteria.len(), 1);
    assert!(parts.hysteria[0].ignore_client_bandwidth());
    assert_eq!(parts.dokodemo.len(), 1);
    dokodemo["listen"] = json!("localhost");
    let parts = crate::config::parse_reload_parts(json!({"inbounds": [dokodemo]})).unwrap();
    assert!(parts.dokodemo[0].addresses[0].ip().is_loopback());
}

#[tokio::test]
async fn the_legacy_test_fixture_still_takes_its_own_path() {
    let error = load(json!({"listen": "127.0.0.1:1", "targets": ["127.0.0.1:2"]}))
        .await
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("legacy test fixture"),
        "{error:#}"
    );
}

#[tokio::test]
async fn inbounds_without_listen_bind_every_address() {
    let reality = json!({"network": "raw", "security": "reality", "realitySettings": {
        "privateKey": KEY, "serverNames": ["a.test"], "shortIds": ["01"],
        "dest": "a.test:443"}});
    let mut vless = vless_in(reality);
    vless.as_object_mut().unwrap().remove("listen");
    let ss = json!({"tag": "ss", "port": 18444, "protocol": "shadowsocks",
        "settings": {"method": "chacha20-ietf-poly1305", "password": "pw", "network": "tcp,udp"}});
    let dokodemo = json!({"tag": "dk", "port": 18445, "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}});
    let config = load(json!({
        "inbounds": [vless, ss, dokodemo],
        "outbounds": [direct()]
    }))
    .await
    .unwrap_or_else(|error| panic!("{error:#}"));
    let any = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    assert_eq!(config.inbounds[0].addresses[0].ip(), any);
    assert_eq!(config.shadowsocks[0].addresses[0].ip(), any);
    assert_eq!(config.dokodemo[0].addresses[0].ip(), any);
    // Empty and `localhost` as Xray reads them.
    let mut empty = json!({"tag": "e", "port": 18447, "protocol": "dokodemo-door",
        "listen": "", "settings": {"address": "127.0.0.1", "port": 80}});
    let config = load(json!({"inbounds": [empty.clone()], "outbounds": [direct()]}))
        .await
        .unwrap();
    assert_eq!(config.dokodemo[0].addresses[0].ip(), any);
    empty["listen"] = json!("localhost");
    let config = load(json!({"inbounds": [empty], "outbounds": [direct()]}))
        .await
        .unwrap();
    assert!(config.dokodemo[0].addresses[0].ip().is_loopback());
}

#[tokio::test]
async fn a_profile_without_outbounds_loads_and_drops_traffic() {
    let config = load(json!({"inbounds": [socks_in()]})).await.unwrap();
    assert_eq!(config.local.len(), 1);
}

fn hysteria_in(settings: Value) -> Value {
    let key = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
    let pem = |text: String| text.lines().map(str::to_owned).collect::<Vec<_>>();
    // No `listen`, as the panel writes it.
    json!({"tag": "hy2", "port": 18443, "protocol": "hysteria",
        "settings": {"version": 2, "clients": [{"auth": "pw", "email": "a@b"}]},
        "streamSettings": {"network": "hysteria", "security": "tls",
            "tlsSettings": {"certificates": [{"certificate": pem(key.cert.pem()),
                "key": pem(key.signing_key.serialize_pem()), "usage": "encipherment"}]},
            "hysteriaSettings": settings}})
}

#[tokio::test]
async fn hysteria_inbound_takes_the_panel_shape() {
    let settings = json!({"version": 2, "auth": "", "udpIdleTimeout": 60,
        "ignoreClientBandwidth": true, "masquerade": {"type": "string", "content": "ok"}});
    let config = load(json!({"inbounds": [hysteria_in(settings)], "outbounds": [direct()]}))
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert_eq!(config.hysteria.len(), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn config_fetch_waits_for_remnanodes_socket_and_names_it_on_failure() {
    use std::os::linux::net::SocketAddrExt;

    let name = format!("rwint-test-{}", uuid::Uuid::new_v4().simple());
    // Nobody listens: the error says which socket and why, as Xray's does.
    let error = crate::config::load_many(&[format!("@{name}-absent:/internal/get-config?token=t")])
        .await
        .err()
        .unwrap();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("@{name}-absent")) && text.contains("os error"),
        "{text}"
    );

    // The server comes up a moment after the core was started.
    let late = name.clone();
    let server = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let address = std::os::unix::net::SocketAddr::from_abstract_name(late.as_bytes()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind_addr(&address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut request = vec![0; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        let body = r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let config = crate::config::load_many(&[format!("@{name}:/internal/get-config?token=t")])
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert!(config.inbounds.is_empty());
    server.await.unwrap();
}

#[tokio::test]
async fn an_outbound_may_have_no_tag() {
    let profile = json!({"inbounds": [socks_in()], "outbounds": [{"protocol": "freedom"}]});
    load(profile)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

const UUID_A: &str = "00000000-0000-0000-0000-00000000000a";
const UUID_B: &str = "00000000-0000-0000-0000-00000000000b";

fn reality_stream(extra: Value) -> Value {
    let mut stream = json!({"network": "raw", "security": "reality", "realitySettings": {
        "privateKey": KEY, "serverNames": ["a.test"], "shortIds": ["01"], "dest": "a.test:443"}});
    for (key, value) in extra.as_object().into_iter().flatten() {
        stream[key] = value.clone();
    }
    stream
}

async fn rejects(inbound: Value) {
    let profile = json!({"inbounds": [inbound], "outbounds": [direct()]});
    assert!(load(profile).await.is_err());
}

#[tokio::test]
async fn vless_settings_take_users_testseed_and_unknown_fields() {
    let mut inbound = vless_in(reality_stream(json!({
        "address": "1.2.3.4", "port": 1, "kcpSettings": {"mtu": 1350},
        "hysteriaSettings": {"auth": "x"}, "masqueSettings": {}, "xdriveSettings": {},
        "unknownBlock": {"a": 1}})));
    inbound["settings"] = json!({
        "decryption": "none", "testseed": [900, 500, 900, 256], "futureField": true,
        "users": [{"id": UUID_A, "email": "a@x", "testseed": [1, 2, 3, 4], "reverse": {"tag": "r"},
                   "unknownClientField": 1}]});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert_eq!(config.inbounds[0].users.read().unwrap().len(), 1);
}

#[tokio::test]
async fn vless_clients_win_over_users_and_may_be_absent() {
    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"] = json!({"decryption": "none",
        "clients": [{"id": UUID_A}], "users": [{"id": UUID_B}, {"id": UUID_A}]});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap();
    assert_eq!(config.inbounds[0].users.read().unwrap().len(), 1);

    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"] = json!({"decryption": "none"});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap();
    assert!(config.inbounds[0].users.read().unwrap().is_empty());
}

#[tokio::test]
async fn vless_client_encryption_and_duplicate_email_stay_strict() {
    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"]["clients"] = json!([{"id": UUID_A, "encryption": "none"}]);
    rejects(inbound).await;

    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"]["clients"] =
        json!([{"id": UUID_A, "email": "A@x"}, {"id": UUID_B, "email": "a@X"}]);
    rejects(inbound).await;

    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"]["clients"] = json!([{"id": UUID_A}, {"id": UUID_B}]);
    accepts(inbound, direct()).await;
}

#[tokio::test]
async fn inbound_without_stream_settings_is_raw_tcp_and_port_may_be_a_string() {
    let inbound = json!({"tag": "in", "listen": "127.0.0.1", "port": "18444", "protocol": "VLESS",
        "settings": {"decryption": "none", "clients": [{"id": UUID_A}]}});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert!(matches!(
        config.inbounds[0].transport,
        crate::config::Transport::Raw
    ));
    assert_eq!(config.inbounds[0].addresses[0].port(), 18444);

    let inbound = json!({"tag": "in", "listen": "127.0.0.1", "port": "1000-1001",
        "protocol": "vless", "settings": {"decryption": "none"}});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert_eq!(config.inbounds[0].addresses.len(), 2);

    let inbound = json!({"tag": "in", "listen": "127.0.0.1", "port": "1-1025",
        "protocol": "vless", "settings": {"decryption": "none"}});
    rejects(inbound).await;
}

#[tokio::test]
async fn network_and_security_names_are_case_insensitive_and_method_replaces_network() {
    let mut stream = reality_stream(json!({}));
    stream["network"] = json!("RAW");
    stream["security"] = json!("Reality");
    accepts(vless_in(stream), direct()).await;

    let mut stream = reality_stream(json!({}));
    stream["network"] = json!("ws");
    stream["method"] = json!("tcp");
    accepts(vless_in(stream), direct()).await;
}

#[tokio::test]
async fn settings_of_other_networks_are_ignored() {
    let stream = reality_stream(json!({
        "tcpSettings": {"header": {"type": "none"}}, "wsSettings": {"path": "/x"},
        "grpcSettings": {"serviceName": "s"}, "httpupgradeSettings": {"path": "/h"},
        "xhttpSettings": {"path": "/x"}}));
    let mut stream = stream;
    stream["network"] = json!("xhttp");
    accepts(vless_in(stream), direct()).await;

    // tls/reality blocks left over without the matching security
    let stream = json!({"network": "raw", "security": "none", "tlsSettings": {},
        "realitySettings": {"privateKey": KEY}});
    accepts(vless_in(stream), direct()).await;
}

#[tokio::test]
async fn reality_inbound_takes_every_client_field_xray_knows() {
    let stream = json!({"network": "raw", "security": "reality", "realitySettings": {
        "privateKey": KEY, "serverNames": ["a.test"], "shortIds": ["01"], "dest": "a_b.test:443",
        "type": "tcp", "masterKeyLog": "", "serverName": "a.test", "password": KEY,
        "shortId": "01", "mldsa65Verify": "", "newInFutureXray": 1}});
    accepts(vless_in(stream), direct()).await;
}

#[tokio::test]
async fn sockopt_with_unknown_field_loads() {
    let mut stream = reality_stream(json!({}));
    stream["sockopt"] = json!({"tcpFastOpen": true, "futureOption": 1, "mark": 5});
    accepts(vless_in(stream), direct()).await;
}

#[tokio::test]
async fn policy_with_unknown_fields_loads() {
    let profile = json!({"inbounds": [], "outbounds": [direct()], "policy": {
        "levels": {"0": {"handshake": 4, "statsUserUplink": true, "futureKnob": 1}},
        "system": {"statsInboundUplink": true, "other": true}, "extra": {}}});
    load(profile)
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
}

#[tokio::test]
async fn vision_flow_on_a_cleartext_transport_is_dropped_not_fatal() {
    let mut inbound = vless_in(json!({"network": "raw", "security": "none"}));
    inbound["settings"] = json!({"decryption": "none", "flow": "xtls-rprx-vision",
        "clients": [{"id": UUID_A, "flow": "xtls-rprx-vision"}]});
    let config = load(json!({"inbounds": [inbound], "outbounds": [direct()]}))
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
    assert!(
        config.inbounds[0]
            .users
            .read()
            .unwrap()
            .values()
            .all(|u| !u.vision)
    );
}

#[test]
fn tls_inbound_alpn_string_and_extra_client_fields() {
    let settings: crate::config::InboundTlsSettings = serde_json::from_value(json!({
        "certificates": [{"certificateFile": "/a", "keyFile": "/b", "usage": "verify"}],
        "alpn": "h2,http/1.1", "curvePreferences": "X25519", "pinnedPeerCertSha256": "x",
        "verifyPeerCertByName": "y", "echConfigList": "z", "echSockopt": {}, "newField": 1}))
    .unwrap();
    let _ = settings;
}

#[test]
fn tls_provider_ignores_unknown_and_floors_old_minimum() {
    use crate::config::tls_provider;
    assert!(tls_provider("1.0", "").is_ok());
    assert!(tls_provider("1.1", "1.3").is_ok());
    assert!(tls_provider("bogus", "bogus").is_ok());
    assert!(tls_provider("1.3", "1.2").is_err());
}

#[tokio::test]
async fn config_files_may_carry_comments_and_env_must_be_strings() {
    let path = std::env::temp_dir().join(format!("xrust-jsonc-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(
        &path,
        "// panel\n{\"outbounds\": [{\"tag\": \"d\", /* c */ \"protocol\": \"freedom\"},],}\n",
    )
    .unwrap();
    let loaded = crate::config::load(path.to_str().unwrap()).await;
    std::fs::remove_file(path).unwrap();
    loaded.unwrap_or_else(|error| panic!("{error:#}"));

    let bad = json!({"env": {"A_NUMBER": 1}, "outbounds": [direct()]});
    assert!(load(bad).await.is_err());
}

#[test]
fn reality_target_accepts_domain_with_underscore() {
    assert!(crate::config::RealityTarget::parse("a_b.test:443").is_ok());
    assert!(crate::config::RealityTarget::parse("a.test:0").is_err());
    assert!(crate::config::RealityTarget::parse("a.test").is_err());
}

async fn vless_with_settings(settings: Value) -> anyhow::Result<crate::config::Config> {
    let mut inbound = vless_in(reality_stream(json!({})));
    inbound["settings"] = settings;
    load(json!({"inbounds": [inbound], "outbounds": [direct()]})).await
}

fn any_vision(config: &crate::config::Config) -> bool {
    config.inbounds[0]
        .users
        .read()
        .unwrap()
        .values()
        .any(|user| user.vision)
}

#[tokio::test]
async fn clients_defaults_flow_applies_to_clients_without_flow() {
    let config = vless_with_settings(json!({"decryption": "none",
        "clients": [{"id": UUID_A, "email": "noflow"}],
        "clientsDefaults": {"flow": "xtls-rprx-vision"}}))
    .await
    .unwrap();
    assert!(any_vision(&config), "clientsDefaults.flow was not applied");
}

#[tokio::test]
async fn settings_flow_wins_over_clients_defaults() {
    let config = vless_with_settings(json!({"decryption": "none", "flow": "xtls-rprx-vision",
        "clients": [{"id": UUID_A, "email": "noflow"}],
        "clientsDefaults": {"flow": ""}}))
    .await
    .unwrap();
    assert!(any_vision(&config), "settings.flow lost to clientsDefaults");
}

#[tokio::test]
async fn empty_client_flow_falls_back_to_clients_defaults() {
    let config = vless_with_settings(json!({"decryption": "none",
        "clients": [{"id": UUID_A, "email": "plain", "flow": ""}],
        "clientsDefaults": {"flow": "xtls-rprx-vision"}}))
    .await
    .unwrap();
    // An empty client flow is "not set", so the default applies; this pins the
    // Xray-compatible behaviour that only a non-empty client flow overrides it.
    assert!(any_vision(&config));
}

#[tokio::test]
async fn clients_defaults_ignore_unknown_fields_and_bad_flow_is_rejected() {
    vless_with_settings(json!({"decryption": "none", "clients": [],
        "clientsDefaults": {"flow": "xtls-rprx-vision", "level": 0}}))
    .await
    .unwrap();
    assert!(
        vless_with_settings(json!({"decryption": "none", "clients": [],
            "clientsDefaults": {"flow": "bogus"}}))
        .await
        .is_err()
    );
}
