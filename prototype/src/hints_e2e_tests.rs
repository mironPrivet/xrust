//! End-to-end and wire-compatibility tests for In-Band Node Overload Hints.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::balancer::Observer;
use crate::config;
use crate::hints::{NodeHint, NodeLoadSampler, decode_request_addons};
use crate::routing::{Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::vless::put_target;

const TEST_UUID: &str = "11111111-2222-3333-4444-555555555555";

/// Spawns a simple TCP echo server returning `(addr, abort_handle)`.
async fn spawn_echo_server() -> (SocketAddr, tokio::task::AbortHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task.abort_handle())
}

/// Spawns a real `xrust` VLESS TCP server backed by `config::load_json`.
/// Returns `(listen_addr, load_sampler, abort_handle)`.
async fn spawn_xrust_vless_server(
    bandwidth: &str,
) -> (SocketAddr, Arc<NodeLoadSampler>, tokio::task::AbortHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_json = serde_json::json!({
        "hints": {
            "enabled": true,
            "bandwidth": bandwidth,
            "maxConnections": 1000,
            "ttl": 15
        },
        "inbounds": [{
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": addr.port(),
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [{
                    "id": TEST_UUID,
                    "email": "e2e@example.com"
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none"
            }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {}
        }]
    })
    .to_string();

    let mut cfg = config::load_json(&server_json).await.unwrap();
    // Allow dialing our local loopback echo server inside the test.
    if let Some(Backend::Native(router)) = Arc::get_mut(&mut cfg.backend) {
        router.insert_local("vless-in".into());
    }
    let inbound = Arc::new(cfg.inbounds.into_iter().next().unwrap());
    let backend = cfg.backend.clone();
    let traffic = cfg.state.stats.clone();
    let sampler = traffic.load_sampler.clone();

    let task = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let inbound = inbound.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            tokio::spawn(async move {
                if let Err(err) =
                    crate::vless_session(stream, peer, addr, &inbound, &backend, traffic, None)
                        .await
                {
                    eprintln!("test vless_session error: {err:#}");
                }
            });
        }
    });

    (addr, sampler, task.abort_handle())
}

/// Builds a client `Router` with two VLESS outbounds (`node-a`, `node-b`) and a `leastPing` balancer.
async fn build_client_router(node_a: SocketAddr, node_b: SocketAddr) -> Router {
    let client_json = serde_json::json!({
        "hints": { "enabled": true },
        "inbounds": [{
            "tag": "local",
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {}
        }],
        "observatory": {
            "subjectSelector": ["node-"],
            "probeUrl": "http://127.0.0.1:1/",
            "probeInterval": "60s"
        },
        "outbounds": [
            {
                "tag": "node-a",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": node_a.port(),
                        "users": [{"id": TEST_UUID, "encryption": "none"}]
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            },
            {
                "tag": "node-b",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": node_b.port(),
                        "users": [{"id": TEST_UUID, "encryption": "none"}]
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            }
        ],
        "routing": {
            "balancers": [{
                "tag": "best",
                "selector": ["node-"],
                "strategy": { "type": "leastPing" }
            }],
            "rules": [{
                "type": "field",
                "network": "tcp",
                "balancerTag": "best"
            }]
        }
    })
    .to_string();

    let cfg = config::load_json(&client_json).await.unwrap();
    let Backend::Native(router) = Arc::try_unwrap(cfg.backend).ok().unwrap() else {
        panic!("expected native router");
    };
    router
}

fn dummy_flow() -> Flow<'static> {
    let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    Flow {
        inbound: "local",
        email: "user@test",
        id: Uuid::nil(),
        route: 0,
        peer: addr,
        listener: addr,
    }
}

/// Sends a message through the client `Backend` routed via the balancer, verifies echo,
/// and returns the selected outbound tag.
async fn send_echo_via_balancer(backend: &Backend, echo_addr: SocketAddr, msg: &[u8]) -> String {
    let target = Target::socket(echo_addr);
    let (mut stream, tag) = backend
        .open_tcp(
            dummy_flow(),
            &target,
            &Sniffing::default(),
            &Detected::default(),
        )
        .await
        .unwrap();
    stream.write_all(msg).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0u8; msg.len()];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, msg);
    tag.unwrap()
}

/// Sends a direct echo through a specific outbound tag (simulating an observatory probe or session).
async fn send_echo_via_tag(router: &Router, tag: &str, echo_addr: SocketAddr, msg: &[u8]) {
    let egress = router.egress(tag).unwrap();
    let target = Target::socket(echo_addr);
    let mut stream = crate::backend::dial(router, &egress, &target, &[])
        .await
        .unwrap();
    stream.write_all(msg).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0u8; msg.len()];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, msg);
}

#[tokio::test]
async fn e2e_overload_shifts_sessions_from_node_a_to_node_b_while_respecting_ping() {
    let (echo_addr, echo_abort) = spawn_echo_server().await;
    let (addr_a, sampler_a, abort_a) = spawn_xrust_vless_server("1Gbit").await;
    let (addr_b, sampler_b, abort_b) = spawn_xrust_vless_server("1Gbit").await;

    // Seed both servers with light initial load.
    sampler_a.set_override(Some(NodeHint::from_metrics(
        Some(0.10),
        0.10,
        0.10,
        0.05,
        false,
        15,
        1,
    )));
    sampler_b.set_override(Some(NodeHint::from_metrics(
        Some(0.10),
        0.10,
        0.10,
        0.05,
        false,
        15,
        1,
    )));

    let router = build_client_router(addr_a, addr_b).await;
    // Record measured pings: Node A has faster ping (25ms) than Node B (55ms).
    let observer = router.observer().expect("observer");
    let Observer::Observatory(obs) = observer.as_ref() else {
        panic!("expected Observatory");
    };
    obs.record("node-a".into(), Ok(Duration::from_millis(25)));
    obs.record("node-b".into(), Ok(Duration::from_millis(55)));

    let backend = Backend::Native(router);
    let Backend::Native(ref r) = backend else {
        unreachable!()
    };

    // Phase 1: Both nodes healthy -> lower-ping Node A wins and delivers its hint in-band.
    let picked = send_echo_via_balancer(&backend, echo_addr, b"phase1-ping-a").await;
    assert_eq!(picked, "node-a");
    let hint_a = r
        .hints()
        .get("node-a")
        .expect("hint cached for node-a")
        .hint;
    assert!(!hint_a.is_overloaded());
    assert!(hint_a.has_bandwidth());

    // Phase 2: Simulate CPU + RAM hardware overload on Node A.
    sampler_a.set_override(Some(NodeHint::from_metrics(
        Some(0.15),
        0.95,
        0.90,
        0.30,
        false,
        15,
        2,
    )));
    // Next session hits Node A, completes cleanly, and piggybacks the hardware overload hint.
    let picked = send_echo_via_balancer(&backend, echo_addr, b"phase2-detect-hw").await;
    assert_eq!(picked, "node-a");
    let hint_a = r.hints().get("node-a").unwrap().hint;
    assert!(hint_a.is_overloaded());
    assert!(hint_a.cpu_util >= 240);
    assert!(hint_a.mem_util >= 225);

    // Subsequent session immediately shifts to Node B despite Node B's higher ping!
    let picked = send_echo_via_balancer(&backend, echo_addr, b"phase2-shifted-b").await;
    assert_eq!(picked, "node-b");
    assert!(r.hints().get("node-b").is_some());

    // Phase 3: Simulate bandwidth / channel saturation on Node A (CPU/RAM low).
    sampler_a.set_override(Some(NodeHint::from_metrics(
        Some(0.96),
        0.10,
        0.15,
        0.10,
        false,
        15,
        3,
    )));
    send_echo_via_tag(r, "node-a", echo_addr, b"phase3-probe-bw").await;
    let hint_a = r.hints().get("node-a").unwrap().hint;
    assert!(hint_a.is_overloaded());
    assert!(hint_a.has_bandwidth());
    assert!(hint_a.bw_util >= 240);
    let picked = send_echo_via_balancer(&backend, echo_addr, b"phase3-still-b").await;
    assert_eq!(picked, "node-b");

    // Phase 4: Ping is still factored in! If Node B's ping degrades to 900ms,
    // Node A (25ms + overload penalty ~545ms) beats 900ms Node B.
    let observer = r.observer().expect("observer");
    let Observer::Observatory(obs) = observer.as_ref() else {
        panic!("expected Observatory");
    };
    obs.record("node-b".into(), Ok(Duration::from_millis(900)));
    let picked = send_echo_via_balancer(&backend, echo_addr, b"phase4-ping-matters").await;
    assert_eq!(picked, "node-a");

    echo_abort.abort();
    abort_a.abort();
    abort_b.abort();
}

#[tokio::test]
async fn e2e_standard_client_without_hints_gets_stock_xray_response() {
    let (echo_addr, echo_abort) = spawn_echo_server().await;
    let (server_addr, sampler, server_abort) = spawn_xrust_vless_server("1Gbit").await;

    // Even when the server is heavily overloaded, a stock client (no hints_cap) must
    // receive the exact stock 2-byte VLESS response `[0x00, 0x00]`.
    sampler.set_override(Some(NodeHint::from_metrics(
        Some(0.99),
        0.99,
        0.99,
        0.99,
        false,
        15,
        9,
    )));

    let mut sock = tokio::net::TcpStream::connect(server_addr).await.unwrap();
    let id = Uuid::parse_str(TEST_UUID).unwrap();
    let mut req = vec![0u8]; // VLESS version 0
    req.extend_from_slice(id.as_bytes());
    req.push(0); // addons_len = 0 (standard Go Xray client without hints)
    req.push(1); // command = TCP
    put_target(&mut req, &Target::socket(echo_addr));
    req.extend_from_slice(b"stock-client-hello");
    sock.write_all(&req).await.unwrap();
    sock.flush().await.unwrap();

    // Read raw VLESS response header: must be [0x00, 0x00] with ZERO hint bytes!
    let mut resp_hdr = [0u8; 2];
    sock.read_exact(&mut resp_hdr).await.unwrap();
    assert_eq!(resp_hdr, [0x00, 0x00]);

    let mut echoed = [0u8; 18];
    sock.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"stock-client-hello");

    echo_abort.abort();
    server_abort.abort();
}

#[tokio::test]
async fn e2e_xrust_client_to_standard_server_without_hints_succeeds() {
    // Mock standard Go Xray server: decodes protobuf Addons (ignoring unknown field 14),
    // replies with stock `[0x00, 0x00]`, then echoes payload.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        assert_eq!(sock.read_u8().await.unwrap(), 0);
        let mut uuid = [0u8; 16];
        sock.read_exact(&mut uuid).await.unwrap();
        let addons_len = usize::from(sock.read_u8().await.unwrap());
        let mut addons = vec![0u8; addons_len];
        sock.read_exact(&mut addons).await.unwrap();

        // Standard protobuf decoder accepts field 14 cleanly and sees empty Flow.
        let parsed = decode_request_addons(&addons).unwrap();
        assert_eq!(parsed.flow, "");
        assert_eq!(parsed.hint_cap, crate::hints::CAP_V1);

        let cmd = sock.read_u8().await.unwrap();
        assert_eq!(cmd, 1);
        let _target = crate::vless::read_target(&mut sock).await.unwrap();

        // Stock Go Xray response: [0x00, 0x00] (no hints).
        sock.write_all(&[0x00, 0x00]).await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
        sock.flush().await.unwrap();
    });

    let client_json = serde_json::json!({
        "hints": { "enabled": true },
        "inbounds": [{
            "tag": "local",
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {}
        }],
        "outbounds": [{
            "tag": "stock-xray",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": mock_addr.port(),
                    "users": [{"id": TEST_UUID, "encryption": "none"}]
                }]
            },
            "streamSettings": { "network": "tcp", "security": "none" }
        }]
    })
    .to_string();

    let cfg = config::load_json(&client_json).await.unwrap();
    let Backend::Native(router) = Arc::try_unwrap(cfg.backend).ok().unwrap() else {
        panic!("expected native router");
    };

    let target = Target::socket("127.0.0.1:80".parse().unwrap());
    let egress = router.egress("stock-xray").unwrap();
    let mut stream = crate::backend::dial(&router, &egress, &target, &[])
        .await
        .unwrap();
    stream.write_all(b"compat-check").await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = [0u8; 12];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"compat-check");

    // No hint was sent by stock server, so cache remains empty for this tag.
    assert!(router.hints().get("stock-xray").is_none());
    mock_task.await.unwrap();
}

#[tokio::test]
async fn e2e_hints_config_json_parsing_and_defaults() {
    let local_in = serde_json::json!([{
        "tag": "local",
        "listen": "127.0.0.1",
        "port": 1080,
        "protocol": "socks",
        "settings": {}
    }]);
    // 1. Standard Xray config without "hints" key -> the server side answers, the
    // client side stays on the stock wire format (older xrust servers need it).
    let minimal = serde_json::json!({
        "inbounds": local_in,
        "outbounds": [{ "tag": "direct", "protocol": "freedom", "settings": {} }]
    })
    .to_string();
    let cfg = config::load_json(&minimal).await.unwrap();
    assert!(cfg.state.stats.load_sampler.is_enabled());
    if let Backend::Native(router) = cfg.backend.as_ref() {
        assert!(!router.hints_enabled());
    }

    // 2. Explicit hints disabled.
    let disabled = serde_json::json!({
        "inbounds": local_in,
        "hints": { "enabled": false },
        "outbounds": [{ "tag": "direct", "protocol": "freedom", "settings": {} }]
    })
    .to_string();
    let cfg = config::load_json(&disabled).await.unwrap();
    assert!(!cfg.state.stats.load_sampler.is_enabled());
    if let Backend::Native(router) = cfg.backend.as_ref() {
        assert!(!router.hints_enabled());
    }

    // 3. Invalid bandwidth rejected.
    let invalid = serde_json::json!({
        "inbounds": local_in,
        "hints": { "bandwidth": "not-a-rate" },
        "outbounds": [{ "tag": "direct", "protocol": "freedom", "settings": {} }]
    })
    .to_string();
    assert!(config::load_json(&invalid).await.is_err());
}
