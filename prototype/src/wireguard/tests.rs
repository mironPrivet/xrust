use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::backend::Backend;
use crate::routing::{Host, Router, RoutingConfig, Target};
use crate::state::Traffic;

use super::noise::{
    AntiReplay, PeerCrypto, generate_keypair, parse_handshake_initiation, public_from_private,
};
use super::stack::build_udp_packet;
use super::{AllowedIpsTable, DeviceConfig, Inbound, Outbound, parse_key};

fn xray_bin() -> String {
    std::env::var("XRAY_BIN").unwrap_or_else(|_| "xray".to_string())
}

/// Resolves `bin` either as a path or by searching `PATH`.
fn xray_available(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|d| d.join(bin).is_file()))
}

fn b64(key: &[u8; 32]) -> String {
    STANDARD.encode(key)
}

fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

#[test]
fn an_inbound_without_a_tag_parses() {
    let (server_priv, _) = generate_keypair().unwrap();
    let inbound = Inbound::parse(serde_json::json!({
        "listen": "127.0.0.1",
        "port": free_udp_port(),
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.99.0.1/32"],
            "peers": []
        }
    }))
    .unwrap();
    assert!(inbound.tag.is_empty());
}

#[tokio::test]
async fn every_port_in_a_spec_is_bound_before_the_actors_start() {
    let sockets: Vec<std::net::UdpSocket> = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<u16> = sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap().port())
        .collect();
    drop(sockets);
    let (server_priv, _) = generate_keypair().unwrap();
    let inbound = Inbound::parse(serde_json::json!({
        "listen": "127.0.0.1",
        "port": format!("{},{}", ports[0], ports[1]),
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.99.0.1/32"],
            "peers": []
        }
    }))
    .unwrap();
    assert_eq!(inbound.addresses.len(), 2);
    let backend = Arc::new(Backend::Native(direct_router_with_redirect(None)));
    let traffic = Arc::new(Traffic::default());
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let handles = inbound.start_handles(backend, traffic, rx).unwrap();
    for port in ports {
        assert!(
            std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
            "WireGuard actor must own UDP port {port}"
        );
    }
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn multiport_handshakes_share_replay_and_flood_state() {
    let (client_priv, client_pub) = generate_keypair().unwrap();
    let (server_priv, server_pub) = generate_keypair().unwrap();
    let psk = [0x5au8; 32];
    let first_port = free_udp_port();
    let second_port = loop {
        let port = free_udp_port();
        if port != first_port {
            break port;
        }
    };
    let inbound = Inbound::parse(serde_json::json!({
        "tag": "wg-multiport",
        "listen": "127.0.0.1",
        "port": format!("{first_port},{second_port}"),
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.99.0.1/32"],
            "peers": [{
                "publicKey": b64(&client_pub),
                "preSharedKey": b64(&psk),
                "allowedIPs": ["10.99.0.2/32"],
                "email": "alice@test"
            }]
        }
    }))
    .unwrap();
    let backend = Arc::new(Backend::Native(direct_router()));
    let traffic = Arc::new(Traffic::default());
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handles = inbound
        .start_handles(backend, traffic, shutdown_rx)
        .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = PeerCrypto::new(client_priv, server_pub, psk, [0; 3], None).unwrap();
    let (induction, _) = client.initiate_handshake().unwrap();
    socket
        .send_to(&induction, ("127.0.0.1", first_port))
        .await
        .unwrap();
    let mut reply = [0u8; 256];
    let (size, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut reply))
        .await
        .expect("first port must answer a fresh initiation")
        .unwrap();
    assert_eq!(source.port(), first_port);
    assert_eq!(size, 92);
    assert_eq!(reply[0], 2, "WireGuard handshake response");

    // The exact same captured initiation arrives at the sibling port.
    socket
        .send_to(&induction, ("127.0.0.1", second_port))
        .await
        .unwrap();
    let replay = timeout(Duration::from_millis(400), socket.recv_from(&mut reply)).await;
    assert!(
        replay.is_err(),
        "an initiation accepted on port {first_port} must not be accepted again on port {second_port}"
    );

    // A genuinely new initiation for the same peer still works on the sibling
    // port once the shared per-peer initiation interval has elapsed.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let (fresh, _) = client.initiate_handshake().unwrap();
    assert_ne!(fresh, induction);
    socket
        .send_to(&fresh, ("127.0.0.1", second_port))
        .await
        .unwrap();
    let (size, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut reply))
        .await
        .expect("sibling port must answer a new initiation")
        .unwrap();
    assert_eq!(source.port(), second_port);
    assert_eq!(size, 92);
    assert_eq!(reply[0], 2);

    for handle in handles {
        handle.abort();
    }
}

fn free_tcp_port() -> u16 {
    let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

fn direct_router_with_redirect(redirect: Option<&str>) -> Router {
    let settings = match redirect {
        Some(r) => serde_json::json!({ "redirect": r }),
        None => serde_json::json!({}),
    };
    let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
        { "tag": "direct", "protocol": "freedom", "settings": settings }
    ]))
    .unwrap();
    let router =
        Router::new_with_reverse(RoutingConfig::default(), outbounds, None, None, Vec::new())
            .unwrap();
    router.insert_local("wg-in".to_owned());
    router
}

fn direct_router() -> Router {
    direct_router_with_redirect(None)
}

async fn start_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn start_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, handle)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[test]
fn noise_handshake_and_transport_roundtrip() {
    let (c_priv, c_pub) = generate_keypair().unwrap();
    let (s_priv, s_pub) = generate_keypair().unwrap();
    let psk = [0x42u8; 32];

    let mut client = PeerCrypto::new(c_priv, s_pub, psk, [0, 0, 0], None).unwrap();
    let mut server = PeerCrypto::new(s_priv, c_pub, psk, [0, 0, 0], None).unwrap();

    // 1. Client -> Server: Type 1 Handshake Initiation
    let (init_msg, _c_idx) = client.initiate_handshake().unwrap();
    assert_eq!(init_msg.len(), 148);
    assert_eq!(init_msg[0], 1);

    // 2. Server parses initiation and sends Type 2 Handshake Response
    let parsed = parse_handshake_initiation(&s_priv, &s_pub, &init_msg).unwrap();
    assert_eq!(parsed.peer_pub, c_pub);
    let (resp_msg, _s_idx) = server.accept_initiation(parsed).unwrap();
    assert_eq!(resp_msg.len(), 92);
    assert_eq!(resp_msg[0], 2);

    // 3. Client consumes response -> gets confirmation keepalive
    let (_idx, keepalive) = client.consume_handshake_response(&resp_msg).unwrap();
    assert_eq!(keepalive.len(), 32); // 16 header + 0 payload + 16 tag
    assert_eq!(server.open_transport(&keepalive).unwrap(), None);

    // 4. Client -> Server transport packet (valid IPv4+UDP packet)
    let ip_pkt = build_udp_packet(
        "10.0.0.2:12345".parse().unwrap(),
        "10.0.0.1:53".parse().unwrap(),
        b"hello wireguard",
    )
    .unwrap();
    let wire = client.seal_transport(&ip_pkt).unwrap();
    let opened = server.open_transport(&wire).unwrap().unwrap();
    assert_eq!(opened, ip_pkt);

    // 5. Replay of the same packet MUST be rejected
    assert!(server.open_transport(&wire).is_err());

    // 6. Server -> Client transport packet
    let reply_pkt = build_udp_packet(
        "10.0.0.1:53".parse().unwrap(),
        "10.0.0.2:12345".parse().unwrap(),
        b"pong",
    )
    .unwrap();
    let wire_reply = server.seal_transport(&reply_pkt).unwrap();
    let opened_reply = client.open_transport(&wire_reply).unwrap().unwrap();
    assert_eq!(opened_reply, reply_pkt);
}

#[test]
fn reserved_bytes_roundtrip() {
    let (c_priv, c_pub) = generate_keypair().unwrap();
    let (s_priv, s_pub) = generate_keypair().unwrap();
    let reserved = [0xde, 0xad, 0xbe];

    let mut client = PeerCrypto::new(c_priv, s_pub, [0u8; 32], reserved, None).unwrap();
    let mut server = PeerCrypto::new(s_priv, c_pub, [0u8; 32], reserved, None).unwrap();

    let (init_msg, _) = client.initiate_handshake().unwrap();
    assert_eq!(&init_msg[1..4], &reserved);

    let parsed = parse_handshake_initiation(&s_priv, &s_pub, &init_msg).unwrap();
    let (resp_msg, _) = server.accept_initiation(parsed).unwrap();
    assert_eq!(&resp_msg[1..4], &reserved);

    let (_, ka) = client.consume_handshake_response(&resp_msg).unwrap();
    assert_eq!(&ka[1..4], &reserved);
    assert_eq!(server.open_transport(&ka).unwrap(), None);
}

#[test]
fn allowed_ips_longest_prefix_routing() {
    let mut table = AllowedIpsTable::default();
    table.insert("0.0.0.0/0".parse().unwrap(), 0);
    table.insert("10.10.0.0/16".parse().unwrap(), 1);
    table.insert("10.10.1.5/32".parse().unwrap(), 2);
    table.insert("::/0".parse().unwrap(), 0);
    table.insert("fd00:1234::/32".parse().unwrap(), 1);

    assert_eq!(table.lookup("1.1.1.1".parse().unwrap()), Some(0));
    assert_eq!(table.lookup("10.10.2.3".parse().unwrap()), Some(1));
    assert_eq!(table.lookup("10.10.1.5".parse().unwrap()), Some(2));
    assert_eq!(table.lookup("2606:4700::1111".parse().unwrap()), Some(0));
    assert_eq!(table.lookup("fd00:1234::99".parse().unwrap()), Some(1));
    assert!(table.allowed_for_peer(2, "10.10.1.5".parse().unwrap()));
    assert!(!table.allowed_for_peer(1, "10.10.1.5".parse().unwrap()));
}

#[test]
fn anti_replay_window() {
    let mut ar = AntiReplay::default();
    assert!(ar.check_and_update(0));
    assert!(!ar.check_and_update(0)); // duplicate
    assert!(ar.check_and_update(5));
    assert!(ar.check_and_update(3)); // out of order within window
    assert!(!ar.check_and_update(3)); // duplicate
    assert!(ar.check_and_update(3000));
    assert!(ar.check_and_update(500)); // 8128-bit window (wireguard-go), still in range
    assert!(ar.check_and_update(10_000));
    assert!(!ar.check_and_update(500)); // too old (> 8128 behind)
    assert!(ar.check_and_update(9_999));
}

#[test]
fn config_parsing_xray_schema() {
    let (priv_k, _) = generate_keypair().unwrap();
    let (_, peer_pub) = generate_keypair().unwrap();
    let psk = [0x11u8; 32];
    let hex_priv: String = priv_k.iter().map(|b| format!("{b:02x}")).collect();

    assert_eq!(parse_key(&b64(&priv_k)).unwrap(), priv_k);
    assert_eq!(parse_key(&hex_priv).unwrap(), priv_k);
    assert_eq!(public_from_private(&priv_k).unwrap().len(), 32);

    let cfg = DeviceConfig::parse(
        serde_json::json!({
            "secretKey": b64(&priv_k),
            "address": ["10.0.0.2/32", "fd00::2/128"],
            "peers": [{
                "publicKey": b64(&peer_pub),
                "preSharedKey": b64(&psk),
                "allowedIPs": ["0.0.0.0/0", "::/0"],
                "keepAlive": 25,
                "endpoint": "127.0.0.1:51820"
            }],
            "mtu": 1280,
            "reserved": [1, 2, 3],
            "workers": 2,
            "domainStrategy": "ForceIPv4v6",
            "noKernelTun": true
        }),
        true,
    )
    .unwrap();

    assert_eq!(cfg.mtu, 1280);
    assert_eq!(cfg.reserved, [1, 2, 3]);
    assert_eq!(cfg.addresses.len(), 2);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].keepalive, Some(Duration::from_secs(25)));
    assert_eq!(cfg.peers[0].preshared_key, psk);
}

// ---------------------------------------------------------------------------
// Loopback Integration Test: xrust WG outbound <-> xrust WG inbound
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_xrust_outbound_to_xrust_inbound_tcp_and_udp() {
    let (tcp_echo_addr, _tcp_echo) = start_tcp_echo().await;
    let (udp_echo_addr, _udp_echo) = start_udp_echo().await;

    let (client_priv, client_pub) = generate_keypair().unwrap();
    let (server_priv, server_pub) = generate_keypair().unwrap();
    let psk = [0x99u8; 32];
    let wg_port = free_udp_port();

    let inbound = Inbound::parse(serde_json::json!({
        "tag": "wg-in",
        "listen": "127.0.0.1",
        "port": wg_port,
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.99.0.1/32"],
            "mtu": 1420,
            "reserved": [7, 8, 9],
            "peers": [{
                "publicKey": b64(&client_pub),
                "preSharedKey": b64(&psk),
                "allowedIPs": ["10.99.0.2/32"],
                "email": "alice@test"
            }]
        }
    }))
    .unwrap();

    let mut services = JoinSet::new();
    let backend = Arc::new(Backend::Native(direct_router()));
    let traffic = Arc::new(Traffic::default());
    inbound.start(&mut services, backend, traffic).unwrap();

    let outbound = Outbound::parse(serde_json::json!({
        "secretKey": b64(&client_priv),
        "address": ["10.99.0.2/32"],
        "mtu": 1420,
        "reserved": [7, 8, 9],
        "noKernelTun": true,
        "domainStrategy": "ForceIPv4",
        "peers": [{
            "publicKey": b64(&server_pub),
            "preSharedKey": b64(&psk),
            "allowedIPs": ["0.0.0.0/0"],
            "endpoint": format!("127.0.0.1:{wg_port}")
        }]
    }))
    .unwrap();

    let client_router = direct_router();

    // 1. TCP echo (64 KiB payload to test multi-segment smoltcp framing & flow control)
    let tcp_target = Target {
        host: Host::Ip(tcp_echo_addr.ip()),
        port: tcp_echo_addr.port(),
    };
    let stream = outbound
        .open_tcp(&client_router, &tcp_target)
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
    let write_payload = payload.clone();
    let (read_res, _) = tokio::join!(
        async {
            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(10), reader.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            got
        },
        async {
            writer.write_all(&write_payload).await.unwrap();
            writer.flush().await.unwrap();
        }
    );
    assert_eq!(read_res, payload);
    drop(reader);
    drop(writer);

    // 2. UDP echo
    let udp_target = Target {
        host: Host::Ip(udp_echo_addr.ip()),
        port: udp_echo_addr.port(),
    };
    let (udp_tx, mut udp_rx) = outbound
        .open_udp(&client_router, &udp_target)
        .await
        .unwrap();
    udp_tx.send(b"hello-wg-udp").await.unwrap();
    let (from, data) = timeout(Duration::from_secs(5), udp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, udp_echo_addr);
    assert_eq!(data, b"hello-wg-udp");

    services.abort_all();
}

// ---------------------------------------------------------------------------
// Real Go Xray 26.11.9 Interop Tests
// ---------------------------------------------------------------------------

struct KillChildOnDrop(tokio::process::Child);

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

async fn spawn_xray(config: serde_json::Value) -> (KillChildOnDrop, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "xrust-wg-interop-{}-{}.json",
        std::process::id(),
        free_udp_port()
    ));
    tokio::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap())
        .await
        .unwrap();
    let child = tokio::process::Command::new(xray_bin())
        .args(["run", "-c", path.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn Go Xray 26.11.9");
    (KillChildOnDrop(child), path)
}

#[tokio::test]
async fn interop_xrust_outbound_to_go_xray_inbound() {
    let bin = xray_bin();
    if !xray_available(&bin) {
        eprintln!("SKIPPED (not run): Go Xray interop test: {bin} not found in PATH");
        return;
    }

    let (tcp_echo_addr, _tcp_echo) = start_tcp_echo().await;
    let (udp_echo_addr, _udp_echo) = start_udp_echo().await;

    let (client_priv, client_pub) = generate_keypair().unwrap();
    let (server_priv, server_pub) = generate_keypair().unwrap();
    let psk = [0x5au8; 32];
    let wg_port = free_udp_port();

    let xray_cfg = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "wg-in",
            "listen": "127.0.0.1",
            "port": wg_port,
            "protocol": "wireguard",
            "settings": {
                "secretKey": b64(&server_priv),
                "address": ["10.77.0.1/32"],
                "mtu": 1420,
                "noKernelTun": true,
                "peers": [{
                    "publicKey": b64(&client_pub),
                    "preSharedKey": b64(&psk),
                    "allowedIPs": ["10.77.0.2/32"],
                    "email": "interop@xrust"
                }]
            }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "redirect": "127.0.0.1:0",
                "finalRules": [{
                    "action": "allow",
                    "ip": ["127.0.0.1/32"]
                }]
            }
        }]
    });

    let (_xray, cfg_path) = spawn_xray(xray_cfg).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let outbound = Outbound::parse(serde_json::json!({
        "secretKey": b64(&client_priv),
        "address": ["10.77.0.2/32"],
        "mtu": 1420,
        "noKernelTun": true,
        "domainStrategy": "ForceIPv4",
        "peers": [{
            "publicKey": b64(&server_pub),
            "preSharedKey": b64(&psk),
            "allowedIPs": ["0.0.0.0/0"],
            "endpoint": format!("127.0.0.1:{wg_port}")
        }]
    }))
    .unwrap();

    let router = direct_router();
    // Use a non-loopback TEST-NET-2 IP inside the WG tunnel because gVisor netstack
    // in Go Xray drops martian 127.0.0.0/8 packets; freedom redirects to 127.0.0.1:0.
    let virtual_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    // 1. TCP echo: xrust WG outbound -> Go Xray WG inbound -> TCP echo
    let tcp_target = Target {
        host: Host::Ip(virtual_dst),
        port: tcp_echo_addr.port(),
    };
    let mut stream = outbound.open_tcp(&router, &tcp_target).await.unwrap();
    let msg = b"xrust-outbound-to-go-xray-inbound-tcp-ok";
    stream.write_all(msg).await.unwrap();
    stream.flush().await.unwrap();
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, msg);
    drop(stream);

    // 2. UDP echo: xrust WG outbound -> Go Xray WG inbound -> UDP echo
    let udp_target = Target {
        host: Host::Ip(virtual_dst),
        port: udp_echo_addr.port(),
    };
    let (udp_tx, mut udp_rx) = outbound.open_udp(&router, &udp_target).await.unwrap();
    udp_tx.send(b"xrust-wg-udp-to-go-xray").await.unwrap();
    let (_from, data) = timeout(Duration::from_secs(5), udp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"xrust-wg-udp-to-go-xray");

    let _ = tokio::fs::remove_file(cfg_path).await;
}

#[tokio::test]
async fn interop_go_xray_outbound_to_xrust_inbound() {
    let bin = xray_bin();
    if !xray_available(&bin) {
        eprintln!("SKIPPED (not run): Go Xray interop test: {bin} not found in PATH");
        return;
    }

    let (tcp_echo_addr, _tcp_echo) = start_tcp_echo().await;
    let (udp_echo_addr, _udp_echo) = start_udp_echo().await;

    let (client_priv, client_pub) = generate_keypair().unwrap();
    let (server_priv, server_pub) = generate_keypair().unwrap();
    let psk = [0xa5u8; 32];
    let wg_port = free_udp_port();
    let doko_tcp_port = free_tcp_port();
    let doko_udp_port = free_udp_port();

    // Start xrust WireGuard inbound
    let inbound = Inbound::parse(serde_json::json!({
        "tag": "wg-in",
        "listen": "127.0.0.1",
        "port": wg_port,
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.88.0.1/32"],
            "mtu": 1420,
            "peers": [{
                "publicKey": b64(&client_pub),
                "preSharedKey": b64(&psk),
                "allowedIPs": ["10.88.0.2/32"],
                "email": "go-xray@client"
            }]
        }
    }))
    .unwrap();

    let mut services = JoinSet::new();
    let backend = Arc::new(Backend::Native(direct_router_with_redirect(Some(
        "127.0.0.1:0",
    ))));
    let traffic = Arc::new(Traffic::default());
    inbound.start(&mut services, backend, traffic).unwrap();

    // Start Go Xray 26.11.9 with dokodemo-door TCP & UDP inbounds -> WireGuard outbound -> xrust WG inbound
    // Use TEST-NET-2 IP 198.51.100.1 inside the tunnel so gVisor netstack accepts replies;
    // xrust's freedom outbound redirects 198.51.100.1:port -> 127.0.0.1:port.
    let xray_cfg = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "doko-tcp",
                "listen": "127.0.0.1",
                "port": doko_tcp_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "198.51.100.1",
                    "port": tcp_echo_addr.port(),
                    "network": "tcp"
                }
            },
            {
                "tag": "doko-udp",
                "listen": "127.0.0.1",
                "port": doko_udp_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "198.51.100.1",
                    "port": udp_echo_addr.port(),
                    "network": "udp"
                }
            }
        ],
        "outbounds": [{
            "tag": "wg-out",
            "protocol": "wireguard",
            "settings": {
                "secretKey": b64(&client_priv),
                "address": ["10.88.0.2/32"],
                "mtu": 1420,
                "noKernelTun": true,
                "peers": [{
                    "publicKey": b64(&server_pub),
                    "preSharedKey": b64(&psk),
                    "allowedIPs": ["0.0.0.0/0"],
                    "endpoint": format!("127.0.0.1:{wg_port}")
                }]
            }
        }]
    });

    let (_xray, cfg_path) = spawn_xray(xray_cfg).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // 1. TCP echo through Go Xray WG outbound -> xrust WG inbound
    let mut tcp = timeout(
        Duration::from_secs(5),
        TcpStream::connect(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            doko_tcp_port,
        )),
    )
    .await
    .unwrap()
    .unwrap();
    let msg = b"go-xray-outbound-to-xrust-inbound-tcp-ok";
    tcp.write_all(msg).await.unwrap();
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, msg);
    drop(tcp);

    // 2. UDP echo through Go Xray WG outbound -> xrust WG inbound
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(
        b"go-xray-wg-udp-to-xrust",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), doko_udp_port),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"go-xray-wg-udp-to-xrust");

    services.abort_all();
    let _ = tokio::fs::remove_file(cfg_path).await;
}

#[tokio::test]
async fn wireguard_outbound_rebind_switches_socket_and_resumes_fast() {
    let (server_priv, server_pub) = generate_keypair().unwrap();
    let (client_priv, client_pub) = generate_keypair().unwrap();
    let psk = [0x33u8; 32];

    let (echo_addr, echo_task) = start_tcp_echo().await;
    let wg_port = free_udp_port();

    let inbound = Inbound::parse(serde_json::json!({
        "tag": "wg-in",
        "listen": "127.0.0.1",
        "port": wg_port,
        "protocol": "wireguard",
        "settings": {
            "secretKey": b64(&server_priv),
            "address": ["10.77.0.1/24"],
            "mtu": 1420,
            "peers": [{
                "publicKey": b64(&client_pub),
                "preSharedKey": b64(&psk),
                "allowedIPs": ["10.77.0.2/32"]
            }]
        }
    }))
    .unwrap();

    let server_router = direct_router_with_redirect(Some(&echo_addr.to_string()));
    let mut services = JoinSet::new();
    inbound
        .start(
            &mut services,
            Arc::new(Backend::Native(server_router)),
            Arc::new(Traffic::default()),
        )
        .unwrap();

    let outbound = Outbound::parse(serde_json::json!({
        "secretKey": b64(&client_priv),
        "address": ["10.77.0.2/32"],
        "mtu": 1420,
        "peers": [{
            "publicKey": b64(&server_pub),
            "preSharedKey": b64(&psk),
            "allowedIPs": ["0.0.0.0/0"],
            "endpoint": format!("127.0.0.1:{wg_port}")
        }]
    }))
    .unwrap();

    let client_router = direct_router();
    let target = Target {
        host: Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        port: echo_addr.port(),
    };

    // Establish initial tunnel and send TCP traffic.
    let mut s1 = outbound.open_tcp(&client_router, &target).await.unwrap();
    s1.write_all(b"wg-before").await.unwrap();
    let mut got = [0u8; 9];
    timeout(Duration::from_secs(3), s1.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"wg-before");
    drop(s1);

    let before_addr = outbound.local_addr().expect("WG outbound should be bound");
    assert_eq!(outbound.rebind_count(), 0);

    // Trigger Fast Rebind: UDP socket rebinds and immediately sends keepalive + re-handshake.
    let start = std::time::Instant::now();
    outbound.rebind();
    timeout(Duration::from_secs(1), async {
        while outbound.rebind_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("WG outbound must process Rebind promptly");

    let after_addr = outbound
        .local_addr()
        .expect("WG outbound should be rebound");
    assert_ne!(
        before_addr.port(),
        after_addr.port(),
        "WireGuard outbound must bind a fresh UDP port on rebind"
    );

    // New TCP traffic over the rebound tunnel recovers in milliseconds.
    let mut s2 = outbound.open_tcp(&client_router, &target).await.unwrap();
    s2.write_all(b"wg-rebind").await.unwrap();
    timeout(Duration::from_secs(2), s2.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"wg-rebind");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "WireGuard recovery took {:?}",
        start.elapsed()
    );

    services.abort_all();
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// Audit-fix unit tests
// ---------------------------------------------------------------------------

use std::time::Instant;

use super::noise::{
    HANDSHAKE_INITIATION_RATE, REJECT_AFTER_MESSAGES, REKEY_ATTEMPT_TIME, Tai64nGenerator,
};
use super::stack::{close_should_drain, parse_tcp_syn, parse_udp_packet};
use super::{HandshakeLimiter, TcpFlows, prune_indexes};

fn peer_pair(psk: [u8; 32]) -> (PeerCrypto, PeerCrypto, [u8; 32], [u8; 32]) {
    let (c_priv, c_pub) = generate_keypair().unwrap();
    let (s_priv, s_pub) = generate_keypair().unwrap();
    let client = PeerCrypto::new(c_priv, s_pub, psk, [0; 3], None).unwrap();
    let server = PeerCrypto::new(s_priv, c_pub, psk, [0; 3], None).unwrap();
    (client, server, s_priv, s_pub)
}

/// Runs a full handshake; returns (client, server) with an established client session.
fn established() -> (PeerCrypto, PeerCrypto) {
    let (mut client, mut server, s_priv, s_pub) = peer_pair([7u8; 32]);
    let (init, _) = client.initiate_handshake().unwrap();
    let parsed = parse_handshake_initiation(&s_priv, &s_pub, &init).unwrap();
    let (resp, _) = server.accept_initiation(parsed).unwrap();
    let (_, ka) = client.consume_handshake_response(&resp).unwrap();
    server.open_transport(&ka).unwrap();
    (client, server)
}

#[test]
fn empty_keepalive_does_not_arm_passive_keepalive() {
    let (mut client, mut server) = established();
    let before = server.last_rx;
    std::thread::sleep(Duration::from_millis(5));
    let ka = client.seal_transport(&[]).unwrap();
    assert_eq!(server.open_transport(&ka).unwrap(), None);
    assert_eq!(
        server.last_rx, before,
        "empty keepalive must not update last_rx"
    );
    // A data packet does.
    let pkt = build_udp_packet(
        "10.0.0.2:1".parse().unwrap(),
        "10.0.0.1:2".parse().unwrap(),
        b"x",
    )
    .unwrap();
    let wire = client.seal_transport(&pkt).unwrap();
    server.open_transport(&wire).unwrap().unwrap();
    assert!(server.last_rx > before);
}

#[test]
fn sender_indexes_are_random_nonzero() {
    let (mut client, _, _, _) = peer_pair([0; 32]);
    let idx: Vec<u32> = (0..8)
        .map(|_| client.initiate_handshake().unwrap().1)
        .collect();
    assert!(idx.iter().all(|&i| i != 0));
    assert!(
        idx.windows(2).any(|w| w[1] != w[0].wrapping_add(1)),
        "indexes must not be sequential: {idx:?}"
    );
}

#[test]
fn reject_after_messages_matches_wireguard_go() {
    assert_eq!(REJECT_AFTER_MESSAGES, u64::MAX - (1 << 13) - 1);
}

#[test]
fn padding_is_capped_at_mtu() {
    let (mut client, _) = established();
    client.set_mtu(1420);
    let full = vec![0u8; 1420];
    assert_eq!(client.seal_transport(&full).unwrap().len(), 16 + 1420 + 16);
    let odd = vec![0u8; 1001];
    assert_eq!(client.seal_transport(&odd).unwrap().len(), 16 + 1008 + 16);
    client.set_mtu(0);
    assert_eq!(client.seal_transport(&full).unwrap().len(), 16 + 1424 + 16);
}

#[test]
fn tai64n_rounds_nanoseconds_and_stays_monotonic() {
    let mut g = Tai64nGenerator::default();
    let first = g.next();
    let nanos = u32::from_be_bytes(first[8..12].try_into().unwrap());
    assert_eq!(nanos & 0x03FF_FFFF, 0);
    let mut prev = first;
    for _ in 0..50 {
        let n = g.next();
        assert!(n > prev);
        prev = n;
    }
}

#[test]
fn anti_replay_window_boundaries_and_would_accept() {
    let mut ar = AntiReplay::default();
    assert!(ar.check_and_update(10_000));
    assert!(ar.would_accept(10_000 - 8127));
    assert!(!ar.would_accept(10_000 - 8128));
    assert!(!ar.would_accept(10_000), "duplicate");
    assert!(ar.check_and_update(10_000 - 8127));
    assert!(!ar.would_accept(10_000 - 8127));
    assert!(!ar.check_and_update(10_000 - 8128));
    // shift by a multiple of 64 keeps older bits
    assert!(ar.check_and_update(10_000 + 64));
    assert!(!ar.check_and_update(10_000));
    // jump past the window clears it
    assert!(ar.check_and_update(1_000_000));
    assert!(!ar.would_accept(10_000));
    assert!(!ar.would_accept(REJECT_AFTER_MESSAGES));
    assert!(!ar.check_and_update(REJECT_AFTER_MESSAGES));
}

#[test]
fn replay_precheck_rejects_duplicate_before_decrypt() {
    let (mut client, mut server) = established();
    let pkt = build_udp_packet(
        "10.0.0.2:1".parse().unwrap(),
        "10.0.0.1:2".parse().unwrap(),
        b"dup",
    )
    .unwrap();
    let wire = client.seal_transport(&pkt).unwrap();
    assert!(server.open_transport(&wire).unwrap().is_some());
    assert!(server.open_transport(&wire).is_err());
}

#[test]
fn only_initiator_rekeys_by_time() {
    let (client, server) = established();
    let later = Instant::now() + Duration::from_secs(125);
    assert!(client.current.as_ref().unwrap().needs_rekey(later));
    let resp_session = server.current.as_ref().or(server.next.as_ref()).unwrap();
    assert!(
        !resp_session.needs_rekey(later),
        "responder must not rekey by time"
    );
}

#[test]
fn idle_tunnel_does_not_rekey_but_active_does() {
    let (mut client, _server) = established();
    let later = Instant::now() + Duration::from_secs(125);
    assert!(!client.rekey_wanted(later), "idle tunnel must just expire");
    // Persistent keepalive keeps the tunnel alive.
    client.keepalive = Some(Duration::from_secs(25));
    assert!(client.rekey_wanted(later));
    client.keepalive = None;
    assert!(
        !client.rekey_wanted(Instant::now()),
        "session is still young"
    );
}

#[test]
fn handshake_attempt_gives_up_after_rekey_attempt_time() {
    let (mut client, _, _, _) = peer_pair([0; 32]);
    let t0 = Instant::now();
    assert!(client.needs_handshake(t0));
    client.initiate_handshake().unwrap();
    assert!(!client.needs_handshake(t0 + Duration::from_secs(1)));
    // After REKEY_TIMEOUT (+ up to 333 ms jitter) a retry is due.
    assert!(client.needs_handshake(t0 + Duration::from_secs(6)));
    assert!(!client.attempt_expired(t0 + Duration::from_secs(60)));
    let late = t0 + REKEY_ATTEMPT_TIME + Duration::from_secs(1);
    assert!(client.attempt_expired(late));
    assert!(!client.needs_handshake(late), "must stop retransmitting");
    client.reset_attempt();
    assert!(client.needs_handshake(late));
}

#[test]
fn owned_indexes_and_pruning() {
    let (mut client, _, _, _) = peer_pair([0; 32]);
    let (_, a) = client.initiate_handshake().unwrap();
    let (_, b) = client.initiate_handshake().unwrap();
    assert!(
        !client.owns_index(a),
        "replaced pending index must be released"
    );
    assert!(client.owns_index(b));
    let mut map = std::collections::HashMap::new();
    map.insert(a, 0usize);
    map.insert(b, 0usize);
    map.insert(77, 1usize);
    prune_indexes(&mut map, |p, i| p == 0 && client.owns_index(i));
    assert_eq!(map.len(), 1);
    assert!(map.contains_key(&b));
}

#[test]
fn established_session_expiry_releases_index() {
    let (mut client, _server) = established();
    let idx = client.current.as_ref().unwrap().local_index;
    assert!(client.owns_index(idx));
    client.expire_sessions(Instant::now() + Duration::from_secs(200));
    assert!(!client.owns_index(idx));
}

#[test]
fn initiation_flood_from_one_peer_is_rejected() {
    let (mut client, mut server, s_priv, s_pub) = peer_pair([3; 32]);
    let (i1, _) = client.initiate_handshake().unwrap();
    let (i2, _) = client.initiate_handshake().unwrap();
    let p1 = parse_handshake_initiation(&s_priv, &s_pub, &i1).unwrap();
    let p2 = parse_handshake_initiation(&s_priv, &s_pub, &i2).unwrap();
    assert!(server.accept_initiation(p1).is_ok());
    assert!(
        server.accept_initiation(p2).is_err(),
        "second initiation within 20ms"
    );
    std::thread::sleep(HANDSHAKE_INITIATION_RATE + Duration::from_millis(30));
    let (i3, _) = client.initiate_handshake().unwrap();
    let p3 = parse_handshake_initiation(&s_priv, &s_pub, &i3).unwrap();
    assert!(server.accept_initiation(p3).is_ok());
}

#[test]
fn global_handshake_limiter_bounds_burst_and_refills() {
    let t0 = Instant::now();
    let mut lim = HandshakeLimiter::new(t0);
    let allowed = (0..10_000).filter(|_| lim.allow(t0)).count();
    assert!((200..=300).contains(&allowed), "burst allowed: {allowed}");
    assert!(!lim.allow(t0));
    assert!(lim.allow(t0 + Duration::from_secs(1)));
}

#[test]
fn allowed_ips_empty_list_means_nothing_allowed() {
    let (priv_k, _) = generate_keypair().unwrap();
    let (_, peer_pub) = generate_keypair().unwrap();
    let parse = |allowed: serde_json::Value| {
        let mut peer = serde_json::json!({ "publicKey": b64(&peer_pub) });
        if !allowed.is_null() {
            peer["allowedIPs"] = allowed;
        }
        DeviceConfig::parse(
            serde_json::json!({ "secretKey": b64(&priv_k), "peers": [peer] }),
            false,
        )
        .unwrap()
    };
    let empty = parse(serde_json::json!([]));
    assert!(empty.peers[0].allowed_ips.is_empty());
    assert!(
        empty
            .build_allowed_ips()
            .lookup("1.1.1.1".parse().unwrap())
            .is_none()
    );
    // Missing field defaults to all (Go: nil).
    let missing = parse(serde_json::Value::Null);
    assert_eq!(missing.peers[0].allowed_ips.len(), 2);
}

#[test]
fn allowed_ips_duplicate_network_last_insert_wins_and_stays_sorted() {
    let mut t = AllowedIpsTable::default();
    t.insert("10.0.0.0/8".parse().unwrap(), 0);
    t.insert("10.1.0.0/16".parse().unwrap(), 1);
    t.insert("0.0.0.0/0".parse().unwrap(), 2);
    t.insert("10.0.0.0/8".parse().unwrap(), 3);
    assert_eq!(t.lookup("10.9.9.9".parse().unwrap()), Some(3));
    assert_eq!(t.lookup("10.1.2.3".parse().unwrap()), Some(1));
    assert_eq!(t.lookup("8.8.8.8".parse().unwrap()), Some(2));
}

#[test]
fn tcp_flows_bookkeeping_is_released_on_remove() {
    use smoltcp::iface::SocketSet;
    let mut sockets = SocketSet::new(vec![]);
    let h = sockets.add(super::new_tcp_socket());
    let key: (SocketAddr, SocketAddr) = (
        "10.0.0.2:5000".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    );
    let mut flows = TcpFlows::default();
    assert!(flows.can_admit(0));
    flows.insert(key, h, 0);
    assert_eq!(flows.per_peer[&0], 1);
    flows.remove(h);
    assert!(flows.tuples.is_empty() && flows.owners.is_empty());
    assert_eq!(flows.per_peer[&0], 0);
    // Per-peer cap.
    flows.per_peer.insert(0, super::MAX_TCP_PER_PEER);
    assert!(!flows.can_admit(0));
    assert!(flows.can_admit(1));
}

fn tcp_syn_packet(corrupt: bool) -> Vec<u8> {
    use smoltcp::wire::{IpAddress, Ipv4Address, TcpPacket};
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    pkt[20..22].copy_from_slice(&5000u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = 0x02;
    pkt[34..36].copy_from_slice(&1024u16.to_be_bytes());
    TcpPacket::new_unchecked(&mut pkt[20..]).fill_checksum(
        &IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
        &IpAddress::Ipv4(Ipv4Address::new(1, 1, 1, 1)),
    );
    if corrupt {
        pkt[36] ^= 0xff;
    }
    pkt
}

#[test]
fn tcp_syn_requires_valid_checksum() {
    let (src, dst) = parse_tcp_syn(&tcp_syn_packet(false)).expect("valid SYN");
    assert_eq!(src, "10.0.0.2:5000".parse::<SocketAddr>().unwrap());
    assert_eq!(dst, "1.1.1.1:443".parse::<SocketAddr>().unwrap());
    assert!(parse_tcp_syn(&tcp_syn_packet(true)).is_none());
}

#[test]
fn ipv4_fragments_are_not_parsed_as_l4() {
    let mut udp = build_udp_packet(
        "10.0.0.2:1".parse().unwrap(),
        "10.0.0.1:2".parse().unwrap(),
        b"frag",
    )
    .unwrap();
    assert!(parse_udp_packet(&udp).is_some());
    udp[6] = 0x20; // MF set, DF clear
    assert!(parse_udp_packet(&udp).is_none());
    let mut syn = tcp_syn_packet(false);
    syn[6] = 0x00;
    syn[7] = 0x08; // non-zero fragment offset
    assert!(parse_tcp_syn(&syn).is_none());
}

#[test]
fn close_drains_unsent_data_instead_of_rst() {
    use smoltcp::socket::tcp::State;
    assert!(close_should_drain(State::Established, false, 1000, true));
    assert!(close_should_drain(State::CloseWait, true, 0, true));
    assert!(
        !close_should_drain(State::Established, false, 0, true),
        "nothing to drain"
    );
    assert!(
        !close_should_drain(State::Established, true, 10, false),
        "deadline passed"
    );
    assert!(!close_should_drain(State::Closed, true, 10, true));
    assert!(!close_should_drain(State::Listen, true, 10, true));
}
