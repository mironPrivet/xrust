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

fn b64(key: &[u8; 32]) -> String {
    STANDARD.encode(key)
}

fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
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
    assert!(!ar.check_and_update(500)); // too old (> 2048 behind)
    assert!(ar.check_and_update(2999));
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
    if !Path::new(&bin).exists() {
        eprintln!("skipping Go Xray interop test: {bin} not found");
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
    if !Path::new(&bin).exists() {
        eprintln!("skipping Go Xray interop test: {bin} not found");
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
        start.elapsed() < Duration::from_secs(1),
        "WireGuard recovery took {:?}",
        start.elapsed()
    );

    services.abort_all();
    echo_task.abort();
}
