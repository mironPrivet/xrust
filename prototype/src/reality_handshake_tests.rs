//! REALITY accept against an in-process cover site. The site is rustls, which
//! sends its whole flight as one large record.

use std::borrow::Cow;

use aws_lc_rs::agreement::{PrivateKey, X25519};
use aws_lc_rs::encoding::AsBigEndian;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{CryptoProvider, Identity};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls_aws_lc_rs::kx_group;
use rustls_aws_lc_rs::reality::{RealityServerVerifier, RealitySessionIdConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const NAME: &str = "example.test";

fn provider(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    let mut provider = rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER.clone();
    provider.kx_groups = Cow::Owned(groups.to_vec());
    Arc::new(provider)
}

enum Client {
    /// Built here, offering these groups.
    Groups(Vec<&'static dyn SupportedKxGroup>),
    /// The core's own VLESS outbound, connecting twice with one configuration.
    Outbound,
}

async fn handshake(client_kind: Client, site_groups: &[&'static dyn SupportedKxGroup]) {
    // Enough names that the site's one record has room for REALITY's flight.
    let mut names = vec![NAME.to_owned()];
    names.extend((0..40).map(|index| format!("padding-{index:02}.{NAME}")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let site_config = Arc::new(
        rustls::ServerConfig::builder(provider(site_groups))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                key,
            )
            .unwrap(),
    );
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = RealityTarget::Address(site.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((socket, _)) = site.accept().await {
            let config = site_config.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = TlsStream::accept(socket, config, Vec::new()).await {
                    let _ = tls.read(&mut [0; 64]).await;
                }
            });
        }
    });

    let private = PrivateKey::generate(&X25519).unwrap();
    let private_text = URL_SAFE_NO_PAD.encode(
        AsBigEndian::<aws_lc_rs::encoding::Curve25519SeedBin>::as_be_bytes(&private)
            .unwrap()
            .as_ref(),
    );
    let public_text = URL_SAFE_NO_PAD.encode(private.compute_public_key().unwrap());
    let (tls, verifier) = config::reality_tls(
        &private_text,
        &["01".to_owned()],
        vec![NAME.to_owned()],
        [0; 3],
        [255; 3],
        Duration::from_secs(60),
        None,
        false,
    )
    .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let outbound = matches!(client_kind, Client::Outbound);
    let client = match client_kind {
        Client::Groups(groups) => {
            let client_provider = provider(&groups);
            let fallback = rustls::client::WebPkiServerVerifier::new_without_revocation(
                Arc::new(roots),
                client_provider.signature_verification_algorithms,
            );
            let mut client = rustls::ClientConfig::builder(client_provider)
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(RealityServerVerifier::new(Arc::new(
                    fallback,
                ))))
                .with_no_client_auth()
                .unwrap();
            RealitySessionIdConfig::from_xray_fields([26, 11, 9], "01", &public_text)
                .unwrap()
                .install_into(&mut client)
                .unwrap();
            Arc::new(client)
        }
        Client::Outbound => outbound_client(&public_text),
    };
    let connections = if outbound { 2 } else { 1 };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = async {
        for connection in 0..connections {
            let (socket, peer) = listener.accept().await.unwrap();
            if outbound {
                let shares = offered_shares(&peek_hello(&socket).await);
                assert!(
                    shares.contains(&0x11ec),
                    "connection {connection} offers {shares:x?}"
                );
            }
            let site = RealitySite {
                fragment: None,
                target: &target,
                proxy_version: 0,
                limits: Default::default(),
                peer,
                listener: address,
            };
            let mut stream = accept_reality(socket, &site, &tls, &verifier, &Default::default())
                .await
                .unwrap()
                .expect("the client was handed to the cover site");
            let mut ping = [0; 4];
            stream.read_exact(&mut ping).await.unwrap();
            stream.write_all(&ping).await.unwrap();
            stream.flush().await.unwrap();
        }
    };
    let client = async {
        for _ in 0..connections {
            let socket = TcpStream::connect(address).await.unwrap();
            let name = ServerName::try_from(NAME).unwrap();
            let mut stream = TlsStream::connect(socket, client.clone(), name)
                .await
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut pong = [0; 4];
            stream.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"ping");
        }
    };
    timeout(Duration::from_secs(20), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn accepts_a_client_with_only_the_hybrid_share() {
    handshake(
        Client::Groups(vec![kx_group::X25519MLKEM768]),
        &[kx_group::X25519MLKEM768, kx_group::X25519],
    )
    .await;
}

#[tokio::test]
async fn imitates_a_site_that_only_speaks_x25519() {
    handshake(
        Client::Groups(vec![kx_group::X25519MLKEM768, kx_group::X25519]),
        &[kx_group::X25519],
    )
    .await;
}

#[tokio::test]
async fn accepts_an_old_client_without_ml_kem() {
    handshake(
        Client::Groups(vec![kx_group::X25519]),
        &[kx_group::X25519MLKEM768, kx_group::X25519],
    )
    .await;
}

// Remembering the group a server picked drops the post-quantum share from the next
// ClientHello, and a Go REALITY server then treats the client as a stranger. It shows
// with a cover site that lacks X25519MLKEM768, as many do.
#[tokio::test]
async fn the_outbound_offers_ml_kem_on_every_connection() {
    handshake(Client::Outbound, &[kx_group::X25519]).await;
}

async fn check_client_version(
    client_ver: [u8; 3],
    min_ver: [u8; 3],
    max_ver: [u8; 3],
    expect_accepted: bool,
) {
    let mut names = vec![NAME.to_owned()];
    names.extend((0..40).map(|index| format!("padding-{index:02}.{NAME}")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let site_config = Arc::new(
        rustls::ServerConfig::builder(provider(&[kx_group::X25519]))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                key,
            )
            .unwrap(),
    );
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = RealityTarget::Address(site.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((socket, _)) = site.accept().await {
            let config = site_config.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = TlsStream::accept(socket, config, Vec::new()).await {
                    let mut buf = [0; 4];
                    if tls.read_exact(&mut buf).await.is_ok() {
                        let _ = tls.write_all(b"site").await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });

    let private = PrivateKey::generate(&X25519).unwrap();
    let private_text = URL_SAFE_NO_PAD.encode(
        AsBigEndian::<aws_lc_rs::encoding::Curve25519SeedBin>::as_be_bytes(&private)
            .unwrap()
            .as_ref(),
    );
    let public_text = URL_SAFE_NO_PAD.encode(private.compute_public_key().unwrap());
    let (tls, verifier) = config::reality_tls(
        &private_text,
        &["01".to_owned()],
        vec![NAME.to_owned()],
        min_ver,
        max_ver,
        Duration::from_secs(60),
        None,
        false,
    )
    .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let client_provider = provider(&[kx_group::X25519]);
    let fallback = rustls::client::WebPkiServerVerifier::new_without_revocation(
        Arc::new(roots),
        client_provider.signature_verification_algorithms,
    );
    let mut client = rustls::ClientConfig::builder(client_provider)
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RealityServerVerifier::new(Arc::new(fallback))))
        .with_no_client_auth()
        .unwrap();
    RealitySessionIdConfig::from_xray_fields(client_ver, "01", &public_text)
        .unwrap()
        .install_into(&mut client)
        .unwrap();
    let client = Arc::new(client);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = async {
        let (socket, peer) = listener.accept().await.unwrap();
        let site = RealitySite {
            fragment: None,
            target: &target,
            proxy_version: 0,
            limits: Default::default(),
            peer,
            listener: address,
        };
        let accepted = accept_reality(socket, &site, &tls, &verifier, &Default::default())
            .await
            .unwrap();
        assert_eq!(accepted.is_some(), expect_accepted);
        if let Some(mut stream) = accepted {
            let mut ping = [0; 4];
            stream.read_exact(&mut ping).await.unwrap();
            stream.write_all(b"real").await.unwrap();
            stream.flush().await.unwrap();
        }
    };
    let client_task = async {
        let socket = TcpStream::connect(address).await.unwrap();
        let name = ServerName::try_from(NAME).unwrap();
        let mut stream = TlsStream::connect(socket, client, name).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, if expect_accepted { b"real" } else { b"site" });
    };
    timeout(Duration::from_secs(20), async {
        tokio::join!(server, client_task)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reality_min_and_max_client_ver_enforce_bounds_and_fallback() {
    let min = [26, 3, 27];
    let max = [26, 11, 9];
    // Below minClientVer -> seamlessly falls back to cover site.
    check_client_version([26, 3, 26], min, max, false).await;
    // Exactly minClientVer -> accepted.
    check_client_version([26, 3, 27], min, max, true).await;
    // Exactly maxClientVer -> accepted.
    check_client_version([26, 11, 9], min, max, true).await;
    // Above maxClientVer -> seamlessly falls back to cover site.
    check_client_version([26, 11, 10], min, max, false).await;
}

fn outbound_client(public_key: &str) -> Arc<rustls::ClientConfig> {
    let outbound = serde_json::from_value(serde_json::json!({
        "tag": "p", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [{
            "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]}]},
        "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
            "serverName": NAME, "fingerprint": "firefox", "shortId": "01",
            "publicKey": public_key}}
    }))
    .unwrap();
    let Ok(crate::egress::Egress::Vless(proxy)) = crate::egress::Egress::compile(outbound) else {
        panic!("VLESS outbound expected");
    };
    proxy.tls_client().unwrap()
}

async fn peek_hello(socket: &TcpStream) -> Vec<u8> {
    let mut hello = vec![0; 8192];
    loop {
        let size = socket.peek(&mut hello).await.unwrap();
        if size >= 5 && size >= 5 + usize::from(u16::from_be_bytes([hello[3], hello[4]])) {
            hello.truncate(size);
            return hello;
        }
        tokio::task::yield_now().await;
    }
}

/// The groups of the key shares a ClientHello record offers.
fn offered_shares(record: &[u8]) -> Vec<u16> {
    let u16_at = |at: usize| u16::from_be_bytes([record[at], record[at + 1]]);
    let size_at = |at: usize| usize::from(u16_at(at));
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(record[at]); // session id
    at += 2 + size_at(at); // cipher suites
    at += 1 + usize::from(record[at]); // compression
    let end = at + 2 + size_at(at);
    at += 2;
    while at < end {
        let size = size_at(at + 2);
        if u16_at(at) == 51 {
            let mut share = at + 4 + 2;
            let mut groups = Vec::new();
            while share < at + 4 + size {
                groups.push(u16_at(share));
                share += 4 + size_at(share + 2);
            }
            return groups;
        }
        at += 4 + size;
    }
    Vec::new()
}

fn outbound_client_with_fp(public_key: &str, fingerprint: &str) -> Arc<rustls::ClientConfig> {
    let outbound = serde_json::from_value(serde_json::json!({
        "tag": "p", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [{
            "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]}]},
        "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
            "serverName": NAME, "fingerprint": fingerprint, "shortId": "01",
            "publicKey": public_key}}
    }))
    .unwrap();
    let Ok(crate::egress::Egress::Vless(proxy)) = crate::egress::Egress::compile(outbound) else {
        panic!("VLESS outbound expected");
    };
    proxy.tls_client().unwrap()
}

/// Parses cipher suites and extension types from a single-record TLS ClientHello.
fn parse_hello_summary(record: &[u8]) -> (Vec<u16>, Vec<u16>) {
    let u16_at = |at: usize| u16::from_be_bytes([record[at], record[at + 1]]);
    let size_at = |at: usize| usize::from(u16_at(at));
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(record[at]); // session id
    let cs_len = size_at(at);
    at += 2;
    let mut ciphers = Vec::with_capacity(cs_len / 2);
    for i in (0..cs_len).step_by(2) {
        ciphers.push(u16_at(at + i));
    }
    at += cs_len;
    at += 1 + usize::from(record[at]); // compression
    let ext_end = at + 2 + size_at(at);
    at += 2;
    let mut exts = Vec::new();
    while at + 4 <= ext_end {
        let etype = u16_at(at);
        let elen = size_at(at + 2);
        exts.push(etype);
        at += 4 + elen;
    }
    (ciphers, exts)
}

#[tokio::test]
async fn all_browser_fingerprints_complete_reality_e2e_and_match_live_wire() {
    let mut names = vec![NAME.to_owned()];
    names.extend((0..40).map(|index| format!("padding-{index:02}.{NAME}")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let site_config = Arc::new(
        rustls::ServerConfig::builder(provider(&[kx_group::X25519MLKEM768, kx_group::X25519]))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate]).unwrap()),
                key,
            )
            .unwrap(),
    );
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = RealityTarget::Address(site.local_addr().unwrap());
    let site_task = tokio::spawn(async move {
        while let Ok((socket, _)) = site.accept().await {
            let config = site_config.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = TlsStream::accept(socket, config, Vec::new()).await {
                    let _ = tls.read(&mut [0; 64]).await;
                }
            });
        }
    });

    let private = PrivateKey::generate(&X25519).unwrap();
    let private_text = URL_SAFE_NO_PAD.encode(
        AsBigEndian::<aws_lc_rs::encoding::Curve25519SeedBin>::as_be_bytes(&private)
            .unwrap()
            .as_ref(),
    );
    let public_b64 = URL_SAFE_NO_PAD.encode(private.compute_public_key().unwrap());
    let (tls, verifier) = config::reality_tls(
        &private_text,
        &["01".to_owned()],
        vec![NAME.to_owned()],
        [0; 3],
        [255; 3],
        Duration::from_secs(60),
        None,
        false,
    )
    .unwrap();
    let post = Arc::new(mimic::PostHandshake::default());

    for fp in ["chrome", "firefox", "safari", "edge"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_cfg = outbound_client_with_fp(&public_b64, fp);
        let target_ref = &target;
        let tls_ref = &tls;
        let verifier_ref = &verifier;
        let post_ref = &post;

        let server_fut = async move {
            let (socket, peer) = listener.accept().await.unwrap();
            let raw = peek_hello(&socket).await;
            let (ciphers, exts) = parse_hello_summary(&raw);
            match fp {
                "chrome" => {
                    assert_eq!(ciphers.len(), 16, "Chrome 156 must send 16 cipher suites");
                    assert!(exts.contains(&0x44cd), "Chrome 156 must send ALPS 0x44cd");
                    assert!(exts.contains(&0xfe0d), "Chrome 156 must send GREASE ECH");
                    assert!(
                        exts.contains(&0x001b),
                        "Chrome 156 must send CompressCertificate"
                    );
                }
                "edge" => {
                    assert_eq!(
                        ciphers.len(),
                        16,
                        "Chromium/Edge 156 must send 16 cipher suites"
                    );
                    assert!(
                        exts.contains(&0x44cd),
                        "Chromium/Edge 156 must send ALPS 0x44cd"
                    );
                    assert!(
                        exts.contains(&0xfe0d),
                        "Chromium/Edge 156 must send GREASE ECH"
                    );
                }
                "firefox" => {
                    assert_eq!(ciphers.len(), 15, "Firefox 161 must send 15 cipher suites");
                    assert!(
                        exts.contains(&0x0023),
                        "Firefox 161 must send session_ticket"
                    );
                    assert!(
                        exts.contains(&0x002d),
                        "Firefox 161 must send psk_key_exchange_modes"
                    );
                    assert!(exts.contains(&0xfe0d), "Firefox 161 must send GREASE ECH");
                    assert_eq!(offered_shares(&raw), vec![0x11ec, 0x001d, 0x0017]);
                }
                "safari" => {
                    assert_eq!(ciphers.len(), 21, "Safari 27.2 must send 21 cipher suites");
                    assert_eq!(&ciphers[1..4], &[0x1302, 0x1303, 0x1301]);
                    assert!(
                        exts.contains(&0x001b),
                        "Safari 27.2 must send CompressCertificate"
                    );
                }
                _ => {}
            }
            let site = RealitySite {
                fragment: None,
                target: target_ref,
                proxy_version: 0,
                limits: Default::default(),
                peer,
                listener: addr,
            };
            let Some(mut stream) = accept_reality(socket, &site, tls_ref, verifier_ref, post_ref)
                .await
                .unwrap()
            else {
                panic!("REALITY server rejected valid client with fingerprint {fp}");
            };
            let mut req = [0u8; 4];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            stream.write_all(b"real").await.unwrap();
            stream.flush().await.unwrap();
        };

        let client_fut = async move {
            let socket = TcpStream::connect(addr).await.unwrap();
            let name = ServerName::try_from(NAME).unwrap();
            let mut stream = TlsStream::connect(socket, client_cfg, name).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"real");
        };

        timeout(Duration::from_secs(15), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    site_task.abort();
}

#[tokio::test]
async fn reality_mldsa65_server_auth_verifies_and_rejects_mismatch() {
    let mut names = vec![NAME.to_owned()];
    // ML-DSA-65 signature is 3309 bytes, so the mimicked target flight must be large enough to hold it.
    names.extend((0..250).map(|index| format!("padding-{index:03}.{NAME}")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let site_config = Arc::new(
        rustls::ServerConfig::builder(provider(&[kx_group::X25519MLKEM768, kx_group::X25519]))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate]).unwrap()),
                key,
            )
            .unwrap(),
    );
    let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = RealityTarget::Address(site_listener.local_addr().unwrap());
    let site_task = tokio::spawn(async move {
        while let Ok((socket, _)) = site_listener.accept().await {
            let config = site_config.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = TlsStream::accept(socket, config, Vec::new()).await {
                    let _ = tls.read(&mut [0; 64]).await;
                }
            });
        }
    });

    let private = PrivateKey::generate(&X25519).unwrap();
    let private_text = URL_SAFE_NO_PAD.encode(
        AsBigEndian::<aws_lc_rs::encoding::Curve25519SeedBin>::as_be_bytes(&private)
            .unwrap()
            .as_ref(),
    );
    let public_b64 = URL_SAFE_NO_PAD.encode(private.compute_public_key().unwrap());
    let pq_good = crate::cli::generate_mldsa65(None).unwrap();
    let pq_wrong = crate::cli::generate_mldsa65(None).unwrap();
    let good_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&pq_good.seed)
        .unwrap()
        .try_into()
        .unwrap();

    let build_client = |verify: &str| {
        let out = crate::egress::Egress::compile(
            serde_json::from_value(serde_json::json!({
                "tag": "out",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{"id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]
                }]},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": NAME,
                        "publicKey": public_b64,
                        "shortId": "0102030405060708",
                        "fingerprint": "chrome",
                        "mldsa65Verify": verify
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let crate::egress::Egress::Vless(vless) = out else {
            panic!("expected Vless");
        };
        vless.tls_client().unwrap()
    };

    let post = Arc::new(mimic::PostHandshake::default());

    // Case 1: matching mldsa65Seed & mldsa65Verify -> handshake succeeds!
    {
        let (tls, verifier) = config::reality_tls(
            &private_text,
            &["0102030405060708".to_owned()],
            vec![NAME.to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(60),
            Some(good_seed),
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_cfg = build_client(&pq_good.verify);
        let site = RealitySite {
            target: &target,
            proxy_version: 0,
            limits: Default::default(),
            fragment: None,
            peer: "127.0.0.1:1".parse().unwrap(),
            listener: addr,
        };
        let server_fut = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = accept_reality(socket, &site, &tls, &verifier, &post)
                .await
                .unwrap()
                .expect("expected valid mldsa65 REALITY session");
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"pqok");
            stream.write_all(b"done").await.unwrap();
            stream.flush().await.unwrap();
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let mut stream =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap())
                    .await
                    .unwrap();
            stream.write_all(b"pqok").await.unwrap();
            stream.flush().await.unwrap();
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"done");
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    // Case 2: mismatched mldsa65Verify -> client MUST reject the server!
    {
        let (tls, verifier) = config::reality_tls(
            &private_text,
            &["0102030405060708".to_owned()],
            vec![NAME.to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(60),
            Some(good_seed),
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_cfg = build_client(&pq_wrong.verify);
        let site = RealitySite {
            target: &target,
            proxy_version: 0,
            limits: Default::default(),
            fragment: None,
            peer: "127.0.0.1:1".parse().unwrap(),
            listener: addr,
        };
        let server_fut = async {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accept_reality(socket, &site, &tls, &verifier, &post).await;
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let res =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap()).await;
            assert!(res.is_err(), "client must reject mismatched mldsa65Verify");
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    // Case 3: server without mldsa65Seed + client requiring mldsa65Verify -> client MUST reject!
    {
        let (tls, verifier) = config::reality_tls(
            &private_text,
            &["0102030405060708".to_owned()],
            vec![NAME.to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(60),
            None,
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_cfg = build_client(&pq_good.verify);
        let site = RealitySite {
            target: &target,
            proxy_version: 0,
            limits: Default::default(),
            fragment: None,
            peer: "127.0.0.1:1".parse().unwrap(),
            listener: addr,
        };
        let server_fut = async {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accept_reality(socket, &site, &tls, &verifier, &post).await;
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let res =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap()).await;
            assert!(
                res.is_err(),
                "client must reject server missing mldsa65 signature"
            );
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    site_task.abort();
}

fn outbound_vless_reality(
    public_key: &str,
    fingerprint: &str,
    require_mlkem: bool,
) -> crate::egress::VlessProxy {
    let outbound = serde_json::from_value(serde_json::json!({
        "tag": "p",
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [{
            "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]}]},
        "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
            "serverName": NAME,
            "fingerprint": fingerprint,
            "shortId": "01",
            "publicKey": public_key,
            "requireMlkem": require_mlkem}}
    }))
    .unwrap();
    let Ok(crate::egress::Egress::Vless(proxy)) = crate::egress::Egress::compile(outbound) else {
        panic!("VLESS outbound expected");
    };
    proxy
}

async fn spawn_cover_site(
    site_groups: &[&'static dyn SupportedKxGroup],
) -> (
    RealityTarget,
    rustls::pki_types::CertificateDer<'static>,
    tokio::task::JoinHandle<()>,
) {
    let mut names = vec![NAME.to_owned()];
    names.extend((0..40).map(|index| format!("padding-{index:02}.{NAME}")));
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let site_config = Arc::new(
        rustls::ServerConfig::builder(provider(site_groups))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                key,
            )
            .unwrap(),
    );
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = RealityTarget::Address(site.local_addr().unwrap());
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = site.accept().await {
            let config = site_config.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = TlsStream::accept(socket, config, Vec::new()).await {
                    let mut buf = [0u8; 4];
                    if tls.read_exact(&mut buf).await.is_ok() {
                        let _ = tls.write_all(b"site").await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });
    (target, certificate, task)
}

fn reality_keypair() -> (String, String) {
    let private = PrivateKey::generate(&X25519).unwrap();
    let private_text = URL_SAFE_NO_PAD.encode(
        AsBigEndian::<aws_lc_rs::encoding::Curve25519SeedBin>::as_be_bytes(&private)
            .unwrap()
            .as_ref(),
    );
    let public_text = URL_SAFE_NO_PAD.encode(private.compute_public_key().unwrap());
    (private_text, public_text)
}

#[tokio::test]
async fn reality_server_require_mlkem_controls_classical_vs_pq_acceptance_and_fallback() {
    use rustls::crypto::kx::NamedGroup;

    let (target, certificate, site_task) =
        spawn_cover_site(&[kx_group::X25519MLKEM768, kx_group::X25519]).await;
    let (private_text, public_text) = reality_keypair();
    let post = Arc::new(mimic::PostHandshake::default());

    let build_group_client = |groups: Vec<&'static dyn SupportedKxGroup>| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let client_provider = provider(&groups);
        let fallback = rustls::client::WebPkiServerVerifier::new_without_revocation(
            Arc::new(roots),
            client_provider.signature_verification_algorithms,
        );
        let mut client = rustls::ClientConfig::builder(client_provider)
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RealityServerVerifier::new(Arc::new(
                fallback,
            ))))
            .with_no_client_auth()
            .unwrap();
        RealitySessionIdConfig::from_xray_fields([26, 11, 9], "01", &public_text)
            .unwrap()
            .install_into(&mut client)
            .unwrap();
        Arc::new(client)
    };

    for (require_mlkem, client_groups, expect_accepted) in [
        // requireMlkem = false (default): accepts both classical X25519 and ML-KEM clients.
        (false, vec![kx_group::X25519], true),
        (
            false,
            vec![kx_group::X25519MLKEM768, kx_group::X25519],
            true,
        ),
        // requireMlkem = true: redirects classical X25519 client seamlessly to fallback site,
        // while accepting ML-KEM clients (hybrid or ML-KEM-only).
        (true, vec![kx_group::X25519], false),
        (true, vec![kx_group::X25519MLKEM768, kx_group::X25519], true),
        (true, vec![kx_group::X25519MLKEM768], true),
    ] {
        let (tls, verifier) = config::reality_tls(
            &private_text,
            &["01".to_owned()],
            vec![NAME.to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(60),
            None,
            require_mlkem,
        )
        .unwrap();
        let client_cfg = build_group_client(client_groups);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_fut = async {
            let (socket, peer) = listener.accept().await.unwrap();
            let site = RealitySite {
                fragment: None,
                target: &target,
                proxy_version: 0,
                limits: Default::default(),
                peer,
                listener: addr,
            };
            let accepted = accept_reality(socket, &site, &tls, &verifier, &post)
                .await
                .unwrap();
            assert_eq!(
                accepted.is_some(),
                expect_accepted,
                "require_mlkem={require_mlkem}"
            );
            if let Some(mut stream) = accepted {
                if require_mlkem {
                    assert_eq!(
                        stream.negotiated_key_exchange_group(),
                        Some(NamedGroup::X25519MLKEM768)
                    );
                }
                let mut ping = [0u8; 4];
                stream.read_exact(&mut ping).await.unwrap();
                stream.write_all(b"real").await.unwrap();
                stream.flush().await.unwrap();
            }
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let mut stream =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap())
                    .await
                    .unwrap();
            if expect_accepted && require_mlkem {
                assert_eq!(
                    stream.negotiated_key_exchange_group(),
                    Some(NamedGroup::X25519MLKEM768)
                );
            }
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(
                &reply,
                if expect_accepted { b"real" } else { b"site" },
                "require_mlkem={require_mlkem}"
            );
        };
        timeout(Duration::from_secs(15), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    site_task.abort();
}

#[tokio::test]
async fn reality_server_require_mlkem_without_fallback_rejects_classical_and_negotiates_mlkem() {
    use rustls::crypto::kx::NamedGroup;

    let (private_text, public_text) = reality_keypair();
    let (tls, _verifier) = config::reality_tls(
        &private_text,
        &["01".to_owned()],
        vec![NAME.to_owned()],
        [0; 3],
        [255; 3],
        Duration::from_secs(60),
        None,
        true,
    )
    .unwrap();

    // Classical X25519-only client must be rejected by verify_client_hello.
    {
        let client_cfg = outbound_client_with_fp(&public_text, "chrome120");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_fut = async {
            let (socket, _) = listener.accept().await.unwrap();
            let res = TlsStream::accept(socket, tls.clone(), Vec::new()).await;
            assert!(
                res.is_err(),
                "server without fallback must reject non-ML-KEM client when requireMlkem=true"
            );
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let res =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap()).await;
            assert!(res.is_err());
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }

    // Hybrid ML-KEM client succeeds and server selects X25519MLKEM768.
    {
        let client_cfg = outbound_client_with_fp(&public_text, "chrome");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_fut = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsStream::accept(socket, tls.clone(), Vec::new())
                .await
                .unwrap();
            assert_eq!(
                stream.negotiated_key_exchange_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).await.unwrap();
            stream.write_all(b"pqok").await.unwrap();
            stream.flush().await.unwrap();
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let mut stream =
                TlsStream::connect(socket, client_cfg, ServerName::try_from(NAME).unwrap())
                    .await
                    .unwrap();
            assert_eq!(
                stream.negotiated_key_exchange_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pqok");
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn reality_client_require_mlkem_accepts_mlkem_and_rejects_classical_downgrade() {
    use rustls::crypto::kx::NamedGroup;

    let (private_text, public_text) = reality_keypair();
    let post = Arc::new(mimic::PostHandshake::default());
    let (tls, verifier) = config::reality_tls(
        &private_text,
        &["01".to_owned()],
        vec![NAME.to_owned()],
        [0; 3],
        [255; 3],
        Duration::from_secs(60),
        None,
        false,
    )
    .unwrap();

    // Case 1: ML-KEM-capable REALITY server -> client with requireMlkem=true succeeds.
    {
        let (target, _cert, site_task) =
            spawn_cover_site(&[kx_group::X25519MLKEM768, kx_group::X25519]).await;
        let proxy = outbound_vless_reality(&public_text, "chrome", true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_fut = async {
            let (socket, peer) = listener.accept().await.unwrap();
            let site = RealitySite {
                fragment: None,
                target: &target,
                proxy_version: 0,
                limits: Default::default(),
                peer,
                listener: addr,
            };
            let mut stream = accept_reality(socket, &site, &tls, &verifier, &post)
                .await
                .unwrap()
                .expect("expected REALITY accept");
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).await.unwrap();
            stream.write_all(b"real").await.unwrap();
            stream.flush().await.unwrap();
        };
        let client_fut = async {
            let socket = TcpStream::connect(addr).await.unwrap();
            let mut stream = proxy.handshake_for_test(socket).await.unwrap();
            assert_eq!(
                stream.negotiated_key_exchange_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"real");
        };
        timeout(Duration::from_secs(15), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .unwrap();
        site_task.abort();
    }

    // Case 2: Server downgrades key exchange to classical X25519 (X25519-only cover site).
    // - requireMlkem=false succeeds (classical fallback preserved).
    // - requireMlkem=true MUST reject the connection!
    {
        let (target, _cert, site_task) = spawn_cover_site(&[kx_group::X25519]).await;
        for (require_mlkem, expect_ok) in [(false, true), (true, false)] {
            let proxy = outbound_vless_reality(&public_text, "chrome", require_mlkem);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_fut = async {
                let (socket, peer) = listener.accept().await.unwrap();
                let site = RealitySite {
                    fragment: None,
                    target: &target,
                    proxy_version: 0,
                    limits: Default::default(),
                    peer,
                    listener: addr,
                };
                if let Ok(Some(mut stream)) =
                    accept_reality(socket, &site, &tls, &verifier, &post).await
                {
                    let mut ping = [0u8; 4];
                    if stream.read_exact(&mut ping).await.is_ok() {
                        let _ = stream.write_all(b"real").await;
                        let _ = stream.flush().await;
                    }
                }
            };
            let client_fut = async {
                let socket = TcpStream::connect(addr).await.unwrap();
                let res = proxy.handshake_for_test(socket).await;
                if expect_ok {
                    let mut stream = res.expect("requireMlkem=false should allow X25519");
                    assert_eq!(
                        stream.negotiated_key_exchange_group(),
                        Some(NamedGroup::X25519)
                    );
                    stream.write_all(b"ping").await.unwrap();
                    stream.flush().await.unwrap();
                    let mut reply = [0u8; 4];
                    stream.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"real");
                } else {
                    let err = res
                        .err()
                        .expect("requireMlkem=true must reject classical X25519 downgrade");
                    assert!(
                        err.to_string().contains("X25519MLKEM768"),
                        "unexpected error: {err}"
                    );
                }
            };
            timeout(Duration::from_secs(15), async {
                tokio::join!(server_fut, client_fut)
            })
            .await
            .unwrap();
        }
        site_task.abort();
    }
}
