//! The outbound ClientHello profiles against OpenSSL, which checks every
//! extension and key share it is offered.

use std::io::BufRead;
use std::process::{Command, Stdio};

use rustls::client::ClientHelloProfile;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};

use super::*;

async fn handshake_with_openssl(profile: ClientHelloProfile, groups: &str) {
    let directory = std::env::temp_dir().join(format!("xrust-profile-{}", Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
    let (cert, key) = (directory.join("cert.pem"), directory.join("key.pem"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    // Reserve a port, then hand it to s_server. The port is free again for a
    // moment in between, so another test can take it; retry with a new one.
    let mut spawned = None;
    for _ in 0..10 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut server = Command::new("openssl")
            .args([
                "s_server", "-tls1_3", "-naccept", "1", "-www", "-groups", groups,
            ])
            .args(["-accept", &port.to_string(), "-cert"])
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl is required");
        let mut lines = std::io::BufReader::new(server.stdout.take().unwrap()).lines();
        if lines.any(|line| line.unwrap().starts_with("ACCEPT")) {
            spawned = Some((port, server, lines));
            break;
        }
        let _ = server.kill();
        let _ = server.wait();
    }
    let (port, mut server, lines) = spawned.expect("openssl s_server did not start listening");
    std::thread::spawn(move || lines.for_each(drop));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&cert).unwrap())
        .unwrap();
    let mut provider = rustls_aws_lc_rs::DEFAULT_PROVIDER;
    if !profile.offers_mlkem() {
        let filtered: Vec<_> = provider
            .kx_groups
            .iter()
            .copied()
            .filter(|g| g.name() != rustls::crypto::kx::NamedGroup::X25519MLKEM768)
            .collect();
        provider.kx_groups = std::borrow::Cow::Owned(filtered);
    }
    let mut config = rustls::ClientConfig::builder(Arc::new(provider))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    config.client_hello_profile = profile;
    config.alpn_protocols = vec![b"h2".as_slice().into(), b"http/1.1".as_slice().into()];
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("example.test").unwrap();
    let result = timeout(
        Duration::from_secs(10),
        TlsStream::connect(socket, Arc::new(config), name),
    )
    .await
    .unwrap();
    let _ = server.kill();
    let _ = server.wait();
    std::fs::remove_dir_all(directory).unwrap();
    result.map(drop).unwrap();
}

fn openssl_supports_mlkem() -> bool {
    Command::new("openssl")
        .args(["list", "-kem-algorithms"])
        .output()
        .is_ok_and(|out| {
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("X25519MLKEM768")
        })
}

#[tokio::test]
async fn every_profile_is_accepted_by_openssl() {
    use ClientHelloProfile::{
        Chrome, Chrome120, Edge, Edge85, Firefox, Firefox120, Ios14, Safari, Safari16, XrayChrome,
        XrayFirefox,
    };
    let primary_groups = if openssl_supports_mlkem() {
        "X25519MLKEM768:X25519"
    } else {
        "X25519"
    };
    for profile in [
        Chrome,
        Safari,
        Edge,
        Firefox,
        XrayChrome,
        XrayFirefox,
        Chrome120,
        Firefox120,
        Safari16,
        Ios14,
        Edge85,
    ] {
        let groups = if profile.offers_mlkem() {
            primary_groups
        } else {
            "X25519"
        };
        handshake_with_openssl(profile, groups).await;
        // P-256 is offered without a key share, so this goes through a retry.
        handshake_with_openssl(profile, "P-256").await;
    }
}
