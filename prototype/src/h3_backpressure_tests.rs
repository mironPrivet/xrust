//! The HTTP/3 library must let QUIC's flow control hold a fast sender back.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use bytes::{Buf, Bytes};

use crate::quic;
use crate::udpmask::UdpMask;

const WINDOW: u32 = 256 * 1024;
const FRAME: usize = 1000;
const FRAMES: usize = 4000;

#[tokio::test]
async fn a_slow_reader_holds_the_sender_to_the_window() {
    let key = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
    let certificates = quic::Certificates::new(
        quic::Certificate {
            certificate: Some(key.cert.pem().lines().map(str::to_owned).collect()),
            certificate_file: None,
            key: Some(
                key.signing_key
                    .serialize_pem()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
            ),
            key_file: None,
            ocsp_stapling: 0,
            one_time_loading: true,
        },
        false,
    )
    .unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(WINDOW.into())
        .receive_window(WINDOW.into());
    let server = quic::server_config(Arc::new(certificates), b"h3", transport).unwrap();
    let server = quic::listen_with(
        "127.0.0.1:0".parse().unwrap(),
        server,
        &UdpMask::default(),
        0,
        "",
        false,
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.cert.der());
    let crypto = quic::client_crypto(
        vec![pin.as_ref().try_into().unwrap()],
        || Ok(Vec::new()),
        b"h3",
    )
    .unwrap();

    let sent = Arc::new(AtomicUsize::new(0));
    let counted = sent.clone();
    let client = tokio::spawn(async move {
        let config = quinn::ClientConfig::new(crypto);
        let connection = quic::connect(address, "a.test", config, &UdpMask::default(), 0, "")
            .await
            .unwrap();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        tokio::spawn(async move { driver.wait_idle().await });
        let request = http::Request::post("https://a.test/").body(()).unwrap();
        let mut stream = sender.send_request(request).await.unwrap();
        for _ in 0..FRAMES {
            stream.send_data(Bytes::from(vec![7; FRAME])).await.unwrap();
            counted.fetch_add(FRAME, Relaxed);
        }
        stream.finish().await.unwrap();
        // Held until the server has read it all.
        let _ = stream.recv_response().await;
    });

    let connection = server.accept().await.unwrap().await.unwrap();
    let mut http: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .build(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let resolver = http.accept().await.unwrap().unwrap();
    let (_, mut stream) = resolver.resolve_request().await.unwrap();
    let (mut read, mut worst) = (0, 0);
    let mut frames = 0;
    while let Some(data) = stream.recv_data().await.unwrap() {
        read += data.remaining();
        frames += 1;
        if frames % 64 == 0 {
            // Slower than the sender.
            tokio::time::sleep(Duration::from_millis(2)).await;
            worst = worst.max(sent.load(Relaxed).saturating_sub(read));
        }
    }
    assert_eq!(read, FRAMES * FRAME);
    // The window, what quinn buffers on the sending side, and some slack.
    assert!(
        worst < 4 * WINDOW as usize,
        "sender ran {worst} bytes ahead"
    );
    client.abort();
}
