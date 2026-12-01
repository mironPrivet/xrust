use std::{
    future::{Future, poll_fn},
    io,
    net::IpAddr,
    time::Duration,
};

use std::sync::Arc;

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Method, Request, Response};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::bdp;

/// Receive window of a stream until the estimator finds the path needs more.
const WINDOW: u32 = 1 << 20;
const CHUNK: usize = 16 * 1024;
/// Payload per Hunk; the gRPC prefix and protobuf header take the rest of a frame.
const HUNK_DATA: usize = CHUNK - 16;
const MAX_MESSAGE: usize = 1024 * 1024;
const IDLE: Duration = Duration::from_secs(120);
static STREAM_SLOTS: Semaphore = Semaphore::const_new(1024);

/// The two method paths of a service name, as Xray derives them.
pub fn paths(service_name: &str) -> (String, String) {
    // Go's url.PathEscape.
    let escape = |text: &str| {
        let mut out = String::new();
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&byte) {
                out.push(char::from(byte));
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    };
    let Some(custom) = service_name.strip_prefix('/') else {
        let service = escape(service_name);
        return (format!("/{service}/Tun"), format!("/{service}/TunMulti"));
    };
    // "/a/b/Name|Multi" names the whole path.
    let (service, methods) = custom.rsplit_once('/').unwrap_or(("", custom));
    let service = service.split('/').map(escape).collect::<Vec<_>>().join("/");
    let mut methods = methods.split('|');
    let single = methods.next().unwrap_or_default();
    let multi = methods.next().unwrap_or(single);
    (
        format!("/{service}/{}", escape(single)),
        format!("/{service}/{}", escape(multi)),
    )
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    service_name: String,
    #[serde(default, rename = "multiMode")]
    _multi_mode: bool,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.service_name.len() <= 128, "gRPC serviceName is too long");
        Ok(())
    }
}

#[derive(Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}

#[derive(Message)]
struct MultiHunk {
    #[prost(bytes = "bytes", repeated, tag = "1")]
    data: Vec<Bytes>,
}

pub fn server_builder() -> h2::server::Builder {
    // No stream limit, as in grpc-go: a client holds one connection for every flow.
    // The windows start here and follow the bandwidth-delay product (see `bdp`).
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(WINDOW)
        // Wider than one stream, so a stalled flow cannot starve the others.
        .initial_connection_window_size(4 * WINDOW)
        .max_header_list_size(16 * 1024);
    builder
}

pub async fn serve<S, F, R>(
    stream: S,
    settings: &Settings,
    trusted_proxy: bool,
    handle: F,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Fn(DuplexStream, Option<IpAddr>) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut connection =
        timeout(crate::CONNECT_TIMEOUT, server_builder().handshake(stream)).await??;
    let mut tunnels = JoinSet::new();
    let received = Arc::new(bdp::Received::default());
    let (grown, mut window) = watch::channel(WINDOW);
    // Aborted with the connection: it is dropped when this function returns.
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(ping_pong, received.clone(), WINDOW, grown, None));
    }
    let mut growing = true;
    // A window that waits for the peer to acknowledge the previous SETTINGS.
    let mut unsent = None;
    let (single, multi) = paths(&settings.service_name);
    loop {
        // h2 allows one SETTINGS in flight; the only error here is that one still is.
        if unsent.is_some_and(|size| connection.set_initial_window_size(size).is_ok()) {
            unsent = None;
        }
        let request = tokio::select! {
            request = connection.accept() => request,
            changed = window.changed(), if growing => {
                if changed.is_ok() {
                    let size = *window.borrow_and_update();
                    // h2 returns stream and connection capacity together, so the connection
                    // needs room beyond one stalled stream.
                    connection.set_target_window_size(size + 3 * WINDOW);
                    unsent = Some(size);
                } else {
                    growing = false;
                }
                continue;
            }
            _ = tokio::time::sleep(bdp::SETTINGS_RETRY), if unsent.is_some() => continue,
            _ = tunnels.join_next(), if !tunnels.is_empty() => continue,
            _ = tokio::time::sleep(IDLE), if tunnels.is_empty() => return Ok(()),
        };
        let Some(request) = request else {
            return Ok(());
        };
        let (request, mut response): (Request<RecvStream>, _) = request?;
        let valid_type = request
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value == "application/grpc" || value.starts_with("application/grpc+")
            });
        if request.method() != Method::POST || !valid_type {
            let _ = response.send_response(Response::builder().status(415).body(())?, true);
            continue;
        }
        let path = request.uri().path();
        let is_multi = path == multi;
        if path != single && !is_multi {
            let _ = response.send_response(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12")
                    .body(())?,
                true,
            );
            continue;
        }
        let Ok(slot) = STREAM_SLOTS.try_acquire() else {
            let _ = response.send_response(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "8")
                    .body(())?,
                true,
            );
            continue;
        };
        let Ok(send) = response.send_response(
            Response::builder()
                .header("content-type", "application/grpc")
                .body(())?,
            false,
        ) else {
            continue;
        };
        let forwarded = if trusted_proxy {
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok())
        } else {
            None
        };
        let (local, remote) = tokio::io::duplex(CHUNK * 2);
        let run = handle(local, forwarded);
        let received = received.clone();
        tunnels.spawn(async move {
            let _slot = slot;
            let _ = tokio::join!(
                run,
                relay(request.into_body(), send, remote, is_multi, &received)
            );
        });
    }
}

async fn relay(
    mut recv: RecvStream,
    mut send: SendStream<Bytes>,
    stream: DuplexStream,
    multi: bool,
    arrived: &bdp::Received,
) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(stream);
    let mut pending = Bytes::new();
    let mut received = BytesMut::new();
    let receive = async {
        loop {
            let mut header = [0; 5];
            if !read_exact(&mut recv, &mut pending, &mut header, arrived).await? {
                break;
            }
            ensure!(header[0] == 0, "compressed gRPC frame");
            let size = u32::from_be_bytes(header[1..].try_into()?) as usize;
            ensure!(size <= MAX_MESSAGE, "oversized gRPC frame");
            // The previous body is gone by now, so this reuses its allocation.
            received.resize(size, 0);
            ensure!(
                read_exact(&mut recv, &mut pending, &mut received, arrived).await?,
                "truncated gRPC body"
            );
            let body = received.split().freeze();
            if multi {
                for bytes in MultiHunk::decode(body)?.data {
                    output.write_all(&bytes).await?;
                }
            } else {
                output.write_all(&Hunk::decode(body)?.data).await?;
            }
        }
        output.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    let result = {
        let transmit = async {
            let mut data = vec![0; HUNK_DATA];
            let mut frames = BytesMut::new();
            loop {
                let n = input.read(&mut data).await?;
                if n == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                put_hunk(&mut frames, &data[..n]);
                send_frame(&mut send, frames.split().freeze()).await?;
            }
        };
        tokio::pin!(transmit);
        tokio::select! {
            result = &mut transmit => result,
            result = receive => match result {
                Ok(()) => transmit.await,
                Err(error) => Err(error),
            },
        }
    };
    let mut trailers = HeaderMap::new();
    trailers.insert(
        "grpc-status",
        if result.is_ok() { "0" } else { "13" }.parse()?,
    );
    let _ = send.send_trailers(trailers);
    result
}

/// The client's half of a `Tun` call: the mirror of `relay`.
pub async fn client_relay(
    response: h2::client::ResponseFuture,
    mut send: SendStream<Bytes>,
    stream: DuplexStream,
    multi: bool,
    arrived: &bdp::Received,
) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(stream);
    let transmit = async {
        let mut data = vec![0; HUNK_DATA];
        let mut frames = BytesMut::new();
        loop {
            let n = input.read(&mut data).await?;
            if n == 0 {
                send.send_data(Bytes::new(), true)?;
                return Ok::<(), anyhow::Error>(());
            }
            put_hunk(&mut frames, &data[..n]);
            send_frame(&mut send, frames.split().freeze()).await?;
        }
    };
    // A Go server answers only once it has something to say.
    let receive = async {
        let response = response.await?;
        ensure!(
            response.status() == http::StatusCode::OK,
            "gRPC call refused: {}",
            response.status()
        );
        let mut recv = response.into_body();
        let mut pending = Bytes::new();
        let mut received = BytesMut::new();
        loop {
            let mut header = [0; 5];
            if !read_exact(&mut recv, &mut pending, &mut header, arrived).await? {
                break;
            }
            ensure!(header[0] == 0, "compressed gRPC frame");
            let size = u32::from_be_bytes(header[1..].try_into()?) as usize;
            ensure!(size <= MAX_MESSAGE, "oversized gRPC frame");
            received.resize(size, 0);
            ensure!(
                read_exact(&mut recv, &mut pending, &mut received, arrived).await?,
                "truncated gRPC body"
            );
            let body = received.split().freeze();
            if multi {
                for bytes in MultiHunk::decode(body)?.data {
                    output.write_all(&bytes).await?;
                }
            } else {
                output.write_all(&Hunk::decode(body)?.data).await?;
            }
        }
        output.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(transmit, receive);
    tokio::select! {
        result = &mut receive => result,
        result = &mut transmit => match result {
            Ok(()) => receive.await,
            Err(error) => Err(error),
        },
    }
}

/// gRPC prefix and `Hunk { data = 1 }`, written into a reused buffer. A single
/// repeated bytes field is wire-identical, so this also serves TunMulti.
fn put_hunk(frame: &mut BytesMut, data: &[u8]) {
    let length = 1 + prost::length_delimiter_len(data.len()) + data.len();
    frame.reserve(5 + length);
    frame.extend_from_slice(&[0]);
    frame.extend_from_slice(&(length as u32).to_be_bytes());
    frame.extend_from_slice(&[0x0a]);
    // The reservation above leaves room, so encoding cannot fail.
    let _ = prost::encode_length_delimiter(data.len(), frame);
    frame.extend_from_slice(data);
}

async fn read_exact(
    recv: &mut RecvStream,
    pending: &mut Bytes,
    target: &mut [u8],
    arrived: &bdp::Received,
) -> Result<bool> {
    let mut offset = 0;
    while offset < target.len() {
        if pending.is_empty() {
            let Some(data) = recv.data().await else {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            };
            *pending = data?;
            arrived.add(pending.len());
        }
        let n = (target.len() - offset).min(pending.len());
        target[offset..offset + n].copy_from_slice(&pending[..n]);
        offset += n;
        pending.advance(n);
        recv.flow_control().release_capacity(n)?;
    }
    Ok(true)
}

async fn send_frame(send: &mut SendStream<Bytes>, mut frame: Bytes) -> Result<()> {
    while !frame.is_empty() {
        send.reserve_capacity(frame.len());
        let n = if send.capacity() != 0 {
            send.capacity()
        } else {
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(n) => n?,
                None => return Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
            }
        };
        if n != 0 {
            send.send_data(frame.split_to(n.min(frame.len())), false)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    #[test]
    fn a_hunk_is_encoded_as_protobuf_would() {
        for size in [1, 127, 128, HUNK_DATA] {
            let data = vec![7; size];
            let mut frame = BytesMut::new();
            put_hunk(&mut frame, &data);
            let hunk = Hunk {
                data: Bytes::from(data),
            };
            let mut expected = vec![0];
            expected.extend((hunk.encoded_len() as u32).to_be_bytes());
            hunk.encode(&mut expected).unwrap();
            assert_eq!(frame.as_ref(), expected);
        }
    }

    // One tunnel read must fit one HTTP/2 DATA frame, or a tiny second frame
    // (and with TCP_NODELAY a tiny packet) follows every full one.
    #[test]
    fn a_full_hunk_fits_one_http2_frame() {
        let hunk = Hunk {
            data: Bytes::from(vec![0; HUNK_DATA]),
        };
        assert!(5 + hunk.encoded_len() <= 16_384);
    }
}

#[cfg(test)]
mod path_tests {
    #[test]
    fn service_names_map_to_xray_paths() {
        let paths = super::paths;
        assert_eq!(paths("tun"), ("/tun/Tun".into(), "/tun/TunMulti".into()));
        assert_eq!(paths(""), ("//Tun".into(), "//TunMulti".into()));
        assert_eq!(paths("a b/c").0, "/a%20b%2Fc/Tun");
        assert_eq!(paths("/x/y/One|Two"), ("/x/y/One".into(), "/x/y/Two".into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream as Pipe;

    async fn write_frame(peer: &mut Pipe, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        peer.write_all(&frame).await.unwrap();
    }

    async fn read_frame(peer: &mut Pipe) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0; 9];
        peer.read_exact(&mut head).await.unwrap();
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0; size];
        peer.read_exact(&mut payload).await.unwrap();
        let stream = u32::from_be_bytes(head[5..].try_into().unwrap());
        (head[3], head[4], stream, payload)
    }

    // The window may have to grow while the peer has not acknowledged the previous
    // SETTINGS. That must wait, not end the connection and every tunnel on it.
    #[tokio::test]
    async fn a_window_growing_before_the_settings_ack_keeps_the_connection() {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const SETTINGS: u8 = 4;
        const PING: u8 = 6;
        const WINDOW_UPDATE: u8 = 8;
        let (mut peer, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let settings = Settings {
                service_name: "s".into(),
                ..Settings::default()
            };
            serve(server, &settings, false, |mut tunnel, _| async move {
                tokio::io::copy(&mut tunnel, &mut tokio::io::sink()).await?;
                Ok(())
            })
            .await
        });
        peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
        write_frame(&mut peer, SETTINGS, 0, 0, &[]).await;
        let mut headers = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/s/Tun"),
            (":authority", "h"),
            ("content-type", "application/grpc"),
        ] {
            headers.extend([0, name.len() as u8]);
            headers.extend(name.bytes());
            headers.push(value.len() as u8);
            headers.extend(value.bytes());
        }
        write_frame(&mut peer, HEADERS, 4, 1, &headers).await;
        let mut message = BytesMut::new();
        put_hunk(&mut message, &[7; 8000]);
        // Enough within one ping for the estimator to grow the 1 MiB window.
        let (mut left, mut credit, mut ping) = (message.repeat(120), 65_535usize, None);
        while !left.is_empty() || ping.is_none() {
            while credit > 0 && !left.is_empty() {
                let size = left.len().min(credit).min(16_384);
                write_frame(&mut peer, DATA, 0, 1, &left[..size]).await;
                left.drain(..size);
                credit -= size;
            }
            if left.is_empty() && ping.is_some() {
                break;
            }
            // The server's SETTINGS is deliberately never acknowledged.
            let (kind, flags, stream, payload) = read_frame(&mut peer).await;
            if kind == WINDOW_UPDATE && stream == 1 {
                credit += u32::from_be_bytes(payload.try_into().unwrap()) as usize;
            } else if kind == PING && flags == 0 {
                ping = Some(payload);
            }
        }
        write_frame(&mut peer, PING, 1, 0, &ping.unwrap()).await;
        // A live connection still answers a ping of ours.
        write_frame(&mut peer, PING, 0, 0, b"alive???").await;
        let answered = timeout(Duration::from_secs(5), async {
            loop {
                let mut head = [0; 9];
                if peer.read_exact(&mut head).await.is_err() {
                    return false;
                }
                let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let mut payload = vec![0; size];
                if peer.read_exact(&mut payload).await.is_err() {
                    return false;
                }
                if head[3] == PING && head[4] == 1 && payload == b"alive???" {
                    return true;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        if server.is_finished() {
            panic!("the connection ended: {:?}", server.await.unwrap().err());
        }
        assert!(answered);
    }
}
