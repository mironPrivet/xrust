use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

use crate::egress::{Egress, VlessStream};
use crate::go_router::GoRouter;
use crate::routing::{Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::vision;

pub trait Tunnel: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any> Tunnel for T {}

pub enum Backend {
    Native(Router),
    Go(GoRouter),
}

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub inbound: &'a str,
    pub email: &'a str,
    pub id: Uuid,
    /// The 7th and 8th bytes of a VLESS client's UUID, 0 otherwise.
    pub route: u16,
    pub peer: SocketAddr,
    pub listener: SocketAddr,
}

impl Backend {
    pub async fn open_tcp(
        &self,
        flow: Flow<'_>,
        target: &Target,
        sniffing: &Sniffing,
        detected: &Detected,
    ) -> Result<(Box<dyn Tunnel>, Option<String>)> {
        // Xray's dialer gives TCP alone 16 s; this covers the whole way out, so a
        // lost SYN or DNS packet is retried instead of failing the session.
        const CONNECT: Duration = Duration::from_secs(16);
        // When a balancer has healthy alternatives, bound each individual attempt so
        // a blackholed server fails over quickly instead of stalling the whole 16 s budget.
        const BALANCER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
        const MAX_BALANCER_RETRIES: usize = 2;
        timeout(CONNECT, async {
            match self {
                Self::Native(router) => {
                    let route = router
                        .route(target, "tcp", flow, sniffing, detected)
                        .await?;
                    let mut tried = vec![route.tag.clone()];
                    let has_alt = route
                        .balancer
                        .as_deref()
                        .is_some_and(|b| router.has_balancer_alternative(b, &tried));
                    let started = tokio::time::Instant::now();
                    let first_res = if has_alt {
                        match timeout(
                            BALANCER_ATTEMPT_TIMEOUT,
                            dial_with_source(
                                router,
                                &route.egress,
                                &route.target,
                                &route.addresses,
                                Some(flow.peer),
                            ),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(_) => Err(anyhow::anyhow!(
                                "balanced outbound {:?} dial timed out",
                                route.tag
                            )),
                        }
                    } else {
                        dial_with_source(
                            router,
                            &route.egress,
                            &route.target,
                            &route.addresses,
                            Some(flow.peer),
                        )
                        .await
                    };
                    match first_res {
                        Ok(stream) => {
                            router.report_dial_success(
                                &route.tag,
                                &route.egress,
                                started.elapsed(),
                            );
                            Ok((stream, Some(route.tag)))
                        }
                        Err(first_err) => {
                            router.report_dial_failure(&route.tag, &route.egress);
                            if let Some(balancer_tag) = route.balancer.as_deref() {
                                for _ in 0..MAX_BALANCER_RETRIES {
                                    let Some((alt_tag, alt_egress, alt_addrs)) = router
                                        .pick_balancer_retry(
                                            balancer_tag,
                                            &route.target,
                                            flow.inbound,
                                            &tried,
                                        )
                                        .await
                                    else {
                                        break;
                                    };
                                    tried.push(alt_tag.clone());
                                    let more_alts =
                                        router.has_balancer_alternative(balancer_tag, &tried);
                                    let attempt_started = tokio::time::Instant::now();
                                    let attempt_res = if more_alts {
                                        match timeout(
                                            BALANCER_ATTEMPT_TIMEOUT,
                                            dial_with_source(
                                                router,
                                                &alt_egress,
                                                &route.target,
                                                &alt_addrs,
                                                Some(flow.peer),
                                            ),
                                        )
                                        .await
                                        {
                                            Ok(res) => res,
                                            Err(_) => Err(anyhow::anyhow!(
                                                "balanced outbound {:?} dial timed out",
                                                alt_tag
                                            )),
                                        }
                                    } else {
                                        dial_with_source(
                                            router,
                                            &alt_egress,
                                            &route.target,
                                            &alt_addrs,
                                            Some(flow.peer),
                                        )
                                        .await
                                    };
                                    match attempt_res {
                                        Ok(stream) => {
                                            router.report_dial_success(
                                                &alt_tag,
                                                &alt_egress,
                                                attempt_started.elapsed(),
                                            );
                                            return Ok((stream, Some(alt_tag)));
                                        }
                                        Err(_) => {
                                            router.report_dial_failure(&alt_tag, &alt_egress);
                                        }
                                    }
                                }
                            }
                            Err(first_err)
                        }
                    }
                }
                Self::Go(router) => {
                    let stream = router
                        .open(flow.inbound, flow.id, flow.peer, flow.listener, target, 1)
                        .await?;
                    // Xray sends its response after it receives origin data. Expose the
                    // writer immediately and strip the header in the independent reader.
                    Ok((Box::new(RelayTcp::new(stream)) as Box<dyn Tunnel>, None))
                }
            }
        })
        .await?
    }

    pub fn go(&self) -> Option<&GoRouter> {
        match self {
            Self::Go(router) => Some(router),
            Self::Native(_) => None,
        }
    }
}

/// Dials `target` through a named outbound tag (used for `sockopt.dialerProxy`).
pub fn dial_tag<'a>(
    router: &'a Router,
    tag: &'a str,
    target: &'a Target,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<dyn Tunnel>>> + Send + 'a>> {
    Box::pin(async move {
        let egress = router
            .egress(tag)
            .with_context(|| format!("unknown dialerProxy outbound {tag:?}"))?;
        let addresses = match egress.as_ref() {
            Egress::Direct(direct) if direct.dialer_proxy().is_none() => {
                direct.addresses(router, target, true).await?
            }
            _ => Vec::new(),
        };
        dial(router, &egress, target, &addresses).await
    })
}

/// A TCP stream to `target` through one outbound; `addresses` are for freedom.
pub async fn dial(
    router: &Router,
    egress: &Egress,
    target: &Target,
    addresses: &[SocketAddr],
) -> Result<Box<dyn Tunnel>> {
    dial_with_source(router, egress, target, addresses, None).await
}

/// Like [`dial`], with the original inbound source for an outbound
/// `proxy-protocol` header.
pub async fn dial_with_source(
    router: &Router,
    egress: &Egress,
    target: &Target,
    addresses: &[SocketAddr],
    source: Option<SocketAddr>,
) -> Result<Box<dyn Tunnel>> {
    Ok(match egress {
        Egress::Direct(direct) => {
            if let Some(proxy_tag) = direct.dialer_proxy() {
                dial_tag(router, proxy_tag, target).await?
            } else {
                let stream = direct.connect(addresses).await?;
                if let Some(fragment) = direct.fragment() {
                    Box::new(crate::egress::FragmentedStream::new(
                        stream,
                        fragment.clone(),
                    ))
                } else {
                    Box::new(stream)
                }
            }
        }
        Egress::Http(proxy) => proxy.connect(target).await?,
        Egress::Socks(proxy) => proxy.socks_connect(target).await?,
        Egress::Vless(proxy) => {
            if let Some(mux) = proxy.mux() {
                if mux.tcp_enabled() && !proxy.vision {
                    return mux
                        .open_tcp(target, || {
                            proxy.open_mux_transport_with_source(router, source)
                        })
                        .await;
                }
            }
            let hint_sink = router.hint_sink(&proxy.tag);
            match proxy.open_with_source(router, target, 1, source).await? {
                (VlessStream::Plain(stream), _) => {
                    Box::new(RelayTcp::with_hints(stream, hint_sink))
                }
                (VlessStream::Tls(stream), header) if proxy.vision => {
                    Box::new(vision_cascade(stream, proxy.id, header, hint_sink))
                }
                (VlessStream::TlsBoxed(stream), header) if proxy.vision => {
                    Box::new(vision_cascade(stream, proxy.id, header, hint_sink))
                }
                (VlessStream::Tls(stream), _) => Box::new(RelayTcp::with_hints(stream, hint_sink)),
                (VlessStream::TlsBoxed(stream), _) => {
                    Box::new(RelayTcp::with_hints(stream, hint_sink))
                }
                (VlessStream::Wrapped(stream), _) => {
                    Box::new(RelayTcp::with_hints(stream, hint_sink))
                }
            }
        }
        Egress::Shadowsocks(remote) => Box::new(remote.connect(router, target).await?),
        Egress::Hysteria(server) => Box::new(server.tcp(router, target).await?),
        Egress::WireGuard(wg) => Box::new(wg.open_tcp(router, target).await?),
        Egress::ReversePortal(portal) => {
            if portal.is_bridge_target(target) {
                portal.accept_bridge().await?
            } else {
                portal.open_tcp(target).await?
            }
        }
        Egress::Dns(dns_out) => {
            let dns_out = dns_out.clone();
            let (client, mut bridge) = tokio::io::duplex(16 * 1024);
            let resolver = router.dns_resolver();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while bridge.read_exact(&mut len_buf).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    if len == 0 || len > 4096 {
                        break;
                    }
                    let mut req = vec![0u8; len];
                    if bridge.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    // `None` is a deliberate drop (nonIPQuery); a failure closes the
                    // tunnel instead of leaving the client waiting.
                    let resp = match crate::dns::handle_dns_packet(
                        &req,
                        &dns_out,
                        resolver.as_ref(),
                    )
                    .await
                    {
                        Ok(Some(resp)) => resp,
                        Ok(None) => continue,
                        Err(_) => break,
                    };
                    let Ok(rlen) = u16::try_from(resp.len()) else {
                        break;
                    };
                    if bridge.write_all(&rlen.to_be_bytes()).await.is_err()
                        || bridge.write_all(&resp).await.is_err()
                        || bridge.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
            Box::new(client)
        }
        Egress::BlockHttp => Box::new(Http403Stream::new()),
        Egress::Block | Egress::Loopback(_) => anyhow::bail!("blocked outbound"),
    })
}

/// Xray `blackhole` with `response.type == "http"`: sends a 403 Forbidden and closes.
struct Http403Stream {
    pos: usize,
}

impl Http403Stream {
    const BODY: &'static [u8] =
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    fn new() -> Self {
        Self { pos: 0 }
    }
}

impl AsyncRead for Http403Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let rest = &Self::BODY[self.pos..];
        if rest.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http403Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Xray waits this long for the first bytes to send along with the request header.
const FIRST_PAYLOAD: Duration = Duration::from_millis(500);

/// The client side of Vision: pads the upload, unpads the download.
/// `header` is the VLESS request, not yet sent.
pub fn vision_cascade<Io>(
    stream: crate::tls_stream::TlsStream<rustls::ClientSide, Io>,
    id: Uuid,
    header: Vec<u8>,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
) -> tokio::io::DuplexStream
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client, bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let direct_read = stream.direct_read_control();
        let direct_write = stream.direct_write_switch();
        // Both directions feed one filter: the ServerHello comes with the download.
        let encoder = Mutex::new(vision::Encoder::new(id, direct_write.is_some()));
        let (mut remote_read, mut remote_write) = tokio::io::split(stream);
        let (mut from_client, mut to_client) = tokio::io::split(bridge);
        let progress = crate::half_close::Progress::default();
        let uplink = async {
            let mut first = vec![0; 64 * 1024];
            let mut request = header;
            let mut switch = false;
            let mut raw_tail = None;
            match timeout(FIRST_PAYLOAD, from_client.read(&mut first)).await {
                Ok(size) => {
                    let size = size?;
                    if size != 0 {
                        progress.add(size);
                        let output = encoder.lock().unwrap().encode(&first[..size]);
                        request.extend(output.bytes);
                        switch = output.switch_to_direct;
                        if switch && output.raw_tail_start < size {
                            raw_tail = Some((output.raw_tail_start, size));
                        }
                    }
                }
                Err(_) => request.extend(encoder.lock().unwrap().empty_frame()),
            }
            remote_write.write_all(&request).await?;
            remote_write.flush().await?;
            if let Some(direct) = direct_write.as_ref().filter(|_| switch) {
                direct.switch.store(true, Ordering::Relaxed);
                if let Some((start, end)) = raw_tail {
                    remote_write.write_all(&first[start..end]).await?;
                }
            }
            drop(first);
            crate::relay_vision_padded(
                &mut from_client,
                &mut remote_write,
                &encoder,
                direct_write.filter(|_| !switch),
                None,
                &progress,
            )
            .await
        };
        let downlink = async {
            if let Some(hint) = crate::go_router::read_response_hint(&mut remote_read).await?
                && let Some((cache, tag)) = &hint_sink
            {
                cache.record(tag, hint);
            }
            let mut remote_tracked = progress.reader(&mut remote_read);
            let mut observed = Observed {
                inner: &mut to_client,
                encoder: &encoder,
            };
            crate::strip_vision(&mut remote_tracked, &mut observed, id, Some(&direct_read)).await
        };
        let _ = crate::half_close::join(uplink, downlink, progress.clone()).await;
    });
    client
}

/// Shows the encoder everything written through.
struct Observed<'a, W> {
    inner: &'a mut W,
    encoder: &'a Mutex<vision::Encoder>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Observed<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = ready!(Pin::new(&mut *self.inner).poll_write(cx, data))?;
        self.encoder.lock().unwrap().observe(&data[..written]);
        Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

enum RelayHeaderState {
    /// Reading the 2-byte VLESS response prefix `[version, addons_len]`.
    Prefix { buf: [u8; 2], offset: usize },
    /// Reading `addons_len` bytes of VLESS response protobuf addons.
    Addons { buf: Vec<u8>, offset: usize },
    /// Response header consumed; streaming payload directly.
    Done,
}

pub(crate) struct RelayTcp<S> {
    stream: S,
    state: RelayHeaderState,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
}

impl<S> RelayTcp<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self::with_hints(stream, None)
    }

    pub(crate) fn with_hints(
        stream: S,
        hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
    ) -> Self {
        Self {
            stream,
            state: RelayHeaderState::Prefix {
                buf: [0; 2],
                offset: 0,
            },
            hint_sink,
        }
    }
}

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::ReadBuf;

impl<S: AsyncRead + Unpin> AsyncRead for RelayTcp<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let relay = &mut *self;
        loop {
            match &mut relay.state {
                RelayHeaderState::Prefix { buf, offset } => {
                    while *offset < buf.len() {
                        let mut header = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut relay.stream).poll_read(cx, &mut header))?;
                        if header.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += header.filled().len();
                    }
                    if buf[0] != 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid VLESS response version",
                        )));
                    }
                    let addons_len = usize::from(buf[1]);
                    if addons_len == 0 {
                        relay.state = RelayHeaderState::Done;
                    } else {
                        relay.state = RelayHeaderState::Addons {
                            buf: vec![0; addons_len],
                            offset: 0,
                        };
                    }
                }
                RelayHeaderState::Addons { buf, offset } => {
                    while *offset < buf.len() {
                        let mut chunk = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut relay.stream).poll_read(cx, &mut chunk))?;
                        if chunk.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += chunk.filled().len();
                    }
                    match crate::hints::decode_response_addons(buf) {
                        Ok(Some(hint)) => {
                            if let Some((cache, tag)) = &relay.hint_sink {
                                cache.record(tag, hint);
                            }
                        }
                        // The hint is advisory: a malformed or unsupported addons
                        // block must not tear the connection down.
                        Ok(None) | Err(_) => {}
                    }
                    relay.state = RelayHeaderState::Done;
                }
                RelayHeaderState::Done => {
                    return Pin::new(&mut relay.stream).poll_read(cx, dst);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RelayTcp<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod relay_hint_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn malformed_response_addons_do_not_break_the_relay() {
        let (mut server, client) = tokio::io::duplex(64);
        // version 0, 2 addon bytes (an unterminated varint), then payload.
        server.write_all(&[0, 2, 0xff, 0xff]).await.unwrap();
        server.write_all(b"payload").await.unwrap();
        drop(server);
        let mut relay = RelayTcp::new(client);
        let mut out = Vec::new();
        relay
            .read_to_end(&mut out)
            .await
            .expect("advisory hint is ignored");
        assert_eq!(out, b"payload");
    }
}
