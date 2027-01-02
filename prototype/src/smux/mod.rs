// SPDX-License-Identifier: MPL-2.0
//! VLESS command 1, sing-mux carrier v0/v1/v2, SMUX v1 and H2MUX (not Mux.Cool).
mod brutal;
mod client;
mod engine;
mod h2mux;
pub(crate) use brutal::{BrutalConfig, BrutalOpts};

/// Own a duplicate of the physical socket, never a borrowed fd across an await.
pub(crate) type CarrierSocket = Arc<std::net::TcpStream>;
pub(crate) use client::{Client, Settings};
#[cfg(test)]
mod tests;
mod wire;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use bytes::BytesMut;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::backend::Backend;
use crate::routing::Target;
use crate::{half_close, mux, udp};
use engine::{Session, Stream};
pub(crate) use wire::{carrier_target, datagram_into, packet, sentinel};

const HANDSHAKE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InboundConfig {
    pub brutal: Option<BrutalConfig>,
    pub h2mux_max_read_frame_size: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InboundSettings {
    #[serde(rename = "brutal-opts")]
    pub brutal_opts: Option<BrutalOpts>,
    pub h2mux_max_read_frame_size: u32,
}

impl InboundSettings {
    pub(crate) fn compile(self) -> Result<InboundConfig> {
        ensure!(
            self.h2mux_max_read_frame_size == 0
                || (h2mux::MIN_MAX_READ_FRAME_SIZE..=h2mux::MAX_MAX_READ_FRAME_SIZE)
                    .contains(&self.h2mux_max_read_frame_size),
            "smux.h2muxMaxReadFrameSize must be 0 or in {}..={}",
            h2mux::MIN_MAX_READ_FRAME_SIZE,
            h2mux::MAX_MAX_READ_FRAME_SIZE,
        );
        let brutal = match self.brutal_opts {
            Some(opts) => opts.compile()?,
            None => None,
        };
        Ok(InboundConfig {
            brutal,
            h2mux_max_read_frame_size: self.h2mux_max_read_frame_size,
        })
    }
}

struct SplitIo<R, W> {
    reader: R,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for SplitIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for SplitIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

pub(crate) async fn relay(
    reader: impl AsyncRead + Unpin + Send + 'static,
    writer: impl AsyncWrite + Unpin + Send + 'static,
    context: mux::Context,
    vision: Option<Uuid>,
) -> Result<()> {
    relay_with_config(reader, writer, context, vision, None, None).await
}

pub(crate) async fn relay_with_config(
    mut reader: impl AsyncRead + Unpin + Send + 'static,
    mut writer: impl AsyncWrite + Unpin + Send + 'static,
    context: mux::Context,
    mut vision: Option<Uuid>,
    inbound_cfg: Option<InboundConfig>,
    fd: Option<CarrierSocket>,
) -> Result<()> {
    let preface = timeout(HANDSHAKE, wire::preface(&mut reader)).await??;
    if let Some(resp) = preface.v2_response {
        if let Some(id) = vision.take() {
            crate::vless::vision_first(&mut writer, id, &resp).await?;
        } else {
            writer.write_all(&resp).await?;
            writer.flush().await?;
        }
        if !preface.logical_half_close {
            bail!("sing-mux v2 negotiation rejected");
        }
    }
    let brutal = inbound_cfg.and_then(|c| c.brutal);
    if preface.protocol == wire::PROTO_H2MUX {
        let max_frame_size = inbound_cfg.map_or(0, |c| c.h2mux_max_read_frame_size);
        let ctx = Arc::new(context);
        let first = Arc::new(Semaphore::new(1));
        let brutal_done = Arc::new(AtomicBool::new(false));
        let carrier_close = CancellationToken::new();
        let close_for_handler = carrier_close.clone();
        let io = SplitIo { reader, writer };
        let on_stream = move |stream: h2mux::H2ServerStream| {
            let ctx = Arc::clone(&ctx);
            let first = Arc::clone(&first);
            let brutal_done = Arc::clone(&brutal_done);
            let close = close_for_handler.clone();
            let fd = fd.clone();
            async move {
                let _ =
                    serve_stream_io(stream, None, &ctx, &first, brutal, fd, &brutal_done, &close)
                        .await;
            }
        };
        if preface.padding {
            let io = wire::PaddedIo::new(io);
            tokio::select! {
                res = h2mux::serve(io, max_frame_size, on_stream) => res,
                _ = carrier_close.cancelled() => Ok(()),
            }
        } else {
            tokio::select! {
                res = h2mux::serve(io, max_frame_size, on_stream) => res,
                _ = carrier_close.cancelled() => Ok(()),
            }
        }
    } else {
        let (session, queue) = Session::new_with_options(preface.logical_half_close);
        session
            .run_with_brutal(
                reader,
                writer,
                queue,
                preface.padding,
                Some(&context),
                vision,
                brutal,
                fd,
            )
            .await
    }
}

pub(super) trait SplittableStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type ReadHalf: AsyncRead + Unpin + Send + 'static;
    type WriteHalf: AsyncWrite + Unpin + Send + 'static;

    fn into_split(self) -> (Self::ReadHalf, Self::WriteHalf);
}

impl SplittableStream for Stream {
    type ReadHalf = engine::StreamReadHalf;
    type WriteHalf = engine::StreamWriteHalf;

    fn into_split(self) -> (Self::ReadHalf, Self::WriteHalf) {
        Stream::into_split(self)
    }
}

impl SplittableStream for h2mux::H2ServerStream {
    type ReadHalf = h2mux::H2ReadHalf;
    type WriteHalf = h2mux::H2WriteHalf;

    fn into_split(self) -> (Self::ReadHalf, Self::WriteHalf) {
        h2mux::H2ServerStream::into_split(self)
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_stream_io<S>(
    mut stream: S,
    fin: Option<CancellationToken>,
    ctx: &mux::Context,
    first: &Semaphore,
    brutal_cfg: Option<BrutalConfig>,
    fd: Option<CarrierSocket>,
    brutal_done: &AtomicBool,
    carrier_close: &CancellationToken,
) -> Result<()>
where
    S: SplittableStream,
{
    let (flags, target) = match timeout(HANDSHAKE, wire::request(&mut stream)).await? {
        Ok(req) => req,
        Err(err) => {
            let _ = stream.write_all(b"\x01\x07invalid").await;
            return Err(err);
        }
    };
    if brutal::is_brutal_dest(&target) {
        let close_carrier =
            brutal::server_exchange(&mut stream, flags, brutal_cfg, fd, brutal_done).await?;
        if close_carrier {
            carrier_close.cancel();
        }
        return Ok(());
    }
    // The carrier already owns one user slot. Count each additional live stream.
    let included = first.try_acquire().ok();
    let _extra = if included.is_none() {
        let key = if ctx.user.email.is_empty() {
            ctx.id.to_string()
        } else {
            ctx.user.email.clone()
        };
        let Some(slot) = ctx.traffic.user_limiter.acquire(&key) else {
            stream.write_all(b"\x01\x05limit").await?;
            return Ok(());
        };
        Some(slot)
    } else {
        None
    };
    if let Err(e) = stream.write_all(&[0]).await {
        ensure!(
            fin.as_ref().is_some_and(CancellationToken::is_cancelled),
            "SMUX response failed: {e}"
        );
    }
    if flags == 0 {
        tcp(stream, fin, ctx, &target).await
    } else {
        udp::USER_LEVEL
            .scope(
                ctx.user.level,
                packets(stream, fin, ctx, (flags == 1).then_some(target)),
            )
            .await
    }
}

async fn tcp<S>(
    mut stream: S,
    fin: Option<CancellationToken>,
    ctx: &mux::Context,
    target: &Target,
) -> Result<()>
where
    S: SplittableStream,
{
    let sniff = &ctx.inbound.sniffing;
    let origin = if matches!(ctx.backend.as_ref(), Backend::Native(_)) && sniff.enabled {
        crate::open_sniffed_tcp_level(
            &mut stream,
            &ctx.backend,
            target,
            sniff,
            ctx.flow(),
            ctx.traffic.clone(),
            ctx.user.level,
        )
        .await?
    } else {
        crate::open_metered_tcp_level(
            &ctx.backend,
            target,
            sniff,
            ctx.flow(),
            ctx.traffic.clone(),
            &Default::default(),
            ctx.user.level,
        )
        .await?
    };
    let idle = origin.meter().policy().conn_idle_timeout();
    let progress = half_close::Progress::default();
    let (read, mut write) = stream.into_split();
    let (source, mut dest) = origin.into_split();
    let relay = async {
        let mut read = progress.reader(read);
        let mut source = progress.reader(source);
        // Legacy FIN is terminal, but it must not cancel an already buffered upload.
        let upload = async {
            half_close::copy(&mut read, &mut dest).await?;
            dest.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            half_close::copy(&mut source, &mut write).await?;
            let _ = write.shutdown().await;
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(upload);
        tokio::pin!(download);
        tokio::select! {
            result = &mut upload => {
                result?;
                if fin.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    Ok(())
                } else {
                    download.await
                }
            }
            result = &mut download => {
                result?;
                if fin.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    upload.await
                } else {
                    Ok(())
                }
            }
        }
    };
    half_close::until_idle(relay, progress.clone(), idle).await
}

async fn packets<S>(
    stream: S,
    fin: Option<CancellationToken>,
    ctx: &mux::Context,
    fixed: Option<Target>,
) -> Result<()>
where
    S: SplittableStream,
{
    let info = udp::ContextInfo {
        backend: &ctx.backend,
        traffic: ctx.traffic.clone(),
        flow: ctx.flow(),
        sniffing: &ctx.inbound.sniffing,
    };
    let (mut read, mut write) = stream.into_split();
    let (tx, rx) = mpsc::channel(16);
    let (replies, mut down) = mpsc::channel::<udp::Packet>(16);
    let activity = udp::Activity::new();
    let upload = async {
        let mut slab = BytesMut::new();
        while let Ok(packet) = wire::packet_with_slab(&mut read, fixed.as_ref(), &mut slab).await {
            activity.touch();
            if tx.send(packet).await.is_err() {
                break;
            }
        }
        drop(tx);
    };
    let relay = async {
        let (_, result) = tokio::join!(upload, udp::relay_packets(rx, replies, &info));
        result
    };
    let download = async {
        let mut buf = Vec::new();
        while let Some(packet) = down.recv().await {
            activity.touch();
            wire::datagram_into(
                fixed.is_none().then_some(&packet.target),
                &packet.data,
                &mut buf,
            )?;
            write.write_all(&buf).await.context("SMUX UDP reply")?;
        }
        Ok(())
    };
    tokio::pin!(relay);
    tokio::select! {
        result = &mut relay => result,
        result = download => if fin.as_ref().is_some_and(CancellationToken::is_cancelled) {
            relay.await
        } else {
            result
        },
        _ = udp::until_idle(&activity, Duration::from_secs(120)) => Ok(()),
    }
}

#[cfg(test)]
mod split_io_tests {
    use super::*;
    use std::future::poll_fn;

    struct VectoredSink {
        vectored: bool,
        vectored_calls: usize,
        out: Vec<u8>,
    }

    impl AsyncWrite for VectoredSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.out.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls += 1;
            let mut written = 0;
            for slice in bufs {
                self.out.extend_from_slice(slice);
                written += slice.len();
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn split_io_forwards_vectored_writes() {
        let mut io = SplitIo {
            reader: tokio::io::empty(),
            writer: VectoredSink {
                vectored: true,
                vectored_calls: 0,
                out: Vec::new(),
            },
        };
        assert!(io.is_write_vectored());
        let slices = [io::IoSlice::new(b"hello "), io::IoSlice::new(b"vectored")];
        let n = poll_fn(|cx| Pin::new(&mut io).poll_write_vectored(cx, &slices))
            .await
            .unwrap();
        assert_eq!(n, 14);
        assert_eq!(io.writer.vectored_calls, 1);
        assert_eq!(io.writer.out, b"hello vectored");
    }
}
