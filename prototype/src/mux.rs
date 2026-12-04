use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, SimplexStream, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::config::Inbound;
use crate::routing::Target;
use crate::sniff::Detected;
use crate::state::{Traffic, User};
use crate::udp::{self, ContextInfo, Packet};
use crate::vless::{put_target, read_target, vision_first};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const HEARTBEAT: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;
const MAX_SESSIONS: usize = 128;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Context {
    pub inbound: Arc<Inbound>,
    pub backend: Arc<Backend>,
    pub traffic: Arc<Traffic>,
    pub user: User,
    pub id: Uuid,
    pub peer: SocketAddr,
    pub listener: SocketAddr,
}

impl Context {
    fn flow(&self) -> Flow<'_> {
        Flow {
            inbound: &self.inbound.tag,
            email: &self.user.email,
            id: self.id,
            route: u16::from_be_bytes([self.id.as_bytes()[6], self.id.as_bytes()[7]]),
            peer: self.peer,
            listener: self.listener,
        }
    }
}

struct Frame {
    id: u16,
    status: u8,
    network: Option<u8>,
    target: Option<Target>,
    payload: Option<Vec<u8>>,
}

impl Frame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Self>> {
        let high = match reader.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let length = usize::from(u16::from_be_bytes([high, reader.read_u8().await?]));
        ensure!((4..=512).contains(&length), "invalid Mux metadata length");
        let mut storage = [0; 512];
        reader.read_exact(&mut storage[..length]).await?;
        let mut metadata = &storage[..length];
        let id = metadata.read_u16().await?;
        let status = metadata.read_u8().await?;
        let options = metadata.read_u8().await?;
        ensure!(options & !(DATA | ERROR) == 0, "invalid Mux options");
        let (network, target) = match status {
            NEW => {
                let network = metadata.read_u8().await?;
                ensure!(matches!(network, TCP | UDP), "invalid Mux network");
                let target = read_target(&mut metadata).await?;
                // XUDP includes an optional global ID. Each connection has its
                // own UDP state, as with the previous XUDP implementation.
                ensure!(
                    metadata.is_empty() || network == UDP && metadata.len() == 8,
                    "unexpected Mux start metadata"
                );
                (Some(network), Some(target))
            }
            KEEP if !metadata.is_empty() => {
                ensure!(metadata.read_u8().await? == UDP, "invalid Mux UDP target");
                let target = read_target(&mut metadata).await?;
                ensure!(metadata.is_empty(), "unexpected Mux UDP metadata");
                (Some(UDP), Some(target))
            }
            KEEP | END | HEARTBEAT => (None, None),
            _ => bail!("invalid Mux status"),
        };
        let payload = if options & DATA != 0 {
            let length = usize::from(reader.read_u16().await?);
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).await?;
            Some(bytes)
        } else {
            None
        };
        Ok(Some(Self {
            id,
            status,
            network,
            target,
            payload,
        }))
    }
}

fn response(id: u16, target: Option<&Target>, payload: Option<&[u8]>, failed: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.map_or(0, <[u8]>::len));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    if payload.is_some() {
        frame.extend_from_slice(&[KEEP, DATA]);
    } else {
        frame.extend_from_slice(&[END, if failed { ERROR } else { 0 }]);
    }
    if let Some(target) = target {
        frame.push(UDP);
        put_target(&mut frame, target);
    }
    let metadata_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&metadata_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

enum Input {
    Tcp(WriteHalf<SimplexStream>),
    Udp {
        packets: mpsc::Sender<Packet>,
        target: Target,
    },
}

impl Input {
    async fn send(&mut self, target: Option<Target>, data: Vec<u8>) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                ensure!(target.is_none(), "UDP target on a TCP Mux stream");
                timeout(WRITE_TIMEOUT, stream.write_all(&data)).await??;
            }
            Self::Udp {
                packets,
                target: default,
            } => {
                ensure!(data.len() <= 65_507, "oversized UDP packet");
                let packet = Packet {
                    target: target.unwrap_or_else(|| default.clone()),
                    data,
                };
                timeout(WRITE_TIMEOUT, packets.send(packet)).await??;
            }
        }
        Ok(())
    }
}

struct Session {
    input: Input,
    worker: AbortHandle,
}

async fn tcp(
    id: u16,
    mut input: impl AsyncRead + Unpin,
    context: &Context,
    target: &Target,
    replies: &mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let backend = &context.backend;
    let sniffing = &context.inbound.sniffing;
    let flow = context.flow();
    let traffic = context.traffic.clone();
    let origin = if matches!(backend.as_ref(), Backend::Native(_)) && sniffing.enabled {
        crate::open_sniffed_tcp(&mut input, backend, target, sniffing, flow, traffic).await?
    } else {
        crate::open_metered_tcp(
            backend,
            target,
            sniffing,
            flow,
            traffic,
            &Detected::default(),
        )
        .await?
    };
    let (mut read, mut write) = tokio::io::split(origin);
    let progress = crate::half_close::Progress::default();
    let upload = async {
        let mut reader = progress.reader(&mut input);
        crate::half_close::copy(&mut reader, &mut write).await?;
        write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        let mut data = [0; 8192];
        loop {
            let size = read.read(&mut data).await?;
            if size == 0 {
                return Ok(());
            }
            progress.add(size);
            replies
                .send(response(id, None, Some(&data[..size]), false))
                .await?;
        }
    };
    crate::half_close::join(upload, download, progress.clone()).await
}

async fn udp(
    id: u16,
    packets: mpsc::Receiver<Packet>,
    context: &Context,
    replies: &mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let info = ContextInfo {
        backend: &context.backend,
        traffic: context.traffic.clone(),
        flow: context.flow(),
        sniffing: &context.inbound.sniffing,
    };
    let (sender, mut receiver) = mpsc::channel::<Packet>(16);
    let read = async {
        while let Some(packet) = receiver.recv().await {
            replies
                .send(response(
                    id,
                    Some(&packet.target),
                    Some(&packet.data),
                    false,
                ))
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(read, udp::relay_packets(packets, sender, &info))?;
    Ok(())
}

fn start(
    workers: &mut JoinSet<u16>,
    context: &Arc<Context>,
    replies: &mpsc::Sender<Vec<u8>>,
    id: u16,
    network: u8,
    target: Target,
) -> Session {
    let context = context.clone();
    let replies = replies.clone();
    let (input, worker) = if network == TCP {
        let (read, write) = tokio::io::simplex(16 * 1024);
        let worker = workers.spawn(async move {
            let result = tcp(id, read, &context, &target, &replies).await;
            let _ = replies
                .send(response(id, None, None, result.is_err()))
                .await;
            id
        });
        (Input::Tcp(write), worker)
    } else {
        let (sender, receiver) = mpsc::channel(16);
        let worker = workers.spawn(async move {
            let result = udp(id, receiver, &context, &replies).await;
            let _ = replies
                .send(response(id, None, None, result.is_err()))
                .await;
            id
        });
        (
            Input::Udp {
                packets: sender,
                target,
            },
            worker,
        )
    };
    Session { input, worker }
}

async fn dispatch(
    mut reader: impl AsyncRead + Unpin,
    replies: mpsc::Sender<Vec<u8>>,
    context: Arc<Context>,
) -> Result<()> {
    let mut sessions = HashMap::<u16, Session>::new();
    let mut workers = JoinSet::new();
    const MUX_IDLE: std::time::Duration = std::time::Duration::from_secs(300);
    let idle = tokio::time::sleep(MUX_IDLE);
    tokio::pin!(idle);
    loop {
        let read = Frame::read(&mut reader);
        tokio::pin!(read);
        idle.as_mut().reset(tokio::time::Instant::now() + MUX_IDLE);
        let Frame {
            id,
            status,
            network,
            mut target,
            payload,
        } = loop {
            tokio::select! {
                frame = &mut read => match frame? {
                    Some(frame) => break frame,
                    None => return Ok(()),
                },
                finished = workers.join_next_with_id(), if !workers.is_empty() => {
                    if let Some(Ok((task, id))) = finished {
                        if sessions.get(&id).is_some_and(|entry| entry.worker.id() == task) {
                            sessions.remove(&id);
                        }
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + MUX_IDLE);
                }
                _ = &mut idle, if workers.is_empty() => {
                    return Ok(());
                }
            }
        };
        if status == HEARTBEAT {
            continue;
        }
        if status == END {
            if let Some(session) = sessions.remove(&id) {
                session.worker.abort();
            }
            continue;
        }
        if status == NEW {
            if let Some(old) = sessions.remove(&id) {
                old.worker.abort();
                replies.send(response(id, None, None, true)).await?;
                continue;
            }
            if sessions.len() >= MAX_SESSIONS {
                replies.send(response(id, None, None, true)).await?;
                continue;
            }
            let session = start(
                &mut workers,
                &context,
                &replies,
                id,
                network.context("missing Mux network")?,
                target.take().context("missing Mux destination")?,
            );
            sessions.insert(id, session);
        }
        if let Some(data) = payload {
            if let Some(session) = sessions.get_mut(&id) {
                if session.input.send(target, data).await.is_ok() {
                    continue;
                }
            }
            if let Some(session) = sessions.remove(&id) {
                session.worker.abort();
            }
            replies.send(response(id, None, None, true)).await?;
        }
    }
}

pub async fn relay(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    context: Context,
    mut vision: Option<Uuid>,
) -> Result<()> {
    let (replies, mut output) = mpsc::channel::<Vec<u8>>(32);
    let write = async {
        while let Some(frame) = output.recv().await {
            if let Some(id) = vision.take() {
                vision_first(&mut writer, id, &frame).await?;
            } else {
                writer.write_all(&frame).await?;
                writer.flush().await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = dispatch(reader, replies, Arc::new(context)) => result,
        result = write => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_wire(
        id: u16,
        status: u8,
        options: u8,
        body: &[u8],
        payload: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut wire = Vec::new();
        let meta_len = (4 + body.len()) as u16;
        wire.extend_from_slice(&meta_len.to_be_bytes());
        wire.extend_from_slice(&id.to_be_bytes());
        wire.push(status);
        wire.push(options);
        wire.extend_from_slice(body);
        if let Some(data) = payload {
            wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
        }
        wire
    }

    #[tokio::test]
    async fn xray_mux_frame_decode_new_keep_end_heartbeat() {
        let target = Target {
            host: crate::routing::Host::Name("example.test".into()),
            port: 443,
        };
        let mut new_tcp_body = vec![TCP];
        put_target(&mut new_tcp_body, &target);

        let mut new_xudp_body = vec![UDP];
        put_target(&mut new_xudp_body, &target);
        new_xudp_body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

        let mut keep_udp_body = vec![UDP];
        put_target(
            &mut keep_udp_body,
            &Target::socket("1.1.1.1:53".parse().unwrap()),
        );

        let mut stream = Vec::new();
        stream.extend(frame_wire(7, NEW, DATA, &new_tcp_body, Some(b"hello")));
        stream.extend(frame_wire(8, NEW, 0, &new_xudp_body, None));
        stream.extend(frame_wire(8, KEEP, DATA, &keep_udp_body, Some(b"dgram")));
        stream.extend(frame_wire(9, HEARTBEAT, 0, &[], None));
        stream.extend(frame_wire(7, END, ERROR, &[], None));

        let mut cursor = stream.as_slice();
        let f1 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f1.id, f1.status, f1.network), (7, NEW, Some(TCP)));
        assert_eq!(f1.target.unwrap(), target);
        assert_eq!(f1.payload.as_deref(), Some(b"hello".as_slice()));

        let f2 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f2.id, f2.status, f2.network), (8, NEW, Some(UDP)));
        assert!(f2.payload.is_none());

        let f3 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f3.id, f3.status, f3.network), (8, KEEP, Some(UDP)));
        assert_eq!(f3.target.unwrap().port, 53);
        assert_eq!(f3.payload.as_deref(), Some(b"dgram".as_slice()));

        let f4 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f4.id, f4.status), (9, HEARTBEAT));
        let f5 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f5.id, f5.status), (7, END));
        assert!(Frame::read(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn xray_mux_frame_rejects_invalid_headers() {
        let mut tcp_body = vec![TCP];
        put_target(
            &mut tcp_body,
            &Target::socket("127.0.0.1:80".parse().unwrap()),
        );
        let mut tcp_extra = tcp_body.clone();
        tcp_extra.extend_from_slice(&[0; 8]);

        let cases = [
            // Metadata length < 4
            vec![0, 3, 0, 1, HEARTBEAT],
            // Metadata length > 512
            vec![2, 1, 0, 1, HEARTBEAT, 0],
            // Invalid options bitmask
            frame_wire(1, HEARTBEAT, 0x04, &[], None),
            // Invalid status
            frame_wire(1, 99, 0, &[], None),
            // Invalid network byte on NEW
            frame_wire(1, NEW, 0, &[9, 0, 80, 1, 127, 0, 0, 1], None),
            // Extra global ID trailing TCP NEW (only UDP supports XUDP 8-byte global ID)
            frame_wire(1, NEW, 0, &tcp_extra, None),
        ];
        for wire in cases {
            let mut cursor = wire.as_slice();
            assert!(Frame::read(&mut cursor).await.is_err());
        }
    }
}
