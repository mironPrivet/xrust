//! Xray-core compatible Reverse Proxy (`reverse.bridges` and `reverse.portals`).
//!
//! Wire-compatible with Go Xray-core's `app/reverse`:
//! - **Bridge** periodically dials `Target::Name(bridge.domain):0` through the
//!   local `Router` (with `inboundTag = bridge.tag`), wraps the established
//!   stream in a Mux.Cool v2 server worker, processes `xray.app.reverse.Control`
//!   protobuf frames on the internal UDP `"reverse":0` stream, and dispatches
//!   reverse-proxied TCP/UDP streams into the local `Router` with
//!   `inboundTag = bridge.tag`.
//! - **Portal** registers as an outbound handler (`portal.tag`):
//!   - Inbound TCP connections routed to `portal.tag` whose target host matches
//!     `portal.domain` are accepted as Bridge workers (wrapped in a Mux.Cool v2
//!     client worker that sends periodic `Control` heartbeats and drains after
//!     256 total connections).
//!   - All other TCP/UDP connections routed to `portal.tag` pick the least-loaded
//!     active Bridge worker and open a Mux.Cool v2 stream back through the Bridge.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use prost::Message as _;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, SimplexStream, WriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, timeout};
use uuid::Uuid;

use crate::backend::{Backend, Flow, Tunnel};
use crate::routing::{Host, Target, validate_domain};
use crate::sniff::{Detected, Sniffing};
use crate::state::Traffic;
use crate::udp::{self, ContextInfo, Packet};
use crate::vless::{put_target, read_target_allow_zero_port};

/// Internal domain used by Xray Reverse Proxy for the Portal -> Bridge control channel.
pub const INTERNAL_DOMAIN: &str = "reverse";

/// `xray.app.reverse.Control.State.ACTIVE`
pub const CONTROL_STATE_ACTIVE: i32 = 0;
/// `xray.app.reverse.Control.State.DRAIN`
pub const CONTROL_STATE_DRAIN: i32 = 1;

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const HEARTBEAT: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;

/// Reserved reverse-Mux session carrying `reverse.Control` from Portal to
/// Bridge. User traffic is allocated ids >= 2 and can never become control.
const CONTROL_SESSION_ID: u16 = 1;
const MAX_SESSIONS: usize = 256;
const MAX_CHUNK: usize = 8192;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for one bridge -> portal dial (shutdown is also honoured while dialing).
const BRIDGE_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DRAIN_THRESHOLD: usize = 256;
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_BRIDGE_INACTIVITY: Duration = Duration::from_secs(60);
const DRAIN_INACTIVITY: Duration = Duration::from_secs(24 * 60 * 60);

// ============================================================================
// Configuration & Control protobuf
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseConfig {
    #[serde(default)]
    pub bridges: Vec<BridgeConfig>,
    #[serde(default)]
    pub portals: Vec<PortalConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    pub tag: String,
    pub domain: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalConfig {
    pub tag: String,
    pub domain: String,
}

/// Wire-compatible `xray.app.reverse.Control` protobuf message.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Control {
    #[prost(int32, tag = "1")]
    pub state: i32,
    #[prost(bytes = "vec", tag = "99")]
    pub random: Vec<u8>,
}

impl Control {
    pub fn fill_in_random(&mut self) {
        let mut len_byte = [0u8; 1];
        let _ = aws_lc_rs::rand::fill(&mut len_byte);
        let len = usize::from(len_byte[0] % 64) + 1;
        let mut bytes = vec![0u8; len];
        let _ = aws_lc_rs::rand::fill(&mut bytes);
        self.random = bytes;
    }
}

pub fn is_domain(target: &Target, domain: &str) -> bool {
    matches!(&target.host, Host::Name(name) if name.eq_ignore_ascii_case(domain))
}

pub fn is_internal_domain(target: &Target) -> bool {
    is_domain(target, INTERNAL_DOMAIN)
}

// ============================================================================
// Reverse Mux.Cool v2 framing
// ============================================================================

struct RevFrame {
    id: u16,
    status: u8,
    options: u8,
    network: Option<u8>,
    target: Option<Target>,
    payload: Option<Vec<u8>>,
}

impl RevFrame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Self>> {
        let high = match reader.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let length = usize::from(u16::from_be_bytes([high, reader.read_u8().await?]));
        ensure!(
            (4..=512).contains(&length),
            "invalid reverse Mux metadata length: {length}"
        );
        let mut storage = [0u8; 512];
        reader.read_exact(&mut storage[..length]).await?;
        let mut metadata = &storage[..length];
        let id = metadata.read_u16().await?;
        let status = metadata.read_u8().await?;
        let options = metadata.read_u8().await?;
        ensure!(
            options & !(DATA | ERROR) == 0,
            "invalid reverse Mux options"
        );

        let (network, target) = match status {
            NEW => {
                let network = metadata.read_u8().await?;
                ensure!(
                    matches!(network, TCP | UDP),
                    "invalid reverse Mux network: {network}"
                );
                let target = read_target_allow_zero_port(&mut metadata).await?;
                // Remaining metadata bytes (optional XUDP GlobalID or ReverseMux
                // Inbound source/local addresses from Go Xray) are safely ignored.
                (Some(network), Some(target))
            }
            KEEP if !metadata.is_empty() && metadata[0] == UDP => {
                let _ = metadata.read_u8().await?;
                let target = read_target_allow_zero_port(&mut metadata).await?;
                (Some(UDP), Some(target))
            }
            KEEP | END | HEARTBEAT => (None, None),
            _ => bail!("invalid reverse Mux status: {status}"),
        };

        let payload = if options & DATA != 0 {
            let payload_len = usize::from(reader.read_u16().await?);
            let mut bytes = vec![0u8; payload_len];
            reader.read_exact(&mut bytes).await?;
            Some(bytes)
        } else {
            None
        };

        Ok(Some(Self {
            id,
            status,
            options,
            network,
            target,
            payload,
        }))
    }
}

fn encode_new_tcp(id: u16, target: &Target, payload: Option<&[u8]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.map_or(0, <[u8]>::len));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(NEW);
    frame.push(if payload.is_some() { DATA } else { 0 });
    frame.push(TCP);
    put_target(&mut frame, target);
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

fn encode_new_udp(id: u16, target: &Target, payload: Option<&[u8]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.map_or(0, <[u8]>::len));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(NEW);
    frame.push(if payload.is_some() { DATA } else { 0 });
    frame.push(UDP);
    put_target(&mut frame, target);
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

fn encode_keep_tcp(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(KEEP);
    frame.push(DATA);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn encode_keep_udp(id: u16, target: Option<&Target>, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.len());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(KEEP);
    frame.push(DATA);
    if let Some(target) = target {
        frame.push(UDP);
        put_target(&mut frame, target);
    }
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn encode_end(id: u16, error: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6);
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(END);
    frame.push(if error { ERROR } else { 0 });
    frame
}

fn encode_response(
    id: u16,
    target: Option<&Target>,
    payload: Option<&[u8]>,
    failed: bool,
) -> Vec<u8> {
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
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

// ============================================================================
// Portal (server side of reverse tunnel; Mux.Cool client)
// ============================================================================

pub struct Portal {
    tag: String,
    domain: String,
    picker: Arc<StaticMuxPicker>,
    drain_threshold: usize,
    heartbeat_interval: Duration,
}

impl Portal {
    pub fn new(config: PortalConfig) -> Result<Arc<Self>> {
        ensure!(!config.tag.is_empty(), "portal tag is empty");
        ensure!(!config.domain.is_empty(), "portal domain is empty");
        let domain = validate_domain(&config.domain)
            .context("invalid reverse portal domain")?
            .to_ascii_lowercase();
        Ok(Arc::new(Self {
            tag: config.tag,
            domain,
            picker: Arc::new(StaticMuxPicker::new()),
            drain_threshold: DEFAULT_DRAIN_THRESHOLD,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }))
    }

    #[cfg(test)]
    fn with_timing(
        config: PortalConfig,
        drain_threshold: usize,
        heartbeat_interval: Duration,
    ) -> Result<Arc<Self>> {
        let mut portal = Arc::try_unwrap(Self::new(config)?).ok().unwrap();
        portal.drain_threshold = drain_threshold;
        portal.heartbeat_interval = heartbeat_interval;
        Ok(Arc::new(portal))
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn is_bridge_target(&self, target: &Target) -> bool {
        is_domain(target, &self.domain)
    }

    /// Accepts an incoming connection from a Bridge worker targeting `portal.domain`.
    /// Returns the bridge-facing end of an in-memory duplex stream; the portal-facing
    /// end is owned by a newly spawned `PortalWorker` registered in the picker.
    pub async fn accept_bridge(&self) -> Result<Box<dyn Tunnel>> {
        let (bridge_end, portal_end) = tokio::io::duplex(64 * 1024);
        let worker = PortalWorker::spawn(portal_end, self.drain_threshold, self.heartbeat_interval);
        self.picker.add_worker(worker);
        Ok(Box::new(bridge_end))
    }

    /// Opens a reverse-proxied TCP stream to `target` over an active Bridge worker.
    pub async fn open_tcp(&self, target: &Target) -> Result<Box<dyn Tunnel>> {
        let worker = self.picker.pick_available()?;
        worker.open_tcp(target).await
    }

    /// Opens a reverse-proxied UDP session to `target` over an active Bridge worker.
    pub async fn open_udp(
        &self,
        target: &Target,
    ) -> Result<(ReverseUdpSender, ReverseUdpReceiver)> {
        let worker = self.picker.pick_available()?;
        worker.open_udp(target).await
    }

    pub fn reset_connections(&self) {
        self.picker.reset_all();
    }

    #[cfg(test)]
    fn worker_count(&self) -> usize {
        self.picker.cleanup();
        self.picker.workers.lock().unwrap().len()
    }
}

struct StaticMuxPicker {
    workers: StdMutex<Vec<Arc<PortalWorker>>>,
}

impl StaticMuxPicker {
    fn new() -> Self {
        Self {
            workers: StdMutex::new(Vec::new()),
        }
    }

    fn add_worker(&self, worker: Arc<PortalWorker>) {
        let mut workers = self.workers.lock().unwrap();
        workers.retain(|w| !w.is_closed());
        workers.push(worker);
    }

    #[cfg(test)]
    fn cleanup(&self) {
        let mut workers = self.workers.lock().unwrap();
        workers.retain(|w| !w.is_closed());
    }

    fn reset_all(&self) {
        let mut workers = self.workers.lock().unwrap();
        for w in workers.drain(..) {
            w.close();
        }
    }

    fn pick_available(&self) -> Result<Arc<PortalWorker>> {
        let mut workers = self.workers.lock().unwrap();
        workers.retain(|w| !w.is_closed());
        if workers.is_empty() {
            bail!("empty reverse portal worker list");
        }

        // First pass: prefer non-draining, non-full worker with minimum active connections.
        let mut best: Option<(usize, usize)> = None;
        for (i, w) in workers.iter().enumerate() {
            if w.is_draining() || w.is_full() {
                continue;
            }
            let active = w.active_connections();
            if best.is_none_or(|(_, min)| active < min) {
                best = Some((i, active));
            }
        }

        // Fallback pass: allow draining (still non-full) workers if no active workers exist.
        if best.is_none() {
            for (i, w) in workers.iter().enumerate() {
                if w.is_full() {
                    continue;
                }
                let active = w.active_connections();
                if best.is_none_or(|(_, min)| active < min) {
                    best = Some((i, active));
                }
            }
        }

        match best {
            Some((idx, _)) => Ok(workers[idx].clone()),
            None => bail!("no reverse mux client worker available"),
        }
    }
}

enum PortalSession {
    Tcp(mpsc::Sender<Vec<u8>>),
    Udp {
        tx: mpsc::Sender<Packet>,
        default_target: Target,
    },
}

struct PortalWorker {
    tx: mpsc::Sender<Vec<u8>>,
    sessions: Arc<StdMutex<HashMap<u16, PortalSession>>>,
    next_id: AtomicU16,
    active: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    draining: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

impl PortalWorker {
    fn spawn<S>(stream: S, drain_threshold: usize, heartbeat_interval: Duration) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let sessions = Arc::new(StdMutex::new(HashMap::<u16, PortalSession>::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let draining = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));

        let worker = Arc::new(Self {
            tx: tx.clone(),
            sessions: sessions.clone(),
            // Session ID 1 is reserved for the internal control stream (`reverse:0`).
            next_id: AtomicU16::new(2),
            active: active.clone(),
            total: total.clone(),
            draining: draining.clone(),
            closed: closed.clone(),
        });

        // Reader task: demux response frames from the Bridge back to Portal sessions.
        {
            let sessions = sessions.clone();
            let active = active.clone();
            let closed = closed.clone();
            tokio::spawn(async move {
                loop {
                    let frame = match RevFrame::read(&mut reader).await {
                        Ok(Some(f)) => f,
                        Ok(None) | Err(_) => break,
                    };
                    match frame.status {
                        HEARTBEAT => continue,
                        END => {
                            let mut map = sessions.lock().unwrap();
                            if map.remove(&frame.id).is_some() {
                                active.store(map.len(), Ordering::Relaxed);
                            }
                        }
                        KEEP | NEW => {
                            let Some(data) = frame.payload else {
                                continue;
                            };
                            enum Dispatch {
                                Tcp(mpsc::Sender<Vec<u8>>),
                                Udp(mpsc::Sender<Packet>, Target),
                            }
                            let dispatch = {
                                let map = sessions.lock().unwrap();
                                match map.get(&frame.id) {
                                    Some(PortalSession::Tcp(tx)) => Some(Dispatch::Tcp(tx.clone())),
                                    Some(PortalSession::Udp { tx, default_target }) => {
                                        let target =
                                            frame.target.unwrap_or_else(|| default_target.clone());
                                        Some(Dispatch::Udp(tx.clone(), target))
                                    }
                                    None => None,
                                }
                            };
                            let send_failed = match dispatch {
                                Some(Dispatch::Tcp(tx)) => tx.send(data).await.is_err(),
                                Some(Dispatch::Udp(tx, target)) => {
                                    tx.send(Packet { target, data }).await.is_err()
                                }
                                None => false,
                            };
                            if send_failed {
                                let mut map = sessions.lock().unwrap();
                                if map.remove(&frame.id).is_some() {
                                    active.store(map.len(), Ordering::Relaxed);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                closed.store(true, Ordering::Release);
                let mut map = sessions.lock().unwrap();
                map.clear();
                active.store(0, Ordering::Relaxed);
            });
        }

        // Writer task: serialize frames to the Bridge stream, enforcing a 24h inactivity cap.
        {
            let sessions = sessions.clone();
            let active = active.clone();
            let closed = closed.clone();
            tokio::spawn(async move {
                let mut batch = Vec::new();
                let idle = tokio::time::sleep(DRAIN_INACTIVITY);
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        frame = rx.recv() => {
                            let Some(frame) = frame else {
                                break;
                            };
                            if crate::mux::write_frames(&mut writer, frame, &mut rx, &mut batch)
                                .await
                                .is_err()
                            {
                                break;
                            }
                            idle.as_mut().reset(Instant::now() + DRAIN_INACTIVITY);
                        }
                        _ = &mut idle => {
                            break;
                        }
                    }
                }
                let _ = writer.shutdown().await;
                closed.store(true, Ordering::Release);
                let mut map = sessions.lock().unwrap();
                map.clear();
                active.store(0, Ordering::Relaxed);
            });
        }

        // Control heartbeat task: opens UDP `reverse:0` stream (session 1) and sends
        // `Control` protobuf messages matching Go Xray's `PortalWorker.heartbeat()`.
        {
            let tx = tx;
            let total = total;
            let draining = draining;
            let closed = closed;
            tokio::spawn(async move {
                let control_target = Target {
                    host: Host::Name(INTERNAL_DOMAIN.into()),
                    port: 0,
                };
                let mut interval = tokio::time::interval(heartbeat_interval);
                interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                let mut counter: u32 = 0;
                let mut first_frame = true;

                loop {
                    interval.tick().await;
                    if closed.load(Ordering::Acquire) || tx.is_closed() {
                        break;
                    }
                    if draining.load(Ordering::Acquire) {
                        break;
                    }

                    let mut ctl = Control {
                        state: CONTROL_STATE_ACTIVE,
                        random: Vec::new(),
                    };
                    ctl.fill_in_random();

                    let should_drain = total.load(Ordering::Relaxed) > drain_threshold;
                    if should_drain {
                        draining.store(true, Ordering::Release);
                        ctl.state = CONTROL_STATE_DRAIN;
                    }

                    counter = (counter + 1) % 5;
                    if should_drain || counter == 1 {
                        let encoded = ctl.encode_to_vec();
                        let frame = if first_frame {
                            first_frame = false;
                            encode_new_udp(CONTROL_SESSION_ID, &control_target, Some(&encoded))
                        } else {
                            encode_keep_udp(CONTROL_SESSION_ID, None, &encoded)
                        };
                        if tx.send(frame).await.is_err() {
                            break;
                        }
                    }

                    if should_drain {
                        let _ = tx.send(encode_end(CONTROL_SESSION_ID, false)).await;
                        break;
                    }
                }
            });
        }

        worker
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.tx.is_closed()
    }

    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    fn is_full(&self) -> bool {
        self.is_closed() || self.active.load(Ordering::Relaxed) >= MAX_SESSIONS
    }

    fn active_connections(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut map = self.sessions.lock().unwrap();
        map.clear();
        self.active.store(0, Ordering::Relaxed);
    }

    fn allocate_session(&self, session: PortalSession) -> Option<u16> {
        if self.is_closed() {
            return None;
        }
        let mut map = self.sessions.lock().unwrap();
        if self.is_closed() || map.len() >= MAX_SESSIONS {
            return None;
        }
        for _ in 0..=u16::MAX {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            // Reserve 0 (invalid) and 1 (control stream).
            if id <= 1 || map.contains_key(&id) {
                continue;
            }
            map.insert(id, session);
            self.active.store(map.len(), Ordering::Relaxed);
            self.total.fetch_add(1, Ordering::Relaxed);
            return Some(id);
        }
        None
    }

    fn remove_session(&self, id: u16) {
        let mut map = self.sessions.lock().unwrap();
        if map.remove(&id).is_some() {
            self.active.store(map.len(), Ordering::Relaxed);
        }
    }

    async fn open_tcp(self: &Arc<Self>, target: &Target) -> Result<Box<dyn Tunnel>> {
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(32);
        let id = self
            .allocate_session(PortalSession::Tcp(rx_tx))
            .context("reverse portal worker full or closed")?;

        let new_frame = encode_new_tcp(id, target, None);
        if self.tx.send(new_frame).await.is_err() {
            self.remove_session(id);
            bail!("reverse portal worker closed while sending NEW");
        }

        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut up_read, mut down_write) = tokio::io::split(server_side);
        let worker = self.clone();
        let tx = self.tx.clone();

        tokio::spawn(async move {
            let tx_up = tx.clone();
            let upload = async move {
                let mut buf = vec![0u8; MAX_CHUNK];
                let mut clean_eof = false;
                loop {
                    match up_read.read(&mut buf).await {
                        Ok(0) => {
                            clean_eof = true;
                            break;
                        }
                        Ok(n) => {
                            if tx_up.send(encode_keep_tcp(id, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = tx_up.send(encode_end(id, !clean_eof)).await;
            };

            let download = async move {
                while let Some(chunk) = rx_rx.recv().await {
                    if down_write.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = down_write.shutdown().await;
            };

            tokio::join!(upload, download);
            worker.remove_session(id);
        });

        Ok(Box::new(client_side))
    }

    async fn open_udp(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<(ReverseUdpSender, ReverseUdpReceiver)> {
        let (rx_tx, rx_rx) = mpsc::channel::<Packet>(32);
        let id = self
            .allocate_session(PortalSession::Udp {
                tx: rx_tx,
                default_target: target.clone(),
            })
            .context("reverse portal worker full or closed")?;

        let sender = ReverseUdpSender {
            worker: self.clone(),
            id,
            first: true,
        };
        let receiver = ReverseUdpReceiver { rx: rx_rx };
        Ok((sender, receiver))
    }
}

pub struct ReverseUdpSender {
    worker: Arc<PortalWorker>,
    id: u16,
    first: bool,
}

impl ReverseUdpSender {
    pub async fn send(&mut self, target: &Target, payload: &[u8]) -> Result<()> {
        ensure!(payload.len() <= 65_507, "oversized UDP packet");
        let frame = if self.first {
            self.first = false;
            encode_new_udp(self.id, target, Some(payload))
        } else {
            encode_keep_udp(self.id, Some(target), payload)
        };
        self.worker
            .tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("reverse portal worker closed"))
    }
}

impl Drop for ReverseUdpSender {
    fn drop(&mut self) {
        self.worker.remove_session(self.id);
        if !self.first {
            let _ = self.worker.tx.try_send(encode_end(self.id, false));
        }
    }
}

pub struct ReverseUdpReceiver {
    rx: mpsc::Receiver<Packet>,
}

impl ReverseUdpReceiver {
    pub(crate) async fn recv(&mut self) -> Option<Packet> {
        self.rx.recv().await
    }
}

// ============================================================================
// Bridge (client side of reverse tunnel; Mux.Cool server)
// ============================================================================

pub struct Bridge {
    pub tag: String,
    pub domain: String,
    monitor_interval: Duration,
    inactivity_timeout: Duration,
}

impl Bridge {
    pub fn new(config: BridgeConfig) -> Result<Self> {
        ensure!(!config.tag.is_empty(), "bridge tag is empty");
        ensure!(!config.domain.is_empty(), "bridge domain is empty");
        let domain = validate_domain(&config.domain)
            .context("invalid reverse bridge domain")?
            .to_ascii_lowercase();
        Ok(Self {
            tag: config.tag,
            domain,
            monitor_interval: DEFAULT_MONITOR_INTERVAL,
            inactivity_timeout: DEFAULT_BRIDGE_INACTIVITY,
        })
    }

    #[cfg(test)]
    fn with_timing(
        config: BridgeConfig,
        monitor_interval: Duration,
        inactivity_timeout: Duration,
    ) -> Result<Self> {
        let mut b = Self::new(config)?;
        b.monitor_interval = monitor_interval;
        b.inactivity_timeout = inactivity_timeout;
        Ok(b)
    }

    /// Runs the bridge monitor loop until `shutdown` fires.
    pub async fn run(
        self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut workers: Vec<Arc<BridgeWorker>> = Vec::new();
        // Workers that left the active pool (DRAIN/closed control) but still serve
        // sessions; kept so that shutdown can close them and their stop channel
        // stays alive.
        let mut draining: Vec<Arc<BridgeWorker>> = Vec::new();
        let mut interval = tokio::time::interval(self.monitor_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                r = shutdown.changed() => {
                    // Err: the shutdown sender is gone, nobody can stop us any more.
                    if r.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    // Retain only active (non-draining, non-closed) workers in the active pool.
                    // Draining workers continue serving existing connections until they close.
                    split_workers(&mut workers, &mut draining);

                    let num_workers = workers.len();
                    let num_connections: usize = workers.iter().map(|w| w.connections()).sum();

                    if num_workers == 0 || num_connections / num_workers > 16 {
                        let target = Target {
                            host: Host::Name(self.domain.clone()),
                            port: 0,
                        };
                        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                        let flow = Flow {
                            inbound: &self.tag,
                            email: "",
                            id: Uuid::nil(),
                            route: 0,
                            peer,
                            listener: peer,
                        };
                        // Dial must not block shutdown/reload and must not hang forever.
                        let sniffing = Sniffing::default();
                        let detected = Detected::default();
                        let dialed = tokio::select! {
                            r = timeout(
                                BRIDGE_DIAL_TIMEOUT,
                                backend.open_tcp(flow, &target, &sniffing, &detected),
                            ) => match r {
                                Ok(r) => r,
                                Err(_) => Err(anyhow::anyhow!("dial timed out")),
                            },
                            r = shutdown.changed() => {
                                if r.is_err() || *shutdown.borrow() {
                                    break;
                                }
                                continue;
                            }
                        };
                        match dialed {
                            Ok((stream, _)) => {
                                let worker = BridgeWorker::spawn(
                                    stream,
                                    self.tag.clone(),
                                    backend.clone(),
                                    traffic.clone(),
                                    self.inactivity_timeout,
                                );
                                workers.push(worker);
                            }
                            Err(err) => {
                                crate::log::warn(
                                    "app/reverse",
                                    &format!(
                                        "bridge {} failed to dial {}: {err:#}",
                                        self.tag, self.domain
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        for worker in workers.into_iter().chain(draining) {
            worker.close();
        }
        Ok(())
    }
}

/// Moves workers that are no longer active into `draining` (still alive, still
/// serving sessions) and forgets workers that have closed.
fn split_workers(workers: &mut Vec<Arc<BridgeWorker>>, draining: &mut Vec<Arc<BridgeWorker>>) {
    let mut keep = Vec::with_capacity(workers.len());
    for w in workers.drain(..) {
        if w.is_active() {
            keep.push(w);
        } else if !w.is_closed() {
            draining.push(w);
        }
    }
    *workers = keep;
    draining.retain(|w| !w.is_closed());
}

/// Recomputes the number of live (non-control) sessions of a worker.
fn recount_sessions(sessions: &HashMap<u16, BridgeSession>, active_connections: &AtomicUsize) {
    active_connections.store(
        sessions
            .values()
            .filter(|s| !matches!(s.input, Some(BridgeInput::Control)))
            .count(),
        Ordering::Relaxed,
    );
}

enum BridgeInput {
    Control,
    Tcp(WriteHalf<SimplexStream>),
    Udp {
        packets: mpsc::Sender<Packet>,
        target: Target,
    },
}

impl BridgeInput {
    async fn send(&mut self, target: Option<Target>, data: Vec<u8>) -> Result<()> {
        match self {
            Self::Control => Ok(()),
            Self::Tcp(stream) => {
                ensure!(target.is_none(), "UDP target on a TCP reverse Mux stream");
                timeout(WRITE_TIMEOUT, stream.write_all(&data)).await??;
                Ok(())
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
                Ok(())
            }
        }
    }
}

struct BridgeSession {
    input: Option<BridgeInput>,
    worker: Option<AbortHandle>,
}

struct BridgeWorker {
    state: Arc<AtomicI32>,
    active_connections: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
}

impl BridgeWorker {
    fn spawn(
        stream: Box<dyn Tunnel>,
        tag: String,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        inactivity_timeout: Duration,
    ) -> Arc<Self> {
        let state = Arc::new(AtomicI32::new(CONTROL_STATE_ACTIVE));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let (stop_tx, stop_rx) = watch::channel(false);

        let worker = Arc::new(Self {
            state: state.clone(),
            active_connections: active_connections.clone(),
            closed: closed.clone(),
            stop_tx,
        });

        tokio::spawn(async move {
            let _ = Box::pin(run_bridge_worker(
                stream,
                tag,
                backend,
                traffic,
                state,
                active_connections,
                inactivity_timeout,
                stop_rx,
            ))
            .await;
            closed.store(true, Ordering::Release);
        });

        worker
    }

    fn is_active(&self) -> bool {
        self.state.load(Ordering::Acquire) == CONTROL_STATE_ACTIVE
            && !self.closed.load(Ordering::Acquire)
    }

    fn connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.stop_tx.send(true);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_bridge_worker(
    stream: Box<dyn Tunnel>,
    tag: String,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    state: Arc<AtomicI32>,
    active_connections: Arc<AtomicUsize>,
    inactivity_timeout: Duration,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (replies, mut output) = mpsc::channel::<Vec<u8>>(64);

    let write_task = async {
        let mut batch = Vec::new();
        while let Some(frame) = output.recv().await {
            crate::mux::write_frames(&mut writer, frame, &mut output, &mut batch).await?;
        }
        Ok::<_, anyhow::Error>(())
    };

    let dispatch_task = async {
        let mut sessions = HashMap::<u16, BridgeSession>::new();
        let mut workers = JoinSet::new();
        let idle = tokio::time::sleep(inactivity_timeout);
        tokio::pin!(idle);
        // After the stop sender is dropped `changed()` fails immediately; disable the branch.
        let mut stop_open = true;

        loop {
            let read_fut = RevFrame::read(&mut reader);
            tokio::pin!(read_fut);
            let frame = loop {
                tokio::select! {
                    r = stop_rx.changed(), if stop_open => match r {
                        Ok(()) => {
                            if *stop_rx.borrow() {
                                return Ok(());
                            }
                        }
                        Err(_) => stop_open = false,
                    },
                    res = &mut read_fut => match res? {
                        Some(f) => break f,
                        None => return Ok(()),
                    },
                    finished = workers.join_next_with_id(), if !workers.is_empty() => {
                        if let Some(Ok((task_id, id))) = finished {
                            if sessions
                                .get(&id)
                                .and_then(|s| s.worker.as_ref())
                                .is_some_and(|w| w.id() == task_id)
                            {
                                sessions.remove(&id);
                            }
                        }
                        // Aborted tasks (JoinError) and replaced sessions also change the count.
                        recount_sessions(&sessions, &active_connections);
                    }
                    _ = &mut idle => {
                        return Ok(());
                    }
                }
            };

            let RevFrame {
                id,
                status,
                options,
                network,
                mut target,
                payload,
            } = frame;

            if status == HEARTBEAT {
                continue;
            }

            if status == END {
                if let Some(session) = sessions.get_mut(&id) {
                    if matches!(session.input, Some(BridgeInput::Control)) {
                        sessions.remove(&id);
                        // Control stream closed cleanly while worker is open:
                        // extend inactivity timer to 24h so draining sessions can finish.
                        idle.as_mut().reset(Instant::now() + DRAIN_INACTIVITY);
                        continue;
                    }
                }
                if options & ERROR != 0 {
                    if let Some(session) = sessions.remove(&id) {
                        if let Some(handle) = session.worker {
                            handle.abort();
                        }
                    }
                    recount_sessions(&sessions, &active_connections);
                } else if let Some(session) = sessions.get_mut(&id) {
                    if let Some(BridgeInput::Tcp(mut s)) = session.input.take() {
                        let _ = s.shutdown().await;
                    } else if matches!(session.input, Some(BridgeInput::Udp { .. })) {
                        session.input = None;
                    }
                }
                continue;
            }

            if status == NEW {
                if let Some(old) = sessions.remove(&id) {
                    if let Some(handle) = old.worker {
                        handle.abort();
                    }
                    recount_sessions(&sessions, &active_connections);
                    let _ = replies.send(encode_response(id, None, None, true)).await;
                    continue;
                }
                let net = network.context("missing reverse Mux network")?;
                let dest = target.take().context("missing reverse Mux destination")?;

                // Control is the reserved session id 1 carrying UDP
                // `reverse:0`. A user stream that merely targets host
                // "reverse" has an allocated id >= 2 and is ordinary traffic;
                // its bytes must never be decoded as reverse.Control.
                if id == CONTROL_SESSION_ID {
                    if net != UDP || !is_internal_domain(&dest) {
                        let _ = replies.send(encode_response(id, None, None, true)).await;
                        continue;
                    }
                    sessions.insert(
                        id,
                        BridgeSession {
                            input: Some(BridgeInput::Control),
                            worker: None,
                        },
                    );
                } else {
                    if sessions.len() >= MAX_SESSIONS {
                        let _ = replies.send(encode_response(id, None, None, true)).await;
                        continue;
                    }
                    let session = spawn_bridge_session(
                        &mut workers,
                        &tag,
                        &backend,
                        &traffic,
                        &replies,
                        id,
                        net,
                        dest,
                    );
                    sessions.insert(id, session);
                    recount_sessions(&sessions, &active_connections);
                }
            }

            if let Some(data) = payload {
                if let Some(session) = sessions.get_mut(&id) {
                    if matches!(session.input, Some(BridgeInput::Control)) {
                        match Control::decode(data.as_slice()) {
                            Ok(ctl) => {
                                state.store(ctl.state, Ordering::Release);
                                idle.as_mut().reset(Instant::now() + inactivity_timeout);
                            }
                            Err(_) => {
                                // Invalid control protobuf terminates this bridge worker.
                                return Ok(());
                            }
                        }
                        continue;
                    }
                    if let Some(input) = session.input.as_mut() {
                        if input.send(target, data).await.is_ok() {
                            continue;
                        }
                    }
                }
                if let Some(session) = sessions.remove(&id) {
                    if let Some(handle) = session.worker {
                        handle.abort();
                    }
                }
                recount_sessions(&sessions, &active_connections);
                let _ = replies.send(encode_response(id, None, None, true)).await;
            }
        }
    };

    tokio::select! {
        res = dispatch_task => res,
        res = write_task => res,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_bridge_session(
    workers: &mut JoinSet<u16>,
    tag: &str,
    backend: &Arc<Backend>,
    traffic: &Arc<Traffic>,
    replies: &mpsc::Sender<Vec<u8>>,
    id: u16,
    network: u8,
    target: Target,
) -> BridgeSession {
    let tag = tag.to_owned();
    let backend = backend.clone();
    let traffic = traffic.clone();
    let replies = replies.clone();

    let (input, worker) = if network == TCP {
        let (read, write) = tokio::io::simplex(16 * 1024);
        let worker = workers.spawn(async move {
            let result = Box::pin(bridge_tcp(
                id, read, &tag, &backend, &traffic, &target, &replies,
            ))
            .await;
            let _ = replies
                .send(encode_response(id, None, None, result.is_err()))
                .await;
            id
        });
        (BridgeInput::Tcp(write), worker)
    } else {
        let (sender, receiver) = mpsc::channel(16);
        let worker = workers.spawn(async move {
            let result =
                Box::pin(bridge_udp(id, receiver, &tag, &backend, &traffic, &replies)).await;
            let _ = replies
                .send(encode_response(id, None, None, result.is_err()))
                .await;
            id
        });
        (
            BridgeInput::Udp {
                packets: sender,
                target,
            },
            worker,
        )
    };

    BridgeSession {
        input: Some(input),
        worker: Some(worker),
    }
}

async fn bridge_tcp(
    id: u16,
    mut input: impl AsyncRead + Unpin,
    tag: &str,
    backend: &Backend,
    traffic: &Arc<Traffic>,
    target: &Target,
    replies: &mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let flow = Flow {
        inbound: tag,
        email: "",
        id: Uuid::nil(),
        route: 0,
        peer,
        listener: peer,
    };
    let origin = Box::pin(crate::open_metered_tcp(
        backend,
        target,
        &Sniffing::default(),
        flow,
        traffic.clone(),
        &Detected::default(),
    ))
    .await?;

    let idle = origin.meter().policy().conn_idle_timeout();
    let (mut read, mut write) = tokio::io::split(origin);
    let progress = crate::half_close::Progress::default();
    let upload = async {
        let mut reader = progress.reader(&mut input);
        crate::half_close::copy(&mut reader, &mut write).await?;
        write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        let mut data = vec![0u8; MAX_CHUNK];
        loop {
            let size = read.read(&mut data).await?;
            if size == 0 {
                return Ok(());
            }
            progress.add(size);
            replies
                .send(encode_response(id, None, Some(&data[..size]), false))
                .await?;
        }
    };
    let relay = crate::half_close::join(upload, download, progress.clone());
    crate::half_close::until_idle(relay, progress.clone(), idle).await
}

async fn bridge_udp(
    id: u16,
    packets: mpsc::Receiver<Packet>,
    tag: &str,
    backend: &Backend,
    traffic: &Arc<Traffic>,
    replies: &mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let sniffing = Sniffing::default();
    let info = ContextInfo {
        backend,
        traffic: traffic.clone(),
        flow: Flow {
            inbound: tag,
            email: "",
            id: Uuid::nil(),
            route: 0,
            peer,
            listener: peer,
        },
        sniffing: &sniffing,
    };
    let (sender, mut receiver) = mpsc::channel::<Packet>(16);
    let read = async {
        while let Some(packet) = receiver.recv().await {
            replies
                .send(encode_response(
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

// ============================================================================
// Tests (unit, xrust <-> xrust loopback, and Go Xray 26.11.9 interop)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    fn test_bridge_worker(state: i32, closed: bool) -> Arc<BridgeWorker> {
        let (stop_tx, _stop_rx) = watch::channel(false);
        Arc::new(BridgeWorker {
            state: Arc::new(AtomicI32::new(state)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            closed: Arc::new(AtomicBool::new(closed)),
            stop_tx,
        })
    }

    #[test]
    fn split_workers_keeps_draining_workers_for_shutdown() {
        let active = test_bridge_worker(CONTROL_STATE_ACTIVE, false);
        let drain = test_bridge_worker(CONTROL_STATE_DRAIN, false);
        let dead = test_bridge_worker(CONTROL_STATE_DRAIN, true);
        let mut workers = vec![active.clone(), drain.clone(), dead];
        let mut draining = Vec::new();
        split_workers(&mut workers, &mut draining);
        assert_eq!(workers.len(), 1);
        assert!(Arc::ptr_eq(&workers[0], &active));
        // Draining worker is retained (so close() can reach it), closed one dropped.
        assert_eq!(draining.len(), 1);
        assert!(Arc::ptr_eq(&draining[0], &drain));
        drain.close();
        split_workers(&mut workers, &mut draining);
        assert!(draining.is_empty());
    }

    #[tokio::test]
    async fn stop_branch_does_not_spin_after_sender_drop() {
        // Mirrors the select in run_bridge_worker: after the sender is dropped the
        // stop branch must be disabled instead of resolving immediately forever.
        let (stop_tx, mut stop_rx) = watch::channel(false);
        drop(stop_tx);
        let mut stop_open = true;
        let mut spins = 0u32;
        let sleep = tokio::time::sleep(Duration::from_millis(50));
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                r = stop_rx.changed(), if stop_open => {
                    spins += 1;
                    if r.is_err() { stop_open = false; }
                }
                _ = &mut sleep => break,
            }
        }
        assert_eq!(spins, 1);
    }

    #[test]
    fn recount_sessions_excludes_control_and_tracks_removals() {
        let mut sessions = HashMap::new();
        let counter = AtomicUsize::new(99);
        sessions.insert(
            1u16,
            BridgeSession {
                input: Some(BridgeInput::Control),
                worker: None,
            },
        );
        let (tx, _rx) = mpsc::channel(1);
        sessions.insert(
            2u16,
            BridgeSession {
                input: Some(BridgeInput::Udp {
                    packets: tx,
                    target: Target::socket("127.0.0.1:1".parse().unwrap()),
                }),
                worker: None,
            },
        );
        recount_sessions(&sessions, &counter);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        sessions.remove(&2);
        recount_sessions(&sessions, &counter);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    fn xray_bin() -> String {
        std::env::var("XRAY_BIN").unwrap_or_else(|_| "xray".to_string())
    }

    fn reserve_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn reserve_udp_port() -> u16 {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    }

    async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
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

    async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        (addr, handle)
    }

    #[test]
    fn control_protobuf_wire_compat() {
        let active = Control {
            state: CONTROL_STATE_ACTIVE,
            random: vec![0xaa, 0xbb, 0xcc],
        };
        let encoded = active.encode_to_vec();
        // Proto3 omits state=0; field 99 length-delimited tag = (99 << 3) | 2 = 794 -> [0x9a, 0x06].
        assert_eq!(encoded, vec![0x9a, 0x06, 0x03, 0xaa, 0xbb, 0xcc]);
        assert_eq!(Control::decode(encoded.as_slice()).unwrap(), active);

        let drain = Control {
            state: CONTROL_STATE_DRAIN,
            random: vec![0x11, 0x22],
        };
        let encoded = drain.encode_to_vec();
        assert_eq!(encoded, vec![0x08, 0x01, 0x9a, 0x06, 0x02, 0x11, 0x22]);
        assert_eq!(Control::decode(encoded.as_slice()).unwrap(), drain);
    }

    #[tokio::test]
    async fn user_stream_targeting_reverse_cannot_change_bridge_control_state() {
        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "direct", "protocol": "freedom"}
        ]))
        .unwrap();
        let backend = Arc::new(Backend::Native(
            crate::routing::Router::new(
                crate::routing::RoutingConfig::default(),
                outbounds,
                None,
                None,
            )
            .unwrap(),
        ));
        let (portal_side, bridge_side) = tokio::io::duplex(64 * 1024);
        let stream: Box<dyn Tunnel> = Box::new(bridge_side);
        let state = Arc::new(AtomicI32::new(CONTROL_STATE_ACTIVE));
        let active = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let worker = tokio::spawn(run_bridge_worker(
            stream,
            "bridge".into(),
            backend,
            Arc::new(Traffic::default()),
            state.clone(),
            active.clone(),
            Duration::from_secs(60),
            stop_rx,
        ));
        let mut portal = portal_side;
        let control_target = Target {
            host: Host::Name(INTERNAL_DOMAIN.into()),
            port: 0,
        };
        let drain = Control {
            state: CONTROL_STATE_DRAIN,
            random: vec![0x08, 0x01],
        }
        .encode_to_vec();

        // Exactly what an ordinary authenticated user produces when traffic
        // is routed to the reverse portal with destination host "reverse".
        let spoof = encode_new_udp(2, &control_target, Some(&drain));
        portal.write_all(&spoof).await.unwrap();
        portal.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            state.load(Ordering::Acquire),
            CONTROL_STATE_ACTIVE,
            "user data on an allocated session id must not be decoded as reverse.Control"
        );

        // Real PortalWorker heartbeats use reserved session id 1 and still work.
        let heartbeat = encode_new_udp(CONTROL_SESSION_ID, &control_target, Some(&drain));
        portal.write_all(&heartbeat).await.unwrap();
        portal.flush().await.unwrap();
        timeout(Duration::from_secs(1), async {
            while state.load(Ordering::Acquire) != CONTROL_STATE_DRAIN {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("reserved control session must update bridge state");
        stop_tx.send(true).unwrap();
        timeout(Duration::from_secs(1), worker)
            .await
            .expect("bridge worker stopped")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn static_picker_empty_and_selection() {
        let picker = StaticMuxPicker::new();
        assert!(picker.pick_available().is_err());

        let (_a_bridge, a_portal) = tokio::io::duplex(4096);
        let (_b_bridge, b_portal) = tokio::io::duplex(4096);
        let w1 = PortalWorker::spawn(a_portal, 256, Duration::from_secs(60));
        let w2 = PortalWorker::spawn(b_portal, 256, Duration::from_secs(60));
        picker.add_worker(w1.clone());
        picker.add_worker(w2.clone());

        // Simulate w1 having 2 active connections -> picker should pick w2.
        w1.active.store(2, Ordering::Relaxed);
        let picked = picker.pick_available().unwrap();
        assert!(Arc::ptr_eq(&picked, &w2));

        // Mark w2 draining -> picker should prefer active w1 even with more connections.
        w2.draining.store(true, Ordering::Release);
        let picked = picker.pick_available().unwrap();
        assert!(Arc::ptr_eq(&picked, &w1));

        // Mark w1 draining too -> fallback picks w2 (fewer active connections).
        w1.draining.store(true, Ordering::Release);
        let picked = picker.pick_available().unwrap();
        assert!(Arc::ptr_eq(&picked, &w2));

        w1.close();
        w2.close();
    }

    #[tokio::test]
    async fn xrust_bridge_portal_tcp_and_udp_relay() {
        let (tcp_echo_addr, _tcp_echo) = spawn_tcp_echo().await;
        let (udp_echo_addr, _udp_echo) = spawn_udp_echo().await;

        let portal_vless_port = reserve_tcp_port();
        let portal_ext_tcp_port = reserve_tcp_port();
        let portal_ext_udp_port = reserve_udp_port();
        let uuid = Uuid::new_v4().to_string();

        let portal_json = serde_json::json!({
            "reverse": {
                "portals": [
                    { "tag": "portal", "domain": "private.cloud.com" }
                ]
            },
            "inbounds": [
                {
                    "tag": "interconn",
                    "listen": "127.0.0.1",
                    "port": portal_vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{ "id": uuid }]
                    },
                    "streamSettings": { "network": "tcp" }
                },
                {
                    "tag": "ext-tcp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_tcp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": tcp_echo_addr.port(),
                        "network": "tcp"
                    }
                },
                {
                    "tag": "ext-udp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_udp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": udp_echo_addr.port(),
                        "network": "udp"
                    }
                }
            ],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["interconn"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "portal"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["ext-tcp", "ext-udp"],
                        "outboundTag": "portal"
                    }
                ]
            }
        });

        let bridge_json = serde_json::json!({
            "reverse": {
                "bridges": [
                    { "tag": "bridge", "domain": "private.cloud.com" }
                ]
            },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                {
                    "tag": "interconn",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": portal_vless_port,
                            "users": [{ "id": uuid, "encryption": "none" }]
                        }]
                    },
                    "streamSettings": { "network": "tcp" }
                }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "interconn"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "outboundTag": "direct"
                    }
                ]
            }
        });

        let portal_inst = crate::embed::Instance::start_json(&portal_json.to_string()).unwrap();
        let bridge_inst = crate::embed::Instance::start_json(&bridge_json.to_string()).unwrap();

        // Wait for bridge to register with portal and verify TCP echo.
        let mut tcp_ok = false;
        for _ in 0..30 {
            if let Ok(mut conn) = TcpStream::connect(("127.0.0.1", portal_ext_tcp_port)).await {
                if conn.write_all(b"hello reverse tcp").await.is_ok() {
                    let mut buf = [0u8; 32];
                    if let Ok(Ok(n)) = timeout(Duration::from_secs(2), conn.read(&mut buf)).await {
                        if &buf[..n] == b"hello reverse tcp" {
                            tcp_ok = true;
                            break;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(tcp_ok, "xrust bridge <-> portal TCP relay failed");

        // Verify UDP echo through reverse tunnel.
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_client
            .connect(("127.0.0.1", portal_ext_udp_port))
            .await
            .unwrap();
        let mut udp_ok = false;
        for _ in 0..10 {
            udp_client.send(b"hello reverse udp").await.unwrap();
            let mut buf = [0u8; 64];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(500), udp_client.recv(&mut buf)).await
            {
                if &buf[..n] == b"hello reverse udp" {
                    udp_ok = true;
                    break;
                }
            }
        }
        assert!(udp_ok, "xrust bridge <-> portal UDP relay failed");

        drop(bridge_inst);
        drop(portal_inst);
    }

    #[tokio::test]
    async fn xrust_bridge_portal_drain_and_reconnect() {
        let (tcp_echo_addr, _tcp_echo) = spawn_tcp_echo().await;

        // Portal with drain_threshold = 2 and fast 100ms heartbeat.
        let portal = Portal::with_timing(
            PortalConfig {
                tag: "portal".into(),
                domain: "drain.test".into(),
            },
            2,
            Duration::from_millis(100),
        )
        .unwrap();

        let routing_cfg: crate::routing::RoutingConfig =
            serde_json::from_value(serde_json::json!({
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "domain": ["full:drain.test"],
                        "outboundTag": "portal"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "outboundTag": "direct"
                    }
                ]
            }))
            .unwrap();
        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            { "tag": "direct", "protocol": "freedom" }
        ]))
        .unwrap();
        let router = crate::routing::Router::new_with_reverse(
            routing_cfg,
            outbounds,
            None,
            None,
            vec![portal.clone()],
        )
        .unwrap();
        router.insert_local("bridge".into());
        let backend = Arc::new(Backend::Native(router));
        let traffic = Arc::new(Traffic::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let bridge = Bridge::with_timing(
            BridgeConfig {
                tag: "bridge".into(),
                domain: "drain.test".into(),
            },
            Duration::from_millis(150),
            Duration::from_secs(5),
        )
        .unwrap();
        let bridge_task = tokio::spawn(bridge.run(backend.clone(), traffic, shutdown_rx));

        // Wait until first worker connects.
        let mut ready = false;
        for _ in 0..30 {
            if portal.worker_count() >= 1 {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "bridge did not connect to portal");

        let echo_target = Target::socket(tcp_echo_addr);
        // Open 4 connections sequentially: after 3 (> threshold 2), first worker drains
        // and bridge monitor automatically dials a replacement worker.
        for i in 0..4 {
            let mut stream = timeout(Duration::from_secs(3), portal.open_tcp(&echo_target))
                .await
                .unwrap()
                .unwrap();
            let msg = format!("msg-{i}");
            stream.write_all(msg.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, msg.as_bytes());
            if i == 2 {
                // Allow heartbeat (100ms) + bridge monitor (150ms) to drain & reconnect.
                tokio::time::sleep(Duration::from_millis(450)).await;
            }
        }

        // Verify a fresh non-draining worker was created.
        assert!(
            portal.worker_count() >= 2
                || portal
                    .picker
                    .workers
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|w| !w.is_draining()),
            "expected a fresh active worker after drain"
        );

        let _ = shutdown_tx.send(true);
        let _ = timeout(Duration::from_secs(2), bridge_task).await;
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct PbBridgeConfig {
        #[prost(string, tag = "1")]
        tag: String,
        #[prost(string, tag = "2")]
        domain: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct PbPortalConfig {
        #[prost(string, tag = "1")]
        tag: String,
        #[prost(string, tag = "2")]
        domain: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct PbReverseConfig {
        #[prost(message, repeated, tag = "1")]
        bridge_config: Vec<PbBridgeConfig>,
        #[prost(message, repeated, tag = "2")]
        portal_config: Vec<PbPortalConfig>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct PbTypedMessage {
        #[prost(string, tag = "1")]
        r#type: String,
        #[prost(bytes = "vec", tag = "2")]
        value: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct PbAppPatch {
        #[prost(message, repeated, tag = "4")]
        app: Vec<PbTypedMessage>,
    }

    async fn spawn_xray(config: &serde_json::Value) -> (tokio::process::Child, std::path::PathBuf) {
        let mut base = config.clone();
        let rev_val = base.as_object_mut().and_then(|m| m.remove("reverse"));

        let json_path =
            std::env::temp_dir().join(format!("xrust-reverse-test-{}.json", Uuid::new_v4()));
        let pb_path =
            std::env::temp_dir().join(format!("xrust-reverse-test-{}.pb", Uuid::new_v4()));
        std::fs::write(&json_path, serde_json::to_vec_pretty(&base).unwrap()).unwrap();

        // Go Xray 26.11.9 still ships `app/reverse` (loaded via protobuf), while its JSON
        // loader rejects top-level `"reverse"`. Convert the base JSON via `xray convert pb`
        // and append `xray.app.reverse.Config` to `xray.core.Config.app` (field 4).
        let output = tokio::process::Command::new(xray_bin())
            .args([
                "convert",
                "pb",
                "-outpbfile",
                pb_path.to_str().unwrap(),
                json_path.to_str().unwrap(),
            ])
            .output()
            .await
            .expect("run xray convert pb");
        let _ = std::fs::remove_file(&json_path);
        assert!(
            output.status.success(),
            "xray convert pb failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut pb_bytes = std::fs::read(&pb_path).unwrap();

        if let Some(rev_val) = rev_val {
            let rev_cfg: ReverseConfig = serde_json::from_value(rev_val).unwrap();
            let pb_rev = PbReverseConfig {
                bridge_config: rev_cfg
                    .bridges
                    .into_iter()
                    .map(|b| PbBridgeConfig {
                        tag: b.tag,
                        domain: b.domain,
                    })
                    .collect(),
                portal_config: rev_cfg
                    .portals
                    .into_iter()
                    .map(|p| PbPortalConfig {
                        tag: p.tag,
                        domain: p.domain,
                    })
                    .collect(),
            };
            let patch = PbAppPatch {
                app: vec![PbTypedMessage {
                    r#type: "xray.app.reverse.Config".into(),
                    value: pb_rev.encode_to_vec(),
                }],
            };
            pb_bytes.extend_from_slice(&patch.encode_to_vec());
        }

        std::fs::write(&pb_path, &pb_bytes).unwrap();
        let child = tokio::process::Command::new(xray_bin())
            .args(["run", "-format", "pb", "-c", pb_path.to_str().unwrap()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn Go Xray 26.11.9");
        (child, pb_path)
    }

    #[tokio::test]
    async fn interop_xrust_bridge_to_go_xray_portal() {
        let bin = xray_bin();
        if !std::path::Path::new(&bin).exists() {
            eprintln!("skipping interop test: {bin} not found");
            return;
        }

        let (tcp_echo_addr, _tcp_echo) = spawn_tcp_echo().await;
        let (udp_echo_addr, _udp_echo) = spawn_udp_echo().await;

        let portal_vless_port = reserve_tcp_port();
        let portal_ext_tcp_port = reserve_tcp_port();
        let portal_ext_udp_port = reserve_udp_port();
        let uuid = Uuid::new_v4().to_string();

        let go_portal_cfg = serde_json::json!({
            "log": { "loglevel": "warning" },
            "reverse": {
                "portals": [
                    { "tag": "portal", "domain": "private.cloud.com" }
                ]
            },
            "inbounds": [
                {
                    "tag": "interconn",
                    "listen": "127.0.0.1",
                    "port": portal_vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{ "id": uuid }]
                    },
                    "streamSettings": { "network": "tcp" }
                },
                {
                    "tag": "ext-tcp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_tcp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": tcp_echo_addr.port(),
                        "network": "tcp"
                    }
                },
                {
                    "tag": "ext-udp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_udp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": udp_echo_addr.port(),
                        "network": "udp"
                    }
                }
            ],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["interconn"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "portal"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["ext-tcp", "ext-udp"],
                        "outboundTag": "portal"
                    }
                ]
            }
        });

        let (mut xray, cfg_path) = spawn_xray(&go_portal_cfg).await;
        // Wait for Go Xray VLESS listener to be ready.
        for _ in 0..30 {
            if TcpStream::connect(("127.0.0.1", portal_vless_port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let xrust_bridge_cfg = serde_json::json!({
            "reverse": {
                "bridges": [
                    { "tag": "bridge", "domain": "private.cloud.com" }
                ]
            },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                {
                    "tag": "interconn",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": portal_vless_port,
                            "users": [{ "id": uuid, "encryption": "none" }]
                        }]
                    },
                    "streamSettings": { "network": "tcp" }
                }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "interconn"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "outboundTag": "direct"
                    }
                ]
            }
        });

        let bridge_inst =
            crate::embed::Instance::start_json(&xrust_bridge_cfg.to_string()).unwrap();

        let mut tcp_ok = false;
        for _ in 0..40 {
            if let Ok(mut conn) = TcpStream::connect(("127.0.0.1", portal_ext_tcp_port)).await {
                if conn
                    .write_all(b"xrust-bridge-to-go-portal-tcp")
                    .await
                    .is_ok()
                {
                    let mut buf = [0u8; 64];
                    if let Ok(Ok(n)) = timeout(Duration::from_secs(2), conn.read(&mut buf)).await {
                        if &buf[..n] == b"xrust-bridge-to-go-portal-tcp" {
                            tcp_ok = true;
                            break;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(tcp_ok, "xrust bridge -> Go Xray portal TCP relay failed");

        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_client
            .connect(("127.0.0.1", portal_ext_udp_port))
            .await
            .unwrap();
        let mut udp_ok = false;
        for _ in 0..10 {
            udp_client
                .send(b"xrust-bridge-to-go-portal-udp")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(500), udp_client.recv(&mut buf)).await
            {
                if &buf[..n] == b"xrust-bridge-to-go-portal-udp" {
                    udp_ok = true;
                    break;
                }
            }
        }
        assert!(udp_ok, "xrust bridge -> Go Xray portal UDP relay failed");

        drop(bridge_inst);
        let _ = xray.kill().await;
        let _ = std::fs::remove_file(cfg_path);
    }

    #[tokio::test]
    async fn interop_go_xray_bridge_to_xrust_portal() {
        let bin = xray_bin();
        if !std::path::Path::new(&bin).exists() {
            eprintln!("skipping interop test: {bin} not found");
            return;
        }

        let (tcp_echo_addr, _tcp_echo) = spawn_tcp_echo().await;
        let (udp_echo_addr, _udp_echo) = spawn_udp_echo().await;

        let portal_vless_port = reserve_tcp_port();
        let portal_ext_tcp_port = reserve_tcp_port();
        let portal_ext_udp_port = reserve_udp_port();
        let uuid = Uuid::new_v4().to_string();

        let xrust_portal_cfg = serde_json::json!({
            "reverse": {
                "portals": [
                    { "tag": "portal", "domain": "private.cloud.com" }
                ]
            },
            "inbounds": [
                {
                    "tag": "interconn",
                    "listen": "127.0.0.1",
                    "port": portal_vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{ "id": uuid }]
                    },
                    "streamSettings": { "network": "tcp" }
                },
                {
                    "tag": "ext-tcp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_tcp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": tcp_echo_addr.port(),
                        "network": "tcp"
                    }
                },
                {
                    "tag": "ext-udp",
                    "listen": "127.0.0.1",
                    "port": portal_ext_udp_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": udp_echo_addr.port(),
                        "network": "udp"
                    }
                }
            ],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["interconn"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "portal"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["ext-tcp", "ext-udp"],
                        "outboundTag": "portal"
                    }
                ]
            }
        });

        let portal_inst =
            crate::embed::Instance::start_json(&xrust_portal_cfg.to_string()).unwrap();

        let go_bridge_cfg = serde_json::json!({
            "log": { "loglevel": "warning" },
            "reverse": {
                "bridges": [
                    { "tag": "bridge", "domain": "private.cloud.com" }
                ]
            },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                {
                    "tag": "interconn",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": portal_vless_port,
                            "users": [{ "id": uuid, "encryption": "none" }]
                        }]
                    },
                    "streamSettings": { "network": "tcp" }
                }
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "domain": ["full:private.cloud.com"],
                        "outboundTag": "interconn"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["bridge"],
                        "outboundTag": "direct"
                    }
                ]
            }
        });

        let (mut xray, cfg_path) = spawn_xray(&go_bridge_cfg).await;

        let mut tcp_ok = false;
        for _ in 0..40 {
            if let Ok(mut conn) = TcpStream::connect(("127.0.0.1", portal_ext_tcp_port)).await {
                if conn
                    .write_all(b"go-bridge-to-xrust-portal-tcp")
                    .await
                    .is_ok()
                {
                    let mut buf = [0u8; 64];
                    if let Ok(Ok(n)) = timeout(Duration::from_secs(2), conn.read(&mut buf)).await {
                        if &buf[..n] == b"go-bridge-to-xrust-portal-tcp" {
                            tcp_ok = true;
                            break;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(tcp_ok, "Go Xray bridge -> xrust portal TCP relay failed");

        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_client
            .connect(("127.0.0.1", portal_ext_udp_port))
            .await
            .unwrap();
        let mut udp_ok = false;
        for _ in 0..10 {
            udp_client
                .send(b"go-bridge-to-xrust-portal-udp")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(500), udp_client.recv(&mut buf)).await
            {
                if &buf[..n] == b"go-bridge-to-xrust-portal-udp" {
                    udp_ok = true;
                    break;
                }
            }
        }
        assert!(udp_ok, "Go Xray bridge -> xrust portal UDP relay failed");

        let _ = xray.kill().await;
        let _ = std::fs::remove_file(cfg_path);
        drop(portal_inst);
    }
}
