use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, timeout};
use uuid::Uuid;

thread_local! {
    static UDP_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

type RouteEntry = (Sender, Meter, Arc<AtomicBool>, tokio::task::AbortHandle);

use crate::backend::{Backend, Flow, Tunnel, vision_cascade};
use crate::egress::{Egress, VlessStream, put_socks_target, read_socks_target};
use crate::go_router::read_response_hint;
use crate::routing::Target;
use crate::sniff::{Detected, QuicProbe, Sniffing};
use crate::state::{Meter, Traffic};
use crate::vless::{put_target, read_target, vision_first};

const UDP_IDLE: Duration = Duration::from_secs(120);
const MAX_DATAGRAM: usize = 65_507;
const MAX_DESTINATIONS: usize = 32;

tokio::task_local! {
    /// Policy level of the session's user. Scoped by an inbound around
    /// [`relay`]/[`relay_packets`] (the routes are opened inside that task);
    /// unset means level 0.
    pub(crate) static USER_LEVEL: u32;
}

fn user_level() -> u32 {
    USER_LEVEL.try_with(|level| *level).unwrap_or(0)
}

pub struct ContextInfo<'a> {
    pub backend: &'a Backend,
    pub traffic: Arc<Traffic>,
    pub flow: Flow<'a>,
    pub sniffing: &'a Sniffing,
}

enum Sender {
    Datagram(Arc<UdpSocket>),
    Socks(Arc<UdpSocket>, Target),
    Shadowsocks(Arc<UdpSocket>, crate::shadowsocks::Remote, Target),
    Stream(Box<dyn AsyncWrite + Send + Unpin>, Option<(Target, bool)>),
    Mux(crate::mux::MuxUdpSender, Target),
    ReverseMux(crate::reverse::ReverseUdpSender, Target),
    Hysteria(crate::hysteria_out::Session, Target),
    WireGuard(crate::wireguard::UdpSender),
    Dns(mpsc::Sender<Vec<u8>>),
}

impl Sender {
    async fn send(&mut self, payload: &[u8]) -> Result<usize> {
        match self {
            Self::Dns(tx) => {
                tx.send(payload.to_vec())
                    .await
                    .map_err(|_| anyhow::anyhow!("DNS outbound closed"))?;
                Ok(payload.len())
            }
            Self::Mux(sender, target) => {
                sender.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::ReverseMux(sender, target) => {
                sender.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::Hysteria(session, target) => {
                session.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::WireGuard(sender) => {
                sender.send(payload).await?;
                Ok(payload.len())
            }
            Self::Datagram(socket) => Ok(socket.send(payload).await?),
            Self::Socks(socket, target) => {
                let mut packet = vec![0, 0, 0];
                put_socks_target(&mut packet, target)?;
                packet.extend(payload);
                socket.send(&packet).await?;
                Ok(payload.len())
            }
            Self::Shadowsocks(socket, remote, target) => {
                socket.send(&remote.seal_datagram(target, payload)?).await?;
                Ok(payload.len())
            }
            Self::Stream(socket, xudp) => {
                let mut frame = Vec::with_capacity(payload.len() + 32);
                if let Some((target, first)) = xudp {
                    frame.extend_from_slice(&[0, 0, 0, 0, if *first { 1 } else { 2 }, 1]);
                    if *first {
                        frame.push(2);
                        put_target(&mut frame, target);
                        *first = false;
                    }
                    let metadata_len = (frame.len() - 2) as u16;
                    frame[..2].copy_from_slice(&metadata_len.to_be_bytes());
                }
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(payload);
                socket.write_all(&frame).await?;
                socket.flush().await?;
                Ok(payload.len())
            }
        }
    }
}

pub(crate) struct Packet {
    pub target: Target,
    pub data: Vec<u8>,
}

/// Where the replies of [`relay_packets`] go.
#[derive(Clone)]
pub(crate) enum Replies {
    Packets(mpsc::Sender<Packet>),
    /// Straight into a Mux connection's writer queue as sub-stream `id`'s
    /// reply: no hop through the sub-stream's task.
    Mux(mpsc::Sender<crate::mux::Reply>, u16),
    /// Sealed and sent on the inbound's socket right away.
    Datagram(Arc<DatagramSink>),
    /// Encoded into a Hysteria session's QUIC datagrams right away.
    Hysteria(Arc<crate::hysteria::Replies>),
}

impl Replies {
    async fn send(&self, packet: Packet) -> Result<(), ()> {
        match self {
            Self::Packets(sender) => sender.send(packet).await.map_err(drop),
            Self::Mux(sender, id) => sender
                .send(crate::mux::Reply::Udp(*id, packet))
                .await
                .map_err(drop),
            Self::Datagram(sink) => {
                sink.send(&packet).await;
                Ok(())
            }
            Self::Hysteria(replies) => replies.send(packet).await,
        }
    }
}

/// Seals a reply into the buffer and names its destination; None drops it.
pub(crate) type Seal = dyn Fn(&Packet, &mut Vec<u8>) -> Option<SocketAddr> + Send + Sync;

/// Replies sealed and sent on a datagram socket by whichever task has them
/// (the route's receiver), without a hop through the session's task.
pub(crate) struct DatagramSink {
    socket: Arc<UdpSocket>,
    seal: Box<Seal>,
}

impl DatagramSink {
    pub(crate) fn new(socket: Arc<UdpSocket>, seal: Box<Seal>) -> Self {
        Self { socket, seal }
    }

    /// One unsendable reply is lost, as any datagram may be; the session goes on.
    async fn send(&self, packet: &Packet) {
        thread_local! {
            static WIRE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        // Sealed into a per-thread buffer and sent at once; only a full socket
        // buffer makes the reply wait, in a buffer of its own.
        let waiting = WIRE.with_borrow_mut(|wire| {
            let peer = (self.seal)(packet, wire)?;
            let waiting = match self.socket.try_send_to(wire, peer) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => Some((wire.clone(), peer)),
                _ => None,
            };
            if wire.capacity() > 2 * MAX_DATAGRAM {
                *wire = Vec::new();
            }
            waiting
        });
        if let Some((wire, peer)) = waiting {
            let _ = self.socket.send_to(&wire, peer).await;
        }
    }
}

impl From<mpsc::Sender<Packet>> for Replies {
    fn from(sender: mpsc::Sender<Packet>) -> Self {
        Self::Packets(sender)
    }
}

/// A shortcut from a Mux connection's reader to one sub-stream's direct UDP
/// route: the reader sends there itself instead of waking the sub-stream's
/// task, but only while nothing it queued for that task is still unsent, so
/// datagrams keep their order.
#[derive(Default)]
pub(crate) struct Direct {
    route: std::sync::Mutex<Option<DirectRoute>>,
    /// Packets handed to the sub-stream's relay and not yet done with.
    queued: AtomicUsize,
    /// A route whose send failed here, for the relay to drop as it drops
    /// routes that fail in its own hands.
    broken: std::sync::Mutex<Option<Target>>,
    has_broken: AtomicBool,
}

struct DirectRoute {
    target: Target,
    socket: Arc<UdpSocket>,
    meter: Meter,
    active: Arc<AtomicBool>,
}

impl Direct {
    /// Sends `data` to `target` on the published route; false when the
    /// packet must go through the relay instead.
    pub(crate) fn try_send(&self, target: &Target, data: &[u8]) -> bool {
        if self.queued.load(Acquire) != 0 {
            return false;
        }
        let mut slot = self.route.lock().unwrap();
        let Some(route) = slot.as_ref().filter(|route| route.target == *target) else {
            return false;
        };
        // Shaped traffic waits in the relay; the reader never sleeps.
        if route.meter.shape_chunk_limit(true).is_some() {
            return false;
        }
        match route.socket.try_send(data) {
            Ok(sent) => {
                route.active.store(true, Relaxed);
                route.meter.add(sent, true);
                true
            }
            // A full buffer: the relay waits for room.
            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
            // As in the relay, the packet is lost and the route goes.
            Err(_) => {
                let broken = slot.take().map(|route| route.target);
                drop(slot);
                *self.broken.lock().unwrap() = broken;
                self.has_broken.store(true, Release);
                true
            }
        }
    }

    /// The route that failed in [`Direct::try_send`], once.
    fn take_broken(&self) -> Option<Target> {
        if !self.has_broken.swap(false, Acquire) {
            return None;
        }
        self.broken.lock().unwrap().take()
    }

    /// Counts a packet handed to the relay.
    pub(crate) fn queue(&self) {
        self.queued.fetch_add(1, AcqRel);
    }

    /// Takes back [`Direct::queue`] for a packet that was not queued after all.
    pub(crate) fn unqueue(&self) {
        self.done(1);
    }

    fn done(&self, packets: usize) {
        if packets != 0 {
            self.queued.fetch_sub(packets, AcqRel);
        }
    }

    /// Publishes the route of `target` if the slot is free.
    fn publish(&self, target: &Target, entry: &RouteEntry) {
        let (Sender::Datagram(socket), meter, active, _) = entry else {
            return;
        };
        let mut route = self.route.lock().unwrap();
        if route.is_none() {
            *route = Some(DirectRoute {
                target: target.clone(),
                socket: socket.clone(),
                meter: meter.clone(),
                active: active.clone(),
            });
        }
    }

    /// Withdraws the route of `target` (all routes when None).
    fn forget(&self, target: Option<&Target>) {
        let mut route = self.route.lock().unwrap();
        if route
            .as_ref()
            .is_some_and(|route| target.is_none_or(|target| route.target == *target))
        {
            *route = None;
        }
    }
}

/// Withdraws the shortcut when the relay ends, even if it is aborted.
struct Withdraw<'a>(&'a Direct);

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        self.0.forget(None);
    }
}

/// Last-activity clock of one UDP session, shared by the uplink and downlink halves.
pub(crate) struct Activity {
    start: tokio::time::Instant,
    last_ms: std::sync::atomic::AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn deadline(&self, idle: Duration) -> tokio::time::Instant {
        let last = self.last_ms.load(std::sync::atomic::Ordering::Relaxed);
        self.start + Duration::from_millis(last) + idle
    }
}

/// Resolves once no traffic moved for `idle`. One timer, re-armed only when it fires.
pub(crate) async fn until_idle(activity: &Activity, idle: Duration) {
    let sleep = tokio::time::sleep_until(activity.deadline(idle));
    tokio::pin!(sleep);
    loop {
        (&mut sleep).await;
        let deadline = activity.deadline(idle);
        if deadline <= tokio::time::Instant::now() {
            return;
        }
        sleep.as_mut().reset(deadline);
    }
}

struct PendingQuic {
    probe: QuicProbe,
    packets: Vec<Vec<u8>>,
    deadline: Instant,
}

pub async fn relay(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut target: Option<Target>,
    ctx: ContextInfo<'_>,
    vision: Option<Uuid>,
) -> Result<()> {
    let xudp = target.is_none();
    let udp_idle = ctx.traffic.policy.conn_idle_timeout().min(UDP_IDLE);
    let (sender, mut replies) = mpsc::channel::<Packet>(32);
    let (input, packets) = mpsc::channel::<Packet>(16);
    // Downlink traffic keeps the session alive too (Go ActivityTimer).
    let downlink = Arc::new(AtomicBool::new(false));
    let uplink_downlink = downlink.clone();
    let read = async move {
        // One idle timer for the session: packets only move `last`, and the
        // timer is re-armed when it fires early.
        let mut last = Instant::now();
        let idle = tokio::time::sleep(udp_idle);
        tokio::pin!(idle);
        loop {
            let packet = {
                let next = read_packet(&mut reader, xudp, &mut target);
                tokio::pin!(next);
                loop {
                    tokio::select! {
                        result = next.as_mut() => break result?,
                        () = &mut idle => {
                            if last.elapsed() < udp_idle {
                                idle.as_mut().reset(last + udp_idle);
                            } else if uplink_downlink.swap(false, Relaxed) {
                                last = Instant::now();
                                idle.as_mut().reset(last + udp_idle);
                            } else {
                                bail!("UDP session idle");
                            }
                        }
                    }
                }
            };
            last = Instant::now();
            let Some(packet) = packet else { break };
            if input.send(packet).await.is_err() {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut first = vision;
        let mut batch = Vec::new();
        while let Some(packet) = replies.recv().await {
            downlink.store(true, Relaxed);
            if let Some(user) = first.take() {
                let mut frame = Vec::new();
                put_reply_frame(&mut frame, xudp, packet);
                vision_first(&mut writer, user, &frame).await?;
            } else {
                // Replies already queued go out with one write and one flush.
                crate::mux::write_queued(
                    &mut writer,
                    packet,
                    &mut replies,
                    &mut batch,
                    |_| None,
                    |packet, out| put_reply_frame(out, xudp, packet),
                )
                .await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = async { tokio::try_join!(read, relay_packets(packets, sender, &ctx)).map(|_| ()) } => result,
        result = receive => result,
    }
}

/// Appends a reply as a VLESS UDP frame: XUDP (metadata with the source
/// address) or plain (length and payload).
fn put_reply_frame(out: &mut Vec<u8>, xudp: bool, packet: Packet) {
    if xudp {
        let start = out.len();
        out.extend_from_slice(&[0, 0, 0, 0, 2, 1, 2]);
        put_target(out, &packet.target);
        let metadata_len = (out.len() - start - 2) as u16;
        out[start..start + 2].copy_from_slice(&metadata_len.to_be_bytes());
    }
    out.extend_from_slice(&(packet.data.len() as u16).to_be_bytes());
    out.extend_from_slice(&packet.data);
}

pub(crate) async fn relay_packets(
    packets: mpsc::Receiver<Packet>,
    sender: impl Into<Replies>,
    ctx: &ContextInfo<'_>,
) -> Result<()> {
    relay_packets_with(packets, sender.into(), ctx, None).await
}

/// [`relay_packets`] that publishes a direct route in `direct` for the
/// caller's shortcut.
pub(crate) async fn relay_packets_with(
    mut packets: mpsc::Receiver<Packet>,
    sender: Replies,
    ctx: &ContextInfo<'_>,
    direct: Option<&Direct>,
) -> Result<()> {
    let _withdraw = direct.map(Withdraw);
    let result = relay_packets_inner(&mut packets, sender, ctx, direct).await;
    // Close explicitly so a caller holding the matching `Sender` sees
    // `is_closed()` as soon as the relay ends, even on error or idle exit.
    packets.close();
    drop(packets);
    result
}

async fn relay_packets_inner(
    packets: &mut mpsc::Receiver<Packet>,
    sender: Replies,
    ctx: &ContextInfo<'_>,
    direct: Option<&Direct>,
) -> Result<()> {
    let mut sockets = HashMap::<Target, RouteEntry>::new();
    let mut torrent_sockets = HashMap::<Target, RouteEntry>::new();
    let mut pending = HashMap::<Target, PendingQuic>::new();
    let mut receivers = JoinSet::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(60));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);
    cleanup.tick().await;
    // Packets taken from the queue in the last turn, done with now.
    let mut taken = 0;
    loop {
        if let Some(direct) = direct {
            direct.done(std::mem::take(&mut taken));
            if let Some(target) = direct.take_broken() {
                // The direct shortcut carries a BitTorrent route just like any
                // other one; withdraw the owning entry from whichever table
                // holds it, not only from `sockets`.
                withdraw_route(&target, &mut sockets, &mut torrent_sockets, Some(direct));
            }
        }
        let route_count = sockets.len() + torrent_sockets.len();
        let deadline = pending
            .iter()
            .min_by_key(|(_, entry)| entry.deadline)
            .map(|(target, entry)| (target.clone(), entry.deadline));
        let (target, frames, detected) = tokio::select! {
            _ = receivers.join_next(), if !receivers.is_empty() => continue,
            _ = cleanup.tick(), if !sockets.is_empty() || !torrent_sockets.is_empty() => {
                let sweep = |routes: &mut HashMap<Target, RouteEntry>| {
                    routes.retain(|target, (_, _, active, abort)| {
                        if active.swap(false, Relaxed) {
                            true
                        } else {
                            abort.abort();
                            if let Some(direct) = direct {
                                direct.forget(Some(target));
                            }
                            false
                        }
                    });
                };
                sweep(&mut sockets);
                sweep(&mut torrent_sockets);
                continue;
            }
            _ = async {
                if let Some((_, deadline)) = deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if deadline.is_some() => {
                let (target, _) = deadline.expect("pending QUIC deadline");
                let frames = pending
                    .remove(&target)
                    .expect("pending QUIC target")
                    .packets;
                (
                    target,
                    frames,
                    Detected {
                        protocol: "quic",
                        domain: None,
                    },
                )
            }
            packet = packets.recv() => match packet {
                Some(packet) => {
                    // The common case first: destinations with a route, for
                    // this packet and whatever is already queued behind it.
                    let mut next = Some(packet);
                    let mut unrouted = None;
                    while let Some(packet) = next.take() {
                        taken += 1;
                        if let Err(packet) =
                            send_routed(packet, &mut sockets, &mut torrent_sockets, direct).await
                        {
                            unrouted = Some(packet);
                            break;
                        }
                        if taken < DRAIN_LIMIT {
                            next = packets.try_recv().ok();
                        }
                    }
                    let Some(packet) = unrouted else { continue };
                    classify(
                        packet,
                        ctx,
                        &mut sockets,
                        &mut torrent_sockets,
                        &mut pending,
                        route_count,
                    )
                    .await?
                }
                None => return Ok(()),
            }
        };
        if frames.is_empty() {
            continue;
        }
        let routes = if detected.protocol == "bittorrent" {
            &mut torrent_sockets
        } else {
            &mut sockets
        };
        if !routes.contains_key(&target) {
            // A refused destination or a full table drops this packet only;
            // the other destinations of the session keep working.
            if route_count + pending.len() >= MAX_DESTINATIONS {
                continue;
            }
            let route = match timeout(
                Duration::from_secs(5),
                open(ctx, &target, &detected, &mut receivers, sender.clone()),
            )
            .await
            {
                Ok(Ok(route)) => route,
                Ok(Err(_)) | Err(_) => continue,
            };
            routes.insert(target.clone(), route);
        }
        let (socket, meter, active, _) = routes.get_mut(&target).expect("UDP route exists");
        active.store(true, Relaxed);
        let mut failed = false;
        for data in frames {
            match socket.send(&data).await {
                Ok(sent) => {
                    meter.add(sent, true);
                    meter.shape(sent, true).await;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            if let Some((_, _, _, abort)) = routes.remove(&target) {
                abort.abort();
            }
            if let Some(direct) = direct {
                direct.forget(Some(&target));
            }
        } else if let Some(direct) = direct
            && let Some(entry) = routes.get(&target)
        {
            // Only now: the frames held back while the route opened must
            // not be overtaken.
            direct.publish(&target, entry);
        }
    }
}

/// Packets taken from the queue in one turn of [`relay_packets_inner`].
const DRAIN_LIMIT: usize = 32;

/// Stops a route's receiver task and removes it from whichever destination
/// table owns it. The direct shortcut, when present, must never survive its
/// backing route.
fn withdraw_route(
    target: &Target,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    direct: Option<&Direct>,
) -> bool {
    let mut removed = false;
    for routes in [sockets, torrent_sockets] {
        if let Some((_, _, _, abort)) = routes.remove(target) {
            abort.abort();
            removed = true;
        }
    }
    if let Some(direct) = direct {
        direct.forget(Some(target));
    }
    removed
}

/// Sends `packet` on its destination's route, if it has one (one lookup);
/// gives the packet back otherwise. A failed send drops the route, as in
/// [`classify`].
async fn send_routed(
    packet: Packet,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    direct: Option<&Direct>,
) -> Result<(), Packet> {
    if sockets.contains_key(&packet.target) {
        let sent = send_on(
            sockets.get_mut(&packet.target).expect("checked route"),
            &packet.data,
        )
        .await;
        if !sent {
            withdraw_route(&packet.target, sockets, torrent_sockets, direct);
        } else if let Some(direct) = direct {
            // A shortcut may have been withdrawn after a transient direct
            // failure while the relay route stayed healthy. A successful send
            // through that route makes it eligible again.
            direct.publish(
                &packet.target,
                sockets.get(&packet.target).expect("route still present"),
            );
        }
        return Ok(());
    }
    if torrent_sockets.contains_key(&packet.target) {
        let sent = send_on(
            torrent_sockets
                .get_mut(&packet.target)
                .expect("checked route"),
            &packet.data,
        )
        .await;
        if !sent {
            withdraw_route(&packet.target, sockets, torrent_sockets, direct);
        } else if let Some(direct) = direct {
            direct.publish(
                &packet.target,
                torrent_sockets
                    .get(&packet.target)
                    .expect("route still present"),
            );
        }
        return Ok(());
    }
    Err(packet)
}

/// Sends one datagram on a route; false when the route failed.
async fn send_on(entry: &mut RouteEntry, data: &[u8]) -> bool {
    let (socket, meter, active, _) = entry;
    active.store(true, Relaxed);
    match socket.send(data).await {
        Ok(sent) => {
            meter.add(sent, true);
            meter.shape(sent, true).await;
            true
        }
        Err(_) => false,
    }
}

async fn classify(
    packet: Packet,
    ctx: &ContextInfo<'_>,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    pending: &mut HashMap<Target, PendingQuic>,
    route_count: usize,
) -> Result<(Target, Vec<Vec<u8>>, Detected)> {
    let Packet { target, data } = packet;
    let native = matches!(ctx.backend, Backend::Native(_));
    // A target that already has a socket keeps it: a second outbound socket
    // would break a µTP stream whose first packets were not classified.
    let routes = if sockets.contains_key(&target) {
        Some(&mut *sockets)
    } else if torrent_sockets.contains_key(&target) {
        Some(&mut *torrent_sockets)
    } else {
        None
    };
    if routes.is_none() && native && ctx.sniffing.udp_bittorrent(&data) {
        return Ok((
            target,
            vec![data],
            Detected {
                protocol: "bittorrent",
                domain: None,
            },
        ));
    }
    if let Some(routes) = routes {
        if let Some((socket, meter, active, _)) = routes.get_mut(&target) {
            active.store(true, Relaxed);
            match socket.send(&data).await {
                Ok(sent) => {
                    meter.add(sent, true);
                    meter.shape(sent, true).await;
                }
                Err(_) => {
                    if let Some((_, _, _, abort)) = routes.remove(&target) {
                        abort.abort();
                    }
                }
            }
        }
        return Ok((target, Vec::new(), Detected::default()));
    }
    if let Some(entry) = pending.get_mut(&target) {
        let result = entry.probe.push(&data).unwrap_or(Detected {
            protocol: "quic",
            domain: None,
        });
        entry.packets.push(data);
        if result.domain.is_some() || entry.packets.len() >= 4 {
            let frames = pending
                .remove(&target)
                .expect("pending QUIC target")
                .packets;
            return Ok((target, frames, result));
        }
        return Ok((target, Vec::new(), result));
    }
    let (detected, probe) = if native {
        ctx.sniffing.udp_quic(&data)
    } else {
        (Detected::default(), None)
    };
    if let Some(probe) = probe {
        if route_count + pending.len() >= MAX_DESTINATIONS {
            return Ok((target, Vec::new(), detected));
        }
        pending.insert(
            target.clone(),
            PendingQuic {
                probe,
                packets: vec![data],
                deadline: Instant::now() + Duration::from_millis(200),
            },
        );
        return Ok((target, Vec::new(), detected));
    }
    Ok((target, vec![data], detected))
}

async fn open(
    ctx: &ContextInfo<'_>,
    target: &Target,
    detected: &Detected,
    tasks: &mut JoinSet<()>,
    replies: Replies,
) -> Result<RouteEntry> {
    let flow = ctx.flow;
    let target = target.clone();
    let active = Arc::new(AtomicBool::new(true));
    match ctx.backend {
        Backend::Native(router) => {
            let route = router
                .route(&target, "udp", flow, ctx.sniffing, detected)
                .await?;
            let meter = Meter::new_with_id(
                ctx.traffic.clone(),
                flow.inbound,
                Some(&route.tag),
                flow.email,
                flow.id,
                flow.peer.ip(),
            )
            .with_level(user_level());
            let dial_started = tokio::time::Instant::now();
            let opened: Result<(Sender, tokio::task::AbortHandle)> = async {
                Ok(match route.egress.as_ref() {
                    Egress::Direct(direct) => {
                        let addr = *route.addresses.first().context("no UDP destination")?;
                        let socket = Arc::new(direct.udp_socket(addr).await?);
                        let abort = tasks.spawn(receive_udp(
                            socket.clone(),
                            None,
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Datagram(socket), abort)
                    }
                    Egress::Socks(proxy) => {
                        let (control, bound) = proxy.socks_udp_associate().await?;
                        let addr = *bound
                            .addresses()
                            .await?
                            .first()
                            .context("no SOCKS UDP relay")?;
                        let socket = proxy.udp_socket(addr).await?;
                        let abort = tasks.spawn(receive_udp(
                            socket.clone(),
                            Some(control),
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Socks(socket, route.target), abort)
                    }
                    Egress::Vless(proxy) => {
                        let mut use_xudp_mux = false;
                        if let Some(mux) = proxy.mux() {
                            if route.target.port == 443 {
                                match mux.udp443() {
                                    crate::mux::Udp443Policy::Reject => {
                                        bail!("XUDP rejected UDP/443 traffic");
                                    }
                                    crate::mux::Udp443Policy::Skip => {}
                                    crate::mux::Udp443Policy::Allow => {
                                        use_xudp_mux = mux.xudp_enabled();
                                    }
                                }
                            } else {
                                use_xudp_mux = mux.xudp_enabled();
                            }
                        }
                        if use_xudp_mux {
                            let mux = proxy.mux().unwrap();
                            let global_id =
                                crate::mux::xudp_global_id(&format!("udp:{}", flow.peer));
                            let (mux_sender, mut mux_receiver) = mux
                                .open_udp(&route.target, global_id, || {
                                    proxy.open_mux_transport_with_source(router, Some(flow.peer))
                                })
                                .await?;
                            let meter = meter.clone();
                            let active = active.clone();
                            let abort = tasks.spawn(async move {
                                while let Some(mut packet) = mux_receiver.recv().await {
                                    meter.add(packet.data.len(), false);
                                    active.store(true, Relaxed);
                                    packet.target = target.clone();
                                    if replies.send(packet).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            (Sender::Mux(mux_sender, route.target), abort)
                        } else {
                            let hint_sink = router.hint_sink(&proxy.tag);
                            let (stream, header) = proxy
                                .open_with_source(
                                    router,
                                    &route.target,
                                    if proxy.vision { 3 } else { 2 },
                                    Some(flow.peer),
                                )
                                .await?;
                            let stream: Box<dyn Tunnel> = match stream {
                                VlessStream::Plain(stream) => Box::new(stream),
                                VlessStream::Tls(stream) if proxy.vision => Box::new(
                                    vision_cascade(stream, proxy.id, header, hint_sink.clone()),
                                ),
                                VlessStream::TlsBoxed(stream) if proxy.vision => Box::new(
                                    vision_cascade(stream, proxy.id, header, hint_sink.clone()),
                                ),
                                VlessStream::Wrapped(stream) => stream,
                                VlessStream::Tls(stream) => Box::new(stream),
                                VlessStream::TlsBoxed(stream) => Box::new(stream),
                            };
                            let (reader, writer) = tokio::io::split(stream);
                            let abort = tasks.spawn(receive_stream(
                                reader,
                                !proxy.vision,
                                proxy.vision,
                                target,
                                meter.clone(),
                                active.clone(),
                                replies,
                                if proxy.vision { None } else { hint_sink },
                            ));
                            (
                                Sender::Stream(
                                    Box::new(writer),
                                    proxy.vision.then_some((route.target, true)),
                                ),
                                abort,
                            )
                        }
                    }
                    Egress::Shadowsocks(remote) => {
                        let remote = remote.flow();
                        let socket = Arc::new(remote.udp_socket(router).await?);
                        let abort = tasks.spawn(receive_shadowsocks(
                            socket.clone(),
                            remote.clone(),
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Shadowsocks(socket, remote, route.target), abort)
                    }
                    Egress::Dns(dns_out) => {
                        let dns_out = dns_out.clone();
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
                        let resolver = router.dns_resolver();
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some(raw) = rx.recv().await {
                                if let Ok(Some(reply)) =
                                    crate::dns::handle_dns_packet(&raw, &dns_out, resolver.as_ref())
                                        .await
                                {
                                    active.store(true, Relaxed);
                                    meter.add(reply.len(), false);
                                    if replies
                                        .send(Packet {
                                            target: target.clone(),
                                            data: reply,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        });
                        (Sender::Dns(tx), abort)
                    }
                    Egress::Hysteria(server) => {
                        let (session, packets) = server.udp(router).await?;
                        let abort = tasks.spawn(receive_hysteria(
                            packets,
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Hysteria(session, route.target), abort)
                    }
                    Egress::WireGuard(wg) => {
                        let (sender, mut packets) = wg.open_udp(router, &route.target).await?;
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some((_src, data)) = packets.recv().await {
                                active.store(true, Relaxed);
                                meter.add(data.len(), false);
                                if replies
                                    .send(Packet {
                                        target: target.clone(),
                                        data,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        (Sender::WireGuard(sender), abort)
                    }
                    Egress::ReversePortal(portal) => {
                        let (mux_sender, mut mux_receiver) = portal.open_udp(&route.target).await?;
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some(mut packet) = mux_receiver.recv().await {
                                meter.add(packet.data.len(), false);
                                active.store(true, Relaxed);
                                packet.target = target.clone();
                                if replies.send(packet).await.is_err() {
                                    break;
                                }
                            }
                        });
                        (Sender::ReverseMux(mux_sender, route.target), abort)
                    }
                    _ => bail!("outbound does not support UDP"),
                })
            }
            .await;
            let (sender, abort) = match opened {
                Ok(ok) => {
                    router.report_dial_success(&route.tag, &route.egress, dial_started.elapsed());
                    ok
                }
                Err(err) => {
                    router.report_dial_failure(&route.tag, &route.egress);
                    return Err(err);
                }
            };
            Ok((sender, meter, active, abort))
        }
        Backend::Go(router) => {
            let stream = router
                .open(flow.inbound, flow.id, flow.peer, flow.listener, &target, 2)
                .await?;
            let (reader, writer) = tokio::io::split(stream);
            let meter = Meter::new_with_id(
                ctx.traffic.clone(),
                flow.inbound,
                None,
                flow.email,
                flow.id,
                flow.peer.ip(),
            )
            .with_level(user_level());
            let abort = tasks.spawn(receive_stream(
                reader,
                true,
                false,
                target,
                meter.clone(),
                active.clone(),
                replies,
                None,
            ));
            Ok((Sender::Stream(Box::new(writer), None), meter, active, abort))
        }
    }
}

/// ICMP errors on a connected UDP socket surface as one-shot recv errors;
/// they must not end the downlink of the route.
fn transient_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
    )
}

fn try_recv_scratch(socket: &UdpSocket) -> std::io::Result<Option<Vec<u8>>> {
    UDP_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < MAX_DATAGRAM {
            buf.resize(MAX_DATAGRAM, 0);
        }
        match socket.try_recv(&mut buf) {
            Ok(size) => Ok(Some(buf[..size].to_vec())),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    })
}

async fn receive_udp(
    socket: Arc<UdpSocket>,
    mut control: Option<Box<dyn crate::backend::Tunnel>>,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    loop {
        let ready = if let Some(control) = &mut control {
            tokio::select! {
                result = socket.readable() => result,
                _ = control.read_u8() => return,
            }
        } else {
            socket.readable().await
        };
        if ready.is_err() {
            break;
        }
        let bytes = match try_recv_scratch(&socket) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(err) if transient_recv_error(&err) => continue,
            Err(_) => break,
        };
        let data = if control.is_some() {
            let mut payload = bytes.as_slice();
            let Some(rest) = payload.strip_prefix(&[0, 0, 0]) else {
                continue;
            };
            payload = rest;
            if read_socks_target(&mut payload).await.is_err() {
                continue;
            }
            payload.to_vec()
        } else {
            bytes
        };
        active.store(true, Relaxed);
        meter.add(data.len(), false);
        meter.shape(data.len(), false).await;
        if replies
            .send(Packet {
                target: target.clone(),
                data,
            })
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn receive_hysteria(
    mut packets: mpsc::Receiver<(String, Vec<u8>)>,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    while let Some((_, data)) = packets.recv().await {
        active.store(true, Relaxed);
        meter.add(data.len(), false);
        meter.shape(data.len(), false).await;
        let packet = Packet {
            target: target.clone(),
            data,
        };
        if replies.send(packet).await.is_err() {
            break;
        }
    }
}

async fn receive_shadowsocks(
    socket: Arc<UdpSocket>,
    remote: crate::shadowsocks::Remote,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    loop {
        if socket.readable().await.is_err() {
            break;
        }
        let mut bytes = match try_recv_scratch(&socket) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(err) if transient_recv_error(&err) => continue,
            Err(_) => break,
        };
        // A datagram that does not authenticate is noise, not the end.
        let Ok(data) = remote.open_datagram(&mut bytes).await else {
            continue;
        };
        active.store(true, Relaxed);
        meter.add(data.len(), false);
        meter.shape(data.len(), false).await;
        let packet = Packet {
            target: target.clone(),
            data,
        };
        if replies.send(packet).await.is_err() {
            break;
        }
    }
}

async fn receive_stream(
    mut reader: impl AsyncRead + Unpin,
    header: bool,
    xudp: bool,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
) {
    if header {
        match read_response_hint(&mut reader).await {
            Ok(Some(hint)) => {
                if let Some((cache, tag)) = &hint_sink {
                    cache.record(tag, hint);
                }
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
    let mut default = Some(target.clone());
    while let Ok(Some(packet)) = read_packet(&mut reader, xudp, &mut default).await {
        active.store(true, Relaxed);
        meter.add(packet.data.len(), false);
        meter.shape(packet.data.len(), false).await;
        if replies
            .send(Packet {
                target: target.clone(),
                data: packet.data,
            })
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    xudp: bool,
    default: &mut Option<Target>,
) -> Result<Option<Packet>> {
    loop {
        let Some(length) = read_length(reader).await? else {
            return Ok(None);
        };
        if !xudp {
            let data = read_data(reader, length).await?;
            if data.is_empty() {
                continue;
            }
            return Ok(Some(Packet {
                target: default.clone().context("missing UDP destination")?,
                data,
            }));
        }
        ensure!((4..=512).contains(&length), "invalid XUDP metadata length");
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).await?;
        let mut meta = bytes.as_slice();
        ensure!(
            meta.read_u16().await? == 0,
            "only XUDP session ID 0 is supported"
        );
        let status = meta.read_u8().await?;
        // Go ignores option bits other than Data/End.
        let options = meta.read_u8().await? & 3;
        let target = match status {
            1 => {
                ensure!(default.is_none(), "duplicate XUDP start");
                ensure!(meta.read_u8().await? == 2, "XUDP accepts UDP only");
                let address = read_target(&mut meta).await?;
                ensure!(matches!(meta.len(), 0 | 8), "invalid XUDP start metadata");
                *default = Some(address.clone());
                Some(address)
            }
            2 => {
                ensure!(default.is_some(), "XUDP data before start");
                if meta.is_empty() {
                    default.clone()
                } else {
                    // Go: a tail not starting with network 2 is padding.
                    if meta[0] == 2 {
                        meta = &meta[1..];
                        Some(read_target(&mut meta).await?)
                    } else {
                        default.clone()
                    }
                }
            }
            3 | 4 => None,
            _ => bail!("invalid XUDP frame status"),
        };
        let data = if options & 1 != 0 {
            let length = usize::from(reader.read_u16().await?);
            Some(read_data(reader, length).await?).filter(|data| !data.is_empty())
        } else {
            None
        };
        if status == 3 || options & 2 != 0 {
            return Ok(None);
        }
        if let (Some(target), Some(data)) = (target, data) {
            return Ok(Some(Packet { target, data }));
        }
    }
}

async fn read_length(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<usize>> {
    let high = match reader.read_u8().await {
        Ok(byte) => byte,
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some(
        u16::from_be_bytes([high, reader.read_u8().await?]).into(),
    ))
}

async fn read_data(reader: &mut (impl AsyncRead + Unpin), length: usize) -> Result<Vec<u8>> {
    ensure!(length <= MAX_DATAGRAM, "oversized UDP packet");
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

#[cfg(test)]
mod sender_tests {
    use super::*;
    use crate::routing::Host;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};

    struct Writes(Arc<Mutex<Vec<Vec<u8>>>>);

    impl AsyncWrite for Writes {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().push(data.to_vec());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn user_level_defaults_to_zero_and_follows_the_scope() {
        assert_eq!(user_level(), 0);
        assert_eq!(USER_LEVEL.scope(3, async { user_level() }).await, 3);
    }

    #[test]
    fn icmp_style_recv_errors_are_transient() {
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset] {
            assert!(transient_recv_error(&std::io::Error::from(kind)));
        }
        assert!(!transient_recv_error(&std::io::Error::from(
            ErrorKind::BrokenPipe
        )));
    }

    fn example_target() -> Target {
        Target {
            host: Host::Ip(std::net::Ipv4Addr::new(1, 2, 3, 4).into()),
            port: 53,
        }
    }

    #[tokio::test]
    async fn direct_shortcut_is_republished_and_broken_torrent_route_is_withdrawn() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target::socket(receiver.local_addr().unwrap());
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .connect(receiver.local_addr().unwrap())
            .await
            .unwrap();
        let socket = Arc::new(socket);
        let traffic = Arc::new(Traffic::default());
        let meter = Meter::new(
            traffic,
            "in",
            Some("direct"),
            "udp@test",
            "127.0.0.1".parse().unwrap(),
        );
        let pending_task = tokio::spawn(std::future::pending::<()>());
        let entry: RouteEntry = (
            Sender::Datagram(socket),
            meter,
            Arc::new(AtomicBool::new(false)),
            pending_task.abort_handle(),
        );
        let mut sockets = HashMap::new();
        let mut torrent_sockets = HashMap::new();
        let direct = Direct::default();
        direct.publish(&target, &entry);
        assert!(direct.route.lock().unwrap().is_some());
        torrent_sockets.insert(target.clone(), entry);
        // Simulate a transiently withdrawn shortcut while the BitTorrent route
        // itself is still healthy and handled by the relay.
        direct.forget(Some(&target));
        assert!(direct.route.lock().unwrap().is_none());
        let sent = send_routed(
            Packet {
                target: target.clone(),
                data: b"bt".to_vec(),
            },
            &mut sockets,
            &mut torrent_sockets,
            Some(&direct),
        )
        .await;
        assert!(
            sent.is_ok(),
            "existing torrent route must accept the packet"
        );
        assert!(
            direct
                .route
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|route| route.target == target),
            "a successful relayed send must republish the direct shortcut"
        );

        assert!(withdraw_route(
            &target,
            &mut sockets,
            &mut torrent_sockets,
            Some(&direct)
        ));
        assert!(sockets.is_empty());
        assert!(torrent_sockets.is_empty());
        assert!(direct.route.lock().unwrap().is_none());
        tokio::task::yield_now().await;
        assert!(
            pending_task.await.unwrap_err().is_cancelled(),
            "receiver task behind the broken BitTorrent route must be aborted"
        );
    }

    #[tokio::test]
    async fn plain_udp_skips_empty_datagrams() {
        let mut wire: &[u8] = b"\x00\x00\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, false, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.data, b"hi");
    }

    #[tokio::test]
    async fn xudp_keep_tail_without_network_byte_is_padding() {
        // Keep, Data, tail "\x09" (not network 2) -> padding, default target.
        let mut wire: &[u8] = b"\x00\x05\x00\x00\x02\x01\x09\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, true, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.data, b"hi");
        assert_eq!(packet.target, example_target());
    }

    #[tokio::test]
    async fn xudp_ignores_unknown_option_bits() {
        let mut wire: &[u8] = b"\x00\x04\x00\x00\x02\x05\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, true, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.data, b"hi");
    }

    #[tokio::test]
    async fn reply_frames_match_the_previous_encoding() {
        for xudp in [false, true] {
            let packet = || Packet {
                target: example_target(),
                data: b"payload".to_vec(),
            };
            let mut expected = Vec::new();
            if xudp {
                let mut metadata = vec![0, 0, 2, 1, 2];
                put_target(&mut metadata, &example_target());
                expected.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
                expected.extend(metadata);
            }
            expected.extend_from_slice(&7u16.to_be_bytes());
            expected.extend_from_slice(b"payload");
            let mut out = vec![9];
            put_reply_frame(&mut out, xudp, packet());
            assert_eq!(&out[1..], &expected[..]);
            // It reads back as the same packet.
            let mut wire = &out[1..];
            let mut default = Some(example_target());
            let read = read_packet(&mut wire, xudp, &mut default)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.data, b"payload");
            assert_eq!(read.target, example_target());
        }
    }

    #[tokio::test]
    async fn xudp_stream_sender_metadata() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let target = example_target();
        let mut sender = Sender::Stream(
            Box::new(Writes(writes.clone())),
            Some((target.clone(), true)),
        );
        sender.send(b"a").await.unwrap();
        sender.send(b"b").await.unwrap();
        let mut first = vec![0, 0, 1, 1, 2];
        put_target(&mut first, &target);
        let mut expected = (first.len() as u16).to_be_bytes().to_vec();
        expected.extend(first);
        expected.extend_from_slice(b"\x00\x01a");
        let writes = writes.lock().unwrap();
        assert_eq!(writes[0], expected);
        assert_eq!(writes[1], b"\x00\x04\x00\x00\x02\x01\x00\x01b");
    }

    #[tokio::test]
    async fn direct_shortcut_waits_for_queued_packets_and_matching_targets() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(sink.local_addr().unwrap()).await.unwrap();
        // tokio's try_send needs a readiness event first (in the relay, the
        // route's first packet went out with send().await).
        socket.writable().await.unwrap();
        let target = Target::socket(sink.local_addr().unwrap());
        let other = example_target();
        let traffic = Arc::new(Traffic::default());
        let meter = Meter::new_with_id(
            traffic,
            "in",
            None,
            "",
            Uuid::nil(),
            sink.local_addr().unwrap().ip(),
        );
        let (_, abort) = {
            let task = tokio::spawn(async {});
            ((), task.abort_handle())
        };
        let entry: RouteEntry = (
            Sender::Datagram(Arc::new(socket)),
            meter,
            Arc::new(AtomicBool::new(false)),
            abort,
        );
        let direct = Direct::default();
        // Nothing published yet.
        assert!(!direct.try_send(&target, b"a"));
        direct.publish(&target, &entry);
        assert!(direct.try_send(&target, b"b"));
        assert!(entry.2.load(Relaxed), "the route counts as active");
        // Another destination goes through the relay.
        assert!(!direct.try_send(&other, b"c"));
        // A packet queued for the relay holds the shortcut back until done.
        direct.queue();
        assert!(!direct.try_send(&target, b"d"));
        direct.done(1);
        assert!(direct.try_send(&target, b"e"));
        direct.queue();
        direct.unqueue();
        assert!(direct.try_send(&target, b"f"));
        let mut buf = [0; 8];
        for expected in [b"b", b"e", b"f"] {
            let size = sink.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..size], expected);
        }
        // Withdrawn routes and the relay's end close the shortcut.
        direct.forget(Some(&other));
        assert!(direct.try_send(&target, b"g"));
        drop(Withdraw(&direct));
        assert!(!direct.try_send(&target, b"h"));
        assert!(direct.take_broken().is_none());
    }

    // One datagram, one write: no lone length-prefix packets.
    #[tokio::test]
    async fn a_datagram_is_written_at_once() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut sender = Sender::Stream(Box::new(Writes(writes.clone())), None);
        assert_eq!(sender.send(b"abc").await.unwrap(), 3);
        assert_eq!(*writes.lock().unwrap(), vec![b"\x00\x03abc".to_vec()]);
    }
}
