//! XHTTP server: stream-one, stream-up and packet-up over HTTP/1.1, HTTP/2 and
//! HTTP/3, following Xray's `splithttp`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream, server::SendResponse};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderName, ORIGIN, REFERER,
};
use http::request::Parts;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};
use tokio_util::sync::PollSender;

use crate::bdp;
use crate::xhttp_config::{Config, Place};

const CHUNK: usize = 64 * 1024;
/// Ping-pong slab reservation for `Stream::outgoing` (`>= 2 * CHUNK`), letting
/// `BytesMut::reserve` reclaim the slab in-place once the prior chunk is flushed.
const OUTGOING_SLAB: usize = 2 * CHUNK;
/// Per-session credit quantum borrowed from / returned to the global budget.
const LOCAL_CREDIT_QUANTUM: usize = 256 * 1024;
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");
const IDLE: Duration = Duration::from_secs(120);
/// A session without a download request is forgotten after this.
const SESSION_TTL: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 8192;
/// Hard cap on total unconsumed `packet-up` bytes buffered across all sessions.
const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on unconsumed `packet-up` bytes buffered for a single session.
const MAX_SESSION_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum time allowed to read a single `packet-up` POST body.
const PACKET_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time a newly opened XHTTP tunnel may sit idle before sending initial
/// (pre-auth) payload bytes, preventing unauthenticated clients from holding
/// tunnel slots until the 300s/120s idle timeout.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_WINDOW: u32 = bdp::H2_BASE_WINDOW;

const SESSION_SHARDS: usize = 16;

fn session_shard_index(id: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in id.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (((h >> 32) ^ h) as usize) & (SESSION_SHARDS - 1)
}

struct SessionStore {
    /// Shared by every connection (and by split upload/download settings):
    /// packet uploads and downloads may arrive on different connections or listeners.
    sessions: [RwLock<HashMap<String, Arc<Session>>>; SESSION_SHARDS],
    session_count: AtomicUsize,
    reaper_running: AtomicBool,
    slots: Arc<Semaphore>,
    budget: Arc<ProcessBudget>,
}

impl SessionStore {
    fn with_budget(budget: Arc<ProcessBudget>) -> Self {
        Self {
            sessions: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            session_count: AtomicUsize::new(0),
            reaper_running: AtomicBool::new(false),
            slots: Arc::new(Semaphore::new(4096)),
            budget,
        }
    }
}

/// Shared process-wide packet-up buffer budget across all `Settings` instances.
fn global_process_budget() -> Arc<ProcessBudget> {
    static GLOBAL: std::sync::OnceLock<Arc<ProcessBudget>> = std::sync::OnceLock::new();
    GLOBAL
        .get_or_init(|| Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES)))
        .clone()
}

pub struct Settings {
    config: Config,
    store: Arc<SessionStore>,
}

impl Settings {
    pub fn new(config: Config) -> Self {
        Self::with_budget(config, global_process_budget())
    }

    fn with_budget(config: Config, budget: Arc<ProcessBudget>) -> Self {
        Self {
            config,
            store: Arc::new(SessionStore::with_budget(budget)),
        }
    }

    /// Build a companion `Settings` for the server-side `downloadSettings` endpoint,
    /// sharing the same `SessionStore` so split upload/download sessions correlate by ID.
    pub fn download_settings(&self) -> Option<Arc<Self>> {
        let dl = self.config.download_server.as_ref()?;
        Some(Arc::new(Self {
            config: (*dl.xhttp).clone(),
            store: self.store.clone(),
        }))
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::new(Config::parse(serde_json::json!({})).expect("default XHTTP settings"))
    }
}

impl<'de> serde::Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(input)?;
        Config::parse(value)
            .map(Self::new)
            .map_err(|error| serde::de::Error::custom(format!("{error:#}")))
    }
}

/// Process-wide (or test-isolated) packet-up buffer budget shared across all
/// `Settings` instances.
type ProcessBudget = ByteBudget;

/// Tracks buffered `packet-up` bytes for either a single session or the shared
/// process-wide budget, guarding `Notify::notify_waiters()` behind an atomic
/// waiter count so uncontended releases never touch `Notify`'s internal state
/// and per-session stalls never wake unrelated sessions.
///
/// Cache-line padded (`align(128)`) with `bytes` isolated on its own cache line
/// so read-only checks of `limit` / `waiters` never false-share with atomic
/// updates to `bytes` on either 64-byte (x86_64) or 128-byte (ARM64) CPUs.
#[repr(C, align(128))]
struct ByteBudget {
    bytes: AtomicUsize,
    _pad_bytes: [u8; 128 - std::mem::size_of::<AtomicUsize>()],
    limit: usize,
    waiters: AtomicUsize,
    freed: tokio::sync::Notify,
}

impl ByteBudget {
    fn new() -> Self {
        Self::with_limit(MAX_BUFFERED_BYTES)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            _pad_bytes: [0; 128 - std::mem::size_of::<AtomicUsize>()],
            limit,
            waiters: AtomicUsize::new(0),
            freed: tokio::sync::Notify::new(),
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.bytes.load(Acquire)
    }

    fn try_reserve(&self, amount: usize, limit: usize) -> bool {
        if amount == 0 {
            return true;
        }
        self.bytes
            .try_update(SeqCst, SeqCst, |current| {
                current.checked_add(amount).filter(|&next| next <= limit)
            })
            .is_ok()
    }

    /// Releases `amount` bytes and returns `true` when the counter drained to 0.
    fn release(&self, amount: usize) -> bool {
        if amount == 0 {
            return false;
        }
        // `SeqCst` pairs with the waiter's `SeqCst` increment of `waiters` and
        // `SeqCst` re-check of `bytes`, preventing Store-Load reordering on ARM64
        // so a waiter cannot sleep past a release.
        let prev = self.bytes.fetch_sub(amount, SeqCst);
        if self.waiters.load(SeqCst) > 0 {
            self.freed.notify_waiters();
        }
        prev == amount
    }
}

/// Per-session local credit cache backed by the shared [`ProcessBudget`].
/// Borrows and returns [`LOCAL_CREDIT_QUANTUM`] (256 KiB) quanta from `global`,
/// falling back to exact amounts when remaining global capacity is smaller than
/// a quantum so small/near-full budgets never falsely fail. Unused local credit
/// is returned on session drain, global contention, or session drop.
struct SessionCredit {
    global: Arc<ProcessBudget>,
    local: AtomicUsize,
}

impl SessionCredit {
    fn new(global: Arc<ProcessBudget>) -> Self {
        Self {
            global,
            local: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn local_available(&self) -> usize {
        self.local.load(Acquire)
    }

    fn try_reserve(&self, amount: usize) -> bool {
        if amount == 0 {
            return true;
        }
        // Fast path: satisfy completely from session-local credit without any
        // global atomic RMW.
        if self
            .local
            .try_update(AcqRel, Relaxed, |avail| avail.checked_sub(amount))
            .is_ok()
        {
            return true;
        }
        // Slow path: combine any partial local credit with a global borrow.
        let taken = self.local.swap(0, AcqRel);
        if taken >= amount {
            let excess = taken - amount;
            if excess > 0 {
                self.local.fetch_add(excess, AcqRel);
            }
            return true;
        }
        let need = amount - taken;
        // Borrow a 256 KiB quantum when the global budget is large enough and
        // uncontended; fall back to exact `need` when remaining global budget
        // is smaller than a quantum (or under global contention).
        if self.global.limit >= LOCAL_CREDIT_QUANTUM
            && need < LOCAL_CREDIT_QUANTUM
            && self.global.waiters.load(Relaxed) == 0
            && self
                .global
                .try_reserve(LOCAL_CREDIT_QUANTUM, self.global.limit)
        {
            self.local.fetch_add(LOCAL_CREDIT_QUANTUM - need, AcqRel);
            return true;
        }
        if self.global.try_reserve(need, self.global.limit) {
            return true;
        }
        // Failed to reserve `need`; return any `taken` local credit back to
        // `global` so stalled sessions never hoard credit.
        if taken > 0 {
            self.global.release(taken);
        }
        false
    }

    fn release(&self, amount: usize, session_drained: bool) {
        if amount == 0 {
            return;
        }
        if self.global.limit < LOCAL_CREDIT_QUANTUM
            || session_drained
            || self.global.waiters.load(SeqCst) > 0
        {
            let cached = self.local.swap(0, AcqRel);
            self.global.release(amount + cached);
            return;
        }
        let prev = self.local.fetch_add(amount, SeqCst);
        let now = prev + amount;
        // Re-check global waiters after `SeqCst` update so a waiter that
        // registered concurrently is never starved behind locally cached credit.
        if self.global.waiters.load(SeqCst) > 0 {
            self.drain_local();
            return;
        }
        if now >= 2 * LOCAL_CREDIT_QUANTUM
            && let Ok(before) = self.local.try_update(AcqRel, Relaxed, |avail| {
                (avail >= 2 * LOCAL_CREDIT_QUANTUM).then_some(LOCAL_CREDIT_QUANTUM)
            })
        {
            self.global.release(before - LOCAL_CREDIT_QUANTUM);
        }
    }

    fn drain_local(&self) {
        let cached = self.local.swap(0, AcqRel);
        if cached > 0 {
            self.global.release(cached);
        }
    }
}

impl Drop for SessionCredit {
    fn drop(&mut self) {
        let cached = *self.local.get_mut();
        if cached > 0 {
            self.global.release(cached);
        }
    }
}

/// RAII guard that keeps `ByteBudget::waiters` balanced even on timeout or task
/// cancellation.
struct WaiterGuard<'a>(&'a ByteBudget);

impl<'a> WaiterGuard<'a> {
    fn new(budget: &'a ByteBudget) -> Self {
        budget.waiters.fetch_add(1, SeqCst);
        Self(budget)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, AcqRel);
    }
}

enum ReserveOutcome {
    Reserved,
    SessionFull,
    GlobalFull,
}

fn try_reserve_pair(
    session: &ByteBudget,
    credit: &SessionCredit,
    amount: usize,
    session_limit: usize,
) -> ReserveOutcome {
    if !session.try_reserve(amount, session_limit) {
        return ReserveOutcome::SessionFull;
    }
    if credit.try_reserve(amount) {
        return ReserveOutcome::Reserved;
    }
    session.release(amount);
    ReserveOutcome::GlobalFull
}

/// A packet-up buffer's reservation against the session and global budgets.
/// While a POST is still being read, `len` is the reserved amount (at least
/// the bytes collected so far) and `bytes` is empty; once complete, `bytes`
/// holds the packet and `len` is its exact length. Dropping it, including on
/// timeout or cancellation, releases whatever is still reserved.
struct BudgetedBytes {
    bytes: Bytes,
    len: usize,
    credit: Arc<SessionCredit>,
    session: Arc<ByteBudget>,
}

impl BudgetedBytes {
    fn reservation(session: &Session) -> Self {
        Self {
            bytes: Bytes::new(),
            len: 0,
            credit: session.credit.clone(),
            session: session.buffered_bytes.clone(),
        }
    }

    fn release_excess(&mut self, actual: usize) {
        debug_assert!(self.len >= actual);
        let excess = self.len.saturating_sub(actual);
        self.len = actual;
        if excess > 0 {
            let drained = self.session.release(excess);
            self.credit.release(excess, drained);
        }
    }
}

/// Reserves `amount` additional bytes for an in-progress packet before that
/// memory is retained. Waits for queued bytes to drain until `deadline`.
/// Returns false on timeout without changing the reservation; callers drop or
/// shrink it on every other error path.
async fn reserve_budget(
    reservation: &mut BudgetedBytes,
    amount: usize,
    session_limit: usize,
    deadline: tokio::time::Instant,
) -> bool {
    if amount == 0 {
        return true;
    }
    loop {
        let wait_session = match try_reserve_pair(
            &reservation.session,
            &reservation.credit,
            amount,
            session_limit,
        ) {
            ReserveOutcome::Reserved => {
                reservation.len += amount;
                return true;
            }
            ReserveOutcome::SessionFull => true,
            ReserveOutcome::GlobalFull => false,
        };
        let wait_on = if wait_session {
            &reservation.session
        } else {
            &reservation.credit.global
        };
        // Register the `Notify` waiter BEFORE incrementing `waiters` (SeqCst)
        // and re-checking `bytes` (SeqCst), so any concurrent `release()` either
        // is observed by our re-check or sees `waiters > 0` after `enable()`.
        let outcome = {
            let freed = wait_on.freed.notified();
            let mut freed = std::pin::pin!(freed);
            freed.as_mut().enable();
            let _guard = WaiterGuard::new(wait_on);
            match try_reserve_pair(
                &reservation.session,
                &reservation.credit,
                amount,
                session_limit,
            ) {
                ReserveOutcome::Reserved => Some(true),
                // The bottleneck switched between session and global while we registered.
                ReserveOutcome::SessionFull if !wait_session => None,
                ReserveOutcome::GlobalFull if wait_session => None,
                ReserveOutcome::SessionFull | ReserveOutcome::GlobalFull => {
                    if tokio::time::timeout_at(deadline, freed).await.is_err() {
                        Some(false)
                    } else {
                        None
                    }
                }
            }
        };
        match outcome {
            Some(true) => {
                reservation.len += amount;
                return true;
            }
            Some(false) => return false,
            None => {}
        }
    }
}

impl Drop for BudgetedBytes {
    fn drop(&mut self) {
        if self.len > 0 {
            let drained = self.session.release(self.len);
            self.credit.release(self.len, drained);
        }
    }
}

/// Per-session cap: what a full reorder window of maximal packets needs, never below
/// the old fixed cap; the process-wide cap still bounds the sum.
fn session_buffer_limit(config: &Config) -> usize {
    config
        .max_buffered
        .saturating_mul(config.max_post)
        .clamp(MAX_SESSION_BUFFERED_BYTES, MAX_BUFFERED_BYTES)
}

enum Packet {
    Data(u64, BudgetedBytes),
    /// The body of a stream-up request.
    Stream(Upload),
}

struct Session {
    packets: mpsc::Sender<Packet>,
    /// Taken by the download request.
    queue: Mutex<Option<mpsc::Receiver<Packet>>>,
    /// True once `queue` has been taken, letting the reaper skip active sessions
    /// without acquiring `queue.lock()`.
    queue_taken: AtomicBool,
    has_stream: AtomicBool,
    created_at: tokio::time::Instant,
    buffered_bytes: Arc<ByteBudget>,
    credit: Arc<SessionCredit>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.credit.drain_local();
    }
}

impl Settings {
    fn session(self: &Arc<Self>, id: &str) -> Option<Arc<Session>> {
        let shard = &self.store.sessions[session_shard_index(id)];
        // Fast path: existing packet-up session under shared read lock.
        if let Some(session) = shard.read().unwrap().get(id) {
            return Some(session.clone());
        }
        if id.len() > 128 {
            return None;
        }
        let mut sessions = shard.write().unwrap();
        if let Some(session) = sessions.get(id) {
            return Some(session.clone());
        }
        if self
            .store
            .session_count
            .try_update(AcqRel, Relaxed, |count| {
                (count < MAX_SESSIONS).then_some(count + 1)
            })
            .is_err()
        {
            return None;
        }
        let (packets, queue) = mpsc::channel(self.config.max_buffered);
        let session = Arc::new(Session {
            packets,
            queue: Mutex::new(Some(queue)),
            queue_taken: AtomicBool::new(false),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            buffered_bytes: Arc::new(ByteBudget::new()),
            credit: Arc::new(SessionCredit::new(self.store.budget.clone())),
        });
        sessions.insert(id.to_owned(), session.clone());
        drop(sessions);
        self.ensure_reaper();
        Some(session)
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .store
            .reaper_running
            .compare_exchange(false, true, AcqRel, Relaxed)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(&self.store);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            let mut expired = Vec::new();
            loop {
                ticker.tick().await;
                let Some(store) = weak.upgrade() else {
                    break;
                };
                let now = tokio::time::Instant::now();
                for shard in &store.sessions {
                    expired.clear();
                    {
                        let sessions = shard.read().unwrap();
                        for (id, session) in sessions.iter() {
                            if !session.queue_taken.load(Acquire)
                                && now.duration_since(session.created_at) >= SESSION_TTL
                            {
                                expired.push(id.clone());
                            }
                        }
                    }
                    if expired.is_empty() {
                        continue;
                    }
                    let mut sessions = shard.write().unwrap();
                    let mut removed = 0usize;
                    for id in expired.drain(..) {
                        let expired_now = sessions.get(&id).is_some_and(|session| {
                            if !session.queue_taken.load(Acquire)
                                && now.duration_since(session.created_at) >= SESSION_TTL
                                && session.queue.lock().unwrap().take().is_some()
                            {
                                session.queue_taken.store(true, Release);
                                true
                            } else {
                                false
                            }
                        });
                        if expired_now {
                            sessions.remove(&id);
                            removed += 1;
                        }
                    }
                    if removed > 0 {
                        store.session_count.fetch_sub(removed, AcqRel);
                    }
                }
                if store.session_count.load(Acquire) == 0 {
                    store.reaper_running.store(false, Release);
                    // Re-check in case a session arrived right before we cleared `reaper_running`.
                    if store.session_count.load(Acquire) != 0
                        && store
                            .reaper_running
                            .compare_exchange(false, true, AcqRel, Relaxed)
                            .is_ok()
                    {
                        continue;
                    }
                    break;
                }
            }
        });
    }

    fn forget(&self, id: &str, session: &Arc<Session>) {
        let shard = &self.store.sessions[session_shard_index(id)];
        let mut sessions = shard.write().unwrap();
        if sessions
            .get(id)
            .is_some_and(|old| Arc::ptr_eq(old, session))
        {
            sessions.remove(id);
            self.store.session_count.fetch_sub(1, AcqRel);
        }
    }
}

/// Removes a session when its download ends.
struct Forget {
    settings: Arc<Settings>,
    id: String,
    session: Arc<Session>,
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.settings.forget(&self.id, &self.session);
    }
}

/// What a request asks for.
enum Action {
    Refuse(StatusCode),
    Preflight,
    Packet(Arc<Session>, u64),
    StreamUp(Arc<Session>, bool),
    /// stream-one without a session, otherwise the download half of one.
    Download(Option<(String, Arc<Session>)>),
}

fn action(settings: &Arc<Settings>, request: &Parts) -> Action {
    use Action::*;
    let config = &settings.config;
    // Check if this is a GET download request targeting server-side `downloadSettings`
    // (different host or path on the same listener).
    let active_config = if request.method == Method::GET {
        if let Some(dl) = &config.download_server {
            let primary_path_ok = request.uri.path().starts_with(&config.path);
            let dl_path_ok = request.uri.path().starts_with(&dl.xhttp.path);
            if dl_path_ok && !primary_path_ok {
                &*dl.xhttp
            } else {
                config
            }
        } else {
            config
        }
    } else {
        config
    };
    if !active_config.host.is_empty() {
        let host = request.uri.authority().cloned().or_else(|| {
            request
                .headers
                .get(HOST)?
                .to_str()
                .ok()?
                .parse::<Authority>()
                .ok()
        });
        if !host.is_some_and(|host| host.host().eq_ignore_ascii_case(&active_config.host)) {
            return Refuse(StatusCode::NOT_FOUND);
        }
    }
    if !request.uri.path().starts_with(&active_config.path) {
        return Refuse(StatusCode::NOT_FOUND);
    }
    if request.method == Method::OPTIONS
        && request.headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD)
    {
        return Preflight;
    }
    if !active_config.padding_valid(&request.uri, &request.headers) {
        return Refuse(StatusCode::BAD_REQUEST);
    }
    let (id, seq) = active_config.metadata(&request.uri, &request.headers);
    if id.is_empty() {
        if !config.stream_one {
            return Refuse(StatusCode::BAD_REQUEST);
        }
        return Download(None);
    }
    let Some(session) = settings.session(&id) else {
        return Refuse(StatusCode::SERVICE_UNAVAILABLE);
    };
    let uplink = request.method != Method::GET || !seq.is_empty();
    if !uplink {
        return Download(Some((id.into_owned(), session)));
    }
    if seq.is_empty() {
        if !config.stream_up {
            return Refuse(StatusCode::BAD_REQUEST);
        }
        // Clients that send padding in Referer, or obfuscated, expect keepalive bytes.
        let keepalive = request.headers.contains_key(REFERER) || config.padding_obfs;
        return StreamUp(session, keepalive);
    }
    if !config.packet_up {
        return Refuse(StatusCode::BAD_REQUEST);
    }
    match seq.parse() {
        Ok(seq) => Packet(session, seq),
        Err(_) => Refuse(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Headers every response carries.
fn base_headers(config: &Config, request: &Parts, status: StatusCode) -> http::response::Builder {
    let origin = request.headers.get(ORIGIN).cloned();
    let mut response = Response::builder().status(status).header(
        ACCESS_CONTROL_ALLOW_ORIGIN,
        origin.unwrap_or_else(|| HeaderValue::from_static("*")),
    );
    if [
        config.session_place,
        config.seq_place,
        config.padding_place,
        config.data_place,
    ]
    .contains(&Place::Cookie)
    {
        response = response.header(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if request.method == Method::OPTIONS {
        let asked = |name: &HeaderName| {
            request
                .headers
                .get(name)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("*"))
        };
        response = response
            .header(
                ACCESS_CONTROL_ALLOW_METHODS,
                asked(&ACCESS_CONTROL_REQUEST_METHOD),
            )
            .header(
                ACCESS_CONTROL_ALLOW_HEADERS,
                asked(&ACCESS_CONTROL_REQUEST_HEADERS),
            );
    }
    if let Some((name, value)) = config.response_padding_header() {
        response = response.header(name, value);
    }
    response
}

/// Keeps proxies from buffering or caching a streamed response.
fn unbuffered(response: http::response::Builder) -> http::response::Builder {
    response
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(X_ACCEL_BUFFERING, HeaderValue::from_static("no"))
}

fn download_headers(config: &Config, response: http::response::Builder) -> http::response::Builder {
    let response = unbuffered(response);
    if config.no_sse_header {
        response
    } else {
        response.header(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"))
    }
}

/// A request body.
enum Reader {
    H2(
        RecvStream,
        Arc<bdp::Received>,
        #[expect(dead_code, reason = "counts this stream in the window budget")]
        Arc<bdp::StreamGuard>,
        bdp::StreamWindow,
    ),
    H1(Incoming),
    H3(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl Reader {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match self {
            Self::H2(body, received, _, window) => match ready!(body.poll_data(cx)) {
                Some(Ok(data)) => {
                    received.add(data.len());
                    // The caller holds one such chunk at a time.
                    let _ = window.release(body.flow_control(), data.len(), received.window());
                    Poll::Ready(Some(Ok(data)))
                }
                Some(Err(error)) => Poll::Ready(Some(Err(io::Error::other(error)))),
                None => Poll::Ready(None),
            },
            Self::H1(body) => loop {
                match ready!(Pin::new(&mut *body).poll_frame(cx)) {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => return Poll::Ready(Some(Ok(data))),
                        Err(_) => continue,
                    },
                    Some(Err(error)) => return Poll::Ready(Some(Err(io::Error::other(error)))),
                    None => return Poll::Ready(None),
                }
            },
            Self::H3(body) => Poll::Ready(match ready!(body.poll_recv_data(cx)) {
                Ok(Some(mut data)) => Some(Ok(data.copy_to_bytes(data.remaining()))),
                Ok(None) => None,
                Err(error) => Some(Err(io::Error::other(error))),
            }),
        }
    }
}

/// A stream-up body; its request is answered until this is dropped.
struct Upload {
    body: Reader,
    _done: oneshot::Sender<()>,
}

/// Reassembles packet uploads in sequence order, or follows a stream-up body.
struct Queue {
    packets: mpsc::Receiver<Packet>,
    early: BTreeMap<u64, BudgetedBytes>,
    next: u64,
    limit: usize,
    stream: Option<Upload>,
}

impl Queue {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            if let Some(stream) = &mut self.stream {
                return stream.body.poll_data(cx);
            }
            if let Some(mut budgeted) = self.early.remove(&self.next) {
                self.next += 1;
                let data = std::mem::take(&mut budgeted.bytes);
                drop(budgeted);
                if data.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(Ok(data)));
            }
            if self.early.len() > self.limit {
                return Poll::Ready(Some(Err(io::Error::other("packet queue is too large"))));
            }
            match ready!(self.packets.poll_recv(cx)) {
                Some(Packet::Data(seq, mut data)) => {
                    if seq == self.next {
                        self.next += 1;
                        let bytes = std::mem::take(&mut data.bytes);
                        drop(data);
                        if bytes.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(bytes)));
                    }
                    if seq > self.next {
                        self.early.insert(seq, data);
                    }
                }
                Some(Packet::Stream(upload)) => self.stream = Some(upload),
                None => return Poll::Ready(None),
            }
        }
    }
}

enum Source {
    Body(Reader),
    Queue(Box<Queue>),
}

enum Sink {
    H2(SendStream<Bytes>),
    /// An HTTP/1.1 or HTTP/3 response body channel, and word that it was dropped.
    Channel(Option<PollSender<Bytes>>, oneshot::Receiver<()>),
}

/// One tunnel, whatever requests carry its two directions.
pub struct Stream {
    source: Source,
    sink: Sink,
    pending: Bytes,
    /// Reused for outgoing payloads once the previous chunk has been written.
    outgoing: BytesMut,
    /// A write waits for capacity, and owns h2's one wakeup slot of the stream.
    writing: bool,
    closed: bool,
    /// How the upload ended, met while filling a read that already had data; the
    /// next read reports it.
    ended: Option<io::Result<()>>,
    /// Deadline for receiving the first non-empty bytes on a newly opened tunnel.
    /// Cleared as soon as initial data arrives.
    first_read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Stream {
    fn new(source: Source, sink: Sink) -> Self {
        Self::with_first_read_timeout(source, sink, PRE_AUTH_TIMEOUT)
    }

    fn with_first_read_timeout(source: Source, sink: Sink, timeout: Duration) -> Self {
        Self {
            source,
            sink,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            writing: false,
            closed: false,
            ended: None,
            first_read_deadline: Some(Box::pin(tokio::time::sleep(timeout))),
        }
    }

    fn poll_source(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match &mut self.source {
            Source::Body(body) => body.poll_data(cx),
            Source::Queue(queue) => queue.poll_data(cx),
        }
    }

    /// Whether the client has abandoned the response.
    fn poll_gone(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.sink {
            Sink::H2(send) => !self.writing && !self.closed && send.poll_reset(cx).is_ready(),
            Sink::Channel(_, gone) => Pin::new(gone).poll(cx).is_ready(),
        }
    }

    fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            match &mut self.sink {
                Sink::H2(send) => {
                    let _ = send.send_data(Bytes::new(), true);
                }
                Sink::Channel(sender, _) => {
                    *sender = None;
                }
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Once the response is over the session is over, as in Xray: a packet-up
        // upload has no end of its own, so waiting for one only holds the tunnel,
        // its target connection and the queued packets until the idle reaper.
        if self.closed && self.pending.is_empty() && matches!(self.source, Source::Queue(_)) {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                // EOF stays; an error is reported once, then reads see EOF.
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
        }
        while self.pending.is_empty() {
            match self.poll_source(cx) {
                Poll::Ready(Some(data)) => {
                    let data = data?;
                    if !data.is_empty() {
                        self.first_read_deadline = None;
                    }
                    self.pending = data;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                // Nothing else ends an upload queue whose client has left.
                Poll::Pending if matches!(self.source, Source::Queue(_)) && self.poll_gone(cx) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if let Some(deadline) = &mut self.first_read_deadline
                        && deadline.as_mut().poll(cx).is_ready()
                    {
                        self.first_read_deadline = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "xhttp pre-auth tunnel timed out waiting for initial data",
                        )));
                    }
                    return Poll::Pending;
                }
            }
        }
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            // Fill the rest from chunks that have already arrived, so the target
            // gets one large write instead of one per DATA frame.
            if buffer.remaining() == 0 {
                break;
            }
            match self.poll_source(cx) {
                Poll::Ready(Some(Ok(data))) => self.pending = data,
                Poll::Ready(Some(Err(error))) => {
                    self.ended = Some(Err(error));
                    break;
                }
                Poll::Ready(None) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[inline]
fn ensure_outgoing_slab(outgoing: &mut BytesMut, needed: usize) {
    if outgoing.capacity() < needed {
        outgoing.reserve(OUTGOING_SLAB.max(needed));
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let stream = &mut *self;
        let send = match &mut stream.sink {
            Sink::Channel(sender, _) => {
                let Some(sender) = sender else {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                };
                match sender.poll_reserve(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(_)) => {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                    Poll::Pending => {
                        if stream.outgoing.capacity() != 0 {
                            stream.outgoing = BytesMut::new();
                        }
                        return Poll::Pending;
                    }
                }
                let length = buffer.len().min(CHUNK);
                ensure_outgoing_slab(&mut stream.outgoing, length);
                stream.outgoing.extend_from_slice(&buffer[..length]);
                sender
                    .send_item(stream.outgoing.split().freeze())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                return Poll::Ready(Ok(length));
            }
            Sink::H2(send) => send,
        };
        let requested = buffer.len().min(CHUNK);
        let mut cap = send.capacity();
        if cap < requested {
            send.reserve_capacity(requested);
            cap = send.capacity();
        }
        while cap == 0 {
            stream.writing = true;
            match send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) => cap = n,
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(io::Error::other(error))),
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => {
                    if stream.outgoing.capacity() != 0 {
                        stream.outgoing = BytesMut::new();
                    }
                    return Poll::Pending;
                }
            }
        }
        stream.writing = false;
        let length = cap.min(requested);
        ensure_outgoing_slab(&mut stream.outgoing, length);
        stream.outgoing.extend_from_slice(&buffer[..length]);
        send.send_data(stream.outgoing.split().freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Queued frames are driven independently by the HTTP/2 connection or response body task.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

fn download_source(
    settings: &Arc<Settings>,
    body: Reader,
    session: Option<(String, Arc<Session>)>,
) -> Option<(Source, Option<Forget>)> {
    let Some((id, session)) = session else {
        return Some((Source::Body(body), None));
    };
    let packets = session.queue.lock().unwrap().take()?;
    session.queue_taken.store(true, Release);
    let queue = Queue {
        packets,
        early: BTreeMap::new(),
        next: 0,
        limit: settings.config.max_buffered,
        stream: None,
    };
    let forget = Forget {
        settings: settings.clone(),
        id,
        session,
    };
    Some((Source::Queue(Box::new(queue)), Some(forget)))
}

/// Takes one packet upload; the status to answer with.
async fn receive_packet(
    config: &Config,
    headers: &HeaderMap,
    declared: Option<u64>,
    body: Reader,
    session: &Session,
    seq: u64,
) -> Result<(StatusCode, bool)> {
    // Xray answers 400 to a bad header payload or an unreadable body.
    let Ok(header_data) = config.header_payload(headers) else {
        return Ok((StatusCode::BAD_REQUEST, false));
    };
    let wants_body = matches!(config.data_place, Place::Auto | Place::Body);
    let before = header_data.len();
    if before > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    if wants_body {
        if declared.is_some_and(|length| length > config.max_post as u64) {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
        if let Some(length) = declared
            && before
                .checked_add(length as usize)
                .is_none_or(|total| total > config.max_post)
        {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
    }

    // Account for header-borne bytes and (when known) the declared body
    // before keeping the body in memory. Unknown-length bodies reserve one
    // bounded read chunk ahead and are reconciled to their actual length at
    // EOF. Any early return drops this reservation.
    let session_limit = session_buffer_limit(config);
    let deadline = tokio::time::Instant::now() + PACKET_READ_TIMEOUT;
    let mut reserved = BudgetedBytes::reservation(session);
    if !reserve_budget(&mut reserved, before, session_limit, deadline).await {
        return Ok((StatusCode::TOO_MANY_REQUESTS, false));
    }
    // Store the first non-empty body chunk zero-copy when there is no header
    // payload; promote to `multi` only if a second chunk arrives.
    let mut single: Option<Bytes> = None;
    let mut multi = header_data;
    let mut total_len = before;
    if wants_body {
        // Never reserve the full untrusted Content-Length upfront before bytes
        // arrive; cap pre-allocation and incremental budget reservations to CHUNK.
        let max_total = declared
            .map(|length| before.saturating_add(length as usize).min(config.max_post))
            .unwrap_or(config.max_post);
        if !multi.is_empty()
            && let Some(length) = declared
        {
            multi.reserve((length as usize).min(CHUNK));
        }
        let mut body = body;
        loop {
            // Make room for at most one bounded read chunk ahead before asking
            // the transport for it, so stalled uploads with large Content-Length
            // cannot exhaust the shared buffer budget before sending bytes.
            let target = total_len.saturating_add(CHUNK).min(max_total);
            if target > reserved.len {
                let extra = target - reserved.len;
                if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                    return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                }
            }
            let next = timeout_at(deadline, std::future::poll_fn(|cx| body.poll_data(cx))).await;
            let chunk = match next {
                Err(_) => return Ok((StatusCode::REQUEST_TIMEOUT, false)),
                Ok(None) => break,
                Ok(Some(Err(_))) => return Ok((StatusCode::BAD_REQUEST, false)),
                Ok(Some(Ok(chunk))) => chunk,
            };
            if chunk.is_empty() {
                continue;
            }
            let Some(new_len) = total_len
                .checked_add(chunk.len())
                .filter(|length| *length <= config.max_post)
            else {
                return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
            };
            if new_len > reserved.len {
                // A transport delivered a chunk larger than the reserved
                // read-ahead window. Account for the difference before
                // retaining it in the packet buffer.
                let extra = new_len - reserved.len;
                if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                    return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                }
            }
            if total_len == 0 && single.is_none() {
                single = Some(chunk);
            } else {
                if let Some(first) = single.take() {
                    let cap = declared
                        .map(|length| (length as usize).min(config.max_post))
                        .unwrap_or(new_len)
                        .min(first.len().saturating_add(CHUNK))
                        .max(new_len);
                    multi.reserve(cap);
                    multi.extend_from_slice(&first);
                }
                multi.extend_from_slice(&chunk);
            }
            total_len = new_len;
        }
    }
    if total_len > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    let empty_body = total_len == before;
    reserved.release_excess(total_len);
    debug_assert_eq!(reserved.len, total_len);
    reserved.bytes = match single {
        Some(bytes) => bytes,
        None => multi.into(),
    };
    // Xray holds up to scMaxBufferedPosts packets per session and blocks the POST
    // when the queue is full; wait for the tunnel to drain instead of failing it.
    if session.has_stream.load(Relaxed)
        || session
            .packets
            .send(Packet::Data(seq, reserved))
            .await
            .is_err()
    {
        return Ok((StatusCode::INTERNAL_SERVER_ERROR, false));
    }
    Ok((StatusCode::OK, empty_body))
}

/// Gives a stream-up body to the session; resolves when the tunnel drops it.
async fn offer_stream(body: Reader, session: &Session) -> Option<oneshot::Receiver<()>> {
    if session.has_stream.swap(true, Relaxed) {
        return None;
    }
    let (done, finished) = oneshot::channel();
    let upload = Upload { body, _done: done };
    session.packets.send(Packet::Stream(upload)).await.ok()?;
    Some(finished)
}

/// Waits for the tunnel to let go of a stream-up body, sending padding as asked.
async fn keep_answering<F, R>(
    config: &Config,
    mut finished: oneshot::Receiver<()>,
    keepalive: bool,
    mut send: F,
) where
    F: FnMut(Bytes) -> R,
    R: Future<Output = bool>,
{
    loop {
        let pause = Duration::from_secs(config.stream_up_secs.random() as u64);
        tokio::select! {
            _ = &mut finished => return,
            () = tokio::time::sleep(pause), if keepalive && !pause.is_zero() => {
                if !send(vec![b'X'; config.padding.random()].into()).await {
                    return;
                }
            }
        }
    }
}

pub fn server_builder() -> h2::server::Builder {
    // Starts at the small base window (64 KiB) so many unread uploads stay bounded;
    // `serve_h2` grows it adaptively via BDP within the process-wide window budget.
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(crate::transport::H2_CONNECTION_WINDOW)
        // Go's default; a client holding one connection puts every flow on it.
        .max_concurrent_streams(250)
        .max_header_list_size(16 * 1024)
        .max_frame_size(64 * 1024)
        // A 64 KiB DATA frame per write; 128 KiB cost memory for no gain.
        .max_send_buffer_size(64 * 1024);
    builder
}

/// A connection whose first bytes were read to tell the protocol.
pub struct Prefixed {
    prefix: Bytes,
    inner: Box<dyn crate::backend::Tunnel>,
}

impl Prefixed {
    pub fn new<S>(prefix: impl Into<Bytes>, inner: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_boxed(prefix, Box::new(inner))
    }

    pub(crate) fn from_boxed(
        prefix: impl Into<Bytes>,
        inner: Box<dyn crate::backend::Tunnel>,
    ) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..length]);
            self.prefix.advance(length);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, slices)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves one connection. `trusted` names the headers that make
/// X-Forwarded-For believable, and each tunnel is told the client it names.
pub async fn serve<F, R>(
    mut stream: Box<dyn crate::backend::Tunnel>,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    // Cleartext inbounds speak both protocols, as Go's server does.
    let mut prefix = Vec::with_capacity(256);
    timeout(crate::CONNECT_TIMEOUT, async {
        while prefix.len() < PREFACE.len() && PREFACE.starts_with(&prefix) {
            if stream.read_buf(&mut prefix).await? == 0 {
                break;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    if prefix.is_empty() {
        return Ok(());
    }
    let h2 = prefix.starts_with(PREFACE);
    let stream = Prefixed::from_boxed(prefix, stream);
    if h2 {
        serve_h2(Box::new(stream), settings, trusted, handle).await
    } else {
        serve_h1(stream, settings, trusted, handle).await
    }
}

async fn serve_h2<F, R>(
    stream: Box<dyn crate::backend::Tunnel>,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut builder = server_builder();
    builder.max_header_list_size(header_limit(&settings.config) as u32);
    let mut connection = timeout(crate::CONNECT_TIMEOUT, builder.handshake(stream)).await??;
    let mut requests = JoinSet::new();
    let received = Arc::new(bdp::Received::default());
    // Streams take up a new window as they read (`bdp::StreamWindow`).
    let (grown, _window) = watch::channel(H2_WINDOW);
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(
            ping_pong,
            received.clone(),
            H2_WINDOW,
            bdp::STREAM_WINDOW_LIMIT,
            grown,
            None,
            true,
        ));
    }
    loop {
        let request = tokio::select! {
            request = connection.accept() => request,
            _ = requests.join_next(), if !requests.is_empty() => continue,
            _ = tokio::time::sleep(IDLE), if requests.is_empty() => return Ok(()),
        };
        let Some(request) = request else { break };
        let (request, reply) = request?;
        let (parts, body) = request.into_parts();
        let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
        let action = action(settings, &parts);
        let (settings, handle) = (settings.clone(), handle.clone());
        let received = received.clone();
        let guard = received.track_stream();
        let mut body = body;
        let window = bdp::StreamWindow::open(body.flow_control(), &received);
        requests.spawn(async move {
            let tunnel = |stream| handle(stream, forwarded);
            // A peer can cancel a single stream while the HTTP/2 connection stays open.
            if let Err(error) = h2_request(
                settings,
                parts,
                Reader::H2(body, received, guard, window),
                reply,
                action,
                tunnel,
            )
            .await
            {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("request failed: {error:#}"),
                );
            }
        });
    }
    Ok(())
}

async fn h2_request<R: Future<Output = Result<()>>>(
    settings: Arc<Settings>,
    parts: Parts,
    body: Reader,
    mut reply: SendResponse<Bytes>,
    action: Action,
    tunnel: impl FnOnce(Stream) -> R,
) -> Result<()> {
    let config = &settings.config;
    let status = |status| base_headers(config, &parts, status);
    let mut refuse = |code| {
        // Xray answers a foreign host or path with a bare 404, before any header.
        let builder = if code == StatusCode::NOT_FOUND {
            Response::builder().status(code)
        } else {
            status(code)
        };
        reply
            .send_response(builder.body(())?, true)
            .map(drop)
            .map_err(anyhow::Error::from)
    };
    match action {
        Action::Refuse(code) => refuse(code),
        Action::Preflight => refuse(StatusCode::OK),
        Action::Packet(session, seq) => {
            let declared = parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse().ok());
            // Boxed, as the other cold branch below: the task of every download
            // would otherwise be as large as the largest branch.
            let (code, uncached) = Box::pin(receive_packet(
                config,
                &parts.headers,
                declared,
                body,
                &session,
                seq,
            ))
            .await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            reply.send_response(response.body(())?, true)?;
            Ok(())
        }
        Action::StreamUp(session, keepalive) => {
            let Some(finished) = Box::pin(offer_stream(body, &session)).await else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = unbuffered(status(StatusCode::OK)).body(())?;
            let mut send = reply.send_response(response, false)?;
            Box::pin(keep_answering(config, finished, keepalive, |padding| {
                std::future::ready(send.send_data(padding, false).is_ok())
            }))
            .await;
            let _ = send.send_data(Bytes::new(), true);
            Ok(())
        }
        Action::Download(session) => {
            let Ok(_slot) = settings.store.slots.clone().try_acquire_owned() else {
                return refuse(StatusCode::SERVICE_UNAVAILABLE);
            };
            let Some((source, _forget)) = download_source(&settings, body, session) else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = download_headers(config, status(StatusCode::OK)).body(())?;
            let send = reply.send_response(response, false)?;
            if let Err(error) = tunnel(Stream::new(source, Sink::H2(send))).await {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("session rejected or closed: {error:#}"),
                );
            }
            Ok(())
        }
    }
}

fn header_limit(config: &Config) -> usize {
    // Go allows a little over the configured bytes.
    config.max_header.saturating_add(4096).max(16 * 1024)
}

/// A response body fed through a bounded zero-copy `Bytes` channel.
struct Reply {
    rx: Option<mpsc::Receiver<Bytes>>,
    _dropped: Option<oneshot::Sender<()>>,
}

impl Reply {
    fn empty() -> Self {
        Self {
            rx: None,
            _dropped: None,
        }
    }
}

impl Body for Reply {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = &mut *self;
        loop {
            let Some(rx) = &mut this.rx else {
                return Poll::Ready(None);
            };
            match ready!(rx.poll_recv(cx)) {
                Some(bytes) if bytes.is_empty() => continue,
                Some(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                None => {
                    this.rx = None;
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
}

async fn serve_h1<F, R>(
    stream: Prefixed,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let service = hyper::service::service_fn(|request: http::Request<Incoming>| {
        let (parts, body) = request.into_parts();
        let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
        let action = action(settings, &parts);
        let (settings, handle) = (settings.clone(), handle.clone());
        async move {
            let tunnel = move |stream| handle(stream, forwarded);
            let declared = body.size_hint().exact();
            let body = Reader::H1(body);
            piped_request(settings, parts, declared, body, action, tunnel).await
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(IDLE)
        .max_buf_size(header_limit(&settings.config))
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await?;
    Ok(())
}

/// Answers a request whose response body the caller sends on: HTTP/1.1 and 3.
async fn piped_request<F, R>(
    settings: Arc<Settings>,
    parts: Parts,
    declared: Option<u64>,
    body: Reader,
    action: Action,
    tunnel: F,
) -> Result<Response<Reply>>
where
    F: FnOnce(Stream) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let config = &settings.config;
    let status = |status| base_headers(config, &parts, status);
    let refuse = |code| {
        let builder = if code == StatusCode::NOT_FOUND {
            Response::builder().status(code)
        } else {
            status(code)
        };
        Ok(builder.body(Reply::empty())?)
    };
    // A response body and the bounded channel that feeds it.
    let streamed = || {
        let (tx, rx) = mpsc::channel::<Bytes>(16);
        let (dropped, gone) = oneshot::channel();
        let reply = Reply {
            rx: Some(rx),
            _dropped: Some(dropped),
        };
        (tx, gone, reply)
    };
    match action {
        Action::Refuse(code) => refuse(code),
        Action::Preflight => refuse(StatusCode::OK),
        Action::Packet(session, seq) => {
            let (code, uncached) =
                receive_packet(config, &parts.headers, declared, body, &session, seq).await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            Ok(response.body(Reply::empty())?)
        }
        Action::StreamUp(session, keepalive) => {
            let Some(finished) = offer_stream(body, &session).await else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = unbuffered(status(StatusCode::OK));
            let (send, mut gone, reply) = streamed();
            let settings = settings.clone();
            tokio::spawn(async move {
                let wait = keep_answering(&settings.config, finished, keepalive, |bytes| {
                    let send = send.clone();
                    async move { send.send(bytes).await.is_ok() }
                });
                tokio::select! {
                    () = wait => {}
                    _ = &mut gone => {}
                }
            });
            Ok(response.body(reply)?)
        }
        Action::Download(session) => {
            let Ok(slot) = settings.store.slots.clone().try_acquire_owned() else {
                return refuse(StatusCode::SERVICE_UNAVAILABLE);
            };
            let Some((source, forget)) = download_source(&settings, body, session) else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = download_headers(config, status(StatusCode::OK));
            let (send, gone, reply) = streamed();
            let run = tunnel(Stream::new(
                source,
                Sink::Channel(Some(PollSender::new(send)), gone),
            ));
            tokio::spawn(async move {
                let _held = (slot, forget);
                if let Err(error) = run.await {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "transport/internet/splithttp",
                        &format!("session rejected or closed: {error:#}"),
                    );
                }
            });
            Ok(response.body(reply)?)
        }
    }
}

/// How often a silent HTTP/3 response is probed.
const PROBE: Duration = Duration::from_secs(15);

type H3Send = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// Serves one QUIC connection.
pub async fn serve_h3<F, R>(
    connection: quinn::Connection,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut http: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .send_grease(false)
        .max_field_section_size(header_limit(&settings.config) as u64)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let trusted: Arc<[String]> = Arc::from(trusted);
    let mut requests = JoinSet::new();
    loop {
        let resolver = tokio::select! {
            _ = requests.join_next(), if !requests.is_empty() => continue,
            accepted = http.accept() => match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) => return Ok(()),
                Err(error) if error.is_h3_no_error() => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        };
        let (settings, trusted, handle) = (settings.clone(), Arc::clone(&trusted), handle.clone());
        requests.spawn(async move {
            let served = async {
                let (request, stream) = resolver.resolve_request().await?;
                let (parts, ()) = request.into_parts();
                let forwarded = crate::ws::forwarded_client_ip(&parts.headers, &trusted);
                let action = action(&settings, &parts);
                let declared = parts
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok()?.parse().ok());
                let (mut send, receive) = stream.split();
                let tunnel = move |stream| handle(stream, forwarded);
                let body = Reader::H3(receive);
                let response =
                    piped_request(settings, parts, declared, body, action, tunnel).await?;
                let (head, reply) = response.into_parts();
                send.send_response(Response::from_parts(head, ())).await?;
                h3_body(send, reply).await
            };
            let served: Result<()> = served.await;
            if let Err(error) = served {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("request failed: {error:#}"),
                );
            }
        });
    }
}

async fn h3_body(mut send: H3Send, mut reply: Reply) -> Result<()> {
    if reply.is_end_stream() {
        send.finish().await?;
        return Ok(());
    }
    let probe = tokio::time::sleep(PROBE);
    tokio::pin!(probe);
    let mut last_activity = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            frame = std::future::poll_fn(|cx| Pin::new(&mut reply).poll_frame(cx)) => {
                match frame {
                    Some(frame) => {
                        if let Ok(data) = frame?.into_data() {
                            send.send_data(data).await?;
                            last_activity = tokio::time::Instant::now();
                        }
                    }
                    None => break,
                }
            }
            () = &mut probe => {
                let now = tokio::time::Instant::now();
                if let Some(remaining) =
                    PROBE.checked_sub(now.saturating_duration_since(last_activity))
                    && !remaining.is_zero()
                {
                    probe.as_mut().reset(now + remaining);
                } else {
                    // h3 does not report a cancelled request until something is written, and
                    // a tunnel whose client left must not wait for its origin to speak.
                    send.send_data(Bytes::new()).await?;
                    last_activity = tokio::time::Instant::now();
                    probe.as_mut().reset(last_activity + PROBE);
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}

#[cfg(test)]
mod window_tests {
    use std::future::poll_fn;

    use super::*;

    /// Bytes an HTTP/2 client may upload before the server application reads anything.
    pub(crate) async fn upload_credit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(8 << 20);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            let mut held = Vec::new();
            while let Some(request) = connection.accept().await {
                held.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut client = client.ready().await.unwrap();
        // Let the server's SETTINGS and WINDOW_UPDATE arrive first.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let request = http::Request::post("http://example.test/x")
            .body(())
            .unwrap();
        let (_response, mut send) = client.send_request(request, false).unwrap();
        send.reserve_capacity(32 << 20);
        let mut credit = 0;
        while let Ok(Some(Ok(size))) = timeout(
            Duration::from_millis(100),
            poll_fn(|cx| send.poll_capacity(cx)),
        )
        .await
        {
            credit = size;
        }
        driver.abort();
        server.abort();
        credit
    }

    /// SETTINGS_MAX_CONCURRENT_STREAMS as the client sees it.
    async fn stream_limit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            while connection.accept().await.is_some() {}
        });
        let (_client, mut connection) = h2::client::handshake::<_>(client).await.unwrap();
        let _ = timeout(Duration::from_millis(100), &mut connection).await;
        let limit = connection.max_concurrent_send_streams();
        server.abort();
        limit
    }

    // An upload whose target reads nothing keeps its stream's window; the connection
    // must have room left for the other streams.
    #[tokio::test]
    async fn unread_uploads_do_not_stop_the_others() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut connection = server_builder()
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let mut unread = Vec::new();
            while let Some(request) = connection.accept().await {
                unread.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut held = Vec::new();
        // The last of these must still be able to send.
        for stream in 0..40 {
            let mut client = client.clone().ready().await.unwrap();
            let request = http::Request::post("http://example.test/x")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            let mut left = H2_WINDOW as usize;
            while left > 0 {
                send.reserve_capacity(left);
                let capacity =
                    timeout(Duration::from_secs(2), poll_fn(|cx| send.poll_capacity(cx)))
                        .await
                        .unwrap_or_else(|_| {
                            panic!("stream {stream} stalled behind unread uploads")
                        });
                let size = capacity.unwrap().unwrap().min(left);
                send.send_data(vec![0; size].into(), false).unwrap();
                left -= size;
            }
            held.push((response, send));
        }
        driver.abort();
        server.abort();
    }

    // A client holding one connection (XMUX, gRPC) puts every flow on it.
    #[tokio::test]
    async fn stream_limits_match_the_go_servers() {
        assert_eq!(stream_limit(server_builder()).await, 250);
        assert!(stream_limit(crate::grpc::server_builder()).await >= u32::MAX as usize);
    }

    // Both XHTTP and gRPC servers start with the bounded base window and grow
    // adaptively via BDP within the process-wide window budget.
    #[tokio::test]
    async fn xhttp_upload_window_covers_h2_refresh_lag() {
        assert_eq!(upload_credit(server_builder()).await, H2_WINDOW as usize);
    }

    #[tokio::test]
    async fn grpc_upload_window_is_bounded() {
        assert_eq!(
            upload_credit(crate::grpc::server_builder()).await,
            bdp::H2_BASE_WINDOW as usize
        );
    }

    #[tokio::test]
    async fn xhttp_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial XHTTP server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    #[tokio::test]
    async fn grpc_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(crate::grpc::server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial gRPC server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    // A packet-up upload has no end of its own: the session ends with its response,
    // as in Xray, instead of waiting for the idle reaper with its target connection.
    #[tokio::test]
    async fn a_finished_response_ends_a_packet_upload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (packets, queue) = mpsc::channel(4);
        let queue = Queue {
            packets: queue,
            early: BTreeMap::new(),
            next: 0,
            limit: 4,
            stream: None,
        };
        let (tx, _rx) = mpsc::channel(2);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(
            Source::Queue(Box::new(queue)),
            Sink::Channel(Some(PollSender::new(tx)), gone),
        );
        let mut byte = [0u8; 1];
        // The sender stays alive, as the session's does: nothing ends the read.
        assert!(
            timeout(Duration::from_millis(50), stream.read(&mut byte))
                .await
                .is_err()
        );
        stream.shutdown().await.unwrap();
        let read = timeout(Duration::from_secs(1), stream.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
        drop(packets);
    }

    // Packets that have already arrived fill one read; the end of the upload is
    // reported by the next read, after the data.
    #[tokio::test]
    async fn a_read_takes_every_packet_that_has_arrived() {
        use tokio::io::AsyncReadExt;
        let (packets, queue) = mpsc::channel(8);
        let queue = Queue {
            packets: queue,
            early: BTreeMap::new(),
            next: 0,
            limit: 8,
            stream: None,
        };
        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let credit = Arc::new(SessionCredit::new(global));
        let session = Arc::new(ByteBudget::new());
        for seq in 0..3u64 {
            let data = BudgetedBytes {
                bytes: Bytes::from(vec![seq as u8; 1000]),
                len: 0,
                credit: credit.clone(),
                session: session.clone(),
            };
            packets.send(Packet::Data(seq, data)).await.unwrap();
        }
        drop(packets);
        let (tx, _rx) = mpsc::channel(2);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(
            Source::Queue(Box::new(queue)),
            Sink::Channel(Some(PollSender::new(tx)), gone),
        );
        let mut buffer = [0u8; 2500];
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 2500);
        assert!(buffer[..1000].iter().all(|&b| b == 0));
        assert!(buffer[1000..2000].iter().all(|&b| b == 1));
        assert!(buffer[2000..].iter().all(|&b| b == 2));
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 500);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn upload_reservations_are_accounted_before_reading_and_released_on_drop() {
        let (packets, _queue) = mpsc::channel(1);
        let budget = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let session = Session {
            packets,
            queue: Mutex::new(None),
            queue_taken: AtomicBool::new(true),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            buffered_bytes: Arc::new(ByteBudget::new()),
            credit: Arc::new(SessionCredit::new(budget.clone())),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let mut reserved = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut reserved, 100, 10_000, deadline).await);
        assert!(reserve_budget(&mut reserved, 150, 10_000, deadline).await);
        assert_eq!(reserved.len, 250);
        assert_eq!(session.buffered_bytes.used(), 250);
        // Large global budget borrows a single 256 KiB quantum for the session.
        assert_eq!(budget.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(budget.used() - session.credit.local_available(), 250);
        reserved.release_excess(120);
        assert_eq!(session.buffered_bytes.used(), 120);
        assert_eq!(budget.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(budget.used() - session.credit.local_available(), 120);
        drop(reserved);
        assert_eq!(session.buffered_bytes.used(), 0);
        assert_eq!(session.credit.local_available(), 0);
        assert_eq!(budget.used(), 0);

        // A full global budget refuses new reservations without charging the
        // session counter; callers cannot retain an unaccounted read buffer.
        budget.bytes.store(MAX_BUFFERED_BYTES, Release);
        let mut blocked = BudgetedBytes::reservation(&session);
        assert!(
            !reserve_budget(
                &mut blocked,
                1,
                MAX_SESSION_BUFFERED_BYTES,
                tokio::time::Instant::now() + Duration::from_millis(20),
            )
            .await
        );
        assert_eq!(blocked.len, 0);
        assert_eq!(session.buffered_bytes.used(), 0);
        assert_eq!(session.buffered_bytes.waiters.load(Acquire), 0);
        assert_eq!(budget.waiters.load(Acquire), 0);
        drop(blocked);
        assert_eq!(budget.used(), MAX_BUFFERED_BYTES);
    }

    #[tokio::test]
    async fn budget_waiters_are_scoped_per_session_and_cleaned_up() {
        let (packets, _queue) = mpsc::channel(1);
        let global = Arc::new(ByteBudget::new());
        let session = Session {
            packets,
            queue: Mutex::new(None),
            queue_taken: AtomicBool::new(true),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            buffered_bytes: Arc::new(ByteBudget::new()),
            credit: Arc::new(SessionCredit::new(global.clone())),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut held = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut held, 1000, 1000, deadline).await);
        assert_eq!(session.buffered_bytes.waiters.load(Acquire), 0);
        assert_eq!(global.waiters.load(Acquire), 0);

        let mut waiter = BudgetedBytes::reservation(&session);
        let task = tokio::spawn(async move {
            let ok = reserve_budget(&mut waiter, 500, 1000, deadline).await;
            (ok, waiter.len)
        });
        // Wait until the waiter registers on the session budget only.
        for _ in 0..50 {
            if session.buffered_bytes.waiters.load(Acquire) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(session.buffered_bytes.waiters.load(Acquire), 1);
        assert_eq!(global.waiters.load(Acquire), 0);

        drop(held);
        let (ok, len) = task.await.unwrap();
        assert!(ok);
        assert_eq!(len, 500);
        assert_eq!(session.buffered_bytes.waiters.load(Acquire), 0);
        assert_eq!(global.waiters.load(Acquire), 0);
    }

    #[test]
    fn session_budget_covers_a_full_reorder_window() {
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        // Default 30 posts of 1 MB: more than the old fixed 8 MiB, under the global cap.
        assert_eq!(session_buffer_limit(&config), 30 * 1_000_000);
        assert!(session_buffer_limit(&config) <= MAX_BUFFERED_BYTES);
        let budget = ByteBudget::new();
        assert!(budget.try_reserve(20_000_000, session_buffer_limit(&config)));
        assert!(!budget.try_reserve(20_000_000, session_buffer_limit(&config)));
    }

    #[tokio::test]
    async fn pre_auth_tunnel_times_out_without_initial_data() {
        let (_packets, queue_rx) = mpsc::channel(4);
        let source = Source::Queue(Box::new(Queue {
            packets: queue_rx,
            early: BTreeMap::new(),
            next: 0,
            limit: 4,
            stream: None,
        }));
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut stream = Stream::with_first_read_timeout(
            source,
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
            Duration::from_millis(40),
        );
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn pre_auth_tunnel_clears_timeout_after_initial_data() {
        let (packets, queue_rx) = mpsc::channel(4);
        let source = Source::Queue(Box::new(Queue {
            packets: queue_rx,
            early: BTreeMap::new(),
            next: 0,
            limit: 4,
            stream: None,
        }));
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut stream = Stream::with_first_read_timeout(
            source,
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
            Duration::from_millis(50),
        );

        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let credit = Arc::new(SessionCredit::new(global));
        let sess = Arc::new(ByteBudget::new());
        packets
            .send(Packet::Data(
                0,
                BudgetedBytes {
                    bytes: Bytes::from_static(b"hello"),
                    len: 0,
                    credit: credit.clone(),
                    session: sess.clone(),
                },
            ))
            .await
            .unwrap();

        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        // Wait past the initial pre-auth timeout; subsequent reads must still succeed.
        tokio::time::sleep(Duration::from_millis(70)).await;
        packets
            .send(Packet::Data(
                1,
                BudgetedBytes {
                    bytes: Bytes::from_static(b"world"),
                    len: 0,
                    credit,
                    session: sess,
                },
            ))
            .await
            .unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn server_side_download_settings_split_session() {
        let cfg = Config::parse(serde_json::json!({
            "path": "/upload",
            "mode": "packet-up",
            "downloadSettings": {
                "address": "127.0.0.1",
                "port": 8444,
                "xhttpSettings": {
                    "path": "/download",
                    "host": "dl.example.com"
                }
            }
        }))
        .unwrap();
        assert!(cfg.download_server.is_some());
        let dl_cfg = cfg.download_server.as_ref().unwrap();
        assert_eq!(dl_cfg.address.as_deref(), Some("127.0.0.1"));
        assert_eq!(dl_cfg.port, Some(8444));
        assert_eq!(dl_cfg.xhttp.path, "/download/");
        assert_eq!(dl_cfg.xhttp.host, "dl.example.com");

        let upload_settings = Arc::new(Settings::new(cfg));
        let download_settings = upload_settings.download_settings().unwrap();

        let pad = "X".repeat(120);
        // 1. Upload POST packet-up on upload_settings creates session "sess-42".
        let up_req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/upload/sess-42/0?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let up_session = match action(&upload_settings, &up_req) {
            Action::Packet(sess, 0) => sess,
            _ => panic!("expected Action::Packet for upload"),
        };

        // 2. Download GET on companion download_settings correlates to the exact same Session.
        let dl_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/download/sess-42?x_padding={pad}"))
            .header(HOST, "dl.example.com")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let dl_session = match action(&download_settings, &dl_req) {
            Action::Download(Some((id, sess))) => {
                assert_eq!(id, "sess-42");
                sess
            }
            _ => panic!("expected Action::Download on companion download_settings"),
        };
        assert!(Arc::ptr_eq(&up_session, &dl_session));

        // 3. Same-listener GET matching downloadSettings path also correlates to the same Session.
        let same_listener_dl = match action(&upload_settings, &dl_req) {
            Action::Download(Some((id, sess))) => {
                assert_eq!(id, "sess-42");
                sess
            }
            _ => panic!("expected Action::Download on same listener via downloadSettings path"),
        };
        assert!(Arc::ptr_eq(&up_session, &same_listener_dl));
    }

    #[test]
    fn settings_share_process_wide_budget() {
        let a = Settings::default();
        let b = Settings::default();
        assert!(Arc::ptr_eq(&a.store.budget, &b.store.budget));
        assert_eq!(a.store.budget.limit, MAX_BUFFERED_BYTES);
    }

    #[tokio::test]
    async fn slow_reader_does_not_starve_fast_stream() {
        // Shared budget of 4096 bytes with a 2048-byte per-session cap:
        // a stalled reader on session A cannot starve session B.
        let budget = Arc::new(ProcessBudget::with_limit(4096));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, budget.clone()));

        let slow = settings.session("slow-session").unwrap();
        let fast = settings.session("fast-session").unwrap();
        let session_limit = 2048;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);

        // Slow session fills its per-session quota and never reads.
        let mut slow_pkt = BudgetedBytes::reservation(&slow);
        assert!(reserve_budget(&mut slow_pkt, session_limit, session_limit, deadline).await);
        slow_pkt.bytes = Bytes::from(vec![0xAA; session_limit]);
        slow.packets.send(Packet::Data(0, slow_pkt)).await.unwrap();
        assert_eq!(budget.used(), session_limit);

        // Further reservation on the slow session is blocked by its per-session cap.
        let mut slow_extra = BudgetedBytes::reservation(&slow);
        assert!(
            !reserve_budget(
                &mut slow_extra,
                1,
                session_limit,
                tokio::time::Instant::now() + Duration::from_millis(15),
            )
            .await
        );
        drop(slow_extra);

        // Fast session pumps 8 * 1024 = 8192 bytes (2x the total process budget)
        // through its Stream without starving.
        let fast_rx = fast.queue.lock().unwrap().take().unwrap();
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut fast_stream = Stream::new(
            Source::Queue(Box::new(Queue {
                packets: fast_rx,
                early: BTreeMap::new(),
                next: 0,
                limit: 8,
                stream: None,
            })),
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
        );

        let mut buf = vec![0u8; 1024];
        for seq in 0..8u64 {
            let mut pkt = BudgetedBytes::reservation(&fast);
            assert!(
                reserve_budget(
                    &mut pkt,
                    1024,
                    session_limit,
                    tokio::time::Instant::now() + Duration::from_millis(100),
                )
                .await
            );
            pkt.bytes = Bytes::from(vec![seq as u8; 1024]);
            fast.packets.send(Packet::Data(seq, pkt)).await.unwrap();

            let n = fast_stream.read(&mut buf).await.unwrap();
            assert_eq!(n, 1024);
            assert!(buf.iter().all(|&b| b == seq as u8));
            assert_eq!(fast.buffered_bytes.used(), 0);
        }

        // Only the slow session's buffered bytes remain.
        assert_eq!(budget.used(), session_limit);

        // Dropping the slow session releases its reservation.
        settings.forget("slow-session", &slow);
        drop(slow);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn cancel_or_stream_drop_releases_reserved_budget_immediately() {
        let budget = Arc::new(ProcessBudget::with_limit(4096));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, budget.clone()));
        let session = settings.session("cancel-session").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);

        // 1. In-flight POST reservation cancelled before completion.
        let mut inflight = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut inflight, 512, 4096, deadline).await);
        assert_eq!(budget.used(), 512);
        drop(inflight);
        assert_eq!(budget.used(), 0);
        assert_eq!(session.buffered_bytes.used(), 0);

        // 2. Queued packets (including out-of-order in `early`) released immediately
        // when the download Stream is dropped (RST / cancel).
        let rx = session.queue.lock().unwrap().take().unwrap();
        let mut early = BTreeMap::new();
        let mut early_pkt = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut early_pkt, 600, 4096, deadline).await);
        early_pkt.bytes = Bytes::from(vec![1u8; 600]);
        early.insert(2, early_pkt);

        let mut queued_pkt = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut queued_pkt, 400, 4096, deadline).await);
        queued_pkt.bytes = Bytes::from(vec![2u8; 400]);
        session
            .packets
            .send(Packet::Data(1, queued_pkt))
            .await
            .unwrap();
        assert_eq!(budget.used(), 1000);
        assert_eq!(session.buffered_bytes.used(), 1000);

        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let stream = Stream::new(
            Source::Queue(Box::new(Queue {
                packets: rx,
                early,
                next: 0,
                limit: 8,
                stream: None,
            })),
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
        );

        drop(stream);
        assert_eq!(budget.used(), 0);
        assert_eq!(session.buffered_bytes.used(), 0);
    }

    #[tokio::test]
    async fn budget_exhaustion_applies_backpressure_until_released() {
        // Two independent Settings sharing one ProcessBudget (simulating two inbounds).
        let budget = Arc::new(ProcessBudget::with_limit(1024));
        let config_a = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let config_b = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings_a = Arc::new(Settings::with_budget(config_a, budget.clone()));
        let settings_b = Arc::new(Settings::with_budget(config_b, budget.clone()));

        let sess_a = settings_a.session("inbound-a").unwrap();
        let sess_b = settings_b.session("inbound-b").unwrap();

        // Inbound A exhausts the shared budget.
        let mut hold = BudgetedBytes::reservation(&sess_a);
        assert!(
            reserve_budget(
                &mut hold,
                1024,
                1024,
                tokio::time::Instant::now() + Duration::from_millis(100),
            )
            .await
        );
        assert_eq!(budget.used(), 1024);

        // Inbound B attempts to reserve 512 bytes: must block under backpressure
        // until Inbound A releases space.
        let (started_tx, started_rx) = oneshot::channel();
        let waiter = tokio::spawn({
            let sess_b = sess_b.clone();
            async move {
                let mut req = BudgetedBytes::reservation(&sess_b);
                let _ = started_tx.send(());
                let ok = reserve_budget(
                    &mut req,
                    512,
                    1024,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await;
                (ok, req)
            }
        });

        started_rx.await.unwrap();
        // Give the spawned task a moment to park on `freed.notified()`.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        // Releasing Inbound A's reservation immediately unblocks Inbound B.
        drop(hold);
        let (ok, req_b) = waiter.await.unwrap();
        assert!(ok);
        assert_eq!(req_b.len, 512);
        assert_eq!(budget.used(), 512);
        assert_eq!(sess_a.buffered_bytes.used(), 0);
        assert_eq!(sess_b.buffered_bytes.used(), 512);
        drop(req_b);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn reload_dropping_old_settings_releases_reservations() {
        let budget = Arc::new(ProcessBudget::with_limit(1024));
        let config_old = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let config_new = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let old_settings = Arc::new(Settings::with_budget(config_old, budget.clone()));
        let new_settings = Arc::new(Settings::with_budget(config_new, budget.clone()));

        // Old Settings buffers packets for an unclaimed session, filling the budget.
        {
            let old_session = old_settings.session("reloaded-session").unwrap();
            let mut pkt = BudgetedBytes::reservation(&old_session);
            assert!(
                reserve_budget(
                    &mut pkt,
                    1024,
                    1024,
                    tokio::time::Instant::now() + Duration::from_millis(100),
                )
                .await
            );
            pkt.bytes = Bytes::from(vec![0x55; 1024]);
            old_session
                .packets
                .send(Packet::Data(0, pkt))
                .await
                .unwrap();
        }
        assert_eq!(budget.used(), 1024);

        // Reload drops old_settings; its sessions and queued reservations must be freed.
        drop(old_settings);
        assert_eq!(budget.used(), 0);

        // New Settings can now reserve the full budget.
        let new_session = new_settings.session("fresh-session").unwrap();
        let mut fresh = BudgetedBytes::reservation(&new_session);
        assert!(
            reserve_budget(
                &mut fresh,
                1024,
                1024,
                tokio::time::Instant::now() + Duration::from_millis(100),
            )
            .await
        );
        assert_eq!(budget.used(), 1024);
        drop(fresh);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn byte_budget_is_cache_line_aligned() {
        assert_eq!(std::mem::align_of::<ByteBudget>(), 128);
        assert!(std::mem::offset_of!(ByteBudget, waiters) >= 128);
    }

    #[tokio::test]
    async fn session_credit_quantum_borrowing_and_small_remaining_fallback() {
        // 1. Large global budget: 16 x 16 KiB reservations are served from a
        //    single 256 KiB quantum; releasing excess above 2 quanta returns a
        //    quantum, and draining returns all remaining local credit.
        let global = Arc::new(ProcessBudget::with_limit(4 * LOCAL_CREDIT_QUANTUM));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, global.clone()));
        let sess = settings.session("quantum-session").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);

        let mut batch1 = Vec::new();
        for _ in 0..16 {
            let mut r = BudgetedBytes::reservation(&sess);
            assert!(reserve_budget(&mut r, 16 * 1024, 4 * LOCAL_CREDIT_QUANTUM, deadline).await);
            batch1.push(r);
        }
        assert_eq!(sess.buffered_bytes.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(global.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(sess.credit.local_available(), 0);

        // Borrow two more quanta (total 3 quanta active).
        let mut batch2 = BudgetedBytes::reservation(&sess);
        assert!(
            reserve_budget(
                &mut batch2,
                2 * LOCAL_CREDIT_QUANTUM,
                4 * LOCAL_CREDIT_QUANTUM,
                deadline
            )
            .await
        );
        assert_eq!(global.used(), 3 * LOCAL_CREDIT_QUANTUM);

        // Releasing 2 quanta while batch1 is still active trims local credit
        // back to 1 quantum and returns 1 quantum to global.
        drop(batch2);
        assert_eq!(sess.buffered_bytes.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(sess.credit.local_available(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(global.used(), 2 * LOCAL_CREDIT_QUANTUM);

        // Draining the last reservation returns all unused local credit to global.
        drop(batch1);
        assert_eq!(sess.buffered_bytes.used(), 0);
        assert_eq!(sess.credit.local_available(), 0);
        assert_eq!(global.used(), 0);

        // 2. Remaining global budget < 256 KiB: session B falls back to exact
        //    amount instead of falsely failing on a full quantum borrow.
        let tight = Arc::new(ProcessBudget::with_limit(LOCAL_CREDIT_QUANTUM + 32 * 1024));
        let cfg_tight = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let st_tight = Arc::new(Settings::with_budget(cfg_tight, tight.clone()));
        let sess_a = st_tight.session("a").unwrap();
        let sess_b = st_tight.session("b").unwrap();

        let mut hold_a = BudgetedBytes::reservation(&sess_a);
        assert!(reserve_budget(&mut hold_a, 1024, LOCAL_CREDIT_QUANTUM, deadline).await);
        assert_eq!(tight.used(), LOCAL_CREDIT_QUANTUM);

        // Only 32 KiB remains in `tight` (< 256 KiB); session B must still succeed!
        let mut hold_b = BudgetedBytes::reservation(&sess_b);
        assert!(reserve_budget(&mut hold_b, 32 * 1024, LOCAL_CREDIT_QUANTUM, deadline).await);
        assert_eq!(tight.used(), LOCAL_CREDIT_QUANTUM + 32 * 1024);

        drop(hold_b);
        drop(hold_a);
        assert_eq!(tight.used(), 0);
    }
}
