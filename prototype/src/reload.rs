//! Staged configuration reload via SIGHUP, gRPC or file watching.
//! A conflicting listener has to stop before rebind; its old handler is kept for rollback.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::watch;

use crate::backend::Backend;
use crate::cert_reload::CertReloader;
use crate::config::{self, Config, Inbound, ParsedInbound, ReloadConfig, Transport};
use crate::state::{State, Users};
use crate::{LiveInbound, quic};

mod listeners;
use listeners::Sockets;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReloadSummary {
    pub inbounds_added: u32,
    pub inbounds_updated: u32,
    pub inbounds_removed: u32,
    pub certs_reloaded: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VlessBindKey {
    addresses: Vec<SocketAddr>,
    unix: Option<(PathBuf, Option<u32>)>,
    is_h3: bool,
    tfo: bool,
    v6only: bool,
    mark: i32,
    interface: String,
    congestion: String,
}

impl VlessBindKey {
    fn from_inbound(inbound: &Inbound) -> Self {
        Self {
            addresses: inbound.addresses.clone(),
            unix: inbound.unix.as_ref().map(|u| (u.path.clone(), u.mode)),
            is_h3: matches!(inbound.transport, Transport::Http3 { .. }),
            tfo: inbound.socket_options.tcp_fast_open_enabled(),
            v6only: inbound.socket_options.v6only,
            mark: inbound.socket_options.mark,
            interface: inbound.socket_options.interface.clone(),
            congestion: inbound.socket_options.tcp_congestion().to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalBindKey {
    addresses: Vec<SocketAddr>,
    tfo: bool,
    v6only: bool,
    mark: i32,
    interface: String,
    congestion: String,
}

impl LocalBindKey {
    fn from_inbound(inbound: &crate::client::Inbound) -> Self {
        Self {
            addresses: inbound.addresses.clone(),
            tfo: inbound.socket_options.tcp_fast_open_enabled(),
            v6only: inbound.socket_options.v6only,
            mark: inbound.socket_options.mark,
            interface: inbound.socket_options.interface.clone(),
            congestion: inbound.socket_options.tcp_congestion().to_owned(),
        }
    }
}

enum RunningKind {
    Vless {
        key: VlessBindKey,
        live: LiveInbound,
        users: Arc<Users>,
        /// Users that came from the config at the last start/reload. Users added
        /// later through the gRPC API are not in this set and survive a reload.
        config_users: HashSet<uuid::Uuid>,
    },
    Local {
        key: LocalBindKey,
        live: crate::client::LiveInbound,
    },
    Dokodemo(Arc<crate::dokodemo::Inbound>),
    Shadowsocks {
        inbound: Arc<crate::shadowsocks::Inbound>,
        config_users: HashSet<uuid::Uuid>,
    },
    Hysteria {
        inbound: Arc<crate::hysteria::Inbound>,
        config_users: HashSet<String>,
    },
    WireGuard(Arc<crate::wireguard::Inbound>),
    Tun(Arc<crate::tun::Inbound>),
    ReverseBridge,
}

struct RunningInbound {
    kind: RunningKind,
    endpoints: Vec<quinn::Endpoint>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
}

impl RunningInbound {
    /// Asks the accept loops to stop without waiting for them.
    fn signal(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Stops the inbound and waits until its tasks are really gone, so the
    /// listening sockets are closed before a replacement binds the same address.
    async fn stop(mut self) -> RunningKind {
        self.stop_with(true).await;
        self.kind
    }

    /// Stops accepting but leaves QUIC endpoints and their live connections
    /// alive. The caller owns the returned handles until the drain is over.
    async fn stop_accepting(mut self) -> Vec<quinn::Endpoint> {
        self.stop_with(false).await
    }

    async fn stop_with(&mut self, close_quic: bool) -> Vec<quinn::Endpoint> {
        self.signal();
        // QUIC endpoints own their UDP socket beyond the accept loop; close
        // them before a replacement tries to bind a retained port.
        let endpoints = std::mem::take(&mut self.endpoints);
        if close_quic {
            for endpoint in &endpoints {
                endpoint.close(0u32.into(), b"reload");
            }
        }
        for mut task in self.tasks.drain(..) {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        if close_quic && !endpoints.is_empty() {
            for endpoint in &endpoints {
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
            }
            Vec::new()
        } else {
            endpoints
        }
    }
}

/// Stop only conflicting accept loops before deferred binds, retaining the exact
/// handlers (including runtime users) until all replacement sockets are ready.
async fn stop_many(
    mgr: &mut InboundManager,
    tags: impl IntoIterator<Item = String>,
) -> HashMap<String, RunningKind> {
    let stopping: Vec<_> = tags
        .into_iter()
        .filter_map(|tag| {
            let running = mgr.running.remove(&tag)?;
            running.signal();
            Some(async move { (tag, running.stop().await) })
        })
        .collect();
    futures_util::future::join_all(stopping)
        .await
        .into_iter()
        .collect()
}

/// Keep QUIC endpoints open for a graceful drain.
async fn stop_many_accepting(items: Vec<RunningInbound>) -> Vec<quinn::Endpoint> {
    for item in &items {
        item.signal();
    }
    futures_util::future::join_all(items.into_iter().map(RunningInbound::stop_accepting))
        .await
        .into_iter()
        .flatten()
        .collect()
}

struct RunningMasque {
    addr: SocketAddr,
    fingerprint: String,
    endpoint: quinn::Endpoint,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl RunningMasque {
    fn signal(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    async fn stop(mut self) {
        self.signal();
        self.endpoint.close(0u32.into(), b"reload");
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }

    async fn stop_accepting(mut self) -> quinn::Endpoint {
        self.signal();
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        self.endpoint
    }
}

struct ManagedTask {
    shutdown_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

impl ManagedTask {
    async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if tokio::time::timeout(Duration::from_secs(2), &mut self.handle)
            .await
            .is_err()
        {
            self.handle.abort();
            let _ = self.handle.await;
        }
    }
}

#[derive(Default)]
struct OptionalSubsystems {
    observatory: Option<ManagedTask>,
    srs_updater: Option<ManagedTask>,
    metrics: Option<(SocketAddr, ManagedTask)>,
}

impl OptionalSubsystems {
    async fn stop_all(&mut self) {
        if let Some(task) = self.observatory.take() {
            task.stop().await;
        }
        if let Some(task) = self.srs_updater.take() {
            task.stop().await;
        }
        if let Some((_, task)) = self.metrics.take() {
            task.stop().await;
        }
    }
}

#[derive(Default)]
struct InboundManager {
    shutting_down: bool,
    running: HashMap<String, RunningInbound>,
    masque: HashMap<String, RunningMasque>,
    /// Raw config of dokodemo/wireguard inbounds as last applied by a reload, so an
    /// unchanged one is not torn down (and its UDP peers dropped) by every reload.
    fingerprints: HashMap<String, String>,
    subsystems: OptionalSubsystems,
}

impl InboundManager {
    fn ensure_active(&self) -> Result<()> {
        anyhow::ensure!(!self.shutting_down, "inbound manager is shutting down");
        Ok(())
    }
}

type ReloadSource = (Vec<String>, Vec<(PathBuf, Option<SystemTime>)>);

/// Coordinates atomic hot-reload of all runtime sections:
/// `log`, `policy`, `routing`, `dns`/`fakedns`, `outbounds`/`balancers`/`observatory`,
/// `inbounds` (diff, live-update, graceful drain), and TLS certificates.
pub struct ConfigReloader {
    paths: RwLock<Vec<String>>,
    state: Arc<State>,
    backend: Arc<Backend>,
    cert_reloader: Arc<CertReloader>,
    inbounds: tokio::sync::Mutex<InboundManager>,
    last_mtimes: Mutex<Vec<(PathBuf, Option<SystemTime>)>>,
    observatory_traffic: Option<Arc<crate::state::Traffic>>,
    observatory_refresh: Option<Arc<tokio::sync::Notify>>,
}

impl ConfigReloader {
    pub fn new(
        paths: Vec<String>,
        state: Arc<State>,
        backend: Arc<Backend>,
        cert_reloader: Arc<CertReloader>,
    ) -> Self {
        let initial_mtimes = snapshot_watch_mtimes(&paths);
        Self {
            paths: RwLock::new(paths),
            state,
            backend,
            cert_reloader,
            inbounds: tokio::sync::Mutex::new(InboundManager::default()),
            last_mtimes: Mutex::new(initial_mtimes),
            observatory_traffic: None,
            observatory_refresh: None,
        }
    }

    pub fn with_observatory_hooks(
        mut self,
        traffic: Arc<crate::state::Traffic>,
        refresh: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.observatory_traffic = Some(traffic);
        self.observatory_refresh = Some(refresh);
        self
    }

    async fn sync_observatory(&self, mgr: &mut InboundManager) {
        let has_observer = matches!(
            self.backend.as_ref(),
            Backend::Native(router) if router.observer().is_some()
        );
        if has_observer {
            if mgr.subsystems.observatory.is_none() {
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let backend = self.backend.clone();
                let traffic = self.observatory_traffic.clone();
                let refresh = self.observatory_refresh.clone();
                let handle = tokio::spawn(async move {
                    if let Err(err) =
                        crate::balancer::observe_supervise(backend, traffic, refresh, shutdown_rx)
                            .await
                    {
                        crate::log::warn(
                            "app/observatory",
                            &format!("observatory exited: {err:#}"),
                        );
                    }
                });
                mgr.subsystems.observatory = Some(ManagedTask {
                    shutdown_tx,
                    handle,
                });
            }
        } else if let Some(task) = mgr.subsystems.observatory.take() {
            task.stop().await;
        }
    }

    async fn sync_srs_updater(&self, mgr: &mut InboundManager) {
        if let Some(task) = mgr.subsystems.srs_updater.take() {
            task.stop().await;
        }
        if let Backend::Native(router) = self.backend.as_ref() {
            let rule_sets = router.rule_sets();
            if rule_sets.has_remote() {
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                if let Some(handle) = rule_sets.start_background_updater_with_shutdown(shutdown_rx)
                {
                    mgr.subsystems.srs_updater = Some(ManagedTask {
                        shutdown_tx,
                        handle,
                    });
                }
            }
        }
    }

    async fn sync_metrics(
        &self,
        mgr: &mut InboundManager,
        desired: Option<SocketAddr>,
    ) -> Result<()> {
        let current = mgr.subsystems.metrics.as_ref().map(|(addr, _)| *addr);
        if current == desired {
            return Ok(());
        }
        let Some(new_addr) = desired else {
            if let Some((_, task)) = mgr.subsystems.metrics.take() {
                task.stop().await;
            }
            return Ok(());
        };
        let same_port = current.is_some_and(|old| old.port() == new_addr.port());
        if same_port && let Some((_, task)) = mgr.subsystems.metrics.take() {
            task.stop().await;
        }
        let listener = TcpListener::bind(new_addr)
            .await
            .with_context(|| format!("bind metrics listener {new_addr}"))?;
        let bound_addr = listener.local_addr().unwrap_or(new_addr);
        if !same_port && let Some((_, task)) = mgr.subsystems.metrics.take() {
            task.stop().await;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let registry = self.state.stats.metrics.clone();
        let handle = tokio::spawn(async move {
            if let Err(err) = crate::metrics::serve(listener, registry, shutdown_rx).await {
                crate::log::warn("metrics", &format!("metrics server exited: {err:#}"));
            }
        });
        mgr.subsystems.metrics = Some((
            if new_addr.port() == 0 {
                bound_addr
            } else {
                new_addr
            },
            ManagedTask {
                shutdown_tx,
                handle,
            },
        ));
        Ok(())
    }

    #[cfg(test)]
    pub async fn has_running_observatory(&self) -> bool {
        self.inbounds.lock().await.subsystems.observatory.is_some()
    }

    #[cfg(test)]
    pub async fn has_running_srs_updater(&self) -> bool {
        self.inbounds.lock().await.subsystems.srs_updater.is_some()
    }

    #[cfg(test)]
    pub async fn metrics_listen_addr(&self) -> Option<SocketAddr> {
        self.inbounds
            .lock()
            .await
            .subsystems
            .metrics
            .as_ref()
            .map(|(addr, _)| *addr)
    }

    /// Starts all initial inbounds from `config` under the `InboundManager` so
    /// subsequent hot-reloads can diff, live-update, or gracefully drain them.
    pub async fn start_initial(&self, config: &mut Config) -> Result<()> {
        let mut mgr = self.inbounds.lock().await;
        mgr.ensure_active()?;
        let mut prepared = Vec::new();
        for inbound in std::mem::take(&mut config.inbounds)
            .into_iter()
            .map(ParsedInbound::Vless)
            .chain(
                std::mem::take(&mut config.local)
                    .into_iter()
                    .map(ParsedInbound::Local),
            )
            .chain(
                std::mem::take(&mut config.dokodemo)
                    .into_iter()
                    .map(ParsedInbound::Dokodemo),
            )
            .chain(
                std::mem::take(&mut config.shadowsocks)
                    .into_iter()
                    .map(ParsedInbound::Shadowsocks),
            )
            .chain(
                std::mem::take(&mut config.hysteria)
                    .into_iter()
                    .map(ParsedInbound::Hysteria),
            )
            .chain(
                std::mem::take(&mut config.wireguard)
                    .into_iter()
                    .map(ParsedInbound::Wireguard),
            )
            .chain(
                std::mem::take(&mut config.tun)
                    .into_iter()
                    .map(ParsedInbound::Tun),
            )
        {
            let tag = inbound.tag().to_owned();
            anyhow::ensure!(!mgr.running.contains_key(&tag), "inbound already exists");
            let kind = RunningKind::new(inbound);
            let sockets = kind.prepare()?;
            prepared.push((tag, kind, sockets));
        }
        let mut prepared_masque = Vec::new();
        for inbound in std::mem::take(&mut config.masque) {
            let tag = inbound.config.tag.clone();
            anyhow::ensure!(
                !mgr.running.contains_key(&tag) && !mgr.masque.contains_key(&tag),
                "inbound already exists"
            );
            let addr = inbound.listen_addr()?;
            let fingerprint = serde_json::to_string(&inbound.config).unwrap_or_default();
            let endpoint = inbound.bind_endpoint()?;
            prepared_masque.push((tag, addr, fingerprint, inbound, endpoint));
        }
        for (tag, kind, sockets) in prepared {
            self.start_bound(&mut mgr, tag, kind, sockets);
        }
        for (tag, addr, fingerprint, inbound, endpoint) in prepared_masque {
            self.start_masque_bound(&mut mgr, tag, addr, fingerprint, inbound, endpoint);
        }
        for bridge in std::mem::take(&mut config.reverse_bridges) {
            self.start_reverse_bridge(&mut mgr, bridge);
        }
        self.sync_observatory(&mut mgr).await;
        self.sync_srs_updater(&mut mgr).await;
        self.sync_metrics(&mut mgr, config.metrics_listen.take())
            .await?;
        Ok(())
    }

    /// Records the fingerprints ([`udp_fingerprints`]) of the config the process
    /// started with, so the first reload can tell unchanged UDP inbounds apart.
    pub async fn remember_initial(&self, prints: HashMap<String, String>) {
        let mut mgr = self.inbounds.lock().await;
        // The parsed profile names every inbound by its internal key (untagged
        // ones included); `prints` from the raw tree is the fallback.
        let views = self.state.configured_inbounds.read().unwrap().clone();
        let prints = if views.is_empty() {
            prints
        } else {
            inbound_fingerprints(&views)
        };
        for (tag, print) in prints {
            if mgr.running.contains_key(&tag) {
                mgr.fingerprints.insert(tag, print);
            }
        }
    }

    /// Gracefully stops all inbound accept loops (used on process shutdown).
    /// Already-accepted TCP connections keep draining; QUIC endpoints are
    /// returned so the caller can hold them until the drain finishes instead of
    /// closing HTTP/3 and Hysteria sessions immediately.
    pub async fn stop_all(&self) -> Vec<quinn::Endpoint> {
        let mut mgr = self.inbounds.lock().await;
        mgr.shutting_down = true;
        mgr.subsystems.stop_all().await;
        let drained: Vec<RunningInbound> = mgr.running.drain().map(|(_, v)| v).collect();
        let drained_masque: Vec<RunningMasque> = mgr.masque.drain().map(|(_, v)| v).collect();
        drop(mgr);
        let mut endpoints = stop_many_accepting(drained).await;
        for m in &drained_masque {
            m.signal();
        }
        let masque_endpoints = futures_util::future::join_all(
            drained_masque
                .into_iter()
                .map(RunningMasque::stop_accepting),
        )
        .await;
        endpoints.extend(masque_endpoints);
        endpoints
    }

    /// Starts an inbound received through `HandlerService.AddInbound`.
    ///
    /// The caller holds `state.mutations`, so this must not take it again.
    /// `value` is the full inbound JSON stored in `state.dynamic_inbounds` and
    /// replayed on every config reload.
    pub async fn add_dynamic_inbound(&self, value: serde_json::Value) -> Result<()> {
        let mut value = value;
        // The reload path lower-cases protocols and drops nulls before it
        // fingerprints a handler. Do the same here, otherwise the first reload
        // sees a different fingerprint and recreates an unchanged API inbound.
        config::normalize_inbound(&mut value);
        let tag = value["tag"].as_str().unwrap_or_default().to_owned();
        let mut fingerprint = value.clone();
        if let Some(object) = fingerprint.as_object_mut() {
            object.insert(
                "tag".to_owned(),
                serde_json::Value::String(crate::state::display_tag(&tag).to_owned()),
            );
        }
        let raw_fingerprint = fingerprint.to_string();
        let settings_print = settings_fingerprint(&fingerprint);
        let parsed = config::parse_inbound(value, &[])?;
        let mut mgr = self.inbounds.lock().await;
        mgr.ensure_active()?;
        anyhow::ensure!(!mgr.running.contains_key(&tag), "inbound already exists");
        anyhow::ensure!(
            !self
                .state
                .dynamic_inbounds
                .read()
                .unwrap()
                .contains_key(&tag),
            "inbound already exists"
        );
        let is_local = matches!(
            &parsed,
            ParsedInbound::Local(_) | ParsedInbound::Dokodemo(_) | ParsedInbound::Tun(_)
        );
        let print = match &parsed {
            ParsedInbound::Shadowsocks(_) | ParsedInbound::Hysteria(_) => Some(settings_print),
            ParsedInbound::Wireguard(_) | ParsedInbound::Dokodemo(_) => Some(raw_fingerprint),
            _ => None,
        };
        let kind = RunningKind::new(parsed);
        let sockets = kind.prepare()?;
        if is_local && let Backend::Native(router) = self.backend.as_ref() {
            router.insert_local(tag.clone());
        }
        self.start_bound(&mut mgr, tag.clone(), kind, sockets);
        if let Some(print) = print {
            mgr.fingerprints.insert(tag, print);
        }
        Ok(())
    }

    /// Stops one inbound started by the API or by the current configuration.
    /// Returns `false` when no such listener was running. The caller cancels
    /// the users and updates `state.dynamic_inbounds`/`removed_inbounds`.
    pub async fn stop_inbound(&self, tag: &str) -> bool {
        let mut mgr = self.inbounds.lock().await;
        if let Some(running) = mgr.running.remove(tag) {
            mgr.fingerprints.remove(tag);
            if let Backend::Native(router) = self.backend.as_ref() {
                router.remove_local(tag);
            }
            self.remove_state_tag(tag);
            running.stop().await;
            return true;
        }
        if let Some(masque) = mgr.masque.remove(tag) {
            masque.stop().await;
            return true;
        }
        false
    }

    /// Monitors inbound listener tasks. When a single inbound exits on its own,
    /// the failure is logged and the failed inbound is isolated so other healthy
    /// inbounds continue serving. Only resolves with an error if all inbounds
    /// have exited.
    pub async fn wait_inbound_failure(&self) -> anyhow::Error {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut mgr = self.inbounds.lock().await;
            let mut last_error = None;
            let mut dead_tags = Vec::new();
            for (tag, running) in &mut mgr.running {
                while let Some(index) = running.tasks.iter().position(|task| task.is_finished()) {
                    let context = format!(
                        "inbound '{}' unexpectedly exited",
                        crate::state::display_tag(tag)
                    );
                    let err = match running.tasks.swap_remove(index).await {
                        Ok(Ok(())) => anyhow::anyhow!(context),
                        Ok(Err(error)) => error.context(context),
                        Err(error) => anyhow::Error::new(error).context(context),
                    };
                    crate::log::error("inbound", &format!("{err:#}"));
                    last_error = Some(err);
                }
                if running.tasks.is_empty() {
                    dead_tags.push(tag.clone());
                }
            }
            for tag in dead_tags {
                mgr.running.remove(&tag);
            }
            let mut dead_masque = Vec::new();
            for (tag, running) in &mut mgr.masque {
                if running.task.as_ref().is_some_and(|t| t.is_finished()) {
                    let context = format!(
                        "masque inbound '{}' unexpectedly exited",
                        crate::state::display_tag(tag)
                    );
                    if let Some(task) = running.task.take() {
                        let err = match task.await {
                            Ok(Ok(())) => anyhow::anyhow!(context),
                            Ok(Err(error)) => error.context(context),
                            Err(error) => anyhow::Error::new(error).context(context),
                        };
                        crate::log::error("inbound", &format!("{err:#}"));
                        last_error = Some(err);
                    }
                    dead_masque.push(tag.clone());
                }
            }
            for tag in dead_masque {
                mgr.masque.remove(&tag);
            }
            if let Some(err) = last_error
                && mgr.running.is_empty()
                && mgr.masque.is_empty()
            {
                return err;
            }
        }
    }

    /// Reloads from the active config file paths on disk.
    pub async fn reload_from_disk(self: &Arc<Self>) -> Result<ReloadSummary> {
        let paths = self.paths.read().unwrap().clone();
        if paths.is_empty() {
            let cert_reloader = self.cert_reloader.clone();
            let certs = tokio::task::spawn_blocking(move || -> Result<u32> {
                let certs = cert_reloader.reload_all() as u32;
                #[cfg(test)]
                let _log = crate::log::test_log_guard();
                crate::log::restart()?;
                Ok(certs)
            })
            .await
            .context("reload_from_disk task failed")??;
            return Ok(ReloadSummary {
                certs_reloaded: certs,
                ..Default::default()
            });
        }
        self.reload_from_paths(&paths).await
    }

    /// Reloads from explicit config file paths.
    pub async fn reload_from_paths(self: &Arc<Self>, paths: &[String]) -> Result<ReloadSummary> {
        // Snapshot BEFORE reading: a write that lands after the read must still look changed.
        let paths_for_stat = paths.to_vec();
        let snapshot = tokio::task::spawn_blocking(move || snapshot_watch_mtimes(&paths_for_stat))
            .await
            .context("snapshot watch mtimes task failed")?;
        let value = config::read_and_merge(paths).await?;
        self.run_reload(value, Some((paths.to_vec(), snapshot)))
            .await
    }

    /// Reloads from an inline JSON configuration string.
    pub async fn reload_from_json(self: &Arc<Self>, json: &str) -> Result<ReloadSummary> {
        let value: serde_json::Value =
            serde_json::from_str(json).context("decode reload config JSON")?;
        self.reload_value(value).await
    }

    /// Two-phase atomic hot-reload of a parsed JSON configuration value.
    ///
    /// Phase 1 parses and validates every section (`log`, `policy`, `routing`,
    /// `dns`/`fakedns`, `outbounds`/`balancers`/`observatory`, `inbounds`) and
    /// pre-binds new non-conflicting listeners before mutating any live state.
    /// A failed deferred bind restores the old handlers before returning. If the OS
    /// refuses to rebind an old socket too, report the restoration failure explicitly.
    pub async fn reload_value(self: &Arc<Self>, value: serde_json::Value) -> Result<ReloadSummary> {
        self.run_reload(value, None).await
    }

    // A disconnected RPC may cancel preparation, never a stop/bind/rollback sequence.
    async fn run_reload(
        self: &Arc<Self>,
        value: serde_json::Value,
        source: Option<ReloadSource>,
    ) -> Result<ReloadSummary> {
        let this = self.clone();
        let (mut reply, result) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // Same lock order as API mutations. Drop cancelled queued requests.
            let (_mutations, mut mgr) = tokio::select! {
                _ = reply.closed() => return,
                guards = async {
                    let mutations = this.state.mutations.lock().await;
                    (mutations, this.inbounds.lock().await)
                } => guards,
            };
            let outcome = this.apply_profile(&mut mgr, value, &reply).await;
            if outcome.is_ok()
                && let Some((paths, snapshot)) = source
            {
                *this.paths.write().unwrap() = paths;
                *this.last_mtimes.lock().unwrap() = snapshot;
            }
            let _ = reply.send(outcome);
        });
        result.await.context("reload task stopped")?
    }

    async fn apply_profile(
        &self,
        mgr: &mut InboundManager,
        mut value: serde_json::Value,
        reply: &tokio::sync::oneshot::Sender<Result<ReloadSummary>>,
    ) -> Result<ReloadSummary> {
        mgr.ensure_active()?;
        // Inbounds added through the gRPC API are not in the file, but they
        // keep listening across a reload: replay their JSON as part of the
        // desired profile. A tag defined in both places is a clear error rather
        // than one of the two silently winning.
        let dynamic: Vec<serde_json::Value> = self
            .state
            .dynamic_inbounds
            .read()
            .unwrap()
            .values()
            .map(|inbound| inbound.config.clone())
            .collect();
        // Dynamic inbounds keep the private map key they were added under; the
        // reload parser must allow exactly those tags, as a profile may not use
        // the reserved prefix itself.
        let dynamic_tags: HashSet<String> = self
            .state
            .dynamic_inbounds
            .read()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        if !dynamic.is_empty() {
            let root = value
                .as_object_mut()
                .context("reload config is not a JSON object")?;
            let inbounds = root
                .entry("inbounds")
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));
            if inbounds.is_null() {
                *inbounds = serde_json::Value::Array(Vec::new());
            }
            inbounds
                .as_array_mut()
                .context("inbounds is not a JSON array")?
                .extend(dynamic);
        }

        // ── Phase 1: Validate & prepare everything without mutating live state ──
        let backend = self.backend.clone();
        let allowed_internal = dynamic_tags.clone();
        let state = self.state.clone();
        let (parsed, prepared_log, prepared_router, new_prints) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let mut parsed: ReloadConfig =
                    config::parse_reload_parts_allowing(value, &allowed_internal)?;
                for masque_inbound in &parsed.masque {
                    masque_inbound.listen_addr()?;
                }
                let new_prints = inbound_fingerprints(&parsed.inbound_views);
                let prepared_log = parsed.log.as_ref().map(crate::log::prepare).transpose()?;

                let local_tags: HashSet<String> = parsed
                    .local
                    .iter()
                    .map(|i| i.tag.clone())
                    .chain(parsed.dokodemo.iter().map(|i| i.tag.clone()))
                    .chain(parsed.tun.iter().map(|i| i.tag.clone()))
                    .chain(parsed.reverse_bridges.iter().map(|b| b.tag.clone()))
                    .collect();

                let routing_cfg = std::mem::take(&mut parsed.routing);
                let outbounds_cfg = std::mem::take(&mut parsed.outbounds);
                let dns_cfg = parsed.dns.take();
                let fakedns_cfg = parsed.fakedns.take();
                let observatory_cfg = parsed.observatory.take();
                let burst_observatory_cfg = parsed.burst_observatory.take();
                // The user merge below keeps API accounts not shadowed by a new
                // static account. Prepare the same set of portals before routing
                // validation so their rules remain valid across reload.
                for inbound in &parsed.inbounds {
                    if let Some(users) = state.inbounds.read().unwrap().get(&inbound.tag) {
                        let next = inbound.users.read().unwrap();
                        for (id, user) in users.read().unwrap().iter() {
                            if user.is_dynamic()
                                && !next.contains_key(id)
                                && let Some(tag) = &user.reverse_tag
                            {
                                config::register_vless_portal(tag, &mut parsed.reverse_portals)?;
                            }
                        }
                    }
                }
                let reverse_portals_cfg = std::mem::take(&mut parsed.reverse_portals);

                let prepared_router = match backend.as_ref() {
                    Backend::Native(router) => Some(router.prepare_reload(
                        routing_cfg,
                        outbounds_cfg,
                        dns_cfg,
                        fakedns_cfg,
                        observatory_cfg,
                        burst_observatory_cfg,
                        reverse_portals_cfg,
                        local_tags,
                    )?),
                    Backend::Go(_) => None,
                };
                Ok((parsed, prepared_log, prepared_router, new_prints))
            })
            .await
            .context("reload preparation task failed")??;
        anyhow::ensure!(!reply.is_closed(), "reload cancelled");
        // Determine which tags are kept/live-updated vs removed/recreated vs added.
        let mut desired_tags = HashSet::new();
        for tag in parsed
            .inbounds
            .iter()
            .map(|i| i.tag.as_str())
            .chain(parsed.local.iter().map(|i| i.tag.as_str()))
            .chain(parsed.dokodemo.iter().map(|i| i.tag.as_str()))
            .chain(parsed.shadowsocks.iter().map(|i| i.tag.as_str()))
            .chain(parsed.hysteria.iter().map(|i| i.tag.as_str()))
            .chain(parsed.wireguard.iter().map(|i| i.tag.as_str()))
            .chain(parsed.tun.iter().map(|i| i.tag.as_str()))
            .chain(parsed.masque.iter().map(|i| i.config.tag.as_str()))
            .chain(parsed.reverse_bridges.iter().map(|b| b.tag.as_str()))
        {
            desired_tags.insert(tag.to_owned());
        }

        // Collect addresses currently bound by listeners that will be stopped during commit,
        // so we know which new listeners can be pre-bound right now vs after drain.
        let unchanged_udp: HashSet<String> = new_prints
            .iter()
            .filter(|(tag, print)| mgr.fingerprints.get(*tag) == Some(*print))
            .map(|(tag, _)| tag.clone())
            .collect();
        let tags_to_stop: HashSet<String> = mgr
            .running
            .iter()
            .filter(|(tag, running)| {
                !desired_tags.contains(*tag)
                    || will_recreate_running(tag, running, &parsed, &unchanged_udp)
            })
            .map(|(tag, _)| tag.clone())
            .collect();
        let mut releasing = HashMap::new();
        for tag in &tags_to_stop {
            for address in mgr.running[tag].kind.addresses() {
                releasing.insert(address, tag.clone());
            }
        }

        let mut live = Vec::new();
        let mut replacements = HashMap::new();
        let mut claimed = HashSet::new();
        let mut deferred = Vec::new();
        let mut conflicts = HashSet::new();
        let inbounds = parsed
            .inbounds
            .into_iter()
            .map(ParsedInbound::Vless)
            .chain(parsed.local.into_iter().map(ParsedInbound::Local))
            .chain(parsed.dokodemo.into_iter().map(ParsedInbound::Dokodemo))
            .chain(
                parsed
                    .shadowsocks
                    .into_iter()
                    .map(ParsedInbound::Shadowsocks),
            )
            .chain(parsed.hysteria.into_iter().map(ParsedInbound::Hysteria))
            .chain(parsed.wireguard.into_iter().map(ParsedInbound::Wireguard))
            .chain(parsed.tun.into_iter().map(ParsedInbound::Tun));

        for inbound in inbounds {
            let tag = inbound.tag().to_owned();
            if mgr.running.contains_key(&tag) && !tags_to_stop.contains(&tag) {
                live.push(inbound);
                continue;
            }
            let kind = RunningKind::new(inbound);
            let mut sockets = Sockets::default();
            for address in kind.addresses() {
                anyhow::ensure!(
                    claimed.insert(address.clone()),
                    "duplicate listener address {address:?}"
                );
                if let Some(owner) = releasing.get(&address) {
                    conflicts.insert(owner.clone());
                    deferred.push((tag.clone(), address));
                } else {
                    kind.bind(&mut sockets, address).with_context(|| {
                        let name = match &kind {
                            RunningKind::Hysteria { .. } => "Hysteria ",
                            RunningKind::Shadowsocks { .. } => "Shadowsocks ",
                            _ => "",
                        };
                        format!(
                            "prepare {name}inbound '{}'",
                            crate::state::display_tag(&tag)
                        )
                    })?;
                }
            }
            kind.prepare_tun(&mut sockets)?;
            replacements.insert(tag, (kind, sockets));
        }

        // A retained address cannot be bound twice. Stop only its owner, and
        // keep the old handlers intact until every deferred bind succeeds.
        anyhow::ensure!(!reply.is_closed(), "reload cancelled");
        let mut stopped = stop_many(mgr, conflicts).await;
        for (tag, address) in deferred {
            let (kind, sockets) = replacements.get_mut(&tag).expect("deferred listener");
            if let Err(error) = kind.rebind(sockets, address).await {
                drop(replacements);
                self.restore_listeners(mgr, stopped)
                    .await
                    .with_context(|| format!("replacement failed: {error:#}; rollback failed"))?;
                return Err(error).with_context(|| {
                    format!("replace inbound '{}'", crate::state::display_tag(&tag))
                });
            }
        }

        stopped.extend(stop_many(mgr, tags_to_stop).await);
        let mut summary = ReloadSummary::default();
        for (tag, old) in stopped {
            if !desired_tags.contains(&tag) {
                summary.inbounds_removed += 1;
            } else if let Some((new, _)) = replacements.get(&tag)
                && !self.state.removed_inbounds.read().unwrap().contains(&tag)
            {
                carry_users(&old, new, &self.state.stats);
            }
            self.remove_state_tag(&tag);
        }

        // ── Phase 2: Atomic Commit ──
        {
            // A reload applies/clears the process-global logger; in tests a
            // guard keeps that from interleaving with a logger test. The block
            // has no await, so the reload future stays `Send`.
            #[cfg(test)]
            let _log = crate::log::test_log_guard();
            if let Some(plog) = prepared_log {
                crate::log::apply(plog);
            } else {
                crate::log::clear();
            }
        }

        parsed.policy.apply(&self.state.stats);
        self.state.stats.load_sampler.reconfigure(&parsed.hints);

        if let (Backend::Native(router), Some(prouter)) = (self.backend.as_ref(), prepared_router) {
            router.set_hints_enabled(parsed.client_hints);
            router.apply_reload(prouter);
        }
        self.sync_observatory(mgr).await;
        self.sync_srs_updater(mgr).await;
        if let Err(err) = self.sync_metrics(mgr, parsed.metrics_listen).await {
            crate::log::warn(
                "metrics",
                &format!("reload metrics listener failed: {err:#}"),
            );
        }

        // Only infallible publication and task spawning remain.
        let mut newly_constructed_tls = HashSet::new();
        for inbound in live {
            let tag = inbound.tag().to_owned();
            let running = mgr.running.get_mut(&tag).expect("retained listener");
            match (&mut running.kind, inbound) {
                (
                    RunningKind::Vless {
                        live,
                        users: existing_users,
                        config_users,
                        ..
                    },
                    ParsedInbound::Vless(inbound),
                ) => {
                    let was_removed = self.state.removed_inbounds.read().unwrap().contains(&tag);
                    if was_removed {
                        // Removed through the API but present in the config: bring it back
                        // with exactly the configured users (the old ones were cancelled).
                        existing_users.write().unwrap().clear();
                        config_users.clear();
                        self.state.removed_users.write().unwrap().remove(&tag);
                    }
                    if !dynamic_tags.contains(&tag) {
                        let removed_users = self
                            .state
                            .removed_users
                            .read()
                            .unwrap()
                            .get(&tag)
                            .cloned()
                            .unwrap_or_default();
                        sync_vless_users(
                            existing_users,
                            &inbound.users,
                            &self.state.stats,
                            config_users,
                            &removed_users,
                        );
                        self.state.prune_removed_users(&tag, config_users);
                    }
                    let mut updated = inbound;
                    updated.users = existing_users.clone();
                    register_vless_tls(&self.cert_reloader, &updated);
                    if let Some(ptr) = vless_tls_ptr(&updated) {
                        newly_constructed_tls.insert(ptr);
                    }
                    if let (endpoints, Transport::Http3 { server, .. }) =
                        (running.endpoints.as_slice(), &updated.transport)
                    {
                        for endpoint in endpoints {
                            endpoint.set_server_config(Some(server.clone()));
                        }
                    }
                    let probed = reuse_post_handshake(&live.read().unwrap(), &mut updated);
                    let updated_arc = Arc::new(updated);
                    if !probed {
                        crate::start_probes(&updated_arc);
                    }
                    *live.write().unwrap() = updated_arc;
                    if was_removed {
                        self.state.removed_inbounds.write().unwrap().remove(&tag);
                    }
                }
                (RunningKind::Local { live, .. }, ParsedInbound::Local(inbound)) => {
                    *live.write().unwrap() = Arc::new(inbound);
                }
                (
                    RunningKind::Shadowsocks {
                        inbound: old,
                        config_users,
                    },
                    ParsedInbound::Shadowsocks(inbound),
                ) => {
                    if !dynamic_tags.contains(&tag) {
                        sync_shadowsocks_users(
                            &old.users,
                            &inbound.users,
                            &self.state.stats,
                            config_users,
                        );
                    }
                }
                (
                    RunningKind::Hysteria {
                        inbound: old,
                        config_users,
                    },
                    ParsedInbound::Hysteria(inbound),
                ) => {
                    if !dynamic_tags.contains(&tag) {
                        sync_hysteria_users(
                            &old.users,
                            &inbound.users,
                            &self.state.stats,
                            config_users,
                        );
                    }
                }
                (RunningKind::Dokodemo(_), ParsedInbound::Dokodemo(_)) => {}
                (RunningKind::WireGuard(_), ParsedInbound::Wireguard(_))
                | (RunningKind::Tun(_), ParsedInbound::Tun(_)) => continue,
                _ => unreachable!("retained inbound changed protocol"),
            }
            summary.inbounds_updated += 1;
        }
        for (tag, (kind, sockets)) in replacements {
            if let RunningKind::Vless {
                ref live,
                ref config_users,
                ..
            } = kind
            {
                self.state.prune_removed_users(&tag, config_users);
                if let Some(ptr) = vless_tls_ptr(&live.read().unwrap()) {
                    newly_constructed_tls.insert(ptr);
                }
            }
            self.start_bound(mgr, tag, kind, sockets);
            summary.inbounds_added += 1;
        }

        // Apply MASQUE inbounds (diff, stop removed/changed, bind and start new/updated).
        let mut desired_masque: HashMap<
            String,
            (crate::masque::MasqueInbound, SocketAddr, String),
        > = HashMap::new();
        for inbound in parsed.masque {
            let tag = inbound.config.tag.clone();
            let addr = inbound.listen_addr()?;
            let fingerprint = serde_json::to_string(&inbound.config).unwrap_or_default();
            desired_masque.insert(tag, (inbound, addr, fingerprint));
        }
        let masque_to_stop: Vec<String> = mgr
            .masque
            .iter()
            .filter(|(tag, running)| {
                desired_masque
                    .get(*tag)
                    .is_none_or(|(_, addr, fp)| *addr != running.addr || *fp != running.fingerprint)
            })
            .map(|(tag, _)| tag.clone())
            .collect();
        let mut replaced_masque_tags = HashSet::new();
        for tag in masque_to_stop {
            if let Some(old) = mgr.masque.remove(&tag) {
                old.stop().await;
                if desired_masque.contains_key(&tag) {
                    replaced_masque_tags.insert(tag);
                } else {
                    summary.inbounds_removed += 1;
                }
            }
        }
        for (tag, (inbound, addr, fingerprint)) in desired_masque {
            if mgr.masque.contains_key(&tag) {
                continue;
            }
            let endpoint = inbound.bind_endpoint().with_context(|| {
                format!(
                    "prepare MASQUE inbound '{}'",
                    crate::state::display_tag(&tag)
                )
            })?;
            let was_replaced = replaced_masque_tags.contains(&tag);
            self.start_masque_bound(mgr, tag, addr, fingerprint, inbound, endpoint);
            if was_replaced {
                summary.inbounds_updated += 1;
            } else {
                summary.inbounds_added += 1;
            }
        }

        // Apply reverse bridges.
        for bridge in parsed.reverse_bridges {
            let tag = bridge.tag.clone();
            if !mgr.running.contains_key(&tag) {
                self.start_reverse_bridge(mgr, bridge);
                summary.inbounds_added += 1;
            }
        }

        mgr.fingerprints = new_prints;
        // Dynamic inbounds keep their typed API view.
        *self.state.configured_inbounds.write().unwrap() = parsed
            .inbound_views
            .into_iter()
            .filter(|(tag, _)| !dynamic_tags.contains(tag))
            .collect();

        let cert_reloader = self.cert_reloader.clone();
        summary.certs_reloaded = tokio::task::spawn_blocking(move || {
            cert_reloader.reload_all_except(&newly_constructed_tls) as u32
        })
        .await
        .context("cert reload task failed")?;
        // A tag removed through the API is only hidden until a reload; once it
        // is gone from the profile as well, clear the marker so it can be added
        // back through the API without a process restart.
        self.state
            .removed_inbounds
            .write()
            .unwrap()
            .retain(|tag| desired_tags.contains(tag));
        self.state
            .removed_users
            .write()
            .unwrap()
            .retain(|tag, _| desired_tags.contains(tag));
        Ok(summary)
    }

    fn remove_state_tag(&self, tag: &str) {
        self.state.inbounds.write().unwrap().remove(tag);
        self.state.shadowsocks.write().unwrap().remove(tag);
        self.state.ss2022.write().unwrap().remove(tag);
        self.state.hysteria.write().unwrap().remove(tag);
    }

    fn start_masque_bound(
        &self,
        mgr: &mut InboundManager,
        tag: String,
        addr: SocketAddr,
        fingerprint: String,
        inbound: crate::masque::MasqueInbound,
        endpoint: quinn::Endpoint,
    ) {
        self.state.removed_inbounds.write().unwrap().remove(&tag);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = self.state.stats.clone();
        let endpoint_for_serve = endpoint.clone();
        let task = tokio::spawn(async move {
            inbound
                .serve_bound(endpoint_for_serve, traffic, shutdown_rx)
                .await
        });
        mgr.masque.insert(
            tag,
            RunningMasque {
                addr,
                fingerprint,
                endpoint,
                shutdown_tx,
                task: Some(task),
            },
        );
    }

    fn start_reverse_bridge(&self, mgr: &mut InboundManager, bridge: crate::reverse::Bridge) {
        let tag = bridge.tag.clone();
        self.state.removed_inbounds.write().unwrap().remove(&tag);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle =
            tokio::spawn(bridge.run(self.backend.clone(), self.state.stats.clone(), shutdown_rx));
        mgr.running.insert(
            tag,
            RunningInbound {
                kind: RunningKind::ReverseBridge,
                endpoints: Vec::new(),
                shutdown_tx,
                tasks: vec![handle],
            },
        );
    }

    /// Checks whether any watched config file (or geoip.dat/geosite.dat) mtime changed.
    /// If so, triggers [`Self::reload_from_disk`].
    pub async fn check_config_mtime_and_reload(self: &Arc<Self>) -> Option<Result<ReloadSummary>> {
        let paths = self.paths.read().unwrap().clone();
        if paths.is_empty() {
            return None;
        }
        let paths_for_stat = paths.clone();
        let current =
            match tokio::task::spawn_blocking(move || snapshot_watch_mtimes(&paths_for_stat)).await
            {
                Ok(mtimes) => mtimes,
                Err(_) => return None,
            };
        let changed = {
            let prev = self.last_mtimes.lock().unwrap();
            *prev != current
        };
        if !changed {
            return None;
        }
        let res = self.reload_from_paths(&paths).await;
        if res.is_err() {
            // Update snapshot so we don't spam reload on a broken file every tick
            // until the user saves a newer version.
            *self.last_mtimes.lock().unwrap() = current;
        }
        Some(res)
    }

    /// Spawns a unified background watcher handling:
    /// - Unix `SIGHUP`: full atomic config hot-reload (or cert + log reopen if no disk paths)
    /// - Periodic TLS certificate `mtime` polling (`cert_interval`)
    /// - Optional config + geodata `mtime` polling (`config_watch_interval`)
    pub fn spawn_watcher(
        self: &Arc<Self>,
        cert_interval: Duration,
        config_watch_interval: Option<Duration>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let reloader = self.clone();
        // Install the handler before the task is first polled: a SIGHUP in that
        // window would otherwise take its default action and kill the process.
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        tokio::spawn(async move {
            let mut cert_ticker = tokio::time::interval(cert_interval);
            cert_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            cert_ticker.tick().await;

            let mut config_ticker = config_watch_interval.map(|dur| {
                let mut t = tokio::time::interval(dur);
                t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                t
            });
            if let Some(t) = config_ticker.as_mut() {
                t.tick().await;
            }

            loop {
                #[cfg(unix)]
                {
                    tokio::select! {
                        changed = shutdown.changed() => {
                            if crate::shutdown_requested(changed.is_err(), *shutdown.borrow()) {
                                break;
                            }
                        }
                        _ = cert_ticker.tick() => {
                            let cert_reloader = reloader.cert_reloader.clone();
                            let n = tokio::task::spawn_blocking(move || cert_reloader.check_mtime_all())
                                .await
                                .unwrap_or(0);
                            report_cert_reload(n);
                        }
                        _ = async {
                            match config_ticker.as_mut() {
                                Some(t) => { t.tick().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            if let Some(res) = reloader.check_config_mtime_and_reload().await {
                                report_reload("file change", &res);
                            }
                        }
                        _ = async {
                            match sighup.as_mut() {
                                Some(sig) => { sig.recv().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            let res = reloader.reload_from_disk().await;
                            report_reload("SIGHUP", &res);
                            if res.is_err() {
                                // Still refresh file-backed certs and reopen logs on SIGHUP.
                                let cert_reloader = reloader.cert_reloader.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = cert_reloader.reload_all();
                                    #[cfg(test)]
                                    let _log = crate::log::test_log_guard();
                                    let _ = crate::log::restart();
                                })
                                .await;
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        changed = shutdown.changed() => {
                            if crate::shutdown_requested(changed.is_err(), *shutdown.borrow()) {
                                break;
                            }
                        }
                        _ = cert_ticker.tick() => {
                            let cert_reloader = reloader.cert_reloader.clone();
                            let n = tokio::task::spawn_blocking(move || cert_reloader.check_mtime_all())
                                .await
                                .unwrap_or(0);
                            report_cert_reload(n);
                        }
                        _ = async {
                            match config_ticker.as_mut() {
                                Some(t) => { t.tick().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            if let Some(res) = reloader.check_config_mtime_and_reload().await {
                                report_reload("file change", &res);
                            }
                        }
                    }
                }
            }
        })
    }
}

/// Logs the outcome of a configuration reload the way Xray reports one.
fn report_reload(trigger: &str, result: &Result<ReloadSummary>) {
    match result {
        Ok(s) => crate::log::info(
            "app/reload",
            &format!(
                "configuration reloaded ({trigger}): {} inbound(s) added, {} updated, {} removed, {} certificate(s) reloaded",
                s.inbounds_added, s.inbounds_updated, s.inbounds_removed, s.certs_reloaded
            ),
        ),
        Err(err) => crate::log::error(
            "app/reload",
            &format!(
                "configuration reload failed ({trigger}); new routing/policy may already be active: {err:#}"
            ),
        ),
    }
}

fn report_cert_reload(refreshed: usize) {
    if refreshed > 0 {
        crate::log::info(
            "transport/internet/tls",
            &format!("certificate changed on disk, refreshed {refreshed} inbound(s)"),
        );
    }
}

fn register_vless_tls(cert_reloader: &CertReloader, inbound: &Inbound) {
    match &inbound.transport {
        Transport::Tls { tls, .. }
        | Transport::WebSocketTls { tls, .. }
        | Transport::HttpUpgradeTls { tls, .. } => {
            cert_reloader.register(tls);
        }
        _ => {}
    }
}

fn vless_tls_ptr(inbound: &Inbound) -> Option<usize> {
    match &inbound.transport {
        Transport::Tls { tls, .. }
        | Transport::WebSocketTls { tls, .. }
        | Transport::HttpUpgradeTls { tls, .. } => Some(Arc::as_ptr(tls) as usize),
        _ => None,
    }
}

fn will_recreate_running(
    tag: &str,
    running: &RunningInbound,
    parsed: &ReloadConfig,
    unchanged_udp: &HashSet<String>,
) -> bool {
    match &running.kind {
        RunningKind::Vless { key, .. } => !parsed
            .inbounds
            .iter()
            .any(|i| i.tag == tag && VlessBindKey::from_inbound(i) == *key),
        RunningKind::Local { key, .. } => !parsed
            .local
            .iter()
            .any(|i| i.tag == tag && LocalBindKey::from_inbound(i) == *key),
        RunningKind::Shadowsocks { inbound, .. } => {
            !parsed
                .shadowsocks
                .iter()
                .any(|i| i.tag == tag && i.bind_key() == inbound.bind_key())
                || !unchanged_udp.contains(tag)
        }
        RunningKind::Hysteria { inbound, .. } => {
            !parsed
                .hysteria
                .iter()
                .any(|i| i.tag == tag && i.addresses == inbound.addresses)
                || !unchanged_udp.contains(tag)
        }
        RunningKind::Tun(inbound) => !parsed
            .tun
            .iter()
            .any(|i| i.tag == tag && i.bind_key() == inbound.bind_key()),
        RunningKind::Dokodemo(_) | RunningKind::WireGuard(_) => !unchanged_udp.contains(tag),
        RunningKind::ReverseBridge => true,
    }
}

/// Never cancel sessions or change the old account tables during preparation.
fn carry_users(old: &RunningKind, new: &RunningKind, stats: &crate::state::Traffic) {
    match (old, new) {
        (
            RunningKind::Vless {
                users,
                config_users,
                ..
            },
            RunningKind::Vless { users: next, .. },
        ) => {
            let mut next = next.write().unwrap();
            for (id, user) in users.read().unwrap().iter() {
                if (user.is_dynamic() || !config_users.contains(id)) && !next.contains_key(id) {
                    next.insert(*id, user.clone());
                }
            }
        }
        (
            RunningKind::Hysteria {
                inbound,
                config_users,
            },
            RunningKind::Hysteria { inbound: next, .. },
        ) => {
            let mut next = next.users.write().unwrap();
            for (id, client) in inbound.users.read().unwrap().iter() {
                if !config_users.contains(id) && !next.contains_key(id) {
                    next.insert(id.clone(), client.clone());
                }
            }
        }
        (
            RunningKind::Shadowsocks {
                inbound,
                config_users,
            },
            new,
        ) => {
            let compatible = match new {
                RunningKind::Shadowsocks { inbound: next, .. } => {
                    let before = inbound.bind_key();
                    let after = next.bind_key();
                    (inbound.method == next.method
                        && before.method == after.method
                        && before.many == after.many
                        && before.relay == after.relay)
                        .then_some(next)
                }
                _ => None,
            };
            let accepts_dynamic = compatible.is_some_and(|next| {
                next.modern
                    .as_ref()
                    .is_none_or(|modern| modern.info().supports_user_management())
            });
            let mut next_users = compatible.map(|next| next.users.write().unwrap());
            let users = inbound.users.read().unwrap();
            if compatible.is_none() && !users.is_empty() {
                crate::log::warn(
                    "app/reload",
                    &format!(
                        "Shadowsocks inbound '{}': API users were not carried across a method or user-mode change",
                        crate::state::display_tag(&inbound.tag)
                    ),
                );
            }
            for (id, client) in users.iter() {
                if let Some(next) = &mut next_users
                    && match next.get(id) {
                        Some(replacement) => same_shadowsocks_credentials(client, replacement),
                        None => accepts_dynamic && !config_users.contains(id),
                    }
                {
                    // Retain the old signal and meter only for unchanged credentials.
                    next.insert(*id, client.clone());
                } else {
                    client.user.cancel();
                    forget_shadowsocks_limits(stats, client);
                }
            }
        }
        _ => {}
    }
}

/// Brings `existing` to the configured users. Users that were not configured at the
/// previous start/reload (added through gRPC AddUser) are kept, as Xray keeps them.
/// Users that were explicitly removed through gRPC RemoveUser (`removed_users`) are
/// not resurrected on reload.
fn sync_vless_users(
    existing: &Users,
    next: &Users,
    stats: &crate::state::Traffic,
    config_users: &mut HashSet<uuid::Uuid>,
    removed_users: &HashSet<uuid::Uuid>,
) {
    let next_guard = next.read().unwrap();
    let mut old_guard = existing.write().unwrap();
    old_guard.retain(|key, user| {
        if next_guard.contains_key(key) || user.is_dynamic() || !config_users.contains(key) {
            true
        } else {
            user.cancel();
            let shaper_key = if user.email.is_empty() {
                user.id.to_string()
            } else {
                user.email.clone()
            };
            stats.shaper.remove_user(&shaper_key);
            false
        }
    });
    for (key, new_user) in next_guard.iter() {
        if removed_users.contains(key) {
            continue;
        }
        if let Some(old_user) = old_guard.get(key)
            && !old_user.is_dynamic()
            && old_user.id == new_user.id
            && old_user.email == new_user.email
            && old_user.vision == new_user.vision
            && old_user.reverse_tag == new_user.reverse_tag
        {
            if old_user.level != new_user.level || old_user.speed_limit != new_user.speed_limit {
                old_guard.update(key, |old_user| {
                    old_user.level = new_user.level;
                    old_user.speed_limit = new_user.speed_limit;
                });
                let shaper_key = if new_user.email.is_empty() {
                    new_user.id.to_string()
                } else {
                    new_user.email.clone()
                };
                stats
                    .shaper
                    .configure_user(&shaper_key, new_user.level, new_user.speed_limit);
            }
            continue;
        }
        if let Some(old_user) = old_guard.insert(*key, new_user.clone()) {
            // Same key, different email/flow: the old sessions must not outlive it.
            old_user.cancel();
            let old_key = if old_user.email.is_empty() {
                old_user.id.to_string()
            } else {
                old_user.email.clone()
            };
            stats.shaper.remove_user(&old_key);
        }
    }
    *config_users = next_guard.keys().copied().collect();
}

/// Drops the per-account shaper bucket and connection-limit counter of a
/// revoked Shadowsocks user. Its meter is keyed by email, or by the
/// Shadowsocks account id when the email is empty (not `User::id`, which is a
/// separate field). Traffic counters stay readable for billing, as in Xray.
fn forget_shadowsocks_limits(stats: &crate::state::Traffic, client: &crate::shadowsocks::Client) {
    if !client.user.email.is_empty() {
        stats.remove_user(&client.user.email);
    } else if !client.id().is_nil() {
        let key = client.id().to_string();
        stats.shaper.remove_user(&key);
        stats.user_limiter.remove_user(&key);
    }
}

/// Hysteria meters use the UUID in `auth` when an anonymous account has no
/// email; mirror that key when its bucket is removed.
fn forget_hysteria_limits(stats: &crate::state::Traffic, client: &crate::hysteria::Client) {
    if !client.user.email.is_empty() {
        stats.remove_user(&client.user.email);
    } else if let Ok(id) = uuid::Uuid::parse_str(&client.auth)
        && !id.is_nil()
    {
        let key = id.to_string();
        stats.shaper.remove_user(&key);
        stats.user_limiter.remove_user(&key);
    }
}

fn same_shadowsocks_credentials(
    old: &crate::shadowsocks::Client,
    new: &crate::shadowsocks::Client,
) -> bool {
    old.user.email == new.user.email
        && old.same_key(new)
        && old.relay_target() == new.relay_target()
}

fn sync_shadowsocks_users(
    existing: &crate::shadowsocks::Users,
    next: &crate::shadowsocks::Users,
    stats: &crate::state::Traffic,
    config_users: &mut HashSet<uuid::Uuid>,
) {
    let next_guard = next.read().unwrap();
    let mut old_guard = existing.write().unwrap();
    old_guard.retain(|key, client| {
        if next_guard.contains_key(key) || !config_users.contains(key) {
            true
        } else {
            client.user.cancel();
            forget_shadowsocks_limits(stats, client);
            false
        }
    });
    for (key, new_client) in next_guard.iter() {
        let unchanged = old_guard
            .get(key)
            .is_some_and(|old_client| same_shadowsocks_credentials(old_client, new_client));
        if !unchanged && let Some(old) = old_guard.insert(*key, new_client.clone()) {
            // The key changed: sessions on the old key must not outlive it.
            old.user.cancel();
            forget_shadowsocks_limits(stats, &old);
        }
    }
    *config_users = next_guard.keys().copied().collect();
}

fn sync_hysteria_users(
    existing: &crate::hysteria::Users,
    next: &crate::hysteria::Users,
    stats: &crate::state::Traffic,
    config_users: &mut HashSet<String>,
) {
    let next_guard = next.read().unwrap();
    let mut old_guard = existing.write().unwrap();
    old_guard.retain(|key, client| {
        if next_guard.contains_key(key) || !config_users.contains(key) {
            true
        } else {
            client.user.cancel();
            forget_hysteria_limits(stats, client);
            false
        }
    });
    for (key, new_client) in next_guard.iter() {
        let unchanged = old_guard.get(key).is_some_and(|old_client| {
            old_client.user.email == new_client.user.email && old_client.auth == new_client.auth
        });
        if !unchanged && let Some(old) = old_guard.insert(key.clone(), new_client.clone()) {
            // The password changed: sessions on the old one must not outlive it.
            old.user.cancel();
            forget_hysteria_limits(stats, &old);
        }
    }
    *config_users = next_guard.keys().cloned().collect();
}

/// Reuses the learned post-handshake record lengths of the running REALITY inbound
/// when the fallback target and server names are unchanged. Returns whether it did,
/// i.e. whether re-probing can be skipped.
fn reuse_post_handshake(old: &Arc<Inbound>, new: &mut Inbound) -> bool {
    let (
        Transport::Reality {
            verifier: old_verifier,
            fallback: old_fallback,
            fallback_proxy_version: old_version,
            post_handshake: old_post,
            ..
        },
        Transport::Reality {
            verifier,
            fallback,
            fallback_proxy_version,
            post_handshake,
            ..
        },
    ) = (&old.transport, &mut new.transport)
    else {
        return false;
    };
    let same_target = match (old_fallback, fallback) {
        (Some(a), Some(b)) => same_reality_target(a, b),
        (None, None) => true,
        _ => false,
    };
    if same_target
        && old_version == fallback_proxy_version
        && old_verifier.names() == verifier.names()
    {
        *post_handshake = old_post.clone();
        true
    } else {
        false
    }
}

fn same_reality_target(a: &config::RealityTarget, b: &config::RealityTarget) -> bool {
    use config::RealityTarget::{AbstractUnix, Address, Domain, Unix};
    match (a, b) {
        (Address(a), Address(b)) => a == b,
        (Domain(a), Domain(b)) => a == b,
        (Unix(a), Unix(b)) => a == b,
        (AbstractUnix(a), AbstractUnix(b)) => a == b,
        _ => false,
    }
}

/// Settings that are compiled into a listener and cannot be changed through
/// the shared user map. Users are removed from the fingerprint so adding or
/// removing one keeps the listener (and its UDP sessions) alive; every other
/// setting change recreates it.
fn settings_fingerprint(entry: &serde_json::Value) -> String {
    let mut copy = entry.clone();
    let protocol = copy["protocol"].as_str().unwrap_or_default().to_owned();
    if let Some(settings) = copy.get_mut("settings").and_then(|v| v.as_object_mut()) {
        match protocol.as_str() {
            "shadowsocks" => {
                let method = settings
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::ss2022::Method::parse);
                // Mirrors `shadowsocks::Inbound::parse`: `clients` replaces
                // `users`, and an empty client list means single-key mode only
                // for 2022 ChaCha. A single-key AES inbound has no list at all.
                let clients = settings
                    .get("clients")
                    .and_then(serde_json::Value::as_array)
                    .or_else(|| settings.get("users").and_then(serde_json::Value::as_array));
                let many = clients.is_some_and(|clients| {
                    !(clients.is_empty() && method.is_some_and(|method| method.is_chacha()))
                });
                let relay = method.is_some()
                    && many
                    && clients
                        .and_then(|clients| clients.first())
                        .and_then(|client| client.get("address"))
                        .and_then(serde_json::Value::as_str)
                        .is_some();
                for key in ["clients", "users"] {
                    if let Some(value) = settings.get_mut(key) {
                        *value = serde_json::Value::Array(Vec::new());
                    }
                }
                // The list itself is live-updated within a mode. The mode is
                // compiled into the listener and must force a recreate.
                copy["_xrust_many"] = serde_json::Value::Bool(many);
                copy["_xrust_relay"] = serde_json::Value::Bool(relay);
            }
            "hysteria" | "hysteria2" => {
                settings.remove("clients");
                settings.remove("users");
            }
            _ => {}
        }
    }
    copy.to_string()
}

/// Fingerprints of inbounds whose listener cannot be fully live-updated, by
/// internal tag. Built from the parsed profile so untagged and dynamic
/// inbounds get the same key the reload manager uses.
fn inbound_fingerprints(
    views: &HashMap<String, crate::state::InboundView>,
) -> HashMap<String, String> {
    let mut prints = HashMap::new();
    for (tag, view) in views {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&view.proxy_value) else {
            continue;
        };
        let protocol = value["protocol"].as_str().unwrap_or_default();
        if matches!(protocol, "dokodemo-door" | "tunnel" | "wireguard") {
            prints.insert(tag.clone(), value.to_string());
        } else if matches!(protocol, "shadowsocks" | "hysteria" | "hysteria2") {
            prints.insert(tag.clone(), settings_fingerprint(&value));
        }
    }
    prints
}

/// Fingerprints (raw JSON) of tagged dokodemo/tunnel and wireguard inbounds,
/// used when only the raw profile is available (dynamic AddInbound and the
/// legacy startup fallback).
pub(crate) fn udp_fingerprints(value: &serde_json::Value) -> HashMap<String, String> {
    let mut prints = HashMap::new();
    let mut tagged = |entries: &[serde_json::Value]| {
        for entry in entries {
            let protocol = entry["protocol"].as_str().unwrap_or_default();
            if matches!(
                protocol,
                "dokodemo-door" | "tunnel" | "wireguard" | "shadowsocks" | "hysteria" | "hysteria2"
            ) && let Some(tag) = entry["tag"].as_str()
                && !tag.is_empty()
            {
                let print = if matches!(protocol, "dokodemo-door" | "tunnel" | "wireguard") {
                    entry.to_string()
                } else {
                    settings_fingerprint(entry)
                };
                prints.insert(tag.to_owned(), print);
            }
        }
    };
    if let Some(entries) = value["inbounds"].as_array() {
        tagged(entries);
    }
    prints
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

fn snapshot_watch_mtimes(paths: &[String]) -> Vec<(PathBuf, Option<SystemTime>)> {
    let mut entries: Vec<(PathBuf, Option<SystemTime>)> = paths
        .iter()
        .filter(|p| *p != "stdin:" && *p != "-" && !p.starts_with('@'))
        .map(|p| {
            let pb = PathBuf::from(p);
            let mtime = file_mtime(&pb);
            (pb, mtime)
        })
        .collect();
    if let Ok(asset_dir) = std::env::var("XRAY_LOCATION_ASSET") {
        let dir = PathBuf::from(asset_dir);
        for name in ["geoip.dat", "geosite.dat"] {
            let pb = dir.join(name);
            if pb.exists() {
                let mtime = file_mtime(&pb);
                entries.push((pb, mtime));
            }
        }
    }
    entries
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// The logger is process-global and every reload replaces it, so the tests
    /// that reload must not run beside the one that reads its own log files.
    async fn spawn_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    /// Below the ephemeral range and never handed out twice, so a parallel test
    /// cannot take the port between this probe and the real bind.
    fn free_tcp_port() -> u16 {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(21_000);
        loop {
            let port = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
        let mut s = TcpStream::connect(proxy).await?;
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).await?;
        anyhow::ensure!(greeting == [0x05, 0x00], "socks5 auth rejected");
        let SocketAddr::V4(v4) = target else {
            anyhow::bail!("ipv4 target expected");
        };
        let mut req = Vec::with_capacity(10);
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());
        s.write_all(&req).await?;
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await?;
        anyhow::ensure!(reply[1] == 0x00, "socks5 connect failed: {}", reply[1]);
        Ok(s)
    }

    async fn assert_echo(stream: &mut TcpStream, msg: &[u8]) {
        stream.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg);
    }

    async fn shadowsocks_tcp_accepts(
        port: u16,
        keys: &crate::ss2022::Keys,
        payload: &[u8],
    ) -> bool {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (accepted, accepted_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = target.accept().await {
                let _ = accepted.send(());
                let mut byte = [0u8; 1];
                let _ = socket.read(&mut byte).await;
            }
        });
        let Ok((_salt, wire, _key)) =
            keys.request(&crate::routing::Target::socket(target_addr), payload)
        else {
            task.abort();
            return false;
        };
        let Ok(mut client) = TcpStream::connect(("127.0.0.1", port)).await else {
            task.abort();
            return false;
        };
        if client.write_all(&wire).await.is_err() {
            task.abort();
            return false;
        }
        let ok = tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .is_ok_and(|result| result.is_ok());
        drop(client);
        task.abort();
        ok
    }

    async fn shadowsocks_udp_echoes(
        port: u16,
        keys: &crate::ss2022::Keys,
        target: SocketAddr,
        session: u64,
        packet: u64,
        payload: &[u8],
    ) -> bool {
        let Ok(client) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
            return false;
        };
        let Ok(wire) = keys.seal_datagram(
            session,
            packet,
            &crate::routing::Target::socket(target),
            payload,
        ) else {
            return false;
        };
        if client.send_to(&wire, ("127.0.0.1", port)).await.is_err() {
            return false;
        }
        let mut buf = vec![0u8; 4096];
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await
        else {
            return false;
        };
        keys.open_datagram(session, &mut buf[..n])
            .await
            .is_ok_and(|reply| reply == payload)
    }

    async fn vless_raw_connect(
        proxy: SocketAddr,
        uuid: uuid::Uuid,
        target: SocketAddr,
    ) -> Result<TcpStream> {
        let mut s = TcpStream::connect(proxy).await?;
        let SocketAddr::V4(v4) = target else {
            anyhow::bail!("ipv4 target expected");
        };
        let mut req = Vec::new();
        req.push(0x00); // VLESS v0
        req.extend_from_slice(uuid.as_bytes());
        req.push(0x00); // addons len
        req.push(0x01); // TCP
        req.extend_from_slice(&v4.port().to_be_bytes());
        req.push(0x01); // IPv4
        req.extend_from_slice(&v4.ip().octets());
        s.write_all(&req).await?;
        Ok(s)
    }

    async fn start_reloader_from_json(
        json: &serde_json::Value,
    ) -> (Arc<ConfigReloader>, Arc<State>, Arc<Backend>) {
        let mut cfg = config::load_json(&json.to_string()).await.unwrap();
        let state = cfg.state.clone();
        let backend = cfg.backend.clone();
        let reloader = Arc::new(ConfigReloader::new(
            Vec::new(),
            state.clone(),
            backend.clone(),
            cfg.cert_reloader.clone(),
        ));
        reloader.start_initial(&mut cfg).await.unwrap();
        reloader.remember_initial(udp_fingerprints(json)).await;
        (reloader, state, backend)
    }

    fn make_self_signed_pem(cn: &str) -> (String, String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    }

    #[tokio::test]
    async fn hot_reload_routing_outbounds_balancers_observatory_and_tblocker_under_active_traffic()
    {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let cfg1 = serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": []
            }
        });

        let (reloader, _state, backend) = start_reloader_from_json(&cfg1).await;

        // Open active TCP connection BEFORE reload.
        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-routing-reload").await;

        let Backend::Native(router) = backend.as_ref() else {
            panic!("expected native router");
        };
        assert!(router.observer().is_none());

        // Reload routing + outbounds + balancers + observatory + tblocker rule.
        let cfg2 = serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "direct-alt", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "observatory": {
                "subjectSelector": ["direct"],
                "probeURL": "http://127.0.0.1:1/generate_204",
                "probeInterval": "60s"
            },
            "routing": {
                "domainStrategy": "AsIs",
                "balancers": [{
                    "tag": "bal-1",
                    "selector": ["direct"]
                }],
                "rules": [
                    {
                        "type": "field",
                        "domain": ["domain:blocked.example"],
                        "outboundTag": "block"
                    },
                    {
                        "type": "field",
                        "ip": ["203.0.113.0/24"],
                        "outboundTag": "block"
                    },
                    {
                        "type": "field",
                        "domain": ["full:tblock.example"],
                        "action": ["blockTraffic"]
                    },
                    {
                        "type": "field",
                        "domain": ["full:balanced.example"],
                        "balancerTag": "bal-1"
                    }
                ]
            }
        });
        reloader.reload_value(cfg2).await.unwrap();

        // Active connection MUST still be alive with 0 drops!
        assert_echo(&mut active, b"after-routing-reload").await;

        // Verify new routing rules, balancer, tblocker, and observatory are active.
        assert!(router.observer().is_some());
        let r_dom = router
            .test_route(
                crate::routing::RoutingEvent {
                    inbound_tag: "socks-in".into(),
                    target_domain: "sub.blocked.example".into(),
                    target_port: 443,
                    ..Default::default()
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(r_dom.outbound_tag, "block");

        let r_ip = router
            .test_route(
                crate::routing::RoutingEvent {
                    inbound_tag: "socks-in".into(),
                    target_ips: vec!["203.0.113.42".parse().unwrap()],
                    target_port: 443,
                    ..Default::default()
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(r_ip.outbound_tag, "block");

        let r_tb = router
            .test_route(
                crate::routing::RoutingEvent {
                    inbound_tag: "socks-in".into(),
                    target_domain: "tblock.example".into(),
                    target_port: 443,
                    ..Default::default()
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(r_tb.outbound_tag, "block");

        let r_bal = router
            .test_route(
                crate::routing::RoutingEvent {
                    inbound_tag: "socks-in".into(),
                    target_domain: "balanced.example".into(),
                    target_port: 443,
                    ..Default::default()
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(r_bal.outbound_group_tags, vec!["bal-1".to_owned()]);
        assert!(r_bal.outbound_tag == "direct" || r_bal.outbound_tag == "direct-alt");

        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_reload_log_and_logrotate_reopen_under_active_traffic() {
        let _log = crate::log::test_log_guard();
        let dir = std::env::temp_dir().join(format!("xrust-reload-log-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let access_a = dir.join("access.log");
        let access_a_rot = dir.join("access.log.1");
        let access_b = dir.join("inb.log");

        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let cfg1 = serde_json::json!({
            "log": {
                "access": access_a.to_str().unwrap(),
                "error": "none",
                "loglevel": "info",
                "maskAddress": "none"
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg1).await;

        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-log-reload").await;

        let ip: std::net::IpAddr = "203.0.113.55".parse().unwrap();
        crate::log::access(
            ip,
            1000,
            "tcp",
            "a.test:443",
            "global-in",
            "direct",
            "",
            false,
        );
        assert!(
            std::fs::read_to_string(&access_a)
                .unwrap()
                .contains("from 203.0.113.55:1000")
        );

        // Simulate logrotate renaming access.log -> access.log.1, then hot-reload with
        // maskAddress: "half" and a per-inbound log override.
        std::fs::rename(&access_a, &access_a_rot).unwrap();
        let cfg2 = serde_json::json!({
            "log": {
                "access": access_a.to_str().unwrap(),
                "error": "none",
                "loglevel": "debug",
                "maskAddress": "half",
                "inbounds": [{
                    "inboundTag": ["special-in"],
                    "access": access_b.to_str().unwrap(),
                    "maskAddress": "quarter"
                }]
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        reloader.reload_value(cfg2).await.unwrap();

        // Active connection stays alive!
        assert_echo(&mut active, b"after-log-reload").await;

        crate::log::access(
            ip,
            1001,
            "tcp",
            "b.test:443",
            "global-in",
            "direct",
            "",
            false,
        );
        crate::log::access(
            ip,
            1002,
            "tcp",
            "c.test:443",
            "special-in",
            "direct",
            "",
            false,
        );

        let new_a = std::fs::read_to_string(&access_a).unwrap();
        let new_b = std::fs::read_to_string(&access_b).unwrap();
        assert!(new_a.contains("from 203.0.*.*:1001"), "new_a={new_a}");
        assert!(!new_a.contains("203.0.113.55"));
        assert!(new_b.contains("from 203.*.*.*:1002"), "new_b={new_b}");

        crate::log::clear();
        reloader.stop_all().await;
        echo_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hot_reload_policy_timeouts_levels_and_max_conns_under_active_traffic() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let cfg1 = serde_json::json!({
            "policy": {
                "maxConnectionsPerUser": 5,
                "levels": {
                    "0": {
                        "handshake": 30,
                        "connIdle": 120,
                        "uplinkOnly": 10,
                        "downlinkOnly": 15
                    },
                    "1": {
                        "handshake": 20,
                        "connIdle": 60,
                        "maxConnectionsPerUser": 2
                    }
                }
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, state, _backend) = start_reloader_from_json(&cfg1).await;

        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-policy-reload").await;

        assert_eq!(
            state.stats.policy.handshake_timeout(),
            Duration::from_secs(30)
        );
        assert_eq!(
            state.stats.policy.conn_idle_timeout(),
            Duration::from_secs(120)
        );
        assert_eq!(
            state.stats.policy.uplink_only_timeout(),
            Duration::from_secs(10)
        );
        assert_eq!(
            state.stats.policy.downlink_only_timeout(),
            Duration::from_secs(15)
        );
        assert_eq!(state.stats.user_limiter.max_per_user(), 5);
        assert_eq!(state.stats.policy.level(1).max_connections_per_user, 2);

        let cfg2 = serde_json::json!({
            "policy": {
                "maxConnectionsPerUser": 1,
                "levels": {
                    "0": {
                        "handshake": 12,
                        "connIdle": 45,
                        "uplinkOnly": 3,
                        "downlinkOnly": 4
                    },
                    "1": {
                        "handshake": 8,
                        "connIdle": 25,
                        "maxConnectionsPerUser": 7
                    }
                }
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        reloader.reload_value(cfg2).await.unwrap();

        assert_echo(&mut active, b"after-policy-reload").await;

        assert_eq!(
            state.stats.policy.handshake_timeout(),
            Duration::from_secs(12)
        );
        assert_eq!(
            state.stats.policy.conn_idle_timeout(),
            Duration::from_secs(45)
        );
        assert_eq!(
            state.stats.policy.uplink_only_timeout(),
            Duration::from_secs(3)
        );
        assert_eq!(
            state.stats.policy.downlink_only_timeout(),
            Duration::from_secs(4)
        );
        assert_eq!(state.stats.user_limiter.max_per_user(), 1);
        assert_eq!(state.stats.policy.level(1).handshake_secs, 8);
        assert_eq!(state.stats.policy.level(1).max_connections_per_user, 7);

        let g1 = state
            .stats
            .user_limiter
            .acquire("u@test")
            .expect("1st allowed");
        assert!(
            state.stats.user_limiter.acquire("u@test").is_none(),
            "2nd rejected under new cap=1"
        );
        drop(g1);

        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_reload_dns_and_fakedns_preserves_valid_mappings_under_active_traffic() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let cfg1 = serde_json::json!({
            "fakedns": {
                "ipPool": "198.18.0.0/24",
                "poolSize": 16
            },
            "dns": {
                "hosts": {
                    "host-a.example": "127.0.0.11"
                },
                "servers": ["fakedns"],
                "queryStrategy": "UseIPv4"
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, _state, backend) = start_reloader_from_json(&cfg1).await;

        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-dns-reload").await;

        let Backend::Native(router) = backend.as_ref() else {
            panic!("expected native router");
        };

        // Allocate FakeDNS mappings before reload. As in Xray, the `fakedns` server only
        // answers DNS-protocol queries (the `dns` outbound/inbound path, `fake = true`);
        // internal resolution (`Router::resolve`) skips it.
        let resolver = router.dns_resolver().expect("dns resolver configured");
        let fake_lookup = |name: &'static str| {
            let resolver = resolver.clone();
            async move {
                resolver
                    .lookup_with(
                        name,
                        true,
                        true,
                        |_, _| Some(Default::default()),
                        |_, _| Some(Default::default()),
                    )
                    .await
                    .unwrap()
            }
        };
        let alpha_addrs = fake_lookup("alpha.example").await;
        let beta_addrs = fake_lookup("beta.example").await;
        // Internal resolution must not hand out fake addresses.
        assert!(
            router
                .resolve(
                    &crate::routing::Target {
                        host: crate::routing::Host::Name("gamma.example".into()),
                        port: 443,
                    },
                    true,
                    true,
                )
                .await
                .is_err()
        );
        let alpha_ip = alpha_addrs[0];
        let beta_ip = beta_addrs[0];
        assert_eq!(
            router.fakedns_lookup(alpha_ip).as_deref(),
            Some("alpha.example")
        );
        assert_eq!(
            router.fakedns_lookup(beta_ip).as_deref(),
            Some("beta.example")
        );

        // Verify host-a.example resolves from hosts.
        let host_a = router
            .resolve(
                &crate::routing::Target {
                    host: crate::routing::Host::Name("host-a.example".into()),
                    port: 80,
                },
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            host_a[0].ip(),
            "127.0.0.11".parse::<std::net::IpAddr>().unwrap()
        );

        // Reload DNS hosts + queryStrategy + expanded FakeDNS supernet.
        let cfg2 = serde_json::json!({
            "fakedns": {
                "ipPool": "198.18.0.0/22",
                "poolSize": 64
            },
            "dns": {
                "hosts": {
                    "host-b.example": "127.0.0.22"
                },
                "servers": ["fakedns"],
                "queryStrategy": "UseIP"
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        reloader.reload_value(cfg2).await.unwrap();

        // Active connection stays alive!
        assert_echo(&mut active, b"after-dns-reload").await;

        // Preserved FakeDNS mappings still reverse-resolve to the exact same domains!
        assert_eq!(
            router.fakedns_lookup(alpha_ip).as_deref(),
            Some("alpha.example")
        );
        assert_eq!(
            router.fakedns_lookup(beta_ip).as_deref(),
            Some("beta.example")
        );

        // New hosts entry works immediately.
        let host_b = router
            .resolve(
                &crate::routing::Target {
                    host: crate::routing::Host::Name("host-b.example".into()),
                    port: 80,
                },
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            host_b[0].ip(),
            "127.0.0.22".parse::<std::net::IpAddr>().unwrap()
        );

        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_reload_inbounds_add_live_update_users_tls_reality_and_graceful_drain() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let vless_port = free_tcp_port();
        let tls_port = free_tcp_port();
        let reality_port = free_tcp_port();
        let socks_old_port = free_tcp_port();
        let socks_new_port = free_tcp_port();

        let user_a = uuid::Uuid::new_v4();
        let user_b = uuid::Uuid::new_v4();

        let (cert_a_pem, key_a_pem, cert_a_der) = make_self_signed_pem("tls-a.example.test");
        let (cert_b_pem, key_b_pem, cert_b_der) = make_self_signed_pem("tls-b.example.test");
        let kp = crate::cli::generate_x25519(None, false).unwrap();

        let cfg1 = serde_json::json!({
            "inbounds": [
                {
                    "tag": "vless-main",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user_a.to_string(), "email": "alice@test"}]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                    "tag": "vless-tls",
                    "listen": "127.0.0.1",
                    "port": tls_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user_a.to_string(), "email": "alice@test"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{
                                "certificate": cert_a_pem.lines().collect::<Vec<_>>(),
                                "key": key_a_pem.lines().collect::<Vec<_>>()
                            }]
                        }
                    }
                },
                {
                    "tag": "vless-reality",
                    "listen": "127.0.0.1",
                    "port": reality_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user_a.to_string(), "email": "alice@test"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "127.0.0.1:443",
                            "serverNames": ["old-reality.example.test"],
                            "privateKey": kp.private_key,
                            "shortIds": ["aa"]
                        }
                    }
                },
                {
                    "tag": "socks-old",
                    "listen": "127.0.0.1",
                    "port": socks_old_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });

        let (reloader, state, _backend) = start_reloader_from_json(&cfg1).await;

        // 1. Active SOCKS connection on socks-old (which will be REMOVED during reload).
        let mut active_socks = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_old_port)),
            echo_addr,
        )
        .await
        .unwrap();
        assert_echo(&mut active_socks, b"socks-before-drain").await;

        // 2. Active VLESS connection on vless-main (which will be LIVE-UPDATED with user B).
        // Mark vless-main as local so loopback echo_addr is permitted by private-network guard.
        let active_vless = vless_raw_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, vless_port)),
            user_a,
            echo_addr,
        )
        .await
        .unwrap();
        // Send payload; VLESS server responds with [0, 0] header + echo bytes.
        // Note: VLESS server enforces private-network guard unless allowed; test user_a stays
        // in users map without being cancelled (generation watch not triggered).
        let alice_handle = state.inbounds.read().unwrap()["vless-main"].read().unwrap()
            [&crate::state::user_key(user_a)]
            .clone();
        drop(active_vless);

        // Reload:
        // - vless-main: live-update users (keep alice, add bob)
        // - vless-tls: live-update TLS cert A -> cert B
        // - vless-reality: live-update REALITY serverNames & shortIds
        // - socks-old: REMOVED (graceful drain)
        // - socks-new: ADDED on new port
        let cfg2 = serde_json::json!({
            "inbounds": [
                {
                    "tag": "vless-main",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [
                            {"id": user_a.to_string(), "email": "alice@test"},
                            {"id": user_b.to_string(), "email": "bob@test"}
                        ]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                    "tag": "vless-tls",
                    "listen": "127.0.0.1",
                    "port": tls_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user_a.to_string(), "email": "alice@test"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{
                                "certificate": cert_b_pem.lines().collect::<Vec<_>>(),
                                "key": key_b_pem.lines().collect::<Vec<_>>()
                            }]
                        }
                    }
                },
                {
                    "tag": "vless-reality",
                    "listen": "127.0.0.1",
                    "port": reality_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user_a.to_string(), "email": "alice@test"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "127.0.0.1:443",
                            "serverNames": ["new-reality.example.test"],
                            "privateKey": kp.private_key,
                            "shortIds": ["bb"]
                        }
                    }
                },
                {
                    "tag": "socks-new",
                    "listen": "127.0.0.1",
                    "port": socks_new_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let summary = reloader.reload_value(cfg2).await.unwrap();
        assert_eq!(summary.inbounds_removed, 1);
        assert_eq!(summary.inbounds_added, 1);
        assert_eq!(summary.inbounds_updated, 3);

        // Active SOCKS connection on REMOVED socks-old MUST stay alive (0 drops)!
        assert_echo(&mut active_socks, b"socks-still-alive-after-removal").await;

        // New connections to removed socks-old MUST be refused.
        assert!(
            TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_old_port)))
                .await
                .is_err()
        );

        // New connections to ADDED socks-new MUST succeed!
        let mut new_socks = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_new_port)),
            echo_addr,
        )
        .await
        .unwrap();
        assert_echo(&mut new_socks, b"socks-new-works").await;

        // Unchanged user Alice was NOT revoked/kicked!
        assert!(
            tokio::time::timeout(Duration::from_millis(30), alice_handle.revoked())
                .await
                .is_err(),
            "unchanged user must not be revoked during reload"
        );
        // New user Bob is immediately present in vless-main!
        assert!(
            state.inbounds.read().unwrap()["vless-main"]
                .read()
                .unwrap()
                .contains_key(&crate::state::user_key(user_b))
        );

        // Verify vless-tls now serves cert B (and rejects cert A trust store).
        let build_client = |der: &[u8]| -> Arc<rustls::ClientConfig> {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
                .unwrap();
            Arc::new(
                rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                    .with_root_certificates(roots)
                    .with_no_client_auth()
                    .unwrap(),
            )
        };
        let tls_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, tls_port));
        let tcp_fail = TcpStream::connect(tls_addr).await.unwrap();
        let sni_a =
            rustls::pki_types::ServerName::try_from("tls-a.example.test".to_owned()).unwrap();
        assert!(
            crate::tls_stream::TlsStream::<rustls::client::ClientSide, TcpStream>::connect(
                tcp_fail,
                build_client(&cert_a_der),
                sni_a,
            )
            .await
            .is_err()
        );
        let tcp_ok = TcpStream::connect(tls_addr).await.unwrap();
        let sni_b =
            rustls::pki_types::ServerName::try_from("tls-b.example.test".to_owned()).unwrap();
        let _tls_stream =
            crate::tls_stream::TlsStream::<rustls::client::ClientSide, TcpStream>::connect(
                tcp_ok,
                build_client(&cert_b_der),
                sni_b,
            )
            .await
            .expect("vless-tls must serve rotated cert B without rebind");

        // Verify vless-reality live-updated serverNames to new-reality.example.test.
        {
            let mgr = reloader.inbounds.lock().await;
            let RunningKind::Vless { live, .. } = &mgr.running["vless-reality"].kind else {
                panic!("expected vless-reality");
            };
            let current = live.read().unwrap().clone();
            let Transport::Reality { verifier, .. } = &current.transport else {
                panic!("expected reality transport");
            };
            assert_eq!(verifier.names(), &["new-reality.example.test".to_owned()]);
        }

        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_reload_rollback_on_invalid_config_keeps_old_serving() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let occupied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied_listener.local_addr().unwrap().port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let cfg_good = serde_json::json!({
            "policy": {
                "maxConnectionsPerUser": 4,
                "levels": {"0": {"handshake": 25}}
            },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, state, _backend) = start_reloader_from_json(&cfg_good).await;

        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-bad-reloads").await;

        // 1. Invalid JSON syntax.
        assert!(reloader.reload_from_json("{not valid json").await.is_err());

        // 2. Unknown outbound referenced by routing rule.
        let bad_routing = serde_json::json!({
            "policy": {"maxConnectionsPerUser": 99},
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {
                "rules": [{"type": "field", "domain": ["a.test"], "outboundTag": "nonexistent"}]
            }
        });
        assert!(reloader.reload_value(bad_routing).await.is_err());

        // 3. Invalid loglevel.
        let bad_log = serde_json::json!({
            "log": {"loglevel": "bogus-level"},
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        assert!(reloader.reload_value(bad_log).await.is_err());

        // 4. Retired protocol (vmess).
        let bad_proto = serde_json::json!({
            "inbounds": [{
                "tag": "bad",
                "listen": "127.0.0.1",
                "port": free_tcp_port(),
                "protocol": "vmess"
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        assert!(reloader.reload_value(bad_proto).await.is_err());

        // 5. New inbound port already occupied -> fails in Phase 1 pre-bind BEFORE mutating policy!
        let bad_port = serde_json::json!({
            "policy": {"maxConnectionsPerUser": 99, "levels": {"0": {"handshake": 5}}},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"}
                },
                {
                    "tag": "socks-conflict",
                    "listen": "127.0.0.1",
                    "port": occupied_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        assert!(reloader.reload_value(bad_port).await.is_err());

        // Policy MUST still be the old values (clean rollback!).
        assert_eq!(state.stats.user_limiter.max_per_user(), 4);
        assert_eq!(
            state.stats.policy.handshake_timeout(),
            Duration::from_secs(25)
        );

        // Existing AND new connections still work on old config!
        assert_echo(&mut active, b"still-alive-after-rollback").await;
        let mut fresh = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut fresh, b"fresh-after-rollback").await;

        drop(occupied_listener);
        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_reload_triggers_grpc_mtime_and_sighup() {
        let _log = crate::log::test_log_guard();
        let dir = std::env::temp_dir().join(format!("xrust-reload-trig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let (echo_addr, echo_task) = spawn_echo_server().await;
        let socks_port = free_tcp_port();
        let api_port = free_tcp_port();
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

        let make_cfg = |handshake: u64, max_conns: usize| {
            serde_json::json!({
                "policy": {
                    "maxConnectionsPerUser": max_conns,
                    "levels": {"0": {"handshake": handshake}}
                },
                "inbounds": [{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })
        };

        std::fs::write(&cfg_path, make_cfg(20, 10).to_string()).unwrap();
        let paths = vec![cfg_path.to_string_lossy().into_owned()];
        let mut cfg = config::load_many(&paths).await.unwrap();
        let state = cfg.state.clone();
        let backend = cfg.backend.clone();
        let reloader = Arc::new(ConfigReloader::new(
            paths,
            state.clone(),
            backend.clone(),
            cfg.cert_reloader.clone(),
        ));
        reloader.start_initial(&mut cfg).await.unwrap();

        let mut active = socks5_connect(proxy_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"trigger-start").await;

        // 1. gRPC trigger (ConfigService.ReloadConfig).
        let api_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let api_task = tokio::spawn(crate::api::serve_tcp_with_reloader(
            api_addr,
            state.clone(),
            backend.clone(),
            Some(reloader.clone()),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client =
            crate::api::reload_api::config_service_client::ConfigServiceClient::connect(format!(
                "http://{api_addr}"
            ))
            .await
            .unwrap();
        let resp = client
            .reload_config(crate::api::reload_api::ReloadConfigRequest {
                config_json: make_cfg(15, 7).to_string(),
                config_paths: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(resp.reloaded);
        assert_eq!(
            state.stats.policy.handshake_timeout(),
            Duration::from_secs(15)
        );
        assert_eq!(state.stats.user_limiter.max_per_user(), 7);
        assert_echo(&mut active, b"after-grpc-reload").await;

        // Invalid JSON via gRPC returns InvalidArgument and preserves state.
        let err = client
            .reload_config(crate::api::reload_api::ReloadConfigRequest {
                config_json: "{broken".into(),
                config_paths: Vec::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            state.stats.policy.handshake_timeout(),
            Duration::from_secs(15)
        );

        // 2. Optional config mtime watcher.
        let (stop_tx, stop_rx) = watch::channel(false);
        let watcher = reloader.spawn_watcher(
            Duration::from_secs(60),
            Some(Duration::from_millis(50)),
            stop_rx,
        );
        // Sleep slightly so filesystem mtime advances even on coarse filesystems, then rewrite.
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::fs::write(&cfg_path, make_cfg(11, 3).to_string()).unwrap();
        // Touch mtime forward by +2s to guarantee mtime change on 1s-granularity filesystems.
        let _ = std::fs::File::options()
            .write(true)
            .open(&cfg_path)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(2));

        let mut mtime_ok = false;
        for _ in 0..40 {
            if state.stats.policy.handshake_timeout() == Duration::from_secs(11) {
                mtime_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(mtime_ok, "config mtime watcher should have reloaded config");
        assert_eq!(state.stats.user_limiter.max_per_user(), 3);
        assert_echo(&mut active, b"after-mtime-reload").await;

        // 3. SIGHUP trigger (Unix).
        #[cfg(unix)]
        {
            std::fs::write(&cfg_path, make_cfg(9, 2).to_string()).unwrap();
            unsafe {
                libc::kill(std::process::id() as libc::pid_t, libc::SIGHUP);
            }
            let mut sighup_ok = false;
            for _ in 0..40 {
                if state.stats.policy.handshake_timeout() == Duration::from_secs(9) {
                    sighup_ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(sighup_ok, "SIGHUP should have reloaded config from disk");
            assert_eq!(state.stats.user_limiter.max_per_user(), 2);
            assert_echo(&mut active, b"after-sighup-reload").await;
        }

        let _ = stop_tx.send(true);
        let _ = watcher.await;
        api_task.abort();
        reloader.stop_all().await;
        echo_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hot_reload_applies_hints_section_and_reports_a_dead_inbound() {
        let _log = crate::log::test_log_guard();
        let port = free_tcp_port();
        let mut config = serde_json::json!({
            "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": port}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, state, backend) = start_reloader_from_json(&config).await;
        let Backend::Native(router) = backend.as_ref() else {
            panic!("native backend expected");
        };
        // Hints are disabled by default on both server and client until explicitly enabled.
        assert!(!router.hints_enabled());
        assert!(state.stats.load_sampler.current_hint().is_none());
        config["hints"] = serde_json::json!({});
        reloader.reload_value(config.clone()).await.unwrap();
        assert!(router.hints_enabled());
        assert!(state.stats.load_sampler.current_hint().is_some());

        config["hints"] = serde_json::json!({"enabled": false});
        reloader.reload_value(config.clone()).await.unwrap();
        assert!(!router.hints_enabled());
        assert!(state.stats.load_sampler.current_hint().is_none());

        config["hints"] = serde_json::json!({"bandwidth": "not-a-speed"});
        assert!(reloader.reload_value(config).await.is_err());
        assert!(!router.hints_enabled());

        for running in reloader.inbounds.lock().await.running.values() {
            running.tasks.iter().for_each(|task| task.abort());
        }
        let error = tokio::time::timeout(Duration::from_secs(10), reloader.wait_inbound_failure())
            .await
            .expect("dead inbound must be reported");
        assert!(error.to_string().contains("socks-in"), "{error:#}");
    }

    #[tokio::test]
    async fn hot_reload_speed_limit_policy_and_rollback_on_invalid_unit() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let vless_port = free_tcp_port();
        let socks_port = free_tcp_port();
        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
        let id = uuid::Uuid::new_v4();

        let make_cfg = |speed0: &str,
                        up1: &str,
                        down1: &str,
                        burst1: &str,
                        user_level: u32,
                        user_override: Option<&str>| {
            let mut client = serde_json::json!({
                "id": id.to_string(),
                "email": "alice@test",
                "level": user_level
            });
            if let Some(ov) = user_override {
                client["speedLimit"] = serde_json::json!(ov);
            }
            serde_json::json!({
                "policy": {
                    "levels": {
                        "0": {
                            "speedLimit": speed0
                        },
                        "1": {
                            "uplinkSpeedLimit": up1,
                            "downlinkSpeedLimit": down1,
                            "speedBurst": burst1
                        }
                    }
                },
                "inbounds": [
                    {
                        "tag": "vless-in",
                        "listen": "127.0.0.1",
                        "port": vless_port,
                        "protocol": "vless",
                        "settings": {
                            "decryption": "none",
                            "clients": [client]
                        },
                        "streamSettings": {"network": "tcp", "security": "none"}
                    },
                    {
                        "tag": "socks-in",
                        "listen": "127.0.0.1",
                        "port": socks_port,
                        "protocol": "socks",
                        "settings": {"auth": "noauth"}
                    }
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })
        };

        let cfg1 = make_cfg("50Mbit", "250Mbps", "1Gbit", "2MiB", 0, None);
        let (reloader, state, _backend) = start_reloader_from_json(&cfg1).await;
        assert!(state.stats.shaper.is_enabled());
        assert_eq!(
            state.stats.policy.level(0).speed_limit.uplink_bps,
            6_250_000
        );
        assert_eq!(
            state.stats.policy.level(0).speed_limit.downlink_bps,
            6_250_000
        );
        assert_eq!(
            state.stats.policy.level(1).speed_limit.uplink_bps,
            31_250_000
        );
        assert_eq!(
            state.stats.policy.level(1).speed_limit.downlink_bps,
            125_000_000
        );
        assert_eq!(
            state.stats.policy.level(1).speed_limit.burst_bytes,
            2 * 1024 * 1024
        );

        // Keep a handle to alice's User to verify hot-reload does not revoke active sessions.
        let alice_handle = state.inbounds.read().unwrap()["vless-in"].read().unwrap()
            [&crate::state::user_key(id)]
            .clone();
        let bucket = state.stats.shaper.bucket_for("alice@test").unwrap();
        assert_eq!(bucket.downlink.rate_bps(), 6_250_000);

        let mut active = socks5_connect(socks_addr, echo_addr).await.unwrap();
        assert_echo(&mut active, b"before-speed-reload").await;

        // Invalid speed unit must fail Phase 1 and leave active policy untouched.
        assert!(
            reloader
                .reload_from_json(
                    &make_cfg("50MegabitsInvalid", "10Mbit", "10Mbit", "1MB", 0, None).to_string()
                )
                .await
                .is_err()
        );
        assert_eq!(
            state.stats.policy.level(0).speed_limit.downlink_bps,
            6_250_000
        );
        assert_echo(&mut active, b"after-failed-speed-reload").await;

        // Valid hot-reload updates policy AND alice's level (0 -> 1) in place without revoking alice.
        reloader
            .reload_from_json(
                &make_cfg("250Mbit", "100Mbit", "1.5Gbps", "4MiB", 1, None).to_string(),
            )
            .await
            .unwrap();
        assert_eq!(
            state.stats.policy.level(0).speed_limit.downlink_bps,
            31_250_000
        );
        assert_eq!(
            state.stats.policy.level(1).speed_limit.downlink_bps,
            187_500_000
        );
        assert_eq!(bucket.uplink.rate_bps(), 12_500_000);
        assert_eq!(bucket.downlink.rate_bps(), 187_500_000);
        assert_echo(&mut active, b"after-valid-speed-reload").await;

        // Per-user override on VLESS client takes precedence over policy.levels[1].
        reloader
            .reload_from_json(
                &make_cfg("250Mbit", "100Mbit", "1.5Gbps", "4MiB", 1, Some("80Mbit")).to_string(),
            )
            .await
            .unwrap();
        assert_eq!(bucket.uplink.rate_bps(), 10_000_000);
        assert_eq!(bucket.downlink.rate_bps(), 10_000_000);

        // Verify alice's session was never revoked across live user updates.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), alice_handle.revoked())
                .await
                .is_err(),
            "updating user level/speedLimit must not revoke active sessions"
        );

        // Reloading back to unlimited ("0") disables shaping cleanly.
        reloader
            .reload_from_json(&make_cfg("0", "0", "0", "0", 0, None).to_string())
            .await
            .unwrap();
        assert!(!state.stats.shaper.is_enabled());
        assert_eq!(bucket.downlink.rate_bps(), 0);
        assert_echo(&mut active, b"after-unlimited-reload").await;

        reloader.stop_all().await;
        echo_task.abort();
    }

    fn user_map(entries: &[(u128, &str)]) -> Users {
        let mut map = HashMap::new();
        for (id, email) in entries {
            let id = uuid::Uuid::from_u128(*id);
            map.insert(
                crate::state::user_key(id),
                crate::state::User::new((*email).to_owned(), "")
                    .unwrap()
                    .with_id(id),
            );
        }
        RwLock::new(map.into())
    }

    #[tokio::test]
    async fn sync_vless_users_keeps_api_added_users_and_drops_removed_config_users() {
        let traffic = crate::state::Traffic::default();
        let (cfg_a, cfg_b, api) = (1, 2, 3);
        let existing = user_map(&[(cfg_a, "a"), (cfg_b, "b"), (api, "api")]);
        let mut config_users: HashSet<uuid::Uuid> = [cfg_a, cfg_b]
            .iter()
            .map(|id| crate::state::user_key(uuid::Uuid::from_u128(*id)))
            .collect();
        let api_user = existing
            .read()
            .unwrap()
            .get(&crate::state::user_key(uuid::Uuid::from_u128(api)))
            .unwrap()
            .clone();
        let b_user = existing
            .read()
            .unwrap()
            .get(&crate::state::user_key(uuid::Uuid::from_u128(cfg_b)))
            .unwrap()
            .clone();
        // New config only lists `a`.
        let next = user_map(&[(cfg_a, "a")]);
        sync_vless_users(
            &existing,
            &next,
            &traffic,
            &mut config_users,
            &HashSet::new(),
        );
        let guard = existing.read().unwrap();
        assert!(guard.contains_key(&crate::state::user_key(uuid::Uuid::from_u128(api))));
        assert!(guard.contains_key(&crate::state::user_key(uuid::Uuid::from_u128(cfg_a))));
        assert!(!guard.contains_key(&crate::state::user_key(uuid::Uuid::from_u128(cfg_b))));
        assert_eq!(config_users.len(), 1);
        // The API user's sessions are not revoked, the dropped config user's are.
        let pending = std::future::poll_fn(|cx| {
            let mut fut = Box::pin(api_user.revoked());
            std::task::Poll::Ready(fut.as_mut().poll(cx).is_pending())
        })
        .await;
        assert!(pending);
        tokio::time::timeout(Duration::from_secs(1), b_user.revoked())
            .await
            .expect("removed config user must be cancelled");
    }

    #[tokio::test]
    async fn sync_vless_users_respects_api_removed_users() {
        let traffic = crate::state::Traffic::default();
        let (cfg_a, cfg_b) = (10, 20);
        let key_a = crate::state::user_key(uuid::Uuid::from_u128(cfg_a));
        let key_b = crate::state::user_key(uuid::Uuid::from_u128(cfg_b));
        // Simulate `cfg_b` having been removed via gRPC RemoveUser.
        let existing = user_map(&[(cfg_a, "a")]);
        let mut config_users: HashSet<uuid::Uuid> = [key_a, key_b].into_iter().collect();
        let removed_users: HashSet<uuid::Uuid> = [key_b].into_iter().collect();

        // Reload with the original config that still lists both `a` and `b`.
        let next = user_map(&[(cfg_a, "a"), (cfg_b, "b")]);
        sync_vless_users(
            &existing,
            &next,
            &traffic,
            &mut config_users,
            &removed_users,
        );

        let guard = existing.read().unwrap();
        assert!(guard.contains_key(&key_a));
        assert!(
            !guard.contains_key(&key_b),
            "API-removed user must not reappear after config reload"
        );
    }

    #[tokio::test]
    async fn wait_inbound_failure_isolates_single_dead_listener() {
        let _log = crate::log::test_log_guard();
        let port1 = free_tcp_port();
        let port2 = free_tcp_port();
        let config = serde_json::json!({
            "inbounds": [
                {"tag": "socks-1", "protocol": "socks", "listen": "127.0.0.1", "port": port1},
                {"tag": "socks-2", "protocol": "socks", "listen": "127.0.0.1", "port": port2}
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&config).await;

        // Abort only `socks-1`; `socks-2` remains healthy.
        {
            let mgr = reloader.inbounds.lock().await;
            mgr.running["socks-1"]
                .tasks
                .iter()
                .for_each(|task| task.abort());
        }
        // wait_inbound_failure must NOT terminate the process while `socks-2` is alive.
        let res =
            tokio::time::timeout(Duration::from_secs(3), reloader.wait_inbound_failure()).await;
        assert!(
            res.is_err(),
            "single dead listener must be isolated while other inbounds are healthy"
        );
        {
            let mgr = reloader.inbounds.lock().await;
            assert!(!mgr.running.contains_key("socks-1"));
            assert!(mgr.running.contains_key("socks-2"));
        }

        // Now abort the last remaining inbound; wait_inbound_failure should report the failure.
        {
            let mgr = reloader.inbounds.lock().await;
            mgr.running["socks-2"]
                .tasks
                .iter()
                .for_each(|task| task.abort());
        }
        let error = tokio::time::timeout(Duration::from_secs(5), reloader.wait_inbound_failure())
            .await
            .expect("all dead inbounds must be reported");
        assert!(error.to_string().contains("socks-2"), "{error:#}");
    }

    #[test]
    fn sync_hysteria_and_shadowsocks_keep_api_users_marker_logic() {
        let existing: crate::hysteria::Users = RwLock::new(Default::default());
        let next: crate::hysteria::Users = RwLock::new(Default::default());
        existing.write().unwrap().insert(
            "api-auth".into(),
            crate::hysteria::Client::new("api-auth".into(), "api@test".into()).unwrap(),
        );
        let mut config_users = HashSet::new();
        let stats = crate::state::Traffic::default();
        sync_hysteria_users(&existing, &next, &stats, &mut config_users);
        assert!(existing.read().unwrap().contains_key("api-auth"));
    }

    #[test]
    fn bind_keys_track_listener_sockopt() {
        let vless = |mark: i32| {
            let value = serde_json::json!({
                "tag": "v", "protocol": "vless", "port": 18450,
                "settings": {"decryption": "none", "clients": []},
                "streamSettings": {"sockopt": {"mark": mark}},
            });
            let crate::config::ParsedInbound::Vless(inbound) =
                crate::config::parse_inbound(value, &[]).unwrap()
            else {
                panic!("not VLESS");
            };
            VlessBindKey::from_inbound(&inbound)
        };
        assert_ne!(vless(0), vless(1));

        let local = |mark: i32| {
            let value = serde_json::json!({
                "tag": "l", "protocol": "socks", "port": 18451,
                "streamSettings": {"sockopt": {"mark": mark}},
            });
            let crate::config::ParsedInbound::Local(inbound) =
                crate::config::parse_inbound(value, &[]).unwrap()
            else {
                panic!("not local");
            };
            LocalBindKey::from_inbound(&inbound)
        };
        assert_ne!(local(0), local(1));
    }

    #[test]
    fn listener_fingerprints_ignore_users_but_track_server_settings() {
        let ss = |password: &str, clients: serde_json::Value| {
            serde_json::json!({
                "tag": "ss", "protocol": "shadowsocks",
                "settings": {"method": "2022-blake3-aes-128-gcm", "password": password,
                    "clients": clients},
            })
        };
        let base = ss(
            "server-a",
            serde_json::json!([{"password": "user-a", "email": "a@test"}]),
        );
        let other_user = ss(
            "server-a",
            serde_json::json!([{"password": "user-b", "email": "b@test"}]),
        );
        assert_eq!(
            settings_fingerprint(&base),
            settings_fingerprint(&other_user),
            "a user edit must not tear the listener down"
        );
        let mut single = base.clone();
        single["settings"]
            .as_object_mut()
            .unwrap()
            .remove("clients");
        assert_ne!(
            settings_fingerprint(&base),
            settings_fingerprint(&single),
            "single-key and multi-user 2022 modes need different listeners"
        );
        let mut empty_list = base.clone();
        empty_list["settings"]["clients"] = serde_json::json!([]);
        assert_ne!(
            settings_fingerprint(&single),
            settings_fingerprint(&empty_list),
            "an empty AES-2022 client list still selects multi-user mode"
        );
        assert_eq!(
            settings_fingerprint(&base),
            settings_fingerprint(&empty_list),
            "adding or removing every user in a mode is a live update"
        );
        assert_ne!(
            settings_fingerprint(&base),
            settings_fingerprint(&ss(
                "server-b",
                serde_json::json!([{"password": "user-a", "email": "a@test"}])
            ))
        );
        let relay = ss(
            "server-a",
            serde_json::json!([{"password": "user-a", "email": "a@test",
                "address": "192.0.2.1", "port": 1080}]),
        );
        assert_ne!(settings_fingerprint(&base), settings_fingerprint(&relay));

        let encode_key = |byte: u8| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode([byte; 16])
        };
        let server_key = encode_key(1);
        let user_key = encode_key(2);
        let inbound_key = |clients: Option<serde_json::Value>| {
            let mut settings = serde_json::json!({
                "method": "2022-blake3-aes-128-gcm", "password": server_key.clone(),
            });
            if let Some(clients) = clients {
                settings["clients"] = clients;
            }
            let value = serde_json::json!({
                "tag": "ss", "protocol": "shadowsocks", "port": 18452, "settings": settings,
            });
            let crate::config::ParsedInbound::Shadowsocks(inbound) =
                crate::config::parse_inbound(value, &[]).unwrap()
            else {
                panic!("not Shadowsocks");
            };
            inbound.bind_key()
        };
        let single_key = inbound_key(None);
        let multi_key = inbound_key(Some(serde_json::json!([
            {"password": user_key.clone(), "email": "a@test"}
        ])));
        let other_key = inbound_key(Some(serde_json::json!([
            {"password": encode_key(3), "email": "b@test"}
        ])));
        let relay_key = inbound_key(Some(serde_json::json!([
            {"password": user_key, "email": "a@test", "address": "192.0.2.1", "port": 1080}
        ])));
        assert_eq!(multi_key, other_key, "user edits keep the same bind mode");
        assert_ne!(single_key, multi_key);
        assert_ne!(multi_key, relay_key);

        let hysteria = |auth: &str, clients: serde_json::Value| {
            serde_json::json!({
                "tag": "hy", "protocol": "hysteria", "settings": {"version": 2,
                    "auth": auth, "clients": clients},
            })
        };
        let hy = hysteria(
            "old",
            serde_json::json!([{"auth": "user", "email": "a@test"}]),
        );
        let hy_user = hysteria(
            "old",
            serde_json::json!([{"auth": "other", "email": "b@test"}]),
        );
        assert_eq!(settings_fingerprint(&hy), settings_fingerprint(&hy_user));
        assert_ne!(
            settings_fingerprint(&hy),
            settings_fingerprint(&hysteria(
                "new",
                serde_json::json!([{"auth": "user", "email": "a@test"}])
            ))
        );

        let views = HashMap::from([(
            "\0xrust-untagged-0".to_owned(),
            crate::state::InboundView {
                proxy_type: "json".to_owned(),
                proxy_value: serde_json::to_vec(&base).unwrap(),
                ..Default::default()
            },
        )]);
        assert!(
            inbound_fingerprints(&views).contains_key("\0xrust-untagged-0"),
            "untagged handlers need a fingerprint too"
        );
    }

    #[test]
    fn udp_fingerprints_track_dokodemo_and_wireguard_by_tag() {
        let value = serde_json::json!({"inbounds": [
            {"tag": "d", "protocol": "dokodemo-door", "port": 1},
            {"tag": "v", "protocol": "vless", "port": 2},
        ]});
        let prints = udp_fingerprints(&value);
        assert!(prints.contains_key("d"));
        assert!(!prints.contains_key("v"));
        assert_eq!(prints, udp_fingerprints(&value.clone()));
    }

    #[tokio::test]
    async fn untagged_inbounds_start_and_survive_reload() {
        let _log = crate::log::test_log_guard();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let tagged = free_tcp_port();
        let user = uuid::Uuid::new_v4();
        let inbound = |port: u16, tag: Option<&str>| {
            let mut value = serde_json::json!({
                "protocol": "vless",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": user.to_string(), "email": "u@test"}],
                },
            });
            if let Some(tag) = tag {
                value["tag"] = serde_json::json!(tag);
            }
            value
        };
        let cfg = serde_json::json!({
            "inbounds": [
                inbound(first, None),
                inbound(second, None),
                inbound(tagged, Some("tagged")),
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, state, _backend) = start_reloader_from_json(&cfg).await;
        let empty = state
            .inbounds
            .read()
            .unwrap()
            .keys()
            .filter(|tag| crate::state::display_tag(tag).is_empty())
            .count();
        assert_eq!(empty, 2);
        for port in [first, second, tagged] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("untagged listener must be up");
        }

        reloader.reload_from_json(&cfg.to_string()).await.unwrap();
        for port in [first, second, tagged] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("untagged listener must survive a reload");
        }
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shutdown_rejects_dynamic_and_static_listener_restarts() {
        let port = free_tcp_port();
        let config = serde_json::json!({
            "inbounds": [{"tag":"proxy", "listen":"127.0.0.1", "port":port, "protocol":"socks"}],
            "outbounds": [{"tag":"direct","protocol":"freedom"}]
        });
        let (reloader, _, _) = start_reloader_from_json(&config).await;
        reloader.stop_all().await;
        let err = reloader
            .add_dynamic_inbound(config["inbounds"][0].clone())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("shutting down"));
        let err = reloader.reload_value(config).await.unwrap_err();
        assert!(err.to_string().contains("shutting down"));
        TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_reload_does_not_abandon_a_stopped_listener() {
        let _log = crate::log::test_log_guard();
        let port = free_tcp_port();
        let config = serde_json::json!({
            "inbounds": [{"tag":"old", "listen":"127.0.0.1", "port":port, "protocol":"socks"}],
            "outbounds": [{"tag":"direct","protocol":"freedom"}]
        });
        let (reloader, state, _) = start_reloader_from_json(&config).await;
        let mut next = config.clone();
        next["inbounds"][0]["tag"] = "new".into();
        let mut duplicate = next.clone();
        let mut other = config["inbounds"][0].clone();
        other["tag"] = "other".into();
        duplicate["inbounds"].as_array_mut().unwrap().push(other);
        assert!(
            reloader
                .reload_value(duplicate)
                .await
                .unwrap_err()
                .to_string()
                .contains("duplicate listener")
        );

        let (release, wait) = tokio::sync::oneshot::channel();
        let mut stopping = {
            let mut mgr = reloader.inbounds.lock().await;
            let old = mgr.running.get_mut("old").unwrap();
            old.tasks.push(tokio::spawn(async move {
                wait.await?;
                Ok(())
            }));
            old.shutdown_tx.subscribe()
        };
        let caller = tokio::spawn({
            let reloader = reloader.clone();
            async move { reloader.reload_value(next).await }
        });
        tokio::time::timeout(Duration::from_secs(3), stopping.changed())
            .await
            .unwrap()
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        let mgr = reloader.inbounds.lock().await;
        assert!(mgr.running.contains_key("new"));
        assert!(
            state
                .configured_inbounds
                .read()
                .unwrap()
                .contains_key("new")
        );
        drop(mgr);
        TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn dokodemo_conflicts_leave_old_traffic_and_policy_intact() {
        let _log = crate::log::test_log_guard();
        let port = free_tcp_port();
        let (echo, echo_task) = spawn_echo_server().await;
        let cfg = serde_json::json!({
            "policy": {"maxConnectionsPerUser": 4},
            "inbounds": [{
                "tag": "door", "protocol": "dokodemo-door",
                "listen": "127.0.0.1", "port": port,
                "settings": {"address":"127.0.0.1", "port":echo.port(), "network":"tcp"}
            }],
            "outbounds": [{"tag":"direct","protocol":"freedom"}]
        });
        let (reloader, state, _) = start_reloader_from_json(&cfg).await;
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // TCP is retained, but this UDP port is owned by someone else.
        let udp = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();
        for (network, ports) in [
            (
                "tcp",
                format!("{port},{}", tcp.local_addr().unwrap().port()),
            ),
            ("tcp,udp", port.to_string()),
        ] {
            let mut failed = cfg.clone();
            failed["inbounds"][0]["settings"]["network"] = network.into();
            failed["inbounds"][0]["port"] = ports.into();
            failed["policy"]["maxConnectionsPerUser"] = 99.into();
            failed["outbounds"][0]["protocol"] = "blackhole".into();
            let err = reloader.reload_value(failed).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("Address already in use"),
                "{err:#}"
            );
            assert_eq!(state.stats.user_limiter.max_per_user(), 4);
            let mut fresh = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert_echo(&mut fresh, b"preserved").await;
        }
        drop(udp);
        reloader.stop_all().await;
        echo_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn failed_deferred_bind_restores_old_handler_and_allows_retry() {
        let _log = crate::log::test_log_guard();
        let port = free_tcp_port();
        let (echo, echo_task) = spawn_echo_server().await;
        let cfg = serde_json::json!({
            "policy": {"maxConnectionsPerUser": 4},
            "inbounds": [{
                "tag": "proxy", "protocol": "socks", "listen": "127.0.0.1",
                "port": port, "settings": {"auth":"noauth"}
            }],
            "outbounds": [{"tag":"direct","protocol":"freedom"}]
        });
        let (reloader, state, _) = start_reloader_from_json(&cfg).await;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut active = socks5_connect(addr, echo).await.unwrap();
        // Keep the address, but make SO_BINDTODEVICE fail after the old
        // accept loop has let go of it. A different tag must not leak either.
        let mut next = cfg.clone();
        next["inbounds"][0]["tag"] = "replacement".into();
        next["inbounds"][0]["streamSettings"] =
            serde_json::json!({"sockopt":{"interface":"xrust-no-dev"}});
        next["policy"]["maxConnectionsPerUser"] = 99.into();
        let error = reloader.reload_value(next.clone()).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("replace inbound 'replacement'"),
            "{error:#}"
        );
        assert_eq!(state.stats.user_limiter.max_per_user(), 4);
        assert!(
            state
                .configured_inbounds
                .read()
                .unwrap()
                .contains_key("proxy")
        );
        assert_echo(&mut active, b"active").await;
        let mut fresh = socks5_connect(addr, echo).await.unwrap();
        assert_echo(&mut fresh, b"restored").await;

        next["inbounds"][0]["streamSettings"] = serde_json::json!({});
        reloader.reload_value(next).await.unwrap();
        assert_eq!(state.stats.user_limiter.max_per_user(), 99);
        assert!(
            state
                .configured_inbounds
                .read()
                .unwrap()
                .contains_key("replacement")
        );
        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn dokodemo_port_list_and_port_map_bind_every_port_across_reload() {
        let _log = crate::log::test_log_guard();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let target = echo_addr.to_string();
        let mut port_map = serde_json::Map::new();
        port_map.insert(first.to_string(), serde_json::json!(target.clone()));
        port_map.insert(second.to_string(), serde_json::json!(target));
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "doko",
                "listen": "127.0.0.1",
                "port": format!("{first},{second}"),
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "127.0.0.1",
                    "port": 1,
                    "network": "tcp",
                    "portMap": port_map,
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg).await;
        for port in [first, second] {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert_echo(&mut stream, b"before-reload").await;
        }

        reloader.reload_from_json(&cfg.to_string()).await.unwrap();
        for port in [first, second] {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert_echo(&mut stream, b"after-reload").await;
        }
        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn hysteria_port_list_reload_keeps_the_retained_port() {
        let _log = crate::log::test_log_guard();
        let (cert, key, _) = make_self_signed_pem("hy.test");
        let pem = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let cfg = |ports: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "hy", "listen": "127.0.0.1", "port": ports,
                    "protocol": "hysteria",
                    "settings": {"version": 2, "clients": []},
                    "streamSettings": {
                        "network": "hysteria", "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificate": pem(&cert), "key": pem(&key),
                            "usage": "encipherment"}]},
                        "hysteriaSettings": {"version": 2},
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            })
        };
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg(&first.to_string())).await;
        reloader
            .reload_from_json(&cfg(&format!("{first},{second}")).to_string())
            .await
            .expect("adding a Hysteria port must not unbind the retained one");
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn failed_hysteria_multi_port_reload_keeps_old_listener_and_api_user() {
        let _log = crate::log::test_log_guard();
        let (cert, key, _) = make_self_signed_pem("hy.test");
        let pem = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
        let first = loop {
            let port = free_tcp_port();
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                break port;
            }
        };
        let cfg = |ports: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "hy", "listen": "127.0.0.1", "port": ports,
                    "protocol": "hysteria",
                    "settings": {"version": 2, "clients": []},
                    "streamSettings": {
                        "network": "hysteria", "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificate": pem(&cert), "key": pem(&key),
                            "usage": "encipherment"}]},
                        "hysteriaSettings": {"version": 2},
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            })
        };
        let (reloader, state, _backend) = start_reloader_from_json(&cfg(&first.to_string())).await;

        let auth = "dynamic-hysteria-auth";
        let dynamic = crate::hysteria::Client::new(auth.to_owned(), "dyn@test".to_owned()).unwrap();
        let users = state
            .hysteria
            .read()
            .unwrap()
            .get("hy")
            .cloned()
            .expect("initial Hysteria inbound");
        users
            .write()
            .unwrap()
            .insert(crate::hysteria::Client::key(auth), dynamic);

        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let error = reloader
            .reload_from_json(&cfg(&format!("{first},{occupied_port}")).to_string())
            .await
            .expect_err("the occupied new UDP port must fail the reload");
        let message = format!("{error:#}");
        assert!(message.contains("Address already in use"), "{message}");
        assert!(
            message.contains("prepare Hysteria inbound 'hy'"),
            "{message}"
        );
        assert!(
            std::net::UdpSocket::bind(("127.0.0.1", first)).is_err(),
            "a failed reload must keep the old Hysteria listener bound"
        );
        let live = state
            .hysteria
            .read()
            .unwrap()
            .get("hy")
            .cloned()
            .expect("the old Hysteria state must survive a failed prepare");
        assert!(
            live.read()
                .unwrap()
                .contains_key(&crate::hysteria::Client::key(auth))
        );

        drop(occupied);
        reloader
            .reload_from_json(&cfg(&format!("{first},{occupied_port}")).to_string())
            .await
            .unwrap();
        let live = state
            .hysteria
            .read()
            .unwrap()
            .get("hy")
            .cloned()
            .expect("reloaded Hysteria inbound");
        assert!(
            live.read()
                .unwrap()
                .contains_key(&crate::hysteria::Client::key(auth)),
            "API user must survive the successful replacement too"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn failed_vless_restore_keeps_the_api_removal_marker() {
        let _log = crate::log::test_log_guard();
        // Let the OS choose a usable ephemeral port for this bind-conflict
        // test instead of picking from the fixed test-port band.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "v", "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"decryption": "none", "clients": []},
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, state, _backend) = start_reloader_from_json(&cfg).await;
        assert!(reloader.stop_inbound("v").await);
        state
            .removed_inbounds
            .write()
            .unwrap()
            .insert("v".to_owned());

        // Make the configured listener impossible to rebind during this reload.
        let blocker = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let error = reloader
            .reload_from_json(&cfg.to_string())
            .await
            .expect_err("the port is occupied");
        let _ = error;
        assert!(
            state.removed_inbounds.read().unwrap().contains("v"),
            "a failed restore must not make a removed inbound API-addable again"
        );
        assert!(!state.inbounds.read().unwrap().contains_key("v"));

        drop(blocker);
        reloader.reload_from_json(&cfg.to_string()).await.unwrap();
        assert!(!state.removed_inbounds.read().unwrap().contains("v"));
        TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("a successful reload restores the listener");
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn a_shadowsocks_server_key_change_recreates_the_listener() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use tokio::io::AsyncWriteExt;

        let _log = crate::log::test_log_guard();
        let port = free_tcp_port();
        let server_a = STANDARD.encode([1u8; 16]);
        let server_b = STANDARD.encode([2u8; 16]);
        let user = STANDARD.encode([3u8; 16]);
        let cfg = |server: &str| {
            serde_json::json!({
                "log": {"loglevel": "debug"},
                "inbounds": [{
                    "tag": "ss", "listen": "127.0.0.1", "port": port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm", "password": server,
                        "clients": [{"password": user, "email": "u@test"}],
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg(&server_a)).await;
        reloader
            .reload_from_json(&cfg(&server_b).to_string())
            .await
            .unwrap();

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (accepted, accepted_rx) = tokio::sync::oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let _ = accepted.send(());
            let mut payload = [0u8; 2];
            let _ = tokio::io::AsyncReadExt::read_exact(&mut socket, &mut payload).await;
        });

        let method = crate::ss2022::Method::Aes128;
        let keys = crate::ss2022::Keys::parse(method, &format!("{server_b}:{user}")).unwrap();
        let (_salt, wire, _key) = keys
            .request(&crate::routing::Target::socket(target_addr), b"hi")
            .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&wire).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("the reloaded inbound must accept the new server key")
            .unwrap();
        drop(client);
        target_task.abort();
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_2022_user_mode_reload_recreates_listener_for_tcp_and_udp() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let _log = crate::log::test_log_guard();
        let port = loop {
            let port = free_tcp_port();
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                break port;
            }
        };
        let server = STANDARD.encode([1u8; 16]);
        let user = STANDARD.encode([2u8; 16]);
        let method = crate::ss2022::Method::Aes128;
        let single_keys = crate::ss2022::Keys::parse(method, &server).unwrap();
        let multi_keys = crate::ss2022::Keys::parse(method, &format!("{server}:{user}")).unwrap();
        let cfg = |clients: Option<serde_json::Value>| {
            let mut settings = serde_json::json!({
                "method": "2022-blake3-aes-128-gcm",
                "password": server.clone(),
                "network": "tcp,udp",
            });
            if let Some(clients) = clients {
                settings["clients"] = clients;
            }
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss", "listen": "127.0.0.1", "port": port,
                    "protocol": "shadowsocks", "settings": settings,
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let udp_echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let (reloader, _state, _backend) = start_reloader_from_json(&cfg(None)).await;
        assert!(
            shadowsocks_tcp_accepts(port, &single_keys, b"single-before").await,
            "single-key TCP must work before reload"
        );
        assert!(
            shadowsocks_udp_echoes(port, &single_keys, udp_echo_addr, 11, 1, b"single-udp").await,
            "single-key UDP must work before reload"
        );

        reloader
            .reload_from_json(
                &cfg(Some(serde_json::json!([
                    {"password": user.clone(), "email": "u@test"}
                ])))
                .to_string(),
            )
            .await
            .unwrap();
        assert!(
            shadowsocks_tcp_accepts(port, &multi_keys, b"multi-tcp").await,
            "multi-user TCP must work after single -> multi reload"
        );
        assert!(
            shadowsocks_udp_echoes(port, &multi_keys, udp_echo_addr, 12, 2, b"multi-udp").await,
            "multi-user UDP must work after single -> multi reload"
        );
        assert!(
            !shadowsocks_tcp_accepts(port, &single_keys, b"stale-tcp").await,
            "single-key TCP credentials must stop working in multi-user mode"
        );
        assert!(
            !shadowsocks_udp_echoes(port, &single_keys, udp_echo_addr, 13, 3, b"stale-udp").await,
            "single-key UDP packets must stop working in multi-user mode"
        );

        reloader
            .reload_from_json(&cfg(None).to_string())
            .await
            .unwrap();
        assert!(
            shadowsocks_tcp_accepts(port, &single_keys, b"single-again").await,
            "single-key TCP must work after multi -> single reload"
        );
        assert!(
            shadowsocks_udp_echoes(
                port,
                &single_keys,
                udp_echo_addr,
                14,
                4,
                b"single-again-udp"
            )
            .await,
            "single-key UDP must work after multi -> single reload"
        );
        assert!(
            !shadowsocks_tcp_accepts(port, &multi_keys, b"stale-multi-tcp").await,
            "multi-user TCP credentials must stop working in single-key mode"
        );
        assert!(
            !shadowsocks_udp_echoes(port, &multi_keys, udp_echo_addr, 15, 5, b"stale-multi-udp")
                .await,
            "multi-user UDP packets must stop working in single-key mode"
        );

        udp_echo_task.abort();
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_port_list_binds_tcp_and_udp_on_every_port() {
        let _log = crate::log::test_log_guard();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "ss",
                "listen": "127.0.0.1",
                "port": format!("{first},{second}"),
                "protocol": "shadowsocks",
                "settings": {
                    "method": "chacha20-ietf-poly1305",
                    "password": "test-password",
                    "network": "tcp,udp",
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg).await;
        for port in [first, second] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("Shadowsocks TCP listener must be up");
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
                "Shadowsocks UDP listener must own port {port}"
            );
        }

        reloader.reload_from_json(&cfg.to_string()).await.unwrap();
        for port in [first, second] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("Shadowsocks TCP listener must survive a reload");
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
                "Shadowsocks UDP listener must survive a reload on port {port}"
            );
        }
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn failed_shadowsocks_multi_port_reload_keeps_old_listener_and_api_user() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let _log = crate::log::test_log_guard();
        let server = STANDARD.encode([1u8; 16]);
        let config_user = STANDARD.encode([2u8; 16]);
        let dynamic_key = STANDARD.encode([3u8; 16]);
        let method = crate::ss2022::Method::Aes128;
        let first = loop {
            let port = free_tcp_port();
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                break port;
            }
        };
        let cfg = |ports: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss", "listen": "127.0.0.1", "port": ports,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm", "password": server.clone(),
                        "network": "tcp,udp",
                        "clients": [{"password": config_user.clone(), "email": "u@test"}],
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            })
        };
        let (reloader, state, _backend) = start_reloader_from_json(&cfg(&first.to_string())).await;

        let dynamic =
            crate::shadowsocks::Client::modern(method, "dyn@test".to_owned(), dynamic_key).unwrap();
        let dynamic_id = dynamic.id();
        let users = state
            .shadowsocks
            .read()
            .unwrap()
            .get("ss")
            .cloned()
            .expect("initial Shadowsocks inbound");
        users.write().unwrap().insert(dynamic_id, dynamic);

        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let error = reloader
            .reload_from_json(&cfg(&format!("{first},{occupied_port}")).to_string())
            .await
            .expect_err("the occupied new TCP port must fail the reload");
        let message = format!("{error:#}");
        assert!(message.contains("Address already in use"), "{message}");
        assert!(
            message.contains("prepare Shadowsocks inbound 'ss'"),
            "{message}"
        );
        let probe = TcpStream::connect(("127.0.0.1", first))
            .await
            .expect("a failed reload must keep the old Shadowsocks TCP listener bound");
        drop(probe);
        assert!(
            std::net::UdpSocket::bind(("127.0.0.1", first)).is_err(),
            "a failed reload must keep the old Shadowsocks UDP listener bound"
        );
        let live = state
            .shadowsocks
            .read()
            .unwrap()
            .get("ss")
            .cloned()
            .expect("the old Shadowsocks state must survive a failed prepare");
        assert!(live.read().unwrap().contains_key(&dynamic_id));

        drop(occupied);
        reloader
            .reload_from_json(&cfg(&format!("{first},{occupied_port}")).to_string())
            .await
            .unwrap();
        let live = state
            .shadowsocks
            .read()
            .unwrap()
            .get("ss")
            .cloned()
            .expect("reloaded Shadowsocks inbound");
        assert!(
            live.read().unwrap().contains_key(&dynamic_id),
            "API user must survive the successful replacement too"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn hysteria_password_rotation_closes_old_sessions_and_accepts_only_new_auth() {
        let _log = crate::log::test_log_guard();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let (cert, key, der) = make_self_signed_pem("hy-rotate.test");
        let pem = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
        let port = loop {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                break port;
            }
        };
        let cfg = |auth: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "hy",
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "hysteria",
                    "settings": {"version": 2, "clients": []},
                    "streamSettings": {
                        "network": "hysteria",
                        "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificate": pem(&cert),
                            "key": pem(&key),
                            "usage": "encipherment",
                        }]},
                        "hysteriaSettings": {"version": 2, "auth": auth},
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg("old-hy-password")).await;
        let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
        let crypto = crate::quic::client_crypto(
            vec![pin.as_ref().try_into().unwrap()],
            || Ok(Vec::new()),
            b"h3",
        )
        .unwrap();
        let outbounds: Vec<crate::egress::Outbound> =
            serde_json::from_value(serde_json::json!([{"tag": "direct", "protocol": "freedom"}]))
                .unwrap();
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            None,
            None,
        )
        .unwrap();
        let target = crate::routing::Target::socket(echo_addr);
        let outbound = |auth: &str| {
            crate::hysteria_out::Outbound::new(crate::hysteria_out::Settings {
                server: crate::routing::Target::socket(SocketAddr::from(([127, 0, 0, 1], port))),
                name: "hy-rotate.test".into(),
                auth: auth.into(),
                crypto: crypto.clone(),
                params: crate::quic::Params::default(),
                fingerprint: None,
                mask: crate::udpmask::UdpMask::default(),
                mark: 0,
                device: String::new(),
                strategy: crate::address::Strategy::default(),
            })
            .unwrap()
        };

        let old = outbound("old-hy-password");
        let mut stream = old.tcp(&router, &target).await.unwrap();
        stream.write_all(b"before-hy-rotation").await.unwrap();
        let mut echoed = [0u8; 18];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"before-hy-rotation");

        reloader
            .reload_from_json(&cfg("new-hy-password").to_string())
            .await
            .unwrap();
        let mut trailing = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut trailing)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!("old Hysteria stream still delivered {n} bytes after rotation"),
            Err(_) => panic!("old Hysteria session survived the password change"),
        }

        let stale = tokio::time::timeout(
            Duration::from_secs(5),
            outbound("old-hy-password").tcp(&router, &target),
        )
        .await;
        assert!(
            !matches!(stale, Ok(Ok(_))),
            "the old Hysteria password must no longer authenticate"
        );

        let fresh = outbound("new-hy-password");
        let mut stream = fresh.tcp(&router, &target).await.unwrap();
        stream.write_all(b"after-hy-rotation").await.unwrap();
        let mut echoed = [0u8; 17];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"after-hy-rotation");
        drop(stream);
        fresh.reset_connections();
        old.reset_connections();
        reloader.stop_all().await;
        echo_task.abort();
    }

    /// A unique filesystem Unix socket path removed on drop.
    #[cfg(unix)]
    struct TestUnixSocket(std::path::PathBuf);

    #[cfg(unix)]
    impl TestUnixSocket {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "xrust-v4309-{label}-{}.sock",
                uuid::Uuid::new_v4().simple()
            ));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        fn listen(&self, mode: &str) -> String {
            format!("{},{}", self.0.display(), mode)
        }

        fn mode(&self) -> u32 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::symlink_metadata(&self.0)
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        }

        async fn reachable(&self) -> bool {
            matches!(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::UnixStream::connect(&self.0),
                )
                .await,
                Ok(Ok(_stream))
            )
        }
    }

    #[cfg(unix)]
    impl Drop for TestUnixSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[cfg(unix)]
    fn unix_vless_config(tag: &str, listen: &str, user: uuid::Uuid) -> serde_json::Value {
        serde_json::json!({
            "inbounds": [{
                "tag": tag,
                "listen": listen,
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": user.to_string(), "email": "unix@test"}],
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": "/"},
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_vless_reload_rebinds_after_mode_change() {
        let _log = crate::log::test_log_guard();
        let socket = TestUnixSocket::new("mode");
        let user = uuid::Uuid::new_v4();
        let (reloader, state, _backend) =
            start_reloader_from_json(&unix_vless_config("unix-in", &socket.listen("0660"), user))
                .await;
        assert_eq!(socket.mode(), 0o660);
        assert!(
            socket.reachable().await,
            "initial Unix listener is not reachable"
        );

        reloader
            .reload_from_json(
                &unix_vless_config("unix-in", &socket.listen("0600"), user).to_string(),
            )
            .await
            .expect("reload changing a live Unix socket mode must rebind it after stopping the old listener");
        assert_eq!(
            socket.mode(),
            0o600,
            "new socket permissions were not applied"
        );
        assert!(
            socket.reachable().await,
            "the recreated Unix listener must accept connections on the same path"
        );
        assert!(state.inbounds.read().unwrap().contains_key("unix-in"));
        reloader.stop_all().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_vless_tag_rename_reuses_the_path_after_old_listener_stops() {
        let _log = crate::log::test_log_guard();
        let socket = TestUnixSocket::new("rename");
        let user = uuid::Uuid::new_v4();
        let (reloader, state, _backend) =
            start_reloader_from_json(&unix_vless_config("unix-old", &socket.listen("0660"), user))
                .await;
        assert!(
            socket.reachable().await,
            "initial Unix listener is not reachable"
        );

        let summary = reloader
            .reload_from_json(
                &unix_vless_config("unix-new", &socket.listen("0660"), user).to_string(),
            )
            .await
            .expect("renaming a tag while keeping its Unix path must reuse the path");
        assert_eq!(summary.inbounds_removed, 1);
        assert_eq!(summary.inbounds_added, 1);
        let inbounds = state.inbounds.read().unwrap();
        assert!(!inbounds.contains_key("unix-old"));
        assert!(inbounds.contains_key("unix-new"));
        drop(inbounds);
        assert!(
            socket.reachable().await,
            "renamed Unix listener is not reachable"
        );
        reloader.stop_all().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_vless_reload_fails_early_on_foreign_path_and_keeps_old_listener() {
        let _log = crate::log::test_log_guard();
        let old_socket = TestUnixSocket::new("old");
        let foreign_socket = TestUnixSocket::new("foreign");
        let user = uuid::Uuid::new_v4();
        let (reloader, state, _backend) = start_reloader_from_json(&unix_vless_config(
            "unix-in",
            &old_socket.listen("0660"),
            user,
        ))
        .await;
        // Another process owns the destination path. Its live socket must not
        // be unlinked as stale, and phase 1 must reject the reload before the
        // working old listener is stopped.
        let _foreign = std::os::unix::net::UnixListener::bind(&foreign_socket.0).unwrap();
        let error = reloader
            .reload_from_json(
                &unix_vless_config("unix-in", &foreign_socket.listen("0600"), user).to_string(),
            )
            .await
            .expect_err("binding a path owned by another process must fail the reload");
        let message = format!("{error:#}");
        assert!(
            message.contains("in use") || message.contains("Address already in use"),
            "{message}"
        );
        assert_eq!(
            old_socket.mode(),
            0o660,
            "old socket mode must be unchanged"
        );
        assert!(
            old_socket.reachable().await,
            "a failed reload must keep the old Unix listener serving"
        );
        assert!(state.inbounds.read().unwrap().contains_key("unix-in"));
        assert!(
            foreign_socket.0.exists(),
            "the foreign listener's socket path must not be removed"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn stop_all_keeps_quic_endpoints_open_for_the_drain() {
        use futures_util::poll;

        let _log = crate::log::test_log_guard();
        let (cert, key, _) = make_self_signed_pem("hy.test");
        let pem = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "hy", "listen": "127.0.0.1", "port": port,
                "protocol": "hysteria",
                "settings": {"version": 2, "clients": []},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "certificate": pem(&cert), "key": pem(&key),
                        "usage": "encipherment"}]},
                    "hysteriaSettings": {"version": 2},
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg).await;
        let endpoints = reloader.stop_all().await;
        assert_eq!(endpoints.len(), 1, "the Hysteria endpoint was not returned");
        let mut accept = Box::pin(endpoints[0].accept());
        assert!(
            poll!(accept.as_mut()).is_pending(),
            "stop_all closed the QUIC endpoint before the drain"
        );
    }

    #[tokio::test]
    async fn a_failed_multi_port_reload_keeps_the_retained_port_listening() {
        let _log = crate::log::test_log_guard();
        let retained = free_tcp_port();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let user = uuid::Uuid::new_v4();
        let cfg = |ports: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "vless",
                    "listen": "127.0.0.1",
                    "port": ports,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user.to_string(), "email": "u@test"}],
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            })
        };
        let (reloader, _state, _backend) =
            start_reloader_from_json(&cfg(&retained.to_string())).await;
        let error = reloader
            .reload_from_json(&cfg(&format!("{retained},{occupied_port}")).to_string())
            .await
            .expect_err("the occupied new port must fail the reload");
        assert!(
            format!("{error:#}").contains("Address already in use"),
            "unexpected reload error: {error:#}"
        );
        TcpStream::connect(("127.0.0.1", retained))
            .await
            .expect("a failed reload must keep the retained port listening");
        drop(occupied);
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn vless_and_local_port_lists_bind_every_port_across_reload() {
        let _log = crate::log::test_log_guard();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let third = free_tcp_port();
        let fourth = free_tcp_port();
        let user = uuid::Uuid::new_v4();
        let cfg = serde_json::json!({
            "inbounds": [
                {
                    "tag": "vless",
                    "listen": "127.0.0.1",
                    "port": format!("{first},{second}"),
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": user.to_string(), "email": "u@test"}],
                    },
                },
                {
                    "tag": "local",
                    "listen": "127.0.0.1",
                    "port": format!("{third},{fourth}"),
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                },
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let (reloader, _state, _backend) = start_reloader_from_json(&cfg).await;
        for port in [first, second, third, fourth] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("every listener must be up");
        }

        reloader.reload_from_json(&cfg.to_string()).await.unwrap();
        for port in [first, second, third, fourth] {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("every listener must survive a reload");
        }
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn hot_reload_keeps_api_added_vless_user_and_unchanged_dokodemo() {
        let _log = crate::log::test_log_guard();
        let vless_port = free_tcp_port();
        let doko_port = free_tcp_port();
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let cfg_user = uuid::Uuid::new_v4();
        let api_user = uuid::Uuid::new_v4();
        let cfg = serde_json::json!({
            "inbounds": [
                {
                    "tag": "vless-main",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": cfg_user.to_string(), "email": "cfg@test"}]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                    "tag": "doko",
                    "listen": "127.0.0.1",
                    "port": doko_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": echo_addr.ip().to_string(),
                        "port": echo_addr.port(),
                        "network": "tcp"
                    }
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, state, _backend) = start_reloader_from_json(&cfg).await;
        let users = state
            .inbounds
            .read()
            .unwrap()
            .get("vless-main")
            .cloned()
            .unwrap();
        // Simulate gRPC AddUser.
        let added = crate::state::User::new("api@test".into(), "")
            .unwrap()
            .with_id(api_user);
        users
            .write()
            .unwrap()
            .insert(crate::state::user_key(api_user), added.clone());
        let doko_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, doko_port));
        let mut held = TcpStream::connect(doko_addr).await.unwrap();
        assert_echo(&mut held, b"before").await;

        let summary = reloader.reload_value(cfg.clone()).await.unwrap();
        assert_eq!(summary.inbounds_removed, 0);
        assert_eq!(
            summary.inbounds_added, 0,
            "unchanged dokodemo must not be recreated"
        );
        assert!(
            users
                .read()
                .unwrap()
                .contains_key(&crate::state::user_key(api_user)),
            "API-added user must survive a reload"
        );
        assert!(
            users
                .read()
                .unwrap()
                .contains_key(&crate::state::user_key(cfg_user))
        );
        let pending = tokio::time::timeout(Duration::from_millis(100), added.revoked())
            .await
            .is_err();
        assert!(pending, "API-added user must not be cancelled");
        assert_echo(&mut held, b"after").await;

        reloader.stop_all().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn reload_prunes_removed_users_absent_from_new_config() {
        let _log = crate::log::test_log_guard();
        let vless_port = free_tcp_port();
        let keep_user = uuid::Uuid::new_v4();
        let removed_still_in_cfg = uuid::Uuid::new_v4();
        let removed_dropped_from_cfg = uuid::Uuid::new_v4();

        let make_cfg = |clients: serde_json::Value| {
            serde_json::json!({
                "inbounds": [
                    {
                        "tag": "vless-prune",
                        "listen": "127.0.0.1",
                        "port": vless_port,
                        "protocol": "vless",
                        "settings": {
                            "decryption": "none",
                            "clients": clients
                        },
                        "streamSettings": {"network": "tcp", "security": "none"}
                    }
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })
        };

        let initial_cfg = make_cfg(serde_json::json!([
            {"id": keep_user.to_string(), "email": "keep@test"},
            {"id": removed_still_in_cfg.to_string(), "email": "still@test"},
            {"id": removed_dropped_from_cfg.to_string(), "email": "drop@test"}
        ]));
        let (reloader, state, _backend) = start_reloader_from_json(&initial_cfg).await;

        let key_keep = crate::state::user_key(keep_user);
        let key_still = crate::state::user_key(removed_still_in_cfg);
        let key_drop = crate::state::user_key(removed_dropped_from_cfg);

        // Simulate gRPC RemoveUser for both `removed_still_in_cfg` and `removed_dropped_from_cfg`.
        {
            let users = state
                .inbounds
                .read()
                .unwrap()
                .get("vless-prune")
                .cloned()
                .unwrap();
            let mut guard = users.write().unwrap();
            guard.remove(&key_still);
            guard.remove(&key_drop);
        }
        {
            let mut removed = state.removed_users.write().unwrap();
            let set = removed.entry("vless-prune".to_owned()).or_default();
            set.insert(key_still);
            set.insert(key_drop);
        }

        // Reload 1: `removed_dropped_from_cfg` is no longer in the config;
        // `removed_still_in_cfg` is still listed in the config so it stays suppressed.
        let reload1_cfg = make_cfg(serde_json::json!([
            {"id": keep_user.to_string(), "email": "keep@test"},
            {"id": removed_still_in_cfg.to_string(), "email": "still@test"}
        ]));
        reloader.reload_value(reload1_cfg).await.unwrap();

        {
            let users = state
                .inbounds
                .read()
                .unwrap()
                .get("vless-prune")
                .cloned()
                .unwrap();
            let guard = users.read().unwrap();
            assert!(guard.contains_key(&key_keep));
            assert!(
                !guard.contains_key(&key_still),
                "tombstoned user still in config must not be resurrected"
            );
            assert!(!guard.contains_key(&key_drop));
        }
        {
            let removed = state.removed_users.read().unwrap();
            let set = removed
                .get("vless-prune")
                .expect("still-present tombstoned user should remain tracked");
            assert!(set.contains(&key_still));
            assert!(
                !set.contains(&key_drop),
                "UUID dropped from config must be pruned from removed_users"
            );
        }

        // Reload 2: `removed_still_in_cfg` is now also gone from config -> outer map entry removed.
        let reload2_cfg = make_cfg(serde_json::json!([
            {"id": keep_user.to_string(), "email": "keep@test"}
        ]));
        reloader.reload_value(reload2_cfg).await.unwrap();
        assert!(
            !state
                .removed_users
                .read()
                .unwrap()
                .contains_key("vless-prune"),
            "empty removed_users tag entry must be pruned after reload"
        );

        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn lazy_subsystems_start_only_when_configured_and_teardown_on_reload() {
        let base_cfg = serde_json::json!({
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let (reloader, _state, backend) = start_reloader_from_json(&base_cfg).await;
        let Backend::Native(router) = backend.as_ref() else {
            panic!("expected native router");
        };

        // 1. Lazy startup: none of the optional subsystems are started when absent.
        assert!(
            !reloader.has_running_observatory().await,
            "observatory must not start when absent in config"
        );
        assert!(
            !reloader.has_running_srs_updater().await,
            "srs updater must not start when no remote rule_set is configured"
        );
        assert!(
            reloader.metrics_listen_addr().await.is_none(),
            "metrics listener must not start when absent in config"
        );
        assert!(
            router.fakedns().is_none(),
            "fakedns must not be initialized when absent in config"
        );

        // 2. Hot reload adding observatory, remote srs rule_set, fakedns, and metrics.
        let metrics_port = free_tcp_port();
        let full_cfg = serde_json::json!({
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "observatory": {
                "subjectSelector": ["direct"],
                "probeInterval": "60s"
            },
            "fakedns": {
                "ipPool": "198.18.0.0/24",
                "poolSize": 16
            },
            "metrics": {
                "listen": format!("127.0.0.1:{metrics_port}")
            },
            "routing": {
                "ruleSet": [
                    {
                        "tag": "remote-test",
                        "type": "remote",
                        "url": "http://127.0.0.1:1/nonexistent.srs",
                        "updateInterval": "24h"
                    }
                ]
            }
        });
        reloader.reload_value(full_cfg).await.unwrap();

        assert!(
            reloader.has_running_observatory().await,
            "observatory must start when added on reload"
        );
        assert!(
            reloader.has_running_srs_updater().await,
            "srs updater must start when remote rule_set is added on reload"
        );
        let bound_metrics = reloader
            .metrics_listen_addr()
            .await
            .expect("metrics listener must start when added on reload");
        assert_eq!(bound_metrics.port(), metrics_port);
        assert!(
            TcpStream::connect(bound_metrics).await.is_ok(),
            "metrics listener must accept TCP connections"
        );
        assert!(
            router.fakedns().is_some(),
            "fakedns must be active when added on reload"
        );

        // 3. Hot reload removing all optional subsystems cleanly tears them down.
        reloader.reload_value(base_cfg).await.unwrap();

        assert!(
            !reloader.has_running_observatory().await,
            "observatory must be torn down when removed on reload"
        );
        assert!(
            !reloader.has_running_srs_updater().await,
            "srs updater must be torn down when remote rule_set is removed on reload"
        );
        assert!(
            reloader.metrics_listen_addr().await.is_none(),
            "metrics listener must be torn down when removed on reload"
        );
        assert!(
            TcpStream::connect(bound_metrics).await.is_err(),
            "metrics listener port must be closed after teardown"
        );
        assert!(
            router.fakedns().is_none(),
            "fakedns must be cleared when removed on reload"
        );

        reloader.stop_all().await;
    }
}
