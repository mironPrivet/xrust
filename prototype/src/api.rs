use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use prost::Message;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::net::UnixListener;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio_stream::wrappers::UnixListenerStream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::backend::Backend;
use crate::go_router::TORRENT_OUTBOUND;
use crate::routing::{Outbound, RoutingEvent, RuleConfig, StringList};
use crate::state::{DynamicInbound, State, User as Client, Users, VISION, read_counter, user_key};
use crate::webhook::WebhookConfig;

pub(crate) mod handler {
    tonic::include_proto!("xray.app.proxyman.command");
}

pub(crate) mod stats {
    tonic::include_proto!("xray.app.stats.command");
}

pub(crate) mod routing {
    tonic::include_proto!("xray.app.router.command");
}

pub(crate) mod logger {
    tonic::include_proto!("xray.app.log.command");
}

pub(crate) mod reload_api {
    tonic::include_proto!("xrust.app.config.command");
}

mod reflection_v1 {
    tonic::include_proto!("grpc.reflection.v1");
}

mod reflection_v1alpha {
    tonic::include_proto!("grpc.reflection.v1alpha");
}

use handler::handler_service_server::HandlerServiceServer;
use handler::{handler_service_server::HandlerService, *};
use logger::logger_service_server::{LoggerService, LoggerServiceServer};
use logger::{RestartLoggerRequest, RestartLoggerResponse};
use reload_api::config_service_server::{ConfigService, ConfigServiceServer};
use reload_api::{ReloadConfigRequest, ReloadConfigResponse};
use routing::routing_service_server::RoutingService;
use routing::routing_service_server::RoutingServiceServer;
use stats::stats_service_server::StatsServiceServer;
use stats::{stats_service_server::StatsService, *};

const DESCRIPTOR_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xrust_descriptor.bin"));

const REFLECTED_SERVICES: &[&str] = &[
    "xray.app.proxyman.command.HandlerService",
    "xray.app.router.command.RoutingService",
    "xray.app.stats.command.StatsService",
    "xray.app.log.command.LoggerService",
    "xrust.app.config.command.ConfigService",
    "grpc.reflection.v1.ServerReflection",
    "grpc.reflection.v1alpha.ServerReflection",
];

#[derive(Clone)]
struct Api {
    state: Arc<State>,
    backend: Arc<Backend>,
    reloader: Option<Arc<crate::reload::ConfigReloader>>,
    host_tun: Option<Arc<crate::embed::HostTun>>,
}

impl Api {
    fn alter_shadowsocks(
        &self,
        users: &crate::shadowsocks::Users,
        modern: Option<crate::shadowsocks::ModernInfo>,
        operation: TypedMessage,
    ) -> Result<Response<AlterInboundResponse>, Status> {
        let mut users = users.write().unwrap();
        // Xray: the 2022 relay server is not a UserManager.
        if modern.is_some_and(crate::shadowsocks::ModernInfo::is_relay)
            || users.values().any(|client| client.is_relay())
        {
            return Err(Status::unimplemented(
                "Shadowsocks 2022 relay inbound does not support user changes",
            ));
        }
        // Single-key AES-2022 and ChaCha-2022 authenticate the server key, not
        // a mutable user list. Removing the sole built-in client would break
        // the listener, and an added client would never be used.
        if modern.is_some_and(|info| !info.supports_user_management()) {
            return Err(Status::unimplemented(
                "Shadowsocks 2022 single-user inbound does not support user changes",
            ));
        }
        match operation.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let user = decode::<AddUserOperation>(&operation.value)?
                    .user
                    .ok_or_else(|| Status::invalid_argument("user missing"))?;
                let account = user
                    .account
                    .ok_or_else(|| Status::invalid_argument("account missing"))?;
                let expected = match modern {
                    Some(_) => crate::ss2022::ACCOUNT_TYPE,
                    None => crate::shadowsocks::ACCOUNT_TYPE,
                };
                if account.r#type != expected || user.level != 0 {
                    return Err(Status::unimplemented(
                        "unsupported Shadowsocks account settings",
                    ));
                }
                let client = match modern {
                    Some(info) => crate::shadowsocks::Client::modern(
                        info.method(),
                        user.email,
                        decode::<crate::shadowsocks::ModernAccount>(&account.value)?.key,
                    ),
                    None => crate::shadowsocks::Client::from_account(
                        user.email,
                        decode(&account.value)?,
                    ),
                }
                .map_err(|_| Status::invalid_argument("invalid Shadowsocks account"))?;
                let mut client = client;
                client.user = client.user.with_dynamic();
                // Xray validator.go: emails are compared case-insensitively.
                let same_email = || users.keys_with_email(&client.user.email, true);
                if same_email().any(|id| users[id].same_key(&client)) {
                    return Ok(Response::new(AlterInboundResponse {}));
                }
                let secret = crate::state::Account::secret(&client).unwrap_or_default();
                if users.contains_key(&client.id())
                    || same_email().next().is_some()
                    || users
                        .keys_with_secret(secret)
                        .iter()
                        .any(|id| users[id].same_key(&client))
                {
                    return Err(Status::already_exists("user already exists"));
                }
                users.insert(client.id(), client);
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let email = decode::<RemoveUserOperation>(&operation.value)?.email;
                require_remove_email(&email)?;
                // Xray validator.go: emails are matched case-insensitively.
                let removed = users
                    .keys_with_email(&email, true)
                    .next()
                    .map(|id| (*id, users[id].user.email.clone()));
                if let Some((id, stored)) = removed {
                    if let Some(client) = users.remove(&id) {
                        client.user.cancel();
                    }
                    drop(users);
                    self.state.stats.remove_user(&stored);
                }
            }
            _ => return Err(Status::unimplemented("unsupported inbound operation")),
        }
        Ok(Response::new(AlterInboundResponse {}))
    }

    async fn forward(&self, tag: &str, kind: &str, value: Vec<u8>) -> Result<(), Status> {
        if let Some(router) = self.backend.go() {
            handler::handler_service_client::HandlerServiceClient::new(router.channel.clone())
                .alter_inbound(AlterInboundRequest {
                    tag: tag.to_owned(),
                    operation: Some(TypedMessage {
                        r#type: kind.to_owned(),
                        value,
                    }),
                })
                .await
                .map_err(|status| {
                    Status::new(status.code(), "routing companion rejected inbound update")
                })?;
        }
        Ok(())
    }

    fn alter_hysteria(
        &self,
        users: &crate::hysteria::Users,
        op: TypedMessage,
    ) -> Result<Response<AlterInboundResponse>, Status> {
        use crate::hysteria::{Account, Client};
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let user = decode::<AddUserOperation>(&op.value)?
                    .user
                    .ok_or_else(|| Status::invalid_argument("user missing"))?;
                let typed = user
                    .account
                    .ok_or_else(|| Status::invalid_argument("account missing"))?;
                if typed.r#type != crate::hysteria::ACCOUNT_TYPE || user.level != 0 {
                    return Err(Status::unimplemented(
                        "only Hysteria accounts are supported",
                    ));
                }
                let client = Client::new(decode::<Account>(&typed.value)?.auth, user.email)
                    .map_err(|_| Status::invalid_argument("invalid account"))?;
                let mut client = client;
                client.user = client.user.with_dynamic();
                let key = Client::key(&client.auth);
                let mut users = users.write().unwrap();
                if users.get(&key).is_some_and(|old| {
                    old.user.email.eq_ignore_ascii_case(&client.user.email)
                        && old.auth == client.auth
                }) {
                    return Ok(Response::new(AlterInboundResponse {}));
                }
                if users.contains_key(&key)
                    || !client.user.email.is_empty()
                        && users
                            .keys_with_email(&client.user.email, true)
                            .next()
                            .is_some()
                {
                    return Err(Status::already_exists("user already exists"));
                }
                users.insert(key, client);
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let email = decode::<RemoveUserOperation>(&op.value)?.email;
                require_remove_email(&email)?;
                let mut users = users.write().unwrap();
                let keys: Vec<String> = users.keys_with_email(&email, true).cloned().collect();
                let mut removed = Vec::new();
                for key in keys {
                    if let Some(client) = users.remove(&key) {
                        removed.push(client.user.email.clone());
                        client.user.cancel();
                    }
                }
                drop(users);
                for email in removed {
                    self.state.stats.remove_user(&email);
                }
            }
            _ => return Err(Status::unimplemented("unsupported inbound operation")),
        }
        Ok(Response::new(AlterInboundResponse {}))
    }

    fn is_removed(&self, tag: &str) -> bool {
        self.state.removed_inbounds.read().unwrap().contains(tag)
    }

    fn is_inbound_active(&self, tag: &str) -> bool {
        if self
            .state
            .dynamic_inbounds
            .read()
            .unwrap()
            .contains_key(tag)
        {
            return true;
        }
        if self.is_removed(tag) {
            return false;
        }
        self.state.inbounds.read().unwrap().contains_key(tag)
            || self.state.shadowsocks.read().unwrap().contains_key(tag)
            || self.state.hysteria.read().unwrap().contains_key(tag)
    }

    fn inbound(&self, tag: &str) -> Result<Arc<Users>, Status> {
        if let Some(users) = self
            .state
            .dynamic_inbounds
            .read()
            .unwrap()
            .get(tag)
            .and_then(|d| d.users.clone())
        {
            return Ok(users);
        }
        if self.is_removed(tag) {
            return Err(Status::not_found("unknown inbound"));
        }
        self.state
            .inbounds
            .read()
            .unwrap()
            .get(tag)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown inbound"))
    }

    fn shadowsocks_inbound(
        &self,
        tag: &str,
    ) -> Option<(
        Arc<crate::shadowsocks::Users>,
        Option<crate::shadowsocks::ModernInfo>,
    )> {
        if let Some(dyn_in) = self.state.dynamic_inbounds.read().unwrap().get(tag)
            && let Some(users) = &dyn_in.ss_users
        {
            return Some((users.clone(), dyn_in.ss2022));
        }
        if self.is_removed(tag) {
            return None;
        }
        let ss = self.state.shadowsocks.read().unwrap();
        let ss2022 = self.state.ss2022.read().unwrap();
        ss.get(tag).map(|u| (u.clone(), ss2022.get(tag).copied()))
    }
}

/// Untagged inbounds are kept under private keys, as Xray keeps them outside
/// the tag-addressed handler list. The API must not let a caller address those
/// keys directly.
fn api_visible_tag(tag: &str) -> Result<(), Status> {
    if tag.starts_with(crate::state::INTERNAL_TAG_PREFIX) {
        return Err(Status::not_found("unknown inbound"));
    }
    Ok(())
}

/// Why a Shadowsocks inbound may not expose its internal credentials as an
/// API user list. Relays carry destinations, and single-key 2022 listeners
/// hold one built-in server credential that is not a manageable user.
fn shadowsocks_user_listing_error(
    users: &crate::shadowsocks::Users,
    modern: Option<crate::shadowsocks::ModernInfo>,
) -> Option<Status> {
    if modern.is_some_and(crate::shadowsocks::ModernInfo::is_relay)
        || users
            .read()
            .unwrap()
            .values()
            .any(|client| client.is_relay())
    {
        return Some(Status::unimplemented(
            "Shadowsocks 2022 relay inbound does not support user listing",
        ));
    }
    if modern.is_some_and(|info| !info.supports_user_management()) {
        return Some(Status::unimplemented(
            "Shadowsocks 2022 single-user inbound does not support user listing",
        ));
    }
    None
}

/// Xray's `Del` validators refuse an empty email; `GetInboundUsers` uses it
/// only as "all users", and that convention must not delete anybody.
fn require_remove_email(email: &str) -> Result<(), Status> {
    if email.trim().is_empty() {
        return Err(Status::invalid_argument("email must not be empty"));
    }
    Ok(())
}

impl Api {
    async fn remove_listener(
        &self,
        tag: String,
    ) -> Result<Response<RemoveInboundResponse>, Status> {
        let _guard = self.state.mutations.lock().await;
        let dynamic = self.state.dynamic_inbounds.write().unwrap().remove(&tag);
        let is_dynamic = dynamic.is_some();
        let mut users_to_cancel: Vec<Arc<Users>> = Vec::new();
        let mut ss_to_cancel: Vec<Arc<crate::shadowsocks::Users>> = Vec::new();
        if let Some(dynamic) = dynamic {
            if let Some(users) = dynamic.users {
                users_to_cancel.push(users);
            }
            if let Some(users) = dynamic.ss_users {
                ss_to_cancel.push(users);
            }
        }
        if let Some(users) = self.state.inbounds.read().unwrap().get(&tag).cloned() {
            users_to_cancel.push(users);
        }
        if let Some(users) = self.state.shadowsocks.read().unwrap().get(&tag).cloned() {
            ss_to_cancel.push(users);
        }
        let hysteria = self.state.hysteria.read().unwrap().get(&tag).cloned();
        let stopped = match &self.reloader {
            Some(reloader) => reloader.stop_inbound(&tag).await,
            None => false,
        };
        let existed = is_dynamic
            || stopped
            || !users_to_cancel.is_empty()
            || !ss_to_cancel.is_empty()
            || hysteria.is_some();
        if !existed {
            return Err(Status::not_found("unknown inbound"));
        }
        for users in users_to_cancel {
            for user in users.read().unwrap().values() {
                user.cancel();
            }
        }
        for users in ss_to_cancel {
            for client in users.read().unwrap().values() {
                client.user.cancel();
            }
        }
        if let Some(users) = hysteria {
            for client in users.read().unwrap().values() {
                client.user.cancel();
            }
        }
        self.state.removed_users.write().unwrap().remove(&tag);
        if !is_dynamic {
            // A configured inbound is still in the file, so a later reload
            // starts it again; until then ListInbounds must hide it.
            self.state.removed_inbounds.write().unwrap().insert(tag);
        }
        if let Backend::Native(router) = self.backend.as_ref() {
            router.prune_vless_portals(&self.state);
        }
        Ok(Response::new(RemoveInboundResponse {}))
    }
}

fn build_server(api: Api) -> tonic::transport::server::Router {
    tonic::transport::Server::builder()
        .add_service(HandlerServiceServer::new(api.clone()))
        .add_service(RoutingServiceServer::new(api.clone()))
        .add_service(StatsServiceServer::new(api.clone()))
        .add_service(LoggerServiceServer::new(api.clone()))
        .add_service(ConfigServiceServer::new(api.clone()))
        .add_service(
            reflection_v1::server_reflection_server::ServerReflectionServer::new(api.clone()),
        )
        .add_service(reflection_v1alpha::server_reflection_server::ServerReflectionServer::new(api))
}

pub(crate) enum Listener {
    Tcp(tokio::net::TcpListener),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Unix(UnixListener),
}

impl Listener {
    pub(crate) async fn bind_tcp(address: std::net::SocketAddr) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("bind gRPC API on {address}"))?;
        Ok(Self::Tcp(listener))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn bind_unix(name: &str) -> Result<Self> {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;

        let name = name
            .strip_prefix('@')
            .context("API listen must be an abstract Unix socket")?;
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        let listener = std::os::unix::net::UnixListener::bind_addr(&address)
            .context("bind abstract gRPC API socket")?;
        listener.set_nonblocking(true)?;
        Ok(Self::Unix(UnixListener::from_std(listener)?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn bind_unix(_name: &str) -> Result<Self> {
        anyhow::bail!("gRPC API abstract Unix socket is supported only on Linux and Android")
    }

    pub(crate) async fn serve(
        self,
        state: Arc<State>,
        backend: Arc<Backend>,
        reloader: Option<Arc<crate::reload::ConfigReloader>>,
        host_tun: Option<Arc<crate::embed::HostTun>>,
    ) -> Result<()> {
        let server = build_server(Api {
            state,
            backend,
            reloader,
            host_tun,
        });
        match self {
            Self::Tcp(listener) => {
                let address = listener.local_addr()?;
                crate::log::info("app/commander", &format!("gRPC API listening on {address}"));
                let incoming =
                    TcpListenerStream::new(listener)
                        .then(accept_backoff)
                        .map(|accepted| {
                            // Match tonic Server::serve's TCP_NODELAY default.
                            if let Ok(stream) = &accepted {
                                let _ = stream.set_nodelay(true);
                            }
                            accepted
                        });
                server.serve_with_incoming(incoming).await?;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Unix(listener) => {
                // Abstract sockets have no filesystem permissions: require the core's UID.
                let uid = unsafe { libc::geteuid() };
                let incoming = UnixListenerStream::new(listener)
                    .then(accept_backoff)
                    .filter_map(move |accepted| match accepted {
                        Ok(stream) if stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) => {
                            Some(Ok(stream))
                        }
                        Ok(_) => None,
                        Err(error) => Some(Err(error)),
                    });
                server.serve_with_incoming(incoming).await?;
            }
        }
        Ok(())
    }
}

async fn accept_backoff<T>(accepted: std::io::Result<T>) -> std::io::Result<T> {
    // tonic retries a failed accept at once; EMFILE would spin a core.
    if accepted.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    accepted
}

pub async fn serve_tcp_with_reloader(
    address: std::net::SocketAddr,
    state: Arc<State>,
    backend: Arc<Backend>,
    reloader: Option<Arc<crate::reload::ConfigReloader>>,
) -> Result<()> {
    Listener::bind_tcp(address)
        .await?
        .serve(state, backend, reloader, None)
        .await
}

#[cfg(test)]
pub(crate) async fn serve_tcp_listener(
    listener: tokio::net::TcpListener,
    state: Arc<State>,
    backend: Arc<Backend>,
) -> Result<()> {
    let reloader = Arc::new(crate::reload::ConfigReloader::new(
        Vec::new(),
        state.clone(),
        backend.clone(),
        Arc::new(crate::cert_reload::CertReloader::new()),
    ));
    Listener::Tcp(listener)
        .serve(state, backend, Some(reloader), None)
        .await
}

#[allow(dead_code)]
pub async fn serve(name: String, state: Arc<State>, backend: Arc<Backend>) -> Result<()> {
    serve_with_reloader(name, state, backend, None).await
}

pub async fn serve_with_reloader(
    name: String,
    state: Arc<State>,
    backend: Arc<Backend>,
    reloader: Option<Arc<crate::reload::ConfigReloader>>,
) -> Result<()> {
    Listener::bind_unix(&name)?
        .serve(state, backend, reloader, None)
        .await
}

/// Starts the configured management API server(s) according to `api_mode`.
///
/// Defaults to Xray gRPC (`ApiMode::XrayGrpc`). When `api_mode` selects
/// Clash REST (`"clash"` / `"rest"`) or `"both"`, spawns `crate::api_clash::serve`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_configured(
    api_mode: crate::api_clash::ApiMode,
    grpc_socket: Option<String>,
    grpc_tcp: Option<std::net::SocketAddr>,
    clash_config: Option<crate::api_clash::ClashApiConfig>,
    state: Arc<State>,
    backend: Arc<Backend>,
    reloader: Option<Arc<crate::reload::ConfigReloader>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut clash_task = None;
    if api_mode.enable_clash_rest() {
        let cfg = clash_config.unwrap_or_default();
        let clash_state = Arc::new(crate::api_clash::ClashApiState::new(None));
        let rx = shutdown.clone();
        clash_task = Some(tokio::spawn(async move {
            crate::api_clash::serve(cfg, clash_state, rx).await
        }));
    }

    if api_mode.enable_xray_grpc() {
        if let Some(socket) = grpc_socket {
            serve_with_reloader(socket, state, backend, reloader).await?;
        } else if let Some(addr) = grpc_tcp {
            serve_tcp_with_reloader(addr, state, backend, reloader).await?;
        } else if let Some(task) = clash_task.take() {
            task.await.context("Clash API task panicked")??;
        }
    } else if let Some(task) = clash_task.take() {
        task.await.context("Clash API task panicked")??;
    }

    Ok(())
}

#[tonic::async_trait]
impl LoggerService for Api {
    async fn restart_logger(
        &self,
        _request: Request<RestartLoggerRequest>,
    ) -> Result<Response<RestartLoggerResponse>, Status> {
        crate::log::restart().map_err(|err| Status::internal(err.to_string()))?;
        Ok(Response::new(RestartLoggerResponse {}))
    }
}

#[tonic::async_trait]
impl ConfigService for Api {
    async fn reload_config(
        &self,
        request: Request<ReloadConfigRequest>,
    ) -> Result<Response<ReloadConfigResponse>, Status> {
        let reloader = self
            .reloader
            .as_ref()
            .ok_or_else(|| Status::unavailable("config reloader not attached"))?;
        let req = request.into_inner();
        let result = if !req.config_json.is_empty() {
            match &self.host_tun {
                Some(tun) => tun.reload_json(reloader, &req.config_json).await,
                None => reloader.reload_from_json(&req.config_json).await,
            }
        } else if !req.config_paths.is_empty() {
            if self.host_tun.is_some() {
                return Err(Status::failed_precondition(
                    "reload an embedded host TUN with config_json, not config_paths",
                ));
            }
            reloader.reload_from_paths(&req.config_paths).await
        } else {
            reloader.reload_from_disk().await
        };
        match result {
            Ok(summary) => Ok(Response::new(ReloadConfigResponse {
                reloaded: true,
                message: "ok".to_owned(),
                inbounds_added: summary.inbounds_added,
                inbounds_updated: summary.inbounds_updated,
                inbounds_removed: summary.inbounds_removed,
                certs_reloaded: summary.certs_reloaded,
            })),
            Err(err) => Err(Status::invalid_argument(format!("{err:#}"))),
        }
    }
}

/// Minimal protobuf representations of `xray.app.router.Config` / `RoutingRule`
/// for `RoutingService.AddRule`.
///
/// Two wire schemas are in use for domain and IP conditions: current Xray wraps
/// them in `common.geodata.DomainRule` / `IPRule` oneofs, while Remnawave Node's
/// SDK still sends the flat `app.router.Domain` / `GeoIP`. The conditions are
/// kept as raw bytes and told apart in `pb_domain` / `pb_ip`.
#[derive(Clone, PartialEq, prost::Message)]
struct PbDomain {
    #[prost(int32, tag = "1")]
    r#type: i32,
    #[prost(string, tag = "2")]
    value: String,
}

/// `DomainRule.custom`, or the value of a legacy keyword `Domain`.
#[derive(Clone, PartialEq, prost::Message)]
struct PbCustomDomain {
    #[prost(bytes = "vec", tag = "2")]
    custom: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbGeoSiteRule {
    #[prost(bytes = "vec", tag = "1")]
    geosite: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbGeoSite {
    #[prost(string, tag = "1")]
    file: String,
    #[prost(string, tag = "2")]
    code: String,
    #[prost(string, tag = "3")]
    attrs: String,
}

/// Current `CIDR`; read as a `CIDRRule`, `ip` holds the nested `CIDR` and
/// `prefix` the reverse flag.
#[derive(Clone, PartialEq, prost::Message)]
struct PbCidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

/// `IPRule { geoip = 1, custom = 2 }` or legacy
/// `GeoIP { country_code = 1, cidr = 2, reverse_match = 3 }`.
#[derive(Clone, PartialEq, prost::Message)]
struct PbIpEntry {
    #[prost(bytes = "vec", tag = "1")]
    geoip: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    cidr: Vec<Vec<u8>>,
    #[prost(bool, tag = "3")]
    reverse_match: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbGeoIp {
    #[prost(string, tag = "1")]
    file: String,
    #[prost(string, tag = "2")]
    code: String,
    #[prost(bool, tag = "3")]
    reverse_match: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbWebhook {
    #[prost(string, tag = "1")]
    url: String,
    #[prost(uint32, tag = "2")]
    deduplication: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbPortRange {
    #[prost(uint32, tag = "1")]
    from: u32,
    #[prost(uint32, tag = "2")]
    to: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbPortList {
    #[prost(repeated, message, tag = "1")]
    range: Vec<PbPortRange>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum PbAddress {
    #[prost(bytes, tag = "1")]
    Ip(Vec<u8>),
    #[prost(string, tag = "2")]
    Domain(String),
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbIpOrDomain {
    #[prost(oneof = "PbAddress", tags = "1, 2")]
    address: Option<PbAddress>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbUser {
    #[prost(uint32, tag = "1")]
    level: u32,
    #[prost(string, tag = "2")]
    email: String,
    #[prost(message, optional, tag = "3")]
    account: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbVlessAccount {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(string, tag = "2")]
    flow: String,
    #[prost(string, tag = "3")]
    encryption: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbVlessFallback {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    alpn: String,
    #[prost(string, tag = "3")]
    path: String,
    #[prost(string, tag = "4")]
    r#type: String,
    #[prost(string, tag = "5")]
    dest: String,
    #[prost(uint64, tag = "6")]
    xver: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbVlessInbound {
    #[prost(message, repeated, tag = "1")]
    users: Vec<PbUser>,
    #[prost(message, repeated, tag = "2")]
    fallbacks: Vec<PbVlessFallback>,
    #[prost(string, tag = "3")]
    decryption: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSsAccount {
    #[prost(string, tag = "1")]
    password: String,
    #[prost(int32, tag = "2")]
    cipher_type: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSsInbound {
    #[prost(message, repeated, tag = "1")]
    users: Vec<PbUser>,
    #[prost(int32, repeated, tag = "2")]
    network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSs2022Server {
    #[prost(string, tag = "1")]
    method: String,
    #[prost(string, tag = "2")]
    key: String,
    #[prost(string, tag = "3")]
    email: String,
    #[prost(int32, tag = "4")]
    _level: i32,
    #[prost(int32, repeated, tag = "5")]
    network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSs2022MultiUser {
    #[prost(string, tag = "1")]
    method: String,
    #[prost(string, tag = "2")]
    key: String,
    #[prost(message, repeated, tag = "3")]
    users: Vec<PbUser>,
    #[prost(int32, repeated, tag = "4")]
    network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSs2022Account {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSs2022RelayDestination {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(message, optional, tag = "2")]
    address: Option<PbIpOrDomain>,
    #[prost(uint32, tag = "3")]
    port: u32,
    #[prost(string, tag = "4")]
    email: String,
    #[prost(int32, tag = "5")]
    level: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSs2022Relay {
    #[prost(string, tag = "1")]
    method: String,
    #[prost(string, tag = "2")]
    key: String,
    #[prost(message, repeated, tag = "3")]
    destinations: Vec<PbSs2022RelayDestination>,
    #[prost(int32, repeated, tag = "4")]
    network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbDokodemo {
    #[prost(message, optional, tag = "1")]
    rewrite_address: Option<PbIpOrDomain>,
    #[prost(uint32, tag = "2")]
    rewrite_port: u32,
    #[prost(map = "string, string", tag = "3")]
    port_map: HashMap<String, String>,
    #[prost(bool, tag = "5")]
    follow_redirect: bool,
    #[prost(int32, repeated, tag = "7")]
    allowed_networks: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSocksServer {
    #[prost(int32, tag = "1")]
    auth_type: i32,
    #[prost(map = "string, string", tag = "2")]
    accounts: HashMap<String, String>,
    #[prost(bool, tag = "4")]
    udp_enabled: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbHttpServer {
    #[prost(map = "string, string", tag = "2")]
    accounts: HashMap<String, String>,
    #[prost(bool, tag = "3")]
    _allow_transparent: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSniffing {
    #[prost(bool, tag = "1")]
    enabled: bool,
    #[prost(string, repeated, tag = "2")]
    destination_override: Vec<String>,
    #[prost(bool, tag = "4")]
    metadata_only: bool,
    #[prost(bool, tag = "5")]
    route_only: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbSocketConfig {
    #[prost(int32, tag = "1")]
    mark: i32,
    #[prost(int32, tag = "2")]
    tfo: i32,
    #[prost(int32, tag = "3")]
    tproxy: i32,
    #[prost(bool, tag = "7")]
    accept_proxy_protocol: bool,
    #[prost(int32, tag = "8")]
    domain_strategy: i32,
    #[prost(int32, tag = "10")]
    tcp_keep_alive_interval: i32,
    #[prost(int32, tag = "11")]
    tcp_keep_alive_idle: i32,
    #[prost(string, tag = "12")]
    tcp_congestion: String,
    #[prost(string, tag = "13")]
    interface: String,
    #[prost(bool, tag = "14")]
    v6only: bool,
    #[prost(int32, tag = "15")]
    tcp_window_clamp: i32,
    #[prost(int32, tag = "16")]
    tcp_user_timeout: i32,
    #[prost(int32, tag = "17")]
    tcp_max_seg: i32,
    #[prost(bool, tag = "19")]
    tcp_mptcp: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbTransportConfig {
    #[prost(string, tag = "3")]
    protocol_name: String,
    #[prost(message, optional, tag = "2")]
    settings: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbTcpConfig {
    #[prost(message, optional, tag = "2")]
    header_settings: Option<TypedMessage>,
    #[prost(bool, tag = "3")]
    accept_proxy_protocol: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbStreamConfig {
    #[prost(string, tag = "5")]
    protocol_name: String,
    #[prost(message, repeated, tag = "2")]
    transport_settings: Vec<PbTransportConfig>,
    #[prost(string, tag = "3")]
    security_type: String,
    #[prost(message, repeated, tag = "4")]
    _security_settings: Vec<TypedMessage>,
    #[prost(message, optional, tag = "6")]
    socket_settings: Option<PbSocketConfig>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbReceiverConfig {
    #[prost(message, optional, tag = "1")]
    port_list: Option<PbPortList>,
    #[prost(message, optional, tag = "2")]
    listen: Option<PbIpOrDomain>,
    #[prost(message, optional, tag = "3")]
    stream_settings: Option<PbStreamConfig>,
    #[prost(bool, tag = "4")]
    _receive_original_destination: bool,
    #[prost(message, optional, tag = "6")]
    sniffing_settings: Option<PbSniffing>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbRoutingRule {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "12")]
    balancing_tag: String,
    #[prost(string, tag = "19")]
    rule_tag: String,
    #[prost(bytes = "vec", repeated, tag = "2")]
    domain: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "10")]
    ip: Vec<Vec<u8>>,
    #[prost(message, optional, tag = "14")]
    port_list: Option<PbPortList>,
    #[prost(repeated, int32, tag = "13")]
    networks: Vec<i32>,
    #[prost(bytes = "vec", repeated, tag = "11")]
    source_ip: Vec<Vec<u8>>,
    #[prost(message, optional, tag = "16")]
    source_port_list: Option<PbPortList>,
    #[prost(repeated, string, tag = "7")]
    user_email: Vec<String>,
    #[prost(repeated, string, tag = "8")]
    inbound_tag: Vec<String>,
    #[prost(repeated, string, tag = "9")]
    protocol: Vec<String>,
    #[prost(bytes = "vec", repeated, tag = "17")]
    local_ip: Vec<Vec<u8>>,
    #[prost(message, optional, tag = "18")]
    local_port_list: Option<PbPortList>,
    #[prost(message, optional, tag = "20")]
    vless_route_list: Option<PbPortList>,
    #[prost(message, optional, tag = "22")]
    webhook: Option<PbWebhook>,
    #[prost(map = "string, string", tag = "15")]
    attributes: HashMap<String, String>,
    // Conditions without protobuf AddRule support, read only to reject them.
    #[prost(string, repeated, tag = "21")]
    process: Vec<String>,
    #[prost(string, repeated, tag = "23")]
    local_os: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PbRouterConfig {
    #[prost(repeated, message, tag = "2")]
    rule: Vec<PbRoutingRule>,
    // Read only to reject: balancers cannot be added at runtime.
    #[prost(bytes = "vec", repeated, tag = "3")]
    balancing_rule: Vec<Vec<u8>>,
}

fn pb_ports_to_json(list: Option<PbPortList>) -> serde_json::Value {
    let Some(list) = list else {
        return serde_json::Value::Null;
    };
    if list.range.is_empty() {
        return serde_json::Value::Null;
    }
    let parts: Vec<String> = list
        .range
        .into_iter()
        .map(|r| {
            if r.from == r.to {
                r.from.to_string()
            } else {
                format!("{}-{}", r.from, r.to)
            }
        })
        .collect();
    serde_json::Value::String(parts.join(","))
}

fn pb_invalid(what: &str) -> Status {
    Status::invalid_argument(format!("invalid protobuf router config: {what}"))
}

fn pb_decode<M: Message + Default>(bytes: &[u8], what: &str) -> Result<M, Status> {
    M::decode(bytes).map_err(|_| pb_invalid(what))
}

/// A geodata reference in the `geosite:code` / `ext:file:code` config syntax.
fn pb_geo_ref(kind: &str, file: &str, code: &str) -> String {
    if file.is_empty() || file.strip_suffix(".dat") == Some(kind) {
        format!("{kind}:{code}")
    } else {
        format!("ext:{file}:{code}")
    }
}

/// One IP condition as config matchers. It never returns an empty list: an
/// empty condition would be ignored by the router and widen the rule.
fn pb_ip(bytes: &[u8]) -> Result<Vec<String>, Status> {
    let entry: PbIpEntry = pb_decode(bytes, "IP rule")?;
    let negate = |reverse: bool| if reverse { "!" } else { "" };
    let mut out = Vec::new();
    for raw in &entry.cidr {
        let mut cidr: PbCidr = pb_decode(raw, "CIDR")?;
        let mut reverse = entry.reverse_match;
        // A nested `CIDR` message is never 4 or 16 bytes long.
        if !matches!(cidr.ip.len(), 4 | 16) {
            reverse = cidr.prefix != 0;
            cidr = pb_decode(&cidr.ip, "CIDR rule")?;
        }
        let ip = if let Ok(octets) = <[u8; 4]>::try_from(cidr.ip.as_slice()) {
            IpAddr::from(octets)
        } else if let Ok(octets) = <[u8; 16]>::try_from(cidr.ip.as_slice()) {
            IpAddr::from(octets)
        } else {
            return Err(pb_invalid("CIDR address length"));
        };
        out.push(format!("{}{ip}/{}", negate(reverse), cidr.prefix));
    }
    if !out.is_empty() {
        return Ok(out);
    }
    // `GeoIPRule` starts with a field key; a legacy country code never does.
    let (file, code, reverse) = if matches!(entry.geoip.first(), Some(0x0a | 0x12)) {
        let rule: PbGeoIp = pb_decode(&entry.geoip, "GeoIP rule")?;
        (rule.file, rule.code, rule.reverse_match)
    } else {
        let code = String::from_utf8(entry.geoip).map_err(|_| pb_invalid("GeoIP code"))?;
        (String::new(), code, entry.reverse_match)
    };
    if code.is_empty() {
        return Err(pb_invalid("empty IP rule"));
    }
    Ok(vec![format!(
        "{}{}",
        negate(reverse),
        pb_geo_ref("geoip", &file, &code)
    )])
}

/// One domain condition as a config matcher.
fn pb_domain(bytes: &[u8]) -> Result<String, Status> {
    let domain: PbDomain = match bytes.first() {
        // Legacy `Domain`, which starts with its type.
        Some(0x08) => pb_decode(bytes, "domain")?,
        Some(0x0a) => {
            let rule: PbGeoSiteRule = pb_decode(bytes, "domain rule")?;
            let site: PbGeoSite = pb_decode(&rule.geosite, "GeoSite rule")?;
            if site.code.is_empty() {
                return Err(pb_invalid("empty GeoSite code"));
            }
            let mut matcher = pb_geo_ref("geosite", &site.file, &site.code);
            if !site.attrs.is_empty() {
                matcher = format!("{matcher}@{}", site.attrs);
            }
            return Ok(matcher);
        }
        Some(0x12) => {
            let rule: PbCustomDomain = pb_decode(bytes, "domain rule")?;
            // `DomainRule.custom` nests a `Domain`; a legacy keyword is text.
            if matches!(rule.custom.first(), Some(0x08 | 0x12)) {
                pb_decode(&rule.custom, "custom domain")?
            } else {
                PbDomain {
                    r#type: 0,
                    value: String::from_utf8(rule.custom).map_err(|_| pb_invalid("domain"))?,
                }
            }
        }
        _ => return Err(pb_invalid("empty domain rule")),
    };
    if domain.value.is_empty() {
        return Err(pb_invalid("empty domain value"));
    }
    let kind = match domain.r#type {
        0 => "keyword",
        1 => "regexp",
        2 => "domain",
        3 => "full",
        _ => return Err(pb_invalid("domain type")),
    };
    Ok(format!("{kind}:{}", domain.value))
}

fn pb_ips_to_list(rules: &[Vec<u8>]) -> Result<StringList, Status> {
    let mut out = Vec::new();
    for rule in rules {
        out.extend(pb_ip(rule)?);
    }
    Ok(StringList(out))
}

fn decode_add_rules(typed: routing::TypedMessage) -> Result<Vec<RuleConfig>, Status> {
    let is_json = typed.r#type.eq_ignore_ascii_case("json")
        || typed.r#type.contains("json")
        || typed
            .value
            .first()
            .is_some_and(|b| matches!(*b, b'{' | b'['));
    if is_json {
        let val: serde_json::Value = serde_json::from_slice(&typed.value)
            .map_err(|err| Status::invalid_argument(format!("invalid JSON rule config: {err}")))?;
        if let Some(rules_val) = val.get("rules") {
            return serde_json::from_value(rules_val.clone())
                .map_err(|err| Status::invalid_argument(format!("invalid rules JSON: {err}")));
        }
        if val.is_array() {
            return serde_json::from_value(val)
                .map_err(|err| Status::invalid_argument(format!("invalid rules array: {err}")));
        }
        let single: RuleConfig = serde_json::from_value(val)
            .map_err(|err| Status::invalid_argument(format!("invalid rule JSON: {err}")))?;
        return Ok(vec![single]);
    }
    let pb_cfg = PbRouterConfig::decode(typed.value.as_slice())
        .map_err(|_| Status::invalid_argument("invalid protobuf router config"))?;
    if !pb_cfg.balancing_rule.is_empty() {
        return Err(Status::unimplemented(
            "balancing rules are not supported in AddRule",
        ));
    }
    let mut rules = Vec::with_capacity(pb_cfg.rule.len());
    for r in pb_cfg.rule {
        if !r.process.is_empty() {
            return Err(Status::invalid_argument(
                "process rule condition is not supported in protobuf AddRule",
            ));
        }
        let mut nets = Vec::new();
        for n in r.networks {
            match n {
                2 => nets.push("tcp"),
                3 => nets.push("udp"),
                _ => return Err(pb_invalid("network")),
            }
        }
        let mut rc = RuleConfig::default();
        rc.kind = "field".to_owned();
        rc.rule_tag = r.rule_tag;
        rc.domain = StringList(
            r.domain
                .iter()
                .map(|d| pb_domain(d))
                .collect::<Result<_, _>>()?,
        );
        rc.ip = pb_ips_to_list(&r.ip)?;
        rc.network = nets.join(",");
        rc.port = pb_ports_to_json(r.port_list);
        rc.source_port = pb_ports_to_json(r.source_port_list);
        rc.local_port = pb_ports_to_json(r.local_port_list);
        rc.inbound_tag = StringList(r.inbound_tag);
        rc.user = StringList(r.user_email);
        rc.protocol = StringList(r.protocol);
        rc.outbound_tag = r.tag;
        rc.balancer_tag = r.balancing_tag;
        rc.source = pb_ips_to_list(&r.source_ip)?;
        rc.local_ip = pb_ips_to_list(&r.local_ip)?;
        rc.webhook = r
            .webhook
            .map(|hook| WebhookConfig::new(hook.url, hook.deduplication.into()));
        rc.vless_route = pb_ports_to_json(r.vless_route_list);
        if !r.attributes.is_empty() {
            let map: serde_json::Map<String, serde_json::Value> = r
                .attributes
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect();
            rc.attrs = Some(serde_json::Value::Object(map));
        }
        rc.local_os = StringList(r.local_os);
        rules.push(rc);
    }
    Ok(rules)
}

fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn bytes_to_ip(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        Some(IpAddr::V4(std::net::Ipv4Addr::from(v4)))
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        Some(IpAddr::V6(std::net::Ipv6Addr::from(v6)))
    } else {
        None
    }
}

fn network_from_proto(net: i32) -> String {
    match net {
        2 => "tcp".to_owned(),
        3 => "udp".to_owned(),
        4 => "unix".to_owned(),
        _ => String::new(),
    }
}

fn network_to_proto(net: &str) -> i32 {
    if net.eq_ignore_ascii_case("tcp") {
        2
    } else if net.eq_ignore_ascii_case("udp") {
        3
    } else if net.eq_ignore_ascii_case("unix") {
        4
    } else {
        0
    }
}

fn event_from_proto(ctx: routing::RoutingContext) -> RoutingEvent {
    RoutingEvent {
        inbound_tag: ctx.inbound_tag,
        network: network_from_proto(ctx.network),
        source_ips: ctx
            .source_i_ps
            .iter()
            .filter_map(|b| bytes_to_ip(b))
            .collect(),
        target_ips: ctx
            .target_i_ps
            .iter()
            .filter_map(|b| bytes_to_ip(b))
            .collect(),
        source_port: ctx.source_port as u16,
        target_port: ctx.target_port as u16,
        target_domain: ctx.target_domain,
        protocol: ctx.protocol,
        user: ctx.user,
        user_level: 0,
        attributes: ctx.attributes,
        outbound_group_tags: ctx.outbound_group_tags,
        outbound_tag: ctx.outbound_tag,
        local_ips: ctx
            .local_i_ps
            .iter()
            .filter_map(|b| bytes_to_ip(b))
            .collect(),
        local_port: ctx.local_port as u16,
        vless_route: ctx.vless_route as u16,
    }
}

fn event_to_proto(event: &RoutingEvent, selectors: &[String]) -> routing::RoutingContext {
    let all = selectors.is_empty();
    let want = |prefix: &str| {
        all || selectors
            .iter()
            .any(|s| s == prefix || prefix.starts_with(s.as_str()))
    };
    routing::RoutingContext {
        inbound_tag: if want("inbound") {
            event.inbound_tag.clone()
        } else {
            String::new()
        },
        network: if want("network") {
            network_to_proto(&event.network)
        } else {
            0
        },
        source_i_ps: if want("ip_source") {
            event.source_ips.iter().copied().map(ip_to_bytes).collect()
        } else {
            Vec::new()
        },
        target_i_ps: if want("ip_target") {
            event.target_ips.iter().copied().map(ip_to_bytes).collect()
        } else {
            Vec::new()
        },
        source_port: if want("port_source") {
            u32::from(event.source_port)
        } else {
            0
        },
        target_port: if want("port_target") {
            u32::from(event.target_port)
        } else {
            0
        },
        target_domain: if want("domain") {
            event.target_domain.clone()
        } else {
            String::new()
        },
        protocol: if want("protocol") {
            event.protocol.clone()
        } else {
            String::new()
        },
        user: if want("user") {
            event.user.clone()
        } else {
            String::new()
        },
        attributes: if want("attributes") {
            event.attributes.clone()
        } else {
            HashMap::new()
        },
        outbound_group_tags: if want("outbound_group") {
            event.outbound_group_tags.clone()
        } else {
            Vec::new()
        },
        outbound_tag: if want("outbound") {
            event.outbound_tag.clone()
        } else {
            String::new()
        },
        local_i_ps: if want("ip_local") || all {
            event.local_ips.iter().copied().map(ip_to_bytes).collect()
        } else {
            Vec::new()
        },
        local_port: if want("port_local") || all {
            u32::from(event.local_port)
        } else {
            0
        },
        vless_route: if all { u32::from(event.vless_route) } else { 0 },
    }
}

#[tonic::async_trait]
impl RoutingService for Api {
    type SubscribeRoutingStatsStream =
        Pin<Box<dyn Stream<Item = Result<routing::RoutingContext, Status>> + Send + 'static>>;

    async fn subscribe_routing_stats(
        &self,
        request: Request<routing::SubscribeRoutingStatsRequest>,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        let selectors = request.into_inner().field_selectors;
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented(
                "routing stats subscription requires native router",
            ));
        };
        let mut rx = router.subscribe_routing_events();
        let (tx, out_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    res = rx.recv() => match res {
                        Ok(event) => {
                            let msg = event_to_proto(&event, &selectors);
                            if tx.send(Ok(msg)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn test_route(
        &self,
        request: Request<routing::TestRouteRequest>,
    ) -> Result<Response<routing::RoutingContext>, Status> {
        let req = request.into_inner();
        let ctx = req
            .routing_context
            .ok_or_else(|| Status::invalid_argument("routing_context missing"))?;
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented("test route requires native router"));
        };
        let event = event_from_proto(ctx);
        let result = router
            .test_route(event, req.publish_result)
            .await
            .map_err(|err| Status::internal(err.to_string()))?;
        Ok(Response::new(event_to_proto(&result, &req.field_selectors)))
    }

    async fn add_rule(
        &self,
        request: Request<routing::AddRuleRequest>,
    ) -> Result<Response<routing::AddRuleResponse>, Status> {
        let req = request.into_inner();
        let config = req
            .config
            .ok_or_else(|| Status::invalid_argument("config missing"))?;
        if !matches!(self.backend.as_ref(), Backend::Native(_)) {
            return Err(Status::unimplemented("add rule requires native router"));
        }
        let rules = decode_add_rules(config)?;
        let backend = self.backend.clone();
        let should_append = req.should_append;
        tokio::task::spawn_blocking(move || {
            let Backend::Native(router) = backend.as_ref() else {
                unreachable!();
            };
            router.add_rules(rules, should_append)
        })
        .await
        .map_err(|err| Status::internal(format!("add rule task failed: {err}")))?
        .map_err(|err| Status::invalid_argument(err.to_string()))?;
        Ok(Response::new(routing::AddRuleResponse {}))
    }

    async fn remove_rule(
        &self,
        request: Request<routing::RemoveRuleRequest>,
    ) -> Result<Response<routing::RemoveRuleResponse>, Status> {
        let rule_tag = request.into_inner().rule_tag;
        if let Backend::Native(router) = self.backend.as_ref() {
            // Xray: only an empty tag is an error; removing an unknown one is OK.
            if rule_tag.is_empty() {
                return Err(Status::invalid_argument("empty tag name!"));
            }
            let _ = router.remove_rule(&rule_tag);
            return Ok(Response::new(routing::RemoveRuleResponse {}));
        }
        let router = self.backend.go().expect("Go backend");
        routing::routing_service_client::RoutingServiceClient::new(router.channel.clone())
            .remove_rule(routing::RemoveRuleRequest { rule_tag })
            .await
            .map_err(|status| Status::new(status.code(), status.message()))
    }

    async fn list_rule(
        &self,
        _request: Request<routing::ListRuleRequest>,
    ) -> Result<Response<routing::ListRuleResponse>, Status> {
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented("list rule requires native router"));
        };
        let rules = router
            .list_rules()
            .into_iter()
            .map(|(tag, rule_tag)| routing::ListRuleItem { tag, rule_tag })
            .collect();
        Ok(Response::new(routing::ListRuleResponse { rules }))
    }

    async fn get_balancer_info(
        &self,
        request: Request<routing::GetBalancerInfoRequest>,
    ) -> Result<Response<routing::GetBalancerInfoResponse>, Status> {
        let tag = request.into_inner().tag;
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented(
                "balancer info requires native router",
            ));
        };
        let (override_target, principle_tags) = router
            .balancer_info(&tag)
            .map_err(|err| Status::not_found(err.to_string()))?;
        Ok(Response::new(routing::GetBalancerInfoResponse {
            balancer: Some(routing::BalancerMsg {
                r#override: Some(routing::OverrideInfo {
                    target: override_target.unwrap_or_default(),
                }),
                principle_target: Some(routing::PrincipleTargetInfo {
                    tag: principle_tags,
                }),
            }),
        }))
    }

    async fn override_balancer_target(
        &self,
        request: Request<routing::OverrideBalancerTargetRequest>,
    ) -> Result<Response<routing::OverrideBalancerTargetResponse>, Status> {
        let req = request.into_inner();
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented(
                "balancer override requires native router",
            ));
        };
        router
            .override_balancer_target(&req.balancer_tag, &req.target)
            .map_err(|err| Status::invalid_argument(err.to_string()))?;
        Ok(Response::new(routing::OverrideBalancerTargetResponse {}))
    }
}

const VLESS_INBOUND_TYPE: &str = "xray.proxy.vless.inbound.Config";
const SHADOWSOCKS_INBOUND_TYPE: &str = "xray.proxy.shadowsocks.ServerConfig";
const SHADOWSOCKS_2022_INBOUND_TYPE: &str = "xray.proxy.shadowsocks_2022.ServerConfig";
const SHADOWSOCKS_2022_MULTI_INBOUND_TYPE: &str =
    "xray.proxy.shadowsocks_2022.MultiUserServerConfig";
const SHADOWSOCKS_2022_RELAY_INBOUND_TYPE: &str = "xray.proxy.shadowsocks_2022.RelayServerConfig";
const DOKODEMO_INBOUND_TYPE: &str = "xray.proxy.dokodemo.Config";
const SOCKS_INBOUND_TYPE: &str = "xray.proxy.socks.ServerConfig";
const HTTP_INBOUND_TYPE: &str = "xray.proxy.http.ServerConfig";

struct DynamicInboundConfig {
    tag: String,
    raw: serde_json::Value,
    receiver_type: String,
    receiver_value: Vec<u8>,
    proxy_type: String,
    proxy_value: Vec<u8>,
}

fn dynamic_inbound_error(error: anyhow::Error) -> Status {
    let message = format!("{error:#}");
    if message.contains("already exists") {
        Status::already_exists(message)
    } else {
        Status::invalid_argument(message)
    }
}

fn pb_ip_or_domain(value: &PbIpOrDomain) -> Result<String, Status> {
    match value.address.as_ref() {
        Some(PbAddress::Ip(ip)) => {
            if let Ok(octets) = <[u8; 4]>::try_from(ip.as_slice()) {
                Ok(IpAddr::from(octets).to_string())
            } else if let Ok(octets) = <[u8; 16]>::try_from(ip.as_slice()) {
                Ok(IpAddr::from(octets).to_string())
            } else {
                Err(Status::invalid_argument("invalid receiver listen address"))
            }
        }
        Some(PbAddress::Domain(domain)) => Ok(domain.clone()),
        None => Err(Status::invalid_argument("receiver listen address missing")),
    }
}

/// A receiver `PortList` in the same syntax the JSON config parser accepts.
fn pb_receiver_port(list: &PbPortList) -> Result<String, Status> {
    if list.range.is_empty() {
        return Err(Status::invalid_argument("receiver port list is empty"));
    }
    let mut parts = Vec::with_capacity(list.range.len());
    for range in &list.range {
        if range.from == 0
            || range.from > u32::from(u16::MAX)
            || range.to > u32::from(u16::MAX)
            || range.from > range.to
        {
            return Err(Status::invalid_argument("invalid receiver port"));
        }
        parts.push(if range.from == range.to {
            range.from.to_string()
        } else {
            format!("{}-{}", range.from, range.to)
        });
    }
    Ok(parts.join(","))
}

fn pb_sockopt_json(sock: &PbSocketConfig) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    let mut number = |key: &str, value: i32| {
        if value != 0 {
            out.insert(key.to_owned(), serde_json::json!(value));
        }
    };
    number("mark", sock.mark);
    number("tcpFastOpen", sock.tfo);
    number("tcpKeepAliveInterval", sock.tcp_keep_alive_interval);
    number("tcpKeepAliveIdle", sock.tcp_keep_alive_idle);
    number("tcpWindowClamp", sock.tcp_window_clamp);
    number("tcpUserTimeout", sock.tcp_user_timeout);
    number("tcpMaxSeg", sock.tcp_max_seg);
    if sock.tproxy != 0 {
        out.insert(
            "tproxy".to_owned(),
            serde_json::json!(if sock.tproxy == 2 {
                "redirect"
            } else {
                "tproxy"
            }),
        );
    }
    if sock.domain_strategy != 0 {
        let strategy = match sock.domain_strategy {
            1 => "UseIP",
            2 => "UseIPv4",
            3 => "UseIPv6",
            4 => "UseIPv4v6",
            5 => "UseIPv6v4",
            6 => "ForceIP",
            7 => "ForceIPv4",
            8 => "ForceIPv6",
            9 => "ForceIPv4v6",
            10 => "ForceIPv6v4",
            _ => "AsIs",
        };
        out.insert("domainStrategy".to_owned(), serde_json::json!(strategy));
    }
    if !sock.tcp_congestion.is_empty() {
        out.insert(
            "tcpCongestion".to_owned(),
            serde_json::json!(sock.tcp_congestion),
        );
    }
    if !sock.interface.is_empty() {
        out.insert("interface".to_owned(), serde_json::json!(sock.interface));
    }
    if sock.v6only {
        out.insert("v6only".to_owned(), serde_json::json!(true));
    }
    if sock.accept_proxy_protocol {
        out.insert("acceptProxyProtocol".to_owned(), serde_json::json!(true));
    }
    if sock.tcp_mptcp {
        out.insert("tcpMptcp".to_owned(), serde_json::json!(true));
    }
    serde_json::Value::Object(out)
}

fn pb_sniffing_json(sniffing: &PbSniffing) -> serde_json::Value {
    serde_json::json!({
        "enabled": sniffing.enabled,
        "destOverride": sniffing.destination_override,
        "metadataOnly": sniffing.metadata_only,
        "routeOnly": sniffing.route_only,
    })
}

fn pb_stream_json(stream: &PbStreamConfig) -> Result<serde_json::Value, Status> {
    if !stream.security_type.is_empty() && !stream.security_type.eq_ignore_ascii_case("none") {
        return Err(Status::unimplemented(format!(
            "dynamic inbound receiver settings with security {:?} are not supported; \
             pass the full inbound JSON in proxy_settings",
            stream.security_type
        )));
    }
    let network = if stream.protocol_name.is_empty() {
        "tcp"
    } else {
        stream.protocol_name.as_str()
    };
    if !matches!(network, "tcp" | "raw") {
        return Err(Status::unimplemented(format!(
            "dynamic inbound receiver transport {network:?} is not supported yet; \
             pass the full inbound JSON in proxy_settings"
        )));
    }
    let mut out = serde_json::Map::new();
    for transport in &stream.transport_settings {
        if !matches!(transport.protocol_name.as_str(), "tcp" | "raw") {
            return Err(Status::unimplemented(format!(
                "dynamic inbound receiver transport {:?} is not supported yet",
                transport.protocol_name
            )));
        }
        let Some(settings) = transport.settings.as_ref() else {
            continue;
        };
        let tcp = PbTcpConfig::decode(settings.value.as_slice())
            .map_err(|_| Status::invalid_argument("invalid TCP transport settings"))?;
        if let Some(header) = &tcp.header_settings
            && !header.r#type.is_empty()
            && !header.r#type.contains("noop")
        {
            return Err(Status::unimplemented(
                "dynamic inbound TCP header obfuscation is not supported yet",
            ));
        }
        if tcp.accept_proxy_protocol {
            out.insert(
                "tcpSettings".to_owned(),
                serde_json::json!({"acceptProxyProtocol": true}),
            );
        }
    }
    if let Some(sock) = &stream.socket_settings {
        out.insert("sockopt".to_owned(), pb_sockopt_json(sock));
    }
    Ok(serde_json::Value::Object(out))
}

fn pb_receiver_json(receiver: &PbReceiverConfig) -> Result<serde_json::Value, Status> {
    let mut out = serde_json::Map::new();
    if let Some(list) = &receiver.port_list {
        out.insert(
            "port".to_owned(),
            serde_json::json!(pb_receiver_port(list)?),
        );
    }
    if let Some(listen) = &receiver.listen {
        let address = pb_ip_or_domain(listen)?;
        if address.trim().is_empty() {
            return Err(Status::invalid_argument(
                "receiver listen address must not be empty",
            ));
        }
        out.insert("listen".to_owned(), serde_json::json!(address));
    }
    if let Some(stream) = &receiver.stream_settings {
        out.insert("streamSettings".to_owned(), pb_stream_json(stream)?);
    }
    if let Some(sniffing) = &receiver.sniffing_settings {
        out.insert("sniffing".to_owned(), pb_sniffing_json(sniffing));
    }
    Ok(serde_json::Value::Object(out))
}

fn decode_receiver(
    receiver_type: &str,
    receiver_value: &[u8],
) -> Result<Option<PbReceiverConfig>, Status> {
    if receiver_type.is_empty() {
        if receiver_value.is_empty() {
            return Ok(None);
        }
        return Err(Status::invalid_argument(
            "receiver settings have no protobuf type",
        ));
    }
    if receiver_type.ends_with("PortList") {
        let list = PbPortList::decode(receiver_value)
            .map_err(|_| Status::invalid_argument("invalid receiver port list"))?;
        return Ok(Some(PbReceiverConfig {
            port_list: Some(list),
            ..Default::default()
        }));
    }
    if receiver_type.ends_with("ReceiverConfig") {
        let config = PbReceiverConfig::decode(receiver_value)
            .map_err(|_| Status::invalid_argument("invalid receiver config"))?;
        return Ok(Some(config));
    }
    Err(Status::unimplemented(format!(
        "unsupported receiver settings type {receiver_type:?}"
    )))
}

fn typed_shadowsocks_method(cipher_type: i32) -> Result<&'static str, Status> {
    match cipher_type {
        0 | 7 => Ok("chacha20-poly1305"),
        5 => Ok("aes-128-gcm"),
        6 => Ok("aes-256-gcm"),
        other => Err(Status::unimplemented(format!(
            "unsupported Shadowsocks cipher type {other}"
        ))),
    }
}

fn pb_vless_inbound(config: &PbVlessInbound) -> Result<serde_json::Value, Status> {
    let users = config
        .users
        .iter()
        .map(|user| {
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("VLESS user account missing"))?;
            let account = PbVlessAccount::decode(account.value.as_slice())
                .map_err(|_| Status::invalid_argument("invalid VLESS user account"))?;
            Ok(serde_json::json!({
                "id": account.id,
                "flow": account.flow,
                "email": user.email,
                "level": user.level,
            }))
        })
        .collect::<Result<Vec<_>, Status>>()?;
    let fallbacks = config
        .fallbacks
        .iter()
        .map(|fallback| {
            let mut value = serde_json::json!({
                "name": fallback.name,
                "alpn": fallback.alpn,
                "path": fallback.path,
                "type": fallback.r#type,
                "dest": fallback.dest,
            });
            if fallback.xver != 0 {
                value["xver"] = serde_json::json!(fallback.xver);
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "protocol": "vless",
        "settings": {
            "decryption": config.decryption,
            "clients": users,
            "fallbacks": fallbacks,
        },
    }))
}

fn pb_shadowsocks_inbound(config: &PbSsInbound) -> Result<serde_json::Value, Status> {
    let clients = config
        .users
        .iter()
        .map(|user| {
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("Shadowsocks user account missing"))?;
            let account = PbSsAccount::decode(account.value.as_slice())
                .map_err(|_| Status::invalid_argument("invalid Shadowsocks user account"))?;
            Ok(serde_json::json!({
                "method": typed_shadowsocks_method(account.cipher_type)?,
                "password": account.password,
                "email": user.email,
                "level": user.level,
            }))
        })
        .collect::<Result<Vec<_>, Status>>()?;
    let mut settings = serde_json::json!({
        "network": pb_networks(&config.network)?,
        "clients": clients,
    });
    if config.users.is_empty() {
        settings["method"] = serde_json::json!("chacha20-poly1305");
        settings["password"] = serde_json::json!("");
    }
    Ok(serde_json::json!({
        "protocol": "shadowsocks",
        "settings": settings,
    }))
}

/// Decodes Xray's typed `Network` enum list. Only TCP (2) and UDP (3) are
/// defined for these inbounds; an unknown value is an error instead of being
/// dropped and silently changing the listener's transports. An empty list
/// keeps the protocol's Xray default (TCP here).
fn pb_networks(networks: &[i32]) -> Result<String, Status> {
    let mut parts = Vec::new();
    for &network in networks {
        match network {
            2 if !parts.contains(&"tcp") => parts.push("tcp"),
            3 if !parts.contains(&"udp") => parts.push("udp"),
            2 | 3 => {}
            other => {
                return Err(Status::invalid_argument(format!(
                    "unsupported network enum {other}; expected TCP (2) or UDP (3)"
                )));
            }
        }
    }
    Ok(if parts.is_empty() {
        "tcp".to_owned()
    } else {
        parts.join(",")
    })
}

/// Xray's 2022 server configs default an empty network list to both TCP and UDP.
fn pb_networks_both(networks: &[i32]) -> Result<String, Status> {
    if networks.is_empty() {
        Ok("tcp,udp".to_owned())
    } else {
        pb_networks(networks)
    }
}

fn ensure_2022_method(method: &str) -> Result<(), Status> {
    if crate::ss2022::Method::parse(method).is_none() {
        return Err(Status::unimplemented(
            "Shadowsocks 2022 requires a 2022-blake3 method",
        ));
    }
    Ok(())
}

fn pb_shadowsocks_2022_inbound(config: &PbSs2022Server) -> Result<serde_json::Value, Status> {
    ensure_2022_method(&config.method)?;
    Ok(serde_json::json!({
        "protocol": "shadowsocks",
        "settings": {
            "method": config.method,
            "password": config.key,
            "email": config.email,
            "network": pb_networks_both(&config.network)?,
        },
    }))
}

fn pb_shadowsocks_2022_multi_inbound(
    config: &PbSs2022MultiUser,
) -> Result<serde_json::Value, Status> {
    ensure_2022_method(&config.method)?;
    let clients = config
        .users
        .iter()
        .map(|user| {
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("Shadowsocks 2022 user account missing"))?;
            let account = PbSs2022Account::decode(account.value.as_slice())
                .map_err(|_| Status::invalid_argument("invalid Shadowsocks 2022 user account"))?;
            Ok(serde_json::json!({
                "password": account.key,
                "email": user.email,
                "level": user.level,
            }))
        })
        .collect::<Result<Vec<_>, Status>>()?;
    Ok(serde_json::json!({
        "protocol": "shadowsocks",
        "settings": {
            "method": config.method,
            "password": config.key,
            "network": pb_networks_both(&config.network)?,
            "clients": clients,
        },
    }))
}

fn pb_shadowsocks_2022_relay_inbound(config: &PbSs2022Relay) -> Result<serde_json::Value, Status> {
    ensure_2022_method(&config.method)?;
    if config.destinations.is_empty() {
        return Err(Status::invalid_argument(
            "Shadowsocks 2022 relay needs at least one destination",
        ));
    }
    let clients = config
        .destinations
        .iter()
        .map(|destination| {
            let address = destination
                .address
                .as_ref()
                .map(pb_ip_or_domain)
                .transpose()?
                .ok_or_else(|| {
                    Status::invalid_argument("Shadowsocks 2022 relay destination missing address")
                })?;
            if destination.port == 0 || destination.port > u32::from(u16::MAX) {
                return Err(Status::invalid_argument(
                    "invalid Shadowsocks 2022 relay destination port",
                ));
            }
            if destination.level != 0 {
                return Err(Status::unimplemented(
                    "Shadowsocks 2022 relay destination levels are not supported",
                ));
            }
            Ok(serde_json::json!({
                "password": destination.key,
                "email": destination.email,
                "address": address,
                "port": destination.port,
                "level": destination.level,
            }))
        })
        .collect::<Result<Vec<_>, Status>>()?;
    let network = pb_networks_both(&config.network)?;
    Ok(serde_json::json!({
        "protocol": "shadowsocks",
        "settings": {
            "method": config.method,
            "password": config.key,
            "network": network,
            "clients": clients,
        },
    }))
}

fn pb_dokodemo_inbound(config: &PbDokodemo) -> Result<serde_json::Value, Status> {
    let address = config
        .rewrite_address
        .as_ref()
        .map(pb_ip_or_domain)
        .transpose()?
        .unwrap_or_default();
    let mut settings = serde_json::json!({
        "address": address,
        "port": config.rewrite_port,
        "network": pb_networks(&config.allowed_networks)?,
        "followRedirect": config.follow_redirect,
    });
    if !config.port_map.is_empty() {
        settings["portMap"] = serde_json::to_value(&config.port_map)
            .map_err(|_| Status::internal("invalid portMap"))?;
    }
    Ok(serde_json::json!({
        "protocol": "dokodemo-door",
        "settings": settings,
    }))
}

fn pb_socks_inbound(config: &PbSocksServer) -> Result<serde_json::Value, Status> {
    let accounts = config
        .accounts
        .iter()
        .map(|(user, pass)| serde_json::json!({"user": user, "pass": pass}))
        .collect::<Vec<_>>();
    // Only the two enum values Xray defines for SocksServerConfig.auth_type
    // are valid. Unknown values and the unset enum (-1) must never turn into
    // an unauthenticated listener.
    let auth = match config.auth_type {
        0 => "noauth",
        1 => "password",
        other => {
            return Err(Status::invalid_argument(format!(
                "unsupported SOCKS auth_type {other}; expected NO_AUTH (0) or PASSWORD (1)"
            )));
        }
    };
    if auth == "password" && accounts.is_empty() {
        return Err(Status::invalid_argument(
            "SOCKS password authentication requires at least one account",
        ));
    }
    Ok(serde_json::json!({
        "protocol": "socks",
        "settings": {
            "auth": auth,
            "accounts": accounts,
            "udp": config.udp_enabled,
        },
    }))
}

fn pb_http_inbound(config: &PbHttpServer) -> Result<serde_json::Value, Status> {
    let accounts = config
        .accounts
        .iter()
        .map(|(user, pass)| serde_json::json!({"user": user, "pass": pass}))
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "protocol": "http",
        "settings": {
            "auth": if accounts.is_empty() { "noauth" } else { "password" },
            "accounts": accounts,
        },
    }))
}

fn typed_inbound_json(proxy_type: &str, proxy_value: &[u8]) -> Result<serde_json::Value, Status> {
    match proxy_type {
        VLESS_INBOUND_TYPE | "" => {
            let config = PbVlessInbound::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid VLESS inbound config"))?;
            pb_vless_inbound(&config)
        }
        SHADOWSOCKS_INBOUND_TYPE => {
            let config = PbSsInbound::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid Shadowsocks inbound config"))?;
            pb_shadowsocks_inbound(&config)
        }
        SHADOWSOCKS_2022_INBOUND_TYPE => {
            let config = PbSs2022Server::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid Shadowsocks 2022 inbound config"))?;
            pb_shadowsocks_2022_inbound(&config)
        }
        SHADOWSOCKS_2022_MULTI_INBOUND_TYPE => {
            let config = PbSs2022MultiUser::decode(proxy_value).map_err(|_| {
                Status::invalid_argument("invalid Shadowsocks 2022 multi-user inbound config")
            })?;
            pb_shadowsocks_2022_multi_inbound(&config)
        }
        SHADOWSOCKS_2022_RELAY_INBOUND_TYPE => {
            let config = PbSs2022Relay::decode(proxy_value).map_err(|_| {
                Status::invalid_argument("invalid Shadowsocks 2022 relay inbound config")
            })?;
            pb_shadowsocks_2022_relay_inbound(&config)
        }
        DOKODEMO_INBOUND_TYPE => {
            let config = PbDokodemo::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid dokodemo-door inbound config"))?;
            pb_dokodemo_inbound(&config)
        }
        SOCKS_INBOUND_TYPE => {
            let config = PbSocksServer::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid SOCKS inbound config"))?;
            pb_socks_inbound(&config)
        }
        HTTP_INBOUND_TYPE => {
            let config = PbHttpServer::decode(proxy_value)
                .map_err(|_| Status::invalid_argument("invalid HTTP inbound config"))?;
            pb_http_inbound(&config)
        }
        other => Err(Status::unimplemented(format!(
            "unsupported inbound proxy type {other:?}; pass JSON in proxy_settings"
        ))),
    }
}

fn dynamic_inbound_json(config: InboundHandlerConfig) -> Result<DynamicInboundConfig, Status> {
    let tag = config.tag.clone();
    let (receiver_type, receiver_value) = config
        .receiver_settings
        .map(|m| (m.r#type, m.value))
        .unwrap_or_default();
    let (proxy_type, proxy_value) = config
        .proxy_settings
        .map(|m| (m.r#type, m.value))
        .unwrap_or_default();
    let is_json = proxy_type.eq_ignore_ascii_case("json")
        || proxy_type.contains("json")
        || proxy_value.first() == Some(&b'{');
    let (mut raw, proxy_type) = if is_json {
        let value: serde_json::Value = serde_json::from_slice(&proxy_value)
            .map_err(|err| Status::invalid_argument(format!("invalid inbound JSON: {err}")))?;
        if !value.is_object() {
            return Err(Status::invalid_argument("inbound JSON must be an object"));
        }
        // The JSON is validated by `config::parse_inbound`, which supports
        // every runtime protocol, including Hysteria, WireGuard and TUN.
        // The value is still JSON, so keep the type honest for ListInbounds
        // instead of labelling JSON bytes with a protobuf type.
        (value, "json".to_owned())
    } else {
        let value = typed_inbound_json(&proxy_type, &proxy_value)?;
        (value, proxy_type)
    };

    if let Some(receiver) = decode_receiver(&receiver_type, &receiver_value)? {
        let receiver = pb_receiver_json(&receiver)?;
        let object = raw
            .as_object_mut()
            .ok_or_else(|| Status::invalid_argument("inbound JSON must be an object"))?;
        for (key, value) in receiver.as_object().into_iter().flatten() {
            // Receiver fields describe the listener that is actually bound:
            // they win over stale embedded port/listen/transport/sniffing.
            object.insert(key.clone(), value.clone());
        }
    }
    let object = raw
        .as_object_mut()
        .ok_or_else(|| Status::invalid_argument("inbound JSON must be an object"))?;
    // The request's handler tag is authoritative, even if the JSON carried an
    // older embedded tag (and even when the handler is untagged).
    object.insert("tag".to_owned(), serde_json::json!(tag));
    // JSON handlers are listed as the normalized config that was applied, so
    // a ListInbounds -> RemoveInbound -> AddInbound round-trip rebuilds the
    // same listener instead of losing fields supplied by receiver_settings.
    // Typed handlers keep their protobuf bytes and receiver separately.
    let proxy_value = if is_json {
        serde_json::to_vec(&raw)
            .map_err(|err| Status::invalid_argument(format!("cannot encode inbound JSON: {err}")))?
    } else {
        proxy_value
    };
    Ok(DynamicInboundConfig {
        tag,
        raw,
        receiver_type,
        receiver_value,
        proxy_type,
        proxy_value,
    })
}

fn parse_dynamic_outbound(config: OutboundHandlerConfig) -> Result<Outbound, Status> {
    if config.tag.is_empty() {
        return Err(Status::invalid_argument("outbound tag is empty"));
    }
    let proxy = config
        .proxy_settings
        .ok_or_else(|| Status::invalid_argument("proxy_settings missing"))?;
    let is_json = proxy.r#type.eq_ignore_ascii_case("json")
        || proxy.r#type.contains("json")
        || proxy.value.first() == Some(&b'{');
    if is_json {
        let mut val: serde_json::Value = serde_json::from_slice(&proxy.value)
            .map_err(|err| Status::invalid_argument(format!("invalid outbound JSON: {err}")))?;
        if let Some(obj) = val.as_object_mut()
            && !obj.contains_key("tag")
        {
            obj.insert("tag".to_owned(), serde_json::Value::String(config.tag));
        }
        return serde_json::from_value(val)
            .map_err(|err| Status::invalid_argument(format!("invalid outbound config: {err}")));
    }
    let protocol = match proxy.r#type.as_str() {
        "xray.proxy.freedom.Config" => "freedom",
        "xray.proxy.blackhole.Config" => "blackhole",
        "xray.proxy.dns.Config" => "dns",
        "xray.proxy.loopback.Config" => "loopback",
        other => {
            return Err(Status::unimplemented(format!(
                "unsupported protobuf outbound type {other:?}; pass JSON in proxy_settings"
            )));
        }
    };
    let settings = if protocol == "loopback" {
        #[derive(prost::Message)]
        struct PbLoopback {
            #[prost(string, tag = "1")]
            inbound_tag: String,
        }
        let lb = PbLoopback::decode(proxy.value.as_slice())
            .map_err(|_| Status::invalid_argument("invalid loopback config"))?;
        serde_json::json!({ "inboundTag": lb.inbound_tag })
    } else {
        serde_json::json!({})
    };
    serde_json::from_value(serde_json::json!({
        "tag": config.tag,
        "protocol": protocol,
        "settings": settings,
    }))
    .map_err(|err| Status::invalid_argument(format!("invalid outbound config: {err}")))
}

#[tonic::async_trait]
impl HandlerService for Api {
    async fn add_inbound(
        &self,
        request: Request<AddInboundRequest>,
    ) -> Result<Response<AddInboundResponse>, Status> {
        let inbound = request
            .into_inner()
            .inbound
            .ok_or_else(|| Status::invalid_argument("inbound config missing"))?;
        if inbound.tag.starts_with(crate::state::INTERNAL_TAG_PREFIX) {
            return Err(Status::invalid_argument(
                "inbound tag uses a reserved prefix",
            ));
        }
        if inbound.tag.is_empty() {
            // Dynamic inbounds are addressed by tag for List/Remove and user
            // management. An invisible private key would leave a listener that
            // the API created but can never remove. Config-file untagged
            // inbounds remain supported.
            return Err(Status::invalid_argument(
                "dynamic inbound tag must not be empty; pass a non-empty tag to add or remove it",
            ));
        }
        let _guard = self.state.mutations.lock().await;
        if self.is_removed(&inbound.tag) {
            // The profile still defines this tag. Adding a dynamic inbound on
            // top would make the next reload see the tag twice.
            return Err(Status::failed_precondition(
                "inbound is defined in the profile; reload the config to restore it",
            ));
        }
        if self.is_inbound_active(&inbound.tag) {
            return Err(Status::already_exists("inbound already exists"));
        }
        let reloader = self
            .reloader
            .as_ref()
            .ok_or_else(|| Status::unavailable("inbound manager is not attached"))?;
        let config = dynamic_inbound_json(inbound)?;
        let tag = config.tag;
        reloader
            .add_dynamic_inbound(config.raw.clone())
            .await
            .map_err(dynamic_inbound_error)?;

        // The listener owns the user maps now, so point the API view at the
        // same Arcs it serves from instead of a separate copy.
        let users = self.state.inbounds.read().unwrap().get(&tag).cloned();
        let ss_users = self.state.shadowsocks.read().unwrap().get(&tag).cloned();
        let ss2022 = self.state.ss2022.read().unwrap().get(&tag).copied();
        self.state.removed_inbounds.write().unwrap().remove(&tag);
        self.state.dynamic_inbounds.write().unwrap().insert(
            tag,
            DynamicInbound {
                receiver_type: config.receiver_type,
                receiver_value: config.receiver_value,
                proxy_type: config.proxy_type,
                proxy_value: config.proxy_value,
                config: config.raw,
                users,
                ss_users,
                ss2022,
            },
        );
        Ok(Response::new(AddInboundResponse {}))
    }

    async fn remove_inbound(
        &self,
        request: Request<RemoveInboundRequest>,
    ) -> Result<Response<RemoveInboundResponse>, Status> {
        let tag = request.into_inner().tag;
        // Xray's inbound manager cannot address an untagged handler.
        if tag.is_empty() {
            return Err(Status::not_found("unknown inbound"));
        }
        api_visible_tag(&tag)?;
        if self.host_tun.as_ref().is_some_and(|tun| tun.tag == tag) {
            return Err(Status::failed_precondition(
                "the host TUN is owned by the embedded instance",
            ));
        }
        // Once removal begins, finish stopping the listener, revoking users and
        // publishing the API view even if the RPC client disconnects.
        let api = self.clone();
        tokio::spawn(async move { api.remove_listener(tag).await })
            .await
            .map_err(|_| Status::internal("inbound removal task stopped"))?
    }

    async fn list_inbounds(
        &self,
        request: Request<ListInboundsRequest>,
    ) -> Result<Response<ListInboundsResponse>, Status> {
        let is_only_tags = request.into_inner().is_only_tags;
        let removed = self.state.removed_inbounds.read().unwrap();
        let dyn_inbounds = self.state.dynamic_inbounds.read().unwrap();
        let mut seen = HashSet::new();
        let mut inbounds = Vec::new();

        for (tag, dyn_in) in dyn_inbounds.iter() {
            seen.insert(tag.clone());
            inbounds.push(InboundHandlerConfig {
                tag: crate::state::display_tag(tag).to_owned(),
                receiver_settings: if is_only_tags || dyn_in.receiver_type.is_empty() {
                    None
                } else {
                    Some(TypedMessage {
                        r#type: dyn_in.receiver_type.clone(),
                        value: dyn_in.receiver_value.clone(),
                    })
                },
                proxy_settings: if is_only_tags {
                    None
                } else {
                    Some(TypedMessage {
                        r#type: dyn_in.proxy_type.clone(),
                        value: dyn_in.proxy_value.clone(),
                    })
                },
            });
        }
        {
            let configured = self.state.configured_inbounds.read().unwrap();
            for (tag, view) in configured.iter() {
                if removed.contains(tag) || !seen.insert(tag.clone()) {
                    continue;
                }
                inbounds.push(InboundHandlerConfig {
                    tag: crate::state::display_tag(tag).to_owned(),
                    receiver_settings: if is_only_tags || view.receiver_type.is_empty() {
                        None
                    } else {
                        Some(TypedMessage {
                            r#type: view.receiver_type.clone(),
                            value: view.receiver_value.clone(),
                        })
                    },
                    proxy_settings: if is_only_tags {
                        None
                    } else {
                        Some(TypedMessage {
                            r#type: view.proxy_type.clone(),
                            value: view.proxy_value.clone(),
                        })
                    },
                });
            }
        }
        for tag in self.state.inbounds.read().unwrap().keys() {
            if !removed.contains(tag) && seen.insert(tag.clone()) {
                inbounds.push(InboundHandlerConfig {
                    tag: crate::state::display_tag(tag).to_owned(),
                    receiver_settings: None,
                    proxy_settings: if is_only_tags {
                        None
                    } else {
                        Some(TypedMessage {
                            r#type: "xray.proxy.vless.inbound.Config".to_owned(),
                            value: Vec::new(),
                        })
                    },
                });
            }
        }
        {
            let shadowsocks: Vec<(String, Arc<crate::shadowsocks::Users>)> = self
                .state
                .shadowsocks
                .read()
                .unwrap()
                .iter()
                .map(|(tag, users)| (tag.clone(), users.clone()))
                .collect();
            let ss2022 = self.state.ss2022.read().unwrap().clone();
            for (tag, users) in shadowsocks {
                if !removed.contains(&tag) && seen.insert(tag.clone()) {
                    let relay = users
                        .read()
                        .unwrap()
                        .values()
                        .any(|client| client.is_relay());
                    let kind = if ss2022.contains_key(&tag) {
                        if relay {
                            SHADOWSOCKS_2022_RELAY_INBOUND_TYPE
                        } else {
                            SHADOWSOCKS_2022_INBOUND_TYPE
                        }
                    } else {
                        SHADOWSOCKS_INBOUND_TYPE
                    };
                    inbounds.push(InboundHandlerConfig {
                        tag: crate::state::display_tag(&tag).to_owned(),
                        receiver_settings: None,
                        proxy_settings: if is_only_tags {
                            None
                        } else {
                            Some(TypedMessage {
                                r#type: kind.to_owned(),
                                value: Vec::new(),
                            })
                        },
                    });
                }
            }
        }
        for tag in self.state.hysteria.read().unwrap().keys() {
            if !removed.contains(tag) && seen.insert(tag.clone()) {
                inbounds.push(InboundHandlerConfig {
                    tag: crate::state::display_tag(tag).to_owned(),
                    receiver_settings: None,
                    proxy_settings: if is_only_tags {
                        None
                    } else {
                        Some(TypedMessage {
                            r#type: "xray.proxy.hysteria.ServerConfig".to_owned(),
                            value: Vec::new(),
                        })
                    },
                });
            }
        }
        inbounds.sort_by(|a, b| a.tag.cmp(&b.tag));
        Ok(Response::new(ListInboundsResponse { inbounds }))
    }

    async fn add_outbound(
        &self,
        request: Request<AddOutboundRequest>,
    ) -> Result<Response<AddOutboundResponse>, Status> {
        let config = request
            .into_inner()
            .outbound
            .ok_or_else(|| Status::invalid_argument("outbound config missing"))?;
        let _guard = self.state.mutations.lock().await;
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented("add outbound requires native router"));
        };
        let outbound = parse_dynamic_outbound(config)?;
        router.add_outbound(outbound).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("already exists") {
                Status::already_exists(msg)
            } else {
                Status::invalid_argument(msg)
            }
        })?;
        Ok(Response::new(AddOutboundResponse {}))
    }

    async fn remove_outbound(
        &self,
        request: Request<RemoveOutboundRequest>,
    ) -> Result<Response<RemoveOutboundResponse>, Status> {
        let request = request.into_inner();
        let _guard = self.state.mutations.lock().await;
        if let Backend::Native(router) = self.backend.as_ref() {
            if request.tag == TORRENT_OUTBOUND {
                router.disable_torrent();
                return Ok(Response::new(RemoveOutboundResponse {}));
            }
            // Xray's RemoveHandler drops an unknown tag silently.
            let _ = router.remove_outbound(&request.tag);
            return Ok(Response::new(RemoveOutboundResponse {}));
        }
        let router = self.backend.go().expect("Go backend");
        if request.tag == TORRENT_OUTBOUND {
            routing::routing_service_client::RoutingServiceClient::new(router.channel.clone())
                .remove_rule(routing::RemoveRuleRequest {
                    rule_tag: router.torrent_rule_tag.clone(),
                })
                .await
                .map_err(|status| {
                    Status::new(
                        status.code(),
                        "routing companion rejected Torrent Blocker rule removal",
                    )
                })?;
        }
        handler::handler_service_client::HandlerServiceClient::new(router.channel.clone())
            .remove_outbound(request)
            .await
            .map_err(|status| {
                Status::new(status.code(), "routing companion rejected outbound removal")
            })
    }

    async fn alter_outbound(
        &self,
        request: Request<AlterOutboundRequest>,
    ) -> Result<Response<AlterOutboundResponse>, Status> {
        let req = request.into_inner();
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented(
                "alter outbound requires native router",
            ));
        };
        if router.egress(&req.tag).is_none() {
            return Err(Status::not_found("unknown outbound"));
        }
        Err(Status::unimplemented(
            "outbound does not support AlterOutbound",
        ))
    }

    async fn list_outbounds(
        &self,
        _request: Request<ListOutboundsRequest>,
    ) -> Result<Response<ListOutboundsResponse>, Status> {
        let Backend::Native(router) = self.backend.as_ref() else {
            return Err(Status::unimplemented(
                "list outbounds requires native router",
            ));
        };
        let outbounds = router
            .list_outbounds()
            .into_iter()
            .map(|(tag, proxy_type)| OutboundHandlerConfig {
                tag,
                sender_settings: None,
                proxy_settings: Some(TypedMessage {
                    r#type: proxy_type,
                    value: Vec::new(),
                }),
                expire: 0,
                comment: String::new(),
            })
            .collect();
        Ok(Response::new(ListOutboundsResponse { outbounds }))
    }

    async fn alter_inbound(
        &self,
        request: Request<AlterInboundRequest>,
    ) -> Result<Response<AlterInboundResponse>, Status> {
        let request = request.into_inner();
        api_visible_tag(&request.tag)?;
        let op = request
            .operation
            .ok_or_else(|| Status::invalid_argument("operation missing"))?;
        // An account of a retired protocol is refused out loud, wherever it is sent.
        if op.r#type == "xray.app.proxyman.command.AddUserOperation"
            && let Some(name) = decode::<AddUserOperation>(&op.value)?
                .user
                .and_then(|user| user.account)
                .and_then(|account| crate::retired::named(&account.r#type))
        {
            crate::log::emit_inbound(
                &request.tag,
                crate::log::Level::Warning,
                "app/proxyman/command",
                &format!(
                    "inbound {}: {}",
                    crate::state::display_tag(&request.tag),
                    crate::retired::message(name)
                ),
            );
            return Err(Status::unimplemented(crate::retired::message(name)));
        }
        let _guard = self.state.mutations.lock().await;
        if let Some((users, modern)) = self.shadowsocks_inbound(&request.tag) {
            return self.alter_shadowsocks(&users, modern, op);
        }
        if !self.is_removed(&request.tag)
            && let Some(users) = self
                .state
                .hysteria
                .read()
                .unwrap()
                .get(&request.tag)
                .cloned()
        {
            return self.alter_hysteria(&users, op);
        }
        let users = self.inbound(&request.tag)?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let mut user = decode::<AddUserOperation>(&op.value)?
                    .user
                    .ok_or_else(|| Status::invalid_argument("user missing"))?;
                let typed = user
                    .account
                    .as_mut()
                    .ok_or_else(|| Status::invalid_argument("account missing"))?;
                if typed.r#type != "xray.proxy.vless.Account" {
                    return Err(Status::unimplemented("only VLESS accounts are supported"));
                }
                let mut account = decode::<Account>(&typed.value)?;
                let reverse_tag = if let Some(reverse) = &account.reverse {
                    if reverse.tag.trim().is_empty() || !reverse.sniffing.is_empty() {
                        return Err(Status::invalid_argument(
                            "expected nonempty reverse.tag only",
                        ));
                    }
                    if !matches!(self.backend.as_ref(), Backend::Native(_)) {
                        return Err(Status::unimplemented("reverse requires native routing"));
                    }
                    Some(reverse.tag.trim().to_owned())
                } else {
                    None
                };
                if !matches!(account.encryption.as_str(), "" | "none") || user.level != 0 {
                    return Err(Status::unimplemented("unsupported VLESS account settings"));
                }
                let id = uuid::Uuid::parse_str(&account.id)
                    .map_err(|_| Status::invalid_argument("invalid UUID"))?;
                let mut client = Client::new(user.email.clone(), &account.flow)
                    .map_err(|_| Status::invalid_argument("invalid account"))?
                    .with_id(id)
                    .with_reverse_tag(reverse_tag)
                    .with_dynamic();
                let key = user_key(id);
                {
                    let users = users.read().unwrap();
                    if users.get(&key).is_some_and(|old| {
                        old.email.eq_ignore_ascii_case(&client.email)
                            && old.vision == client.vision
                            && old.reverse_tag == client.reverse_tag
                    }) {
                        return Ok(Response::new(AlterInboundResponse {}));
                    }
                    if users.contains_key(&key)
                        || !client.email.is_empty()
                            && users.keys_with_email(&client.email, true).next().is_some()
                    {
                        return Err(Status::already_exists("user already exists"));
                    }
                }
                account.flow.clear();
                typed.value = account.encode_to_vec();
                self.forward(
                    &request.tag,
                    &op.r#type,
                    AddUserOperation { user: Some(user) }.encode_to_vec(),
                )
                .await?;
                if let Some(tag) = &client.reverse_tag
                    && let Backend::Native(router) = self.backend.as_ref()
                {
                    router.add_vless_portal(tag).map_err(|_| {
                        Status::already_exists("reverse tag conflicts with outbound")
                    })?;
                }
                let was_removed_from_config = {
                    let mut removed_map = self.state.removed_users.write().unwrap();
                    let removed = removed_map
                        .get_mut(&request.tag)
                        .is_some_and(|set| set.remove(&key));
                    if removed && removed_map.get(&request.tag).is_some_and(HashSet::is_empty) {
                        removed_map.remove(&request.tag);
                    }
                    removed
                };
                if was_removed_from_config {
                    client = client.with_from_config(true);
                }
                users.write().unwrap().insert(key, client);
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let email = decode::<RemoveUserOperation>(&op.value)?.email;
                require_remove_email(&email)?;
                let id = {
                    let users = users.read().unwrap();
                    users
                        .keys_with_email(&email, true)
                        .next()
                        .map(|id| (*id, users[id].email.clone()))
                };
                if let Some((id, email)) = id {
                    self.forward(&request.tag, &op.r#type, op.value).await?;
                    let removed = users.write().unwrap().remove(&id);
                    if let Some(user) = removed {
                        user.cancel();
                        if user.reverse_tag.is_some()
                            && let Backend::Native(router) = self.backend.as_ref()
                        {
                            router.prune_vless_portals(&self.state);
                        }
                        if user.is_from_config() {
                            self.state
                                .removed_users
                                .write()
                                .unwrap()
                                .entry(request.tag.clone())
                                .or_default()
                                .insert(id);
                        }
                    }
                    self.state.stats.remove_user(&email);
                }
            }
            _ => return Err(Status::unimplemented("unsupported inbound operation")),
        }
        Ok(Response::new(AlterInboundResponse {}))
    }

    async fn get_inbound_users(
        &self,
        request: Request<GetInboundUserRequest>,
    ) -> Result<Response<GetInboundUserResponse>, Status> {
        let request = request.into_inner();
        api_visible_tag(&request.tag)?;
        if let Some((users, modern)) = self.shadowsocks_inbound(&request.tag) {
            if let Some(error) = shadowsocks_user_listing_error(&users, modern) {
                return Err(error);
            }
            let to_proto = |client: &crate::shadowsocks::Client| User {
                level: 0,
                email: client.user.email.clone(),
                account: Some({
                    let (kind, value) = client.typed_account();
                    TypedMessage {
                        r#type: kind.into(),
                        value,
                    }
                }),
            };
            let users = users.read().unwrap();
            let users = if request.email.is_empty() {
                users.values().map(to_proto).collect()
            } else {
                users
                    .keys_with_email(&request.email, true)
                    .filter_map(|key| users.get(key))
                    .map(to_proto)
                    .collect()
            };
            return Ok(Response::new(GetInboundUserResponse { users }));
        }
        if !self.is_removed(&request.tag)
            && let Some(users) = self
                .state
                .hysteria
                .read()
                .unwrap()
                .get(&request.tag)
                .cloned()
        {
            let to_proto = |client: &crate::hysteria::Client| User {
                level: 0,
                email: client.user.email.clone(),
                account: Some(TypedMessage {
                    r#type: crate::hysteria::ACCOUNT_TYPE.into(),
                    value: crate::hysteria::Account {
                        auth: client.auth.clone(),
                    }
                    .encode_to_vec(),
                }),
            };
            let users = users.read().unwrap();
            let users = if request.email.is_empty() {
                users.values().map(to_proto).collect()
            } else {
                users
                    .keys_with_email(&request.email, true)
                    .filter_map(|key| users.get(key))
                    .map(to_proto)
                    .collect()
            };
            return Ok(Response::new(GetInboundUserResponse { users }));
        }
        let inbound_arc = self.inbound(&request.tag)?;
        let inbound = inbound_arc.read().unwrap();
        let to_proto = |user: &Client| {
            let account = Account {
                id: user.id.to_string(),
                reverse: user.reverse_tag.clone().map(|tag| handler::Reverse {
                    tag,
                    ..Default::default()
                }),
                flow: if user.vision {
                    VISION.into()
                } else {
                    String::new()
                },
                ..Default::default()
            };
            User {
                level: 0,
                email: user.email.clone(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.vless.Account".into(),
                    value: account.encode_to_vec(),
                }),
            }
        };
        let users = if request.email.is_empty() {
            inbound.values().map(to_proto).collect()
        } else {
            inbound
                .keys_with_email(&request.email, true)
                .filter_map(|key| inbound.get(key))
                .map(to_proto)
                .collect()
        };
        Ok(Response::new(GetInboundUserResponse { users }))
    }

    async fn get_inbound_users_count(
        &self,
        request: Request<GetInboundUserRequest>,
    ) -> Result<Response<GetInboundUsersCountResponse>, Status> {
        let tag = request.into_inner().tag;
        api_visible_tag(&tag)?;
        let count = if let Some((users, modern)) = self.shadowsocks_inbound(&tag) {
            if let Some(error) = shadowsocks_user_listing_error(&users, modern) {
                return Err(error);
            }
            users.read().unwrap().len()
        } else if !self.is_removed(&tag)
            && let Some(users) = self.state.hysteria.read().unwrap().get(&tag).cloned()
        {
            users.read().unwrap().len()
        } else {
            self.inbound(&tag)?.read().unwrap().len()
        } as i64;
        Ok(Response::new(GetInboundUsersCountResponse { count }))
    }
}

/// Lightweight parsed index over the embedded `FileDescriptorSet` for gRPC
/// Server Reflection (`v1` and `v1alpha`).
struct DescriptorIndex {
    by_filename: HashMap<String, Vec<u8>>,
    by_symbol: HashMap<String, Vec<u8>>,
}

#[derive(prost::Message)]
struct RawFileDescriptorSet {
    #[prost(bytes = "vec", repeated, tag = "1")]
    file: Vec<Vec<u8>>,
}

#[derive(prost::Message)]
struct RawNamedItem {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(prost::Message)]
struct RawFileDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    package: String,
    #[prost(message, repeated, tag = "4")]
    message_type: Vec<RawNamedItem>,
    #[prost(message, repeated, tag = "5")]
    enum_type: Vec<RawNamedItem>,
    #[prost(message, repeated, tag = "6")]
    service: Vec<RawNamedItem>,
}

fn descriptor_index() -> &'static DescriptorIndex {
    static INDEX: OnceLock<DescriptorIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut by_filename = HashMap::new();
        let mut by_symbol = HashMap::new();
        if let Ok(set) = RawFileDescriptorSet::decode(DESCRIPTOR_BYTES) {
            for raw in set.file {
                if let Ok(fd) = RawFileDescriptorProto::decode(raw.as_slice()) {
                    by_filename.insert(fd.name.clone(), raw.clone());
                    let qualify = |item: &str| {
                        if fd.package.is_empty() {
                            item.to_owned()
                        } else {
                            format!("{}.{item}", fd.package)
                        }
                    };
                    for item in fd
                        .service
                        .iter()
                        .chain(fd.message_type.iter())
                        .chain(fd.enum_type.iter())
                    {
                        by_symbol.insert(qualify(&item.name), raw.clone());
                    }
                }
            }
        }
        DescriptorIndex {
            by_filename,
            by_symbol,
        }
    })
}

#[tonic::async_trait]
impl reflection_v1::server_reflection_server::ServerReflection for Api {
    type ServerReflectionInfoStream = Pin<
        Box<
            dyn Stream<Item = Result<reflection_v1::ServerReflectionResponse, Status>>
                + Send
                + 'static,
        >,
    >;

    async fn server_reflection_info(
        &self,
        request: Request<Streaming<reflection_v1::ServerReflectionRequest>>,
    ) -> Result<Response<Self::ServerReflectionInfoStream>, Status> {
        let mut stream = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            let idx = descriptor_index();
            while let Ok(Some(req)) = stream.message().await {
                let message_response = match &req.message_request {
                    Some(reflection_v1::server_reflection_request::MessageRequest::ListServices(
                        _,
                    )) => Some(
                        reflection_v1::server_reflection_response::MessageResponse::ListServicesResponse(
                            reflection_v1::ListServiceResponse {
                                service: REFLECTED_SERVICES
                                    .iter()
                                    .map(|name| reflection_v1::ServiceResponse {
                                        name: (*name).to_owned(),
                                    })
                                    .collect(),
                            },
                        ),
                    ),
                    Some(
                        reflection_v1::server_reflection_request::MessageRequest::FileByFilename(
                            name,
                        ),
                    ) => match idx.by_filename.get(name) {
                        Some(bytes) => Some(
                            reflection_v1::server_reflection_response::MessageResponse::FileDescriptorResponse(
                                reflection_v1::FileDescriptorResponse {
                                    file_descriptor_proto: vec![bytes.clone()],
                                },
                            ),
                        ),
                        None => Some(
                            reflection_v1::server_reflection_response::MessageResponse::ErrorResponse(
                                reflection_v1::ErrorResponse {
                                    error_code: tonic::Code::NotFound as i32,
                                    error_message: format!("file not found: {name}"),
                                },
                            ),
                        ),
                    },
                    Some(
                        reflection_v1::server_reflection_request::MessageRequest::FileContainingSymbol(
                            sym,
                        ),
                    ) => match idx.by_symbol.get(sym.trim_start_matches('.')) {
                        Some(bytes) => Some(
                            reflection_v1::server_reflection_response::MessageResponse::FileDescriptorResponse(
                                reflection_v1::FileDescriptorResponse {
                                    file_descriptor_proto: vec![bytes.clone()],
                                },
                            ),
                        ),
                        None => Some(
                            reflection_v1::server_reflection_response::MessageResponse::ErrorResponse(
                                reflection_v1::ErrorResponse {
                                    error_code: tonic::Code::NotFound as i32,
                                    error_message: format!("symbol not found: {sym}"),
                                },
                            ),
                        ),
                    },
                    _ => Some(
                        reflection_v1::server_reflection_response::MessageResponse::ErrorResponse(
                            reflection_v1::ErrorResponse {
                                error_code: tonic::Code::Unimplemented as i32,
                                error_message: "unsupported reflection request".to_owned(),
                            },
                        ),
                    ),
                };
                let resp = reflection_v1::ServerReflectionResponse {
                    valid_host: req.host.clone(),
                    original_request: Some(req),
                    message_response,
                };
                if tx.send(Ok(resp)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[tonic::async_trait]
impl reflection_v1alpha::server_reflection_server::ServerReflection for Api {
    type ServerReflectionInfoStream = Pin<
        Box<
            dyn Stream<Item = Result<reflection_v1alpha::ServerReflectionResponse, Status>>
                + Send
                + 'static,
        >,
    >;

    async fn server_reflection_info(
        &self,
        request: Request<Streaming<reflection_v1alpha::ServerReflectionRequest>>,
    ) -> Result<Response<Self::ServerReflectionInfoStream>, Status> {
        let mut stream = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            let idx = descriptor_index();
            while let Ok(Some(req)) = stream.message().await {
                let message_response = match &req.message_request {
                    Some(
                        reflection_v1alpha::server_reflection_request::MessageRequest::ListServices(
                            _,
                        ),
                    ) => Some(
                        reflection_v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(
                            reflection_v1alpha::ListServiceResponse {
                                service: REFLECTED_SERVICES
                                    .iter()
                                    .map(|name| reflection_v1alpha::ServiceResponse {
                                        name: (*name).to_owned(),
                                    })
                                    .collect(),
                            },
                        ),
                    ),
                    Some(
                        reflection_v1alpha::server_reflection_request::MessageRequest::FileByFilename(
                            name,
                        ),
                    ) => match idx.by_filename.get(name) {
                        Some(bytes) => Some(
                            reflection_v1alpha::server_reflection_response::MessageResponse::FileDescriptorResponse(
                                reflection_v1alpha::FileDescriptorResponse {
                                    file_descriptor_proto: vec![bytes.clone()],
                                },
                            ),
                        ),
                        None => Some(
                            reflection_v1alpha::server_reflection_response::MessageResponse::ErrorResponse(
                                reflection_v1alpha::ErrorResponse {
                                    error_code: tonic::Code::NotFound as i32,
                                    error_message: format!("file not found: {name}"),
                                },
                            ),
                        ),
                    },
                    Some(
                        reflection_v1alpha::server_reflection_request::MessageRequest::FileContainingSymbol(
                            sym,
                        ),
                    ) => match idx.by_symbol.get(sym.trim_start_matches('.')) {
                        Some(bytes) => Some(
                            reflection_v1alpha::server_reflection_response::MessageResponse::FileDescriptorResponse(
                                reflection_v1alpha::FileDescriptorResponse {
                                    file_descriptor_proto: vec![bytes.clone()],
                                },
                            ),
                        ),
                        None => Some(
                            reflection_v1alpha::server_reflection_response::MessageResponse::ErrorResponse(
                                reflection_v1alpha::ErrorResponse {
                                    error_code: tonic::Code::NotFound as i32,
                                    error_message: format!("symbol not found: {sym}"),
                                },
                            ),
                        ),
                    },
                    _ => Some(
                        reflection_v1alpha::server_reflection_response::MessageResponse::ErrorResponse(
                            reflection_v1alpha::ErrorResponse {
                                error_code: tonic::Code::Unimplemented as i32,
                                error_message: "unsupported reflection request".to_owned(),
                            },
                        ),
                    ),
                };
                let resp = reflection_v1alpha::ServerReflectionResponse {
                    valid_host: req.host.clone(),
                    original_request: Some(req),
                    message_response,
                };
                if tx.send(Ok(resp)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}
fn decode<T: Message + Default>(bytes: &[u8]) -> Result<T, Status> {
    T::decode(bytes).map_err(|_| Status::invalid_argument("invalid protobuf operation"))
}

fn make_stat(name: String, value: i64) -> Response<GetStatsResponse> {
    Response::new(GetStatsResponse {
        stat: Some(Stat { name, value }),
    })
}

fn online_user(name: &str) -> Result<&str, Status> {
    name.strip_prefix("user>>>")
        .and_then(|value| value.strip_suffix(">>>online"))
        .ok_or_else(|| Status::invalid_argument("invalid online counter name"))
}

impl Api {
    /// Xray answers NotFound for a user without an online map. Xray keeps an
    /// emptied map; here it goes away with the last session, so that Remnawave,
    /// which reads NotFound as offline, is not told a departed user is online.
    fn online_of(&self, name: &str) -> Result<std::collections::HashMap<String, i64>, Status> {
        self.state
            .stats
            .online_ips(online_user(name)?)
            .ok_or_else(|| Status::not_found(format!("{name} not found.")))
    }
}

#[tonic::async_trait]
impl StatsService for Api {
    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let request = request.into_inner();
        if request.name.starts_with("outbound>>>") {
            if let Some(router) = self.backend.go() {
                return stats::stats_service_client::StatsServiceClient::new(
                    router.channel.clone(),
                )
                .get_stats(request)
                .await;
            }
        }
        let value = self
            .state
            .stats
            .counters
            .get(&request.name)
            .ok_or_else(|| Status::not_found(format!("{} not found.", request.name)))?;
        Ok(make_stat(request.name, read_counter(&value, request.reset)))
    }

    async fn query_stats(
        &self,
        request: Request<QueryStatsRequest>,
    ) -> Result<Response<QueryStatsResponse>, Status> {
        let request = request.into_inner();
        // One shard read-locked at a time: new sessions are not held up by the scan.
        let mut stat = Vec::new();
        self.state.stats.counters.for_each(|name, value| {
            if name.contains(&request.pattern) {
                stat.push(Stat {
                    name: name.to_owned(),
                    value: read_counter(value, request.reset),
                });
            }
        });
        if let Some(router) = self.backend.go()
            && !request.pattern.starts_with("user")
            && !request.pattern.starts_with("inbound")
        {
            let output =
                stats::stats_service_client::StatsServiceClient::new(router.channel.clone())
                    .query_stats(request)
                    .await?
                    .into_inner();
            stat = merge_query_stats(stat, output.stat);
        }
        Ok(Response::new(QueryStatsResponse { stat }))
    }

    async fn get_sys_stats(
        &self,
        _: Request<SysStatsRequest>,
    ) -> Result<Response<SysStatsResponse>, Status> {
        let uptime = self.state.started.elapsed().as_secs().min(u32::MAX as u64) as u32;
        let (alloc, sys, threads) = process_sys_stats();
        let num_goroutine = if threads > 0 {
            threads
        } else {
            self.state
                .stats
                .metrics
                .total_active_connections()
                .min(u32::MAX as i64) as u32
        };
        Ok(Response::new(SysStatsResponse {
            uptime,
            alloc,
            sys,
            num_goroutine,
            ..Default::default()
        }))
    }

    async fn get_stats_online(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let name = request.into_inner().name;
        let count = self
            .state
            .stats
            .online_ip_count(online_user(&name)?)
            .ok_or_else(|| Status::not_found(format!("{name} not found.")))?;
        Ok(make_stat(name, count as i64))
    }

    async fn get_stats_online_ip_list(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsOnlineIpListResponse>, Status> {
        let name = request.into_inner().name;
        let ips = self.online_of(&name)?;
        Ok(Response::new(GetStatsOnlineIpListResponse { name, ips }))
    }

    async fn get_all_online_users(
        &self,
        _: Request<GetAllOnlineUsersRequest>,
    ) -> Result<Response<GetAllOnlineUsersResponse>, Status> {
        // Xray answers with the names of its online maps, not bare emails;
        // Remnawave's node splits them at `>>>`.
        let users = self
            .state
            .stats
            .online_users()
            .into_iter()
            .map(|email| format!("user>>>{email}>>>online"))
            .collect();
        Ok(Response::new(GetAllOnlineUsersResponse { users }))
    }

    async fn get_users_stats(
        &self,
        request: Request<GetUsersStatsRequest>,
    ) -> Result<Response<GetUsersStatsResponse>, Status> {
        let request = request.into_inner();
        let include_traffic = request.include_traffic;
        let mut users: HashMap<Arc<str>, UserStat> = HashMap::new();
        self.state.stats.for_each_online(|email, ip, last_seen| {
            let user = users.entry(email.clone()).or_insert_with(|| UserStat {
                email: email.as_ref().to_owned(),
                ips: Vec::with_capacity(1),
                traffic: include_traffic.then(Default::default),
            });
            user.ips.push(OnlineIpEntry {
                ip: crate::state::online_address(&ip),
                last_seen,
            });
        });
        let out = if include_traffic {
            // Single 16-shard pass populates both online users and offline users
            // who still have unread traffic so short-lived sessions are not lost
            // between panel polls.
            let mut offline_traffic: HashMap<String, (i64, i64)> = HashMap::new();
            self.state.stats.counters.for_each(|name, counter| {
                let Some(rest) = name.strip_prefix("user>>>") else {
                    return;
                };
                let (email, is_uplink) =
                    if let Some(email) = rest.strip_suffix(">>>traffic>>>uplink") {
                        (email, true)
                    } else if let Some(email) = rest.strip_suffix(">>>traffic>>>downlink") {
                        (email, false)
                    } else {
                        return;
                    };
                if email.is_empty() {
                    return;
                }
                if let Some(user) = users.get_mut(email) {
                    let value = read_counter(counter, request.reset);
                    let traffic = user.traffic.get_or_insert_default();
                    if is_uplink {
                        traffic.uplink = value;
                    } else {
                        traffic.downlink = value;
                    }
                    return;
                }
                let value = read_counter(counter, request.reset);
                if value != 0 {
                    if let Some(entry) = offline_traffic.get_mut(email) {
                        if is_uplink {
                            entry.0 = value;
                        } else {
                            entry.1 = value;
                        }
                    } else {
                        let entry = if is_uplink { (value, 0) } else { (0, value) };
                        offline_traffic.insert(email.to_owned(), entry);
                    }
                }
            });
            let mut out = Vec::with_capacity(users.len() + offline_traffic.len());
            out.extend(users.into_values());
            out.extend(
                offline_traffic
                    .into_iter()
                    .map(|(email, (uplink, downlink))| UserStat {
                        email,
                        ips: Vec::new(),
                        traffic: Some(stats::TrafficUserStat { uplink, downlink }),
                    }),
            );
            out
        } else {
            users.into_values().collect()
        };
        Ok(Response::new(GetUsersStatsResponse { users: out }))
    }
}

/// Merges `outbound>>>` entries from the Go routing companion into `local`,
/// replacing any local `outbound>>>` entry with the same name so no duplicate
/// counter is returned.
fn merge_query_stats(mut local: Vec<Stat>, remote: Vec<Stat>) -> Vec<Stat> {
    let remote_outbound: Vec<Stat> = remote
        .into_iter()
        .filter(|entry| entry.name.starts_with("outbound>>>"))
        .collect();
    if !remote_outbound.is_empty() {
        let remote_names: std::collections::HashSet<&str> = remote_outbound
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        local.retain(|entry| !remote_names.contains(entry.name.as_str()));
        local.extend(remote_outbound);
    }
    local
}

/// Parses `/proc/self/status` for resident memory (`VmRSS`), swapped memory
/// (`VmSwap`), and OS thread count (`Threads`). Returns `(alloc, sys, threads)`
/// where `alloc = VmRSS` and `sys = VmRSS + VmSwap` (avoiding `VmSize`).
fn parse_proc_status(status: &str) -> (u64, u64, u32) {
    let mut rss_kib: u64 = 0;
    let mut swap_kib: u64 = 0;
    let mut threads: u32 = 0;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmSwap:") {
            swap_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    let rss = rss_kib.saturating_mul(1024);
    let swap = swap_kib.saturating_mul(1024);
    (rss, rss.saturating_add(swap), threads)
}

fn process_sys_stats() -> (u64, u64, u32) {
    #[cfg(target_os = "linux")]
    {
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        const SYS_STATS_CACHE_TTL: Duration = Duration::from_millis(500);
        static CACHE: Mutex<Option<(Instant, (u64, u64, u32))>> = Mutex::new(None);

        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some((captured_at, stats)) = *guard
            && now.saturating_duration_since(captured_at) < SYS_STATS_CACHE_TTL
        {
            return stats;
        }
        let stats = std::fs::read_to_string("/proc/self/status")
            .map(|status| parse_proc_status(&status))
            .unwrap_or((0, 0, 0));
        *guard = Some((now, stats));
        stats
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Outbound, Router, RoutingConfig};
    use crate::state::Traffic;
    use std::collections::HashMap;
    use std::sync::RwLock;
    use std::time::{Duration, Instant};

    fn typed(hex: &str) -> routing::TypedMessage {
        routing::TypedMessage {
            r#type: "xray.app.router.Config".into(),
            value: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        }
    }

    /// One length-delimited protobuf field.
    fn field(number: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_varint(u64::from(number << 3 | 2), &mut out);
        prost::encoding::encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(body);
        out
    }

    /// `Config` holding one rule with tag "BLOCK" plus `extra` rule fields.
    fn one_rule(extra: &[u8]) -> routing::TypedMessage {
        let rule = [field(1, b"BLOCK"), extra.to_vec()].concat();
        routing::TypedMessage {
            r#type: "xray.app.router.Config".into(),
            value: field(2, &rule),
        }
    }

    /// Current Xray: `common.geodata.IPRule` / `DomainRule` oneofs.
    #[test]
    fn add_rule_decodes_current_xray_schema() {
        // CIDRRule{cidr: CIDR{192.0.2.1, 32}} and its reverse form.
        let cidr = field(1, &[field(1, &[192, 0, 2, 1]), vec![0x10, 32]].concat());
        let custom = field(2, &cidr);
        let reversed = field(2, &[cidr, vec![0x10, 1]].concat());
        // GeoIPRule{file, code}
        let geoip = field(1, &[field(1, b"geoip.dat"), field(2, b"PRIVATE")].concat());
        let ext = field(
            1,
            &[field(1, b"my.dat"), field(2, b"LAN"), vec![0x18, 1]].concat(),
        );
        // DomainRule{custom: Domain{type, value}} and {geosite: GeoSiteRule}
        let full = field(2, &[vec![0x08, 3], field(2, b"full.test")].concat());
        let keyword = field(2, &field(2, b"keyw"));
        let site = field(
            1,
            &[
                field(1, b"geosite.dat"),
                field(2, b"GOOGLE"),
                field(3, b"cn@!ads"),
            ]
            .concat(),
        );
        let extra = [
            field(11, &custom),
            field(11, &reversed),
            field(10, &geoip),
            field(10, &ext),
            field(17, &custom),
            field(2, &full),
            field(2, &keyword),
            field(2, &site),
        ]
        .concat();
        let rule = decode_add_rules(one_rule(&extra)).unwrap().remove(0);
        assert_eq!(rule.source.0, ["192.0.2.1/32", "!192.0.2.1/32"]);
        assert_eq!(rule.ip.0, ["geoip:PRIVATE", "!ext:my.dat:LAN"]);
        assert_eq!(rule.local_ip.0, ["192.0.2.1/32"]);
        assert_eq!(
            rule.domain.0,
            ["full:full.test", "keyword:keyw", "geosite:GOOGLE@cn@!ads"]
        );
    }

    /// Remnawave Node's SDK still sends the flat `app.router.GeoIP` / `Domain`.
    /// Bytes produced by `@remnawave/xtls-sdk` 0.12.1.
    #[test]
    fn add_rule_decodes_legacy_schema() {
        let hex = "12740a05424c4f434b9a01066c6567616379120d0803120966756c6c2e74657374120f0802120b7375666669782e74657374120612046b6579771208080112045e726524520b0a075052495641544518016a005a2112080a04c0000201102012150a1020010db8000000000000000000000001108001";
        let rule = decode_add_rules(typed(hex)).unwrap().remove(0);
        assert_eq!(rule.rule_tag, "legacy");
        assert_eq!(rule.source.0, ["192.0.2.1/32", "2001:db8::1/128"]);
        assert_eq!(rule.ip.0, ["!geoip:PRIVATE"]);
        assert_eq!(
            rule.domain.0,
            [
                "full:full.test",
                "domain:suffix.test",
                "keyword:keyw",
                "regexp:^re$"
            ]
        );
    }

    /// A condition that cannot be honoured must reject the rule: dropping it
    /// would leave a rule matching far more traffic than was asked for.
    #[test]
    fn add_rule_rejects_conditions_it_would_drop() {
        let cases = [
            ("empty IPRule", field(11, &[])),
            (
                "bad CIDR",
                field(11, &field(2, &field(1, &field(1, &[1, 2, 3])))),
            ),
            ("empty DomainRule", field(2, &[])),
            (
                "attributes",
                field(15, &[field(1, b"k"), field(2, b"v")].concat()),
            ),
            ("process", field(21, b"curl")),
            ("local OS", field(23, b"linux")),
            ("unix network", field(13, &[4])),
        ];
        for (name, extra) in cases {
            assert!(decode_add_rules(one_rule(&extra)).is_err(), "{name}");
        }
    }

    fn free_tcp_port() -> u16 {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(23_000);
        loop {
            let port = NEXT.fetch_add(1, Ordering::Relaxed);
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    fn test_api(users: HashMap<uuid::Uuid, Client>) -> Api {
        let outbounds: Vec<Outbound> =
            serde_json::from_value(serde_json::json!([{"tag": "DIRECT", "protocol": "freedom"}]))
                .unwrap();
        let router = Router::new(RoutingConfig::default(), outbounds, None, None).unwrap();
        let state = Arc::new(State {
            inbounds: RwLock::new(HashMap::from([(
                "vless-in".to_owned(),
                Arc::new(RwLock::new(users.into())),
            )])),
            ss2022: RwLock::new(HashMap::new()),
            shadowsocks: RwLock::new(HashMap::new()),
            hysteria: RwLock::new(HashMap::new()),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            removed_users: RwLock::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: Arc::new(Traffic::default()),
            started: Instant::now(),
        });
        Api {
            state,
            backend: Arc::new(Backend::Native(router)),
            reloader: None,
            host_tun: None,
        }
    }

    fn listener_api() -> (Api, Arc<crate::reload::ConfigReloader>) {
        let outbounds: Vec<Outbound> =
            serde_json::from_value(serde_json::json!([{"tag": "DIRECT", "protocol": "freedom"}]))
                .unwrap();
        let router = Router::new(RoutingConfig::default(), outbounds, None, None).unwrap();
        let state = Arc::new(State {
            inbounds: RwLock::new(HashMap::new()),
            ss2022: RwLock::new(HashMap::new()),
            shadowsocks: RwLock::new(HashMap::new()),
            hysteria: RwLock::new(HashMap::new()),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            removed_users: RwLock::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: Arc::new(Traffic::default()),
            started: Instant::now(),
        });
        let backend = Arc::new(Backend::Native(router));
        let reloader = Arc::new(crate::reload::ConfigReloader::new(
            Vec::new(),
            state.clone(),
            backend.clone(),
            Arc::new(crate::cert_reload::CertReloader::new()),
        ));
        (
            Api {
                state,
                backend,
                reloader: Some(reloader.clone()),
                host_tun: None,
            },
            reloader,
        )
    }

    fn inbound_request(tag: &str, config: serde_json::Value) -> AddInboundRequest {
        AddInboundRequest {
            inbound: Some(InboundHandlerConfig {
                tag: tag.to_owned(),
                receiver_settings: None,
                proxy_settings: Some(TypedMessage {
                    r#type: "json".into(),
                    value: serde_json::to_vec(&config).unwrap(),
                }),
            }),
        }
    }

    async fn assert_refused(port: u16) {
        // A connection that was already queued in the accept backlog can finish
        // just after the listener closes; retry briefly instead of failing on
        // that one stale handshake.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            match tokio::time::timeout(
                Duration::from_millis(100),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            {
                Ok(Err(_)) | Err(_) => return,
                Ok(Ok(stream)) => drop(stream),
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "listener on port {port} must be closed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn add_inbound_starts_listener_survives_reload_and_remove_stops_it() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let id = uuid::Uuid::new_v4();
        let config = serde_json::json!({
            "protocol": "vless",
            "listen": "127.0.0.1",
            "port": port,
            "settings": {
                "decryption": "none",
                "clients": [{"id": id.to_string(), "email": "dyn@test"}],
            },
        });
        api.add_inbound(Request::new(inbound_request("dyn", config)))
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("AddInbound must start a listener");

        // A config reload that does not mention the API inbound must keep it.
        reloader
            .reload_from_json(r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#)
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("an API inbound must survive a reload");

        api.remove_inbound(Request::new(RemoveInboundRequest { tag: "dyn".into() }))
            .await
            .unwrap();
        assert_refused(port).await;
        assert_eq!(
            api.remove_inbound(Request::new(RemoveInboundRequest { tag: "dyn".into() }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
    }

    #[tokio::test]
    async fn unchanged_dynamic_shadowsocks_is_not_recreated_by_its_first_reload() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        // Nulls and a capitalised protocol used to make the first reload see a
        // different fingerprint and recreate a listener that had not changed.
        let config = serde_json::json!({
            "protocol": "Shadowsocks",
            "listen": "127.0.0.1",
            "port": port,
            "settings": {
                "method": "chacha20-ietf-poly1305",
                "password": "test-password",
                "clients": serde_json::Value::Null,
            },
        });
        api.add_inbound(Request::new(inbound_request("dynamic-ss", config)))
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("AddInbound must start the Shadowsocks listener");

        let summary = reloader
            .reload_from_json(r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#)
            .await
            .unwrap();
        assert_eq!(
            summary.inbounds_added, 0,
            "an unchanged dynamic inbound was recreated: {summary:?}"
        );
        assert_eq!(summary.inbounds_updated, 1, "{summary:?}");
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("the dynamic Shadowsocks listener must survive its first reload");
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn add_inbound_requires_a_tag_and_tagged_dynamic_roundtrip_works() {
        let (api, reloader) = listener_api();
        let user = uuid::Uuid::new_v4();
        let port = free_tcp_port();
        let config = serde_json::json!({
            "protocol": "vless",
            "listen": "127.0.0.1",
            "port": port,
            "settings": {
                "decryption": "none",
                "clients": [{"id": user.to_string(), "email": "u@test"}],
            },
        });
        let error = api
            .add_inbound(Request::new(inbound_request("", config.clone())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("tag"), "{}", error.message());
        assert!(
            api.state.dynamic_inbounds.read().unwrap().is_empty(),
            "a rejected empty tag must not leave a hidden dynamic inbound"
        );
        assert_refused(port).await;

        api.add_inbound(Request::new(inbound_request("dyn-tagged", config)))
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tagged AddInbound must start a listener");
        let list = api
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.inbounds.len(), 1);
        assert_eq!(list.inbounds[0].tag, "dyn-tagged");
        assert!(list.inbounds.iter().all(|inbound| !inbound.tag.is_empty()));
        // An unchanged dynamic inbound survives a config reload...
        reloader
            .reload_from_json(r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#)
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("the tagged dynamic inbound must survive reload");
        // ...and RemoveInbound really stops it, including after another reload.
        api.remove_inbound(Request::new(RemoveInboundRequest {
            tag: "dyn-tagged".into(),
        }))
        .await
        .unwrap();
        assert_refused(port).await;
        reloader
            .reload_from_json(r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#)
            .await
            .unwrap();
        assert_refused(port).await;
        assert!(api.state.dynamic_inbounds.read().unwrap().is_empty());
        assert!(
            api.list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner()
            .inbounds
            .is_empty()
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn configured_untagged_inbounds_still_start_and_list_with_empty_tag() {
        let (api, reloader) = listener_api();
        let user = uuid::Uuid::new_v4();
        let port = free_tcp_port();
        let config = serde_json::json!({
            "inbounds": [{
                "protocol": "vless",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": user.to_string(), "email": "u@test"}],
                },
            }],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        reloader
            .reload_from_json(&config.to_string())
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("an untagged inbound from the config file must still start");
        let list = api
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.inbounds.len(), 1);
        assert_eq!(list.inbounds[0].tag, "");
        // Config untagged handlers keep their Xray listing; the API's
        // tag-addressed Remove cannot address an empty tag.
        assert_eq!(
            api.remove_inbound(Request::new(RemoveInboundRequest { tag: String::new() }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn remove_user_rejects_an_empty_email() {
        let id = uuid::Uuid::new_v4();
        let user = Client::new(String::new(), "").unwrap().with_id(id);
        let api = test_api(HashMap::from([(user_key(id), user)]));
        let error = api
            .alter_inbound(Request::new(remove_user_req("vless-in", "")))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            api.state.inbounds.read().unwrap()["vless-in"]
                .read()
                .unwrap()
                .len(),
            1,
            "an empty email must not delete a user"
        );
    }

    #[tokio::test]
    async fn dynamic_remove_user_survives_a_reload() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let id = uuid::Uuid::new_v4();
        api.add_inbound(Request::new(inbound_request(
            "dyn",
            serde_json::json!({
                "protocol": "vless", "listen": "127.0.0.1", "port": port,
                "settings": {"decryption": "none",
                    "clients": [{"id": id.to_string(), "email": "d@test"}]},
            }),
        )))
        .await
        .unwrap();
        api.alter_inbound(Request::new(remove_user_req("dyn", "d@test")))
            .await
            .unwrap();
        assert!(
            api.state.inbounds.read().unwrap()["dyn"]
                .read()
                .unwrap()
                .is_empty()
        );
        reloader
            .reload_from_json(r#"{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}"#)
            .await
            .unwrap();
        assert!(
            api.state.inbounds.read().unwrap()["dyn"]
                .read()
                .unwrap()
                .is_empty(),
            "a reload must not resurrect a user removed through the API"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn api_cannot_address_private_untagged_keys() {
        let api = test_api(HashMap::new());
        let reserved = format!("{}x", crate::state::INTERNAL_TAG_PREFIX);
        let error = api
            .add_inbound(Request::new(inbound_request(
                &reserved,
                serde_json::json!({
                    "protocol": "vless", "port": 18449,
                    "settings": {"decryption": "none", "clients": []},
                }),
            )))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);

        let error = api
            .get_inbound_users(Request::new(GetInboundUserRequest {
                tag: reserved.clone(),
                email: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);

        let error = api
            .remove_inbound(Request::new(RemoveInboundRequest {
                tag: reserved.clone(),
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);

        let error = api
            .alter_inbound(Request::new(add_vless_req(
                &reserved,
                "x@test",
                uuid::Uuid::new_v4(),
                "",
            )))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn remove_inbound_stops_a_configured_listener_and_reload_restores_it() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let dokodemo_port = free_tcp_port();
        let id = uuid::Uuid::new_v4();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "configured",
                    "protocol": "vless",
                    "listen": "127.0.0.1",
                    "port": port,
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": id.to_string(), "email": "cfg@test"}],
                    },
                },
                {
                    "tag": "dokodemo",
                    "protocol": "dokodemo-door",
                    "listen": "127.0.0.1",
                    "port": dokodemo_port,
                    "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"},
                },
            ],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        reloader
            .reload_from_json(&config.to_string())
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("configured listener must be up");

        let listed = api
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner();
        for tag in ["configured", "dokodemo"] {
            let handler = listed
                .inbounds
                .iter()
                .find(|inbound| inbound.tag == tag)
                .unwrap_or_else(|| panic!("{tag} missing from ListInbounds"));
            let proxy = handler.proxy_settings.as_ref().expect("proxy settings");
            assert_eq!(proxy.r#type, "json", "{tag}");
            let value: serde_json::Value = serde_json::from_slice(&proxy.value).unwrap();
            assert_eq!(value["tag"], tag);
        }
        let dokodemo = listed
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == "dokodemo")
            .and_then(|inbound| inbound.proxy_settings.as_ref())
            .map(|proxy| serde_json::from_slice::<serde_json::Value>(&proxy.value).unwrap())
            .unwrap();
        assert_eq!(dokodemo["protocol"], "dokodemo-door");

        api.remove_inbound(Request::new(RemoveInboundRequest {
            tag: "configured".into(),
        }))
        .await
        .unwrap();
        assert_refused(port).await;
        let error = api
            .add_inbound(Request::new(inbound_request(
                "configured",
                config["inbounds"][0].clone(),
            )))
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            tonic::Code::FailedPrecondition,
            "a tag still present in the profile must not be re-added through the API"
        );
        let listed = api
            .list_inbounds(Request::new(ListInboundsRequest { is_only_tags: true }))
            .await
            .unwrap()
            .into_inner();
        assert!(
            !listed
                .inbounds
                .iter()
                .any(|inbound| inbound.tag == "configured")
        );

        reloader
            .reload_from_json(&config.to_string())
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("a reload must restore a configured inbound");
    }

    #[tokio::test]
    async fn listed_json_inbound_keeps_receiver_fields_and_authoritative_tag() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let id = uuid::Uuid::new_v4();
        let receiver = PbReceiverConfig {
            port_list: Some(PbPortList {
                range: vec![PbPortRange {
                    from: u32::from(port),
                    to: u32::from(port),
                }],
            }),
            listen: Some(PbIpOrDomain {
                address: Some(PbAddress::Ip(vec![127, 0, 0, 1])),
            }),
            ..Default::default()
        };
        let proxy_json = serde_json::json!({
            "tag": "stale-embedded-tag",
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [{"id": id.to_string(), "email": "dyn@test"}],
            },
        });
        let request = AddInboundRequest {
            inbound: Some(InboundHandlerConfig {
                tag: "live-tag".into(),
                receiver_settings: Some(TypedMessage {
                    r#type: "xray.app.proxyman.ReceiverConfig".into(),
                    value: receiver.encode_to_vec(),
                }),
                proxy_settings: Some(TypedMessage {
                    r#type: "json".into(),
                    value: serde_json::to_vec(&proxy_json).unwrap(),
                }),
            }),
        };
        api.add_inbound(Request::new(request)).await.unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("JSON handler combined with typed receiver must listen");

        let listed = api
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner();
        let handler = listed
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == "live-tag")
            .expect("dynamic inbound listed")
            .clone();
        assert!(
            handler.receiver_settings.is_some(),
            "typed receiver settings must survive ListInbounds"
        );
        let proxy = handler.proxy_settings.as_ref().unwrap();
        assert_eq!(proxy.r#type, "json");
        let value: serde_json::Value = serde_json::from_slice(&proxy.value).unwrap();
        assert_eq!(value["tag"], "live-tag");
        assert!(
            value.to_string().find("stale-embedded-tag").is_none(),
            "embedded stale tag leaked into ListInbounds: {value}"
        );
        assert_eq!(value["port"], port.to_string());
        assert_eq!(value["listen"], "127.0.0.1");

        api.remove_inbound(Request::new(RemoveInboundRequest {
            tag: "live-tag".into(),
        }))
        .await
        .unwrap();
        assert_refused(port).await;
        api.add_inbound(Request::new(AddInboundRequest {
            inbound: Some(handler),
        }))
        .await
        .expect("listed config must be accepted by AddInbound again");
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("round-tripped inbound must bind the same listener");
        reloader.stop_all().await;
    }

    #[test]
    fn typed_socks_auth_type_is_strictly_validated() {
        let noauth = PbSocksServer {
            auth_type: 0,
            accounts: HashMap::new(),
            udp_enabled: false,
        };
        assert_eq!(
            pb_socks_inbound(&noauth).unwrap()["settings"]["auth"],
            "noauth"
        );
        for auth_type in [-1, 2, i32::MAX] {
            let invalid = PbSocksServer {
                auth_type,
                accounts: HashMap::new(),
                udp_enabled: false,
            };
            let error = pb_socks_inbound(&invalid).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{auth_type}");
        }
        let mut accounts = HashMap::new();
        accounts.insert("user".to_owned(), "pass".to_owned());
        let password = PbSocksServer {
            auth_type: 1,
            accounts: accounts.clone(),
            udp_enabled: true,
        };
        let built = pb_socks_inbound(&password).unwrap();
        assert_eq!(built["settings"]["auth"], "password");
        assert_eq!(built["settings"]["accounts"].as_array().unwrap().len(), 1);
        let missing_accounts = PbSocksServer {
            auth_type: 1,
            accounts: HashMap::new(),
            udp_enabled: false,
        };
        assert_eq!(
            pb_socks_inbound(&missing_accounts).unwrap_err().code(),
            tonic::Code::InvalidArgument,
            "password auth with no accounts must not become an open listener"
        );
    }

    #[test]
    fn typed_vless_receiver_settings_build_a_startable_config() {
        let receiver = PbReceiverConfig {
            port_list: Some(PbPortList {
                range: vec![PbPortRange {
                    from: 18443,
                    to: 18443,
                }],
            }),
            listen: Some(PbIpOrDomain {
                address: Some(PbAddress::Ip(vec![127, 0, 0, 1])),
            }),
            ..Default::default()
        };
        let proxy = PbVlessInbound {
            users: Vec::new(),
            fallbacks: Vec::new(),
            decryption: "none".into(),
        };
        let built = dynamic_inbound_json(InboundHandlerConfig {
            tag: "typed".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: receiver.encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: VLESS_INBOUND_TYPE.into(),
                value: proxy.encode_to_vec(),
            }),
        })
        .unwrap();
        assert_eq!(built.tag, "typed");
        assert_eq!(built.raw["port"], "18443");
        assert_eq!(built.raw["listen"], "127.0.0.1");
        let parsed = crate::config::parse_inbound(built.raw, &[]).unwrap();
        assert_eq!(parsed.tag(), "typed");
    }

    #[test]
    fn typed_receiver_port_ranges_are_accepted_and_tls_is_rejected() {
        let receiver = PbReceiverConfig {
            port_list: Some(PbPortList {
                range: vec![PbPortRange {
                    from: 18443,
                    to: 18444,
                }],
            }),
            ..Default::default()
        };
        let proxy = PbVlessInbound {
            users: Vec::new(),
            fallbacks: Vec::new(),
            decryption: "none".into(),
        };
        let request = || InboundHandlerConfig {
            tag: "typed".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: receiver.encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: VLESS_INBOUND_TYPE.into(),
                value: proxy.encode_to_vec(),
            }),
        };
        let built = dynamic_inbound_json(request()).unwrap();
        assert_eq!(built.raw["port"], "18443-18444");
        match crate::config::parse_inbound(built.raw, &[]).unwrap() {
            crate::config::ParsedInbound::Vless(inbound) => {
                assert_eq!(inbound.addresses.len(), 2)
            }
            _ => panic!("typed VLESS inbound parsed as another protocol"),
        }

        let receiver = PbReceiverConfig {
            port_list: Some(PbPortList {
                range: vec![PbPortRange {
                    from: 18443,
                    to: 18443,
                }],
            }),
            stream_settings: Some(PbStreamConfig {
                security_type: "tls".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            dynamic_inbound_json(InboundHandlerConfig {
                tag: "typed".into(),
                receiver_settings: Some(TypedMessage {
                    r#type: "xray.app.proxyman.ReceiverConfig".into(),
                    value: receiver.encode_to_vec(),
                }),
                proxy_settings: Some(TypedMessage {
                    r#type: VLESS_INBOUND_TYPE.into(),
                    value: proxy.encode_to_vec(),
                }),
            })
            .err()
            .unwrap()
            .code(),
            tonic::Code::Unimplemented
        );
    }

    const RELAY_SERVER_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
    const RELAY_USER_KEY: &str = "ZmVkY2JhOTg3NjU0MzIxMA==";

    fn relay_inbound() -> crate::shadowsocks::Inbound {
        crate::shadowsocks::Inbound::parse(serde_json::json!({
            "tag": "relay",
            "port": 1,
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": RELAY_SERVER_KEY,
                "clients": [{
                    "password": RELAY_USER_KEY,
                    "email": "relay@test",
                    "address": "192.0.2.10",
                    "port": 1080,
                }],
            },
        }))
        .unwrap()
    }

    #[test]
    fn typed_network_enums_reject_unknown_values_instead_of_defaulting() {
        // Empty lists keep each protocol's Xray default.
        assert_eq!(pb_networks(&[]).unwrap(), "tcp");
        assert_eq!(pb_networks_both(&[]).unwrap(), "tcp,udp");
        assert_eq!(pb_networks(&[2]).unwrap(), "tcp");
        assert_eq!(pb_networks(&[3]).unwrap(), "udp");
        assert_eq!(pb_networks(&[2, 3]).unwrap(), "tcp,udp");
        assert_eq!(pb_networks(&[3, 2, 3]).unwrap(), "udp,tcp");
        assert_eq!(pb_networks_both(&[2]).unwrap(), "tcp");
        assert_eq!(pb_networks_both(&[3]).unwrap(), "udp");
        assert_eq!(pb_networks_both(&[2, 3]).unwrap(), "tcp,udp");
        for bad in [-1, 0, 1, 4, 99] {
            assert_eq!(
                pb_networks(&[bad]).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "pb_networks([{bad}])"
            );
            assert_eq!(
                pb_networks_both(&[bad]).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "pb_networks_both([{bad}])"
            );
        }
        // A valid value beside an unknown one must not hide the unknown enum.
        let mixed_cases: &[&[i32]] = &[&[2, 4], &[4, 2], &[2, 3, 0]];
        for mixed in mixed_cases {
            let error = pb_networks(mixed).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(
                error.message().contains("network enum"),
                "{}",
                error.message()
            );
        }

        let ss = PbSsInbound {
            users: Vec::new(),
            network: vec![4],
        };
        assert_eq!(
            pb_shadowsocks_inbound(&ss).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let single = PbSs2022Server {
            method: "2022-blake3-aes-128-gcm".into(),
            key: RELAY_SERVER_KEY.into(),
            email: String::new(),
            _level: 0,
            network: vec![4],
        };
        assert_eq!(
            pb_shadowsocks_2022_inbound(&single).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let multi = PbSs2022MultiUser {
            method: "2022-blake3-aes-128-gcm".into(),
            key: RELAY_SERVER_KEY.into(),
            users: Vec::new(),
            network: vec![4],
        };
        assert_eq!(
            pb_shadowsocks_2022_multi_inbound(&multi)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let relay = PbSs2022Relay {
            method: "2022-blake3-aes-128-gcm".into(),
            key: RELAY_SERVER_KEY.into(),
            destinations: vec![PbSs2022RelayDestination {
                key: RELAY_USER_KEY.into(),
                address: Some(PbIpOrDomain {
                    address: Some(PbAddress::Domain("relay.test".into())),
                }),
                port: 1080,
                email: "relay@test".into(),
                level: 0,
            }],
            network: vec![4],
        };
        assert_eq!(
            pb_shadowsocks_2022_relay_inbound(&relay)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let doko = PbDokodemo {
            rewrite_address: None,
            rewrite_port: 0,
            port_map: HashMap::new(),
            follow_redirect: false,
            allowed_networks: vec![4],
        };
        assert_eq!(
            pb_dokodemo_inbound(&doko).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn typed_relay_inbound_builds_relay_json() {
        let config = PbSs2022Relay {
            method: "2022-blake3-aes-128-gcm".into(),
            key: RELAY_SERVER_KEY.into(),
            destinations: vec![PbSs2022RelayDestination {
                key: RELAY_USER_KEY.into(),
                address: Some(PbIpOrDomain {
                    address: Some(PbAddress::Domain("relay.test".into())),
                }),
                port: 1080,
                email: "relay@test".into(),
                level: 0,
            }],
            network: vec![2, 3],
        };
        let receiver = PbReceiverConfig {
            port_list: Some(PbPortList {
                range: vec![PbPortRange { from: 1, to: 1 }],
            }),
            ..Default::default()
        };
        let built = dynamic_inbound_json(InboundHandlerConfig {
            tag: "relay".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: receiver.encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: SHADOWSOCKS_2022_RELAY_INBOUND_TYPE.into(),
                value: config.encode_to_vec(),
            }),
        })
        .unwrap();
        assert_eq!(built.proxy_type, SHADOWSOCKS_2022_RELAY_INBOUND_TYPE);
        let parsed = crate::config::parse_inbound(built.raw, &[]).unwrap();
        let crate::config::ParsedInbound::Shadowsocks(inbound) = parsed else {
            panic!("typed relay parsed as another protocol");
        };
        assert!(
            inbound
                .users
                .read()
                .unwrap()
                .values()
                .any(|client| client.is_relay())
        );
    }

    #[tokio::test]
    async fn relay_inbound_rejects_user_listing_and_lists_as_relay() {
        let api = test_api(HashMap::new());
        let inbound = relay_inbound();
        let modern = inbound.modern.as_ref().unwrap().info();
        assert!(modern.is_relay() && !modern.supports_user_management());
        api.state
            .shadowsocks
            .write()
            .unwrap()
            .insert("relay".into(), inbound.users.clone());
        api.state
            .ss2022
            .write()
            .unwrap()
            .insert("relay".into(), modern);

        let list = api
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .unwrap()
            .into_inner();
        let relay = list
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == "relay")
            .expect("relay inbound listed");
        assert_eq!(
            relay.proxy_settings.as_ref().unwrap().r#type,
            SHADOWSOCKS_2022_RELAY_INBOUND_TYPE
        );

        for error in [
            api.get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "relay".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
            api.get_inbound_users_count(Request::new(GetInboundUserRequest {
                tag: "relay".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
        ] {
            assert_eq!(error.code(), tonic::Code::Unimplemented);
        }

        // A relay's entries are destinations: neither adding users nor
        // removing a configured destination is a supported mutation.
        for error in [
            api.alter_inbound(Request::new(add_ss2022_req(
                "relay",
                "new@test",
                RELAY_USER_KEY,
            )))
            .await
            .unwrap_err(),
            api.alter_inbound(Request::new(remove_user_req("relay", "relay@test")))
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.code(), tonic::Code::Unimplemented);
            assert!(error.message().contains("relay"), "{}", error.message());
        }
        assert_eq!(inbound.users.read().unwrap().len(), 1);
    }

    fn add_ss2022_req(tag: &str, email: &str, key: &str) -> AlterInboundRequest {
        let op = AddUserOperation {
            user: Some(User {
                level: 0,
                email: email.to_owned(),
                account: Some(TypedMessage {
                    r#type: crate::ss2022::ACCOUNT_TYPE.into(),
                    value: crate::shadowsocks::ModernAccount {
                        key: key.to_owned(),
                    }
                    .encode_to_vec(),
                }),
            }),
        };
        AlterInboundRequest {
            tag: tag.to_owned(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                value: op.encode_to_vec(),
            }),
        }
    }

    fn add_vless_req(tag: &str, email: &str, id: uuid::Uuid, flow: &str) -> AlterInboundRequest {
        let op = AddUserOperation {
            user: Some(User {
                level: 0,
                email: email.to_owned(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.vless.Account".into(),
                    value: Account {
                        id: id.to_string(),
                        flow: flow.to_owned(),
                        encryption: "none".into(),
                        reverse: None,
                    }
                    .encode_to_vec(),
                }),
            }),
        };
        AlterInboundRequest {
            tag: tag.to_owned(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                value: op.encode_to_vec(),
            }),
        }
    }

    fn remove_user_req(tag: &str, email: &str) -> AlterInboundRequest {
        AlterInboundRequest {
            tag: tag.to_owned(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.RemoveUserOperation".into(),
                value: RemoveUserOperation {
                    email: email.to_owned(),
                }
                .encode_to_vec(),
            }),
        }
    }

    #[tokio::test]
    async fn vless_user_emails_are_case_insensitive_for_add_list_and_remove() {
        let api = test_api(HashMap::new());
        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        api.alter_inbound(Request::new(add_vless_req(
            "vless-in",
            "Alice@Test",
            first,
            "",
        )))
        .await
        .unwrap();
        let duplicate = api
            .alter_inbound(Request::new(add_vless_req(
                "vless-in",
                "alice@test",
                second,
                "",
            )))
            .await
            .unwrap_err();
        assert_eq!(duplicate.code(), tonic::Code::AlreadyExists);

        let listed = api
            .get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "vless-in".into(),
                email: "alice@test".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.users.len(), 1);
        assert_eq!(listed.users[0].email, "Alice@Test");

        api.alter_inbound(Request::new(remove_user_req("vless-in", "ALICE@TEST")))
            .await
            .unwrap();
        assert!(
            api.state
                .inbounds
                .read()
                .unwrap()
                .get("vless-in")
                .unwrap()
                .read()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn shadowsocks_remove_user_ignores_case_and_chacha2022_refuses_add_user() {
        let api = test_api(HashMap::new());
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let account = crate::shadowsocks::Client::modern(
            crate::ss2022::Method::parse("2022-blake3-aes-256-gcm").unwrap(),
            "Alice@Test".to_owned(),
            key.to_owned(),
        )
        .unwrap();
        let id = account.id();
        let users: Arc<crate::shadowsocks::Users> = Arc::new(RwLock::new(
            crate::state::UserMap::from_iter([(id, account)]),
        ));
        api.state
            .shadowsocks
            .write()
            .unwrap()
            .insert("ss-in".to_owned(), users.clone());
        api.state.stats.shaper.configure_user(
            "Alice@Test",
            0,
            Some(crate::shaper::SpeedLimit {
                uplink_bps: 8_000,
                downlink_bps: 8_000,
                burst_bytes: 1_000,
            }),
        );
        assert!(api.state.stats.shaper.has_user("Alice@Test"));
        api.alter_inbound(Request::new(remove_user_req("ss-in", "alice@test")))
            .await
            .unwrap();
        assert!(users.read().unwrap().is_empty());
        assert!(
            !api.state.stats.shaper.has_user("Alice@Test"),
            "stats must be removed under the stored spelling"
        );

        // chacha20 2022 has no user list: AddUser is unimplemented, as in Xray.
        let chacha = crate::shadowsocks::Inbound::parse(serde_json::json!({
            "tag": "ss-chacha", "port": 18448, "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-chacha20-poly1305",
                "password": key,
                "email": "chacha@test",
            },
        }))
        .unwrap();
        let chacha_info = chacha.modern.as_ref().unwrap().info();
        assert_eq!(
            chacha_info.method(),
            crate::ss2022::Method::ChaCha20Poly1305
        );
        assert!(!chacha_info.supports_user_management());
        api.state
            .shadowsocks
            .write()
            .unwrap()
            .insert("ss-chacha".to_owned(), chacha.users.clone());
        api.state
            .ss2022
            .write()
            .unwrap()
            .insert("ss-chacha".to_owned(), chacha_info);
        let op = AddUserOperation {
            user: Some(User {
                level: 0,
                email: "bob@test".to_owned(),
                account: Some(TypedMessage {
                    r#type: crate::ss2022::ACCOUNT_TYPE.into(),
                    value: crate::shadowsocks::ModernAccount {
                        key: key.to_owned(),
                    }
                    .encode_to_vec(),
                }),
            }),
        };
        let status = api
            .alter_inbound(Request::new(AlterInboundRequest {
                tag: "ss-chacha".to_owned(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                    value: op.encode_to_vec(),
                }),
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unimplemented);
        assert!(
            status.message().contains("single-user"),
            "{}",
            status.message()
        );

        // The built-in single-key credential is not an API user: it cannot be
        // removed and must not be exposed by either listing RPC.
        let remove = api
            .alter_inbound(Request::new(remove_user_req("ss-chacha", "CHACHA@TEST")))
            .await
            .unwrap_err();
        assert_eq!(remove.code(), tonic::Code::Unimplemented);
        assert!(
            remove.message().contains("single-user"),
            "{}",
            remove.message()
        );
        for error in [
            api.get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "ss-chacha".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
            api.get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "ss-chacha".into(),
                email: "chacha@test".into(),
            }))
            .await
            .unwrap_err(),
            api.get_inbound_users_count(Request::new(GetInboundUserRequest {
                tag: "ss-chacha".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
        ] {
            assert_eq!(error.code(), tonic::Code::Unimplemented);
            assert!(
                error.message().contains("single-user"),
                "{}",
                error.message()
            );
        }
        assert_eq!(chacha.users.read().unwrap().len(), 1);
    }

    /// Opens a real Shadowsocks 2022 TCP request through the listener and
    /// reports whether the authenticated target accepted the connection.
    async fn ss2022_tcp_reaches_target(port: u16, keys: &crate::ss2022::Keys) -> bool {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (seen, seen_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            if let Ok(Ok((mut socket, _))) =
                tokio::time::timeout(Duration::from_secs(2), target.accept()).await
            {
                use tokio::io::AsyncReadExt as _;
                let mut byte = [0u8; 1];
                let _ = socket.read(&mut byte).await;
                let _ = seen.send(());
            }
        });
        let Ok((_salt, wire, _key)) =
            keys.request(&crate::routing::Target::socket(target_addr), b"hi")
        else {
            task.abort();
            return false;
        };
        let Ok(mut client) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
            task.abort();
            return false;
        };
        {
            use tokio::io::AsyncWriteExt as _;
            if client.write_all(&wire).await.is_err() {
                task.abort();
                return false;
            }
        }
        let reached = tokio::time::timeout(Duration::from_secs(2), seen_rx)
            .await
            .is_ok_and(|result| result.is_ok());
        drop(client);
        task.abort();
        reached
    }

    /// An authenticated Shadowsocks 2022 TCP session that has already
    /// delivered its first payload to the target and is waiting there.
    struct ActiveSs2022Session {
        _client: tokio::net::TcpStream,
        ready: tokio::sync::oneshot::Receiver<()>,
        closed: tokio::task::JoinHandle<bool>,
    }

    async fn open_ss2022_session(
        port: u16,
        keys: &crate::ss2022::Keys,
        payload: &[u8],
    ) -> ActiveSs2022Session {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let expected = payload.to_vec();
        let closed = tokio::spawn(async move {
            let Ok(Ok((mut upstream, _))) =
                tokio::time::timeout(Duration::from_secs(5), target.accept()).await
            else {
                panic!("authenticated Shadowsocks request did not reach the target");
            };
            let mut got = vec![0u8; expected.len()];
            upstream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            let _ = ready_tx.send(());
            let mut trailing = [0u8; 1];
            match upstream.read(&mut trailing).await {
                Ok(0) | Err(_) => true,
                Ok(_) => false,
            }
        });
        let (_salt, wire, _key) = keys
            .request(&crate::routing::Target::socket(target_addr), payload)
            .unwrap();
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client.write_all(&wire).await.unwrap();
        ActiveSs2022Session {
            _client: client,
            ready: ready_rx,
            closed,
        }
    }

    async fn wait_ss2022_session_ready(session: &mut ActiveSs2022Session) {
        tokio::time::timeout(Duration::from_secs(5), &mut session.ready)
            .await
            .expect("Shadowsocks target did not receive the first payload")
            .expect("target task ended before reporting readiness");
    }

    async fn assert_ss2022_session_revoked(session: &mut ActiveSs2022Session) {
        match tokio::time::timeout(Duration::from_secs(2), &mut session.closed).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => panic!("target received unexpected data on the old session"),
            Ok(Err(error)) => panic!("target task failed: {error}"),
            Err(_) => {
                session.closed.abort();
                panic!("old Shadowsocks session kept relaying after its credentials were revoked");
            }
        }
    }

    #[tokio::test]
    async fn shadowsocks_single_key_aes_2022_api_is_read_only_and_keeps_relaying() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let server_key = STANDARD.encode([1u8; 16]);
        let extra_key = STANDARD.encode([2u8; 16]);
        let config = serde_json::json!({
            "inbounds": [{
                "tag": "ss-single",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": server_key.clone(),
                    "email": "server@test",
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
        });
        reloader
            .reload_from_json(&config.to_string())
            .await
            .unwrap();

        let (users, info) = api
            .shadowsocks_inbound("ss-single")
            .expect("started Shadowsocks inbound is tracked by the API");
        let info = info.expect("2022 inbound keeps its capability metadata");
        assert_eq!(info.method(), crate::ss2022::Method::Aes128);
        assert!(!info.is_relay());
        assert!(!info.supports_user_management());
        let original_id = users.read().unwrap().keys().next().copied().unwrap();

        let added = api
            .alter_inbound(Request::new(add_ss2022_req(
                "ss-single",
                "new@test",
                &extra_key,
            )))
            .await
            .unwrap_err();
        assert_eq!(added.code(), tonic::Code::Unimplemented);
        assert!(
            added.message().contains("single-user"),
            "{}",
            added.message()
        );
        assert_eq!(
            users.read().unwrap().len(),
            1,
            "AddUser must not insert an unused credential into a single-key listener"
        );

        let removed = api
            .alter_inbound(Request::new(remove_user_req("ss-single", "SERVER@TEST")))
            .await
            .unwrap_err();
        assert_eq!(removed.code(), tonic::Code::Unimplemented);
        assert!(
            removed.message().contains("single-user"),
            "{}",
            removed.message()
        );
        {
            let users = users.read().unwrap();
            assert_eq!(users.len(), 1);
            let original = users
                .get(&original_id)
                .expect("built-in credential remains");
            assert_eq!(original.user.email, "server@test");
        }

        for error in [
            api.get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "ss-single".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
            api.get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "ss-single".into(),
                email: "server@test".into(),
            }))
            .await
            .unwrap_err(),
            api.get_inbound_users_count(Request::new(GetInboundUserRequest {
                tag: "ss-single".into(),
                email: String::new(),
            }))
            .await
            .unwrap_err(),
        ] {
            assert_eq!(error.code(), tonic::Code::Unimplemented);
            assert!(
                error.message().contains("single-user"),
                "{}",
                error.message()
            );
        }

        let keys = crate::ss2022::Keys::parse(crate::ss2022::Method::Aes128, &server_key).unwrap();
        assert!(
            ss2022_tcp_reaches_target(port, &keys).await,
            "the original single-key credential must keep relaying after rejected API mutations"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_multi_user_aes_2022_api_adds_lists_and_removes_users() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let server_key = STANDARD.encode([7u8; 16]);
        let alice_key = STANDARD.encode([8u8; 16]);
        let bob_key = STANDARD.encode([9u8; 16]);
        let config = serde_json::json!({
            "inbounds": [{
                "tag": "ss-multi",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": server_key.clone(),
                    "clients": [{"password": alice_key, "email": "alice@test"}],
                },
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
        });
        reloader
            .reload_from_json(&config.to_string())
            .await
            .unwrap();

        let (users, info) = api.shadowsocks_inbound("ss-multi").unwrap();
        let info = info.expect("multi-user inbound keeps its capability metadata");
        assert!(!info.is_relay());
        assert!(info.supports_user_management());
        assert_eq!(users.read().unwrap().len(), 1);

        api.alter_inbound(Request::new(add_ss2022_req(
            "ss-multi", "Bob@Test", &bob_key,
        )))
        .await
        .unwrap();
        {
            let users = users.read().unwrap();
            assert_eq!(users.len(), 2);
            assert!(
                users
                    .values()
                    .any(|client| client.user.email == "alice@test")
            );
            assert!(users.values().any(|client| client.user.email == "Bob@Test"));
        }
        let listed = api
            .get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "ss-multi".into(),
                email: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        let mut emails: Vec<_> = listed.users.into_iter().map(|user| user.email).collect();
        emails.sort();
        assert_eq!(emails, ["Bob@Test", "alice@test"]);

        let server_key_copy = server_key.clone();
        let keys = crate::ss2022::Keys::parse(
            crate::ss2022::Method::Aes128,
            &format!("{server_key_copy}:{bob_key}"),
        )
        .unwrap();
        assert!(
            ss2022_tcp_reaches_target(port, &keys).await,
            "an API-added multi-user credential must authenticate on the live listener"
        );

        for (email, expected) in [("ALICE@TEST", 1usize), ("bob@test", 0usize)] {
            api.alter_inbound(Request::new(remove_user_req("ss-multi", email)))
                .await
                .unwrap();
            let users = users.read().unwrap();
            assert_eq!(users.len(), expected);
            assert!(
                !users
                    .values()
                    .any(|client| client.user.email.eq_ignore_ascii_case(email))
            );
        }
        let count = api
            .get_inbound_users_count(Request::new(GetInboundUserRequest {
                tag: "ss-multi".into(),
                email: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(count.count, 0);
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_method_change_revokes_active_sessions_and_readded_user_connects() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let server128 = STANDARD.encode([1u8; 16]);
        let cfg_key = STANDARD.encode([2u8; 16]);
        let bob_old_key = STANDARD.encode([3u8; 16]);
        let server256 = STANDARD.encode([4u8; 32]);
        let bob_new_key = STANDARD.encode([5u8; 32]);
        let config = |method: &str, server: &str, clients: serde_json::Value| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss",
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "shadowsocks",
                    "settings": {"method": method, "password": server, "clients": clients},
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };
        reloader
            .reload_from_json(
                &config(
                    "2022-blake3-aes-128-gcm",
                    &server128,
                    serde_json::json!([{"password": cfg_key, "email": "cfg@test"}]),
                )
                .to_string(),
            )
            .await
            .unwrap();
        api.alter_inbound(Request::new(add_ss2022_req("ss", "bob@test", &bob_old_key)))
            .await
            .unwrap();

        let (users, info) = api.shadowsocks_inbound("ss").unwrap();
        let info = info.unwrap();
        assert_eq!(info.method(), crate::ss2022::Method::Aes128);
        assert!(info.supports_user_management());
        let limit = || crate::shaper::SpeedLimit {
            uplink_bps: 8_000,
            downlink_bps: 8_000,
            burst_bytes: 1_000,
        };
        for email in ["cfg@test", "bob@test"] {
            api.state
                .stats
                .shaper
                .configure_user(email, 0, Some(limit()));
            assert!(api.state.stats.shaper.has_user(email));
        }
        let (cfg_user, bob_id, bob_user) = {
            let guard = users.read().unwrap();
            let cfg = guard
                .values()
                .find(|client| client.user.email == "cfg@test")
                .unwrap()
                .user
                .clone();
            let (bob_id, bob) = guard
                .iter()
                .find(|(_, client)| client.user.email == "bob@test")
                .map(|(id, client)| (*id, client.user.clone()))
                .unwrap();
            (cfg, bob_id, bob)
        };
        assert!(bob_user.is_dynamic());

        let cfg_keys = crate::ss2022::Keys::parse(
            crate::ss2022::Method::Aes128,
            &format!("{server128}:{cfg_key}"),
        )
        .unwrap();
        let bob_keys = crate::ss2022::Keys::parse(
            crate::ss2022::Method::Aes128,
            &format!("{server128}:{bob_old_key}"),
        )
        .unwrap();
        let mut cfg_session = open_ss2022_session(port, &cfg_keys, b"cfg-before").await;
        let mut bob_session = open_ss2022_session(port, &bob_keys, b"bob-before").await;
        wait_ss2022_session_ready(&mut cfg_session).await;
        wait_ss2022_session_ready(&mut bob_session).await;

        // AES-128 -> AES-256 changes the cipher and the server identity key.
        reloader
            .reload_from_json(
                &config("2022-blake3-aes-256-gcm", &server256, serde_json::json!([])).to_string(),
            )
            .await
            .unwrap();
        let (new_users, new_info) = api.shadowsocks_inbound("ss").unwrap();
        let new_info = new_info.unwrap();
        assert_eq!(new_info.method(), crate::ss2022::Method::Aes256);
        assert!(new_info.supports_user_management());
        assert!(
            !new_users.read().unwrap().contains_key(&bob_id),
            "the API user belonged to the old credentials and must leave the API"
        );
        assert!(new_users.read().unwrap().is_empty());
        tokio::time::timeout(Duration::from_secs(1), cfg_user.revoked())
            .await
            .expect("the old configured credential's signal must be revoked");
        tokio::time::timeout(Duration::from_secs(1), bob_user.revoked())
            .await
            .expect("the old API credential's signal must be revoked");
        assert_ss2022_session_revoked(&mut cfg_session).await;
        assert_ss2022_session_revoked(&mut bob_session).await;
        assert!(!api.state.stats.shaper.has_user("cfg@test"));
        assert!(!api.state.stats.shaper.has_user("bob@test"));

        // The new listener is still multi-user AES-256: AddUser must work and
        // the new credential must authenticate a new session.
        api.alter_inbound(Request::new(add_ss2022_req("ss", "bob@test", &bob_new_key)))
            .await
            .unwrap();
        assert!(new_users.read().unwrap().contains_key(&bob_id));
        let new_keys = crate::ss2022::Keys::parse(
            crate::ss2022::Method::Aes256,
            &format!("{server256}:{bob_new_key}"),
        )
        .unwrap();
        assert!(
            ss2022_tcp_reaches_target(port, &new_keys).await,
            "a newly added user must authenticate on the reloaded listener"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_single_key_password_rotation_revokes_the_built_in_user() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let old_server = STANDARD.encode([21u8; 16]);
        let new_server = STANDARD.encode([22u8; 16]);
        let config = |server: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss",
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "password": server,
                        "email": "server@test",
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };
        reloader
            .reload_from_json(&config(&old_server).to_string())
            .await
            .unwrap();
        let (users, _) = api.shadowsocks_inbound("ss").unwrap();
        let old_user = users.read().unwrap().values().next().unwrap().user.clone();
        api.state.stats.shaper.configure_user(
            "server@test",
            0,
            Some(crate::shaper::SpeedLimit {
                uplink_bps: 8_000,
                downlink_bps: 8_000,
                burst_bytes: 1_000,
            }),
        );
        let old_keys =
            crate::ss2022::Keys::parse(crate::ss2022::Method::Aes128, &old_server).unwrap();
        let mut active = open_ss2022_session(port, &old_keys, b"built-in-before").await;
        wait_ss2022_session_ready(&mut active).await;

        // Same method and address: only the built-in credential rotates.
        reloader
            .reload_from_json(&config(&new_server).to_string())
            .await
            .unwrap();
        let (new_users, info) = api.shadowsocks_inbound("ss").unwrap();
        assert!(!info.unwrap().supports_user_management());
        assert_eq!(new_users.read().unwrap().len(), 1);
        tokio::time::timeout(Duration::from_secs(1), old_user.revoked())
            .await
            .expect("an old single-key credential must be revoked when its password rotates");
        assert_ss2022_session_revoked(&mut active).await;
        assert!(
            !api.state.stats.shaper.has_user("server@test"),
            "the revoked built-in user's shaper bucket must be removed"
        );
        let new_keys =
            crate::ss2022::Keys::parse(crate::ss2022::Method::Aes128, &new_server).unwrap();
        assert!(
            ss2022_tcp_reaches_target(port, &new_keys).await,
            "the new single-key password must authenticate on the replacement listener"
        );
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_compatible_recreate_keeps_api_user_and_active_session() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let (api, reloader) = listener_api();
        let first = free_tcp_port();
        let second = free_tcp_port();
        let server = STANDARD.encode([11u8; 16]);
        let cfg_key = STANDARD.encode([12u8; 16]);
        let bob_key = STANDARD.encode([13u8; 16]);
        let config = |ports: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss",
                    "listen": "127.0.0.1",
                    "port": ports,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "password": server.clone(),
                        "clients": [{"password": cfg_key.clone(), "email": "cfg@test"}],
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
            })
        };
        reloader
            .reload_from_json(&config(&first.to_string()).to_string())
            .await
            .unwrap();
        api.alter_inbound(Request::new(add_ss2022_req("ss", "bob@test", &bob_key)))
            .await
            .unwrap();
        let (users, _) = api.shadowsocks_inbound("ss").unwrap();
        let (bob_id, bob_user) = users
            .read()
            .unwrap()
            .iter()
            .find(|(_, client)| client.user.email == "bob@test")
            .map(|(id, client)| (*id, client.user.clone()))
            .unwrap();
        api.state.stats.shaper.configure_user(
            "bob@test",
            0,
            Some(crate::shaper::SpeedLimit {
                uplink_bps: 8_000,
                downlink_bps: 8_000,
                burst_bytes: 1_000,
            }),
        );
        let bob_keys = crate::ss2022::Keys::parse(
            crate::ss2022::Method::Aes128,
            &format!("{server}:{bob_key}"),
        )
        .unwrap();
        let mut active = open_ss2022_session(first, &bob_keys, b"before-reload").await;
        wait_ss2022_session_ready(&mut active).await;

        // Adding a port recreates the listener with the same method and user
        // keys. The API user is moved to the new listener, not revoked.
        reloader
            .reload_from_json(&config(&format!("{first},{second}")).to_string())
            .await
            .unwrap();
        let (users, info) = api.shadowsocks_inbound("ss").unwrap();
        assert!(info.unwrap().supports_user_management());
        assert!(users.read().unwrap().contains_key(&bob_id));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), bob_user.revoked())
                .await
                .is_err(),
            "a carried API user with unchanged credentials must not be cancelled"
        );
        match tokio::time::timeout(Duration::from_millis(150), &mut active.closed).await {
            Err(_) => {}
            Ok(Ok(true)) => panic!("the carried user's active session was closed by the reload"),
            Ok(Ok(false)) => panic!("target saw unexpected bytes on the carried session"),
            Ok(Err(error)) => panic!("target task failed: {error}"),
        }
        assert!(
            api.state.stats.shaper.has_user("bob@test"),
            "the carried shaper bucket must not be dropped by reload"
        );
        assert!(
            ss2022_tcp_reaches_target(second, &bob_keys).await,
            "the new listener must authenticate the carried API user on its added port"
        );
        active.closed.abort();
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn shadowsocks_api_user_is_not_carried_across_a_method_change() {
        let (api, reloader) = listener_api();
        let port = free_tcp_port();
        let cfg = |method: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "ss",
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": method,
                        "password": "config-password",
                        "email": "cfg@test",
                    },
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            })
        };
        reloader
            .reload_from_json(&cfg("chacha20-ietf-poly1305").to_string())
            .await
            .unwrap();

        let account = crate::shadowsocks::Account {
            password: "api-password".into(),
            cipher_type: 7,
            iv_check: false,
        };
        let operation = AddUserOperation {
            user: Some(User {
                level: 0,
                email: "api@test".into(),
                account: Some(TypedMessage {
                    r#type: crate::shadowsocks::ACCOUNT_TYPE.into(),
                    value: account.encode_to_vec(),
                }),
            }),
        };
        api.alter_inbound(Request::new(AlterInboundRequest {
            tag: "ss".into(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                value: operation.encode_to_vec(),
            }),
        }))
        .await
        .unwrap();
        assert_eq!(
            api.state.shadowsocks.read().unwrap()["ss"]
                .read()
                .unwrap()
                .len(),
            2
        );

        reloader
            .reload_from_json(&cfg("aes-256-gcm").to_string())
            .await
            .unwrap();
        let users = api.state.shadowsocks.read().unwrap()["ss"].clone();
        let users = users.read().unwrap();
        assert_eq!(
            users.len(),
            1,
            "an API user with the old cipher must not be carried into the new method"
        );
        assert!(users.values().any(|client| client.user.email == "cfg@test"));
        drop(users);
        reloader.stop_all().await;
    }

    #[tokio::test]
    async fn alter_inbound_adds_new_user_and_rotates_uuid_on_revoke() {
        let old_id = uuid::Uuid::new_v4();
        let rotated_id = uuid::Uuid::new_v4();
        let new_user_id = uuid::Uuid::new_v4();
        let old_user = Client::new("alice".into(), VISION).unwrap().with_id(old_id);
        let old_signal = old_user.clone();
        let api = test_api(HashMap::from([(user_key(old_id), old_user)]));

        api.alter_inbound(Request::new(add_vless_req(
            "vless-in",
            "bob",
            new_user_id,
            "",
        )))
        .await
        .unwrap();
        assert!(
            api.state.inbounds.read().unwrap()["vless-in"]
                .read()
                .unwrap()
                .contains_key(&user_key(new_user_id))
        );

        api.alter_inbound(Request::new(remove_user_req("vless-in", "alice")))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_millis(50), old_signal.revoked())
            .await
            .unwrap();
        api.alter_inbound(Request::new(add_vless_req(
            "vless-in", "alice", rotated_id, VISION,
        )))
        .await
        .unwrap();

        let inbounds = api.state.inbounds.read().unwrap();
        let users = inbounds["vless-in"].read().unwrap();
        assert!(!users.contains_key(&user_key(old_id)));
        assert_eq!(users[&user_key(rotated_id)].email, "alice");
        assert!(users[&user_key(rotated_id)].vision);
        assert_eq!(users[&user_key(new_user_id)].email, "bob");
    }

    #[tokio::test]
    async fn loopback_grpc_all_services_and_reflection() {
        let _log = crate::log::test_log_guard();
        let outbounds: Vec<Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "DIRECT", "protocol": "freedom"},
            {"tag": "PROXY_A", "protocol": "blackhole"},
            {"tag": "PROXY_B", "protocol": "blackhole"}
        ]))
        .unwrap();
        let routing_cfg: RoutingConfig = serde_json::from_value(serde_json::json!({
            "balancers": [{
                "tag": "bal-1",
                "selector": ["PROXY_"]
            }],
            "rules": [{
                "type": "field",
                "ruleTag": "r-bal",
                "domain": ["full:balanced.example"],
                "balancerTag": "bal-1"
            }]
        }))
        .unwrap();
        let router = Router::new(routing_cfg, outbounds, None, None).unwrap();
        let state = Arc::new(State {
            inbounds: RwLock::new(HashMap::from([(
                "vless-in".to_owned(),
                Arc::new(RwLock::new(Default::default())),
            )])),
            ss2022: RwLock::new(HashMap::new()),
            shadowsocks: RwLock::new(HashMap::new()),
            hysteria: RwLock::new(HashMap::new()),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            removed_users: RwLock::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: Arc::new(Traffic::default()),
            started: Instant::now(),
        });
        let backend = Arc::new(Backend::Native(router));
        let reloader = Arc::new(crate::reload::ConfigReloader::new(
            Vec::new(),
            state.clone(),
            backend.clone(),
            Arc::new(crate::cert_reload::CertReloader::new()),
        ));

        // Bind a real loopback TCP listener for full end-to-end gRPC tests.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let api = Api {
            state: state.clone(),
            backend: backend.clone(),
            reloader: Some(reloader),
            host_tun: None,
        };
        let server_task = tokio::spawn(async move {
            let _ = build_server(api).serve_with_incoming(incoming).await;
        });

        let endpoint = format!("http://{addr}");
        let channel = tonic::transport::Endpoint::from_shared(endpoint)
            .unwrap()
            .connect()
            .await
            .unwrap();

        // 1. LoggerService.RestartLogger (with file rotation check)
        let log_path =
            std::env::temp_dir().join(format!("xrust-api-log-{}.log", uuid::Uuid::new_v4()));
        let log_cfg: crate::log::LogConfig = serde_json::from_value(serde_json::json!({
            "access": log_path.to_str().unwrap(),
            "error": "none",
            "loglevel": "info"
        }))
        .unwrap();
        crate::log::init(&log_cfg).unwrap();
        let _ = std::fs::remove_file(&log_path);
        let mut log_client =
            logger::logger_service_client::LoggerServiceClient::new(channel.clone());
        log_client
            .restart_logger(RestartLoggerRequest {})
            .await
            .unwrap();
        assert!(log_path.exists(), "RestartLogger must reopen log file");
        let _ = std::fs::remove_file(&log_path);

        // 2. HandlerService: ListInbounds, AddInbound, AlterInbound, RemoveInbound
        let mut h_client =
            handler::handler_service_client::HandlerServiceClient::new(channel.clone());
        let list = h_client
            .list_inbounds(ListInboundsRequest { is_only_tags: true })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.inbounds.len(), 1);
        assert_eq!(list.inbounds[0].tag, "vless-in");
        assert!(list.inbounds[0].proxy_settings.is_none());

        let dyn_uid = uuid::Uuid::new_v4();
        let dyn_port = free_tcp_port();
        let dyn_json = serde_json::json!({
            "protocol": "vless",
            "listen": "127.0.0.1",
            "port": dyn_port,
            "settings": {
                "decryption": "none",
                "clients": [{ "id": dyn_uid.to_string(), "email": "dyn@test" }],
            }
        })
        .to_string();
        h_client
            .add_inbound(AddInboundRequest {
                inbound: Some(InboundHandlerConfig {
                    tag: "dyn-vless".into(),
                    receiver_settings: None,
                    proxy_settings: Some(TypedMessage {
                        r#type: "json".into(),
                        value: dyn_json.into_bytes(),
                    }),
                }),
            })
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", dyn_port))
            .await
            .expect("AddInbound must start a listener");
        let full_list = h_client
            .list_inbounds(ListInboundsRequest {
                is_only_tags: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(full_list.inbounds.len(), 2);
        assert!(
            full_list
                .inbounds
                .iter()
                .all(|i| i.proxy_settings.is_some())
        );
        let dynamic = full_list
            .inbounds
            .iter()
            .find(|i| i.tag == "dyn-vless")
            .and_then(|i| i.proxy_settings.as_ref())
            .unwrap();
        assert_eq!(dynamic.r#type, "json");
        let dynamic_json: serde_json::Value = serde_json::from_slice(&dynamic.value).unwrap();
        assert_eq!(dynamic_json["protocol"], "vless");

        let cnt = h_client
            .get_inbound_users_count(GetInboundUserRequest {
                tag: "dyn-vless".into(),
                email: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(cnt.count, 1);

        h_client
            .remove_inbound(RemoveInboundRequest {
                tag: "dyn-vless".into(),
            })
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                tokio::net::TcpStream::connect(("127.0.0.1", dyn_port))
            )
            .await
            .map(|result| result.is_err())
            .unwrap_or(true),
            "RemoveInbound must stop the listener"
        );
        assert!(
            h_client
                .remove_inbound(RemoveInboundRequest {
                    tag: "dyn-vless".into(),
                })
                .await
                .is_err()
        );

        // 3. HandlerService: ListOutbounds, AddOutbound, AlterOutbound, RemoveOutbound
        let obs = h_client
            .list_outbounds(ListOutboundsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(obs.outbounds.len(), 3);

        h_client
            .add_outbound(AddOutboundRequest {
                outbound: Some(OutboundHandlerConfig {
                    tag: "DYN_BLOCK".into(),
                    sender_settings: None,
                    proxy_settings: Some(TypedMessage {
                        r#type: "xray.proxy.blackhole.Config".into(),
                        value: Vec::new(),
                    }),
                    expire: 0,
                    comment: String::new(),
                }),
            })
            .await
            .unwrap();
        assert_eq!(
            h_client
                .list_outbounds(ListOutboundsRequest {})
                .await
                .unwrap()
                .into_inner()
                .outbounds
                .len(),
            4
        );
        assert_eq!(
            h_client
                .alter_outbound(AlterOutboundRequest {
                    tag: "DYN_BLOCK".into(),
                    operation: None,
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
        h_client
            .remove_outbound(RemoveOutboundRequest {
                tag: "DYN_BLOCK".into(),
            })
            .await
            .unwrap();
        // Xray answers OK for an unknown outbound tag.
        h_client
            .remove_outbound(RemoveOutboundRequest {
                tag: "DYN_BLOCK".into(),
            })
            .await
            .unwrap();

        // 4. RoutingService: GetBalancerInfo, OverrideBalancerTarget, AddRule, ListRule,
        //    TestRoute, SubscribeRoutingStats, RemoveRule
        let mut r_client =
            routing::routing_service_client::RoutingServiceClient::new(channel.clone());
        let binfo = r_client
            .get_balancer_info(routing::GetBalancerInfoRequest {
                tag: "bal-1".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .balancer
            .unwrap();
        assert_eq!(binfo.r#override.unwrap().target, "");
        assert!(!binfo.principle_target.unwrap().tag.is_empty());

        r_client
            .override_balancer_target(routing::OverrideBalancerTargetRequest {
                balancer_tag: "bal-1".into(),
                target: "PROXY_B".into(),
            })
            .await
            .unwrap();
        let binfo2 = r_client
            .get_balancer_info(routing::GetBalancerInfoRequest {
                tag: "bal-1".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .balancer
            .unwrap();
        assert_eq!(binfo2.r#override.unwrap().target, "PROXY_B");

        // AddRule (protobuf) with shouldAppend = true
        let pb_cfg = PbRouterConfig {
            rule: vec![PbRoutingRule {
                tag: "PROXY_A".into(),
                rule_tag: "r-dyn".into(),
                // Legacy flat `Domain`, type Full.
                domain: vec![
                    PbDomain {
                        r#type: 3,
                        value: "blocked.example".into(),
                    }
                    .encode_to_vec(),
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        r_client
            .add_rule(routing::AddRuleRequest {
                config: Some(routing::TypedMessage {
                    r#type: "xray.app.router.Config".into(),
                    value: pb_cfg.encode_to_vec(),
                }),
                should_append: true,
            })
            .await
            .unwrap();

        let listed = r_client
            .list_rule(routing::ListRuleRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.rules.len(), 2);

        // SubscribeRoutingStats + TestRoute(publish_result = true)
        let mut sub_stream = r_client
            .subscribe_routing_stats(routing::SubscribeRoutingStatsRequest {
                field_selectors: vec!["inbound".into(), "domain".into(), "outbound".into()],
            })
            .await
            .unwrap()
            .into_inner();

        let tested = r_client
            .test_route(routing::TestRouteRequest {
                routing_context: Some(routing::RoutingContext {
                    inbound_tag: "vless-in".into(),
                    network: 2, // TCP
                    target_domain: "blocked.example".into(),
                    target_port: 443,
                    ..Default::default()
                }),
                field_selectors: vec![],
                publish_result: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(tested.outbound_tag, "PROXY_A");

        let pushed = tokio::time::timeout(Duration::from_secs(2), sub_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(pushed.inbound_tag, "vless-in");
        assert_eq!(pushed.target_domain, "blocked.example");
        assert_eq!(pushed.outbound_tag, "PROXY_A");
        assert_eq!(
            pushed.target_port, 0,
            "field selector must omit unselected port"
        );

        // RemoveRule
        r_client
            .remove_rule(routing::RemoveRuleRequest {
                rule_tag: "r-dyn".into(),
            })
            .await
            .unwrap();
        let tested_after = r_client
            .test_route(routing::TestRouteRequest {
                routing_context: Some(routing::RoutingContext {
                    inbound_tag: "vless-in".into(),
                    network: 2,
                    target_domain: "blocked.example".into(),
                    target_port: 443,
                    ..Default::default()
                }),
                field_selectors: vec![],
                publish_result: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(tested_after.outbound_tag, "DIRECT");

        // 5. StatsService.GetSysStats
        let mut s_client = stats::stats_service_client::StatsServiceClient::new(channel.clone());
        let _sys = s_client
            .get_sys_stats(SysStatsRequest {})
            .await
            .unwrap()
            .into_inner();

        // 6. gRPC Server Reflection v1 & v1alpha
        let mut ref_v1 =
            reflection_v1::server_reflection_client::ServerReflectionClient::new(channel.clone());
        let req_stream = tokio_stream::iter(vec![
            reflection_v1::ServerReflectionRequest {
                host: String::new(),
                message_request: Some(
                    reflection_v1::server_reflection_request::MessageRequest::ListServices(
                        String::new(),
                    ),
                ),
            },
            reflection_v1::ServerReflectionRequest {
                host: String::new(),
                message_request: Some(
                    reflection_v1::server_reflection_request::MessageRequest::FileContainingSymbol(
                        "xray.app.log.command.LoggerService".into(),
                    ),
                ),
            },
        ]);
        let mut resp_stream = ref_v1
            .server_reflection_info(req_stream)
            .await
            .unwrap()
            .into_inner();
        let r1 = resp_stream.message().await.unwrap().unwrap();
        let Some(reflection_v1::server_reflection_response::MessageResponse::ListServicesResponse(
            svcs,
        )) = r1.message_response
        else {
            panic!("expected ListServicesResponse");
        };
        let names: Vec<String> = svcs.service.into_iter().map(|s| s.name).collect();
        assert!(names.contains(&"xray.app.log.command.LoggerService".to_owned()));
        assert!(names.contains(&"xray.app.proxyman.command.HandlerService".to_owned()));
        assert!(names.contains(&"xray.app.router.command.RoutingService".to_owned()));
        assert!(names.contains(&"xray.app.stats.command.StatsService".to_owned()));

        let r2 = resp_stream.message().await.unwrap().unwrap();
        assert!(matches!(
            r2.message_response,
            Some(
                reflection_v1::server_reflection_response::MessageResponse::FileDescriptorResponse(
                    _
                )
            )
        ));

        let mut ref_v1a =
            reflection_v1alpha::server_reflection_client::ServerReflectionClient::new(channel);
        let req_stream_a = tokio_stream::iter(vec![reflection_v1alpha::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(
                reflection_v1alpha::server_reflection_request::MessageRequest::ListServices(
                    String::new(),
                ),
            ),
        }]);
        let mut resp_stream_a = ref_v1a
            .server_reflection_info(req_stream_a)
            .await
            .unwrap()
            .into_inner();
        let ra = resp_stream_a.message().await.unwrap().unwrap();
        assert!(matches!(
            ra.message_response,
            Some(
                reflection_v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(
                    _
                )
            )
        ));

        server_task.abort();
    }

    #[tokio::test]
    async fn stats_service_online_grpc_formats_and_lifecycle() {
        let api = test_api(HashMap::new());
        let stats = api.state.stats.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = api.state.clone();
        let server_backend = api.backend.clone();
        let server_task = tokio::spawn(async move {
            let _ = serve_tcp_listener(listener, server_state, server_backend).await;
        });

        let endpoint = format!("http://{addr}");
        let channel = tonic::transport::Endpoint::from_shared(endpoint)
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = stats::stats_service_client::StatsServiceClient::new(channel);

        // Offline user -> NotFound (Remnawave expects NotFound for offline users).
        let err = client
            .get_stats_online(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert!(err.message().contains("user>>>alice>>>online not found."));

        let err = client
            .get_stats_online_ip_list(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let all = client
            .get_all_online_users(GetAllOnlineUsersRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(all.users.is_empty());

        // Open IPv4, IPv4-mapped IPv6 (same canonical IPv4), IPv6, and loopback (excluded).
        let a_v4_1 = crate::state::Meter::new(
            stats.clone(),
            "vless-in",
            Some("DIRECT"),
            "alice",
            "198.51.100.7".parse().unwrap(),
        );
        let a_v4_2 = crate::state::Meter::new(
            stats.clone(),
            "vless-in",
            Some("DIRECT"),
            "alice",
            "::ffff:198.51.100.7".parse().unwrap(),
        );
        let a_v6 = crate::state::Meter::new(
            stats.clone(),
            "vless-in",
            Some("DIRECT"),
            "alice",
            "2001:db8::7".parse().unwrap(),
        );
        let _loopback = crate::state::Meter::new(
            stats.clone(),
            "vless-in",
            Some("DIRECT"),
            "bob",
            "127.0.0.1".parse().unwrap(),
        );
        a_v4_1.add(1024, true);
        a_v6.add(2048, false);
        _loopback.add(512, true);

        let online_stat = client
            .get_stats_online(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner()
            .stat
            .unwrap();
        assert_eq!(online_stat.name, "user>>>alice>>>online");
        assert_eq!(online_stat.value, 2);

        let ip_list = client
            .get_stats_online_ip_list(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(ip_list.name, "user>>>alice>>>online");
        let mut keys: Vec<_> = ip_list.ips.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["198.51.100.7", "[2001:db8::7]"]);

        let all = client
            .get_all_online_users(GetAllOnlineUsersRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(all.users, ["user>>>alice>>>online"]);

        // Bulk GetUsersStats with include_traffic + reset reports and resets online users
        // as well as offline users who still have unread traffic.
        let mut bulk = client
            .get_users_stats(GetUsersStatsRequest {
                include_traffic: true,
                reset: true,
            })
            .await
            .unwrap()
            .into_inner();
        bulk.users.sort_by(|a, b| a.email.cmp(&b.email));
        assert_eq!(bulk.users.len(), 2);
        assert_eq!(bulk.users[0].email, "alice");
        assert_eq!(bulk.users[0].ips.len(), 2);
        let traffic = bulk.users[0].traffic.as_ref().unwrap();
        assert_eq!(traffic.uplink, 1024);
        assert_eq!(traffic.downlink, 2048);

        assert_eq!(bulk.users[1].email, "bob");
        assert!(bulk.users[1].ips.is_empty());
        let bob_traffic = bulk.users[1].traffic.as_ref().unwrap();
        assert_eq!(bob_traffic.uplink, 512);
        assert_eq!(bob_traffic.downlink, 0);

        // Bob's traffic counter was reset by the bulk GetUsersStats call.
        let bob_up = client
            .get_stats(GetStatsRequest {
                name: "user>>>bob>>>traffic>>>uplink".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner()
            .stat
            .unwrap();
        assert_eq!(bob_up.value, 0);

        // Dropping one of the two IPv4 sessions keeps both IPs online.
        drop(a_v4_1);
        let online_stat = client
            .get_stats_online(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner()
            .stat
            .unwrap();
        assert_eq!(online_stat.value, 2);

        // Dropping the second IPv4 session leaves only IPv6.
        drop(a_v4_2);
        let ip_list = client
            .get_stats_online_ip_list(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            ip_list.ips.keys().cloned().collect::<Vec<_>>(),
            ["[2001:db8::7]"]
        );

        // Dropping the last session removes alice immediately.
        drop(a_v6);
        let err = client
            .get_stats_online(GetStatsRequest {
                name: "user>>>alice>>>online".into(),
                reset: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // GetSysStats returns non-zero memory on Linux.
        let sys = client
            .get_sys_stats(SysStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        #[cfg(target_os = "linux")]
        assert!(sys.alloc > 0 && sys.sys > 0);
        let _ = sys.uptime;

        server_task.abort();
    }

    #[tokio::test]
    async fn subscribe_routing_stats_exits_on_idle_disconnect() {
        let service = test_api(HashMap::new());
        let Backend::Native(router) = service.backend.as_ref() else {
            unreachable!();
        };
        let stream = routing::routing_service_server::RoutingService::subscribe_routing_stats(
            &service,
            Request::new(routing::SubscribeRoutingStatsRequest {
                field_selectors: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(router.routing_subscriber_count(), 1);
        drop(stream);
        for _ in 0..50 {
            if router.routing_subscriber_count() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(router.routing_subscriber_count(), 0);
    }

    #[test]
    fn balancing_rules_in_add_rule_are_rejected_not_dropped() {
        let cfg = PbRouterConfig {
            balancing_rule: vec![vec![1, 2, 3]],
            ..Default::default()
        };
        let Err(err) = decode_add_rules(routing::TypedMessage {
            r#type: "xray.app.router.Config".into(),
            value: cfg.encode_to_vec(),
        }) else {
            panic!("balancing rules must be rejected");
        };
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    #[test]
    fn user_added_through_the_api_is_dynamic() {
        let user = Client::new("d@test".into(), "").unwrap().with_dynamic();
        assert!(user.is_dynamic());
    }

    #[test]
    fn parse_proc_status_uses_rss_swap_and_threads_not_vmsize() {
        let sample = "\
Name:\txrust
VmSize:\t104857600 kB
VmRSS:\t   51200 kB
VmSwap:\t    1024 kB
Threads:\t16
";
        let (alloc, sys, threads) = parse_proc_status(sample);
        assert_eq!(alloc, 51200 * 1024);
        assert_eq!(sys, (51200 + 1024) * 1024);
        assert_eq!(threads, 16);
    }

    #[test]
    fn merge_query_stats_deduplicates_outbound_entries() {
        let local = vec![
            Stat {
                name: "user>>>a@test>>>traffic>>>uplink".into(),
                value: 100,
            },
            Stat {
                name: "outbound>>>direct>>>traffic>>>uplink".into(),
                value: 10,
            },
            Stat {
                name: "outbound>>>native-only>>>traffic>>>uplink".into(),
                value: 25,
            },
        ];
        let remote = vec![
            Stat {
                name: "outbound>>>direct>>>traffic>>>uplink".into(),
                value: 999,
            },
            Stat {
                name: "user>>>ignored>>>traffic>>>uplink".into(),
                value: 555,
            },
        ];
        let merged = merge_query_stats(local, remote);
        assert_eq!(merged.len(), 3);
        let map: HashMap<String, i64> = merged.into_iter().map(|s| (s.name, s.value)).collect();
        assert_eq!(map.get("user>>>a@test>>>traffic>>>uplink"), Some(&100));
        assert_eq!(map.get("outbound>>>direct>>>traffic>>>uplink"), Some(&999));
        assert_eq!(
            map.get("outbound>>>native-only>>>traffic>>>uplink"),
            Some(&25)
        );
    }

    #[tokio::test]
    async fn get_users_stats_includes_offline_users_with_unread_traffic() {
        let service = test_api(HashMap::new());
        let stats = service.state.stats.clone();
        // Offline user: meter is dropped before polling GetUsersStats.
        {
            let meter = crate::state::Meter::new(
                stats.clone(),
                "vless-in",
                Some("direct"),
                "offline@test",
                "198.51.100.7".parse().unwrap(),
            );
            meter.add(123, true);
            meter.add(456, false);
        }
        assert!(stats.online_users().is_empty());

        let resp = StatsService::get_users_stats(
            &service,
            Request::new(GetUsersStatsRequest {
                include_traffic: true,
                reset: true,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp.users.len(), 1);
        let user = &resp.users[0];
        assert_eq!(user.email, "offline@test");
        assert!(user.ips.is_empty());
        let traffic = user.traffic.as_ref().unwrap();
        assert_eq!(traffic.uplink, 123);
        assert_eq!(traffic.downlink, 456);

        // After reset, offline user with 0 traffic is no longer returned.
        let resp2 = StatsService::get_users_stats(
            &service,
            Request::new(GetUsersStatsRequest {
                include_traffic: true,
                reset: false,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(resp2.users.is_empty());
    }

    #[tokio::test]
    async fn get_inbound_users_indexed_email_lookup_matches_case_insensitively() {
        let mut users = HashMap::new();
        let alice_id = uuid::Uuid::new_v4();
        let bob_id = uuid::Uuid::new_v4();
        users.insert(
            user_key(alice_id),
            Client::new("Alice@Example.com".into(), VISION)
                .unwrap()
                .with_id(alice_id),
        );
        users.insert(
            user_key(bob_id),
            Client::new("bob@example.com".into(), "")
                .unwrap()
                .with_id(bob_id),
        );
        let service = test_api(users);

        // Case-insensitive indexed lookup hits only Alice.
        let matched = HandlerService::get_inbound_users(
            &service,
            Request::new(GetInboundUserRequest {
                tag: "vless-in".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(matched.users.len(), 1);
        assert_eq!(matched.users[0].email, "Alice@Example.com");

        // Unknown email returns empty.
        let missed = HandlerService::get_inbound_users(
            &service,
            Request::new(GetInboundUserRequest {
                tag: "vless-in".into(),
                email: "nobody@example.com".into(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(missed.users.is_empty());

        // Empty email returns all users.
        let all = HandlerService::get_inbound_users(
            &service,
            Request::new(GetInboundUserRequest {
                tag: "vless-in".into(),
                email: String::new(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(all.users.len(), 2);
    }

    #[tokio::test]
    async fn removed_users_avoids_dynamic_leak_and_tracks_config_readd_remove() {
        let cfg_id = uuid::Uuid::new_v4();
        let cfg_key = user_key(cfg_id);
        let dyn_id = uuid::Uuid::new_v4();
        let mut initial = HashMap::new();
        initial.insert(
            cfg_key,
            Client::new("cfg@test".into(), "").unwrap().with_id(cfg_id),
        );
        let api = test_api(initial);

        // Add and remove a purely dynamic user -> must NOT leak into removed_users.
        api.alter_inbound(Request::new(add_vless_req(
            "vless-in", "dyn@test", dyn_id, "",
        )))
        .await
        .unwrap();
        api.alter_inbound(Request::new(remove_user_req("vless-in", "dyn@test")))
            .await
            .unwrap();
        assert!(api.state.removed_users.read().unwrap().is_empty());

        // Remove config user -> recorded in removed_users.
        api.alter_inbound(Request::new(remove_user_req("vless-in", "cfg@test")))
            .await
            .unwrap();
        assert_eq!(
            api.state.removed_users.read().unwrap().get("vless-in"),
            Some(&HashSet::from([cfg_key]))
        );

        // Re-adding config user clears removed_users (including empty outer entry)
        // and preserves from_config = true on the newly added dynamic user.
        api.alter_inbound(Request::new(add_vless_req(
            "vless-in", "cfg@test", cfg_id, "",
        )))
        .await
        .unwrap();
        assert!(api.state.removed_users.read().unwrap().is_empty());
        {
            let inbound = api.inbound("vless-in").unwrap();
            let guard = inbound.read().unwrap();
            let stored = guard.get(&cfg_key).unwrap();
            assert!(stored.is_dynamic());
            assert!(stored.is_from_config());
        }

        // Removing the re-added config user again still records it in removed_users.
        api.alter_inbound(Request::new(remove_user_req("vless-in", "cfg@test")))
            .await
            .unwrap();
        assert_eq!(
            api.state.removed_users.read().unwrap().get("vless-in"),
            Some(&HashSet::from([cfg_key]))
        );

        // Removing the listener clears its removed_users entry.
        api.remove_listener("vless-in".into()).await.unwrap();
        assert!(api.state.removed_users.read().unwrap().is_empty());
    }
}
