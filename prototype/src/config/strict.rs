//! Opt-in CLI lint. Walk the JSON config against static field schemas matching
//! the Serde loader models, including subtrees deferred as `Value` until the
//! protocol is known. Never print values.
//!
//! Uses a non-generic `serde_json::Value` schema walker instead of generic
//! `serde_ignored` / `serde_path_to_error` wrappers to avoid monomorphizing all
//! ~174 config structs a second time.
use super::*;
use serde_json::{Value, json};

#[derive(Clone, Copy)]
enum FieldKind {
    Leaf,
    Obj(Schema),
    Seq(Schema),
    Map(Schema),
    OneOrSeq(Schema),
}

type Schema = &'static [(&'static str, FieldKind)];

use FieldKind::{Leaf, Map, Obj, OneOrSeq, Seq};

// --- Shared sub-schemas ---

const SNIFFING: Schema = &[
    ("enabled", Leaf),
    ("destOverride", Leaf),
    ("domainsExcluded", Leaf),
    ("excludedDomains", Leaf),
    ("ipsExcluded", Leaf),
    ("routeOnly", Leaf),
    ("metadataOnly", Leaf),
];

const CUSTOM_SOCKOPT: Schema = &[
    ("system", Leaf),
    ("network", Leaf),
    ("level", Leaf),
    ("opt", Leaf),
    ("value", Leaf),
    ("type", Leaf),
];

const HAPPY_EYEBALLS: Schema = &[
    ("prioritizeIPv6", Leaf),
    ("tryDelayMs", Leaf),
    ("interleave", Leaf),
    ("maxConcurrentTry", Leaf),
];

const SOCKET_OPTIONS: Schema = &[
    ("mark", Leaf),
    ("tcpNoDelay", Leaf),
    ("tcpKeepAliveIdle", Leaf),
    ("tcpKeepAliveInterval", Leaf),
    ("tcpFastOpen", Leaf),
    ("tproxy", Leaf),
    ("domainStrategy", Leaf),
    ("dialerProxy", Leaf),
    ("tcpCongestion", Leaf),
    ("tcpcongestion", Leaf),
    ("tcpWindowClamp", Leaf),
    ("tcpMaxSeg", Leaf),
    ("penetrate", Leaf),
    ("tcpUserTimeout", Leaf),
    ("v6only", Leaf),
    ("interface", Leaf),
    ("tcpMptcp", Leaf),
    ("ktls", Leaf),
    ("customSockopt", Seq(CUSTOM_SOCKOPT)),
    ("addressPortStrategy", Leaf),
    ("happyEyeballs", Obj(HAPPY_EYEBALLS)),
    ("acceptProxyProtocol", Leaf),
    ("trustedProxyProtocolSources", Leaf),
    ("trustedXForwardedFor", Leaf),
];

const INBOUND_STREAM_SETTINGS: Schema = &[("sockopt", Obj(SOCKET_OPTIONS))];

const OUTBOUND_SOCKOPT: Schema = &[
    ("tcpNoDelay", Leaf),
    ("tcpFastOpen", Leaf),
    ("tcpKeepAliveIdle", Leaf),
    ("tcpKeepAliveInterval", Leaf),
    ("domainStrategy", Leaf),
    ("happyEyeballs", Obj(HAPPY_EYEBALLS)),
    ("mark", Leaf),
    ("tcpMaxSeg", Leaf),
    ("tcpUserTimeout", Leaf),
    ("tcpCongestion", Leaf),
    ("tcpcongestion", Leaf),
    ("dialerProxy", Leaf),
    ("penetrate", Leaf),
    ("tproxy", Leaf),
    ("interface", Leaf),
    ("v6only", Leaf),
    ("tcpMptcp", Leaf),
    ("tcpWindowClamp", Leaf),
    ("ktls", Leaf),
];

const QUIC_PARAMS: Schema = &[
    ("congestion", Leaf),
    ("bbrProfile", Leaf),
    ("brutalUp", Leaf),
    ("brutalDown", Leaf),
    ("brutalDisableLossCompensation", Leaf),
    ("initStreamReceiveWindow", Leaf),
    ("maxStreamReceiveWindow", Leaf),
    ("initConnectionReceiveWindow", Leaf),
    ("maxConnectionReceiveWindow", Leaf),
    ("maxIdleTimeout", Leaf),
    ("keepAlivePeriod", Leaf),
    ("maxIncomingStreams", Leaf),
    ("disablePathMTUDiscovery", Leaf),
    ("disableGSO", Leaf),
    ("disableChromeParrot", Leaf),
    ("disableStatelessReset", Leaf),
    ("debug", Leaf),
];

const FINALMASK_ENTRY: Schema = &[("type", Leaf), ("settings", Leaf)];

const FINALMASK: Schema = &[
    ("tcp", Seq(FINALMASK_ENTRY)),
    ("udp", Seq(FINALMASK_ENTRY)),
    ("quicParams", Obj(QUIC_PARAMS)),
];

const QUIC_CERTIFICATE: Schema = &[
    ("certificate", Leaf),
    ("certificateFile", Leaf),
    ("key", Leaf),
    ("keyFile", Leaf),
    ("ocspStapling", Leaf),
    ("oneTimeLoading", Leaf),
];

const BRUTAL_OPTS: Schema = &[("enabled", Leaf), ("up", Leaf), ("down", Leaf)];

const GRPC_SETTINGS: Schema = &[
    ("serviceName", Leaf),
    ("multiMode", Leaf),
    ("authority", Leaf),
    ("idle_timeout", Leaf),
    ("idleTimeout", Leaf),
    ("health_check_timeout", Leaf),
    ("healthCheckTimeout", Leaf),
    ("permit_without_stream", Leaf),
    ("permitWithoutStream", Leaf),
    ("initial_windows_size", Leaf),
    ("initialWindowsSize", Leaf),
    ("user_agent", Leaf),
    ("userAgent", Leaf),
];

const HTTPUPGRADE_SETTINGS: Schema = &[
    ("path", Leaf),
    ("host", Leaf),
    ("headers", Leaf),
    ("acceptProxyProtocol", Leaf),
];

// --- Top-level schemas ---

const VERSION_CONFIG: Schema = &[("min", Leaf), ("max", Leaf)];

const INBOUND_LOG_CONFIG: Schema = &[
    ("inboundTag", Leaf),
    ("access", Leaf),
    ("error", Leaf),
    ("loglevel", Leaf),
    ("logLevel", Leaf),
    ("maskAddress", Leaf),
];

const LOG_CONFIG: Schema = &[
    ("access", Leaf),
    ("error", Leaf),
    ("loglevel", Leaf),
    ("logLevel", Leaf),
    ("dnsLog", Leaf),
    ("maskAddress", Leaf),
    ("inbounds", Seq(INBOUND_LOG_CONFIG)),
];

const CLASH_API_CONFIG: Schema = &[
    ("listen", Leaf),
    ("secret", Leaf),
    ("externalUi", Leaf),
    ("external_ui", Leaf),
    ("external-ui", Leaf),
    ("corsAllowOrigins", Leaf),
    ("cors_allow_origins", Leaf),
    ("access_control_allow_origin", Leaf),
];

const API_CONFIG: Schema = &[
    ("tag", Leaf),
    ("listen", Leaf),
    ("type", Leaf),
    ("mode", Leaf),
    ("protocol", Leaf),
    ("clash", Obj(CLASH_API_CONFIG)),
    ("allowRemote", Leaf),
    ("services", Leaf),
];

const METRICS_CONFIG: Schema = &[("tag", Leaf), ("listen", Leaf)];

const SPEED_REDIS_CONFIG: Schema = &[
    ("url", Leaf),
    ("nodeId", Leaf),
    ("keyPrefix", Leaf),
    ("syncIntervalMs", Leaf),
    ("ttlSec", Leaf),
];

const POLICY_LEVEL_CONFIG: Schema = &[
    ("handshake", Leaf),
    ("connIdle", Leaf),
    ("uplinkOnly", Leaf),
    ("downlinkOnly", Leaf),
    ("maxConnectionsPerUser", Leaf),
    ("speedLimit", Leaf),
    ("uplinkSpeedLimit", Leaf),
    ("downlinkSpeedLimit", Leaf),
    ("speedBurst", Leaf),
    ("bufferSize", Leaf),
    ("statsUserUplink", Leaf),
    ("statsUserDownlink", Leaf),
    ("statsUserOnline", Leaf),
];

const POLICY_SYSTEM_CONFIG: Schema = &[
    ("statsInboundUplink", Leaf),
    ("statsInboundDownlink", Leaf),
    ("statsOutboundUplink", Leaf),
    ("statsOutboundDownlink", Leaf),
];

const POLICY_CONFIG: Schema = &[
    ("maxConnectionsPerUser", Leaf),
    ("speedLimit", Leaf),
    ("uplinkSpeedLimit", Leaf),
    ("downlinkSpeedLimit", Leaf),
    ("speedBurst", Leaf),
    ("speedScope", Leaf),
    ("speedRedis", Obj(SPEED_REDIS_CONFIG)),
    ("levels", Map(POLICY_LEVEL_CONFIG)),
    ("system", Obj(POLICY_SYSTEM_CONFIG)),
];

const FAKEDNS_POOL: Schema = &[("ipPool", Leaf), ("poolSize", Leaf)];

const OBSERVATORY_CONFIG: Schema = &[
    ("subjectSelector", Leaf),
    ("probeUrl", Leaf),
    ("probeURL", Leaf),
    ("probeInterval", Leaf),
    ("enableConcurrency", Leaf),
];

const PING_CONFIG: Schema = &[
    ("destination", Leaf),
    ("connectivity", Leaf),
    ("interval", Leaf),
    ("sampling", Leaf),
    ("samplingCount", Leaf),
    ("timeout", Leaf),
    ("httpMethod", Leaf),
];

const BURST_OBSERVATORY_CONFIG: Schema =
    &[("subjectSelector", Leaf), ("pingConfig", Obj(PING_CONFIG))];

const REVERSE_PEER: Schema = &[("tag", Leaf), ("domain", Leaf)];

const REVERSE_CONFIG: Schema = &[
    ("bridges", Seq(REVERSE_PEER)),
    ("portals", Seq(REVERSE_PEER)),
];

const HINTS_CONFIG: Schema = &[
    ("enabled", Leaf),
    ("bandwidth", Leaf),
    ("interface", Leaf),
    ("maxConnections", Leaf),
    ("ttl", Leaf),
    ("sampleIntervalMs", Leaf),
];

const AUTO_REDIRECT_CONFIG: Schema = &[
    ("enabled", Leaf),
    ("mode", Leaf),
    ("tproxyPort", Leaf),
    ("fwmark", Leaf),
    ("routeTable", Leaf),
    ("bypassMark", Leaf),
    ("tableName", Leaf),
    ("enableIpv6", Leaf),
    ("enableUdp", Leaf),
    ("dnsHijackPort", Leaf),
    ("bypassCidrs", Leaf),
    ("interfaces", Leaf),
    ("excludeUids", Leaf),
];

const IO_URING_CONFIG: Schema = &[
    ("enabled", Leaf),
    ("ring_entries", Leaf),
    ("sqpoll", Leaf),
    ("buf_size", Leaf),
    ("registered_buffers", Leaf),
];

const PROBE_DEFENSE_CONFIG: Schema = &[
    ("enabled", Leaf),
    ("maxFailures", Leaf),
    ("windowSecs", Leaf),
    ("banSecs", Leaf),
    ("tarpitMs", Leaf),
    ("maxEntries", Leaf),
    ("webhookUrl", Leaf),
];

const PROFILE: Schema = &[
    ("language", Leaf),
    ("version", Obj(VERSION_CONFIG)),
    ("log", Obj(LOG_CONFIG)),
    ("api", Obj(API_CONFIG)),
    ("metrics", Obj(METRICS_CONFIG)),
    ("policy", Obj(POLICY_CONFIG)),
    ("fakedns", OneOrSeq(FAKEDNS_POOL)),
    ("fakeDns", OneOrSeq(FAKEDNS_POOL)),
    ("inbounds", Leaf),
    ("outbounds", Leaf),
    ("routing", Leaf),
    ("dns", Leaf),
    ("observatory", Obj(OBSERVATORY_CONFIG)),
    ("burstObservatory", Obj(BURST_OBSERVATORY_CONFIG)),
    ("reverse", Obj(REVERSE_CONFIG)),
    ("hints", Obj(HINTS_CONFIG)),
    ("autoRedirect", Obj(AUTO_REDIRECT_CONFIG)),
    ("auto_redirect", Obj(AUTO_REDIRECT_CONFIG)),
    ("ioUring", Obj(IO_URING_CONFIG)),
    ("io_uring", Obj(IO_URING_CONFIG)),
    ("probeDefense", Obj(PROBE_DEFENSE_CONFIG)),
    ("probe_defense", Obj(PROBE_DEFENSE_CONFIG)),
];

const WEBHOOK_CONFIG: Schema = &[("url", Leaf), ("deduplication", Leaf), ("headers", Leaf)];

const GLOBAL_BAN_CONFIG: Schema = &[
    ("url", Leaf),
    ("token", Leaf),
    ("headers", Leaf),
    ("method", Leaf),
    ("body", Leaf),
    ("deduplication", Leaf),
];

const RULE_CONFIG: Schema = &[
    ("type", Leaf),
    ("ruleTag", Leaf),
    ("domain", Leaf),
    ("domains", Leaf),
    ("ip", Leaf),
    ("ruleSet", Leaf),
    ("rule_set", Leaf),
    ("processName", Leaf),
    ("process_name", Leaf),
    ("packageName", Leaf),
    ("package_name", Leaf),
    ("uid", Leaf),
    ("network", Leaf),
    ("port", Leaf),
    ("sourcePort", Leaf),
    ("localPort", Leaf),
    ("inboundTag", Leaf),
    ("user", Leaf),
    ("protocol", Leaf),
    ("webhook", Obj(WEBHOOK_CONFIG)),
    ("outboundTag", Leaf),
    ("balancerTag", Leaf),
    ("source", Leaf),
    ("sourceIP", Leaf),
    ("localIP", Leaf),
    ("vlessRoute", Leaf),
    ("userLevel", Leaf),
    ("domainMatcher", Leaf),
    ("enabled", Leaf),
    ("attrs", Leaf),
    ("localOS", Leaf),
    ("remarks", Leaf),
    ("action", Leaf),
    ("ipBanDuration", Leaf),
    ("userBanDuration", Leaf),
    ("banScope", Leaf),
    ("globalBan", Obj(GLOBAL_BAN_CONFIG)),
];

const STRATEGY_CONFIG: Schema = &[("type", Leaf), ("settings", Leaf)];

const BALANCER_CONFIG: Schema = &[
    ("tag", Leaf),
    ("selector", Leaf),
    ("fallbackTag", Leaf),
    ("strategy", Obj(STRATEGY_CONFIG)),
];

const RULE_SET_CONFIG: Schema = &[
    ("tag", Leaf),
    ("type", Leaf),
    ("format", Leaf),
    ("path", Leaf),
    ("url", Leaf),
    ("updateInterval", Leaf),
    ("downloadDetour", Leaf),
];

const ROUTING_CONFIG: Schema = &[
    ("domainStrategy", Leaf),
    ("rules", Seq(RULE_CONFIG)),
    ("domainMatcher", Leaf),
    ("balancers", Seq(BALANCER_CONFIG)),
    ("ruleSet", Seq(RULE_SET_CONFIG)),
    ("rule_set", Seq(RULE_SET_CONFIG)),
    ("ruleSets", Seq(RULE_SET_CONFIG)),
];

const DNS_CONFIG: Schema = &[
    ("hosts", Leaf),
    ("servers", Leaf),
    ("tag", Leaf),
    ("disableCache", Leaf),
    ("disableFallback", Leaf),
    ("disableFallbackIfMatch", Leaf),
    ("queryStrategy", Leaf),
    ("clientIp", Leaf),
    ("serveStale", Leaf),
    ("serveExpiredTTL", Leaf),
    ("enableParallelQuery", Leaf),
    ("useSystemHosts", Leaf),
];

// --- Inbound schemas ---

const CLIENT_ACCOUNT: Schema = &[("user", Leaf), ("pass", Leaf)];

const CLIENT_SETTINGS: Schema = &[
    ("auth", Leaf),
    ("users", Seq(CLIENT_ACCOUNT)),
    ("accounts", Seq(CLIENT_ACCOUNT)),
    ("udp", Leaf),
    ("ip", Leaf),
    ("userLevel", Leaf),
];

const CLIENT_PROFILE: Schema = &[
    ("protocol", Leaf),
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Obj(CLIENT_SETTINGS)),
    ("streamSettings", Obj(INBOUND_STREAM_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const DOKODEMO_SETTINGS: Schema = &[
    ("address", Leaf),
    ("rewriteAddress", Leaf),
    ("port", Leaf),
    ("rewritePort", Leaf),
    ("network", Leaf),
    ("allowedNetwork", Leaf),
    ("portMap", Leaf),
    ("followRedirect", Leaf),
    ("userLevel", Leaf),
];

const DOKODEMO_PROFILE: Schema = &[
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Obj(DOKODEMO_SETTINGS)),
    ("streamSettings", Obj(INBOUND_STREAM_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const SHADOWSOCKS_CLIENT: Schema = &[
    ("id", Leaf),
    ("method", Leaf),
    ("password", Leaf),
    ("email", Leaf),
    ("level", Leaf),
    ("ivCheck", Leaf),
    ("address", Leaf),
    ("port", Leaf),
];

const SHADOWSOCKS_SETTINGS: Schema = &[
    ("network", Leaf),
    ("clients", Seq(SHADOWSOCKS_CLIENT)),
    ("users", Seq(SHADOWSOCKS_CLIENT)),
    ("method", Leaf),
    ("password", Leaf),
    ("email", Leaf),
    ("level", Leaf),
];

const SHADOWSOCKS_PROFILE: Schema = &[
    ("protocol", Leaf),
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Obj(SHADOWSOCKS_SETTINGS)),
    ("streamSettings", Obj(INBOUND_STREAM_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const HYSTERIA_CLIENT: Schema = &[("auth", Leaf), ("email", Leaf)];

const HYSTERIA_INBOUND_SETTINGS: Schema = &[
    ("version", Leaf),
    ("clients", Seq(HYSTERIA_CLIENT)),
    ("users", Seq(HYSTERIA_CLIENT)),
];

const HYSTERIA_TLS: Schema = &[
    ("certificates", Seq(QUIC_CERTIFICATE)),
    ("rejectUnknownSni", Leaf),
    ("serverName", Leaf),
    ("alpn", Leaf),
    ("minVersion", Leaf),
    ("maxVersion", Leaf),
];

const MASQUERADE_SETTINGS: Schema = &[
    ("type", Leaf),
    ("dir", Leaf),
    ("url", Leaf),
    ("rewriteHost", Leaf),
    ("xForwarded", Leaf),
    ("insecure", Leaf),
    ("content", Leaf),
    ("headers", Leaf),
    ("statusCode", Leaf),
];

const HYSTERIA_STREAM_SETTINGS: Schema = &[
    ("version", Leaf),
    ("auth", Leaf),
    ("udpIdleTimeout", Leaf),
    ("masquerade", Obj(MASQUERADE_SETTINGS)),
    ("ignoreClientBandwidth", Leaf),
    ("masqType", Leaf),
    ("masqFile", Leaf),
    ("masqUrl", Leaf),
    ("masqUrlRewriteHost", Leaf),
    ("masqUrlXForwarded", Leaf),
    ("masqUrlInsecure", Leaf),
    ("masqString", Leaf),
    ("masqStringHeaders", Leaf),
    ("masqStringStatusCode", Leaf),
];

const HYSTERIA_INBOUND_STREAM: Schema = &[
    ("network", Leaf),
    ("security", Leaf),
    ("tlsSettings", Obj(HYSTERIA_TLS)),
    ("hysteriaSettings", Obj(HYSTERIA_STREAM_SETTINGS)),
    ("finalmask", Obj(FINALMASK)),
    ("sockopt", Obj(SOCKET_OPTIONS)),
];

const HYSTERIA_PROFILE: Schema = &[
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Obj(HYSTERIA_INBOUND_SETTINGS)),
    ("streamSettings", Obj(HYSTERIA_INBOUND_STREAM)),
    ("sniffing", Obj(SNIFFING)),
];

const NAME_PASSWORD_USER: Schema = &[("name", Leaf), ("password", Leaf)];

const ANYTLS_INBOUND: Schema = &[
    ("listen", Leaf),
    ("port", Leaf),
    ("users", Seq(NAME_PASSWORD_USER)),
    ("paddingScheme", Leaf),
];

const TUN_SETTINGS: Schema = &[
    ("name", Leaf),
    ("mtu", Leaf),
    ("tunFd", Leaf),
    ("address", Leaf),
    ("gateway", Leaf),
    ("autoRoute", Leaf),
    ("dns", Leaf),
    ("autoSystemRoutingTable", Leaf),
    ("autoSystemDnsToGateway", Leaf),
    ("autoSystemWfpBlockLeak", Leaf),
    ("autoOutboundsInterface", Leaf),
    ("desc", Leaf),
    ("packetInfo", Leaf),
    ("udpTimeout", Leaf),
    ("maxTcpSessions", Leaf),
    ("maxUdpSessions", Leaf),
    ("userLevel", Leaf),
];

const TUN_PROFILE: Schema = &[
    ("tag", Leaf),
    ("settings", Obj(TUN_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const WIREGUARD_INBOUND_PROFILE: Schema = &[
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Leaf),
    ("streamSettings", Obj(INBOUND_STREAM_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const WIREGUARD_PEER: Schema = &[
    ("publicKey", Leaf),
    ("preSharedKey", Leaf),
    ("endpoint", Leaf),
    ("keepAlive", Leaf),
    ("allowedIPs", Leaf),
    ("level", Leaf),
    ("email", Leaf),
];

const WIREGUARD_SETTINGS: Schema = &[
    ("secretKey", Leaf),
    ("address", Leaf),
    ("peers", Seq(WIREGUARD_PEER)),
    ("mtu", Leaf),
    ("reserved", Leaf),
    ("workers", Leaf),
    ("domainStrategy", Leaf),
    ("noKernelTun", Leaf),
    ("kernelMode", Leaf),
    ("remoteDNS", Leaf),
];

const TUIC_USER: Schema = &[("uuid", Leaf), ("password", Leaf), ("email", Leaf)];

const TUIC_INBOUND: Schema = &[
    ("tag", Leaf),
    ("addresses", Leaf),
    ("users", Seq(TUIC_USER)),
    ("certificates", Seq(QUIC_CERTIFICATE)),
    ("rejectUnknownSni", Leaf),
    ("alpn", Leaf),
    ("congestionControl", Leaf),
    ("udpRelayMode", Leaf),
    ("zeroRttHandshake", Leaf),
    ("authTimeoutSecs", Leaf),
    ("maxIdleTimeSecs", Leaf),
    ("udpIdleSecs", Leaf),
    ("maxExternalPacketSize", Leaf),
    ("sockopt", Obj(SOCKET_OPTIONS)),
    ("sniffing", Obj(SNIFFING)),
];

const SHADOWTLS_HANDSHAKE_SERVER: Schema = &[("server", Leaf), ("port", Leaf)];

const SHADOWTLS_INBOUND: Schema = &[
    ("listen", Leaf),
    ("port", Leaf),
    ("users", Seq(NAME_PASSWORD_USER)),
    ("handshake", Obj(SHADOWTLS_HANDSHAKE_SERVER)),
    ("handshakeForServerName", Map(SHADOWTLS_HANDSHAKE_SERVER)),
    ("strictMode", Leaf),
    ("wildcardSni", Leaf),
];

const USERNAME_PASSWORD_EMAIL_USER: Schema =
    &[("username", Leaf), ("password", Leaf), ("email", Leaf)];

const NAIVE_INBOUND: Schema = &[
    ("tag", Leaf),
    ("listen", Leaf),
    ("port", Leaf),
    ("transport", Leaf),
    ("users", Seq(USERNAME_PASSWORD_EMAIL_USER)),
    ("allowAnonymous", Leaf),
    ("padding", Leaf),
    ("extraHeaders", Leaf),
];

const MIERU_INBOUND: Schema = &[
    ("listen", Leaf),
    ("port", Leaf),
    ("users", Seq(NAME_PASSWORD_USER)),
    ("transport", Leaf),
    ("mtu", Leaf),
    ("replayWindowSecs", Leaf),
];

const SHADOWQUIC_INBOUND: Schema = &[
    ("tag", Leaf),
    ("addresses", Leaf),
    ("users", Seq(USERNAME_PASSWORD_EMAIL_USER)),
    ("certificates", Seq(QUIC_CERTIFICATE)),
    ("serverName", Leaf),
    ("rejectUnknownSni", Leaf),
    ("alpn", Leaf),
    ("congestionControl", Leaf),
    ("zeroRtt", Leaf),
    ("overStream", Leaf),
    ("fallback", Leaf),
    ("authTimeoutSecs", Leaf),
    ("maxIdleTimeSecs", Leaf),
    ("udpIdleSecs", Leaf),
    ("maxDatagramSize", Leaf),
    ("sockopt", Obj(SOCKET_OPTIONS)),
    ("sniffing", Obj(SNIFFING)),
];

const MASQUE_INBOUND: Schema = &[
    ("tag", Leaf),
    ("listen", Leaf),
    ("port", Leaf),
    ("mode", Leaf),
    ("certificate", Leaf),
    ("key", Leaf),
    ("alpn", Leaf),
    ("authToken", Leaf),
    ("assignIpv4", Leaf),
    ("assignIpv6", Leaf),
    ("mtu", Leaf),
    ("idleTimeoutSecs", Leaf),
    ("congestionControl", Leaf),
];

const VLESS_CLIENTS_DEFAULTS: Schema = &[("flow", Leaf)];

const FALLBACK_CONFIG: Schema = &[
    ("name", Leaf),
    ("alpn", Leaf),
    ("path", Leaf),
    ("type", Leaf),
    ("dest", Leaf),
    ("xver", Leaf),
];

const VLESS_REVERSE: Schema = &[("tag", Leaf)];

const VLESS_CLIENT: Schema = &[
    ("id", Leaf),
    ("encryption", Leaf),
    // `testseed` is `IgnoredAny` on VlessClient and handled as `"ignored"` below.
    ("reverse", Obj(VLESS_REVERSE)),
    ("email", Leaf),
    ("flow", Leaf),
    ("level", Leaf),
    ("speedLimit", Leaf),
    ("uplinkSpeedLimit", Leaf),
    ("downlinkSpeedLimit", Leaf),
    ("speedBurst", Leaf),
];

const VLESS_INBOUND_SETTINGS: Schema = &[
    ("decryption", Leaf),
    ("flow", Leaf),
    ("users", Seq(VLESS_CLIENT)),
    ("clients", Seq(VLESS_CLIENT)),
    ("clientsDefaults", Obj(VLESS_CLIENTS_DEFAULTS)),
    ("fallbacks", Seq(FALLBACK_CONFIG)),
    // `testseed` is `IgnoredAny` on VlessSettings and handled as `"ignored"` below.
];

const TCP_HEADER: Schema = &[("type", Leaf)];

const INBOUND_TCP_SETTINGS: Schema = &[("acceptProxyProtocol", Leaf), ("header", Obj(TCP_HEADER))];

const INBOUND_WS_SETTINGS: Schema = &[
    ("path", Leaf),
    ("host", Leaf),
    ("headers", Leaf),
    ("acceptProxyProtocol", Leaf),
    ("heartbeatPeriod", Leaf),
];

const VLESS_STREAM_SETTINGS: Schema = &[
    ("method", Leaf),
    ("network", Leaf),
    ("security", Leaf),
    // `address`, `port`, `kcpSettings`, `hysteriaSettings`, `masqueSettings`,
    // `xdriveSettings` are `IgnoredAny` and handled as `"ignored"` below.
    ("realitySettings", Leaf),
    ("tlsSettings", Leaf),
    ("tcpSettings", Obj(INBOUND_TCP_SETTINGS)),
    ("rawSettings", Obj(INBOUND_TCP_SETTINGS)),
    ("wsSettings", Obj(INBOUND_WS_SETTINGS)),
    ("httpupgradeSettings", Obj(HTTPUPGRADE_SETTINGS)),
    ("xhttpSettings", Leaf),
    ("splithttpSettings", Leaf),
    ("grpcSettings", Obj(GRPC_SETTINGS)),
    ("sockopt", Obj(SOCKET_OPTIONS)),
    ("finalmask", Obj(FINALMASK)),
];

const VLESS_INBOUND: Schema = &[
    ("tag", Leaf),
    ("port", Leaf),
    ("listen", Leaf),
    ("settings", Obj(VLESS_INBOUND_SETTINGS)),
    ("streamSettings", Obj(VLESS_STREAM_SETTINGS)),
    ("sniffing", Obj(SNIFFING)),
];

const SMUX_INBOUND_SETTINGS: Schema = &[
    ("brutal-opts", Obj(BRUTAL_OPTS)),
    ("h2muxMaxReadFrameSize", Leaf),
];

const INBOUND_TLS_CERT: Schema = &[
    ("certificate", Leaf),
    ("certificateFile", Leaf),
    ("key", Leaf),
    ("keyFile", Leaf),
    ("ocspStapling", Leaf),
    ("oneTimeLoading", Leaf),
    ("usage", Leaf),
    ("buildChain", Leaf),
];

const ACME_CONFIG: Schema = &[
    ("enabled", Leaf),
    ("provider", Leaf),
    ("directoryUrl", Leaf),
    ("email", Leaf),
    ("renewBeforeDays", Leaf),
    ("challenge", Leaf),
    ("dnsProvider", Leaf),
    ("apiToken", Leaf),
    ("apiKey", Leaf),
    ("apiEmail", Leaf),
    ("webhookUrl", Leaf),
    ("eabKid", Leaf),
    ("eabHmacKey", Leaf),
    ("domains", Leaf),
    ("certDir", Leaf),
    ("certbotExtraArgs", Leaf),
];

const INBOUND_TLS_SETTINGS: Schema = &[
    ("certificates", Seq(INBOUND_TLS_CERT)),
    ("acme", Obj(ACME_CONFIG)),
    ("serverName", Leaf),
    ("minVersion", Leaf),
    ("maxVersion", Leaf),
    ("alpn", Leaf),
    ("rejectUnknownSni", Leaf),
    ("enableSessionResumption", Leaf),
    ("ktls", Leaf),
    ("useSystemCA", Leaf),
    ("disableSystemRoot", Leaf),
    ("cipherSuites", Leaf),
    ("fingerprint", Leaf),
    ("curvePreferences", Leaf),
    ("masterKeyLog", Leaf),
    ("echServerKeys", Leaf),
    ("allowInsecure", Leaf),
];

const FALLBACK_LIMIT: Schema = &[
    ("afterBytes", Leaf),
    ("bytesPerSec", Leaf),
    ("burstBytesPerSec", Leaf),
];

const REALITY_SETTINGS: Schema = &[
    ("show", Leaf),
    ("xver", Leaf),
    ("target", Leaf),
    ("dest", Leaf),
    ("privateKey", Leaf),
    ("serverNames", Leaf),
    ("shortIds", Leaf),
    ("minClientVer", Leaf),
    ("maxClientVer", Leaf),
    ("maxTimeDiff", Leaf),
    ("limitFallbackUpload", Obj(FALLBACK_LIMIT)),
    ("mldsa65Seed", Leaf),
    ("limitFallbackDownload", Obj(FALLBACK_LIMIT)),
    ("requireMlkem", Leaf),
    ("spiderX", Leaf),
    ("fingerprint", Leaf),
    ("publicKey", Leaf),
];

// --- Outbound schemas ---

const MUX_SETTINGS: Schema = &[
    ("enabled", Leaf),
    ("concurrency", Leaf),
    ("maxInnerConns", Leaf),
    ("xudpConcurrency", Leaf),
    ("xudpMaxInnerConns", Leaf),
    ("xudpProxyUDP443", Leaf),
    ("maxReuseTimes", Leaf),
    ("xudpMaxReuseTimes", Leaf),
];

const SMUX_CLIENT_SETTINGS: Schema = &[
    ("enabled", Leaf),
    ("protocol", Leaf),
    ("padding", Leaf),
    ("onlyTCP", Leaf),
    ("maxConnections", Leaf),
    ("minStreams", Leaf),
    ("maxStreams", Leaf),
    ("logicalHalfClose", Leaf),
    ("brutal-opts", Obj(BRUTAL_OPTS)),
];

const OUTBOUND: Schema = &[
    ("tag", Leaf),
    ("protocol", Leaf),
    ("settings", Leaf),
    ("streamSettings", Leaf),
    ("sendThrough", Leaf),
    ("mux", Obj(MUX_SETTINGS)),
    ("smux", Obj(SMUX_CLIENT_SETTINGS)),
    ("targetStrategy", Leaf),
    ("proxySettings", Leaf),
];

const PROXY_STREAM: Schema = &[
    ("sockopt", Obj(OUTBOUND_SOCKOPT)),
    ("security", Leaf),
    ("network", Leaf),
    ("tlsSettings", Leaf),
    ("realitySettings", Leaf),
];

const CASCADE_TLS: Schema = &[
    ("serverName", Leaf),
    ("pinnedPeerCertSha256", Leaf),
    ("fingerprint", Leaf),
    ("alpn", Leaf),
    ("minVersion", Leaf),
    ("maxVersion", Leaf),
    ("allowInsecure", Leaf),
    ("enableSessionResumption", Leaf),
    ("useSystemCA", Leaf),
    ("disableSystemRoot", Leaf),
    ("verifyPeerCertInNames", Leaf),
    ("verifyPeerCertByName", Leaf),
    ("certificates", Leaf),
    ("cipherSuites", Leaf),
    ("masterKeyLog", Leaf),
    ("rejectUnknownSni", Leaf),
    ("echConfigList", Leaf),
    ("echForceQuery", Leaf),
    ("echSockopt", Leaf),
];

const CASCADE_REALITY: Schema = &[
    ("serverName", Leaf),
    ("publicKey", Leaf),
    ("password", Leaf),
    ("shortId", Leaf),
    ("fingerprint", Leaf),
    ("spiderX", Leaf),
    ("show", Leaf),
    ("mldsa65Verify", Leaf),
    ("requireMlkem", Leaf),
    ("allowInsecure", Leaf),
    ("alpn", Leaf),
    ("masterKeyLog", Leaf),
];

const HYSTERIA_OUTBOUND_SETTINGS: Schema = &[("version", Leaf), ("address", Leaf), ("port", Leaf)];

const HYSTERIA_OUTBOUND_TRANSPORT: Schema =
    &[("version", Leaf), ("auth", Leaf), ("udpIdleTimeout", Leaf)];

const HYSTERIA_OUTBOUND_STREAM: Schema = &[
    ("network", Leaf),
    ("security", Leaf),
    ("tlsSettings", Obj(CASCADE_TLS)),
    ("hysteriaSettings", Obj(HYSTERIA_OUTBOUND_TRANSPORT)),
    ("finalmask", Obj(FINALMASK)),
    ("sockopt", Obj(OUTBOUND_SOCKOPT)),
];

const SHADOWSOCKS_REMOTE_SETTINGS: Schema = &[
    ("address", Leaf),
    ("port", Leaf),
    ("method", Leaf),
    ("password", Leaf),
    ("level", Leaf),
    ("email", Leaf),
    ("network", Leaf),
    ("uot", Leaf),
    ("UoTVersion", Leaf),
    ("ivCheck", Leaf),
];

const FIREWALL_REPLY: Schema = &[("type", Leaf), ("customResponseData", Leaf)];

const FINAL_RULE_CONFIG: Schema = &[
    ("action", Leaf),
    ("network", Leaf),
    ("port", Leaf),
    ("ip", Leaf),
    ("delay", Leaf),
    ("logLevel", Leaf),
    ("blockDelay", Leaf),
    ("reply", Obj(FIREWALL_REPLY)),
];

const FREEDOM_FRAGMENT: Schema = &[
    ("packets", Leaf),
    ("length", Leaf),
    ("interval", Leaf),
    ("delay", Leaf),
    ("maxSplit", Leaf),
];

const NOISE_CONFIG: Schema = &[
    ("type", Leaf),
    ("packet", Leaf),
    ("delay", Leaf),
    ("applyTo", Leaf),
];

const DIRECT_SETTINGS: Schema = &[
    ("targetStrategy", Leaf),
    ("domainStrategy", Leaf),
    ("finalRules", Seq(FINAL_RULE_CONFIG)),
    ("firewall", Seq(FINAL_RULE_CONFIG)),
    ("redirect", Leaf),
    ("userLevel", Leaf),
    ("proxyProtocol", Leaf),
    ("fragment", Obj(FREEDOM_FRAGMENT)),
    ("noises", Seq(NOISE_CONFIG)),
];

const DIRECT_STREAM: Schema = &[
    ("network", Leaf),
    ("security", Leaf),
    ("sockopt", Obj(OUTBOUND_SOCKOPT)),
];

const RAW_SETTINGS: Schema = &[("header", Obj(TCP_HEADER))];

const OUTBOUND_WS_SETTINGS: Schema = &[
    ("path", Leaf),
    ("host", Leaf),
    ("headers", Leaf),
    ("heartbeatPeriod", Leaf),
    ("acceptProxyProtocol", Leaf),
    ("maxEarlyData", Leaf),
    ("earlyDataHeaderName", Leaf),
];

const CASCADE_STREAM: Schema = &[
    ("network", Leaf),
    ("security", Leaf),
    ("tlsSettings", Obj(CASCADE_TLS)),
    ("realitySettings", Obj(CASCADE_REALITY)),
    ("tcpSettings", Obj(RAW_SETTINGS)),
    ("rawSettings", Obj(RAW_SETTINGS)),
    ("wsSettings", Obj(OUTBOUND_WS_SETTINGS)),
    ("httpupgradeSettings", Obj(HTTPUPGRADE_SETTINGS)),
    ("grpcSettings", Obj(GRPC_SETTINGS)),
    ("xhttpSettings", Leaf),
    ("splithttpSettings", Leaf),
    ("sockopt", Obj(OUTBOUND_SOCKOPT)),
    ("finalmask", Obj(FINALMASK)),
];

const VLESS_OUTBOUND_USER: Schema = &[
    ("id", Leaf),
    ("encryption", Leaf),
    ("flow", Leaf),
    ("reverse", Obj(VLESS_REVERSE)),
    ("level", Leaf),
    ("email", Leaf),
    ("security", Leaf),
    ("alterId", Leaf),
    ("testseed", Leaf),
];

const VLESS_OUTBOUND_SERVER: Schema = &[
    ("address", Leaf),
    ("port", Leaf),
    ("users", Seq(VLESS_OUTBOUND_USER)),
];

const VLESS_OUTBOUND_SETTINGS: Schema = &[
    ("vnext", Seq(VLESS_OUTBOUND_SERVER)),
    ("multiplex", Obj(MUX_SETTINGS)),
];

const HTTP_PROXY: Schema = &[
    ("address", Leaf),
    ("port", Leaf),
    ("users", Seq(CLIENT_ACCOUNT)),
    ("headers", Leaf),
];

const HTTP_OUTBOUND_SETTINGS: Schema = &[
    ("servers", Seq(HTTP_PROXY)),
    ("address", Leaf),
    ("port", Leaf),
    ("user", Leaf),
    ("pass", Leaf),
    ("headers", Leaf),
    ("level", Leaf),
    ("email", Leaf),
];

const SOCKS_USER: Schema = &[
    ("user", Leaf),
    ("pass", Leaf),
    ("level", Leaf),
    ("email", Leaf),
];

const SOCKS_SERVER: Schema = &[
    ("address", Leaf),
    ("port", Leaf),
    ("users", Seq(SOCKS_USER)),
    ("user", Leaf),
    ("pass", Leaf),
    ("level", Leaf),
    ("email", Leaf),
];

const SOCKS_SETTINGS: Schema = &[("servers", Seq(SOCKS_SERVER))];

const ANYTLS_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("password", Leaf),
    ("idleSessionCheckInterval", Leaf),
    ("idleSessionTimeout", Leaf),
    ("minIdleSession", Leaf),
];

const TUIC_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("uuid", Leaf),
    ("password", Leaf),
    ("sni", Leaf),
    ("alpn", Leaf),
    ("congestionControl", Leaf),
    ("udpRelayMode", Leaf),
    ("zeroRttHandshake", Leaf),
    ("heartbeatSecs", Leaf),
    ("maxIdleTimeSecs", Leaf),
    ("allowInsecure", Leaf),
    ("pinnedSha256", Leaf),
    ("mark", Leaf),
    ("device", Leaf),
    ("strategy", Leaf),
];

const SHADOWTLS_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("password", Leaf),
    ("serverName", Leaf),
    ("strictMode", Leaf),
];

const NAIVE_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("username", Leaf),
    ("password", Leaf),
    ("transport", Leaf),
    ("padding", Leaf),
    ("sni", Leaf),
    ("insecure", Leaf),
    ("extraHeaders", Leaf),
];

const MIERU_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("username", Leaf),
    ("password", Leaf),
    ("transport", Leaf),
    ("multiplexing", Leaf),
    ("mtu", Leaf),
];

const SHADOWQUIC_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("username", Leaf),
    ("password", Leaf),
    ("serverName", Leaf),
    ("alpn", Leaf),
    ("congestionControl", Leaf),
    ("zeroRtt", Leaf),
    ("overStream", Leaf),
    ("keepAliveSecs", Leaf),
    ("maxIdleTimeSecs", Leaf),
    ("allowInsecure", Leaf),
    ("pinnedSha256", Leaf),
    ("mark", Leaf),
    ("device", Leaf),
    ("strategy", Leaf),
];

const MASQUE_OUTBOUND: Schema = &[
    ("server", Leaf),
    ("port", Leaf),
    ("sni", Leaf),
    ("insecure", Leaf),
    ("alpn", Leaf),
    ("authToken", Leaf),
    ("mode", Leaf),
    ("uriTemplate", Leaf),
    ("useDatagrams", Leaf),
    ("mtu", Leaf),
    ("idleTimeoutSecs", Leaf),
    ("congestionControl", Leaf),
];

// The input has already passed serde_json. Walk tokens only to index key
// positions, so repeated names in different objects don't point to the first one.
fn positions(text: &str) -> HashMap<String, (usize, usize)> {
    fn walk(s: &str, pos: &mut usize, path: &str, out: &mut HashMap<String, (usize, usize)>) {
        let bytes = s.as_bytes();
        let skip = |p: &mut usize| {
            while bytes.get(*p).is_some_and(u8::is_ascii_whitespace) {
                *p += 1;
            }
        };
        skip(pos);
        let kind = bytes[*pos];
        if !matches!(kind, b'{' | b'[') {
            let mut item =
                serde_json::Deserializer::from_str(&s[*pos..]).into_iter::<serde::de::IgnoredAny>();
            let _ = item.next();
            *pos += item.byte_offset();
            return;
        }
        *pos += 1;
        let mut i = 0;
        loop {
            skip(pos);
            if matches!(bytes[*pos], b'}' | b']') {
                *pos += 1;
                break;
            }
            let key_pos = *pos;
            let key = if kind == b'{' {
                let mut key = serde_json::Deserializer::from_str(&s[*pos..]).into_iter::<String>();
                let name = key.next().unwrap().unwrap();
                *pos += key.byte_offset();
                skip(pos);
                *pos += 1;
                format!("{path}.{}", name)
            } else {
                format!("{path}[{i}]")
            };
            out.insert(key.clone(), (key_pos, 0));
            walk(s, pos, &key, out);
            i += 1;
            skip(pos);
            if bytes.get(*pos) == Some(&b',') {
                *pos += 1;
            }
        }
    }
    let mut out = HashMap::new();
    walk(text, &mut 0, "$", &mut out);
    let mut starts = vec![0];
    starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    for position in out.values_mut() {
        let offset = position.0;
        let line = starts.partition_point(|&p| p <= offset);
        *position = (line, offset - starts[line - 1] + 1);
    }
    out
}

#[derive(Default)]
struct Lint(std::collections::BTreeMap<String, &'static str>);
impl Lint {
    fn schema(&mut self, value: &Value, base: &str, schema: Schema) {
        let Some(map) = value.as_object() else {
            return;
        };
        for (name, child) in map {
            let path = format!("{base}.{name}");
            let Some((_, kind)) = schema.iter().find(|(k, _)| *k == name.as_str()) else {
                self.0.insert(path, "unknown");
                continue;
            };
            if child.is_null() {
                continue;
            }
            match *kind {
                Leaf => {}
                Obj(sub) => self.schema(child, &path, sub),
                Seq(sub) => {
                    for (i, item) in items(child) {
                        self.schema(item, &format!("{path}[{i}]"), sub);
                    }
                }
                Map(sub) => {
                    if let Some(entries) = child.as_object() {
                        for (k, v) in entries {
                            self.schema(v, &format!("{path}.{k}"), sub);
                        }
                    }
                }
                OneOrSeq(sub) => {
                    if child.is_array() {
                        for (i, item) in items(child) {
                            self.schema(item, &format!("{path}[{i}]"), sub);
                        }
                    } else {
                        self.schema(child, &path, sub);
                    }
                }
            }
        }
    }

    fn keys(&mut self, value: &Value, base: &str, fields: &[&str]) {
        if let Some(map) = value.as_object() {
            for name in map.keys().filter(|name| !fields.contains(&name.as_str())) {
                self.0.insert(format!("{base}.{name}"), "unknown");
            }
        }
    }

    fn ignored(&mut self, value: &Value, base: &str, fields: &[&str]) {
        for field in fields {
            if !value[field].is_null() {
                self.0.insert(format!("{base}.{field}"), "ignored");
            }
        }
    }

    fn inbound(&mut self, v: &Value, base: &str) {
        let settings = &v["settings"];
        let path = format!("{base}.settings");
        match v["protocol"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "socks" | "http" | "mixed" => self.schema(v, base, CLIENT_PROFILE),
            "dokodemo-door" | "tunnel" => self.schema(v, base, DOKODEMO_PROFILE),
            "shadowsocks" => self.schema(v, base, SHADOWSOCKS_PROFILE),
            "hysteria" | "hysteria2" => self.schema(v, base, HYSTERIA_PROFILE),
            "anytls" => self.schema(settings, &path, ANYTLS_INBOUND),
            "tun" => self.schema(v, base, TUN_PROFILE),
            "wireguard" => {
                self.schema(v, base, WIREGUARD_INBOUND_PROFILE);
                self.schema(settings, &path, WIREGUARD_SETTINGS);
            }
            "tuic" | "tuic5" => self.schema(settings, &path, TUIC_INBOUND),
            "shadowtls" => self.schema(settings, &path, SHADOWTLS_INBOUND),
            "naive" => self.schema(settings, &path, NAIVE_INBOUND),
            "mieru" => self.schema(settings, &path, MIERU_INBOUND),
            "shadowquic" => self.schema(settings, &path, SHADOWQUIC_INBOUND),
            "masque" => self.schema(settings, &path, MASQUE_INBOUND),
            "vless" => {
                self.schema(v, base, VLESS_INBOUND);
                self.0.remove(&format!("{base}.smux"));
                self.schema(&v["smux"], &format!("{base}.smux"), SMUX_INBOUND_SETTINGS);
                let s = &v["streamSettings"];
                let sp = format!("{base}.streamSettings");
                let network = s["method"]
                    .as_str()
                    .or(s["network"].as_str())
                    .unwrap_or("raw")
                    .to_ascii_lowercase();
                let security = s["security"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                self.schema(
                    &s["tlsSettings"],
                    &format!("{sp}.tlsSettings"),
                    INBOUND_TLS_SETTINGS,
                );
                self.schema(
                    &s["realitySettings"],
                    &format!("{sp}.realitySettings"),
                    REALITY_SETTINGS,
                );
                self.ignored(
                    s,
                    &sp,
                    &[
                        "address",
                        "port",
                        "kcpSettings",
                        "hysteriaSettings",
                        "masqueSettings",
                        "xdriveSettings",
                    ],
                );
                for (active, fields) in [
                    (security == "tls", &["tlsSettings"][..]),
                    (security == "reality", &["realitySettings"]),
                    (
                        matches!(network.as_str(), "raw" | "tcp"),
                        &["rawSettings", "tcpSettings"],
                    ),
                    (
                        matches!(network.as_str(), "ws" | "websocket"),
                        &["wsSettings"],
                    ),
                    (
                        matches!(network.as_str(), "xhttp" | "splithttp"),
                        &["xhttpSettings", "splithttpSettings"],
                    ),
                    (network == "grpc", &["grpcSettings"]),
                    (network == "httpupgrade", &["httpupgradeSettings"]),
                ] {
                    if !active {
                        self.ignored(s, &sp, fields);
                    }
                }
                self.ignored(
                    &s["tlsSettings"],
                    &format!("{sp}.tlsSettings"),
                    &["cipherSuites", "curvePreferences", "masterKeyLog"],
                );
                self.ignored(settings, &path, &["testseed"]);
                if settings["clients"].is_array() {
                    self.ignored(settings, &path, &["users"]);
                }
                for list in ["clients", "users"] {
                    for (i, u) in items(&settings[list]) {
                        let user = format!("{path}.{list}[{i}]");
                        self.ignored(u, &user, &["testseed"]);
                        if !matches!(security.as_str(), "tls" | "reality")
                            || !matches!(network.as_str(), "tcp" | "raw")
                        {
                            if u["flow"].as_str().is_some_and(|s| !s.is_empty()) {
                                self.ignored(u, &user, &["flow"]);
                            }
                        }
                    }
                }
            }
            _ => (),
        }
        self.0.remove(&format!("{base}.protocol"));
    }

    fn outbound(&mut self, v: &Value, base: &str) {
        self.schema(v, base, OUTBOUND);
        self.ignored(v, base, &["proxySettings"]);
        let s = &v["settings"];
        let p = format!("{base}.settings");
        let stream = &v["streamSettings"];
        let sp = format!("{base}.streamSettings");
        let proto = v["protocol"].as_str().unwrap_or_default();
        if proto != "vless" && v["smux"]["enabled"] == true {
            self.ignored(v, base, &["smux"]);
        }
        if matches!(proto, "http" | "socks") {
            self.schema(stream, &sp, PROXY_STREAM);
            self.schema(
                &stream["tlsSettings"],
                &format!("{sp}.tlsSettings"),
                CASCADE_TLS,
            );
            self.schema(
                &stream["realitySettings"],
                &format!("{sp}.realitySettings"),
                CASCADE_REALITY,
            );
        }
        match proto {
            "blackhole" | "block" => {
                self.keys(s, &p, &["response"]);
                self.keys(&s["response"], &format!("{p}.response"), &["type"]);
            }
            "loopback" => self.keys(s, &p, &["inboundTag"]),
            "dns" => {
                self.keys(
                    s,
                    &p,
                    &[
                        "network",
                        "address",
                        "port",
                        "rewriteNetwork",
                        "rewriteAddress",
                        "rewritePort",
                        "nonIPQuery",
                        "blockTypes",
                        "userLevel",
                    ],
                );
                self.ignored(s, &p, &["network", "rewriteNetwork", "userLevel"]);
            }
            "wireguard" => self.schema(s, &p, WIREGUARD_SETTINGS),
            "hysteria" | "hysteria2" => {
                self.schema(s, &p, HYSTERIA_OUTBOUND_SETTINGS);
                self.schema(stream, &sp, HYSTERIA_OUTBOUND_STREAM);
                self.ignored(
                    &stream["hysteriaSettings"],
                    &format!("{sp}.hysteriaSettings"),
                    &["udpIdleTimeout"],
                );
            }
            "shadowsocks" => {
                let unused = ["email", "level", "network", "UoTVersion", "ivCheck"];
                if s["servers"].is_array() {
                    self.keys(s, &p, &["servers"]);
                    for (i, server) in items(&s["servers"]) {
                        let path = format!("{p}.servers[{i}]");
                        self.schema(server, &path, SHADOWSOCKS_REMOTE_SETTINGS);
                        self.ignored(server, &path, &unused);
                    }
                } else {
                    self.schema(s, &p, SHADOWSOCKS_REMOTE_SETTINGS);
                    self.ignored(s, &p, &unused);
                }
            }
            "freedom" | "direct" => {
                self.schema(s, &p, DIRECT_SETTINGS);
                self.schema(stream, &sp, DIRECT_STREAM);
            }
            "vless" => {
                self.schema(stream, &sp, CASCADE_STREAM);
                let unused = ["level", "email", "security", "alterId", "testseed"];
                if let Some(servers) = s["vnext"].as_array() {
                    self.schema(s, &p, VLESS_OUTBOUND_SETTINGS);
                    for (i, server) in servers.iter().enumerate() {
                        for (j, user) in items(&server["users"]) {
                            self.ignored(user, &format!("{p}.vnext[{i}].users[{j}]"), &unused);
                        }
                    }
                } else {
                    self.ignored(s, &p, &unused);
                    self.schema(&s["reverse"], &format!("{p}.reverse"), VLESS_REVERSE);
                    self.schema(&s["multiplex"], &format!("{p}.multiplex"), MUX_SETTINGS);
                    self.keys(
                        s,
                        &p,
                        &[
                            "address",
                            "port",
                            "id",
                            "flow",
                            "reverse",
                            "encryption",
                            "multiplex",
                            "level",
                            "email",
                            "security",
                            "alterId",
                            "testseed",
                        ],
                    );
                }
            }
            "http" => self.schema(s, &p, HTTP_OUTBOUND_SETTINGS),
            "socks" if s.get("servers").is_some() => self.schema(s, &p, SOCKS_SETTINGS),
            "socks" => self.schema(s, &p, SOCKS_SERVER),
            "anytls" => self.schema(s, &p, ANYTLS_OUTBOUND),
            "tuic" | "tuic5" => self.schema(s, &p, TUIC_OUTBOUND),
            "shadowtls" => self.schema(s, &p, SHADOWTLS_OUTBOUND),
            "naive" => self.schema(s, &p, NAIVE_OUTBOUND),
            "mieru" => self.schema(s, &p, MIERU_OUTBOUND),
            "shadowquic" => self.schema(s, &p, SHADOWQUIC_OUTBOUND),
            "masque" => self.schema(s, &p, MASQUE_OUTBOUND),
            _ => (),
        }
    }

    fn profile(&mut self, v: &Value) {
        self.schema(v, "$", PROFILE);
        self.0.remove("$.stats");
        self.schema(&v["routing"], "$.routing", ROUTING_CONFIG);
        self.ignored(&v["routing"], "$.routing", &["domainMatcher"]);
        for (i, rule) in items(&v["routing"]["rules"]) {
            self.ignored(rule, &format!("$.routing.rules[{i}]"), &["domainMatcher"]);
        }
        self.schema(&v["dns"], "$.dns", DNS_CONFIG);
        for (i, server) in items(&v["dns"]["servers"]) {
            self.keys(
                server,
                &format!("$.dns.servers[{i}]"),
                &[
                    "address",
                    "port",
                    "domains",
                    "skipFallback",
                    "tag",
                    "queryStrategy",
                    "disableCache",
                    "timeoutMs",
                    "expectedIPs",
                    "expectIPs",
                    "unexpectedIPs",
                    "clientIp",
                    "finalQuery",
                ],
            );
        }
        for (i, entry) in items(&v["inbounds"]) {
            self.inbound(entry, &format!("$.inbounds[{i}]"));
        }
        for (i, entry) in items(&v["outbounds"]) {
            self.outbound(entry, &format!("$.outbounds[{i}]"));
        }
    }
}

fn items(v: &Value) -> impl Iterator<Item = (usize, &Value)> {
    v.as_array().into_iter().flatten().enumerate()
}

pub(crate) async fn check(paths: &[String], json_output: bool) -> bool {
    let mut issues = Vec::new();
    let mut source = 1;
    let result = crate::log::CHECK_ONLY
        .scope((), async {
            let merged = read_inspected(paths, |index, text, value| {
                let mut lint = Lint::default();
                lint.profile(value);
                if !lint.0.is_empty() {
                    let locations = positions(text);
                    for (path, kind) in lint.0 {
                        let (line, column) = locations.get(&path).copied().unwrap_or((1, 1));
                        let hint = if kind == "unknown" {
                            "Check the field name or remove it"
                        } else {
                            "Remove this unused setting or select a supported transport"
                        };
                        issues.push(json!({
                            "source": index+1, "path":path, "line":line, "column":column,
                            "kind":kind, "hint":hint
                        }));
                    }
                }
                source = index + 2;
            })
            .await?;
            if issues.is_empty() {
                load_value(merged).await?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;
    if let Err(e) = result {
        let pos = e.downcast_ref::<serde_json::Error>();
        issues.push(
            json!({"source":source.min(paths.len()),"path":"$","kind":"invalid",
            "line":pos.map_or(1,|e|e.line().max(1)),"column":pos.map_or(1,|e|e.column().max(1)),
            "hint":"Check JSON syntax, types and required configuration fields"}),
        );
    }
    let ok = issues.is_empty();
    if json_output {
        println!("{}", json!({"ok":ok,"diagnostics":issues}));
    } else if ok {
        println!("{}", crate::i18n::t(crate::i18n::Msg::ConfigOk));
    } else {
        for d in issues {
            eprintln!(
                "{}:{}:{} {}: {}. {}",
                d["source"], d["line"], d["column"], d["path"], d["kind"], d["hint"]
            );
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lint_value(v: &Value) -> std::collections::BTreeMap<String, &'static str> {
        let mut lint = Lint::default();
        lint.profile(v);
        lint.0
    }

    #[test]
    fn valid_profile_with_stats_and_aliases_has_no_issues() {
        let v = json!({
            "stats": {},
            "fakeDns": [{ "ipPool": "198.18.0.0/15", "poolSize": 65535 }],
            "policy": {
                "levels": { "0": { "handshake": 4, "statsUserUplink": true } },
                "system": { "statsInboundUplink": true }
            },
            "routing": {
                "ruleSets": [{ "tag": "geo", "type": "local", "format": "binary", "path": "a.srs" }],
                "rules": [{ "type": "field", "domains": ["example.com"], "outboundTag": "direct" }]
            },
            "inbounds": [{
                "protocol": "vless",
                "port": 443,
                "settings": {
                    "clients": [{ "id": "11111111-1111-1111-1111-111111111111" }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "target": "example.com:443",
                        "privateKey": "k",
                        "serverNames": ["example.com"],
                        "shortIds": [""]
                    }
                }
            }],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        });
        assert!(lint_value(&v).is_empty(), "{:?}", lint_value(&v));
    }

    #[test]
    fn reports_nested_unknown_and_ignored_fields_with_exact_paths() {
        let v = json!({
            "policy": {
                "levels": { "0": { "badLevelField": 1 } }
            },
            "fakedns": { "ipPool": "198.18.0.0/15", "typo": true },
            "dns": {
                "servers": [{ "address": "1.1.1.1", "unknownOpt": "secret" }]
            },
            "inbounds": [{
                "protocol": "vless",
                "port": 443,
                "settings": {
                    "clients": [{ "id": "11111111-1111-1111-1111-111111111111", "typo": "x", "testseed": [1, 2] }]
                }
            }],
            "outbounds": [
                { "protocol": "blackhole", "settings": { "response": { "type": "none", "typo": "x" } } },
                { "protocol": "vless", "settings": { "address": "127.0.0.1", "port": 80, "encryption": "none", "id": "u", "reverse": { "tag": "h", "typo": "x" } } },
                { "protocol": "dns", "settings": { "userLevel": 1 } }
            ]
        });
        let issues = lint_value(&v);
        assert_eq!(
            issues.get("$.policy.levels.0.badLevelField"),
            Some(&"unknown")
        );
        assert_eq!(issues.get("$.fakedns.typo"), Some(&"unknown"));
        assert_eq!(issues.get("$.dns.servers[0].unknownOpt"), Some(&"unknown"));
        assert_eq!(
            issues.get("$.inbounds[0].settings.clients[0].typo"),
            Some(&"unknown")
        );
        assert_eq!(
            issues.get("$.inbounds[0].settings.clients[0].testseed"),
            Some(&"ignored")
        );
        assert_eq!(
            issues.get("$.outbounds[0].settings.response.typo"),
            Some(&"unknown")
        );
        assert_eq!(
            issues.get("$.outbounds[1].settings.reverse.typo"),
            Some(&"unknown")
        );
        assert_eq!(
            issues.get("$.outbounds[2].settings.userLevel"),
            Some(&"ignored")
        );
    }

    #[test]
    fn positions_finds_exact_key_line_and_column() {
        let doc = "{\n  \"inbounds\": [\n    {\n      \"typo\": \"secret\"\n    }\n  ]\n}\n";
        let pos = positions(doc);
        assert_eq!(pos.get("$.inbounds[0].typo"), Some(&(4, 7)));
    }
}
