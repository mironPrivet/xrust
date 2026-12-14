//! C ABI bridge for differential testing and block-by-block Go <-> Rust parity verification.
//!
//! Each rewritten block registers its `extern "C"` entrypoints here so Go cgo tests
//! can invoke both the reference Go implementation (Xray-core / mihomo) and the Rust
//! implementation on identical inputs and assert byte-for-byte / behavioral equivalence.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// ABI version constant for sanity checks from Go cgo harness.
#[unsafe(no_mangle)]
pub extern "C" fn xrust_abi_version() -> u32 {
    1
}

/// Free a C string previously allocated and returned by an `xrust_abi_*` function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

/// Helper to convert a Rust `String` into a heap-allocated NUL-terminated C string.
pub(crate) fn into_c_string(s: String) -> *mut c_char {
    let sanitized = s.replace('\0', "");
    CString::new(sanitized)
        .expect("NUL bytes stripped")
        .into_raw()
}

/// Helper to read a C string pointer into a Rust `&str`.
pub(crate) unsafe fn from_c_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

/// A panic must not unwind through `extern "C"`: it is reported as an ABI error instead.
fn guard(body: impl FnOnce() -> *mut c_char) -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(body))
        .unwrap_or_else(|_| abi_error("internal panic"))
}

fn abi_error(msg: impl std::fmt::Display) -> *mut c_char {
    into_c_string(
        serde_json::json!({
            "ok": false,
            "error": msg.to_string(),
        })
        .to_string(),
    )
}

/// Block 1: Parse a policy JSON object, compile it via `compile_policy`, apply to
/// `RuntimePolicy`, and return the resolved `LevelPolicy` for `level` + `SystemPolicy`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_parse_policy_json(
    json: *const c_char,
    level: u32,
) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        let parsed: Option<crate::config::PolicyConfig> = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let compiled = match crate::config::compile_policy(parsed.as_ref()) {
            Ok(c) => c,
            Err(e) => return abi_error(e),
        };
        let runtime = crate::state::RuntimePolicy::default();
        runtime.apply_with_system(compiled.default_level, compiled.levels, compiled.system);
        let lp = runtime.level(level);
        let sys = runtime.system();
        into_c_string(
            serde_json::json!({
                "ok": true,
                "level": {
                    "handshake": lp.handshake_secs,
                    "connIdle": lp.conn_idle_secs,
                    "uplinkOnly": lp.uplink_only_secs,
                    "downlinkOnly": lp.downlink_only_secs,
                    "bufferSize": lp.buffer_size,
                    "statsUserUplink": lp.stats_user_uplink,
                    "statsUserDownlink": lp.stats_user_downlink,
                    "statsUserOnline": lp.stats_user_online,
                },
                "system": {
                    "statsInboundUplink": sys.stats_inbound_uplink,
                    "statsInboundDownlink": sys.stats_inbound_downlink,
                    "statsOutboundUplink": sys.stats_outbound_uplink,
                    "statsOutboundDownlink": sys.stats_outbound_downlink,
                }
            })
            .to_string(),
        )
    })
}

/// Block 1: Parse a `sockopt` JSON object into `SocketOptions` and return normalized fields.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_parse_sockopt_json(json: *const c_char) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        let opts: crate::config::SocketOptions = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        into_c_string(
            serde_json::json!({
                "ok": true,
                "mark": opts.mark,
                "tfo": opts.tcp_fast_open,
                "tproxy": opts.tproxy.as_str(),
                "domainStrategy": opts.domain_strategy.as_str(),
                "dialerProxy": opts.dialer_proxy,
                "tcpKeepAliveInterval": opts.tcp_keep_alive_interval,
                "tcpKeepAliveIdle": opts.tcp_keep_alive_idle,
                "tcpCongestion": opts.tcp_congestion(),
                "tcpWindowClamp": opts.tcp_window_clamp,
                "tcpMaxSeg": opts.tcp_max_seg,
                "penetrate": opts.penetrate,
                "tcpUserTimeout": opts.tcp_user_timeout,
                "v6only": opts.v6only,
                "interface": opts.interface,
                "tcpMptcp": opts.tcp_mptcp,
                "addressPortStrategy": opts.address_port_strategy.as_str(),
                "acceptProxyProtocol": opts.accept_proxy_protocol,
                "trustedXForwardedFor": opts.trusted_x_forwarded_for,
                "happyEyeballs": {
                    "prioritizeIPv6": opts.happy_eyeballs.prioritize_ipv6,
                    "tryDelayMs": opts.happy_eyeballs.try_delay_ms,
                    "interleave": opts.happy_eyeballs.interleave,
                    "maxConcurrentTry": opts.happy_eyeballs.max_concurrent_try,
                }
            })
            .to_string(),
        )
    })
}

/// Block 1: Validate an inbound TLS settings JSON object (checking `enableSessionResumption`,
/// `useSystemCA`, `allowInsecure` rejection, etc.).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_validate_config_json(json: *const c_char) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        let tls: crate::config::InboundTlsSettings = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        if tls.allow_insecure {
            return abi_error("allowInsecure has been removed");
        }
        into_c_string(
            serde_json::json!({
                "ok": true,
                "enableSessionResumption": tls.enable_session_resumption,
                "useSystemCA": tls._use_system_ca,
                "rejectUnknownSni": tls.reject_unknown_sni,
            })
            .to_string(),
        )
    })
}

/// Block 6: Parse a whole Hysteria inbound profile as the config loader does and report
/// what it resolved. Unknown fields are ignored (with a warning), as Xray's decoder does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_hysteria_inbound_json(json: *const c_char) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        let value: serde_json::Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        match crate::hysteria::Inbound::parse(value) {
            Ok(inbound) => into_c_string(
                serde_json::json!({
                    "ok": true,
                    "address": inbound
                        .addresses
                        .first()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    "udpIdleSeconds": inbound.udp_idle_seconds(),
                    "ignoreClientBandwidth": inbound.ignore_client_bandwidth(),
                })
                .to_string(),
            ),
            Err(e) => abi_error(format!("{e:#}")),
        }
    })
}

/// Block 2: Build a `DomainTrie<()>` from a JSON array of `full:` / `domain:` rules,
/// seal it, and match `query` case-insensitively (stripping trailing dots).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_domain_trie_match(
    rules_json: *const c_char,
    query: *const c_char,
) -> *mut c_char {
    guard(move || {
        let Some(raw_rules) = (unsafe { from_c_str(rules_json) }) else {
            return abi_error("null or invalid UTF-8 rules_json");
        };
        let Some(query_str) = (unsafe { from_c_str(query) }) else {
            return abi_error("null or invalid UTF-8 query");
        };
        let rules: Vec<String> = match serde_json::from_str(raw_rules) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let mut trie = crate::domain_trie::DomainTrie::<()>::new();
        for item in rules {
            if let Some(rest) = item.strip_prefix("full:") {
                let norm = rest.trim_end_matches('.').to_ascii_lowercase();
                if crate::domain_trie::is_indexable(&norm) {
                    trie.insert_exact(&norm, ());
                }
            } else if let Some(rest) = item.strip_prefix("domain:") {
                let norm = rest
                    .strip_prefix('.')
                    .unwrap_or(rest)
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if crate::domain_trie::is_indexable(&norm) {
                    trie.insert_suffix(&norm, ());
                }
            } else {
                return abi_error(format!("unsupported trie rule: {item}"));
            }
        }
        trie.seal();
        let matched = trie.contains_domain(query_str);
        into_c_string(
            serde_json::json!({
                "ok": true,
                "matched": matched,
            })
            .to_string(),
        )
    })
}

/// Block 2: Build a `Router` from a `{ "outbounds": [...], "routing": {...} }` JSON config
/// and evaluate a target request JSON `{ "domain", "ip", "port", "network", "inboundTag", "protocol" }`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_route_eval_json(
    config_json: *const c_char,
    request_json: *const c_char,
) -> *mut c_char {
    guard(move || {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RouteConfigInput {
            #[serde(default)]
            outbounds: Vec<crate::routing::Outbound>,
            #[serde(default)]
            routing: crate::routing::RoutingConfig,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RouteRequestInput {
            #[serde(default)]
            domain: Option<String>,
            #[serde(default)]
            ip: Option<String>,
            #[serde(default)]
            port: u16,
            #[serde(default)]
            network: String,
            #[serde(default)]
            inbound_tag: String,
            #[serde(default)]
            protocol: Option<String>,
        }

        let Some(raw_cfg) = (unsafe { from_c_str(config_json) }) else {
            return abi_error("null or invalid UTF-8 config_json");
        };
        let Some(raw_req) = (unsafe { from_c_str(request_json) }) else {
            return abi_error("null or invalid UTF-8 request_json");
        };
        let cfg: RouteConfigInput = match serde_json::from_str(raw_cfg) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let req: RouteRequestInput = match serde_json::from_str(raw_req) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let ip = match req.ip.as_deref() {
            Some(s) if !s.is_empty() => match s.parse::<std::net::IpAddr>() {
                Ok(addr) => Some(addr),
                Err(e) => return abi_error(e),
            },
            _ => None,
        };
        let router = match crate::routing::Router::new_with_reverse(
            cfg.routing,
            cfg.outbounds,
            None,
            None,
            Vec::new(),
        ) {
            Ok(r) => r,
            Err(e) => return abi_error(e),
        };
        let (outbound_tag, blackhole) = router.eval_route_sync(
            req.domain.as_deref(),
            ip,
            req.port,
            &req.network,
            &req.inbound_tag,
            req.protocol.as_deref(),
        );
        into_c_string(
            serde_json::json!({
                "ok": true,
                "outboundTag": outbound_tag,
                "blackhole": blackhole,
            })
            .to_string(),
        )
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex char".to_owned())?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex char".to_owned())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Block 3: Parse a VLESS v0 request header from raw bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_vless_parse_request(data: *const u8, len: usize) -> *mut c_char {
    guard(move || {
        if data.is_null() && len > 0 {
            return abi_error("null data pointer");
        }
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        match crate::vless::parse_request_header(slice) {
            Ok((hdr, consumed)) => {
                let host = match &hdr.target.host {
                    crate::routing::Host::Ip(ip) => ip.to_string(),
                    crate::routing::Host::Name(name) => name.clone(),
                };
                into_c_string(
                    serde_json::json!({
                        "ok": true,
                        "version": hdr.version,
                        "uuid": hdr.uuid.to_string(),
                        "flow": hdr.addons.flow,
                        "seedHex": hex_encode(&hdr.addons.seed),
                        "command": hdr.command.as_str(),
                        "host": host,
                        "port": hdr.target.port,
                        "consumed": consumed,
                    })
                    .to_string(),
                )
            }
            Err(e) => abi_error(e),
        }
    })
}

/// Block 3: Feed a sequence of hex-encoded chunks through `vision::Decoder` and return
/// the unpadded output + final state flags.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_vision_unpad_roundtrip(
    uuid_str: *const c_char,
    chunks_json: *const c_char,
) -> *mut c_char {
    guard(move || {
        let Some(uuid_raw) = (unsafe { from_c_str(uuid_str) }) else {
            return abi_error("null or invalid UTF-8 uuid_str");
        };
        let Some(chunks_raw) = (unsafe { from_c_str(chunks_json) }) else {
            return abi_error("null or invalid UTF-8 chunks_json");
        };
        let uuid = match uuid::Uuid::parse_str(uuid_raw) {
            Ok(u) => u,
            Err(e) => return abi_error(e),
        };
        let chunks: Vec<String> = match serde_json::from_str(chunks_raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let mut decoder = crate::vision::Decoder::new(uuid);
        let mut out = Vec::new();
        for chunk_hex in chunks {
            let bytes = match hex_decode(&chunk_hex) {
                Ok(b) => b,
                Err(e) => return abi_error(e),
            };
            decoder.decode_into(&bytes, &mut out);
        }
        into_c_string(
            serde_json::json!({
                "ok": true,
                "outputHex": hex_encode(&out),
                "withinPaddingBuffers": decoder.within_padding_buffers(),
                "directCopy": decoder.is_direct_copy(),
                "currentCommand": decoder.current_command(),
            })
            .to_string(),
        )
    })
}

/// Block 4: Validate a REALITY server settings JSON object and return normalized fields.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_reality_validate_json(json: *const c_char) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        match crate::config::validate_reality_settings_json(raw) {
            Ok(val) => into_c_string(val.to_string()),
            Err(e) => abi_error(e),
        }
    })
}

/// Block 4: Parse TLS ClientHello records and extract SNI (if present).
/// Returns `{"ok": true, "status": "complete"|"incomplete"|"invalid", "sni": "<host>"|""}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_tls_extract_sni(data: *const u8, len: usize) -> *mut c_char {
    guard(move || {
        let slice = if len == 0 {
            &[]
        } else if data.is_null() {
            return abi_error("null data pointer");
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        if slice.is_empty() {
            return into_c_string(
                serde_json::json!({
                    "ok": true,
                    "status": "incomplete",
                    "sni": "",
                })
                .to_string(),
            );
        }
        if slice[0] != 22 {
            return into_c_string(
                serde_json::json!({
                    "ok": true,
                    "status": "invalid",
                    "sni": "",
                })
                .to_string(),
            );
        }
        match rustls::server::RealityClientHelloProbe::from_tls_records(slice) {
            Ok(Some(hello)) => into_c_string(
                serde_json::json!({
                    "ok": true,
                    "status": "complete",
                    "sni": hello.server_name().unwrap_or(""),
                })
                .to_string(),
            ),
            Ok(None) => into_c_string(
                serde_json::json!({
                    "ok": true,
                    "status": "incomplete",
                    "sni": "",
                })
                .to_string(),
            ),
            Err(_) => into_c_string(
                serde_json::json!({
                    "ok": true,
                    "status": "invalid",
                    "sni": "",
                })
                .to_string(),
            ),
        }
    })
}

/// Block 5: Parse an `xhttpSettings` JSON object via `xhttp_config::Config::parse`
/// and return normalized fields for differential testing against Go Xray-core.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_xhttp_parse_config_json(json: *const c_char) -> *mut c_char {
    guard(move || {
        let Some(raw) = (unsafe { from_c_str(json) }) else {
            return abi_error("null or invalid UTF-8 json");
        };
        let value: serde_json::Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let cfg = match crate::xhttp_config::Config::parse(value) {
            Ok(c) => c,
            Err(e) => return abi_error(e),
        };
        let range_json = |r: crate::xhttp_config::Range| {
            serde_json::json!({
                "from": r.from,
                "to": r.to,
            })
        };
        let place_str = |p: crate::xhttp_config::Place| match p {
            crate::xhttp_config::Place::Path => "path",
            crate::xhttp_config::Place::Query => "query",
            crate::xhttp_config::Place::Header => "header",
            crate::xhttp_config::Place::Cookie => "cookie",
            crate::xhttp_config::Place::QueryInHeader => "queryInHeader",
            crate::xhttp_config::Place::Body => "body",
            crate::xhttp_config::Place::Auto => "auto",
        };
        let mut headers_map = serde_json::Map::new();
        for (k, v) in &cfg.headers {
            headers_map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        into_c_string(
            serde_json::json!({
                "ok": true,
                "host": cfg.host,
                "path": cfg.path,
                "query": cfg.query,
                "mode": cfg.mode,
                "headers": headers_map,
                "xPaddingBytes": range_json(cfg.padding),
                "xPaddingObfsMode": cfg.padding_obfs,
                "xPaddingKey": cfg.padding_key,
                "xPaddingHeader": cfg.padding_header,
                "xPaddingPlacement": place_str(cfg.padding_place),
                "xPaddingMethod": if cfg.tokenish { "tokenish" } else { "repeat-x" },
                "uplinkHTTPMethod": cfg.uplink_method,
                "sessionIDPlacement": place_str(cfg.session_place),
                "sessionIDKey": cfg.session_key,
                "seqPlacement": place_str(cfg.seq_place),
                "seqKey": cfg.seq_key,
                "uplinkDataPlacement": place_str(cfg.data_place),
                "uplinkDataKey": cfg.data_key,
                "noGRPCHeader": !cfg.grpc_header,
                "noSSEHeader": cfg.no_sse_header,
                "scMaxEachPostBytes": range_json(cfg.post_size),
                "scMinPostsIntervalMs": range_json(cfg.post_interval),
                "scMaxBufferedPosts": cfg.max_buffered,
                "scStreamUpServerSecs": range_json(cfg.stream_up_secs),
                "serverMaxHeaderBytes": cfg.max_header,
                "hasDownloadSettings": cfg.download.is_some(),
                "xmux": {
                    "maxConcurrency": range_json(cfg.xmux.max_concurrency),
                    "maxConnections": range_json(cfg.xmux.max_connections),
                    "cMaxReuseTimes": range_json(cfg.xmux.c_max_reuse_times),
                    "hMaxRequestTimes": range_json(cfg.xmux.h_max_request_times),
                    "hMaxReusableSecs": range_json(cfg.xmux.h_max_reusable_secs),
                    "hKeepAlivePeriod": cfg.xmux.h_keep_alive_period,
                }
            })
            .to_string(),
        )
    })
}

/// Block 6: Encode & decode a Hysteria 2 TCP request frame (`[0x401, addr_len, addr, pad_len, pad]`)
/// and optionally parse a raw wire frame passed in hex.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_hysteria2_tcp_frame_roundtrip(
    addr: *const c_char,
    pad: *const c_char,
    raw_wire: *const u8,
    raw_len: usize,
) -> *mut c_char {
    guard(move || {
        if raw_wire.is_null() && raw_len > 0 {
            return abi_error("null raw_wire");
        }
        if !raw_wire.is_null() && raw_len > 0 {
            let slice = unsafe { std::slice::from_raw_parts(raw_wire, raw_len) };
            return match crate::hysteria::decode_tcp_request_frame(slice) {
                Ok((decoded_addr, consumed)) => into_c_string(
                    serde_json::json!({
                        "ok": true,
                        "address": decoded_addr,
                        "consumed": consumed,
                    })
                    .to_string(),
                ),
                Err(e) => abi_error(e),
            };
        }
        let Some(addr_str) = (unsafe { from_c_str(addr) }) else {
            return abi_error("null or invalid UTF-8 addr");
        };
        let pad_str = (unsafe { from_c_str(pad) }).unwrap_or("");
        let wire = crate::hysteria::encode_tcp_request_frame(addr_str, pad_str.as_bytes());
        let (decoded_addr, consumed) = match crate::hysteria::decode_tcp_request_frame(&wire) {
            Ok(v) => v,
            Err(e) => return abi_error(e),
        };
        let wire_hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        into_c_string(
            serde_json::json!({
                "ok": true,
                "address": decoded_addr,
                "consumed": consumed,
                "wireHex": wire_hex,
            })
            .to_string(),
        )
    })
}

/// Block 6: Encode, fragment, parse, and defragment a Hysteria 2 UDP datagram.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_abi_hysteria2_udp_frame_roundtrip(
    session_id: u32,
    packet_id: u16,
    addr: *const c_char,
    payload: *const u8,
    payload_len: usize,
    max_datagram: usize,
) -> *mut c_char {
    guard(move || {
        let Some(addr_str) = (unsafe { from_c_str(addr) }) else {
            return abi_error("null or invalid UTF-8 addr");
        };
        let data = if payload.is_null() || payload_len == 0 {
            bytes::Bytes::new()
        } else {
            bytes::Bytes::copy_from_slice(unsafe {
                std::slice::from_raw_parts(payload, payload_len)
            })
        };
        let dg = crate::hysteria::Datagram {
            session: session_id,
            packet: packet_id,
            fragment: 0,
            count: 1,
            address: addr_str.to_owned(),
            data,
        };
        let limit = if max_datagram == 0 {
            1200
        } else {
            max_datagram
        };
        let parts = dg.fragments(limit, packet_id);
        if parts.is_empty() {
            return abi_error("datagram could not be fragmented within limit");
        }
        let mut defrag = crate::hysteria::Defragmenter::default();
        let mut reassembled = None;
        let mut first_wire_hex = String::new();
        for (idx, part) in parts.iter().enumerate() {
            let wire = part.encode();
            if idx == 0 {
                first_wire_hex = wire.iter().map(|b| format!("{b:02x}")).collect();
            }
            let Some(parsed) = crate::hysteria::Datagram::parse(wire) else {
                return abi_error("failed to parse encoded UDP datagram");
            };
            if parsed != *part {
                return abi_error("parsed UDP datagram mismatch");
            }
            reassembled = defrag.push(&parsed);
        }
        let Some(out_data) = reassembled else {
            return abi_error("defragmenter did not yield complete payload");
        };
        let out_hex: String = out_data.iter().map(|b| format!("{b:02x}")).collect();
        into_c_string(
            serde_json::json!({
                "ok": true,
                "fragments": parts.len(),
                "firstWireHex": first_wire_hex,
                "payloadHex": out_hex,
            })
            .to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(ptr: *mut c_char) -> String {
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        unsafe { xrust_abi_free_string(ptr) };
        text
    }

    #[test]
    fn guard_turns_a_panic_into_an_abi_error() {
        let result = take(guard(|| panic!("boom")));
        assert!(result.contains("\"ok\":false") && result.contains("internal panic"));
        let fine = take(guard(|| into_c_string("{\"ok\":true}".into())));
        assert_eq!(fine, "{\"ok\":true}");
    }

    #[test]
    fn hysteria2_frame_rejects_null_wire_with_length() {
        let result = take(unsafe {
            xrust_abi_hysteria2_tcp_frame_roundtrip(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                4,
            )
        });
        assert!(result.contains("null raw_wire"), "{result}");
    }

    #[test]
    fn policy_and_tls_json_with_unknown_fields_are_accepted() {
        let json = std::ffi::CString::new(
            r#"{"levels":{"0":{"handshake":4,"someNewField":1}},"system":{"statsInboundUplink":true,"x":1},"extra":2}"#,
        )
        .unwrap();
        let result = take(unsafe { xrust_abi_parse_policy_json(json.as_ptr(), 0) });
        assert!(result.contains("\"ok\":true"), "{result}");
        let tls = std::ffi::CString::new(
            r#"{"certificates":[],"pinnedPeerCertSha256":"x","alpn":"h2,http/1.1","newField":1}"#,
        )
        .unwrap();
        let result = take(unsafe { xrust_abi_validate_config_json(tls.as_ptr()) });
        assert!(result.contains("\"ok\":true"), "{result}");
    }
}
