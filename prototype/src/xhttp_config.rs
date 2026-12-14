//! XHTTP inbound settings and the request metadata they describe, as in Xray.

use std::borrow::Cow;
use std::collections::HashMap;

use anyhow::{Context, Result, bail, ensure};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;

/// Upper bounds on values that allocate per request/response. Xray's
/// defaults are 100-1000 padding bytes and 8192 header bytes.
const MAX_XHTTP_PADDING_BYTES: u32 = 64 * 1024;
const MAX_XHTTP_HEADER_BYTES: u32 = 64 * 1024;

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    pub fn random(self) -> usize {
        let mut bytes = [0; 4];
        // A failed generator only narrows the choice to the lower bound.
        let _ = aws_lc_rs::rand::fill(&mut bytes);
        let span = u64::from(self.to.saturating_sub(self.from)) + 1;
        (u64::from(self.from) + u64::from(u32::from_ne_bytes(bytes)) % span) as usize
    }

    fn or(self, from: u32, to: u32) -> Self {
        if self.to == 0 {
            Self { from, to }
        } else {
            self
        }
    }
}

/// Xray's Int32Range: a number, "1000" or "100-1000".
impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(input)?;
        let parsed = match &value {
            serde_json::Value::Number(number) => number
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(|n| (n, n)),
            serde_json::Value::String(text) if text.is_empty() => Some((0, 0)),
            serde_json::Value::String(text) => {
                let (from, to) = text.split_once('-').unwrap_or((text, text));
                from.trim().parse().ok().zip(to.trim().parse().ok())
            }
            _ => None,
        };
        let (a, b) = parsed.ok_or_else(|| serde::de::Error::custom("invalid range"))?;
        Ok(Self {
            from: a.min(b),
            to: a.max(b),
        })
    }
}

/// Xray's JSON decoder ignores names it does not know; a panel may add a
/// setting before this core learns it, and it must not reject the profile.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Raw {
    host: String,
    path: String,
    mode: String,
    headers: HashMap<String, String>,
    #[serde(rename = "xPaddingBytes")]
    x_padding_bytes: Range,
    #[serde(rename = "xPaddingObfsMode")]
    x_padding_obfs_mode: bool,
    #[serde(rename = "xPaddingKey")]
    x_padding_key: String,
    #[serde(rename = "xPaddingHeader")]
    x_padding_header: String,
    #[serde(rename = "xPaddingPlacement")]
    x_padding_placement: String,
    #[serde(rename = "xPaddingMethod")]
    x_padding_method: String,
    #[serde(rename = "uplinkHTTPMethod")]
    uplink_http_method: String,
    #[serde(rename = "sessionIDPlacement")]
    session_placement: String,
    #[serde(rename = "sessionIDKey")]
    session_key: String,
    // Earlier names that panel profiles still carry; Xray ignores them.
    #[serde(rename = "sessionPlacement")]
    _old_session_placement: String,
    #[serde(rename = "sessionKey")]
    _old_session_key: String,
    #[serde(rename = "sessionIDTable")]
    session_table: String,
    #[serde(rename = "sessionIDLength")]
    session_length: Range,
    #[serde(rename = "seqPlacement")]
    seq_placement: String,
    #[serde(rename = "seqKey")]
    seq_key: String,
    #[serde(rename = "uplinkDataPlacement")]
    uplink_data_placement: String,
    #[serde(rename = "uplinkDataKey")]
    uplink_data_key: String,
    #[serde(rename = "uplinkChunkSize")]
    uplink_chunk_size: Range,
    #[serde(rename = "noGRPCHeader")]
    no_grpc_header: bool,
    #[serde(rename = "noSSEHeader", alias = "noSseHeader")]
    no_sse_header: bool,
    #[serde(rename = "scMaxEachPostBytes")]
    sc_max_each_post_bytes: Range,
    #[serde(rename = "scMinPostsIntervalMs")]
    sc_min_posts_interval_ms: Range,
    #[serde(rename = "scMaxBufferedPosts")]
    sc_max_buffered_posts: u32,
    #[serde(rename = "scStreamUpServerSecs")]
    sc_stream_up_server_secs: Range,
    // Signed as Xray's int32: a negative value is a value error, not a type error.
    #[serde(rename = "serverMaxHeaderBytes")]
    server_max_header_bytes: i32,
    xmux: Xmux,
    // xmux's keys written beside it, as older profiles do; Xray ignores them.
    #[serde(rename = "maxConcurrency")]
    _max_concurrency: Option<serde_json::Value>,
    #[serde(rename = "maxConnections")]
    _max_connections: Option<serde_json::Value>,
    #[serde(rename = "cMaxReuseTimes")]
    _c_max_reuse_times: Option<serde_json::Value>,
    #[serde(rename = "hMaxRequestTimes")]
    _h_max_request_times: Option<serde_json::Value>,
    #[serde(rename = "hMaxReusableSecs")]
    _h_max_reusable_secs: Option<serde_json::Value>,
    #[serde(rename = "h2Params")]
    _h2_params: Option<serde_json::Value>,
    extra: Option<serde_json::Value>,
    #[serde(rename = "downloadSettings")]
    download_settings: Option<serde_json::Value>,
}

/// How a client shares connections between tunnels.
#[derive(Clone, Copy, Default, PartialEq, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Xmux {
    pub max_concurrency: Range,
    pub max_connections: Range,
    pub c_max_reuse_times: Range,
    pub h_max_request_times: Range,
    pub h_max_reusable_secs: Range,
    /// Seconds between HTTP/2 pings: 0 is Chrome's 45, negative sends none.
    pub h_keep_alive_period: i64,
}

impl Xmux {
    fn checked(self) -> Result<Self> {
        ensure!(
            self.max_connections.to == 0 || self.max_concurrency.to == 0,
            "maxConnections cannot be specified together with maxConcurrency"
        );
        let exactly = |from, to| Range { from, to };
        // Xray's defaults, for a block that says nothing at all.
        Ok(if self == Self::default() {
            Self {
                max_connections: exactly(3, 3),
                h_max_request_times: exactly(600, 900),
                h_max_reusable_secs: exactly(1800, 3000),
                ..self
            }
        } else {
            self
        })
    }

    pub fn keep_alive(&self) -> Option<std::time::Duration> {
        let seconds = match self.h_keep_alive_period {
            0 => 45,
            seconds => u64::try_from(seconds).ok()?,
        };
        Some(std::time::Duration::from_secs(seconds))
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Place {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
    Auto,
}

fn place(name: &str, allowed: &[Place], default: Place) -> Result<Place> {
    let place = match name {
        "" => return Ok(default),
        "path" => Place::Path,
        "query" => Place::Query,
        "header" => Place::Header,
        "cookie" => Place::Cookie,
        "queryInHeader" => Place::QueryInHeader,
        "body" => Place::Body,
        "auto" => Place::Auto,
        other => bail!("unsupported XHTTP placement {other}"),
    };
    ensure!(
        allowed.contains(&place),
        "unsupported XHTTP placement {name}"
    );
    Ok(place)
}

fn or(value: String, default: &str) -> String {
    if value.is_empty() {
        default.to_owned()
    } else {
        value
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub host: String,
    pub path: String,
    pub mode: String,
    // What a client sends.
    pub xmux: Xmux,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub uplink_method: String,
    pub grpc_header: bool,
    pub post_size: Range,
    pub post_interval: Range,
    pub session_table: String,
    pub session_length: Range,
    chunk: Range,
    pub stream_one: bool,
    pub stream_up: bool,
    pub packet_up: bool,
    pub padding: Range,
    pub padding_obfs: bool,
    pub padding_key: String,
    pub padding_header: String,
    pub padding_place: Place,
    pub tokenish: bool,
    pub session_place: Place,
    pub session_key: String,
    pub seq_place: Place,
    pub seq_key: String,
    pub data_place: Place,
    pub data_key: String,
    pub no_sse_header: bool,
    pub max_post: usize,
    pub max_buffered: usize,
    pub stream_up_secs: Range,
    pub max_header: usize,
    /// Where a client fetches the download from; a server has no use for it.
    pub download: Option<serde_json::Value>,
}

impl Config {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let mut raw: Raw = serde_json::from_value(value).context("unsupported XHTTP settings")?;
        // "extra" replaces everything except where and how the inbound is reached.
        if let Some(extra) = raw.extra.take() {
            let extra: Raw = serde_json::from_value(extra).context("unsupported XHTTP extra")?;
            raw = Raw {
                host: raw.host,
                path: raw.path,
                mode: raw.mode,
                ..extra
            };
        }
        ensure!(
            matches!(
                raw.mode.as_str(),
                "" | "auto" | "packet-up" | "stream-up" | "stream-one"
            ),
            "unsupported XHTTP mode"
        );
        let auto = matches!(raw.mode.as_str(), "" | "auto");
        let mode = if raw.mode.is_empty() {
            "auto".to_owned()
        } else {
            raw.mode.clone()
        };
        ensure!(
            raw.sc_max_each_post_bytes.to == 0 || raw.sc_max_each_post_bytes.from > 0,
            "scMaxEachPostBytes must be greater than 0"
        );
        ensure!(
            raw.download_settings.is_none() || raw.mode != "stream-one",
            "downloadSettings cannot be used in stream-one mode"
        );
        ensure!(
            !raw.headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case("host")),
            "XHTTP headers cannot contain host"
        );
        let padding = raw.x_padding_bytes;
        ensure!(
            padding == Range::default() || padding.from > 0,
            "xPaddingBytes cannot be disabled"
        );
        let padding = padding.or(100, 1000);
        ensure!(
            padding.to <= MAX_XHTTP_PADDING_BYTES,
            "xPaddingBytes must be at most {MAX_XHTTP_PADDING_BYTES}"
        );
        use Place::*;
        let anywhere = [Path, Query, Header, Cookie];
        let session_place = place(&raw.session_placement, &anywhere, Path)?;
        let seq_place = place(&raw.seq_placement, &anywhere, Path)?;
        let data_place = place(
            &raw.uplink_data_placement,
            &[Auto, Body, Cookie, Header],
            Auto,
        )?;
        ensure!(
            !matches!(data_place, Cookie | Header) || raw.mode == "packet-up",
            "uplinkDataPlacement needs packet-up mode"
        );
        let uplink_method = or(raw.uplink_http_method, "POST").to_ascii_uppercase();
        ensure!(
            uplink_method != "GET" || raw.mode == "packet-up",
            "uplinkHTTPMethod GET needs packet-up mode"
        );
        let default_key = |place: Place, header: &str, other: &str| match place {
            Header => header.to_owned(),
            Query | Cookie => other.to_owned(),
            _ => String::new(),
        };
        let session_key = or(
            raw.session_key,
            &default_key(session_place, "X-Session", "x_session"),
        );
        let seq_key = or(raw.seq_key, &default_key(seq_place, "X-Seq", "x_seq"));
        // As Xray: data in the body has no key, a cookie is `x_data`, a header
        // (and `auto`, which may use one) `X-Data`.
        let data_key = or(
            raw.uplink_data_key,
            match data_place {
                Body => "",
                Cookie => "x_data",
                _ => "X-Data",
            },
        );
        let (path, query) = raw.path.split_once('?').unwrap_or((&raw.path, ""));
        let query = query.to_owned();
        let mut path = path.to_owned();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if (session_place == Path || seq_place == Path) && !path.ends_with('/') {
            path.push('/');
        }
        ensure!(
            path.parse::<http::uri::PathAndQuery>().is_ok(),
            "invalid XHTTP path"
        );
        let tokenish = match raw.x_padding_method.as_str() {
            "" | "repeat-x" => false,
            "tokenish" => true,
            _ => bail!("unsupported XHTTP padding method"),
        };
        let session_table = predefined_table(&raw.session_table);
        if !session_table.is_empty() {
            ensure!(
                raw.session_length.from > 0,
                "sessionIDLength.from must be greater than 0"
            );
            ensure!(
                session_table.is_ascii(),
                "sessionIDTable must contain only ASCII characters"
            );
            ensure!(
                raw.session_length.to <= 4096,
                "sessionIDLength.to must not exceed 4096"
            );
            // Xray's roomSize check: at least 2<<30 distinct ids.
            let mut room: u128 = 0;
            for length in raw.session_length.from..=raw.session_length.to {
                room = room.saturating_add((session_table.len() as u128).saturating_pow(length));
                if room >= 2 << 30 {
                    break;
                }
            }
            ensure!(
                room >= 2 << 30,
                "sessionIDTable or sessionIDLength is too small"
            );
        }
        ensure!(
            raw.server_max_header_bytes >= 0,
            "invalid negative value of serverMaxHeaderBytes"
        );
        let max_header = match raw.server_max_header_bytes.unsigned_abs() {
            0 => 8192,
            bytes => {
                ensure!(
                    bytes <= MAX_XHTTP_HEADER_BYTES,
                    "serverMaxHeaderBytes must be at most {MAX_XHTTP_HEADER_BYTES}"
                );
                bytes as usize
            }
        };
        Ok(Self {
            mode,
            xmux: raw.xmux.checked()?,
            query,
            headers: raw.headers.into_iter().collect(),
            uplink_method,
            grpc_header: !raw.no_grpc_header,
            post_size: raw.sc_max_each_post_bytes.or(1_000_000, 1_000_000),
            post_interval: raw.sc_min_posts_interval_ms.or(30, 30),
            session_table,
            session_length: raw.session_length,
            chunk: raw.uplink_chunk_size,
            host: raw.host,
            path,
            stream_one: auto || matches!(raw.mode.as_str(), "stream-one" | "stream-up"),
            stream_up: auto || raw.mode == "stream-up",
            packet_up: auto || raw.mode == "packet-up",
            padding,
            padding_obfs: raw.x_padding_obfs_mode,
            padding_key: or(raw.x_padding_key, "x_padding"),
            padding_header: or(raw.x_padding_header, "X-Padding"),
            padding_place: place(
                &raw.x_padding_placement,
                &[Cookie, Header, Query, QueryInHeader],
                QueryInHeader,
            )?,
            tokenish,
            session_place,
            session_key,
            seq_place,
            seq_key,
            data_place,
            data_key,
            no_sse_header: raw.no_sse_header,
            download: raw.download_settings,
            max_post: (raw.sc_max_each_post_bytes.or(1_000_000, 1_000_000).to as usize)
                .min(4 * 1024 * 1024),
            max_buffered: match raw.sc_max_buffered_posts {
                0 => 30,
                count => count.min(1024) as usize,
            },
            stream_up_secs: raw.sc_stream_up_server_secs.or(20, 80),
            max_header,
        })
    }

    /// The session ID and sequence number of a request, empty when absent.
    pub fn metadata<'a>(
        &self,
        uri: &'a http::Uri,
        headers: &'a HeaderMap,
    ) -> (Cow<'a, str>, Cow<'a, str>) {
        let mut segments = uri
            .path()
            .get(self.path.len()..)
            .unwrap_or_default()
            .split('/');
        let mut read = |place: Place, key: &str| match place {
            Place::Path => Cow::Borrowed(segments.next().unwrap_or_default()),
            Place::Query => query_value_cow(uri.query(), key),
            Place::Header => Cow::Borrowed(header_str(headers, key)),
            Place::Cookie => Cow::Borrowed(cookie_str(headers, key)),
            _ => Cow::Borrowed(""),
        };
        let session = read(self.session_place, &self.session_key);
        let seq = read(self.seq_place, &self.seq_key);
        (session, seq)
    }

    /// The padding a client sent, looked for where Xray looks.
    fn request_padding<'a>(&self, uri: &'a http::Uri, headers: &'a HeaderMap) -> Cow<'a, str> {
        if !self.padding_obfs {
            let referer = header_str(headers, "referer");
            if referer.is_empty() {
                return query_value_cow(uri.query(), "x_padding");
            }
            return query_value_cow(url_query(referer), "x_padding");
        }
        let cookie = cookie_str(headers, &self.padding_key);
        if !cookie.is_empty() {
            return Cow::Borrowed(cookie);
        }
        let header = header_str(headers, &self.padding_header);
        if !header.is_empty() {
            return if self.padding_place == Place::Header {
                Cow::Borrowed(header)
            } else {
                query_value_cow(url_query(header), &self.padding_key)
            };
        }
        query_value_cow(uri.query(), &self.padding_key)
    }

    /// Whether the request carries padding of an accepted length.
    pub fn padding_valid(&self, uri: &http::Uri, headers: &HeaderMap) -> bool {
        let padding = self.request_padding(uri, headers);
        if padding.is_empty() {
            return false;
        }
        let (from, to) = (self.padding.from as usize, self.padding.to as usize);
        if self.tokenish {
            // Judged by what it costs on the wire after HPACK's Huffman code.
            let length = huffman_length(padding.as_bytes());
            (from.saturating_sub(2)..=to + 2).contains(&length)
        } else {
            (from..=to).contains(&padding.len())
        }
    }

    /// The response padding header, ready to send. The length is drawn anew for
    /// every response, as in Xray; the plain `X…` value of the default settings is
    /// a slice of a static string, so it costs no allocation.
    pub fn response_padding_header(&self) -> Option<(HeaderName, HeaderValue)> {
        static XS: [u8; 4096] = [b'X'; 4096];
        if !self.padding_obfs && !self.tokenish {
            let length = self.padding.random();
            if let Some(xs) = XS.get(..length) {
                // All 'X': valid UTF-8 and a valid header value.
                let xs: &'static str = std::str::from_utf8(xs).unwrap_or_default();
                let mut value = HeaderValue::from_static(xs);
                value.set_sensitive(true);
                return Some((HeaderName::from_static("x-padding"), value));
            }
        }
        let (name, value) = self.response_padding()?;
        let (name, mut value) = (
            name.parse::<HeaderName>().ok()?,
            HeaderValue::from_str(&value).ok()?,
        );
        value.set_sensitive(true);
        Some((name, value))
    }

    /// A response header carrying padding, where the settings put it.
    pub fn response_padding(&self) -> Option<(String, String)> {
        let value = self.padding_value(self.padding.random());
        if !self.padding_obfs {
            return Some(("x-padding".into(), value));
        }
        match self.padding_place {
            Place::Header => Some((self.padding_header.clone(), value)),
            Place::QueryInHeader => Some((
                self.padding_header.clone(),
                format!("?{}={value}", self.padding_key),
            )),
            Place::Cookie => Some((
                "set-cookie".into(),
                format!("{}={value}; Path=/", self.padding_key),
            )),
            _ => None,
        }
    }

    /// Characters of uplink data per header or cookie.
    pub fn chunk_size(&self) -> usize {
        let range = match (self.chunk.to, self.data_place) {
            (0, Place::Cookie) => Range {
                from: 2048,
                to: 3072,
            },
            (0, _) => Range {
                from: 3000,
                to: 4000,
            },
            _ => Range {
                from: self.chunk.from.max(64),
                to: self.chunk.to.max(64),
            },
        };
        range.random()
    }

    pub fn padding_value(&self, length: usize) -> String {
        if !self.tokenish {
            return "X".repeat(length);
        }
        const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        // Huffman shrinks base62 by about a fifth.
        let mut random = vec![0; (length * 5).div_ceil(4).max(1)];
        let _ = aws_lc_rs::rand::fill(&mut random);
        let mut value: String = random
            .iter()
            .map(|&byte| char::from(BASE62[usize::from(byte) % BASE62.len()]))
            .collect();
        // Trim or extend until the encoded length is within the server's tolerance,
        // as Xray does.
        let mut filler = ['X', 'Z'].into_iter().cycle();
        for _ in 0..150 {
            let encoded = huffman_length(value.as_bytes());
            if encoded.abs_diff(length) <= 2 {
                break;
            }
            if encoded < length {
                value.extend(filler.next());
            } else if value.len() > 1 {
                value.pop();
            } else {
                break;
            }
        }
        value
    }

    /// Uplink data a packet request carries outside its body.
    pub fn header_payload(&self, headers: &HeaderMap) -> Result<Vec<u8>> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut data = Vec::new();
        let chunks = |read: &dyn Fn(usize) -> String| -> String {
            (0..)
                .map(read)
                .take_while(|chunk| !chunk.is_empty())
                .collect()
        };
        if matches!(self.data_place, Place::Auto | Place::Header) {
            let text = chunks(&|i| header_value(headers, &format!("{}-{i}", self.data_key)));
            data = engine.decode(text).context("invalid uplink header data")?;
        }
        if matches!(self.data_place, Place::Auto | Place::Cookie) {
            let text = chunks(&|i| cookie_value(headers, &format!("{}_{i}", self.data_key)));
            data.extend(engine.decode(text).context("invalid uplink cookie data")?);
        }
        Ok(data)
    }
}

/// Xray's named alphabets for session IDs.
fn predefined_table(name: &str) -> String {
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const DIGITS: &str = "0123456789";
    match name {
        "ALPHABET" => UPPER.into(),
        "Alphabet" => format!("{UPPER}{LOWER}"),
        "BASE36" => format!("{DIGITS}{UPPER}"),
        "Base62" => format!("{DIGITS}{UPPER}{LOWER}"),
        "HEX" => format!("{DIGITS}ABCDEF"),
        "alphabet" => LOWER.into(),
        "base36" => format!("{DIGITS}{LOWER}"),
        "hex" => format!("{DIGITS}abcdef"),
        "number" => DIGITS.into(),
        other => other.into(),
    }
}

/// Bytes of `text` in HPACK's static Huffman code (RFC 7541, appendix B).
fn huffman_length(text: &[u8]) -> usize {
    // Code lengths of the printable ASCII range, space to tilde.
    const BITS: [u8; 95] = [
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,
        15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8,
        7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6,
        7, 7, 7, 7, 7, 15, 11, 14, 13,
    ];
    let bits: usize = text
        .iter()
        .map(|&byte| usize::from(*BITS.get(usize::from(byte).wrapping_sub(32)).unwrap_or(&28)))
        .sum();
    bits.div_ceil(8)
}

/// The query of a URL or of a bare "?a=b".
fn url_query(url: &str) -> Option<&str> {
    url.split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or_default())
}

fn percent_decode(text: &str) -> Cow<'_, str> {
    if !text.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(text);
    }
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        rest = tail;
        match first {
            b'+' => bytes.push(b' '),
            b'%' => match tail
                .get(..2)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                Some(byte) => {
                    bytes.push(byte);
                    rest = &tail[2..];
                }
                None => bytes.push(b'%'),
            },
            other => bytes.push(other),
        }
    }
    Cow::Owned(String::from_utf8_lossy(&bytes).into_owned())
}

fn query_value_cow<'a>(query: Option<&'a str>, key: &str) -> Cow<'a, str> {
    query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| percent_decode(name) == key)
        .map(|(_, value)| percent_decode(value))
        .unwrap_or(Cow::Borrowed(""))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    header_str(headers, name).to_owned()
}

fn cookie_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .unwrap_or_default()
}

fn cookie_value(headers: &HeaderMap, name: &str) -> String {
    cookie_str(headers, name).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extra_replaces_all_but_host_path_and_mode() {
        let config = Config::parse(json!({"path": "/p", "host": "h", "mode": "stream-up",
            "scMaxBufferedPosts": 7,
            "extra": {"noSSEHeader": true, "xmux": {"maxConcurrency": 6}}}))
        .unwrap();
        assert_eq!((config.path.as_str(), config.host.as_str()), ("/p/", "h"));
        assert!(config.no_sse_header && config.stream_up && !config.packet_up);
        assert_eq!(config.max_buffered, 30);
    }

    #[test]
    fn uplink_data_key_defaults_follow_the_placement_as_in_xray() {
        let key = |settings| Config::parse(settings).unwrap().data_key;
        assert_eq!(key(json!({})), "X-Data");
        assert_eq!(key(json!({"uplinkDataPlacement": "body"})), "");
        let packet = |place| json!({"mode": "packet-up", "uplinkDataPlacement": place});
        assert_eq!(key(packet("header")), "X-Data");
        assert_eq!(key(packet("cookie")), "x_data");
        assert_eq!(
            key(json!({"uplinkDataPlacement": "body", "uplinkDataKey": "k"})),
            "k"
        );
    }

    #[test]
    fn negative_server_max_header_bytes_is_a_value_error() {
        let error = Config::parse(json!({"serverMaxHeaderBytes": -1})).unwrap_err();
        assert!(format!("{error:#}").contains("negative"), "{error:#}");
        assert_eq!(
            Config::parse(json!({"serverMaxHeaderBytes": 0}))
                .unwrap()
                .max_header,
            8192
        );
    }

    #[test]
    fn a_weak_session_id_table_is_rejected() {
        let weak = json!({"sessionIDTable": "ab", "sessionIDLength": 1});
        assert!(Config::parse(weak).is_err());
        let ok = json!({"sessionIDTable": "hex", "sessionIDLength": "8-12"});
        assert!(Config::parse(ok).is_ok());
        let huge = json!({"sessionIDTable": "hex", "sessionIDLength": "8-4000000000"});
        assert!(Config::parse(huge).is_err());
    }

    #[test]
    fn metadata_follows_the_placements() {
        let config = Config::parse(json!({"path": "/p", "mode": "packet-up",
            "sessionIDPlacement": "query", "sessionIDKey": "auth", "sessionKey": "old",
            "seqPlacement": "query", "seqKey": "chunk_id"}))
        .unwrap();
        assert_eq!(config.path, "/p");
        let uri = "/p?chunk_id=3&auth=ab".parse().unwrap();
        assert_eq!(
            config.metadata(&uri, &HeaderMap::new()),
            ("ab".into(), "3".into())
        );
        let config = Config::parse(json!({"path": "/p"})).unwrap();
        let uri = "/p/sid/12".parse().unwrap();
        assert_eq!(
            config.metadata(&uri, &HeaderMap::new()),
            ("sid".into(), "12".into())
        );
    }

    #[test]
    fn padding_and_header_sizes_are_capped() {
        assert!(Config::parse(json!({"xPaddingBytes": "1-65537"})).is_err());
        assert!(Config::parse(json!({"xPaddingBytes": "1-65536"})).is_ok());
        assert!(Config::parse(json!({"serverMaxHeaderBytes": 65537})).is_err());
        assert!(Config::parse(json!({"serverMaxHeaderBytes": 65536})).is_ok());
    }

    #[test]
    fn padding_is_checked_where_xray_puts_it() {
        let config = Config::parse(json!({"path": "/p"})).unwrap();
        let mut headers = HeaderMap::new();
        let referer = format!("https://a/p/?x_padding={}", "X".repeat(100));
        headers.insert("referer", referer.parse().unwrap());
        assert!(config.padding_valid(&"/p/".parse().unwrap(), &headers));
        let short = format!("/p/?x_padding={}", "X".repeat(99));
        assert!(!config.padding_valid(&short.parse().unwrap(), &HeaderMap::new()));
        // 5-bit characters: 160 of them cost 100 bytes.
        assert_eq!(huffman_length("0".repeat(160).as_bytes()), 100);
        assert_eq!(huffman_length(b"XXXX"), 4);
    }

    #[test]
    fn response_padding_keeps_a_random_length_and_its_placement() {
        let config = Config::parse(json!({"path": "/p"})).unwrap();
        let mut lengths = std::collections::HashSet::new();
        for _ in 0..200 {
            let (name, value) = config.response_padding_header().unwrap();
            assert_eq!(name, "x-padding");
            assert!(value.as_bytes().iter().all(|&byte| byte == b'X'));
            assert!((100..=1000).contains(&value.len()));
            assert!(value.is_sensitive());
            lengths.insert(value.len());
        }
        assert!(lengths.len() > 50, "padding length is not random");
        let obfs = Config::parse(
            json!({"xPaddingObfsMode": true, "xPaddingPlacement": "cookie",
            "xPaddingKey": "k"}),
        )
        .unwrap();
        let (name, value) = obfs.response_padding_header().unwrap();
        assert_eq!(name, "set-cookie");
        let value = value.to_str().unwrap();
        assert!(
            value.starts_with("k=X") && value.ends_with("; Path=/"),
            "{value}"
        );
    }

    // The Go server judges the Huffman length within two bytes of the range.
    #[test]
    fn tokenish_padding_hits_its_target() {
        let config = Config::parse(serde_json::json!({"xPaddingMethod": "tokenish"})).unwrap();
        for target in [1, 50, 150, 1000] {
            for _ in 0..500 {
                let length = huffman_length(config.padding_value(target).as_bytes());
                assert!(length.abs_diff(target) <= 2, "{target}: {length}");
            }
        }
    }

    #[test]
    fn unknown_settings_are_ignored_like_xray() {
        let config = Config::parse(json!({"path": "/p", "futureOption": 1})).unwrap();
        assert_eq!(config.path, "/p/");
    }
}
