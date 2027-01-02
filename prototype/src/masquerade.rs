//! What a Hysteria inbound shows whoever has not authenticated, as Xray's
//! `masquerade`: a plain 404, a fixed string, a directory, or another site.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use rustls::ClientConfig;
use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
    VerifiedIdentity,
};
use rustls::crypto::SignatureScheme;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::backend::Tunnel;
use crate::tls_stream::TlsStream;
use crate::xhttp_link::Outgoing;

const CHUNK: usize = 32 * 1024;
/// Ping-pong slab capacity (>= 2 * CHUNK) so steady-state file chunk reads
/// reuse backing memory without per-chunk heap allocation or zero-fill.
const FILE_SLAB_CAP: usize = 2 * CHUNK;
const UPSTREAM: Duration = Duration::from_secs(30);
/// Upstream connections a masquerade proxy keeps at once; Go's pooled
/// transport never opens a handshake per visitor stream.
const MAX_UPSTREAMS: usize = 64;

fn upstream_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_UPSTREAMS)))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    #[serde(rename = "type")]
    kind: String,
    dir: PathBuf,
    url: String,
    rewrite_host: bool,
    x_forwarded: bool,
    insecure: bool,
    content: String,
    headers: HashMap<String, String>,
    status_code: u16,
}

impl Settings {
    /// Applies Xray's flat Hysteria `masq*` keys over the `masquerade` object.
    ///
    /// Xray reads only the flat keys, so a field present there wins. `None`
    /// keeps what the object said.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_hysteria_masq(
        &mut self,
        kind: Option<&str>,
        dir: Option<&Path>,
        url: Option<&str>,
        rewrite_host: Option<bool>,
        x_forwarded: Option<bool>,
        insecure: Option<bool>,
        content: Option<&str>,
        headers: Option<&HashMap<String, String>>,
        status_code: Option<i32>,
    ) -> Result<()> {
        if let Some(kind) = kind {
            self.kind = kind.to_owned();
        }
        if let Some(dir) = dir {
            self.dir = dir.to_owned();
        }
        if let Some(url) = url {
            self.url = url.to_owned();
        }
        if let Some(value) = rewrite_host {
            self.rewrite_host = value;
        }
        if let Some(value) = x_forwarded {
            self.x_forwarded = value;
        }
        if let Some(value) = insecure {
            self.insecure = value;
        }
        if let Some(content) = content {
            self.content = content.to_owned();
        }
        if let Some(headers) = headers {
            self.headers = headers.clone();
        }
        if let Some(code) = status_code {
            self.status_code =
                u16::try_from(code).map_err(|_| anyhow::anyhow!("invalid masqStringStatusCode"))?;
        }
        Ok(())
    }
}

pub enum Masquerade {
    NotFound,
    Text {
        content: Bytes,
        headers: HashMap<String, String>,
        status: u16,
    },
    Files(PathBuf),
    Proxy(Proxy),
}

enum Upstream {
    Tcp {
        host: String,
        port: u16,
        tls: Option<Arc<ClientConfig>>,
    },
    Unix(PathBuf),
}

pub struct Proxy {
    upstream: Upstream,
    /// The Host of the target, and the path put before the request's.
    authority: String,
    base: String,
    rewrite_host: bool,
    x_forwarded: bool,
}

/// A response body, read as it is sent.
pub enum Body {
    Bytes(Bytes),
    File {
        file: tokio::fs::File,
        left: u64,
        buf: BytesMut,
    },
    /// The permit keeps the upstream slot until the visitor has the whole body.
    Upstream(
        hyper::body::Incoming,
        #[allow(dead_code)] tokio::sync::OwnedSemaphorePermit,
    ),
}

impl Body {
    pub async fn next(&mut self) -> Result<Option<Bytes>> {
        match self {
            Self::Bytes(data) => Ok((!data.is_empty()).then(|| std::mem::take(data))),
            Self::File { file, left, buf } => {
                if *left == 0 {
                    return Ok(None);
                }
                let want = CHUNK.min(*left as usize);
                buf.clear();
                if buf.capacity() < want {
                    let reserve = if *left as usize > CHUNK {
                        FILE_SLAB_CAP
                    } else {
                        want
                    };
                    buf.reserve(reserve);
                }
                let size = file.read_buf(&mut (&mut *buf).limit(want)).await?;
                ensure!(size != 0, "file shrank while being sent");
                *left -= size as u64;
                Ok(Some(buf.split_to(size).freeze()))
            }
            Self::Upstream(body, _) => {
                use http_body::Body as _;
                while let Some(frame) =
                    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *body).poll_frame(cx)).await
                {
                    if let Ok(data) = frame?.into_data() {
                        return Ok(Some(data));
                    }
                }
                Ok(None)
            }
        }
    }
}

fn plain(status: StatusCode, text: &'static str) -> Result<Response<Body>> {
    Ok(Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("content-length", text.len())
        .body(Body::Bytes(Bytes::from_static(text.as_bytes())))?)
}

fn not_found() -> Result<Response<Body>> {
    plain(StatusCode::NOT_FOUND, "404 page not found\n")
}

impl Masquerade {
    pub fn compile(settings: Settings) -> Result<Self> {
        Ok(match settings.kind.to_ascii_lowercase().as_str() {
            "" | "404" => Self::NotFound,
            "string" => Self::Text {
                content: settings.content.into(),
                headers: settings.headers,
                status: match settings.status_code {
                    0 => 200,
                    code => code,
                },
            },
            "file" => {
                ensure!(
                    !settings.dir.as_os_str().is_empty(),
                    "masquerade dir missing"
                );
                Self::Files(settings.dir)
            }
            "proxy" => Self::Proxy(Proxy::compile(&settings)?),
            other => bail!("unknown masquerade type {other}"),
        })
    }

    /// Answers `request`; `body` is what the visitor sends with it.
    pub async fn serve(
        &self,
        request: Request<()>,
        body: mpsc::Receiver<Bytes>,
        peer: IpAddr,
    ) -> Result<Response<Body>> {
        let mut response = match self {
            Self::NotFound => not_found()?,
            Self::Text {
                content,
                headers,
                status,
            } => {
                let mut response = Response::builder().status(*status);
                for (name, value) in headers {
                    response = response.header(name, value);
                }
                response.body(Body::Bytes(content.clone()))?
            }
            Self::Files(root) => files(root, &request).await?,
            Self::Proxy(proxy) => match proxy.forward(request, body, peer).await {
                Ok(response) => response,
                Err(error) => {
                    crate::log::warn("app/masquerade", &format!("proxy failed: {error:#}"));
                    // Go answers with the bare status.
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .header("content-length", 0)
                        .body(Body::Bytes(Bytes::new()))?
                }
            },
        };
        // Go's server dates every response.
        if !response.headers().contains_key(header::DATE) {
            let date = httpdate::fmt_http_date(SystemTime::now());
            response
                .headers_mut()
                .insert(header::DATE, HeaderValue::from_str(&date)?);
        }
        Ok(response)
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let hex = [bytes.next()?, bytes.next()?];
        out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
    }
    String::from_utf8(out).ok()
}

/// One plain path component: no separator, drive designator, root, or
/// platform-specific prefix can hide in it.
fn is_plain_component(part: &str) -> bool {
    if part.is_empty()
        || part == "."
        || part == ".."
        || part.contains(['/', '\\', ':', '\0'])
        || part.chars().any(char::is_control)
    {
        return false;
    }
    let mut components = Path::new(part).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(name)), None) if name == std::ffi::OsStr::new(part)
    )
}

/// The path under the root, with every ".." resolved inside it. A component
/// that can change the root on any supported platform rejects the whole path.
fn clean(path: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => {
                if !is_plain_component(part) {
                    return None;
                }
                parts.push(part.to_owned());
            }
        }
    }
    Some(parts)
}

fn redirect(to: String) -> Result<Response<Body>> {
    Ok(Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, to)
        .body(Body::Bytes(Bytes::new()))?)
}

fn content_type(path: &Path) -> &'static str {
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    match extension.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "text/xml; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "mp4" => "video/mp4",
        _ => "application/octet-stream",
    }
}

/// One range of `length` bytes, from "bytes=a-b", "a-" or "-n".
fn range(value: &str, length: u64) -> Option<(u64, u64)> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = if first.is_empty() {
        (
            length.checked_sub(last.parse::<u64>().ok()?.min(length))?,
            length,
        )
    } else {
        let end = if last.is_empty() {
            length
        } else {
            last.parse::<u64>().ok()?.saturating_add(1).min(length)
        };
        (first.parse().ok()?, end)
    };
    (start < end).then_some((start, end))
}

async fn listing(directory: &Path) -> Result<Response<Body>> {
    let mut entries = tokio::fs::read_dir(directory).await?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().await?.is_dir() {
            name.push('/');
        }
        names.push(name);
    }
    names.sort();
    let mut page = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for name in names {
        let escaped = name
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;");
        let url = name
            .replace('%', "%25")
            .replace('"', "%22")
            .replace('#', "%23")
            .replace('?', "%3F")
            .replace(' ', "%20");
        page.push_str(&format!("<a href=\"{url}\">{escaped}</a>\n"));
    }
    page.push_str("</pre>\n");
    Ok(Response::builder()
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", page.len())
        .body(Body::Bytes(page.into()))?)
}

/// Go's `http.FileServer`.
async fn files(root: &Path, request: &Request<()>) -> Result<Response<Body>> {
    let raw = request.uri().path();
    // A backslash is a path separator on Windows and a colon can introduce a
    // drive-relative path (`C:..`). Refusing them everywhere keeps one code
    // path on every platform.
    let Some(path) = percent_decode(raw).filter(|path| !path.contains(['\0', '\\', ':'])) else {
        return not_found();
    };
    if path.ends_with("/index.html") {
        return redirect("./".into());
    }
    let Some(parts) = clean(&path) else {
        return not_found();
    };
    let Ok(root) = tokio::fs::canonicalize(root).await else {
        return not_found();
    };
    let mut candidate = root.clone();
    candidate.extend(&parts);
    // Canonicalize before serving so a symlink below the root cannot lead
    // outside it, and require the final target to remain under the root.
    let Ok(mut file) = tokio::fs::canonicalize(&candidate).await else {
        return not_found();
    };
    if !file.starts_with(&root) {
        return not_found();
    }
    let Ok(mut about) = tokio::fs::metadata(&file).await else {
        return not_found();
    };
    let slash = path.ends_with('/');
    let name = raw
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    if about.is_dir() {
        if !slash {
            return redirect(format!("{name}/"));
        }
        let index = file.join("index.html");
        match tokio::fs::canonicalize(&index).await {
            Ok(found) if found.starts_with(&root) => match tokio::fs::metadata(&found).await {
                Ok(found_meta) if found_meta.is_file() => (file, about) = (found, found_meta),
                _ => return listing(&file).await,
            },
            _ => return listing(&file).await,
        }
    } else if slash {
        return redirect(format!("../{name}"));
    }
    if !about.is_file() || !file.starts_with(&root) {
        return not_found();
    }
    let modified = about.modified().ok();
    let mut response = Response::builder()
        .header("content-type", content_type(&file))
        .header("accept-ranges", "bytes");
    if let Some(modified) = modified {
        response = response.header("last-modified", httpdate::fmt_http_date(modified));
        let since = request
            .headers()
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|value| httpdate::parse_http_date(value.to_str().ok()?).ok());
        // The header has no fraction of a second.
        if since.is_some_and(|since| modified < since + Duration::from_secs(1)) {
            return Ok(response
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::Bytes(Bytes::new()))?);
        }
    }
    let length = about.len();
    let mut open = tokio::fs::File::open(&file).await?;
    let mut size = length;
    if let Some(value) = request.headers().get(header::RANGE) {
        let Some((start, end)) = value.to_str().ok().and_then(|v| range(v, length)) else {
            return plain(StatusCode::RANGE_NOT_SATISFIABLE, "invalid range\n");
        };
        open.seek(SeekFrom::Start(start)).await?;
        size = end - start;
        response = response.status(StatusCode::PARTIAL_CONTENT).header(
            "content-range",
            format!("bytes {start}-{}/{length}", end - 1),
        );
    }
    let response = response.header("content-length", size);
    if request.method() == Method::HEAD {
        return Ok(response.body(Body::Bytes(Bytes::new()))?);
    }
    Ok(response.body(Body::File {
        file: open,
        left: size,
        buf: BytesMut::new(),
    })?)
}

/// Accepts any certificate, for `insecure`.
#[derive(Debug)]
pub(crate) struct Unverified;

impl ServerVerifier for Unverified {
    fn verify_identity<'a>(
        &self,
        server: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        Ok(VerifiedIdentity::assertion(server.identity.clone()))
    }

    fn verify_tls12_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls_aws_lc_rs::DEFAULT_PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, state: &mut dyn std::hash::Hasher) {
        state.write_u8(0);
    }
}

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers named by `Connection` are hop-by-hop too (Go's ReverseProxy).
fn remove_connection_tokens(headers: &mut http::HeaderMap) {
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect();
    for name in named {
        headers.remove(name.as_str());
    }
}

impl Proxy {
    fn compile(settings: &Settings) -> Result<Self> {
        let url = settings.url.as_str();
        let unix = url
            .strip_prefix("unix:")
            .or(url.starts_with('/').then_some(url));
        let (upstream, authority, base) = if let Some(path) = unix {
            let path = path.trim_start_matches("//");
            (
                Upstream::Unix(path.into()),
                "localhost".to_owned(),
                String::new(),
            )
        } else {
            let uri: Uri = url.parse().context("invalid masquerade url")?;
            let secure = match uri.scheme_str() {
                Some("http") => false,
                Some("https") => true,
                _ => bail!("unknown masquerade url scheme"),
            };
            let authority = uri.authority().context("masquerade url without a host")?;
            let host = authority.host().trim_matches(['[', ']']).to_owned();
            let tls = if secure {
                let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
                let builder = ClientConfig::builder(provider);
                let mut config = if settings.insecure {
                    builder
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(Unverified))
                        .with_no_client_auth()?
                } else {
                    builder
                        .with_root_certificates(crate::dns::system_roots()?)
                        .with_no_client_auth()?
                };
                config.alpn_protocols = vec![b"http/1.1".as_slice().into()];
                Some(Arc::new(config))
            } else {
                None
            };
            let port = authority
                .port_u16()
                .unwrap_or(if secure { 443 } else { 80 });
            (
                Upstream::Tcp { host, port, tls },
                authority
                    .as_str()
                    .rsplit('@')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                uri.path().trim_end_matches('/').to_owned(),
            )
        };
        Ok(Self {
            upstream,
            authority,
            base,
            rewrite_host: settings.rewrite_host,
            x_forwarded: settings.x_forwarded,
        })
    }

    async fn connect(&self) -> Result<Box<dyn Tunnel>> {
        Ok(match &self.upstream {
            #[cfg(unix)]
            Upstream::Unix(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
            #[cfg(not(unix))]
            Upstream::Unix(path) => {
                anyhow::bail!(
                    "Unix masquerade upstream '{}' is not supported on this OS",
                    path.display()
                );
            }
            Upstream::Tcp { host, port, tls } => {
                let socket = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
                match tls {
                    Some(config) => {
                        let name = ServerName::try_from(host.clone())?;
                        Box::new(TlsStream::connect(socket, config.clone(), name).await?)
                    }
                    None => Box::new(socket),
                }
            }
        })
    }

    fn rewrite(&self, request: Request<()>, peer: IpAddr) -> Result<http::request::Parts> {
        let (mut parts, ()) = request.into_parts();
        let incoming = parts
            .uri
            .authority()
            .map(|authority| authority.as_str().to_owned())
            .or_else(|| {
                let host = parts.headers.get(header::HOST)?.to_str().ok()?;
                Some(host.to_owned())
            })
            .unwrap_or_default();
        let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
        parts.uri = Uri::try_from(format!("{}{path}", self.base))?;
        remove_connection_tokens(&mut parts.headers);
        for name in HOP_BY_HOP {
            parts.headers.remove(name);
        }
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            parts.headers.remove(name);
        }
        let host = if self.rewrite_host || incoming.is_empty() {
            &self.authority
        } else {
            &incoming
        };
        parts
            .headers
            .insert(header::HOST, HeaderValue::from_str(host)?);
        if self.x_forwarded {
            for (name, value) in [
                ("x-forwarded-for", peer.to_string()),
                ("x-forwarded-host", incoming),
                ("x-forwarded-proto", "https".to_owned()),
            ] {
                parts.headers.insert(
                    HeaderName::from_static(name),
                    HeaderValue::from_str(&value)?,
                );
            }
        }
        parts.version = http::Version::HTTP_11;
        Ok(parts)
    }

    async fn forward(
        &self,
        request: Request<()>,
        body: mpsc::Receiver<Bytes>,
        peer: IpAddr,
    ) -> Result<Response<Body>> {
        let sends_body = !matches!(*request.method(), Method::GET | Method::HEAD);
        let parts = self.rewrite(request, peer)?;
        let outgoing = if sends_body {
            Outgoing::Stream(body)
        } else {
            Outgoing::Full(None)
        };
        let permit = timeout(UPSTREAM, upstream_slots().clone().acquire_owned()).await??;
        let response = timeout(UPSTREAM, async {
            let io = hyper_util::rt::TokioIo::new(self.connect().await?);
            let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok::<_, anyhow::Error>(
                sender
                    .send_request(Request::from_parts(parts, outgoing))
                    .await?,
            )
        })
        .await??;
        let (mut parts, body) = response.into_parts();
        remove_connection_tokens(&mut parts.headers);
        for name in HOP_BY_HOP {
            parts.headers.remove(name);
        }
        parts.version = http::Version::HTTP_3;
        Ok(Response::from_parts(parts, Body::Upstream(body, permit)))
    }
}

/// Moves a visitor's request body into the queue the proxy reads.
pub async fn collect<S>(mut stream: h3::server::RequestStream<S, Bytes>, queue: mpsc::Sender<Bytes>)
where
    S: h3::quic::RecvStream,
{
    while let Ok(Some(mut data)) = stream.recv_data().await {
        if queue
            .send(data.copy_to_bytes(data.remaining()))
            .await
            .is_err()
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(masquerade: &Masquerade, path: &str) -> (u16, Vec<u8>) {
        let request = Request::get(format!("https://site.test{path}"))
            .body(())
            .unwrap();
        let (_, body) = mpsc::channel(1);
        let response = masquerade
            .serve(request, body, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(part) = body.next().await.unwrap() {
            data.extend_from_slice(&part);
        }
        (status, data)
    }

    #[tokio::test]
    async fn files_stay_inside_their_directory() {
        let root = std::env::temp_dir().join(format!("masq-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("site/sub")).unwrap();
        std::fs::write(root.join("secret"), "no").unwrap();
        std::fs::write(root.join("site/index.html"), "home").unwrap();
        std::fs::write(root.join("site/sub/a b.txt"), "text").unwrap();
        let masquerade = Masquerade::Files(root.join("site"));
        assert_eq!(get(&masquerade, "/").await, (200, b"home".to_vec()));
        assert_eq!(get(&masquerade, "/sub").await.0, 301);
        assert_eq!(
            get(&masquerade, "/sub/a%20b.txt").await,
            (200, b"text".to_vec())
        );
        for escape in [
            "/../secret",
            "/%2e%2e/secret",
            "/sub/..%2f..%2fsecret",
            "/%5c..%5csecret",
            "/C:../secret",
            "/C:/Windows/win.ini",
            "/%43:..%2fsecret",
            "/sub/%2e%2e/C:../secret",
        ] {
            assert_eq!(get(&masquerade, escape).await.0, 404, "{escape}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_paths_allow_only_plain_components() {
        assert_eq!(clean("/sub/a%20b.txt").unwrap(), ["sub", "a%20b.txt"]);
        assert_eq!(clean("/sub/../file.txt").unwrap(), ["file.txt"]);
        for invalid in [
            "/C:../secret",
            "/C:/Windows/win.ini",
            "/sub/a:b",
            "/sub\\secret",
            "/sub\0secret",
            "/sub/evil\nname",
        ] {
            assert!(clean(invalid).is_none(), "{invalid:?} was accepted");
        }
        assert_eq!(percent_decode("/%43:..%2fsecret").unwrap(), "/C:../secret");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_symlinks_cannot_escape_the_root() {
        let root = std::env::temp_dir().join(format!("masq-link-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("site")).unwrap();
        std::fs::write(root.join("secret"), "no").unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("site/leak")).unwrap();
        let masquerade = Masquerade::Files(root.join("site"));
        assert_eq!(get(&masquerade, "/leak").await.0, 404);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn connection_tokens_are_hop_by_hop_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::CONNECTION, "close, X-Secret".parse().unwrap());
        headers.insert("x-secret", "1".parse().unwrap());
        headers.insert("x-keep", "2".parse().unwrap());
        remove_connection_tokens(&mut headers);
        assert!(!headers.contains_key("x-secret"));
        assert!(headers.contains_key("x-keep"));
    }

    #[test]
    fn proxy_host_has_no_userinfo() {
        let proxy = Proxy::compile(&Settings {
            url: "http://user:pass@example.test:8080/base/".into(),
            ..Settings::default()
        })
        .unwrap();
        assert_eq!(proxy.authority, "example.test:8080");
        assert_eq!(proxy.base, "/base");
    }

    #[tokio::test]
    async fn listing_escapes_like_go() {
        let root = std::env::temp_dir().join(format!("masq-list-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a b'>.txt"), "x").unwrap();
        let (_, page) = get(&Masquerade::Files(root.clone()), "/").await;
        let page = String::from_utf8(page).unwrap();
        assert!(
            page.contains("<a href=\"a%20b'>.txt\">a b&#39;&gt;.txt</a>"),
            "{page}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn bad_gateway_has_no_extra_headers() {
        let proxy = Masquerade::Proxy(
            Proxy::compile(&Settings {
                url: "http://127.0.0.1:1/".into(),
                ..Settings::default()
            })
            .unwrap(),
        );
        let request = Request::get("https://site.test/").body(()).unwrap();
        let (_, body) = mpsc::channel(1);
        let response = proxy
            .serve(request, body, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(!response.headers().contains_key("content-type"));
        assert!(!response.headers().contains_key("x-content-type-options"));
    }

    #[test]
    fn ranges_are_read_as_go_reads_them() {
        assert_eq!(range("bytes=0-3", 10), Some((0, 4)));
        assert_eq!(range("bytes=4-", 10), Some((4, 10)));
        assert_eq!(range("bytes=-3", 10), Some((7, 10)));
        assert_eq!(range("bytes=20-", 10), None);
    }

    #[tokio::test]
    async fn file_body_streams_multi_chunk_and_ranges_via_slab() {
        let root = std::env::temp_dir().join(format!("masq-slab-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let payload: Vec<u8> = (0..(3 * CHUNK + 137)).map(|i| (i % 251) as u8).collect();
        std::fs::write(root.join("blob.bin"), &payload).unwrap();

        let masquerade = Masquerade::Files(root.clone());
        let (status, got) = get(&masquerade, "/blob.bin").await;
        assert_eq!(status, 200);
        assert_eq!(got, payload);

        let range_req = Request::get("https://site.test/blob.bin")
            .header(
                header::RANGE,
                format!("bytes={}-{}", CHUNK - 10, 2 * CHUNK + 19),
            )
            .body(())
            .unwrap();
        let (_, body) = mpsc::channel(1);
        let resp = masquerade
            .serve(range_req, body, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        let mut resp_body = resp.into_body();
        let mut slice = Vec::new();
        while let Some(part) = resp_body.next().await.unwrap() {
            slice.extend_from_slice(&part);
        }
        assert_eq!(slice, &payload[CHUNK - 10..=2 * CHUNK + 19]);

        std::fs::remove_dir_all(root).unwrap();
    }
}
