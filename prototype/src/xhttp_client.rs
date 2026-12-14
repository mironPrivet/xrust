//! XHTTP outbound: stream-one, stream-up and packet-up, as Xray's `splithttp`
//! dialer sends them.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::transport::Lease;
use crate::xhttp_config::{Config, Place};
use crate::xhttp_link::{Answer, H1_IN_FLIGHT, Link, Upload};

const BRIDGE: usize = 32 * 1024;
const CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

/// "auto" is stream-one under REALITY and packet-up otherwise, as in Xray.
pub fn mode(configured: &str, reality: bool) -> Mode {
    match configured {
        "stream-one" => Mode::StreamOne,
        "stream-up" => Mode::StreamUp,
        "packet-up" => Mode::PacketUp,
        _ if reality => Mode::StreamOne,
        _ => Mode::PacketUp,
    }
}

/// Where requests go.
pub struct Target<'a> {
    pub config: &'a Config,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub agent: &'a str,
}

fn append_path(path: &mut String, value: &str) {
    if !path.ends_with('/') {
        path.push('/');
    }
    path.push_str(value);
}

fn append_query(query: &mut String, key: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(key);
    query.push('=');
    query.push_str(value);
}

impl Target<'_> {
    /// A request with its padding, session and sequence placed as configured.
    fn request(
        &self,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: Vec<(String, String)>,
    ) -> Result<Request<()>> {
        let config = self.config;
        let mut path = config.path.clone();
        let mut query = config.query.clone();
        let mut headers = extra;
        let mut cookies = Vec::new();
        let base = format!("{}://{}{}", self.scheme, self.authority, config.path);

        let padding = config.padding_value(config.padding.random());
        if !config.padding_obfs {
            headers.push(("referer".into(), format!("{base}?x_padding={padding}")));
        } else {
            match config.padding_place {
                Place::Header => headers.push((config.padding_header.clone(), padding)),
                Place::Query => append_query(&mut query, &config.padding_key, &padding),
                Place::Cookie => cookies.push((config.padding_key.clone(), padding)),
                _ => headers.push((
                    config.padding_header.clone(),
                    format!("{base}?{}={padding}", config.padding_key),
                )),
            }
        }
        let seq = seq.map(|seq| seq.to_string());
        let metadata = [
            (
                config.session_place,
                &config.session_key,
                Some(session).filter(|id| !id.is_empty()),
            ),
            (config.seq_place, &config.seq_key, seq.as_deref()),
        ];
        for (place, key, value) in metadata {
            let Some(value) = value else { continue };
            match place {
                Place::Query => append_query(&mut query, key, value),
                Place::Header => headers.push((key.clone(), value.to_owned())),
                Place::Cookie => cookies.push((key.clone(), value.to_owned())),
                _ => append_path(&mut path, value),
            }
        }

        let mut url = format!("{}://{}{path}", self.scheme, self.authority);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query);
        }
        let mut request = Request::builder().method(method.clone()).uri(url);
        // Xray only fills in the default User-Agent when `headers` has none.
        if !config
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            request = request.header("user-agent", self.agent);
        }
        for (name, value) in config.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())) {
            request = request.header(name, value);
        }
        for (name, value) in headers {
            request = request.header(name, value);
        }
        for (name, value) in cookies {
            request = request.header("cookie", format!("{name}={value}"));
        }
        Ok(request.body(())?)
    }

    fn session_id(&self) -> String {
        let config = self.config;
        let table = config.session_table.as_bytes();
        let length = config.session_length.random();
        if table.is_empty() || length == 0 {
            return uuid::Uuid::new_v4().to_string();
        }
        pick_session_id(table, length)
    }

    fn grpc_header(&self) -> Vec<(String, String)> {
        if self.config.grpc_header {
            vec![("content-type".into(), "application/grpc".into())]
        } else {
            Vec::new()
        }
    }
}

/// Uniform draw from `table` (rejection sampling, no modulo bias).
fn pick_session_id(table: &[u8], length: usize) -> String {
    // A table over 256 bytes cannot be bias-free with one byte; take it modulo.
    let limit = if table.len() > 256 {
        256
    } else {
        256 - 256 % table.len()
    };
    let mut id = String::with_capacity(length);
    let mut random = [0u8; 64];
    while id.len() < length {
        let _ = aws_lc_rs::rand::fill(&mut random);
        for &byte in &random {
            if id.len() == length {
                break;
            }
            if usize::from(byte) < limit {
                id.push(char::from(table[usize::from(byte) % table.len()]));
            }
        }
    }
    id
}

/// Reads a response nobody uses, failing on a refusal.
async fn drain(answer: Answer) -> Result<()> {
    answer.await?.drain().await
}

/// Copies both ways between a streamed request, its response and the tunnel.
async fn relay(answer: Answer, mut upload: Upload, bridge: DuplexStream) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(bridge);
    let transmit = async {
        let mut frames = BytesMut::with_capacity(CHUNK);
        loop {
            if frames.capacity() < CHUNK {
                frames.reserve(CHUNK);
            }
            let size = input.read_buf(&mut frames).await?;
            if size == 0 {
                return upload.finish().await;
            }
            upload.send(frames.split().freeze()).await?;
        }
    };
    let receive = async {
        let mut body = answer.await?;
        while let Some(data) = body.next().await? {
            output.write_all(&data).await?;
            body.consumed(data.len())?;
        }
        output.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(transmit, receive);
    tokio::select! {
        result = &mut receive => result,
        result = &mut transmit => match result {
            Ok(()) => receive.await,
            Err(error) => Err(error),
        },
    }
}

/// Where `downloadSettings` sends the download.
pub struct Down<'a> {
    pub link: Link,
    pub lease: Option<Lease>,
    pub target: Target<'a>,
}

/// A tunnel over `link`, which `lease` counts it on. The download takes the
/// same way unless `separate` names another.
pub async fn tunnel(
    link: Link,
    lease: Option<Lease>,
    target: &Target<'_>,
    mode: Mode,
    separate: Option<Down<'_>>,
) -> Result<DuplexStream> {
    ensure!(
        separate.is_none() || mode != Mode::StreamOne,
        "stream-one has no separate download"
    );
    let (down_link, down_lease, down_target) = match separate {
        Some(down) => (down.link, down.lease, Some(down.target)),
        None => (link.clone(), None, None),
    };
    let down_target = down_target.as_ref().unwrap_or(target);
    let method: Method = target.config.uplink_method.parse()?;
    let (local, remote) = tokio::io::duplex(BRIDGE);
    match mode {
        Mode::StreamOne => {
            let request = target.request(&method, "", None, target.grpc_header())?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            let (answer, upload) = link.open(request, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _lease = lease;
                report(relay(answer, upload, remote).await);
            });
        }
        Mode::StreamUp => {
            let session = target.session_id();
            let down = down_target.request(&Method::GET, &session, None, Vec::new())?;
            let (download, _) = down_link.open(down, false).await?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            let up = target.request(&method, &session, None, target.grpc_header())?;
            let (refusal, upload) = link.open(up, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _leases = (lease, down_lease);
                // The upload's answer only matters if it is a refusal.
                let refused = async {
                    drain(refusal).await?;
                    std::future::pending::<Result<()>>().await
                };
                report(tokio::select! {
                    result = relay(download, upload, remote) => result,
                    result = refused => result,
                });
            });
        }
        Mode::PacketUp => {
            let session = target.session_id();
            let down = down_target.request(&Method::GET, &session, None, Vec::new())?;
            let (download, _) = down_link.open(down, false).await?;
            let packets = Packets {
                config: Arc::new(target.config.clone()),
                scheme: target.scheme.to_owned(),
                authority: target.authority.to_owned(),
                agent: target.agent.to_owned(),
                session,
                method,
                link,
            };
            tokio::spawn(async move {
                let _down_lease = down_lease;
                report(packets.relay(download, remote, lease).await);
            });
        }
    }
    Ok(local)
}

fn report(result: Result<()>) {
    if let Err(error) = result {
        crate::log::emit(
            crate::log::session_level(&error),
            "transport/internet/splithttp",
            &format!("outbound stream closed: {error:#}"),
        );
    }
}

/// Fills `data` with up to `size` bytes for one upload, taking what arrives until
/// `due`, as Xray's pipe does while it waits. False once the input has ended.
async fn gather(
    input: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut BytesMut,
    size: usize,
    due: Instant,
) -> std::io::Result<bool> {
    let timer = tokio::time::sleep_until(due);
    tokio::pin!(timer);
    while data.len() < size {
        data.reserve((size - data.len()).min(CHUNK));
        let held = !data.is_empty();
        let left = size - data.len();
        let mut room = (&mut *data).limit(left);
        let read = tokio::select! {
            biased;
            read = input.read_buf(&mut room) => read?,
            () = &mut timer, if held => break,
        };
        if read == 0 {
            break;
        }
    }
    // Early because full: the request still waits its turn.
    if !timer.is_elapsed() {
        timer.await;
    }
    Ok(!data.is_empty())
}

/// The state of a packet-up tunnel.
struct Packets {
    config: Arc<Config>,
    scheme: String,
    authority: String,
    agent: String,
    session: String,
    method: Method,
    link: Link,
}

/// Requests whose answers may be outstanding at once.
const IN_FLIGHT: usize = 24;
/// Bytes of uploads one tunnel may have outstanding.
const IN_FLIGHT_BYTES: usize = 8 << 20;

impl Packets {
    async fn relay(
        mut self,
        download: Answer,
        bridge: DuplexStream,
        lease: Option<Lease>,
    ) -> Result<()> {
        let (mut input, mut output) = tokio::io::split(bridge);
        let receive = async {
            let mut body = download.await?;
            while let Some(data) = body.next().await? {
                output.write_all(&data).await?;
                body.consumed(data.len())?;
            }
            output.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let transmit = async {
            let config = self.config.clone();
            // Where uploads go, once the tunnel's own connection is spent. The
            // download stays where it started, and so does that lease.
            let mut moved: Option<Lease> = None;
            // One size for the whole tunnel, drawn from the range, as in Xray.
            let size = config.post_size.random().clamp(1, 1 << 20);
            let mut data = BytesMut::new();
            let mut answers = JoinSet::new();
            let mut sent: Option<Instant> = None;
            for seq in 0.. {
                // Xray waits only when scMinPostsIntervalMs.from > 0.
                let interval = if config.post_interval.from == 0 {
                    Duration::ZERO
                } else {
                    Duration::from_millis(config.post_interval.random() as u64)
                };
                let due = sent.map_or_else(Instant::now, |sent| sent + interval);
                if !gather(&mut input, &mut data, size, due).await? {
                    break;
                }
                sent = Some(Instant::now());
                if let Some(current) = moved.as_ref().or(lease.as_ref())
                    && current.spent()
                    && matches!(self.link, Link::H2(..))
                {
                    match current.renew().await {
                        Some(Ok((link, next))) => {
                            self.link = link;
                            moved = Some(next);
                        }
                        // The old connection may still take it.
                        Some(Err(error)) => crate::log::debug(
                            "transport/internet/splithttp",
                            &format!("upload stays on the old connection: {error:#}"),
                        ),
                        None => {}
                    }
                }
                self.post(seq, data.split().freeze(), &mut answers).await?;
                if let Some(current) = moved.as_ref().or(lease.as_ref()) {
                    current.requested();
                }
                let limit = match self.link {
                    Link::H1 { .. } => H1_IN_FLIGHT,
                    // A slow uplink would otherwise hold every outstanding post in memory.
                    _ => IN_FLIGHT.min((IN_FLIGHT_BYTES / size).max(2)),
                };
                while answers.len() >= limit {
                    if let Some(answer) = answers.join_next().await {
                        answer??;
                    }
                }
                while let Some(answer) = answers.try_join_next() {
                    answer??;
                }
            }
            while let Some(answer) = answers.join_next().await {
                answer??;
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::pin!(receive, transmit);
        tokio::select! {
            result = &mut receive => result,
            result = &mut transmit => match result {
                Ok(()) => receive.await,
                Err(error) => Err(error),
            },
        }
    }

    async fn post(&self, seq: u64, data: Bytes, answers: &mut JoinSet<Result<()>>) -> Result<()> {
        use base64::Engine;
        let config = &self.config;
        let target = Target {
            config,
            scheme: &self.scheme,
            authority: &self.authority,
            agent: &self.agent,
        };
        let mut headers = Vec::new();
        let in_body = matches!(config.data_place, Place::Auto | Place::Body);
        if !in_body {
            let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data);
            let mut rest = text.as_str();
            for index in 0.. {
                if rest.is_empty() {
                    break;
                }
                let (chunk, tail) = rest.split_at(config.chunk_size().min(rest.len()));
                rest = tail;
                match config.data_place {
                    Place::Header => {
                        headers.push((format!("{}-{index}", config.data_key), chunk.to_owned()))
                    }
                    Place::Cookie => headers.push((
                        "cookie".into(),
                        format!("{}_{index}={chunk}", config.data_key),
                    )),
                    _ => bail!("unsupported uplink data placement"),
                }
            }
        }
        let request = target.request(&self.method, &self.session, Some(seq), headers)?;
        let body = if in_body { data } else { Bytes::new() };
        let answer = self.link.post(request, body).await?;
        answers.spawn(drain(answer));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A narrow bridge must not narrow the requests.
    #[tokio::test(start_paused = true)]
    async fn an_upload_gathers_what_arrives_until_it_is_due() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            writer.write_all(&[7; 10_000]).await.unwrap();
            writer
        });
        let mut data = BytesMut::new();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(gather(&mut reader, &mut data, 8000, due).await.unwrap());
        assert_eq!((data.len(), Instant::now() >= due), (8000, true));
        data.clear();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(gather(&mut reader, &mut data, 8000, due).await.unwrap());
        assert_eq!(data.len(), 2000);
    }

    #[test]
    fn session_ids_use_only_the_table() {
        let id = pick_session_id(b"abc", 500);
        assert_eq!(id.len(), 500);
        assert!(id.bytes().all(|b| b"abc".contains(&b)));
        assert_eq!(pick_session_id(b"x", 0), "");
    }

    #[test]
    fn auto_mode_depends_on_reality() {
        assert_eq!(mode("auto", true), Mode::StreamOne);
        assert_eq!(mode("", false), Mode::PacketUp);
        assert_eq!(mode("stream-up", true), Mode::StreamUp);
    }

    // What the client builds, the server reads back.
    #[test]
    fn requests_carry_what_the_server_looks_for() {
        for settings in [
            serde_json::json!({"path": "/p?v=1"}),
            serde_json::json!({"path": "/p", "mode": "packet-up", "xPaddingObfsMode": true,
                "xPaddingPlacement": "query", "xPaddingMethod": "tokenish",
                "sessionIDPlacement": "cookie", "seqPlacement": "header"}),
        ] {
            let config = Config::parse(settings).unwrap();
            let target = Target {
                config: &config,
                scheme: "https",
                authority: "a.test",
                agent: "t",
            };
            let request = target
                .request(&Method::POST, "abc", Some(7), Vec::new())
                .unwrap();
            let (parts, ()) = request.into_parts();
            assert!(
                config.padding_valid(&parts.uri, &parts.headers),
                "{}",
                parts.uri
            );
            assert_eq!(
                config.metadata(&parts.uri, &parts.headers),
                ("abc".into(), "7".into())
            );
        }
    }
}
