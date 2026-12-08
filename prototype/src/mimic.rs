//! REALITY's imitation of its target, following XTLS/REALITY `tls.go` and
//! `record_detect.go` (without commit 8cdf7bf, which rejects older clients).
//!
//! For every authenticated client the server asks the target to answer the same
//! ClientHello, then replies with the target's ServerHello and record sizes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rustls::server::RealityRecordShape;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OnceCell;

/// Upstream's buffer for one target flight.
const MAX_FLIGHT: usize = 17 * 1024;

/// What the target answered to one ClientHello.
#[derive(Debug)]
pub struct Flight {
    /// The ServerHello handshake message, without its record header.
    pub server_hello: Vec<u8>,
    pub shape: RealityRecordShape,
}

enum Parsed {
    Incomplete,
    /// The target did something REALITY cannot imitate.
    Unusable,
    Flight(Flight),
}

/// Reads the target's flight, keeping every byte in `raw` so that an unusable
/// answer can still be passed on to the client untouched.
pub async fn read_flight(
    target: &mut (impl AsyncRead + Unpin + ?Sized),
    raw: &mut Vec<u8>,
) -> std::io::Result<Option<Flight>> {
    let mut buffer = [0; 4096];
    while raw.len() <= MAX_FLIGHT {
        let size = target.read(&mut buffer).await?;
        if size == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&buffer[..size]);
        match parse_flight(raw) {
            Parsed::Incomplete => {}
            Parsed::Unusable => return Ok(None),
            Parsed::Flight(flight) => return Ok(Some(flight)),
        }
    }
    Ok(None)
}

/// The next complete record as (type, whole length), if its header is acceptable.
fn record(bytes: &[u8]) -> Result<Option<(u8, usize)>, ()> {
    if bytes.len() < 5 {
        return Ok(None);
    }
    let length = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if bytes[1..3] != [3, 3] || length > MAX_FLIGHT {
        return Err(());
    }
    Ok((bytes.len() >= length).then_some((bytes[0], length)))
}

fn parse_flight(raw: &[u8]) -> Parsed {
    let mut offset = 0;
    let mut server_hello = Vec::new();
    let mut encrypted = [0; 4];
    // ServerHello, ChangeCipherSpec, then four encrypted records or one large one.
    for index in 0..6 {
        let rest = &raw[offset..];
        let (kind, length) = match record(rest) {
            Ok(Some(found)) => found,
            Ok(None) => return Parsed::Incomplete,
            Err(()) => return Parsed::Unusable,
        };
        match index {
            0 if kind == 22 => match usable_server_hello(&rest[5..length]) {
                Some(message) => server_hello = message.to_vec(),
                None => return Parsed::Unusable,
            },
            1 if kind == 20 && length == 6 => {}
            2.. if kind == 23 => encrypted[index - 2] = length,
            _ => return Parsed::Unusable,
        }
        offset += length;
        if index == 2 && length > 512 {
            break;
        }
    }
    // A ticket the target has already sent behind its Finished.
    let ticket = match record(&raw[offset..]) {
        Ok(Some((23, length))) => length,
        _ => 0,
    };
    Parsed::Flight(Flight {
        server_hello,
        shape: RealityRecordShape { encrypted, ticket },
    })
}

/// The handshake message, if it is a TLS 1.3 ServerHello this server can copy.
fn usable_server_hello(payload: &[u8]) -> Option<&[u8]> {
    let length = usize::from(*payload.get(1)?) << 16
        | usize::from(*payload.get(2)?) << 8
        | usize::from(*payload.get(3)?);
    let message = payload.get(..4 + length)?;
    if message[0] != 2 || message.get(4..6)? != [3, 3] {
        return None;
    }
    let session = usize::from(*message.get(38)?);
    let mut rest = message.get(39 + session..)?;
    let suite = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
    if !(0x1301..=0x1303).contains(&suite) || *rest.get(2)? != 0 {
        return None;
    }
    rest = rest.get(5..)?;
    let (mut tls13, mut key_share) = (false, false);
    while !rest.is_empty() {
        let kind = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
        let size = usize::from(u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]));
        let body = rest.get(4..4 + size)?;
        match kind {
            0x002b => tls13 = body == [3, 4],
            0x0033 => {
                // X25519, or X25519MLKEM768 (1088-byte ciphertext and 32-byte key).
                key_share = matches!(
                    (body.get(..4)?, body.len()),
                    ([0x00, 0x1d, 0x00, 0x20], 36) | ([0x11, 0xec, 0x04, 0x60], 1124)
                );
            }
            _ => {}
        }
        rest = &rest[4 + size..];
    }
    (tls13 && key_share).then_some(message)
}

/// Which ALPN offer a probe or client falls under: none, other, or `h2`.
pub fn alpn_class(first_alpn: Option<&[u8]>) -> u8 {
    match first_alpn {
        None => 0,
        Some(b"h2") => 2,
        Some(_) => 1,
    }
}

/// Sizes of the records a target sends once the handshake is complete, learned
/// once per (server name, ALPN class), plus `MaxUselessRecords` (CCS probe).
#[derive(Default)]
pub struct PostHandshake {
    cells: std::sync::Mutex<HashMap<(String, u8), Arc<OnceCell<Vec<usize>>>>>,
    max_useless: std::sync::Mutex<HashMap<(String, u8), Arc<OnceCell<usize>>>>,
}

const MAX_POST_HANDSHAKE_ENTRIES: usize = 1024;

impl PostHandshake {
    /// Waits for the probe of this key, starting it if nobody has yet.
    pub async fn lengths<F>(&self, name: &str, class: u8, probe: F) -> Vec<usize>
    where
        F: Future<Output = Vec<usize>>,
    {
        let key = (name.to_ascii_lowercase(), class);
        let cell = {
            let mut cells = self.cells.lock().unwrap();
            if let Some(cell) = cells.get(&key) {
                cell.clone()
            } else {
                if cells.len() >= MAX_POST_HANDSHAKE_ENTRIES {
                    cells.clear();
                }
                cells.entry(key).or_default().clone()
            }
        };
        cell.get_or_init(|| probe).await.clone()
    }

    /// Cached `MaxUselessRecords` (CCS limit) probe result for `(name, class)`.
    pub async fn max_useless_records<F>(&self, name: &str, class: u8, probe: F) -> usize
    where
        F: Future<Output = usize>,
    {
        let key = (name.to_ascii_lowercase(), class);
        let cell = {
            let mut cells = self.max_useless.lock().unwrap();
            if let Some(cell) = cells.get(&key) {
                cell.clone()
            } else {
                if cells.len() >= MAX_POST_HANDSHAKE_ENTRIES {
                    cells.clear();
                }
                cells.entry(key).or_default().clone()
            }
        };
        *cell.get_or_init(|| probe).await
    }
}

/// TLS ChangeCipherSpec record sent by Xray's `CCSDetectConn` probe (`record_detect.go`).
pub const CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
/// Per-stage wait in Xray's `CCSDetectConn` (`record_detect.go`).
pub const CCS_PROBE_WAIT: Duration = Duration::from_secs(1);

/// Probes a target connection's `MaxUselessRecords` (CCS message tolerance),
/// matching XTLS/REALITY `record_detect.go`:
/// - Sends 2 CCS records; if the peer sends a TLS alert (`0x15`) or closes -> returns `1`.
/// - Sends 15 more CCS records (17 total); if alert/close -> returns `16`.
/// - Sends 16 more CCS records (33 total); if alert/close -> returns `32`.
/// - Otherwise returns `usize::MAX`.
pub async fn probe_max_useless_records(
    target: &mut (impl AsyncRead + AsyncWrite + Unpin + ?Sized),
    wait: Duration,
) -> usize {
    let stages: [(usize, usize); 3] = [(2, 1), (15, 16), (16, 32)];
    let mut buf = [0u8; 512];
    for (count, limit) in stages {
        let payload = CCS_RECORD.repeat(count);
        if target.write_all(&payload).await.is_err() || target.flush().await.is_err() {
            return limit;
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, target.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return limit,
                Ok(Ok(_)) if buf[0] == 0x15 => return limit,
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
    }
    usize::MAX
}

/// Upstream bounds a probe at ten seconds and reads for five after its Finished.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROBE_QUIET: Duration = Duration::from_secs(5);

/// Collects application-data record lengths until the target goes quiet.
pub async fn read_record_lengths(target: &mut (impl AsyncRead + Unpin + ?Sized)) -> Vec<usize> {
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    let deadline = tokio::time::Instant::now() + PROBE_QUIET;
    while data.len() < 4 * MAX_FLIGHT {
        match tokio::time::timeout_at(deadline, target.read(&mut buffer)).await {
            Ok(Ok(size)) if size != 0 => data.extend_from_slice(&buffer[..size]),
            _ => break,
        }
    }
    let mut lengths = Vec::new();
    let mut rest = data.as_slice();
    while let Ok(Some((23, length))) = record(rest) {
        lengths.push(length);
        rest = &rest[length..];
    }
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut record = vec![kind, 3, 3];
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    fn server_hello(suite: u16, group: u16, share: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(32);
        body.extend([9; 32]);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut extensions = vec![0, 0x2b, 0, 2, 3, 4, 0, 0x33];
        extensions.extend((share as u16 + 4).to_be_bytes());
        extensions.extend(group.to_be_bytes());
        extensions.extend((share as u16).to_be_bytes());
        extensions.resize(extensions.len() + share, 1);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![2, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message
    }

    fn flight(hello: &[u8], encrypted: &[usize]) -> Vec<u8> {
        let mut wire = wrap(22, hello);
        wire.extend(wrap(20, &[1]));
        for length in encrypted {
            wire.extend(wrap(23, &vec![0; length - 5]));
        }
        wire
    }

    async fn parse(wire: &[u8]) -> (Option<Flight>, Vec<u8>) {
        let mut raw = Vec::new();
        let mut input = wire;
        (read_flight(&mut input, &mut raw).await.unwrap(), raw)
    }

    #[tokio::test]
    async fn records_the_shape_of_separate_messages_and_a_trailing_ticket() {
        let hello = server_hello(0x1302, 0x11ec, 1120);
        let wire = flight(&hello, &[37, 822, 286, 74, 250]);
        let found = parse(&wire).await.0.unwrap();
        assert_eq!(found.server_hello, hello);
        assert_eq!(found.shape.encrypted, [37, 822, 286, 74]);
        assert_eq!(found.shape.ticket, 250);
    }

    #[tokio::test]
    async fn one_large_record_is_the_whole_flight() {
        let wire = flight(&server_hello(0x1301, 0x001d, 32), &[3000]);
        let shape = parse(&wire).await.0.unwrap().shape;
        assert_eq!(shape.encrypted, [3000, 0, 0, 0]);
        assert_eq!(shape.ticket, 0);
    }

    #[tokio::test]
    async fn unusable_targets_keep_their_bytes_for_the_client() {
        let good = server_hello(0x1301, 0x001d, 32);
        let mut tls12 = good.clone();
        let at = tls12.len() - 4 - 32 - 4 - 6;
        tls12[at + 4..at + 6].copy_from_slice(&[3, 3]);
        for wire in [
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            wrap(21, &[2, 40]),
            flight(&server_hello(0x1301, 0x0017, 65), &[3000]),
            flight(&server_hello(0xc02f, 0x001d, 32), &[3000]),
            flight(&tls12, &[3000]),
            flight(&good, &[37, 822]),
        ] {
            let (found, raw) = parse(&wire).await;
            assert!(found.is_none(), "{wire:?}");
            assert!(wire.starts_with(&raw) && !raw.is_empty());
        }
    }

    #[tokio::test]
    async fn counts_post_handshake_records() {
        let mut wire = wrap(23, &[0; 250]);
        wire.extend(wrap(23, &[0; 250]));
        wire.extend([23, 3, 3, 0]);
        assert_eq!(read_record_lengths(&mut wire.as_slice()).await, [255, 255]);
    }

    #[tokio::test]
    async fn a_probe_runs_once_per_key() {
        let cache = PostHandshake::default();
        assert_eq!(cache.lengths("a.test", 2, async { vec![1] }).await, [1]);
        assert_eq!(cache.lengths("A.test", 2, async { vec![2] }).await, [1]);
        assert_eq!(cache.lengths("a.test", 0, async { vec![3] }).await, [3]);
        assert_eq!(alpn_class(Some(b"h2")), 2);
        assert_eq!(alpn_class(Some(b"http/1.1")), 1);
    }

    #[tokio::test]
    async fn max_useless_records_ccs_probe_detects_all_thresholds_and_caches() {
        // Test each threshold: alert after >1, >16, >32 CCS records, and unlimited.
        for (reject_after, expected) in [
            (Some(1usize), 1usize),
            (Some(16), 16),
            (Some(32), 32),
            (None, usize::MAX),
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let server_task = tokio::spawn(async move {
                let mut seen_bytes = 0usize;
                let mut buf = [0u8; 256];
                while let Ok(n) = server.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    seen_bytes += n;
                    if let Some(limit) = reject_after {
                        if seen_bytes / CCS_RECORD.len() > limit {
                            // Send TLS Alert (0x15, 0x03, 0x03, 0x00, 0x02, fatal, unexpected_message)
                            let _ = server
                                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 2, 10])
                                .await;
                            let _ = server.flush().await;
                            break;
                        }
                    }
                }
            });
            let got = probe_max_useless_records(&mut client, Duration::from_millis(20)).await;
            assert_eq!(got, expected, "reject_after={reject_after:?}");
            drop(client);
            let _ = server_task.await;
        }

        // Verify PostHandshake caches max_useless_records per (name, class).
        let cache = PostHandshake::default();
        assert_eq!(
            cache.max_useless_records("b.test", 2, async { 16 }).await,
            16
        );
        assert_eq!(
            cache.max_useless_records("B.test", 2, async { 1 }).await,
            16
        );
        assert_eq!(
            cache.max_useless_records("b.test", 1, async { 32 }).await,
            32
        );
    }
}
