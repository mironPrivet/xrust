//! Shadowsocks 2022 (SIP022) with AES-GCM, as Xray's `shadowsocks_2022` speaks
//! it: BLAKE3 subkeys, identity headers for many users, TCP and UDP.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::{aead, rand};
use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::Target;
use crate::shadowsocks::{append_sealed, open};

pub const ACCOUNT_TYPE: &str = "xray.proxy.shadowsocks_2022.Account";
pub const TAG: usize = 16;
const BLOCK: usize = 16;
const MAX_CHUNK: usize = 0xffff;
const MAX_PADDING: usize = 900;
/// type, timestamp, length.
pub const FIXED_REQUEST: usize = 1 + 8 + 2;
const CLIENT: u8 = 0;
const SERVER: u8 = 1;
const CLOCK_SKEW: u64 = 30;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Method {
    Aes128,
    Aes256,
}

impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256),
            _ => None,
        }
    }

    pub fn key_length(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    /// A pre-shared key written in base64 (or, as Xray allows, as itself).
    pub fn key(self, text: &str) -> Result<Vec<u8>> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap_or_else(|_| text.as_bytes().to_vec());
        ensure!(
            key.len() == self.key_length(),
            "Shadowsocks 2022 key of the wrong length"
        );
        Ok(key)
    }

    fn derive(self, context: &str, key: &[u8], salt: &[u8]) -> Vec<u8> {
        let mut material = key.to_vec();
        material.extend_from_slice(salt);
        blake3::derive_key(context, &material)[..self.key_length()].to_vec()
    }

    /// The AEAD of a stream or UDP session keyed from `key` and `salt`.
    pub fn session(self, key: &[u8], salt: &[u8]) -> aead::LessSafeKey {
        let subkey = self.derive("shadowsocks 2022 session subkey", key, salt);
        let algorithm = match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
        };
        aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm, &subkey).expect("subkey of the algorithm's length"),
        )
    }

    fn cipher_key(self, key: &[u8]) -> Result<UnboundCipherKey> {
        let algorithm = match self {
            Self::Aes128 => &AES_128,
            Self::Aes256 => &AES_256,
        };
        UnboundCipherKey::new(algorithm, key).map_err(|_| anyhow::anyhow!("invalid AES key"))
    }

    fn encrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        EncryptingKey::ecb(self.cipher_key(key)?)
            .and_then(|key| key.encrypt(block))
            .map_err(|_| anyhow::anyhow!("AES encryption failed"))?;
        Ok(())
    }

    fn decrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        DecryptingKey::ecb(self.cipher_key(key)?)
            .and_then(|key| key.decrypt(block, DecryptionContext::None).map(drop))
            .map_err(|_| anyhow::anyhow!("AES decryption failed"))
    }

    /// The user a request's identity header names, for a server keyed `server`.
    pub fn identify(self, server: &[u8], salt: &[u8], header: [u8; BLOCK]) -> Result<[u8; BLOCK]> {
        let subkey = self.derive("shadowsocks 2022 identity subkey", server, salt);
        let mut hash = header;
        self.decrypt_block(&subkey, &mut hash)?;
        Ok(hash)
    }
}

/// How an identity header refers to a user's key.
pub fn key_hash(key: &[u8]) -> [u8; BLOCK] {
    let mut hash = [0; BLOCK];
    hash.copy_from_slice(&blake3::hash(key).as_bytes()[..BLOCK]);
    hash
}

fn random(bytes: &mut [u8]) -> Result<()> {
    rand::fill(bytes).map_err(|_| anyhow::anyhow!("random generator failed"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn fresh(timestamp: &[u8]) -> Result<()> {
    let sent = u64::from_be_bytes(timestamp.try_into()?);
    ensure!(
        now().abs_diff(sent) <= CLOCK_SKEW,
        "Shadowsocks 2022 timestamp out of range"
    );
    Ok(())
}

fn padding_length(limit: usize) -> usize {
    let mut bytes = [0; 2];
    let _ = rand::fill(&mut bytes);
    usize::from(u16::from_le_bytes(bytes)) % limit + 1
}

/// What follows a request's fixed header: where to, and the first payload.
pub async fn request_body(
    reader: &mut (impl AsyncRead + Unpin),
    key: &aead::LessSafeKey,
    fixed: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    ensure!(
        open(key, 0, fixed)? == FIXED_REQUEST && fixed[0] == CLIENT,
        "not a Shadowsocks 2022 request"
    );
    fresh(&fixed[1..9])?;
    let length = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    ensure!(length != 0, "empty Shadowsocks 2022 request");
    let mut body = vec![0; length + TAG];
    reader.read_exact(&mut body).await?;
    let size = open(key, 1, &mut body)?;
    let mut rest = &body[..size];
    let target = read_socks_target(&mut rest).await?;
    ensure!(rest.len() >= 2, "short Shadowsocks 2022 request");
    let padding = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    ensure!(rest.len() >= 2 + padding, "short Shadowsocks 2022 padding");
    let payload = &rest[2 + padding..];
    ensure!(
        padding != 0 || !payload.is_empty(),
        "Shadowsocks 2022 request with neither padding nor payload"
    );
    Ok((target, payload.to_vec()))
}

/// Length-prefixed chunks from `sequence` on, until the stream ends cleanly.
pub async fn decrypt_chunks(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    key: aead::LessSafeKey,
    mut sequence: u64,
) -> Result<()> {
    let mut data = Vec::new();
    loop {
        let mut length = [0; 2 + TAG];
        if reader.read(&mut length[..1]).await? == 0 {
            break;
        }
        reader.read_exact(&mut length[1..]).await?;
        open(&key, sequence, &mut length)?;
        let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
        data.resize(size + TAG, 0);
        reader.read_exact(&mut data).await?;
        let size = open(&key, sequence + 1, &mut data)?;
        writer.write_all(&data[..size]).await?;
        sequence += 2;
    }
    writer.shutdown().await?;
    Ok(())
}

async fn encrypt_chunks(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    key: aead::LessSafeKey,
    mut sequence: u64,
    mut wire: Vec<u8>,
) -> Result<()> {
    let mut payload = vec![0; MAX_CHUNK];
    loop {
        if !wire.is_empty() {
            writer.write_all(&wire).await?;
            wire.clear();
        }
        let size = reader.read(&mut payload).await?;
        if size == 0 {
            break;
        }
        append_sealed(&key, sequence, &(size as u16).to_be_bytes(), &mut wire)?;
        append_sealed(&key, sequence + 1, &payload[..size], &mut wire)?;
        sequence += 2;
    }
    writer.shutdown().await?;
    Ok(())
}

/// Appends a Shadowsocks 2022 response header and first payload chunk, returning
/// the session key starting at nonce 2.
pub fn encode_response_header(
    method: Method,
    user: &[u8],
    request_salt: &[u8],
    first: &[u8],
    wire: &mut Vec<u8>,
) -> Result<aead::LessSafeKey> {
    let mut salt = vec![0; method.key_length()];
    random(&mut salt)?;
    let key = method.session(user, &salt);
    let mut fixed = vec![SERVER];
    fixed.extend_from_slice(&now().to_be_bytes());
    fixed.extend_from_slice(request_salt);
    fixed.extend_from_slice(&u16::try_from(first.len())?.to_be_bytes());
    wire.extend_from_slice(&salt);
    append_sealed(&key, 0, &fixed, wire)?;
    append_sealed(&key, 1, first, wire)?;
    Ok(key)
}

/// A client's keys: the servers' identity keys, if any, then its own.
#[derive(Clone)]
pub struct Keys {
    pub method: Method,
    chain: Vec<Vec<u8>>,
}

impl Keys {
    /// "serverKey:userKey" for a user of a many-user server, or one key.
    pub fn parse(method: Method, password: &str) -> Result<Self> {
        let chain = password
            .split(':')
            .map(|key| method.key(key))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { method, chain })
    }

    fn user(&self) -> &[u8] {
        self.chain.last().expect("split yields at least one part")
    }

    /// The salt, identity headers and header chunks that open a connection,
    /// carrying `payload`; the stream continues at nonce 2 under the key.
    pub fn request(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, aead::LessSafeKey)> {
        let method = self.method;
        let mut salt = vec![0; method.key_length()];
        random(&mut salt)?;
        let mut wire = salt.clone();
        for pair in self.chain.windows(2) {
            let subkey = method.derive("shadowsocks 2022 identity subkey", &pair[0], &salt);
            let mut header = key_hash(&pair[1]);
            method.encrypt_block(&subkey, &mut header)?;
            wire.extend_from_slice(&header);
        }
        let mut body = Vec::new();
        put_socks_target(&mut body, target)?;
        let padding = if payload.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        body.extend_from_slice(&(padding as u16).to_be_bytes());
        body.resize(body.len() + padding, 0);
        body.extend_from_slice(payload);
        let key = method.session(self.user(), &salt);
        let mut fixed = vec![CLIENT];
        fixed.extend_from_slice(&now().to_be_bytes());
        fixed.extend_from_slice(&u16::try_from(body.len())?.to_be_bytes());
        append_sealed(&key, 0, &fixed, &mut wire)?;
        append_sealed(&key, 1, &body, &mut wire)?;
        Ok((salt, wire, key))
    }

    /// Runs a connection's two directions after `request` has been prepared.
    pub async fn relay(
        &self,
        mut server: impl AsyncRead + Unpin,
        send: impl AsyncWrite + Unpin,
        from_app: impl AsyncRead + Unpin,
        mut to_app: impl AsyncWrite + Unpin,
        request: (Vec<u8>, Vec<u8>, aead::LessSafeKey),
    ) -> Result<()> {
        let (salt, wire, key) = request;
        let uplink = encrypt_chunks(from_app, send, key, 2, wire);
        let downlink = async {
            let length = self.method.key_length();
            let mut header = vec![0; length + 1 + 8 + length + 2 + TAG];
            server.read_exact(&mut header).await?;
            let key = self.method.session(self.user(), &header[..length]);
            let fixed = &mut header[length..];
            let size = open(&key, 0, fixed)?;
            ensure!(
                size == 1 + 8 + length + 2 && fixed[0] == SERVER,
                "not a Shadowsocks 2022 response"
            );
            fresh(&fixed[1..9])?;
            ensure!(
                fixed[9..9 + length] == salt[..],
                "Shadowsocks 2022 response to another request"
            );
            let first = usize::from(u16::from_be_bytes([fixed[9 + length], fixed[10 + length]]));
            let mut data = vec![0; first + TAG];
            server.read_exact(&mut data).await?;
            let size = open(&key, 1, &mut data)?;
            to_app.write_all(&data[..size]).await?;
            decrypt_chunks(&mut server, &mut to_app, key, 2).await
        };
        tokio::try_join!(uplink, downlink)?;
        Ok(())
    }

    /// A client UDP packet of session `session`, number `packet`.
    pub fn seal_datagram(
        &self,
        session: u64,
        packet: u64,
        target: &Target,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let method = self.method;
        let header = udp_header(session, packet);
        let mut sealed = header;
        method.encrypt_block(&self.chain[0], &mut sealed)?;
        let mut wire = sealed.to_vec();
        for pair in self.chain.windows(2) {
            let mut identity = key_hash(&pair[1]);
            for (byte, mask) in identity.iter_mut().zip(header) {
                *byte ^= mask;
            }
            method.encrypt_block(&pair[0], &mut identity)?;
            wire.extend_from_slice(&identity);
        }
        let mut body = vec![CLIENT];
        body.extend_from_slice(&now().to_be_bytes());
        // As Xray, DNS queries are padded so their size says less.
        let padding = if target.port == 53 && data.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        body.extend_from_slice(&(padding as u16).to_be_bytes());
        body.resize(body.len() + padding, 0);
        put_socks_target(&mut body, target)?;
        body.extend_from_slice(data);
        let key = method.session(self.user(), &header[..8]);
        seal_packet(&key, &header, &mut body)?;
        wire.extend_from_slice(&body);
        Ok(wire)
    }

    /// The payload of a server's UDP packet answering session `session`.
    pub async fn open_datagram(&self, session: u64, packet: &mut [u8]) -> Result<Vec<u8>> {
        ensure!(packet.len() > BLOCK + TAG, "short Shadowsocks 2022 packet");
        let (header, body) = packet.split_at_mut(BLOCK);
        let mut header: [u8; BLOCK] = (&*header).try_into()?;
        self.method.decrypt_block(self.user(), &mut header)?;
        let key = self.method.session(self.user(), &header[..8]);
        let body = open_packet(&key, &header, body)?;
        ensure!(
            body.len() >= 19 && body[0] == SERVER,
            "not a Shadowsocks 2022 response packet"
        );
        fresh(&body[1..9])?;
        ensure!(
            body[9..17] == session.to_be_bytes(),
            "Shadowsocks 2022 packet for another session"
        );
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let mut rest = body.get(19 + padding..).context("short padding")?;
        read_socks_target(&mut rest).await?;
        Ok(rest.to_vec())
    }
}

fn udp_header(session: u64, packet: u64) -> [u8; BLOCK] {
    let mut header = [0; BLOCK];
    header[..8].copy_from_slice(&session.to_be_bytes());
    header[8..].copy_from_slice(&packet.to_be_bytes());
    header
}

/// UDP bodies take their nonce from the header, which travels encrypted.
fn packet_nonce(header: &[u8; BLOCK]) -> aead::Nonce {
    let mut nonce = [0; aead::NONCE_LEN];
    nonce.copy_from_slice(&header[4..]);
    aead::Nonce::assume_unique_for_key(nonce)
}

fn seal_packet(key: &aead::LessSafeKey, header: &[u8; BLOCK], body: &mut Vec<u8>) -> Result<()> {
    key.seal_in_place_append_tag(packet_nonce(header), aead::Aad::empty(), body)
        .map_err(|_| anyhow::anyhow!("Shadowsocks 2022 encryption failed"))
}

fn open_packet<'a>(
    key: &aead::LessSafeKey,
    header: &[u8; BLOCK],
    body: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    key.open_in_place(packet_nonce(header), aead::Aad::empty(), body)
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks 2022 packet"))
}

/// A server's first look at a client packet: its decrypted header and, on a
/// many-user server, the user it names.
pub fn packet_identity(
    method: Method,
    server: &[u8],
    packet: &[u8],
    many: bool,
) -> Result<([u8; BLOCK], Option<[u8; BLOCK]>)> {
    let least = if many { 2 * BLOCK } else { BLOCK };
    ensure!(packet.len() > least + TAG, "short Shadowsocks 2022 packet");
    let mut header: [u8; BLOCK] = packet[..BLOCK].try_into()?;
    method.decrypt_block(server, &mut header)?;
    if !many {
        return Ok((header, None));
    }
    let mut identity: [u8; BLOCK] = packet[BLOCK..2 * BLOCK].try_into()?;
    method.decrypt_block(server, &mut identity)?;
    for (byte, mask) in identity.iter_mut().zip(header) {
        *byte ^= mask;
    }
    Ok((header, Some(identity)))
}

/// The target and payload of a client packet, once its user is known.
pub async fn packet_payload(
    method: Method,
    user: &[u8],
    header: &[u8; BLOCK],
    body: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let key = method.session(user, &header[..8]);
    let body = open_packet(&key, header, body)?;
    ensure!(
        body.len() >= 11 && body[0] == CLIENT,
        "not a Shadowsocks 2022 request packet"
    );
    fresh(&body[1..9])?;
    let padding = usize::from(u16::from_be_bytes([body[9], body[10]]));
    let mut rest = body.get(11 + padding..).context("short padding")?;
    let target = read_socks_target(&mut rest).await?;
    Ok((target, rest.to_vec()))
}

/// A server's side of one UDP session.
pub struct Replies {
    method: Method,
    user: Vec<u8>,
    key: aead::LessSafeKey,
    client_session: u64,
    session: u64,
    packet: u64,
}

impl Replies {
    pub fn new(method: Method, user: &[u8], client_session: u64) -> Result<Self> {
        let mut session = [0; 8];
        random(&mut session)?;
        Ok(Self {
            method,
            user: user.to_vec(),
            key: method.session(user, &session),
            client_session,
            session: u64::from_be_bytes(session),
            packet: 0,
        })
    }

    pub fn seal(&mut self, from: &Target, data: &[u8]) -> Result<Vec<u8>> {
        let header = udp_header(self.session, self.packet);
        self.packet = self.packet.checked_add(1).context("packet numbers spent")?;
        let mut wire = header;
        self.method.encrypt_block(&self.user, &mut wire)?;
        let mut body = vec![SERVER];
        body.extend_from_slice(&now().to_be_bytes());
        body.extend_from_slice(&self.client_session.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        put_socks_target(&mut body, from)?;
        body.extend_from_slice(data);
        seal_packet(&self.key, &header, &mut body)?;
        let mut wire = wire.to_vec();
        wire.extend_from_slice(&body);
        Ok(wire)
    }
}

/// Packet numbers already seen, over the last `WINDOW` of them.
#[derive(Default)]
pub struct Window {
    /// One past the highest number taken.
    next: u64,
    seen: [u64; Window::WORDS],
}

impl Window {
    const WORDS: usize = 32;
    const SIZE: u64 = (Self::WORDS as u64 - 1) * 64;

    pub fn fresh(&self, packet: u64) -> bool {
        if packet >= self.next {
            return true;
        }
        if self.next - packet > Self::SIZE {
            return false;
        }
        self.seen[(packet / 64) as usize % Self::WORDS] & (1 << (packet % 64)) == 0
    }

    /// Marks a number whose packet has authenticated.
    pub fn take(&mut self, packet: u64) -> Result<()> {
        if !self.fresh(packet) {
            bail!("repeated Shadowsocks 2022 packet");
        }
        if packet >= self.next {
            // Words entered by this advance hold numbers from a past lap.
            let last = self.next.saturating_sub(1) / 64;
            let steps = (packet / 64 - last).min(Self::WORDS as u64);
            for step in 1..=steps {
                self.seen[((last + step) as usize) % Self::WORDS] = 0;
            }
            self.next = packet.saturating_add(1);
        }
        self.seen[(packet / 64) as usize % Self::WORDS] |= 1 << (packet % 64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER_KEY: &str = "c2VydmVyIGtleSBvZiB0aGlydHktdHdvIGJ5dGVzISE=";
    const USER_KEY: &str = "dXNlcidzIG93biBrZXk6IHRoaXJ0eS10d28gYnl0ZXM=";

    #[tokio::test]
    async fn a_request_names_its_user_and_carries_the_target() {
        let method = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        let keys = Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).unwrap();
        let target = Target::socket("1.2.3.4:443".parse().unwrap());
        let (salt, wire, _) = keys.request(&target, b"hello").unwrap();
        let server = method.key(SERVER_KEY).unwrap();
        let user = method.key(USER_KEY).unwrap();
        let mut rest = &wire[32..];
        let mut identity = [0; 16];
        rest.read_exact(&mut identity).await.unwrap();
        assert_eq!(
            method.identify(&server, &salt, identity).unwrap(),
            key_hash(&user)
        );
        let mut fixed = [0; FIXED_REQUEST + TAG];
        rest.read_exact(&mut fixed).await.unwrap();
        let key = method.session(&user, &salt);
        let (to, payload) = request_body(&mut rest, &key, &mut fixed).await.unwrap();
        assert_eq!((to, payload), (target, b"hello".to_vec()));
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn datagrams_go_both_ways() {
        for (name, length) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let server = vec![1; length];
            let user = vec![2; length];
            let b64 = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
            let keys = Keys::parse(method, &format!("{}:{}", b64(&server), b64(&user))).unwrap();
            let target = Target::socket("9.9.9.9:53".parse().unwrap());
            let mut packet = keys.seal_datagram(7, 0, &target, b"query").unwrap();
            let (header, identity) = packet_identity(method, &server, &packet, true).unwrap();
            assert_eq!(identity, Some(key_hash(&user)));
            let got = packet_payload(method, &user, &header, &mut packet[32..])
                .await
                .unwrap();
            assert_eq!(got, (target.clone(), b"query".to_vec()));
            let mut reply = Replies::new(method, &user, 7).unwrap();
            let mut answer = reply.seal(&target, b"answer").unwrap();
            assert!(keys.open_datagram(8, &mut answer.clone()).await.is_err());
            assert_eq!(keys.open_datagram(7, &mut answer).await.unwrap(), b"answer");
        }
    }

    #[test]
    fn the_window_refuses_repeats_and_the_distant_past() {
        let mut window = Window::default();
        for packet in [0, 2, 1, 5000, 4999] {
            window.take(packet).unwrap();
            assert!(window.take(packet).is_err(), "{packet}");
        }
        assert!(!window.fresh(2));
        assert!(window.fresh(5000 - Window::SIZE + 1));
        window.take(1 << 40).unwrap();
        assert!(window.fresh((1 << 40) - 1));
    }

    #[test]
    fn xray_ss2022_kdf_and_key_parsing() {
        let m16 = Method::parse("2022-blake3-aes-128-gcm").unwrap();
        let m32 = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        assert!(m16.key("").is_err());
        let short_b64 = base64::engine::general_purpose::STANDARD.encode(b"short");
        assert!(m16.key(&short_b64).is_err());
        let exact = b"0123456789abcdef";
        let exact_b64 = base64::engine::general_purpose::STANDARD.encode(exact);
        let parsed = m16.key(&exact_b64).unwrap();
        assert_eq!(parsed.as_slice(), exact);
        let long_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"0123456789abcdef_longer_key_for_testing");
        assert!(m16.key(&long_b64).is_err());
        assert_eq!(m32.key_length(), 32);

        let salt = b"random_salt_1234";
        let sk1 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let sk2 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let idk = m16.derive("shadowsocks 2022 identity subkey", &parsed, salt);
        assert_eq!(sk1, sk2);
        assert_ne!(sk1, idk);
        assert_eq!(key_hash(&parsed), key_hash(&parsed));
    }

    #[test]
    fn xray_ss2022_sliding_window() {
        let mut w = Window::default();
        assert!(w.fresh(1));
        w.take(1).unwrap();
        assert!(!w.fresh(1));
        assert!(w.fresh(100));
        w.take(100).unwrap();
        assert!(!w.fresh(100));
        assert!(w.fresh(50));
        w.take(50).unwrap();
        assert!(!w.fresh(50));
        w.take(10_000).unwrap();
        assert!(!w.fresh(1));
    }

    #[tokio::test]
    async fn xray_ss2022_udp_replay_and_multi_destination() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x37u8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Keys::parse(method, &psk_b64).unwrap();
            let sid = 0x1122_3344_5566_7788;
            let dest1 = Target::socket("127.0.0.1:53".parse().unwrap());
            let dest2 = Target::socket("127.0.0.2:53".parse().unwrap());

            let pkt1 = keys
                .seal_datagram(sid, 0, &dest1, b"query-google-dns")
                .unwrap();
            let pkt2 = keys
                .seal_datagram(sid, 1, &dest2, b"query-cloudflare-dns")
                .unwrap();

            let mut win = Window::default();
            for (pkt, want_target, want_payload) in [
                (&pkt1, &dest1, b"query-google-dns".as_slice()),
                (&pkt2, &dest2, b"query-cloudflare-dns".as_slice()),
            ] {
                let (hdr, id) = packet_identity(method, &psk, pkt, false).unwrap();
                assert!(id.is_none());
                assert_eq!(u64::from_be_bytes(hdr[..8].try_into().unwrap()), sid);
                let seq = u64::from_be_bytes(hdr[8..].try_into().unwrap());
                win.take(seq).unwrap();
                assert!(win.take(seq).is_err(), "replay must fail");
                let mut body = pkt[BLOCK..].to_vec();
                let (got_target, got_payload) =
                    packet_payload(method, &psk, &hdr, &mut body).await.unwrap();
                assert_eq!(&got_target, want_target);
                assert_eq!(got_payload, want_payload);
            }

            let mut replies = Replies::new(method, &psk, sid).unwrap();
            let mut r1 = replies.seal(&dest1, b"reply-google-dns").unwrap();
            let mut r2 = replies.seal(&dest2, b"reply-cloudflare-dns").unwrap();
            assert_eq!(
                keys.open_datagram(sid, &mut r1).await.unwrap(),
                b"reply-google-dns"
            );
            assert_eq!(
                keys.open_datagram(sid, &mut r2).await.unwrap(),
                b"reply-cloudflare-dns"
            );
        }
    }
}
