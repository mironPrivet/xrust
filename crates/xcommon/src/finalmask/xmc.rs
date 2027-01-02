//! Xray 26.11.9 `xmc` (Minecraft 26.1.2 / protocol 775 masquerade) finalmask.
//! Moved here from xrust `prototype/src/finalmask/xmc.rs`. This is a
//! simplified version of Go's `xmc` (no padding presets, deadlines or real
//! key exchange); it is not wire-compatible with Go Xray.
//!
//! Matches Go Xray-core `transport/internet/finalmask/xmc`:
//! - JSON config: `hostname`, `password`, `profiles` (`username`, `uuid`, `texturesValue`, `texturesSignature`).
//! - Exact Minecraft VarInt + length-prefixed packet framing (`[VarInt len][VarInt packetID][data]`).
//! - Exact AES-128-CFB8 stream cipher (`cfb8.go`) over the core's AES-128 block cipher.
//! - TCP stream mode: Minecraft Handshake (0x00, protocol 775, nextState=2) + Login Start (0x00)
//!   + Login Success (0x02), followed by AES-128-CFB8 encrypted VarInt-framed data packets.
//! - UDP packet mode: per-datagram `[16-byte random IV][AES-128-CFB8(key=SHA256(password)[:16], VarInt_frame(0x00, payload))]`.

use std::ops::Range as StdRange;
use std::sync::Arc;

use serde::Deserialize;

use super::{parse_uuid, BlockCipher, CryptoRef, Error, Result};

const MC_PROTOCOL_VERSION: i32 = 775;
const MAX_PACKET_DATA_LEN: usize = 32 * 1024;
const MAX_PACKET_BODY_LEN: usize = MAX_PACKET_DATA_LEN + 5;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmcProfileSettings {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub textures_value: String,
    #[serde(default)]
    pub textures_signature: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmcSettings {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub profiles: Vec<XmcProfileSettings>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmcProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

#[derive(Clone)]
pub struct XmcConfig {
    pub hostname: String,
    pub password: String,
    pub profiles: Vec<XmcProfile>,
    pub udp_key: [u8; 16],
    udp_cipher: Arc<dyn BlockCipher>,
    crypto: CryptoRef,
}

impl std::fmt::Debug for XmcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmcConfig")
            .field("hostname", &self.hostname)
            .field("profiles", &self.profiles)
            .field("crypto", &self.crypto)
            .finish()
    }
}

fn valid_mc_username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl XmcConfig {
    /// `require_profiles` is set for TCP, which logs in with a profile.
    pub fn from_value(
        c: CryptoRef,
        value: &serde_json::Value,
        require_profiles: bool,
    ) -> Result<Self> {
        Self::from_settings(c, super::required_settings("xmc", value)?, require_profiles)
    }

    pub fn from_settings(
        c: CryptoRef,
        settings: XmcSettings,
        require_profiles: bool,
    ) -> Result<Self> {
        ensure!(!settings.password.is_empty(), "xmc: empty password");
        if require_profiles {
            ensure!(!settings.profiles.is_empty(), "xmc: profiles are required");
        }
        let mut profiles = Vec::with_capacity(settings.profiles.len());
        for (idx, p) in settings.profiles.into_iter().enumerate() {
            ensure!(
                valid_mc_username(&p.username),
                "xmc: invalid minecraft profile {idx} username: {:?}",
                p.username
            );
            let parsed_uuid = parse_uuid(p.uuid.trim())
                .ok_or_else(|| Error::new(format!("xmc: invalid minecraft profile {idx} UUID")))?;
            ensure!(
                !p.textures_value.is_empty() && !p.textures_signature.is_empty(),
                "xmc: incomplete minecraft profile {idx} textures"
            );
            profiles.push(XmcProfile {
                username: p.username,
                uuid: parsed_uuid,
                textures_value: p.textures_value,
                textures_signature: p.textures_signature,
            });
        }
        let h = c.sha256(&[settings.password.as_bytes()]);
        let mut udp_key = [0u8; 16];
        udp_key.copy_from_slice(&h[..16]);
        let udp_cipher: Arc<dyn BlockCipher> = Arc::from(c.aes128(&udp_key));

        Ok(Self {
            hostname: settings.hostname,
            password: settings.password,
            profiles,
            udp_key,
            udp_cipher,
            crypto: c,
        })
    }

    fn derive_session_key(&self, profile_uuid: &[u8; 16]) -> [u8; 16] {
        let d = self
            .crypto
            .sha256(&[b"xmc-cfb8-session:", self.password.as_bytes(), profile_uuid]);
        let mut key = [0u8; 16];
        key.copy_from_slice(&d[..16]);
        key
    }

    /// Encodes one UDP datagram using AES-128-CFB8 + Minecraft VarInt packet framing.
    pub fn encode_udp(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(16 + payload.len() + 10);
        self.encode_udp_into(payload, &mut out)?;
        Ok(out)
    }

    /// Encodes one UDP datagram into `out`, clearing it first and reusing its allocation.
    pub fn encode_udp_into(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mut iv = [0u8; 16];
        self.crypto.fill(&mut iv);
        out.clear();
        out.reserve(16 + payload.len() + 10);
        out.extend_from_slice(&iv);
        write_mc_packet(out, 0x00, payload);
        self.udp_cipher.cfb8_apply(&mut iv, &mut out[16..], true);
        Ok(())
    }

    /// Maximum prefix headroom needed to encode one UDP datagram in place
    /// (16B IV + up to 5B VarInt frame length + 1B packet ID `0x00`).
    pub(crate) const MAX_UDP_HEADROOM: usize = 16 + 5 + 1;

    /// Builds the `[16B IV][VarInt(1 + payload_len)][0x00]` prefix into `header`
    /// and returns `(iv, header_len)`.
    #[inline]
    pub(crate) fn build_udp_header(
        &self,
        payload_len: usize,
        header: &mut [u8; 22],
    ) -> ([u8; 16], usize) {
        let mut iv = [0u8; 16];
        self.crypto.fill(&mut iv);
        header[..16].copy_from_slice(&iv);
        let mut hlen = 16usize;
        let body_len = 1 + payload_len;
        let mut v = body_len as u32;
        loop {
            let mut cur = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                cur |= 0x80;
            }
            header[hlen] = cur;
            hlen += 1;
            if v == 0 {
                break;
            }
        }
        header[hlen] = 0x00;
        hlen += 1;
        (iv, hlen)
    }

    /// Encrypts `[VarInt][0x00][payload]` in place after the 16-byte IV.
    #[inline]
    pub(crate) fn encrypt_udp_body(&self, iv: &mut [u8; 16], body_after_iv: &mut [u8]) {
        self.udp_cipher.cfb8_apply(iv, body_after_iv, true);
    }

    /// Decodes one UDP datagram in place inside a raw slice without moving
    /// bytes, returning the decoded payload subrange within `wire`.
    pub(crate) fn decode_udp_slice_in_place(&self, wire: &mut [u8]) -> Result<StdRange<usize>> {
        ensure!(wire.len() > 16, "xmc udp packet too short");
        let mut iv: [u8; 16] = wire[..16].try_into().unwrap();
        self.udp_cipher.cfb8_apply(&mut iv, &mut wire[16..], false);
        let (packet_id, data_range, consumed) = try_read_mc_packet_ref(&wire[16..])?
            .ok_or_else(|| Error::from_static("xmc udp packet truncated"))?;
        ensure!(consumed == wire.len() - 16, "xmc udp trailing bytes");
        ensure!(packet_id == 0x00, "xmc udp unexpected packet id");
        Ok((16 + data_range.start)..(16 + data_range.end))
    }

    /// Decodes one UDP datagram encoded by `encode_udp`.
    pub fn decode_udp(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let mut buf = wire.to_vec();
        self.decode_udp_in_place(&mut buf)?;
        Ok(buf)
    }

    /// Decodes one UDP datagram in place in `buf`.
    pub(crate) fn decode_udp_in_place(&self, buf: &mut Vec<u8>) -> Result<()> {
        let range = self.decode_udp_slice_in_place(buf)?;
        let len = range.len();
        buf.copy_within(range, 0);
        buf.truncate(len);
        Ok(())
    }
}

/// AES-128-CFB8 stream cipher matching `xmc/cfb8.go`.
pub struct Aes128Cfb8 {
    aes: Box<dyn BlockCipher>,
    iv: [u8; 16],
    decrypt: bool,
}

impl std::fmt::Debug for Aes128Cfb8 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes128Cfb8")
            .field("decrypt", &self.decrypt)
            .finish()
    }
}

impl Aes128Cfb8 {
    pub fn new_encrypt(c: CryptoRef, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::new(c, key, iv, false)
    }

    pub fn new_decrypt(c: CryptoRef, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::new(c, key, iv, true)
    }

    fn new(c: CryptoRef, key: &[u8; 16], iv: &[u8; 16], decrypt: bool) -> Self {
        Self {
            aes: c.aes128(key),
            iv: *iv,
            decrypt,
        }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        self.aes.cfb8_apply(&mut self.iv, data, !self.decrypt);
    }
}

pub fn write_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = value as u32;
    loop {
        let mut cur = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            cur |= 0x80;
        }
        out.push(cur);
        if v == 0 {
            break;
        }
    }
}

/// Returns `Ok(Some((value, bytes_consumed)))`, `Ok(None)` if incomplete, or `Err` if invalid.
pub fn try_read_varint(buf: &[u8]) -> Result<Option<(i32, usize)>> {
    let mut value = 0i32;
    for (idx, &b) in buf.iter().take(5).enumerate() {
        if idx == 4 && (b & 0xf0) != 0 {
            bail!("read varint: too large");
        }
        value |= i32::from(b & 0x7f) << (7 * idx);
        if (b & 0x80) == 0 {
            return Ok(Some((value, idx + 1)));
        }
    }
    if buf.len() >= 5 {
        bail!("read varint: too large");
    }
    Ok(None)
}

fn write_mc_string(out: &mut Vec<u8>, s: &str) {
    write_varint(out, s.len() as i32);
    out.extend_from_slice(s.as_bytes());
}

fn read_mc_string(buf: &[u8]) -> Result<(String, usize)> {
    let (len, n) = try_read_varint(buf)?.ok_or_else(|| Error::new("truncated mc string"))?;
    ensure!(
        len >= 0 && buf.len() >= n + len as usize,
        "invalid mc string length"
    );
    let s = std::str::from_utf8(&buf[n..n + len as usize])
        .map_err(|_| Error::new("invalid utf-8 in mc string"))?
        .to_string();
    Ok((s, n + len as usize))
}

#[derive(Debug)]
pub struct McPacket {
    pub packet_id: i32,
    pub data: Vec<u8>,
}

pub fn write_mc_packet(out: &mut Vec<u8>, packet_id: i32, payload: &[u8]) {
    let mut id_bytes = [0u8; 5];
    let mut id_len = 0usize;
    let mut v = packet_id as u32;
    loop {
        let mut cur = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            cur |= 0x80;
        }
        id_bytes[id_len] = cur;
        id_len += 1;
        if v == 0 {
            break;
        }
    }
    let body_len = id_len + payload.len();
    write_varint(out, body_len as i32);
    out.extend_from_slice(&id_bytes[..id_len]);
    out.extend_from_slice(payload);
}

/// Parses a Minecraft framed packet without allocating, returning
/// `(packet_id, payload_range_in_buf, total_bytes_consumed)`.
fn try_read_mc_packet_ref(buf: &[u8]) -> Result<Option<(i32, StdRange<usize>, usize)>> {
    let Some((frame_len, prefix_len)) = try_read_varint(buf)? else {
        return Ok(None);
    };
    ensure!(
        frame_len >= 1 && (frame_len as usize) <= MAX_PACKET_BODY_LEN,
        "read mc packet: bad length {frame_len}"
    );
    let total = prefix_len + frame_len as usize;
    if buf.len() < total {
        return Ok(None);
    }
    let body = &buf[prefix_len..total];
    let (packet_id, id_len) =
        try_read_varint(body)?.ok_or_else(|| Error::new("read mc packet id: truncated"))?;
    let data_start = prefix_len + id_len;
    ensure!(
        total - data_start <= MAX_PACKET_DATA_LEN,
        "read mc packet: data too long"
    );
    Ok(Some((packet_id, data_start..total, total)))
}

pub fn try_read_mc_packet(buf: &[u8]) -> Result<Option<(McPacket, usize)>> {
    let Some((packet_id, data_range, total)) = try_read_mc_packet_ref(buf)? else {
        return Ok(None);
    };
    Ok(Some((
        McPacket {
            packet_id,
            data: buf[data_range].to_vec(),
        },
        total,
    )))
}

/// Per-connection bidirectional TCP XMC state.
/// Performs the Minecraft 26.1.2 Handshake + Login Start / Login Success preamble
/// and encrypts all subsequent stream traffic with AES-128-CFB8 + VarInt packet framing.
#[derive(Debug)]
pub struct XmcTcpState {
    config: XmcConfig,
    is_server: bool,
    preamble_sent: bool,
    handshake_read_done: bool,
    enc_cipher: Option<Aes128Cfb8>,
    dec_cipher: Option<Aes128Cfb8>,
    /// Random per-connection IV of our sending direction, sent in the handshake
    /// (Login Start for the client, Login Success for the server).
    local_iv: [u8; 16],
    selected_profile: XmcProfile,
    read_raw_buf: Vec<u8>,
    dec_frame_buf: Vec<u8>,
    dec_frame_pos: usize,
}

impl XmcTcpState {
    pub fn new(config: XmcConfig, is_server: bool) -> Result<Self> {
        let selected_profile = config
            .profiles
            .first()
            .cloned()
            .ok_or_else(|| Error::new("xmc: missing profile"))?;
        let key = config.derive_session_key(&selected_profile.uuid);
        // Each direction gets its own random IV, so identical plaintext never
        // produces identical wire bytes across connections.
        let mut local_iv = [0u8; 16];
        config.crypto.fill(&mut local_iv);
        let enc_cipher = Some(Aes128Cfb8::new_encrypt(config.crypto, &key, &local_iv));
        // Replaced once the peer's IV has been read.
        let dec_cipher = None;
        Ok(Self {
            local_iv,
            config,
            is_server,
            preamble_sent: false,
            handshake_read_done: false,
            enc_cipher,
            dec_cipher,
            selected_profile,
            read_raw_buf: Vec::new(),
            dec_frame_buf: Vec::new(),
            dec_frame_pos: 0,
        })
    }

    fn append_outgoing_preamble(&mut self, out: &mut Vec<u8>) {
        if self.preamble_sent {
            return;
        }
        self.preamble_sent = true;
        if !self.is_server {
            // 1. Minecraft Handshake (0x00): protocol=775, hostname, port=25565, nextState=2
            let mut hs = Vec::new();
            write_varint(&mut hs, MC_PROTOCOL_VERSION);
            let host = if self.config.hostname.is_empty() {
                "localhost"
            } else {
                &self.config.hostname
            };
            write_mc_string(&mut hs, host);
            hs.extend_from_slice(&25565u16.to_be_bytes());
            write_varint(&mut hs, 2);
            write_mc_packet(out, 0x00, &hs);

            // 2. Login Start (0x00): username, uuid
            let mut ls = Vec::new();
            write_mc_string(&mut ls, &self.selected_profile.username);
            ls.extend_from_slice(&self.selected_profile.uuid);
            ls.extend_from_slice(&self.local_iv);
            write_mc_packet(out, 0x00, &ls);
        } else {
            // Login Success (0x02): uuid, username, properties[1] = ("textures", value, true, sig)
            let mut body = Vec::new();
            body.extend_from_slice(&self.selected_profile.uuid);
            write_mc_string(&mut body, &self.selected_profile.username);
            write_varint(&mut body, 1);
            write_mc_string(&mut body, "textures");
            write_mc_string(&mut body, &self.selected_profile.textures_value);
            body.push(1); // signed = true
            write_mc_string(&mut body, &self.selected_profile.textures_signature);
            body.extend_from_slice(&self.local_iv);
            write_mc_packet(out, 0x02, &body);
        }
    }

    pub fn take_outgoing_preamble(&mut self) -> Option<Vec<u8>> {
        if self.preamble_sent {
            return None;
        }
        let mut out = Vec::new();
        self.append_outgoing_preamble(&mut out);
        Some(out)
    }

    /// Appends encrypted Minecraft frames for `plaintext` directly into `out`,
    /// avoiding any intermediate allocation or extra copy.
    pub fn encode_write_into(&mut self, plaintext: &[u8], out: &mut Vec<u8>) {
        out.reserve(plaintext.len() + 16);
        self.append_outgoing_preamble(out);
        let cipher = self.enc_cipher.as_mut().expect("xmc enc_cipher");
        for chunk in plaintext.chunks(MAX_PACKET_DATA_LEN) {
            let frame_start = out.len();
            write_mc_packet(out, 0x00, chunk);
            cipher.apply(&mut out[frame_start..]);
        }
    }

    pub fn encode_write(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        self.encode_write_into(plaintext, &mut out);
        out
    }

    pub fn decode_read(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if !self.handshake_read_done {
            self.read_raw_buf.extend_from_slice(wire);
            if self.is_server {
                // Expect Handshake (0x00) + Login Start (0x00)
                let Some((hs_pkt, hs_len)) = try_read_mc_packet(&self.read_raw_buf)? else {
                    return Ok(());
                };
                ensure!(hs_pkt.packet_id == 0x00, "xmc: bad handshake packet id");
                let Some((ls_pkt, ls_len)) = try_read_mc_packet(&self.read_raw_buf[hs_len..])?
                else {
                    return Ok(());
                };
                ensure!(ls_pkt.packet_id == 0x00, "xmc: bad login start packet id");
                let (username, u_len) = read_mc_string(&ls_pkt.data)?;
                ensure!(
                    ls_pkt.data.len() >= u_len + 32,
                    "xmc: truncated login uuid/iv"
                );
                let uuid: [u8; 16] = ls_pkt.data[u_len..u_len + 16].try_into().unwrap();
                let matched = self
                    .config
                    .profiles
                    .iter()
                    .find(|p| p.username == username && p.uuid == uuid)
                    .ok_or_else(|| Error::new("xmc: unknown minecraft profile"))?;
                let peer_iv: [u8; 16] = ls_pkt.data[u_len + 16..u_len + 32].try_into().unwrap();
                let key = self.config.derive_session_key(&matched.uuid);
                let c = self.config.crypto;
                self.selected_profile = matched.clone();
                self.dec_cipher = Some(Aes128Cfb8::new_decrypt(c, &key, &peer_iv));
                self.enc_cipher = Some(Aes128Cfb8::new_encrypt(c, &key, &self.local_iv));
                let consumed = hs_len + ls_len;
                let rest = self.read_raw_buf.split_off(consumed);
                self.read_raw_buf = Vec::new();
                self.handshake_read_done = true;
                if !rest.is_empty() {
                    self.decode_encrypted(&rest, out)?;
                }
            } else {
                // Client expects Login Success (0x02)
                let Some((pkt, consumed)) = try_read_mc_packet(&self.read_raw_buf)? else {
                    return Ok(());
                };
                ensure!(pkt.packet_id == 0x02, "xmc: bad login success packet id");
                ensure!(pkt.data.len() >= 32, "xmc: truncated login success");
                ensure!(
                    pkt.data[..16] == self.selected_profile.uuid,
                    "xmc: login profile uuid mismatch"
                );
                let peer_iv: [u8; 16] = pkt.data[pkt.data.len() - 16..].try_into().unwrap();
                let key = self.config.derive_session_key(&self.selected_profile.uuid);
                self.dec_cipher = Some(Aes128Cfb8::new_decrypt(self.config.crypto, &key, &peer_iv));
                let rest = self.read_raw_buf.split_off(consumed);
                self.read_raw_buf = Vec::new();
                self.handshake_read_done = true;
                if !rest.is_empty() {
                    self.decode_encrypted(&rest, out)?;
                }
            }
            return Ok(());
        }
        self.decode_encrypted(wire, out)
    }

    fn decode_encrypted(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if wire.is_empty() {
            return Ok(());
        }
        let Some(cipher) = self.dec_cipher.as_mut() else {
            return Err(Error::new("xmc: data before handshake"));
        };
        let start = self.dec_frame_buf.len();
        self.dec_frame_buf.extend_from_slice(wire);
        cipher.apply(&mut self.dec_frame_buf[start..]);
        while let Some((packet_id, data_range, consumed)) =
            try_read_mc_packet_ref(&self.dec_frame_buf[self.dec_frame_pos..])?
        {
            let abs_start = self.dec_frame_pos + data_range.start;
            let abs_end = self.dec_frame_pos + data_range.end;
            if packet_id == 0x00 {
                out.extend_from_slice(&self.dec_frame_buf[abs_start..abs_end]);
            }
            self.dec_frame_pos += consumed;
        }
        if self.dec_frame_pos == self.dec_frame_buf.len() {
            self.dec_frame_buf.clear();
            self.dec_frame_pos = 0;
        } else if self.dec_frame_pos >= 4096 && self.dec_frame_pos * 2 >= self.dec_frame_buf.len() {
            self.dec_frame_buf.drain(..self.dec_frame_pos);
            self.dec_frame_pos = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_crypto::CRYPTO;
    use super::super::Crypto;
    use super::*;

    fn config() -> XmcConfig {
        XmcConfig::from_value(
            &CRYPTO,
            &serde_json::json!({"password": "pw", "profiles": [{
                "username": "Steve_01", "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "texturesValue": "dg==", "texturesSignature": "cw=="}]}),
            true,
        )
        .unwrap()
    }

    /// Runs one connection and returns the client's first data bytes on the wire.
    fn connection(plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut client, mut server) = (
            XmcTcpState::new(config(), false).unwrap(),
            XmcTcpState::new(config(), true).unwrap(),
        );
        let wire = client.encode_write(plain);
        let mut got = Vec::new();
        server.decode_read(&wire, &mut got).unwrap();
        assert_eq!(got, plain);
        let reply = server.encode_write(b"pong");
        let mut back = Vec::new();
        client.decode_read(&reply, &mut back).unwrap();
        assert_eq!(back, b"pong");
        (wire, reply)
    }

    #[test]
    fn identical_plaintext_differs_across_connections() {
        let (a, ra) = connection(b"GET / HTTP/1.1 same first record");
        let (b, rb) = connection(b"GET / HTTP/1.1 same first record");
        assert_ne!(a, b);
        assert_ne!(ra, rb);
    }

    #[test]
    fn cfb8_default_sliding_window_matches_reference_loop() {
        let key = [0x33u8; 16];
        let init_iv: [u8; 16] = std::array::from_fn(|i| (i as u8).wrapping_mul(19) ^ 0x7c);
        let cipher = CRYPTO.aes128(&key);
        let plain: Vec<u8> = (0..100u8).map(|i| i.wrapping_mul(11) ^ 0x2a).collect();

        // Reference byte-by-byte CFB8 encryption using encrypt_block directly.
        let mut ref_iv = init_iv;
        let mut expected = plain.clone();
        for b in &mut expected {
            let mut block = ref_iv;
            cipher.encrypt_block(&mut block);
            let out = *b ^ block[0];
            *b = out;
            ref_iv.copy_within(1..16, 0);
            ref_iv[15] = out;
        }

        // Chunked sliding-window encrypt & decrypt across 16-byte boundaries.
        let mut enc = plain.clone();
        let mut enc_iv = init_iv;
        let mut off = 0;
        for sz in [0, 1, 15, 16, 17, 32, 19] {
            cipher.cfb8_apply(&mut enc_iv, &mut enc[off..off + sz], true);
            off += sz;
        }
        assert_eq!(off, plain.len());
        assert_eq!(enc, expected);
        assert_eq!(enc_iv, ref_iv);

        let mut dec = enc;
        let mut dec_iv = init_iv;
        let mut off = 0;
        for sz in [3, 13, 16, 31, 37] {
            cipher.cfb8_apply(&mut dec_iv, &mut dec[off..off + sz], false);
            off += sz;
        }
        assert_eq!(dec, plain);
        assert_eq!(dec_iv, ref_iv);
    }

    #[test]
    fn tcp_cursor_compaction_across_multiple_frames_and_partial_chunks() {
        let (mut client, mut server) = (
            XmcTcpState::new(config(), false).unwrap(),
            XmcTcpState::new(config(), true).unwrap(),
        );
        // Send many small frames totaling > 8 KB so `dec_frame_pos` advances
        // past 4096 while a trailing partial frame remains buffered.
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for i in 0..40usize {
            let msg = vec![(i as u8).wrapping_mul(13); 250];
            expected.extend_from_slice(&msg);
            wire.extend_from_slice(&client.encode_write(&msg));
        }
        let mut got = Vec::new();
        // Feed in odd-sized slices so partial frames straddle reads.
        for chunk in wire.chunks(333) {
            server.decode_read(chunk, &mut got).unwrap();
        }
        assert_eq!(got, expected);
        assert_eq!(server.dec_frame_pos, 0);
        assert!(server.dec_frame_buf.is_empty());
    }
}
