//! Xray-compatible `xrust tls` CLI utilities:
//! - `cert`: generate self-signed / CA X.509 certificates (ECDSA P-256/P-384, Ed25519)
//! - `hash` (aliases `certChainHash`, `leafCertHash`): SHA-256 certificate fingerprints
//! - `inspect`: detailed X.509 certificate inspection (PEM / DER / stdin)
//! - `ping`: TLS & REALITY `dest` handshake probe (without SNI + with SNI, PQ ML-KEM-768, ALPN h2)

use std::fmt::Write as _;
use std::hash::Hasher;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair as RcgenKeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_ED25519, SanType,
};
use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
    VerifiedIdentity,
};
use rustls::crypto::{
    SignatureScheme, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::enums::ProtocolVersion;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::TcpStream;
use tokio::time::timeout;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::tls_stream::TlsStream;

pub fn tls_help(subcmd: Option<&str>) -> String {
    match subcmd {
        None | Some("") | Some("-h") | Some("--help") | Some("help") => "\
xrust tls provides tools for TLS certificates and endpoint diagnostics.

Usage:

\txrust tls <command> [arguments]

The commands are:

\tcert         Generate self-signed or CA TLS certificates
\tping         Ping a domain with TLS handshake and check REALITY suitability
\thash         Calculate TLS certificate SHA-256 hash (aliases: certChainHash, leafCertHash)
\tinspect      Inspect an X.509 certificate (PEM/DER file or stdin)

Use \"xrust tls <command> --help\" for more information about a command."
            .to_owned(),
        Some("cert") => "\
usage: xrust tls cert [--ca] [--domain=example.com] [--name='Xray Inc'] [--org='Xray Inc'] [--expire=2160h] [--key=p256|p384|ed25519] [--json] [--pem] [--file=prefix]

Generate TLS certificates.

Arguments:
\t-domain=<name>   SAN DNS name or IP (repeatable or comma-separated)
\t-name=<cn>       Common Name (default: Xray Inc)
\t-org=<org>       Organization (default: Xray Inc)
\t-ca              Generate a CA certificate
\t-expire=<dur>    Validity duration, e.g. 24h, 240h, 90d (default: 2160h)
\t-key=<alg>       Key algorithm: p256/ecdsa (default), p384, ed25519
\t-json            Print certificate and key as JSON (default: true)
\t-pem             Print raw PEM certificate and key to stdout
\t-file=<prefix>   Save <prefix>.crt and <prefix>.key"
            .to_owned(),
        Some("hash" | "certChainHash" | "certchainhash" | "leafCertHash" | "leafcerthash") => "\
usage: xrust tls hash --cert <cert.pem> [--chain]

Calculate TLS certificate SHA-256 hash (matching xray tls hash)."
            .to_owned(),
        Some("inspect") => "\
usage: xrust tls inspect [--cert <cert.pem>] [--json] [cert.pem | -]

Inspect X.509 certificate subject, issuer, SANs, validity, algorithms, and SHA-256 hashes."
            .to_owned(),
        Some("ping") => "\
usage: xrust tls ping [-ip <ip>] [-port <port>] [-sni <name>] [-alpn <h2,http/1.1>] [-timeout <sec>] [-ca <ca.pem>] [--json] <domain[:port]>

Ping the domain with TLS handshake (without SNI and with SNI), reporting TLS version,
Post-Quantum ML-KEM-768 key exchange, ALPN, certificate details, and REALITY dest suitability."
            .to_owned(),
        Some(other) => format!("unknown tls subcommand: {other}\nRun 'xrust help tls' for usage."),
    }
}

pub async fn run_tls(args: &[String]) -> Result<()> {
    let out = execute_tls(args).await?;
    if !out.is_empty() {
        println!("{out}");
    }
    Ok(())
}

pub async fn execute_tls(args: &[String]) -> Result<String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(tls_help(None));
    };
    if matches!(first, "-h" | "--help" | "help") {
        let sub = args.get(1).map(String::as_str);
        return Ok(tls_help(sub));
    }
    let rest = &args[1..];
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(tls_help(Some(first)));
    }
    match first {
        "cert" => cmd_cert(rest),
        "hash" | "leafCertHash" | "leafcerthash" => cmd_hash(rest, false),
        "certChainHash" | "certchainhash" => cmd_hash(rest, true),
        "inspect" => cmd_inspect(rest),
        "ping" => cmd_ping(rest).await,
        "ech" => cmd_ech(rest),
        other => bail!("unknown tls subcommand: {other}\nRun 'xrust help tls' for usage."),
    }
}

fn split_flag(arg: &str) -> Option<(&str, Option<&str>)> {
    if !arg.starts_with('-') || arg == "-" {
        return None;
    }
    let trimmed = arg.trim_start_matches('-');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        Some((k, Some(v)))
    } else {
        Some((trimmed, None))
    }
}

fn parse_bool_flag(val: Option<&str>) -> Result<bool> {
    match val {
        None => Ok(true),
        Some("true" | "1" | "t" | "T" | "TRUE" | "True") => Ok(true),
        Some("false" | "0" | "f" | "F" | "FALSE" | "False") => Ok(false),
        Some(other) => bail!("invalid boolean value: {other}"),
    }
}

fn take_str_flag(key: &str, val: Option<&str>, args: &[String], idx: &mut usize) -> Result<String> {
    match val {
        Some(v) => Ok(v.to_owned()),
        None => {
            *idx += 1;
            args.get(*idx)
                .with_context(|| format!("missing value for -{key}"))
                .cloned()
        }
    }
}

/// Parses Go-style duration strings (`24h`, `240h`, `90d`, `1h30m`, `3600s`).
pub(crate) fn parse_duration_secs(raw: &str) -> Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty duration");
    // Go `flag.Duration` rejects bare numbers ("missing unit"); only "0" is accepted there
    // and it is rejected below as a non-positive validity.
    ensure!(
        !s.bytes().all(|b| b.is_ascii_digit()),
        "invalid duration {s:?}: missing unit (e.g. 24h)"
    );
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut total: u64 = 0;
    while pos < bytes.len() {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        ensure!(pos > start, "invalid duration: {raw}");
        let n: u64 = s[start..pos]
            .parse()
            .with_context(|| format!("invalid duration number in {raw}"))?;
        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let unit = &s[unit_start..pos];
        let mult: u64 = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => bail!("unsupported duration unit {unit:?} in {raw} (use s, m, h, or d)"),
        };
        total = total
            .checked_add(n.checked_mul(mult).context("duration overflow")?)
            .context("duration overflow")?;
    }
    ensure!(total > 0, "duration must be > 0");
    Ok(total)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    hex_lower(d.as_ref())
}

// ---------------------------------------------------------------------------
// xrust tls cert
// ---------------------------------------------------------------------------

fn cmd_cert(args: &[String]) -> Result<String> {
    let mut domains: Vec<String> = Vec::new();
    let mut common_name = "Xray Inc".to_owned();
    let mut org = "Xray Inc".to_owned();
    let mut is_ca = false;
    let mut json_output = true;
    let mut pem_output = false;
    let mut file_prefix: Option<String> = None;
    let mut expire_secs: u64 = 90 * 86_400; // 3 months (matching Go Xray)
    let mut key_alg = "p256".to_owned();

    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            match k {
                "domain" | "d" => {
                    let val = take_str_flag(k, v, args, &mut i)?;
                    for part in val.split(',') {
                        let trimmed = part.trim();
                        if !trimmed.is_empty() {
                            domains.push(trimmed.to_owned());
                        }
                    }
                }
                "name" | "cn" => {
                    common_name = take_str_flag(k, v, args, &mut i)?;
                }
                "org" => {
                    org = take_str_flag(k, v, args, &mut i)?;
                }
                "ca" => {
                    is_ca = parse_bool_flag(v)?;
                }
                "json" => {
                    json_output = parse_bool_flag(v)?;
                }
                "pem" => {
                    pem_output = parse_bool_flag(v)?;
                    if pem_output {
                        json_output = false;
                    }
                }
                "file" => {
                    file_prefix = Some(take_str_flag(k, v, args, &mut i)?);
                }
                "expire" => {
                    let raw = take_str_flag(k, v, args, &mut i)?;
                    expire_secs = parse_duration_secs(&raw)?;
                }
                "key" => {
                    key_alg = take_str_flag(k, v, args, &mut i)?.to_ascii_lowercase();
                }
                _ => bail!("unknown flag for tls cert: {}", args[i]),
            }
        } else {
            bail!("unexpected argument for tls cert: {}", args[i]);
        }
        i += 1;
    }

    let sig_alg = match key_alg.as_str() {
        "p256" | "ecdsa" | "ecdsa-p256" => &PKCS_ECDSA_P256_SHA256,
        "p384" | "ecdsa-p384" => &PKCS_ECDSA_P384_SHA384,
        "ed25519" => &PKCS_ED25519,
        other => bail!("unsupported key algorithm {other:?} (supported: p256, p384, ed25519)"),
    };
    let key_pair = RcgenKeyPair::generate_for(sig_alg)
        .map_err(|e| anyhow!("failed to generate {key_alg} key pair: {e}"))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, org);
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;

    let now = OffsetDateTime::now_utc();
    // Match Go Xray: NotBefore slightly in the past (-1h) to tolerate clock skew.
    params.not_before = now - TimeDuration::hours(1);
    let expire_i64 = i64::try_from(expire_secs).context("--expire is too large")?;
    params.not_after = now
        .checked_add(TimeDuration::seconds(expire_i64))
        .filter(|t| t.year() <= 9999)
        .context("--expire is too large")?;

    if is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
    } else {
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    }

    for d in &domains {
        if let Ok(ip) = d.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let ia5 = d
                .as_str()
                .try_into()
                .map_err(|e| anyhow!("invalid SAN DNS name {d:?}: {e}"))?;
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("certificate generation failed: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    if let Some(prefix) = file_prefix {
        let cert_path = format!("{prefix}.crt");
        let key_path = format!("{prefix}.key");
        std::fs::write(&cert_path, &cert_pem)
            .with_context(|| format!("failed to write {cert_path}"))?;
        write_private_file(&key_path, key_pem.as_bytes())
            .with_context(|| format!("failed to write {key_path}"))?;
    }

    if pem_output {
        return Ok(format!("{}{}", cert_pem, key_pem).trim_end().to_owned());
    }
    if json_output {
        let cert_lines: Vec<&str> = cert_pem.lines().filter(|l| !l.is_empty()).collect();
        let key_lines: Vec<&str> = key_pem.lines().filter(|l| !l.is_empty()).collect();
        return Ok(serde_json::to_string_pretty(&json!({
            "certificate": cert_lines,
            "key": key_lines,
        }))?);
    }
    Ok(String::new())
}

// ---------------------------------------------------------------------------
// tls ech (Xray main/commands/all/tls/ech.go)
// ---------------------------------------------------------------------------

/// Serialises an ECHConfig (draft-ietf-tls-esni, version 0xfe0d) with the same cipher-suite
/// list as Xray: KDF {SHA256,SHA384,SHA512} x AEAD {AES128GCM,AES256GCM,ChaCha20Poly1305}.
fn ech_config_bytes(config_id: u8, public_name: &[u8], public_key: &[u8]) -> Result<Vec<u8>> {
    ensure!(public_name.len() <= 255, "serverName is too long");
    let mut contents = Vec::new();
    contents.push(config_id);
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    contents.extend_from_slice(public_key);
    let mut suites = Vec::new();
    for kdf in [1u16, 2, 3] {
        for aead in [1u16, 2, 3] {
            suites.extend_from_slice(&kdf.to_be_bytes());
            suites.extend_from_slice(&aead.to_be_bytes());
        }
    }
    contents.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    contents.extend_from_slice(&suites);
    contents.push(0); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name);
    contents.extend_from_slice(&0u16.to_be_bytes()); // no extensions
    let mut out = Vec::with_capacity(contents.len() + 4);
    out.extend_from_slice(&0xfe0du16.to_be_bytes());
    out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    out.extend_from_slice(&contents);
    Ok(out)
}

/// Splits an `ECHServerKeys` blob (`[u16 len][priv][u16 len][config]`...) into ECHConfigs and
/// returns the ECHConfigList body (each config prefixed by a u16 length).
fn ech_configs_from_keys(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut s = data;
    while !s.is_empty() {
        ensure!(s.len() >= 2, "invalid length");
        let key_len = u16::from_be_bytes([s[0], s[1]]) as usize;
        ensure!(s.len() >= key_len + 4, "invalid length");
        let cfg_len = u16::from_be_bytes([s[key_len + 2], s[key_len + 3]]) as usize;
        ensure!(s.len() >= 4 + key_len + cfg_len, "invalid length");
        let cfg = &s[key_len + 4..key_len + 4 + cfg_len];
        out.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        out.extend_from_slice(cfg);
        s = &s[4 + key_len + cfg_len..];
    }
    Ok(out)
}

fn cmd_ech(args: &[String]) -> Result<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let mut server_name = "cloudflare-ech.com".to_owned();
    let mut pem_out = false;
    let mut input = String::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            match k {
                "serverName" | "servername" => server_name = take_str_flag(k, v, args, &mut i)?,
                "pem" => pem_out = parse_bool_flag(v)?,
                "i" => input = take_str_flag(k, v, args, &mut i)?,
                _ => bail!("unknown flag for tls ech: {}", args[i]),
            }
        } else {
            bail!("unexpected argument for tls ech: {}", args[i]);
        }
        i += 1;
    }

    let (config_buf, key_buf) = if input.is_empty() {
        let mut private = [0u8; 32];
        aws_lc_rs::rand::fill(&mut private).map_err(|_| anyhow!("CSPRNG failed"))?;
        // X25519 clamping is applied inside the scalar multiplication, public key from raw bytes.
        let key = aws_lc_rs::agreement::PrivateKey::from_private_key(
            &aws_lc_rs::agreement::X25519,
            &private,
        )
        .map_err(|_| anyhow!("invalid X25519 private key"))?;
        let public = key
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 public key derivation failed"))?;
        let cfg = ech_config_bytes(0, server_name.as_bytes(), public.as_ref())?;
        let mut config_list = Vec::new();
        config_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        config_list.extend_from_slice(&cfg);
        let mut keys = Vec::new();
        keys.extend_from_slice(&(private.len() as u16).to_be_bytes());
        keys.extend_from_slice(&private);
        keys.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        keys.extend_from_slice(&cfg);
        (config_list, keys)
    } else {
        let decoded = match STANDARD.decode(&input) {
            Ok(d) => d,
            Err(e) => return Ok(format!("Failed to decode ECHServerKeys: {e}")),
        };
        match ech_configs_from_keys(&decoded) {
            Ok(list) => (list, decoded),
            Err(e) => return Ok(format!("Failed to decode ECHServerKeys: {e}")),
        }
    };

    if pem_out {
        let enc = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
        let cfg_pem = pem::encode_config(&pem::Pem::new("ECH CONFIGS", config_buf), enc);
        let key_pem = pem::encode_config(&pem::Pem::new("ECH KEYS", key_buf), enc);
        Ok(format!("{}{}", cfg_pem.trim_end(), "\n") + key_pem.trim_end())
    } else {
        Ok(format!(
            "ECH config list: \n{}\nECH server keys: \n{}",
            STANDARD.encode(&config_buf),
            STANDARD.encode(&key_buf)
        ))
    }
}

// ---------------------------------------------------------------------------
// Certificate parsing helpers (hash / inspect / ping)
// ---------------------------------------------------------------------------

/// Writes a private key file with mode 0600 on Unix (not world-readable).
fn write_private_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(data)
}

fn read_input_bytes(path: &str) -> Result<Vec<u8>> {
    if path == "-" || path == "stdin:" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .context("failed to read certificate from stdin")?;
        return Ok(buf);
    }
    std::fs::read(path).with_context(|| format!("failed to read certificate file {path}"))
}

fn load_cert_ders(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    let pems = pem::parse_many(raw).unwrap_or_default();
    let mut ders = Vec::new();
    for block in pems {
        if block.tag().contains("CERTIFICATE") {
            ders.push(block.into_contents());
        }
    }
    if !ders.is_empty() {
        return Ok(ders);
    }
    // Fall back to raw DER certificate if not PEM.
    X509Certificate::from_der(raw)
        .map_err(|e| anyhow!("input is neither PEM nor valid DER X.509 certificate: {e}"))?;
    Ok(vec![raw.to_vec()])
}

fn friendly_sig_alg(oid: &str) -> String {
    match oid {
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256".to_owned(),
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384".to_owned(),
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512".to_owned(),
        "1.2.840.113549.1.1.11" => "SHA256-RSA".to_owned(),
        "1.2.840.113549.1.1.12" => "SHA384-RSA".to_owned(),
        "1.2.840.113549.1.1.13" => "SHA512-RSA".to_owned(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".to_owned(),
        "1.2.840.113549.1.1.5" => "SHA1-RSA".to_owned(),
        "1.3.101.112" => "Ed25519".to_owned(),
        "1.3.101.113" => "Ed448".to_owned(),
        other => other.to_owned(),
    }
}

fn friendly_pk_alg(oid: &str) -> String {
    match oid {
        "1.2.840.10045.2.1" => "ECDSA".to_owned(),
        "1.2.840.113549.1.1.1" => "RSA".to_owned(),
        "1.3.101.112" => "Ed25519".to_owned(),
        "1.3.101.113" => "Ed448".to_owned(),
        other => other.to_owned(),
    }
}

struct CertSummary {
    subject: String,
    common_name: String,
    issuer: String,
    serial_hex: String,
    not_before: String,
    not_after: String,
    is_valid_now: bool,
    is_ca: bool,
    sig_alg: String,
    pk_alg: String,
    dns_names: Vec<String>,
    ip_sans: Vec<String>,
    sha256: String,
    der_len: usize,
}

fn parse_cert_summary(der: &[u8]) -> Result<CertSummary> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| anyhow!("failed to parse X.509 certificate: {e}"))?;
    let common_name = cert
        .subject()
        .iter_common_name()
        .filter_map(|attr| attr.as_str().ok())
        .next()
        .unwrap_or_default()
        .to_owned();
    let mut dns_names = Vec::new();
    let mut ip_sans = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(d) => dns_names.push((*d).to_owned()),
                    GeneralName::IPAddress(raw) => {
                        if let Ok(v4) = <[u8; 4]>::try_from(*raw) {
                            ip_sans.push(std::net::Ipv4Addr::from(v4).to_string());
                        } else if let Ok(v6) = <[u8; 16]>::try_from(*raw) {
                            ip_sans.push(std::net::Ipv6Addr::from(v6).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let validity = cert.validity();
    let is_valid_now = validity.is_valid();
    Ok(CertSummary {
        subject: cert.subject().to_string(),
        common_name,
        issuer: cert.issuer().to_string(),
        serial_hex: hex_colon(cert.raw_serial()),
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        is_valid_now,
        is_ca: cert.is_ca(),
        sig_alg: friendly_sig_alg(&cert.signature_algorithm.algorithm.to_id_string()),
        pk_alg: friendly_pk_alg(&cert.public_key().algorithm.algorithm.to_id_string()),
        dns_names,
        ip_sans,
        sha256: sha256_hex(der),
        der_len: der.len(),
    })
}

fn chain_sha256_hex(ders: &[Vec<u8>]) -> String {
    let mut concat = Vec::new();
    for d in ders {
        concat.extend_from_slice(d);
    }
    sha256_hex(&concat)
}

// ---------------------------------------------------------------------------
// xrust tls hash / certChainHash
// ---------------------------------------------------------------------------

fn cmd_hash(args: &[String], include_chain: bool) -> Result<String> {
    let mut cert_path: Option<String> = None;
    let mut show_chain = include_chain;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            match k {
                "cert" | "c" | "file" => {
                    cert_path = Some(take_str_flag(k, v, args, &mut i)?);
                }
                "chain" => {
                    show_chain = parse_bool_flag(v)?;
                }
                _ => bail!("unknown flag for tls hash: {}", args[i]),
            }
        } else if cert_path.is_none() {
            cert_path = Some(args[i].clone());
        } else {
            bail!("unexpected argument for tls hash: {}", args[i]);
        }
        i += 1;
    }
    // Go tls hash defaults to fullchain.pem.
    let path = cert_path.unwrap_or_else(|| "fullchain.pem".to_owned());
    let raw = read_input_bytes(&path)?;
    let ders = load_cert_ders(&raw)?;

    let mut labels = Vec::with_capacity(ders.len() + 1);
    for (idx, der) in ders.iter().enumerate() {
        let summary = parse_cert_summary(der)?;
        let label = if idx == 0 {
            "Leaf SHA256:".to_owned()
        } else {
            let cn = if summary.common_name.is_empty() {
                summary.subject.clone()
            } else {
                summary.common_name.clone()
            };
            format!("CA <{cn}> SHA256:")
        };
        labels.push((label, summary.sha256));
    }
    if show_chain {
        labels.push(("Chain SHA256:".to_owned(), chain_sha256_hex(&ders)));
    }
    let max_label = labels.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    let mut lines = Vec::with_capacity(labels.len());
    for (label, hash) in labels {
        let pad = max_label - label.len() + 2;
        lines.push(format!("{label}{}{hash}", " ".repeat(pad)));
    }
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// xrust tls inspect
// ---------------------------------------------------------------------------

fn cmd_inspect(args: &[String]) -> Result<String> {
    let mut cert_path: Option<String> = None;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            match k {
                "cert" | "c" | "file" => {
                    cert_path = Some(take_str_flag(k, v, args, &mut i)?);
                }
                "json" => {
                    json_output = parse_bool_flag(v)?;
                }
                _ => bail!("unknown flag for tls inspect: {}", args[i]),
            }
        } else if cert_path.is_none() {
            cert_path = Some(args[i].clone());
        } else {
            bail!("unexpected argument for tls inspect: {}", args[i]);
        }
        i += 1;
    }
    let path = cert_path.context("certificate path is required (--cert <cert.pem>)")?;
    let raw = read_input_bytes(&path)?;
    let ders = load_cert_ders(&raw)?;
    let summaries: Vec<CertSummary> = ders
        .iter()
        .map(|d| parse_cert_summary(d))
        .collect::<Result<Vec<_>>>()?;
    let chain_hash = chain_sha256_hex(&ders);

    if json_output {
        let certs_json: Vec<Value> = summaries
            .iter()
            .map(|c| {
                json!({
                    "subject": c.subject,
                    "commonName": c.common_name,
                    "issuer": c.issuer,
                    "serial": c.serial_hex,
                    "notBefore": c.not_before,
                    "notAfter": c.not_after,
                    "validNow": c.is_valid_now,
                    "isCa": c.is_ca,
                    "signatureAlgorithm": c.sig_alg,
                    "publicKeyAlgorithm": c.pk_alg,
                    "dnsNames": c.dns_names,
                    "ipAddresses": c.ip_sans,
                    "sha256": c.sha256,
                    "derLength": c.der_len,
                })
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&json!({
            "count": summaries.len(),
            "chainSha256": chain_hash,
            "certificates": certs_json,
        }))?);
    }

    let mut out = String::new();
    for (idx, c) in summaries.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n-------------------\n");
        }
        let role = if idx == 0 { "Leaf" } else { "Chain" };
        let mut sans = c.dns_names.clone();
        sans.extend(c.ip_sans.iter().cloned());
        let _ = writeln!(&mut out, "Certificate #{idx} ({role}):");
        let _ = writeln!(&mut out, "  Subject:             {}", c.subject);
        let _ = writeln!(&mut out, "  Issuer:              {}", c.issuer);
        let _ = writeln!(&mut out, "  Serial:              {}", c.serial_hex);
        let _ = writeln!(&mut out, "  Not Before:          {}", c.not_before);
        let _ = writeln!(&mut out, "  Not After:           {}", c.not_after);
        let _ = writeln!(
            &mut out,
            "  Status:              {}",
            if c.is_valid_now {
                "valid"
            } else {
                "invalid/expired"
            }
        );
        let _ = writeln!(&mut out, "  Is CA:               {}", c.is_ca);
        let _ = writeln!(&mut out, "  Signature Algorithm: {}", c.sig_alg);
        let _ = writeln!(&mut out, "  Public Key:          {}", c.pk_alg);
        let _ = writeln!(&mut out, "  SANs:                [{}]", sans.join(", "));
        let _ = writeln!(&mut out, "  DER Length:          {} bytes", c.der_len);
        let _ = write!(&mut out, "  SHA256:              {}", c.sha256);
    }
    if summaries.len() > 1 {
        let _ = write!(&mut out, "\nChain SHA256:          {chain_hash}");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// xrust tls ping
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoVerifyProbe {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerVerifier for NoVerifyProbe {
    fn verify_identity<'a>(
        &self,
        server: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        Ok(VerifiedIdentity::assertion(server.identity.clone()))
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(input, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(input, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, hasher: &mut dyn Hasher) {
        hasher.write(b"xrust-tls-ping-probe");
    }
}

struct PingOutcome {
    tls_version: String,
    is_tls13: bool,
    cipher_suite: String,
    kx_group: String,
    is_pq_kx: bool,
    alpn: String,
    cert_count: usize,
    chain_len: usize,
    leaf: Option<CertSummary>,
}

fn format_protocol_version(v: Option<ProtocolVersion>) -> (String, bool) {
    match v {
        Some(ProtocolVersion::TLSv1_3) => ("TLS 1.3".to_owned(), true),
        Some(ProtocolVersion::TLSv1_2) => ("TLS 1.2".to_owned(), false),
        Some(other) => (format!("{other:?}"), false),
        None => ("unknown".to_owned(), false),
    }
}

async fn run_single_ping(
    addr: SocketAddr,
    sni: Option<&str>,
    alpn: &[Vec<u8>],
    extra_ca_pem: Option<&str>,
    io_timeout: Duration,
) -> Result<PingOutcome> {
    let provider = Arc::new(crate::config::tls_provider("", "")?);
    let mut cfg = if let Some(sni_name) = sni {
        let mut roots = if let Some(ca_path) = extra_ca_pem {
            let mut store = RootCertStore::empty();
            let raw = read_input_bytes(ca_path)?;
            for der in load_cert_ders(&raw)? {
                store
                    .add(CertificateDer::from(der))
                    .map_err(|e| anyhow!("invalid CA cert in {ca_path}: {e}"))?;
            }
            Arc::new(store)
        } else {
            crate::dns::system_roots_arc()?
        };
        let _ = (&mut roots, sni_name);
        ClientConfig::builder(provider)
            .with_root_certificates(roots)
            .with_no_client_auth()?
    } else {
        let algorithms = provider.signature_verification_algorithms;
        let mut c = ClientConfig::builder(provider)
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyProbe { algorithms }))
            .with_no_client_auth()?;
        c.enable_sni = false;
        c
    };
    cfg.alpn_protocols = alpn.iter().cloned().map(Into::into).collect();

    let server_name = match sni {
        Some(name) => ServerName::try_from(name.to_owned())
            .map_err(|e| anyhow!("invalid SNI {name:?}: {e}"))?,
        None => ServerName::IpAddress(addr.ip().into()),
    };

    let tcp = timeout(io_timeout, TcpStream::connect(addr))
        .await
        .with_context(|| format!("TCP connect to {addr} timed out"))?
        .with_context(|| format!("failed to dial tcp {addr}"))?;
    let _ = tcp.set_nodelay(true);

    let stream = timeout(
        io_timeout,
        TlsStream::connect(tcp, Arc::new(cfg), server_name),
    )
    .await
    .context("TLS handshake timed out")?
    .map_err(|e| anyhow!("{e}"))?;

    let (tls_version, is_tls13) = format_protocol_version(stream.protocol_version());
    let cipher_suite = stream
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".to_owned());
    let kx = stream.negotiated_key_exchange_group();
    let is_pq_kx = kx.is_some_and(|g| {
        matches!(
            g,
            rustls::crypto::kx::NamedGroup::X25519MLKEM768
                | rustls::crypto::kx::NamedGroup::secp256r1MLKEM768
                | rustls::crypto::kx::NamedGroup::secp384r1MLKEM1024
                | rustls::crypto::kx::NamedGroup::MLKEM512
                | rustls::crypto::kx::NamedGroup::MLKEM768
                | rustls::crypto::kx::NamedGroup::MLKEM1024
        )
    });
    let kx_group = kx
        .map(|g| format!("{g:?}"))
        .unwrap_or_else(|| "unknown".to_owned());
    let alpn_str = stream.alpn_protocol().unwrap_or("none").to_owned();
    let certs = stream.peer_certificates();
    let cert_count = certs.len();
    let chain_len: usize = certs.iter().map(Vec::len).sum();
    let leaf = certs.first().and_then(|der| parse_cert_summary(der).ok());

    Ok(PingOutcome {
        tls_version,
        is_tls13,
        cipher_suite,
        kx_group,
        is_pq_kx,
        alpn: alpn_str,
        cert_count,
        chain_len,
        leaf,
    })
}

fn format_ping_outcome(out: &mut String, res: &Result<PingOutcome>) {
    match res {
        Ok(p) => {
            let _ = writeln!(out, "Handshake succeeded");
            let _ = writeln!(out, "TLS Version:                       {}", p.tls_version);
            let _ = writeln!(out, "TLS Cipher Suite:                  {}", p.cipher_suite);
            let _ = writeln!(
                out,
                "TLS Post-Quantum key exchange:     {} ({})",
                p.is_pq_kx, p.kx_group
            );
            let _ = writeln!(out, "ALPN:                              {}", p.alpn);
            let _ = writeln!(
                out,
                "Certificate chain's total length:  {} (certs count: {})",
                p.chain_len, p.cert_count
            );
            if let Some(leaf) = &p.leaf {
                let mut allowed = leaf.dns_names.clone();
                allowed.extend(leaf.ip_sans.iter().cloned());
                let _ = writeln!(out, "Cert's signature algorithm:        {}", leaf.sig_alg);
                let _ = writeln!(out, "Cert's publicKey algorithm:        {}", leaf.pk_alg);
                let _ = writeln!(out, "Cert's leaf SHA256:                {}", leaf.sha256);
                let _ = writeln!(
                    out,
                    "Cert's validity:                   {} .. {} ({})",
                    leaf.not_before,
                    leaf.not_after,
                    if leaf.is_valid_now {
                        "valid"
                    } else {
                        "expired"
                    }
                );
                let _ = writeln!(
                    out,
                    "Cert's allowed domains:            [{}]",
                    allowed.join(" ")
                );
            }
        }
        Err(err) => {
            let _ = writeln!(out, "Handshake failure:  {err:#}");
        }
    }
}

fn ping_outcome_json(res: &Result<PingOutcome>) -> Value {
    match res {
        Ok(p) => json!({
            "ok": true,
            "tlsVersion": p.tls_version,
            "isTls13": p.is_tls13,
            "cipherSuite": p.cipher_suite,
            "keyExchange": p.kx_group,
            "postQuantum": p.is_pq_kx,
            "alpn": p.alpn,
            "certCount": p.cert_count,
            "chainLength": p.chain_len,
            "leaf": p.leaf.as_ref().map(|l| json!({
                "subject": l.subject,
                "issuer": l.issuer,
                "signatureAlgorithm": l.sig_alg,
                "publicKeyAlgorithm": l.pk_alg,
                "sha256": l.sha256,
                "notBefore": l.not_before,
                "notAfter": l.not_after,
                "validNow": l.is_valid_now,
                "dnsNames": l.dns_names,
                "ipAddresses": l.ip_sans,
            })),
        }),
        Err(err) => json!({
            "ok": false,
            "error": format!("{err:#}"),
        }),
    }
}

fn parse_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[')
        && let Some((ip, after)) = rest.split_once(']')
    {
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port")?
        } else {
            default_port
        };
        return Ok((ip.to_owned(), port));
    }
    if target.parse::<IpAddr>().is_ok() {
        return Ok((target.to_owned(), default_port));
    }
    if let Some((host, p)) = target.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((host.to_owned(), port));
    }
    Ok((target.to_owned(), default_port))
}

async fn cmd_ping(args: &[String]) -> Result<String> {
    let mut ip_override: Option<String> = None;
    let mut port_override: Option<u16> = None;
    let mut sni_override: Option<String> = None;
    let mut alpn_list: Vec<Vec<u8>> = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut timeout_secs: u64 = 10;
    let mut ca_path: Option<String> = None;
    let mut json_output = false;
    let mut domain_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            match k {
                "ip" => ip_override = Some(take_str_flag(k, v, args, &mut i)?),
                "port" | "p" => {
                    let raw = take_str_flag(k, v, args, &mut i)?;
                    port_override = Some(raw.parse().context("invalid -port")?);
                }
                "sni" => sni_override = Some(take_str_flag(k, v, args, &mut i)?),
                "alpn" => {
                    let raw = take_str_flag(k, v, args, &mut i)?;
                    alpn_list = raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.as_bytes().to_vec())
                        .collect();
                }
                "timeout" | "t" => {
                    let raw = take_str_flag(k, v, args, &mut i)?;
                    timeout_secs = raw.parse().context("invalid -timeout")?;
                    ensure!(timeout_secs > 0, "timeout must be > 0");
                }
                "ca" => ca_path = Some(take_str_flag(k, v, args, &mut i)?),
                "json" => json_output = parse_bool_flag(v)?,
                _ => bail!("unknown flag for tls ping: {}", args[i]),
            }
        } else if domain_arg.is_none() {
            domain_arg = Some(args[i].clone());
        } else {
            bail!("unexpected argument for tls ping: {}", args[i]);
        }
        i += 1;
    }

    let raw_target = domain_arg.context("domain not specified")?;
    let (host, parsed_port) = parse_host_port(&raw_target, 443)?;
    let port = port_override.unwrap_or(parsed_port);
    let sni = sni_override.unwrap_or_else(|| host.clone());

    let connect_addr: SocketAddr = if let Some(ip_str) = &ip_override {
        let ip: IpAddr = ip_str
            .parse()
            .with_context(|| format!("invalid -ip address: {ip_str}"))?;
        SocketAddr::new(ip, port)
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .with_context(|| format!("failed to resolve {host}:{port}"))?
            .next()
            .with_context(|| format!("no IP addresses resolved for {host}"))?
    };

    let io_timeout = Duration::from_secs(timeout_secs);
    let without_sni = run_single_ping(connect_addr, None, &alpn_list, None, io_timeout).await;
    let with_sni = run_single_ping(
        connect_addr,
        Some(&sni),
        &alpn_list,
        ca_path.as_deref(),
        io_timeout,
    )
    .await;

    // REALITY suitability assessment from the SNI-verified handshake.
    let mut reality_notes: Vec<String> = Vec::new();
    let reality_ok = match &with_sni {
        Ok(p) => {
            if !p.is_tls13 {
                reality_notes.push(format!("TLS 1.3 required (got {})", p.tls_version));
            }
            if p.alpn != "h2" {
                reality_notes.push(format!("h2 ALPN recommended (got {})", p.alpn));
            }
            p.is_tls13 && p.alpn == "h2"
        }
        Err(err) => {
            reality_notes.push(format!("SNI TLS handshake/verification failed: {err:#}"));
            false
        }
    };

    if json_output {
        return Ok(serde_json::to_string_pretty(&json!({
            "target": format!("{host}:{port}"),
            "ip": connect_addr.to_string(),
            "sni": sni,
            "withoutSni": ping_outcome_json(&without_sni),
            "withSni": ping_outcome_json(&with_sni),
            "realitySuitable": reality_ok,
            "realityNotes": reality_notes,
        }))?);
    }

    let mut out = String::new();
    let _ = writeln!(&mut out, "TLS ping:  {host}:{port}");
    let _ = writeln!(&mut out, "Using IP:  {connect_addr}");
    let _ = writeln!(&mut out, "-------------------");
    let _ = writeln!(&mut out, "Pinging without SNI");
    format_ping_outcome(&mut out, &without_sni);
    let _ = writeln!(&mut out, "-------------------");
    let _ = writeln!(&mut out, "Pinging with SNI");
    format_ping_outcome(&mut out, &with_sni);
    let _ = writeln!(&mut out, "-------------------");
    if reality_ok {
        let pq_label = with_sni
            .as_ref()
            .map(|p| {
                if p.is_pq_kx {
                    "PQ ML-KEM-768"
                } else {
                    "classic X25519"
                }
            })
            .unwrap_or("unknown");
        let _ = writeln!(
            &mut out,
            "REALITY dest check:                OK (TLS 1.3, h2, valid cert, {pq_label})"
        );
    } else {
        let _ = writeln!(
            &mut out,
            "REALITY dest check:                NOT RECOMMENDED ({})",
            reality_notes.join("; ")
        );
    }
    let _ = write!(&mut out, "TLS ping finished");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::Identity;
    use rustls::pki_types::PrivateKeyDer;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn tls_cert_hash_and_inspect_round_trip() {
        let tmp = std::env::temp_dir().join(format!("xrust-cli-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let prefix = tmp.join("testcert");

        // 1. Generate leaf cert with SANs and save to file + JSON output
        let json_out = cmd_cert(&sv(&[
            "--domain=example.com,127.0.0.1",
            "--name=example.com",
            "--org=TestOrg",
            "--expire=48h",
            "--key=ed25519",
            &format!("--file={}", prefix.display()),
        ]))
        .unwrap();
        let val: Value = serde_json::from_str(&json_out).unwrap();
        assert!(val["certificate"].as_array().unwrap().len() >= 3);
        assert!(val["key"].as_array().unwrap().len() >= 3);

        let crt_path = format!("{}.crt", prefix.display());
        let key_path = format!("{}.key", prefix.display());
        assert!(std::path::Path::new(&crt_path).is_file());
        assert!(std::path::Path::new(&key_path).is_file());

        // 2. Generate CA cert
        let ca_prefix = tmp.join("ca");
        cmd_cert(&sv(&[
            "--ca",
            "--name=MyRootCA",
            "--expire=240h",
            &format!("--file={}", ca_prefix.display()),
        ]))
        .unwrap();
        let ca_crt_path = format!("{}.crt", ca_prefix.display());

        // 3. tls hash on single cert and chain
        let hash_single = cmd_hash(&sv(&["--cert", &crt_path]), false).unwrap();
        assert!(hash_single.starts_with("Leaf SHA256:"));
        let leaf_hex = hash_single.split_whitespace().last().unwrap();
        assert_eq!(leaf_hex.len(), 64);

        let chain_path = tmp.join("chain.pem");
        let chain_pem = format!(
            "{}{}",
            std::fs::read_to_string(&crt_path).unwrap(),
            std::fs::read_to_string(&ca_crt_path).unwrap()
        );
        std::fs::write(&chain_path, chain_pem).unwrap();
        let hash_chain = cmd_hash(&sv(&["--cert", chain_path.to_str().unwrap()]), true).unwrap();
        assert!(hash_chain.contains("Leaf SHA256:"));
        assert!(hash_chain.contains("CA <MyRootCA> SHA256:"));
        assert!(hash_chain.contains("Chain SHA256:"));

        // 4. tls inspect (text and JSON)
        let inspected = cmd_inspect(&sv(&["--cert", &crt_path])).unwrap();
        assert!(inspected.contains("example.com"));
        assert!(inspected.contains("127.0.0.1"));
        assert!(inspected.contains("Ed25519"));
        assert!(inspected.contains(leaf_hex));

        let inspected_json = cmd_inspect(&sv(&["--cert", &ca_crt_path, "--json"])).unwrap();
        let iv: Value = serde_json::from_str(&inspected_json).unwrap();
        assert_eq!(iv["certificates"][0]["isCa"], true);
        assert_eq!(iv["certificates"][0]["commonName"], "MyRootCA");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn tls_ping_against_local_tls13_server_reports_pq_alpn_and_reality_ok() {
        let tmp = std::env::temp_dir().join(format!("xrust-cli-ping-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();

        // Create a real CA and a leaf cert signed by that CA so webpki validates the chain.
        let ca_key = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Test Ping CA");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = tmp.join("ca.crt");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let leaf_key = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["ping.test".to_owned(), "127.0.0.1".to_owned()]).unwrap();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let issuer = rcgen::Issuer::new(ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let cert_der = leaf_cert.der().to_vec();
        let key_der = leaf_key.serialize_der();

        let provider = Arc::new(crate::config::tls_provider("1.3", "1.3").unwrap());
        let mut srv_cfg = rustls::ServerConfig::builder(provider)
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![CertificateDer::from(cert_der)]).unwrap()),
                PrivateKeyDer::try_from(key_der).unwrap(),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".as_slice().into(), b"http/1.1".as_slice().into()];
        let srv_cfg = Arc::new(srv_cfg);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((sock, _)) = listener.accept().await {
                    let cfg = srv_cfg.clone();
                    tokio::spawn(async move {
                        let _ = TlsStream::accept(sock, cfg, Vec::new()).await;
                    });
                }
            }
        });

        let target = format!("ping.test:{port}");
        let ca_str = ca_path.to_str().unwrap();
        let out = execute_tls(&sv(&["ping", "-ip", "127.0.0.1", "-ca", ca_str, &target]))
            .await
            .unwrap();
        assert!(
            out.contains("TLS Version:                       TLS 1.3"),
            "{out}"
        );
        assert!(out.contains("X25519MLKEM768"), "{out}");
        assert!(
            out.contains("ALPN:                              h2"),
            "{out}"
        );
        assert!(
            out.contains("REALITY dest check:                OK"),
            "{out}"
        );
        assert!(out.contains("TLS ping finished"), "{out}");

        // Also test --json mode
        let json_out = execute_tls(&sv(&[
            "ping",
            "-ip=127.0.0.1",
            &format!("-ca={ca_str}"),
            "--json",
            &target,
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(v["withSni"]["ok"], true);
        assert_eq!(v["withSni"]["isTls13"], true);
        assert_eq!(v["withSni"]["postQuantum"], true);
        assert_eq!(v["withSni"]["alpn"], "h2");
        assert_eq!(v["realitySuitable"], true);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tls_ech_generates_and_restores_config_list() {
        use base64::Engine as _;
        let out = cmd_ech(&sv(&["--serverName=ech.example.com"])).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "ECH config list: ");
        assert_eq!(lines[2], "ECH server keys: ");
        let list = base64::engine::general_purpose::STANDARD
            .decode(lines[1])
            .unwrap();
        // u16 list-length prefix covers one config starting with version 0xfe0d.
        assert_eq!(
            u16::from_be_bytes([list[0], list[1]]) as usize,
            list.len() - 2
        );
        assert_eq!(&list[2..4], &[0xfe, 0x0d]);
        assert!(list.windows(15).any(|w| w == b"ech.example.com"));
        // Restore from keys reproduces the same config list.
        let restored = cmd_ech(&sv(&["-i", lines[3]])).unwrap();
        assert_eq!(restored.lines().nth(1).unwrap(), lines[1]);
        let pem = cmd_ech(&sv(&["--pem"])).unwrap();
        assert!(pem.contains("-----BEGIN ECH CONFIGS-----"));
        assert!(pem.contains("-----BEGIN ECH KEYS-----"));
        assert!(
            cmd_ech(&sv(&["-i", "!!!"]))
                .unwrap()
                .starts_with("Failed to decode")
        );
    }

    #[test]
    fn duration_parser_handles_go_units() {
        assert_eq!(parse_duration_secs("24h").unwrap(), 86400);
        assert_eq!(parse_duration_secs("1h30m15s").unwrap(), 5415);
        assert_eq!(parse_duration_secs("90d").unwrap(), 90 * 86400);
        assert!(parse_duration_secs("0h").is_err());
        assert!(parse_duration_secs("12w").is_err());
        // bare numbers have no unit (Go flag.Duration rejects them)
        assert!(parse_duration_secs("90").is_err());
        assert!(parse_duration_secs("0").is_err());
    }

    #[test]
    fn cert_rejects_overflowing_expire_and_key_is_private() {
        assert!(cmd_cert(&sv(&["--expire=99999999999h"])).is_err());
        assert!(cmd_cert(&sv(&["--expire=0"])).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = std::env::temp_dir().join(format!("xrust-key-perm-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp).unwrap();
            let prefix = tmp.join("k");
            cmd_cert(&sv(&[&format!("--file={}", prefix.display())])).unwrap();
            let mode = std::fs::metadata(tmp.join("k.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}
