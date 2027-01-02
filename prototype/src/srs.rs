//! Sing-box binary `.srs` rule-set parser, in-memory matcher, and URL auto-updater.
//!
//! Supports `.srs` format versions 1, 2, and 3:
//! - 3-byte magic `SRS` (`0x53 0x52 0x53`) + 1-byte version + zlib-compressed payload
//! - Headless default rules (domain/domain_suffix succinct trie, domain_keyword,
//!   domain_regex, ip_cidr, source_ip_cidr, port, port_range, source_port,
//!   source_port_range, network, protocol, process_name, package_name, invert)
//! - Headless logical rules (AND / OR + invert)
//! - `RuleSetManager` for local `.srs` files and remote HTTP(S) URLs with
//!   ETag / `If-None-Match` caching, atomic `RwLock<Arc<RuleSet>>` swaps, and
//!   periodic background auto-updates.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::RegexSet;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;

use crate::domain_trie::{DomainTrie, is_indexable};
use crate::tls_stream::TlsStream;
use xcommon::ip_set::{IpRangeSet, IpRangeSetBuilder};

/// Magic bytes at the start of every sing-box binary `.srs` file.
pub const SRS_MAGIC: [u8; 3] = *b"SRS";

/// Maximum decompressed `.srs` payload size (64 MiB) to guard against zip bombs.
const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Default remote rule-set refresh interval (24 hours).
const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// HTTP(S) request timeout for remote `.srs` downloads.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

// Sing-box `.srs` rule type tags.
const RULE_TYPE_DEFAULT: u8 = 0;
const RULE_TYPE_LOGICAL: u8 = 1;

// Sing-box `.srs` logical modes.
const LOGICAL_MODE_AND: u8 = 0;
const LOGICAL_MODE_OR: u8 = 1;

// Sing-box `.srs` default rule item tags.
const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_PROTOCOL: u8 = 21;
const ITEM_FINAL: u8 = 0xFF;

// ============================================================================
// Configuration types (for config.rs / routing.rs integration)
// ============================================================================

/// Kind of rule-set source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetKind {
    #[default]
    Local,
    Remote,
}

/// Configuration for a single `.srs` rule-set entry.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(rename = "type", default)]
    pub kind: RuleSetKind,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub update_interval: Option<String>,
    #[serde(default)]
    pub download_detour: Option<String>,
}

fn default_format() -> String {
    "binary".to_owned()
}

/// Parse a human-friendly duration string like `"24h"`, `"30m"`, `"3600s"`, or `"600"`.
pub fn parse_duration_str(raw: &str) -> Result<Duration> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty duration string");
    if let Some(v) = s.strip_suffix("ms") {
        let n: u64 = v.trim().parse().context("invalid millisecond duration")?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = s.strip_suffix('s') {
        let n: u64 = v.trim().parse().context("invalid second duration")?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(v) = s.strip_suffix('m') {
        let n: u64 = v.trim().parse().context("invalid minute duration")?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    if let Some(v) = s.strip_suffix('h') {
        let n: u64 = v.trim().parse().context("invalid hour duration")?;
        return Ok(Duration::from_secs(n.saturating_mul(3600)));
    }
    if let Some(v) = s.strip_suffix('d') {
        let n: u64 = v.trim().parse().context("invalid day duration")?;
        return Ok(Duration::from_secs(n.saturating_mul(86400)));
    }
    let n: u64 = s.parse().context("invalid duration")?;
    Ok(Duration::from_secs(n))
}

// ============================================================================
// Query & Matcher types
// ============================================================================

/// Routing metadata passed into [`RuleSet::matches`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SrsQuery<'a> {
    pub domain: Option<&'a str>,
    /// When `true`, `domain` is already ASCII-lowercased with trailing dots stripped.
    pub domain_normalized: bool,
    pub dst_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub src_port: u16,
    pub network: &'a str,
    pub protocol: &'a str,
    pub process_name: Option<&'a str>,
    pub package_name: Option<&'a str>,
}

/// Compiled in-memory representation of a sing-box `.srs` rule-set.
#[derive(Default)]
pub struct RuleSet {
    version: u8,
    rules: Box<[HeadlessRule]>,
}

impl RuleSet {
    /// Parse a binary `.srs` file from raw bytes.
    pub fn from_srs_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= 4, "SRS payload too short");
        ensure!(&bytes[..3] == SRS_MAGIC.as_slice(), "invalid SRS magic");
        let version = bytes[3];
        ensure!(
            matches!(version, 1..=3),
            "unsupported SRS version: {version}"
        );
        let decompressed = zlib_decompress(&bytes[4..], MAX_DECOMPRESSED_BYTES)
            .context("failed to decompress SRS zlib stream")?;
        let mut reader = BinReader::new(&decompressed);
        let rule_count =
            usize::try_from(reader.read_uvarint()?).context("SRS rule count overflow")?;
        let mut rules = Vec::with_capacity(rule_count.min(4096));
        for _ in 0..rule_count {
            rules.push(parse_headless_rule(&mut reader, version)?);
        }
        Ok(Self {
            version,
            rules: rules.into_boxed_slice(),
        })
    }

    /// Parse a sing-box JSON `"source"` rule-set from raw UTF-8 JSON bytes.
    pub fn from_source_json(bytes: &[u8]) -> Result<Self> {
        let doc: SourceRuleSet =
            serde_json::from_slice(bytes).context("failed to parse source rule-set JSON")?;
        let version = doc.version.unwrap_or(1);
        ensure!(
            matches!(version, 1..=3),
            "unsupported source rule-set version: {version}"
        );
        let mut rules = Vec::with_capacity(doc.rules.len());
        for raw in doc.rules {
            rules.push(compile_source_rule(raw)?);
        }
        Ok(Self {
            version,
            rules: rules.into_boxed_slice(),
        })
    }

    /// Parse a rule-set from raw bytes according to `format` (`"binary"` or `"source"`).
    pub fn from_bytes_with_format(bytes: &[u8], format: &str) -> Result<Self> {
        if format.eq_ignore_ascii_case("binary") {
            Self::from_srs_bytes(bytes)
        } else if format.eq_ignore_ascii_case("source") {
            Self::from_source_json(bytes)
        } else {
            bail!(
                "unsupported rule-set format {format:?}; expected \"binary\" (.srs) or \"source\" (.json)"
            )
        }
    }

    /// Read and parse a local `.srs` file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("read SRS file {}", path.display()))?;
        Self::from_srs_bytes(&bytes)
    }

    /// Read and parse a local rule-set file from disk using `format` (`"binary"` or `"source"`).
    pub fn from_file_with_format(path: &Path, format: &str) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("read rule-set file {}", path.display()))?;
        Self::from_bytes_with_format(&bytes, format)
    }

    /// Returns the `.srs` format version (1, 2, or 3), or 0 for an empty rule-set.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the number of top-level headless rules in this rule-set.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if this rule-set contains no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns `true` if any top-level headless rule matches `query`.
    #[inline]
    pub fn matches(&self, query: &SrsQuery<'_>) -> bool {
        self.rules.iter().any(|rule| rule.matches(query))
    }

    /// Convenience matcher for domain-only checks.
    #[inline]
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.matches(&SrsQuery {
            domain: Some(domain),
            ..SrsQuery::default()
        })
    }

    /// Convenience matcher for already-normalized (lowercase, no trailing dot) domain checks.
    #[inline]
    pub fn matches_domain_normalized(&self, domain: &str) -> bool {
        self.matches(&SrsQuery {
            domain: Some(domain),
            domain_normalized: true,
            ..SrsQuery::default()
        })
    }

    /// Convenience matcher for destination-IP-only checks.
    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.matches(&SrsQuery {
            dst_ip: Some(ip),
            ..SrsQuery::default()
        })
    }
}

enum HeadlessRule {
    Default(DefaultRule),
    Logical(LogicalRule),
}

impl HeadlessRule {
    fn matches(&self, query: &SrsQuery<'_>) -> bool {
        match self {
            Self::Default(rule) => rule.matches(query),
            Self::Logical(rule) => rule.matches(query),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogicalMode {
    And,
    Or,
}

struct LogicalRule {
    mode: LogicalMode,
    rules: Box<[HeadlessRule]>,
    invert: bool,
}

impl LogicalRule {
    fn matches(&self, query: &SrsQuery<'_>) -> bool {
        let matched = match self.mode {
            LogicalMode::And => self.rules.iter().all(|r| r.matches(query)),
            LogicalMode::Or => self.rules.iter().any(|r| r.matches(query)),
        };
        if self.invert { !matched } else { matched }
    }
}

const KEYWORD_REGEX_THRESHOLD: usize = 8;
const NET_TCP: u8 = 1 << 0;
const NET_UDP: u8 = 1 << 1;

#[inline]
fn compile_networks(raw: impl IntoIterator<Item = String>) -> (u8, Box<[Box<str>]>) {
    let mut mask = 0u8;
    let mut other = Vec::new();
    for s in raw {
        if s.eq_ignore_ascii_case("tcp") {
            mask |= NET_TCP;
        } else if s.eq_ignore_ascii_case("udp") {
            mask |= NET_UDP;
        } else if !s.is_empty() {
            other.push(s.into_boxed_str());
        }
    }
    (mask, other.into_boxed_slice())
}

#[derive(Default)]
struct DefaultRule {
    invert: bool,
    network_mask: u8,
    other_networks: Box<[Box<str>]>,
    protocols: Box<[Box<str>]>,
    domain_succinct: Option<SuccinctDomainSet>,
    domain_trie: DomainTrie<()>,
    domain_keywords: Box<[Box<str>]>,
    domain_keyword_set: Option<RegexSet>,
    domain_regex: Option<RegexSet>,
    ip_cidr: IpRangeSet,
    source_ip_cidr: IpRangeSet,
    ports: Box<[u16]>,
    port_ranges: Box<[(u16, u16)]>,
    source_ports: Box<[u16]>,
    source_port_ranges: Box<[(u16, u16)]>,
    process_names: Box<[Box<str>]>,
    package_names: Box<[Box<str>]>,
    has_domain_cond: bool,
    has_ip_cond: bool,
    has_source_ip_cond: bool,
    has_port_cond: bool,
    has_source_port_cond: bool,
}

impl DefaultRule {
    fn matches(&self, query: &SrsQuery<'_>) -> bool {
        let matched = self.matches_raw(query);
        if self.invert { !matched } else { matched }
    }

    fn matches_raw(&self, query: &SrsQuery<'_>) -> bool {
        if self.network_mask != 0 || !self.other_networks.is_empty() {
            let bit = if query.network.eq_ignore_ascii_case("tcp") {
                NET_TCP
            } else if query.network.eq_ignore_ascii_case("udp") {
                NET_UDP
            } else {
                0
            };
            let matched = (self.network_mask & bit != 0)
                || (!self.other_networks.is_empty()
                    && self
                        .other_networks
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(query.network)));
            if !matched {
                return false;
            }
        }
        if !self.protocols.is_empty()
            && !self
                .protocols
                .iter()
                .any(|p| query.protocol.starts_with(p.as_ref()))
        {
            return false;
        }
        if self.has_port_cond && !match_port(query.dst_port, &self.ports, &self.port_ranges) {
            return false;
        }
        if self.has_source_port_cond
            && !match_port(query.src_port, &self.source_ports, &self.source_port_ranges)
        {
            return false;
        }
        if self.has_ip_cond {
            let Some(ip) = query.dst_ip else {
                return false;
            };
            if !self.ip_cidr.contains(ip.to_canonical()) {
                return false;
            }
        }
        if self.has_source_ip_cond {
            let Some(ip) = query.src_ip else {
                return false;
            };
            if !self.source_ip_cidr.contains(ip.to_canonical()) {
                return false;
            }
        }
        if self.has_domain_cond {
            let Some(raw_domain) = query.domain else {
                return false;
            };
            let matched = if query.domain_normalized {
                self.matches_domain_normalized(raw_domain)
            } else {
                self.matches_domain(raw_domain)
            };
            if !matched {
                return false;
            }
        }
        if !self.process_names.is_empty() {
            let Some(proc_name) = query.process_name else {
                return false;
            };
            if !self.process_names.iter().any(|p| p.as_ref() == proc_name) {
                return false;
            }
        }
        if !self.package_names.is_empty() {
            let Some(pkg) = query.package_name else {
                return false;
            };
            if !self.package_names.iter().any(|p| p.as_ref() == pkg) {
                return false;
            }
        }
        true
    }

    fn matches_domain(&self, raw_domain: &str) -> bool {
        let trimmed = raw_domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.matches_domain_normalized(trimmed);
        }
        if trimmed.len() <= 256 {
            let mut stack = [0u8; 256];
            let lower = &mut stack[..trimmed.len()];
            lower.copy_from_slice(trimmed.as_bytes());
            lower.make_ascii_lowercase();
            // ASCII case folding preserves UTF-8 validity.
            return self.matches_domain_normalized(std::str::from_utf8(lower).unwrap());
        }
        let lower = trimmed.to_ascii_lowercase();
        self.matches_domain_normalized(&lower)
    }

    #[inline]
    fn matches_domain_normalized(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        if let Some(ref set) = self.domain_succinct
            && set.matches_domain(domain)
        {
            return true;
        }
        if !self.domain_trie.is_empty() && self.domain_trie.contains_normalized(domain) {
            return true;
        }
        if !self.domain_keywords.is_empty()
            && self
                .domain_keywords
                .iter()
                .any(|kw| domain.contains(kw.as_ref()))
        {
            return true;
        }
        if let Some(ref set) = self.domain_keyword_set
            && set.is_match(domain)
        {
            return true;
        }
        if let Some(ref re) = self.domain_regex
            && re.is_match(domain)
        {
            return true;
        }
        false
    }
}

#[inline]
fn match_port(port: u16, singles: &[u16], ranges: &[(u16, u16)]) -> bool {
    if singles.binary_search(&port).is_ok() {
        return true;
    }
    ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
}

// ============================================================================
// Sing-box SuccinctSet (LOUDS trie for domain + domain_suffix)
// ============================================================================

const SELECT_SAMPLE_SHIFT: u32 = 6;
const SELECT_SAMPLE: u32 = 1 << SELECT_SAMPLE_SHIFT; // 64

/// Sing-box `common/domain.SuccinctSet` (LOUDS bitmap trie).
///
/// Domains are stored in reverse byte order; a child edge with byte `0x01`
/// denotes a prefix wildcard (i.e. `domain_suffix` match).
struct SuccinctDomainSet {
    leaves: Box<[u64]>,
    label_bitmap: Box<[u64]>,
    labels: Box<[u8]>,
    /// Precomputed cumulative 1-bit counts per 64-bit word of `label_bitmap`.
    ones_prefix: Box<[u32]>,
    /// Sampled word index for every 64th 1-bit in `label_bitmap`, plus sentinel.
    select_table: Box<[u32]>,
    /// True when every node's outgoing edge bytes in `labels` are strictly sorted.
    labels_sorted: bool,
}

impl SuccinctDomainSet {
    fn new(leaves: Vec<u64>, label_bitmap: Vec<u64>, labels: Vec<u8>) -> Self {
        let mut ones_prefix = Vec::with_capacity(label_bitmap.len() + 1);
        let mut select_table = Vec::with_capacity(label_bitmap.len() / 2 + 2);
        let mut acc = 0u32;
        ones_prefix.push(0);
        for (w, &word) in label_bitmap.iter().enumerate() {
            acc = acc.saturating_add(word.count_ones());
            ones_prefix.push(acc);
            while (select_table.len() as u32).saturating_mul(SELECT_SAMPLE) < acc {
                select_table.push(w as u32);
            }
        }
        select_table.push(label_bitmap.len() as u32);

        // Verify once at load time whether every node's sibling edges are sorted
        // ascending (always true for sing-box encoders, guarded for synthetic inputs).
        let labels_sorted = Self::check_sorted(&label_bitmap, &labels);

        Self {
            leaves: leaves.into_boxed_slice(),
            label_bitmap: label_bitmap.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
            ones_prefix: ones_prefix.into_boxed_slice(),
            select_table: select_table.into_boxed_slice(),
            labels_sorted,
        }
    }

    fn check_sorted(label_bitmap: &[u64], labels: &[u8]) -> bool {
        let mut label_idx = 0usize;
        let mut prev: Option<u8> = None;
        for &word in label_bitmap {
            let mut bits = word;
            for _ in 0..64 {
                if (bits & 1) != 0 {
                    prev = None;
                } else {
                    if label_idx >= labels.len() {
                        return true;
                    }
                    let b = labels[label_idx];
                    if let Some(p) = prev
                        && b < p
                    {
                        return false;
                    }
                    prev = Some(b);
                    label_idx += 1;
                }
                bits >>= 1;
            }
        }
        true
    }

    #[inline]
    fn get_bit(words: &[u64], idx: usize) -> bool {
        let word = idx / 64;
        let bit = idx % 64;
        word < words.len() && ((words[word] >> bit) & 1) != 0
    }

    /// Branchless SWAR broadword `select64`: returns the bit index (`0..64`)
    /// of the `rem`-th (0-indexed) set bit in `word`.
    #[cfg_attr(
        all(target_arch = "x86_64", target_feature = "bmi2", not(test)),
        allow(dead_code)
    )]
    #[inline]
    fn select_in_word_swar(word: u64, rem: u32) -> usize {
        debug_assert!(rem < word.count_ones());
        // Parallel popcount in each byte lane (values in 0..=8).
        let s1 = word - ((word >> 1) & 0x5555_5555_5555_5555);
        let s2 = (s1 & 0x3333_3333_3333_3333) + ((s1 >> 2) & 0x3333_3333_3333_3333);
        let s3 = (s2 + (s2 >> 4)) & 0x0F0F_0F0F_0F0F_0F0F;
        // Cumulative byte popcounts in bytes 0..8 (max 64 <= 0x7F, no lane carry).
        let byte_sums = s3.wrapping_mul(0x0101_0101_0101_0101);
        // Find the first byte whose cumulative popcount >= rem + 1 (1..=64).
        let rank_rep = u64::from(rem + 1).wrapping_mul(0x0101_0101_0101_0101);
        let ge = ((byte_sums | 0x8080_8080_8080_8080) - rank_rep) & 0x8080_8080_8080_8080;
        let byte_shift = (ge.trailing_zeros() & !7) as usize;
        let prev = (((byte_sums << 8) >> byte_shift) & 0xFF) as u32;
        let mut r = rem - prev;
        let mut b = ((word >> byte_shift) & 0xFF) as u32;
        let mut bit = 0usize;
        let lo4 = (b & 0x0F).count_ones();
        let hi4 = u32::from(r >= lo4);
        r -= hi4 * lo4;
        b >>= hi4 * 4;
        bit += (hi4 as usize) * 4;
        let lo2 = (b & 0x03).count_ones();
        let hi2 = u32::from(r >= lo2);
        r -= hi2 * lo2;
        b >>= hi2 * 2;
        bit += (hi2 as usize) * 2;
        bit += usize::from(r >= (b & 1));
        byte_shift + bit
    }

    #[cfg(all(target_arch = "x86_64", not(target_feature = "bmi2")))]
    #[target_feature(enable = "bmi2")]
    unsafe fn select_in_word_bmi2(word: u64, rem: u32) -> usize {
        unsafe { std::arch::x86_64::_pdep_u64(1u64 << rem, word) }.trailing_zeros() as usize
    }

    /// Selects the `rem`-th (0-indexed) set bit in `word` in O(1) using BMI2
    /// `PDEP`+`TZCNT` on capable `x86_64` CPUs or branchless broadword SWAR elsewhere.
    #[inline]
    fn select_in_word(word: u64, rem: u32) -> usize {
        #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
        {
            debug_assert!(rem < word.count_ones());
            // SAFETY: `bmi2` is guaranteed at compile time.
            unsafe { std::arch::x86_64::_pdep_u64(1u64 << rem, word) }.trailing_zeros() as usize
        }
        #[cfg(all(target_arch = "x86_64", not(target_feature = "bmi2")))]
        {
            debug_assert!(rem < word.count_ones());
            if std::arch::is_x86_feature_detected!("bmi2") {
                // SAFETY: `bmi2` was verified at runtime above.
                unsafe { Self::select_in_word_bmi2(word, rem) }
            } else {
                Self::select_in_word_swar(word, rem)
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self::select_in_word_swar(word, rem)
        }
    }

    /// Returns the bit index of the `k`-th 1-bit (0-indexed) in `label_bitmap`.
    #[inline]
    fn select_one(&self, k: usize) -> Option<usize> {
        let target = u32::try_from(k).ok()?;
        let total_ones = *self.ones_prefix.last()?;
        if target >= total_ones {
            return None;
        }
        let bucket = (target >> SELECT_SAMPLE_SHIFT) as usize;
        let lo = self.select_table[bucket] as usize;
        let hi = (self.select_table[bucket + 1] as usize + 1).min(self.label_bitmap.len());
        let w = if hi - lo <= 8 {
            let mut cur = lo;
            while cur + 1 < hi && self.ones_prefix[cur + 1] <= target {
                cur += 1;
            }
            cur
        } else {
            let rel = self.ones_prefix[lo..=hi].partition_point(|&c| c <= target);
            lo + rel - 1
        };
        let rem = target - self.ones_prefix[w];
        Some(w * 64 + Self::select_in_word(self.label_bitmap[w], rem))
    }

    /// Counts consecutive `0`-bits starting at `bm_idx` in `label_bitmap`.
    #[inline]
    fn zero_run_len(&self, bm_idx: usize) -> usize {
        let mut w = bm_idx / 64;
        let bit = bm_idx % 64;
        if w >= self.label_bitmap.len() {
            return 0;
        }
        let first = self.label_bitmap[w] >> bit;
        if first != 0 {
            return first.trailing_zeros() as usize;
        }
        let mut count = 64 - bit;
        w += 1;
        while w < self.label_bitmap.len() {
            let word = self.label_bitmap[w];
            if word != 0 {
                return count + word.trailing_zeros() as usize;
            }
            count += 64;
            w += 1;
        }
        count
    }

    /// Returns `true` if `lower_domain` matches any exact domain or domain suffix
    /// encoded in this succinct trie.
    fn matches_domain(&self, lower_domain: &str) -> bool {
        if self.label_bitmap.is_empty() || lower_domain.is_empty() {
            return false;
        }
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;

        for b in lower_domain.bytes().rev() {
            let run = self.zero_run_len(bm_idx);
            if run == 0 {
                return false;
            }
            let label_start = bm_idx.saturating_sub(node_id);
            if label_start >= self.labels.len() {
                return false;
            }
            let truncated = label_start + run > self.labels.len();
            let label_end = (label_start + run).min(self.labels.len());
            let edges = &self.labels[label_start..label_end];

            let matched_offset = if self.labels_sorted {
                if edges.first() == Some(&0x01) {
                    // Prefix wildcard in reversed domain == suffix match.
                    return true;
                }
                if truncated {
                    return false;
                }
                if edges.len() <= 16 {
                    let mut found = None;
                    for (i, &edge) in edges.iter().enumerate() {
                        if edge == b {
                            found = Some(i);
                            break;
                        }
                        if edge > b {
                            break;
                        }
                    }
                    found
                } else {
                    edges.binary_search(&b).ok()
                }
            } else {
                let mut found = None;
                for (i, &edge) in edges.iter().enumerate() {
                    if edge == 0x01 {
                        return true;
                    }
                    if edge == b {
                        found = Some(i);
                    }
                }
                if truncated {
                    return false;
                }
                found
            };

            let Some(offset) = matched_offset else {
                return false;
            };
            node_id = label_start + offset + 1;
            let Some(one_pos) = self.select_one(node_id - 1) else {
                return false;
            };
            bm_idx = one_pos + 1;
        }

        if Self::get_bit(&self.leaves, node_id) {
            return true;
        }
        // Check if current node has a suffix-wildcard child (`0x01`) for apex match.
        let run = self.zero_run_len(bm_idx);
        if run == 0 {
            return false;
        }
        let label_start = bm_idx.saturating_sub(node_id);
        if label_start >= self.labels.len() {
            return false;
        }
        let label_end = (label_start + run).min(self.labels.len());
        let edges = &self.labels[label_start..label_end];
        if self.labels_sorted {
            edges.first() == Some(&0x01)
        } else {
            edges.contains(&0x01)
        }
    }
}

// ============================================================================
// Binary SRS reader & rule decoder
// ============================================================================

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        ensure!(self.pos < self.buf.len(), "unexpected EOF in SRS stream");
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_bool(&mut self) -> Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let bytes = self.read_exact(8)?;
        Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .context("SRS length arithmetic overflow")?;
        ensure!(end <= self.buf.len(), "unexpected EOF in SRS stream");
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut s = 0u32;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    bail!("uvarint overflow");
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7F) << s;
            s += 7;
        }
        bail!("uvarint too long")
    }

    fn read_string(&mut self) -> Result<String> {
        let len = usize::try_from(self.read_uvarint()?).context("SRS string length overflow")?;
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec()).context("invalid UTF-8 in SRS string")
    }

    fn read_string_list(&mut self) -> Result<Vec<String>> {
        let count = usize::try_from(self.read_uvarint()?).context("SRS list count overflow")?;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }
}

fn parse_headless_rule(reader: &mut BinReader<'_>, version: u8) -> Result<HeadlessRule> {
    let mode = reader.read_u8()?;
    match mode {
        RULE_TYPE_DEFAULT => parse_default_rule(reader, version).map(HeadlessRule::Default),
        RULE_TYPE_LOGICAL => parse_logical_rule(reader, version).map(HeadlessRule::Logical),
        other => bail!("unknown SRS rule type: {other}"),
    }
}

fn parse_logical_rule(reader: &mut BinReader<'_>, version: u8) -> Result<LogicalRule> {
    let mode = match reader.read_u8()? {
        LOGICAL_MODE_AND => LogicalMode::And,
        LOGICAL_MODE_OR => LogicalMode::Or,
        other => bail!("unknown SRS logical mode: {other}"),
    };
    let count = usize::try_from(reader.read_uvarint()?).context("SRS sub-rule count overflow")?;
    let mut rules = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        rules.push(parse_headless_rule(reader, version)?);
    }
    let invert = reader.read_bool()?;
    Ok(LogicalRule {
        mode,
        rules: rules.into_boxed_slice(),
        invert,
    })
}

fn parse_default_rule(reader: &mut BinReader<'_>, _version: u8) -> Result<DefaultRule> {
    let mut networks_raw: Vec<String> = Vec::new();
    let mut protocols: Vec<Box<str>> = Vec::new();
    let mut domain_succinct: Option<SuccinctDomainSet> = None;
    let mut domain_trie = DomainTrie::new();
    let mut domain_keywords: Vec<Box<str>> = Vec::new();
    let mut domain_regex_patterns: Vec<String> = Vec::new();
    let mut ip_builder = IpRangeSetBuilder::default();
    let mut src_ip_builder = IpRangeSetBuilder::default();
    let mut has_ip_cond = false;
    let mut has_source_ip_cond = false;
    let mut ports: Vec<u16> = Vec::new();
    let mut port_ranges: Vec<(u16, u16)> = Vec::new();
    let mut source_ports: Vec<u16> = Vec::new();
    let mut source_port_ranges: Vec<(u16, u16)> = Vec::new();
    let mut process_names: Vec<Box<str>> = Vec::new();
    let mut package_names: Vec<Box<str>> = Vec::new();

    loop {
        let item_type = reader.read_u8()?;
        match item_type {
            ITEM_FINAL => break,
            ITEM_QUERY_TYPE => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                for _ in 0..count {
                    let _ = reader.read_u16_be()?;
                }
            }
            ITEM_NETWORK => {
                networks_raw.extend(reader.read_string_list()?);
            }
            ITEM_DOMAIN => {
                let matcher_ver = reader.read_u8()?;
                match matcher_ver {
                    1 => {
                        domain_succinct = Some(read_succinct_set(reader)?);
                    }
                    // Fallback simple format: exact + suffix string lists (for synthetic / future encoders).
                    2 => {
                        for exact in reader.read_string_list()? {
                            let lower = exact.trim_end_matches('.').to_ascii_lowercase();
                            if is_indexable(&lower) {
                                domain_trie.insert_exact(&lower, ());
                            }
                        }
                        for suffix in reader.read_string_list()? {
                            let stripped = suffix
                                .strip_prefix('.')
                                .unwrap_or(&suffix)
                                .trim_end_matches('.')
                                .to_ascii_lowercase();
                            if is_indexable(&stripped) {
                                domain_trie.insert_suffix(&stripped, ());
                            }
                        }
                    }
                    other => bail!("unsupported SRS domain matcher version: {other}"),
                }
            }
            ITEM_DOMAIN_KEYWORD => {
                for kw in reader.read_string_list()? {
                    domain_keywords.push(kw.to_ascii_lowercase().into_boxed_str());
                }
            }
            ITEM_DOMAIN_REGEX => {
                domain_regex_patterns.extend(reader.read_string_list()?);
            }
            ITEM_SOURCE_IP_CIDR => {
                read_ip_set(reader, &mut src_ip_builder)?;
                has_source_ip_cond = true;
            }
            ITEM_IP_CIDR => {
                read_ip_set(reader, &mut ip_builder)?;
                has_ip_cond = true;
            }
            ITEM_SOURCE_PORT => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                for _ in 0..count {
                    source_ports.push(reader.read_u16_be()?);
                }
            }
            ITEM_SOURCE_PORT_RANGE => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                for _ in 0..count {
                    let lo = reader.read_u16_be()?;
                    let hi = reader.read_u16_be()?;
                    source_port_ranges.push((lo, hi));
                }
            }
            ITEM_PORT => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                for _ in 0..count {
                    ports.push(reader.read_u16_be()?);
                }
            }
            ITEM_PORT_RANGE => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                for _ in 0..count {
                    let lo = reader.read_u16_be()?;
                    let hi = reader.read_u16_be()?;
                    port_ranges.push((lo, hi));
                }
            }
            ITEM_PROCESS_NAME => {
                for s in reader.read_string_list()? {
                    process_names.push(s.into_boxed_str());
                }
            }
            ITEM_PROCESS_PATH | ITEM_WIFI_SSID | ITEM_WIFI_BSSID | ITEM_PROCESS_PATH_REGEX => {
                let _ = reader.read_string_list()?;
            }
            ITEM_PACKAGE_NAME => {
                for s in reader.read_string_list()? {
                    package_names.push(s.into_boxed_str());
                }
            }
            ITEM_ADGUARD_DOMAIN => {
                let _ver = reader.read_u8()?;
                let _ = read_succinct_set(reader)?;
            }
            ITEM_NETWORK_TYPE => {
                let count = usize::try_from(reader.read_uvarint()?)?;
                let _ = reader.read_exact(count)?;
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
            ITEM_PROTOCOL => {
                for s in reader.read_string_list()? {
                    protocols.push(s.into_boxed_str());
                }
            }
            other => bail!("unknown SRS rule item type: {other}"),
        }
    }

    let invert = reader.read_bool()?;
    domain_trie.seal();
    ports.sort_unstable();
    ports.dedup();
    source_ports.sort_unstable();
    source_ports.dedup();

    let (network_mask, other_networks) = compile_networks(networks_raw);
    let (domain_keywords, domain_keyword_set) = if domain_keywords.len() >= KEYWORD_REGEX_THRESHOLD
    {
        let escaped: Vec<String> = domain_keywords.iter().map(|k| regex::escape(k)).collect();
        (Box::default(), Some(RegexSet::new(&escaped)?))
    } else {
        (domain_keywords.into_boxed_slice(), None)
    };
    let domain_regex = (!domain_regex_patterns.is_empty())
        .then(|| RegexSet::new(&domain_regex_patterns))
        .transpose()
        .context("invalid regex in SRS domain_regex")?;

    let has_domain_cond = domain_succinct.is_some()
        || !domain_trie.is_empty()
        || !domain_keywords.is_empty()
        || domain_keyword_set.is_some()
        || domain_regex.is_some();
    let has_port_cond = !ports.is_empty() || !port_ranges.is_empty();
    let has_source_port_cond = !source_ports.is_empty() || !source_port_ranges.is_empty();

    Ok(DefaultRule {
        invert,
        network_mask,
        other_networks,
        protocols: protocols.into_boxed_slice(),
        domain_succinct,
        domain_trie,
        domain_keywords,
        domain_keyword_set,
        domain_regex,
        ip_cidr: ip_builder.build(),
        source_ip_cidr: src_ip_builder.build(),
        ports: ports.into_boxed_slice(),
        port_ranges: port_ranges.into_boxed_slice(),
        source_ports: source_ports.into_boxed_slice(),
        source_port_ranges: source_port_ranges.into_boxed_slice(),
        process_names: process_names.into_boxed_slice(),
        package_names: package_names.into_boxed_slice(),
        has_domain_cond,
        has_ip_cond,
        has_source_ip_cond,
        has_port_cond,
        has_source_port_cond,
    })
}

fn read_succinct_set(reader: &mut BinReader<'_>) -> Result<SuccinctDomainSet> {
    let leaves_len = usize::try_from(reader.read_uvarint()?)?;
    let mut leaves = Vec::with_capacity(leaves_len.min(4096));
    for _ in 0..leaves_len {
        leaves.push(reader.read_u64_be()?);
    }
    let bitmap_len = usize::try_from(reader.read_uvarint()?)?;
    let mut label_bitmap = Vec::with_capacity(bitmap_len.min(4096));
    for _ in 0..bitmap_len {
        label_bitmap.push(reader.read_u64_be()?);
    }
    let labels_len = usize::try_from(reader.read_uvarint()?)?;
    let labels = reader.read_exact(labels_len)?.to_vec();
    Ok(SuccinctDomainSet::new(leaves, label_bitmap, labels))
}

fn read_ip_set(reader: &mut BinReader<'_>, builder: &mut IpRangeSetBuilder) -> Result<()> {
    let version = reader.read_u8()?;
    ensure!(version == 1, "unsupported SRS IPSet version: {version}");
    let range_count = usize::try_from(reader.read_u64_be()?)?;
    for _ in 0..range_count {
        let from = read_ip_addr(reader)?;
        let to = read_ip_addr(reader)?;
        add_ip_range(builder, from, to)?;
    }
    Ok(())
}

fn read_ip_addr(reader: &mut BinReader<'_>) -> Result<IpAddr> {
    let len = usize::try_from(reader.read_uvarint()?)?;
    match len {
        4 => {
            let b = reader.read_exact(4)?;
            Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        }
        16 => {
            let b = reader.read_exact(16)?;
            Ok(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap())))
        }
        other => bail!("invalid IP address byte length in SRS IPSet: {other}"),
    }
}

/// Add an inclusive `[from, to]` IP range directly to `builder` without CIDR decomposition.
fn add_ip_range(builder: &mut IpRangeSetBuilder, from: IpAddr, to: IpAddr) -> Result<()> {
    match (from, to) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            let (start_u, end_u) = (u32::from(start), u32::from(end));
            ensure!(start_u <= end_u, "invalid IPv4 range in SRS IPSet");
            builder.add_v4_range(start_u, end_u);
            Ok(())
        }
        (IpAddr::V6(start), IpAddr::V6(end)) => {
            let (start_u, end_u) = (u128::from(start), u128::from(end));
            ensure!(start_u <= end_u, "invalid IPv6 range in SRS IPSet");
            builder.add_v6_range(start_u, end_u);
            Ok(())
        }
        _ => bail!("mismatched IP address families in SRS IPSet"),
    }
}

// ============================================================================
// Sing-box JSON "source" rule-set parser
// ============================================================================

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct OneOrMany<T>(#[serde(deserialize_with = "deserialize_one_or_many")] Vec<T>);

impl<T> Default for OneOrMany<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

fn deserialize_one_or_many<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper<T> {
        One(T),
        Many(Vec<T>),
    }
    match Helper::<T>::deserialize(deserializer)? {
        Helper::One(v) => Ok(vec![v]),
        Helper::Many(v) => Ok(v),
    }
}

#[derive(Deserialize)]
struct SourceRuleSet {
    #[serde(default)]
    version: Option<u8>,
    #[serde(default)]
    rules: Vec<SourceRule>,
}

#[derive(Deserialize)]
struct SourceRule {
    #[serde(rename = "type", default)]
    rule_type: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    rules: Vec<SourceRule>,
    #[serde(default)]
    invert: bool,
    #[serde(default)]
    domain: OneOrMany<String>,
    #[serde(default)]
    domain_suffix: OneOrMany<String>,
    #[serde(default)]
    domain_keyword: OneOrMany<String>,
    #[serde(default)]
    domain_regex: OneOrMany<String>,
    #[serde(default)]
    ip_cidr: OneOrMany<String>,
    #[serde(default)]
    source_ip_cidr: OneOrMany<String>,
    #[serde(default)]
    port: OneOrMany<u16>,
    #[serde(default)]
    port_range: OneOrMany<String>,
    #[serde(default)]
    source_port: OneOrMany<u16>,
    #[serde(default)]
    source_port_range: OneOrMany<String>,
    #[serde(default)]
    network: OneOrMany<String>,
    #[serde(default)]
    protocol: OneOrMany<String>,
    #[serde(default)]
    process_name: OneOrMany<String>,
    #[serde(default)]
    package_name: OneOrMany<String>,
}

fn parse_port_range_str(raw: &str) -> Result<(u16, u16)> {
    let (lo_s, hi_s) = raw
        .split_once(':')
        .with_context(|| format!("invalid port_range {raw:?}: expected \"start:end\""))?;
    let lo: u16 = if lo_s.is_empty() {
        0
    } else {
        lo_s.parse()
            .with_context(|| format!("invalid start port in port_range {raw:?}"))?
    };
    let hi: u16 = if hi_s.is_empty() {
        u16::MAX
    } else {
        hi_s.parse()
            .with_context(|| format!("invalid end port in port_range {raw:?}"))?
    };
    ensure!(lo <= hi, "invalid port_range {raw:?}: start > end");
    Ok((lo, hi))
}

fn compile_source_rule(raw: SourceRule) -> Result<HeadlessRule> {
    if raw
        .rule_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
    {
        let mode = match raw.mode.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("and") => LogicalMode::And,
            Some("or") => LogicalMode::Or,
            other => bail!("invalid logical rule mode: {other:?}"),
        };
        let mut sub_rules = Vec::with_capacity(raw.rules.len());
        for sub in raw.rules {
            sub_rules.push(compile_source_rule(sub)?);
        }
        return Ok(HeadlessRule::Logical(LogicalRule {
            mode,
            rules: sub_rules.into_boxed_slice(),
            invert: raw.invert,
        }));
    }

    let mut domain_trie = DomainTrie::new();
    for exact in raw.domain.0 {
        let lower = exact.trim_end_matches('.').to_ascii_lowercase();
        if is_indexable(&lower) {
            domain_trie.insert_exact(&lower, ());
        }
    }
    for suffix in raw.domain_suffix.0 {
        let stripped = suffix
            .strip_prefix('.')
            .unwrap_or(&suffix)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if is_indexable(&stripped) {
            domain_trie.insert_suffix(&stripped, ());
        }
    }
    domain_trie.seal();

    let domain_keywords: Vec<Box<str>> = raw
        .domain_keyword
        .0
        .into_iter()
        .map(|kw| kw.to_ascii_lowercase().into_boxed_str())
        .collect();
    let (domain_keywords, domain_keyword_set) = if domain_keywords.len() >= KEYWORD_REGEX_THRESHOLD
    {
        let escaped: Vec<String> = domain_keywords.iter().map(|k| regex::escape(k)).collect();
        (Box::default(), Some(RegexSet::new(&escaped)?))
    } else {
        (domain_keywords.into_boxed_slice(), None)
    };
    let domain_regex = (!raw.domain_regex.0.is_empty())
        .then(|| RegexSet::new(&raw.domain_regex.0))
        .transpose()
        .context("invalid regex in source rule-set domain_regex")?;

    let mut ip_builder = IpRangeSetBuilder::default();
    let has_ip_cond = !raw.ip_cidr.0.is_empty();
    for cidr in raw.ip_cidr.0 {
        let net: IpNet = cidr
            .parse()
            .with_context(|| format!("invalid ip_cidr {cidr:?} in source rule-set"))?;
        ip_builder.add(net);
    }

    let mut src_ip_builder = IpRangeSetBuilder::default();
    let has_source_ip_cond = !raw.source_ip_cidr.0.is_empty();
    for cidr in raw.source_ip_cidr.0 {
        let net: IpNet = cidr
            .parse()
            .with_context(|| format!("invalid source_ip_cidr {cidr:?} in source rule-set"))?;
        src_ip_builder.add(net);
    }

    let mut ports = raw.port.0;
    ports.sort_unstable();
    ports.dedup();
    let mut port_ranges = Vec::with_capacity(raw.port_range.0.len());
    for pr in raw.port_range.0 {
        port_ranges.push(parse_port_range_str(&pr)?);
    }

    let mut source_ports = raw.source_port.0;
    source_ports.sort_unstable();
    source_ports.dedup();
    let mut source_port_ranges = Vec::with_capacity(raw.source_port_range.0.len());
    for pr in raw.source_port_range.0 {
        source_port_ranges.push(parse_port_range_str(&pr)?);
    }

    let (network_mask, other_networks) = compile_networks(raw.network.0);
    let protocols: Vec<Box<str>> = raw
        .protocol
        .0
        .into_iter()
        .map(String::into_boxed_str)
        .collect();
    let process_names: Vec<Box<str>> = raw
        .process_name
        .0
        .into_iter()
        .map(String::into_boxed_str)
        .collect();
    let package_names: Vec<Box<str>> = raw
        .package_name
        .0
        .into_iter()
        .map(String::into_boxed_str)
        .collect();

    let has_domain_cond = !domain_trie.is_empty()
        || !domain_keywords.is_empty()
        || domain_keyword_set.is_some()
        || domain_regex.is_some();
    let has_port_cond = !ports.is_empty() || !port_ranges.is_empty();
    let has_source_port_cond = !source_ports.is_empty() || !source_port_ranges.is_empty();

    Ok(HeadlessRule::Default(DefaultRule {
        invert: raw.invert,
        network_mask,
        other_networks,
        protocols: protocols.into_boxed_slice(),
        domain_succinct: None,
        domain_trie,
        domain_keywords,
        domain_keyword_set,
        domain_regex,
        ip_cidr: ip_builder.build(),
        source_ip_cidr: src_ip_builder.build(),
        ports: ports.into_boxed_slice(),
        port_ranges: port_ranges.into_boxed_slice(),
        source_ports: source_ports.into_boxed_slice(),
        source_port_ranges: source_port_ranges.into_boxed_slice(),
        process_names: process_names.into_boxed_slice(),
        package_names: package_names.into_boxed_slice(),
        has_domain_cond,
        has_ip_cond,
        has_source_ip_cond,
        has_port_cond,
        has_source_port_cond,
    }))
}

// ============================================================================
// RuleSetManager: local files, remote HTTP(S) URLs, ETag cache, atomic swap
// ============================================================================

/// Outcome of a single [`RuleSetManager::update_one`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    Updated,
    NotModified,
}

static NEXT_RULE_SET_ENTRY_ID: AtomicU64 = AtomicU64::new(1);

const TLS_RULE_SET_SETS: usize = 64;
const TLS_RULE_SET_MASK: usize = TLS_RULE_SET_SETS - 1;

struct CachedRuleSet {
    entry_id: u64,
    generation: u64,
    rule_set: Arc<RuleSet>,
}

type TlsRuleSetCache = Box<[[Option<CachedRuleSet>; 2]; TLS_RULE_SET_SETS]>;

thread_local! {
    static TLS_RULE_SET_CACHE: RefCell<Option<TlsRuleSetCache>> =
        const { RefCell::new(None) };
}

pub(crate) struct RuleSetEntry {
    id: u64,
    generation: AtomicU64,
    config: RuleSetConfig,
    current: RwLock<Arc<RuleSet>>,
    etag: AsyncMutex<Option<String>>,
    update_interval: Duration,
}

impl RuleSetEntry {
    fn new(config: RuleSetConfig, initial: Arc<RuleSet>, update_interval: Duration) -> Self {
        Self {
            id: NEXT_RULE_SET_ENTRY_ID.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(1),
            config,
            current: RwLock::new(initial),
            etag: AsyncMutex::new(None),
            update_interval,
        }
    }

    fn swap(&self, new_set: Arc<RuleSet>) {
        let mut guard = self.current.write().unwrap_or_else(|e| e.into_inner());
        *guard = new_set;
        // Release while holding write lock so any reader observing the incremented generation
        // sees the newly swapped RuleSet when refreshing under the read lock.
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn load(&self) -> Arc<RuleSet> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[cold]
    fn load_with_generation(&self) -> (Arc<RuleSet>, u64) {
        let guard = self.current.read().unwrap_or_else(|e| e.into_inner());
        let generation = self.generation.load(Ordering::Acquire);
        (Arc::clone(&*guard), generation)
    }

    /// Evaluates `query` via a generation-guarded 2-way set-associative thread-local
    /// cache, avoiding per-connection `RwLock::read()`, `Arc` refcount contention,
    /// and mod-64 direct-mapped conflict thrashing.
    #[inline]
    pub(crate) fn matches(&self, query: &SrsQuery<'_>) -> bool {
        let generation = self.generation.load(Ordering::Acquire);
        let set_idx = (self.id as usize) & TLS_RULE_SET_MASK;
        TLS_RULE_SET_CACHE.with(|cell| {
            let Ok(mut cache_opt) = cell.try_borrow_mut() else {
                let guard = self.current.read().unwrap_or_else(|e| e.into_inner());
                return guard.matches(query);
            };
            let sets = cache_opt
                .get_or_insert_with(|| Box::new([const { [None, None] }; TLS_RULE_SET_SETS]));
            let ways = &mut sets[set_idx];
            if let Some(entry) = ways[0].as_mut()
                && entry.entry_id == self.id
            {
                if entry.generation != generation {
                    let (rule_set, fresh_generation) = self.load_with_generation();
                    entry.generation = fresh_generation;
                    entry.rule_set = rule_set;
                }
                return entry.rule_set.matches(query);
            }
            if let Some(entry) = ways[1].as_mut()
                && entry.entry_id == self.id
            {
                if entry.generation != generation {
                    let (rule_set, fresh_generation) = self.load_with_generation();
                    entry.generation = fresh_generation;
                    entry.rule_set = rule_set;
                }
                ways.swap(0, 1);
                return ways[0].as_ref().unwrap().rule_set.matches(query);
            }
            let (rule_set, fresh_generation) = self.load_with_generation();
            ways.swap(0, 1);
            ways[0] = Some(CachedRuleSet {
                entry_id: self.id,
                generation: fresh_generation,
                rule_set,
            });
            ways[0].as_ref().unwrap().rule_set.matches(query)
        })
    }
}

/// Manages named `.srs` rule-sets with atomic hot-swap and background URL auto-updates.
#[derive(Default)]
pub struct RuleSetManager {
    entries: RwLock<HashMap<String, Arc<RuleSetEntry>>>,
}

impl RuleSetManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize a `RuleSetManager` from a list of [`RuleSetConfig`] entries.
    ///
    /// - Local rule-sets are loaded immediately from `path`.
    /// - Remote rule-sets load from `path` (if provided and already cached on disk),
    ///   otherwise start empty until [`Self::update_one`] or [`Self::start_background_updater`]
    ///   fetches them.
    pub fn load_configs(configs: Vec<RuleSetConfig>) -> Result<Arc<Self>> {
        let mut map = HashMap::with_capacity(configs.len());
        for cfg in configs {
            ensure!(!cfg.tag.is_empty(), "rule-set tag must not be empty");
            ensure!(
                cfg.format.eq_ignore_ascii_case("binary")
                    || cfg.format.eq_ignore_ascii_case("source"),
                "unsupported rule-set format {:?}; expected \"binary\" (.srs) or \"source\" (.json)",
                cfg.format
            );
            let update_interval = match cfg.update_interval.as_deref() {
                Some(raw) => parse_duration_str(raw)?,
                None => DEFAULT_UPDATE_INTERVAL,
            };
            let initial = match cfg.kind {
                RuleSetKind::Local => {
                    let path = cfg
                        .path
                        .as_deref()
                        .with_context(|| format!("local rule-set {:?} missing path", cfg.tag))?;
                    Arc::new(RuleSet::from_file_with_format(
                        Path::new(path),
                        &cfg.format,
                    )?)
                }
                RuleSetKind::Remote => {
                    ensure!(
                        cfg.url.as_deref().is_some_and(|u| !u.is_empty()),
                        "remote rule-set {:?} missing url",
                        cfg.tag
                    );
                    if let Some(cache_path) = cfg.path.as_deref()
                        && Path::new(cache_path).exists()
                    {
                        match RuleSet::from_file_with_format(Path::new(cache_path), &cfg.format) {
                            Ok(rs) => Arc::new(rs),
                            Err(_) => Arc::new(RuleSet::default()),
                        }
                    } else {
                        Arc::new(RuleSet::default())
                    }
                }
            };
            let tag = cfg.tag.clone();
            map.insert(
                tag,
                Arc::new(RuleSetEntry::new(cfg, initial, update_interval)),
            );
        }
        Ok(Arc::new(Self {
            entries: RwLock::new(map),
        }))
    }

    /// Programmatically insert or replace a rule-set under `tag` (atomic swap).
    pub fn insert(&self, tag: impl Into<String>, rule_set: Arc<RuleSet>) {
        let tag = tag.into();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&tag) {
            entry.swap(rule_set);
        } else {
            guard.insert(
                tag.clone(),
                Arc::new(RuleSetEntry::new(
                    RuleSetConfig {
                        tag,
                        kind: RuleSetKind::Local,
                        format: default_format(),
                        ..RuleSetConfig::default()
                    },
                    rule_set,
                    DEFAULT_UPDATE_INTERVAL,
                )),
            );
        }
    }

    /// Resolve a direct handle to the entry for `tag` (used at rule compile time
    /// to avoid per-packet `RwLock` + `HashMap` lookups).
    pub(crate) fn entry(&self, tag: &str) -> Option<Arc<RuleSetEntry>> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.get(tag).cloned()
    }

    /// Fetch a snapshot of the compiled [`RuleSet`] for `tag`.
    #[inline]
    pub fn get(&self, tag: &str) -> Option<Arc<RuleSet>> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.get(tag).map(|e| e.load())
    }

    /// Evaluate `query` against the rule-set named `tag`.
    #[inline]
    pub fn matches(&self, tag: &str, query: &SrsQuery<'_>) -> bool {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.get(tag).is_some_and(|e| e.matches(query))
    }

    /// Reload a single rule-set (from disk for `Local`, or HTTP(S) GET with
    /// `If-None-Match` for `Remote`) and atomically swap it in.
    pub async fn update_one(&self, tag: &str) -> Result<UpdateStatus> {
        let entry = {
            let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
            guard
                .get(tag)
                .cloned()
                .with_context(|| format!("unknown rule-set tag: {tag}"))?
        };
        match entry.config.kind {
            RuleSetKind::Local => {
                let path = entry
                    .config
                    .path
                    .as_deref()
                    .with_context(|| format!("local rule-set {tag:?} missing path"))?;
                let path_buf = PathBuf::from(path);
                let format = entry.config.format.clone();
                let parsed = tokio::task::spawn_blocking(move || {
                    RuleSet::from_file_with_format(&path_buf, &format)
                })
                .await
                .context("rule-set reload task panicked")??;
                entry.swap(Arc::new(parsed));
                Ok(UpdateStatus::Updated)
            }
            RuleSetKind::Remote => {
                let url = entry
                    .config
                    .url
                    .as_deref()
                    .with_context(|| format!("remote rule-set {tag:?} missing url"))?;
                let prev_etag = entry.etag.lock().await.clone();
                let resp = fetch_http_bytes(url, prev_etag.as_deref()).await?;
                match resp {
                    HttpFetchResult::NotModified => Ok(UpdateStatus::NotModified),
                    HttpFetchResult::Body { bytes, etag } => {
                        let format = entry.config.format.clone();
                        let tag_owned = tag.to_owned();
                        let (parsed, bytes) = tokio::task::spawn_blocking(move || {
                            let parsed = RuleSet::from_bytes_with_format(&bytes, &format)
                                .with_context(|| format!("parse remote rule-set {tag_owned:?}"))?;
                            Ok::<_, anyhow::Error>((parsed, bytes))
                        })
                        .await
                        .context("remote rule-set parse task panicked")??;
                        if let Some(cache_path) = entry.config.path.as_deref() {
                            let _ = tokio::fs::write(cache_path, &bytes).await;
                        }
                        entry.swap(Arc::new(parsed));
                        *entry.etag.lock().await = etag;
                        Ok(UpdateStatus::Updated)
                    }
                }
            }
        }
    }

    /// Returns `true` if at least one remote `.srs` rule-set is configured.
    pub fn has_remote(&self) -> bool {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|e| e.config.kind == RuleSetKind::Remote)
    }

    /// Spawn a background task that performs an initial fetch for all remote
    /// rule-sets and periodically refreshes each one according to its `update_interval`.
    /// Returns `None` when no remote rule-sets are configured.
    ///
    /// Child updater tasks live in a `JoinSet` holding `Weak<RuleSetManager>`, so
    /// aborting or signalling shutdown cancels all child tasks immediately and never
    /// pins dropped `RuleSetManager` instances.
    pub fn start_background_updater_with_shutdown(
        self: &Arc<Self>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let remote_targets: Vec<(String, Duration)> = {
            let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .filter(|e| e.config.kind == RuleSetKind::Remote)
                .map(|e| (e.config.tag.clone(), e.update_interval))
                .collect()
        };
        if remote_targets.is_empty() {
            return None;
        }
        let weak_manager = Arc::downgrade(self);
        Some(tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            for (tag, interval) in remote_targets {
                let weak_mgr = weak_manager.clone();
                let mut rx = shutdown.clone();
                tasks.spawn(async move {
                    if *rx.borrow() {
                        return;
                    }
                    // Initial fetch on startup, cancellable on shutdown;
                    // scope strong Arc so it is never held across sleeps.
                    {
                        let Some(mgr) = weak_mgr.upgrade() else {
                            return;
                        };
                        tokio::select! {
                            biased;
                            res = rx.changed() => {
                                if res.is_err() || *rx.borrow() {
                                    return;
                                }
                            }
                            res = mgr.update_one(&tag) => {
                                if let Err(err) = res {
                                    crate::log::warn(
                                        "app/srs",
                                        &format!("initial rule-set update failed for {tag}: {err:#}"),
                                    );
                                }
                            }
                        }
                    }
                    let period = interval.max(Duration::from_secs(60));
                    let mut ticker = tokio::time::interval(period);
                    ticker.tick().await; // consume immediate tick
                    loop {
                        tokio::select! {
                            biased;
                            res = rx.changed() => {
                                if res.is_err() || *rx.borrow() {
                                    return;
                                }
                            }
                            _ = ticker.tick() => {
                                let Some(mgr) = weak_mgr.upgrade() else {
                                    return;
                                };
                                tokio::select! {
                                    biased;
                                    res = rx.changed() => {
                                        if res.is_err() || *rx.borrow() {
                                            return;
                                        }
                                    }
                                    res = mgr.update_one(&tag) => {
                                        if let Err(err) = res {
                                            crate::log::warn(
                                                "app/srs",
                                                &format!("periodic rule-set update failed for {tag}: {err:#}"),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
            while tasks.join_next().await.is_some() {}
        }))
    }

    /// Spawn a background task that performs an initial fetch for all remote
    /// rule-sets and periodically refreshes each one according to its `update_interval`.
    #[allow(dead_code)]
    pub fn start_background_updater(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        match self.start_background_updater_with_shutdown(rx) {
            Some(handle) => tokio::spawn(async move {
                let _keep_tx_alive = tx;
                let _ = handle.await;
            }),
            None => tokio::spawn(async {}),
        }
    }
}

// ============================================================================
// Minimal HTTP(S) client with ETag / If-None-Match support
// ============================================================================

enum HttpFetchResult {
    NotModified,
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
}

fn srs_tls_config() -> Result<Arc<ClientConfig>> {
    static TLS_CACHE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(cached) = TLS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let roots = Arc::new(crate::dns::system_roots()?);
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    let arc = Arc::new(config);
    let _ = TLS_CACHE.set(Arc::clone(&arc));
    Ok(arc)
}

fn parse_http_url(raw: &str) -> Result<(bool, String, u16, String, String)> {
    ensure!(
        !raw.contains(['\r', '\n']) && !raw.chars().any(char::is_whitespace),
        "SRS url must not contain whitespace or control characters"
    );
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("SRS url must start with http:// or https://");
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_owned()
            };
            (auth, path)
        }
        None => (rest, "/".to_owned()),
    };
    ensure!(!authority.is_empty(), "SRS url missing authority");
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .context("unterminated IPv6 host in SRS url")?;
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port in SRS url")?
        } else {
            bail!("invalid authority in SRS url");
        };
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid port in SRS url")?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    let host_header = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((https, host, port, host_header, path))
}

async fn fetch_http_bytes(url: &str, if_none_match: Option<&str>) -> Result<HttpFetchResult> {
    tokio::time::timeout(HTTP_TIMEOUT, fetch_http_bytes_inner(url, if_none_match))
        .await
        .context("SRS HTTP download timed out")?
}

async fn fetch_http_bytes_inner(url: &str, if_none_match: Option<&str>) -> Result<HttpFetchResult> {
    let (https, host, port, host_header, path) = parse_http_url(url)?;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: xrust-srs/1.0\r\nConnection: close\r\n"
    );
    if let Some(etag) = if_none_match {
        req.push_str(&format!("If-None-Match: {etag}\r\n"));
    }
    req.push_str("\r\n");

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("connect to {host}:{port}"))?;

    let max_read = MAX_DECOMPRESSED_BYTES as u64 + 1;
    let mut raw_resp = Vec::new();
    if https {
        let tls_cfg = srs_tls_config()?;
        let server_name =
            ServerName::try_from(host.clone()).context("invalid TLS server name for SRS url")?;
        let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        tls.take(max_read).read_to_end(&mut raw_resp).await?;
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        tcp.flush().await?;
        tcp.take(max_read).read_to_end(&mut raw_resp).await?;
    }
    ensure!(
        raw_resp.len() <= MAX_DECOMPRESSED_BYTES,
        "SRS HTTP response exceeds maximum allowed size ({MAX_DECOMPRESSED_BYTES} bytes)"
    );

    let header_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response: missing header terminator")?;
    let header_str =
        std::str::from_utf8(&raw_resp[..header_end]).context("non-UTF8 HTTP response headers")?;
    let body_raw = &raw_resp[header_end + 4..];

    let mut lines = header_str.lines();
    let status_line = lines.next().context("empty HTTP response")?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;

    let mut etag: Option<String> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("etag") {
                etag = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if status_code == 304 {
        return Ok(HttpFetchResult::NotModified);
    }
    ensure!(
        (200..300).contains(&status_code),
        "SRS HTTP download returned status {status_code}"
    );
    let bytes = if chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpFetchResult::Body { bytes, etag })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("malformed chunked HTTP body")?;
        let size_str = std::str::from_utf8(&input[..crlf])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("invalid chunk size")?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        ensure!(input.len() >= size + 2, "truncated HTTP chunk");
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust RFC 1950 (zlib) + RFC 1951 (DEFLATE) decompressor
// ============================================================================

fn zlib_decompress(input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    ensure!(input.len() >= 6, "zlib stream too short");
    let cmf = input[0];
    let flg = input[1];
    ensure!(cmf & 0x0F == 8, "unsupported zlib compression method");
    ensure!(
        ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0,
        "invalid zlib header checksum"
    );
    ensure!(flg & 0x20 == 0, "zlib preset dictionary is not supported");

    let deflate_data = &input[2..input.len() - 4];
    let expected_adler = u32::from_be_bytes(input[input.len() - 4..].try_into().unwrap());
    let output = inflate_deflate(deflate_data, max_output)?;
    let actual_adler = adler32(&output);
    ensure!(
        actual_adler == expected_adler,
        "zlib Adler-32 checksum mismatch (expected {expected_adler:#010x}, got {actual_adler:#010x})"
    );
    Ok(output)
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    // Largest n where 255*n*(n+1)/2 + (n+1)*(MOD_ADLER-1) <= u32::MAX.
    const NMAX: usize = 5552;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(NMAX) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD_ADLER;
        b %= MOD_ADLER;
    }
    (b << 16) | a
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.bit_count <= 32 && self.byte_pos + 4 <= self.data.len() {
            let word = u32::from_le_bytes([
                self.data[self.byte_pos],
                self.data[self.byte_pos + 1],
                self.data[self.byte_pos + 2],
                self.data[self.byte_pos + 3],
            ]);
            self.bit_buf |= u64::from(word) << self.bit_count;
            self.byte_pos += 4;
            self.bit_count += 32;
        }
        while self.bit_count <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn consume(&mut self, n: u32) {
        self.bit_buf >>= n;
        self.bit_count -= n;
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_count < n {
            self.refill();
            ensure!(self.bit_count >= n, "unexpected EOF in DEFLATE stream");
        }
        let val = (self.bit_buf as u32) & ((1u32 << n) - 1);
        self.consume(n);
        Ok(val)
    }

    fn align_byte_and_rewind(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos -= buffered_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_aligned_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .byte_pos
            .checked_add(len)
            .context("DEFLATE stored block overflow")?;
        ensure!(end <= self.data.len(), "unexpected EOF in DEFLATE stream");
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }
}

const HUFFMAN_FAST_BITS: u32 = 9;
const HUFFMAN_FAST_SIZE: usize = 1 << HUFFMAN_FAST_BITS;
const HUFFMAN_FAST_MASK: usize = HUFFMAN_FAST_SIZE - 1;

struct HuffmanTree {
    /// 9-bit LSB-first fast lookup table: `(symbol << 4) | bit_len`, or `0` for len > 9 / invalid.
    fast: [u16; HUFFMAN_FAST_SIZE],
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            ensure!(len <= 15, "Huffman code length > 15");
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total += counts[bits];
        }
        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        for bits in 1..=15 {
            code = code
                .checked_add(counts[bits - 1])
                .context("Huffman code overflow")?
                << 1;
            next_code[bits] = code;
        }
        let mut symbols = vec![0u16; total as usize];
        let mut fast = [0u16; HUFFMAN_FAST_SIZE];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let l = len as usize;
                let idx = offsets[l] as usize;
                symbols[idx] = sym as u16;
                offsets[l] += 1;

                let c = next_code[l];
                ensure!(u32::from(c) < (1u32 << len), "oversubscribed Huffman tree");
                next_code[l] = c + 1;

                if u32::from(len) <= HUFFMAN_FAST_BITS {
                    let rev = (c.reverse_bits() >> (16 - len)) as usize;
                    let entry = ((sym as u16) << 4) | u16::from(len);
                    let step = 1usize << len;
                    let mut slot = rev;
                    while slot < HUFFMAN_FAST_SIZE {
                        fast[slot] = entry;
                        slot += step;
                    }
                }
            }
        }
        Ok(Self {
            fast,
            counts,
            symbols,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        if reader.bit_count < 15 {
            reader.refill();
        }
        let entry = self.fast[(reader.bit_buf as usize) & HUFFMAN_FAST_MASK];
        if entry != 0 {
            let len = u32::from(entry & 0x0F);
            ensure!(reader.bit_count >= len, "unexpected EOF in DEFLATE stream");
            reader.consume(len);
            return Ok(entry >> 4);
        }
        self.decode_slow(reader)
    }

    #[cold]
    fn decode_slow(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        bail!("invalid Huffman code in DEFLATE stream")
    }
}

fn fixed_huffman_trees() -> Result<(HuffmanTree, HuffmanTree)> {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[0..144].fill(8);
    lit_lengths[144..256].fill(9);
    lit_lengths[256..280].fill(7);
    lit_lengths[280..288].fill(8);
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn decode_dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree)> {
    const CODE_LEN_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    ensure!(hlit <= 286 && hdist <= 30, "invalid dynamic Huffman header");

    let mut code_lengths = [0u8; 19];
    for i in 0..hclen {
        code_lengths[CODE_LEN_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let code_tree = HuffmanTree::from_lengths(&code_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = code_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let repeat = reader.read_bits(2)? as usize + 3;
                let prev = *lengths.last().context("invalid repeat code 16")?;
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => bail!("invalid code length symbol: {sym}"),
        }
    }
    ensure!(lengths.len() == total, "dynamic Huffman length overrun");
    Ok((
        HuffmanTree::from_lengths(&lengths[..hlit])?,
        HuffmanTree::from_lengths(&lengths[hlit..])?,
    ))
}

fn inflate_deflate(input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut reader = BitReader::new(input);
    let mut out = Vec::with_capacity(input.len().saturating_mul(3).min(max_output));
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte_and_rewind();
                let hdr = reader.read_aligned_slice(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                ensure!(len == !nlen, "invalid stored DEFLATE block length");
                let len = usize::from(len);
                ensure!(
                    out.len() + len <= max_output,
                    "SRS decompressed size exceeds limit"
                );
                let block = reader.read_aligned_slice(len)?;
                out.extend_from_slice(block);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_huffman_trees()?
                } else {
                    decode_dynamic_trees(&mut reader)?
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    if sym < 256 {
                        ensure!(
                            out.len() < max_output,
                            "SRS decompressed size exceeds limit"
                        );
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let len_idx = (sym - 257) as usize;
                        ensure!(len_idx < LEN_BASE.len(), "invalid DEFLATE length symbol");
                        let length = usize::from(LEN_BASE[len_idx])
                            + reader.read_bits(LEN_EXTRA[len_idx])? as usize;
                        let dist_sym = dist_tree.decode(&mut reader)? as usize;
                        ensure!(
                            dist_sym < DIST_BASE.len(),
                            "invalid DEFLATE distance symbol"
                        );
                        let distance = usize::from(DIST_BASE[dist_sym])
                            + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                        ensure!(distance <= out.len(), "DEFLATE distance exceeds output");
                        ensure!(
                            out.len() + length <= max_output,
                            "SRS decompressed size exceeds limit"
                        );
                        let start = out.len() - distance;
                        if distance >= length {
                            out.extend_from_within(start..start + length);
                        } else if distance == 1 {
                            let b = out[start];
                            out.resize(out.len() + length, b);
                        } else {
                            out.reserve(length);
                            let mut rem = length;
                            while rem > 0 {
                                let chunk = rem.min(out.len() - start);
                                out.extend_from_within(start..start + chunk);
                                rem -= chunk;
                            }
                        }
                    }
                }
            }
            _ => bail!("invalid DEFLATE block type: {btype}"),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal RFC 1950 zlib encoder using uncompressed DEFLATE blocks (for synthetic SRS tests).
    fn zlib_compress_stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 16);
        // CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits valid, no dict)
        out.push(0x78);
        out.push(0x01);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(65535).collect()
        };
        for (i, chunk) in chunks.iter().enumerate() {
            let is_final = i + 1 == chunks.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn write_uvarint(buf: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        buf.push(v as u8);
    }

    fn write_str(buf: &mut Vec<u8>, s: &str) {
        write_uvarint(buf, s.len() as u64);
        buf.extend_from_slice(s.as_bytes());
    }

    fn write_str_list(buf: &mut Vec<u8>, items: &[&str]) {
        write_uvarint(buf, items.len() as u64);
        for item in items {
            write_str(buf, item);
        }
    }

    fn write_ip_set(buf: &mut Vec<u8>, ranges: &[(IpAddr, IpAddr)]) {
        buf.push(1); // IPSet version 1
        buf.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
        for &(from, to) in ranges {
            match from {
                IpAddr::V4(v4) => {
                    write_uvarint(buf, 4);
                    buf.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    write_uvarint(buf, 16);
                    buf.extend_from_slice(&v6.octets());
                }
            }
            match to {
                IpAddr::V4(v4) => {
                    write_uvarint(buf, 4);
                    buf.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    write_uvarint(buf, 16);
                    buf.extend_from_slice(&v6.octets());
                }
            }
        }
    }

    fn wrap_srs(version: u8, payload: &[u8]) -> Vec<u8> {
        let mut srs = Vec::new();
        srs.extend_from_slice(&SRS_MAGIC);
        srs.push(version);
        srs.extend_from_slice(&zlib_compress_stored(payload));
        srs
    }

    #[test]
    fn decode_and_match_domain_ip_port_rule() {
        let mut payload = Vec::new();
        write_uvarint(&mut payload, 1); // 1 rule
        payload.push(RULE_TYPE_DEFAULT);

        // Domain matcher (v2 simple format: exact + suffix)
        payload.push(ITEM_DOMAIN);
        payload.push(2);
        write_str_list(&mut payload, &["exact.example.com"]);
        write_str_list(&mut payload, &["google.com"]);

        // Domain keyword
        payload.push(ITEM_DOMAIN_KEYWORD);
        write_str_list(&mut payload, &["openai"]);

        // Domain regex
        payload.push(ITEM_DOMAIN_REGEX);
        write_str_list(&mut payload, &[r"^cdn[0-9]+\.test\.org$"]);

        // IP CIDR: 10.0.0.0/8
        payload.push(ITEM_IP_CIDR);
        write_ip_set(
            &mut payload,
            &[(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255)),
            )],
        );

        // Port 443 and range 8000-8080
        payload.push(ITEM_PORT);
        write_uvarint(&mut payload, 1);
        payload.extend_from_slice(&443u16.to_be_bytes());

        payload.push(ITEM_PORT_RANGE);
        write_uvarint(&mut payload, 1);
        payload.extend_from_slice(&8000u16.to_be_bytes());
        payload.extend_from_slice(&8080u16.to_be_bytes());

        // Network: tcp
        payload.push(ITEM_NETWORK);
        write_str_list(&mut payload, &["tcp"]);

        payload.push(ITEM_FINAL);
        payload.push(0); // invert = false

        let raw = wrap_srs(2, &payload);
        let rs = RuleSet::from_srs_bytes(&raw).unwrap();
        assert_eq!(rs.version(), 2);
        assert_eq!(rs.rule_count(), 1);

        // All conditions satisfied
        assert!(rs.matches(&SrsQuery {
            domain: Some("www.google.com"),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            dst_port: 443,
            network: "tcp",
            ..SrsQuery::default()
        }));
        assert!(rs.matches(&SrsQuery {
            domain: Some("cdn42.test.org"),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            dst_port: 8042,
            network: "tcp",
            ..SrsQuery::default()
        }));
        // Wrong network
        assert!(!rs.matches(&SrsQuery {
            domain: Some("www.google.com"),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            dst_port: 443,
            network: "udp",
            ..SrsQuery::default()
        }));
        // Wrong port
        assert!(!rs.matches(&SrsQuery {
            domain: Some("exact.example.com"),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            dst_port: 80,
            network: "tcp",
            ..SrsQuery::default()
        }));
    }

    #[test]
    fn decode_and_match_logical_and_or_invert() {
        let mut payload = Vec::new();
        write_uvarint(&mut payload, 1); // 1 top-level logical rule
        payload.push(RULE_TYPE_LOGICAL);
        payload.push(LOGICAL_MODE_AND);
        write_uvarint(&mut payload, 2); // 2 sub-rules

        // Sub-rule 1: domain keyword "video"
        payload.push(RULE_TYPE_DEFAULT);
        payload.push(ITEM_DOMAIN_KEYWORD);
        write_str_list(&mut payload, &["video"]);
        payload.push(ITEM_FINAL);
        payload.push(0);

        // Sub-rule 2: NOT port 80 (inverted)
        payload.push(RULE_TYPE_DEFAULT);
        payload.push(ITEM_PORT);
        write_uvarint(&mut payload, 1);
        payload.extend_from_slice(&80u16.to_be_bytes());
        payload.push(ITEM_FINAL);
        payload.push(1); // invert = true

        payload.push(0); // outer invert = false

        let rs = RuleSet::from_srs_bytes(&wrap_srs(3, &payload)).unwrap();
        assert!(rs.matches(&SrsQuery {
            domain: Some("stream.video.net"),
            dst_port: 443,
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            domain: Some("stream.video.net"),
            dst_port: 80,
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            domain: Some("other.net"),
            dst_port: 443,
            ..SrsQuery::default()
        }));
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        assert!(RuleSet::from_srs_bytes(b"BAD\x01").is_err());
        assert!(RuleSet::from_srs_bytes(b"SRS\x09\x78\x01").is_err());
    }

    #[test]
    fn manager_atomic_swap_and_local_reload() {
        let dir = std::env::temp_dir().join(format!("xrust-srs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.srs");

        // Version A: matches keyword "alpha"
        let mut p1 = Vec::new();
        write_uvarint(&mut p1, 1);
        p1.push(RULE_TYPE_DEFAULT);
        p1.push(ITEM_DOMAIN_KEYWORD);
        write_str_list(&mut p1, &["alpha"]);
        p1.push(ITEM_FINAL);
        p1.push(0);
        std::fs::write(&file, wrap_srs(1, &p1)).unwrap();

        let mgr = RuleSetManager::load_configs(vec![RuleSetConfig {
            tag: "demo".into(),
            kind: RuleSetKind::Local,
            format: "binary".into(),
            path: Some(file.to_string_lossy().into_owned()),
            ..RuleSetConfig::default()
        }])
        .unwrap();

        assert!(mgr.matches(
            "demo",
            &SrsQuery {
                domain: Some("alpha.example.com"),
                ..SrsQuery::default()
            }
        ));
        assert!(!mgr.matches(
            "demo",
            &SrsQuery {
                domain: Some("beta.example.com"),
                ..SrsQuery::default()
            }
        ));

        // Atomic swap via insert: matches keyword "beta"
        let mut p2 = Vec::new();
        write_uvarint(&mut p2, 1);
        p2.push(RULE_TYPE_DEFAULT);
        p2.push(ITEM_DOMAIN_KEYWORD);
        write_str_list(&mut p2, &["beta"]);
        p2.push(ITEM_FINAL);
        p2.push(0);
        let rs2 = Arc::new(RuleSet::from_srs_bytes(&wrap_srs(1, &p2)).unwrap());
        mgr.insert("demo", rs2);

        assert!(!mgr.matches(
            "demo",
            &SrsQuery {
                domain: Some("alpha.example.com"),
                ..SrsQuery::default()
            }
        ));
        assert!(mgr.matches(
            "demo",
            &SrsQuery {
                domain: Some("beta.example.com"),
                ..SrsQuery::default()
            }
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn source_json_rule_set_loads_and_matches() {
        let json = br#"{
            "version": 2,
            "rules": [
                {
                    "domain": ["exact.example.com"],
                    "domain_suffix": [".corp.example.org"],
                    "domain_keyword": ["tracker"],
                    "domain_regex": ["^ad[0-9]+\\.cdn\\.net$"]
                },
                {
                    "ip_cidr": ["10.20.0.0/16"],
                    "source_ip_cidr": ["192.168.1.0/24"],
                    "port": [443, 8443],
                    "port_range": ["9000:9010"],
                    "network": ["tcp"],
                    "protocol": ["tls"],
                    "process_name": ["curl"]
                },
                {
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        { "domain_suffix": ["video.example"] },
                        { "port": [80], "invert": true }
                    ]
                }
            ]
        }"#;

        let rs = RuleSet::from_source_json(json).unwrap();
        assert_eq!(rs.version(), 2);
        assert_eq!(rs.rule_count(), 3);

        // Rule 1: domain / suffix / keyword / regex
        assert!(rs.matches_domain("exact.example.com"));
        assert!(rs.matches_domain("sub.corp.example.org"));
        assert!(rs.matches_domain("my-tracker-host.io"));
        assert!(rs.matches_domain("ad42.cdn.net"));
        assert!(!rs.matches_domain("other.example.com"));

        // Rule 2: combined IP, port, port_range, network, protocol, process_name
        assert!(rs.matches(&SrsQuery {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))),
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            dst_port: 9005,
            network: "tcp",
            protocol: "tls",
            process_name: Some("curl"),
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))),
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            dst_port: 9005,
            network: "udp",
            protocol: "tls",
            process_name: Some("curl"),
            ..SrsQuery::default()
        }));

        // Rule 3: logical AND with inverted port 80
        assert!(rs.matches(&SrsQuery {
            domain: Some("cdn.video.example"),
            dst_port: 443,
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            domain: Some("cdn.video.example"),
            dst_port: 80,
            ..SrsQuery::default()
        }));

        // Manager integration with format: "source"
        let dir =
            std::env::temp_dir().join(format!("xrust-srs-source-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rules.json");
        std::fs::write(&file, json).unwrap();

        let mgr = RuleSetManager::load_configs(vec![RuleSetConfig {
            tag: "src-demo".into(),
            kind: RuleSetKind::Local,
            format: "source".into(),
            path: Some(file.to_string_lossy().into_owned()),
            ..RuleSetConfig::default()
        }])
        .unwrap();

        assert!(mgr.matches(
            "src-demo",
            &SrsQuery {
                domain: Some("exact.example.com"),
                ..SrsQuery::default()
            }
        ));
        assert!(!mgr.matches(
            "src-demo",
            &SrsQuery {
                domain: Some("nope.example.com"),
                ..SrsQuery::default()
            }
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Build a valid LOUDS `SuccinctDomainSet` (exact same encoding as sing-box)
    /// from reversed domain strings (suffix patterns end with `0x01` after reversal).
    fn build_succinct_set(exact: &[&str], suffix: &[&str]) -> SuccinctDomainSet {
        use std::collections::{BTreeMap, VecDeque};

        #[derive(Default)]
        struct Node {
            children: BTreeMap<u8, usize>,
            leaf: bool,
        }

        let mut nodes = vec![Node::default()];
        for &d in exact {
            let mut cur = 0usize;
            for b in d.bytes().rev() {
                let next = if let Some(&c) = nodes[cur].children.get(&b) {
                    c
                } else {
                    let id = nodes.len();
                    nodes.push(Node::default());
                    nodes[cur].children.insert(b, id);
                    id
                };
                cur = next;
            }
            nodes[cur].leaf = true;
        }
        for &s in suffix {
            let mut cur = 0usize;
            for b in s.bytes().rev() {
                let next = if let Some(&c) = nodes[cur].children.get(&b) {
                    c
                } else {
                    let id = nodes.len();
                    nodes.push(Node::default());
                    nodes[cur].children.insert(b, id);
                    id
                };
                cur = next;
            }
            if !nodes[cur].children.contains_key(&0x01) {
                let id = nodes.len();
                nodes.push(Node::default());
                nodes[cur].children.insert(0x01, id);
            }
        }

        let mut leaves: Vec<u64> = Vec::new();
        let mut label_bitmap: Vec<u64> = Vec::new();
        let mut labels: Vec<u8> = Vec::new();
        let set_bit = |words: &mut Vec<u64>, idx: usize| {
            let w = idx / 64;
            if words.len() <= w {
                words.resize(w + 1, 0);
            }
            words[w] |= 1u64 << (idx % 64);
        };

        let mut queue = VecDeque::new();
        queue.push_back(0usize);
        let mut bm_pos = 0usize;
        let mut bfs_id = 0usize;
        while let Some(id) = queue.pop_front() {
            if nodes[id].leaf {
                set_bit(&mut leaves, bfs_id);
            }
            for (&edge, &child) in &nodes[id].children {
                labels.push(edge);
                bm_pos += 1; // 0-bit for edge
                queue.push_back(child);
            }
            set_bit(&mut label_bitmap, bm_pos); // 1-bit terminating children
            bm_pos += 1;
            bfs_id += 1;
        }
        SuccinctDomainSet::new(leaves, label_bitmap, labels)
    }

    #[test]
    fn succinct_domain_set_sampled_select_and_binary_search() {
        // Build a large set (> 500 domains, > 26 distinct first chars on `.com` node)
        // to exercise multiple 256-bit select_table buckets AND binary search (> 16 siblings).
        let mut exact_owned = Vec::new();
        let mut suffix_owned = Vec::new();
        for c in b'a'..=b'z' {
            for i in 0..20 {
                exact_owned.push(format!("h{i}{}.com", c as char));
            }
        }
        for i in 0..40 {
            suffix_owned.push(format!("svc{i}.example.org"));
        }
        let exact_refs: Vec<&str> = exact_owned.iter().map(String::as_str).collect();
        let suffix_refs: Vec<&str> = suffix_owned.iter().map(String::as_str).collect();
        let set = build_succinct_set(&exact_refs, &suffix_refs);

        assert!(set.labels_sorted);
        assert!(
            set.select_table.len() > 4,
            "expected multiple 256-one buckets"
        );

        for &d in &exact_refs {
            assert!(set.matches_domain(d), "missing exact domain {d}");
            assert!(!set.matches_domain(&format!("sub.{d}")));
        }
        for &s in &suffix_refs {
            assert!(set.matches_domain(s), "missing suffix apex {s}");
            assert!(
                set.matches_domain(&format!("a.b.{s}")),
                "missing subdomain of {s}"
            );
        }
        assert!(!set.matches_domain("notfound.com"));
        assert!(!set.matches_domain("example.org"));
        assert!(!set.matches_domain(""));
    }

    #[test]
    fn deflate_fixed_huffman_lz77_and_adler32_large() {
        // Verify deferred-modulo adler32 against naive reference across > 2 * NMAX bytes.
        let mut large = Vec::with_capacity(14_000);
        for i in 0..14_000u32 {
            large.push((i.wrapping_mul(37).wrapping_add(13) & 0xFF) as u8);
        }
        let mut ref_a = 1u32;
        let mut ref_b = 0u32;
        for &byte in &large {
            ref_a = (ref_a + u32::from(byte)) % 65521;
            ref_b = (ref_b + ref_a) % 65521;
        }
        assert_eq!(adler32(&large), (ref_b << 16) | ref_a);

        // Construct a valid fixed-Huffman DEFLATE block testing:
        // - literals "ab"
        // - overlapping LZ77 copy distance=2, length=6 -> "abababab"
        // - RLE LZ77 copy distance=1, length=4 -> "ababababbbbb"
        // - non-overlapping LZ77 copy distance=12, length=6 -> "ababababbbbbababab"
        let mut bits = 0u64;
        let mut nbits = 0u32;
        let mut stream = Vec::new();
        let mut push_bits = |val: u32, count: u32| {
            bits |= u64::from(val) << nbits;
            nbits += count;
            while nbits >= 8 {
                stream.push((bits & 0xFF) as u8);
                bits >>= 8;
                nbits -= 8;
            }
        };
        // Canonical fixed-Huffman literal/length code (bit-reversed for LSB-first stream).
        let fixed_lit = |sym: u16| -> (u32, u32) {
            let (code, len): (u16, u32) = match sym {
                0..=143 => (0b0011_0000 + sym, 8),
                144..=255 => (0b1_1001_0000 + (sym - 144), 9),
                256..=279 => (sym - 256, 7),
                280..=287 => (0b1100_0000 + (sym - 280), 8),
                _ => unreachable!(),
            };
            (u32::from(code.reverse_bits() >> (16 - len)), len)
        };
        let fixed_dist = |sym: u16| -> (u32, u32) { (u32::from(sym.reverse_bits() >> 11), 5) };

        push_bits(1, 1); // BFINAL=1
        push_bits(1, 2); // BTYPE=01 (fixed Huffman)
        for &ch in b"ab" {
            let (c, l) = fixed_lit(u16::from(ch));
            push_bits(c, l);
        }
        // len=6 (sym 260, 0 extra), dist=2 (sym 1, 0 extra)
        let (c, l) = fixed_lit(260);
        push_bits(c, l);
        let (c, l) = fixed_dist(1);
        push_bits(c, l);
        // len=4 (sym 258, 0 extra), dist=1 (sym 0, 0 extra)
        let (c, l) = fixed_lit(258);
        push_bits(c, l);
        let (c, l) = fixed_dist(0);
        push_bits(c, l);
        // len=6 (sym 260, 0 extra), dist=12 (sym 6 => base 9 + 2 extra bits = 3)
        let (c, l) = fixed_lit(260);
        push_bits(c, l);
        let (c, l) = fixed_dist(6);
        push_bits(c, l);
        push_bits(3, 2);
        // EOB (sym 256)
        let (c, l) = fixed_lit(256);
        push_bits(c, l);
        if nbits > 0 {
            stream.push((bits & 0xFF) as u8);
        }

        let inflated = inflate_deflate(&stream, 1024).unwrap();
        assert_eq!(inflated, b"ababababbbbbababab");
    }

    #[test]
    fn default_rule_keyword_regex_set_and_network_mask() {
        let json = br#"{
            "version": 2,
            "rules": [
                {
                    "domain_keyword": ["kw0", "kw1", "kw2", "kw3", "kw4", "kw5", "kw6", "kw7", "kw.special"],
                    "network": ["TCP", "icmp"]
                }
            ]
        }"#;
        let rs = RuleSet::from_source_json(json).unwrap();
        assert!(rs.matches(&SrsQuery {
            domain: Some("host-kw7.example"),
            network: "tcp",
            ..SrsQuery::default()
        }));
        // Escaped dot must NOT match arbitrary char.
        assert!(rs.matches(&SrsQuery {
            domain: Some("a.kw.special.b"),
            network: "tcp",
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            domain: Some("a.kwXspecial.b"),
            network: "tcp",
            ..SrsQuery::default()
        }));
        assert!(rs.matches(&SrsQuery {
            domain: Some("host-kw0.example"),
            network: "ICMP",
            ..SrsQuery::default()
        }));
        assert!(!rs.matches(&SrsQuery {
            domain: Some("host-kw0.example"),
            network: "udp",
            ..SrsQuery::default()
        }));
    }

    #[test]
    fn rule_set_entry_tls_cache_invalidates_on_swap() {
        let mgr = RuleSetManager::new();
        let rs_a = Arc::new(
            RuleSet::from_source_json(br#"{"version":2,"rules":[{"domain":["alpha.test"]}]}"#)
                .unwrap(),
        );
        let rs_b = Arc::new(
            RuleSet::from_source_json(br#"{"version":2,"rules":[{"domain":["beta.test"]}]}"#)
                .unwrap(),
        );
        let rs_other = Arc::new(
            RuleSet::from_source_json(br#"{"version":2,"rules":[{"domain":["gamma.test"]}]}"#)
                .unwrap(),
        );
        mgr.insert("main", rs_a);
        mgr.insert("other", rs_other);

        let entry_main = mgr.entry("main").unwrap();
        let entry_other = mgr.entry("other").unwrap();

        // Warm thread-local cache with multiple hits.
        for _ in 0..4 {
            assert!(entry_main.matches(&SrsQuery {
                domain: Some("alpha.test"),
                ..SrsQuery::default()
            }));
            assert!(!entry_main.matches(&SrsQuery {
                domain: Some("beta.test"),
                ..SrsQuery::default()
            }));
            assert!(entry_other.matches(&SrsQuery {
                domain: Some("gamma.test"),
                ..SrsQuery::default()
            }));
        }

        // Swap `main`; generation bump must invalidate TLS cache immediately.
        mgr.insert("main", rs_b);
        assert!(!entry_main.matches(&SrsQuery {
            domain: Some("alpha.test"),
            ..SrsQuery::default()
        }));
        assert!(entry_main.matches(&SrsQuery {
            domain: Some("beta.test"),
            ..SrsQuery::default()
        }));
        // Unrelated entry stays unaffected.
        assert!(entry_other.matches(&SrsQuery {
            domain: Some("gamma.test"),
            ..SrsQuery::default()
        }));
    }

    #[tokio::test]
    async fn background_updater_aborts_children_and_does_not_pin_manager() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let body = br#"{"version":2,"rules":[{"domain":["remote.example"]}]}"#;
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            }
        });

        let mgr = RuleSetManager::load_configs(vec![RuleSetConfig {
            tag: "remote-test".into(),
            kind: RuleSetKind::Remote,
            format: "source".into(),
            url: Some(format!("http://{addr}/rules.json")),
            update_interval: Some("60s".into()),
            ..RuleSetConfig::default()
        }])
        .unwrap();

        let weak = Arc::downgrade(&mgr);
        let handle = mgr.start_background_updater();

        // Wait briefly for the initial fetch to populate the rule-set.
        for _ in 0..50 {
            if mgr.matches(
                "remote-test",
                &SrsQuery {
                    domain: Some("remote.example"),
                    ..SrsQuery::default()
                },
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(mgr.matches(
            "remote-test",
            &SrsQuery {
                domain: Some("remote.example"),
                ..SrsQuery::default()
            }
        ));

        // Dropping `mgr` while the updater is sleeping must NOT keep it alive.
        drop(mgr);
        for _ in 0..50 {
            if weak.upgrade().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            weak.upgrade().is_none(),
            "background updater must not hold a strong Arc<RuleSetManager> across sleeps"
        );

        // Aborting outer handle must terminate all child tasks in JoinSet cleanly.
        handle.abort();
        let _ = handle.await;
        let _ = server.await;
    }

    #[test]
    fn select_in_word_swar_and_dispatch_are_bit_exact() {
        let ref_select = |word: u64, mut rem: u32| -> usize {
            for bit in 0..64 {
                if (word >> bit) & 1 != 0 {
                    if rem == 0 {
                        return bit;
                    }
                    rem -= 1;
                }
            }
            unreachable!()
        };

        let mut patterns = vec![
            u64::MAX,
            0x5555_5555_5555_5555,
            0xAAAA_AAAA_AAAA_AAAA,
            0x8000_0000_0000_0001,
            0x0101_0101_0101_0101,
            0x8080_8080_8080_8080,
            0xFF00_0000_0000_00FF,
        ];
        for bit in 0..64 {
            patterns.push(1u64 << bit);
        }
        let mut x = 0x1234_5678_9ABC_DEF1u64;
        for _ in 0..256 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if x != 0 {
                patterns.push(x);
            }
        }

        for word in patterns {
            for rem in 0..word.count_ones() {
                let expected = ref_select(word, rem);
                assert_eq!(
                    SuccinctDomainSet::select_in_word_swar(word, rem),
                    expected,
                    "swar mismatch for word={word:#018x}, rem={rem}"
                );
                assert_eq!(
                    SuccinctDomainSet::select_in_word(word, rem),
                    expected,
                    "dispatch mismatch for word={word:#018x}, rem={rem}"
                );
            }
        }
    }

    #[test]
    fn default_rule_matches_domain_stack_and_heap_case_folding() {
        let long_host = format!("{}.example.com", "a".repeat(260));
        let json = format!(
            r#"{{"version":2,"rules":[{{"domain":["mixed.example.com","{long_host}"]}}]}}"#
        );
        let rs = RuleSet::from_source_json(json.as_bytes()).unwrap();
        assert!(rs.matches_domain("mixed.example.com"));
        assert!(rs.matches_domain("MIXED.Example.COM."));
        assert!(rs.matches_domain(&long_host.to_ascii_uppercase()));
        assert!(!rs.matches_domain("OTHER.Example.COM"));
    }

    #[test]
    fn rule_set_entry_two_way_tls_cache_handles_mod64_collisions() {
        let mgr = RuleSetManager::new();
        // Create 65 entries so entry 0 and entry 64 collide on the same mod-64 set.
        for i in 0..65 {
            let json = format!(r#"{{"version":2,"rules":[{{"domain":["h{i}.test"]}}]}}"#);
            let rs = Arc::new(RuleSet::from_source_json(json.as_bytes()).unwrap());
            mgr.insert(format!("set-{i}"), rs);
        }
        let e0 = mgr.entry("set-0").unwrap();
        let e64 = mgr.entry("set-64").unwrap();
        assert_eq!(
            (e0.id as usize) & TLS_RULE_SET_MASK,
            (e64.id as usize) & TLS_RULE_SET_MASK
        );

        for _ in 0..4 {
            assert!(e0.matches(&SrsQuery {
                domain: Some("h0.test"),
                ..SrsQuery::default()
            }));
            assert!(e64.matches(&SrsQuery {
                domain: Some("h64.test"),
                ..SrsQuery::default()
            }));
        }

        // Swap set-64 and verify invalidation even when promoted between way 0 and way 1.
        let updated = Arc::new(
            RuleSet::from_source_json(br#"{"version":2,"rules":[{"domain":["h64-new.test"]}]}"#)
                .unwrap(),
        );
        mgr.insert("set-64", updated);
        assert!(!e64.matches(&SrsQuery {
            domain: Some("h64.test"),
            ..SrsQuery::default()
        }));
        assert!(e64.matches(&SrsQuery {
            domain: Some("h64-new.test"),
            ..SrsQuery::default()
        }));
        assert!(e0.matches(&SrsQuery {
            domain: Some("h0.test"),
            ..SrsQuery::default()
        }));
    }
}
