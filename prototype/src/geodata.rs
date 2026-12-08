use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DomainKind {
    Keyword,
    Regexp,
    Domain,
    Full,
}

impl DomainKind {
    fn as_prefix(self) -> &'static str {
        match self {
            Self::Keyword => "keyword",
            Self::Regexp => "regexp",
            Self::Domain => "domain",
            Self::Full => "full",
        }
    }
}

struct IndexedAsset {
    raw: Vec<u8>,
    /// Lowercase `country_code` -> `(start, end)` byte slice within `raw`.
    /// First occurrence wins, matching linear scan semantics.
    groups: HashMap<String, (usize, usize)>,
}

impl IndexedAsset {
    fn from_bytes(raw: Vec<u8>) -> Result<Self> {
        let mut groups = HashMap::new();
        let base_ptr = raw.as_ptr() as usize;
        let mut buf = raw.as_slice();
        while !buf.is_empty() {
            let (tag, wire) = decode_key(&mut buf)?;
            if tag == 1 && wire == WireType::LengthDelimited {
                let len = usize::try_from(decode_varint(&mut buf)?)
                    .context("geodata entry length overflow")?;
                ensure!(len <= buf.len(), "truncated geodata entry");
                let entry = &buf[..len];
                let start = entry.as_ptr() as usize - base_ptr;
                buf = &buf[len..];
                if let Some(code) = extract_entry_code(entry)? {
                    groups
                        .entry(code.to_ascii_lowercase())
                        .or_insert((start, start + len));
                }
            } else {
                skip_field(wire, tag, &mut buf, DecodeContext::default())?;
            }
        }
        Ok(Self { raw, groups })
    }

    fn group_slice(&self, wanted: &str) -> Option<&[u8]> {
        let key = wanted.to_ascii_lowercase();
        let &(start, end) = self.groups.get(&key)?;
        Some(&self.raw[start..end])
    }
}

fn extract_entry_code(mut entry: &[u8]) -> Result<Option<&str>> {
    while !entry.is_empty() {
        let (tag, wire) = decode_key(&mut entry)?;
        if tag == 1 && wire == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut entry)?)
                .context("geodata code length overflow")?;
            ensure!(len <= entry.len(), "truncated geodata code");
            let code = std::str::from_utf8(&entry[..len]).context("invalid UTF-8 geodata code")?;
            return Ok(Some(code));
        } else {
            skip_field(wire, tag, &mut entry, DecodeContext::default())?;
        }
    }
    Ok(None)
}

fn read_bytes<'a>(buf: &mut &'a [u8], what: &str) -> Result<&'a [u8]> {
    let len =
        usize::try_from(decode_varint(buf)?).with_context(|| format!("{what} length overflow"))?;
    ensure!(len <= buf.len(), "truncated {what}");
    let slice = &buf[..len];
    *buf = &buf[len..];
    Ok(slice)
}

/// Streams a protobuf `Site` message (tag 2 = repeated `Domain`), filtering by
/// `attrs` and invoking `visit(kind, value)` without intermediate `String` or
/// `Vec` allocations.
fn stream_site_domains(
    mut site_buf: &[u8],
    attrs: &[(&str, bool)],
    mut visit: impl FnMut(DomainKind, &str) -> Result<()>,
) -> Result<usize> {
    let mut count = 0usize;
    let mut domain_attrs: Vec<&str> = Vec::new();
    while !site_buf.is_empty() {
        let (tag, wire) = decode_key(&mut site_buf)?;
        if tag == 2 && wire == WireType::LengthDelimited {
            let mut dom_buf = read_bytes(&mut site_buf, "geodata domain")?;
            let mut kind_raw: i32 = 0;
            let mut value: &str = "";
            domain_attrs.clear();
            while !dom_buf.is_empty() {
                let (dtag, dwire) = decode_key(&mut dom_buf)?;
                match (dtag, dwire) {
                    (1, WireType::Varint) => {
                        kind_raw = decode_varint(&mut dom_buf)? as i32;
                    }
                    (2, WireType::LengthDelimited) => {
                        let bytes = read_bytes(&mut dom_buf, "geodata domain value")?;
                        value =
                            std::str::from_utf8(bytes).context("invalid UTF-8 geodata domain")?;
                    }
                    (3, WireType::LengthDelimited) => {
                        let mut attr_buf = read_bytes(&mut dom_buf, "geodata attribute")?;
                        if !attrs.is_empty() {
                            while !attr_buf.is_empty() {
                                let (atag, awire) = decode_key(&mut attr_buf)?;
                                if atag == 1 && awire == WireType::LengthDelimited {
                                    let bytes = read_bytes(&mut attr_buf, "geodata attribute key")?;
                                    let key = std::str::from_utf8(bytes)
                                        .context("invalid UTF-8 geodata attribute")?;
                                    domain_attrs.push(key);
                                } else {
                                    skip_field(
                                        awire,
                                        atag,
                                        &mut attr_buf,
                                        DecodeContext::default(),
                                    )?;
                                }
                            }
                        }
                    }
                    _ => skip_field(dwire, dtag, &mut dom_buf, DecodeContext::default())?,
                }
            }
            if !attrs.is_empty() {
                let keep = attrs.iter().all(|&(key, invert)| {
                    domain_attrs
                        .iter()
                        .any(|item| item.eq_ignore_ascii_case(key))
                        != invert
                });
                if !keep {
                    continue;
                }
            }
            let kind = match kind_raw {
                0 => DomainKind::Keyword,
                1 => DomainKind::Regexp,
                2 => DomainKind::Domain,
                3 => DomainKind::Full,
                _ => bail!("unsupported GeoSite matcher"),
            };
            visit(kind, value)?;
            count += 1;
        } else {
            skip_field(wire, tag, &mut site_buf, DecodeContext::default())?;
        }
    }
    Ok(count)
}

/// Streams a protobuf `IpGroup` message (tag 2 = repeated `Cidr`, tag 3 = bool `inverse`).
/// Returns `(count, group_inverse)`.
fn stream_ip_group(mut group_buf: &[u8], mut visit: impl FnMut(IpNet)) -> Result<(usize, bool)> {
    let mut count = 0usize;
    let mut inverse = false;
    while !group_buf.is_empty() {
        let (tag, wire) = decode_key(&mut group_buf)?;
        match (tag, wire) {
            (2, WireType::LengthDelimited) => {
                let mut cidr_buf = read_bytes(&mut group_buf, "geodata cidr")?;
                let mut ip_bytes: &[u8] = &[];
                let mut prefix: u32 = 0;
                while !cidr_buf.is_empty() {
                    let (ctag, cwire) = decode_key(&mut cidr_buf)?;
                    match (ctag, cwire) {
                        (1, WireType::LengthDelimited) => {
                            ip_bytes = read_bytes(&mut cidr_buf, "geodata cidr ip")?;
                        }
                        (2, WireType::Varint) => {
                            prefix = decode_varint(&mut cidr_buf)? as u32;
                        }
                        _ => skip_field(cwire, ctag, &mut cidr_buf, DecodeContext::default())?,
                    }
                }
                let ip = match ip_bytes {
                    [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                    bytes if bytes.len() == 16 => {
                        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes)?))
                    }
                    _ => bail!("invalid GeoIP address"),
                };
                visit(IpNet::new(ip, u8::try_from(prefix)?)?);
                count += 1;
            }
            (3, WireType::Varint) => {
                inverse = decode_varint(&mut group_buf)? != 0;
            }
            _ => skip_field(wire, tag, &mut group_buf, DecodeContext::default())?,
        }
    }
    Ok((count, inverse))
}

#[derive(Default)]
pub struct Geodata {
    assets: HashMap<String, IndexedAsset>,
}

impl Geodata {
    fn indexed_asset(&mut self, file: &str) -> Result<&IndexedAsset> {
        if !self.assets.contains_key(file) {
            let bytes = asset(file)?;
            self.assets
                .insert(file.into(), IndexedAsset::from_bytes(bytes)?);
        }
        Ok(&self.assets[file])
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_for_test(&mut self, file: &str, bytes: Vec<u8>) -> Result<()> {
        self.assets
            .insert(file.into(), IndexedAsset::from_bytes(bytes)?);
        Ok(())
    }

    /// Streams all domains in a `geosite:` / `ext:` matcher directly into `visit`.
    /// Returns `Ok(true)` if `matcher` was a geodata reference, `Ok(false)` otherwise.
    pub(crate) fn visit_domains(
        &mut self,
        matcher: &str,
        visit: impl FnMut(DomainKind, &str) -> Result<()>,
    ) -> Result<bool> {
        let Some((file, name)) = reference(
            matcher,
            &["geosite", "ext", "ext-domain", "ext-site"],
            "geosite.dat",
        )?
        else {
            return Ok(false);
        };
        let mut parts = name.split('@');
        let code = parts.next().context("missing GeoSite group")?;
        let attrs: Vec<(&str, bool)> = parts
            .map(|attr| {
                attr.strip_prefix('!')
                    .map_or((attr, false), |key| (key, true))
            })
            .collect();
        let asset = self.indexed_asset(file)?;
        let slice = asset
            .group_slice(code)
            .with_context(|| format!("GeoSite group missing: {code}"))?;
        let count = stream_site_domains(slice, &attrs, visit)?;
        ensure!(count > 0, "empty GeoSite group {name}");
        Ok(true)
    }

    /// Streams all CIDRs in a `geoip:` / `ext:` matcher directly into `visit`.
    /// Returns `Ok(Some(effective_invert))` if `matcher` was a geodata reference,
    /// `Ok(None)` otherwise.
    pub(crate) fn visit_cidrs(
        &mut self,
        matcher: &str,
        visit: impl FnMut(IpNet),
    ) -> Result<Option<bool>> {
        let (stripped, outer_invert) = strip_negation(matcher);
        let Some((file, name)) = reference(stripped, &["geoip", "ext", "ext-ip"], "geoip.dat")?
        else {
            return Ok(None);
        };
        let (code, inner_invert) = strip_negation(name);
        let asset = self.indexed_asset(file)?;
        let slice = asset
            .group_slice(code)
            .with_context(|| format!("GeoIP group missing: {code}"))?;
        let (count, group_inverse) = stream_ip_group(slice, visit)?;
        ensure!(count > 0, "empty GeoIP group {name}");
        Ok(Some(outer_invert ^ group_inverse ^ inner_invert))
    }

    #[allow(dead_code)]
    pub fn domains(&mut self, matcher: &str) -> Result<Option<Vec<String>>> {
        let mut out = Vec::new();
        let matched = self.visit_domains(matcher, |kind, value| {
            out.push(format!("{}:{value}", kind.as_prefix()));
            Ok(())
        })?;
        Ok(matched.then_some(out))
    }

    pub fn cidrs(&mut self, matcher: &str) -> Result<Option<(Vec<IpNet>, bool)>> {
        let mut out = Vec::new();
        let Some(invert) = self.visit_cidrs(matcher, |net| out.push(net))? else {
            return Ok(None);
        };
        Ok(Some((out, invert)))
    }
}

pub(crate) fn strip_negation(s: &str) -> (&str, bool) {
    let trimmed = s.trim_start_matches('!');
    (trimmed, (s.len() - trimmed.len()) % 2 == 1)
}

fn reference<'a>(
    matcher: &'a str,
    prefixes: &[&str],
    default: &'static str,
) -> Result<Option<(&'a str, &'a str)>> {
    let Some((prefix, value)) = matcher.split_once(':') else {
        return Ok(None);
    };
    if !prefixes.contains(&prefix) {
        return Ok(None);
    }
    if prefix == "geosite" || prefix == "geoip" {
        Ok(Some((default, value)))
    } else {
        Ok(Some(
            value
                .split_once(':')
                .context("invalid external geodata matcher")?,
        ))
    }
}

fn asset(file: &str) -> Result<Vec<u8>> {
    ensure!(
        Path::new(file).file_name().is_some_and(|name| name == file),
        "invalid geodata filename"
    );
    let executable = std::env::current_exe()?;
    let candidates = std::env::var_os("XRAY_LOCATION_ASSET")
        .map(PathBuf::from)
        .into_iter()
        .chain([
            executable
                .parent()
                .context("missing executable directory")?
                .to_owned(),
            PathBuf::from("/usr/local/share/xray"),
            PathBuf::from("/usr/share/xray"),
        ]);
    for dir in candidates {
        let path = dir.join(file);
        match std::fs::read(&path) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        }
    }
    bail!("geodata file not found: {file}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[derive(Clone, Message)]
    struct TestSiteList {
        #[prost(message, repeated, tag = "1")]
        entries: Vec<TestSite>,
    }
    #[derive(Clone, Message)]
    struct TestSite {
        #[prost(string, tag = "1")]
        code: String,
        #[prost(message, repeated, tag = "2")]
        domains: Vec<TestDomain>,
    }
    #[derive(Clone, Message)]
    struct TestDomain {
        #[prost(int32, tag = "1")]
        kind: i32,
        #[prost(string, tag = "2")]
        value: String,
        #[prost(message, repeated, tag = "3")]
        attributes: Vec<TestAttr>,
    }
    #[derive(Clone, Message)]
    struct TestAttr {
        #[prost(string, tag = "1")]
        key: String,
    }
    #[derive(Clone, Message)]
    struct TestIpList {
        #[prost(message, repeated, tag = "1")]
        entries: Vec<TestIpGroup>,
    }
    #[derive(Clone, Message)]
    struct TestIpGroup {
        #[prost(string, tag = "1")]
        code: String,
        #[prost(message, repeated, tag = "2")]
        cidrs: Vec<TestCidr>,
        #[prost(bool, tag = "3")]
        inverse: bool,
    }
    #[derive(Clone, Message)]
    struct TestCidr {
        #[prost(bytes, tag = "1")]
        ip: Vec<u8>,
        #[prost(uint32, tag = "2")]
        prefix: u32,
    }

    #[test]
    fn streaming_geosite_matches_prost_decode_and_attrs() {
        let list = TestSiteList {
            entries: vec![
                TestSite {
                    code: "GOOGLE".into(),
                    domains: vec![
                        TestDomain {
                            kind: 2,
                            value: "google.com".into(),
                            attributes: vec![TestAttr { key: "cn".into() }],
                        },
                        TestDomain {
                            kind: 3,
                            value: "ads.google.com".into(),
                            attributes: vec![
                                TestAttr { key: "cn".into() },
                                TestAttr { key: "ads".into() },
                            ],
                        },
                        TestDomain {
                            kind: 0,
                            value: "gstatic".into(),
                            attributes: vec![],
                        },
                        TestDomain {
                            kind: 1,
                            value: "^yt[0-9]+\\.ggpht\\.com$".into(),
                            attributes: vec![],
                        },
                    ],
                },
                TestSite {
                    code: "CN".into(),
                    domains: vec![TestDomain {
                        kind: 2,
                        value: "baidu.com".into(),
                        attributes: vec![],
                    }],
                },
            ],
        };
        let mut geodata = Geodata::default();
        geodata
            .insert_raw_for_test("geosite.dat", list.encode_to_vec())
            .unwrap();

        let all = geodata.domains("geosite:google").unwrap().unwrap();
        assert_eq!(
            all,
            vec![
                "domain:google.com",
                "full:ads.google.com",
                "keyword:gstatic",
                "regexp:^yt[0-9]+\\.ggpht\\.com$",
            ]
        );
        let cn_no_ads = geodata.domains("geosite:google@cn@!ads").unwrap().unwrap();
        assert_eq!(cn_no_ads, vec!["domain:google.com"]);

        let cn = geodata.domains("geosite:cn").unwrap().unwrap();
        assert_eq!(cn, vec!["domain:baidu.com"]);
    }

    #[test]
    fn streaming_geoip_handles_v4_v6_and_inverse_flags() {
        let list = TestIpList {
            entries: vec![
                TestIpGroup {
                    code: "PRIVATE".into(),
                    cidrs: vec![
                        TestCidr {
                            ip: vec![10, 0, 0, 0],
                            prefix: 8,
                        },
                        TestCidr {
                            ip: Ipv6Addr::LOCALHOST.octets().to_vec(),
                            prefix: 128,
                        },
                    ],
                    inverse: false,
                },
                TestIpGroup {
                    code: "INV".into(),
                    cidrs: vec![TestCidr {
                        ip: vec![192, 168, 0, 0],
                        prefix: 16,
                    }],
                    inverse: true,
                },
            ],
        };
        let mut geodata = Geodata::default();
        geodata
            .insert_raw_for_test("geoip.dat", list.encode_to_vec())
            .unwrap();

        let (nets, inv) = geodata.cidrs("geoip:private").unwrap().unwrap();
        assert!(!inv);
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0], "10.0.0.0/8".parse::<IpNet>().unwrap());
        assert_eq!(nets[1], "::1/128".parse::<IpNet>().unwrap());

        let (_, inv2) = geodata.cidrs("!geoip:private").unwrap().unwrap();
        assert!(inv2);
        let (_, inv3) = geodata.cidrs("geoip:!private").unwrap().unwrap();
        assert!(inv3);
        let (_, inv4) = geodata.cidrs("!geoip:!private").unwrap().unwrap();
        assert!(!inv4);
        let (_, inv5) = geodata.cidrs("geoip:inv").unwrap().unwrap();
        assert!(inv5);
        let (_, inv6) = geodata.cidrs("!geoip:inv").unwrap().unwrap();
        assert!(!inv6);
    }
}
