use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use prost::Message;
use prost::encoding::{WireType, decode_key, decode_varint, skip_field};

#[derive(Clone, Message)]
struct Site {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    domains: Vec<Domain>,
}

#[derive(Clone, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Clone, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Clone, Message)]
struct IpGroup {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    cidrs: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    inverse: bool,
}

#[derive(Clone, Message)]
struct Cidr {
    #[prost(bytes, tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

/// Scans a protobuf-encoded `GeoSiteList` or `GeoIPList` (repeated length-delimited
/// message at tag 1 whose own tag 1 is `country_code: string`) without decoding
/// non-matching entries. Avoids tens of MB of transient allocations on mobile.
fn find_group_slice<'a>(mut buf: &'a [u8], wanted: &str) -> Result<Option<&'a [u8]>> {
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == 1 && wire == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut buf)?)
                .context("geodata entry length overflow")?;
            ensure!(len <= buf.len(), "truncated geodata entry");
            let entry = &buf[..len];
            buf = &buf[len..];
            if entry_code_matches(entry, wanted)? {
                return Ok(Some(entry));
            }
        } else {
            skip_field(wire, tag, &mut buf, prost::encoding::DecodeContext::default())?;
        }
    }
    Ok(None)
}

fn entry_code_matches(mut entry: &[u8], wanted: &str) -> Result<bool> {
    while !entry.is_empty() {
        let (tag, wire) = decode_key(&mut entry)?;
        if tag == 1 && wire == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut entry)?)
                .context("geodata code length overflow")?;
            ensure!(len <= entry.len(), "truncated geodata code");
            let code = std::str::from_utf8(&entry[..len]).context("invalid UTF-8 geodata code")?;
            return Ok(code.eq_ignore_ascii_case(wanted));
        } else {
            skip_field(
                wire,
                tag,
                &mut entry,
                prost::encoding::DecodeContext::default(),
            )?;
        }
    }
    Ok(false)
}

#[derive(Default)]
pub struct Geodata {
    raw_files: HashMap<String, Vec<u8>>,
}

impl Geodata {
    fn raw_asset(&mut self, file: &str) -> Result<&[u8]> {
        if !self.raw_files.contains_key(file) {
            self.raw_files.insert(file.into(), asset(file)?);
        }
        Ok(self.raw_files[file].as_slice())
    }

    pub fn domains(&mut self, matcher: &str) -> Result<Option<Vec<String>>> {
        let Some((file, name)) = reference(
            matcher,
            &["geosite", "ext", "ext-domain", "ext-site"],
            "geosite.dat",
        )?
        else {
            return Ok(None);
        };
        let mut parts = name.split('@');
        let code = parts.next().context("missing GeoSite group")?;
        let attrs: Vec<_> = parts.collect();
        let raw = self.raw_asset(file)?;
        let slice = find_group_slice(raw, code)?
            .with_context(|| format!("GeoSite group missing: {code}"))?;
        let group = Site::decode(slice)?;
        let domains = group
            .domains
            .iter()
            .filter(|domain| {
                attrs.iter().all(|attr| {
                    let (key, invert) = attr
                        .strip_prefix('!')
                        .map_or((*attr, false), |key| (key, true));
                    domain
                        .attributes
                        .iter()
                        .any(|item| item.key.eq_ignore_ascii_case(key))
                        != invert
                })
            })
            .map(|domain| {
                let kind = match domain.kind {
                    0 => "keyword",
                    1 => "regexp",
                    2 => "domain",
                    3 => "full",
                    _ => bail!("unsupported GeoSite matcher"),
                };
                Ok(format!("{kind}:{}", domain.value))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(!domains.is_empty(), "empty GeoSite group {name}");
        Ok(Some(domains))
    }

    pub fn cidrs(&mut self, matcher: &str) -> Result<Option<(Vec<IpNet>, bool)>> {
        let (stripped, outer_invert) = strip_negation(matcher);
        let Some((file, name)) = reference(stripped, &["geoip", "ext", "ext-ip"], "geoip.dat")?
        else {
            return Ok(None);
        };
        let (code, inner_invert) = strip_negation(name);
        let raw = self.raw_asset(file)?;
        let slice = find_group_slice(raw, code)?
            .with_context(|| format!("GeoIP group missing: {code}"))?;
        let group = IpGroup::decode(slice)?;
        let cidrs = group
            .cidrs
            .iter()
            .map(|item| {
                let ip = match item.ip.as_slice() {
                    [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                    bytes if bytes.len() == 16 => {
                        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes)?))
                    }
                    _ => bail!("invalid GeoIP address"),
                };
                Ok(IpNet::new(ip, u8::try_from(item.prefix)?)?)
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(!cidrs.is_empty(), "empty GeoIP group {name}");
        Ok(Some((cidrs, outer_invert ^ group.inverse ^ inner_invert)))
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
