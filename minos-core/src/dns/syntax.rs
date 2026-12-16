//! Restricted DNS source inventory. Parsing never opens referenced files.
use super::{Config, Exception};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntaxError {
    Limit,
    Invalid,
    Unsupported,
    Conflict,
}

#[derive(PartialEq, Eq)]
pub enum Include {
    File(String),
    Dir(String),
}

pub struct Parsed {
    pub config: Config,
    pub includes: Vec<Include>,
    pub resolv_file: Option<String>,
}

use std::net::IpAddr;
use SyntaxError::{Conflict, Invalid, Limit, Unsupported};

pub const MAX_BYTES: usize = 256 * 1024;
const MAX_LINE: usize = 512;
const MAX_SERVERS: usize = 64;
const MAX_DOMAINS: usize = 4096;

fn empty(no_resolv: bool) -> Config {
    Config {
        no_resolv,
        servers: Vec::new(),
        domains: Vec::new(),
    }
}

fn lines(
    text: &str,
    mut consume: impl FnMut(&str) -> Result<(), SyntaxError>,
) -> Result<(), SyntaxError> {
    if text.len() > MAX_BYTES {
        return Err(Limit);
    }
    for raw in text.split('\n') {
        if raw.len() > MAX_LINE {
            return Err(Limit);
        }
        if raw.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Invalid);
        }
        // A hash inside an unquoted token belongs to that token (notably #port).
        let end = raw
            .match_indices('#')
            .find(|(i, _)| *i == 0 || raw[..*i].ends_with([' ', '\t']))
            .map_or(raw.len(), |(i, _)| i);
        let line = raw[..end].trim_matches([' ', '\t']);
        if !line.is_ascii() || line.contains(['"', '\'', '\\']) {
            return Err(Unsupported);
        }
        if !line.is_empty() {
            consume(line)?
        }
    }
    Ok(())
}

fn domain(s: &str) -> Result<String, SyntaxError> {
    if s.len() > 253
        || s.split('.').any(|l| {
            !(1..=63).contains(&l.len())
                || l.starts_with('-')
                || l.ends_with('-')
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(Invalid);
    }
    Ok(s.to_ascii_lowercase())
}

fn literal(s: &str) -> Result<IpAddr, SyntaxError> {
    let ip: IpAddr = s.parse().map_err(|_| Invalid)?;
    if ip != ip.to_canonical()
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip,IpAddr::V4(v) if v.is_broadcast() || v.octets()[0]==0)
    {
        return Err(Invalid);
    }
    Ok(ip)
}

fn endpoint(s: &str) -> Result<SocketAddr, SyntaxError> {
    let (host, port) = match s.split_once('#') {
        None => (s, 53),
        Some((host, p)) if !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) => {
            (host, p.parse().map_err(|_| Invalid)?)
        }
        _ => return Err(Invalid),
    };
    Ok(SocketAddr::new(literal(host)?, port))
}

fn push_server(out: &mut Vec<SocketAddr>, addr: SocketAddr) -> Result<(), SyntaxError> {
    if out.len() >= MAX_SERVERS {
        return Err(Limit);
    }
    if out.contains(&addr) {
        return Err(Conflict);
    }
    out.push(addr);
    Ok(())
}

fn server(c: &mut Config, s: &str, local: bool) -> Result<(), SyntaxError> {
    if s.len() > MAX_LINE {
        return Err(Limit);
    }
    if let Some(rest) = s.strip_prefix('/') {
        if c.domains.len() >= MAX_DOMAINS {
            return Err(Limit);
        }
        let (name, dest) = rest.split_once('/').ok_or(Invalid)?;
        let domain = domain(name)?;
        let target = if dest.is_empty() {
            None
        } else {
            let addr = endpoint(dest)?;
            if local || addr.ip().is_loopback() {
                return Err(Unsupported);
            }
            Some(addr)
        };
        if c.domains.iter().any(|d| {
            d.domain == domain && (d.target == target || d.target.is_none() || target.is_none())
        }) {
            return Err(Conflict);
        }
        c.domains.push(Exception { domain, target });
        Ok(())
    } else if local {
        Err(Invalid)
    } else {
        push_server(&mut c.servers, endpoint(s)?)
    }
}

/// UCI values are individual tokens. Never interpret them as config lines.
pub fn parse_uci(
    no_resolv: bool,
    local: Option<&str>,
    servers: &[String],
) -> Result<Config, SyntaxError> {
    let mut c = empty(no_resolv);
    if let Some(s) = local {
        server(&mut c, s, true)?
    }
    for s in servers {
        server(&mut c, s, false)?
    }
    Ok(c)
}

fn path(s: &str) -> Result<String, SyntaxError> {
    let rest = s.strip_prefix('/').ok_or(Invalid)?;
    if rest.split('/').any(|p| {
        matches!(p, "" | "." | "..")
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    }) {
        return Err(Invalid);
    }
    Ok(s.to_owned())
}

// Only options that do not introduce new DNS sources. The daemon remains
// responsible for interpreting DHCP ranges, lease durations and records.
fn ancillary(key: &str, value: Option<&str>) -> Result<(), SyntaxError> {
    match (key, value) {
        (
            "dhcp-authoritative"
            | "domain-needed"
            | "localise-queries"
            | "read-ethers"
            | "expand-hosts"
            | "bind-dynamic"
            | "local-service"
            | "stop-dns-rebind"
            | "rebind-localhost-ok"
            | "bogus-priv"
            | "dnssec"
            | "dnssec-check-unsigned"
            | "no-negcache"
            | "filterwin2k"
            | "log-queries"
            | "log-dhcp",
            None,
        )
        | ("enable-ubus", Some("dnsmasq"))
        | ("user" | "group", Some("dnsmasq")) => Ok(()),
        ("cache-size" | "edns-packet-max" | "dns-forward-max", Some(v))
            if v.parse::<u32>().is_ok() =>
        {
            Ok(())
        }
        ("domain", Some(v)) => domain(v).map(drop),
        ("hostsdir" | "dhcp-leasefile" | "addn-hosts", Some(v)) => path(v).map(drop),
        (
            "no-dhcp-interface" | "dhcp-broadcast" | "dhcp-ignore-names" | "dhcp-name-match"
            | "dhcp-range" | "dhcp-option" | "dhcp-host" | "dhcp-ignore" | "trust-anchor",
            Some(v),
        ) if !v.is_empty() && !v.contains([' ', '\t', '#']) => Ok(()),
        _ => Err(Unsupported),
    }
}

/// A single file, without expansion. Absence of both no-resolv and
/// resolv-file is not sufficient evidence for a primary configuration.
pub fn parse(text: &str) -> Result<Parsed, SyntaxError> {
    let mut config = empty(false);
    let mut includes = Vec::new();
    let mut resolv_file = None;
    lines(text, |line| {
        let (key, value) = line
            .split_once('=')
            .map_or((line, None), |(k, v)| (k, Some(v)));
        match (key, value) {
            ("no-resolv", None) | ("resolv-file", Some(_)) => {
                if config.no_resolv || resolv_file.is_some() {
                    return Err(Conflict);
                }
                if let Some(v) = value {
                    resolv_file = Some(path(v)?)
                } else {
                    config.no_resolv = true
                }
            }
            ("local" | "server", Some(v)) => server(&mut config, v, key == "local")?,
            ("conf-file" | "conf-dir", Some(v)) => {
                if includes.len() >= 64 {
                    return Err(Limit);
                }
                let name = path(v)?;
                if includes.iter().any(|i| match i {
                    Include::File(p) | Include::Dir(p) => *p == name,
                }) {
                    return Err(Conflict);
                }
                includes.push(if key == "conf-file" {
                    Include::File(name)
                } else {
                    Include::Dir(name)
                });
            }
            _ => ancillary(key, value)?,
        }
        Ok(())
    })?;
    Ok(Parsed {
        config,
        includes,
        resolv_file,
    })
}

/// Includes may add exceptions, but cannot select general upstreams.
pub fn parse_included(text: &str) -> Result<Vec<Exception>, SyntaxError> {
    let p = parse(text)?;
    if p.config.no_resolv
        || p.resolv_file.is_some()
        || !p.config.servers.is_empty()
        || !p.includes.is_empty()
    {
        return Err(Unsupported);
    }
    Ok(p.config.domains)
}

pub fn parse_resolv(text: &str) -> Result<Vec<SocketAddr>, SyntaxError> {
    let mut servers = Vec::new();
    lines(text, |line| {
        let mut words = line.split_ascii_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some("nameserver"), Some(ip), None) => {
                push_server(&mut servers, SocketAddr::new(literal(ip)?, 53))
            }
            _ => Err(Unsupported),
        }
    })?;
    Ok(servers)
}
