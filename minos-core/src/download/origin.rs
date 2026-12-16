use super::Error;
use std::net::{IpAddr, Ipv6Addr};

// No Debug or Serialize for hosts, paths, query strings or wire data.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Origin {
    pub host: String,
    pub port: u16,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub origin: Origin,
    pub target: String,
}

// Includes globally routed IANA special-use exceptions within these
// ranges, which are unsuitable as general remote download endpoints.
fn public_v4(octets: [u8; 4]) -> bool {
    !matches!(
        octets,
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [192, 175, 48, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
pub(super) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => public_v4(v.octets()),
        IpAddr::V6(v) => {
            // Limit IPv6 to global unicast 2000::/3, then exclude IANA
            // protocol assignments, documentation, 6to4 and AS112.
            let [a, b, c, ..] = v.segments();
            a & 0xe000 == 0x2000
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && a != 0x2002
                && !(a == 0x2620 && b == 0x004f && c == 0x8000)
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

fn dns_name(host: &str) -> bool {
    // No single-label/search-domain resolution or noncanonical numeric
    // address syntax, including shortened, octal and hexadecimal forms.
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        && !matches!(last, "local" | "localhost" | "onion")
        && host != "home.arpa"
        && !host.ends_with(".home.arpa")
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Origin {
    fn parse(authority: &str) -> Result<Self, Error> {
        let (host, suffix) = if let Some(s) = authority.strip_prefix('[') {
            let (literal, suffix) = s.split_once(']').ok_or(Error::Url)?;
            let ip = literal.parse::<Ipv6Addr>().map_err(|_| Error::Url)?;
            (ip.to_string(), suffix)
        } else {
            let split = authority.find(':').unwrap_or(authority.len());
            let (name, suffix) = authority.split_at(split);
            (name.to_ascii_lowercase(), suffix)
        };
        match host.parse::<IpAddr>() {
            Ok(ip) if !public(ip) => return Err(Error::Address),
            Err(_) if !dns_name(&host) => return Err(Error::Url),
            _ => {}
        }
        let port = if suffix.is_empty() {
            443
        } else {
            let s = suffix.strip_prefix(':').ok_or(Error::Url)?;
            if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Url);
            }
            s.parse::<u16>().map_err(|_| Error::Url)?
        };
        Ok(Self { host, port })
    }
    pub fn approved(url: &str) -> Result<Self, Error> {
        let endpoint = Endpoint::parse(url)?;
        if endpoint.target != "/" {
            return Err(Error::Url);
        }
        Ok(endpoint.origin)
    }
    pub fn authority(&self) -> String {
        let mut name = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port != 443 {
            name.push_str(&format!(":{}", self.port));
        }
        name
    }
}

// RFC 3986 pchar, slash, query delimiter and strict escapes. Never decode
// or re-encode path/query material in the resulting request target.
fn target(s: &str) -> Result<String, Error> {
    if s.starts_with("//") || !s.is_ascii() {
        return Err(Error::Url);
    }
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut value = 0;
            for _ in 0..2 {
                let digit = bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or(Error::Url)?;
                value = value * 16 + digit;
            }
            if value < 32 || value == 127 || value == 92 {
                return Err(Error::Url);
            }
        } else if !(b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b)) {
            return Err(Error::Url);
        }
    }
    Ok(if s.starts_with('/') {
        s.to_owned()
    } else {
        format!("/{s}")
    })
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, Error> {
        if url.len() > 4096 {
            return Err(Error::Url);
        }
        let rest = url.strip_prefix("https://").ok_or(Error::Url)?;
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        Ok(Self {
            origin: Origin::parse(authority)?,
            target: target(path)?,
        })
    }
    pub fn resolve(&self, location: &str) -> Result<Self, Error> {
        if !location.starts_with('/') {
            return Self::parse(location);
        }
        if location.len() > 4096 {
            return Err(Error::Url);
        }
        Ok(Self {
            origin: self.origin.clone(),
            target: target(location)?,
        })
    }
}
