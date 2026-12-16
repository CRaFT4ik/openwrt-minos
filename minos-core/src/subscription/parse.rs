use super::{filter::Filter, Feed};
use crate::model::{vision, Fingerprint, Subscription, Vision};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv6Addr},
};

const MAX_DECODED: usize = 1024 * 1024;
const MAX_RECORDS: usize = 1024;
const MAX_LINE: usize = 8192;

pub(super) fn feed(s: &Subscription, body: &[u8]) -> Option<Feed> {
    if body.len() > 4 * MAX_DECODED.div_ceil(3) + 2 {
        return None;
    }
    let filter = Filter::new(s)?;
    let decoded;
    let bytes = if body.starts_with(b"vless://") {
        body
    } else {
        let body = body
            .strip_suffix(b"\r\n")
            .or_else(|| body.strip_suffix(b"\n"))
            .unwrap_or(body);
        decoded = decode64(body, false)?;
        &decoded
    };
    if bytes.len() > MAX_DECODED {
        return None;
    }
    let mut ids = BTreeSet::new();
    let mut nodes = Vec::new();
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        if ids.len() >= MAX_RECORDS || line.len() > MAX_LINE || line.chars().any(char::is_control) {
            return None;
        }
        let (v, name) = parse_link(line)?;
        // Validate even discarded records. Remarks cannot distinguish services.
        if !ids.insert((v.host.0.clone(), v.port, v.uuid.0.clone())) {
            return None;
        }
        if filter.accepts(&name) {
            nodes.push(v);
        }
    }
    (!nodes.is_empty()).then_some(Feed { nodes })
}

// RFC 4648, one alphabet only, canonical unused bits. The envelope permits
// complete padding or no padding. REALITY keys are always raw URL-safe.
fn decode64(input: &[u8], key: bool) -> Option<Vec<u8>> {
    let mut len = input.len();
    while len > 0 && input[len - 1] == b'=' {
        len -= 1;
    }
    let padding = input.len() - len;
    if len == 0
        || len % 4 == 1
        || padding > 2
        || (padding > 0 && (key || !input.len().is_multiple_of(4)))
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(len * 3 / 4);
    let mut url = key;
    let mut standard = false;
    let mut acc = 0u16;
    let mut bits = 0;
    for &ch in &input[..len] {
        let n = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'/' if !url => {
                standard = true;
                62 + u8::from(ch == b'/')
            }
            b'-' | b'_' if !standard => {
                url = true;
                62 + u8::from(ch == b'_')
            }
            _ => return None,
        };
        acc = (acc << 6) | u16::from(n);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(bytes)
}

// Match PassWall URL decoding. A literal plus becomes space, %2B becomes plus.
fn decode(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut raw = input.bytes();
    while let Some(b) = raw.next() {
        if b == b'%' {
            let mut hex = || char::from(raw.next()?).to_digit(16);
            out.push((hex()? * 16 + hex()?) as u8);
        } else {
            out.push(if b == b'+' { b' ' } else { b });
        }
    }
    let text = String::from_utf8(out).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}

fn authority(input: &str) -> Option<(String, String, u16, String)> {
    let (uuid, authority) = input.split_once('@')?;
    let (host, port) = authority.rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) || port.starts_with('0') {
        return None;
    }
    let fallback = format!("{}:{port}", host.trim_matches(['[', ']']));
    let host = if let Some(inner) = host.strip_prefix('[') {
        let addr = inner.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?;
        if addr.to_ipv4_mapped().is_some() {
            return None;
        }
        addr.to_string()
    } else {
        if host.contains(':') {
            return None;
        }
        host.to_ascii_lowercase()
    };
    if host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
    {
        return None;
    }
    Some((
        decode(uuid)?.to_ascii_lowercase(),
        host,
        port.parse().ok()?,
        fallback,
    ))
}

pub(crate) fn manual_link(line: &str) -> Option<Vision> {
    if line.len() > MAX_LINE || line.chars().any(char::is_control) {
        return None;
    }
    // Password inputs fold pasted newlines, even inside a fragment.
    if line
        .strip_prefix("vless://")?
        .as_bytes()
        .windows(8)
        .any(|w| w.eq_ignore_ascii_case(b"vless://"))
    {
        return None;
    }
    parse_link(line).map(|(v, _)| v)
}

fn parse_link(line: &str) -> Option<(Vision, String)> {
    let (link, label) = line.split_once('#').unwrap_or((line, ""));
    if link.contains(char::is_whitespace) {
        return None;
    }
    let (authority_text, query) = link.strip_prefix("vless://")?.split_once('?')?;
    let (uuid, host, port, fallback) =
        authority(authority_text.strip_suffix('/').unwrap_or(authority_text))?;
    let name = if label.is_empty() {
        fallback
    } else {
        decode(label)?
    };
    if name.len() > 1024 || label.contains('#') || name == "NULL" {
        return None;
    }
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        // Only canonical literal parameter names. No escaped aliases.
        if params.len() >= 12 || params.insert(key, decode(value)?).is_some() {
            return None;
        }
    }
    if !matches!(params.remove("type")?.as_str(), "raw" | "tcp")
        || params.remove("security")? != "reality"
        || params.remove("encryption")? != "none"
        || params.remove("flow")? != "xtls-rprx-vision"
        || params.remove("headerType").is_some_and(|s| s != "none")
        || params
            .remove("allowInsecure")
            .is_some_and(|s| s != "0" && s != "false")
    {
        return None;
    }
    let fingerprint = match params.remove("fp")?.as_str() {
        "chrome" => Fingerprint::Chrome,
        "firefox" => Fingerprint::Firefox,
        "safari" => Fingerprint::Safari,
        "edge" => Fingerprint::Edge,
        "randomized" => Fingerprint::Randomized,
        "random" => Fingerprint::Random,
        _ => return None,
    };
    let public_key = params.remove("pbk")?;
    if public_key.len() != 43
        || decode64(public_key.as_bytes(), true)?
            .iter()
            .all(|&b| b == 0)
    {
        return None;
    }
    let v = Vision {
        host: host.into(),
        port,
        uuid: uuid.into(),
        sni: params.remove("sni")?.into(),
        public_key: public_key.into(),
        short_id: params.remove("sid")?.to_ascii_lowercase().into(),
        spider_x: params.remove("spx").map(Into::into),
        fingerprint,
        // New-node defaults only. Reconciliation preserves local choices.
        fingerprint_override: None,
        allow_insecure: false,
        timeout_secs: 60,
        fragment: None,
        noise: false,
    };
    (params.is_empty() && vision(&v)).then_some((v, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_credentials_and_spider_path() {
        let (v,_)=parse_link("vless://%312345678-1234-1234-1234-123456789abc@[2001:DB8::1]:443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af&spx=%2Fpath+one%3Fa%3D%2B%26b%3D2").unwrap();
        assert!(v.spider_x.unwrap().0 == "/path one?a=+&b=2");
        assert!(v.host.0 == "2001:db8::1");
        assert!(v.uuid.0 == "12345678-1234-1234-1234-123456789abc");
        assert!(!v.allow_insecure);
    }
}
