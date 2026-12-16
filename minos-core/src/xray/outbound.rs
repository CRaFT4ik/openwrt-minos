use super::{private::Transport, Error, PrivateConfig};
use crate::{model::*, transit};
use serde_json::{json, Value};
use std::net::IpAddr;

pub(super) const BLOCK: &str = "deny";
pub(super) const DIRECT: &str = "native";

/// Compile transports only. No listener or routing policy is installed.
/// The caller provides a trusted bootstrap lookup and per-node approvals
/// for this document revision. Never log the host passed to the lookup.
pub fn compile_outbounds(
    doc: &Document,
    policy: &transit::Policy,
    inventory: &transit::Inventory,
    resolve: impl FnMut(&str) -> Option<IpAddr>,
    accepted_insecure: &[&str],
) -> Result<PrivateConfig, Error> {
    compile(doc, policy, inventory, resolve, None, accepted_insecure)
}

pub(super) fn compile(
    doc: &Document,
    policy: &transit::Policy,
    inventory: &transit::Inventory,
    mut resolve: impl FnMut(&str) -> Option<IpAddr>,
    reserved: Option<ipnet::Ipv4Net>,
    accepted_insecure: &[&str],
) -> Result<PrivateConfig, Error> {
    doc.validate().map_err(|_| Error::Document)?;
    transit::compile(policy, inventory).map_err(|_| Error::Transit)?;
    let mark = i32::try_from(policy.socket).map_err(|_| Error::Transit)?;
    let mut outbounds = vec![
        json!({"tag":BLOCK,"protocol":"blackhole"}),
        json!({"tag":DIRECT,"protocol":"freedom","streamSettings":{"sockopt":{"mark":mark}}}),
    ];
    let mut nodes = std::collections::BTreeMap::new();
    let mut pinned = |host: &Secret| {
        let ip = host
            .0
            .parse::<IpAddr>()
            .ok()
            .or_else(|| resolve(&host.0))
            .ok_or(Error::Endpoint)?
            .to_canonical();
        if ip.is_multicast() || ip.is_unspecified() || ip == std::net::Ipv4Addr::BROADCAST {
            return Err(Error::Endpoint);
        }
        if let IpAddr::V4(addr) = ip {
            if reserved.is_some_and(|net| net.contains(&addr)) {
                return Err(Error::Dns);
            }
        }
        Ok(ip)
    };
    for (index, node) in doc.nodes.iter().enumerate() {
        let tag = format!("node-{index}");
        let mut transport = Transport {
            tag: tag.clone(),
            timeout_secs: None,
            insecure_accepted: false,
        };
        let outbound = match &node.settings {
            NodeSettings::Shunt { .. } => continue,
            NodeSettings::Socks { host, port, auth } => {
                let mut server = json!({"address":pinned(host)?,"port":port});
                if let Some(a) = auth {
                    server["users"] = json!([{"user":a.username.0,"pass":a.password.0}]);
                }
                json!({
                    "tag": tag, "protocol": "socks",
                    "settings": {"servers": [server]},
                    "streamSettings": {"sockopt": {"mark": mark}}
                })
            }
            NodeSettings::VlessRealityVision(v) => {
                if v.noise {
                    return Err(Error::Noise);
                }
                if v.allow_insecure && !accepted_insecure.contains(&node.id.as_str()) {
                    return Err(Error::Insecure);
                }
                // REALITY authenticates by public key. TLS allowInsecure is inapplicable.
                // Retain the acknowledged import difference and probe deadline separately.
                transport.insecure_accepted = v.allow_insecure;
                transport.timeout_secs = Some(v.timeout_secs);
                vision(v, pinned(&v.host)?, &tag, mark)
            }
        };
        nodes.insert(node.id.clone(), transport);
        outbounds.push(outbound);
    }
    Ok(PrivateConfig {
        nodes,
        // Minos controls logging independently. Raw engine diagnostics may contain secrets.
        config: json!({
            "log": {"access": "none", "error": "none", "loglevel": "none", "dnsLog": false},
            "outbounds": outbounds
        }),
    })
}

fn vision(v: &Vision, ip: IpAddr, tag: &str, mark: i32) -> Value {
    let mut reality = json!({
        "fingerprint": v.fingerprint_override.unwrap_or(v.fingerprint),
        "serverName": v.sni.0, "publicKey": v.public_key.0, "shortId": v.short_id.0
    });
    if let Some(path) = &v.spider_x {
        reality["spiderX"] = json!(path.0);
    }
    let mut stream = json!({
        "network": "raw", "security": "reality",
        "realitySettings": reality, "sockopt": {"mark": mark}
    });
    if let Some(f) = &v.fragment {
        // Native fragmentation uses the marked connection itself, no secondary dialer.
        let range = |r: &Range| format!("{}-{}", r.start, r.end);
        let packets = match f.packets {
            Packets::Tlshello => "tlshello",
            Packets::All => "",
        };
        let settings = json!({
            "packets": packets, "lengths": [range(&f.length)],
            "maxSplit": range(&f.max_split), "delays": [range(&f.delay_ms)]
        });
        stream["finalmask"] = json!({"tcp": [{"type": "fragment", "settings": settings}]});
    }
    json!({
        "tag": tag, "protocol": "vless",
        "settings": {
            "address": ip, "port": v.port, "flow": "xtls-rprx-vision",
            "encryption": "none", "id": v.uuid.0
        },
        "streamSettings": stream
    })
}
