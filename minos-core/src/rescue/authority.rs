//! Product authority is supplied by the appliance owner. It asserts exclusive
//! custody across reboot (see Exclusion), a trusted clock, local processes,
//! service ports, firmware tools and absence of independent packet paths.
//! The daemon can check identity and drift; it cannot grant custody to itself.
use super::{invalid, require};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::{
    fs,
    io::{ErrorKind, Read, Result, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(crate) const PROFILE: &str = "static-bridge-v1";
pub(crate) const ROOT: &str = "/etc/minos";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    profile: String,
    xray_sha256: String,
    exclusive: bool,
    probe: Option<ProbeSettings>,
    #[serde(
        default,
        deserialize_with = "listeners",
        skip_serializing_if = "Option::is_none"
    )]
    local_doh: Option<Vec<SocketAddr>>,
    #[serde(
        default,
        deserialize_with = "pin",
        skip_serializing_if = "Option::is_none"
    )]
    router_dns_v2: Option<[u8; 32]>,
}
fn pin<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<[u8; 32]>, D::Error> {
    <[u8; 32]>::deserialize(d).map(Some)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProbeSettings {
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<std::net::IpAddr>,
}
#[derive(Clone)]
pub(crate) struct Probe {
    pub(crate) ip: std::net::IpAddr,
    pub(crate) health: crate::model::Health,
}
// Missing is the legacy System selection. Never decode null or an empty
// list as permission to use a direct upstream.
pub(crate) fn listeners<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<SocketAddr>>, D::Error> {
    let servers = Vec::<SocketAddr>::deserialize(d)?;
    crate::dns::check_local_servers(&servers)
        .map_err(|_| serde::de::Error::custom("invalid local DNS listeners"))?;
    Ok(Some(servers))
}

const MAX_BYTES: u64 = 4096;
#[cfg(test)]
pub(super) fn render(engine: [u8; 32], url: &str, ip: Option<std::net::IpAddr>) -> Result<Vec<u8>> {
    render_with_dns(engine, url, ip, None)
}

// Serialize with the same closed schema that will be read during boot.
// Passing URL validation alone does not ensure the final envelope fits.
pub(super) fn render_with_dns(
    engine: [u8; 32],
    url: &str,
    ip: Option<std::net::IpAddr>,
    local_doh: Option<&[SocketAddr]>,
) -> Result<Vec<u8>> {
    use std::fmt::Write as _;
    require(url.len() <= MAX_BYTES as usize)?;
    let mut xray_sha256 = String::with_capacity(64);
    for b in engine {
        write!(xray_sha256, "{b:02x}").map_err(|_| invalid())?;
    }
    let bytes = serde_json::to_vec(&Settings {
        profile: PROFILE.to_owned(),
        xray_sha256,
        exclusive: true,
        local_doh: local_doh.map(<[_]>::to_vec),
        router_dns_v2: None,
        probe: Some(ProbeSettings {
            url: url.to_owned(),
            ip,
        }),
    })?;
    let parsed = decode(&bytes)?;
    require(
        parsed.engine == engine
            && parsed.probe.is_some()
            && parsed.local_doh.as_deref() == local_doh,
    )?;
    Ok(bytes)
}
pub(super) fn parse(bytes: &[u8]) -> Result<([u8; 32], Option<Probe>)> {
    decode(bytes).map(|s| (s.engine, s.probe))
}

pub(super) fn seal_local(bytes: &[u8], digest: [u8; 32]) -> Result<Vec<u8>> {
    let mut settings: Settings = serde_json::from_slice(bytes)?;
    require(settings.local_doh.is_some() && settings.router_dns_v2.is_none())?;
    settings.router_dns_v2 = Some(digest);
    let out = serde_json::to_vec(&settings)?;
    require(handover(&out)? == Some(digest))?;
    Ok(out)
}
pub(super) fn handover(bytes: &[u8]) -> Result<Option<[u8; 32]>> {
    decode(bytes)?.handover()
}

struct Parsed {
    router_dns_v2: Option<[u8; 32]>,
    engine: [u8; 32],
    probe: Option<Probe>,
    local_doh: Option<Vec<SocketAddr>>,
}
impl Parsed {
    // A legacy list identifies listeners for read-only inspection. It never
    // commissioned a change to the router's resolver or WAN admission.
    fn handover(&self) -> Result<Option<[u8; 32]>> {
        require(self.local_doh.is_some() == self.router_dns_v2.is_some())?;
        Ok(self.router_dns_v2)
    }
}

fn decode(bytes: &[u8]) -> Result<Parsed> {
    require(bytes.len() <= MAX_BYTES as usize)?;
    let s: Settings = serde_json::from_slice(bytes)?;
    require(
        s.router_dns_v2
            .is_none_or(|pin| pin != [0; 32] && s.local_doh.is_some()),
    )?;
    require(s.profile == PROFILE && s.exclusive)?;
    let out = approved_digest(s.xray_sha256.as_bytes())?;
    let probe = if let Some(spec) = s.probe {
        let ip = crate::download::probe_target(&spec.url, spec.ip).ok_or_else(invalid)?;
        let health = crate::model::Health {
            enabled: true,
            timeout_secs: 12,
            interval_secs: 60,
            probe: Some(spec.url.into()),
        };
        require(
            crate::model::Document {
                health: health.clone(),
                ..Default::default()
            }
            .validate()
            .is_ok(),
        )?;
        Some(Probe { ip, health })
    } else {
        None
    };
    Ok(Parsed {
        router_dns_v2: s.router_dns_v2,
        engine: out,
        probe,
        local_doh: s.local_doh,
    })
}

pub(super) fn approved_digest(digest: &[u8]) -> Result<[u8; 32]> {
    require(
        digest.len() == 64
            && digest
                .iter()
                .all(|&b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
    )?;
    let mut out = [0; 32];
    for (i, pair) in digest.chunks_exact(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
    }
    require(out != [0; 32])?;
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(super) router_dns_v2: Option<[u8; 32]>,
    pub(crate) engine: [u8; 32],
    pub(crate) id: (u64, u64),
    pub(crate) digest: [u8; 32],
}
impl Grant {
    pub(crate) fn read() -> Result<Self> {
        Self::settings().map(|(grant, _)| grant)
    }
    pub(crate) fn settings() -> Result<(Self, Option<Probe>)> {
        let (grant, parsed) = Self::at(Path::new(ROOT), 0)?;
        parsed.handover()?;
        Ok((grant, parsed.probe))
    }

    fn at(root: &Path, uid: u32) -> Result<(Self, Parsed)> {
        use sha2::{Digest, Sha256};
        let d = fs::symlink_metadata(root)?;
        require(d.is_dir() && d.uid() == uid && d.mode() & 0o7777 == 0o700)?;
        let (bytes, id) = read(&root.join("runtime.json"), uid)?;
        let parsed = decode(&bytes)?;
        Ok((
            Self {
                router_dns_v2: parsed.router_dns_v2,
                engine: parsed.engine,
                id,
                digest: Sha256::digest(&bytes).into(),
            },
            parsed,
        ))
    }

    pub(crate) fn factory(root: &Path, uid: u32) -> Result<Option<(Self, crate::model::Resolver)>> {
        match fs::symlink_metadata(root.join("runtime.json")) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let (grant, parsed) = Self::at(root, uid)?;
        let mode = match parsed.local_doh {
            None => crate::model::Resolver::System,
            Some(local_doh) => crate::model::Resolver::Dnsmasq { local_doh },
        };
        Ok(Some((grant, mode)))
    }
}

pub(super) fn read(path: &Path, uid: u32) -> Result<(Vec<u8>, (u64, u64))> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.uid() == uid
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= MAX_BYTES,
    )?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    let after = fs::symlink_metadata(path)?;
    require(
        bytes.len() as u64 == m.len()
            && after.dev() == m.dev()
            && after.ino() == m.ino()
            && after.ctime() == m.ctime()
            && after.ctime_nsec() == m.ctime_nsec(),
    )?;
    Ok((bytes, (m.dev(), m.ino())))
}

pub(super) const PERMIT: &[u8] = b"static-bridge-v1\n";
/// Only the package installer on an independently verified fresh install
/// can create the directory. Never infer freshness from missing journals.
pub fn initialize_runtime() -> Result<()> {
    let etc = fs::symlink_metadata("/etc")?;
    require(
        etc.is_dir()
            && etc.uid() == 0
            && etc.mode() & 0o022 == 0
            && fs::metadata("/proc/self")?.uid() == 0,
    )?;
    initialize(Path::new(ROOT))
}
fn initialize(root: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(root)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("runtime-new"))?;
    f.write_all(PERMIT)?;
    f.sync_all()?;
    fs::File::open(root)?.sync_all()?;
    fs::File::open(root.parent().ok_or_else(invalid)?)?.sync_all()
}
pub(crate) fn fresh(root: &Path, revision: u64) -> Result<bool> {
    let path = root.join("runtime-new");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        m => {
            m?;
        }
    }
    require(revision == 0 && read(&path, fs::symlink_metadata(root)?.uid())?.0 == PERMIT)?;
    for n in ["group-high-v1", "group-high-v1.witness"] {
        require(
            matches!(fs::symlink_metadata(root.join(n)),Err(e) if e.kind()==ErrorKind::NotFound),
        )?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_listeners_do_not_commission_router_handover() {
        let url = "https://209.0.0.4:9443/health";
        let system = render([1; 32], url, None).unwrap();
        let legacy = render_with_dns(
            [1; 32],
            url,
            None,
            Some(&["127.0.0.1:5053".parse().unwrap()]),
        )
        .unwrap();
        assert_eq!(handover(&system).unwrap(), None);
        assert!(handover(&legacy).is_err());
        assert!(seal_local(&system, [2; 32]).is_err());
        assert!(seal_local(&legacy, [0; 32]).is_err());
        let valid = seal_local(&legacy, [2; 32]).unwrap();
        assert_eq!(handover(&valid).unwrap(), Some([2; 32]));
        let mut old: serde_json::Value = serde_json::from_slice(&valid).unwrap();
        old["router_dns_v1"] = old
            .as_object_mut()
            .unwrap()
            .remove("router_dns_v2")
            .unwrap();
        assert!(handover(&serde_json::to_vec(&old).unwrap()).is_err());
        assert!(seal_local(&valid, [3; 32]).is_err());
        for bytes in [&system, &legacy] {
            for bad in [
                serde_json::Value::Null,
                serde_json::json!([1]),
                serde_json::json!(vec![0; 32]),
            ] {
                let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                value["router_dns_v2"] = bad;
                assert!(handover(&serde_json::to_vec(&value).unwrap()).is_err());
            }
        }
    }
    #[test]
    fn dns_choice_is_explicit_and_never_falls_back_on_invalid_input() {
        let input = |extra: &str| {
            format!(
                r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true{extra}}}"#,
                "aa".repeat(32)
            )
        };
        assert!(decode(input("").as_bytes()).unwrap().local_doh.is_none());
        let approved = r#","local_doh":["127.0.0.1:5053","127.0.0.1:5054","127.0.0.1:5055"]"#;
        assert_eq!(
            decode(input(approved).as_bytes())
                .unwrap()
                .local_doh
                .unwrap()
                .len(),
            3
        );
        for bad in [
            "null",
            "[]",
            r#"["127.0.0.1:53"]"#,
            r#"["127.0.0.1:0"]"#,
            r#"["198.51.100.1:5053"]"#,
            r#"["127.0.0.1:5053","127.0.0.1:5053"]"#,
            r#"["[::ffff:127.0.0.1]:5053"]"#,
            r#"["127.0.0.1:5053",null]"#,
        ] {
            assert!(decode(input(&format!(",\"local_doh\":{bad}")).as_bytes()).is_err());
        }
    }

    #[test]
    fn health_target_is_explicit_and_unambiguous() {
        let input = |probe: &str| {
            format!(
                r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true,"probe":{probe}}}"#,
                "aa".repeat(32)
            )
        };
        for bad in [
            r#"{"url":"https://health.invalid/check"}"#,
            r#"{"url":"https://209.0.0.4:9443/test","ip":"209.0.0.5"}"#,
            r#"{"url":"https://health.invalid/check","ip":"127.0.0.1"}"#,
            r#"{"url":"https://user@health.invalid","ip":"209.0.0.4"}"#,
            r#"{"url":"https://health.invalid/check#x","ip":"209.0.0.4"}"#,
            r#"{"url":"http://209.0.0.4"}"#,
        ] {
            assert!(parse(input(bad).as_bytes()).is_err());
        }
        let p = parse(
            input(r#"{"url":"https://health.invalid:9443/generate_204?x=1","ip":"209.0.0.4"}"#)
                .as_bytes(),
        )
        .unwrap()
        .1
        .unwrap();
        assert_eq!(
            p.health.probe.unwrap().0,
            "https://health.invalid:9443/generate_204?x=1"
        );
        assert!(parse(input(r#"{"url":"https://209.0.0.4/probe"}"#).as_bytes()).is_ok());
    }
    #[test]
    fn explicit_grant_only() {
        let valid = format!(
            r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true}}"#,
            "aa".repeat(32)
        );
        assert_eq!(parse(valid.as_bytes()).unwrap().0, [0xaa; 32]);
        for bad in [
            valid.replace("true", "false"),
            valid.replace("true", r#"true,"extra":false"#),
            valid.replace("true", r#"true,"exclusive":false"#),
            valid.replace("static-bridge-v1", "isolated-eth1-v1"),
            valid.replace("aa", "00"),
            valid.replace("aa", "AA"),
            valid.replace("aa", "a"),
        ] {
            assert!(parse(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn never_reissue_first_install_even_after_consumption() {
        let root = std::env::temp_dir().join(format!("minos-factory-{}", std::process::id()));
        initialize(&root).unwrap();
        let permit = root.join("runtime-new");
        assert!(fresh(&root, 0).unwrap());
        assert!(fresh(&root, 1).is_err());
        fs::write(root.join("group-high-v1.witness"), []).unwrap();
        assert!(fresh(&root, 0).is_err());
        fs::remove_file(permit).unwrap();
        assert!(initialize(&root).is_err());
        assert!(!fresh(&root, 0).unwrap());
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;
    #[test]
    fn commission_round_trip_pins_exact_url_and_engine() {
        let expected = [0x3c; 32];
        let normal = "https://209.0.0.4:9443/health";
        let names = "https://Probe.invalid:9444/check?q=%41";
        let literal = "https://[2606:4700:4700::1111]/health";
        for (url, ip, actual) in [
            (normal, None, "209.0.0.4"),
            (names, Some("209.0.0.4".parse().unwrap()), "209.0.0.4"),
            (literal, None, "2606:4700:4700::1111"),
        ] {
            let bytes = render(expected, url, ip).unwrap();
            let (digest, probe) = parse(&bytes).unwrap();
            let probe = probe.unwrap();
            assert_eq!(digest, expected);
            assert_eq!(probe.ip.to_string(), actual);
            assert_eq!(probe.health.probe.unwrap().0, url);
            assert_eq!(bytes, render(expected, url, ip).unwrap());
        }
        for (url, ip) in [
            ("", None),
            (names, None),
            ("http://209.0.0.4:9443/health", None),
            ("https://u:p@209.0.0.4/health", None),
            ("https://209.0.0.4:0/", None),
            ("https://209.0.0.4/a#b", None),
            (normal, Some("209.0.0.5".parse().unwrap())),
            (names, Some("127.0.0.1".parse().unwrap())),
        ] {
            assert!(render(expected, url, ip).is_err());
        }
        assert!(render([0; 32], normal, None).is_err());
        // Valid URL alone, but no longer fits the private settings file.
        let long = format!("https://209.0.0.4/{}", "a".repeat(4000));
        assert!(crate::download::probe_target(&long, None).is_some());
        assert!(render(expected, &long, None).is_err());
    }
}
