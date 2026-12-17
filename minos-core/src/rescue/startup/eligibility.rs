//! Read-only first-install check. No grant, writer, directory creation,
//! network probes, engine execution, startup or Store::open here.
//! Eligibility expires with the sample. Repeat before accepting consent.
use super::*;
use std::{io::Read, os::unix::fs::OpenOptionsExt, time::Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ineligible {
    Installation,
    PriorState,
    Files,
    Pending,
    Profile,
    Topology,
    Offload,
    Engine,
    Unavailable,
}
use Ineligible::*;
type Check<T> = std::result::Result<T, Ineligible>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Eligibility {
    pub(crate) wan_change: bool,
    pub(crate) snapshot: [u8; 32],
    pub(crate) engine: [u8; 32],
    pub(super) platform: [u8; 32],
    pub(super) config_id: [u8; 32],
    pub(super) networks: [ipnet::IpNet; 4],
}

// Log only fixed phase names. Do not expose a failed snapshot over RPC.
fn topology_refusal(phase: &'static str) -> Ineligible {
    eprintln!("minos: setup topology {phase}");
    Topology
}

pub(super) fn preview(mut v: Value) -> Check<bool> {
    project_settings(&mut v)
}
pub(super) fn project_settings(v: &mut Value) -> Check<bool> {
    let settings = one(&v["minos_rescue"]).map_err(|_| Profile)?;
    if settings["profile"] != authority::PROFILE
        || settings["enabled"] != "0"
        || settings[".type"] != "rescue"
        || settings[".name"] != "main"
        || fields(settings, &["enabled", "profile"]).is_err()
    {
        return Err(Profile);
    }
    let defaults = one(&v["defaults"]).map_err(|_| Offload)?;
    if defaults[".type"] != "defaults"
        || ["flow_offloading", "flow_offloading_hw"]
            .iter()
            .any(|k| defaults.get(k).is_some_and(|x| x != "0"))
    {
        return Err(Offload);
    }
    v["minos_rescue"][0]["enabled"] = json!("1");
    let wan = v["network"]
        .as_array_mut()
        .ok_or_else(|| topology_refusal("network"))?
        .iter_mut()
        .find(|i| i[".type"] == "interface" && i[".name"] == "wan")
        .ok_or_else(|| topology_refusal("wan"))?;
    let change = match wan.get("auto") {
        None => true,
        Some(a) if a == "1" => true,
        Some(a) if a == "0" => false,
        _ => return Err(topology_refusal("wan-auto")),
    };
    wan["auto"] = json!("0");
    validate(v).map_err(|_| topology_refusal("validate"))?;
    Ok(change)
}

fn trusted_dir(path: &Path, uid: u32) -> Result<fs::Metadata> {
    let d = fs::symlink_metadata(path)?;
    require(d.is_dir() && d.uid() == uid && d.mode() & 0o7022 == 0)?;
    Ok(d)
}

fn missing(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path),Err(e) if e.kind()==ErrorKind::NotFound)
}
fn standby(root: &Path, uid: u32) -> Check<[u8; 32]> {
    let d = trusted_dir(root, uid).map_err(|_| Installation)?;
    if d.mode() & 0o7777 != 0o700 {
        return Err(Installation);
    }
    let (permit, id) = authority::read(&root.join("runtime-new"), uid).map_err(|_| Installation)?;
    if permit != authority::PERMIT {
        return Err(Installation);
    }
    let (bytes, state) = authority::read(&root.join("state"), uid).map_err(|_| PriorState)?;
    if !crate::store::factory_state(&bytes) {
        return Err(PriorState);
    }
    for entry in fs::read_dir(root).map_err(|_| Installation)? {
        let name = entry.map_err(|_| Installation)?.file_name();
        if name != "runtime-new" && name != "state" {
            return Err(PriorState);
        }
    }
    let mut hash = Sha256::new();
    for x in [d.dev(), d.ino(), id.0, id.1, state.0, state.1] {
        hash.update(x.to_be_bytes());
    }
    hash.update(permit);
    hash.update(bytes);
    Ok(hash.finalize().into())
}
fn fresh_install() -> Check<[u8; 32]> {
    trusted_dir(Path::new("/etc"), 0).map_err(|_| Installation)?;
    let tmp = fs::symlink_metadata("/tmp").map_err(|_| Installation)?;
    if !tmp.is_dir() || tmp.uid() != 0 || tmp.mode() & 0o1000 == 0 {
        return Err(Installation);
    }
    trusted_dir(Path::new("/tmp/run"), 0).map_err(|_| Installation)?;
    if !missing(Path::new("/tmp/run/minos")) || !missing(Path::new("/tmp/minos-rescue")) {
        return Err(PriorState);
    }
    standby(Path::new(authority::ROOT), 0)
}

pub(super) fn pending(dir: &Path, uid: u32) -> Check<()> {
    if missing(dir) {
        return Ok(());
    }
    trusted_dir(dir, uid).map_err(|_| Files)?;
    for name in CONFIG {
        let path = dir.join(name);
        if missing(&path) {
            continue;
        }
        let m = fs::symlink_metadata(path).map_err(|_| Files)?;
        if !m.is_file() || m.uid() != uid || m.mode() & 0o022 != 0 || m.nlink() != 1 {
            return Err(Files);
        }
        if m.len() != 0 {
            return Err(Pending);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Artifact {
    dev: u64,
    ino: u64,
    size: u64,
    seconds: i64,
    nanos: i64,
}
fn artifact(path: &Path, uid: u32, mode: u32, max: u64) -> Result<Artifact> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_file()
            && m.uid() == uid
            && m.mode() & 0o7777 == mode
            && m.nlink() == 1
            && (1..=max).contains(&m.len()),
    )?;
    Ok(Artifact {
        dev: m.dev(),
        ino: m.ino(),
        size: m.len(),
        seconds: m.ctime(),
        nanos: m.ctime_nsec(),
    })
}
fn open(path: &Path, expected: Artifact) -> Result<fs::File> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let m = f.metadata()?;
    require(m.dev() == expected.dev && m.ino() == expected.ino)?;
    Ok(f)
}
fn artifacts(pin: &Path, bin: &Path, uid: u32) -> Result<[Artifact; 2]> {
    Ok([
        artifact(pin, uid, 0o644, 65)?,
        artifact(bin, uid, 0o755, 128 << 20)?,
    ])
}
fn engine(pin: &Path, bin: &Path, uid: u32, end: Instant) -> Result<([u8; 32], [Artifact; 2])> {
    let files = artifacts(pin, bin, uid)?;
    let [approval, binary] = files;
    let mut bytes = [0; 65];
    open(pin, approval)?.read_exact(&mut bytes)?;
    require(bytes[64] == b'\n')?;
    let expected = authority::approved_digest(&bytes[..64])?;
    let mut f = open(bin, binary)?.take(binary.size);
    let mut hash = Sha256::new();
    let mut buf = [0; 32768];
    while f.limit() > 0 {
        require(Instant::now() < end)?;
        let n = f.read(&mut buf)?;
        require(n > 0)?;
        hash.update(&buf[..n]);
    }
    require(<[u8; 32]>::from(hash.finalize()) == expected && artifacts(pin, bin, uid)? == files)?;
    Ok((expected, files))
}

const BOOT_FILES: [(&str, u32, u64); 7] = [
    ("/etc/openwrt_release", 0o644, 8192),
    ("/etc/init.d/minos-rescue", 0o755, 65536),
    ("/usr/sbin/minos-rescue", 0o755, 16 << 20),
    ("/usr/sbin/minosd", 0o755, 32 << 20),
    ("/usr/bin/ucode", 0o755, 16 << 20),
    ("/usr/bin/curl", 0o755, 16 << 20),
    ("/etc/ssl/certs/ca-certificates.crt", 0o644, 4 << 20),
];

fn platform_files() -> Result<Vec<Artifact>> {
    BOOT_FILES
        .iter()
        .map(|(name, mode, limit)| artifact(Path::new(name), 0, *mode, *limit))
        .collect()
}

fn platform(end: Instant) -> Result<([u8; 32], Vec<Artifact>)> {
    let files = platform_files()?;
    let mut hash = Sha256::new();
    hash.update(b"minos-boot-v1");
    let mut buf = [0; 32768];
    for ((name, _, _), meta) in BOOT_FILES.iter().zip(&files) {
        let mut f = open(Path::new(name), *meta)?.take(meta.size);
        hash.update(meta.size.to_be_bytes());
        while f.limit() > 0 {
            require(Instant::now() < end)?;
            let n = f.read(&mut buf)?;
            require(n > 0)?;
            hash.update(&buf[..n]);
        }
    }
    require(platform_files()? == files)?;
    Ok((hash.finalize().into(), files))
}

pub(super) struct BootFiles {
    pub(super) engine: [u8; 32],
    pub(super) platform: [u8; 32],
    files: Vec<Artifact>,
    xray: [Artifact; 2],
}

impl BootFiles {
    pub(super) fn read() -> Result<Self> {
        let end = Instant::now() + Duration::from_secs(12);
        tools().map_err(|_| invalid())?;
        let (platform, files) = platform(end)?;
        let (engine, xray) = engine(
            Path::new("/usr/share/minos/xray.sha256"),
            Path::new("/usr/bin/xray"),
            0,
            end,
        )?;
        Ok(Self {
            platform,
            files,
            engine,
            xray,
        })
    }
    pub(super) fn unchanged(&self) -> Result<()> {
        require(
            platform_files()? == self.files
                && artifacts(
                    Path::new("/usr/share/minos/xray.sha256"),
                    Path::new("/usr/bin/xray"),
                    0,
                )? == self.xray,
        )
    }
}

pub(super) fn tools() -> Check<()> {
    for p in [
        "/usr",
        "/usr/bin",
        "/usr/sbin",
        "/usr/share",
        "/usr/share/minos",
        "/usr/share/xray",
    ] {
        trusted_dir(Path::new(p), 0).map_err(|_| Engine)?;
    }
    for p in ["/usr/bin/ucode", "/usr/sbin/nft"] {
        artifact(Path::new(p), 0, 0o755, 16 << 20).map_err(|_| Files)?;
    }
    Ok(())
}

pub(crate) fn eligibility() -> Check<Eligibility> {
    let end = Instant::now() + Duration::from_secs(12);
    let install = fresh_install()?;
    let original = edits::capture()?;
    let config_id = original.id;
    let dependencies = crate::transaction::probe_dependencies().map_err(|_| Files)?;
    let owner = crate::transaction::identity().map_err(|_| Unavailable)?;
    tools()?;
    let value = settings().map_err(|_| Unavailable)?;
    let wan_change = preview(value.clone())?;
    original.verify(value.clone())?;
    let pin = Path::new("/usr/share/minos/xray.sha256");
    let bin = Path::new("/usr/bin/xray");
    let (engine, files) = engine(pin, bin, 0, end).map_err(|_| Engine)?;
    let (platform, boot_files) = platform(end).map_err(|_| Files)?;
    let mut watch = topology::Watch::subscribe()
        .and_then(|w| w.acquire())
        .map_err(|_| Unavailable)?;
    let inv = watch.inventory();
    let links = ports(inv, false).map_err(|_| topology_refusal("ports"))?;
    let bridge = *inv
        .links
        .iter()
        .find(|(_, l)| l.name == "br-lan")
        .ok_or_else(|| topology_refusal("bridge"))?
        .0;
    if !topology::site::standby(inv, links, bridge).map_err(|e| {
        if matches!(e, topology::Error::Conflict) {
            Offload
        } else {
            Unavailable
        }
    })? {
        return Err(topology_refusal("standby"));
    }
    let mut networks = Vec::with_capacity(4);
    for (name, idx) in [("lan", bridge), ("wan", links[1])] {
        let section = value["network"]
            .as_array()
            .ok_or_else(|| topology_refusal("interfaces"))?
            .iter()
            .find(|i| i[".name"] == name)
            .ok_or_else(|| topology_refusal("interface"))?;
        let (v4, v6) = addresses(section).map_err(|_| topology_refusal("addresses"))?;
        networks.extend([ipnet::IpNet::from(v4), ipnet::IpNet::from(v6)]);
        let mut count = 0;
        for a in inv
            .addresses
            .iter()
            .filter(|a| a.index == idx && a.scope == 0)
        {
            let found = (a.local, a.prefix);
            if found != (v4.addr().into(), v4.prefix_len())
                && found != (v6.addr().into(), v6.prefix_len())
            {
                eprintln!(
                    "minos: setup topology address-mismatch {name} ipv4={}",
                    a.local.is_ipv4()
                );
                return Err(Topology);
            }
            count += 1;
        }
        if count != 2 && !(name == "wan" && !wan_change && count == 0) {
            eprintln!(
                "minos: setup topology address-count {name} empty={} wan_change={wan_change}",
                count == 0
            );
            return Err(Topology);
        }
    }
    let mut hash = Sha256::new();
    hash.update(b"minos-static-bridge-v1\0");
    hash.update(install);
    hash.update(config_id);
    hash.update(engine);
    hash.update(platform);
    hash.update(dependencies);
    hash.update(serde_json::to_vec(&owner).map_err(|_| Unavailable)?);
    hash.update([u8::from(wan_change)]);
    for index in [bridge, links[0], links[1]] {
        hash.update(index.to_be_bytes());
    }
    for artifact in files {
        hash.update(artifact.dev.to_be_bytes());
        hash.update(artifact.ino.to_be_bytes());
        hash.update(artifact.size.to_be_bytes());
        hash.update(artifact.seconds.to_be_bytes());
        hash.update(artifact.nanos.to_be_bytes());
    }
    tools()?;
    if crate::transaction::probe_dependencies().map_err(|_| Files)? != dependencies
        || crate::transaction::identity().map_err(|_| Unavailable)? != owner
        || fresh_install()? != install
        || edits::capture()?.id != config_id
        || platform_files().map_err(|_| Files)? != boot_files
        || artifacts(pin, bin, 0).map_err(|_| Engine)? != files
    {
        return Err(Unavailable);
    }
    watch.reobserve().map_err(|issue| {
        eprintln!("minos: setup topology reobserve {issue:?}");
        Topology
    })?;
    if Instant::now() >= end {
        return Err(Unavailable);
    }
    Ok(Eligibility {
        platform,
        config_id,
        networks: networks.try_into().map_err(|_| Topology)?,
        wan_change,
        snapshot: hash.finalize().into(),
        engine,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    fn fixture(name: &str, check: impl FnOnce(&Path, u32)) {
        let path = Path::new("/tmp").join(format!("minos-standby-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        check(&path, fs::metadata(&path).unwrap().uid());
        fs::remove_dir_all(path).unwrap();
    }
    fn put(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn standby_only_accepts_the_unspent_factory_selector() {
        fixture("selector", |root, uid| {
            let store = crate::store::Store::open_for_test(root).unwrap();
            let marker = root.join("runtime-new");
            assert_eq!(standby(root, uid), Err(Installation));
            put(&marker, authority::PERMIT, 0o600);
            let fresh = standby(root, uid).unwrap();
            assert_eq!(standby(root, uid).unwrap(), fresh);
            assert_eq!(standby(root, uid ^ 1), Err(Installation));
            for name in [
                "runtime.json",
                "generation-b",
                "group-high-v1.witness",
                "writing",
                "old",
            ] {
                let p = root.join(name);
                put(&p, [], 0o600);
                assert_eq!(standby(root, uid), Err(PriorState));
                fs::remove_file(p).unwrap();
            }
            put(&marker, authority::PERMIT, 0o644);
            assert_eq!(standby(root, uid), Err(Installation));
            put(&marker, PROFILE, 0o600);
            assert_eq!(standby(root, uid), Err(Installation));
            put(&marker, authority::PERMIT, 0o600);
            let selector = root.join("state");
            let mut state: Value = serde_json::from_slice(&fs::read(&selector).unwrap()).unwrap();
            state["high"] = json!(1);
            put(&selector, serde_json::to_vec(&state).unwrap(), 0o600);
            assert_eq!(standby(root, uid), Err(PriorState));
            drop(store);
        });
    }
    #[test]
    fn standby_never_creates_or_follows_uci_deltas() {
        fixture("changes", |dir, uid| {
            let p = dir.join("network");
            assert_eq!(pending(dir, uid), Ok(()));
            assert!(missing(&p));
            put(&p, b"", 0o600);
            assert_eq!(pending(dir, uid), Ok(()));
            put(&p, b"x", 0o600);
            assert_eq!(pending(dir, uid), Err(Pending));
            assert_eq!(fs::read(&p).unwrap(), b"x");
            symlink(&p, dir.join("minos_rescue")).unwrap();
            assert_eq!(pending(dir, uid), Err(Files));
        });
    }
    #[test]
    fn standby_pin_must_match_exact_regular_executable() {
        fixture("engine", |dir, uid| {
            let bin = dir.join("xray");
            let pin = dir.join("pin");
            let payload = b"synthetic executable";
            let digest = Sha256::digest(payload);
            let signed = format!("{digest:x}\n");
            put(&pin, &signed, 0o644);
            put(&bin, payload, 0o755);
            let read = || engine(&pin, &bin, uid, Instant::now() + Duration::from_secs(2));
            assert_eq!(read().unwrap().0, <[u8; 32]>::from(digest));
            assert!(engine(&pin, &bin, uid, Instant::now()).is_err());
            put(&bin, payload, 0o777);
            assert!(read().is_err());
            put(&bin, b"synthetic executablE", 0o755);
            assert!(read().is_err());
            put(&bin, payload, 0o755);
            for bad in [
                signed.trim().into(),
                signed.to_uppercase(),
                format!("{signed}\n"),
            ] {
                put(&pin, bad, 0o644);
                assert!(read().is_err());
            }
            fs::remove_file(&pin).unwrap();
            symlink(&bin, &pin).unwrap();
            assert!(read().is_err());
        });
    }
}
