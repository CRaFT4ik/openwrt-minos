//! First-boot handover of the libc resolver for an explicitly selected
//! local DoH installation. Never change the upstream .auto file.
use super::*;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn word(token: &str) -> Result<&str> {
    let value = if token.starts_with(['\'', '"']) {
        token[1..].strip_suffix(&token[..1]).ok_or_else(invalid)?
    } else {
        require(!token.contains('#'))?;
        token
    };
    require(!value.is_empty() && !value.contains(['\'', '"', ';', '\\']))?;
    Ok(value)
}

fn field<'a>(line: &mut &'a str) -> Result<Option<&'a str>> {
    *line = line.trim_start_matches([' ', '\t']);
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let len = match line.as_bytes()[0] {
        b'\'' | b'"' => 1 + line[1..].find(&line[..1]).ok_or_else(invalid)? + 1,
        _ => line.find([' ', '\t']).unwrap_or(line.len()),
    };
    let (token, rest) = line.split_at(len);
    require(rest.is_empty() || rest.starts_with([' ', '\t']))?;
    *line = rest;
    Ok(Some(word(token)?))
}

// Only canonical single-line UCI declarations. In particular, '#' inside a
// quoted server address is a port delimiter, not the start of a comment.
fn project(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    require(!text.contains('\0'))?;
    let mut start = None;
    let mut index = 0;
    let mut dns = false;
    let mut domain = None;
    let mut local = None;
    let mut noresolv = false;
    for line in text.split_inclusive('\n') {
        index += line.len();
        let mut rest = line.trim_end_matches('\n');
        require(!line.contains('\r') && !line.trim_end().ends_with('\\'))?;
        let Some(verb) = field(&mut rest)? else {
            continue;
        };
        let key = field(&mut rest)?.ok_or_else(invalid)?;
        let value = field(&mut rest)?;
        require(field(&mut rest)?.is_none())?;
        match verb {
            "config" => {
                dns = key == "dnsmasq";
                if dns {
                    require(start.replace(index).is_none() && line.ends_with('\n'))?;
                }
            }
            "option" | "list" => {
                let value = value.ok_or_else(invalid)?;
                if !dns {
                    continue;
                }
                match key {
                    "localuse" => {
                        require(verb == "option" && matches!(value, "0" | "1") && local.is_none())?;
                        local = Some(value.as_ptr() as usize - bytes.as_ptr() as usize);
                    }
                    "domain" => {
                        require(verb == "option" && domain.replace(value).is_none())?;
                    }
                    "noresolv" => {
                        require(verb == "option" && !noresolv && value == "1")?;
                        noresolv = true;
                    }
                    "resolvfile" => {
                        require(verb == "option" && value == "/tmp/resolv.conf.d/resolv.conf.auto")?
                    }
                    "add_local_domain" | "confdir" | "extraconftext" => return Err(invalid()),
                    _ => {}
                }
            }
            _ => return Err(invalid()),
        }
    }
    require(noresolv)?;
    let start = start.ok_or_else(invalid)?;
    let mut next = bytes.to_vec();
    if let Some(i) = local {
        next[i] = b'0';
    } else {
        next.splice(start..start, b"\toption localuse '0'\n".iter().copied());
    }
    require(next.len() <= 256 << 10)?;
    let mut payload = Vec::new();
    if let Some(domain) = domain {
        require(
            domain.len() <= 253
                && domain.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }),
        )?;
        writeln!(payload, "search {domain}")?;
    }
    payload.extend_from_slice(b"nameserver 127.0.0.1\nnameserver ::1\n");
    Ok((next, payload))
}

fn link(path: &Path, uid: u32, target: &str) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_symlink()
            && m.uid() == uid
            && m.nlink() == 1
            && fs::read_link(path)?.as_os_str() == target,
    )
}
fn stable(dir: &Path, uid: u32, payload: &[u8], install: bool) -> Result<()> {
    let d = fs::symlink_metadata(dir)?;
    require(d.is_dir() && d.uid() == uid && d.mode() & 0o7022 == 0)?;
    let file = dir.join("resolv.conf");
    if install && fs::symlink_metadata(&file)?.is_symlink() {
        link(&file, uid, "resolv.conf.auto")?;
        let temp = dir.join(".minos-resolv.writing");
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        out.write_all(payload)?;
        out.set_permissions(fs::Permissions::from_mode(0o644))?;
        out.sync_all()?;
        link(&file, uid, "resolv.conf.auto")?;
        fs::rename(&temp, &file)?;
    }
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&file)?;
    let m = f.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == uid
            && m.mode() & 0o7777 == 0o644
            && m.len() == payload.len() as u64,
    )?;
    let mut contents = vec![0; payload.len()];
    f.read_exact(&mut contents)?;
    let after = fs::symlink_metadata(file)?;
    require(
        contents == payload
            && m.ino() == after.ino()
            && m.dev() == after.dev()
            && m.ctime() == after.ctime()
            && m.ctime_nsec() == after.ctime_nsec(),
    )
}

type Hash = [u8; 32];

// Keep section and list order, but normalize UCI quoting, comments and
// independent option order. Retain every proxy option and unknown fields
// in resolver sections. Reject duplicate scalars and mixed lists/scalars.
fn dns_settings(bytes: &[u8], proxy: bool) -> Result<Hash> {
    use std::collections::{BTreeMap, BTreeSet};
    #[derive(Serialize)]
    struct Section<'a> {
        kind: &'a str,
        name: Option<&'a str>,
        options: BTreeMap<&'a str, (&'a str, Vec<&'a str>)>,
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    require(!text.contains(['\0', '\r']))?;
    let mut names = BTreeSet::new();
    let mut sections: Vec<Section<'_>> = vec![];
    let identifier = |v: &str| v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    for mut line in text.split('\n') {
        require(!line.trim_end().ends_with('\\'))?;
        let Some(verb) = field(&mut line)? else {
            continue;
        };
        let key = field(&mut line)?.ok_or_else(invalid)?;
        let value = field(&mut line)?;
        require(field(&mut line)?.is_none())?;
        if verb == "config" {
            require(key.split('-').all(identifier))?;
            if let Some(name) = value {
                require(identifier(name) && names.insert(name))?;
            }
            sections.push(Section {
                kind: key,
                name: value,
                options: BTreeMap::new(),
            });
            continue;
        }
        require(matches!(verb, "option" | "list") && identifier(key))?;
        let section = sections.last_mut().ok_or_else(invalid)?;
        let val = value.ok_or_else(invalid)?;
        let (kind, values) = section.options.entry(key).or_insert_with(|| (verb, vec![]));
        require(*kind == verb && (verb == "list" || values.is_empty()))?;
        values.push(val);
    }
    if !proxy {
        sections.retain_mut(|s| match s.kind {
            "host" | "odhcpd" => false,
            "dhcp" => {
                // Preserve announced resolvers and DHCP option overrides.
                s.options.retain(|key, _| {
                    !matches!(*key, "start" | "limit" | "leasetime" | "dynamicdhcp")
                });
                !s.options.is_empty()
            }
            "dnsmasq" => {
                s.options
                    .retain(|key, _| !matches!(*key, "leasefile" | "authoritative" | "logdhcp"));
                true
            }
            _ => true,
        });
    }
    Ok(Sha256::digest(serde_json::to_vec(&sections)?).into())
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    before: Hash,
    after: Hash,
    semantic: Hash,
    // Review -> confirmation -> staging only. After reboot all that is
    // durable is content and owner metadata, including the resolver bytes.
    #[serde(skip)]
    observation: Option<Hash>,
}
struct Current {
    record: Record,
    edit: edits::Edit,
    payload: Vec<u8>,
}
fn capture() -> Result<Current> {
    read(DnsRead::Admission)
}
fn read(mode: DnsRead) -> Result<Current> {
    capture_in(
        Path::new("/etc/config"),
        Path::new("/tmp/.uci"),
        Path::new("/var/run/uci"),
        0,
        mode,
    )
}
fn capture_in(
    config: &Path,
    deltas: &Path,
    overrides: &Path,
    uid: u32,
    mode: DnsRead,
) -> Result<Current> {
    let unshadowed = || {
        for name in ["dhcp", "https-dns-proxy"] {
            require(matches!(
                fs::symlink_metadata(overrides.join(name)),
                Err(e) if e.kind() == ErrorKind::NotFound
            ))?;
        }
        Ok::<(), std::io::Error>(())
    };
    unshadowed()?;
    eligibility::pending(deltas, uid).map_err(|_| invalid())?;
    let mut source = None;
    let mut proxy = None;
    let mut observation = Sha256::new();
    scan_packages(
        config,
        deltas,
        uid,
        &["dhcp", "https-dns-proxy"],
        mode,
        |name, m, bytes| {
            observation.update(m.dev().to_be_bytes());
            observation.update(m.ino().to_be_bytes());
            observation.update(m.ctime().to_be_bytes());
            observation.update(m.ctime_nsec().to_be_bytes());
            let pin = Sha256::new()
                .chain_update(m.uid().to_be_bytes())
                .chain_update(m.mode().to_be_bytes())
                .chain_update(m.gid().to_be_bytes());
            if name == "dhcp" {
                source = Some((pin, bytes, m.mode() & 0o7777, m.gid()));
            } else {
                proxy = Some((pin.chain_update(&bytes).finalize(), bytes, m.mode()));
            }
        },
    )?;
    unshadowed()?;
    let (pin, bytes, mode, gid) = source.ok_or_else(invalid)?;
    let (proxy_pin, proxy_bytes, proxy_mode) = proxy.ok_or_else(invalid)?;
    require((mode | proxy_mode) & 0o7000 == 0)?;
    let (next, payload) = project(&bytes)?;
    let semantic = Sha256::new()
        .chain_update(b"minos-router-dns-v2")
        .chain_update(dns_settings(&next, false)?)
        .chain_update(dns_settings(&proxy_bytes, true)?)
        .chain_update(Sha256::digest(&payload))
        .finalize()
        .into();
    let pin = pin
        .chain_update(b"minos-router-dns-v1")
        .chain_update(proxy_pin)
        .chain_update(Sha256::digest(&payload));
    let record = Record {
        semantic,
        observation: Some(observation.finalize().into()),
        before: pin.clone().chain_update(&bytes).finalize().into(),
        after: pin.chain_update(&next).finalize().into(),
    };
    Ok(Current {
        record,
        edit: edits::Edit::dhcp(bytes, mode, gid, next),
        payload,
    })
}
impl Record {
    #[cfg(test)]
    pub(super) fn fixture(before: Hash, after: Hash) -> Self {
        Self {
            before,
            after,
            semantic: after,
            observation: None,
        }
    }
    pub(super) fn pin(self) -> Hash {
        self.semantic
    }
    pub(super) fn review() -> Result<Self> {
        let s = capture()?;
        s.cursor()?;
        let (again, output) = project(s.edit.replacement())?;
        require(again == s.edit.replacement() && output == s.payload)?;
        Ok(s.record)
    }
    pub(super) fn bind(self, digest: Hash) -> Hash {
        Sha256::new()
            .chain_update(digest)
            .chain_update(self.before)
            .chain_update(self.after)
            .chain_update(self.semantic)
            .chain_update(self.observation.unwrap_or_default())
            .finalize()
            .into()
    }
    pub(super) fn original(self) -> Result<()> {
        require(self.accepts_source(capture()?.record))
    }
    fn accepts_source(self, actual: Self) -> bool {
        self.semantic == actual.semantic
            && self.before == actual.before
            && self.after == actual.after
            && (self.observation.is_none() || self.observation == actual.observation)
    }
    fn final_image(self, actual: Self) -> bool {
        self.semantic == actual.semantic
            && actual.before == self.after
            && actual.after == self.after
    }
    pub(super) fn installed(self) -> Result<()> {
        require(self.final_image(capture()?.record))
    }
    pub(super) fn apply(self) -> Result<()> {
        let s = capture()?;
        if self.final_image(s.record) {
            return Ok(());
        }
        require(self.accepts_source(s.record))?;
        publish::dhcp(&s.edit)?;
        self.installed()
    }
}
// Cross-check the edited scalar and preserved search domain with libuci
// at review and protected boot. Periodic checks don't start a subprocess.
impl Current {
    fn matches(&self, pin: Hash) -> Result<()> {
        require(!self.edit.changed() && self.record.pin() == pin)
    }
    fn cursor(&self) -> Result<()> {
        let mut cmd = Command::new("/usr/bin/ucode");
        cmd.env_clear().current_dir("/").args([
            "-e",
            r#"
import { cursor } from 'uci';
let c=cursor(), rows=[];
if (!c.load('dhcp')) exit(2);
c.foreach('dhcp','dnsmasq',function(s) {
 push(rows,[s.localuse,s.domain,s.noresolv,s['.name']]);
});
printf('%J',rows);
"#,
        ]);
        let data = crate::transaction::exchange_limited(cmd, b"", Duration::from_secs(3), 4096)
            .map_err(|_| invalid())?;
        let rows: Vec<(Option<String>, Option<String>, String, String)> =
            serde_json::from_slice(&data)?;
        let [(flag, domain, noresolv, instance)] = rows.as_slice() else {
            return Err(invalid());
        };
        let expected = if !self.edit.changed() {
            Some("0")
        } else if self.edit.original().len() == self.edit.replacement().len() {
            Some("1")
        } else {
            None
        };
        let search = domain
            .as_ref()
            .map(|d| format!("search {d}\n"))
            .unwrap_or_default();
        require(
            noresolv == "1"
                && flag.as_deref() == expected
                && self.payload
                    == format!("{search}nameserver 127.0.0.1\nnameserver ::1\n").as_bytes(),
        )?;
        crate::dns::observe::boot_includes(Path::new("/"), 0, instance).map_err(|_| invalid())?;
        require(capture()?.record == self.record)
    }
}
fn file(payload: &[u8], install: bool) -> Result<()> {
    let tmp = fs::symlink_metadata("/tmp")?;
    require(tmp.is_dir() && tmp.uid() == 0 && tmp.mode() & 0o1000 != 0)?;
    link(Path::new("/etc/resolv.conf"), 0, "/tmp/resolv.conf")?;
    link(
        Path::new("/tmp/resolv.conf"),
        0,
        "/tmp/resolv.conf.d/resolv.conf",
    )?;
    stable(Path::new("/tmp/resolv.conf.d"), 0, payload, install)
}
pub(super) fn install(pin: Hash) -> Result<()> {
    let s = capture()?;
    s.matches(pin)?;
    s.cursor()?;
    file(&s.payload, true)?;
    require(capture()?.record == s.record)
}
pub(super) fn verify(pin: Hash, mode: DnsRead) -> Result<()> {
    let s = read(mode)?;
    s.matches(pin)?;
    if mode == DnsRead::Admission {
        s.cursor()?;
    }
    file(&s.payload, false)
}
pub(crate) fn verify_router_dns(mode: DnsRead) -> Result<()> {
    // Transaction probes already check the live generated file and
    // both include views. No additional cursor on a running lease.
    let s = read(mode)?;
    s.matches(
        authority::Grant::read()?
            .router_dns_v2
            .ok_or_else(invalid)?,
    )?;
    file(&s.payload, false)
}
#[cfg(test)]
mod tests {
    use super::*;
    const SOURCE:&str="# top\nconfig dnsmasq\n option domain 'lan'\n option noresolv '1'\n list server '127.0.0.1#5053'\nconfig dhcp 'lan'\n option localuse '1'\n";
    #[test]
    fn replay_is_exact_but_durable_dns_allows_lease_changes() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!("minos-local-{}", std::process::id()));
        let config = root.join("config");
        let changes = root.join("pending");
        for dir in [&root, &config, &changes] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let uid = fs::metadata(&root).unwrap().uid();
        let overrides = root.join("overrides");
        let observe = || capture_in(&config, &changes, &overrides, uid, DnsRead::Admission);
        let dhcp = config.join("dhcp");
        let proxy = config.join("https-dns-proxy");
        fs::write(&dhcp, SOURCE).unwrap();
        let package = "config main 'config'\n option force_dns '0'\n option dnsmasq_config_update '-'\nconfig https-dns-proxy\n option resolver_url 'https://dns.example/query'\n option listen_port '5053'\n";
        fs::write(&proxy, package).unwrap();
        fs::set_permissions(&dhcp, fs::Permissions::from_mode(0o600)).unwrap();
        let first = observe().unwrap();
        let record = first.record;
        let durable: Record =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
        let swapped = config.join("swap");
        fs::copy(&dhcp, &swapped).unwrap();
        fs::rename(&swapped, &dhcp).unwrap();
        let equivalent = observe().unwrap();
        assert!(!record.accepts_source(equivalent.record));
        assert!(durable.accepts_source(equivalent.record));
        let pin = record.pin();
        assert!(!record.final_image(record));
        fs::write(&dhcp, first.edit.replacement()).unwrap();
        assert!(record.final_image(observe().unwrap().record));
        assert!(observe().unwrap().matches(pin).is_ok());
        // Even an identical shadow file leaves the pinned path outside
        // libuci's control. Neither package may be overridden at S13.
        fs::create_dir(&overrides).unwrap();
        for name in ["dhcp", "https-dns-proxy"] {
            let shadow = overrides.join(name);
            fs::copy(config.join(name), &shadow).unwrap();
            assert!(observe().is_err());
            fs::remove_file(&shadow).unwrap();
            std::os::unix::fs::symlink("missing", &shadow).unwrap();
            assert!(observe().is_err());
            fs::remove_file(&shadow).unwrap();
        }
        observe().unwrap().matches(pin).unwrap();
        let old = observe().unwrap().record;
        fs::copy(&dhcp, &swapped).unwrap();
        fs::rename(&swapped, &dhcp).unwrap();
        let restored = observe().unwrap();
        assert!(!old.accepts_source(restored.record));
        assert!(restored.matches(pin).is_ok());
        let substituted = String::from_utf8_lossy(first.edit.replacement())
            .replace("127.0.0.1#5053", "198.51.100.2");
        fs::write(&dhcp, substituted.as_bytes()).unwrap();
        assert!(observe().unwrap().matches(pin).is_err());
        fs::write(&dhcp, first.edit.replacement()).unwrap();
        fs::set_permissions(&dhcp, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!record.final_image(observe().unwrap().record));
        fs::set_permissions(&dhcp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&proxy, format!("{package}# comment\n")).unwrap();
        assert!(!record.final_image(observe().unwrap().record));
        observe().unwrap().matches(pin).unwrap();
        let reordered = "config dnsmasq\n list server '127.0.0.1#5053'\n option noresolv 1\n option domain \"lan\" # comment\n option localuse 0\n option leasefile '/tmp/dhcp.leases'\nconfig dhcp lan\n option localuse 1\n option start 120\nconfig host\n option name 'printer'\n option ip '192.168.1.3'\n";
        fs::write(&dhcp, reordered).unwrap();
        let formatted = package.replace(
            " option force_dns '0'\n option dnsmasq_config_update '-'",
            " option dnsmasq_config_update '-'\n option force_dns 0",
        );
        fs::write(&proxy, &formatted).unwrap();
        let changed = observe().unwrap();
        assert!(!durable.final_image(changed.record));
        changed.matches(pin).unwrap();
        for bad in [
            reordered.replace("5053", "5054"),
            reordered.replace("domain \"lan\"", "domain intranet"),
            reordered.replace("localuse 0", "localuse 1"),
            reordered.replace("config host", "config dnsmasq"),
            reordered.replace("option start 120", "list dhcp_option '6,192.0.2.1'"),
            reordered.replace(
                "option localuse",
                "list server '/zone/192.0.2.1'\n option localuse",
            ),
        ] {
            fs::write(&dhcp, bad).unwrap();
            assert!(observe().and_then(|s| s.matches(pin)).is_err());
        }
        fs::write(&dhcp, reordered).unwrap();
        for bad in [
            package.replace("dns.example", "other.example"),
            package.replace("5053", "5054"),
            package.replace("'-'", "'*'"),
            package.replace("force_dns '0'", "force_dns '1'"),
        ] {
            fs::write(&proxy, bad).unwrap();
            assert!(observe().and_then(|s| s.matches(pin)).is_err());
        }
        fs::write(&proxy, package).unwrap();
        fs::write(
            changes.join("dhcp"),
            b"+dhcp.cfg01=host\ndhcp.cfg01.name='printer'\n",
        )
        .unwrap();
        assert!(observe().is_err());
        let running = || {
            capture_in(&config, &changes, &overrides, uid, DnsRead::Committed)
                .and_then(|s| s.matches(pin))
        };
        running().unwrap();
        fs::write(&dhcp, reordered.replace("5053", "5054")).unwrap();
        assert!(running().is_err());
        fs::write(&dhcp, reordered).unwrap();
        fs::write(overrides.join("dhcp"), reordered).unwrap();
        assert!(running().is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn durable_order_preserves_lists_and_providers() {
        let servers =
            "config dnsmasq\n list server '127.0.0.1#5053'\n list server '127.0.0.1#5054'\n";
        let reversed =
            "config dnsmasq\n list server '127.0.0.1#5054'\n list server '127.0.0.1#5053'\n";
        assert_ne!(
            dns_settings(servers.as_bytes(), false).unwrap(),
            dns_settings(reversed.as_bytes(), false).unwrap()
        );
        let a = "config https-dns-proxy\n option listen_port 5053\n";
        let b = "config https-dns-proxy\n option listen_port 5054\n";
        assert_ne!(
            dns_settings(format!("{a}{b}").as_bytes(), true).unwrap(),
            dns_settings(format!("{b}{a}").as_bytes(), true).unwrap()
        );
        for extra in [
            "option listen_port 5054",
            "list listen_port 5053",
            "option force_dns '1'; option foo bar",
        ] {
            assert!(dns_settings(format!("{a}{extra}").as_bytes(), true).is_err());
        }
    }

    #[test]
    fn ordinary_openwrt_dnsmasq_resolvfile_is_ignored_when_noresolv() {
        let standard=b"config dnsmasq\n\toption domainneeded\t1\n\toption filterwin2k 0  # enable for dial on demand\n\toption local '/lan/'\n\toption domain 'lan'\n\toption leasefile '/tmp/dhcp.leases'\n\toption resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'\n\toption noresolv 1\n\tlist server '127.0.0.1#5053'\nconfig host\n\toption name 'Office printer'\n";
        let (next, _) = project(standard).unwrap();
        assert!(next.ends_with(&standard[b"config dnsmasq\n".len()..]));
        assert!(project(
            &String::from_utf8_lossy(standard)
                .replace("resolv.conf.auto", "rogue")
                .into_bytes()
        )
        .is_err());
    }
    #[test]
    fn patch_only_single_dns_and_keep_search() {
        let configured = SOURCE.replacen(
            "config dnsmasq\n",
            "config dnsmasq\n\toption localuse '0'\n",
            1,
        );
        for input in [
            SOURCE.to_string(),
            configured.clone(),
            configured.replacen("localuse '0'", "localuse '1'", 1),
        ] {
            let (next, output) = project(input.as_bytes()).unwrap();
            assert_eq!(next, configured.as_bytes());
            assert_eq!(
                output,
                b"search lan\nnameserver 127.0.0.1\nnameserver ::1\n"
            );
        }
        let (_, out) = project(SOURCE.replace(" option domain 'lan'\n", "").as_bytes()).unwrap();
        assert!(out.starts_with(b"nameserver"));
    }
    #[test]
    fn early_boot_denies_custom_include_sources() {
        for key in ["confdir", "extraconftext"] {
            let text = format!("config dnsmasq\n option noresolv 1\n option {key} '/tmp/other'\n");
            assert!(project(text.as_bytes()).is_err());
        }
    }

    #[test]
    fn refuse_ambiguous_dns_or_injected_search() {
        for extra in [
            "config dnsmasq",
            "option localuse 0\noption localuse 1",
            "list localuse 1",
            "option localuse yes",
            "option noresolv 0",
            "option domain x",
            "option foo 'a\nb'",
            "option localuse 1\\",
            "option localuse 1;",
            "option foo x\0",
        ] {
            let input =
                SOURCE.replacen("config dnsmasq\n", &format!("config dnsmasq\n{extra}\n"), 1);
            assert!(project(input.as_bytes()).is_err(), "{extra}");
        }
        for domain in ["a..b", "a b", "a/b", "a\nnameserver x", "-a"] {
            assert!(project(SOURCE.replace("'lan'", &format!("'{domain}'")).as_bytes()).is_err());
        }
    }
    #[test]
    fn loopback_file_never_follows_the_fallback() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let dir = std::env::temp_dir().join(format!("resolv-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let uid = fs::metadata(&dir).unwrap().uid();
        let file = dir.join("resolv.conf");
        let auto = dir.join("resolv.conf.auto");
        fs::write(&auto, b"untouched").unwrap();
        let (_, payload) = project(SOURCE.as_bytes()).unwrap();
        symlink("other", &file).unwrap();
        assert!(stable(&dir, uid, &payload, true).is_err());
        fs::remove_file(&file).unwrap();
        symlink("resolv.conf.auto", &file).unwrap();
        assert!(stable(&dir, uid, &payload, false).is_err());
        stable(&dir, uid, &payload, true).unwrap();
        stable(&dir, uid, &payload, false).unwrap();
        assert_eq!(fs::read(&auto).unwrap(), b"untouched");
        fs::write(&file, b"nameserver 8.8.8.8").unwrap();
        assert!(stable(&dir, uid, &payload, true).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
