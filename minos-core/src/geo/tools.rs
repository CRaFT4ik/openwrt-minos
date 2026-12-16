//! Blocking probes for the trusted controller's bounded worker. Never
//! place a configured selector or user lookup in an argument or log.
mod process;
use super::{dat, require, requirements, Candidate, Error, Release, Required, Result, Summary};
use crate::{
    download::Controller,
    model::{hostname, Document},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Tool
    }
}

// Reserve the private workspace and Go tool memory for one local
// operation. A verified result never holds the slot.
fn slot() -> Result<std::sync::MutexGuard<'static, ()>> {
    static ACTIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ACTIVE.try_lock().map_err(|_| Error::Busy)
}

pub(super) fn deadline(budget: Duration) -> Result<Instant> {
    if budget.is_zero() || budget > Duration::from_secs(60) {
        return Err(Error::Timeout);
    }
    Ok(Instant::now() + budget)
}
pub(super) fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .ok_or(Error::Timeout)
}

#[derive(PartialEq, Eq)]
struct Stamp(u64, u64, u64, i64, i64);
fn stamp(m: fs::Metadata) -> Stamp {
    Stamp(m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
}
fn owner() -> u32 {
    // SAFETY: reads the effective uid with no arguments.
    unsafe { libc::geteuid() }
}
fn directory(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir()
        || (m.uid() != 0 && m.uid() != owner())
        || (m.mode() & 0o022 != 0
            && !(path == Path::new("/tmp") && m.uid() == 0 && m.mode() & 0o1000 != 0))
    {
        return Err(Error::Tool);
    }
    Ok(())
}

struct Binary {
    path: PathBuf,
    file: File,
    identity: Stamp,
}
impl Binary {
    fn inspect(path: &Path) -> Result<Stamp> {
        if !path.is_absolute() || path.as_os_str() != path.canonicalize()?.as_os_str() {
            return Err(Error::Tool);
        }
        for ancestor in path.ancestors().skip(1) {
            directory(ancestor)?;
        }
        let m = fs::symlink_metadata(path)?;
        if !m.is_file()
            || m.nlink() != 1
            || (m.uid() != 0 && m.uid() != owner())
            || m.mode() & 0o7022 != 0
            || m.mode() & 0o111 == 0
            || !(1..=128 << 20).contains(&m.len())
        {
            return Err(Error::Tool);
        }
        Ok(stamp(m))
    }
    fn open(path: &Path, digest: [u8; 32]) -> Result<Self> {
        let identity = Self::inspect(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let mut hash = Sha256::new();
        io::copy(&mut (&file).take((128 << 20) + 1), &mut hash)?;
        if hash.finalize()[..] != digest {
            return Err(Error::Tool);
        }
        let binary = Self {
            path: path.to_owned(),
            file,
            identity,
        };
        binary.check()?;
        Ok(binary)
    }
    fn check(&self) -> Result<()> {
        if Self::inspect(&self.path)? != self.identity
            || stamp(self.file.metadata()?) != self.identity
        {
            return Err(Error::Tool);
        }
        Ok(())
    }
}

struct Workspace {
    dir: PathBuf,
    files: Vec<(PathBuf, Stamp)>,
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
impl Workspace {
    fn new(ip: &[u8], site: &[u8]) -> Result<Self> {
        directory(Path::new("/tmp"))?;
        let mut random = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let dir = PathBuf::from(format!(
            "/tmp/minos-geo-{:032x}",
            u128::from_le_bytes(random)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut ws = Self {
            dir,
            files: Vec::new(),
        };
        ws.add("geoip.dat", ip)?;
        ws.add("geosite.dat", site)?;
        ws.check()?;
        Ok(ws)
    }
    fn add(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let path = self.dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(data)?;
        self.files.push((path, stamp(file.metadata()?)));
        Ok(())
    }
    fn check(&self) -> Result<()> {
        let m = fs::symlink_metadata(&self.dir)?;
        if !m.is_dir() || m.uid() != owner() || m.mode() & 0o7777 != 0o700 {
            return Err(Error::Tool);
        }
        for (path, expected) in &self.files {
            let m = fs::symlink_metadata(path)?;
            if !m.is_file()
                || m.nlink() != 1
                || m.uid() != owner()
                || m.mode() & 0o7777 != 0o600
                || stamp(m) != *expected
            {
                return Err(Error::Tool);
            }
        }
        Ok(())
    }
}

/// Installation paths and certified SHA-256 digests are independent
/// trusted controller inputs. Keep the executable inodes immutable.
pub struct Tools {
    xray: Binary,
    view: Binary,
}

pub enum Query<'a> {
    Ip { selector: &'a str, value: IpAddr },
    Domain { selector: &'a str, value: &'a str },
}

impl Tools {
    pub fn new(
        xray: &Path,
        xray_sha256: [u8; 32],
        geoview: &Path,
        geoview_sha256: [u8; 32],
    ) -> Result<Self> {
        Ok(Self {
            xray: Binary::open(xray, xray_sha256)?,
            view: Binary::open(geoview, geoview_sha256)?,
        })
    }
    pub(super) fn check(&self) -> Result<()> {
        self.xray.check()?;
        self.view.check()
    }
    fn run(
        &self,
        ws: &Workspace,
        exe: &Binary,
        args: &[&str],
        input: &[u8],
        query: Option<&Path>,
        end: Instant,
    ) -> Result<Vec<u8>> {
        self.check()?;
        ws.check()?;
        let out = process::run(&exe.file, &ws.dir, args, input, query, end)?;
        self.check()?;
        ws.check()?;
        remaining(end)?;
        Ok(out)
    }
    fn categories(
        &self,
        ws: &Workspace,
        ip: bool,
        mut expected: BTreeSet<&str>,
        end: Instant,
    ) -> Result<()> {
        let (file, kind) = if ip {
            ("geoip.dat", "geoip")
        } else {
            ("geosite.dat", "geosite")
        };
        let out = self.run(
            ws,
            &self.view,
            &[
                "-type", kind, "-input", file, "-action", "extract", "-strict",
            ],
            &[],
            None,
            end,
        )?;
        let codes = std::str::from_utf8(&out)
            .map_err(|_| Error::Tool)?
            .strip_prefix("Available codes:\n")
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or(Error::Tool)?;
        for code in codes.split('\n') {
            if !expected.remove(code) {
                return Err(Error::Tool);
            }
        }
        if !expected.is_empty() {
            return Err(Error::Tool);
        }
        Ok(())
    }
    fn controls(&self, ws: &mut Workspace, end: Instant) -> Result<()> {
        // Fixed synthetic positive lookups, completely separate from user
        // data. GeoView does not reliably filter lookup output with -list.
        for (kind, sample, value) in [
            (
                "geoip",
                b"\x0a\x11\x0a\x05MINOS\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18".as_slice(),
                "192.0.2.1",
            ),
            (
                "geosite",
                b"\x0a\x1a\x0a\x05MINOS\x12\x11\x08\x02\x12\x0dprobe.invalid",
                "probe.invalid",
            ),
        ] {
            let file = format!("control-{kind}.dat");
            ws.add(&file, sample)?;
            let out = self.run(
                ws,
                &self.view,
                &[
                    "-type", kind, "-input", &file, "-action", "lookup", "-value", value, "-strict",
                ],
                &[],
                None,
                end,
            )?;
            if out != b"MINOS\n" {
                return Err(Error::Tool);
            }
        }
        Ok(())
    }

    /// Check the original files without granting any installation permission.
    pub fn inspect(
        &self,
        source: &Document,
        ip: &[u8],
        site: &[u8],
        timeout: Duration,
    ) -> Result<Summary> {
        self.inspect_until(source, ip, site, deadline(timeout)?)
    }
    fn inspect_until(
        &self,
        source: &Document,
        ip: &[u8],
        site: &[u8],
        end: Instant,
    ) -> Result<Summary> {
        let _slot = slot()?;
        self.check()?;
        let (mut ips, mut sites) = requirements(source)?;
        let mut ip_selectors: Vec<_> = ips.keys().map(|name| format!("geoip:{name}")).collect();
        let mut site_selectors = BTreeSet::new();
        for (code, choices) in &sites {
            for attrs in choices {
                let mut selector = format!("geosite:{code}");
                for key in attrs {
                    selector.push('@');
                    selector.push_str(key);
                }
                site_selectors.insert(selector);
            }
        }
        let (geoip, ip_codes) = dat::read(ip, dat::Kind::Ip, &mut ips)?;
        let (geosite, site_codes) = dat::read(site, dat::Kind::Site, &mut sites)?;
        if !ips.is_empty() || !sites.is_empty() {
            return Err(Error::Missing);
        }
        if ip_selectors.is_empty() {
            ip_selectors.push(format!("geoip:{}", fallback(&ip_codes)?));
        }
        if site_selectors.is_empty() {
            site_selectors.insert(format!("geosite:{}", fallback(&site_codes)?));
        }
        remaining(end)?;
        let mut ws = Workspace::new(ip, site)?;
        self.categories(&ws, true, ip_codes, end)?;
        self.categories(&ws, false, site_codes, end)?;
        self.controls(&mut ws, end)?;
        let config = configuration(
            &ws.dir.join("test.sock"),
            "probe.invalid",
            json!({"ip":ip_selectors,"domain":site_selectors}),
            true,
        );
        let out = self.run(
            &ws,
            &self.xray,
            &["run", "-test", "-c", "stdin:"],
            &config,
            None,
            end,
        )?;
        if !out.ends_with(b"\nConfiguration OK.\n") {
            return Err(Error::Tool);
        }
        Ok(Summary { geoip, geosite })
    }

    /// Probe one exact selector using private inverse blackhole rules.
    /// No user value is passed to GeoView or written to disk.
    pub fn lookup(
        &self,
        ip: &[u8],
        site: &[u8],
        query: Query<'_>,
        timeout: Duration,
    ) -> Result<bool> {
        let end = deadline(timeout)?;
        let _slot = slot()?;
        self.check()?;
        let mut ips = Required::new();
        let mut sites = Required::new();
        let (value, rule, ip_query) = match query {
            Query::Ip { selector, value } => {
                dat::label(selector, true)?;
                if selector.starts_with('!') {
                    return Err(Error::Invalid);
                }
                ips.insert(selector.to_ascii_uppercase(), vec![vec![]]);
                (
                    value.to_string(),
                    json!({"ip":[format!("geoip:{selector}")]}),
                    true,
                )
            }
            Query::Domain { selector, value } => {
                if selector.len() > 128
                    || selector.starts_with('!')
                    || !hostname(value)
                    || value.parse::<IpAddr>().is_ok()
                {
                    return Err(Error::Invalid);
                }
                for part in selector.split('@') {
                    dat::label(part, false)?;
                }
                require(&mut sites, selector, &mut 1)?;
                (
                    value.to_ascii_lowercase(),
                    json!({"domain":[format!("geosite:{selector}")]}),
                    false,
                )
            }
        };
        let (_, ip_codes) = dat::read(ip, dat::Kind::Ip, &mut ips)?;
        let (_, site_codes) = dat::read(site, dat::Kind::Site, &mut sites)?;
        if !ips.is_empty() || !sites.is_empty() {
            return Err(Error::Missing);
        }
        remaining(end)?;
        let ws = Workspace::new(ip, site)?;
        self.categories(
            &ws,
            ip_query,
            if ip_query { ip_codes } else { site_codes },
            end,
        )?;
        let probe = |hit: bool| -> Result<bool> {
            let path = ws.dir.join(if hit { "hit.sock" } else { "miss.sock" });
            let config = configuration(&path, &value, rule.clone(), hit);
            let result = self.run(
                &ws,
                &self.xray,
                &["run", "-c", "stdin:"],
                &config,
                Some(&path),
                end,
            )?;
            match result.as_slice(){
                b""=>Ok(false),
                b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"=>Ok(true),
                _=>Err(Error::Tool)
            }
        };
        let positive = probe(true)?;
        if positive == probe(false)? {
            return Err(Error::Tool);
        }
        Ok(positive)
    }
}

fn fallback<'a>(codes: &BTreeSet<&'a str>) -> Result<&'a str> {
    codes
        .iter()
        .copied()
        .find(|code| !code.starts_with('!'))
        .ok_or(Error::Invalid)
}

fn configuration(path: &Path, address: &str, mut rule: Value, hit: bool) -> Vec<u8> {
    rule["type"] = json!("field");
    rule["outboundTag"] = json!("hit");
    let blackhole = |tag: &str, http: bool| json!({"tag":tag,"protocol":"blackhole","settings":{"response":{"type":if http{"http"}else{"none"}}}});
    let config = json!({
        "log":{"loglevel":"none","access":"none"},
        "inbounds":[{"tag":"probe","protocol":"dokodemo-door","listen":path,
            "settings":{"address":address,"port":80,"network":"tcp"}}],
        "outbounds":[blackhole("miss",!hit),blackhole("hit",hit)],
        "routing":{"domainStrategy":"AsIs","rules":[rule]}
    });
    config.to_string().into_bytes()
}

/// Functional evidence stays attached to the original pair and pinned
/// executables. It cannot be constructed from standalone inspection.
pub struct Verified<'a, 's, 't, I, S> {
    pub(super) pair: Candidate<'a, 's, I, S>,
    pub(super) token: std::sync::Arc<()>,
    tools: &'t Tools,
}
impl<'a, 's, I: Controller, S: Controller> Candidate<'a, 's, I, S> {
    pub fn verify<'t>(
        self,
        tools: &'t Tools,
        timeout: Duration,
    ) -> Result<Verified<'a, 's, 't, I, S>> {
        let end = deadline(timeout)?;
        self.recheck()?;
        let (doc, ip, site, until) = self.originals();
        tools.inspect_until(doc, ip, site, end.min(until.into_std()))?;
        let verified = Verified {
            pair: self,
            tools,
            token: std::sync::Arc::new(()),
        };
        verified.recheck()?;
        remaining(end)?;
        Ok(verified)
    }
}
impl<I: Controller, S: Controller> Verified<'_, '_, '_, I, S> {
    pub fn recheck(&self) -> Result<()> {
        self.tools.check()?;
        self.pair.recheck()
    }
    pub fn summary(&self) -> Summary {
        self.pair.summary()
    }
    pub fn release(&self) -> &Release {
        self.pair.release()
    }
}
