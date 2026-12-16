use super::*;
use crate::{
    dns::{
        observe,
        openwrt::{self, Firewall},
    },
    rescue::{startup::Commission, Exclusion, Held},
    store::Store,
    transaction::{exchange, Writer},
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MARKER: &str = "/etc/minos-isolated-live";
const CA: &str = "/etc/minos-ca.pem";
const PROXY: &str = "/etc/init.d/https-dns-proxy";
const PRIMARY: &str = "/etc/init.d/dnsmasq";

fn trusted(path: &str) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.mode() & 0o7022 == 0
            && m.uid() == 0
            && m.len() <= syntax::MAX_BYTES as u64,
    )?;
    Ok(m)
}

struct Lease(Commission);
impl Exclusion for Lease {
    fn check(&self) -> Result<()> {
        require(
            trusted(MARKER)?.mode() & 0o777 == 0o600 && fs::read(MARKER)? == b"isolated-eth1-v1\n",
        )?;
        self.0.check()
    }
}

// All service starts and writes in this fixture are exclusive. Later
// production integration will need independently commissioned writer,
// firewall, file integrity and hotplug exclusions for the whole interval.
pub(super) struct Host {
    pub store: Store,
    writer: Writer,
    hold: Held,
    system: bool,
    base: [u8; 32],
    end: Instant,
}

fn environment(system: bool) -> Result<[u8; 32]> {
    require(checked(openwrt::installed())? != system)?;
    trusted("/etc/config/dhcp")?;
    if !system {
        trusted("/etc/config/https-dns-proxy")?;
    }
    let mut h = Sha256::new();
    for path in [
        "/etc/config/network",
        "/etc/config/firewall",
        "/etc/config/minos_rescue",
        PRIMARY,
        "/etc/dnsmasq.conf",
        "/tmp/resolv.conf.d/resolv.conf.auto",
    ]
    .into_iter()
    .chain((!system).then_some([CA, PROXY]).into_iter().flatten())
    {
        trusted(path)?;
        h.update(Sha256::digest(fs::read(path)?));
    }
    Ok(h.finalize().into())
}

fn firewall(system: bool) -> Result<Firewall> {
    let mut cmd = Command::new("/usr/sbin/nft");
    cmd.env_clear().args(["-nj", "list", "ruleset"]);
    let bytes = checked(exchange(cmd, &[], Duration::from_secs(3)))?;
    let data: Value = checked(serde_json::from_slice(&bytes))?;
    audit(data["nftables"].as_array().ok_or_else(invalid)?, system)
}

pub(super) fn audit(rows: &[Value], system: bool) -> Result<Firewall> {
    let mut guard = vec![];
    let mut forced = vec![];
    let mut fw4 = false;
    for obj in rows {
        let row = obj.as_object().ok_or_else(invalid)?;
        require(row.len() == 1)?;
        let (kind, entry) = row.iter().next().ok_or_else(invalid)?;
        if kind == "metainfo" {
            continue;
        }
        require(entry["family"] == "inet" && matches!(kind.as_str(), "table" | "chain" | "rule"))?;
        let table = entry[if kind == "table" { "name" } else { "table" }]
            .as_str()
            .ok_or_else(invalid)?;
        match table {
            TABLE => {
                guard.push(obj.clone());
                continue;
            }
            "minos_rescue" => continue, // verified separately by Held
            "https_dns_proxy_notrack" if !system => {}
            "fw4" => {
                fw4 |= kind == "table";
            }
            _ => return Err(invalid()),
        }
        if kind != "rule" {
            continue;
        }
        let expr = entry["expr"].as_array().ok_or_else(invalid)?;
        if entry["comment"]
            .as_str()
            .is_some_and(|s| s.contains("https-dns-proxy"))
        {
            require(table == "fw4" && expr.len() == 3 && expr[1]["counter"].is_object())?;
            let proto = expr[0]["match"]["left"]["payload"]["protocol"]
                .as_str()
                .ok_or_else(invalid)?;
            let port = match entry["chain"].as_str() {
                Some("dstnat_lan")
                    if entry["comment"] == "!fw4: ubus:https-dns-proxy[instance1] redirect 0"
                        && expr[2] == json!({"redirect":{"port":53}}) =>
                {
                    53
                }
                Some("forward_lan")
                    if entry["comment"] == "!fw4: ubus:https-dns-proxy[instance1] rule 1"
                        && expr[2] == json!({"jump":{"target":"handle_reject"}}) =>
                {
                    853
                }
                _ => return Err(invalid()),
            };
            require(
                expr[0]
                    == json!({"match":{"op":"==","left":{"payload":{"protocol":proto,"field":"dport"}},"right":port}}),
            )?;
            forced.push((port, proto));
        } else {
            for item in expr {
                let part = item.as_object().ok_or_else(invalid)?;
                require(
                    part.len() == 1
                        && part.keys().all(|k| match k.as_str() {
                            "notrack" => table == "https_dns_proxy_notrack",
                            "mangle" => {
                                item["mangle"]["key"]
                                    == json!({"tcp option":{"name":"maxseg","field":"size"}})
                            }
                            "match" | "counter" | "accept" | "reject" | "drop" | "vmap"
                            | "limit" | "jump" | "masquerade" | "return" => true,
                            _ => false,
                        }),
                )?;
            }
        }
    }
    require(fw4 && fenced(&guard, system))?;
    if forced.is_empty() {
        return Ok(Firewall::Clear);
    }
    forced.sort_unstable();
    require(!system && forced == [(53, "tcp"), (53, "udp"), (853, "tcp"), (853, "udp")])?;
    Ok(Firewall::Package)
}

// Configuration never appears in argv or diagnostics. A second full,
// typed comparison inside the same cursor precedes any UCI operation.
// Only package-owned options corresponding to the planner are mutable.
const CONFIG: &str = r#"
import { cursor } from 'uci';
import { readfile } from 'fs';
let request=json(readfile('/proc/self/fd/0'));
let c=cursor(), proxy='https-dns-proxy', state={dhcp:[],proxy:[]};
function clean(n) {
 let changes=cursor().changes(n);
 if(type(changes)!='object'||length(keys(changes))) exit(2);
}
for (let n in request.system?['dhcp']:['dhcp',proxy]){
 clean(n);
 if(!c.load(n)) exit(2);
 c.foreach(n,null,function(s){push(n=='dhcp'?state.dhcp:state.proxy,s);});
 clean(n);
}
function same(a,b){
 if(type(a)!=type(b)) return false;
 if(type(a)=='array'){
   if(length(a)!=length(b))return false;
   for(let i=0;i<length(a);i++) if(!same(a[i],b[i]))return false;
   return true;
 }
 if(type(a)=='object'){
   if(length(keys(a))!=length(keys(b)))return false;
   for(let k in keys(a)) if(!same(a[k],b[k]))return false;
   return true;
 }
 return a===b;
}
if(!request.before){printf('%J',state);exit(0);}
if(!same(state,request.before))exit(3);
let package=request.pin?'dhcp':proxy;
let section=request.pin?filter(request.after.dhcp,function(s){return s['.type']=='dnsmasq';})[0]:request.after.proxy[0];
let opts=request.pin?['noresolv','server']:['dnsmasq_config_update','force_dns'];
for(let key in opts) if(!same(c.get(package,section['.name'],key),section[key]) &&
   !c.set(package,section['.name'],key,section[key]))exit(4);
clean('dhcp');clean(proxy);
if(!c.commit(package))exit(5);
"#;

impl Host {
    pub fn open(system: bool) -> Result<Self> {
        let end = Instant::now() + Duration::from_secs(120);
        let commission = Commission::read()?;
        Lease(commission).check()?;
        let store = checked(Store::open(Path::new("/etc/minos")))?;
        let writer = Writer::acquire()?;
        let hold = commission.hold(Lease(commission))?;
        let base = environment(system)?;
        let host = Self {
            store,
            writer,
            hold,
            system,
            base,
            end,
        };
        host.guard()?;
        Ok(host)
    }
    pub fn guard(&self) -> Result<Firewall> {
        require(Instant::now() < self.end)?;
        self.writer.check()?;
        self.hold.check()?;
        checked(self.store.check_confirmed())?;
        require(
            checked(self.store.load())?.revision == 0 && self.base == environment(self.system)?,
        )?;
        firewall(self.system)
    }
    fn config(&self, data: Value, write: bool) -> Result<Vec<u8>> {
        let mut cmd = Command::new("/usr/bin/ucode");
        cmd.env_clear().args(["-e", CONFIG]);
        if write {
            self.writer.inherit(&mut cmd)?;
        }
        let bytes = checked(exchange(
            cmd,
            &checked(serde_json::to_vec(&data))?,
            Duration::from_secs(5),
        ))?;
        require(bytes.len() <= LIMIT / 2)?;
        Ok(bytes)
    }
    pub fn state(&self) -> Result<State> {
        require(checked(openwrt::installed())? != self.system)?;
        checked(serde_json::from_slice(
            &self.config(json!({"system":self.system}), false)?,
        ))
    }
    pub fn snapshot(&self) -> Result<observe::Snapshot> {
        let current = observe::snapshot().map_err(|why| {
            eprintln!("DNS observation {why:?}");
            invalid()
        })?;
        require(
            matches!(current.proxies.len(), 0 | 3) && current.proxies.iter().all(reviewed_proxy),
        )?;
        Ok(current)
    }
    pub fn context(&self, s: &observe::Snapshot) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.base);
        for zone in &s.included {
            h.update(Sha256::digest(zone.domain.as_bytes()));
            if let Some(target) = zone.target {
                h.update(Sha256::digest(target.to_string().as_bytes()));
            }
        }
        h.finalize().into()
    }
    pub fn commit(&self, before: &State, after: &State, pin: bool) -> Result<()> {
        self.guard()?;
        require(
            self.config(json!({"before":before,"after":after,"pin":pin}), true)?
                .is_empty(),
        )?;
        fs::File::open(if pin {
            "/etc/config/dhcp"
        } else {
            "/etc/config/https-dns-proxy"
        })?
        .sync_all()?;
        fs::File::open("/etc/config")?.sync_all()?;
        require(&self.state()? == after)?;
        self.guard().map(drop)
    }
    pub fn service(&self, which: Service, state: &State) -> Result<()> {
        self.guard()?;
        require(&self.state()? == state)?;
        let (binary, act) = match which {
            Service::Stop => (PROXY, "stop"),
            Service::Start => (PROXY, "start"),
            Service::Restart => (PROXY, "restart"),
            Service::Reload => (PRIMARY, "restart"),
        };
        eprintln!("DNS service {act}");
        let mut cmd = Command::new(binary);
        cmd.arg(act)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.writer.inherit(&mut cmd)?;
        let mut child = cmd.spawn()?;
        let until = self.end.min(Instant::now() + Duration::from_secs(35));
        loop {
            if let Some(status) = child.try_wait()? {
                require(status.success())?;
                break;
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                return Err(invalid());
            }
            thread::sleep(Duration::from_millis(100));
        }
        self.guard().map(drop)
    }
}
pub(super) enum Service {
    Stop,
    Start,
    Restart,
    Reload,
}
