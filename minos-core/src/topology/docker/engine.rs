//! Private CLI projection. Command, socket, environment and templates are fixed.
//! Only complete lowercase IDs from the local list can become positional args.
use super::*;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    process::Command,
    time::Instant,
};
const CLI: &str = "/usr/bin/docker";
const SOCKET: &str = "/tmp/run/docker.sock";
const NETWORK: &str = r#"{"Id":{{json .Id}},"Name":{{json .Name}},"Driver":{{json .Driver}},"Scope":{{json .Scope}},"EnableIPv4":{{json .EnableIPv4}},"EnableIPv6":{{json .EnableIPv6}},"Internal":{{json .Internal}},"Attachable":{{json .Attachable}},"Ingress":{{json .Ingress}},"ConfigOnly":{{json .ConfigOnly}},"ConfigFrom":{{json .ConfigFrom}},"Options":{{json .Options}},"IPAM":{{json .IPAM}},"Containers":{{json .Containers}} }"#;
const CONTAINER: &str = r#"{{if and .State.Running (not .State.Paused) (not .State.Restarting)}}{"Id":{{json .Id}},"Pid":{{.State.Pid}},"SandboxID":{{json .NetworkSettings.SandboxID}},"SandboxKey":{{json .NetworkSettings.SandboxKey}},"Ports":{{json .NetworkSettings.Ports}},"Networks":{{json .NetworkSettings.Networks}} }{{else}}null{{end}}"#;

#[derive(Default, PartialEq, Eq)]
pub(super) struct Engine {
    pid: i32,
    socket: Stamp,
    daemon: Stamp,
    cli: Stamp,
}
type Stamp = (u64, u64, i64, i64);
fn stamp(m: &fs::Metadata) -> Stamp {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}
fn exe(path: &str) -> Result<Stamp> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    need(m.uid() == 0 && m.is_file() && m.mode() & 0o7022 == 0 && m.mode() & 0o111 != 0)?;
    Ok(stamp(&m))
}
fn check() -> Result<Option<Engine>> {
    let socket = match fs::symlink_metadata(SOCKET) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(Error::Io),
    };
    need(
        socket.file_type().is_socket()
            && socket.uid() == 0
            && socket.mode() & 0o7007 == 0
            && socket.nlink() == 1,
    )?;
    for path in ["/tmp", "/tmp/run", "/usr", "/usr/bin"] {
        let m = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
        need(
            m.is_dir()
                && m.uid() == 0
                && (m.mode() & 0o022 == 0 || path == "/tmp" && m.mode() & 0o1000 != 0),
        )?;
    }
    let cli = exe(CLI)?;
    let daemon = exe("/usr/bin/dockerd")?;
    let fd = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|_| Error::Io)?;
    fd.set_nonblocking(true).map_err(|_| Error::Io)?;
    fd.connect(&SockAddr::unix(SOCKET).map_err(|_| Error::Io)?)
        .map_err(|_| Error::Io)?;
    let mut peer = libc::ucred {
        uid: 0,
        pid: 0,
        gid: 0,
    };
    let size = std::mem::size_of_val(&peer) as libc::socklen_t;
    let mut len = size;
    // SAFETY: ucred and length are live writable buffers on the connected fd.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(Error::Io);
    }
    need(len == size && peer.uid == 0 && peer.pid > 1)?;
    let pid = peer.pid;
    need(stamp(&fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| Error::Io)?) == daemon)?;
    need(
        peer::namespace(&format!("/proc/{pid}/ns/net"))?
            == peer::namespace("/proc/thread-self/ns/net")?,
    )?;
    Ok(Some(Engine {
        pid,
        socket: stamp(&socket),
        cli,
        daemon,
    }))
}

pub(super) fn select(bytes: &[u8], networks: bool) -> Result<BTreeSet<String>> {
    let lines = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    let mut ids = BTreeSet::new();
    let mut drivers = BTreeSet::new();
    for line in lines.lines() {
        let id = if networks {
            let (id, driver) = line.split_once(' ').ok_or(Error::Invalid)?;
            need(shape::id(id))?;
            match driver {
                "bridge" => id,
                "host" | "null" => {
                    need(drivers.insert(driver))?;
                    continue;
                }
                _ => return Err(Error::Conflict),
            }
        } else {
            line
        };
        need(ids.len() < 128 && shape::id(id) && ids.insert(id.to_owned()))?;
    }
    Ok(ids)
}
fn run(args: &[&str], ids: &BTreeSet<String>, until: Instant) -> Result<Vec<u8>> {
    let mut cmd = Command::new(CLI);
    cmd.env_clear()
        .current_dir("/")
        .args([
            "--config",
            "/proc/thread-self/fd/-1",
            "-H",
            "unix:///tmp/run/docker.sock",
        ])
        .args(args)
        .args(ids);
    let left = until
        .checked_duration_since(Instant::now())
        .ok_or(Error::Limit)?;
    crate::transaction::exchange_limited(
        cmd,
        b"",
        left.min(std::time::Duration::from_secs(2)),
        1 << 20,
    )
    .map_err(|_| Error::Io)
}
fn inspect(
    kind: &str,
    fmt: &str,
    ids: &BTreeSet<String>,
    until: Instant,
) -> Result<serde_json::Value> {
    let mut rows = Vec::new();
    if !ids.is_empty() {
        let raw = run(&[kind, "inspect", "--format", fmt], ids, until)?;
        for line in raw.split(|b| *b == b'\n').filter(|s| !s.is_empty()) {
            need(rows.len() < ids.len())?;
            rows.push(crate::firewall::strict_json(line).map_err(|_| Error::Invalid)?);
        }
    }
    need(rows.len() == ids.len())?;
    Ok(serde_json::Value::Array(rows))
}
pub(super) fn read(host: &Inventory, until: Instant) -> Result<Option<Snapshot>> {
    let Some(engine) = check()? else {
        return Ok(None);
    };
    let empty = BTreeSet::new();
    let nets = select(
        &run(
            &[
                "network",
                "ls",
                "--no-trunc",
                "--format",
                "{{.ID}} {{.Driver}}",
            ],
            &empty,
            until,
        )?,
        true,
    )?;
    let ids = select(
        &run(&["container", "ls", "--no-trunc", "-q"], &empty, until)?,
        false,
    )?;
    let source = shape::parse(
        inspect("network", NETWORK, &nets, until)?,
        inspect("container", CONTAINER, &ids, until)?,
    )?;
    need(
        source.networks.iter().map(|n| &n.id).eq(nets.iter())
            && source.containers.keys().eq(ids.iter()),
    )?;
    let mut peers = BTreeMap::new();
    for c in source.containers.values() {
        peers.insert(c.pid, peer::read(c, until)?);
    }
    let mut snapshot = verify(host, source, peers)?;
    if check()?.as_ref() != Some(&engine) || Instant::now() >= until {
        return Err(Error::Changed);
    }
    snapshot.engine = engine;
    Ok(Some(snapshot))
}
