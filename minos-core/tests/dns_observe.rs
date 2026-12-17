#![cfg(target_os = "linux")]
use minos_core::dns::{syntax, Config, Exception};
#[path = "../src/dns/observe.rs"]
pub mod observe;
use observe::{ObserveError, Snapshot};
use std::{
    fs,
    os::unix::fs::symlink,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
const MAIN: &str = "tmp/etc/dnsmasq.conf.cfg01411c";
const DIR: &str = "tmp/dnsmasq.cfg01411c.d";
const CFG: &str = "no-resolv\nserver=127.0.0.1#5053\nconf-dir=/tmp/dnsmasq.cfg01411c.d\nconf-file=/etc/dnsmasq.conf\n";
struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
impl Lab {
    fn put(&self, path: &str, data: &str) {
        fs::write(self.0.join(path), data).unwrap()
    }
    fn link(&self, target: &str, path: &str) {
        symlink(target, self.0.join(path)).unwrap()
    }
    fn daemon(&self, pid: u32, name: &str, args: &str) {
        let base = format!("proc/{pid}");
        fs::create_dir_all(self.0.join(format!("{base}/fd"))).unwrap();
        self.link(
            self.0.join(format!("usr/sbin/{name}")).to_str().unwrap(),
            &format!("{base}/exe"),
        );

        fs::create_dir(self.0.join(format!("{base}/ns"))).unwrap();
        self.link("../../netns", &format!("{base}/ns/net"));
        self.link("../..", &format!("{base}/root"));
        self.put(
            &format!("{base}/stat"),
            &format!("{pid} ({name}) S {}10\n", "0 ".repeat(18)),
        );
        self.put(
            &format!("{base}/cmdline"),
            &format!("/usr/sbin/{name}\0{args}"),
        );
        for n in 0..2 {
            self.link(
                &format!("socket:[{}]", pid * 10 + n),
                &format!("{base}/fd/{n}"),
            )
        }
    }
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dns-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let s = Self(dir);
        for d in [
            DIR,
            "tmp/etc",
            "etc",
            "usr/sbin",
            "proc/self/ns",
            "proc/net",
        ] {
            fs::create_dir_all(s.0.join(d)).unwrap()
        }
        s.link("tmp", "var");
        s.put("proc/netns", "");
        s.link("../../netns", "proc/self/ns/net");
        for name in ["dnsmasq", "https-dns-proxy", "ujail"] {
            s.put(&format!("usr/sbin/{name}"), "")
        }
        s.daemon(
            1,
            "dnsmasq",
            "-C\0/var/etc/dnsmasq.conf.cfg01411c\0-k\0-x\0/var/run/dnsmasq/dnsmasq.cfg01411c.pid\0",
        );
        s.daemon(
            2,
            "https-dns-proxy",
            "-r\0https://secret.test\0-p\x005053\0",
        );
        s.daemon(3, "ujail", "--\0/usr/sbin/dnsmasq\0");
        s.put(MAIN, CFG);
        s.put("etc/dnsmasq.conf", "local=/lan/");
        s.put(&format!("{DIR}/abc.conf"), "server=/secret.test/192.0.2.1");
        for (n, proto, state) in [(0, "udp", "07"), (1, "tcp", "0A")] {
            let header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
            s.put(&format!("proc/net/{proto}6"), header);
            let rows = format!(
                "{header}\
                0: 0100007F:0035 00000000:0000 {state} 0:0 0:0 0 0 0 1{n}\n\
                1: 0100007F:13BD 00000000:0000 {state} 0:0 0:0 0 0 0 2{n}\n"
            );
            s.put(&format!("proc/net/{proto}"), &rows);
        }
        s
    }
    fn read(&self) -> Result<Snapshot, ObserveError> {
        observe::snapshot_at(&self.0)
    }
}
#[test]
fn detects_restart_and_replacement() {
    let s = Lab::new();
    let snap = s.read().unwrap();
    assert_eq!(snap.included.len(), 2);
    assert_eq!(snap.proxies[0].listener.to_string(), "127.0.0.1:5053");
    assert_eq!(snap.generated.servers.len(), 1);
    s.put(
        "proc/1/stat",
        &format!("1 (dnsmasq) S {}11\n", "0 ".repeat(18)),
    );
    assert!(snap != s.read().unwrap());
    let before = s.read().unwrap();
    s.put("etc/new", "local=/lan/");
    fs::rename(s.0.join("etc/new"), s.0.join("etc/dnsmasq.conf")).unwrap();
    assert!(before != s.read().unwrap());
}
#[test]
fn fails_closed_on_unsafe_inputs() {
    for i in 0..10 {
        let s = Lab::new();
        match i {
            0 => s.link("../../etc/dnsmasq.conf", &format!("{DIR}/escape")),
            1 => assert!(std::process::Command::new("mkfifo")
                .arg(s.0.join(format!("{DIR}/fifo")))
                .status()
                .unwrap()
                .success()),
            2 => s.put(MAIN, "no-resolv\nconf-file=/etc/../secret"),
            3 => s.put("etc/dnsmasq.conf", "local=/secret.test/"),
            4 => s.put(MAIN, "server=127.0.0.1#5053"),
            5 => s.daemon(4, "dnsmasq", ""),
            6 => fs::remove_file(s.0.join("proc/2/fd/0")).unwrap(),
            7 => s.put("proc/1/cmdline", "/usr/sbin/dnsmasq\0--server=secret\0"),
            8 => {
                let mut rows = fs::read_to_string(s.0.join("proc/net/udp")).unwrap();
                rows.push_str("2: 00000000:13BD 00000000:0000 07 0:0 0:0 0 0 0 42\n");
                s.put("proc/net/udp", &rows)
            }
            _ => s.put("etc/dnsmasq.conf", &"\n".repeat(syntax::MAX_BYTES)),
        }
        let e = s.read().err().unwrap_or_else(|| panic!("case {i}"));
        assert!(!format!("{e:?}").contains("secret"));
    }
}
#[test]
fn bare_system_requires_explicit_file() {
    let s = Lab::new();
    fs::remove_dir_all(s.0.join("proc/2")).unwrap();
    s.put(MAIN, "resolv-file=/tmp/resolv.conf.d/resolv.conf.auto\n");
    assert!(s.read().is_err());
    fs::create_dir(s.0.join("tmp/resolv.conf.d")).unwrap();
    s.put("tmp/resolv.conf.d/resolv.conf.auto", "nameserver 192.0.2.8");
    let snap = s.read().unwrap();
    assert!(snap.proxies.is_empty());
    assert_eq!(snap.resolv_servers.len(), 1);
}
#[test]
#[ignore = "run inside the isolated network lab"]
fn kernel_sockets() {
    use std::net::{TcpListener, UdpSocket};
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    let s = Lab::new();
    fs::remove_dir_all(s.0.join("proc/net")).unwrap();
    s.link("/proc/net", "proc/net");
    let mut sockets = vec![];
    for (pid, port) in [(1, 53), (2, 5053)] {
        let tcp = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        use std::os::fd::AsRawFd;
        for (n, fd) in [udp.as_raw_fd(), tcp.as_raw_fd()].iter().enumerate() {
            let dest = s.0.join(format!("proc/{pid}/fd/{n}"));
            fs::remove_file(&dest).unwrap();
            symlink(fs::read_link(format!("/proc/self/fd/{fd}")).unwrap(), dest).unwrap();
        }
        sockets.push((tcp, udp));
    }
    s.read().unwrap();
    drop(sockets.pop());
    assert!(s.read().is_err());
}
#[test]
fn jail_must_see_the_same_generation() {
    let s = Lab::new();
    fs::remove_file(s.0.join("proc/1/root")).unwrap();
    s.link("../../jail", "proc/1/root");
    fs::create_dir_all(s.0.join("jail/var/etc")).unwrap();
    s.put("jail/var/etc/dnsmasq.conf.cfg01411c", CFG);
    assert_eq!(s.read().err(), Some(ObserveError::Stale));
}
#[test]
fn proxy_cannot_hold_an_extra_udp_listener() {
    let s = Lab::new();
    s.link("socket:[22]", "proc/2/fd/2");
    let mut rows = fs::read_to_string(s.0.join("proc/net/udp")).unwrap();
    rows.push_str("2: 00000000:13BE 00000000:0000 07 0:0 0:0 0 0 0 22\n");
    s.put("proc/net/udp", &rows);
    assert_eq!(s.read().err(), Some(ObserveError::Listener));
}
#[test]
fn kernel_nsfs_identity_is_stable_across_lookups() {
    let s = Lab::new();
    fs::remove_file(s.0.join("proc/netns")).unwrap();
    s.link("/proc/self/ns/net", "proc/netns");
    s.read().unwrap();
}
#[test]
fn rejects_another_network_namespace_or_executable() {
    let s = Lab::new();
    let ns = s.0.join("proc/1/ns/net");
    fs::remove_file(&ns).unwrap();
    s.put("proc/1/ns/net", "");
    assert_eq!(s.read().err(), Some(ObserveError::NetworkNamespace));
    let s = Lab::new();
    fs::create_dir(s.0.join("other")).unwrap();
    s.put("other/dnsmasq", "");
    fs::remove_file(s.0.join("proc/1/exe")).unwrap();
    s.link("../../other/dnsmasq", "proc/1/exe");
    assert_eq!(s.read().err(), Some(ObserveError::Executable));
}

#[test]
fn rejects_shared_listener_inodes_but_allows_dup_in_same_process() {
    for (pid, inode) in [(1, 20), (2, 11), (3, 21), (4, 10)] {
        let s = Lab::new();
        s.put("usr/sbin/unrelated", "");
        s.daemon(4, "unrelated", "");
        s.link(&format!("socket:[{inode}]"), &format!("proc/{pid}/fd/2"));
        assert_eq!(s.read().err(), Some(ObserveError::Listener), "pid {pid}");
    }
    let s = Lab::new();
    s.link("socket:[20]", "proc/2/fd/2");
    s.read().unwrap();
}

#[test]
fn rejects_inode_reuse_across_protocols() {
    let s = Lab::new();
    let rows = fs::read_to_string(s.0.join("proc/net/tcp")).unwrap();
    s.put("proc/net/tcp", &rows.replace(" 21\n", " 20\n"));
    assert_eq!(s.read().err(), Some(ObserveError::Listener));
}

#[test]
fn var_alias_must_be_exact() {
    let s = Lab::new();
    fs::remove_file(s.0.join("var")).unwrap();
    s.link("tmp/.", "var");
    assert_eq!(s.read().err(), Some(ObserveError::Path));
}

#[test]
fn detects_replacement_between_passes() {
    let s = Lab::new();
    let result = observe::stable(|| {
        let snapshot = s.read()?;
        s.put("etc/new", "local=/lan/");
        fs::rename(s.0.join("etc/new"), s.0.join("etc/dnsmasq.conf")).unwrap();
        Ok(snapshot)
    });
    assert_eq!(result.err(), Some(ObserveError::Stale));
}

#[test]
fn fifo_is_pinned_for_metadata_only() {
    use std::os::{fd::AsRawFd, unix::fs::FileTypeExt};
    let s = Lab::new();
    assert!(std::process::Command::new("mkfifo")
        .arg(s.0.join("fifo"))
        .status()
        .unwrap()
        .success());
    let root = fs::File::open(&s.0).unwrap();
    let f = observe::descend(&root, "/fifo").unwrap();
    // SAFETY: f owns a live descriptor and F_GETFL takes no further arguments.
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0 && flags & libc::O_PATH != 0, "flags {flags:#x}");
    assert!(f.metadata().unwrap().file_type().is_fifo());
}

#[test]
fn primary_bindings_include_lan_sockets_but_exclude_proxy() {
    let lab = Lab::new();
    lab.link("socket:[12]", "proc/1/fd/2");
    lab.link("socket:[13]", "proc/1/fd/3");
    let mut udp = fs::read_to_string(lab.0.join("proc/net/udp")).unwrap();
    udp.push_str("2: 010200C0:0035 00000000:0000 07 0:0 0:0 0 0 0 12\n");
    lab.put("proc/net/udp", &udp);
    let mut tcp6 = fs::read_to_string(lab.0.join("proc/net/tcp6")).unwrap();
    tcp6.push_str("0: B80D0120000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 13\n");
    lab.put("proc/net/tcp6", &tcp6);
    assert_eq!(
        lab.read().unwrap().primary_listeners,
        [
            "127.0.0.1:53".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
            "[2001:db8::1]:53".parse().unwrap(),
        ]
        .into()
    );
}
#[test]
fn tcp_only_read_excludes_connections_and_never_opens_udp_tables() {
    let lab = Lab::new();
    lab.put("proc/net/udp", "not a socket table");
    lab.put("proc/net/udp6", "not a socket table");
    lab.put(
        "proc/net/tcp6",
        "sl local_address rem_address st inode\n\
        0: 00000000000000000000000000000000:2A30 00000000:0000 0A 0:0 0:0 0 0 0 31\n\
        1: 00000000000000000000000000000000:2A30 00000000:0000 01 0:0 0:0 0 0 0 32\n",
    );
    let rows = observe::tcp_listeners(&lab.0.join("proc")).unwrap();
    assert!(rows.iter().all(|row| row.listening && !row.udp));
    assert_eq!(
        rows.iter().map(|row| row.inode).collect::<Vec<_>>(),
        [11, 21, 31]
    );
    assert!(rows[2].addr.is_ipv6());
    assert_eq!(rows[2].addr.port(), 10800);
}
