#![cfg(target_os = "linux")]
use minos_core::topology::{Error, Watch};
use std::{process::Command, time::Duration};

fn cmd(line: &str) {
    let mut args = line.split_whitespace();
    assert!(Command::new(args.next().unwrap())
        .args(args)
        .status()
        .unwrap()
        .success());
}
fn isolated() {
    assert_eq!(std::env::var("MINOS_WATCH_LAB").as_deref(), Ok("isolated"));
}
#[test]
#[ignore = "disposable network namespace only"]
fn overflow() {
    use std::{io::Write, process::Stdio};
    isolated();
    cmd("ip link add storm type dummy");
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let mut ip = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ip.stdin
        .take()
        .unwrap()
        .write_all(
            "link set storm arp on\nlink set storm arp off\n"
                .repeat(2048)
                .as_bytes(),
        )
        .unwrap();
    assert!(ip.wait().unwrap().success());
    // POLLERR from the pending ENOBUFS, in addition to POLLIN.
    assert_eq!(e.check(), Err(Error::Io));
    assert!(e.check().is_err());
}
#[test]
#[ignore = "disposable network namespace only"]
fn kernel() {
    isolated();
    let create = "ip link add dev mw0 index 141 address 02:00:00:00:00:01 type bridge";
    let startup = Watch::subscribe().unwrap();
    cmd(create);
    assert!(matches!(startup.acquire(), Err(Error::Changed)));
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let link = &e.inventory().links[&141];
    assert!(link.matches_hardware_address(&[2, 0, 0, 0, 0, 1]));
    assert!(!link.matches_hardware_address(&[2, 0, 0, 0, 0, 2]));
    e.poll(Duration::from_millis(5)).unwrap();
    e.reobserve().unwrap();
    cmd("ip link del mw0");
    cmd(create);
    assert!(minos_core::topology::observe().unwrap() == *e.inventory());
    assert_eq!(e.check(), Err(Error::Changed));
    assert!(e.reobserve().is_err());
    cmd("ip link del mw0");
}

#[test]
#[ignore = "disposable network namespace only"]
fn changes() {
    isolated();
    cmd("ip link add brw type bridge");
    cmd("ip link add pw type veth peer name pw2");
    for event in [
        "ip link set pw master brw",
        "ip link set pw nomaster",
        "ip link set pw arp off",
        "ip addr add 192.0.2.33/24 dev pw",
        "ip addr del 192.0.2.33/24 dev pw",
        "ip -6 addr add 2001:db8::5/64 dev pw nodad",
        "ip -6 addr del 2001:db8::5/64 dev pw",
        "tc qdisc add dev pw root fq_codel",
        "ip link add unrelated type dummy",
    ] {
        let mut e = Watch::subscribe().unwrap().acquire().unwrap();
        cmd(event);
        assert_eq!(
            e.poll(Duration::from_millis(100)),
            Err(Error::Changed),
            "{event}"
        );
        assert!(e.check().is_err());
    }
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let old = e.inventory().controls["brw"].route_localnet;
    cmd(if old {
        "sysctl -qw net.ipv4.conf.brw.route_localnet=0"
    } else {
        "sysctl -qw net.ipv4.conf.brw.route_localnet=1"
    });
    assert_eq!(e.reobserve(), Err(Error::Changed));
    assert!(e.check().is_err());
}
#[test]
#[ignore = "disposable network namespace only"]
fn scope() {
    isolated();
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    // Child takes only the PID mismatch branch, then exits without running destructors.
    unsafe {
        let pid = libc::fork();
        assert_ne!(pid, -1);
        if pid == 0 {
            libc::_exit(i32::from(e.check().is_ok()))
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert_eq!(status, 0);
        e.check().unwrap();
        assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0);
    }
    assert!(e.check().is_err());
}
