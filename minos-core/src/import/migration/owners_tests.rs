use super::owners::{trusted, Plan, Sample};
use super::*;
use crate::dns::observe::Socket;
fn doc() -> Document {
    let mut d = Document::default();
    let mut l = Listener {
        id: "primary".into(),
        enabled: true,
        port: 10800,
        kind: ListenerKind::MixedUdp,
        route: Route::Direct,
        auth: None,
        bind: "127.0.0.1".parse().unwrap(),
    };
    d.listeners = vec![l.clone()];
    l.id = "side".into();
    l.port = 10801;
    l.bind = "0.0.0.0".parse().unwrap();
    d.listeners.push(l.clone());
    l.id = "side_http".into();
    l.port = 10802;
    l.kind = ListenerKind::Http;
    d.listeners.push(l);
    d
}
fn sample() -> Sample {
    let mut s = Sample::default();
    for (i, (addr, udp)) in [
        ("127.0.0.1:10800", false),
        ("127.0.0.1:10800", true),
        ("0.0.0.0:10801", false),
        ("0.0.0.0:10801", true),
        ("0.0.0.0:10802", false),
    ]
    .into_iter()
    .enumerate()
    {
        let primary = i < 2;
        let sock = Socket {
            inode: i as u64 + 1,
            addr: addr.parse().unwrap(),
            udp,
            listening: true,
        };
        let pid = if primary { 11 } else { 12 };
        let profile = if primary { 10800 } else { 10801 };
        s.claim(sock.inode, pid, 9, profile).unwrap();
        s.rows.push(sock);
    }
    s
}
#[test]
fn exact_profile_invocations() {
    let p = Plan::new(&doc()).unwrap();
    let run = |cmd: &str| p.profile(cmd);
    assert_eq!(
        run("/usr/bin/xray\0run\0-c\0/tmp/etc/passwall2/acl/acl_default.json\0"),
        Ok(10800)
    );
    assert_eq!(
        run("/tmp/etc/passwall2/bin/xray\0run\0-c\0/tmp/etc/passwall2/side+http.json\0"),
        Ok(10801)
    );
    for bad in [
        "side.json\0",
        "../side+http.json\0",
        "side+http.json",
        "side+http.json\0-c\0extra\0",
    ] {
        assert!(run(&format!("/usr/bin/xray\0run\0-c\0/tmp/etc/passwall2/{bad}")).is_err());
    }
    let mut d = doc();
    d.listeners.pop();
    let only = Plan::new(&d).unwrap();
    assert_eq!(
        only.profile("/usr/bin/xray\0run\0-c\0/tmp/etc/passwall2/side.json\0"),
        Ok(10801)
    );
    d.listeners.clear();
    assert!(matches!(Plan::new(&d), Err(Sockets::Disabled)));
}
#[test]
fn paired_tcp_listeners_must_have_one_exclusive_holder_and_ignore_udp() {
    let p = Plan::new(&doc()).unwrap();
    let mut s = sample();
    assert_eq!(p.classify(&s), Sockets::Observed);
    assert_eq!(s.claim(1, 111, 10, 10800), Err(Sockets::Different));
    let mut s = sample();
    s.rows[2].addr = "[::]:10801".parse().unwrap();
    assert_eq!(p.classify(&s), Sockets::Wildcard6);
    s.rows[0].addr = "[::]:10800".parse().unwrap();
    assert_eq!(p.classify(&s), Sockets::Different);
    let mut s = sample();
    s.rows[1].listening = false;
    s.owners.remove(&2);
    s.claim(2, 100, 11, 12000).unwrap();
    assert_eq!(p.classify(&s), Sockets::Observed);
    s.rows.remove(1);
    assert_eq!(p.classify(&s), Sockets::Observed);
    s.rows.retain(|row| !row.udp);
    assert_eq!(p.classify(&s), Sockets::Observed);
    s.rows.remove(0);
    assert_eq!(p.classify(&s), Sockets::Missing);
    let mut s = sample();
    s.rows.push(s.rows[2].clone());
    assert_eq!(p.classify(&s), Sockets::Different);
    let mut s = sample();
    s.rows[4].udp = true;
    assert_eq!(p.classify(&s), Sockets::Missing);
    let mut s = sample();
    s.owners.remove(&5);
    assert_eq!(p.classify(&s), Sockets::Unavailable);
    s.claim(5, 15, 99, 10801).unwrap();
    assert_eq!(p.classify(&s), Sockets::Different);
    let mut s = sample();
    s.owners.remove(&3);
    s.claim(3, 11, 9, 10800).unwrap();
    assert_eq!(p.classify(&s), Sockets::Different);
}
#[test]
fn observation_must_recheck_start_time_and_socket_identity() {
    let p = Plan::new(&doc()).unwrap();
    let mut s = sample();
    s.owners.clear();
    for inode in 1..=5 {
        let primary = inode < 3;
        s.claim(
            inode,
            if primary { 11 } else { 12 },
            10,
            if primary { 10800 } else { 10801 },
        )
        .unwrap();
    }
    assert_eq!(p.classify(&s), Sockets::Observed);
    assert_eq!(p.stable(Ok(sample()), Ok(s)), Sockets::Unavailable);
    let mut s = sample();
    s.rows[0].inode += 100;
    assert_eq!(p.stable(Ok(sample()), Ok(s)), Sockets::Unavailable);
    assert_eq!(
        p.stable(Ok(sample()), Err(Sockets::Different)),
        Sockets::Unavailable
    );
}
#[test]
fn sockets_are_independent_of_file_matching_and_only_for_observed_inventory() {
    let rows = |s: &str| {
        let (raw, export) = tests::capture(s);
        source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap()
    };
    let mut r = Report::assess(1, rows(tests::INPUT), |_, _, _| {
        (Routing::Missing, Sockets::Wildcard6)
    });
    assert!(r.valid());
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["sockets"], "wildcard6");
    assert_eq!(json["routing"], "missing");
    r.sockets = Sockets::Unchecked;
    assert!(!r.valid());
    let r = Report::assess(
        1,
        rows(&format!("{}\noption unknown 'hidden'\n", tests::INPUT)),
        |_, _, _| panic!("must not observe unsupported inputs"),
    );
    assert_eq!(r.sockets, Sockets::Unchecked);
    assert!(r.valid());
}
#[test]
fn executable_requires_trusted_ancestors_and_a_regular_root_owned_binary() {
    assert!(trusted(0, 0o100755, true));
    assert!(trusted(0, 0o40755, false));
    for (uid, mode, file) in [
        (0, 0o100775, true),
        (1, 0o100755, true),
        (0, 0o120777, true),
        (0, 0o100644, true),
        (0, 0o40777, false),
        (1, 0o40755, false),
    ] {
        assert!(!trusted(uid, mode, file));
    }
}
