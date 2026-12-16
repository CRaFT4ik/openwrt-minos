use minos_core::relay::{session::*, wire::*};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

const A: &[u8] = &[0, 0, 0, 1, 127, 0, 0, 1, 0, 53];
const B: &[u8] = &[0, 0, 0, 1, 127, 0, 0, 9, 0, 53];
const C: &[u8] = &[0, 0, 0, 1, 127, 0, 0, 1, 0, 54];
const NAME: &[u8] = b"\0\0\0\x03\x09127.0.0.1\0\x35";
const V6: &[u8] = &[
    0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187,
];

#[test]
fn control_does_not_consume_tunneled_bytes() {
    let mut stream = &[5, 2, 2, 0, 5, 1, 0, 3, 3, b'F', b'o', b'O', 0, 80, 42][..];
    greeting(&mut stream).unwrap();
    let (cmd, d) = request(&mut stream).unwrap();
    assert_eq!(cmd, Command::Connect);
    assert_eq!(d.encoded(), b"\x03\x03FoO\0P");
    assert_eq!(stream, &[42]);
    assert_eq!(
        request(&mut &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0][..]).unwrap().0,
        Command::Associate
    );
}

#[test]
fn reject_partial_and_unsupported_control() {
    for mut bad in [&[5, 0][..], &[5, 1, 2], &[4, 1, 0], &[5, 2, 0]] {
        assert!(greeting(&mut bad).is_err());
    }
    let mut frame = V6.to_vec();
    frame[..3].copy_from_slice(&[5, 1, 0]);
    assert!(request(&mut &frame[..]).is_ok());
    for n in 0..frame.len() {
        assert!(request(&mut &frame[..n]).is_err());
    }
    for header in [[4, 1, 0], [5, 2, 0], [5, 1, 1]] {
        frame[..3].copy_from_slice(&header);
        assert!(request(&mut &frame[..]).is_err());
    }
}
#[test]
fn exact_udp_headers_and_lengths() {
    for data in [A, NAME, V6] {
        let packet = [data, b"msg"].concat();
        let (d, payload) = datagram(&packet).unwrap();
        assert_eq!(d.encoded(), &data[3..]);
        assert_eq!(payload, b"msg");
        for n in 0..data.len() {
            assert!(datagram(&data[..n]).is_err());
        }
    }
    assert_eq!(dest(V6).socket(), Some("[::1]:443".parse().unwrap()));
    assert_eq!(dest(NAME).socket(), None);
    for index in 0..4 {
        let mut bad = A.to_vec();
        bad[index] = 255;
        assert!(datagram(&bad).is_err());
    }
    for bad in [
        &[0, 0, 0, 3, 0, 0, 1][..],
        &[0, 0, 0, 3, 1, 0, 0, 1],
        &[0, 0, 0, 1, 1, 2, 3, 4, 0, 0],
    ] {
        assert!(datagram(bad).is_err());
    }
    let mut oversized = A.to_vec();
    oversized.resize(65508, 0);
    assert!(datagram(&oversized).is_err());
}
fn dest(data: &[u8]) -> Endpoint {
    datagram(data).unwrap().0
}
fn client(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], port))
}
fn book() -> Book<u8> {
    Book::new(2, 5, Duration::from_secs(10))
}
#[test]
fn exact_and_learned_sources_are_exclusive() {
    let mut b = book();
    let now = Instant::now();
    let foreign = dest(A).socket().unwrap();
    assert!(b.open(client(1).ip(), foreign, now).is_none());
    let learned = b.open(client(1).ip(), client(0), now).unwrap();
    assert!(b.open(client(1).ip(), client(0), now).is_none());
    assert!(b.reserve(foreign, dest(A), now).is_none());
    let first = b.reserve(client(1), dest(A), now).unwrap();
    assert!(b.reserve(client(2), dest(A), now).is_none());
    assert!(b.open(client(1).ip(), client(1), now).is_none());
    let known = b.open(client(2).ip(), client(2), now).unwrap();
    assert!(b.open(foreign.ip(), foreign, now).is_none());
    let second = b.reserve(client(2), dest(A), now).unwrap();
    assert_ne!(first, second);
    b.close(learned);
    assert!(b.reserve(client(1), dest(A), now).is_none());
    assert_eq!(b.reserve(client(2), dest(A), now), Some(second));
    b.close(known);
}
#[test]
fn isolation_preserves_port_type_and_order() {
    for (a, z) in [(A, B), (B, A)] {
        let mut b = book();
        let now = Instant::now();
        b.open(client(1).ip(), "0.0.0.0:0".parse().unwrap(), now)
            .unwrap();
        let mut ids = Vec::new();
        for data in [a, z, C, NAME, V6] {
            let id = b.reserve(client(1), dest(data), now).unwrap();
            assert!(!ids.contains(&id));
            ids.push(id);
        }
        assert!(b
            .reserve(client(1), dest(&[0, 0, 0, 1, 127, 0, 0, 2, 0, 53]), now)
            .is_none());
        for (i, data) in [a, z, a, z].into_iter().enumerate() {
            assert_eq!(b.reserve(client(1), dest(data), now), Some(ids[i % 2]));
        }
    }
}
#[test]
fn replies_require_live_flow_peer_and_destination() {
    let mut b = book();
    let now = Instant::now();
    let c = client(1);
    let up = client(3);
    let id = b.open(c.ip(), c, now).unwrap();
    let f = b.reserve(c, dest(A), now).unwrap();
    assert_eq!(b.reply(f, up, &dest(A), now), None);
    assert!(b.install(f, up, 7, now));
    assert!(!b.install(f, c, 8, now));
    assert_eq!(b.resource(f, now), Some(&7));
    assert_eq!(b.reply(f, c, &dest(A), now), None);
    assert_eq!(b.reply(f, up, &dest(B), now), None);
    assert_eq!(b.reply(f, up, &dest(A), now), Some(c));
    b.close(id);
    b.open(c.ip(), c, now).unwrap();
    assert_ne!(b.reserve(c, dest(A), now), Some(f));
    assert!(b.resource(f, now).is_none());
    assert_eq!(b.reply(f, up, &dest(A), now), None);
}
#[test]
fn idle_flow_and_control_expire_independently() {
    let mut b = book();
    let now = Instant::now();
    let c = client(1);
    b.open(c.ip(), c, now).unwrap();
    let f = b.reserve(c, dest(A), now).unwrap();
    assert!(b.install(f, c, 3, now));
    let later = now + Duration::from_secs(9);
    let g = b.reserve(c, dest(B), later).unwrap();
    assert_eq!(
        b.reply(f, c, &dest(A), later + Duration::from_secs(1)),
        None
    );
    assert!(b.install(g, c, 2, later + Duration::from_secs(2)));
    let end = later + Duration::from_secs(10);
    assert_eq!(b.reserve(c, dest(B), end), None);
    assert!(b.resource(g, end).is_none());
}
#[test]
fn rejects_empty_or_overlong_dns_labels() {
    for name in ["foo..bar".to_owned(), ".".to_owned(), "x".repeat(64)] {
        let packet = [
            &[0, 0, 0, 3, name.len() as u8][..],
            name.as_bytes(),
            &[0, 53],
        ]
        .concat();
        assert!(datagram(&packet).is_err());
    }
}
#[test]
fn invalid_upstream_does_not_consume_reservation() {
    let mut b = book();
    let now = Instant::now();
    let c = client(1);
    let ctrl = b.open(c.ip(), c, now).unwrap();
    let id = b.reserve(c, dest(A), now).unwrap();
    assert!(!b.install(id, client(0), 3, now));
    assert!(!b.install(id, "0.0.0.0:53".parse().unwrap(), 3, now));
    assert!(b.install(id, client(2), 3, now));
    b.remove(id);
    assert!(b.resource(id, now).is_none());
    assert!(b.live(ctrl));
    b.expire(now + Duration::from_secs(10));
    assert!(!b.live(ctrl));
}

#[test]
fn quota_cannot_leave_learned_source_open_to_rebinding() {
    let mut b = Book::<()>::new(2, 1, Duration::from_secs(10));
    let now = Instant::now();
    b.open(client(1).ip(), client(1), now).unwrap();
    let id = b.reserve(client(1), dest(A), now).unwrap();
    b.open(client(2).ip(), client(0), now).unwrap();
    assert!(b.reserve(client(2), dest(A), now).is_none());
    b.remove(id);
    assert!(b.reserve(client(3), dest(A), now).is_none());
    assert!(b.reserve(client(2), dest(A), now).is_some());
}

#[test]
fn link_local_cannot_cross_zones_but_ipv6_loopback_works() {
    let mut b = book();
    let now = Instant::now();
    let tcp: SocketAddr = "[fe80::1%2]:2000".parse().unwrap();
    let other: SocketAddr = "[fe80::1%3]:4000".parse().unwrap();
    let pending = "[::]:0".parse().unwrap();
    let control = b.open(tcp.ip(), pending, now);
    assert!(b.reserve(other, dest(V6), now).is_none());
    assert!(control.is_none());
    let local: SocketAddr = "[::1]:4000".parse().unwrap();
    assert!(b.open(local.ip(), pending, now).is_some());
    assert!(b.reserve(local, dest(V6), now).is_some());
}

#[test]
fn invalid_client_ips_cannot_open_controls_even_when_mapped() {
    let now = Instant::now();
    for peer in [
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "224.0.0.1",
        "ff02::1",
        "::",
        "0.0.0.0",
    ] {
        assert!(book()
            .open(peer.parse().unwrap(), "0.0.0.0:0".parse().unwrap(), now)
            .is_none());
    }
}
