use minos_core::dns::*;
use std::{
    io::{Read, Write},
    net::*,
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(2);
fn check() -> Check {
    Check::new("minos.example", Answer::A([209, 0, 0, 4])).unwrap()
}

fn reply(q: &[u8], data: &[u8]) -> Vec<u8> {
    assert_eq!(&q[2..12], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&q[12..27], b"\x05minos\x07example\0");
    assert_eq!(&q[29..], &[0, 1]);
    let mut r = q.to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[7] = 1;
    r.extend([192, 12]);
    r.extend(&q[27..]);
    r.extend([0; 4]);
    r.extend((data.len() as u16).to_be_bytes());
    r.extend(data);
    r
}

fn udp_case(mutate: impl FnOnce(&mut Vec<u8>) + Send + 'static) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, peer) = s.recv_from(&mut buf).unwrap();
        let mut r = reply(&buf[..n], &[209, 0, 0, 4]);
        mutate(&mut r);
        s.send_to(&r, peer).unwrap();
    });
    assert_eq!(
        check().listener(addr, LIMIT),
        Err(ProbeError::InvalidResponse)
    );
    worker.join().unwrap();
}

#[test]
fn rejects_header_question_owner_and_rdata_mismatches() {
    for i in [0, 2, 3, 5, 7, 9, 11, 13, 28, 30, 31, 32, 34, 36, 42, 46] {
        udp_case(move |r| r[i] ^= 1);
    }
    udp_case(|r| r[2] |= 2);
    udp_case(|r| r[2] &= 0x7f);
    udp_case(|r| r[3] = 0xc0);
    udp_case(|r| r[32] = 31);
    udp_case(|r| r.push(0));
    udp_case(|r| r.resize(5000, 0));
    for n in [0, 11, 30, 31, 32, 42, 46] {
        udp_case(move |r| r.truncate(n));
    }
}
#[test]
fn nxdomain_cannot_establish_readiness() {
    udp_case(|r| {
        r.truncate(31);
        r[3] = 0x83;
        r[7] = 0;
    });
}

#[test]
fn only_loopback_and_well_formed_canaries() {
    for s in [
        "0.0.0.0:53",
        "192.0.2.1:53",
        "[::ffff:127.0.0.1]:53",
        "127.0.0.1:0",
        "[::1%1]:53",
    ] {
        assert_eq!(
            check().listener(s.parse().unwrap(), LIMIT),
            Err(ProbeError::InvalidTarget)
        );
    }
    for name in [
        "",
        "a..b",
        "a/b",
        "a\nb",
        "-bad",
        "bad-",
        &"x".repeat(64),
        &"a.".repeat(130),
    ] {
        assert!(Check::new(name, Answer::A([0; 4])).is_err());
    }
    assert!(Check::new("a", Answer::Txt(&[1; 256])).is_err());
}

#[test]
fn wrong_source_cannot_satisfy_udp() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    let addr = s.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, peer) = s.recv_from(&mut buf).unwrap();
        let r = reply(&buf[..n], &[209, 0, 0, 4]);
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(&r, peer)
            .unwrap();
        s.send_to(&[0], peer).unwrap();
    });
    assert_eq!(
        check().listener(addr, LIMIT),
        Err(ProbeError::InvalidResponse)
    );
    worker.join().unwrap();
}

fn serve(
    ip: &str,
    typ: u16,
    data: &'static [u8],
    tcp: impl FnOnce(TcpStream, Vec<u8>) + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let t = TcpListener::bind(ip).unwrap();
    let addr = t.local_addr().unwrap();
    let s = UdpSocket::bind(addr).unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, peer) = s.recv_from(&mut buf).unwrap();
        assert_eq!(buf[27..29], typ.to_be_bytes());
        s.send_to(&reply(&buf[..n], data), peer).unwrap();
        let (mut stream, _) = t.accept().unwrap();
        stream.read_exact(&mut buf[..2]).unwrap();
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        stream.read_exact(&mut buf[..len]).unwrap();
        assert_eq!(buf[27..29], typ.to_be_bytes());
        let mut r = reply(&buf[..len], data);
        r.splice(31..33, buf[12..27].iter().copied());
        tcp(stream, r);
    });
    (addr, worker)
}

#[test]
fn compressed_udp_and_segmented_uncompressed_tcp() {
    for (typ, answer, data) in [
        (1, Answer::A([209, 0, 0, 4]), &[209, 0, 0, 4][..]),
        (28, Answer::Aaaa([1; 16]), &[1; 16]),
        (16, Answer::Txt(b"minos"), b"\x05minos"),
        (65, Answer::HttpsRoot, b"\0\x01\0"),
        (
            33,
            Answer::Srv {
                priority: 1,
                weight: 2,
                port: 53,
                target: "a.example",
            },
            b"\0\x01\0\x02\0\x35\x01a\x07example\0",
        ),
    ] {
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let (addr, w) = serve(ip, typ, data, |mut s, r| {
                s.write_all(&[0]).unwrap();
                thread::sleep(Duration::from_millis(2));
                s.write_all(&[r.len() as u8]).unwrap();
                for chunk in r.chunks(3) {
                    s.write_all(chunk).unwrap();
                }
            });
            assert_eq!(
                Check::new("minos.example", answer)
                    .unwrap()
                    .listener(addr, LIMIT),
                Ok(())
            );
            w.join().unwrap();
        }
    }
}

#[test]
fn rejects_bad_tcp_even_after_good_udp() {
    for mode in 0..3 {
        let (addr, w) = serve(
            "127.0.0.1:0",
            1,
            &[209, 0, 0, 4],
            move |mut s, mut r| match mode {
                0 => s.write_all(&[255, 255]).unwrap(),
                1 => s.write_all(&[0, 60, 0]).unwrap(),
                _ => {
                    r[31 + 1] ^= 1;
                    s.write_all(&[0, r.len() as u8]).unwrap();
                    s.write_all(&r).unwrap();
                }
            },
        );
        assert!(check().listener(addr, LIMIT).is_err());
        w.join().unwrap();
    }
}
#[test]
fn slow_tcp_cannot_renew_deadline() {
    let (addr, w) = serve("127.0.0.1:0", 1, &[209, 0, 0, 4], |mut s, r| {
        s.write_all(&[0, r.len() as u8]).unwrap();
        for b in r {
            thread::sleep(Duration::from_millis(20));
            if s.write_all(&[b]).is_err() {
                break;
            }
        }
    });
    let start = Instant::now();
    assert_eq!(
        check().listener(addr, Duration::from_millis(150)),
        Err(ProbeError::Timeout)
    );
    assert!(start.elapsed() < Duration::from_millis(700));
    w.join().unwrap();
}
#[test]
fn silent_udp_times_out() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        check().listener(s.local_addr().unwrap(), Duration::from_millis(50)),
        Err(ProbeError::Timeout)
    );
}

#[test]
fn oversize_udp_with_valid_512_byte_prefix_is_rejected() {
    // Header 12 + name 228 + type/class 4 + compressed RR header 12 + TXT 256.
    let name = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(34),
    ]
    .join(".");
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, peer) = s.recv_from(&mut buf).unwrap();
        let mut r = buf[..n].to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend([192, 12, 0, 16, 0, 1, 0, 0, 0, 0, 1, 0, 255]);
        r.extend([42; 255]);
        assert_eq!(r.len(), 512);
        r.push(1);
        s.send_to(&r, peer).unwrap();
    });
    let c = Check::new(&name, Answer::Txt(&[42; 255])).unwrap();
    assert_eq!(c.listener(addr, LIMIT), Err(ProbeError::InvalidResponse));
    worker.join().unwrap();
}

#[test]
fn zero_budget_cannot_send() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        check().listener(s.local_addr().unwrap(), Duration::ZERO),
        Err(ProbeError::Timeout)
    );
    s.set_nonblocking(true).unwrap();
    assert_eq!(
        s.recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

const EMPTY_OPT: [u8; 11] = [0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0];

#[test]
fn accepts_single_empty_edns0_opt() {
    let (addr, w) = serve("127.0.0.1:0", 1, &[209, 0, 0, 4], |mut s, mut r| {
        r[11] = 1;
        r.extend(EMPTY_OPT);
        s.write_all(&[0, r.len() as u8]).unwrap();
        s.write_all(&r).unwrap();
    });
    assert_eq!(check().listener(addr, LIMIT), Ok(()));
    w.join().unwrap();
}

#[test]
fn rejects_malformed_opt_and_extended_errors() {
    udp_case(|r| {
        r[11] = 1;
        let mut opt = EMPTY_OPT;
        opt[3] = 17;
        r.extend(opt);
    });
    for i in 0..11 {
        if i == 4 {
            continue;
        }
        udp_case(move |r| {
            r[11] = 1;
            let mut opt = EMPTY_OPT;
            opt[i] ^= if i == 3 { 2 } else { 1 };
            r.extend(opt);
        });
    }
    udp_case(|r| {
        r[11] = 1;
        r.extend(EMPTY_OPT);
        r.push(0);
    });
    udp_case(|r| {
        r[11] = 2;
        r.extend(EMPTY_OPT);
        r.extend(EMPTY_OPT);
    });
}
