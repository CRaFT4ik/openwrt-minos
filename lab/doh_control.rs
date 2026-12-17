//! Guest-only DNS challenge on the disposable ARM guest's loopback interface.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

fn question(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

// The synthetic DoH server and dnsmasq both compress the single owner name.
// Allow AA/RA and varying TTL, require a complete, successful standard reply.
fn answer(q: &[u8], a: &[u8], expected: &[[u8; 4]]) -> bool {
    let n = q.len();
    a.len() == n + 16
        && q[..2] == a[..2]
        && a[2] & !4 == 0x81
        && a[3] & !128 == 0
        && a[4..12] == [0, 1, 0, 1, 0, 0, 0, 0]
        && a[12..n] == q[12..]
        && a[n..n + 6] == [0xc0, 12, 0, 1, 0, 1]
        && a[n + 10..n + 12] == [0, 4]
        && expected.iter().any(|ip| a[n + 12..] == *ip)
}

fn probe(remote: SocketAddr, tcp: bool, local: bool, expected: &[[u8; 4]]) -> io::Result<()> {
    assert!(remote.ip().is_loopback());
    let timeout = Duration::from_secs(5);
    let mut seed = [0; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let nonce = u64::from_be_bytes(seed);
    let name = if local {
        "private.minos.test".to_owned()
    } else {
        // OpenWrt's stock boguspriv includes rfc6761.conf's server=/test/.
        // Reserve that suffix for the local control, never the WAN probes.
        format!("q{nonce:016x}.minos.example")
    };
    let q = question(nonce as u16, &name);
    let mut buf = [0; 513];
    let n = if tcp {
        let mut socket = TcpStream::connect_timeout(&remote, timeout)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        socket.write_all(&(q.len() as u16).to_be_bytes())?;
        socket.write_all(&q)?;
        let mut length = [0; 2];
        socket.read_exact(&mut length)?;
        let n = u16::from_be_bytes(length) as usize;
        if n > 512 {
            return Err(io::Error::other("oversize DNS response"));
        }
        socket.read_exact(&mut buf[..n])?;
        n
    } else {
        let socket = UdpSocket::bind(SocketAddr::new(remote.ip(), 0))?;
        socket.connect(remote)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.send(&q)?;
        socket.recv(&mut buf)?
    };
    if !answer(&q, &buf[..n], expected) {
        println!(
            "SAMPLE mismatch remote={remote} tcp={tcp} local={local} bytes={n} flags={:02x?} question_equal={}",
            &buf[2..4],
            buf.get(12..q.len()) == Some(&q[12..])
        );
        return Err(io::Error::other("incorrect DNS answer"));
    }
    println!(
        "SAMPLE DNS remote={remote} tcp={tcp} local={local} answer={}.{}.{}.{}",
        buf[n - 4],
        buf[n - 3],
        buf[n - 2],
        buf[n - 1]
    );
    Ok(())
}

fn main() -> io::Result<()> {
    if !std::path::Path::new("/tmp/minos-doh-control").is_file() {
        return Err(io::Error::other("missing disposable guest fixture"));
    }
    for i in 0..3 {
        probe(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 5053 + i)),
            false,
            false,
            &[[209, 0, 0, 11 + i as u8]],
        )?;
    }
    let public = [[209, 0, 0, 11], [209, 0, 0, 12], [209, 0, 0, 13]];
    for primary in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 53)),
    ] {
        for tcp in [false, true] {
            probe(primary, tcp, false, &public)?;
            probe(primary, tcp, true, &[[192, 0, 2, 21]])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_matching_answer_is_evidence() {
        let q = question(37, "test.minos.test");
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 209, 0, 0, 11]);
        assert!(answer(&q, &a, &[[209, 0, 0, 11]]));
        assert!(!answer(&q, &a, &[[209, 0, 0, 12]]));
        for i in 0..a.len() {
            assert!(!answer(&q, &a[..i], &[[209, 0, 0, 11]]));
        }
        for i in [
            0,
            1,
            3,
            5,
            7,
            9,
            11,
            13,
            q.len(),
            q.len() + 3,
            q.len() + 5,
            q.len() + 11,
            q.len() + 12,
        ] {
            let mut bad = a.clone();
            bad[i] ^= 1;
            assert!(!answer(&q, &bad, &[[209, 0, 0, 11]]), "byte {i}");
        }
        a.push(0);
        assert!(!answer(&q, &a, &[[209, 0, 0, 11]]));
    }
}
