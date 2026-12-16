use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    net::{SocketAddr, UdpSocket},
    os::unix::fs::FileExt,
    thread,
    time::Duration,
};

/// Hash the executable descriptor without sharing a cursor with any probes.
pub(super) fn sha256(binary: &File) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buf = [0; 32768];
    let mut offset = 0;
    loop {
        let n = binary.read_at(&mut buf, offset)?;
        if n == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buf[..n]);
        offset += n as u64;
    }
}

// The first address AND first port must match. Changing either dimension
// alone must therefore change the sink, in both directions.
const LISTENER: u16 = 17991;

pub(super) fn config() -> Vec<u8> {
    use serde_json::json;
    let outbound = |tag: &str, redirect: &str| {
        json!({
            "protocol":"freedom", "tag":tag,
            "settings":{"finalRules":[{"action":"allow"}],"redirect":redirect},
            "streamSettings":{"sockopt":{"mark":1<<26}}
        })
    };
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{
            "protocol":"dokodemo-door","listen":"::","port":LISTENER,
            "settings":{"network":"tcp,udp","followRedirect":true},
            "streamSettings":{"sockopt":{"tproxy":"tproxy","mark":1<<26}}
        }],
        "outbounds":[outbound("second","127.0.0.1:18009"),outbound("first","127.0.0.1:18008")],
        "routing":{"rules":[{"type":"field","ip":["127.0.0.2","2001:db8:42::1"],
                            "port":"18210","outboundTag":"first"}]}
    })
    .to_string()
    .into_bytes()
}

pub(super) fn prove(mut check: impl FnMut() -> io::Result<Duration>) -> io::Result<()> {
    let sinks = [
        UdpSocket::bind("127.0.0.1:18008")?,
        UdpSocket::bind("127.0.0.1:18009")?,
    ];
    for sink in &sinks {
        sink.set_nonblocking(true)?;
    }
    let pause = |left: Duration| thread::sleep(left.min(Duration::from_millis(2)));
    // No retry after sending a challenge. Wait for the listener in this
    // worker's own namespace before sending the first one.
    let wildcard = format!("{:032X}:{LISTENER:04X}", 0);
    loop {
        let left = check()?;
        let sockets = std::fs::read_to_string("/proc/thread-self/net/udp6")?;
        if sockets
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(wildcard.as_str()))
        {
            break;
        }
        pause(left);
    }

    let mut random = File::open("/dev/urandom")?;
    // Retain every sender until the end so no later order reuses its port.
    let mut senders = Vec::new();
    for (source, first, other) in [
        ("127.0.0.1:0", "127.0.0.2:18210", "127.0.0.3:18210"),
        (
            "[::1]:0",
            "[2001:db8:42::1]:18210",
            "[2001:db8:42::2]:18210",
        ),
    ] {
        let first = first.parse::<SocketAddr>().unwrap();
        for alt in [SocketAddr::new(first.ip(), 18211), other.parse().unwrap()] {
            for start in [0, 1] {
                let sender = UdpSocket::bind(source)?;
                sender.set_nonblocking(true)?;
                for expected in [start, 1 - start, start, 1 - start] {
                    check()?;
                    let mut token = [0; 32];
                    random.read_exact(&mut token)?;
                    if sender.send_to(&token, [first, alt][expected])? != token.len() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    loop {
                        let left = check()?;
                        if received(&sinks, expected, &token)? {
                            break;
                        }
                        pause(left);
                    }
                }
                senders.push(sender);
            }
        }
    }
    check()?;
    Ok(())
}

fn received(sinks: &[UdpSocket; 2], expected: usize, token: &[u8; 32]) -> io::Result<bool> {
    let mut found = false;
    for (index, sink) in sinks.iter().enumerate() {
        let mut buf = [0; 33];
        match sink.recv(&mut buf) {
            Ok(n) if index == expected && &buf[..n] == token => found = true,
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}
