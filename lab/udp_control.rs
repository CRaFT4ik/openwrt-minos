//! Test-only UDP positive control for the two private QEMU links.
use std::io::{self, Read};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

fn check(local: SocketAddr, remote: SocketAddr) -> io::Result<()> {
    let sock = UdpSocket::bind(local)?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.connect(remote)?;
    let mut challenge = [0; 1100];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut challenge)?;
    let mut response = [0; 1101];
    if sock.send(&challenge)? != challenge.len()
        || sock.recv(&mut response)? != challenge.len()
        || response[..challenge.len()] != challenge
    {
        return Err(io::Error::other("WAN UDP control mismatch"));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    if !std::path::Path::new("/tmp/minos-guest-control").is_file() {
        return Err(io::Error::other("missing disposable guest fixture"));
    }
    if std::env::args().nth(1).as_deref() == Some("hold-port") {
        let _socket = UdpSocket::bind("127.0.0.1:11800")?;
        println!("bound");
        std::thread::sleep(Duration::from_secs(60));
        return Ok(());
    }
    check(
        "198.51.100.1:0".parse().unwrap(),
        "198.51.100.2:18090".parse().unwrap(),
    )?;
    check(
        "[2001:db8:4::1]:0".parse().unwrap(),
        "[2001:db8:4::2]:18090".parse().unwrap(),
    )
}
