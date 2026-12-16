//! No-auth SOCKS5 only. Callers must bound the total TCP handshake time.
use std::{
    io::{self, ErrorKind::InvalidData, Read},
    net::{IpAddr, SocketAddr},
};

pub const MAX_DATAGRAM: usize = 65507;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Connect,
    Associate,
}

/// Raw ATYP, address and port, validated on input. Never resolve or fold names.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Endpoint(Vec<u8>);

impl Endpoint {
    pub fn encoded(&self) -> &[u8] {
        &self.0
    }

    pub fn socket(&self) -> Option<SocketAddr> {
        let ip = match self.0[0] {
            1 => IpAddr::from(<[u8; 4]>::try_from(&self.0[1..5]).ok()?),
            4 => IpAddr::from(<[u8; 16]>::try_from(&self.0[1..17]).ok()?),
            _ => return None,
        };
        Some(SocketAddr::new(ip, self.port()))
    }
    fn port(&self) -> u16 {
        let n = self.0.len();
        u16::from_be_bytes([self.0[n - 2], self.0[n - 1]])
    }
}

fn read<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    r.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn greeting(r: &mut impl Read) -> io::Result<()> {
    let [5, n] = read(r)? else {
        return Err(InvalidData.into());
    };
    let mut methods = [0; 255];
    let offered = &mut methods[..n as usize];
    r.read_exact(offered)?;
    if !offered.contains(&0) {
        return Err(InvalidData.into());
    }
    Ok(())
}

fn valid_name(name: &[u8]) -> bool {
    let bare = name.strip_suffix(b".").unwrap_or(name);
    bare.len() <= 253
        && bare.split(|&c| c == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}
fn endpoint(r: &mut impl Read, allow_zero: bool) -> io::Result<Endpoint> {
    let [kind] = read(r)?;
    let mut bytes = vec![kind];
    let len = match kind {
        1 => 4,
        4 => 16,
        3 => {
            let [n] = read(r)?;
            if n == 0 {
                return Err(InvalidData.into());
            }
            bytes.push(n);
            n as usize
        }
        _ => return Err(InvalidData.into()),
    };
    let start = bytes.len();
    bytes.resize(start + len + 2, 0);
    r.read_exact(&mut bytes[start..])?;
    if kind == 3 && !valid_name(&bytes[start..start + len]) {
        return Err(InvalidData.into());
    }
    let d = Endpoint(bytes);
    if !allow_zero && d.port() == 0 {
        return Err(InvalidData.into());
    }
    Ok(d)
}

pub fn request(r: &mut impl Read) -> io::Result<(Command, Endpoint)> {
    let cmd = match read(r)? {
        [5, 1, 0] => Command::Connect,
        [5, 3, 0] => Command::Associate,
        _ => return Err(InvalidData.into()),
    };
    let d = endpoint(r, cmd == Command::Associate)?;
    Ok((cmd, d))
}

/// Receive into at least MAX_DATAGRAM + 1 bytes so oversize packets are detected.
pub fn datagram(mut data: &[u8]) -> io::Result<(Endpoint, &[u8])> {
    if data.len() > MAX_DATAGRAM || read::<3>(&mut data)? != [0; 3] {
        return Err(InvalidData.into());
    }
    Ok((endpoint(&mut data, false)?, data))
}
