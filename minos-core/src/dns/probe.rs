use super::{Evidence, Plan};
use std::{
    hash::{BuildHasher, RandomState},
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq)]
pub enum ProbeError {
    InvalidTarget,
    InvalidCheck,
    InvalidResponse,
    Timeout,
    Unavailable,
    Pending,
}

#[derive(Clone, Copy)]
pub enum Answer<'a> {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Txt(&'a [u8]),
    /// HTTPS service mode, priority one, root target, no parameters.
    HttpsRoot,
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: &'a str,
    },
}

/// A controlled positive canary. Use a fresh name outside local overrides,
/// direct exceptions and caches to exercise the upstream route.
pub struct Check {
    question: Vec<u8>,
    data: Vec<u8>,
}

type Result<T> = std::result::Result<T, ProbeError>;
const MAX: usize = 512;
fn name_bytes(name: &str) -> Result<Vec<u8>> {
    if name.len() > 253 {
        return Err(ProbeError::InvalidCheck);
    }
    let mut bytes = Vec::new();
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(ProbeError::InvalidCheck);
        }
        bytes.push(label.len() as u8);
        bytes.extend(label.as_bytes());
    }
    bytes.push(0);
    Ok(bytes)
}

impl Check {
    pub fn new(name: &str, answer: Answer<'_>) -> Result<Self> {
        let mut question = name_bytes(name)?;
        let (kind, data): (u16, Vec<u8>) = match answer {
            Answer::A(v) => (1, v.to_vec()),
            Answer::Aaaa(v) => (28, v.to_vec()),
            Answer::Txt(v) => {
                let mut data = vec![u8::try_from(v.len()).map_err(|_| ProbeError::InvalidCheck)?];
                data.extend(v);
                (16, data)
            }
            Answer::HttpsRoot => (65, vec![0, 1, 0]),
            Answer::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let mut data = priority.to_be_bytes().to_vec();
                data.extend(weight.to_be_bytes());
                data.extend(port.to_be_bytes());
                data.extend(name_bytes(target)?);
                (33, data)
            }
        };
        question.extend(kind.to_be_bytes());
        question.extend([0, 1]);
        if 12 + question.len() + 12 + data.len() > MAX {
            return Err(ProbeError::InvalidCheck);
        }
        Ok(Self { question, data })
    }

    fn query(&self) -> Vec<u8> {
        let id = RandomState::new().hash_one(()) as u16;
        let mut q = id.to_be_bytes().to_vec();
        q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend(&self.question);
        q
    }

    // Deliberately narrow wire profile: one echoed question and one direct
    // answer, optionally followed by a single empty EDNS0 OPT record.
    fn valid(&self, q: &[u8], r: &[u8]) -> bool {
        let end = q.len();
        if r.len() < end
            || r.len() > MAX
            || r[..2] != q[..2]
            || r[2] & !0x04 != 0x81
            || r[3] & !0xa0 != 0
            || r[4..11] != [0, 1, 0, 1, 0, 0, 0]
            || r[12..end] != self.question
        {
            return false;
        }
        let (name, kind) = self.question.split_at(self.question.len() - 4);
        let rr = match (r[11], &r[end..]) {
            (0, rr) => rr,
            // Root owner, type OPT, advertised size, no extended RCODE,
            // version, flags or options. Never increase our receive limit.
            (1, [rr @ .., 0, 0, 41, hi, lo, 0, 0, 0, 0, 0, 0])
                if (512..=4096).contains(&u16::from_be_bytes([*hi, *lo])) =>
            {
                rr
            }
            _ => return false,
        };
        let Some(fields) = rr
            .strip_prefix(&[192, 12])
            .or_else(|| rr.strip_prefix(name))
        else {
            return false;
        };
        fields.len() == 10 + self.data.len()
            && &fields[..4] == kind
            && fields[8..10] == (self.data.len() as u16).to_be_bytes()
            && fields[10..] == self.data
    }

    /// Check UDP and TCP independently. No retries or alternate targets.
    pub fn listener(&self, addr: SocketAddr, budget: Duration) -> Result<()> {
        self.both(addr, deadline(budget))
    }

    fn both(&self, addr: SocketAddr, end: Instant) -> Result<()> {
        if !addr.ip().is_loopback()
            || addr.port() == 0
            || SocketAddr::new(addr.ip(), addr.port()) != addr
        {
            return Err(ProbeError::InvalidTarget);
        }
        remaining(end)?;
        let udp = UdpSocket::bind(if addr.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        })?;
        udp.connect(addr)?;
        let q = self.query();
        udp.set_write_timeout(Some(remaining(end)?))?;
        udp.send(&q)?;
        let mut buf = [0; MAX + 1];
        udp.set_read_timeout(Some(remaining(end)?))?;
        let n = udp.recv(&mut buf)?;
        if !self.valid(&q, &buf[..n]) {
            return Err(ProbeError::InvalidResponse);
        }

        let mut tcp = TcpStream::connect_timeout(&addr, remaining(end)?)?;
        let q = self.query();
        let mut frame = (q.len() as u16).to_be_bytes().to_vec();
        frame.extend(&q);
        let mut sent = 0;
        while sent < frame.len() {
            tcp.set_write_timeout(Some(remaining(end)?))?;
            let n = tcp.write(&frame[sent..])?;
            if n == 0 {
                return Err(ProbeError::Unavailable);
            }
            sent += n;
        }
        read(&mut tcp, &mut buf[..2], end)?;
        let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if n > MAX {
            return Err(ProbeError::InvalidResponse);
        }
        read(&mut tcp, &mut buf[..n], end)?;
        if !self.valid(&q, &buf[..n]) {
            return Err(ProbeError::InvalidResponse);
        }
        remaining(end)?;
        Ok(())
    }
}

impl Plan {
    /// Discard prior evidence before each run. Reinspect on inventory changes.
    pub fn probe(&self, check: &Check, budget: Duration) -> Result<Evidence> {
        if self.required().is_empty() {
            return Err(ProbeError::Pending);
        }
        let end = deadline(budget);
        for &addr in self.required() {
            check.both(addr, end)?;
        }
        Ok(Evidence {
            generation: self.generation,
            udp: self.required().to_vec(),
            tcp: self.required().to_vec(),
        })
    }
}

fn read(tcp: &mut TcpStream, mut buf: &mut [u8], end: Instant) -> Result<()> {
    while !buf.is_empty() {
        tcp.set_read_timeout(Some(remaining(end)?))?;
        let n = tcp.read(buf)?;
        if n == 0 {
            return Err(ProbeError::InvalidResponse);
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn deadline(budget: Duration) -> Instant {
    Instant::now() + budget.min(Duration::from_secs(30))
}
fn remaining(end: Instant) -> Result<Duration> {
    let d = end.saturating_duration_since(Instant::now());
    if d.is_zero() {
        Err(ProbeError::Timeout)
    } else {
        Ok(d)
    }
}
impl From<io::Error> for ProbeError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Unavailable,
        }
    }
}
