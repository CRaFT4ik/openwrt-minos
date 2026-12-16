//! One current-thread reactor per engine, with separate quotas per listener.
//! No DNS, routing, or direct destination dials in this adapter.
use super::{
    session::{Book, Control, Flow},
    wire::{self, Command, MAX_DATAGRAM},
};
use std::{
    cell::RefCell,
    io::{self, ErrorKind::InvalidData, Read},
    net::{Ipv4Addr, SocketAddr},
    os::fd::{FromRawFd, OwnedFd},
    rc::Rc,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{copy_bidirectional, unix::AsyncFd, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::{JoinSet, LocalSet},
    time::{interval, timeout},
};
const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(90);
const LOOP: Ipv4Addr = Ipv4Addr::LOCALHOST;
#[derive(Clone)]
pub(crate) struct Front {
    pub addr: SocketAddr,
    port: u16,
    pub key: String,
}
impl Front {
    pub fn new(addr: SocketAddr, port: u16) -> io::Result<Self> {
        let mut random = [0; 24];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let key = random.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self { addr, port, key })
    }
    async fn upstream(&self) -> io::Result<TcpStream> {
        let mut s = TcpStream::connect((LOOP, self.port)).await?;
        s.set_nodelay(true)?;
        s.write_all(&[5, 1, 2]).await?;
        expect(&mut s, [5, 2]).await?;
        s.write_all(b"\x01\x05relay").await?;
        s.write_u8(self.key.len() as u8).await?;
        s.write_all(self.key.as_bytes()).await?;
        expect(&mut s, [1, 0]).await?;
        Ok(s)
    }
}
async fn expect<const N: usize>(s: &mut TcpStream, bytes: [u8; N]) -> io::Result<()> {
    let mut got = [0; N];
    s.read_exact(&mut got).await?;
    if got != bytes {
        return Err(InvalidData.into());
    }
    Ok(())
}

pub(crate) struct Worker {
    stop: Option<oneshot::Sender<()>>,
    task: Option<thread::JoinHandle<()>>,
}
impl Worker {
    pub fn start(fronts: Vec<Front>, pid: u32) -> io::Result<Self> {
        // SAFETY: pidfd_open with flags 0 returns a fresh owned descriptor on success.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: no other owner of this descriptor.
        let child = unsafe { OwnedFd::from_raw_fd(raw) };
        let (stop, shutdown) = oneshot::channel();
        let (ready, rx) = mpsc::channel();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let task = thread::Builder::new()
            .name("minos-relay".into())
            .spawn(move || {
                LocalSet::new().block_on(&rt, async move {
                    // SAFETY: the pidfd remains exclusively owned by AsyncFd until deregistration.
                    let Ok(child) = (unsafe { AsyncFd::register(child) }) else {
                        return;
                    };
                    let mut listeners = JoinSet::new();
                    for f in fronts {
                        let Ok((tcp, udp)) = bind(f.addr) else { return };
                        listeners.spawn_local(serve(tcp, Rc::new(udp), Rc::new(f)));
                    }
                    if ready.send(()).is_err() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown => {},
                        _ = child.readable() => {},
                        _ = listeners.join_next() => {},
                    }
                });
            })?;
        let worker = Self {
            stop: Some(stop),
            task: Some(task),
        };
        rx.recv_timeout(HANDSHAKE)
            .map_err(|_| io::Error::other("relay startup"))?;
        Ok(worker)
    }
    pub fn live(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
fn bind(addr: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    use socket2::{Domain, Socket, Type};
    let addr = if addr.ip().is_unspecified() {
        SocketAddr::from(([0u16; 8], addr.port()))
    } else {
        addr
    };
    let socket = |ty| -> io::Result<Socket> {
        let s = Socket::new(Domain::for_address(addr), ty, None)?;
        if addr.is_ipv6() {
            s.set_only_v6(!addr.ip().is_unspecified())?
        }
        if ty == Type::STREAM {
            s.set_reuse_address(true)?
        }
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        Ok(s)
    };
    let tcp = socket(Type::STREAM)?;
    let udp = socket(Type::DGRAM)?;
    tcp.listen(64)?;
    Ok((
        TcpListener::from_std(tcp.into())?,
        UdpSocket::from_std(udp.into())?,
    ))
}

struct Channel {
    socket: Rc<UdpSocket>,
    _cancel: oneshot::Sender<()>,
}
type Sessions = Rc<RefCell<Book<Channel>>>;
struct Lease(Sessions, Control);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.borrow_mut().close(self.1)
    }
}

enum Mode {
    Tunnel(TcpStream),
    Control(Lease),
}
async fn negotiate(s: &mut TcpStream, f: &Front, book: &Sessions) -> io::Result<Mode> {
    let first = s.read_u8().await?;
    if first.is_ascii_uppercase() {
        let mut http = TcpStream::connect((LOOP, f.port + 1)).await?;
        http.write_u8(first).await?;
        return Ok(Mode::Tunnel(http));
    }
    if first != 5 {
        return Err(InvalidData.into());
    }
    let n = s.read_u8().await?;
    let mut hello = vec![first, n];
    hello.resize(n as usize + 2, 0);
    s.read_exact(&mut hello[2..]).await?;
    if let Err(e) = wire::greeting(&mut hello.as_slice()) {
        s.write_all(&[5, 255]).await?;
        return Err(e);
    }
    s.write_all(&[5, 0]).await?;
    let mut req = vec![0; 4];
    s.read_exact(&mut req).await?;
    let size = match req[3] {
        1 => 6,
        4 => 18,
        3 => {
            let n = s.read_u8().await?;
            req.push(n);
            n as usize + 2
        }
        _ => return Err(InvalidData.into()),
    };
    let at = req.len();
    req.resize(at + size, 0);
    s.read_exact(&mut req[at..]).await?;
    let (cmd, dest) = wire::request(&mut req.as_slice())?;
    if cmd == Command::Connect {
        let mut up = f.upstream().await?;
        up.write_all(&req).await?;
        return Ok(Mode::Tunnel(up));
    }
    let mut source = dest.socket().ok_or(InvalidData)?;
    let peer = s.peer_addr()?.ip();
    // A dual-stack listener reports IPv4 peers as mapped IPv6. Normalize
    // literal v4 requests to the kernel tuple used by both sockets.
    if let SocketAddr::V4(v4) = source {
        if !v4.ip().is_unspecified() && peer.is_ipv6() {
            source = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
        }
    }
    let id = book
        .borrow_mut()
        .open(peer, source, Instant::now())
        .ok_or(InvalidData)?;
    let lease = Lease(book.clone(), id);
    let mut reply = vec![5, 0, 0];
    match s.local_addr()?.ip().to_canonical() {
        std::net::IpAddr::V4(v) => {
            reply.push(1);
            reply.extend(v.octets())
        }
        std::net::IpAddr::V6(v) => {
            reply.push(4);
            reply.extend(v.octets())
        }
    }
    reply.extend(f.addr.port().to_be_bytes());
    s.write_all(&reply).await?;
    Ok(Mode::Control(lease))
}
async fn client(mut s: TcpStream, f: Rc<Front>, book: Sessions) -> io::Result<()> {
    s.set_nodelay(true)?;
    match timeout(HANDSHAKE, negotiate(&mut s, &f, &book)).await?? {
        Mode::Tunnel(mut up) => {
            copy_bidirectional(&mut s, &mut up).await?;
        }
        Mode::Control(lease) => {
            let mut tick = interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = s.read_u8() => break,
                    _ = tick.tick() => {
                        if !book.borrow().live(lease.1) { break }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn establish(f: &Front) -> io::Result<(TcpStream, Rc<UdpSocket>, SocketAddr)> {
    let mut up = f.upstream().await?;
    up.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    expect(&mut up, [5, 0, 0, 1, 127, 0, 0, 1]).await?;
    let port = up.read_u16().await?;
    if port == 0 {
        return Err(InvalidData.into());
    }
    let peer = SocketAddr::from((LOOP, port));
    let sock = UdpSocket::bind((LOOP, 0)).await?;
    sock.connect(peer).await?;
    sock.writable().await?;
    Ok((up, Rc::new(sock), peer))
}

async fn replies(
    mut up: TcpStream,
    sock: Rc<UdpSocket>,
    udp: Rc<UdpSocket>,
    book: Sessions,
    id: Flow,
    cancel: oneshot::Receiver<()>,
) {
    let mut buf = vec![0; MAX_DATAGRAM + 1];
    tokio::pin!(cancel);
    loop {
        let result = tokio::select! {
            biased;
            _ = &mut cancel => break,
            _ = up.read_u8() => break,
            result = sock.recv_from(&mut buf) => result,
        };
        let Ok((n, peer)) = result else { break };
        let Ok((dest, _)) = wire::datagram(&buf[..n]) else {
            continue;
        };
        let client = book.borrow_mut().reply(id, peer, &dest, Instant::now());
        if let Some(addr) = client {
            let _ = udp.try_send_to(&buf[..n], addr);
        }
    }
    book.borrow_mut().remove(id);
}

// Serialize new associations per listener. The control tasks and reply
// sockets keep running during setup. Never queue arbitrary client packets.
async fn forward(
    packet: &[u8],
    addr: SocketAddr,
    f: &Front,
    book: &Sessions,
    udp: &Rc<UdpSocket>,
    flows: &mut JoinSet<()>,
) {
    let Ok((dest, _)) = wire::datagram(packet) else {
        return;
    };
    let now = Instant::now();
    let Some(id) = book.borrow_mut().reserve(addr, dest, now) else {
        return;
    };
    if let Some(ch) = book.borrow_mut().resource(id, now) {
        let _ = ch.socket.try_send(packet);
        return;
    }
    if flows.len() >= 64 {
        book.borrow_mut().remove(id);
        return;
    }
    let Ok(Ok((up, sock, peer))) = timeout(HANDSHAKE, establish(f)).await else {
        book.borrow_mut().remove(id);
        return;
    };
    let (tx, rx) = oneshot::channel();
    let channel = Channel {
        socket: sock.clone(),
        _cancel: tx,
    };
    // Revalidate after the await in case the control closed during setup.
    if book.borrow_mut().install(id, peer, channel, Instant::now()) {
        let _ = sock.try_send(packet);
        flows.spawn_local(replies(up, sock, udp.clone(), book.clone(), id, rx));
    }
}

async fn serve(tcp: TcpListener, udp: Rc<UdpSocket>, f: Rc<Front>) -> io::Result<()> {
    let book = Rc::new(RefCell::new(Book::<Channel>::new(32, 64, IDLE)));
    let mut clients = JoinSet::new();
    let mut flows = JoinSet::new();
    let mut tick = interval(Duration::from_secs(1));
    let mut buf = vec![0; MAX_DATAGRAM + 1];
    loop {
        tokio::select! {
            _ = tick.tick() => book.borrow_mut().expire(Instant::now()),
            Some(res) = clients.join_next() => res.map_err(io::Error::other)?,
            Some(res) = flows.join_next() => res.map_err(io::Error::other)?,
            result = tcp.accept(), if clients.len() < 64 => {
                let (s,_) = result?;
                let f = f.clone();
                let b = book.clone();
                clients.spawn_local(async move { let _ = client(s, f, b).await; });
            }
            result = udp.recv_from(&mut buf) => {
                let (n,addr) = result?;
                forward(&buf[..n], addr, &f, &book, &udp, &mut flows).await;
            }
        }
    }
}
