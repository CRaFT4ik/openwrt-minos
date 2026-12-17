//! One bounded packet each way. A packet is the method byte followed by
//! the SHA-256 editor/tab scope for writes and the original JSON payload.
//! The private directory, socket credentials and rpcd ACLs are the trust
//! boundary. The digest isolates tabs and does not authenticate peers.
use super::{now, Controller, Error, Method, Reply, Runtime, Scope, Store};
use crate::draft::{MAX_EDIT, MAX_REPLY};
use sha2::{Digest, Sha256};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};
use Error::*;

const RENEW: Duration = Duration::from_secs(4);
const MAX: usize = 1 + 32 + MAX_EDIT;
fn limit(method: Method) -> usize {
    if matches!(
        method,
        Method::Review | Method::Propose | Method::SetupReview
    ) {
        MAX_EDIT
    } else {
        1024
    }
}
const CLIENTS: usize = 16;
const READ: Duration = Duration::from_secs(1);
const CALL: Duration = Duration::from_secs(3);

fn endpoint(dir: &Path) -> Result<PathBuf, Error> {
    let uid = unsafe { libc::geteuid() };
    if !dir.is_absolute()
        || dir.parent().is_none()
        || dir.canonicalize()?.as_os_str() != dir.as_os_str()
    {
        return Err(Denied);
    }
    for path in dir.ancestors() {
        let m = fs::symlink_metadata(path)?;
        if !m.is_dir()
            || (m.uid() != uid && m.uid() != 0)
            || (path == dir && (m.uid() != uid || m.mode() & 0o7777 != 0o700))
            || (m.mode() & 0o022 != 0 && !(path == Path::new("/tmp") && m.mode() & 0o1000 != 0))
        {
            return Err(Denied);
        }
    }
    Ok(dir.join("control"))
}
fn owned_socket(path: &Path) -> Result<fs::Metadata, Error> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
        return Err(Denied);
    }
    Ok(m)
}
fn identity(path: &Path) -> Result<(u64, u64), Error> {
    let m = owned_socket(path)?;
    if m.mode() & 0o7777 != 0o600 {
        return Err(Denied);
    }
    Ok((m.dev(), m.ino()))
}
fn peer(s: &Socket) -> Result<(), Error> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: socket remains live; len describes the writable credential buffer.
    let ok = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && cred.uid == libc::geteuid()
    };
    if !ok || len as usize != std::mem::size_of_val(&cred) || cred.pid <= 0 {
        return Err(Denied);
    }
    Ok(())
}
fn socket() -> Result<Socket, Error> {
    let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    s.set_nonblocking(true)?;
    Ok(s)
}
fn event(s: &Socket) -> libc::pollfd {
    libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}
fn poll(fds: &mut [libc::pollfd], ms: i32) -> Result<(), Error> {
    // SAFETY: all descriptors remain live and the buffer covers the count.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) } < 0
        && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
    {
        return Err(Unavailable);
    }
    Ok(())
}
pub(super) fn token(value: Option<&str>) -> Result<&str, Error> {
    value
        .filter(|v| {
            v.len() == 32
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                && v.bytes().any(|b| b != b'0')
        })
        .ok_or(Denied)
}
/// The editor MUST come from authenticated rpcd metadata, never from a
/// user parameter. Each page supplies its own random tab nonce. Reads
/// accept neither value. The three-second deadline covers the entire call.
/// A long transaction may outlast its caller. Check status and reconcile it
/// before proceeding. A transport failure never authorizes replay.
pub fn call(
    dir: &Path,
    method: Method,
    editor: Option<&str>,
    tab: Option<&str>,
    payload: &str,
) -> Result<Reply, Error> {
    let end = now()? + CALL;
    if payload.len() > limit(method) {
        return Err(Malformed);
    }
    let mut packet = Vec::with_capacity(MAX);
    packet.push(match method {
        Method::Status => 0,
        Method::Review => 1,
        Method::Cancel => 2,
        Method::Submit => 3,
        Method::Events => 4,
        Method::Catalog => 5,
        Method::Jobs => 6,
        Method::Setup => 21,
        Method::SetupReview => 22,
        Method::SetupPoll => 23,
        Method::SetupCancel => 24,
        Method::SetupConfirm => 25,
        Method::SetupFinish => 26,
        Method::Site => 7,
        Method::Resolver => 8,
        Method::Recovery => 9,
        Method::Migration => 11,
        Method::Propose => 12,
        Method::Proposal => 13,
        Method::Approve => 14,
        Method::Discard => 15,
        Method::TrialReady => 16,
        Method::TrialStart => 17,
        Method::TrialPoll => 18,
        Method::TrialFinish => 19,
        Method::TrialCancel => 20,
        Method::Reconnect => 10,
    });
    if !matches!(
        method,
        Method::Status
            | Method::Events
            | Method::Catalog
            | Method::Jobs
            | Method::Setup
            | Method::Site
            | Method::Resolver
            | Method::Recovery
            | Method::Migration
    ) {
        let digest = Sha256::new()
            .chain_update(token(editor)?.as_bytes())
            .chain_update(token(tab)?.as_bytes())
            .finalize();
        packet.extend_from_slice(&digest)
    } else if editor.is_some() || tab.is_some() {
        return Err(Malformed);
    }
    packet.extend_from_slice(payload.as_bytes());
    let path = endpoint(dir)?;
    let before = identity(&path)?;
    let s = socket()?;
    s.connect(&SockAddr::unix(&path)?)?;
    peer(&s)?;
    if before != identity(&path)? || now()? >= end {
        return Err(Unavailable);
    }
    if s.send(&packet)? != packet.len() {
        return Err(Unavailable);
    }
    let mut buf = [0; MAX_REPLY + 1];
    loop {
        if now()? >= end {
            return Err(Unavailable);
        }
        match (&s).read(&mut buf) {
            Ok(n) if n > 0 && n < buf.len() => {
                return decode_reply(method, &buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => poll(&mut [event(&s)], 50)?,
            _ => return Err(Unavailable),
        }
    }
}

#[test]
fn diagnostic_transport_is_exact_and_status_only() {
    for code in [
        "configuration",
        "ownership",
        "resolver",
        "no_observation",
        "private",
    ] {
        let wire = format!(r#"{{"Ok":{{"blocker":"{code}"}}}}"#);
        assert_eq!(
            decode_reply(Method::Status, wire.as_bytes()).is_ok(),
            matches!(code, "configuration" | "ownership")
        );
        assert!(decode_reply(Method::Events, wire.as_bytes()).is_err());
    }
    assert!(decode_reply(
        Method::Status,
        br#"{"Ok":{"blocker":"ownership","runtime":null}}"#
    )
    .is_err());
}

#[test]
fn events_transport_bound_and_exact_shape() {
    use super::events::{Code, Event, LIMIT};
    let event = Event {
        at: u64::MAX,
        code: Code::ProtectionActive,
    };
    let bytes = |count| {
        serde_json::to_vec(&Ok::<Reply, Error>(Reply::Events {
            events: vec![event; count],
        }))
        .unwrap()
    };
    let packet = bytes(LIMIT);
    assert!(packet.len() <= 2048);
    assert!(decode_reply(Method::Events, &packet).is_ok());
    assert!(decode_reply(Method::Status, &packet).is_err());
    assert!(decode_reply(Method::Events, &bytes(LIMIT + 1)).is_err());
    for bad in [
        r#"{"Ok":{"events":[{"at":1,"code":"private"}]}}"#,
        r#"{"Ok":{"events":[{"at":0,"code":"started","payload":"private"}]}}"#,
    ] {
        assert!(decode_reply(Method::Events, bad.as_bytes()).is_err());
    }
}

#[test]
fn commissioning_wire_never_confuses_pending_and_reviewed() {
    let op = "1".repeat(32);
    let review = "2".repeat(32);
    let packet = |operation: &str, id: Option<&str>, wan_change| {
        serde_json::to_vec(&Ok::<Reply, Error>(Reply::SetupReview {
            operation: operation.into(),
            review: id.map(String::from),
            wan_change,
        }))
        .unwrap()
    };
    let pending = packet(&op, None, None);
    let ready = packet(&op, Some(&review), Some(false));
    assert!(decode_reply(Method::SetupReview, &pending).is_ok());
    assert!(decode_reply(Method::SetupPoll, &pending).is_ok());
    assert!(decode_reply(Method::SetupPoll, &ready).is_ok());
    for method in [
        Method::SetupReview,
        Method::SetupCancel,
        Method::Setup,
        Method::Review,
    ] {
        assert!(decode_reply(method, &ready).is_err());
    }
    for bad in [
        packet(&op, Some(&review), None),
        packet(&op, None, Some(false)),
        packet(&op, Some("private"), Some(true)),
        packet(&op, Some(&op), Some(true)),
        packet(&"0".repeat(32), None, None),
    ] {
        assert!(decode_reply(Method::SetupPoll, &bad).is_err());
    }
}

fn decode_reply(method: Method, bytes: &[u8]) -> Result<Reply, Error> {
    let result: Result<Reply, Error> = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
    // Accept only this protocol's exact encoding, including duplicate-free objects.
    if serde_json::to_vec(&result).map_err(|_| Unavailable)? != bytes {
        return Err(Unavailable);
    }
    let reply = result?;
    let valid = match (method, &reply) {
        (Method::Status, Reply::Diagnostic { blocker }) => matches!(
            blocker,
            super::ActivationBlocker::Configuration | super::ActivationBlocker::Ownership
        ),
        (
            Method::Status,
            Reply::Status {
                runtime: Some(_),
                blocker: Some(_),
                ..
            },
        ) => false,
        (Method::Status, Reply::Status { revision, .. })
        | (Method::Submit, Reply::Submitted { revision }) => revision
            .parse::<u64>()
            .is_ok_and(|v| v.to_string() == *revision),
        (Method::Catalog, Reply::Catalog(page)) => page.valid(),
        (Method::Jobs, Reply::Jobs(page)) => page.valid(),
        (Method::Setup, Reply::Setup { .. }) => true,
        (
            Method::SetupReview | Method::SetupPoll,
            Reply::SetupReview {
                operation,
                review,
                wan_change,
            },
        ) => {
            token(Some(operation)).is_ok()
                && match (review, wan_change) {
                    (Some(id), Some(_)) => {
                        method == Method::SetupPoll && id != operation && token(Some(id)).is_ok()
                    }
                    (None, None) => true,
                    _ => false,
                }
        }
        (Method::SetupCancel, Reply::Cancelled {}) => true,
        (Method::SetupConfirm | Method::SetupFinish, Reply::SetupConfirm { operation, staged }) => {
            token(Some(operation)).is_ok() && (!*staged || method == Method::SetupFinish)
        }
        (Method::Site, Reply::Site(report)) => report.valid(),
        (Method::Resolver, Reply::Resolver(report)) => report.valid(),
        (Method::Recovery, Reply::Recovery(state)) => state.valid(),
        (Method::Migration, Reply::Migration(report)) => report.valid(),
        (_, Reply::Proposal(progress)) => progress.valid(method),
        (Method::TrialReady, Reply::TrialReady { .. }) => true,
        (_, Reply::Trial(progress)) => progress.valid(method),
        (Method::Reconnect, Reply::Queued { queued }) => *queued,
        (Method::Review, Reply::Review(review)) => review.valid(),
        (Method::Cancel, Reply::Cancelled {}) => true,
        (Method::Events, Reply::Events { events }) => events.len() <= super::events::LIMIT,
        _ => false,
    };
    if valid {
        Ok(reply)
    } else {
        Err(Unavailable)
    }
}

struct Job {
    stream: Socket,
    method: Method,
    scope: Option<Scope>,
    body: Vec<u8>,
    end: Duration,
}
impl Job {
    fn parse(stream: Socket, bytes: &[u8], end: Duration) -> Result<Self, Error> {
        let (method, scope, body) = match bytes {
            [0, body @ ..] => (Method::Status, None, body),
            [5, body @ ..] => (Method::Catalog, None, body),
            [6, body @ ..] => (Method::Jobs, None, body),
            [21, body @ ..] => (Method::Setup, None, body),
            [7, body @ ..] => (Method::Site, None, body),
            [8, body @ ..] => (Method::Resolver, None, body),
            [9, body @ ..] => (Method::Recovery, None, body),
            [11, body @ ..] => (Method::Migration, None, body),
            [4, body @ ..] => (Method::Events, None, body),
            [id @ (1..=3 | 10 | 12..=20 | 22..=26), rest @ ..] if rest.len() >= 32 => {
                let method = match id {
                    1 => Method::Review,
                    2 => Method::Cancel,
                    10 => Method::Reconnect,
                    12 => Method::Propose,
                    13 => Method::Proposal,
                    14 => Method::Approve,
                    15 => Method::Discard,
                    16 => Method::TrialReady,
                    17 => Method::TrialStart,
                    18 => Method::TrialPoll,
                    19 => Method::TrialFinish,
                    20 => Method::TrialCancel,
                    22 => Method::SetupReview,
                    23 => Method::SetupPoll,
                    24 => Method::SetupCancel,
                    25 => Method::SetupConfirm,
                    26 => Method::SetupFinish,
                    _ => Method::Submit,
                };
                let scope: Scope = rest[..32].try_into().map_err(|_| Denied)?;
                if scope == [0; 32] {
                    return Err(Denied);
                }
                (method, Some(scope), &rest[32..])
            }
            _ => return Err(Malformed),
        };
        if body.len() > limit(method) {
            return Err(Malformed);
        }
        Ok(Self {
            stream,
            method,
            scope,
            body: body.to_vec(),
            end,
        })
    }
}
fn respond(s: &Socket, result: Result<Reply, Error>) {
    if let Ok(bytes) = serde_json::to_vec(&result) {
        if bytes.len() <= MAX_REPLY {
            let _ = s.send(&bytes);
        }
    }
}

pub struct Server {
    _lock: File,
    path: PathBuf,
    inode: (u64, u64),
    listener: Socket,
    controller: Option<Controller>,
}
impl Drop for Server {
    fn drop(&mut self) {
        if identity(&self.path) == Ok(self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
impl Server {
    /// Acquire the private endpoint before any runtime transition.
    /// A failed admission still exposes read-only status. No fallback
    /// runtime can authorize writes, disarm policy or replay a transition.
    pub fn operational(stop: &AtomicBool) -> Result<Self, Error> {
        Self::bind_checked(Path::new("/tmp/minos-control"), |owns| {
            let store = Store::open(Path::new("/etc/minos")).map_err(|_| Unavailable)?;
            Controller::operational(store, stop, owns)
        })
    }
    /// Supply a dedicated, precreated 0700 runtime directory. A directory
    /// lock distinguishes a socket left by a crashed instance from a live one.
    pub fn bind(dir: &Path, store: Store, runtime: impl Runtime) -> Result<Self, Error> {
        Self::bind_with(dir, || Controller::new(store, runtime))
    }

    pub(super) fn bind_with(
        dir: &Path,
        open: impl FnOnce() -> Result<Controller, Error>,
    ) -> Result<Self, Error> {
        Self::bind_checked(dir, |_| open())
    }
    fn bind_checked(
        dir: &Path,
        open: impl FnOnce(&dyn Fn() -> bool) -> Result<Controller, Error>,
    ) -> Result<Self, Error> {
        let path = endpoint(dir)?;
        let lock = File::open(dir)?;
        lock.try_lock().map_err(|_| Busy)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                // A crash between bind and chmod can leave the initial
                // mode. Only under the dedicated directory lock may we
                // remove this owned single-link socket regardless of mode.
                owned_socket(&path)?;
                fs::remove_file(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Denied),
        }
        let listener = socket()?;
        listener.bind(&SockAddr::unix(&path)?)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let inode = identity(&path)?;
        // Reserve the endpoint before a guest factory can change the
        // network. Do not start accepting until the controller is ready.
        let mut server = Self {
            _lock: lock,
            path,
            inode,
            listener,
            controller: None,
        };
        let owns = server.ownership()?;
        server.controller = Some(open(&owns)?);
        server.listener.listen(CLIENTS as i32)?;
        Ok(server)
    }
    fn ownership(&self) -> Result<impl Fn() -> bool + 'static, Error> {
        let control = self.path.clone();
        let inode = self.inode;
        let locked = self._lock.metadata()?;
        let owns = move || {
            let Some(dir) = control.parent() else {
                return false;
            };
            endpoint(dir).is_ok_and(|p| p == control)
                && fs::symlink_metadata(dir)
                    .is_ok_and(|m| m.dev() == locked.dev() && m.ino() == locked.ino())
                && identity(&control) == Ok(inode)
        };
        Ok(owns)
    }
    /// Stop accepting work when stop becomes true, then finish the sole
    /// in-flight transaction and release the Store. Runtime calls must be bounded.
    pub fn run(mut self, stop: &AtomicBool) -> Result<(), Error> {
        let mut controller = self.controller.take().ok_or(Unavailable)?;
        let (tx, rx) = mpsc::sync_channel::<Job>(1);
        let busy = Arc::new(AtomicBool::new(false));
        let occupied = busy.clone();
        let stopping = Arc::new(AtomicBool::new(false));
        let shutdown = stopping.clone();
        let owns = self.ownership()?;
        // Borrow the caller's actual stop flag through the last pre-log
        // check. The accept loop may still be sleeping in poll on SIGTERM.
        let work = move || {
            let mut last_tick = now()?;
            loop {
                // Absolute boot-relative cadence. Even a stream of unrelated
                // requests cannot indefinitely defer a controller observation.
                let at = now()?;
                controller.prune(at);
                let mut wake = controller
                    .edits
                    .values()
                    .map(|e| e.expires)
                    .chain(controller.proposals.wake(at))
                    .min();
                if let Some(retry) = &controller.startup {
                    if shutdown.load(Ordering::Acquire)
                        || stop.load(Ordering::Acquire)
                        || controller.uncertain
                        || controller.trials.busy()
                    {
                        controller.startup = None;
                    } else if at >= retry.due {
                        let queued = occupied.swap(true, Ordering::AcqRel);
                        controller.retry(at, stop, &owns, |store, previous, stop| {
                            crate::transaction::activate(store, previous, stop, &owns)
                        })?;
                        if !queued {
                            occupied.store(false, Ordering::Release);
                        }
                        last_tick = now()?;
                        continue;
                    } else {
                        // CLOCK_BOOTTIME includes suspend but recv_timeout does not.
                        let due = retry.due.min(at + Duration::from_secs(1));
                        wake = Some(wake.map_or(due, |expires| expires.min(due)));
                    }
                }
                if let Some(due) = controller.trials.wake(at) {
                    if due <= at || shutdown.load(Ordering::Acquire) {
                        let queued = occupied.swap(true, Ordering::AcqRel);
                        controller.drive_trial(&shutdown);
                        if !queued {
                            occupied.store(false, Ordering::Release)
                        }
                        continue;
                    }
                    // Condvar waits use monotonic time on Linux. Bound their
                    // duration so clock_boottime expiry survives suspend.
                    wake = Some(due.min(at + Duration::from_secs(1)));
                } else if !controller.uncertain
                    && !shutdown.load(Ordering::Acquire)
                    && (controller.runtime.periodic_observation()
                        || controller.runtime.recovery_pending())
                {
                    let due = last_tick.max(controller.last_verified) + RENEW;
                    if at >= due {
                        // A request already handed off keeps its busy bit and
                        // original deadline. Never consume a client's job here.
                        let queued = occupied.swap(true, Ordering::AcqRel);
                        controller.tick(at + READ);
                        if !queued {
                            occupied.store(false, Ordering::Release);
                        }
                        last_tick = now()?;
                        continue;
                    }
                    wake = Some(wake.map_or(due, |expires| expires.min(due)));
                }
                // Expire private reviews even on an idle controller without
                // periodic runtime observations.
                let job = if let Some(due) = wake {
                    match rx.recv_timeout(due - at) {
                        Ok(job) => job,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    }
                } else {
                    let Ok(job) = rx.recv() else { break };
                    job
                };
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let result = controller.handle(job.method, job.scope, &job.body, job.end);
                occupied.store(false, Ordering::Release);
                respond(&job.stream, result)
            }
            if controller.trials.busy() {
                controller.drive_trial(&shutdown)
            }
            Ok::<_, Error>(())
        };
        thread::scope(|scope| {
            let worker = thread::Builder::new().spawn_scoped(scope, work)?;
            let result = self.serve(stop, &tx, &busy, &worker);
            stopping.store(true, Ordering::Release);
            drop(tx);
            worker.join().map_err(|_| Uncertain)??;
            result
        })
    }
    fn serve(
        &self,
        stop: &AtomicBool,
        tx: &mpsc::SyncSender<Job>,
        busy: &AtomicBool,
        worker: &thread::ScopedJoinHandle<'_, Result<(), Error>>,
    ) -> Result<(), Error> {
        let mut waiting: Vec<(Socket, Duration)> = Vec::with_capacity(CLIENTS);
        while !stop.load(Ordering::Acquire) {
            if worker.is_finished() {
                return Err(Uncertain);
            }
            let mut fds = [event(&self.listener); CLIENTS + 1];
            for (fd, (client, _)) in fds[1..].iter_mut().zip(&waiting) {
                *fd = event(client)
            }
            poll(&mut fds[..=waiting.len()], 50)?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            let at = now()?;
            for i in (0..waiting.len()).rev() {
                if at >= waiting[i].1 {
                    waiting.swap_remove(i);
                    continue;
                }
                if fds[i + 1].revents == 0 {
                    continue;
                }
                let (s, end) = waiting.swap_remove(i);
                let mut bytes = [0; MAX + 1];
                let Ok(n) = (&s).read(&mut bytes) else {
                    continue;
                };
                if n == 0 || n > MAX {
                    continue;
                }
                let Ok(job) = Job::parse(s, &bytes[..n], end) else {
                    continue;
                };
                if busy.swap(true, Ordering::AcqRel) {
                    respond(&job.stream, Err(Busy))
                } else {
                    tx.try_send(job).map_err(|_| Uncertain)?;
                }
            }
            if fds[0].revents != 0 {
                match self.listener.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(true)?;
                        if peer(&s).is_err() {
                            continue;
                        }
                        if waiting.len() >= CLIENTS {
                            respond(&s, Err(Busy))
                        } else {
                            waiting.push((s, at + READ))
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                        ) => {}
                    Err(_) => return Err(Unavailable),
                }
            }
        }
        Ok(())
    }
}

#[test]
fn startup_custody_requires_both_the_locked_directory_and_its_original_socket() {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir().join(format!("minos-custody-{}", std::process::id()));
    let dir = base.join("private");
    let retired = base.join("retired");
    let path = dir.join("control");
    for p in [&base, &dir] {
        fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    }
    let server = Server::bind_checked(&dir, |owns| {
        assert!(owns());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!owns());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        Controller::new(
            Store::open_for_test(&base.join("store")).unwrap(),
            super::Unavailable,
        )
    })
    .unwrap();
    let owns = server.ownership().unwrap();
    assert!(owns());
    fs::rename(&dir, &retired).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::rename(retired.join("control"), &path).unwrap();
    assert!(!owns());
    fs::rename(&path, retired.join("control")).unwrap();
    fs::remove_dir(&dir).unwrap();
    fs::rename(&retired, &dir).unwrap();
    assert!(owns());
    fs::rename(&path, dir.join("old")).unwrap();
    let other = socket().unwrap();
    other.bind(&SockAddr::unix(&path).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!owns());
    drop(server);
    assert!(path.exists());
    drop(other);
    fs::remove_dir_all(&base).unwrap();
}
