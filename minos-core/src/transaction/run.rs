use super::lock::Writer;
use crate::{
    firewall::{Controller, Error},
    topology::groups,
};
use std::{
    io::{self, Read, Write},
    os::fd::AsRawFd,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use Error::{Io, Limit};
const MAX: usize = 4 << 20;
type Result<T> = std::result::Result<T, Error>;

pub(super) struct Nft<'a> {
    writer: &'a Writer,
    submitted: bool,
}
impl<'a> Nft<'a> {
    pub(super) fn new(writer: &'a Writer) -> Self {
        Self {
            writer,
            submitted: false,
        }
    }
    // On ANY subsequent error (including receipt validation), reconcile
    // under protection. Never retry a submission on this controller.
    pub(super) fn submitted(&self) -> bool {
        self.submitted
    }
    pub(super) fn ruleset(&self) -> Result<Vec<u8>> {
        self.invoke(&["-nj", "list", "ruleset"], "", false)
    }
    fn invoke(&self, args: &[&str], input: &str, write: bool) -> Result<Vec<u8>> {
        groups::check_names().map_err(|_| Error::Conflict)?;
        self.writer.check().map_err(|_| Error::Changed)?;
        let mut cmd = Command::new("/usr/sbin/nft");
        cmd.args(args).env_clear().current_dir("/");
        if write {
            self.writer.inherit(&mut cmd).map_err(|_| Io)?;
        }
        let bytes = exchange(cmd, input.as_bytes(), Duration::from_secs(3))?;
        self.writer.check().map_err(|_| Error::Changed)?;
        Ok(bytes)
    }
}
impl Controller for Nft<'_> {
    fn check(&mut self, bytes: &str) -> Result<()> {
        if !self.invoke(&["-cnj", "-f", "-"], bytes, false)?.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn commit(&mut self, bytes: &str) -> Result<Vec<u8>> {
        if std::mem::replace(&mut self.submitted, true) {
            return Err(Error::Changed);
        }
        self.invoke(&["-nje", "-f", "-"], bytes, true)
    }
    fn readback(&mut self) -> Result<Vec<u8>> {
        self.invoke(&["-nj", "list", "table", "inet", "minos"], "", false)
    }
}

fn nonblock(pipe: &impl AsRawFd) -> Result<()> {
    // SAFETY: parent end of a new anonymous pipe.
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(Io);
    }
    Ok(())
}

pub(crate) fn exchange(cmd: Command, input: &[u8], limit: Duration) -> Result<Vec<u8>> {
    exchange_limited(cmd, input, limit, MAX)
}

pub(crate) fn exchange_limited(
    mut cmd: Command,
    input: &[u8],
    limit: Duration,
    cap: usize,
) -> Result<Vec<u8>> {
    if input.len() > MAX {
        return Err(Limit);
    }
    let deadline = Instant::now() + limit;
    // A broken pipe at a line boundary could commit a valid prefix.
    // Finish and seal the entire input before the child can run.
    use std::{fs::File, io::Seek, os::fd::FromRawFd};
    // SAFETY: static nul-terminated name, fresh descriptor on success.
    let raw = unsafe {
        libc::memfd_create(
            c"minos".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(Io);
    }
    // SAFETY: raw is owned here, and remains live through fcntl.
    let mut batch = unsafe { File::from_raw_fd(raw) };
    batch.write_all(input).map_err(|_| Io)?;
    batch.rewind().map_err(|_| Io)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(Io);
    }
    // Also bound the orphan case if the supervising process dies. No
    // allocations or locks are permitted between fork and exec.
    use std::os::unix::process::CommandExt;
    // SAFETY: only async-signal-safe libc calls on a local signal set.
    unsafe {
        cmd.pre_exec(|| {
            let mut signals: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut signals) != 0
                || libc::sigaddset(&mut signals, libc::SIGALRM) != 0
                || libc::signal(libc::SIGALRM, libc::SIG_DFL) == libc::SIG_ERR
                || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::alarm(5);
            Ok(())
        });
    }
    let mut child = cmd
        .stdin(batch)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Io)?;
    drop(cmd);
    let result = (|| {
        let mut out = child.stdout.take().ok_or(Io)?;
        let mut err = child.stderr.take().ok_or(Io)?;
        nonblock(&out)?;
        nonblock(&err)?;
        let mut bytes = Vec::new();
        let mut buf = [0; 16384];
        loop {
            if Instant::now() >= deadline {
                return Err(Limit);
            }
            let clean = match err.read(&mut [0]) {
                Ok(0) => true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                _ => return Err(Io),
            };
            match out.read(&mut buf) {
                Ok(0) if clean => {
                    if let Some(status) = child.try_wait().map_err(|_| Io)? {
                        return if status.success() { Ok(bytes) } else { Err(Io) };
                    }
                }
                Ok(0) => {}
                Ok(n) => {
                    if bytes.len() + n > cap.min(MAX) {
                        return Err(Limit);
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                _ => return Err(Io),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[test]
fn command_specific_output_limit() {
    let run = |n| exchange_limited(Command::new("/bin/cat"), b"abcd", Duration::from_secs(2), n);
    assert_eq!(run(3), Err(Error::Limit));
    assert_eq!(run(4).unwrap(), b"abcd");
}

#[test]
fn pipe_bounds() {
    let run = |script: &str, data: &[u8], ms| {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        exchange(c, data, Duration::from_millis(ms))
    };
    assert_eq!(
        run("exec 1>&-; sleep 0.02; echo diagnostic >&2", b"", 500),
        Err(Error::Io)
    );
    assert_eq!(run("exit 7", b"", 500), Err(Error::Io));
    let big = vec![42; 1024 * 1024];
    assert_eq!(run("exec 1>&-; exec sleep 1", &big, 60), Err(Error::Limit));
    assert_eq!(run("exec sleep 1", &big, 60), Err(Error::Limit));
    assert_eq!(run("exec yes", b"", 2000), Err(Error::Limit));
    assert!(run("exec cat", &big, 2000).unwrap() == big);
}

#[test]
fn complete_immutable_input_before_exec() {
    let mut c = Command::new("/usr/bin/python3");
    c.args(["-c", "import fcntl,os;assert fcntl.fcntl(0,fcntl.F_GET_SEALS)&15==15;assert os.fstat(0).st_size==1048576;assert os.read(0,1)==b'*'"]);
    assert_eq!(
        exchange(c, &vec![42; 1 << 20], Duration::from_secs(2)),
        Ok(vec![])
    );
}

// In an isolated lab, stop a real commit just before exec. The lab kills
// this controller, verifies exclusion, then releases the orphan via stdin.
#[test]
#[ignore = "lab/test_transaction.py"]
fn interrupted() {
    use std::{fs::File, os::unix::process::CommandExt};
    assert_eq!(
        std::env::var("MINOS_TRANSACTION_LAB").as_deref(),
        Ok("isolated")
    );
    let dir = std::path::PathBuf::from(std::env::var_os("MINOS_TEST_DIR").unwrap());
    let writer = Writer::lab(&dir);
    let mut cmd = Command::new("/usr/sbin/nft");
    cmd.args(["-nje", "-f", "-"]).env_clear().current_dir("/");
    writer.inherit(&mut cmd).unwrap();
    let ready = File::create_new(dir.join("ready")).unwrap();
    let gate = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
    use std::os::fd::AsFd;
    // SAFETY: single-byte buffers and open fds are live until exec.
    unsafe {
        cmd.pre_exec(move || {
            let mut b = 0u8;
            if libc::write(ready.as_raw_fd(), (&b as *const u8).cast(), 1) != 1
                || libc::read(gate.as_raw_fd(), (&mut b as *mut u8).cast(), 1) != 1
            {
                libc::_exit(1)
            }
            Ok(())
        });
    }
    let _ = exchange(cmd, b"create table inet minos\n", Duration::from_secs(3));
    panic!("lab must terminate the controller");
}
