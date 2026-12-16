//! Private runner for pinned Geo validation tools. Keep the leader
//! unreaped until its process group has been terminated.
use super::{remaining, Error, Result};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn sealed(bytes: &[u8]) -> Result<File> {
    if bytes.len() > 256 << 10 {
        return Err(Error::Limit);
    }
    // SAFETY: static NUL-terminated name, fresh descriptor owned below.
    let fd = unsafe {
        libc::memfd_create(
            c"probe".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(Error::Tool);
    }
    // SAFETY: sole owner of the valid descriptor just created.
    let mut input = unsafe { File::from_raw_fd(fd) };
    input.write_all(bytes)?;
    input.rewind()?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: fd is live until input drops.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(Error::Tool);
    }
    Ok(input)
}

struct Group(Child);
impl Drop for Group {
    fn drop(&mut self) {
        // SAFETY: process_group(0) makes the unreaped child its leader.
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        let _ = self.0.wait();
    }
}
impl Group {
    fn exited(&self) -> Result<bool> {
        // SAFETY: WNOWAIT preserves the leader pid while descendants
        // still own output pipes. waitid writes a valid siginfo_t.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                libc::P_PID,
                self.0.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) != 0
            {
                return Err(Error::Tool);
            }
            if info.si_pid() == 0 {
                return Ok(false);
            }
            if info.si_code != libc::CLD_EXITED || info.si_status() != 0 {
                return Err(Error::Tool);
            }
            Ok(true)
        }
    }
}

fn nonblock(pipe: &impl AsRawFd) -> Result<()> {
    // SAFETY: private pipe reader.
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(Error::Tool);
    }
    Ok(())
}

fn read(pipe: &mut impl Read, out: &mut Vec<u8>, limit: usize) -> Result<bool> {
    let mut buf = [0; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) if out.len() + n <= limit => out.extend_from_slice(&buf[..n]),
            Ok(_) => return Err(Error::Limit),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(_) => return Err(Error::Tool),
        }
    }
}

fn connect(path: &Path, pid: u32) -> Result<Option<UnixStream>> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    if let Err(e) = socket.connect(&SockAddr::unix(path)?) {
        return match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Ok(None),
            _ => Err(Error::Tool),
        };
    }
    // SAFETY: Linux SO_PEERCRED fills a ucred for a connected UNIX socket.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let mut len = size;
        if libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        ) != 0
            || len != size
            || cred.pid != pid as i32
        {
            return Err(Error::Tool);
        }
    }
    socket.shutdown(std::net::Shutdown::Write)?;
    Ok(Some(socket.into()))
}

pub(super) fn run(
    binary: &File,
    dir: &Path,
    args: &[&str],
    input: &[u8],
    query: Option<&Path>,
    end: Instant,
) -> Result<Vec<u8>> {
    remaining(end)?;
    let parent = std::process::id();
    let mut cmd = Command::new(format!("/proc/self/fd/{}", binary.as_raw_fd()));
    cmd.args(args)
        .env_clear()
        .env("XRAY_LOCATION_ASSET", dir)
        .env("GOMEMLIMIT", "160MiB")
        .env("GOMAXPROCS", "2")
        .current_dir(dir)
        .process_group(0)
        .stdin(sealed(input)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only nonallocating Linux operations between fork and exec.
    // Keep Rust's exec error channel open until a successful exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::getppid() as u32 != parent
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            for (resource, limit) in [
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_FSIZE, 0),
                (libc::RLIMIT_CPU, 20),
                (libc::RLIMIT_NOFILE, 64),
                (libc::RLIMIT_AS, 2 << 30),
            ] {
                let bounds = libc::rlimit {
                    rlim_cur: limit,
                    rlim_max: limit,
                };
                if libc::setrlimit(resource, &bounds) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut group = Group(cmd.spawn()?);
    drop(cmd);
    let mut stdout = group.0.stdout.take().ok_or(Error::Tool)?;
    let mut stderr = group.0.stderr.take().ok_or(Error::Tool)?;
    nonblock(&stdout)?;
    nonblock(&stderr)?;
    let mut output = Vec::new();
    let mut reply = Vec::new();
    let mut peer = None;
    loop {
        remaining(end)?;
        let exited = group.exited()?;
        let clean = read(&mut stderr, &mut Vec::new(), 0)?;
        let done = read(
            &mut stdout,
            &mut output,
            if query.is_some() { 8192 } else { 1 << 20 },
        )?;
        if let Some(path) = query {
            if exited {
                return Err(Error::Tool);
            }
            if peer.is_none() {
                peer = connect(path, group.0.id())?;
            }
            if let Some(stream) = &mut peer {
                if read(stream, &mut reply, 512)? {
                    read(&mut stderr, &mut Vec::new(), 0)?;
                    read(&mut stdout, &mut output, 8192)?;
                    if group.exited()? {
                        return Err(Error::Tool);
                    }
                    return Ok(reply);
                }
            }
        } else if exited && clean && done {
            return Ok(output);
        }
        std::thread::sleep(remaining(end)?.min(Duration::from_millis(3)));
    }
}
