use std::{
    fs, io,
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) enum Job {
    Qualify(fs::File, std::path::PathBuf),
    #[cfg(test)]
    Unsafe(fs::File, std::path::PathBuf),
    #[cfg(test)]
    Loss(fs::File),
    #[cfg(test)]
    Setup,
    #[cfg(test)]
    Fail,
    #[cfg(test)]
    Stall,
}

// The calling thread must keep its namespace, including when setup fails.
// Only a typed operation may follow setup inside this disposable thread.
pub(super) fn run(job: Job, deadline: Instant) -> io::Result<()> {
    let caller = namespace()?;
    thread::Builder::new()
        .spawn(move || {
            if namespace()? != caller {
                return Err(io::Error::other("unexpected initial namespace"));
            }
            // SAFETY: unshare takes only a flag and affects this thread alone.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if namespace()? == caller {
                return Err(io::Error::other("network namespace unchanged"));
            }
            let interfaces = fs::read_to_string("/proc/thread-self/net/dev")?;
            let mut names = interfaces
                .lines()
                .skip(2)
                .map(|line| line.split(':').next().unwrap_or("").trim());
            if names.next() != Some("lo") || names.next().is_some() {
                return Err(io::Error::other("expected only loopback"));
            }
            for tool in [
                Tool::Loopback,
                Tool::First,
                Tool::Second,
                Tool::Check,
                Tool::Install,
            ] {
                tool.execute(deadline)?;
            }
            match job {
                Job::Qualify(binary, assets) => {
                    let cmd = super::runtime::engine_command(&binary, &assets, false)?;
                    qualify(cmd, deadline)
                }
                #[cfg(test)]
                Job::Unsafe(binary, assets) => {
                    let mut cmd = super::runtime::engine_command(&binary, &assets, false)?;
                    cmd.env("XRAY_CONE_DISABLED", "false");
                    qualify(cmd, deadline)
                }
                #[cfg(test)]
                Job::Loss(binary) => {
                    Tool::DropSecond.execute(deadline)?;
                    let cmd = super::runtime::engine_command(
                        &binary,
                        std::path::Path::new("/tmp"),
                        false,
                    )?;
                    qualify(cmd, deadline)
                }
                #[cfg(test)]
                Job::Setup => Ok(()),
                #[cfg(test)]
                Job::Fail => Tool::First.execute(deadline), // duplicate address
                #[cfg(test)]
                Job::Stall => Tool::Sleep.execute(deadline),
            }
        })?
        .join()
        .map_err(|_| io::Error::other("sandbox worker failed"))?
}

fn namespace() -> io::Result<std::path::PathBuf> {
    fs::read_link("/proc/thread-self/ns/net")
}

// The IPv4 targets are already local via 127/8. No policy routes are needed.
const RULES: &str = r#"table inet minos_probe {
 chain pre {
  type filter hook prerouting priority -150; policy accept;
  iifname "lo" meta mark 0 udp dport {18210,18211} tproxy to :17991 accept
 }
}"#;

enum Tool {
    Loopback,
    First,
    Second,
    Check,
    Install,
    #[cfg(test)]
    Sleep,
    #[cfg(test)]
    DropSecond,
}

impl Tool {
    fn execute(self, deadline: Instant) -> io::Result<()> {
        remaining(deadline)?;
        let ip = "/sbin/ip";
        let nft = "/usr/sbin/nft";
        let (program, args): (&str, &[&str]) = match self {
            Self::Loopback => (ip, &["link", "set", "lo", "up"]),
            Self::First => (
                ip,
                &[
                    "-6",
                    "addr",
                    "add",
                    "2001:db8:42::1/128",
                    "dev",
                    "lo",
                    "nodad",
                ],
            ),
            Self::Second => (
                ip,
                &[
                    "-6",
                    "addr",
                    "add",
                    "2001:db8:42::2/128",
                    "dev",
                    "lo",
                    "nodad",
                ],
            ),
            Self::Check => (nft, &["-c", RULES]),
            Self::Install => (nft, &[RULES]),
            #[cfg(test)]
            Self::DropSecond => (nft, &["add rule inet minos_probe pre udp dport 18009 drop"]),
            #[cfg(test)]
            Self::Sleep => ("/bin/sleep", &["30"]),
        };
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut process = spawn(command)?;
        #[cfg(test)]
        if matches!(self, Self::Sleep) {
            let path = format!("/proc/{}", process.0.id());
            assert!(fs::read(format!("{path}/environ"))?.is_empty());
            // Allow transient descriptors during dynamic loading.
            let mut settled = false;
            for _ in 0..50 {
                if fs::read_dir(format!("{path}/fd"))?.count() == 3 {
                    settled = true;
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            assert!(settled);
            for fd in 0..3 {
                assert_eq!(
                    fs::read_link(format!("{path}/fd/{fd}"))?,
                    std::path::Path::new("/dev/null")
                );
            }
            assert_eq!(fs::read_link(format!("{path}/ns/net"))?, namespace()?);
            tests::STARTED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        loop {
            let left = remaining(deadline)?;
            if let Some(status) = process.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("sandbox tool failed"))
                };
            }
            thread::sleep(left.min(Duration::from_millis(5)));
        }
    }
}

fn qualify(mut cmd: Command, deadline: Instant) -> io::Result<()> {
    use std::{
        io::Write,
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    let (mut writer, reader) = UnixStream::pair()?;
    writer.set_nonblocking(true)?;
    writer.write_all(&super::capability::config())?;
    drop(writer);
    cmd.current_dir("/")
        .stdin(OwnedFd::from(reader))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    remaining(deadline)?;
    let mut process = spawn(cmd)?;
    super::capability::prove(|| {
        let left = remaining(deadline)?;
        if process.0.try_wait()?.is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(left)
    })
}

fn spawn(mut command: Command) -> io::Result<Reap> {
    let parent = std::process::id();
    // SAFETY: only async-signal-safe Linux syscalls between fork and exec.
    // CLOEXEC leaves Rust's exec-error pipe usable until exec succeeds.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    Ok(Reap(command.spawn()?))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or(io::ErrorKind::TimedOut.into())
}

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, net::UdpSocket};

    fn exercise(job: Job, budget: Duration) -> io::Result<()> {
        let ns = || fs::read_link("/proc/thread-self/ns/net").unwrap();
        let outer = ns();
        let socket = UdpSocket::bind("127.0.0.1:18210").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let deadline = Instant::now() + budget;
        let worker = thread::spawn(move || run(job, deadline));
        let mut count = 0;
        loop {
            assert_eq!(outer, ns());
            let bytes = u32::to_be_bytes(count);
            socket
                .send_to(&bytes, socket.local_addr().unwrap())
                .unwrap();
            let mut buf = [0; 4];
            assert_eq!(socket.recv(&mut buf).unwrap(), 4);
            assert_eq!(bytes, buf);
            count += 1;
            if worker.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        let result = worker.join().unwrap();
        if result.is_ok() {
            assert!(count > 1);
        }
        result
    }

    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn success() {
        exercise(Job::Setup, Duration::from_secs(3)).unwrap();
    }
    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn denied() {
        use super::super::runtime::{Fault, Supervisor};
        let candidate = Supervisor::new("/bin/true".into(), "/tmp".into(), None).unwrap();
        assert!(matches!(
            candidate.qualify_transparent_udp(),
            Err(Fault::Uncertified)
        ));
        assert_eq!(
            exercise(Job::Setup, Duration::from_secs(3))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn failure() {
        assert_eq!(
            exercise(Job::Fail, Duration::from_secs(3))
                .unwrap_err()
                .to_string(),
            "sandbox tool failed"
        );
    }
    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn timeout() {
        let start = Instant::now();
        assert_eq!(
            exercise(Job::Stall, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(STARTED.load(std::sync::atomic::Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(2));
        reaped();
    }

    pub(super) static STARTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    fn engine() -> std::path::PathBuf {
        std::path::PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist/xray")
    }

    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn qualifies() {
        super::super::runtime::Supervisor::new(engine(), "/tmp".into(), None)
            .unwrap()
            .qualify_transparent_udp()
            .unwrap();
        reaped();
        exercise(
            Job::Qualify(fs::File::open(engine()).unwrap(), "/tmp".into()),
            Duration::from_secs(10),
        )
        .unwrap();
        reaped();
    }

    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn rejects_cone() {
        let err = exercise(
            Job::Unsafe(fs::File::open(engine()).unwrap(), "/tmp".into()),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        reaped();
    }

    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn lost_receipt() {
        let start = Instant::now();
        let err = exercise(
            Job::Loss(fs::File::open(engine()).unwrap()),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(3));
        reaped();
    }

    #[test]
    #[ignore = "lab/test_engine_sandbox.py"]
    fn early_exit() {
        let err = exercise(
            Job::Qualify(fs::File::open("/bin/true").unwrap(), "/tmp".into()),
            Duration::from_secs(3),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        reaped();
    }

    fn reaped() {
        // A timed-out process must be reaped, even if its spawning thread exited.
        assert_eq!(
            unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}
