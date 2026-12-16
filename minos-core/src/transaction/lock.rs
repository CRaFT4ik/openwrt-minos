use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
};

pub(super) const RUNTIME: &str = "/tmp/run/minos";
const NET: &str = "/proc/thread-self/ns/net";

pub(crate) struct Writer {
    pub(super) shield: Option<Box<crate::rescue::Held>>,
    file: File,
    path: PathBuf,
    net: File,
    pid: u32,
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
fn same(file: &File, path: &Path) -> io::Result<()> {
    let a = file.metadata()?;
    let b = fs::metadata(path)?;
    require(a.dev() == b.dev() && a.ino() == b.ino())
}

impl Writer {
    pub(crate) fn acquire() -> io::Result<Self> {
        for path in ["/tmp", "/tmp/run", RUNTIME] {
            if path == RUNTIME {
                if let Err(e) = DirBuilder::new().mode(0o700).create(path) {
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
            }
            let m = fs::symlink_metadata(path)?;
            require(
                m.is_dir()
                    && m.uid() == 0
                    && match path {
                        "/tmp" => m.mode() & 0o1000 != 0,
                        RUNTIME => m.mode() & 0o7777 == 0o700,
                        _ => m.mode() & 0o022 == 0,
                    },
            )?;
        }
        Self::open(Path::new(RUNTIME), Path::new("/proc/1/ns/net"))
    }

    pub(crate) fn rescue() -> io::Result<Self> {
        let tmp = fs::symlink_metadata("/tmp")?;
        require(tmp.is_dir() && tmp.uid() == 0 && tmp.mode() & 0o1000 != 0)?;
        let dir = Path::new("/tmp/minos-rescue");
        if let Err(e) = DirBuilder::new().mode(0o700).create(dir) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let m = fs::symlink_metadata(dir)?;
        require(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700)?;
        Self::open(dir, Path::new("/proc/1/ns/net"))
    }

    fn open(dir: &Path, namespace: &Path) -> io::Result<Self> {
        let net = File::open(namespace)?;
        same(&net, Path::new(NET))?;
        let path = dir.join("writer");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o7777 == 0o600
                && m.uid() == fs::metadata(dir)?.uid()
                && file.as_raw_fd() > 2,
        )?;
        // SAFETY: lifetime is the open file description, including the nft copy.
        // Never LOCK_UN, even on failure or during unwinding.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let writer = Self {
            shield: None,
            file,
            path,
            net,
            pid: std::process::id(),
        };
        writer.check()?;
        Ok(writer)
    }

    pub(crate) fn directory(&self) -> &Path {
        self.path.parent().unwrap()
    }
    pub(crate) fn check(&self) -> io::Result<()> {
        require(self.pid == std::process::id())?;
        same(&self.net, Path::new(NET))?;
        same(&self.file, &self.path)
    }

    // Only for fixed trusted commit and init commands. Hold a private clone in
    // the closure until spawn completes, even if the caller drops Writer.
    pub(crate) fn inherit(&self, cmd: &mut Command) -> io::Result<()> {
        let fd = self.file.try_clone()?;
        require(fd.as_raw_fd() > 2)?;
        // SAFETY: after fork only async-signal-safe operations. The lock
        // survives parent death even before this hook, including across exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn try_lab(dir: &Path) -> io::Result<Self> {
        Self::open(dir, Path::new(NET))
    }

    #[cfg(test)]
    pub(crate) fn lab(dir: &Path) -> Self {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match Self::try_lab(dir) {
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                result => return result.unwrap(),
            }
        }
    }
}
#[test]
fn exclusion_and_namespace() {
    let path = std::env::temp_dir().join(format!("minos-writer-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let ns = Path::new("/proc/thread-self/ns/net");
    assert!(Writer::open(&path, Path::new("/proc/thread-self/ns/mnt")).is_err());
    let lock = Writer::open(&path, ns).unwrap();
    assert!(Writer::open(&path, ns).is_err());
    // An unrelated exec must not inherit the lock.
    let mut other = Command::new("/bin/sleep").arg("3").spawn().unwrap();
    drop(lock);
    // Parallel tests may have forked while the lock was live. CLOEXEC
    // releases those copies on exec, well before our long sleeper exits.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match Writer::open(&path, ns) {
            Ok(_) => break,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(e) => panic!("lock still held: {e}"),
        }
    }
    assert!(other.try_wait().unwrap().is_none());
    other.kill().unwrap();
    other.wait().unwrap();
    let file = path.join("writer");
    let backup = path.join("old");
    std::fs::rename(&file, &backup).unwrap();
    std::os::unix::fs::symlink(&backup, &file).unwrap();
    assert!(Writer::open(&path, ns).is_err());
    std::fs::remove_file(&file).unwrap();
    std::fs::hard_link(backup, file).unwrap();
    assert!(Writer::open(&path, ns).is_err());
    std::fs::remove_dir_all(path).unwrap();
}
