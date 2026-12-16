use super::*;
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::fd::FromRawFd,
    path::Path,
    time::{Duration, Instant},
};
use Error::{Invalid, Io, Limit};

// Linux openat2 rejects symlinks in every path component, including proc
// magic links. Do not fall back to following links on unsupported kernels.
pub(super) fn open_plain(path: &Path) -> Result<Option<File>> {
    let path = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| Invalid)?;
    let how = [
        (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64,
        0,
        4, // RESOLVE_NO_SYMLINKS
    ];
    // SAFETY: NUL terminated path and three consecutive u64 open_how fields
    // remain live. A successful descriptor is transferred exactly once.
    let file = unsafe {
        let raw = libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            how.as_ptr(),
            std::mem::size_of_val(&how),
        );
        if raw < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(Io);
        }
        File::from_raw_fd(raw as _)
    };
    if !file.metadata().map_err(|_| Io)?.is_file() {
        return Err(Invalid);
    }
    Ok(Some(file))
}

fn scalar(path: &Path) -> Result<u8> {
    let file = open_plain(path)?.ok_or(Io)?;
    let mut buf = Vec::new();
    file.take(3).read_to_end(&mut buf).map_err(|_| Io)?;
    match buf.as_slice() {
        [v @ b'0'..=b'2', b'\n'] => Ok(v - b'0'),
        _ => Err(Invalid),
    }
}

fn switch(path: &Path) -> Result<bool> {
    match scalar(path)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Invalid),
    }
}

fn snapshot(deadline: Instant) -> Result<Inventory> {
    let mut out = linux::snapshot(deadline)?;
    let net = Path::new("/proc/sys/net");
    out.ip_forward = switch(&net.join("ipv4/ip_forward"))?;
    out.fwmark_reflect4 = switch(&net.join("ipv4/fwmark_reflect"))?;
    out.fwmark_reflect6 = switch(&net.join("ipv6/fwmark_reflect"))?;
    for name in ["all", "default"]
        .into_iter()
        .chain(out.links.values().map(|l| l.name.as_str()))
    {
        if Instant::now() >= deadline {
            return Err(Limit);
        }
        let v4 = net.join("ipv4/conf").join(name);
        let v6 = net.join("ipv6/conf").join(name);
        let controls = Controls {
            forwarding4: switch(&v4.join("forwarding"))?,
            forwarding6: switch(&v6.join("forwarding"))?,
            disable_ipv6: switch(&v6.join("disable_ipv6"))?,
            route_localnet: switch(&v4.join("route_localnet"))?,
            accept_local: switch(&v4.join("accept_local"))?,
            src_valid_mark: switch(&v4.join("src_valid_mark"))?,
            rp_filter: scalar(&v4.join("rp_filter"))?,
        };
        if out.controls.insert(name.to_owned(), controls).is_some() {
            return Err(Invalid);
        }
    }
    Ok(out)
}

/// Read twice under a shared deadline. No result authorizes a link on its own.
pub fn observe() -> Result<Inventory> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let first = snapshot(deadline)?;
    if first != snapshot(deadline)? {
        return Err(Error::Changed);
    }
    if Instant::now() >= deadline {
        return Err(Limit);
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_missing_symlink_or_overlong_controls() {
        let base = std::env::temp_dir().join(format!("minos-test-{}", std::process::id()));
        std::fs::create_dir(&base).unwrap();
        let real = base.join("control");
        std::fs::write(&real, "1\n").unwrap();
        std::os::unix::fs::symlink(&base, base.join("alias")).unwrap();
        std::os::unix::fs::symlink(&real, base.join("file")).unwrap();
        let results =
            ["control", "missing", "alias/control", "file"].map(|p| scalar(&base.join(p)));
        std::fs::write(&real, "1\n            ").unwrap();
        let long = scalar(&real);
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(results[0], Ok(1));
        assert!(results[1..].iter().all(Result::is_err));
        assert!(long.is_err())
    }
}
