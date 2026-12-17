//! OpenWrt process boundaries. No command line or environment overrides.
#![cfg(target_os = "linux")]
mod rpc;
use minos_core::{
    service::{Error, Runtime, Server},
    store::Store,
};
pub use rpc::rpcd;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};

const RUNTIME: &str = "/tmp/minos-control";
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release)
}

fn supervise(open: impl FnOnce() -> Result<Server, Error>) -> Result<(), Error> {
    // SAFETY: stop only stores a lock-free atomic flag. No handler touches
    // the Store, launches further work or attempts a runtime transition.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop as *const () as libc::sighandler_t;
        if libc::sigemptyset(&mut action.sa_mask) != 0
            || [libc::SIGTERM, libc::SIGINT]
                .iter()
                .any(|sig| libc::sigaction(*sig, &action, std::ptr::null_mut()) != 0)
        {
            return Err(Error::Unavailable);
        }
    }
    open()?.run(&STOP)
}

fn ensure_dir(dir: &Path) -> Result<(), Error> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error::Unavailable),
    }
    Ok(())
}
fn bind(dir: &Path, store: Store, runtime: impl Runtime) -> Result<Server, Error> {
    ensure_dir(dir)?;
    Server::bind(dir, store, runtime)
}

/// Ordinary service and a distinct installation-only invocation. Neither
/// accepts paths, policy or runtime selection via command line.
pub fn operational_daemon() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("minos: controller halted")));
    let mut args = std::env::args_os().skip(1);
    let ok = match args.next() {
        None => supervise(|| {
            ensure_dir(Path::new(RUNTIME))?;
            Server::operational(&STOP)
        })
        .is_ok(),
        Some(arg) if arg == "--initialize" && args.next().is_none() => {
            minos_core::initialize_runtime().is_ok()
        }
        _ => false,
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The adapter is fixed by the binary at build time. SIGTERM drains the
/// current transaction. Stopping this process never changes routing policy.
pub fn daemon(runtime: impl Runtime) -> ExitCode {
    if std::env::args_os().nth(1).is_none()
        && supervise(|| {
            let store = Store::open(Path::new("/etc/minos")).map_err(|_| Error::Unavailable)?;
            bind(Path::new(RUNTIME), store, runtime)
        })
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(feature = "isolated-rescue")]
pub fn guest_daemon() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("minos: isolated controller halted")));
    if std::env::args_os().nth(1).is_none()
        && supervise(|| {
            ensure_dir(Path::new(RUNTIME))?;
            minos_core::service::isolated_guest()
        })
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        eprintln!("minos: isolated controller unavailable");
        ExitCode::FAILURE
    }
}
