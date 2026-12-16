use super::{foreign::assess_mask, Active, Error, Result};
use crate::transit::{Nft, Policy};
use std::{
    io::{ErrorKind, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

/// Read-only. See [super::assess] for required locks, trust boundary and separate checks.
pub fn observe(policy: &Policy, active: Active<'_>) -> Result<Nft> {
    policy.validate_policy().map_err(|_| Error::Invalid)?;
    observe_mask(policy.mask(), active)
}

pub(crate) fn observe_mask(mask: u32, active: Active<'_>) -> Result<Nft> {
    assess_mask(mask, active, &list()?, &list()?)
}
pub(super) fn list() -> Result<Vec<u8>> {
    let mut nft = Command::new("/usr/sbin/nft");
    nft.args(["-nj", "list", "ruleset"])
        .env_clear()
        .current_dir("/");
    read(nft, Duration::from_secs(3))
}

/// Check foreign consumers only. The caller must independently verify
/// the exact wire proof under rescue immediately before retirement.
pub(crate) fn retirement_consumers(mask: u32) -> Result<()> {
    let foreign = || {
        let mut objects = super::decode(&list()?)?;
        objects.retain(|entry| {
            let Ok((kind, v)) = super::receipt::single(entry) else {
                return true;
            };
            v["family"] != "inet" || v[if kind == "table" { "name" } else { "table" }] != "minos"
        });
        serde_json::to_vec(&serde_json::json!({"nftables":objects})).map_err(|_| Error::Invalid)
    };
    assess_mask(mask, None, &foreign()?, &foreign()?).map(|_| ())
}

fn read(mut command: Command, budget: Duration) -> Result<Vec<u8>> {
    let end = Instant::now() + budget;
    let stream = || {
        let (reader, peer) = UnixStream::pair().map_err(|_| Error::Io)?;
        reader.set_nonblocking(true).map_err(|_| Error::Io)?;
        Ok((reader, Stdio::from(OwnedFd::from(peer))))
    };
    let (mut output, stdout) = stream()?;
    let (mut errors, stderr) = stream()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|_| Error::Io)?;
    drop(command);
    let result = (|| {
        let mut bytes = Vec::new();
        let mut chunk = [0; 16384];
        loop {
            if Instant::now() >= end {
                return Err(Error::Limit);
            }
            match errors.read(&mut [0]) {
                Ok(0) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                _ => return Err(Error::Io),
            }
            match output.read(&mut chunk) {
                Ok(0) => {
                    if let Some(status) = child.try_wait().map_err(|_| Error::Io)? {
                        if status.success() && matches!(errors.read(&mut [0]), Ok(0)) {
                            return Ok(bytes);
                        }
                        return Err(Error::Io);
                    }
                }
                Ok(n) => {
                    if bytes.len() + n > super::MAX_BYTES {
                        return Err(Error::Limit);
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                _ => return Err(Error::Io),
            }
            sleep(Duration::from_millis(1));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
#[test]
fn process_bounds() {
    let mut slow = Command::new("/bin/sleep");
    slow.arg("10");
    assert_eq!(read(slow, Duration::from_millis(50)), Err(Error::Limit));
    assert_eq!(
        read(Command::new("/usr/bin/yes"), Duration::from_secs(2)),
        Err(Error::Limit)
    );
    assert_eq!(
        read(Command::new("/bin/false"), Duration::from_secs(2)),
        Err(Error::Io)
    );
}

#[test]
fn rejects_stderr_and_enforces_deadline_after_stdout_eof() {
    let mut noisy = Command::new("/usr/bin/python3");
    noisy.args(["-I", "-c", "import os; os.write(2,b'warning')"]);
    assert_eq!(read(noisy, Duration::from_secs(2)), Err(Error::Io));
    let mut stalled = Command::new("/usr/bin/python3");
    stalled.args(["-I", "-c", "import os,time; os.close(1); time.sleep(10)"]);
    assert_eq!(read(stalled, Duration::from_millis(200)), Err(Error::Limit));
}
