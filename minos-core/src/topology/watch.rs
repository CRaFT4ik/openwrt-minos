//! Single-use subscription. A controller needs independent ownership and
//! hotplug fences even with this watch. Userspace cannot synchronously stop
//! packets during immediate index reuse, downtime, or after the final check.
//! Never transfer approvals to a new subscription.
use super::{observe, Error, Inventory, Link, Result};
use std::{
    collections::BTreeSet,
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    time::Duration,
};
use Error::{Changed, Io, Limit};

const VALIDITY: Duration = Duration::from_secs(10);
const NETNS: &str = "/proc/thread-self/ns/net";

// Suspend counts toward the controller's renewal deadline.
fn boottime() -> Result<Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is a writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0 {
        return Err(Io);
    }
    Ok(Duration::new(
        t.tv_sec.try_into().map_err(|_| Io)?,
        t.tv_nsec as u32,
    ))
}

struct Scope {
    pid: libc::pid_t,
    // Pin the original namespace so its inode cannot be recycled.
    namespace: File,
}
impl Scope {
    fn current() -> Result<Self> {
        Ok(Self {
            // SAFETY: getpid has no preconditions.
            pid: unsafe { libc::getpid() },
            namespace: File::open(NETNS).map_err(|_| Io)?,
        })
    }

    fn check(&self) -> Result<()> {
        // SAFETY: getpid has no preconditions, also safe in a fork child.
        if self.pid != unsafe { libc::getpid() } {
            return Err(Changed);
        }
        let original = self.namespace.metadata().map_err(|_| Io)?;
        let current = std::fs::metadata(NETNS).map_err(|_| Io)?;
        if original.dev() != current.dev() || original.ino() != current.ino() {
            return Err(Changed);
        }
        Ok(())
    }
}

/// Subscribe before starting any baseline observation.
pub struct Watch {
    socket: OwnedFd,
    scope: Scope,
    #[cfg(test)]
    forwarding: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Watch {
    pub fn subscribe() -> Result<Self> {
        let scope = Scope::current()?;
        // SAFETY: successful socket is uniquely owned. Zero initializes padding
        // and requests a kernel-assigned port. bind borrows the exact struct.
        let socket = unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            );
            if fd < 0 {
                return Err(Io);
            }
            let socket = OwnedFd::from_raw_fd(fd);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = (libc::RTMGRP_LINK
                | libc::RTMGRP_TC
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR) as _;
            if libc::bind(
                fd,
                (&raw const addr).cast(),
                std::mem::size_of_val(&addr) as _,
            ) != 0
            {
                return Err(Io);
            }
            socket
        };
        Ok(Self {
            socket,
            scope,
            #[cfg(test)]
            forwarding: None,
        })
    }
    /// Reject even startup events. Dropping the whole queue on failure avoids
    /// any unbounded drain. Retry only with fresh independent attestation.
    pub fn acquire(self) -> Result<Evidence> {
        #[cfg(test)]
        if let Some(flag) = self.forwarding.clone() {
            return self.sample(|| {
                Ok(Inventory {
                    ip_forward: flag.load(std::sync::atomic::Ordering::SeqCst),
                    ..Inventory::default()
                })
            });
        }
        self.sample(observe)
    }
    fn sample(self, read: impl FnOnce() -> Result<Inventory>) -> Result<Evidence> {
        self.wait(Duration::ZERO)?;
        let expires = boottime()? + VALIDITY;
        let inventory = read()?;
        self.wait(Duration::ZERO)?;
        if boottime()? >= expires {
            return Err(Limit);
        }
        Ok(Evidence {
            epoch: Default::default(),
            inventory,
            expires,
            watch: Some(self),
            openwrt: None,
            docker: None,
        })
    }
    fn wait(&self, timeout: Duration) -> Result<()> {
        self.scope.check()?;
        if timeout > Duration::from_secs(1) {
            return Err(Limit);
        }
        let mut p = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one writable pollfd with a live descriptor.
        let n = unsafe { libc::poll(&mut p, 1, timeout.as_millis() as _) };
        quiet(n, p.revents)
    }
}

// During ordinary monitoring nothing is ignorable. Never consume a datagram
// (even from another sender), clear ENOBUFS or enable NETLINK_NO_ENOBUFS.
// poll reports pending errors even without any readable packets.
fn quiet(n: i32, events: i16) -> Result<()> {
    match (n, events) {
        (0, 0) => Ok(()),
        (1, libc::POLLIN) => Err(Changed),
        _ => Err(Io),
    }
}

/// Live baseline. Every error permanently invalidates it.
pub struct Evidence {
    pub(super) epoch: std::sync::Arc<()>,
    inventory: Inventory,
    expires: Duration,
    watch: Option<Watch>,
    pub(super) openwrt: Option<super::site::Binding>,
    pub(super) docker: Option<std::sync::Arc<super::docker::Snapshot>>,
}
impl Evidence {
    pub(super) fn invalidate(&mut self) {
        self.watch = None;
    }
    // The new watch already covers the postflight. Validate the original
    // queue before transferring authority, even under writer exclusion.
    pub(super) fn finish_change(
        mut self,
        current: &Inventory,
        changes: impl Iterator<Item = (u32, u32)>,
    ) -> Result<()> {
        let watch = self.watch.take().ok_or(Changed)?;
        watch.scope.check()?;
        let mut pending = BTreeSet::new();
        for (index, group) in changes {
            pending.insert(index);
            self.inventory.links.get_mut(&index).ok_or(Changed)?.group = group;
        }
        watch.validate_changes(&mut pending, current)?;
        if self.inventory != *current || boottime()? >= self.expires {
            return Err(Changed);
        }
        Ok(())
    }

    /// Historical data only. Call reobserve immediately before authorization.
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }
    /// Nonblocking continuity check only. Does not detect silent sysctl edits.
    pub fn check(&mut self) -> Result<()> {
        self.poll(Duration::ZERO)
    }
    /// Wait for invalidation for at most one second (millisecond precision).
    /// A timeout while still valid succeeds. Polling does not renew evidence.
    pub fn poll(&mut self, timeout: Duration) -> Result<()> {
        let watch = self.watch.take().ok_or(Changed)?;
        if boottime()? >= self.expires {
            return Err(Limit);
        }
        watch.wait(timeout)?;
        if boottime()? >= self.expires {
            return Err(Limit);
        }
        self.watch = Some(watch);
        Ok(())
    }
    /// Require uninterrupted monitoring and matching full snapshots including
    /// controls, before the ten-second deadline. Success renews the deadline
    /// from the start of sampling. Repeat external checks under the same lock.
    pub fn reobserve(&mut self) -> Result<()> {
        self.check()?;
        let watch = self.watch.take().ok_or(Changed)?;
        let mut next = watch.acquire()?;
        if self.inventory != next.inventory {
            return Err(Changed);
        }
        if boottime()? >= self.expires {
            return Err(Limit);
        }
        if let Some(binding) = self.openwrt.take() {
            binding.recheck()?;
            next.check()?;
            if boottime()? >= self.expires {
                return Err(Limit);
            }
            next.openwrt = Some(binding);
        }
        if let Some(snapshot) = self.docker.take() {
            snapshot.recheck(&next.inventory)?;
            next.check()?;
            if boottime()? >= self.expires {
                return Err(Limit);
            }
            next.docker = Some(snapshot);
        }
        next.epoch = self.epoch.clone();
        *self = next;
        Ok(())
    }
}

impl Watch {
    // One datagram per change at most. A down link may produce none.
    // Reject extra messages, non-kernel traffic, truncation and queue loss.
    fn validate_changes(&self, pending: &mut BTreeSet<u32>, current: &Inventory) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            let size = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let mut length = size;
            // SAFETY: zero initializes sockaddr_nl including padding. Both
            // buffers are writable for the supplied lengths. MSG_TRUNC's
            // full datagram length is checked before slicing.
            let (n, from) = unsafe {
                let mut from: libc::sockaddr_nl = std::mem::zeroed();
                let n = libc::recvfrom(
                    self.socket.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    (&raw mut from).cast(),
                    &mut length,
                );
                (n, from)
            };
            if n < 0 {
                return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                    self.wait(Duration::ZERO)
                } else {
                    Err(Io)
                };
            }
            if length != size
                || from.nl_family != libc::AF_NETLINK as libc::sa_family_t
                || from.nl_pid != 0
                || from.nl_groups != libc::RTMGRP_LINK as u32
            {
                return Err(Changed);
            }
            let packet = buf.get(..n as usize).ok_or(Limit)?;
            if packet.len() < 32
                || packet[..4] != (n as u32).to_ne_bytes()
                || packet[4..6] != libc::RTM_NEWLINK.to_ne_bytes()
                || packet[6..16] != [0; 10]
                || packet[28..32] != [0; 4]
            {
                return Err(Changed);
            }
            let (index, link) = super::linux::link(&packet[16..])?;
            if !pending.remove(&index) || current.links.get(&index) != Some(&link) {
                return Err(Changed);
            }
        }
    }
}

impl Link {
    /// Compare with independent management evidence. Neither absence nor a
    /// matching address proves link lifetime.
    pub fn matches_hardware_address(&self, expected: &[u8]) -> bool {
        !expected.is_empty() && self.hardware_address == expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    impl Evidence {
        pub(crate) fn controlled_watch(
            forwarding: std::sync::Arc<std::sync::atomic::AtomicBool>,
        ) -> (Self, UnixDatagram, std::sync::Arc<()>) {
            let (mut watch, events) = fixture();
            watch.forwarding = Some(forwarding);
            let live = watch.acquire().unwrap();
            let epoch = live.epoch.clone();
            (live, events, epoch)
        }
        pub(in crate::topology) fn isolated_watch() -> (Self, UnixDatagram) {
            Self::sampled_watch(Inventory::default())
        }
        pub(in crate::topology) fn sampled_watch(inventory: Inventory) -> (Self, UnixDatagram) {
            let (watch, events) = fixture();
            (watch.sample(|| Ok(inventory)).unwrap(), events)
        }
    }

    fn fixture() -> (Watch, UnixDatagram) {
        let (a, b) = UnixDatagram::pair().unwrap();
        (
            Watch {
                socket: a.into(),
                forwarding: None,
                scope: Scope::current().unwrap(),
            },
            b,
        )
    }

    #[test]
    fn any_input_during_sampling_aborts() {
        // No parsing or sender exceptions: even a zero-length datagram,
        // a short header, NLMSG_OVERRUN or a large foreign datagram must stop reuse.
        let mut overrun = [0u8; 16];
        overrun[..4].copy_from_slice(&16u32.to_ne_bytes());
        overrun[4..6].copy_from_slice(&4u16.to_ne_bytes());
        for bytes in [&[][..], &[1, 2], &overrun, &vec![0; 65537]] {
            let (w, s) = fixture();
            assert!(matches!(
                w.sample(|| {
                    s.send(bytes).unwrap();
                    Ok(Inventory::default())
                }),
                Err(Error::Changed)
            ));
        }
    }

    #[test]
    fn bundled_read_must_check_each_epoch_and_reject_midflight_invalidations() {
        let (mut live, _s) = Evidence::isolated_watch();
        let other = std::sync::Arc::new(());
        assert!(live
            .inspect::<()>(&other, |_| panic!("incorrect epoch reached read"))
            .is_err());
        assert!(live.check().is_err());
        let (mut live, _s) = Evidence::isolated_watch();
        let epoch = live.epoch.clone();
        assert!(live
            .inspect::<()>(&epoch, |_| Err(std::io::ErrorKind::InvalidData.into()))
            .is_err());
        assert!(live.check().is_err());
        let (mut live, _s) = Evidence::isolated_watch();
        let epoch = live.epoch.clone();
        assert!(live
            .inspect(&epoch, |r| {
                assert!(r.check(&other).is_err());
                assert!(r.check(&epoch).is_err());
                Ok(99)
            })
            .is_err());
        let (mut live, s) = Evidence::isolated_watch();
        let epoch = live.epoch.clone();
        let result = live.inspect(&epoch, |r| {
            assert!(r.check(&epoch).is_ok());
            s.send(&[1, 2, 3]).unwrap();
            assert!(r.check(&epoch).is_err());
            Ok(99)
        });
        assert!(result.is_err());
        assert!(live.check().is_err());
        let (mut live, s) = Evidence::isolated_watch();
        let epoch = live.epoch.clone();
        let result = live.inspect(&epoch, |r| {
            r.check(&epoch)?;
            s.send(&[1]).unwrap();
            Ok(12)
        });
        assert!(result.is_err());
        assert!(live.check().is_err());
    }
    #[test]
    fn stalled_or_failed_readers_are_terminal() {
        let (w, _s) = fixture();
        let mut e = w.sample(|| Ok(Inventory::default())).unwrap();
        e.expires = boottime().unwrap();
        assert_eq!(e.reobserve(), Err(Error::Limit));
        assert!(e.check().is_err());
        let (w, _s) = fixture();
        let mut e = w.sample(|| Ok(Inventory::default())).unwrap();
        assert_eq!(e.poll(Duration::MAX), Err(Error::Limit));
        assert!(e.check().is_err());
    }

    #[test]
    fn socket_error_without_data_fails_closed() {
        assert!(quiet(1, libc::POLLERR).is_err());
        assert!(quiet(-1, 0).is_err());
    }
}
