//! Authorize one journalled transition under uninterrupted external writer
//! exclusion. No link mutation is performed by this module.
use super::{observe::open_plain, Error, Evidence, Result, Watch};
use crate::{firewall, rpdb, transit::Policy};
use std::{collections::BTreeSet, io::Read, path::Path, sync::Arc};
use Error::{Conflict, Invalid, Limit};

fn standard_names(text: &str) -> bool {
    text.lines().all(|line| {
        line.is_empty()
            || matches!(line, "0 default" | "0\tdefault")
            || (line.starts_with('#')
                && line.len() < 80
                && line.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
    })
}

/// Check immediately before invoking nft even with numeric flags. The
/// controller must also verify the tool builds and any other lookup paths.
pub fn check_names() -> Result<()> {
    for path in [
        "/etc/iproute2/group",
        "/usr/share/iproute2/group",
        "/usr/lib/iproute2/group",
    ] {
        if let Some(file) = open_plain(Path::new(path))? {
            let mut text = String::new();
            file.take(4097)
                .read_to_string(&mut text)
                .map_err(|_| Error::Io)?;
            if text.len() > 4096 || !standard_names(&text) {
                return Err(Conflict);
            }
        }
    }
    Ok(())
}

/// Independent facts from the trusted controller for this exact transition.
/// Never deserialize from configuration.
pub struct Checks<'a> {
    pub policy: &'a Policy,
    pub active: firewall::Active<'a>,
    /// Lock, identity and packet barriers cover observation, assignments
    /// and admission, including netifd, hotplug and namespace moves. Abort
    /// on any unexpected event or gap, even if snapshots agree.
    pub exclusive: bool,
    /// Independently exclude legacy xt_devgroup, multicast rules, BPF,
    /// offload, unmodeled users and alternate group name databases.
    pub opaque_users_excluded: bool,
    /// Entire allocation range durably burned before use across boots,
    /// retries and rollback. Disjoint from every prior or pending generation.
    pub durable_range: bool,
}
impl Checks<'_> {
    fn verify(&self) -> Result<()> {
        if !self.exclusive || !self.durable_range || !self.opaque_users_excluded {
            return Err(Error::Guard);
        }
        self.policy.validate_policy().map_err(|_| Conflict)?;
        consumers(self.policy.mask(), self.active)
    }
}

pub(crate) fn consumers(mask: u32, active: firewall::Active<'_>) -> Result<()> {
    // Strict foreign grammar excludes both meta group keys at any
    // depth. Only a verified table receipt can cover the active policy.
    firewall::observe_mask(mask, active).map_err(|_| Conflict)?;
    // Includes FRA_SUPPRESS_IFGROUP (13), even zero, regardless of
    // table, priority or family. Never filter to Minos-owned priorities.
    if rpdb::observe()?.rules.iter().any(|r| r.unsupported) {
        return Err(Conflict);
    }
    check_names()
}

/// Single writer's monotonically consumed part of a durably burned range.
/// Construct only once per disjoint allocation, never from observed groups.
pub struct Pool {
    next: u32,
    last: u32,
}
impl Pool {
    pub fn new(first: u32, last: u32) -> Result<Self> {
        if first == 0 || last < first || last > i32::MAX as u32 {
            return Err(Invalid);
        }
        Ok(Self { next: first, last })
    }

    /// Supply independently approved exact non-loopback targets. Every
    /// returned ID stays spent even when a reservation is dropped or fails.
    pub fn reserve<'a>(
        &mut self,
        evidence: &mut Evidence,
        targets: &[(u32, &str)],
        checks: Checks<'a>,
    ) -> Result<Reservation<'a>> {
        if targets.is_empty() || targets.len() > 256 {
            return Err(Limit);
        }
        let end = self.next + targets.len() as u32;
        if end - 1 > self.last {
            return Err(Limit);
        }
        evidence.reobserve()?;
        let links = &evidence.inventory().links;
        if links
            .values()
            .any(|l| (self.next..=self.last).contains(&l.group))
        {
            return Err(Conflict);
        }
        let mut writes = Vec::new();
        let mut seen = BTreeSet::new();
        for (group, &(index, name)) in (self.next..end).zip(targets) {
            let link = links.get(&index).ok_or(Invalid)?;
            if !seen.insert(index)
                || link.name != name
                || link.group != 0
                || name == "lo"
                || link.flags & 8 != 0
                || link.hardware_type == 772
                || name.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Conflict);
            }
            writes.push(Assignment {
                index,
                name: name.to_owned(),
                group,
            });
        }
        checks.verify()?;
        evidence.check()?;
        self.next = end;
        Ok(Reservation {
            epoch: evidence.epoch.clone(),
            writes,
            checks,
        })
    }
}

pub struct Assignment {
    index: u32,
    name: String,
    group: u32,
}
impl Assignment {
    pub fn index(&self) -> u32 {
        self.index
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn group(&self) -> u32 {
        self.group
    }
}
pub struct Reservation<'a> {
    epoch: Arc<()>,
    writes: Vec<Assignment>,
    checks: Checks<'a>,
}
impl Reservation<'_> {
    /// Under the same lock, journal before the first write. The adapter
    /// must target each exact index after checking its name and lifetime,
    /// using numeric IFLA_GROUP, require ACKs and report any unexpected
    /// change. Never retry partial writes or release barriers on error.
    pub fn assign(
        self,
        mut before: Evidence,
        apply: impl FnOnce(&[Assignment]) -> Result<()>,
    ) -> Result<(Evidence, Admission)> {
        before.authorize(&self.epoch)?;
        self.checks.verify()?;
        before.check()?;
        apply(&self.writes)?;
        let mut current = Watch::subscribe()?.acquire()?;
        self.checks.verify()?;
        current.docker = before.docker.take();
        if let Some(s) = &current.docker {
            s.recheck(current.inventory())?;
        }
        current.openwrt = before.openwrt.take();
        if let Some(binding) = &current.openwrt {
            binding.recheck()?;
        }
        before.finish_change(
            current.inventory(),
            self.writes.iter().map(|w| (w.index, w.group)),
        )?;
        current.check()?;
        let admitted = Admission {
            epoch: current.epoch.clone(),
            writes: self.writes,
        };
        Ok((current, admitted))
    }
}

/// Proof only for this continuous post-change subscription. Recheck
/// consumers and independent controller facts at each future installation.
pub struct Admission {
    epoch: Arc<()>,
    pub(super) writes: Vec<Assignment>,
}
impl Admission {
    pub fn verify(&self, evidence: &mut Evidence) -> Result<()> {
        evidence.authorize(&self.epoch)?;
        self.matches(evidence)
    }
    pub(crate) fn inspect<T>(
        &self,
        evidence: &mut Evidence,
        read: impl FnOnce(&mut super::Inspection<'_>) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        self.matches(evidence)
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        let (value, _) = evidence.inspect(&self.epoch, read)?;
        self.matches(evidence)
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        Ok(value)
    }
    fn matches(&self, evidence: &mut Evidence) -> Result<()> {
        for w in &self.writes {
            let link = evidence.inventory().links.get(&w.index).ok_or(Conflict)?;
            if link.name != w.name || link.group != w.group {
                return Err(Conflict);
            }
        }
        evidence.check()
    }
}

#[test]
fn rejects_aliases() {
    assert!(standard_names("# device group names\n0\tdefault\n"));
    for alias in [
        "321 123456789",
        "123456789 alias",
        "321 0x75bcd15",
        "#\n0 default\0",
    ] {
        assert!(!standard_names(alias));
    }
}
