//! Product-only admission. No RPC, environment variable or guest marker
//! can provide an installation grant or an initial journal.
use super::*;
use std::path::Path;
use ActivationBlocker::*;
type Admission<T> = std::result::Result<T, ActivationBlocker>;

pub(super) fn product_grant(input: Result<installation::Grant>) -> Admission<installation::Grant> {
    input.map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            NotCommissioned
        } else {
            Configuration
        }
    })
}
pub(super) fn system_resolver() -> Result<()> {
    use crate::dns::{self, openwrt};
    let snapshot = verified(openwrt::capture())?;
    // The commissioning owner guarantees no foreign DNS redirects or
    // unguarded resolver changes. Verify the selected system path independently.
    let report = verified(snapshot.report(openwrt::Attestation {
        generation: 1,
        guarded_restart: true,
        firewall: openwrt::Firewall::Clear,
        exclusive: true,
    }))?;
    let inventory = &report.inventory;
    require(
        inventory
            .active
            .domains
            .iter()
            .all(|domain| domain.target.is_none()),
    )?;
    let approval = dns::Approval {
        domains: inventory.active.domains.clone(),
        system_confirmed: true,
        guarded: false,
    };
    verified(dns::preflight(
        &crate::model::Resolver::System,
        &approval,
        inventory,
    ))?;
    Ok(())
}

pub(crate) fn activate(store: &Store) -> Admission<impl Runtime> {
    let grant = product_grant(installation::Grant::read())?;
    let doc = store.load().map_err(|_| Configuration)?;
    store.check_confirmed().map_err(|_| Recovery)?;
    if !base_policy(&doc) {
        return Err(Configuration);
    }
    let commission = Commission::product(&grant).map_err(|_| Ownership)?;
    let writer = Writer::acquire().map_err(|_| Ownership)?;
    let platform = (|| -> Result<Platform> {
        let live = verified(topology::observe())?;
        let ports = commission.links(&live)?;
        let bridge = live
            .links
            .iter()
            .find(|(_, l)| l.name == "br-lan")
            .map(|(i, _)| *i)
            .ok_or_else(invalid)?;
        let platform = Platform {
            #[cfg(feature = "isolated-rescue")]
            feed: None,
            lease: Lease {
                #[cfg(feature = "isolated-rescue")]
                peer: None,
                installation: Some(grant),
                ns: identity()?,
                commission,
                token: grant.id,
            },
            ports,
            bridge,
            wall: SystemTime::now(),
            started: Instant::now(),
        };
        platform.check_links(&live)?;
        // Reject unsupported topology before committing the one-time permit.
        let mut evidence = verified(verified(Watch::subscribe())?.acquire())?;
        platform.intent(&mut evidence, &doc, None, None)?;
        Ok(platform)
    })()
    .map_err(|_| Topology)?;
    platform.plan(&doc).map_err(|_| Configuration)?;
    platform.quiesce().map_err(|_| Ownership)?;
    platform.resolver().map_err(|_| Resolver)?;
    (|| -> Result<()> {
        for path in ["/etc", "/usr", "/usr/bin", "/usr/share", ASSETS] {
            trusted(path, true)?;
        }
        require(trusted(ENGINE, false)?.mode() & 0o777 == 0o755)?;
        verified(platform.direct_engine()?.qualify_transparent_udp())?;
        Ok(())
    })()
    .map_err(|_| Engine)?;
    platform.lease.check().map_err(|_| Ownership)?;
    let root = Path::new(installation::ROOT);
    let fresh = installation::fresh(root, doc.revision).map_err(|_| Recovery)?;
    if fresh {
        for name in [
            "/tmp/run/minos/network-v1",
            "/tmp/run/minos/network-v1.witness",
        ] {
            if !matches!(fs::symlink_metadata(name),Err(e) if e.kind()==ErrorKind::NotFound) {
                return Err(Recovery);
            }
        }
    }
    let log = Log::open(writer, fresh).map_err(|_| Recovery)?;
    if fresh {
        fs::remove_file(root.join("runtime-new")).map_err(|_| Recovery)?;
        fs::File::open(root)
            .and_then(|d| d.sync_all())
            .map_err(|_| Recovery)?;
        Adapter::start(store, Machine::new(log).map_err(|_| Recovery)?, platform)
    } else {
        Adapter::recover(store, log, platform)
    }
    .map_err(|_| Recovery)
}
