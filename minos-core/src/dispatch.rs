//! Controller boundary for one immutable document and inventory snapshot.
//! Plans are alternatives against that snapshot. Reobserve after every commit.
//! Fence private ports and user access and retire old TPROXY sockets before
//! launching a generation. Verify readiness and ownership under the same lock.
use crate::{
    model::{Access, Document, Resolver},
    transit::{
        self,
        acl::Ordered,
        dns::{Capture, Mode},
        Inventory, Plan, Policy,
    },
    xray::{
        self,
        runtime::{Candidate, Fault, Local, Supervisor},
        Error, FakePool, Inputs, Transparent,
    },
};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
};

pub struct Prepared<'a> {
    doc: &'a Document,
    policy: Policy,
    inventory: Inventory,
    ordered: Ordered,
    capture: Option<Capture>,
    guarded: Plan,
    bindings: transit::Bindings,
}

/// Explicit allocations and approvals from the controller. The loopback
/// resolver is the verified endpoint for the document's shared DNS profile.
#[derive(Clone)]
pub struct Settings<'a> {
    /// Attest under lock for the lifetime of the transparent engine that
    /// route_localnet is off for all, default and every untrusted interface
    /// (including newly created links), and no DNAT exposes loopback services.
    pub loopback_isolated: bool,
    pub resolver: SocketAddr,
    pub transparent: Vec<Transparent>,
    pub transit_fake: Option<FakePool>,
    pub local_fake: Option<FakePool>,
    pub first_private: u16,
    pub probe_ip: IpAddr,
    pub transit_probe: u16,
    pub local_probe: u16,
    pub dual_stack: &'a [u16],
}

pub struct Bound {
    ports: Vec<u16>,
    preparation: Plan,
    plan: Plan,
    transit: Option<Candidate>,
    local: Option<Candidate>,
    direct: Option<Candidate>,
}

impl<'a> Prepared<'a> {
    pub(crate) fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Offline plans only. Production starts at topology::Evidence::prepare.
    /// Supply links and marks only. The document decides Kill Switch and both
    /// VPN switches. A failed resolver blocks forced DNS even without Xray.
    pub fn new(
        doc: &'a Document,
        policy: Policy,
        inventory: Inventory,
        l2: Vec<String>,
        dns_ready: bool,
    ) -> Result<Self, Error> {
        Self::compile(doc, policy, inventory, l2, dns_ready, Default::default())
    }
    pub(crate) fn compile(
        doc: &'a Document,
        mut policy: Policy,
        inventory: Inventory,
        l2: Vec<String>,
        dns_ready: bool,
        bindings: transit::Bindings,
    ) -> Result<Self, Error> {
        doc.validate().map_err(|_| Error::Document)?;
        if policy.transparent_port.is_some() || policy.router_vpn {
            return Err(Error::Transit);
        }
        policy.kill_switch = doc.kill_switch;
        let dns = doc
            .dns
            .iter()
            .find(|d| d.id == doc.default_dns)
            .ok_or(Error::Dns)?;
        // Routing profiles can reverse Xray's own synthetic addresses.
        // Serving synthetic answers to shared DNS clients needs a separate path.
        if dns.fake_dns
            || !matches!(dns.resolver, Resolver::System | Resolver::Dnsmasq { .. })
            || doc.acls.iter().any(|a| {
                a.enabled
                    && matches!(&a.action, Access::Protect { dns, .. } if dns != &doc.default_dns)
            })
        {
            return Err(Error::Dns);
        }
        let ingress = policy
            .internal
            .iter()
            .map(|l| l.dev.clone())
            .collect::<BTreeSet<_>>();
        let capture = (!ingress.is_empty()).then(|| Capture {
            ingress: ingress.into_iter().collect(),
            mode: match (dns.intercept_53, dns_ready) {
                (false, _) => Mode::Disabled,
                (true, true) => Mode::Forced,
                (true, false) => Mode::Blocked,
            },
            block_853: dns.block_853,
        });
        let ordered = Ordered {
            rules: doc.acls.clone(),
            l2,
        };
        let guarded = bindings
            .compile_inner(&policy, &inventory, capture.as_ref(), Some(&ordered), None)
            .map_err(|_| Error::Transit)?;
        Ok(Self {
            doc,
            policy,
            inventory,
            ordered,
            capture,
            guarded,
            bindings,
        })
    }
    /// Cold guard only. No private sockets may exist or start under this plan.
    pub fn guarded(&self) -> &Plan {
        &self.guarded
    }

    /// Cold start with no previous transparent sockets.
    pub fn bind(
        self,
        s: Settings,
        resolve: impl FnMut(&str) -> Option<IpAddr>,
        accepted_insecure: &[&str],
    ) -> Result<Bound, Error> {
        self.bind_transition(s, &[], resolve, accepted_insecure)
    }

    /// Supply all previous transparent ports. The controller must also check
    /// previous services and host allocations against the candidate under lock.
    pub fn bind_transition(
        self,
        s: Settings,
        previous: &[u16],
        resolve: impl FnMut(&str) -> Option<IpAddr>,
        accepted_insecure: &[&str],
    ) -> Result<Bound, Error> {
        self.bind_controller(s, previous, resolve, accepted_insecure, None)
    }

    /// Only explicit controller custody can authorize qualifying a stored
    /// but not yet selected transport. Never infer this from a public draft.
    pub(crate) fn bind_controller(
        mut self,
        s: Settings,
        previous: &[u16],
        mut resolve: impl FnMut(&str) -> Option<IpAddr>,
        accepted_insecure: &[&str],
        qualification: Option<&crate::model::Health>,
    ) -> Result<Bound, Error> {
        if previous.len() > 1026 {
            return Err(Error::Listener);
        }
        let doc = self.doc;
        // A shorter lifetime can expire before the next controller cycle.
        // Do not silently lengthen the administrator's freshness limit.
        let health = qualification.unwrap_or(&doc.health);
        if health.enabled && health.interval_secs < ACTIVE_WINDOW_SECS {
            return Err(Error::Unsupported);
        }
        self.policy.router_vpn = doc.router_vpn;
        let plan = self
            .bindings
            .compile_with_dispatch(
                &self.policy,
                &self.inventory,
                self.capture.as_ref(),
                &self.ordered,
                doc.client_vpn,
                &s.transparent,
                s.loopback_isolated,
            )
            .map_err(|_| Error::Transit)?;
        // Both engine compilers validate the base policy. Only the exact
        // typed dispatch above may enable router diversion.
        self.policy.router_vpn = false;
        let mut cache = HashMap::new();
        let mut pinned = |name: &str| {
            *cache
                .entry(name.to_owned())
                .or_insert_with(|| resolve(name))
        };
        let transit_peer = s.local_fake.as_ref().map(|p| p.network);
        let local_peer = s.transit_fake.as_ref().map(|p| p.network);
        let ports: Vec<_> = s.transparent.iter().map(|b| b.port).collect();
        let transit = if s.transparent.is_empty() {
            if s.transit_fake.is_some() {
                return Err(Error::Dns);
            }
            None
        } else {
            let inputs = Inputs {
                resolver: s.resolver,
                transparent: s.transparent,
                fake: s.transit_fake,
                peer_fake: transit_peer,
            };
            let mut transparent = doc.clone();
            transparent.listeners.clear();
            let config = xray::compile_engine(
                &transparent,
                &self.policy,
                &self.inventory,
                &mut pinned,
                accepted_insecure,
                &inputs,
                xray::Binding::Loopback,
            )?;
            Some(
                Candidate::qualified(
                    config,
                    &doc.health,
                    s.probe_ip,
                    s.transit_probe,
                    &[],
                    qualification,
                )
                .map_err(|_| Error::Listener)?,
            )
        };
        // Only a controller qualifying a peer may request independent
        // continuity. Keep every other listener on its original engine.
        let mut protected;
        let mut direct = None;
        let separate = |l: &crate::model::Listener| {
            l.enabled
                && matches!(l.route, crate::model::Route::Direct)
                && l.bind.is_loopback()
                && matches!(
                    l.kind,
                    crate::model::ListenerKind::Http | crate::model::ListenerKind::Mixed
                )
        };
        let local_doc = if qualification.is_some() && doc.listeners.iter().any(separate) {
            if !s.loopback_isolated || s.local_fake.is_some() || local_peer.is_some() {
                return Err(Error::Unsupported);
            }
            protected = doc.clone();
            protected.listeners.retain(|l| !separate(l));
            // No peer credentials, probes, profile rules or fallback routes.
            // Copy complete approved listener records (including auth).
            let isolated = Document {
                revision: doc.revision,
                listeners: doc
                    .listeners
                    .iter()
                    .filter(|l| separate(l))
                    .cloned()
                    .collect(),
                default_dns: doc.default_dns.clone(),
                dns: doc.dns.clone(),
                ..Document::default()
            };
            let inputs = Inputs {
                resolver: s.resolver,
                transparent: vec![],
                fake: None,
                peer_fake: None,
            };
            direct = Some(
                Local {
                    inputs: &inputs,
                    health: &isolated.health,
                    first_private: s.first_private,
                    probe_ip: s.probe_ip,
                    first_probe: s.local_probe,
                    dual_stack: s.dual_stack,
                }
                .candidate(
                    &isolated,
                    &self.policy,
                    &self.inventory,
                    |_| None,
                    &[],
                )?,
            );
            &protected
        } else {
            doc
        };
        let local = if local_doc.listeners.iter().any(|l| l.enabled) {
            let inputs = Inputs {
                resolver: s.resolver,
                transparent: vec![],
                fake: s.local_fake,
                peer_fake: local_peer,
            };
            let engine = Local {
                inputs: &inputs,
                health: &doc.health,
                first_private: s.first_private,
                probe_ip: s.probe_ip,
                first_probe: s.local_probe,
                dual_stack: s.dual_stack,
            };
            Some(engine.candidate_for(
                local_doc,
                &self.policy,
                &self.inventory,
                pinned,
                accepted_insecure,
                qualification,
            )?)
        } else {
            if s.local_fake.is_some() {
                return Err(Error::Dns);
            }
            None
        };
        // Include generated probe sockets, relay backends and public fronts.
        let mut reserved = BTreeSet::from([53, s.resolver.port()]);
        for dns in doc.dns.iter().filter(|d| d.id == doc.default_dns) {
            if let Resolver::Dnsmasq { local_doh } = &dns.resolver {
                reserved.extend(local_doh.iter().map(SocketAddr::port));
            }
        }
        for engine in transit.iter().chain(local.iter()).chain(direct.iter()) {
            if engine.ports().any(|port| reserved.contains(&port)) {
                return Err(Error::Listener);
            }
            reserved.extend(engine.ports());
        }
        // Native wildcard forwarding and active or retiring local sockets
        // must never claim the same service.
        if self.policy.published.iter().any(|p| {
            [p.port, p.server_port].iter().any(|port| {
                reserved.contains(port) || previous.contains(port) || ports.contains(port)
            })
        }) {
            return Err(Error::Listener);
        }
        for port in &ports {
            reserved.remove(port);
        }
        let preparation = self
            .bindings
            .compile_reserved(
                &self.policy,
                &self.inventory,
                self.capture.as_ref(),
                &self.ordered,
                &transit::Reservation {
                    previous: previous.to_vec(),
                    candidate: ports.clone(),
                    services: reserved.into_iter().collect(),
                },
            )
            .map_err(|_| Error::Listener)?;
        Ok(Bound {
            preparation,
            ports,
            plan,
            transit,
            local,
            direct,
        })
    }
}

/// Only a confirmed, single-peer dispatch may change client diversion
/// during recovery. No routing allocation, new bind or policy expansion.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerPath {
    Tunnel,
    Native,
}

#[cfg(target_os = "linux")]
impl Prepared<'_> {
    pub(crate) fn peer_path(
        mut self,
        settings: Settings<'_>,
        path: PeerPath,
    ) -> Result<Plan, Error> {
        let d = self.doc;
        let ([node], [profile]) = (d.nodes.as_slice(), d.profiles.as_slice()) else {
            return Err(Error::Unsupported);
        };
        if d.kill_switch
            || !d.client_vpn
            || !settings.loopback_isolated
            || !d.acls.is_empty()
            || !d.rules.is_empty()
            || !profile.bindings.is_empty()
            || node.subscription.is_some()
            || !matches!(&profile.fallback,crate::model::Route::Node(id) if id==&node.id)
            || !matches!(self.inventory.nft, transit::Nft::Owned)
        {
            return Err(Error::Unsupported);
        }
        self.policy.router_vpn = d.router_vpn;
        let mut dispatch =
            transit::acl::Dispatch::bind(&self.policy, &self.ordered, true, &settings.transparent)
                .map_err(|_| Error::Listener)?;
        if path == PeerPath::Native {
            // Keep the private port reservation, DNS handling and outbound
            // interception for the router even while all peers are parked.
            dispatch.client = None;
        }
        let plan = self
            .bindings
            .compile_inner(
                &self.policy,
                &self.inventory,
                self.capture.as_ref(),
                Some(&self.ordered),
                Some(dispatch),
            )
            .map_err(|_| Error::Transit)?;
        if !plan.rpdb.is_empty() {
            return Err(Error::Transit);
        }
        Ok(plan)
    }
}

impl Bound {
    /// Rebind only an already launched static pair. Never derive authority
    /// from a preview or allow a missing or surplus Direct supervisor.
    pub(crate) fn retain_pair(
        self,
        engines: &mut [Supervisor; 2],
        direct: Option<&mut Supervisor>,
        mut synced: impl FnMut() -> bool,
    ) -> Result<Plan, Fault> {
        let [a, b] = engines;
        let transit = a.retained_pid(self.transit.as_ref().ok_or(Fault::Config)?, synced())?;
        let local = b.retained_pid(self.local.as_ref().ok_or(Fault::Config)?, synced())?;
        if transit == local {
            return Err(Fault::Engine);
        }
        match (direct, self.direct) {
            (Some(engine), Some(c)) => {
                if [transit, local].contains(&engine.retained_pid(&c, synced())?) {
                    return Err(Fault::Engine);
                }
            }
            (None, None) => {}
            _ => return Err(Fault::Config),
        }
        Ok(self.plan)
    }

    /// Apply and verify before launch. Keep until previous sockets retire,
    /// then reobserve and rebind for activation. Never replay stale RPDB deltas.
    pub fn preparation(&self) -> &Plan {
        &self.preparation
    }

    pub fn transparent_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports.iter().copied()
    }
    /// Preview only. Apply only the plan returned by a successful launch.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn transit(&self) -> Option<&Candidate> {
        self.transit.as_ref()
    }
    pub fn local(&self) -> Option<&Candidate> {
        self.local.as_ref()
    }

    pub(crate) fn direct(&self) -> Option<&Candidate> {
        self.direct.as_ref()
    }

    /// Takes ownership of separate supervisors. On error both are dropped
    /// and the controller must keep the external guard in place.
    pub fn launch(
        self,
        transit: Supervisor,
        local: Supervisor,
        guarded: impl FnMut() -> bool,
        synced: impl FnMut() -> bool,
    ) -> Result<(Plan, Supervisor, Supervisor), Fault> {
        self.launch_all(transit, local, None, guarded, synced)
            .map(|(plan, a, b, _)| (plan, a, b))
    }
    pub(crate) fn launch_all(
        self,
        mut transit: Supervisor,
        mut local: Supervisor,
        mut direct: Option<Supervisor>,
        mut guarded: impl FnMut() -> bool,
        mut synced: impl FnMut() -> bool,
    ) -> Result<(Plan, Supervisor, Supervisor, Option<Supervisor>), Fault> {
        let has_transit = self.transit.is_some();
        let has_local = self.local.is_some();
        let has_direct = self.direct.is_some();
        let (before, after) = explicit_guards([has_transit, has_local, has_direct]);
        if has_direct != direct.is_some() || (before && !guarded()) {
            return Err(Fault::Guard);
        }
        for (engine, candidate) in [(&mut transit, self.transit), (&mut local, self.local)] {
            if let Some(c) = candidate {
                engine.replace(c, &mut guarded, &mut synced)?;
            } else {
                engine.stop()?;
            }
        }
        if let (Some(engine), Some(c)) = (&mut direct, self.direct) {
            engine.replace(c, &mut guarded, &mut synced)?;
        }
        if after && !guarded() {
            return Err(Fault::Guard);
        }
        if has_transit {
            transit.ready(synced())?;
        }
        if has_local {
            local.ready(synced())?;
        }
        if let Some(engine) = &mut direct {
            engine.ready(synced())?;
        }
        Ok((self.plan, transit, local, direct))
    }
}

// Supervisor::replace verifies the guard as its first operation and
// after validation as its last. Keep both of those checks on every
// engine. The outer edges need their own checks only around stop().
fn explicit_guards([transit, local, direct]: [bool; 3]) -> (bool, bool) {
    (!transit, !local && !direct)
}

#[test]
fn explicit_launch_checks_cover_only_edges_without_a_replace() {
    // All eight combinations. Every replacement begins and ends with
    // fresh evidence. A stop lacks both checks.
    for (bindings, edges) in [
        ([false, false, false], (true, true)),
        ([false, false, true], (true, false)),
        ([false, true, false], (true, false)),
        ([false, true, true], (true, false)),
        ([true, false, false], (false, true)),
        ([true, false, true], (false, false)),
        ([true, true, false], (false, false)),
        ([true, true, true], (false, false)),
    ] {
        assert_eq!(explicit_guards(bindings), edges);
    }
}

pub(crate) const ACTIVE_WINDOW_SECS: u16 = 10;
