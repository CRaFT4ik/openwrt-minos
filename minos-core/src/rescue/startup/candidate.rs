//! An in-memory proposal for an exclusive, clean installation. The controller
//! keeps the original eligibility and probe inputs private. A proposal is not
//! a transfer of custody. Re-read and compare before any later durable action.
use super::{
    authority,
    eligibility::{eligibility, Eligibility, Ineligible},
};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommissionError {
    NotRoot,
    Exclusive,
    Probe,
    Dns,
    Changed,
    Ineligible(Ineligible),
}

pub(crate) struct RuntimeCandidate(Vec<u8>, pub(super) Option<super::local::Record>);
impl RuntimeCandidate {
    pub(super) fn resume(bytes: &[u8], expected: [u8; 32]) -> std::io::Result<Self> {
        let (digest, probe) = authority::parse(bytes)?;
        super::require(digest == expected && probe.is_some())?;
        Ok(Self(bytes.to_vec(), None))
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.bytes()).into()
    }
    pub(crate) fn consent_digest(&self) -> [u8; 32] {
        let grant = self.digest();
        self.1.map_or(grant, |dns| dns.bind(grant))
    }
}

impl Eligibility {
    pub(crate) fn candidate(
        self,
        url: &str,
        ip: Option<IpAddr>,
        local_doh: Option<&[SocketAddr]>,
        exclusive: bool,
    ) -> Result<RuntimeCandidate, CommissionError> {
        // SAFETY: both credential queries are read-only and take no arguments.
        let root = unsafe { libc::getuid() == 0 && libc::geteuid() == 0 };
        if !root {
            return Err(CommissionError::NotRoot);
        }
        if !exclusive {
            return Err(CommissionError::Exclusive);
        }
        let mut document = crate::model::Document::default();
        if let Some(servers) = &local_doh {
            document.dns[0].resolver = crate::model::Resolver::Dnsmasq {
                local_doh: servers.to_vec(),
            };
        }
        let snapshot =
            crate::transaction::check_dns_settings(&document).map_err(|_| CommissionError::Dns)?;
        let mut result = prepare(self, url, ip, local_doh, exclusive, root, eligibility)?;
        if local_doh.is_some() {
            let record = super::local::Record::review().map_err(|_| CommissionError::Dns)?;
            result.0 = authority::seal_local(result.bytes(), record.pin())
                .map_err(|_| CommissionError::Dns)?;
            result.1 = Some(record);
        }
        snapshot.unchanged().map_err(|why| {
            eprintln!("minos: setup DNS changed {why:?}");
            CommissionError::Dns
        })?;
        Ok(result)
    }
}

fn prepare(
    expected: Eligibility,
    url: &str,
    ip: Option<IpAddr>,
    local_doh: Option<&[SocketAddr]>,
    exclusive: bool,
    root: bool,
    observe: impl FnOnce() -> Result<Eligibility, Ineligible>,
) -> Result<RuntimeCandidate, CommissionError> {
    use CommissionError::*;
    if !root {
        return Err(NotRoot);
    }
    if !exclusive {
        return Err(Exclusive);
    }
    let target = crate::download::probe_target(url, ip).ok_or(Probe)?;
    let actual = observe().map_err(Ineligible)?;
    if actual != expected {
        return Err(Changed);
    }
    // The global address filter alone cannot detect an appliance with a
    // public LAN or WAN prefix. Include a currently disabled static WAN.
    if actual.networks.iter().any(|net| net.contains(&target)) {
        return Err(Probe);
    }
    authority::render_with_dns(actual.engine, url, ip, local_doh)
        .map(|bytes| RuntimeCandidate(bytes, None))
        .map_err(|_| Probe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CommissionError::*;
    fn sample() -> Eligibility {
        Eligibility {
            wan_change: true,
            snapshot: [1; 32],
            engine: [2; 32],
            config_id: [3; 32],
            platform: [4; 32],
            networks: [
                "8.8.8.1/24",
                "2001:4860:1::1/64",
                "198.51.100.1/24",
                "2001:db8:4::1/64",
            ]
            .map(|v| v.parse().unwrap()),
        }
    }
    const URL: &str = "https://209.0.0.4:9443/health";

    #[test]
    fn unprivileged_entry_cannot_collect_or_generate() {
        // SAFETY: read-only UID queries. Never inspect a live installation.
        if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
            assert!(matches!(
                sample().candidate(URL, None, None, true),
                Err(NotRoot)
            ));
        }
    }

    #[test]
    fn exact_evidence_and_explicit_authority_only() {
        let expected = sample();
        let check =
            |root, exclusive, read| prepare(expected, URL, None, None, exclusive, root, || read);
        assert!(matches!(check(false, true, Ok(expected)), Err(NotRoot)));
        assert!(matches!(check(true, false, Ok(expected)), Err(Exclusive)));
        assert!(matches!(
            check(true, true, Err(super::Ineligible::Pending)),
            Err(Ineligible(super::Ineligible::Pending))
        ));
        let mut changed = expected;
        changed.engine[0] ^= 1;
        assert!(matches!(check(true, true, Ok(changed)), Err(Changed)));
        changed = expected;
        changed.snapshot[31] ^= 1;
        assert!(matches!(check(true, true, Ok(changed)), Err(Changed)));
        changed = expected;
        changed.wan_change = false;
        assert!(matches!(check(true, true, Ok(changed)), Err(Changed)));
        changed = expected;
        changed.networks[2] = "198.51.100.1/25".parse().unwrap();
        assert!(matches!(check(true, true, Ok(changed)), Err(Changed)));
        let reviewed = check(true, true, Ok(expected)).unwrap();
        let repeated = check(true, true, Ok(expected)).unwrap();
        assert_eq!(reviewed.digest(), repeated.digest());
        let changed = prepare(
            expected,
            "https://209.0.0.4:9443/other",
            None,
            None,
            true,
            true,
            || Ok(expected),
        )
        .unwrap();
        assert_ne!(reviewed.digest(), changed.digest());
        let value: serde_json::Value = serde_json::from_slice(reviewed.bytes()).unwrap();
        assert!(value.get("local_doh").is_none());
        assert_eq!(value["probe"]["url"], URL);
        assert_eq!(value["profile"], authority::PROFILE);
        assert_eq!(value["exclusive"], true);
        assert_eq!(value["xray_sha256"], "02".repeat(32));
    }
    #[test]
    fn exact_dns_choice_survives_candidate_resume_and_changes_digest() {
        let s = sample();
        let make = |servers| prepare(s, URL, None, servers, true, true, || Ok(s));
        let list = ["127.0.0.1:5054", "127.0.0.1:5053"].map(|s| s.parse().unwrap());
        let candidate = make(Some(&list)).unwrap();
        let resumed = RuntimeCandidate::resume(candidate.bytes(), s.engine).unwrap();
        let data: serde_json::Value = serde_json::from_slice(resumed.bytes()).unwrap();
        assert_eq!(data["local_doh"], serde_json::json!(list));
        assert_eq!(candidate.digest(), resumed.digest());
        assert_ne!(candidate.digest(), make(None).unwrap().digest());
        assert_ne!(candidate.digest(), make(Some(&list[..1])).unwrap().digest());
        assert!(make(Some(&[])).is_err());
    }
    #[test]
    fn no_rebinding_or_local_probe_even_on_public_prefixes() {
        let s = sample();
        let check = |url, address| prepare(s, url, address, None, true, true, || Ok(s));
        for target in ["8.8.8.8", "2001:4860:1::2", "::1", "10.0.0.1"] {
            assert!(matches!(
                check("https://check.invalid/", Some(target.parse().unwrap())),
                Err(Probe)
            ));
        }
        assert!(matches!(check("https://8.8.8.8/", None), Err(Probe)));
        assert!(matches!(
            check(URL, Some("209.0.0.5".parse().unwrap())),
            Err(Probe)
        ));
        assert!(matches!(check("https://check.invalid/", None), Err(Probe)));
        assert!(check("https://check.invalid/", Some("209.0.0.4".parse().unwrap())).is_ok());
    }
}
