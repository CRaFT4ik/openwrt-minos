//! A first-install journal binds the approved grant and the three possible
//! UCI images. No arbitrary paths, shell commands or copies of network
//! configuration are accepted from the journal. Root-only storage supplies
//! authority; the checksum detects damage, not authorship.
use super::{candidate::RuntimeCandidate, invalid, require, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Digest32 = [u8; 32];
const LIMIT: usize = 32 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    images: [Digest32; 3],
    platform: Digest32,
    grant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local: Option<super::local::Record>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Grant,
    Guard,
    Network,
    Finish,
}
impl Step {
    fn dns_write(self) -> bool {
        self == Self::Finish
    }
}

impl Plan {
    fn seal(&self) -> Result<Vec<u8>> {
        let [before, guard, complete] = self.images;
        require(self.version == 1 && before != guard && before != complete)?;
        let payload = serde_json::to_vec(self)?;
        require(payload.len() + 32 <= LIMIT)?;
        let mut bytes = Sha256::digest(&payload).to_vec();
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }
    fn read(bytes: &[u8]) -> Result<Self> {
        require((33..=LIMIT).contains(&bytes.len()))?;
        let (hash, data) = bytes.split_at(32);
        require(&Sha256::digest(data)[..] == hash)?;
        let parsed: Self = serde_json::from_slice(data)?;
        require(parsed.seal()? == bytes)?;
        Ok(parsed)
    }
    fn candidate(&self, engine: Digest32, platform: Digest32) -> Result<RuntimeCandidate> {
        require(self.platform == platform)?;
        let mut candidate = RuntimeCandidate::resume(self.grant.as_bytes(), engine)?;
        self.check_mode()?;
        candidate.1 = self.local;
        Ok(candidate)
    }
    fn check_mode(&self) -> Result<()> {
        require(
            authority::handover(self.grant.as_bytes())?
                == self.local.map(super::local::Record::pin),
        )
    }
    // Require both the observed state and the independently reconstructed
    // remaining projections. DNS can only change after WAN autostart is
    // durably off and the final network and rescue files have been reread.
    fn next(&self, images: [Digest32; 3], granted: bool) -> Result<Step> {
        let [_, guard, complete] = self.images;
        if images == self.images {
            return Ok(if granted { Step::Guard } else { Step::Grant });
        }
        require(granted)?;
        if images == [complete; 3] {
            return Ok(Step::Finish);
        }
        if images == [guard, guard, complete] {
            return Ok(Step::Network);
        }
        Err(invalid())
    }
}

// Advance once per durable step. Reobserve both the actual files and
// libuci cursor between writes, never infer success from a syscall alone.
fn drive<T>(
    change: bool,
    mut observe: impl FnMut() -> Result<(Step, T)>,
    mut write: impl FnMut(Step, T) -> Result<()>,
) -> Result<()> {
    let mut expected = None;
    loop {
        let (step, sample) = observe()?;
        require(expected.is_none_or(|next| step == next) && (change || step != Step::Network))?;
        write(step, sample)?;
        expected = Some(match step {
            Step::Grant => Step::Guard,
            Step::Guard if change => Step::Network,
            Step::Guard | Step::Network => Step::Finish,
            Step::Finish => return Ok(()),
        });
    }
}

use super::{authority, edits, eligibility, publish, settings, validate};
use std::{fs, path::Path, time::Duration};

/// A staged journal is a receipt only. Boot revalidates the entire plan.
pub(crate) fn staged() -> Result<bool> {
    let Some(bytes) = publish::read_journal()? else {
        return Ok(false);
    };
    let plan = Plan::read(&bytes)?;
    require(authority::parse(plan.grant.as_bytes())?.1.is_some())?;
    plan.check_mode()?;
    Ok(true)
}

/// Called only at the serialized, one-use owner commit boundary.
/// Enabling an otherwise disabled hook is inert until the journal is durable.
pub(crate) fn stage(
    expected: eligibility::Eligibility,
    grant: RuntimeCandidate,
    expires: Duration,
) -> Result<()> {
    let live = || require(crate::service::now().map_err(|_| invalid())? < expires);
    live()?;
    let edits = edits::prepare(&expected).map_err(|_| invalid())?;
    let plan = Plan {
        version: 1,
        images: edits.images(),
        platform: expected.platform,
        local: grant.1,
        grant: String::from_utf8(grant.bytes().to_vec()).map_err(|_| invalid())?,
    };
    plan.candidate(expected.engine, expected.platform)?;
    let bytes = plan.seal()?;
    if let Some(record) = plan.local {
        record.original()?;
    }
    live()?;
    publish::enable()?;
    require(publish::read_journal()?.is_none())?;
    require(edits::capture().map_err(|_| invalid())?.id == expected.config_id)?;
    if let Some(record) = plan.local {
        record.original()?;
    }
    live()?;
    publish::journal(&bytes)?;
    require(publish::read_journal()?.as_deref() == Some(bytes.as_slice()))
}

fn current_grant(candidate: &RuntimeCandidate) -> Result<bool> {
    let root = Path::new(authority::ROOT);
    require(authority::fresh(root, 0)?)?;
    let (state, _) = authority::read(&root.join("state"), 0)?;
    require(crate::store::factory_state(&state))?;
    let mut granted = false;
    let mut writing = false;
    for item in fs::read_dir(root)? {
        let item = item?;
        match item.file_name().to_str() {
            Some("runtime-new" | "first-install" | "state") => (),
            Some("runtime.json") => {
                let (bytes, _) = authority::read(&item.path(), 0)?;
                require(bytes == candidate.bytes())?;
                granted = true;
            }
            Some(".runtime.json.writing") => writing = true,
            _ => return Err(invalid()),
        }
    }
    // Publication uses rename, so both names cannot be a crash prefix.
    require(!(granted && writing))?;
    Ok(granted)
}

/// S13 only, with the boot barrier held and both physical interfaces down.
pub(super) fn apply(bytes: &[u8], mut fence: impl FnMut() -> Result<()>) -> Result<()> {
    let plan = Plan::read(bytes)?;
    let binaries = eligibility::BootFiles::read()?;
    let candidate = plan.candidate(binaries.engine, binaries.platform)?;
    let check = || {
        binaries.unchanged()?;
        require(publish::read_journal()?.as_deref() == Some(bytes))
    };
    drive(
        plan.images[1] != plan.images[2],
        || {
            check()?;
            let original = edits::capture().map_err(|_| invalid())?;
            let id = original.id;
            let cursor = settings()?;
            let edits = original.resume(cursor.clone())?;
            let granted = current_grant(&candidate)?;
            let step = plan.next(edits.images(), granted)?;
            if step == Step::Finish {
                validate(&cursor)?;
                require(authority::Grant::read()?.digest == candidate.digest())?;
            }
            require(edits::capture().map_err(|_| invalid())?.id == id)?;
            Ok((step, (edits, id, granted)))
        },
        |step, (edits, id, granted)| {
            fence()?;
            check()?;
            require(current_grant(&candidate)? == granted)?;
            require(edits::capture().map_err(|_| invalid())?.id == id)?;
            if let Some(record) = plan.local {
                if step.dns_write() {
                    // Idempotent only for this exact old or installed image.
                    // Failure after this point cannot bring WAN up at boot.
                    record.apply()?;
                    super::local::install(record.pin())?;
                    fence()?;
                    check()?;
                    require(
                        current_grant(&candidate)?
                            && edits::capture().map_err(|_| invalid())?.id == id,
                    )?;
                    record.installed()?;
                } else {
                    record.original()?;
                }
            }
            match step {
                Step::Grant => publish::runtime(&candidate),
                Step::Guard => publish::rescue(&edits),
                Step::Network => publish::network(&edits),
                Step::Finish => publish::clear_journal(bytes),
            }
        },
    )
}

#[cfg(test)]
mod tests {

    use super::*;
    const A: Digest32 = [1; 32];
    const B: Digest32 = [2; 32];
    const C: Digest32 = [3; 32];
    const OTHER: Digest32 = [4; 32];

    fn plan(wan: bool) -> Plan {
        Plan {
            version: 1,
            images: [A, B, if wan { C } else { B }],
            platform: OTHER,
            local: None,
            grant: String::from_utf8(
                authority::render(A, "https://209.0.0.4:9443/health", None).unwrap(),
            )
            .unwrap(),
        }
    }

    #[test]
    fn local_doh_requires_both_dns_images_and_consent_binds_each_byte() {
        let mut p = plan(false);
        let record = super::super::local::Record::fixture(A, B);
        let candidate = p.candidate(A, OTHER).unwrap();
        assert_eq!(candidate.digest(), candidate.consent_digest());
        p.local = Some(record);
        assert!(p.candidate(A, OTHER).is_err());
        p.grant = String::from_utf8(
            authority::render_with_dns(
                A,
                "https://209.0.0.4:9443/health",
                None,
                Some(&["127.0.0.1:5053".parse().unwrap()]),
            )
            .unwrap(),
        )
        .unwrap();
        // A pre-handover grant authorized local ports only.
        assert!(p.candidate(A, OTHER).is_err());
        p.grant = String::from_utf8(authority::seal_local(p.grant.as_bytes(), B).unwrap()).unwrap();
        let pin = Plan::read(&p.seal().unwrap())
            .unwrap()
            .candidate(A, OTHER)
            .unwrap()
            .consent_digest();
        for (a, b) in [(A, C), (C, B), (B, A)] {
            p.local = Some(super::super::local::Record::fixture(a, b));
            if b == B {
                assert_ne!(p.candidate(A, OTHER).unwrap().consent_digest(), pin);
            } else {
                assert!(p.candidate(A, OTHER).is_err());
            }
        }
        p.local = None;
        assert!(p.candidate(A, OTHER).is_err());
    }

    #[test]
    fn no_dns_write_until_wan_is_durably_disabled_even_after_crash() {
        for change in [true, false] {
            let p = plan(change);
            let [_, guard, end] = p.images;
            let mut writes = Vec::new();
            for (images, granted) in [
                (p.images, false),
                (p.images, true),
                ([guard, guard, end], true),
                ([end; 3], true),
            ] {
                let step = p.next(images, granted).unwrap();
                if step.dns_write() {
                    writes.push(images);
                }
                assert_eq!(step.dns_write(), images == [end; 3]);
            }
            assert!(!writes.is_empty());
        }
    }

    #[test]
    fn every_crash_prefix_resumes_only_in_the_authorized_order() {
        for wan in [false, true] {
            let plan = plan(wan);
            let start = plan.images;
            let end = start[2];
            let after_guard = [B, B, end];
            let finished = [end; 3];
            assert_eq!(plan.next(start, false).unwrap(), Step::Grant);
            assert_eq!(plan.next(start, true).unwrap(), Step::Guard);
            if wan {
                assert_eq!(plan.next(after_guard, true).unwrap(), Step::Network);
            }
            assert_eq!(plan.next(finished, true).unwrap(), Step::Finish);
            for a in [A, B, C, OTHER] {
                for b in [A, B, C, OTHER] {
                    for c in [A, B, C, OTHER] {
                        let state = [a, b, c];
                        for granted in [false, true] {
                            let allowed = state == start
                                || (granted && (state == after_guard || state == finished));
                            assert_eq!(plan.next(state, granted).is_ok(), allowed);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn plan_envelope_binds_runtime_and_all_file_states() {
        let p = plan(true);
        let bytes = p.seal().unwrap();
        let recovered = Plan::read(&bytes).unwrap();
        assert_eq!(recovered.images, p.images);
        assert!(recovered.candidate(A, OTHER).is_ok());
        assert!(recovered.candidate(C, OTHER).is_err());
        assert!(recovered.candidate(A, C).is_err());
        for i in 0..bytes.len() {
            let mut corrupted = bytes.clone();
            corrupted[i] ^= 1;
            assert!(Plan::read(&corrupted).is_err());
        }
        let mut bad = plan(true);
        bad.grant = "{}".into();
        assert!(bad.candidate(A, OTHER).is_err());
        bad = plan(true);
        bad.images[2] = A;
        assert!(bad.seal().is_err());
        bad = plan(true);
        bad.version = 2;
        assert!(bad.seal().is_err());
    }

    #[test]
    fn replay_drives_exact_successors_and_stops_on_stalls_or_jumps() {
        for sequence in [
            vec![Step::Grant, Step::Guard, Step::Network, Step::Finish],
            vec![Step::Guard, Step::Network, Step::Finish],
            vec![Step::Network, Step::Finish],
            vec![Step::Finish],
        ] {
            let mut observed = sequence.iter().copied();
            let mut writes = Vec::new();
            drive(
                true,
                || Ok((observed.next().unwrap(), ())),
                |step, ()| {
                    writes.push(step);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(writes, sequence);
        }
        let mut bad = [Step::Guard, Step::Finish].into_iter();
        let mut writes = 0;
        assert!(drive(
            true,
            || Ok((bad.next().unwrap(), ())),
            |_, ()| {
                writes += 1;
                Ok(())
            }
        )
        .is_err());
        assert_eq!(writes, 1);
        assert!(drive(true, || Ok((Step::Grant, ())), |_, ()| Ok(())).is_err());
        let mut no_change = [Step::Guard, Step::Finish].into_iter();
        drive(
            false,
            || Ok((no_change.next().unwrap(), ())),
            |_, ()| Ok(()),
        )
        .unwrap();
        assert!(drive(
            false,
            || Ok((Step::Network, ())),
            |_, ()| panic!("unexpected write")
        )
        .is_err());
        let mut attempts = 0;
        assert!(drive(
            true,
            || Ok((Step::Grant, ())),
            |_, ()| {
                attempts += 1;
                Err(invalid())
            }
        )
        .is_err());
        assert_eq!(attempts, 1);
    }
}
