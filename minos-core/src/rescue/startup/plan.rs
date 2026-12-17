//! A first-install journal binds the approved grant and the three possible
//! UCI images. No arbitrary paths, shell commands or copies of network
//! configuration are accepted from the journal. Root-only storage supplies
//! authority; the checksum detects damage, not authorship.
use super::{authority, candidate::RuntimeCandidate, invalid, require, Result};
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
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Grant,
    Guard,
    Network,
    Finish,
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
        RuntimeCandidate::resume(self.grant.as_bytes(), engine)
    }
    // Require both the observed state and the independently reconstructed
    // remaining projections. WAN autostart is always the last UCI change.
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
            grant: String::from_utf8(
                authority::render(A, "https://209.0.0.4:9443/health", None).unwrap(),
            )
            .unwrap(),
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
}
