use super::*;
use crate::dns::observe::Socket;
use serde_json::{json, Value};

const UCI: &str = include_str!("../../../../../lab/fixtures/shape/shape.uci");
const MAIN: &str = include_str!("../../../../../lab/fixtures/shape/MAIN.json");
const SIDE: &str = include_str!("../../../../../lab/fixtures/shape/SIDE.json");
const NFT: &str = include_str!("../../../../../lab/fixtures/shape/NFT.json");
fn choices(bridges: Bridges) -> Choices {
    Choices {
        dns: Dns::Original,
        bridges,
        health: Some(Health {
            enabled: true,
            timeout_secs: 5,
            interval_secs: 60,
            probe: Some("https://probe.invalid/private".into()),
        }),
    }
}
fn consent() -> Consent {
    Consent {
        reviewed: true,
        wider: true,
        exposure: true,
    }
}
fn file(bytes: &[u8]) -> source::File {
    source::File {
        bytes: bytes.to_vec(),
        stamp: (1, 1, 1, 1),
    }
}
fn owners(pid: u32) -> owners::Sample {
    let mut s = owners::Sample::default();
    for (i, port) in [10800, 10801, 10802].into_iter().enumerate() {
        let inode = (i + 1) as u64;
        let group = if i == 0 { 10800 } else { 10801 };
        s.rows.push(Socket {
            addr: format!("[::]:{port}").parse().unwrap(),
            udp: false,
            listening: true,
            inode,
        });
        s.claim(inode, if i == 0 { pid } else { pid + 1 }, 44, group)
            .unwrap();
    }
    s
}
struct Fixture {
    text: String,
    nft: Value,
    main: Value,
    side: Value,
    pid: u32,
}
impl Default for Fixture {
    fn default() -> Self {
        Self {
            text: UCI.to_owned(),
            nft: serde_json::from_str(NFT).unwrap(),
            main: serde_json::from_str(MAIN).unwrap(),
            side: serde_json::from_str(SIDE).unwrap(),
            pid: 101,
        }
    }
}
impl Fixture {
    fn build(&self, c: &Choices) -> Result<Record, Error> {
        self.with_main(c, |_, _| {})
    }
    fn with_main(
        &self,
        c: &Choices,
        mut during: impl FnMut(usize, &mut source::File),
    ) -> Result<Record, Error> {
        let mut reads = 0;
        let (raw, export) = super::super::tests::capture(&self.text);
        let rows = source::sections(raw, &serde_json::to_vec(&export).unwrap())
            .map_err(|_| Error::Source)?;
        build(
            c,
            file(self.text.as_bytes()),
            rows,
            |key| match key.path() {
                "/tmp/etc/passwall2/acl/acl_default.json" => {
                    let mut f = file(&serde_json::to_vec(&self.main).unwrap());
                    reads += 1;
                    during(reads, &mut f);
                    Ok(f)
                }
                "/tmp/etc/passwall2/proxy+http.json" => {
                    Ok(file(&serde_json::to_vec(&self.side).unwrap()))
                }
                _ => panic!(),
            },
            |_| Ok(owners(self.pid)),
            || serde_json::to_vec(&self.nft).ok(),
            |_| Err(Error::Dns),
        )
    }
    fn proposal(&self, c: Choices) -> Proposal {
        Proposal {
            record: self.build(&c).unwrap(),
            choices: c,
            expires: now().unwrap() + Duration::from_secs(120),
        }
    }
}
#[test]
fn exact_private_proposal_and_explicit_exposure_acknowledgement() {
    let fixture = Fixture::default();
    for mode in [Bridges::Saved, Bridges::Effective] {
        let p = fixture.proposal(choices(mode));
        let r = p.summary();
        assert_eq!(
            (
                r.sections,
                r.acls,
                r.listeners,
                r.subscriptions,
                r.saved_full,
                r.effective_full
            ),
            (38, 5, 3, 1, 1, 2)
        );
        assert!(r.wildcard6 && r.health && r.exposed == 3);
        assert_eq!(r.widened, usize::from(mode == Bridges::Effective));
        let text = format!("{r:?}");
        for secret in [
            "private-token",
            "private-group",
            "probe.invalid",
            "br-dkr",
            "sample-",
        ] {
            assert!(!text.contains(secret));
        }
        let confirmed = p.finish(consent(), |c| fixture.build(c)).unwrap();
        let doc = confirmed.proposal.record.candidate;
        assert_eq!(doc.default_dns, "legacy");
        assert_eq!(doc.acls.iter().filter(|a| !a.enabled).count(), 3);
        assert_eq!(
            doc.acls[0].selector.ports.is_empty(),
            mode == Bridges::Effective
        );
        assert!(doc.subscriptions[0].url.0.contains("private-token"));
        assert!(doc.updates.iter().any(|u| u.schedule.automatic));
        assert!(doc.health.enabled);
        assert!(doc.validate().is_ok());
    }
    for i in 0..3 {
        let mut a = consent();
        match i {
            0 => a.reviewed = false,
            1 => a.exposure = false,
            _ => a.wider = false,
        }
        let p = fixture.proposal(choices(Bridges::Effective));
        assert!(matches!(p.finish(a, |_| panic!()), Err(Error::Consent)));
    }
    let mut p = fixture.proposal(choices(Bridges::Saved));
    p.expires = Duration::ZERO;
    assert!(matches!(
        p.finish(consent(), |_| panic!()),
        Err(Error::Expired)
    ));
}
#[test]
fn changed_records_are_not_interchangeable_even_with_the_same_counts() {
    let fixture = Fixture::default();
    for i in 0..6 {
        let mut other = Fixture::default();
        match i {
            0 => other.text = other.text.replace("private-token", "replacement"),
            1 => other.pid += 1,
            2 => other.side["dns"]["servers"][0]["address"] = json!("changed"),
            3 => other.text = other.text.replace("sample-acl2", "changed"),
            4 => {
                other.nft["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|row| row["rule"]["handle"] == 44)
                    .unwrap()["rule"]["comment"] = json!("new")
            }
            _ => {
                for row in other.nft["nftables"].as_array_mut().unwrap() {
                    if let Some(expressions) = row["rule"]["expr"].as_array() {
                        let mut e = expressions.clone();
                        for x in &mut e {
                            if x.get("counter").is_some() {
                                x["counter"] = json!({"packets":1024,"bytes":4096});
                            }
                        }
                        row["rule"]["expr"] = Value::Array(e);
                    }
                }
            }
        }
        let p = fixture.proposal(choices(Bridges::Saved));
        let result = p.finish(consent(), |c| other.build(c));
        if i == 5 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::Changed)), "case {i}");
        }
    }
}
#[test]
fn ambiguous_evidence_and_unavailable_choices_are_never_substituted() {
    let c = choices(Bridges::Effective);
    let base = Fixture::default();
    for dns in [Dns::System, Dns::Local] {
        assert!(matches!(
            base.build(&Choices { dns, ..c.clone() }),
            Err(Error::Dns)
        ));
    }
    assert!(matches!(
        base.build(&Choices {
            health: None,
            ..c.clone()
        }),
        Err(Error::Health)
    ));
    for i in 0..6 {
        let mut bad = Fixture::default();
        match i {
            0 => {
                bad.nft = serde_json::from_str(
                    &NFT.replace("br-dkr-lan", "third")
                        .replace("br-dkr-gw-dir", "br-dkr-lan")
                        .replace("third", "br-dkr-gw-dir"),
                )
                .unwrap()
            }
            1 => bad.nft["nftables"]
                .as_array_mut()
                .unwrap()
                .retain(|v| v["rule"]["handle"] != 50),
            2 => bad.text = bad.text.replace("default_node 'n3'", "default_node ''"),
            3 => bad.side["inbounds"][1]["port"] = json!(10803),
            4 => bad.main["inbounds"][0]["listen"] = json!("127.0.0.1"),
            _ => bad.text = bad.text.replace("br-dkr-lan", "br-dkr-gw-dir"),
        }
        assert!(bad.build(&c).is_err(), "mutation {i}");
    }
}

#[test]
fn late_file_changes_and_secret_only_candidate_changes_block_handoff() {
    let f = Fixture::default();
    let c = choices(Bridges::Saved);
    assert!(matches!(
        f.with_main(&c, |count, file| {
            if count == 3 {
                file.stamp.0 += 1;
            }
        }),
        Err(Error::Changed)
    ));
    let p = f.proposal(c);
    assert!(matches!(
        p.finish(consent(), |c| {
            let mut record = f.build(c)?;
            record.candidate.subscriptions[0].url = "https://new.invalid/path".into();
            Ok(record)
        }),
        Err(Error::Changed)
    ));
}

#[test]
fn reject_unsupported_probe_bytes_before_confirming() {
    for invalid in ["#", "\\", "\"", " ", "°"] {
        let mut c = choices(Bridges::Saved);
        c.health.as_mut().unwrap().probe = Some(format!("https://test.invalid/{invalid}x").into());
        assert!(matches!(Fixture::default().build(&c), Err(Error::Health)));
    }
}

#[test]
fn interleaved_bridge_groups_are_ambiguous_even_if_first_rules_match() {
    for (a, b) in [(49, 55), (50, 56), (52, 58), (48, 54), (44, 56)] {
        let mut f = Fixture::default();
        let rows = f.nft["nftables"].as_array_mut().unwrap();
        let index = |h: u64| rows.iter().position(|v| v["rule"]["handle"] == h).unwrap();
        let pair = (index(a), index(b));
        rows.swap(pair.0, pair.1);
        assert!(
            matches!(f.build(&choices(Bridges::Effective)), Err(Error::Bridges)),
            "swap {a} and {b}"
        );
    }
}

#[test]
fn explicit_resolver_selection_retains_the_original_doh_and_saved_review() {
    let f = Fixture::default();
    let c = choices(Bridges::Saved);
    let p = f.proposal(c.clone());
    assert!(p.summary().warnings.contains(&"bridge_narrowed"));
    assert!(matches!(
        p.finish(
            Consent {
                reviewed: false,
                ..consent()
            },
            |_| panic!()
        ),
        Err(Error::Consent)
    ));
    for (selected, count) in [
        (Resolver::System, 0),
        (
            Resolver::Dnsmasq {
                local_doh: vec!["127.0.0.1:5053".parse().unwrap()],
            },
            1,
        ),
    ] {
        let p = f.proposal(c.clone());
        let approved = p
            .finish(
                Consent {
                    wider: false,
                    ..consent()
                },
                |c| f.build(c),
            )
            .unwrap();
        let mut d = approved.proposal.record.candidate;
        assert_eq!(select_dns(&mut d, selected), Ok(count));
        assert_eq!(d.default_dns, "local");
        assert_eq!(d.dns.len(), 2);
        assert!(matches!(d.dns[1].resolver, Resolver::Doh { .. }));
        assert_eq!(d.dns[1].id, "legacy");
        assert!(d.validate().is_ok());
    }
}

pub(crate) fn service_fixture(bridges: Bridges) -> (Proposal, Confirmed) {
    let f = Fixture::default();
    let mut stale = f.proposal(choices(bridges));
    // Exercise the real async failure path without consulting the test host.
    stale.expires = Duration::ZERO;
    let mut confirmed = f
        .proposal(choices(bridges))
        .finish(consent(), |c| f.build(c))
        .unwrap();
    confirmed.fixture = Some(|c| Fixture::default().build(c));
    (stale, confirmed)
}

#[test]
fn rechecking_approved_import_detects_private_drift_and_expiry() {
    let f = Fixture::default();
    let approve = || {
        f.proposal(choices(Bridges::Effective))
            .finish(consent(), |c| f.build(c))
            .unwrap()
    };
    let end = clock().unwrap() + Duration::from_secs(30);
    assert!(matches!(
        approve().recheck(Duration::ZERO, |_| panic!()),
        Err(Error::Expired)
    ));
    assert!(matches!(
        approve().recheck(end, |c| {
            let mut record = f.build(c)?;
            record.candidate.subscriptions[0].url = "https://secret.invalid/different".into();
            Ok(record)
        }),
        Err(Error::Changed)
    ));
    let changed = Fixture {
        text: UCI.replace("private-token", "changed"),
        ..Default::default()
    };
    assert!(matches!(
        approve().recheck(end, |c| changed.build(c)),
        Err(Error::Changed)
    ));
    assert!(approve().recheck(end, |c| f.build(c)).is_ok());
}
