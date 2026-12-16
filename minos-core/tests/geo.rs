use minos_core::{
    geo::{validate, Error},
    model::{Alternative, Destination, Document, Domain, Rule, Selector, Transport},
};
fn var(mut value: u64) -> Vec<u8> {
    let mut result = Vec::new();
    while value >= 128 {
        result.push(value as u8 | 128);
        value >>= 7;
    }
    result.push(value as u8);
    result
}
fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    [vec![tag * 8 + 2], var(value.len() as u64), value.to_vec()].concat()
}
fn entry(name: &[u8], records: &[&[u8]]) -> Vec<u8> {
    let mut data = field(1, name);
    for record in records {
        data.extend(field(2, record));
    }
    field(1, &data)
}
fn site(kind: u8, name: &[u8]) -> Vec<u8> {
    [vec![8, kind], field(2, name)].concat()
}
fn attr(key: &[u8], value: &[u8]) -> Vec<u8> {
    field(3, &[field(1, key), value.to_vec()].concat())
}
fn ip() -> Vec<u8> {
    entry(
        b"LOCAL",
        &[
            &[field(1, &[192, 0, 2, 0]), vec![16, 24]].concat(),
            &[
                vec![16, 32],
                field(1, &[0x20, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ]
            .concat(),
        ],
    )
}
fn sites() -> Vec<u8> {
    entry(
        b"SAMPLE",
        &[
            &field(2, b"keyword"),
            &site(1, br"^sub[0-9]+\.invalid$"),
            &site(2, b"sample.invalid"),
            &[
                site(3, b"only.invalid"),
                attr(b"first", &[16, 1]),
                attr(b"second", &[24, 7]),
            ]
            .concat(),
        ],
    )
}
fn configured(ip: &str, domain: &str, exclude: &str) -> Document {
    let mut d = Document::default();
    d.rules.push(Rule {
        id: "one".into(),
        alternatives: vec![Alternative {
            selector: Selector {
                sources: vec![],
                ports: vec![],
                transport: Transport::Both,
                bridge: None,
            },
            domains: vec![Domain::Geosite(domain.into())],
            exclude_domains: vec![Domain::Geosite(exclude.into())],
            ips: vec![Destination::Geoip(ip.into())],
            protocols: vec![],
        }],
    });
    d
}
#[test]
fn validate_original_pair_and_all_rule_evidence() {
    let d = configured("local", "sample@FIRST@second", "SaMpLe");
    let summary = validate(&d, &ip(), &sites()).unwrap();
    assert_eq!((summary.geoip.categories, summary.geoip.records), (1, 2));
    assert_eq!(
        (summary.geosite.categories, summary.geosite.records),
        (1, 4)
    );
    let out = format!("{summary:?} {}", serde_json::to_string(&summary).unwrap());
    for private in ["SAMPLE", "first", "second", "invalid", "local"] {
        assert!(!out.contains(private));
    }
    for bad in [
        configured("other", "sample", "sample"),
        configured("local", "absent", "sample"),
        configured("local", "sample", "other"),
        configured("local", "sample@second@unknown", "sample"),
        configured("local", "sample", "sample@missing"),
    ] {
        assert_eq!(validate(&bad, &ip(), &sites()), Err(Error::Missing));
    }
    let split = entry(
        b"SAMPLE",
        &[
            &[site(2, b"one.invalid"), attr(b"first", &[16, 1])].concat(),
            &[site(2, b"two.invalid"), attr(b"second", &[16, 1])].concat(),
        ],
    );
    assert_eq!(validate(&d, &ip(), &split), Err(Error::Missing));
}
#[test]
fn xray_uses_attribute_presence_and_exact_stored_keys() {
    let d = configured("LOCAL", "sample@FIRST", "sample");
    for value in [
        &[][..],
        &[16, 0],
        &[16, 1],
        &[24, 0],
        &[24, 10],
        &[24, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1],
    ] {
        let data = entry(
            b"SAMPLE",
            &[&[site(2, b"example.invalid"), attr(b"first", value)].concat()],
        );
        assert!(validate(&d, &ip(), &data).is_ok());
    }
    let data = entry(
        b"SAMPLE",
        &[&[site(2, b"example.invalid"), attr(b"FIRST", &[16, 1])].concat()],
    );
    assert!(validate(&d, &ip(), &data).is_err());
    assert!(validate(&d, &ip(), &entry(b"sample", &[&site(3, b"host")])).is_err());
}
#[test]
fn reject_tails_ambiguous_names_and_hidden_corruption() {
    let d = Document::default();
    for extra in [
        vec![0],
        vec![10, 127],
        vec![10, 128],
        vec![0x8a, 0],
        vec![10, 0x80, 0],
        vec![255; 16],
        vec![18, 0],
        vec![8, 1],
    ] {
        assert!(validate(&d, &[ip(), extra.clone()].concat(), &sites()).is_err());
        assert!(validate(&d, &ip(), &[sites(), extra].concat()).is_err());
    }
    for bad in [
        vec![],
        entry(b"EMPTY", &[]),
        entry(b"", &[&site(2, b"a")]),
        entry(b"x/y", &[&site(2, b"a")]),
        entry(b"a@b", &[&site(2, b"a")]),
        entry(&[0xff], &[&site(2, b"a")]),
        field(
            1,
            &[field(1, b"ONE"), field(1, b"TWO"), field(2, &site(2, b"a"))].concat(),
        ),
        [sites(), entry(b"sample", &[&site(3, b"host")])].concat(),
        [sites(), entry(b"UNUSED", &[&[8, 2, 18, 3, 65]])].concat(),
    ] {
        assert!(validate(&d, &ip(), &bad).is_err());
    }
    for i in 0..sites().len() {
        assert!(validate(&d, &ip(), &sites()[..i]).is_err());
    }
    for i in 0..ip().len() {
        assert!(validate(&d, &ip()[..i], &sites()).is_err());
    }
}
#[test]
fn reject_malformed_domain_records_and_attributes() {
    let good = site(2, b"ok.invalid");
    for bad in [
        vec![],
        vec![8, 2],
        site(4, b"test"),
        site(0, b""),
        site(1, b"["),
        site(1, b"a{1001}"),
        site(2, b"bad..invalid"),
        site(3, b"bad name"),
        site(0, b"bad\nname"),
        site(2, &[255]),
        [good.clone(), vec![8, 2]].concat(),
        [good.clone(), field(2, b"second")].concat(),
        [good.clone(), vec![32, 1]].concat(),
        [good.clone(), field(3, &[])].concat(),
        [good.clone(), attr(b"a", &[16, 2])].concat(),
        [good.clone(), attr(b"a", &[16, 1, 24, 1])].concat(),
        [good.clone(), attr(b"a", &[24, 1, 24, 1])].concat(),
        [good.clone(), attr(b"a", &[24, 0x80, 0])].concat(),
        [
            good.clone(),
            attr(b"a", &[24, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2]),
        ]
        .concat(),
        [good.clone(), attr(b"a", &field(1, b"b"))].concat(),
        [good.clone(), attr(b"a", &[16, 1]), attr(b"A", &[16, 1])].concat(),
        [good.clone(), attr(b"bad@key", &[16, 1])].concat(),
    ] {
        assert!(validate(&Document::default(), &ip(), &entry(b"TEST", &[&bad])).is_err());
    }
}
#[test]
fn cidr_fields_and_lengths() {
    let d = Document::default();
    for bad in [
        vec![],
        vec![16, 0],
        field(1, &[0; 5]),
        field(1, &[0; 15]),
        [field(1, &[0; 4]), vec![16, 33]].concat(),
        [field(1, &[0; 16]), vec![16, 129, 1]].concat(),
        [field(1, &[1; 4]), vec![16, 31]].concat(),
        [field(1, &[1; 16]), vec![16, 127]].concat(),
        [field(1, &[0; 4]), field(1, &[0; 4])].concat(),
        [field(1, &[0; 4]), vec![16, 0, 16, 0]].concat(),
        [field(1, &[0; 4]), vec![16, 128, 0]].concat(),
    ] {
        assert!(validate(&d, &entry(b"TEST", &[&bad]), &sites()).is_err());
    }
    let record = field(1, &[0; 16]);
    let reversed = field(1, &[field(2, &record), field(1, b"X@Y")].concat());
    assert!(validate(&d, &reversed, &sites()).is_err());
    assert!(validate(
        &d,
        &entry(b"X@Y", &[&record]),
        &entry(b"ANY!X", &[&site(2, b"a")])
    )
    .is_ok());
    assert!(validate(&d, &entry(b"local", &[&record]), &sites()).is_err());
    assert!(validate(
        &d,
        &field(
            1,
            &[field(1, b"X"), field(2, &record), vec![24, 1]].concat()
        ),
        &sites()
    )
    .is_err());
}
#[test]
fn bound_rosters_records_and_regex_work() {
    let d = Document::default();
    assert!(validate(&d, &[ip(), ip()].concat(), &sites()).is_err());
    assert!(validate(&d, &ip(), &[sites(), sites()].concat()).is_err());
    let mut groups = Vec::new();
    for i in 0..8192 {
        groups.extend(entry(format!("GROUP{i}").as_bytes(), &[&site(2, b"x")]));
    }
    assert_eq!(
        validate(&d, &ip(), &groups).unwrap().geosite.categories,
        8192
    );
    groups.extend(sites());
    assert_eq!(validate(&d, &ip(), &groups), Err(Error::Limit));
    let mut record = site(2, b"x");
    for i in 0..17 {
        record.extend(attr(format!("key{i}").as_bytes(), &[]));
    }
    assert_eq!(
        validate(&d, &ip(), &entry(b"GROUP", &[&record])),
        Err(Error::Limit)
    );
    let regex = field(2, &site(1, b"a"));
    let many = field(1, &[field(1, b"LOTS"), regex.repeat(8193)].concat());
    assert_eq!(validate(&d, &ip(), &many), Err(Error::Limit));
    let large = vec![0; (32 << 20) + 1];
    assert_eq!(validate(&d, &large, &sites()), Err(Error::Limit));
    assert_eq!(validate(&d, &ip(), &large), Err(Error::Limit));
}

#[test]
fn repeated_configured_selectors_share_attribute_evidence() {
    let mut d = configured("LOCAL", "sample@first", "sample");
    d.rules[0].alternatives[0].domains = vec![Domain::Geosite("sample@first".into()); 4096];
    let last = [site(3, b"only.invalid"), attr(b"first", &[])].concat();
    let data = field(
        1,
        &[
            field(1, b"SAMPLE"),
            field(2, &site(3, b"other.invalid")).repeat(2048),
            field(2, &last),
        ]
        .concat(),
    );
    assert!(validate(&d, &ip(), &data).is_ok());
}

#[test]
fn large_deterministic_corpus_and_hostile_lengths() {
    let mut raw = field(1, b"MANY");
    for id in 0..100_000 {
        raw.extend(field(2, &site(2, format!("d{id}.invalid").as_bytes())));
    }
    assert_eq!(
        validate(&Document::default(), &ip(), &field(1, &raw))
            .unwrap()
            .geosite
            .records,
        100_000
    );
    for n in [u64::MAX, u32::MAX as u64, 1 << 32, 1 << 63] {
        assert!(validate(&Document::default(), &ip(), &[vec![10], var(n)].concat()).is_err());
    }
}
#[test]
#[ignore = "offline distribution example"]
fn offline_distribution() {
    let root = std::path::PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist");
    let ip = std::fs::read(root.join("geoip.dat")).unwrap();
    let site = std::fs::read(root.join("geosite.dat")).unwrap();
    let summary = validate(&Document::default(), &ip, &site).unwrap();
    assert!(summary.geoip.categories > 0 && summary.geosite.categories > 0);
}

#[cfg(all(target_os = "linux", debug_assertions))]
mod exchange {
    use super::*;
    use minos_core::{
        download::{Client, Controller, Error as DownloadError, Evidence, Lease, Path},
        geo::{self, Check, Grant, Job},
        model::{Component, Node, NodeSettings, Route, Schedule, Update, UpdateSource, Weekday},
    };
    use std::{
        cell::Cell,
        io::Read,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        os::unix::fs::MetadataExt,
        time::Duration,
    };
    use tokio::time::Instant;

    struct Lab<'a> {
        doc: &'a Document,
        index: usize,
        port: u16,
        epoch: &'a Cell<u64>,
    }
    impl Controller for Lab<'_> {
        fn lease(&self) -> Result<Lease<'_>, DownloadError> {
            static NETWORK: std::sync::LazyLock<ipnet::IpNet> =
                std::sync::LazyLock::new(|| "192.168.0.0/16".parse().unwrap());
            let route = &self.doc.updates[self.index].schedule.route;
            let Route::Node(node) = route else { panic!() };
            Ok(Lease {
                evidence: Evidence {
                    source: self.doc,
                    route,
                    local: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    excluded: std::slice::from_ref(&NETWORK),
                },
                epoch: self.epoch.get(),
                time_verified: true,
                path: Path::Socks {
                    node,
                    listener: SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
                },
            })
        }
        async fn resolve(
            &mut self,
            host: &str,
            _deadline: Instant,
        ) -> Result<Vec<IpAddr>, DownloadError> {
            assert!(matches!(
                host,
                "api.github.com" | "github.com" | "release-assets.githubusercontent.com"
            ));
            Ok(vec![IpAddr::from([11, 12, 13, 14])])
        }
    }

    #[test]
    #[ignore = "lab/test_geo.py under unshare -n"]
    fn isolated_geo() {
        assert_ne!(std::fs::metadata("/proc/self").unwrap().uid(), 0);
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let (control, roots) = input.split_once('\n').unwrap();
        let fields: Vec<_> = control.split_whitespace().collect();
        let mode = fields[0];
        let client = Client::test_roots(roots.as_bytes()).unwrap();
        let mut doc = Document::default();
        for (i, component) in [Component::Geoip, Component::Geosite]
            .into_iter()
            .enumerate()
        {
            let id = format!("selected{i}");
            doc.nodes.push(Node {
                id: id.clone(),
                subscription: None,
                settings: NodeSettings::Socks {
                    host: "node.invalid".into(),
                    port: 443,
                    auth: None,
                },
            });
            doc.updates.push(Update {
                component,
                source: UpdateSource::Runetfreedom,
                schedule: Schedule {
                    check: mode != "disabled",
                    automatic: i == 0 || !matches!(mode, "review" | "manual-only" | "wrong-proof"),
                    weekday: Weekday::Daily,
                    hour: i as u8,
                    minute: 0,
                    route: Route::Node(id),
                },
            });
        }
        let mut store = (mode == "verify").then(|| {
            let path = std::path::PathBuf::from(std::env::var_os("MINOS_GEO_FIXTURES").unwrap())
                .join("paired-store");
            let mut store = minos_core::store::Store::open_for_test(&path).unwrap();
            doc.revision = store.stage(doc.clone(), 0).unwrap();
            store.confirm(doc.revision).unwrap();
            store
        });
        let epoch = Cell::new(1);
        let mut ip = Lab {
            doc: &doc,
            index: 0,
            port: fields[1].parse().unwrap(),
            epoch: &epoch,
        };
        let mut site = Lab {
            doc: &doc,
            index: 1,
            port: fields[2].parse().unwrap(),
            epoch: &epoch,
        };
        let tools = (mode == "verify").then(super::tool_checks::fixture_tools);
        let timeout = Duration::from_secs(if tools.is_some() { 20 } else { 3 });
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let other = doc.clone();
                let mut other_route = Lab {
                    doc: &other,
                    index: 1,
                    port: site.port,
                    epoch: &epoch,
                };
                let proof = match mode {
                    "different-doc" => Some(
                        geo::check(
                            &client,
                            &other,
                            Component::Geosite,
                            &mut other_route,
                            Check::Manual,
                            timeout,
                        )
                        .await
                        .unwrap(),
                    ),
                    "review" | "review-changed" | "upgrade" | "same" | "older" | "conflict" => {
                        Some(
                            geo::check(
                                &client,
                                &doc,
                                Component::Geosite,
                                &mut site,
                                Check::Manual,
                                timeout,
                            )
                            .await
                            .unwrap(),
                        )
                    }
                    "wrong-proof" => Some(
                        geo::check(
                            &client,
                            &doc,
                            Component::Geoip,
                            &mut ip,
                            Check::Scheduled,
                            timeout,
                        )
                        .await
                        .unwrap(),
                    ),
                    _ => None,
                };
                let grant = match mode {
                    "review" | "review-changed" | "wrong-proof" | "different-doc" => {
                        Grant::Reviewed(proof.as_ref().unwrap())
                    }
                    "check-only" => Grant::CheckOnly,
                    _ => Grant::Automatic,
                };
                let installed = if matches!(mode, "same" | "older" | "conflict" | "upgrade") {
                    Some(proof.as_ref().unwrap().release())
                } else {
                    None
                };
                let result = geo::download(
                    &client,
                    &doc,
                    Job {
                        controller: &mut ip,
                        grant: Grant::Automatic,
                    },
                    Job {
                        controller: &mut site,
                        grant,
                    },
                    installed,
                    timeout,
                )
                .await;
                match mode {
                    "ok" | "review" | "upgrade" => {
                        let pair = result.unwrap().unwrap();
                        assert_eq!(pair.release().tag(), "202612160935");
                        assert_eq!(pair.summary().geosite.records, 1);
                        pair.recheck().unwrap();
                        epoch.set(2);
                        assert!(pair.recheck().is_err());
                    }
                    "verify" => {
                        let verified = result
                            .unwrap()
                            .unwrap()
                            .verify(tools.as_ref().unwrap(), timeout)
                            .unwrap();
                        assert_eq!(verified.release().tag(), "202612160935");
                        assert_eq!(verified.summary().geosite.records, 1);
                        verified.recheck().unwrap();
                        let mut store = store.take().unwrap();
                        let tools = tools.as_ref().unwrap();
                        assert!(store.geo_current(tools, timeout).unwrap().is_none());
                        assert!(store.geo_stage(&verified, 1).is_err());
                        let trial = store.geo_stage(&verified, 0).unwrap().unwrap();
                        assert_eq!(trial.generation(), 1);
                        assert_eq!(trial.release(), verified.release());
                        assert!(trial.directory().join("geoip.dat").is_file());
                        assert!(trial.directory().join("geosite.dat").is_file());
                        assert!(store.geo_current(tools, timeout).unwrap().is_none());
                        assert!(store.geo_stage(&verified, 0).is_err());
                        trial.recheck().unwrap();
                        store.geo_confirm(&trial, &verified).unwrap();
                        assert!(store.geo_confirm(&trial, &verified).is_err());
                        assert!(store.geo_rollback(&trial).is_err());
                        assert!(store.geo_stage(&verified, 1).unwrap().is_none());
                        assert!(store.geo_restore(1, tools, timeout).is_err());
                        drop(store);
                        let path = std::path::PathBuf::from(
                            std::env::var_os("MINOS_GEO_FIXTURES").unwrap(),
                        )
                        .join("paired-store");
                        let store = minos_core::store::Store::open_for_test(&path).unwrap();
                        let cold = store.geo_current(tools, timeout).unwrap().unwrap();
                        assert_eq!(cold.directory(), trial.directory());
                        assert_eq!(cold.summary(), verified.summary());
                        epoch.set(2);
                        assert!(verified.recheck().is_err());
                    }
                    "same" => assert!(result.unwrap().is_none()),
                    _ => assert!(result.is_err()),
                }
            });
    }
}

#[cfg(target_os = "linux")]
mod tool_checks {
    use super::*;
    use minos_core::geo::{Query, Tools};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        time::Duration,
    };

    fn hash(file: &Path) -> [u8; 32] {
        Sha256::digest(fs::read(file).unwrap()).into()
    }

    #[cfg(debug_assertions)]
    pub(super) fn fixture_tools() -> Tools {
        let root = PathBuf::from(std::env::var_os("MINOS_GEO_FIXTURES").unwrap());
        let xray = root.join("xray");
        let view = root.join("geoview");
        Tools::new(&xray, hash(&xray), &view, hash(&view)).unwrap()
    }
    #[test]
    fn reject_missing_or_unapproved_tools() {
        let missing = Path::new("/no-such-tool");
        let binary = std::env::current_exe().unwrap();
        assert!(Tools::new(missing, [0; 32], &binary, [0; 32]).is_err());
        assert!(Tools::new(&binary, [0; 32], &binary, [0; 32]).is_err());
    }

    #[test]
    #[ignore = "isolated unprivileged binaries from lab/test_geo.py"]
    fn isolated_tools() {
        let root = PathBuf::from(std::env::var_os("MINOS_GEO_FIXTURES").unwrap());
        let xray = root.join("xray");
        let view = root.join("geoview");
        let xhash = hash(&xray);
        let vhash = hash(&view);
        let tools = Tools::new(&xray, xhash, &view, vhash).unwrap();
        let budget = Duration::from_secs(8);
        let ip = ip();
        let site = sites();
        let d = configured("LOCAL", "sample@first@second", "sample");
        let summary = tools.inspect(&d, &ip, &site, budget).unwrap();
        assert_eq!(summary.geosite.records, 4);
        tools
            .inspect(&Document::default(), &ip, &site, budget)
            .unwrap();
        assert!(tools
            .inspect(&d, &ip, &site[..site.len() - 1], budget)
            .is_err());
        assert!(tools.inspect(&d, &ip, &site, Duration::ZERO).is_err());
        for (selector, value, expected) in [
            ("sample", "private-keyword.invalid", true),
            ("sample", "sub7.invalid", true),
            ("sample", "sub.sample.invalid", true),
            ("sample", "only.invalid", true),
            ("sample", "sub.only.invalid", false),
            ("sample@FIRST@second", "only.invalid", true),
            ("sample@first", "sample.invalid", false),
            ("sample", "missing.invalid", false),
        ] {
            let query = Query::Domain { selector, value };
            assert_eq!(tools.lookup(&ip, &site, query, budget).unwrap(), expected);
        }
        for (addr, expected) in [
            ("192.0.2.1", true),
            ("192.0.3.1", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
        ] {
            assert_eq!(
                tools
                    .lookup(
                        &ip,
                        &site,
                        Query::Ip {
                            selector: "local",
                            value: addr.parse().unwrap()
                        },
                        budget
                    )
                    .unwrap(),
                expected
            );
        }
        for (selector, value) in [
            ("AMP", "secret.invalid"),
            ("sample", "*.invalid"),
            ("sample@missing", "only.invalid"),
            ("sample", "127.0.0.1"),
            ("sample\n", "host.invalid"),
        ] {
            assert!(tools
                .lookup(&ip, &site, Query::Domain { selector, value }, budget)
                .is_err());
        }
        for mode in ["wrong", "large", "stderr", "failure", "timeout", "edited"] {
            fs::write(root.join("mode"), mode).unwrap();
            let limit = if mode == "timeout" {
                Duration::from_millis(500)
            } else {
                budget
            };
            assert!(tools.inspect(&d, &ip, &site, limit).is_err(), "{mode}");
        }
        fs::write(root.join("mode"), "contention").unwrap();
        std::thread::scope(|scope| {
            let task = scope.spawn(|| tools.inspect(&d, &ip, &site, budget));
            let started = std::time::Instant::now();
            while !root.join("ready").exists() {
                assert!(started.elapsed() < budget && !task.is_finished());
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(tools.inspect(&d, &ip, &site, budget), Err(Error::Busy));
            fs::create_dir(root.join("release")).unwrap();
            assert_eq!(task.join().unwrap(), Err(Error::Tool));
        });
        fs::remove_file(root.join("mode")).unwrap();
        fs::set_permissions(&view, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(tools.inspect(&d, &ip, &site, budget).is_err());
        assert!(Tools::new(&xray, xhash, &view, vhash).is_err());
    }
}
