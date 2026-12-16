use minos_core::{download::*, model::*};
use std::net::IpAddr;

const URL: &str = "https://Private.invalid:8443/path%2Fsecret?token=%2b+%20";
fn doc(url: &str) -> Document {
    let mut d = Document {
        revision: 3,
        ..Default::default()
    };
    let schedule = Schedule {
        check: true,
        automatic: false,
        weekday: Weekday::Daily,
        hour: 3,
        minute: 15,
        route: Route::Direct,
    };
    d.subscriptions.push(Subscription {
        id: "private-group".into(),
        url: url.into(),
        user_agent: Some("private-agent".into()),
        hwid: Some("0".into()),
        schedule: schedule.clone(),
        filter_mode: 0,
        include: vec![],
        exclude: vec![],
    });
    d.updates.push(Update {
        component: Component::Geoip,
        source: UpdateSource::Runetfreedom,
        schedule,
    });
    d
}
fn request(d: &Document) -> Result<Request<'_>, Error> {
    Request::subscription(d, "private-group", Headers::default())
}
#[test]
fn absolute_https_with_unambiguous_authority_and_target() {
    for url in [
        URL,
        "https://a.invalid",
        "https://a.invalid?x=1?2",
        "https://8.8.8.8:65535/",
        "https://[2606:4700:4700::1111]:443/a%3Fb",
    ] {
        assert!(request(&doc(url)).is_ok());
    }
    for url in [
        "http://a.invalid",
        "https:///path",
        "https://user@a.invalid/",
        "https://a.invalid#x",
        "https://a.invalid/a b",
        "https://a.invalid/a\rb",
        "https://a.invalid/%0a",
        "https://a.invalid/%",
        "https://a.invalid/%xy",
        "https://a.invalid/\\path",
        "https://a.invalid//other",
        "https://a.invalid:0",
        "https://a.invalid:00443",
        "https://a.invalid:65536",
        "https://a.invalid:",
        "https://a.invalid:443:444",
        "https://[::1]",
        "https://[::ffff:8.8.8.8]",
        "https://[fe80::1%25eth0]",
        "https://a.invalid./",
        "https://localhost",
        "https://0177.0.0.1",
        "https://0x7f.1",
        "https://0x7f000001",
        "https://127.1",
        "https://1.2.3.0xf",
        "https://2130706433",
        "https://bad-.invalid",
        "https://192.0.2.1/",
        "https://a.invalid/é",
        "https://a.invalid/<",
    ] {
        assert!(request(&doc(url)).is_err());
    }
}
#[test]
fn only_approved_https_origins() {
    let d = doc(URL);
    let r = request(&d).unwrap();
    r.check_redirects(&["/path%2B?x=1", "https://PRIVATE.invalid:8443/second"])
        .unwrap();
    for to in [
        "//other.invalid",
        "https://private.invalid:443/",
        "http://private.invalid:8443/",
        "../other",
        "?a=1",
        "https://other.invalid:8443",
        "/broken%",
        "/x#fragment",
        URL,
    ] {
        assert!(r.check_redirects(&[to]).is_err());
    }
    assert!(r.check_redirects(&["/a", "/b", "/a"]).is_err());
    assert!(r
        .check_redirects(&["/1", "/2", "/3", "/4", "/5", "/6"])
        .is_err());
    let u = Request::update(&d, Component::Geoip, URL, &["https://approved.invalid:443"]).unwrap();
    u.check_redirects(&["https://approved.invalid/db", "/new"])
        .unwrap();
    for to in [
        "https://approved.invalid:8443/",
        "https://approved.invalid.other.invalid",
        "https://really.invalid/",
    ] {
        assert!(u.check_redirects(&[to]).is_err());
    }
    assert!(Request::update(
        &d,
        Component::Geoip,
        URL,
        &["https://approved.invalid/path"]
    )
    .is_err());
    assert!(Request::update(&d, Component::Xray, URL, &[]).is_err());
    let diagnostic = format!("{r:?}{u:?}");
    for s in ["private", "Private", "approved", "secret", "token", "8443"] {
        assert!(!diagnostic.contains(s));
    }
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn check(d: &Document, r: &Request<'_>, route: &Route, answers: &[IpAddr]) -> Result<(), Error> {
    r.check_answers(
        Evidence {
            source: d,
            route,
            local: &[ip("8.8.4.4")],
            excluded: &[
                "9.9.9.0/24".parse().unwrap(),
                "2606:4700:abcd::/48".parse().unwrap(),
            ],
        },
        answers,
    )
}
#[test]
fn reject_entire_mixed_answer_and_local_destinations() {
    let d = doc(URL);
    let r = request(&d).unwrap();
    let good = ip("8.8.8.8");
    let direct = Route::Direct;
    check(&d, &r, &direct, &[good, ip("2606:4700:4700::1111")]).unwrap();
    for addr in [
        "0.1.1.1",
        "10.0.0.1",
        "100.127.1.1",
        "127.0.0.1",
        "169.254.1.2",
        "172.31.0.4",
        "192.0.0.9",
        "192.0.2.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.88.99.2",
        "192.168.3.1",
        "192.175.48.1",
        "198.19.1.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "64:ff9b:1::",
        "100::1",
        "2001:1::1",
        "2001:1ff::1",
        "2001:db8::1",
        "2002::1",
        "2620:4f:8000::1",
        "3fff:fff::1",
        "5f00::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "8.8.4.4",
        "9.9.9.9",
        "2606:4700:abcd::1",
    ] {
        assert_eq!(
            check(&d, &r, &direct, &[good, ip(addr)]),
            Err(Error::Address)
        );
    }
    assert!(check(&d, &r, &direct, &[]).is_err());
    assert!(check(&d, &r, &direct, &[good; 65]).is_err());
    for (url, ok) in [
        ("https://8.8.4.4", false),
        ("https://9.9.9.1", false),
        ("https://[2606:4700:4700::1111]", true),
    ] {
        let d = doc(url);
        let r = request(&d).unwrap();
        assert_eq!(check(&d, &r, &direct, &[]).is_ok(), ok);
        assert!(check(&d, &r, &direct, &[good]).is_err());
    }
}
#[test]
fn exact_snapshot_and_selected_route_required() {
    let mut d = doc(URL);
    d.nodes.push(Node {
        id: "chosen".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "proxy.invalid".into(),
            port: 1080,
            auth: None,
        },
    });
    d.subscriptions[0].schedule.route = Route::Node("chosen".into());
    let r = request(&d).unwrap();
    let a = [ip("8.8.8.8")];
    let route = &d.subscriptions[0].schedule.route;
    check(&d, &r, route, &a).unwrap();
    assert_eq!(check(&d, &r, &Route::Direct, &a), Err(Error::Route));
    assert_eq!(
        check(&d, &r, &Route::Node("other".into()), &a),
        Err(Error::Route)
    );
    let mut second = d.clone();
    second.subscriptions[0].url = "https://other.invalid".into();
    assert_eq!(check(&second, &r, route, &a), Err(Error::Source));
    d.nodes[0].settings = NodeSettings::Shunt {
        profile: "main".into(),
    };
    assert!(request(&d).is_err());
    for route in [Route::Block, Route::Profile("main".into()), Route::Default] {
        d.subscriptions[0].schedule.route = route;
        assert!(request(&d).is_err());
    }
}
#[test]
fn require_explicit_header_evidence() {
    let mut d = doc(URL);
    for ua in [
        "passwall2",
        " private",
        "private ",
        "private\r\nX-Secret: true",
        "привет",
    ] {
        d.subscriptions[0].user_agent = Some(ua.into());
        assert!(request(&d).is_err());
    }
    d.subscriptions[0].user_agent = Some("passwall2".into());
    let headers = Headers {
        passwall_version: Some("26.12.1-1"),
        ..Default::default()
    };
    Request::subscription(&d, "private-group", headers).unwrap();
    d.subscriptions[0].user_agent = None;
    for hwid in ["1", "private-id"] {
        d.subscriptions[0].hwid = Some(hwid.into());
        assert!(request(&d).is_err());
        let approved = |origin| Headers {
            hardware: Hardware::Literal { origin },
            ..Default::default()
        };
        assert!(
            Request::subscription(&d, "private-group", approved("https://private.invalid"))
                .is_err()
        );
        assert_eq!(
            Request::subscription(
                &d,
                "private-group",
                approved("https://private.invalid:8443")
            )
            .is_ok(),
            hwid != "1"
        );
    }
}

#[test]
fn site_inventory_must_cover_equivalent_addresses() {
    let d = doc(URL);
    let r = request(&d).unwrap();
    let allowed = [ip("8.8.8.8")];
    let local = [ip("::ffff:8.8.8.8")];
    let other = [ip("1.1.1.1")];
    let networks = ["::ffff:8.8.8.0/120".parse().unwrap()];
    for (local, excluded) in [
        (&other[..], &networks[..]),
        (&other[..], &["::/0".parse().unwrap()][..]),
        (&local[..], &["9.9.9.0/24".parse().unwrap()][..]),
        (&[][..], &networks[..]),
        (&other[..], &[][..]),
    ] {
        let evidence = Evidence {
            source: &d,
            route: &Route::Direct,
            local,
            excluded,
        };
        assert_eq!(r.check_answers(evidence, &allowed), Err(Error::Address));
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
mod exchange {
    use super::*;
    use minos_core::download::Transport;
    use std::{net::SocketAddr, time::Duration};
    use tokio::{net::TcpStream, time::Instant};

    struct Lab<'a> {
        source: &'a Document,
        mode: &'a str,
        resolutions: usize,
        dials: usize,
    }
    impl Transport for Lab<'_> {
        fn evidence(&self) -> Evidence<'_> {
            static NETWORK: std::sync::LazyLock<ipnet::IpNet> =
                std::sync::LazyLock::new(|| "192.168.0.0/16".parse().unwrap());
            Evidence {
                source: self.source,
                route: if self.mode == "stale" && self.dials > 0 {
                    &Route::Block
                } else {
                    &self.source.subscriptions[0].schedule.route
                },
                local: if self.mode == "no-inventory" {
                    &[]
                } else {
                    &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
                },
                excluded: std::slice::from_ref(&NETWORK),
            }
        }
        fn time_verified(&self) -> bool {
            self.mode != "clock"
        }
        async fn resolve(&mut self, host: &str, _deadline: Instant) -> Result<Vec<IpAddr>, Error> {
            assert!(matches!(host, "lab.invalid" | "wrong.invalid"));
            self.resolutions += 1;
            if self.mode == "dns-stall" {
                std::future::pending::<()>().await;
            }
            Ok(vec![ip("8.8.8.8")])
        }
        async fn dial(
            &mut self,
            target: SocketAddr,
            _deadline: Instant,
        ) -> Result<TcpStream, Error> {
            assert!(target.ip() == ip("8.8.8.8"));
            self.dials += 1;
            if self.mode == "dial-stall" {
                std::future::pending::<()>().await;
            }
            if self.mode == "fail" {
                return Err(Error::Transport);
            }
            TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, target.port()))
                .await
                .map_err(|_| Error::Transport)
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn trust_and_absolute_callback_budget() {
        assert!(Client::test_roots(b"").is_err());
        assert!(Client::test_roots(b"not PEM").is_err());
        let client = Client::system().unwrap();
        let d = doc("https://lab.invalid");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (mode, err, counts) in [
            ("clock", Error::Time, (0, 0)),
            ("no-inventory", Error::Address, (0, 0)),
            ("dns-stall", Error::Timeout, (1, 0)),
            ("dial-stall", Error::Timeout, (1, 1)),
            ("fail", Error::Transport, (1, 1)),
        ] {
            let mut lab = Lab {
                source: &d,
                mode,
                resolutions: 0,
                dials: 0,
            };
            let result = runtime.block_on(client.fetch(
                request(&d).unwrap(),
                &mut lab,
                Duration::from_millis(100),
            ));
            assert_eq!(result.unwrap_err(), err);
            assert_eq!((lab.resolutions, lab.dials), counts);
        }
    }

    #[test]
    #[ignore = "lab/test_download.py inside unshare -n"]
    #[cfg(debug_assertions)]
    fn isolated_download() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        assert_ne!(std::fs::metadata("/proc/self").unwrap().uid(), 0);
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let (control, roots) = input.split_once('\n').unwrap();
        let args = control.split_whitespace().collect::<Vec<_>>();
        let [mode, port, want] = args.as_slice() else {
            panic!()
        };
        let port = port.parse::<u16>().unwrap();
        let name = if *mode == "wrong" {
            "wrong.invalid"
        } else {
            "lab.invalid"
        };
        let url = format!("https://{name}:{port}/{mode}%2F?x=%2b+%20");
        let d = doc(&url);
        let job = if *mode == "database" {
            Request::update(&d, Component::Geoip, &url, &[]).unwrap()
        } else {
            request(&d).unwrap()
        };
        let mut lab = Lab {
            source: &d,
            mode,
            resolutions: 0,
            dials: 0,
        };
        let client = Client::test_roots(roots.as_bytes()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let t = std::time::Instant::now();
        let result = rt.block_on(client.fetch(job, &mut lab, Duration::from_millis(900)));
        if *want == "ok" {
            let body = result.unwrap();
            assert_eq!(body.revision(), d.revision);
            assert_eq!(body.len(), if *mode == "database" { 4 << 20 } else { 9 });
            assert!(!body.is_empty());
            assert_eq!(format!("{body:?}"), "Artifact([redacted])");
        } else {
            let error = result.unwrap_err();
            if *want != "error" {
                assert_eq!(format!("{error:?}"), *want);
            }
        }
        assert!(t.elapsed() < Duration::from_millis(1800));
        let hops = match *mode {
            "redirect" | "slowchain" => 2,
            "wire" => 4,
            _ => 1,
        };
        assert_eq!((lab.resolutions, lab.dials), (hops, hops));
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
mod pinned {
    // The transport has two process-wide permits. The exchange tests can
    // occupy one. Serialize these cases so they exercise path validation
    // even when the test runner starts every case at once.
    static PATH_CASE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    use super::*;
    use minos_core::{store::Store, transit::Policy};
    use std::{net::SocketAddr, path::PathBuf, time::Duration};
    use tokio::time::Instant;

    struct RouteLab<'a> {
        source: &'a Document,
        policy: Policy,
        mode: &'a str,
        socks: Option<SocketAddr>,
        answer: IpAddr,
        lookups: usize,
        stale: std::rc::Rc<std::cell::Cell<bool>>,
    }
    impl Controller for RouteLab<'_> {
        fn lease(&self) -> Result<Lease<'_>, Error> {
            static NETWORK: std::sync::LazyLock<ipnet::IpNet> =
                std::sync::LazyLock::new(|| "192.168.0.0/16".parse().unwrap());
            let path = match self.socks {
                Some(listener) => Path::Socks {
                    node: "selected",
                    listener,
                },
                None => Path::Direct(&self.policy),
            };
            Ok(Lease {
                evidence: Evidence {
                    source: self.source,
                    route: &self.source.subscriptions[0].schedule.route,
                    local: &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                    excluded: std::slice::from_ref(&NETWORK),
                },
                epoch: if self.stale.get() { 2 } else { 1 },
                time_verified: true,
                path,
            })
        }
        async fn resolve(&mut self, host: &str, _deadline: Instant) -> Result<Vec<IpAddr>, Error> {
            assert!(host == "lab.invalid");
            self.lookups += 1;
            if self.mode == "stale" {
                self.stale.set(true);
            }
            if self.mode == "dns" {
                return Err(Error::Transport);
            }
            Ok(vec![self.answer])
        }
    }
    fn controller<'a>(source: &'a Document, mode: &'a str) -> RouteLab<'a> {
        RouteLab {
            source,
            mode,
            policy: Policy::default(),
            socks: None,
            answer: ip("8.8.8.8"),
            lookups: 0,
            stale: Default::default(),
        }
    }
    fn configured(port: u16, proxy: bool) -> Document {
        let mut d = doc(&format!("https://lab.invalid:{port}/private-token"));
        d.subscriptions[0].schedule.automatic = true;
        if proxy {
            d.nodes.push(Node {
                id: "selected".into(),
                subscription: None,
                settings: NodeSettings::Socks {
                    host: "selected.invalid".into(),
                    port: 8080,
                    auth: None,
                },
            });
            d.subscriptions[0].schedule.route = Route::Node("selected".into());
        }
        d
    }
    struct Scratch(PathBuf);
    impl Scratch {
        fn init(d: Document, label: &str) -> (Self, Store) {
            let path = PathBuf::from(format!(
                "/tmp/minos-download-{}-{label}",
                std::process::id()
            ));
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            let mut store = Store::open_for_test(&path).unwrap();
            let r = store.stage(d, 0).unwrap();
            store.confirm(r).unwrap();
            (Self(path), store)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "lab/test_download.py in unshare -n"]
    async fn isolated_routes() {
        use std::{io::Read, os::unix::fs::MetadataExt};
        assert_ne!(std::fs::metadata("/proc/self").unwrap().uid(), 0);
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let (mode, ca) = input.split_once('\n').unwrap();
        let proxy = !matches!(mode, "direct4" | "direct6" | "unmarked");
        let v6 = matches!(mode, "direct6" | "socks6");
        let (_tmp, mut store) = Scratch::init(configured(17943, proxy), "isolated");
        let source = store.load().unwrap();
        let mut c = controller(&source, mode);
        let stale = c.stale.clone();
        if v6 {
            c.answer = ip("2606:4700:4700::1111");
        }
        if proxy {
            c.socks = Some(
                if v6 { "[::1]:17944" } else { "127.0.0.1:17944" }
                    .parse()
                    .unwrap(),
            );
        }
        let client = Client::test_roots(ca.as_bytes()).unwrap();
        let result = client
            .subscription(
                request(&source).unwrap(),
                &mut store,
                &mut c,
                Duration::from_secs(1),
            )
            .await;
        let action = match result {
            Err(e) => Err(e),
            Ok(review) => {
                assert_eq!(review.changes().added, 1);
                assert_eq!(review.candidate().revision, 2);
                let grant = match mode {
                    "check" => Grant::CheckOnly,
                    "denied" => Grant::Automatic {
                        accepted_insecure: &["unrelated"],
                    },
                    "socks6" => Grant::Reviewed {
                        accepted_insecure: &[],
                        allow_rotation: false,
                        allow_random: false,
                        allow_removals: false,
                    },
                    _ => Grant::Automatic {
                        accepted_insecure: &[],
                    },
                };
                if mode == "stale-review" {
                    stale.set(true);
                }
                review.stage(grant, |candidate, deadline| {
                    assert!(!matches!(mode, "check" | "denied" | "stale-review"));
                    assert_eq!(candidate.revision, 2);
                    if mode == "stale-stage" {
                        stale.set(true);
                    }
                    if mode == "expired" {
                        std::thread::sleep(
                            deadline.saturating_duration_since(Instant::now())
                                + Duration::from_millis(5),
                        );
                    }
                    mode != "preflight"
                })
            }
        };
        let expected = match mode {
            "direct4" | "direct6" | "socks4" | "socks6" => Ok(Some(2)),
            "check" => Ok(None),
            "denied" => Err(Error::Denied),
            "preflight" => Err(Error::Preflight),
            "stall" | "expired" => Err(Error::Timeout),
            "malformed" => Err(Error::Invalid),
            "short" => Err(Error::Framing),
            "closed" => Err(Error::Transport),
            _ => Err(Error::Route),
        };
        assert_eq!(action, expected);
        assert_eq!(c.lookups, 1);
        assert_eq!(
            store.load().unwrap().revision,
            if expected == Ok(Some(2)) { 2 } else { 1 }
        );
        drop(store);
        let mut reopened = Store::open_for_test(&_tmp.0).unwrap();
        assert_eq!(reopened.load().unwrap().revision, 1);
        let next = reopened.stage(source, 1).unwrap();
        assert_eq!(next, if expected == Ok(Some(2)) { 3 } else { 2 });
    }
    #[tokio::test]
    async fn dedicated_proxy_cannot_overlap_user_listeners() {
        let _case = PATH_CASE.lock().await;
        let client = Client::system().unwrap();
        for (bind, listener, blocked) in [
            ("127.0.0.1", "127.0.0.1:10800", true),
            ("::ffff:127.0.0.1", "127.0.0.1:10800", true),
            ("::", "127.0.0.1:10800", true),
            ("0.0.0.0", "[::1]:10800", true),
            ("::1", "[::1]:10800", true),
            ("::1", "127.0.0.1:10800", false),
            ("127.0.0.1", "127.0.0.1:10801", false),
            ("192.168.3.1", "127.0.0.1:10800", false),
        ] {
            let mut d = configured(443, true);
            d.listeners[0].bind = ip(bind);
            d.listeners[0].route = Route::Node("selected".into());
            let mut c = controller(&d, "dns");
            c.socks = Some(listener.parse().unwrap());
            let result = client
                .download(request(&d).unwrap(), &mut c, Duration::from_secs(3))
                .await;
            assert_eq!(
                result.unwrap_err(),
                if blocked {
                    Error::Route
                } else {
                    Error::Transport
                }
            );
            assert_eq!(c.lookups, usize::from(!blocked));
        }
    }
    #[tokio::test]
    async fn stale_or_invalid_paths_never_reach_a_socket() {
        let _case = PATH_CASE.lock().await;
        let client = Client::system().unwrap();
        let direct = configured(443, false);
        let proxied = configured(443, true);
        for (d, mode, socks, n) in [
            (&direct, "badmark", None, 0),
            (&direct, "stale", None, 1),
            (&direct, "dns", None, 1),
            (&proxied, "missing", None, 0),
            (&proxied, "remote", Some("192.0.2.1:8080"), 0),
            (&proxied, "zero", Some("[::1]:0"), 0),
            (&direct, "proxy", Some("127.0.0.1:1080"), 0),
        ] {
            let mut c = controller(d, mode);
            c.socks = socks.map(|s| s.parse().unwrap());
            if mode == "badmark" {
                c.policy.socket = c.policy.trusted;
            }
            let result = client
                .download(request(d).unwrap(), &mut c, Duration::from_secs(3))
                .await;
            assert_eq!(
                result.unwrap_err(),
                if mode == "dns" {
                    Error::Transport
                } else {
                    Error::Route
                }
            );
            assert_eq!(c.lookups, n);
        }
    }
    #[tokio::test]
    async fn stale_pending_or_update_jobs_cannot_download_a_subscription() {
        let _case = PATH_CASE.lock().await;
        let client = Client::system().unwrap();
        let (_tmp, mut store) = Scratch::init(configured(443, false), "conflict");
        let d = store.load().unwrap();
        let mut forged = d.clone();

        forged.subscriptions[0].hwid = None;
        for (job, owner) in [
            (request(&forged).unwrap(), &forged),
            (
                Request::update(&d, Component::Geoip, "https://lab.invalid", &[]).unwrap(),
                &d,
            ),
        ] {
            let mut c = controller(owner, "dns");
            assert!(client
                .subscription(job, &mut store, &mut c, Duration::from_secs(3))
                .await
                .is_err());
            assert_eq!(c.lookups, 0);
        }
        let pending = store.stage(d.clone(), d.revision).unwrap();
        let mut c = controller(&d, "dns");
        assert!(client
            .subscription(
                request(&d).unwrap(),
                &mut store,
                &mut c,
                Duration::from_secs(3)
            )
            .await
            .is_err());
        assert_eq!(c.lookups, 0);
        assert_eq!(store.load().unwrap().revision, pending);
    }
}
