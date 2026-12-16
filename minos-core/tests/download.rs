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
