use minos_core::dns::syntax::*;

const PRIMARY: &str = "# auto-generated config file from /etc/config/dhcp
conf-file=/etc/dnsmasq.conf
dhcp-authoritative
domain-needed
localise-queries
read-ethers
enable-ubus=dnsmasq
expand-hosts
bind-dynamic
local-service
cache-size=1000
edns-packet-max=1232
domain=lan
local=/lan/
hostsdir=/tmp/hosts
dhcp-leasefile=/tmp/dhcp.leases
resolv-file=/tmp/resolv.conf.d/resolv.conf.auto
stop-dns-rebind
rebind-localhost-ok
dhcp-broadcast=tag:needs-broadcast
dhcp-range=set:lan,192.168.1.100,192.168.1.249,255.255.255.0,12h
no-dhcp-interface=eth1
conf-dir=/tmp/dnsmasq.cfg01411c.d
user=dnsmasq
group=dnsmasq
dhcp-ignore-names=tag:dhcp_bogus_hostname
conf-file=/usr/share/dnsmasq/dhcpbogushostname.conf
bogus-priv
conf-file=/usr/share/dnsmasq/rfc6761.conf
";

#[test]
fn generated_primary_keeps_explicit_sources_in_order() {
    let p = parse(PRIMARY).unwrap();
    assert!(!p.config.no_resolv && p.config.servers.is_empty());
    assert_eq!(
        p.resolv_file.as_deref(),
        Some("/tmp/resolv.conf.d/resolv.conf.auto")
    );
    assert!(
        p.includes
            == [
                Include::File("/etc/dnsmasq.conf".into()),
                Include::Dir("/tmp/dnsmasq.cfg01411c.d".into()),
                Include::File("/usr/share/dnsmasq/dhcpbogushostname.conf".into()),
                Include::File("/usr/share/dnsmasq/rfc6761.conf".into())
            ]
    );
    assert_eq!(p.config.domains.len(), 1);
    assert_eq!(p.config.domains[0].domain, "lan");
    assert!(p.config.domains[0].target.is_none());
}

#[test]
fn split_servers_and_extra_general_servers_survive_in_order() {
    let p = parse(
        "no-resolv\nserver=127.0.0.1#5053 # comment
server=/_acme-challenge.Example.test/192.0.2.9
server=/internal.test/
server=/_acme-challenge.example.test/2001:db8::1#5555
server=::1#5054
server=192.0.2.10",
    )
    .unwrap();
    assert!(p.config.no_resolv && p.resolv_file.is_none());
    assert_eq!(
        p.config.servers,
        ["127.0.0.1:5053", "[::1]:5054", "192.0.2.10:53"].map(|s| s.parse().unwrap())
    );
    let d = p.config.domains;
    assert_eq!(d.len(), 3);
    assert_eq!(d[0].domain, "_acme-challenge.example.test");
    assert_eq!(d[0].target, Some("192.0.2.9:53".parse().unwrap()));
    assert!(d[1].target.is_none());
    assert_eq!(d[2].target, Some("[2001:db8::1]:5555".parse().unwrap()));
}

#[test]
fn included_domains_cannot_add_general_sources() {
    let d = parse_included(
        "dhcp-name-match=set:dhcp_bogus_hostname,wpad
dhcp-range=set:lan,192.0.2.10,192.0.2.30,255.255.255.0,12h
dhcp-option=lan,3,192.0.2.1
dnssec
dnssec-check-unsigned
trust-anchor=.,20326,8,2,E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
server=/bind/
server=/invalid/
server=/local/
server=/localhost/
server=/onion/
server=/test/",
    )
    .unwrap();
    assert!(d.len() == 6 && d.iter().all(|v| v.target.is_none()));
    for s in [
        "no-resolv",
        "server=192.0.2.2",
        "conf-file=/etc/foo",
        "conf-dir=/etc/foo",
        "resolv-file=/tmp/r",
    ] {
        assert!(parse_included(s).is_err(), "{s}");
    }
}

#[test]
fn uci_values_cannot_inject_options_or_comments() {
    let c = parse_uci(
        true,
        Some("/lan/"),
        &["127.0.0.1#5053".into(), "/mask.icloud.com/".into()],
    )
    .unwrap();
    assert!(c.no_resolv && c.domains.len() == 2 && c.servers[0].port() == 5053);
    for v in ["192.0.2.1 #5053", "server=192.0.2.1", "/x/\nno-resolv", ""] {
        assert!(parse_uci(false, None, &[v.into()]).is_err());
    }
    assert!(parse_uci(false, Some("/lan/192.0.2.1"), &[]).is_err());
}

#[test]
fn resolv_requires_literal_nameservers() {
    assert_eq!(
        parse_resolv("# Interface wan\nnameserver 192.0.2.1\nnameserver\t2001:db8::2").unwrap(),
        ["192.0.2.1:53", "[2001:db8::2]:53"].map(|s| s.parse().unwrap())
    );
    for v in ["192.0.2.1#53", "/x/192.0.2.1", "name", "192.0.2.2 extra"] {
        assert!(parse_resolv(&format!("nameserver {v}")).is_err());
    }
}

#[test]
fn fail_closed_on_unmodelled_or_ambiguous_syntax() {
    for s in [
        "no-resolv\nno-resolv",
        "no-resolv\nresolv-file=/tmp/r",
        "resolv-file=/tmp/r\nresolv-file=/tmp/s",
        "conf-file=/tmp/x\nconf-file=/tmp/x",
        "conf-file=/tmp/../x",
        "conf-dir=/tmp/foo,*.conf",
        "conf-file=-",
        "conf-file=\"/tmp/x\"",
        "conf-file=/tmp/x\\ y",
        "server=/a/\nserver=/A/192.0.2.1",
        "server=192.0.2.1\nserver=192.0.2.1#53",
        "local=192.0.2.1",
        "local=/lan/192.0.2.2",
        "servers-file=/tmp/x",
        "rev-server=10.0.0.0/8,192.0.2.1",
        "conf-script=/bin/foo",
        "enable-dbus",
        "add-subnet=32",
        "dhcp-unknown",
        "cache-size=2\0server=192.0.2.1",
    ] {
        assert!(parse(s).is_err(), "{s}");
    }
    for v in [
        "/a/b/192.0.2.1",
        "/#/",
        "//",
        "/a/#",
        "/a..b/",
        "/.example/",
        "/*.test/",
        "/bad-/",
        "/a/127.0.0.1",
        "::ffff:192.0.2.1",
        "192.0.2.1@eth0",
        "192.0.2.1#0",
        "192.0.2.1#65536",
        "192.0.2.1#53#54",
        "0.0.0.0",
        "dns.example",
        "",
    ] {
        assert!(parse(&format!("server={v}")).is_err(), "{v}");
    }
}

#[test]
fn limits_apply_before_comment_removal() {
    for text in ["#".repeat(4096), "#\n".repeat(150000)] {
        assert!(matches!(parse(&text), Err(SyntaxError::Limit)));
    }
}
