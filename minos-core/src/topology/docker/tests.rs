use super::*;
use crate::topology::{Address, Link};
use serde_json::{json, Value};

fn link(name: &str, master: Option<u32>, peer: Option<u32>, ns: i32) -> Link {
    Link {
        group: 0,
        name: name.into(),
        hardware_type: 1,
        kind: Some(if peer.is_some() { "veth" } else { "bridge" }.into()),
        flags: 1,
        operstate: 6,
        carrier: true,
        master,
        peer,
        peer_netns: peer.map(|_| ns),
        vlan_filtering: peer.is_none().then_some(false),
        vlan_id: None,
        qdisc: "noqueue".into(),
        tx_queues: None,
        hardware_address: vec![2, 0, 0, 0, 0, peer.unwrap_or(0) as u8],
    }
}
fn address(index: u32, local: &str) -> Address {
    Address {
        index,
        local: local.parse().unwrap(),
        prefix: 16,
        peer: None,
        scope: 0,
        flags: 128,
        dynamic: false,
        preferred: true,
        valid: true,
        protocol: None,
        created: 1,
        updated: 1,
    }
}
fn fixture() -> (Inventory, Value, Value, Peer) {
    let mut host = Inventory::default();
    let mut remote = Inventory::default();
    let cid = "a".repeat(64);
    let mut networks = json!([]);
    let mut attachments = json!({});
    for i in 0..4 {
        let id = format!("{i:064x}");
        let net = 17 + i;
        let subnet = format!("172.{net}.0.0/16");
        let bridge = if i == 0 {
            "docker0".into()
        } else {
            format!("br-dkr-{i}")
        };
        let name = if i == 0 {
            "bridge".into()
        } else {
            format!("lab{i}")
        };
        let gw = format!("172.{net}.0.1");
        let ip = format!("172.{net}.0.2");
        let mut containers = json!({});
        let mut opts = json!({"com.docker.network.bridge.name":bridge});
        if i == 0 {
            opts["com.docker.network.bridge.default_bridge"] = json!("true");
        } else {
            let ix = i + 5;
            let local = ix + 3;
            let other = i + 1;
            host.links.insert(ix, link(&bridge, None, None, 0));
            host.links
                .insert(local, link(&format!("veth{i}"), Some(ix), Some(other), 0));
            host.addresses.push(address(ix, &gw));
            remote
                .links
                .insert(other, link(&format!("eth{i}"), None, Some(local), 1));
            remote.addresses.push(address(other, &ip));
            let endpoint = format!("{local:064x}");
            let mac = format!("02:00:00:00:00:{local:02x}");
            containers[&cid] = json!({"EndpointID":endpoint,"MacAddress":mac,"IPv4Address":format!("{ip}/16"),"IPv6Address":""});
            attachments[&name] = json!({"NetworkID":id,"EndpointID":endpoint,"IPAddress":ip,"IPPrefixLen":16,"Gateway":gw,"MacAddress":mac,"GlobalIPv6Address":""});
        }
        networks.as_array_mut().unwrap().push(json!({"Name":name,"Id":id,"Driver":"bridge","Scope":"local","EnableIPv4":true,"EnableIPv6":false,"Internal":false,"Attachable":false,"Ingress":false,"ConfigOnly":false,"ConfigFrom":{"Network":""},"Options":opts,"IPAM":{"Driver":"default","Options":{},"Config":[{"Subnet":subnet,"Gateway":gw}]},"Containers":containers}));
    }
    let ports = json!({"9443/tcp":[{"HostIp":"0.0.0.0","HostPort":"18443"},{"HostIp":"::","HostPort":"18443"}],"18120/udp":[{"HostIp":"0.0.0.0","HostPort":"18120"},{"HostIp":"::","HostPort":"18120"}]});
    let workload = json!({"Id":cid,"Pid":55,"SandboxID":"b".repeat(64),"SandboxKey":"/var/run/docker/netns/bbbbbbbbbbbb","Networks":attachments,"Ports":ports});
    (
        host,
        networks,
        workload,
        Peer {
            nsid: 0,
            identity: (4, 7),
            start: 8,
            links: remote,
            default: Some((2, "172.18.0.1".parse().unwrap())),
        },
    )
}
fn parse(host: &Inventory, n: &Value, c: &Value, p: Peer) -> Result<Snapshot> {
    let source = shape::parse(n.clone(), json!([c]))?;
    verify(host, source, BTreeMap::from([(55, p)]))
}
#[test]
fn three_bridges_single_sandbox_and_inert_default() {
    let (h, n, c, p) = fixture();
    let s = parse(&h, &n, &c, p).unwrap();
    assert_eq!(s.bridges, [6, 7, 8]);
    assert_eq!(s.endpoints, 3);
    assert_eq!(s.ports.len(), 2);
    assert_eq!(s.masquerade.len(), 4);
    assert!(s.inert());
    assert!(s
        .ports
        .values()
        .all(|target| target.0 == "br-dkr-1" && target.1.to_string() == "172.18.0.2"));
}
#[test]
fn contradictions_and_partial_publish_never_bind() {
    for i in 0..17 {
        let (mut h, mut n, mut c, mut p) = fixture();
        match i {
            0 => p.nsid = 4,
            1 => p.links.links.get_mut(&2).unwrap().peer = Some(12),
            2 => h.links.get_mut(&10).unwrap().master = Some(6),
            3 => p.links.links.get_mut(&2).unwrap().hardware_address[5] += 1,
            4 => c["Ports"]["9443/tcp"][0]["HostIp"] = json!("127.0.0.1"),
            5 => c["Ports"]["9443/tcp"][0]["HostPort"] = json!("18442"),
            6 => {
                c["Ports"]["9443/tcp"].as_array_mut().unwrap().pop();
            }
            7 => c["Networks"]["lab1"]["EndpointID"] = json!("0".repeat(64)),
            8 => c["Networks"]["lab2"]["IPAddress"] = json!("172.19.0.3"),
            9 => n[2]["Driver"] = json!("macvlan"),
            10 => n[3]["Options"]["com.docker.network.bridge.name"] = json!("br-dkr-1"),
            11 => n[0]["Name"] = json!("other"),
            12 => h.addresses[0].prefix = 24,
            13 => p.default = None,
            14 => h.links.get_mut(&9).unwrap().peer_netns = Some(1),
            15 => n[3]["Containers"] = json!({}),
            _ => c["Ports"]["9000/tcp"] = c["Ports"]["9443/tcp"].clone(),
        }
        assert!(parse(&h, &n, &c, p).is_err(), "mutation {i}");
    }
}
#[test]
fn only_full_engine_identifiers_can_select_fixed_inspect_calls() {
    let id = "c".repeat(64);
    let names = engine::select(format!("{id} bridge\n").as_bytes(), true).unwrap();
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        std::slice::from_ref(&id)
    );
    for bad in [
        format!("{id} ipvlan\n"),
        format!("{id} bridge\n{id} bridge\n"),
        "0 bridge\n".into(),
        format!("--help{} bridge\n", &id[6..]),
        format!("{id} bridge user\n"),
    ] {
        assert!(engine::select(bad.as_bytes(), true).is_err());
    }
}
#[test]
fn route_is_an_independent_unique_gateway() {
    let (.., p) = fixture();
    let gateway="Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth1 00000000 010013AC 0003 0 0 0 00000000 0 0 0\n";
    assert_eq!(
        peer::gateway(gateway, &p.links).unwrap(),
        Some((2, "172.19.0.1".parse().unwrap()))
    );
    assert!(peer::gateway(
        &format!("{gateway}eth0 00000000 010012AC 0003 0 0 0 00000000 0 0 0\n"),
        &p.links
    )
    .is_err());
    assert!(peer::gateway(&gateway.replace("eth1", "eth20"), &p.links).is_err());
}
#[test]
fn publications_need_unique_wan_and_never_grant_native_approval() {
    let (mut h, n, c, p) = fixture();
    let s = parse(&h, &n, &c, p).unwrap();
    let mut manifest = Manifest {
        wan: "eth1".into(),
        ..Default::default()
    };
    assert!(s.append(&h, &mut manifest).is_err());
    let mut wan = link("eth1", None, None, 0);
    wan.kind = None;
    wan.vlan_filtering = None;
    h.links.insert(3, wan);
    h.addresses.push(address(3, "198.51.100.1"));
    assert!(s.append(&h, &mut manifest).is_err());
    assert!(manifest.services.is_empty());
    let mut a = address(3, "2001:db8:4::1");
    a.prefix = 64;
    h.addresses.push(a);
    s.append(&h, &mut manifest).unwrap();
    assert!(s.append(&h, &mut manifest).is_err());
    assert_eq!(manifest.services.len(), 4);
    assert!(manifest
        .services
        .iter()
        .all(|s| s.publication.dev == "br-dkr-1" && s.publication.zone == 0));
    assert!(manifest.check_listeners(&Default::default()).is_err());
    assert!(s.agrees(&h, &manifest));
    manifest.services[0].publication.server_port += 1;
    assert!(!s.agrees(&h, &manifest));
}
#[test]
#[ignore = "pre-created isolated namespaces only, no live Docker access"]
fn isolated_peer() {
    let pid = std::env::var("MINOS_TEST_DOCKER_PEER")
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let (_, n, c, _) = fixture();
    let mut source = shape::parse(n, json!([c])).unwrap();
    let task = source.containers.values_mut().next().unwrap();
    task.pid = pid;
    task.sandbox_key = format!("/proc/{pid}/ns/net");
    let p = peer::read(task, Instant::now() + Duration::from_secs(2)).unwrap();
    assert!(p.nsid >= 0);
    assert_eq!(p.default.unwrap().1.to_string(), "172.18.0.1");
    assert_eq!(p.links.links.len(), 2);
}
#[test]
fn gateway_selection_and_host_subnets_cannot_contradict_attachments() {
    let (h, n, mut c, p) = fixture();
    c["Networks"]["lab2"]["GwPriority"] = json!(9);
    assert!(parse(&h, &n, &c, p).is_err());
    let (mut h, n, c, p) = fixture();
    h.addresses.push(address(1, "172.18.0.2"));
    assert!(parse(&h, &n, &c, p).is_err());
}
#[test]
fn snapshot_equality_detects_reused_sandbox_or_endpoint() {
    let (h, n, c, p) = fixture();
    let first = parse(&h, &n, &c, p).unwrap();
    let (h, n, c, mut p) = fixture();
    p.start += 1;
    assert!(first != parse(&h, &n, &c, p).unwrap());
    let (h, mut n, mut c, p) = fixture();
    let id = "e".repeat(64);
    n[1]["Containers"]["a".repeat(64)]["EndpointID"] = json!(id);
    c["Networks"]["lab1"]["EndpointID"] = json!(id);
    assert!(first != parse(&h, &n, &c, p).unwrap());
}

#[test]
fn idle_default_link_must_be_isolated_and_exact() {
    for i in 0..5 {
        let (mut h, n, c, p) = fixture();
        let mut idle = link("docker0", None, None, 0);
        idle.operstate = 2;
        idle.carrier = false;
        match i {
            1 => idle.carrier = true,
            2 => idle.operstate = 0,
            3 => {
                h.links.insert(13, link("extra", Some(5), None, 0));
            }
            _ => (),
        }
        h.links.insert(5, idle);
        h.addresses
            .push(address(5, if i == 4 { "172.17.0.2" } else { "172.17.0.1" }));
        let result = parse(&h, &n, &c, p);
        assert_eq!(result.is_ok(), i == 0);
        if let Ok(s) = result {
            assert!(s.inert());
            assert_eq!(s.bridges, [6, 7, 8]);
        }
    }
}

#[test]
fn deprecated_unrelated_v6_is_not_a_docker_v4_overlap() {
    let (mut h, n, c, p) = fixture();
    let mut ula = address(1, "fd00:ab::1");
    ula.prefix = 60;
    ula.preferred = false;
    ula.dynamic = true;
    ula.flags = libc::IFA_F_DEPRECATED;
    assert!(policy::network(&ula).is_err());
    h.addresses.push(ula);
    assert!(parse(&h, &n, &c, p).is_ok());
}

#[test]
fn same_projection_is_not_the_same_lease_or_snapshot() {
    let sample = || {
        let (h, n, c, p) = fixture();
        Arc::new(parse(&h, &n, &c, p).unwrap())
    };
    let (mut evidence, events) = Evidence::isolated_watch();
    let observed = Observation {
        epoch: evidence.epoch.clone(),
        sample: sample(),
    };
    evidence.docker = Some(sample());
    assert!(observed.bound(&mut evidence).is_err());
    evidence.docker = Some(observed.sample.clone());
    observed.bound(&mut evidence).unwrap();
    let previous = std::mem::take(&mut evidence.epoch);
    assert!(observed.bound(&mut evidence).is_err());
    evidence.epoch = previous;
    events.send(&[0]).unwrap();
    assert!(observed.bound(&mut evidence).is_err());
    assert!(observed.bound(&mut evidence).is_err());
}

#[test]
fn engine_binding_order_is_not_socket_identity() {
    let (h, n, c, p) = fixture();
    let before = parse(&h, &n, &c, p).unwrap();
    let (h, n, mut c, p) = fixture();
    c["Ports"]["9443/tcp"].as_array_mut().unwrap().reverse();
    assert!(before == parse(&h, &n, &c, p).unwrap());
}
