#![cfg(target_os = "linux")]
use minos_core::rpdb::observe;
#[test]
#[ignore = "only inside lab/test_rpdb.py"]
fn mixed_inventory() {
    let out = observe().unwrap();
    assert_eq!(out, observe().unwrap());
    for f in [2, 10] {
        let rule = |p| {
            out.rules
                .iter()
                .find(|r| r.family == f && r.priority == p)
                .unwrap()
        };
        assert_eq!(rule(0).table, 255);
        for p in [0, 10, 11, 100] {
            assert!(!rule(p).unsupported, "{p}");
        }
        assert_eq!(rule(10).table, 21001);
        assert_eq!(rule(10).mark, Some(0x1000000));
        assert_eq!(rule(10).mask, Some(0x1000000));
        assert_eq!(rule(10).protocol, 242);
        assert_eq!(rule(11).iif.as_deref(), Some("lan"));
        assert_eq!(rule(11).src.unwrap().1, if f == 2 { 32 } else { 128 });
        assert_eq!(rule(11).goto, Some(100));
        assert_eq!(rule(100).action, 3);
        assert_eq!(rule(12).suppress, Some(0));
        assert_ne!(rule(13).flags & 2, 0);
        let route = out
            .routes
            .iter()
            .find(|r| r.family == f && r.table == 21001)
            .unwrap();
        assert!(!route.unsupported);
        assert_eq!(route.kind, 2);
        assert_eq!(route.scope, if f == 2 { 254 } else { 0 });
        assert_eq!(route.protocol, 242);
        assert_eq!(out.links[&route.oif.unwrap()], "lo");
        assert_eq!(route.metric, if f == 2 { None } else { Some(1024) });
    }
}
