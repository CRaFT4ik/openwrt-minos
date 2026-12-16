use super::*;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
fn lab(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("minos-j-{}-{name}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}
#[test]
fn provision() {
    let path = lab("provision");
    assert!(Log::open(Writer::lab(&path), false).is_err());
    let log = Log::open(Writer::lab(&path), true).unwrap();
    drop(log);
    fs::remove_dir_all(path).unwrap();
}
thread_local! {static STOP:std::cell::Cell<u8>=const{std::cell::Cell::new(0)};}
pub(super) fn cut() {
    let n = STOP.get();
    if n > 0 {
        STOP.set(n - 1);
        if n == 1 {
            // SAFETY: test process terminates without running destructors.
            unsafe {
                libc::raise(libc::SIGKILL);
            }
        }
    }
}

#[test]
fn crash() {
    use std::os::unix::process::ExitStatusExt;
    if let Ok(name) = std::env::var("MINOS_TEST_JOURNAL_CHILD") {
        let pid = name.parse::<u32>().unwrap();
        let path = std::env::temp_dir().join(format!("minos-j-{pid}-crash"));
        let mut log = Log::open(Writer::lab(&path), false).unwrap();
        STOP.set(
            std::env::var("MINOS_TEST_JOURNAL_STOP")
                .unwrap()
                .parse()
                .unwrap(),
        );
        if std::env::var("MINOS_TEST_JOURNAL_MODE").unwrap() == "runtime" {
            begin(&mut log);
        } else {
            log.burn().unwrap();
        }
        panic!();
    }
    let path = lab("crash");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    log.burn().unwrap();
    drop(log);
    let mut high = 1024;
    for mode in ["allocator", "runtime"] {
        for n in 1..=8 {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "transaction::journal::tests::crash"])
                .env("MINOS_TEST_JOURNAL_CHILD", std::process::id().to_string())
                .env("MINOS_TEST_JOURNAL_MODE", mode)
                .env("MINOS_TEST_JOURNAL_STOP", n.to_string())
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            if mode == "runtime" {
                let mut log = Log::open(Writer::lab(&path), false).unwrap();
                assert_eq!(log.state().candidate.is_some(), n >= 3);
                if n >= 3 {
                    log.change(Change::Discard(Target::Candidate)).unwrap();
                }
                continue;
            }
            if n >= 3 {
                high += 1024;
            }
            let mut log = Log::open(Writer::lab(&path), false).unwrap();
            assert_eq!(log.high, high);
            log.burn().unwrap();
            high += 1024;
            assert_eq!(log.high, high);
        }
    }
    fs::remove_dir_all(path).unwrap();
}
#[test]
fn malformed() {
    let path = lab("bad");
    let open = || Log::open(Writer::lab(&path), false);
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    let file = log.durable.path("");
    let runtime = log.runtime.path("");
    let old = fs::read(&file).unwrap();
    log.burn().unwrap();
    drop(log);
    let good = fs::read(&file).unwrap();
    for bytes in [old, vec![], vec![0; 513]] {
        fs::write(&file, bytes).unwrap();
        assert!(open().is_err());
    }
    fs::write(&file, good).unwrap();
    let backup = path.join("backup");
    fs::rename(&file, &backup).unwrap();
    std::os::unix::fs::symlink(&backup, &file).unwrap();
    assert!(open().is_err());
    fs::remove_file(&file).unwrap();
    fs::hard_link(&backup, &file).unwrap();
    assert!(open().is_err());
    fs::remove_file(backup).unwrap();
    let mut log = open().unwrap();
    log.record.identity.ino += 1;
    log.runtime.save(&log.record).unwrap();
    drop(log);
    assert!(open().is_err());
    fs::remove_file(runtime).unwrap();
    fs::remove_file(path.join("network-v1.witness")).unwrap();
    assert!(open().is_err());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn opt_out() {
    let path = lab("store");
    let mut store = crate::store::Store::open_for_test(&path).unwrap();
    let mut doc = store.load().unwrap();
    doc.kill_switch = false;
    let first = store.stage(doc.clone(), 0).unwrap();
    assert!(!store.confirmed_disarm(first));
    store.rollback(first).unwrap();
    assert!(!store.confirmed_disarm(first));
    let second = store.stage(doc, 0).unwrap();
    store.confirm(second).unwrap();
    assert!(store.confirmed_disarm(second));
    assert!(!store.confirmed_disarm(first));
    fs::remove_file(path.join("state")).unwrap();
    assert!(!store.confirmed_disarm(second));
    fs::remove_dir_all(path).unwrap();
}
use super::super::recover::*;
fn begin(log: &mut Log) {
    log.change(Change::Begin {
        policy: Default::default(),
        revision: 0,
        links: [(1, "lo".into()), (2, "b0".into())].into(),
        store: None,
    })
    .unwrap();
}
fn issue(log: &mut Log, effect: Effect) {
    log.change(Change::Intent(Target::Candidate, effect, None))
        .unwrap();
}
fn confirm(log: &mut Log) {
    log.change(Change::Observed(Outcome::Applied)).unwrap();
}
#[test]
fn interrupted() {
    let path = lab("pending");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    log.burn().unwrap();
    begin(&mut log);
    issue(
        &mut log,
        Effect::Group {
            index: 2,
            group: 1,
            add: true,
        },
    );
    confirm(&mut log);
    issue(
        &mut log,
        Effect::Route {
            index: 0,
            add: true,
        },
    );
    drop(log);
    let mut log = Log::open(Writer::lab(&path), false).unwrap();
    assert!(log.state().pending.is_some());
    assert!(log.state().candidate.as_ref().unwrap().owned.is_empty());
    assert!(log.change(Change::Discard(Target::Candidate)).is_err());
    confirm(&mut log);
    assert_eq!(log.state().candidate.as_ref().unwrap().owned, [0]);
    assert!(log.change(Change::Activate(None)).is_err());
    issue(
        &mut log,
        Effect::Route {
            index: 0,
            add: false,
        },
    );
    log.change(Change::Degrade).unwrap();
    drop(log);
    let mut log = Log::open(Writer::lab(&path), false).unwrap();
    assert!(log.state().degraded);
    assert_eq!(log.state().candidate.as_ref().unwrap().owned, [0]);
    confirm(&mut log);
    issue(
        &mut log,
        Effect::Group {
            index: 2,
            group: 1,
            add: false,
        },
    );
    confirm(&mut log);
    log.change(Change::Discard(Target::Candidate)).unwrap();
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn active() {
    for mode in [0, 1, 2, 3] {
        let path = lab("active");
        let mut log = Log::open(Writer::lab(&path), true).unwrap();
        log.burn().unwrap();
        begin(&mut log);
        issue(
            &mut log,
            Effect::Group {
                index: 2,
                group: 1,
                add: true,
            },
        );
        confirm(&mut log);
        for index in 0..16 {
            issue(&mut log, Effect::Route { index, add: true });
            confirm(&mut log);
        }
        issue(&mut log, Effect::Install);
        if mode == 0 {
            drop(log);
            let mut log = Log::open(Writer::lab(&path), false).unwrap();
            assert!(log.change(Change::Activate(None)).is_err());
            assert!(log.change(Change::Observed(Outcome::Applied)).is_err());
            assert!(log
                .change(Change::Observed(Outcome::Installed(Proof {
                    receipt: [3; 32],
                    wire: [5; 32]
                })))
                .is_err());
            fs::remove_dir_all(path).unwrap();
            continue;
        }
        if mode == 1 {
            log.change(Change::Observed(Outcome::Unchanged)).unwrap();
            assert!(log
                .change(Change::Intent(Target::Candidate, Effect::Install, None))
                .is_err());
            fs::remove_dir_all(path).unwrap();
            continue;
        }
        let proof = Proof {
            receipt: [3; 32],
            wire: [5; 32],
        };
        log.change(Change::Observed(Outcome::Installed(proof)))
            .unwrap();
        if mode == 3 {
            issue(&mut log, Effect::Retire);
            confirm(&mut log);
            assert!(log
                .change(Change::Intent(Target::Candidate, Effect::Install, None))
                .is_err());
            log.change(Change::RetireBarrier(Target::Candidate, 2))
                .unwrap();
            confirm(&mut log);
            assert!(!log.state().candidate.as_ref().unwrap().owned.contains(&2));
            fs::remove_dir_all(path).unwrap();
            continue;
        }
        log.change(Change::Activate(None)).unwrap();
        let mut store = crate::store::Store::open_for_test(&path).unwrap();
        let mut doc = store.load().unwrap();
        doc.kill_switch = false;
        let revision = store.stage(doc, 0).unwrap();
        store.confirm(revision).unwrap();
        log.change(Change::Begin {
            policy: crate::transit::Policy {
                kill_switch: false,
                ..Default::default()
            },
            links: [(1, "lo".into()), (2, "b0".into())].into(),
            revision,
            store: Some(&store),
        })
        .unwrap();
        assert!(log
            .change(Change::Intent(
                Target::Candidate,
                Effect::Route {
                    index: 0,
                    add: true
                },
                None
            ))
            .is_err());
        assert!(log
            .change(Change::Intent(
                Target::Candidate,
                Effect::Group {
                    index: 2,
                    group: 2,
                    add: true
                },
                None
            ))
            .is_err());
        assert!(log.change(Change::Transfer(None)).is_err());
        log.change(Change::Transfer(Some(&store))).unwrap();
        let old = log.state().incumbent.as_ref().unwrap();
        assert_eq!(old.owned, [2, 5]);
        assert!(old.groups.is_empty());
        let new = log.state().candidate.as_ref().unwrap();
        assert_eq!(new.owned, (0..14).collect::<Vec<_>>());
        assert_eq!(new.groups[&2], 1);
        assert_eq!(
            log.state().projection(Target::Incumbent).unwrap(),
            (0..16).collect::<Vec<_>>()
        );
        assert!(log.state().projection(Target::Candidate).is_err());
        let barrier = Effect::Route {
            index: 2,
            add: false,
        };
        assert!(log
            .change(Change::Intent(Target::Incumbent, barrier, None))
            .is_err());
        log.change(Change::Intent(Target::Incumbent, barrier, Some(&store)))
            .unwrap();
        log.change(Change::Observed(Outcome::Unchanged)).unwrap();
        log.change(Change::Intent(
            Target::Candidate,
            Effect::Install,
            Some(&store),
        ))
        .unwrap();
        drop(store);
        drop(log);
        let mut log = Log::open(Writer::lab(&path), false).unwrap();
        assert!(log.change(Change::Transfer(None)).is_err());
        assert_ne!(
            log.state().candidate.as_ref().unwrap().id,
            log.state().incumbent.as_ref().unwrap().id
        );
        assert!(log.state().candidate.as_ref().unwrap().proof.is_none());
        assert_eq!(
            log.state()
                .incumbent
                .as_ref()
                .unwrap()
                .proof
                .as_ref()
                .unwrap()
                .wire,
            [5; 32]
        );
        log.change(Change::TableAbsent).unwrap();
        assert!(log.state().degraded && log.state().pending.is_none());
        assert!(log.state().incumbent.as_ref().unwrap().proof.is_none());
        assert_eq!(log.state().candidate.as_ref().unwrap().groups[&2], 1);
        assert_eq!(log.state().projection(Target::Incumbent).unwrap().len(), 16);
        fs::remove_dir_all(path).unwrap();
    }
}
#[test]
#[ignore = "disconnected freshly provisioned OpenWrt guest only"]
fn guest() {
    assert_eq!(
        std::env::var("MINOS_JOURNAL_LAB").as_deref(),
        Ok("isolated")
    );
    let first = match std::env::var("MINOS_JOURNAL_PHASE").as_deref() {
        Ok("first") => true,
        Ok("second") => false,
        _ => panic!(),
    };
    let mut log = Log::open(Writer::acquire().unwrap(), first).unwrap();
    assert!(log.state().candidate.is_none());
    log.burn().unwrap();
    assert_eq!(log.high, if first { 1024 } else { 2048 });
    begin(&mut log);
    issue(
        &mut log,
        Effect::Route {
            index: 0,
            add: true,
        },
    );
    drop(log);
    let log = Log::open(Writer::acquire().unwrap(), false).unwrap();
    assert!(log.state().pending.is_some());
}

#[test]
fn boot_and_storage_failures() {
    let path = lab("storage");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    assert!(log.change(Change::Degrade).is_err());
    log.burn().unwrap();
    let tmp = log.runtime.path(".tmp");
    fs::create_dir(&tmp).unwrap();
    assert!(log.change(Change::Degrade).is_err());
    fs::remove_dir(tmp).unwrap();
    assert!(log.burn().is_err());
    drop(log);
    let mut log = Log::open(Writer::lab(&path), false).unwrap();
    assert!(!log.state().degraded);
    log.record.identity.boot[2] ^= 1;
    log.runtime.save(&log.record).unwrap();
    drop(log);
    assert!(Log::open(Writer::lab(&path), false).is_err());
    fs::remove_dir_all(path).unwrap();
}
#[test]
fn stale_group() {
    let path = lab("stale");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    log.burn().unwrap();
    begin(&mut log);
    drop(log);
    let mut log = Log::open(Writer::lab(&path), false).unwrap();
    log.burn().unwrap();
    for group in [1, 1025] {
        assert!(log
            .change(Change::Intent(
                Target::Candidate,
                Effect::Group {
                    index: 2,
                    group,
                    add: true
                },
                None
            ))
            .is_err());
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn live_writer_cannot_erase_missing_or_stale_witness() {
    let path = lab("witness");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    let old = fs::read(log.durable.path(".witness")).unwrap();
    log.burn().unwrap();
    let current = fs::read(log.durable.path(".witness")).unwrap();
    fs::write(log.durable.path(".witness"), old).unwrap();
    assert!(log.change(Change::Degrade).is_err());
    fs::write(log.durable.path(".witness"), current).unwrap();
    fs::remove_file(log.runtime.path(".witness")).unwrap();
    assert!(log.change(Change::Degrade).is_err());
    assert!(!log.runtime.path(".witness").exists());
    drop(log);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn recovery_never_burns_past_a_lost_snapshot() {
    for name in ["group-high-v1.witness", "network-v1"] {
        let path = lab(name);
        let mut log = Log::open(Writer::lab(&path), true).unwrap();
        log.burn().unwrap();
        drop(log);
        let mut log = Log::open(Writer::lab(&path), false).unwrap();
        let allocation = fs::read(log.durable.path("")).unwrap();
        fs::remove_file(path.join(name)).unwrap();
        assert!(log.burn().is_err());
        assert_eq!(fs::read(log.durable.path("")).unwrap(), allocation);
        drop(log);
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn fresh_boot_keeps_the_high_watermark_and_requires_consistent_allocator() {
    let path = lab("allocation");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    let mut previous = log.boot();
    previous[0] ^= 1;
    // Simulate the last reservation in an earlier boot. The volatile journal
    // is absent after reboot, but the next block still starts above that one.
    log.durable
        .save(&Allocation {
            high: BLOCK,
            boot: previous,
        })
        .unwrap();
    fs::remove_file(log.runtime.path("")).unwrap();
    fs::remove_file(log.runtime.path(".witness")).unwrap();
    drop(log);
    let mut log = Log::open(Writer::lab(&path), false).unwrap();
    log.burn().unwrap();
    assert_eq!(log.high, 2 * BLOCK);
    assert_eq!(log.floor, BLOCK);
    log.durable
        .save(&Allocation {
            high: BLOCK,
            boot: previous,
        })
        .unwrap();
    drop(log);
    assert!(Log::open(Writer::lab(&path), false).is_err());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn previous_boot_allocator_cannot_explain_current_effects() {
    let path = lab("allocation-identity");
    let mut log = Log::open(Writer::lab(&path), true).unwrap();
    log.burn().unwrap();
    begin(&mut log);
    let mut previous = log.boot();
    previous[0] ^= 1;
    // A previous boot's allocator can coexist with a freshly initialized
    // empty record before the first reservation, never with current effects.
    log.durable
        .save(&Allocation {
            high: 2 * BLOCK,
            boot: previous,
        })
        .unwrap();
    drop(log);
    assert!(Log::open(Writer::lab(&path), false).is_err());
    fs::remove_dir_all(path).unwrap();
}
