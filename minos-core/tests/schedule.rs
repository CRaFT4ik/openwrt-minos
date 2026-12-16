use minos_core::{
    model::{Route, Schedule, Weekday::*},
    schedule::{Calendar, Clock, Error, Occurrence, Window, Zone},
};

fn clock(unix: i64) -> Clock {
    Clock {
        unix,
        monotonic: 100000,
        synced_at: Some(13600),
        zone_at: Some(99940),
        zone_generation: 7,
    }
}
fn plan(weekday: minos_core::model::Weekday, hour: u8, minute: u8) -> Schedule {
    Schedule {
        check: true,
        automatic: false,
        weekday,
        hour,
        minute,
        route: Route::Direct,
    }
}
fn local(zone: &str) -> Calendar {
    Calendar::new(7, Zone::Posix(zone)).unwrap()
}

#[test]
fn exact_router_weekly_boundaries_and_post_2038() {
    let c = local("MSK-3");
    for (s, day, unix) in [
        (plan(Friday, 4, 0), 20805, 1797555600),
        (plan(Saturday, 6, 0), 20806, 1797649200),
        (plan(Sunday, 4, 0), 25567, 2208992400),
    ] {
        let at = Occurrence { day, unix };
        assert_eq!(
            c.window(&s, clock(unix - 1)).unwrap(),
            Window {
                latest: Occurrence {
                    day: day - 7,
                    unix: unix - 604800
                },
                next: at
            }
        );
        for second in [unix, unix + 1, unix + 604799] {
            assert_eq!(
                c.window(&s, clock(second)).unwrap(),
                Window {
                    latest: at,
                    next: Occurrence {
                        day: day + 7,
                        unix: unix + 604800
                    }
                }
            );
        }
    }
}
#[test]
fn daily_uses_nominal_local_day_even_across_the_utc_date_line() {
    let c = local("<+0545>-5:45");
    let friday = Occurrence {
        day: 20805,
        unix: 1797545700,
    };
    assert_eq!(
        c.window(&plan(Daily, 4, 0), clock(friday.unix)).unwrap(),
        Window {
            latest: friday,
            next: Occurrence {
                day: 20806,
                unix: friday.unix + 86400
            }
        }
    );
    assert_eq!(
        c.window(&plan(Friday, 4, 0), clock(friday.unix - 1))
            .unwrap()
            .next,
        friday
    );
    let at = local("UTC0").window(&plan(Daily, 0, 0), clock(-1)).unwrap();
    assert_eq!(
        at.latest,
        Occurrence {
            day: -1,
            unix: -86400
        }
    );
    assert_eq!(at.next, Occurrence { day: 0, unix: 0 });
}
#[test]
fn spring_skips_preserve_minutes_and_fall_runs_once() {
    let new_york = local("EST5EDT,M3.2.0,M11.1.0");
    let gap = plan(Daily, 2, 30);
    let shifted = Occurrence {
        day: 20520,
        unix: 1772955000,
    };
    assert_eq!(
        new_york.window(&gap, clock(shifted.unix - 1)).unwrap(),
        Window {
            latest: Occurrence {
                day: 20519,
                unix: 1772868600
            },
            next: shifted
        }
    );
    assert_eq!(
        new_york.window(&gap, clock(shifted.unix)).unwrap(),
        Window {
            latest: shifted,
            next: Occurrence {
                day: 20521,
                unix: 1773037800
            }
        }
    );
    let fold = plan(Daily, 1, 30);
    let first = Occurrence {
        day: 20758,
        unix: 1793511000,
    };
    for dt in [0, 1799, 1800, 3599, 3600, 3601] {
        assert_eq!(
            new_york.window(&fold, clock(first.unix + dt)).unwrap(),
            Window {
                latest: first,
                next: Occurrence {
                    day: 20759,
                    unix: 1793601000
                }
            }
        );
    }
    let half = local("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0");
    assert_eq!(
        half.window(&plan(Daily, 2, 15), clock(1791042300)).unwrap(),
        Window {
            latest: Occurrence {
                day: 20730,
                unix: 1791042300
            },
            next: Occurrence {
                day: 20731,
                unix: 1791126900
            }
        }
    );
}

#[test]
fn refuse_untrusted_time_and_zone_without_overflow() {
    let c = local("UTC0");
    let t = clock(1793511000);
    let s = plan(Daily, 0, 0);
    for bad in [
        Clock {
            synced_at: None,
            ..t
        },
        Clock {
            synced_at: Some(13599),
            ..t
        },
        Clock {
            synced_at: Some(100001),
            ..t
        },
        Clock {
            monotonic: u64::MAX,
            ..t
        },
    ] {
        assert_eq!(c.window(&s, bad), Err(Error::Clock));
    }
    for bad in [
        Clock { zone_at: None, ..t },
        Clock {
            zone_at: Some(99939),
            ..t
        },
        Clock {
            zone_at: Some(u64::MAX),
            ..t
        },
        Clock {
            zone_generation: 8,
            ..t
        },
    ] {
        assert_eq!(c.window(&s, bad), Err(Error::Zone));
    }
    for second in [i64::MAX, i64::MIN] {
        assert_eq!(c.window(&s, clock(second)), Err(Error::Range));
    }
    for bad in [
        plan(Friday, 24, 0),
        plan(Daily, 0, 60),
        plan(Monday, 255, 255),
    ] {
        assert_eq!(c.window(&bad, t), Err(Error::Schedule));
    }
    assert!(Calendar::new(0, Zone::Posix("MSK-3")).is_err());
    for name in [
        "",
        "MSK-3\n",
        ":Europe/Moscow",
        "UTC+25",
        "ABC1DEF",
        "UTC0\0",
        "bad zone",
        &"X".repeat(4096),
    ] {
        assert!(Calendar::new(7, Zone::Posix(name)).is_err());
    }
}

fn tzif() -> Vec<u8> {
    let mut b = vec![0; 44];
    b[..4].copy_from_slice(b"TZif");
    b[39] = 2;
    b[43] = 8;
    b[35] = 1;
    b.extend(1325239200i32.to_be_bytes());
    b.push(1);
    b.extend((-36000i32).to_be_bytes());
    b.extend([0, 0]);
    b.extend(50400i32.to_be_bytes());
    b.extend([0, 4]);
    b.extend(b"OLD\0NEW\0");
    b
}
#[test]
fn explicit_tzif_can_skip_a_whole_day() {
    let c = Calendar::new(7, Zone::Tzif(&tzif())).unwrap();
    let t = clock(1325283300);
    // The skipped Friday occurs on Saturday. Its weekly identity is still Friday.
    assert_eq!(
        c.window(&plan(Friday, 12, 15), t).unwrap().latest,
        Occurrence {
            day: 15338,
            unix: t.unix
        }
    );
    // A daily collision represents one run for the latest eligible day.
    let s = plan(Daily, 12, 15);
    let at = Occurrence {
        day: 15339,
        unix: t.unix,
    };
    assert_eq!(c.window(&s, t).unwrap().latest, at);
    assert_eq!(c.window(&s, clock(t.unix - 1)).unwrap().next, at);
}
#[test]
fn tzif_uses_64_bit_transitions_and_rejects_mixed_versions() {
    let mut block = tzif();
    block[4] = b'2';
    // A slim compatibility block with no 32-bit transitions.
    let mut file = block[..44].to_vec();
    file[35] = 0;
    file.extend(&block[49..]);
    let second = file.len();
    file.extend(&block[..44]);
    file.extend(2208988800i64.to_be_bytes());
    file.extend(&block[48..]);
    file.extend(b"\n\n");
    let calendar = Calendar::new(7, Zone::Tzif(&file)).unwrap();
    let at = calendar
        .window(&plan(Daily, 14, 0), clock(2208988800))
        .unwrap();
    assert_eq!(
        at.latest,
        Occurrence {
            day: 25567,
            unix: 2208988800
        }
    );
    let mut mixed = file.clone();
    mixed[second + 4] = b'3';
    assert!(Calendar::new(7, Zone::Tzif(&mixed)).is_err());
    file.extend(b"\nother\n");
    assert!(Calendar::new(7, Zone::Tzif(&file)).is_err());
}

#[test]
fn tzif_is_one_bounded_complete_file() {
    let good = tzif();
    for n in 0..good.len() {
        assert!(Calendar::new(7, Zone::Tzif(&good[..n])).is_err());
    }
    for (idx, value) in [(0, 0), (4, b'9'), (10, 1), (32, 255), (48, 2), (53, 2)] {
        let mut bad = good.clone();
        bad[idx] = value;
        assert!(Calendar::new(7, Zone::Tzif(&bad)).is_err());
    }
    let mut bad = good.clone();
    bad.extend(b"other");
    assert!(Calendar::new(7, Zone::Tzif(&bad)).is_err());
    assert!(Calendar::new(7, Zone::Tzif(&vec![0; 65537])).is_err());
}

// Apply one fixture change independently to the legacy and active blocks.
fn check_tzif_blocks(mut changed: Vec<u8>, valid: bool) {
    let mut clean = tzif();
    for version in [b'2', b'3', b'4'] {
        clean[4] = version;
        changed[4] = version;
        for (first, second) in [(&changed, &clean), (&clean, &changed)] {
            let mut file = first.clone();
            file.extend(&second[..44]);
            // Widen the fixture's positive 32-bit transition to 64 bits.
            file.extend([0; 4]);
            file.extend(&second[44..]);
            file.extend(b"\n\n");
            assert_eq!(Calendar::new(7, Zone::Tzif(&file)).is_ok(), valid);
        }
    }
    changed[4] = 0;
    assert_eq!(Calendar::new(7, Zone::Tzif(&changed)).is_ok(), valid);
}

#[test]
fn validate_offsets_in_every_tzif_block() {
    for (offset, valid) in [
        (-89999, true),
        (93599, true),
        (-90000, false),
        (93600, false),
        (i32::MIN, false),
        (i32::MAX, false),
    ] {
        let mut b = tzif();
        b[49..53].copy_from_slice(&offset.to_be_bytes());
        check_tzif_blocks(b, valid);
    }
}

#[test]
fn ut_indicators_require_standard_time_for_the_same_type() {
    for (standard, ut, valid) in [
        (&[0, 1][..], [0, 1], true),
        (&[][..], [0, 0], true),
        (&[1, 0][..], [0, 1], false),
        (&[][..], [1, 0], false),
    ] {
        let mut b = tzif();
        b[23] = 2;
        b[27] = standard.len() as u8;
        b.extend(standard);
        b.extend(ut);
        check_tzif_blocks(b, valid);
    }
}

#[cfg(target_os = "linux")]
mod jobs {
    use super::*;
    use minos_core::{
        model::{Component, Document, Node, NodeSettings, Subscription, Update, UpdateSource},
        schedule::{Jobs, Outcome, Phase, Recovery, Scheduler, Target, Tick},
    };
    fn tick(unix: i64) -> Tick {
        let monotonic = unix as u64;
        Tick {
            clock: Clock {
                unix,
                monotonic,
                synced_at: Some(monotonic),
                zone_at: Some(monotonic),
                zone_generation: 7,
            },
            epoch: 1,
        }
    }
    const DUE: i64 = 86400 * 20000;
    fn document(n: usize) -> Document {
        let mut d = Document {
            revision: 1,
            ..Default::default()
        };
        for i in 0..n {
            d.subscriptions.push(Subscription {
                id: format!("private{i}"),
                url: format!("https://feed.invalid/key{i}").into(),
                user_agent: None,
                hwid: None,
                schedule: plan(Daily, 0, 0),
                filter_mode: 0,
                include: vec![],
                exclude: vec![],
            });
        }
        d
    }
    #[test]
    fn pending_observes_intermediate_disable_and_preserves_unaffected_eligibility() {
        let c = local("UTC0");
        let mut s = Scheduler::default();
        let mut d = document(3);
        d.subscriptions[0].schedule = plan(Daily, 23, 59);
        let first = Jobs::new(&d).unwrap();
        let claim = s.poll(&first, &c, tick(DUE - 60)).unwrap().unwrap();
        let pending = s.pending().unwrap();
        let mut off = d.clone();
        off.revision = 2;
        off.subscriptions[1].schedule.check = false;
        let second = Jobs::new(&off).unwrap();
        assert!(s.poll(&second, &c, tick(DUE - 30)).unwrap().is_none());
        let seq = s.generation();
        assert!(s.poll(&second, &c, tick(DUE)).unwrap().is_none());
        assert_eq!(s.generation(), seq);
        let mut on = d.clone();
        on.revision = 3;
        let third = Jobs::new(&on).unwrap();
        let now = tick(DUE + 30);
        assert!(s.poll(&third, &c, now).unwrap().is_none());
        assert_eq!(s.pending().unwrap().generation, pending.generation);
        assert_eq!(s.pending().unwrap().revision, 1);
        assert_eq!(s.authorize(&third, &c, now, &claim), Err(Error::Stale));
        s.recover(&third, &c, now, pending.generation, Recovery::AbandonCheck)
            .unwrap();
        let next = s.poll(&third, &c, now).unwrap().unwrap();
        assert_eq!(next.target_in(&third).unwrap(), Target::Subscription(2));
        s.complete(&third, &c, now, &next, Outcome::Success)
            .unwrap();
        assert!(s.poll(&third, &c, now).unwrap().is_none());
        assert_eq!(seq, pending.generation + 1);
    }
    #[test]
    fn pending_disable_cancels_only_the_affected_retry() {
        let c = local("UTC0");
        let mut s = Scheduler::default();
        let d = document(3);
        let first = Jobs::new(&d).unwrap();
        let now = tick(DUE);
        let mut retry = vec![];
        for _ in 0..2 {
            let claim = s.poll(&first, &c, now).unwrap().unwrap();
            retry.push(claim.target_in(&first).unwrap());
            s.complete(&first, &c, now, &claim, Outcome::Transient)
                .unwrap();
        }
        let _pending = s.poll(&first, &c, now).unwrap().unwrap();
        let generation = s.pending().unwrap().generation;
        let mut off = d.clone();
        off.revision += 1;
        let Target::Subscription(index) = retry[0] else {
            panic!()
        };
        off.subscriptions[index].schedule.check = false;
        assert!(s
            .poll(&Jobs::new(&off).unwrap(), &c, tick(DUE + 5))
            .unwrap()
            .is_none());
        let mut on = d.clone();
        on.revision += 2;
        let restored = Jobs::new(&on).unwrap();
        let later = tick(DUE + 55);
        assert!(s.poll(&restored, &c, later).unwrap().is_none());
        assert_eq!(
            s.recover(&restored, &c, later, s.generation(), Recovery::AbandonCheck),
            Err(Error::Stale)
        );
        s.recover(&restored, &c, later, generation, Recovery::AbandonCheck)
            .unwrap();
        let ready = tick(DUE + 60);
        let surviving = s.poll(&restored, &c, ready).unwrap().unwrap();
        assert_eq!(surviving.attempt(), 2);
        assert_eq!(surviving.target_in(&restored).unwrap(), retry[1]);
        s.complete(&restored, &c, ready, &surviving, Outcome::Success)
            .unwrap();
        assert!(s.poll(&restored, &c, ready).unwrap().is_none());
    }
    #[test]
    fn observing_a_later_revision_invalidates_all_old_authority() {
        let c = local("UTC0");
        let mut s = Scheduler::default();
        let d = document(1);
        let first = Jobs::new(&d).unwrap();
        let now = tick(DUE);
        let claim = s.poll(&first, &c, now).unwrap().unwrap();
        let mut later = d.clone();
        later.revision += 1;
        let second = Jobs::new(&later).unwrap();
        assert!(s.poll(&second, &c, now).unwrap().is_none());
        for graph in [&first, &second] {
            assert_eq!(s.authorize(graph, &c, now, &claim), Err(Error::Stale));
        }
        assert!(s.poll(&first, &c, now).is_err());
    }
    #[test]
    fn register_future_only_catch_up_latest_and_preserve_across_edits() {
        let mut d = document(1);
        let mut s = Scheduler::default();
        let c = local("UTC0");
        let jobs = Jobs::new(&d).unwrap();
        assert!(s.poll(&jobs, &c, tick(DUE + 1)).unwrap().is_none());
        let seq = s.generation();
        assert!(seq > 0);
        for at in [DUE + 1, DUE + 600, DUE + 86399] {
            assert!(s.poll(&jobs, &c, tick(at)).unwrap().is_none());
            assert_eq!(s.generation(), seq);
        }
        let now = tick(DUE + 4 * 86400 + 123);
        d.revision += 1;
        d.start_delay_secs += 1;
        let jobs = Jobs::new(&d).unwrap();
        let claim = s.poll(&jobs, &c, now).unwrap().unwrap();
        assert_eq!(claim.occurrence().unix, DUE + 4 * 86400);
        assert!(s.poll(&jobs, &c, now).unwrap().is_none());
        assert!(!claim.automatic());
        assert!(s.begin_activation(&jobs, &c, now, &claim).is_err());
        s.complete(&jobs, &c, now, &claim, Outcome::Success)
            .unwrap();
        assert!(s
            .complete(&jobs, &c, now, &claim, Outcome::Success)
            .is_err());
        for at in [DUE, DUE + 4 * 86400, DUE + 4 * 86400 + 300] {
            assert!(s.poll(&jobs, &c, tick(at)).unwrap().is_none());
        }
        let status = &s.status(&jobs, &c, now).unwrap()[0];
        assert_eq!(status.phase, Phase::Succeeded);
        assert_eq!(status.last_attempt, Some(now.clock.unix));
        let diagnostic = format!(
            "{claim:?}{status:?}{}",
            serde_json::to_string(status).unwrap()
        );
        for secret in ["private", "feed.invalid", "key0"] {
            assert!(!diagnostic.contains(secret));
        }
    }
    #[test]
    fn disable_reenable_and_changed_private_job_do_not_replay() {
        let mut d = document(1);
        let mut s = Scheduler::default();
        let c = local("UTC0");
        d.subscriptions[0].schedule.check = false;
        d.subscriptions[0].schedule.automatic = true;
        for (i, (check, when)) in [
            (false, DUE),
            (true, DUE + 10),
            (false, DUE + 86400),
            (true, DUE + 86401),
        ]
        .into_iter()
        .enumerate()
        {
            d.revision += 1;
            d.subscriptions[0].schedule.check = check;
            let jobs = Jobs::new(&d).unwrap();
            assert!(s.poll(&jobs, &c, tick(when)).unwrap().is_none(), "{i}");
            assert_eq!(s.status(&jobs, &c, tick(when)).unwrap()[0].enabled, check);
        }
        d.revision += 1;
        d.subscriptions[0].url = "https://feed.invalid/changed".into();
        assert!(s
            .poll(&Jobs::new(&d).unwrap(), &c, tick(DUE + 2 * 86400 + 1))
            .unwrap()
            .is_none());
        let mut invalid = tick(DUE + 3 * 86400);
        invalid.clock.synced_at = None;
        let seq = s.generation();
        assert!(s.poll(&Jobs::new(&d).unwrap(), &c, invalid).is_err());
        assert_eq!(seq, s.generation());
        assert!(s
            .poll(&Jobs::new(&d).unwrap(), &c, tick(DUE + 3 * 86400))
            .unwrap()
            .is_some());
    }
    #[test]
    fn retries_are_spaced_finite_and_never_implicit_after_interruption() {
        let d = document(1);
        let jobs = Jobs::new(&d).unwrap();
        let mut s = Scheduler::default();
        let c = local("UTC0");
        for (attempt, delta, wait) in [(1, 0, 60), (2, 60, 300), (3, 360, 0)] {
            let now = tick(DUE + delta);
            let claim = s.poll(&jobs, &c, now).unwrap().unwrap();
            assert_eq!(claim.attempt(), attempt);
            s.complete(&jobs, &c, now, &claim, Outcome::Transient)
                .unwrap();
            if wait > 0 {
                assert!(s
                    .poll(&jobs, &c, tick(DUE + delta + wait - 1))
                    .unwrap()
                    .is_none());
                assert_eq!(
                    s.status(&jobs, &c, now).unwrap()[0].retry_at,
                    Some(DUE + delta + wait)
                );
            }
        }
        assert!(s.poll(&jobs, &c, tick(DUE + 86399)).unwrap().is_none());
        let now = tick(DUE + 86400);
        let claim = s.poll(&jobs, &c, now).unwrap().unwrap();
        assert_eq!(claim.attempt(), 1);
        s.complete(&jobs, &c, now, &claim, Outcome::Permanent)
            .unwrap();
        assert!(s.poll(&jobs, &c, tick(DUE + 86500)).unwrap().is_none());
        let now = tick(DUE + 2 * 86400);
        let claim = s.poll(&jobs, &c, now).unwrap().unwrap();
        let reboot = Tick { epoch: 2, ..now };
        assert!(s.authorize(&jobs, &c, reboot, &claim).is_err());
        let generation = s.generation();
        assert!(s
            .recover(&jobs, &c, reboot, generation - 1, Recovery::AbandonCheck)
            .is_err());
        s.recover(&jobs, &c, reboot, generation, Recovery::AbandonCheck)
            .unwrap();
        assert!(s.poll(&jobs, &c, reboot).unwrap().is_none());
        assert!(s.authorize(&jobs, &c, now, &claim).is_err());
    }
    #[test]
    fn exact_authority_and_activation_recovery_survive_reordering_and_removal() {
        let mut d = document(2);
        d.nodes.push(Node {
            id: "chosen".into(),
            subscription: None,
            settings: NodeSettings::Socks {
                host: "private.invalid".into(),
                port: 80,
                auth: None,
            },
        });
        for row in &mut d.subscriptions {
            row.schedule.automatic = true;
            row.schedule.route = Route::Node("chosen".into());
        }
        let jobs = Jobs::new(&d).unwrap();
        let mut s = Scheduler::default();
        let c = local("UTC0");
        let now = tick(DUE);
        let claim = s.poll(&jobs, &c, now).unwrap().unwrap();
        s.authorize(&jobs, &c, now, &claim).unwrap();
        assert!(claim.automatic());
        for shifted in [
            tick(DUE - 1),
            tick(DUE + 301),
            Tick { epoch: 2, ..now },
            Tick {
                clock: Clock {
                    monotonic: now.clock.monotonic + 4,
                    ..now.clock
                },
                ..now
            },
        ] {
            assert!(s.authorize(&jobs, &c, shifted, &claim).is_err());
        }
        let changed = Tick {
            clock: Clock {
                zone_generation: 8,
                ..now.clock
            },
            ..now
        };
        assert!(s
            .authorize(
                &jobs,
                &Calendar::new(8, Zone::Posix("MSK-3")).unwrap(),
                changed,
                &claim
            )
            .is_err());
        for kind in 0..4 {
            let mut other = d.clone();
            match kind {
                0 => other.subscriptions.swap(0, 1),
                1 => other.subscriptions[0].hwid = Some("changed".into()),
                2 => {
                    other.nodes[0].settings = NodeSettings::Socks {
                        host: "elsewhere.invalid".into(),
                        port: 80,
                        auth: None,
                    }
                }
                _ => other.revision += 1,
            }
            let stale = Jobs::new(&other).unwrap();
            assert!(claim.target_in(&stale).is_err());
            assert_eq!(claim.revision(), d.revision);
            assert!(s.authorize(&stale, &c, now, &claim).is_err());
            assert!(s
                .complete(&stale, &c, now, &claim, Outcome::Success)
                .is_err());
        }
        s.begin_activation(&jobs, &c, now, &claim).unwrap();
        assert!(s.begin_activation(&jobs, &c, now, &claim).is_err());
        assert!(s
            .complete(&jobs, &c, now, &claim, Outcome::Transient)
            .is_err());
        let pending = s.pending().unwrap();
        assert!(pending.activating);
        let mut removed = d.clone();
        removed.revision += 1;
        let Target::Subscription(index) = claim.target_in(&jobs).unwrap() else {
            panic!()
        };
        removed.subscriptions.remove(index);
        let new = Jobs::new(&removed).unwrap();
        assert!(s.poll(&new, &c, now).unwrap().is_none());
        assert!(s
            .recover(&new, &c, now, pending.generation, Recovery::AbandonCheck)
            .is_err());
        s.recover(&new, &c, now, pending.generation, Recovery::Applied)
            .unwrap();
        let remaining = s.poll(&new, &c, now).unwrap().unwrap();
        assert_eq!(remaining.target_in(&new).unwrap(), Target::Subscription(0));
        s.complete(&new, &c, now, &remaining, Outcome::Success)
            .unwrap();
        d.revision += 2;
        assert!(s.poll(&Jobs::new(&d).unwrap(), &c, now).unwrap().is_none());
    }
    #[test]
    fn time_rollback_during_edit_never_predates_first_eligibility() {
        let mut d = document(1);
        let mut s = Scheduler::default();
        let c = local("UTC0");
        assert!(s
            .poll(&Jobs::new(&d).unwrap(), &c, tick(DUE + 5))
            .unwrap()
            .is_none());
        d.revision += 1;
        d.subscriptions[0].hwid = Some("changed".into());
        let rollback = Tick {
            epoch: 2,
            ..tick(DUE)
        };
        let jobs = Jobs::new(&d).unwrap();
        assert!(s.poll(&jobs, &c, rollback).unwrap().is_none());
        assert!(s
            .poll(
                &jobs,
                &c,
                Tick {
                    epoch: 2,
                    ..tick(DUE + 86400)
                }
            )
            .unwrap()
            .is_some());
    }

    #[test]
    fn deleted_job_never_predates_first_eligibility_after_rollback() {
        let c = local("UTC0");
        let mut s = Scheduler::default();
        let mut d = document(1);
        assert!(s
            .poll(&Jobs::new(&d).unwrap(), &c, tick(DUE + 5))
            .unwrap()
            .is_none());
        let mut empty = document(0);
        empty.revision = 2;
        assert!(s
            .poll(&Jobs::new(&empty).unwrap(), &c, tick(DUE + 6))
            .unwrap()
            .is_none());
        d.revision = 3;
        let restored = Jobs::new(&d).unwrap();
        let rollback = |at| Tick {
            epoch: 2,
            ..tick(at)
        };
        for at in [DUE - 1, DUE] {
            assert!(s.poll(&restored, &c, rollback(at)).unwrap().is_none());
        }
        assert!(s
            .poll(&restored, &c, rollback(DUE + 86400))
            .unwrap()
            .is_some());
    }

    #[test]
    fn retired_roster_overflow_preserves_eligibility_and_attempts() {
        let c = local("UTC0");
        for attempted in [false, true] {
            let mut s = Scheduler::default();
            let roster = |revision, batch| {
                let mut d = document(80);
                d.revision = revision;
                for sub in &mut d.subscriptions {
                    sub.id.push_str(&format!("batch{batch}"));
                }
                d
            };
            let at = if attempted { DUE } else { DUE + 5 };
            for batch in 0..2 {
                let d = roster(batch + 1, batch);
                let jobs = Jobs::new(&d).unwrap();
                if attempted {
                    for _ in 0..80 {
                        let claim = s.poll(&jobs, &c, tick(at)).unwrap().unwrap();
                        s.complete(&jobs, &c, tick(at), &claim, Outcome::Success)
                            .unwrap();
                    }
                }
                assert!(s.poll(&jobs, &c, tick(at)).unwrap().is_none());
            }
            let mut empty = document(0);
            empty.revision = 3;
            assert!(s
                .poll(&Jobs::new(&empty).unwrap(), &c, tick(at + 1))
                .unwrap()
                .is_none());
            let rollback = |unix| Tick {
                epoch: 2,
                ..tick(unix)
            };
            for batch in 0..2 {
                let d = roster(batch + 4, batch);
                let restored = Jobs::new(&d).unwrap();
                for unix in [DUE - 1, DUE] {
                    assert!(s.poll(&restored, &c, rollback(unix)).unwrap().is_none());
                }
            }
            let d = roster(6, 0);
            assert!(s
                .poll(&Jobs::new(&d).unwrap(), &c, rollback(DUE + 86400))
                .unwrap()
                .is_some());
        }
    }

    #[test]
    fn folds_zone_changes_and_instance_identity_do_not_reuse_permission() {
        let mut d = document(1);
        d.subscriptions[0].schedule = plan(Daily, 1, 30);
        let jobs = Jobs::new(&d).unwrap();
        let mut a = Scheduler::default();
        let mut b = Scheduler::default();
        let ny = local("EST5EDT,M3.2.0,M11.1.0");
        let at = tick(1793511000);
        let first = a.poll(&jobs, &ny, at).unwrap().unwrap();
        let other = b.poll(&jobs, &ny, at).unwrap().unwrap();
        assert!(a.authorize(&jobs, &ny, at, &other).is_err());
        a.complete(&jobs, &ny, at, &first, Outcome::Success)
            .unwrap();
        assert!(a
            .poll(&jobs, &ny, tick(at.clock.unix + 3600))
            .unwrap()
            .is_none());
        let fixed = Calendar::new(8, Zone::Posix("EST5")).unwrap();
        let mut later = tick(at.clock.unix + 3600);
        later.clock.zone_generation = 8;
        assert!(a.poll(&jobs, &fixed, later).unwrap().is_none());
        let mut edit = d.clone();
        edit.revision += 1;
        assert!(b.status(&Jobs::new(&edit).unwrap(), &ny, at).is_err());
    }
    #[test]
    fn maximum_jobs_do_not_starve_or_merge_and_blocked_routes_are_isolated() {
        let mut d = document(128);
        for component in [
            Component::Geoip,
            Component::Geosite,
            Component::Xray,
            Component::Geoview,
            Component::Minos,
        ] {
            let source = if matches!(component, Component::Geosite | Component::Geoip) {
                UpdateSource::Runetfreedom
            } else {
                UpdateSource::SignedPackage
            };
            let mut schedule = plan(Daily, 0, 0);
            schedule.automatic = true;
            d.updates.push(Update {
                component,
                source,
                schedule,
            });
        }
        let mut s = Scheduler::default();
        let c = local("UTC0");
        let jobs = Jobs::new(&d).unwrap();
        let mut seen = vec![];
        for i in 0..133 {
            let at = tick(DUE + i);
            let claim = s.poll(&jobs, &c, at).unwrap().unwrap();
            assert!(!seen.contains(&claim.target_in(&jobs).unwrap()));
            seen.push(claim.target_in(&jobs).unwrap());
            if matches!(
                claim.target_in(&jobs).unwrap(),
                Target::Update(Component::Geosite | Component::Geoip)
            ) {
                assert!(s.begin_activation(&jobs, &c, at, &claim).is_err());
            }
            s.complete(
                &jobs,
                &c,
                at,
                &claim,
                if i == 0 {
                    Outcome::Transient
                } else {
                    Outcome::Success
                },
            )
            .unwrap();
        }
        let retry = s.poll(&jobs, &c, tick(DUE + 133)).unwrap().unwrap();
        assert_eq!(retry.target_in(&jobs).unwrap(), seen[0]);
        d.revision += 1;
        d.subscriptions[0].schedule.route = Route::Block;
        d.subscriptions[1].schedule.route = Route::Profile("main".into());
        let mut fresh = Scheduler::default();
        let jobs = Jobs::new(&d).unwrap();
        let claim = fresh.poll(&jobs, &c, tick(DUE)).unwrap().unwrap();
        assert!(!matches!(
            claim.target_in(&jobs).unwrap(),
            Target::Subscription(0 | 1)
        ));
        assert_eq!(
            fresh
                .status(&jobs, &c, tick(DUE))
                .unwrap()
                .iter()
                .filter(|r| r.blocked)
                .count(),
            2
        );
    }
}
