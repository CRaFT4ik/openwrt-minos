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
