use super::*;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(PathBuf::from(format!(
            "/tmp/minos-trial-{}-{id}",
            std::process::id()
        )))
    }
    fn open(&self) -> Store {
        Store::open_for_test(&self.0).unwrap()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
impl Store {
    fn reconciled(&mut self, due: &Trial, backup: &[u8]) -> Result<()> {
        self.close_trial(crate::service::trial::Reconciled::synthetic(due, backup)?)
    }
}
const BACKUP: &[u8] = b"private-manifest";
fn stage(s: &mut Store) -> Trial {
    let next = s.first_revision().unwrap();
    s.stage_trial(Document::default(), next, BACKUP, || true)
        .unwrap()
}

#[test]
fn trial_only_reconciles_exact_selected_bytes_and_generation() {
    for commit in [true, false] {
        let t = Tmp::new();
        let mut s = t.open();
        let live = stage(&mut s);
        assert!(live.matches(BACKUP));
        assert!(!live.matches(b"other"));
        assert_eq!(live.outcome(), Outcome::Pending);
        assert!(s.confirm(1).is_err());
        assert!(s.rollback(1).is_err());
        assert!(s.check_selection().is_err());
        assert!(s.schedule_source().is_err());
        assert!(!fs::read_to_string(t.0.join(STATE))
            .unwrap()
            .contains("private-manifest"));
        if commit {
            s.select_trial(&live, true, || true).unwrap();
        }
        drop(s);
        let mut s = t.open();
        let due = s.trial().unwrap().unwrap();
        assert_eq!(
            due.outcome(),
            if commit {
                Outcome::Finalize
            } else {
                Outcome::Restore
            }
        );
        assert!(s.first_revision().is_err());
        assert!(s.check_activation(None).is_err());
        assert!(s.schedule_source().is_err());
        assert!(s.stage(Document::default(), u64::from(commit)).is_err());
        assert!(s.select_trial(&live, true, || true).is_err());
        assert!(s.schedule_write(ScheduleFile::Marker, b"x").is_err());
        s.reconciled(&due, BACKUP).unwrap();
        assert!(s.trial().unwrap().is_none());
        assert_eq!(s.load().unwrap().revision, u64::from(commit));
        if !commit {
            assert_eq!(s.first_revision(), Ok(2));
            let later = stage(&mut s);
            assert!(s.reconciled(&due, BACKUP).is_err());
            assert!(s.select_trial(&later, true, || false).is_err());
            s.select_trial(&later, false, || true).unwrap();
            let restore = s.trial().unwrap().unwrap();
            assert!(s.reconciled(&restore, b"other").is_err());
            s.reconciled(&restore, BACKUP).unwrap();
            assert_eq!(s.first_revision(), Ok(3));
        }
    }
}

#[test]
fn trial_crash_at_every_rename_never_forgets_a_published_obligation() {
    for (phase, cuts) in [(0, 9), (1, 3), (2, 3), (3, 4)] {
        for cut in 1..=cuts + 1 {
            let t = Tmp::new();
            let mut s = t.open();
            if phase > 0 {
                let live = stage(&mut s);
                if phase == 3 {
                    s.select_trial(&live, false, || true).unwrap();
                }
            }
            CUT.set(cut);
            let result = catch_unwind(AssertUnwindSafe(|| match phase {
                0 => {
                    stage(&mut s);
                }
                1 | 2 => s
                    .select_trial(&s.trial().unwrap().unwrap(), phase == 1, || true)
                    .unwrap(),
                _ => s.reconciled(&s.trial().unwrap().unwrap(), BACKUP).unwrap(),
            }));
            CUT.set(0);
            assert_eq!(result.is_err(), cut <= cuts, "phase {phase} cut {cut}");
            drop(s);
            let s = t.open();
            let due = s.trial().unwrap().map(|t| t.outcome());
            let expected = match phase {
                0 if cut < 8 => None,
                1 if cut >= 2 => Some(Outcome::Finalize),
                3 if cut >= 2 => None,
                _ => Some(Outcome::Restore),
            };
            assert_eq!(due, expected, "phase {phase} cut {cut}");
            if due.is_none() {
                assert_eq!(
                    s.first_revision(),
                    Ok(if phase == 0 && cut == 1 { 1 } else { 2 })
                );
            }
        }
    }
}

#[test]
fn trial_rejects_tamper_missing_evidence_and_failed_writes() {
    for bad in 0..8 {
        let t = Tmp::new();
        let mut s = t.open();
        let live = stage(&mut s);
        let path = t.0.join(STATE);
        let slot = t.0.join(SLOTS[1]);
        match bad {
            0 => fs::remove_file(&path).unwrap(),
            1 => fs::remove_file(&slot).unwrap(),
            2 => fs::write(&slot, b"{}").unwrap(),
            3 => {
                let mut b = fs::read(&slot).unwrap();
                b.push(b' ');
                fs::write(&slot, b).unwrap();
            }
            _ => {
                let mut v: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                match bad {
                    4 => v["high"] = 2.into(),
                    5 => v["format"]["trial_v1"]["manifest"] = serde_json::json!(vec![0; 32]),
                    6 => v["format"]["trial_v1"]["extra"] = true.into(),
                    _ => v["pending"] = false.into(),
                }
                fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
            }
        }
        assert!(s.trial().is_err());
        assert!(s.select_trial(&live, true, || true).is_err());
        drop(s);
        assert!(Store::open_for_test(&t.0).is_err(), "mutation {bad}");
    }
    let t = Tmp::new();
    let mut s = t.open();
    let live = stage(&mut s);
    fs::create_dir(t.0.join(TEMP)).unwrap();
    assert!(s.select_trial(&live, true, || true).is_err());
    assert!(s.trial().is_err());
    drop(s);
    fs::remove_dir(t.0.join(TEMP)).unwrap();
    assert_eq!(
        t.open().trial().unwrap().unwrap().outcome(),
        Outcome::Restore
    );
}

#[test]
fn stale_selector_does_not_authorize_later_generation_and_exhaustion_stays_closed() {
    let t = Tmp::new();
    let mut store = t.open();
    assert!(store
        .stage_trial(Document::default(), 1, b"", || true)
        .is_err());
    assert!(store
        .stage_trial(Document::default(), 1, BACKUP, || false)
        .is_err());
    assert_eq!(store.first_revision(), Ok(1));
    let live = stage(&mut store);
    store.select_trial(&live, false, || true).unwrap();
    let old = store.trial().unwrap().unwrap();
    let old_bytes = fs::read(t.0.join(STATE)).unwrap();
    store.reconciled(&old, BACKUP).unwrap();
    assert!(store
        .stage_trial(Document::default(), 1, BACKUP, || true)
        .is_err());
    let latest = stage(&mut store);
    fs::write(t.0.join(STATE), old_bytes).unwrap();
    assert!(store.select_trial(&latest, true, || true).is_err());
    drop(store);
    assert!(Store::open_for_test(&t.0).is_err());
    let t = Tmp::new();
    let mut store = t.open();
    store
        .publish(State {
            high: u64::MAX,
            ..store.state
        })
        .unwrap();
    assert_eq!(store.first_revision(), Err(StoreError::Conflict));
}

#[test]
fn load_pins_trial_bytes_and_locked_selector_in_all_outcomes() {
    for commit in [None, Some(true), Some(false)] {
        let t = Tmp::new();
        let mut s = t.open();
        let live = stage(&mut s);
        if let Some(commit) = commit {
            s.select_trial(&live, commit, || true).unwrap();
        }
        let revision = u64::from(commit != Some(false));
        assert_eq!(s.load().unwrap().revision, revision);
        let path = t.0.join(SLOTS[1]);
        let raw = fs::read(&path).unwrap();
        let mut changed = document(1, Some(&raw)).unwrap();
        changed.router_vpn = !changed.router_vpn;
        let replacement = encode(&changed).unwrap();
        document(1, Some(&replacement)).unwrap();
        fs::write(&path, replacement).unwrap();
        assert!(
            matches!(s.load(), Err(StoreError::Invalid)),
            "slot for {commit:?}"
        );
        let mut reformatted = raw.clone();
        reformatted.push(b' ');
        document(1, Some(&reformatted)).unwrap();
        fs::write(&path, reformatted).unwrap();
        assert!(
            matches!(s.load(), Err(StoreError::Invalid)),
            "whitespace for {commit:?}"
        );
        fs::write(path, raw).unwrap();
        assert_eq!(s.load().unwrap().revision, revision);
        let mut substitute = s.state;
        substitute.format = Format::Sha256;
        fs::write(t.0.join(STATE), serde_json::to_vec(&substitute).unwrap()).unwrap();
        assert!(
            matches!(s.load(), Err(StoreError::Conflict)),
            "selector for {commit:?}"
        );
    }
}
