//! Stand-in for provider ownership in disposable directories only.
//! This module is never part of a shipping daemon or library.
use super::*;
use crate::{
    model::Document,
    service::{Server, Unavailable as Offline},
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

struct Lab(PathBuf);
impl Lab {
    fn write(&self, file: &str, value: &[u8]) -> Result<(), Error> {
        let path = self.0.join(format!("{file}.new"));
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(value)?;
        f.sync_all()?;
        fs::rename(path, self.0.join(file))?;
        fs::File::open(&self.0)?.sync_all()?;
        Ok(())
    }
    fn owner(&self) -> String {
        fs::read_to_string(self.0.join("owner")).unwrap_or_default()
    }
    fn guard(&self) -> Result<(), Error> {
        if fs::read(self.0.join("guard"))? == b"held" {
            Ok(())
        } else {
            Err(Uncertain)
        }
    }
    fn verify(&self, name: &str) -> Result<(), Error> {
        if self.owner() == name {
            Ok(())
        } else {
            Err(Uncertain)
        }
    }
}
impl Provider for Lab {
    fn available(&self) -> bool {
        !self.0.join("disabled").exists()
    }
    fn fence(&mut self, _: Duration) -> Result<(), Error> {
        self.write("guard", b"held")
    }
    fn idle(&mut self, d: &Document, _: Duration) -> Result<(), Error> {
        match self.owner().as_str() {
            "" if d.revision == 0 && !self.0.join("owner").exists() => {
                self.write("owner", b"original")
            }

            "original" | "restored" if d.revision == 0 => Ok(()),
            "committed" if d.revision > 0 => Ok(()),
            _ => Err(Uncertain),
        }
    }
    fn backup(&mut self, next: u64, _: Duration) -> Result<(), Error> {
        self.guard()?;
        if self.0.join("refuse").exists() {
            return Err(Rejected);
        }
        self.write("manifest", format!("synthetic-owner-{next}").as_bytes())
    }
    fn manifest(&mut self, next: u64, _: Duration) -> Result<Vec<u8>, Error> {
        let raw = fs::read(self.0.join("manifest"))?;
        if raw != format!("synthetic-owner-{next}").as_bytes() {
            return Err(Uncertain);
        }
        Ok(raw)
    }
    fn install(&mut self, candidate: &Document, _: Duration) -> Result<(), Error> {
        self.guard()?;
        if !matches!(self.owner().as_str(), "original" | "restored") || candidate.revision == 0 {
            return Err(Uncertain);
        }
        self.write("owner", b"testing")
    }
    fn observe(&mut self, _: &Document, end: Duration) -> Result<(), Error> {
        if self.0.join("overrun").exists() {
            std::thread::sleep(end.saturating_sub(now()?));
        }
        if self.0.join("revoke").exists() {
            return Err(Rejected);
        }
        self.guard()?;
        self.verify("testing")
    }
    fn reconcile(
        &mut self,
        outcome: Outcome,
        next: u64,
        d: &Document,
        _: Duration,
    ) -> Result<(), Error> {
        self.guard()?;
        if self.0.join("uncertain").exists() {
            return Err(Uncertain);
        }
        match (&outcome, self.owner().as_str()) {
            (Outcome::Restore, "original" | "restored" | "testing")
            | (Outcome::Finalize, "testing" | "committed") => (),
            _ => return Err(Uncertain),
        }
        let name = match outcome {
            Outcome::Restore if d.revision == 0 => "restored",
            Outcome::Finalize if d.revision == next => "committed",
            _ => return Err(Uncertain),
        };
        self.write("owner", name.as_bytes())?;
        self.verify(name)
    }
}
fn open(dir: &Path) -> Result<Controller, Error> {
    let s = Store::open_for_test(&dir.join("store")).map_err(|_| Uncertain)?;
    Controller::with_provider(s, Offline, Some(Box::new(Lab(dir.into()))))
}
pub(super) fn guest(dir: &Path, stop: &AtomicBool) -> Result<(), Error> {
    let m = fs::symlink_metadata(dir)?;
    if !dir.starts_with("/tmp")
        || dir.canonicalize()? != dir
        || !m.is_dir()
        || m.uid() != fs::metadata("/proc/self")?.uid()
        || m.mode() & 0o7777 != 0o700
    {
        return Err(Denied);
    }
    let path = dir.join("control");
    if !path.exists() {
        fs::DirBuilder::new().mode(0o700).create(&path)?;
    }
    Server::bind_with(&path, || open(dir))?.run(stop)
}

use serde_json::{json, Value};
use Method::*;
const S: Scope = [3; 32];
const ID: &str = "cccccccccccccccccccccccccccccccc";
const TICKET: &str = "dddddddddddddddddddddddddddddddd";
struct Temp {
    lab: Lab,
}
impl Temp {
    fn new() -> Self {
        let dir = PathBuf::from("/tmp").join(format!("minos-trial-{}", fresh_nonce().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self { lab: Lab(dir) }
    }
    fn queue(&self) -> Controller {
        let mut c = open(&self.lab.0).unwrap();
        let next = c.store.first_revision().unwrap();
        c.proposals.fixture(S, ID.into(), TICKET.into(), next);
        let start = json!({"id":ID,"ticket":TICKET,"base_revision":"0"});
        assert_eq!(
            request(&mut c, TrialStart, [7; 32], &start),
            Err(ExpiredEdit)
        );
        assert_eq!(
            request(&mut c, TrialStart, S, &start).unwrap()["state"],
            "starting"
        );
        assert_eq!(request(&mut c, TrialStart, S, &start), Err(Busy));
        assert!(c.store.trial().unwrap().is_none());
        c
    }
    fn ready(&self) -> Controller {
        let mut c = self.queue();
        drive(&mut c);
        assert_eq!(poll(&mut c)["state"], "testing");
        c
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.lab.0).unwrap();
    }
}
fn request(c: &mut Controller, m: Method, s: Scope, b: &Value) -> Result<Value, Error> {
    c.handle(m, Some(s), b.to_string().as_bytes(), now().unwrap() + CHECK)
        .map(|r| serde_json::to_value(r).unwrap())
}
fn poll(c: &mut Controller) -> Value {
    request(c, TrialPoll, S, &json!({"id":ID})).unwrap()
}
fn drive(c: &mut Controller) {
    c.drive_trial(&AtomicBool::new(false))
}
fn active(c: &mut Controller) -> &mut Test {
    let Work::Testing(t) = &mut c.trials.active.as_mut().unwrap().work else {
        panic!()
    };
    t
}
fn finish(c: &mut Controller) {
    let token = poll(c)["confirmation"].clone();
    assert_ne!(token, ID);
    assert_ne!(token, TICKET);
    let body = json!({"id":ID,"confirmation":token});
    assert_eq!(request(c, TrialFinish, [2; 32], &body), Err(ExpiredEdit));
    assert_eq!(
        request(c, TrialFinish, S, &body).unwrap()["state"],
        "committing"
    );
    assert_eq!(request(c, TrialFinish, S, &body), Err(ExpiredEdit));
    assert_eq!(
        request(c, TrialCancel, S, &json!({"id":ID})),
        Err(ExpiredEdit)
    );
}
#[test]
fn ownership_loss_cannot_be_erased_by_fencing() {
    let temp = Temp::new();
    let mut c = temp.ready();
    temp.lab.write("owner", b"foreign").unwrap();
    finish(&mut c);
    drive(&mut c);
    assert_eq!(poll(&mut c)["state"], "uncertain");
    assert_eq!(temp.lab.owner(), "foreign");
    assert!(c.store.trial().unwrap().is_some());
}
#[test]
fn late_polls_do_not_resurrect_stale_evidence() {
    for delay in [10, 20, 120, 3600] {
        let temp = Temp::new();
        let mut c = temp.ready();
        let t = active(&mut c);
        let beat = t.beat;
        let late = t.end - TESTING + Duration::from_secs(delay);
        let r = c
            .trials
            .request(TrialPoll, S, json!({"id":ID}).to_string().as_bytes(), late)
            .unwrap();
        assert_eq!(serde_json::to_value(r).unwrap()["state"], "restoring");
        assert_eq!(active(&mut c).beat, beat);
    }
}

#[test]
fn only_live_scoped_confirmation_commits_and_lost_replies_are_pollable() {
    let tmp = Temp::new();
    let mut c = tmp.ready();
    for m in [Status, Review, Submit, Reconnect, Jobs, Propose] {
        assert_eq!(request(&mut c, m, S, &json!({})), Err(Busy));
    }
    assert_eq!(
        request(&mut c, TrialReady, S, &json!({})).unwrap()["enabled"],
        false
    );
    assert_eq!(
        request(&mut c, TrialPoll, [4; 32], &json!({"id":ID})),
        Err(ExpiredEdit)
    );
    assert_eq!(
        request(
            &mut c,
            TrialFinish,
            S,
            &json!({"id":ID,"confirmation":TICKET})
        ),
        Err(ExpiredEdit)
    );
    finish(&mut c);
    drive(&mut c);
    for _ in 0..2 {
        assert_eq!(poll(&mut c), json!({"id":ID,"state":"committed"}));
    }
    assert_eq!(tmp.lab.owner(), "committed");
    assert_eq!(c.store.load().unwrap().revision, 1);
    assert!(c.store.trial().unwrap().is_none());
    c.trials.prune(now().unwrap() + RETAIN);
    assert_eq!(
        request(&mut c, TrialPoll, S, &json!({"id":ID})),
        Err(ExpiredEdit)
    );
}

#[test]
fn pre_stage_refusal_and_stale_admission_never_install_a_candidate() {
    for refusal in ["refuse", "disabled", "expired"] {
        let tmp = Temp::new();
        let mut c = tmp.queue();
        tmp.lab.write(refusal, b"1").unwrap();
        if refusal == "expired" {
            let Work::Starting(s) = &mut c.trials.active.as_mut().unwrap().work else {
                panic!()
            };
            s.end = Duration::ZERO;
        }
        drive(&mut c);
        assert_eq!(poll(&mut c)["state"], "refused");
        assert!(c.store.trial().unwrap().is_none());
        assert_eq!(tmp.lab.owner(), "original");
    }
}

#[test]
fn cancelled_revoked_and_late_confirmation_restore_under_fence() {
    for mode in [
        "cancel",
        "revoked",
        "guard",
        "late",
        "stop",
        "observation",
        "beat",
    ] {
        let tmp = Temp::new();
        let mut c = tmp.ready();
        match mode {
            "cancel" => {
                assert_eq!(
                    request(&mut c, TrialCancel, S, &json!({"id":ID})).unwrap()["state"],
                    "restoring"
                );
            }
            "observation" => tmp.lab.write("revoke", b"1").unwrap(),
            "beat" => {
                active(&mut c).beat = now().unwrap();
                assert_eq!(poll(&mut c)["state"], "restoring");
            }
            _ => {
                finish(&mut c);
                match mode {
                    "revoked" => tmp.lab.write("revoke", b"1").unwrap(),
                    "guard" => tmp.lab.write("guard", b"lost").unwrap(),
                    "late" => {
                        let Work::Committing(t) = &mut c.trials.active.as_mut().unwrap().work
                        else {
                            panic!()
                        };
                        t.end = Duration::ZERO;
                    }
                    _ => (),
                }
            }
        }
        c.drive_trial(&AtomicBool::new(mode == "stop"));
        assert_eq!(poll(&mut c)["state"], "restored", "{mode}");
        assert_eq!(tmp.lab.owner(), "restored");
        tmp.lab.guard().unwrap();
        assert_eq!(c.store.first_revision(), Ok(2));
    }
}
#[test]
fn closed_until_external_reconciliation_and_no_tickets_after_restart() {
    for commit in [false, true] {
        let tmp = Temp::new();
        let mut c = tmp.ready();
        if commit {
            finish(&mut c);
        } else {
            request(&mut c, TrialCancel, S, &json!({"id":ID})).unwrap();
        }
        tmp.lab.write("uncertain", b"1").unwrap();
        drive(&mut c);
        assert_eq!(poll(&mut c)["state"], "uncertain");
        assert_eq!(request(&mut c, Review, S, &json!({})), Err(Uncertain));
        let path = &tmp.lab.0;
        drop(c);
        assert!(matches!(
            Controller::new(Store::open_for_test(&path.join("store")).unwrap(), Offline),
            Err(Uncertain)
        ));
        assert!(matches!(open(path), Err(Uncertain)));
        fs::remove_file(path.join("uncertain")).unwrap();
        tmp.lab.write("manifest", b"bad").unwrap();
        assert!(matches!(open(path), Err(Uncertain)));
        assert_eq!(tmp.lab.owner(), "testing");
        tmp.lab.write("manifest", b"synthetic-owner-1").unwrap();
        let mut new = open(path).unwrap();
        assert_eq!(
            tmp.lab.owner(),
            if commit { "committed" } else { "restored" }
        );
        assert_eq!(
            request(&mut new, TrialPoll, S, &json!({"id":ID})),
            Err(ExpiredEdit)
        );
        assert!(new.store.trial().unwrap().is_none());
        assert_eq!(new.store.load().unwrap().revision, u64::from(commit));
    }
}
#[test]
fn disconnected_client_needs_no_additional_request_to_restore() {
    let tmp = Temp::new();
    let mut c = tmp.ready();
    active(&mut c).beat = now().unwrap() + Duration::from_millis(100);
    let server = Server::bind_with(&tmp.lab.0, || Ok(c)).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let worker = s.spawn(|| server.run(&stop));
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while tmp.lab.owner() == "testing" && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let result = tmp.lab.owner();
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert_eq!(result, "restored");
    });
}

#[test]
fn unavailable_recovery_cannot_clear_a_pending_record() {
    let tmp = Temp::new();
    drop(tmp.ready());
    tmp.lab.write("disabled", b"1").unwrap();
    assert!(matches!(open(&tmp.lab.0), Err(Uncertain)));
    assert_eq!(tmp.lab.owner(), "testing");
    tmp.lab.guard().unwrap();
    fs::remove_file(tmp.lab.0.join("disabled")).unwrap();
    let c = open(&tmp.lab.0).unwrap();
    assert_eq!(tmp.lab.owner(), "restored");
    assert_eq!(c.store.first_revision(), Ok(2));
}
#[test]
fn finish_overrunning_its_deadline_during_observation_does_not_commit() {
    let tmp = Temp::new();
    let mut c = tmp.ready();
    tmp.lab.write("overrun", b"1").unwrap();
    finish(&mut c);
    let Work::Committing(t) = &mut c.trials.active.as_mut().unwrap().work else {
        panic!()
    };
    t.end = now().unwrap() + Duration::from_millis(100);
    drive(&mut c);
    assert_eq!(poll(&mut c)["state"], "restored");
    assert_eq!(tmp.lab.owner(), "restored");
}
#[test]
fn observations_and_heartbeats_never_extend_absolute_limit() {
    let tmp = Temp::new();
    let mut c = tmp.ready();
    let start = active(&mut c).end - TESTING;
    let key = json!({"id":ID}).to_string();
    for n in [19, 38, 57, 76, 95, 114, 119, 120] {
        let at = start + Duration::from_secs(n);
        active(&mut c).observe = at + CHECK;
        let r = c.trials.request(TrialPoll, S, key.as_bytes(), at).unwrap();
        let r = serde_json::to_value(r).unwrap();
        if n == 120 {
            assert_eq!(r["state"], "restoring")
        } else {
            assert_eq!(r["remaining"], 120 - n)
        }
    }
}

#[test]
fn expired_reconciliation_cannot_forget_the_owner_obligation() {
    let tmp = Temp::new();
    let mut c = tmp.ready();
    let live = active(&mut c).live.clone();
    c.store.select_trial(&live, false, || true).unwrap();
    let due = c.store.trial().unwrap().unwrap();
    let receipt = Reconciled(due, Duration::ZERO);
    assert_eq!(c.store.close_trial(receipt), Err(StoreError::Conflict));
    assert!(c.store.trial().unwrap().is_some());
}
