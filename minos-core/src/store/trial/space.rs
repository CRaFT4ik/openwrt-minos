use super::*;

#[test]
#[ignore = "dedicated disposable tmpfs in lab/test_trial_space.py"]
fn full_trial_selector() {
    let dir = Path::new("/tmp/minos-space");
    let root = dir.join("controller");
    let fill = dir.join("padding");
    assert!(fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .any(|l| l.split_whitespace().nth(4) == dir.to_str() && l.contains(" - tmpfs ")));
    let mut store = Store::open_for_test(&root).unwrap();
    let bytes = b"private-backup";
    let live = store
        .stage_trial(Document::default(), 1, bytes, || true)
        .unwrap();
    let before = fs::read(root.join(STATE)).unwrap();
    let mut output = File::create_new(&fill).unwrap();
    // Bound the attempted allocation even if the fixture was misconfigured.
    let error = output.write_all(&vec![1; 512 * 1024]).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    drop(output);
    assert_eq!(
        store.select_trial(&live, true, || true),
        Err(StoreError::Io)
    );
    assert!(store.trial().is_err());
    drop(store);
    // A restart while still full cannot persist rollback. Neither action
    // may destroy the pending selector or choose the unconfirmed candidate.
    assert!(Store::open_for_test(&root).is_err());
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    fs::remove_file(fill).unwrap();
    let mut store = Store::open_for_test(&root).unwrap();
    let due = store.trial().unwrap().unwrap();
    assert_eq!(due.outcome(), Outcome::Restore);
    assert!(due.matches(bytes));
    assert!(store.first_revision().is_err());
    let receipt = crate::service::trial::Reconciled::synthetic(&due, bytes).unwrap();
    store.close_trial(receipt).unwrap();
    assert_eq!(store.first_revision(), Ok(2));
}
