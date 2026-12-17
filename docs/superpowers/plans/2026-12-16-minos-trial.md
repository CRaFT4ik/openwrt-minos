# Timed takeover and loss of session implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A timeout or process loss during the first PassWall2 switch must restore the prior selection. A confirmation of the import alone cannot start a switch. Rehearse on isolated systems only.

**Architecture:** Keep the existing single-writer Store selector as the only durable commit point. Persist explicit recovery intent before any external changes. Hold the candidate pending through the trial. A controller restart rolls back an unconfirmed selector. Recover external ownership according to the durable record plus the exact selected generation, even if a process died in the middle of completion. Recovery must never infer that a policy is effective from a selector alone. Keep rescue held through ambiguous results. Do not silently drop Kill Switch, change SSH access, or operate on a real router.

**Tech Stack:** Rust, OpenWrt, procd, LuCI, QEMU.

### Task 1. Bind retryable trials to a fresh prepared source and a durable selection
- [ ] Require the correct editor, tab, id, independently generated prepared ticket and live deadline. Revalidate exact private evidence on consumption. Make canceled, expired, concurrent or replayed work inert. A clean rollback to revision zero must permit a new preparation without reusing a reserved number.
- [ ] Stage under an uninterrupted writer lease. Persist a versioned recovery record with private selection identity before authorizing any takeover operation. Classify reopened states including interruption, confirmed, rolled back, corrupt, incomplete cleanup and supersession. Refuse ambiguous state. No arbitrary paths, raw credentials or replacement Store protocol.
- [ ] Test real disk state at each cut, full disk or failed writes, reissue after rollback and secret drift after preparation. QA and architecture review before continuing.

### Task 2. Run an explicit time-bounded activation and restore workflow
- [ ] Separate trial start, backend validation, client confirmation and cancel. Enforce an absolute boot-time deadline in the controller independently of LuCI polling. Protect loss of controller and restore before normal service startup. Require recovery of actual service ownership before deleting recovery intent.
- [ ] Exclude configuration, job and reconnect writes while pending. Require continuous verified candidate evidence for final commitment. On missed deadline, session loss, cancellation or observed failures restore original ownership under rescue. Handle ambiguous outcomes without retrying a change.
- [ ] Exercise the real service loop, process loss, reboot of a disposable guest, loss of a browser, double submission, expiry during I/O and evidence changes. No reliance on test acknowledgements for real authorization. Independent QA and architecture review.

### Task 3. Wire trial administration through LuCI
- [ ] Present a distinct trial action only for a capable runtime with a verified fallback. Show who currently owns traffic, remaining time, next checks, explicit permanent confirmation and immediate rollback.
- [ ] Verify with Chromium and isolated guest. Leave real activation disabled until the production service and safety adapter are commissioned. Independent QA and architecture review.
