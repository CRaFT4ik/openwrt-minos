# Minos scheduler Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Reuse the established developer, QA and independent reviewer.

**Goal:** Schedule authenticated checks and automatic updates exactly in the configured router timezone across restarts without cron edits. Keep checks, operator approvals and activation separate.

**Architecture:** Pure calendar calculation, serialized durable admission and a controller interface to begin and complete a single job. State is private, bounded and crash-consistent with one writer. No network or firmware changes in this chapter.

**Tech Stack:** Rust stable Linux musl, jiff 0.2 with alloc and no defaults, existing Store and model, synthetic dates and disposable files.

## Global Constraints
- TDD, QA and independent architecture review per task. No live router, provider or host edits. Follow established environment and use synthetic credentials only. No raw URLs, identifiers, private errors or secrets in diagnostics.
- Calendar uses trusted explicit POSIX router TZ or TZif bytes, never host local time. No process-global environment mutation. Require synchronized wall time and generation-bound timezone. Reject stale, invalid, oversized, conflicting or missing evidence. Earliest occurrence on DST fold, shift across gap. Local civil dates and UTC seconds stay distinct. Handle after 2038. No panic on boundaries.
- Subscriptions and each supported component retain schedule, enabled check, automatic flag and exact selected route. Disabled jobs do not run. Do not silently combine jobs with distinct routes or permissions. Latest missed occurrence after startup only, no backlog storm. No retroactive runs before first enablement. Persist future eligibility across restarts, including interrupted controller restart. Serialize jobs with bounded backoff for transient failures. Revalidate exact configuration and admit only current work. Reboot, rollback of wall clock and DST folds must not duplicate a successful or unconfirmed attempt. No background write on polling unchanged state. Never treat a claimed job as completed. Expose sanitized state for LuCI. Changes via LuCI only.
- Fail closed on unsafe paths, disk failures, corruption and uncertain durability. Bound storage size and number of tracked jobs. Keep previous generation intact. Crash during activation requires reconciliation with active state, never blind retry. Scheduler owns no live side effects and cannot activate any job. Controller activation, LuCI RPC and installation get later gates.

---

### Task 1. Local schedule boundaries

**Files:** minos-core/src/schedule.rs, minos-core/src/schedule/calendar.rs, minos-core/src/lib.rs, minos-core/tests/schedule.rs, Cargo.lock, minos-core/Cargo.toml.

- [ ] TDD exact daily and weekly boundaries, router MSK-3 Friday 04 and Saturday 06, UTC offsets with fractional hours, DST gap/fold, missing time evidence, invalid calendar input and numeric boundaries.
- [ ] Implement bounded trusted conversion, latest and next occurrence, stable day identity. Prove using independent reference including ARM64. Commit.

### Task 2. Job selection and recovery decisions

**Files:** minos-core/src/schedule/{jobs,state}.rs, minos-core/src/schedule.rs, minos-core/tests/schedule.rs.

- [ ] TDD enablement, disable, changes to private source and revision, selected route, time rollback, late startup, repeated polling, retry budget, stale outcomes and interruption. Test max jobs and multiple matching occurrences. Preserve check-only behavior.
- [ ] Implement deterministic typed decisions, bounded sanitized status and exact lease. Avoid starvation, automatic retry on uncertain activation or duplicating a job across reboots. Commit.

### Task 3. Durable claim and completion

**Files:** README.md, minos-core/src/schedule/storage.rs, minos-core/src/schedule.rs, minos-core/src/store.rs, minos-core/tests/schedule.rs.

- [ ] TDD single writer, crashes before and after each persistence boundary, dangerous files, full disk, stale state, safe interruption and refusal before verified storage. Demonstrate unchanged polls produce no writes.
- [ ] Implement durable admission integrated with Store and prove staged recovery in isolated ARM OpenWrt. Verify compatibility, bounds, diagnostics and QA. Clarify library versus service status and loopback address in download documentation per prior branch review. Commit. Request whole-branch review.
