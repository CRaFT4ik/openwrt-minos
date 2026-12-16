# Minos automatic subscription checks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A user configures a real HTTPS subscription in LuCI. A background check runs at its scheduled time without a browser. Cumulative use of existing durable scheduling, download, body validation and subscription proposal code. Provide accurate last attempt and next run plus conflict and blocked states via private service and LuCI. Keep activation separate from download until normal proposal approval or safe automatic policy allows it.

**Architecture:** Run actual transfer in one bounded background worker per controller, with no mutable access to the Store. Scheduler claims and results remain under the existing single writer. Recheck all authority before acceptance. No duplicate cron, shell scripts, fake successes or owner writes outside the controller. Leave unrelated user-network changes and unverified update sources blocked. Provide a typed provider boundary and the first isolated, real implementation for the guest using its trusted RTC and test CA only. Ordinary daemon never authorizes a transfer in the absence of commissioning, trusted time, or verified routing. Use existing HTTPS integrity checks, TLS and bounded response. Avoid new dependencies.

**Tech Stack:** Rust, OpenWrt ARM, LuCI, procd, typed schedule storage.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Lab guest on internal TAP only. No live router or internet. Synthetic HTTPS feed, no user data. Preserve interactive responsiveness, guard and recovery. No updates during outage. No URLs, keys, headers or downloaded material in status or logs. Refuse stale jobs and credential or route changes. No duplicate login cases. No downloading under an unverified path. No execution of downloaded data.
- Normal schedule interval and durable restart semantics in lab. Keep production hooks implementable without reconstructing the controller. Test unchanged, malformed and stale observations and delayed results after edits. Support a clean shutdown during blocked network I/O.

### Task 1. Scheduled feed checks

**Files:** minos-core/src/{service,schedule,subscription,download,transaction}, minos-cli, openwrt, luci-app-minos, lab, docs/luci.md.

- [ ] Verify autonomous schedule and actual verified HTTPS in isolated ARM, expose safe result and next occurrence, last-attempt state surviving restart. Refuse unauthorized claims, stale results and duplicate work.
- [ ] Add LuCI observability without secret or unbounded projection. Do not silently auto-accept changed identity or advance a reported effective revision on a check. Run scoped tests, independent QA and review.
