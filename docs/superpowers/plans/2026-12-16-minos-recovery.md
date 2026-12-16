# Minos automatic engine recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Keep the existing guard and control service after a lost Xray child or remote path, and re-establish service automatically after a retry delay without relying on an open LuCI tab, new revision, manual restart or reboot. Never retry a failed user edit automatically.

**Architecture:** Use the existing single controller, store authority, isolation checks and recovery mechanism. Procd still owns controller crash recovery. Rate-limit reconnection, expose unavailable observations during loss, preserve live WAN SSH and protected forwarding. Scope retries to known recoverable process or peer failures. No retry loop on lost custody, detached configuration, foreign kernel rules, uncertain durability, concurrent changes, authority expiry or revocation. No recertifying a misconfigured platform. Prevent replay of stale previews. The same code should be usable for commissioned production providers later. Default build remains unavailable.

**Tech Stack:** Rust, OpenWrt ARM, procd, Xray, LuCI.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Lab guest on internal TAP only. No router operations. No unbounded retries, no stale health or appending revisions. Inspect writes and bound flash wear while disconnected. Test recovery while the browser is closed and safe operator stop during wait. Distinguish probe outage from Xray exit.

### Task 1. Controlled recovery

**Files:** minos-core/src/{transaction,service,xray}, minos-cli, docs/luci.md.

- [ ] Verify missing authority and foreign interference prohibit retry; handle runtime loss without waiting for a poll. Test normal restart, rate limiting, service stop, pending requests and stale confirmations.
- [ ] Verify a guest after Xray child death and remote outage. Keep prior successful dual-stack guard and direct access guarantees. Confirm actual fresh traffic after recovery. Independent QA and review before merge.
