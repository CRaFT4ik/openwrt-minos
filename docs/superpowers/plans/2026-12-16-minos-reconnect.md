# Minos recovery in LuCI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A user can see why a previous verified connection is down and resume recovery from LuCI after the finite retry budget is exhausted. No terminal command or router reboot. Preserve Direct and WAN SSH and keep protected traffic guarded. Use explicit wording that distinguishes a queued attempt from an established VPN.

**Architecture:** Typed, sanitized recovery state from the active adapter, including backoff, exhaustion, timer, direct supervision and cause. Read via minos-read. Explicit user gesture under minos-apply, stale/replay-proof single use and server-side cooldown. Permit at most one extra attempt per operator request for the exact prior exhaustion; normal finite retry for new failures only. Do not repair unknown failures or relaunch on missing policy, proof, authority or custody. No candidate edits in recovery. No updates of existing durable settings. Keep automatic recovery autonomous.

**Tech Stack:** Rust, LuCI, OpenWrt, Xray, procd.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated fixture only. No router operations. No arbitrary commands or automatic retries of writes. A read or browser refresh may never trigger recovery. No opening a new route or marking availability without prior verified ownership and fresh application evidence.
- Support both independent direct supervision and no Direct listener. No automatic retry after exhaustion until explicitly requested, guard remains. If the owner cannot safely preserve evidence show unavailable. Do not disclose destinations, configuration or internal secrets.

### Task 1. Operator recovery
- [x] Verify authorized one-shot retry of known exhaustion and demonstrate cancellation, freshness, concurrency, cooldown, stale consent, tamper and denial cases.
- [x] Add actual service intent, typed RPC, ACL and integrated LuCI dashboard with guidance. No duplicate attempts on loss of reply.
- [x] Test real authenticated recovery with the WAN peer absent through exhaustion then restored. Confirm working traffic, original configuration and guard. Cover both LuCI permissions and failure states.
- [x] Independent QA and architecture and quality review before merge.
