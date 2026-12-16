# Minos automatic subscription refresh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A scheduled HTTPS feed with automatic updates explicitly enabled can update nodes through the actual guarded activation controller, preserve existing routing choices and retain the last verified document on failure. No manual commands.

**Architecture:** Pass a bounded private proposal from the verified worker to the sole owner. Revalidate exact source, revision, identity, permit, time and runtime. Reuse Refresh::stage_checked and activation, record durable intent before any effect and reconcile interrupted updates using positive evidence only. Keep the existing check-only path. Never expose private node data. Refuse uncertain commit, risky changes and incompatible mappings.

**Tech Stack:** Rust, OpenWrt, LuCI, procd, isolated ARM HTTPS fixture.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated fixture only. No live router. No weakening network, policy, privacy, journal or shutdown controls. No extra cron or persistent subscription material outside Store.
- No silent automatic activation of removal, key rotation, random fingerprints or unverified transport. Preserve manual-review-required state. Keep dashboard revision and automatic policy accurate.

### Task 1. Guarded automatic subscription activation
- [ ] Write failing tests for actual refresh promotion, stale and risky results, interrupted activation and no duplicate on restart.
- [ ] Implement integration with the existing controller and durable schedule, plus public status in LuCI.
- [ ] Exercise targeted Rust tests, UI and isolated guest with a real synthetic HTTPS response. Confirm next run, matching revision and absence of duplicate fetch after service restart.
- [ ] Obtain independent QA and architecture and quality review before merge.
