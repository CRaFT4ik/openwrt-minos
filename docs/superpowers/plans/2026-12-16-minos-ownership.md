# Minos DNS ownership Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Activate the existing resolver plan in OpenWrt under a durable, exclusive transition. Retain ACME and local zones. Handle presence and absence of https-dns-proxy. Do not silently restore plaintext on failure.

**Architecture:** Typed, internal host API in minos-core behind controller custody. Require an actual guard over resolver output and forwarding through rollback. Use the existing ownership planner, captures and probe evidence. No generic RPC writes, no arbitrary file or shell inputs, no board names. Test isolated guest only, no production activation.

**Tech Stack:** Rust, UCI, nftables, procd, local DNS fixtures.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Exercise restarts, losing a writer, stale snapshots, power loss and conflicting ownership. Snapshot both UCI namespaces and volatile backup state before stopping the automatic writer. Reject concurrent deltas instead of overwriting unrelated edits. Respect selection, revision and board evidence gates. No calls to real DNS or providers.
- Never alter package files. Never infer ownership from a listening port alone. Preserve unrelated options, lists and domain exceptions exactly. No raw configuration or credentials in logs. Prefer a single restart. Verify proof of readiness independently for TCP and UDP and guard against fallback and loops. Leave runtime unavailable if the transition is incomplete.

### Task 1. Guarded DNS ownership

**Files:** minos-core/src/dns, minos-core/src/transaction, lab, docs/luci.md.

- [x] Test ownership transfer using recorded synthetic OpenWrt state with automatic proxy, stopped proxy, absent package and system mode, no-resolv with local providers, domain exceptions and external resolver changes. Real guest observation must agree after restart, reboot, conflicts and recovery.
- [x] Implement transaction, validation and recovery with a scoped authority. Restrict execution to the isolated lab pending platform commissioning. Targeted tests, review and independent guest checks before merge.
