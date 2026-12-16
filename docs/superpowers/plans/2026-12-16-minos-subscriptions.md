# Minos subscriptions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Reuse the established developer, QA and reviewer by owner request.

**Goal:** Prepare genuine subscription refreshes for the supported VLESS REALITY Vision deployment, preserving manual choices, references and the last working generation.

**Architecture:** Pure bounded decoding, separate graph reconciliation and revision-bound staging. Reuse Document validation, import and Store. No network I/O in this chapter. Download, jobs, LuCI and system activation have separate gates.

**Tech Stack:** Rust stable, synthetic offline fixtures, Xray, Linux, ARM64 OpenWrt.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review after each task. Use only synthetic data. No live access, host changes, production credentials, package installs or updates. Root only inside unshare -n for lab network tests.
- Input is secret and untrusted. Never execute it. No arbitrary paths, command interpolation, public output containing raw data, source URLs, node names, endpoints, credentials or subscription identifiers other than approved public opaque IDs. No unbounded allocations, implicit TLS exceptions, parse warnings silently ignored, unsafe URL or header logic, global network calls or persistent writes during preview.
- Support raw and standard or URL-safe base64 VLESS lists with strict padding and bounded decoded data. Reject partial data, empty/failing results, unsupported active settings, control characters, conflicts, ambiguous identity and invalid parameters. Uniform bounded diagnostics. No guessing a transport, fingerprint or TLS downgrade. Require full graph validation. Trusted migration preserves explicitly approved existing settings. No new insecure approvals. Manual overrides take precedence on refresh.
- Follow PassWall2 keyword semantics for decoded remarks as verified against the [reference implementation](https://raw.githubusercontent.com/Openwrt-Passwall/openwrt-passwall2/main/luci-app-passwall2/root/usr/share/passwall2/subscribe.lua#L72-L134) and synthetic import. Literal case-sensitive keywords. Split each row on the pipe delimiter and ignore empty pieces. Mode 0 passes all, 1 excludes blacklist matches, 2 requires whitelist, 3 whitelist beats blacklist, 4 blacklist beats whitelist. Resolve mode 5 through explicit inherited settings from migration. No implicit interpretation without global evidence. Legacy import currently handles a restricted global default. Preserve old supported cases and reject unrepresentable effects. No public display of remote labels.
- Preserve IDs across reorder, name and SNI change when independent identity is unambiguous. Never rebind an old ID to another service, subscription or endpoint on the basis of array index, display name, shared UUID alone or heuristic. Never mutate manual nodes. Avoid recycling an ID after removal. Preserve references including disabled settings, rule targets, listener routes and update jobs. Explicitly handle fingerprint_override, fragmentation and timeout, noise, bidirectional ties, duplicates and removal of a referenced node. Never turn failure into a mass deletion.
- Only a fully validated, approved candidate may be staged under an exact revision. Retain the previous working graph through failure. Revalidate against local edits and avoid concurrent writes, including pending disarm. Check-only, dry run and unchanged result never cause storage churn. Do not autonomously confirm, activate, roll back unrelated work, or start a daemon.

## Review Focus

- Distinguish attacker-controlled identity from operator-approved references. Validate secret handling in Debug/errors/CLI, pathological sizes, malformed percent encoding, duplicate query keys including aliases, IPv6 literals, missing or changing names, altered UUID or host, losing an active endpoint, filter precedence and explicit route references, stale snapshot after unrelated changes, repeated refresh and failure of downstream preflight. Compare generated Xray configuration and actual isolated Xray behavior on updated synthetic fixtures.

---

### Task 1. Bounded feed and keyword parser

**Files:** minos-core/src/{lib,subscription}.rs, minos-core/src/subscription/{parse,filter}.rs, minos-core/src/import/passwall.rs, minos-core/tests/subscription.rs, related model and import fixtures

- [x] TDD hostile and valid inputs, reference filter truth table, inherited settings including backwards compatibility, secrets, realistic escaped VLESS, oversized and truncated raw and base64 feeds. Verify native and ARM tests.
- [x] Implement strict supported feed decoding, import of effective filter settings and typed validation without side effects. Keep remote data private. Commit.

### Task 2. Reconcile and stage refreshes

**Files:** minos-core/src/subscription{.rs,/refresh.rs}, minos-core/src/store.rs, minos-core/tests/{subscription,refresh}.rs, lab/test_refresh.py as needed

- [x] TDD graph preservation with synthetic imported documents, duplicate identity, insecure settings, endpoint loss, manual overrides, secret rotation, stale store and interrupted stage. Test check-only and idempotent refresh. Exercise isolated Xray and ARM64.
- [x] Implement pure typed reconciliation, bounded secret-free preview and conditional stage with exact revision, explicit source provenance and downstream validation gates. Preserve the prior graph until separately confirmed. Commit and request branch review.
