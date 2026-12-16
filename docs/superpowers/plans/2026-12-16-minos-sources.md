# Minos LuCI node and subscription editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Add, replace or remove manual Xray and SOCKS nodes and HTTPS subscriptions in LuCI. Reuse typed confirmation and stamped edit isolation. Keep private values write-only and subscription-owned nodes protected.

**Architecture:** Catalog projections and exact non-secret review summary with separate private inputs delivered only in review. Controller retains one bounded private change per authenticated scope and destroys it on invalidation. Do not copy tokens to public projections or private scratch files. Legacy source compatibility through existing parser and validator.

**Tech Stack:** Rust, LuCI, Chromium, OpenWrt.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Offline and disposable lab only. No live service or credential access. Synthetic inputs only. No secret values in URLs for UI transport, logs, status, events, review replies, errors, tests output or Debug. No network activity to parse a source. No changes without consent, no cascade deletion. Reuse existing private data path and canonical IDs.
- Distinguish storing an HTTPS feed from running downloads. Display limitations and effects. New subscriptions disabled until separately scheduled. No downgrade of TLS or silent overwrite of private fields. No session identifier in edit content. Preserve existing approval safeguards.

### Task 1. Node and source administration

**Files:** minos-core/src/draft*, minos-core/src/subscription*, minos-core/src/model*, minos-core/src/service*, minos-cli/src/rpc.rs, luci-app-minos, lab/ui, service tests and docs/luci.md.

- [ ] Verify manual VLESS Vision import, SOCKS and shunt, protected managed nodes, URL edits preserving all other private values, referential integrity, stale confirmation, malformed links, scope isolation and redaction. Include real LuCI in isolated guest.
- [ ] Implement node and subscription forms, bounded typed RPC, preview with only operation and public metadata, confirmed handoff and documentation. No production enablement.
