# Minos LuCI routing editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Edit real route rules, ordered profile bindings and fallback decisions in LuCI. Reuse scoped access editor, service review and single selector.

**Architecture:** Extend typed row edits and catalog with routing rules, routing profiles and reference lists. Browser forms support multiple alternatives, domain and IP conditions, GeoSite, GeoIP, protocols, bridge and source selectors, profile matching strategy, sniffing, route preferences, ordering, FakeDNS and GeoView toggles.

**Tech Stack:** Rust, LuCI, Chromium, OpenWrt.

## Global Constraints
- TDD, scoped commits, independent QA and independent review. Offline and isolated guests only. No raw private fields, manual network changes or claims of activation. Never silently truncate large records, omit uneditable fields or weaken confirmation and revision checks. Use validation from model, preserve permitted graph dependencies, refuse invalid references.

### Task 1. Routing through LuCI

**Files:** minos-core/src/draft*, minos-core/src/service*, minos-cli/src/rpc.rs, luci-app-minos, lab/ui, service tests and docs/luci.md.

- [ ] Verify inserts, multi-condition edits, default route changes, reordered profile bindings, missing and cyclic references, stale approvals and deletion safety. Test RPC, Chromium, and real disposable guest.
- [ ] Extend paging and typed approvals. Implement accessible rule and profile forms and review summaries. Explain effects of OR vs AND, priorities, direct routing and DNS options. Run targeted tests, QA and architecture review.
