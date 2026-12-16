# Minos LuCI access and proxy editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Manage ordered client and Docker access policies and local direct or routed proxy servers from LuCI with the existing atomic review, submit and rollback controller.

**Architecture:** Typed row operations over paginated read-only data, targeted row review with explicit high impact acknowledgement. Separate scoped editor screens under Minos. Preserve credentials by immutable identity, never request or return secret contents. No automatic changes to host firewall.

**Tech Stack:** Rust, LuCI, Chromium and OpenWrt.

## Global Constraints
- TDD, scoped commits, independent QA then independent architecture and quality review. No live router, external services, sensitive data or changes to network state. No new dependencies. Bounded allocations. No untyped patching of private data. Preserve existing status, events and boolean approval contracts.
- Include realistic Docker bridge bypass and direct 10801/10802, mixed 10800, IPv4/IPv6, MAC, port range, protocol and profile/DNS; fresh authority and explicit user consent before weakening protections. Never claim active if controller has no verified runtime.

### Task 1. Access policy and listener editor

**Files:** minos-core/src/draft*, minos-core/src/service*, minos-cli/src/rpc.rs, openwrt/usr/share/rpcd/acl.d/minos.json, luci-app-minos, lab/ui, service tests and docs/luci.md.

- [ ] Verify paged reads, ordered insert/update/delete/move, collisions, stale revisions, secret preservation, no cross-tab confirmation, warnings and approval for bypass or network exposure. Exercise CLI RPC, Chromium, and real disposable guest.
- [ ] Implement service and browser editors for ACL and local proxy servers. Preview and confirm via controller. Show consequences of direct exceptions and distinguish firewall4 controls. Run targeted tests, QA and architecture review.
