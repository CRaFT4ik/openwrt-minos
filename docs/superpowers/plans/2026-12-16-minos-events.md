# Minos live LuCI log Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A live, localized, bounded journal in LuCI integrated end to end with minosd, private transport and rpcd. No shell, raw Xray or system log access.

**Architecture:** In-memory controller event ring. Only typed codes and coarse metadata. Read-only snapshot available independently of activation capability. No polling side effects. Accessible inline dashboard with automatic refresh and pausing. Extend existing protocols without changing status format.

**Tech Stack:** Rust, LuCI, Chromium, OpenWrt.

## Global Constraints
- TDD first per module, then independent QA and independent architecture and quality review. No live router, external services or sensitive inputs. No secrets, session or tab identifiers, addresses, payloads, domains, raw errors or arbitrary strings in events. No persistent writes. Keep existing edit and confirmation safeguards. No changes to network state.
- One feature, parallel disjoint backend and browser development. Work in feature/events. Targeted tests and eventual final regression. Observe transport size limits.

### Task 1. Live operational history

**Files:** minos-core/src/service*, minos-cli/src/rpc.rs, openwrt/usr/share/rpcd/acl.d/minos.json, luci-app-minos, lab/ui, service tests and docs/luci.md.

- [x] Verify first read, chronology, wrap, overflow, service restart, failure, stale results, permissions, denied writes, cancellation, controller transition evidence, repeated idle reads, no raw data disclosure. Exercise Rust RPC and Chromium timer behavior.
- [x] Add bounded journal of service startup, apply outcome and distinct runtime transitions. Typed snapshot method events under read ACL. Wire into LuCI with clear translation, pause, recovery on reconnection, bounded refresh, and actual scenarios. Run cross-build, independent QA and review.
