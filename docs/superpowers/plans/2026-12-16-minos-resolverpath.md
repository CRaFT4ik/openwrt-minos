# Minos DNS path integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** In ordinary OpenWrt builds report what the active primary dnsmasq and optional https-dns-proxy actually use, match against Minos intent, distinguish local, system, mixed, unconfirmed and unavailable, with counts of direct exceptions, bootstrap, ECS and changes made by package manager. Preserve support for hosts with no optional packages. Use the same typed assessment to gate future handover.

**Architecture:** Reuse dns::openwrt::capture, ownership and probe. Bound work off controller thread, keep single-writer semantics and revision/age limits. Real loopback DNS probes for local identity only with no external data, guarded assumptions explicit. Do not equate inferred configuration with wire evidence. Compare all intended destinations and no-resolv constraints. No activation authority. Keep reusable reconciliation input for controlled handover.

**Tech Stack:** Rust, dnsmasq, OpenWrt, LuCI, procd.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated synthetic fixtures only. No router operations. No externally routed queries. Only bounded enum/count/boolean diagnostics. No addresses, account identifiers, domains or URLs in public output. Do not cause DNS fallback, change any service, or create a separate proxy.
- Never assume that DNS is encrypted from service availability. Show when package is absent or stopped and how it relates to configured mode. Support explicit system resolution without recommending implicit ISP fallback.

### Task 1. Actual resolver state and intent
- [x] Write targeted tests including package absent, UCI pending, stale evidence, mismatch with running state, explicit exceptions and bootstrap.
- [x] Connect production DNS inventory to the sole owner, limited read RPC and LuCI. Add explanation for consumers.
- [x] Validate with targeted tests, Chromium and ARM guest. Check permissions and disclosure.
- [x] Obtain independent QA and architecture and quality review before merge.
