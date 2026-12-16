# Minos client DNS capture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep explicit LAN and Docker clients on the chosen shared resolver even across DNS outages, avoiding accidental bootstrap capture and stale conntrack leaks.

**Architecture:** Implement a separate typed optional capture plan integrated into the existing transactional nft batch. Retain the current compile API when unused. Selected traffic returns before transparent diversion. Use prerouting destination NAT after the -150 classification and before fw4 DNAT, then verify the resulting local path after DNAT. Prevent older mappings from leaking even with the Kill Switch off. No unmanaged table, RPDB edits, INPUT grants or changes to firewall4. Keep local resolver OUTPUT separate.

**Tech Stack:** Rust, nftables, Linux namespaces, Xray, OpenWrt.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and architecture review. Lab namespaces only. No live router access. Verify data packets, preserve interoperation with existing Xray tests.
- Scope first to selected ingress interfaces with common DNS policy. Respect trusted bypass and published replies, no WAN or lo capture. Never hijack unrestricted service replies. Unknown inputs keep normal protection. Per-source ordered ACL expansion follows later.
- Distinguish shared DNS forced, blocked during transition, and explicitly disabled. Never silently substitute the system path. No claims of blocking arbitrary client HTTPS.

## Review Focus

- Validate observed L3 ownership, interface exclusions and overlaps, independent block_853, port 53 UDP/TCP, reply direction and original tuples. Do not overload the transparent socket mark.
- Earlier conntrack entries in both families can retain direct paths when redirect is added. Reproduce in a namespace with NAT hooks already present. An existing redirect toward a different external IP/port must not evade checks either. Deny invalid/untracked traffic when selected.
- Ensure no global side effects on LAN-local DHCP, SSH or IP families without local addresses. Require explicit block for unavailable resolver across both proxy and native modes.

---

### Task 1. Shared DNS interception

**Files:** minos-core/src/transit.rs, minos-core/src/transit/dns.rs, minos-core/examples/transit_lab.rs, minos-core/tests/transit_dns.rs, lab/test_dns_capture.py

- [x] Red tests demonstrating prior direct flow leak, ACL exclusions, stale destination rewrite, independent DoT blocking, IPv6 and IPv4. Include working local resolver and namespace WAN control plus socket-level assertions for TCP/UDP.
- [x] Add optional validated capture to guarded and unguarded modes, without mutating observed inputs or allowing accidental broad matching. Verify positive redirect and reply source, provider failure, DNS bypass, blocked transition and ordinary transit. Commit.

### Task 2. Interoperability with live transparent delivery

**Files:** lab/services.py, lab/test_dns_capture.py, minos-core/src/transit/dns.rs

- [x] Exercise selected clients against real Xray while capturing plain DNS, router self traffic, SSH and unrelated connectivity during failures. Check same policy without transparent diversion and repeat after rule replacement.
- [x] Correct any issues with strict scope and commit. Require whole-branch review.
