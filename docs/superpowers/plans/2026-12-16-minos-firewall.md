# Minos nftables ownership Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Verify actual Minos rules against a bounded receipt from the installed generation and reject conflicting mark owners, flow offload or unverified guards.

**Architecture:** Keep semantic comparison and foreign inventory separate from live access. Canonicalize numeric nft JSON from transaction echo and current kernel table. Preserve order within each chain. Derive guarded status only from the actual forward hook, default drop and exact allowed exceptions. Use controller-private receipts scoped to boot and generation. Never infer ownership by name. Apply only through a later controller transaction.

**Tech Stack:** Rust, nftables numeric JSON, OpenWrt ARM, Linux namespaces.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD, independent QA and review. Use only synthetic fixtures or disposable namespaces. Never read or change real router or host network. Root only in an outer unshare -n test lab. No generic command runner available to user input. No raw address, rule, process or credential logging. Do not mix interpreted nft text with user data.
- Accept successful complete kernel echo only for a freshly compiled, checked plan under exclusive ownership. A receipt must be specific to the table and generation, contain no raw sensitive rules, reject duplicate keys and handles or unknown schema/objects and verify exact post-commit readback. A plan alone proves nothing. Generation and boot binding required on reopen. Failed, incomplete or stale capture never certifies a guard.
- Foreign firewall writers include Docker and fw4. Records using other mark bits may coexist if the write preserves all Minos bits. A global restore or unsupported writer must block activation. Validate both packet and conntrack marks and offload. System and tc inventory are additional caller responsibilities. Do not silently bless unsupported base chains or uncontrolled transitions.

## Review Focus

- Tamper order, policy, expressions, sets, handles, unrelated chain, hook priorities, guard exceptions, foreign producer, malformed JSON, partial installation or receipt loss. Confirm no false authorization. Preserve explicit opt-out. Guard removal after a flush always requires fresh verification. Keep packet paths independent of observer liveness.
- Real nft versions differ in echo order, handles and JSON formatting. Test actual numbered statements on WSL and disposable OpenWrt. Bound output, subprocess lifetime and CPU. No global firewall flush or writes from the observer.

---

### Task 1. Receipt and guard identity

**Files:** minos-core/src/{lib,transit,firewall}.rs, minos-core/src/firewall/receipt.rs, minos-core/tests/firewall.rs, lab/test_firewall.py

- [ ] Red tests against actual transaction echo, numeric list data, conditional guards and tamper cases including duplicate components, reordered rules, priority and mark changes, unauthorized extra chains, boot/generation mismatch, stale table after replacement and missing objects.
- [ ] Implement bounded typed comparison and guard proof from trusted compiler context, transaction echo and independent readback. Verify the actual guard semantics. No public ability to identify ownership based on name or an unverified table. Exercise real generated ACL, DNS, IPv4/IPv6, transparent and guard-only plans with nft under isolated lab. Commit.

### Task 2. Foreign marks, offload and read-only kernel capture

**Files:** minos-core/src/firewall.rs, minos-core/src/firewall/{foreign,observe}.rs, minos-core/examples/firewall_lab.rs, minos-core/tests/firewall.rs, lab/test_firewall.py

- [ ] Red tests for foreign nft packet and ct writes, reads, maps, restores, flowtables and offload rules, unsupported state, stale snapshots, process timeout or oversize. Include current OpenWrt fw4 and synthetic Docker chain shapes.
- [ ] Implement bounded read-only numeric capture and assessment of kernel rules, classify owned generation via receipt, no activation if unknown. Produce redacted evidence and explicit external prerequisites for legacy xtables, tc, offload and topology. Verify disposable ARM VM and isolated namespaces. Commit and request whole-branch review.
