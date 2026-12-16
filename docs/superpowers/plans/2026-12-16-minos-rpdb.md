# Minos Linux routing inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a verified read-only observer for Linux policy routing. Identify kernel objects usable as verified controller input after restarts, routes that conflict with Minos, and foreign policy that must be preserved.

**Architecture:** Read the real tables and rules with rtnetlink on Linux, using bounded typed decoding, no shell. Separate foreign classification from exact matching against the controller journal. Retain the pure transit compiler. No writes in the observer.

**Tech Stack:** Rust, rtnetlink, Linux namespaces, OpenWrt ARM.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. Work only on synthetic data, isolated Linux or OpenWrt guests. No access to live router or host network changes. Never identify owned rules by priority alone, protocol alone, argv from an untrusted source, or a partial match. Check both IP families. Foreign ambiguity blocks application.
- Accept observed priorities only with a unique, unconditional local rule at priority zero. Detect effects from high priority, goto, masks, referenced tables, inverted selectors, input interfaces and sources. Verify exact Minos rule actions and all attributes. Unknown semantics must not be interpreted as safe. Bound memory, time and retry counts. Require reinspection under controller lock. No generic privilege-bearing command runner.
- Gates for nftables, tc marks, device lifecycle, offload, topology and sysctls will be implemented separately. Do not fabricate these inputs or expose a directly executable plan as proof of readiness.

## Review Focus

- Detect lost anchors/barriers, interrupted dumps, partial updates, ownership drift, duplicate objects, table conflicts, route scope and prefix differences, mask defaults, and recycled interface IDs. Never compare unrelated traffic counters as generation. Verify ordinary foreign rules remain untouched. Cover IPv4/IPv6 real Linux behavior and realistic OpenWrt dumps.
- Kernel metadata is variable. Avoid false failures on cache stats and lifetimes where presence does not affect authorization. Never weaken exact matching of owned routes or local rule. Return value-free diagnostics.

---

### Task 1. Bounded rtnetlink acquisition and decoding

**Files:** minos-core/src/{lib,rpdb}.rs, minos-core/src/rpdb/netlink.rs, minos-core/tests/rpdb.rs, lab/test_rpdb.py

- [x] Red tests for malformed records, truncated messages, sender, alignment, sequence, error, dump flags, duplicates, unexpectedly scoped rules, stable mixed-family inventories, and real policy rules and routes in isolated network namespaces.
- [x] Implement read-only bounded dumps of rules and routes for IPv4/IPv6 and link name/index resolution. Never issue mutating operations. Preserve semantic attributes needed for exact classification. Exercise ARM OpenWrt and WSL. Verify and commit.

### Task 2. Compare journal expectations and classify conflicts

**Files:** minos-core/src/rpdb.rs, minos-core/src/rpdb/classify.rs, minos-core/src/transit.rs, minos-core/examples/rpdb_lab.rs, minos-core/tests/rpdb.rs, lab/test_rpdb.py

- [x] Red tests for verified ownership against expected outputs from validated transit policies, partial journal, foreign object in same slot, missing versus conflicting entries, changed suppression, masks, protocol, duplicate local rule, route and rule priorities, goto destinations, link identity, unknown attributes, both families and partial deletion. Include positive controls for cold/guarded/active and live reobservation.
- [x] Implement typed report and comparison to known journal entries generated from validated policy, rejecting conflict rather than taking ownership. Surface missing expected objects for guarded repair only. Require separate nft and foreign mark evidence to connect to the transit compiler. Verify real namespace tests and provide a read-only synthetic CLI for controller VM tests. Commit and request whole-branch review.
