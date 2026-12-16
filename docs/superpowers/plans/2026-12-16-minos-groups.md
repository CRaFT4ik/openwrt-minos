# Minos interface groups Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fence automatic interface reuse even when a bridge is recreated with the same name, index and address while the controller is offline.

**Architecture:** Add one extra condition to positive device matches in the production data path. Use the actual Linux link group carried by the device. A recreated device starts at group zero. Allocate only fresh nonzero controller-owned groups. A trusted controller validates reservations, existing consumers and link lifetimes under writer exclusion, records any changes in its journal, performs link assignment before new evidence acquisition and never grants a replacement the old group. Loopback uses its immutable identity and no group writes. Do not overwrite preexisting groups. For production integration use one new ID per device lifetime from a controller-reserved positive range, require uniqueness. Authenticated association with a given continuous topology epoch may survive renewal and ordinary policy changes. Do not copy bare group IDs from an abandoned epoch into a new attestation. This adds defense during asynchronous observation gaps, not against hostile local root, membership changes on a surviving bridge or simultaneous destruction of all guards.

**Tech Stack:** Rust, rtnetlink, nft, iproute2, OpenWrt ARM, Linux namespaces.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD, QA and independent review. Root exclusively within outer unshare -n. Synthetic data only. No router, host network modifications, generic shell execution or persistent effects. Preserve prior checks. Keep non-privileged, offline modes separate. No daemon deployment.
- No assignment during observation. Validate collisions across all network devices including unrelated and dormant ones. Reject foreign users including group zero predicates and opaque users unless independent evidence covers them. Do not treat extra nft text as device ownership. Test RPDB suppress_ifgroup including nonreserved priorities, nft iifgroup, oifgroup, numeric group naming issues and netifd activity.
- Kernel uses attribute IFLA_GROUP (27) on RTM_NEWLINK. Verify attribute and absence behavior instead of trusting this hint. Linux ip link set group N without dev can mean a mass operation. Never use an ambiguous group operand. Actual mutation delivered by the locked transactional adapter later.

## Review Focus

- No same-group adoption after a watch gap, recovery under barrier, fresh group never matches stale generations, coordination of old and proposed groups. Reusing an old numerical group after controller failure is not safe without positively retiring every earlier generation first. Preserve trusted local router replies, DNS, ACL order, exact DNAT, spoof handling, loopback and opt-out.

---

### Task 1. Observe and reserve link groups

**Files:** minos-core/src/topology/{linux,observe,groups}.rs, minos-core/src/topology.rs, minos-core/src/{rpdb,firewall}/*.rs, minos-core/tests/groups.rs, lab/test_groups.py

- [ ] Red tests for absent and malformed attributes, inconsistent groups and silent collisions, assignment scope, stale sessions and group consumer conflicts across both families. Include actual foreign nft and ip rules.
- [ ] Implement device group inventory, consumer checks, non-reusable typed reservations, exact bounded independent per-link assignment intent for a future executor and verified admission following change. Do not make a generic link setter. Test real namespaces and ARM. Commit.

### Task 2. Require link groups for protected installation

**Files:** minos-core/src/{dispatch,topology,transit}.rs, minos-core/src/transit/{acl,dns}.rs, minos-core/src/firewall/receipt.rs, minos-core/tests/pinned.rs, lab/test_pinned.py

- [ ] Red tests with both families, same name, same index and matching address on recreated devices. Check stale ingress and egress, WAN provenance, spoofed client, forwarding, DNS, publication, ACL and intentional disarm. Ensure previous-generation marks cannot qualify. Keep the existing independent route and firewall protections and prior tests.
- [ ] Bind verified group to continuous evidence. Require meta iifgroup and oifgroup for privileged paths in addition to name and index. No optional weaker trusted production path. Respect prerouting FIB expressions, where output group is unavailable, through a verified egress gate. Include receipt verification, firmware behavior, service obligations, remaining limitations. Test ARM and request whole-branch review.
