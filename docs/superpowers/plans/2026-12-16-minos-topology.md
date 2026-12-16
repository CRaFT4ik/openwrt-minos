# Minos topology and routing prerequisites Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Validate the observed topology required to classify client, Docker, WAN, and administrator return traffic without assuming fixed device names or installed helper tools.

**Architecture:** Observe via rtnetlink and bounded Linux kernel files. A separate policy resolver maps explicit administrator intent onto live evidence. Do not write to the network. Refuse uncertain mappings. Dynamic change invalidates prior evidence.

**Tech Stack:** Rust, rtnetlink, Linux namespaces, OpenWrt ARM.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. Use isolated synthetic networks only. No router or host network changes. Root only within outer unshare -n. Never rely on interface names alone. Reject ambiguous source/destination overlaps and identity drift. Dynamic LAN and WAN addresses must come from verified observations. Do not turn forward exceptions into host input grants.
- Verify loopback isolation and strict routing prerequisites across all/default and per-device settings. Include link type, bridge master, VRF, L3 ownership, peer, state, source prefix, deprecated or tentative semantics. Require proof that a configured exception belongs to an eligible link. Explicitly block nonstandard routing/mark producers outside the supported scope. Keep unsupported diagnostics value-free. The controller handles locks, watching, lease lifetime, rollback and transaction ordering.

## Review Focus

- Protect SSH including established replies while avoiding an exception for client-initiated packets. Verify Docker bridge lifetimes with reused name or index, local address movement, WAN DHCP replacement, IPv6 and late devices. Ensure identity is bound to the short-lived snapshot. Unsupported situations must be distinguishable from an absent optional component.

---

### Task 1. Observe dual stack topology and kernel switches

**Files:** minos-core/src/{lib,topology}.rs, minos-core/src/topology/{linux,observe}.rs, minos-core/src/rpdb{.rs,/netlink.rs}, minos-core/examples/topology_lab.rs, minos-core/tests/topology.rs, lab/test_topology.py

- [x] Add failing tests for malformed and partial dumps, dynamic addresses and link states, forwarding controls, symlinks, missing sysctls, routing with nonstandard masters, and unknown authority.
- [x] Implement bounded typed read-only acquisition with stable recheck. Reuse shared validated rtnetlink primitives. Inventory qdiscs and XDP to expose tc ingress/egress and unsupported link hooks. Empty global GETTFILTER dumps cannot prove filter absence. Cover kernel noqueue, mq and fq_codel on legitimate OpenWrt devices. Reject unsupported qdiscs or producers without explicit evidence. Preserve relevant per-link attributes without recording MAC addresses in diagnostics. Do not equate name equality with unchanged identity. Later checks handle independent BPF links and legacy xtables. Include a value-free read-only probe for VM tests. Exercise isolated networks and ARM VM. Commit.

### Task 2. Resolve policy and verify prerequisites

**Files:** minos-core/src/topology.rs, minos-core/src/topology/policy.rs, minos-core/tests/topology.rs, lab/test_topology.py

- [x] Add failing tests for real client, Docker and WAN link shapes, wildcard exposure, route_localnet drift, unverified privileged services, mixed VLANs, foreign topology and address replacement.
- [x] Bind policy to observations and return approved short-lived input or diagnostic. Require explicit privilege, NAT, listener and lifecycle attestations from the controller where outside topology scope. Verify positive and negative controls. Confirm WAN interface selection under prefixes and DHCP, Docker bridge recreation, unmanaged links and MAC source restrictions for L2 only. Commit and request whole-branch review.
