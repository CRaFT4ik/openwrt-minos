# Minos link lifetime and interface binding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop reusing authority after late link or address changes, including same-name Docker bridges. Keep the two independent routing barriers intact while reconciling.

**Architecture:** Establish a loss-detecting rtnetlink subscription before observation. Only mint a short-lived evidence object after draining startup events, sampling resolved topology and checking for changes. Bind privileged ingress and forwarding decisions to both names and verified indices. Keep pure offline APIs available. Production execution must require verified bindings. Preserve local-only delivery, original ingress of WAN publications, local router responses and explicit opt-out. Reconcile under existing receipt and RPDB gates.

**Tech Stack:** Rust, rtnetlink, Linux namespaces, OpenWrt ARM, nft.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. Isolated synthetic networks only. No router or host network changes. Root only within outer unshare -n. Never interpret equal ifindex and name as proof of same lifetime. Loss of event continuity blocks reuse. Bound all reads and resync attempts.
- Hostile root changes are outside the trust model. State the actual guarantee during control-plane downtime and immediate reuse. Do not equate event monitoring with synchronous packet filtering. Include guard verification, actual compiler output, authenticated receipt, router TPROXY and ACL dispatch. Never delete an unverified table. Never redirect SSH responses. Do not expose privileged command execution.

## Review Focus

- Changing unrelated links, attaching and detaching peers, recycled ifindex, flags-only notifications, addresses, overflow and process restarts. Controller receipt recovery for deleted index now printed numerically by nft. Never permit a stale exception via a looser fallback match. Don't broaden forwarding to avoid a disruption.

---

### Task 1. Watch and invalidate topology evidence

**Files:** minos-core/src/topology.rs, minos-core/src/topology/watch.rs, minos-core/tests/watch.rs, lab/test_watch.py

- [x] Red tests for notifications and gaps before/during/after acquisition, messages arriving after the last baseline, remote sender, malformed netlink, queue overflow, same name and index deletion/replacement, fork or netns change and stalled readers.
- [x] Implement bounded lost-event-aware watch with short-lived evidence and polling API suitable for procd. Expose a privacy-preserving comparison with an expected hardware address for caller attestation without logging any MAC. Test real namespace events and ARM. Commit.

### Task 2. Verify stable identity for stale-generation retirement

**Files:** minos-core/src/firewall/{receipt,wire}.rs, minos-core/src/firewall.rs, minos-core/tests/wire.rs, lab/test_wire.py

- [x] Red tests demonstrating numeric nft JSON changing on interface rename/deletion even when kernel rule bytes stay identical. Exercise rule replacement preserving handle, reordering, changed policy, sets, dormant flags, incomplete dumps, anonymous sets, generation drift and stale readback.
- [x] Verify a secondary identity proof from bounded read-only NETLINK_NETFILTER dumps of the exact table, chains, rules and every referenced anonymous set and element including definitions and order. Capture around successful receipt validation under exclusive lock, bind to trusted scope and receipt. Preserve strict active receipt validation. When topology changes and JSON name expansion changes, only authorize retirement of an otherwise verified stale table under an independent barrier, never continued service or removal of protection. Unknown semantics block. Test ARM guest and namespace. Commit.

### Task 3. Require pinned interfaces on production packet paths

**Files:** minos-core/src/{topology,dispatch,transit}.rs, minos-core/src/transit/{acl,dns}.rs, minos-core/src/firewall/receipt.rs, minos-core/tests/pinned.rs, lab/test_pinned.py

- [x] Red tests replay live synthetic packets across bridge replacement on both IP families, mark trust and stale guard tests. Include original trusted WAN direction, bypass and protected clients, exact DNAT, protected source spoofing, ACL order, loopback and router.
- [x] Implement typed index and name pinning for production compiler and receipt, preserving rule order and the full semantics of unbound lab variants. Keep authenticated ownership after index becomes unresolved in nft print output without ever treating an untrusted alias as proof. Verify across fresh nft generations. Document remaining lifetime assumptions. Commit and request whole-branch review.
