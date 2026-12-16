# Minos publication inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Verify actual active Docker and fw4 forwarded services including traffic predating boot of Minos. Maintain SSH and native reply continuity through a policy change without trusting legacy connection marks.

**Architecture:** Observe fresh kernel rules under writer exclusion, narrow to supported native producers. Use exact tables, ordered chains and handles, no reliance on iptables text alone. Cross-check forwarded endpoints against an independent publication manifest and topology in both directions. Reject ambiguous NAT, offload, routing zones and hooks. Do not fetch logs or application credentials.

**Tech Stack:** Rust, netlink, nft, iptables-nft lab, OpenWrt ARM, Linux namespaces.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. Synthetic data only. No router or host network changes. Root only in an outer unshare -n test lab. Protect privacy. No untyped shell interfaces. Reuse trusted observation and namespace gates.
- Bracket dumps across inet/ip/ip6 with full GETGEN and strict JSON inventory. Reject unknown, malformed or unsupported extensions. Foreign NAT scope includes masquerade, self-redirect, container publications, service exposure through DNAT, resolver intercept, address family, ports, bridge identity and namespace. Do not trust a successful nft -j listing to include xt target parameters.
- Existing conntrack mappings can outlive publication changes. Only allow verified exact native tuples still approved. Never infer ownership from marks alone. Require native firewall and actual listener/route ownership separately. Preserve privacy. Enforce bounded processing and reject unsupported control flow.

## Review Focus

- Table mutation with same handle, aliases, family confusion, IPv4 mapped addresses, historical translations, spoofed packets and hairpin, zone scoping, unknown external interfaces, double DNAT. Reject syntax extensions without widening permissions.

---

### Task 1. Observe exact extension payloads

**Files:** minos-core/src/firewall/{wire,extensions}.rs, minos-core/src/firewall.rs, minos-core/tests/extensions.rs, lab/test_extensions.py

- [x] Red tests demonstrating identical JSON with changed real Docker xt DNAT address or port. Verify malformed rev data, unknown payloads, interrupted dumps, duplicate identities and generation drift.
- [x] Implement typed bounded observation associating kernel xt payloads with the matching JSON statements under an unchanged generation. Verify actual addrtype, conntrack, masquerade and DNAT encodings. Exercise IPv4 and IPv6 inside disposable namespaces. Commit.

### Task 2. Resolve and attest publications

**Files:** minos-core/src/firewall/{publications,foreign}.rs, minos-core/src/topology/policy.rs, minos-core/tests/publications.rs, lab/test_publications.py

- [x] Test approved, unapproved and ambiguous publications, port overlaps with resolver and operator proxies, historical replies, forged provenance, Docker bridge replacement, exact source and egress validation, invalid topology.
- [x] Resolve actual supported publications, require exact expected mappings, prove admission using fresh observations. Verify real dual-stack forwarding and reply packets in isolated guests, document caller guarantees and limits. Commit and request whole-branch review.
