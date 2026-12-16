# Minos OpenWrt resolver inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the read-only, strict OpenWrt DNS adapter that resolves the running configuration before an ownership change.

**Architecture:** Separate bounded parsing of upstream-affecting dnsmasq syntax from process/file discovery and comparison with ordered, persisted UCI and effective proxy listeners. Reuse DNS ownership and probe types. Return explicit diagnostics without exposing raw lines, paths with credentials, exception names or addresses. Controller must coordinate generation and independently guard during handover. Never mutate UCI from this chapter.

**Tech Stack:** Rust, Linux /proc, OpenWrt UCI and procd, isolated OpenWrt VM.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. No access to live router, no host network changes. Synthetic fixtures only. Parser accepts the audited OpenWrt subset. Reject unsupported ambiguities with typed errors. No implicit default DNS, no ignored extra sources. Avoid broad recursive filesystem access.
- Include primary dnsmasq, includes, locally authoritative exceptions and ACME split forwarding, proxy automatic management and force_dns, ECS and bootstrap reporting. Detect extra general upstreams. Verify both UDP/TCP and correct process identity before trusting local ports. Process/file inventory is evidence, not proof of runtime use. Distinguish stale disk state, generated content and included content. Retain the active restart/probe gate and verified firewall requirement.
- Controller will perform locked orchestration and verify the actual kernel firewall independently. VPN DNS bridge and FakeDNS are separate work. Ensure absence of optional package is supported without relaxing explicit mode approval.

## Review Focus

- Conf-file and conf-dir semantics, long lines, ambiguous duplicates, comments vs port separators, escape handling, extra servers, resolv-file, server aliases, side channels through auxiliary config. Validate stable identity in /proc and distinguish ujail wrapper from actual daemon. Deny unsupported cases rather than assume safety. No traversal, blocking on FIFOs, secret exposure or post-validation substitution.
- Verify on isolated guest both with and without proxy management, before and after restart, generated domains and explicit servers. Include failing cases and userspace packet probes. No silent downgrade to system.

---

### Task 1. Strict upstream and exception parser

**Files:** minos-core/src/dns/{mod,syntax}.rs, minos-core/tests/dns_syntax.rs

- [ ] Red tests using real generated OpenWrt VM shape with primary, conf-file and conf-dir entries, local, server, no-resolv, resolv-file, IPv4/IPv6 ports, special local domains, underscore exceptions, invalid and ambiguous forms and unknown forwarding directives.
- [ ] Implement bounded typed parsing with explicit includes and no filesystem access. Preserve meaningful order and reject unaccounted external upstreams. Ensure local-only exceptions handled with no accidental expansion. Verify and commit.

### Task 2. Linux service evidence

**Files:** minos-core/src/dns/{mod,observe}.rs, minos-core/tests/dns_observe.rs, lab/test_dns_observe.py

- [ ] Red tests using process and directory fixtures, symlink/pipe/escape/race, multiple instances, conflicting listeners, missing proxy, changed generations. Test active sockets in isolated namespaces.
- [ ] Implement bounded safe reads of the actual daemon process and supported includes, /proc identity and TCP/UDP ownership. Detect stale or ambiguous evidence. Preserve redacted diagnostics. Verify and commit.

### Task 3. Connect UCI and live DNS observation

**Files:** minos-core/src/dns/{mod,observe,openwrt}.rs, minos-core/tests/dns_openwrt.rs, minos-core/examples/dns_lab.rs

- [ ] Red tests for UCI and effective configuration with package absent, stopped, automatic, manual, backup servers, endpoint discrepancies, force_dns, bootstrap, ECS, and includes. Confirm unknown ownership fails closed.
- [ ] Assemble inventory from auditable inputs including explicit external firewall and restart evidence. Use fixed command argument vectors or a narrowly typed adapter. Exercise isolated OpenWrt with a redacted lab driver. Verify and commit.
