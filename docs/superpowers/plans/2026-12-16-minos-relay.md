# Minos mixed listener isolation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep imported mixed TCP/UDP and HTTP listeners available while preventing first-destination decisions from carrying over to other SOCKS UDP destinations.

**Architecture:** Keep transparent transit outside this adapter. For affected explicitly selected mixed listeners a small bounded local adapter owns the advertised TCP and UDP port. Forward HTTP and SOCKS CONNECT to private Xray inbounds. For SOCKS UDP reserve one upstream association per client association and destination, with separate return paths. No route classification in Rust. Never treat association as authorization to use another source IP. Preserve native implementations for safe cases. Keep authenticated mixed UDP disabled unless source binding can be guaranteed. Never reconfigure firewall4 INPUT automatically.

**Tech Stack:** Rust, Xray, isolated Linux test origins.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Use synthetic secrets, unshare -n and no production changes. Require dev tests then QA and independent review per task.
- All advertised ports explicitly configured. Internal listeners private and never on LAN or WAN, no hidden direct path. Avoid source ambiguity and cache poisoning. No open fallback on failure.
- Preserve source for profiles requiring it or reject impossible combinations. No authenticated UDP by IP alone. Bounded concurrency, memory, datagram sizes, expiry, process cleanup. No plaintext secrets in reports, files, arguments or console.

## Review Focus

- First destination allow then deny, reversed and alternating. Same IP different port. Correlate actual downstream identity.
- Do not let a failed health check of the proxy affect WAN SSH or kernel protection.

---

### Task 1. SOCKS5 control and destinations

**Files:** minos-core/src/relay/{mod,wire,session}.rs, minos-core/tests/relay.rs

- [ ] Red tests for incomplete frames, unsupported fragments, IPv6, hostnames, malformed lengths, multiple clients, source changes, unknown response sources and expired control.
- [ ] Implement bounded state keyed by association, exact source and destination including address type and port. No silent change of endpoint representation. Reserve resource quotas and expire idle sessions without retaining unbounded data.
- [ ] Verify and commit.

### Task 2. Local proxy integration

**Files:** minos-core/src/relay/{mod,server}.rs, minos-core/src/xray/inbound.rs, lab/test_relay.py

- [ ] Use actual Xray evidence for first-destination divergence. Reproduce both orders before fixing. Check separate HTTP alias and unchanged direct listener.
- [ ] Implement local front end and per-destination private Xray sessions. Only permit loopback internal inputs under owned sockets. Keep native HTTP and TCP via controlled upstream, including source semantics. Linux socket behavior, readiness, bounded shutdown and memory on 2 GiB aarch64 are mandatory. Never mutate the input document to silently change a routing decision. Preserve both listener policy and isolation when a second engine handles transparent FakeDNS.
- [ ] Require import as-is plus live isolated egress assertions for all mixed ports, checks across restart, no stray listening ports and bounded failure. Commit and request whole branch review.
