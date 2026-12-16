# Minos transit isolation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove continuous protected-client isolation with working WAN SSH, explicit proxies and native firewall authority in an isolated Linux network.

**Architecture:** Compile a validated transit policy into an owned nft transaction and a bounded RPDB delta. A laboratory runner applies it only inside disposable namespaces. A captured external link is the independent oracle.

**Tech Stack:** Rust, nftables, iproute2, Python standard library, Linux network namespaces, Xray, OpenSSH.

**Spec:** [Minos design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Production target OpenWrt SNAPSHOT r39407-e526d44ff3, aarch64_cortex-a53, Linux 6.18.67. Real router stays unchanged until final independent release approval.
- Work under Minos. Packages minos-core, minos-cli and luci-app-minos. No live credentials or external endpoints in fixtures.
- Preserve fw4 authority over INPUT, including proxy ports. No global firewall, conntrack or route reset by product code.
- Per task verify red, green, independent behavioral tests, independent architecture and quality review, fix and recheck before advancing. Record evidence with commit IDs.
- This is the first subsystem plan. Later blocks must reuse the tests below as regressions.

## Review Focus

- A false negative capture must fail the test, even when every leak count is zero.
- External TCP 10801 has no direct exception just because a local proxy uses that number.
- A bridge added after startup must be protected before discovery.
- Existing direct connections lose access on revocation without killing SSH.
- Router-originated and DNAT replies must survive loss of the transparent proxy.

---

### Task 1. Independent packet oracle

**Files:** lab/net.py for namespace lifecycle and isolated links, lab/oracle.py for the upstream receiver, lab/test_oracle.py for tests.

**Interfaces:** lab.net.Topology as context manager with run(role: str, argv: list[str], timeout: float = 5) returning CompletedProcess. lab.oracle.Capture with count(token: bytes) -> int. Roles lan, docker, bypass, router, wan, tunnel. Use unique namespace names and documentation ranges with dual stack. No route to the host network.

- [ ] Write test_positive_control requiring count(token) > 0 for direct TCP/UDP v4/v6, test_silent_capture_rejected requiring a raised error without a control, test_cleanup_on_error checking namespace disappearance after forced failure.
- [ ] Run python3 -m unittest lab.test_oracle -v in WSL as root and verify the missing oracle fails.
- [ ] Implement links and an AF_PACKET capture on WAN with startup confirmation. Verify each direct positive control before applying constraints. Track unique markers and TCP SYN tuples. Reject a dead capture, drops or timeout. Remove only objects owned by this invocation, including on exceptions.
- [ ] Repeat tests twice and concurrently with different namespace IDs. Expect all checks pass and no remaining processes or namespaces owned by the runs.
- [ ] Commit lab files. Hand off to an independent tester and then to a reviewer.

### Task 2. Transit guard and policy routing

**Files:** Cargo.toml, Cargo.lock, minos-core/Cargo.toml, minos-core/src/lib.rs, minos-core/src/transit.rs, minos-core/tests/transit.rs, minos-core/examples/transit_lab.rs, lab/test_guard.py.

**Interfaces:** minos_core::transit::compile(policy: &Policy, observed: &Inventory) -> Result<Plan, Error>. Plan exposes nft_batch: String and ordered owned RPDB argv vectors. Test driver takes synthetic JSON on stdin and returns JSON, without invoking system commands.

- [ ] Write Rust cases invalid_interface, overlapping_marks, foreign_rule_conflict, unrelated_bits_preserved. Assert invalid input yields Err without output. Add test_unknown_ingress to lab/test_guard.py, requiring zero external markers on a new bridge before classification, including after clearing nft inside the lab.
- [ ] Run cargo test --workspace and python3 -m unittest lab.test_guard -v. Confirm missing implementation fails.
- [ ] Implement deterministic typed policy compilation and lab driver. Inventory must cover both IP families, tables, selectors and priority collisions. Separate local traffic and transit. Install RPDB guard before enabling redirects. Allow only explicit paths, keep control of known internal routes without default fallback. Validate nft -c then load in one transaction. Reject ambiguous ownership.
- [ ] Test absence of listener, missing TPROXY route, concurrent fw4-like table replacement, global nft flush in lab only, and replay with existing owned rules. Require zero unauthorized packets and no change to sentinel foreign routes and rules.
- [ ] Commit Rust and laboratory changes. Run independent tests and both review gates.

### Task 3. Endpoint exceptions and failure matrix

**Files:** lab/services.py, lab/test_transit.py, minos-core/src/transit.rs, minos-core/tests/transit.rs.

**Interfaces:** lab.services.Services(topology) owns local SSH, Xray, fake upstream, DNAT fixture and control sockets. Reuse Capture and compile.

- [ ] Write test_ssh_survives, test_dnat_reply, test_direct_revoked, test_explicit_proxy_only, test_dead_upstream and test_core_exit. Assert new and existing authenticated WAN SSH and published services work during kernel process failure. Assert direct ACL bypass remains usable. Check existing flows across policy changes.
- [ ] Run python3 -m unittest lab.test_transit -v. Confirm the guard alone cannot provide the requested positive results.
- [ ] Add transparent TCP/UDP and router output selection, source exceptions, local delivery and reply classification. Use real Xray with synthetic local upstreams. Explicit local combined 10800 and 10801 must accept SOCKS5 and HTTP CONNECT. Test HTTP 10802 and custom ports, access denied by native INPUT, and zero direct traffic to identical external ports.
- [ ] Run cargo test --workspace and python3 -m unittest discover -s lab -v with both healthy and failed upstreams. Check captured traffic, response payloads, authenticated sessions, cleanup and positive controls.
- [ ] Commit and gate. Port this matrix to bootable OpenWrt before release.

### Task 4. Optional Kill Switch

**Files:** minos-core/src/transit.rs, minos-core/tests/transit.rs, lab/test_transit.py, lab/test_guard.py.

**Interfaces:** Policy.kill_switch: bool defaults true on first protected setup. Produce explicit owned transition actions from validated actual inventory, preserving VPN when protection is disabled. User choice must propagate to the model, CLI and LuCI as an independent checkbox.

- [ ] Write test_switch_round_trip and test_disabled_does_not_override_fw4. Assert true to false to true with an active VPN, then Xray death in each state. Verify authenticated WAN SSH and explicit proxies. Absence of protection must not create allow rules. Simulate failed apply and retain previous policy.
- [ ] Run cargo test --workspace and python3 -m unittest lab.test_transit -v. Confirm missing transitions fail.
- [ ] Implement ordered reconciliation of verified owned rules. Enable barriers before interception, remove only owned prohibitions after explicit disable, keep required TPROXY paths. An unknown inventory cannot authorize removing anything. For failure with protection disabled allow controller to restore native routing, keeping independent explicit denies. Later controller, routing model and UI tasks must persist, display, and fault-test both states, including dead upstream and upgrades.
- [ ] Run both suites and repeat transition under packet probes with marked and unmarked traffic. Confirm no unintended direct window after re-enabling, no bypass of system firewall and no disruption of unrelated routes.
- [ ] Commit, independent QA and architecture/quality review before use.

## Remaining subsystem sequence

1. Versioned model, on-device PassWall2 importer, secret state and CLI.
2. Xray rules, profiles, listeners, GeoView, subscription matching and route probes.
3. dnsmasq, optional https-dns-proxy, isolated FakeDNS and tunnel-only fallback.
4. procd lifecycle, native firewall integration, bootstrap guard, recovery and package upgrades.
5. Updates and scheduling, RPC permissions, bounded logs, LuCI and browser tests.
6. Packaged OpenWrt cold boot, firmware upgrade, ARM64 verification, migration rehearsal, independent final review and conditional live transition.
